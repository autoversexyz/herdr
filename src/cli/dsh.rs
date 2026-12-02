//! A terminal client for an external DSH ACP runtime. The child belongs to this
//! pane; no listener, broker, credentials, or copy of DSH is installed by Herdr.
use std::collections::VecDeque;
use std::fs;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::path::PathBuf;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crossterm::event::{
    self, DisableBracketedPaste, EnableBracketedPaste, Event, KeyCode, KeyModifiers,
};
use crossterm::{execute, terminal};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::acp_permission as acp;

const MAX_FRAME: usize = 1024 * 1024;
const MAX_TEXT: usize = 128 * 1024;
const CONTROL_TIMEOUT: Duration = Duration::from_secs(45);
/// How long output printed after a permission render must pause before the
/// driver renders the request again.
const RERENDER_QUIET: Duration = Duration::from_millis(250);

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}
fn now() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs_f64()
}
fn safe_text(text: &str) -> String {
    text.chars()
        .filter(|c| !c.is_control() || matches!(c, '\n' | '\t'))
        .collect()
}
/// A reported terminal width; a terminal that reports 0 columns has none.
fn known_cols(cols: u16) -> usize {
    if cols == 0 {
        usize::MAX
    } else {
        usize::from(cols)
    }
}

pub(crate) enum Invocation {
    Describe,
    Run(Options),
}

pub(crate) struct Options {
    pub(super) binary: String,
    pub(super) catalog: bool,
    pub(super) resume: Option<String>,
    pub(super) journal: Option<PathBuf>,
    pub(super) initial: Option<String>,
    pub(super) model: Option<String>,
    pub(super) effort: Option<String>,
}

pub(super) fn validate_option_value(value: &str) -> io::Result<()> {
    if value.is_empty() || value.chars().any(char::is_control) {
        return Err(invalid("empty or control-character launch argument"));
    }
    Ok(())
}

impl Options {
    pub(super) fn validate(&self) -> io::Result<()> {
        if self.catalog
            && (self.resume.is_some() || self.initial.is_some() || self.journal.is_some())
        {
            return Err(invalid(
                "catalog inspection cannot resume, prompt, or write a journal",
            ));
        }
        if self.resume.is_some() && self.initial.is_some() {
            return Err(invalid("resume never replays an initializer"));
        }
        if self.initial.as_ref().is_some_and(|s| s.len() > MAX_TEXT) {
            return Err(invalid("initializer exceeds 128 KiB"));
        }
        if self.journal.as_ref().is_some_and(|p| !p.is_absolute()) {
            return Err(invalid("journal must be an absolute path"));
        }
        Ok(())
    }
}

struct RawTerminal;
impl RawTerminal {
    fn open() -> io::Result<Self> {
        terminal::enable_raw_mode()?;
        let guard = Self;
        execute!(io::stdout(), EnableBracketedPaste)?;
        Ok(guard)
    }
}
impl Drop for RawTerminal {
    fn drop(&mut self) {
        let _ = execute!(io::stdout(), DisableBracketedPaste);
        let _ = terminal::disable_raw_mode();
    }
}

struct Acp {
    child: Child,
    input: Option<ChildStdin>,
    frames: Receiver<io::Result<Value>>,
    sequence: u64,
}
impl Acp {
    fn start(binary: &str) -> io::Result<Self> {
        let mut child = Command::new(binary)
            .args(["--profile", "acp"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()?;
        let input = child.stdin.take();
        let output = child
            .stdout
            .take()
            .ok_or_else(|| invalid("missing ACP stdout"))?;
        let (tx, frames) = mpsc::sync_channel(64);
        std::thread::spawn(move || {
            let mut reader = BufReader::new(output);
            loop {
                let mut line = Vec::new();
                let result = (&mut reader)
                    .take((MAX_FRAME + 1) as u64)
                    .read_until(b'\n', &mut line)
                    .and_then(|count| {
                        if count == 0 {
                            return Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "DSH ACP disconnected",
                            ));
                        }
                        if count > MAX_FRAME || !line.ends_with(b"\n") {
                            return Err(invalid("oversized ACP frame"));
                        }
                        serde_json::from_slice(&line)
                            .map_err(|e| invalid(format!("invalid ACP frame: {e}")))
                    });
                let failed = result.is_err();
                if tx.send(result).is_err() || failed {
                    break;
                }
            }
        });
        Ok(Self {
            child,
            input,
            frames,
            sequence: 0,
        })
    }
    fn write(&mut self, value: Value) -> io::Result<()> {
        let input = self
            .input
            .as_mut()
            .ok_or_else(|| invalid("ACP input closed"))?;
        serde_json::to_writer(&mut *input, &value)?;
        input.write_all(b"\n")?;
        input.flush()
    }
    fn request(&mut self, method: &str, params: Value) -> io::Result<u64> {
        self.sequence += 1;
        self.write(json!({"jsonrpc":"2.0","id":self.sequence,"method":method,"params":params}))?;
        Ok(self.sequence)
    }
    fn notify(&mut self, method: &str, params: Value) -> io::Result<()> {
        self.write(json!({"jsonrpc":"2.0","method":method,"params":params}))
    }
}
impl Drop for Acp {
    fn drop(&mut self) {
        self.input.take();
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            if self.child.try_wait().ok().flatten().is_some() {
                return;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// A queued ACP permission request and its bounded journal record.
struct PendingPermission {
    request: Value,
    record: Value,
}

struct Driver {
    acp: Acp,
    interactive: bool,
    pane: Option<String>,
    seq: u64,
    session: String,
    journal: Option<PathBuf>,
    snapshot: Value,
    permissions: VecDeque<PendingPermission>,
    tool_calls: VecDeque<(String, Value)>,
    /// The last permission request's nonce. It starts from the clock, so a
    /// restarted driver in the same pane does not repeat one.
    permission_nonce: u64,
    /// The pane width that permission renders are cut to.
    render_cols: usize,
    /// When output was last printed after the shown permission render.
    obscured_at: Option<Instant>,
    turn: Option<u64>,
    reply: String,
    reply_truncated: bool,
    prompt: Option<(String, f64)>,
}
impl Driver {
    fn new(binary: &str) -> io::Result<Self> {
        Ok(Self {
            acp: Acp::start(binary)?,
            interactive: true,
            pane: std::env::var("HERDR_PANE_ID").ok(),
            seq: (now() * 1_000_000.0) as u64,
            session: String::new(),
            journal: None,
            snapshot: json!({"protocol":1,"source":"herdr:dsh","cwd":std::env::current_dir()?,
                "driver_pid":std::process::id(),"lifecycle":"unknown","background_count":null,
                "pending_permission":null,"pending_permission_count":0}),
            permissions: VecDeque::new(),
            tool_calls: VecDeque::new(),
            permission_nonce: (now() * 1_000_000.0) as u64,
            render_cols: usize::MAX,
            obscured_at: None,
            turn: None,
            reply: String::new(),
            reply_truncated: false,
            prompt: None,
        })
    }
    fn remember_selection(&mut self, options: &Value) {
        for (id, field) in [("model", "model"), ("reasoning_effort", "effort")] {
            self.snapshot[field] = options
                .as_array()
                .and_then(|v| v.iter().find(|v| v["id"] == id))
                .map(|v| v["currentValue"].clone())
                .unwrap_or(Value::Null);
        }
        self.snapshot["selection_at"] = json!(now());
    }
    fn report_session_start(&mut self, resumed: bool) -> io::Result<()> {
        if let Some(pane) = &self.pane {
            self.seq += 1;
            // Full lifecycle integrations must anchor a new process generation
            // before state reports can establish its native session identity.
            let request = serde_json::from_value(json!({"id":"dsh:session",
                "method":"pane.report_agent_session","params":{"pane_id":pane,
                "source":"herdr:dsh","agent":"dsh","agent_session_id":self.session,
                "session_start_source":if resumed { "resume" } else { "startup" },
                "seq":self.seq}}))?;
            let response = super::send_request(&request)?;
            if response.get("error").is_some() {
                return Err(invalid("Herdr rejected DSH session identity"));
            }
        }
        Ok(())
    }
    fn report(&mut self, state: &str) -> io::Result<()> {
        self.snapshot["lifecycle"] = json!(state);
        self.save()?;
        if let Some(pane) = &self.pane {
            self.seq += 1;
            let request =
                serde_json::from_value(json!({"id":"dsh:state","method":"pane.report_agent",
                "params":{"pane_id":pane,"source":"herdr:dsh","agent":"dsh","state":state,
                    "seq":self.seq,"agent_session_id":self.session}}))?;
            let response = super::send_request(&request)?;
            if response.get("error").is_some() {
                return Err(invalid("Herdr rejected DSH lifecycle report"));
            }
        }
        Ok(())
    }
    fn save(&mut self) -> io::Result<()> {
        let Some(path) = &self.journal else {
            return Ok(());
        };
        self.snapshot["observed_at"] = json!(now());
        self.snapshot["pane_id"] = json!(self.pane);
        let tmp = path.with_extension(format!("{}.tmp", std::process::id()));
        let mut file = crate::platform::create_private_state_file(&tmp)?;
        serde_json::to_writer(&mut file, &self.snapshot)?;
        file.write_all(b"\n")?;
        file.sync_all()?;
        crate::platform::replace_file(&tmp, path)?;
        Ok(())
    }
    fn response(&mut self, id: u64, timeout: Option<Duration>) -> io::Result<Value> {
        let started = Instant::now();
        loop {
            match self.acp.frames.recv_timeout(Duration::from_millis(25)) {
                Ok(frame) => {
                    let frame = frame?;
                    if frame.get("id").and_then(Value::as_u64) == Some(id)
                        && frame.get("method").is_none()
                    {
                        if let Some(error) = frame.get("error") {
                            return Err(invalid(format!(
                                "DSH request failed: {}",
                                safe_text(&error.to_string())
                            )));
                        }
                        return frame
                            .get("result")
                            .cloned()
                            .ok_or_else(|| invalid("missing ACP result"));
                    }
                    if self.interactive {
                        self.frame(frame)?;
                    } else if frame.get("id").is_some() {
                        return Err(invalid("catalog inspection cannot service agent requests"));
                    }
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    return Err(invalid("DSH ACP reader stopped"));
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {}
            }
            self.rerender_if_quiet(Instant::now());
            if timeout.is_some_and(|limit| started.elapsed() >= limit) {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "ACP outcome uncertain; request was not retried",
                ));
            }
            if self.interactive && event::poll(Duration::ZERO)? {
                let input = event::read()?;
                // Pastes never act as keys; only an identity answer is read.
                if let Event::Paste(text) = &input {
                    if let Some(answer) = acp::parse_answer(text) {
                        self.permission_answer(answer)?;
                    }
                }
                if let Event::Resize(cols, _) = input {
                    self.resized(cols);
                }
                if let Event::Key(key) = input {
                    if key.kind != event::KeyEventKind::Press {
                        continue;
                    }
                    if key.modifiers.contains(KeyModifiers::CONTROL)
                        && key.code == KeyCode::Char('c')
                    {
                        if !self.session.is_empty() {
                            self.acp
                                .notify("session/cancel", json!({"sessionId":self.session}))?;
                        }
                    } else if let KeyCode::Char(choice) = key.code {
                        self.permission_choice(choice)?;
                    }
                }
            }
        }
    }
    fn call(&mut self, method: &str, params: Value) -> io::Result<Value> {
        let id = self.acp.request(method, params)?;
        self.response(id, Some(CONTROL_TIMEOUT))
    }
    fn frame(&mut self, frame: Value) -> io::Result<()> {
        match frame.get("method").and_then(Value::as_str) {
            Some("session/update") => {
                let params = &frame["params"];
                if params["sessionId"].as_str() != Some(&self.session) {
                    return Err(invalid("ACP update changed session identity"));
                }
                let update = &params["update"];
                match update["sessionUpdate"].as_str() {
                    Some("agent_message_chunk") => {
                        if let Some(text) = update["content"]["text"].as_str() {
                            print!("{}", safe_text(text).replace('\n', "\r\n"));
                            io::stdout().flush()?;
                            self.obscured();
                            if self.prompt.is_some() {
                                if self.reply.len() + text.len() <= MAX_TEXT {
                                    self.reply.push_str(text);
                                } else {
                                    self.reply_truncated = true;
                                }
                            }
                        }
                    }
                    Some("config_option_update") => {
                        self.remember_selection(&update["configOptions"]);
                        self.save()?;
                    }
                    Some("usage_update") => {
                        self.snapshot["context_used"] = update["used"].clone();
                        self.snapshot["context_limit"] = update["size"].clone();
                        self.snapshot["telemetry_at"] = json!(now());
                        self.save()?;
                    }
                    Some("tool_call") => {
                        if let Some(title) = update["title"].as_str() {
                            println!("\r\n[tool] {}\r", safe_text(title));
                            self.obscured();
                        }
                        acp::remember_tool_call(&mut self.tool_calls, update);
                    }
                    Some("tool_call_update") => {
                        acp::remember_tool_call(&mut self.tool_calls, update);
                    }
                    _ => {}
                }
            }
            Some("session/request_permission") => {
                if frame["params"]["sessionId"].as_str() != Some(&self.session) {
                    return Err(invalid("permission changed session identity"));
                }
                if self.permissions.len() >= 16 {
                    return Err(invalid("too many pending permission requests"));
                }
                self.permission_nonce += 1;
                let (turn, nonce) = (self.turn, self.permission_nonce);
                let tool_call_id = &frame["params"]["toolCall"]["toolCallId"];
                let known = acp::known_tool_call(&self.tool_calls, tool_call_id);
                let record = acp::pending_record(&self.session, turn, nonce, &frame, known, now());
                self.permissions.push_back(PendingPermission {
                    request: frame,
                    record,
                });
                self.sync_pending();
                self.report("blocked")?;
                self.show_permission();
            }
            Some(_) if frame.get("id").is_some() => {
                self.acp.write(json!({"jsonrpc":"2.0","id":frame["id"],"error":{"code":-32601,"message":"Unsupported client method"}}))?;
            }
            _ => {}
        }
        Ok(())
    }
    /// Mirrors the front request into the journal snapshot; callers save it.
    /// A request without a bounded identity is counted but never published.
    fn sync_pending(&mut self) {
        let front = self.permissions.front().map(|pending| &pending.record);
        let published = front.filter(|record| acp::publishable(record)).cloned();
        self.snapshot["pending_permission"] = published.unwrap_or(Value::Null);
        self.snapshot["pending_permission_count"] = json!(self.permissions.len());
    }
    /// A settled turn takes its permission requests and tool calls with it.
    fn settle_turn(&mut self) {
        self.turn = None;
        self.permissions.clear();
        self.tool_calls.clear();
        self.obscured_at = None;
        self.sync_pending();
    }
    /// Renders the front request after a rule, cut to the pane's width. The
    /// pane then ends with exactly this render, which a remote answer requires.
    fn show_permission(&mut self) {
        self.obscured_at = None;
        if let Some(pending) = self.permissions.front() {
            let width = acp::render_width(self.render_cols);
            let lines = acp::render_lines(&pending.record, width);
            println!("\r\n{}\r", lines.join("\r\n"));
        }
    }
    /// Notes output printed after the shown render. Until the request is
    /// rendered again, the pane no longer shows it last.
    fn obscured(&mut self) {
        if !self.permissions.is_empty() {
            self.obscured_at = Some(Instant::now());
        }
    }
    /// Renders the front request again once output after it has paused.
    fn rerender_if_quiet(&mut self, now: Instant) {
        let quiet = |at| now.saturating_duration_since(at) >= RERENDER_QUIET;
        if self.obscured_at.is_some_and(quiet) {
            self.show_permission();
        }
    }
    /// A resized pane reflows the render, so the request is rendered again.
    fn resized(&mut self, cols: u16) {
        self.render_cols = known_cols(cols);
        if !self.permissions.is_empty() {
            self.show_permission();
        }
    }
    fn permission_choice(&mut self, choice: char) -> io::Result<()> {
        if !matches!(choice, '1' | '2') {
            return Ok(());
        }
        let Some(pending) = self.permissions.front() else {
            return Ok(());
        };
        let kind = if choice == '1' {
            "allow_once"
        } else {
            "reject_once"
        };
        let option = pending.request["params"]["options"]
            .as_array()
            .and_then(|options| options.iter().find(|v| v["kind"] == kind));
        let outcome = match option.and_then(|o| o["optionId"].as_str()) {
            Some(id) => json!({"outcome":"selected","optionId":id}),
            None if choice == '2' => json!({"outcome":"cancelled"}),
            None => return Ok(()),
        };
        self.answer_front(outcome, "key")
    }
    /// Sends the outcome for the front request, records it, and shows the next.
    fn answer_front(&mut self, outcome: Value, source: &str) -> io::Result<()> {
        let Some(pending) = self.permissions.front() else {
            return Ok(());
        };
        let id = pending.request["id"].clone();
        // The journal keeps only the bounded ids that the record carries.
        let record = &pending.record;
        let answered = json!({"status":"sent","source":source,"request_id":record["request_id"],
            "tool_call_id":record["tool_call_id"],"digest":record["digest"],
            "outcome":outcome,"at":now()});
        self.acp
            .write(json!({"jsonrpc":"2.0","id":id,"result":{"outcome":outcome}}))?;
        self.permissions.pop_front();
        self.snapshot["last_permission_answer"] = answered;
        self.sync_pending();
        if self.permissions.is_empty() {
            self.report("working")?;
        } else {
            self.save()?;
            self.show_permission();
        }
        Ok(())
    }
    /// Handles a pasted identity answer. Anything but the exact front request
    /// of the active turn is refused visibly and recorded; DSH receives nothing.
    fn permission_answer(&mut self, answer: Result<acp::Answer, &'static str>) -> io::Result<()> {
        let turn = self.turn;
        let front = self.permissions.front().map(|pending| &pending.record);
        let checked = match &answer {
            Err(reason) => Err(*reason),
            Ok(answer) => acp::check_answer(front, turn, answer).map(str::to_owned),
        };
        match checked {
            Ok(option_id) => {
                let shown = safe_text(&option_id);
                println!("\r\nPermission answered by identity: {shown}\r");
                let outcome = json!({"outcome":"selected","optionId":option_id});
                self.answer_front(outcome, "identity")
            }
            Err(reason) => {
                println!("\r\nPermission answer refused: {reason}\r");
                let claimed = answer.as_ref().ok();
                self.snapshot["last_permission_answer"] = json!({"status":"refused",
                    "source":"identity","reason":reason,"claimed":claimed,"at":now()});
                self.save()?;
                self.show_permission();
                Ok(())
            }
        }
    }
    fn prompt(&mut self, prompt: String) -> io::Result<()> {
        if prompt.trim().is_empty() || prompt.len() > MAX_TEXT {
            return Err(invalid("prompt must contain 1 to 131072 bytes"));
        }
        self.reply.clear();
        self.reply_truncated = false;
        self.prompt = Some((prompt.clone(), now()));
        self.report("working")?;
        let id = self.acp.request(
            "session/prompt",
            json!({"sessionId":self.session,"prompt":[{"type":"text","text":prompt}]}),
        )?;
        self.turn = Some(id);
        let result = self.response(id, None)?;
        // Cancellation can settle a turn while permission UI is still pending.
        // Choices from that turn must never carry into the next prompt.
        self.settle_turn();
        // The protocol response follows committed output and native idle. Until
        // this response, terminal text and a successful pipe write prove nothing.
        let (prompt, submitted_at) = self
            .prompt
            .take()
            .ok_or_else(|| invalid("missing prompt intent"))?;
        self.snapshot["last_user_text"] = json!(prompt);
        self.snapshot["last_user_at"] = json!(submitted_at);
        self.snapshot["last_assistant_text"] = if self.reply_truncated {
            Value::Null
        } else {
            json!(self.reply)
        };
        self.snapshot["last_assistant_at"] = json!(now());
        self.snapshot["stop_reason"] = result["stopReason"].clone();
        self.snapshot["turn_id"] = json!(id);
        self.report("idle")?;
        println!("\r");
        Ok(())
    }
    fn read_prompt(&mut self) -> io::Result<Option<String>> {
        let mut input = String::new();
        print!("dsh> ");
        io::stdout().flush()?;
        loop {
            while let Ok(frame) = self.acp.frames.try_recv() {
                self.frame(frame?)?;
            }
            if self.acp.child.try_wait()?.is_some() {
                return Err(invalid("DSH exited"));
            }
            if !event::poll(Duration::from_millis(100))? {
                continue;
            }
            match event::read()? {
                Event::Paste(text) => {
                    // An identity answer is never prompt text.
                    if let Some(answer) = acp::parse_answer(&text) {
                        self.permission_answer(answer)?;
                        print!("\r\ndsh> {}", safe_text(&input).replace('\n', "\r\n"));
                        io::stdout().flush()?;
                        continue;
                    }
                    if input.len() + text.len() > MAX_TEXT {
                        return Err(invalid("paste exceeds 128 KiB"));
                    }
                    input.push_str(&text);
                    print!("{}", safe_text(&text).replace('\n', "\r\n"));
                }
                Event::Key(key) if key.kind == event::KeyEventKind::Press => match key.code {
                    KeyCode::Enter => {
                        println!("\r");
                        if input.trim() == "/exit" {
                            return Ok(None);
                        }
                        if !input.trim().is_empty() {
                            return Ok(Some(input));
                        }
                    }
                    KeyCode::Char('d') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                        return Ok(None);
                    }
                    KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                        input.clear();
                        print!("\r\ndsh> ");
                    }
                    KeyCode::Backspace => {
                        if input.pop().is_some() {
                            print!("\x08 \x08");
                        }
                    }
                    KeyCode::Char(c)
                        if !key
                            .modifiers
                            .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT) =>
                    {
                        if input.len() + c.len_utf8() > MAX_TEXT {
                            return Err(invalid("prompt exceeds 128 KiB"));
                        }
                        input.push(c);
                        print!("{c}");
                    }
                    _ => {}
                },
                Event::Resize(cols, _) => self.resized(cols),
                _ => {}
            }
            io::stdout().flush()?;
        }
    }
}
impl Drop for Driver {
    fn drop(&mut self) {
        self.snapshot["lifecycle"] = json!("exited");
        self.settle_turn();
        let _ = self.save();
        if let Some(pane) = &self.pane {
            let request =
                serde_json::from_value(json!({"id":"dsh:release","method":"pane.release_agent",
                "params":{"pane_id":pane,"source":"herdr:dsh","agent":"dsh","seq":self.seq+1}}));
            if let Ok(request) = request {
                let _ = super::send_request(&request);
            }
        }
    }
}

fn configured_value(options: &Value, id: &str, requested: &str) -> io::Result<String> {
    fn collect(value: &Value, values: &mut Vec<String>) {
        if let Some(items) = value.as_array() {
            for item in items {
                if let Some(value) = item["value"].as_str() {
                    values.push(value.into());
                }
                collect(&item["options"], values);
            }
        }
    }
    let option = options
        .as_array()
        .and_then(|v| v.iter().find(|v| v["id"] == id))
        .ok_or_else(|| invalid(format!("DSH does not advertise {id}")))?;
    let mut values = Vec::new();
    collect(&option["options"], &mut values);
    if values.iter().any(|v| v == requested) {
        return Ok(requested.into());
    }
    let matches: Vec<_> = values
        .into_iter()
        .filter(|v| {
            serde_json::from_str::<Vec<String>>(v)
                .ok()
                .is_some_and(|parts| parts.len() == 2 && parts[1] == requested)
        })
        .collect();
    if matches.len() == 1 {
        return Ok(matches[0].clone());
    }
    Err(invalid(format!(
        "unsupported or ambiguous DSH {id}; use an advertised configuration value"
    )))
}

fn confirm_selection(options: &Value, id: &str, expected: &str) -> io::Result<()> {
    let applied = options
        .as_array()
        .and_then(|items| items.iter().find(|item| item["id"] == id))
        .and_then(|item| item["currentValue"].as_str());
    if applied != Some(expected) {
        return Err(invalid("DSH did not acknowledge the requested selection"));
    }
    Ok(())
}

fn write_private_json(path: &std::path::Path, value: &Value) -> io::Result<()> {
    let tmp = path.with_extension(format!("{}.tmp", std::process::id()));
    let mut file = crate::platform::create_private_state_file(&tmp)?;
    serde_json::to_writer(&mut file, value)?;
    file.write_all(b"\n")?;
    file.sync_all()?;
    crate::platform::replace_file(&tmp, path)
}

// Inspection creates and closes one empty native session, without a terminal,
// prompt, Herdr binding, launch record, or journal. DSH owns its native storage.
fn catalog(options: &Options) -> io::Result<i32> {
    let mut driver = Driver::new(&options.binary)?;
    driver.interactive = false;
    driver.pane = None;
    let hello = driver.call(
        "initialize",
        json!({"protocolVersion":1,"clientCapabilities":{},
        "clientInfo":{"name":"herdr-catalog","version":env!("CARGO_PKG_VERSION")}}),
    )?;
    if hello["protocolVersion"] != 1
        || hello["agentCapabilities"]["sessionCapabilities"]
            .get("close")
            .is_none()
    {
        return Err(invalid("DSH ACP v1 with session/close is required"));
    }
    let mut result = driver.call(
        "session/new",
        json!({"cwd":std::env::current_dir()?,"mcpServers":[]}),
    )?;
    driver.session = result["sessionId"]
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| invalid("DSH returned no session identity"))?
        .into();
    let selection = (|| -> io::Result<()> {
        for (id, requested) in [
            ("model", &options.model),
            ("reasoning_effort", &options.effort),
        ] {
            if let Some(requested) = requested {
                let value = configured_value(&result["configOptions"], id, requested)?;
                result = driver.call(
                    "session/set_config_option",
                    json!({"sessionId":driver.session,"configId":id,"value":value}),
                )?;
                confirm_selection(&result["configOptions"], id, &value)?;
            }
        }
        Ok(())
    })();
    let closed = driver.call("session/close", json!({"sessionId":driver.session}));
    selection?;
    closed?;
    println!(
        "{}",
        json!({"driver":"herdr:dsh","protocol":1,"config_options":result["configOptions"]})
    );
    Ok(0)
}

pub(super) fn run(invocation: Invocation) -> io::Result<i32> {
    let Invocation::Run(mut options) = invocation else {
        println!(
            "{}",
            json!({"driver":"herdr:dsh","protocol":1,"transport":"acp-stdio",
            "launch":true,"prompt":true,"resume":true,"catalog":true,"permissions":"interactive-once","compact":false,"update":false})
        );
        return Ok(0);
    };
    if options.catalog {
        return catalog(&options);
    }
    // A restored pane retains its original executable and journal, but never
    // an initial prompt. DSH itself verifies that the session is inactive.
    if let Some(session) = &options.resume {
        let record_path = acp::dsh_launch_record(session);
        if record_path.exists() {
            let raw = fs::read(&record_path)?;
            if raw.len() > 65536 {
                return Err(invalid("oversized DSH launch record"));
            }
            let record: Value = serde_json::from_slice(&raw)?;
            if record["session_id"] != *session || record["cwd"] != json!(std::env::current_dir()?)
            {
                return Err(invalid("DSH restore binding changed"));
            }
            if options.journal.is_none() {
                options.journal = record["journal"].as_str().map(PathBuf::from);
            }
            if options.binary == "dsh" {
                options.binary = record["binary"].as_str().unwrap_or("dsh").into();
            }
        }
    }
    let _terminal = RawTerminal::open()?;
    let mut driver = Driver::new(&options.binary)?;
    let (cols, _) = terminal::size().unwrap_or_default();
    driver.render_cols = known_cols(cols);
    let hello = driver.call(
        "initialize",
        json!({"protocolVersion":1,"clientCapabilities":{},
        "clientInfo":{"name":"herdr","version":env!("CARGO_PKG_VERSION")}}),
    )?;
    if hello["protocolVersion"] != 1
        || hello["agentCapabilities"]["sessionCapabilities"]
            .get("close")
            .is_none()
    {
        return Err(invalid("DSH ACP v1 with session/close is required"));
    }
    let cwd = std::env::current_dir()?;
    let mut params = json!({"cwd":cwd,"mcpServers":[]});
    let method = if let Some(session) = &options.resume {
        if hello["agentCapabilities"]["sessionCapabilities"]
            .get("resume")
            .is_none()
        {
            return Err(invalid("DSH does not support resume"));
        }
        params["sessionId"] = json!(session);
        "session/resume"
    } else {
        "session/new"
    };
    let mut result = driver.call(method, params)?;
    driver.session = result["sessionId"]
        .as_str()
        .map(str::to_owned)
        .or(options.resume)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| invalid("DSH returned no session identity"))?;
    driver.snapshot["native_id"] = json!(driver.session);
    driver.snapshot["agent_info"] = hello["agentInfo"].clone();
    let path = options.journal.unwrap_or_else(|| {
        crate::config::state_dir().join("dsh").join(format!(
            "{:x}.json",
            Sha256::digest(driver.session.as_bytes())
        ))
    });
    fs::create_dir_all(
        path.parent()
            .ok_or_else(|| invalid("journal has no parent"))?,
    )?;
    let record = acp::dsh_launch_record(&driver.session);
    fs::create_dir_all(
        record
            .parent()
            .ok_or_else(|| invalid("launch record has no parent"))?,
    )?;
    write_private_json(
        &record,
        &json!({"protocol":1,"session_id":driver.session,
        "cwd":cwd,"binary":options.binary,"journal":path}),
    )?;
    driver.journal = Some(path);
    for (id, requested) in [
        ("model", options.model),
        ("reasoning_effort", options.effort),
    ] {
        if let Some(requested) = requested {
            let value = configured_value(&result["configOptions"], id, &requested)?;
            result = driver.call(
                "session/set_config_option",
                json!({"sessionId":driver.session,"configId":id,"value":value}),
            )?;
            confirm_selection(&result["configOptions"], id, &value)?;
        }
    }
    driver.remember_selection(&result["configOptions"]);
    println!(
        "DSH session {}\r\nUse /exit to close; Ctrl-C cancels active work.\r",
        safe_text(&driver.session)
    );
    driver.report_session_start(method == "session/resume")?;
    driver.report("idle")?;
    if let Some(prompt) = options.initial {
        driver.prompt(prompt)?;
    }
    while let Some(prompt) = driver.read_prompt()? {
        driver.prompt(prompt)?;
    }
    driver.call("session/close", json!({"sessionId":driver.session}))?;
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::agent::bindings::{self, Operation};
    use crate::cli::projection::{self, ParseError};

    fn parse(args: &[&str]) -> Result<Invocation, ParseError> {
        let args = std::iter::once("dsh")
            .chain(args.iter().copied())
            .map(str::to_owned)
            .collect::<Vec<_>>();
        let Operation::Dsh(invocation) =
            projection::parse(bindings::command(), &args, bindings::from_matches)?
        else {
            unreachable!("parsed the DSH command");
        };
        Ok(invocation)
    }

    #[test]
    fn resume_cannot_replay_initialization() {
        assert!(parse(&["--resume", "s", "--initial-prompt", "p"]).is_err());
        assert!(parse(&["--dsh-bin", "dsh\nother"]).is_err());
        assert!(parse(&["--journal", "relative"]).is_err());
    }
    #[test]
    fn catalog_cannot_prompt_resume_or_write_worker_journal() {
        for key in ["--initial-prompt", "--resume", "--journal"] {
            assert!(parse(&["--catalog", key, "/example"]).is_err());
        }
        let Invocation::Run(options) =
            parse(&["--catalog", "--model", "model", "--effort", "high"]).unwrap()
        else {
            panic!("expected a catalog invocation");
        };
        assert!(options.catalog);
        assert_eq!(options.model.as_deref(), Some("model"));
        assert_eq!(options.effort.as_deref(), Some("high"));
    }

    #[test]
    fn describe_must_stand_alone() {
        assert!(matches!(parse(&["--describe"]), Ok(Invocation::Describe)));
        assert!(parse(&["--describe", "--catalog"]).is_err());
        assert!(parse(&["--dsh-bin", "other", "--describe"]).is_err());
        assert!(parse(&["--describe", "--describe"]).is_err());
    }

    #[test]
    fn help_exposes_all_dsh_options() {
        let Err(ParseError::Clap(help)) = parse(&["--help"]) else {
            panic!("expected DSH help");
        };
        assert_eq!(help.kind(), clap::error::ErrorKind::DisplayHelp);
        let help = help.to_string();
        for flag in [
            "--describe",
            "--catalog",
            "--dsh-bin",
            "--resume",
            "--journal",
            "--initial-prompt",
            "--model",
            "--effort",
        ] {
            assert!(help.lines().any(|line| line.trim_start().starts_with(flag)));
        }
    }
    #[test]
    fn model_alias_requires_unique_advertised_route() {
        let options = json!([{"id":"model","options":[{"options":[{"value":"[\"a\",\"m\"]"},{"value":"[\"b\",\"m\"]"}]}]}]);
        assert!(configured_value(&options, "model", "m").is_err());
        assert_eq!(
            configured_value(&options, "model", "[\"a\",\"m\"]").unwrap(),
            "[\"a\",\"m\"]"
        );
        assert!(configured_value(&options, "model", "missing").is_err());
    }
    #[test]
    fn selection_acknowledgement_cannot_silently_substitute() {
        assert!(confirm_selection(&json!([]), "model", "a").is_err());
        assert!(
            confirm_selection(&json!([{"id":"model","currentValue":"b"}]), "model", "a").is_err()
        );
        assert!(
            confirm_selection(&json!([{"id":"model","currentValue":"a"}]), "model", "a").is_ok()
        );
    }
    #[test]
    fn untrusted_output_cannot_emit_terminal_controls() {
        assert_eq!(safe_text("hi\x1b[31m\x07\nthere"), "hi[31m\nthere");
    }

    fn permission_request(id: &str, tool_call_id: &str) -> Value {
        let options = json!([{"optionId":"allow","name":"Allow once","kind":"allow_once"},
            {"optionId":"always","name":"Always allow","kind":"allow_always"},
            {"optionId":"deny","name":"Reject","kind":"reject_once"}]);
        let tool_call = json!({"toolCallId":tool_call_id});
        json!({"jsonrpc":"2.0","id":id,"method":"session/request_permission",
            "params":{"sessionId":"fixture","toolCall":tool_call,"options":options}})
    }

    fn answer(tool_call_id: &str, digest: &str, option_id: &str) -> acp::Answer {
        acp::Answer {
            tool_call_id: tool_call_id.into(),
            digest: digest.into(),
            option_id: option_id.into(),
        }
    }

    fn record_for(session: &str, turn: Option<u64>, request: &Value) -> Value {
        acp::pending_record(session, turn, 1, request, None, 1.0)
    }

    #[test]
    fn tool_call_updates_keep_a_bounded_summary_per_call() {
        let mut calls = VecDeque::new();
        let call = json!({"toolCallId":"call_1","title":"t".repeat(2000),"kind":"execute"});
        acp::remember_tool_call(&mut calls, &call);
        let update = json!({"toolCallId":"call_1","rawInput":{"command":["git","status"]}});
        acp::remember_tool_call(&mut calls, &update);
        let summary = acp::known_tool_call(&calls, &json!("call_1")).unwrap();
        assert_eq!(summary["title"].as_str().map(str::len), Some(512));
        assert_eq!(summary["kind"], "execute");
        // An argv array stays an array, so its word boundaries stay visible.
        assert_eq!(summary["input"], r#"["git","status"]"#);
        assert_eq!(summary["input_truncated"], false);

        let huge = json!({"toolCallId":"call_2","rawInput":{"command":"x".repeat(9000)}});
        acp::remember_tool_call(&mut calls, &huge);
        let summary = acp::known_tool_call(&calls, &json!("call_2")).unwrap();
        assert_eq!(summary["input"].as_str().map(str::len), Some(4096));
        assert_eq!(summary["input_truncated"], true);

        acp::remember_tool_call(&mut calls, &json!({"title":"no identity"}));
        for index in 0..100 {
            let call = json!({"toolCallId":format!("call_{index}")});
            acp::remember_tool_call(&mut calls, &call);
        }
        assert_eq!(calls.len(), 64);
        assert!(acp::known_tool_call(&calls, &json!("call_35")).is_none());
        assert!(acp::known_tool_call(&calls, &json!("call_36")).is_some());
    }

    #[test]
    fn permission_record_binds_the_turn_the_options_and_the_tool_call() {
        let mut calls = VecDeque::new();
        let call = json!({"toolCallId":"call_1","title":"Commit the fix","kind":"execute",
            "rawInput":{"command":"git commit -m fix"},"locations":[{"path":"/repo/.git"}]});
        acp::remember_tool_call(&mut calls, &call);
        let request = permission_request("permission-7", "call_1");
        let known = acp::known_tool_call(&calls, &json!("call_1"));
        let record = acp::pending_record("fixture", Some(7), 1, &request, known, 1.0);
        assert_eq!(record["request_id"], "permission-7");
        assert_eq!(record["nonce"], 1);
        assert_eq!(record["tool_call_id"], "call_1");
        assert_eq!(record["title"], "Commit the fix");
        assert_eq!(record["kind"], "execute");
        assert_eq!(record["input"], "git commit -m fix");
        assert_eq!(record["locations"], json!(["/repo/.git"]));
        assert_eq!(record["turn_id"], 7);
        // Only the options a person reaches by digit are offered.
        let options = &record["options"];
        assert_eq!(options[0]["key"], "1");
        assert_eq!(options[0]["option_id"], "allow");
        assert_eq!(options[0]["name"], "Allow once");
        assert_eq!(options[1]["key"], "2");
        assert_eq!(options[1]["option_id"], "deny");
        assert!(options[2].is_null());

        let base = record_for("fixture", Some(7), &request);
        let digest = &base["digest"];
        assert_eq!(digest.as_str().map(str::len), Some(64));
        let same = record_for("fixture", Some(7), &request);
        assert_eq!(digest, &same["digest"]);
        // The same request asked again in the turn carries the next nonce.
        let asked_again = acp::pending_record("fixture", Some(7), 2, &request, None, 1.0);
        assert_ne!(digest, &asked_again["digest"]);
        let later_turn = record_for("fixture", Some(8), &request);
        assert_ne!(digest, &later_turn["digest"]);
        let other_session = record_for("other", Some(7), &request);
        assert_ne!(digest, &other_session["digest"]);
        let other_request = permission_request("permission-7", "call_2");
        let other_call = record_for("fixture", Some(7), &other_request);
        assert_ne!(digest, &other_call["digest"]);
        let mut renamed = request.clone();
        renamed["params"]["options"][2]["optionId"] = json!("deny-once");
        let other_option = record_for("fixture", Some(7), &renamed);
        assert_ne!(digest, &other_option["digest"]);
    }

    #[test]
    fn permission_render_shows_the_command_then_one_option_per_line() {
        let mut request = permission_request("permission-7", "call_1");
        request["params"]["toolCall"]["title"] = json!("Run \x1b[31mgit");
        let input = (1..=8)
            .map(|n| format!("line {n}"))
            .collect::<Vec<_>>()
            .join("\n");
        request["params"]["toolCall"]["rawInput"] = json!({"command": input});
        let lines = acp::render_lines(&record_for("fixture", Some(7), &request), 120);
        assert_eq!(lines.len(), 11);
        assert_eq!(lines[0], "─".repeat(40));
        assert_eq!(lines[1], "Permission requested: Run  [31mgit");
        assert_eq!(lines[2], "  | line 1");
        let tail = ["  | line 6", "  | …", "1 - Allow once", "2 - Reject"];
        assert_eq!(lines[7..], tail);

        request["params"]["toolCall"]["title"] = json!("t".repeat(600));
        let lines = acp::render_lines(&record_for("fixture", Some(7), &request), 120);
        assert!(lines.iter().all(|line| line.len() <= 123));
    }

    #[test]
    fn identity_answers_are_parsed_strictly_and_match_only_the_front_request() {
        assert!(acp::parse_answer("1").is_none());
        let untagged = acp::parse_answer(r#"{"tool_call_id":"call_1"}"#);
        assert!(untagged.is_none());
        let version = acp::parse_answer("{\"herdr_permission_answer\":2}");
        assert_eq!(version, Some(Err("unsupported_answer")));
        let partial = acp::parse_answer("{\"herdr_permission_answer\":1,\"digest\":\"d\"}");
        assert_eq!(partial, Some(Err("malformed_answer")));

        let request = permission_request("permission-7", "call_1");
        let record = record_for("fixture", Some(7), &request);
        let text = acp::answer_for_option(&record, 1).unwrap();
        let parsed = acp::parse_answer(&text).unwrap().unwrap();
        let digest = record["digest"].as_str().unwrap();
        assert_eq!(parsed, answer("call_1", digest, "deny"));
        let front = Some(&record);
        assert_eq!(acp::check_answer(front, Some(7), &parsed), Ok("deny"));
        for (attempt, reason) in [
            (answer("call_2", digest, "deny"), "tool_call_mismatch"),
            (answer("call_1", &"0".repeat(64), "deny"), "digest_mismatch"),
            (answer("call_1", digest, "always"), "option_mismatch"),
        ] {
            assert_eq!(acp::check_answer(front, Some(7), &attempt), Err(reason));
        }
        let empty = acp::check_answer(None, Some(7), &parsed);
        assert_eq!(empty, Err("no_pending_permission"));
    }

    #[cfg(unix)]
    fn scratch(name: &str) -> PathBuf {
        let name = format!("herdr-dsh-{name}-{}", std::process::id());
        let root = std::env::temp_dir().join(name);
        fs::create_dir_all(&root).unwrap();
        root
    }

    /// A driver whose ACP peer records every frame the driver writes.
    #[cfg(unix)]
    fn recorded_driver(root: &std::path::Path) -> Driver {
        use std::os::unix::fs::PermissionsExt;
        let peer = root.join("peer");
        let sent = root.join("sent");
        let script = format!("#!/bin/sh\nexec cat > '{}'\n", sent.display());
        fs::write(&peer, script).unwrap();
        fs::set_permissions(&peer, fs::Permissions::from_mode(0o700)).unwrap();
        let mut driver = Driver::new(peer.to_str().unwrap()).unwrap();
        driver.pane = None;
        driver.session = "fixture".into();
        driver.journal = Some(root.join("journal.json"));
        driver
    }

    #[cfg(unix)]
    fn journal(root: &std::path::Path) -> Value {
        serde_json::from_slice(&fs::read(root.join("journal.json")).unwrap()).unwrap()
    }

    #[cfg(unix)]
    fn last_answer(root: &std::path::Path) -> Value {
        journal(root)["last_permission_answer"].clone()
    }

    /// Frames the driver wrote, readable once the driver has been dropped.
    #[cfg(unix)]
    fn sent_frames(root: &std::path::Path) -> Vec<Value> {
        let text = fs::read_to_string(root.join("sent")).unwrap();
        text.lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }

    #[cfg(unix)]
    #[test]
    fn a_person_digit_still_answers_the_front_request_and_the_journal_follows() {
        let root = scratch("digit");
        let mut driver = recorded_driver(&root);
        driver.turn = Some(7);
        let call = json!({"sessionUpdate":"tool_call","toolCallId":"call_1","title":"Commit",
            "rawInput":{"command":"git commit -m fix"}});
        let update = json!({"jsonrpc":"2.0","method":"session/update",
            "params":{"sessionId":"fixture","update":call}});
        driver.frame(update).unwrap();
        for id in ["permission-7", "permission-8"] {
            driver.frame(permission_request(id, "call_1")).unwrap();
        }
        let state = journal(&root);
        let pending = &state["pending_permission"];
        assert_eq!(state["lifecycle"], "blocked");
        assert_eq!(state["pending_permission_count"], 2);
        assert_eq!(pending["request_id"], "permission-7");
        assert_eq!(pending["title"], "Commit");
        assert_eq!(pending["input"], "git commit -m fix");
        assert_eq!(pending["turn_id"], 7);

        driver.permission_choice('1').unwrap();
        let state = journal(&root);
        assert_eq!(state["pending_permission"]["request_id"], "permission-8");
        assert_eq!(state["pending_permission_count"], 1);
        assert_eq!(state["last_permission_answer"]["source"], "key");
        driver.permission_choice('2').unwrap();
        let state = journal(&root);
        assert!(state["pending_permission"].is_null());
        assert_eq!(state["pending_permission_count"], 0);
        assert_eq!(state["lifecycle"], "working");

        drop(driver);
        assert!(journal(&root)["pending_permission"].is_null());
        let sent = sent_frames(&root);
        assert_eq!(sent.len(), 2);
        assert_eq!(sent[0]["id"], "permission-7");
        assert_eq!(sent[0]["result"]["outcome"]["optionId"], "allow");
        assert_eq!(sent[1]["id"], "permission-8");
        assert_eq!(sent[1]["result"]["outcome"]["optionId"], "deny");
        let _ = fs::remove_dir_all(root);
    }

    #[cfg(unix)]
    #[test]
    fn an_identity_paste_answers_only_the_exact_front_request_of_the_turn() {
        let root = scratch("identity");
        let mut driver = recorded_driver(&root);
        driver.turn = Some(7);
        let request = permission_request("permission-7", "call_1");
        driver.frame(request).unwrap();
        let record = driver.permissions.front().unwrap().record.clone();
        let digest = record["digest"].as_str().unwrap();
        for (attempt, reason) in [
            (answer("call_2", digest, "allow"), "tool_call_mismatch"),
            (answer("call_1", "stale", "allow"), "digest_mismatch"),
            (answer("call_1", digest, "always"), "option_mismatch"),
        ] {
            driver.permission_answer(Ok(attempt)).unwrap();
            assert_eq!(last_answer(&root)["status"], "refused");
            assert_eq!(last_answer(&root)["reason"], reason);
            assert_eq!(journal(&root)["pending_permission_count"], 1);
        }
        driver.permission_answer(Err("malformed_answer")).unwrap();
        assert_eq!(last_answer(&root)["reason"], "malformed_answer");

        let text = acp::answer_for_option(&record, 0).unwrap();
        let exact = acp::parse_answer(&text).unwrap();
        driver.permission_answer(exact.clone()).unwrap();
        assert_eq!(last_answer(&root)["status"], "sent");
        assert_eq!(last_answer(&root)["source"], "identity");
        assert!(journal(&root)["pending_permission"].is_null());
        driver.permission_answer(exact.clone()).unwrap();
        assert_eq!(last_answer(&root)["reason"], "no_pending_permission");

        // A settled turn clears its requests; a late answer is refused.
        let request = permission_request("permission-8", "call_1");
        driver.frame(request).unwrap();
        assert_eq!(journal(&root)["pending_permission_count"], 1);
        driver.settle_turn();
        driver.save().unwrap();
        assert!(journal(&root)["pending_permission"].is_null());
        assert_eq!(journal(&root)["pending_permission_count"], 0);
        driver.permission_answer(exact).unwrap();
        assert_eq!(last_answer(&root)["reason"], "no_active_turn");

        drop(driver);
        let sent = sent_frames(&root);
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0]["id"], "permission-7");
        assert_eq!(sent[0]["result"]["outcome"]["optionId"], "allow");
        let _ = fs::remove_dir_all(root);
    }

    #[cfg(unix)]
    #[test]
    fn an_identity_for_a_queued_request_waits_until_it_is_in_front() {
        let root = scratch("queued");
        let mut driver = recorded_driver(&root);
        driver.turn = Some(7);
        // Same tool call, so only the request id and nonce tell them apart.
        for id in ["permission-7", "permission-8"] {
            driver.frame(permission_request(id, "call_1")).unwrap();
        }
        let queued = driver.permissions[1].record.clone();
        let text = acp::answer_for_option(&queued, 0).unwrap();
        let answer = acp::parse_answer(&text).unwrap();
        driver.permission_answer(answer.clone()).unwrap();
        assert_eq!(last_answer(&root)["reason"], "digest_mismatch");
        assert_eq!(journal(&root)["pending_permission_count"], 2);

        driver.permission_choice('2').unwrap();
        driver.permission_answer(answer).unwrap();
        assert_eq!(last_answer(&root)["status"], "sent");
        assert_eq!(last_answer(&root)["request_id"], "permission-8");

        drop(driver);
        let sent = sent_frames(&root);
        assert_eq!(sent.len(), 2);
        assert_eq!(sent[0]["id"], "permission-7");
        assert_eq!(sent[0]["result"]["outcome"]["optionId"], "deny");
        assert_eq!(sent[1]["id"], "permission-8");
        assert_eq!(sent[1]["result"]["outcome"]["optionId"], "allow");
        let _ = fs::remove_dir_all(root);
    }

    #[cfg(unix)]
    #[test]
    fn a_request_that_arrived_outside_the_turn_is_never_answered_by_identity() {
        let root = scratch("outside-turn");
        let mut driver = recorded_driver(&root);
        let request = permission_request("permission-1", "call_1");
        driver.frame(request).unwrap();
        let record = driver.permissions[0].record.clone();
        assert!(record["turn_id"].is_null());
        let text = acp::answer_for_option(&record, 0).unwrap();
        let answer = acp::parse_answer(&text).unwrap();
        driver.turn = Some(7);
        driver.permission_answer(answer).unwrap();
        assert_eq!(last_answer(&root)["reason"], "turn_mismatch");
        assert_eq!(journal(&root)["pending_permission_count"], 1);

        drop(driver);
        assert!(sent_frames(&root).is_empty());
        let _ = fs::remove_dir_all(root);
    }

    #[cfg(unix)]
    #[test]
    fn a_request_without_allow_once_offers_only_reject() {
        let root = scratch("reject-only");
        let mut driver = recorded_driver(&root);
        driver.turn = Some(7);
        let mut request = permission_request("permission-7", "call_1");
        let reject = json!({"optionId":"deny","name":"Reject","kind":"reject_once"});
        request["params"]["options"] = json!([reject]);
        driver.frame(request).unwrap();
        let record = journal(&root)["pending_permission"].clone();
        assert_eq!(record["options"].as_array().map(Vec::len), Some(1));
        let lines = acp::render_lines(&record, 120);
        assert_eq!(lines.last().map(String::as_str), Some("2 - Reject"));
        let refusal = acp::remote_refusal(&record, 100, 24);
        assert_eq!(refusal, Some("incomplete_options"));

        // As before, 1 does nothing without an allow_once option.
        driver.permission_choice('1').unwrap();
        assert_eq!(journal(&root)["pending_permission_count"], 1);
        driver.permission_choice('2').unwrap();
        assert_eq!(journal(&root)["pending_permission_count"], 0);

        drop(driver);
        let sent = sent_frames(&root);
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0]["result"]["outcome"]["optionId"], "deny");
        let _ = fs::remove_dir_all(root);
    }

    #[cfg(unix)]
    #[test]
    fn an_oversized_request_id_is_never_published() {
        let root = scratch("long-id");
        let mut driver = recorded_driver(&root);
        driver.turn = Some(7);
        let long_id = "p".repeat(4096);
        let request = permission_request(&long_id, "call_1");
        driver.frame(request).unwrap();
        let state = journal(&root);
        assert_eq!(state["lifecycle"], "blocked");
        assert_eq!(state["pending_permission_count"], 1);
        assert!(state["pending_permission"].is_null());

        // A person's digit still answers it, and the journal never holds the id.
        driver.permission_choice('2').unwrap();
        assert_eq!(last_answer(&root)["status"], "sent");
        assert!(last_answer(&root)["request_id"].is_null());
        let text = fs::read_to_string(root.join("journal.json")).unwrap();
        assert!(!text.contains(&long_id));

        drop(driver);
        assert_eq!(sent_frames(&root)[0]["id"], json!(long_id));
        let _ = fs::remove_dir_all(root);
    }

    #[cfg(unix)]
    #[test]
    fn output_after_the_render_is_followed_by_a_fresh_render() {
        let root = scratch("obscured");
        let mut driver = recorded_driver(&root);
        driver.turn = Some(7);
        let call = json!({"sessionUpdate":"tool_call","toolCallId":"call_2",
            "title":"Permission requested: ls"});
        let update = json!({"jsonrpc":"2.0","method":"session/update",
            "params":{"sessionId":"fixture","update":call}});
        driver.frame(update.clone()).unwrap();
        assert!(driver.obscured_at.is_none());
        let request = permission_request("permission-7", "call_1");
        driver.frame(request).unwrap();
        assert!(driver.obscured_at.is_none());

        driver.frame(update).unwrap();
        let at = driver.obscured_at.unwrap();
        driver.rerender_if_quiet(at);
        assert!(driver.obscured_at.is_some());
        driver.rerender_if_quiet(at + RERENDER_QUIET);
        assert!(driver.obscured_at.is_none());

        // A resize renders again for the new width; 0 columns means unknown.
        driver.obscured();
        driver.resized(60);
        assert_eq!(driver.render_cols, 60);
        assert!(driver.obscured_at.is_none());
        driver.resized(0);
        assert_eq!(driver.render_cols, usize::MAX);

        drop(driver);
        let _ = fs::remove_dir_all(root);
    }
}
