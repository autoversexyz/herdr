//! A pending ACP `session/request_permission`, published by the driver that
//! owns it and answered only by its identity. The DSH driver writes the record
//! and accepts answers; the guarded prompt answer reads the record, checks that
//! the pane shows exactly its render and pastes the identity. Only the
//! launch-record lookup is DSH-specific, so a generic ACP driver can reuse the
//! rest.
use std::collections::VecDeque;
use std::io::Read;
use std::path::{Path, PathBuf};

use serde_json::{json, Value};
use sha2::{Digest, Sha256};

/// Marks a paste as an identity answer; the value is the answer version.
const ANSWER_TAG: &str = "herdr_permission_answer";
/// First element of the digest preimage, versioning its layout.
const DIGEST_DOMAIN: &str = "herdr-acp-permission-v1";
/// The digit a person types for each option kind, as the driver always mapped them.
const KEYED_KINDS: [(&str, &str); 2] = [("1", "allow_once"), ("2", "reject_once")];
/// Separates an option's digit from its name. Herdr's generic numbered-menu
/// reader, in this server and in earlier ones, needs `.`, `)` or `]` right
/// after the digit, so it never reads this render as a menu to answer by digit.
const OPTION_SEPARATOR: &str = " - ";
const MAX_ID: usize = 256;
const MAX_TITLE: usize = 512;
const MAX_KIND: usize = 64;
const MAX_NAME: usize = 64;
const MAX_INPUT: usize = 4096;
const MAX_CONTEXT: usize = 8;
const MAX_LOCATIONS: usize = 8;
const MAX_TOOL_CALLS: usize = 64;
const MAX_ANSWER: usize = 2048;
const MAX_STATE_FILE: u64 = 1024 * 1024;
/// The widest render line, in estimated columns, however wide the pane.
const RENDER_WIDTH: usize = 120;
const RENDER_RULE: usize = 40;
const RENDER_INPUT_LINES: usize = 6;
const RENDER_CONTEXT_LINES: usize = 4;

/// An identity answer parsed from a paste.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub(crate) struct Answer {
    pub(crate) tool_call_id: String,
    pub(crate) digest: String,
    pub(crate) option_id: String,
}

fn bounded(text: &str, limit: usize) -> (String, bool) {
    if text.len() <= limit {
        return (text.to_owned(), false);
    }
    let mut end = limit;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    (text[..end].to_owned(), true)
}

fn single_line(text: &str) -> String {
    text.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

fn multi_line(text: &str) -> String {
    text.chars()
        .filter(|c| !c.is_control() || matches!(c, '\n' | '\t'))
        .collect()
}

fn bounded_id(value: &Value) -> Option<&str> {
    value
        .as_str()
        .filter(|id| !id.is_empty() && id.len() <= MAX_ID)
}

/// A JSON-RPC request id small enough to publish: a bounded string or a number.
fn bounded_request_id(value: &Value) -> Option<&Value> {
    match value {
        Value::String(_) => bounded_id(value).map(|_| value),
        Value::Number(number) => (number.to_string().len() <= MAX_ID).then_some(value),
        _ => None,
    }
}

/// The command a tool input carries: a string as written, an argv array as
/// compact JSON so that word boundaries stay visible.
fn command_text(raw: &Value) -> Option<String> {
    let command = raw.get("command")?;
    if let Some(text) = command.as_str() {
        return Some(text.to_owned());
    }
    let parts = command.as_array()?;
    parts
        .iter()
        .all(Value::is_string)
        .then(|| command.to_string())
}

/// The tool input as text, plus one `name: compact JSON` line for each other
/// field of an input that carries a command, such as its cwd or a sandbox or
/// escalation request, and whether any such line was cut or left out.
fn describe_input(raw: &Value) -> (String, Vec<Value>, bool) {
    if let Some(text) = raw.as_str() {
        return (text.to_owned(), Vec::new(), false);
    }
    let (Some(command), Some(fields)) = (command_text(raw), raw.as_object()) else {
        return (raw.to_string(), Vec::new(), false);
    };
    let mut context = Vec::new();
    let mut truncated = false;
    for (name, value) in fields.iter().filter(|(name, _)| name.as_str() != "command") {
        if context.len() == MAX_CONTEXT {
            truncated = true;
            break;
        }
        let (line, cut) = bounded(&single_line(&format!("{name}: {value}")), MAX_TITLE);
        truncated |= cut;
        context.push(json!(line));
    }
    (command, context, truncated)
}

fn empty_summary() -> Value {
    json!({"title":null,"kind":null,"input":null,"input_truncated":false,"context":[],
        "context_truncated":false,"locations":[]})
}

/// Merges the person-relevant fields of an ACP `tool_call` or
/// `tool_call_update` into a bounded summary, keeping fields it omits.
fn merge_tool_call(previous: Option<&Value>, update: &Value) -> Value {
    let mut summary = previous.cloned().unwrap_or_else(empty_summary);
    if let Some(title) = update["title"].as_str() {
        summary["title"] = json!(bounded(&single_line(title), MAX_TITLE).0);
    }
    if let Some(kind) = update["kind"].as_str() {
        summary["kind"] = json!(bounded(&single_line(kind), MAX_KIND).0);
    }
    if let Some(raw) = update.get("rawInput").filter(|raw| !raw.is_null()) {
        let (input, context, context_truncated) = describe_input(raw);
        let (input, truncated) = bounded(&multi_line(&input), MAX_INPUT);
        summary["input"] = json!(input);
        summary["input_truncated"] = json!(truncated);
        summary["context"] = Value::Array(context);
        summary["context_truncated"] = json!(context_truncated);
    }
    if let Some(locations) = update["locations"].as_array() {
        let paths: Vec<Value> = locations
            .iter()
            .filter_map(|location| location["path"].as_str())
            .take(MAX_LOCATIONS)
            .map(|path| json!(bounded(&single_line(path), MAX_TITLE).0))
            .collect();
        summary["locations"] = Value::Array(paths);
    }
    summary
}

/// Keeps a bounded summary per tool call id from `tool_call` and
/// `tool_call_update` session updates; the oldest entry is evicted first.
pub(crate) fn remember_tool_call(calls: &mut VecDeque<(String, Value)>, update: &Value) {
    let Some(id) = bounded_id(&update["toolCallId"]) else {
        return;
    };
    let index = calls.iter().position(|(known, _)| known.as_str() == id);
    let previous = index.and_then(|index| calls.remove(index));
    let summary = merge_tool_call(previous.as_ref().map(|(_, summary)| summary), update);
    calls.push_back((id.to_owned(), summary));
    while calls.len() > MAX_TOOL_CALLS {
        calls.pop_front();
    }
}

/// The summary remembered for a tool call id, if any.
pub(crate) fn known_tool_call<'a>(
    calls: &'a VecDeque<(String, Value)>,
    id: &Value,
) -> Option<&'a Value> {
    let id = id.as_str()?;
    calls
        .iter()
        .find(|(known, _)| known.as_str() == id)
        .map(|(_, summary)| summary)
}

fn default_name(kind: &str) -> String {
    let name = if kind == "allow_once" {
        "Allow once"
    } else {
        "Reject"
    };
    name.to_owned()
}

/// The options a person can choose by digit, with DSH's own names. A name is
/// trimmed again after its cut, because the terminal keeps no trailing space.
fn keyed_options(options: &Value) -> Vec<Value> {
    let Some(options) = options.as_array() else {
        return Vec::new();
    };
    KEYED_KINDS
        .iter()
        .filter_map(|&(key, kind)| {
            let option = options.iter().find(|option| option["kind"] == kind)?;
            let option_id = bounded_id(&option["optionId"])?;
            let name = single_line(option["name"].as_str().unwrap_or_default());
            let name = bounded(name.trim(), MAX_NAME).0.trim_end().to_owned();
            let name = if name.is_empty() {
                default_name(kind)
            } else {
                name
            };
            Some(json!({"key":key,"option_id":option_id,"name":name,"kind":kind}))
        })
        .collect()
}

fn option_preimage(o: &Value) -> Value {
    json!([o["key"], o["option_id"], o["kind"], o["name"]])
}

/// SHA-256, as lowercase hex, of the compact JSON array `[DIGEST_DOMAIN,
/// identity, [title, kind, input, context], [[key, option_id, kind, name],
/// ...]]`.
fn permission_digest(identity: Value, summary: &Value, options: &[Value]) -> String {
    let tool: Vec<&Value> = ["title", "kind", "input", "context"]
        .iter()
        .map(|field| &summary[*field])
        .collect();
    let options: Vec<Value> = options.iter().map(option_preimage).collect();
    let preimage = json!([DIGEST_DOMAIN, identity, tool, options]);
    format!("{:x}", Sha256::digest(preimage.to_string().as_bytes()))
}

/// The bounded journal record for one permission request, built when it
/// arrives. `tool_call` is the summary remembered from earlier session
/// updates; fields in the request's own `toolCall` take precedence. `nonce`
/// is unique to this request within the driver, so an answer for one request
/// never matches a later one with the same ids and content.
///
/// The digest's identity is `[session, turn_id, request_id, tool_call_id,
/// nonce]`. Without a bounded request id and tool call id the record has no
/// digest and is never published.
pub(crate) fn pending_record(
    session: &str,
    turn_id: Option<u64>,
    nonce: u64,
    request: &Value,
    tool_call: Option<&Value>,
    received_at: f64,
) -> Value {
    let params = &request["params"];
    let tool_call_id = bounded_id(&params["toolCall"]["toolCallId"]);
    let request_id = bounded_request_id(&request["id"]);
    let summary = merge_tool_call(tool_call, &params["toolCall"]);
    let options = keyed_options(&params["options"]);
    let digest = match (request_id, tool_call_id) {
        (Some(request_id), Some(tool_call_id)) => {
            let identity = json!([session, turn_id, request_id, tool_call_id, nonce]);
            Some(permission_digest(identity, &summary, &options))
        }
        _ => None,
    };
    json!({"request_id":request_id,"tool_call_id":tool_call_id,"title":summary["title"],
        "kind":summary["kind"],"input":summary["input"],
        "input_truncated":summary["input_truncated"],"context":summary["context"],
        "context_truncated":summary["context_truncated"],"locations":summary["locations"],
        "options":options,"received_at":received_at,"turn_id":turn_id,"nonce":nonce,
        "digest":digest})
}

/// Whether a record carries the identity an answer must name; only such a
/// record is published.
pub(crate) fn publishable(record: &Value) -> bool {
    record["digest"].is_string() && record["tool_call_id"].is_string()
}

/// Columns a character may take: one for ASCII and two for anything else,
/// never fewer than the terminal gives it, so a line that fits never wraps.
fn columns(c: char) -> usize {
    if c.is_ascii() {
        1
    } else {
        2
    }
}

fn width_of(text: &str) -> usize {
    text.chars().map(columns).sum()
}

/// `text` without trailing whitespace, which the terminal's text never keeps,
/// cut to `width` columns and then marked with `…`.
fn clip(text: &str, width: usize) -> String {
    let text = text.trim_end();
    if width_of(text) <= width {
        return text.to_owned();
    }
    let mut used = columns('…');
    let mut line = String::new();
    for c in text.chars() {
        used += columns(c);
        if used > width {
            break;
        }
        line.push(c);
    }
    let mut line = line.trim_end().to_owned();
    line.push('…');
    line
}

/// The widest line a render takes in a pane `cols` wide, leaving the last
/// column free so that no line reaches the margin.
pub(crate) fn render_width(cols: usize) -> usize {
    RENDER_WIDTH.min(cols.saturating_sub(1))
}

/// The person-facing render for a pane: a rule, the title, up to six lines of
/// input and four of context, each cut to `width` columns, then one option
/// per line as `1 - Allow once`, never cut.
pub(crate) fn render_lines(record: &Value, width: usize) -> Vec<String> {
    let mut heading = String::from("Permission requested: ");
    let title = record["title"].as_str().filter(|title| !title.is_empty());
    match (title, record["tool_call_id"].as_str()) {
        (Some(title), _) => heading.push_str(title),
        (None, Some(id)) => heading.push_str(&format!("tool call {id}")),
        (None, None) => heading.push_str("unidentified tool call"),
    }
    if let Some(kind) = record["kind"].as_str() {
        heading.push_str(&format!(" ({kind})"));
    }
    let heading = clip(&single_line(&heading), width);
    let mut lines = vec!["─".repeat(RENDER_RULE.min(width)), heading];
    if let Some(input) = record["input"].as_str() {
        let mut rows = input.lines();
        for row in rows.by_ref().take(RENDER_INPUT_LINES) {
            lines.push(clip(&format!("  | {}", single_line(row)), width));
        }
        if rows.next().is_some() || record["input_truncated"].as_bool() == Some(true) {
            lines.push(String::from("  | …"));
        }
    }
    let context = record["context"].as_array().map_or(&[][..], Vec::as_slice);
    for row in context.iter().take(RENDER_CONTEXT_LINES) {
        let row = single_line(row.as_str().unwrap_or_default());
        lines.push(clip(&format!("  + {row}"), width));
    }
    let more_context = context.len() > RENDER_CONTEXT_LINES;
    if more_context || record["context_truncated"].as_bool() == Some(true) {
        lines.push(String::from("  + …"));
    }
    for option in record["options"].as_array().into_iter().flatten() {
        let key = option["key"].as_str().unwrap_or_default();
        let name = single_line(option["name"].as_str().unwrap_or_default());
        lines.push(format!("{key}{OPTION_SEPARATOR}{}", name.trim_end()));
    }
    lines
}

/// Why a published request can never be answered remotely in a pane of this
/// size, if it cannot: the request must offer both keyed options, belong to
/// the turn in progress, and its whole render must fit the pane.
pub(crate) fn remote_refusal(record: &Value, cols: usize, rows: usize) -> Option<&'static str> {
    let keys: Vec<&str> = record["options"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|option| option["key"].as_str())
        .collect();
    if keys != ["1", "2"] {
        return Some("incomplete_options");
    }
    if record["turn_id"].as_u64().is_none() {
        return Some("outside_turn");
    }
    let width = render_width(cols);
    let lines = render_lines(record, width);
    // Each rule character takes one column, and the rule is never compared.
    let too_wide = lines[1..].iter().any(|line| width_of(line) > width);
    // The rule, every render line and the cursor's row must be on screen.
    if too_wide || lines.len() >= rows {
        return Some("pane_too_small");
    }
    None
}

/// Whether the region after the last horizontal rule shows exactly the
/// render of `record` for a pane `cols` wide, followed only by blank lines.
/// Output printed after the render breaks the match until the driver renders
/// the request again.
pub(crate) fn shows_record(region: &str, record: &Value, cols: usize) -> bool {
    let expected = render_lines(record, render_width(cols));
    let mut shown = region.lines();
    let rendered = expected[1..]
        .iter()
        .all(|line| shown.next() == Some(line.as_str()));
    rendered && shown.all(|line| line.trim().is_empty())
}

/// The preview options, shaped like every other native menu.
pub(crate) fn answer_choices(record: &Value) -> Vec<Value> {
    record["options"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|o| json!({"key":o["key"],"label":o["name"]}))
        .collect()
}

/// The single-line JSON pasted for one option: the request's identity and
/// the option id, never a digit.
pub(crate) fn answer_for_option(record: &Value, index: usize) -> Option<String> {
    let option = record["options"].get(index)?;
    let option_id = option["option_id"].as_str()?;
    let tool_call_id = record["tool_call_id"].as_str()?;
    let digest = record["digest"].as_str()?;
    let mut answer = json!({"tool_call_id":tool_call_id,"digest":digest,"option_id":option_id});
    answer[ANSWER_TAG] = json!(1);
    Some(answer.to_string())
}

/// `None` for ordinary text. Any paste that names the answer tag is an answer
/// attempt, so a malformed one is refused rather than typed into the prompt.
pub(crate) fn parse_answer(text: &str) -> Option<Result<Answer, &'static str>> {
    if !text.contains(ANSWER_TAG) {
        return None;
    }
    if text.len() > MAX_ANSWER {
        return Some(Err("malformed_answer"));
    }
    let Ok(value) = serde_json::from_str::<Value>(text.trim()) else {
        return Some(Err("malformed_answer"));
    };
    let Some(version) = value.get(ANSWER_TAG) else {
        return Some(Err("malformed_answer"));
    };
    if version.as_u64() != Some(1) {
        return Some(Err("unsupported_answer"));
    }
    let field = |name: &str| bounded_id(&value[name]).map(str::to_owned);
    match (field("tool_call_id"), field("digest"), field("option_id")) {
        (Some(tool_call_id), Some(digest), Some(option_id)) => Some(Ok(Answer {
            tool_call_id,
            digest,
            option_id,
        })),
        _ => Some(Err("malformed_answer")),
    }
}

/// Accepts an answer only for the exact front request of the turn in progress
/// and returns the option id to send; otherwise the reason it was refused.
pub(crate) fn check_answer<'a>(
    front: Option<&'a Value>,
    turn: Option<u64>,
    answer: &Answer,
) -> Result<&'a str, &'static str> {
    let Some(turn) = turn else {
        return Err("no_active_turn");
    };
    let Some(record) = front else {
        return Err("no_pending_permission");
    };
    if !publishable(record) {
        return Err("unpublished_permission");
    }
    if record["turn_id"].as_u64() != Some(turn) {
        return Err("turn_mismatch");
    }
    if record["tool_call_id"].as_str() != Some(answer.tool_call_id.as_str()) {
        return Err("tool_call_mismatch");
    }
    if record["digest"].as_str() != Some(answer.digest.as_str()) {
        return Err("digest_mismatch");
    }
    find_option(record, &answer.option_id).ok_or("option_mismatch")
}

fn find_option<'a>(record: &'a Value, option_id: &str) -> Option<&'a str> {
    record["options"]
        .as_array()?
        .iter()
        .filter_map(|option| option["option_id"].as_str())
        .find(|known| *known == option_id)
}

/// The launch record a DSH driver writes for its native session.
pub(crate) fn dsh_launch_record(session: &str) -> PathBuf {
    crate::config::state_dir().join("dsh").join(format!(
        "{:x}.launch.json",
        Sha256::digest(session.as_bytes())
    ))
}

fn read_state_json(path: &Path) -> Option<Value> {
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .ok()?
        .take(MAX_STATE_FILE + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    if bytes.len() as u64 > MAX_STATE_FILE {
        return None;
    }
    serde_json::from_slice(&bytes).ok()
}

/// The front request a blocked DSH driver published for `session`. The launch
/// record names the journal, and both must belong to that session.
pub(crate) fn load_dsh_pending(session: &str) -> Result<Value, &'static str> {
    load_pending(&dsh_launch_record(session), session)
}

fn load_pending(launch: &Path, session: &str) -> Result<Value, &'static str> {
    let launch = read_state_json(launch).ok_or("launch_record_unavailable")?;
    if launch["session_id"].as_str() != Some(session) {
        return Err("launch_record_mismatch");
    }
    let journal = launch["journal"]
        .as_str()
        .map(Path::new)
        .filter(|path| path.is_absolute())
        .ok_or("journal_unavailable")?;
    let snapshot = read_state_json(journal).ok_or("journal_unavailable")?;
    if snapshot["native_id"].as_str() != Some(session) {
        return Err("journal_mismatch");
    }
    if snapshot["lifecycle"] != "blocked" {
        return Err("journal_not_blocked");
    }
    // Drivers from earlier builds never publish their requests.
    let Some(count) = snapshot.get("pending_permission_count") else {
        return Err("driver_unsupported");
    };
    if count.as_u64().unwrap_or_default() == 0 {
        return Err("no_pending_permission");
    }
    let pending = &snapshot["pending_permission"];
    if !publishable(pending) {
        return Err("unpublished_permission");
    }
    Ok(pending.clone())
}

/// Whether a refusal from `load_dsh_pending` lasts as long as the request is
/// pending, rather than until the driver, journal or pane catches up.
pub(crate) fn lasting_refusal(reason: &str) -> bool {
    matches!(reason, "driver_unsupported" | "unpublished_permission")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(id: Value, raw_input: Value) -> Value {
        let options = json!([{"optionId":"allow","name":"Allow once","kind":"allow_once"},
            {"optionId":"deny","name":"Reject","kind":"reject_once"}]);
        let tool_call = json!({"toolCallId":"call_1","title":"Run","kind":"execute",
            "rawInput":raw_input});
        json!({"jsonrpc":"2.0","id":id,"method":"session/request_permission",
            "params":{"sessionId":"fixture","toolCall":tool_call,"options":options}})
    }

    fn record_with(nonce: u64, id: Value, raw_input: Value) -> Value {
        let frame = request(id, raw_input);
        pending_record("fixture", Some(7), nonce, &frame, None, 1.0)
    }

    fn record(raw_input: Value) -> Value {
        record_with(1, json!(9), raw_input)
    }

    #[test]
    fn argv_stays_unambiguous_and_context_is_kept_beside_the_command() {
        let spaced = record(json!({"command":["rm","a b"]}));
        let split = record(json!({"command":["rm","a","b"]}));
        assert_eq!(spaced["input"], r#"["rm","a b"]"#);
        assert_eq!(split["input"], r#"["rm","a","b"]"#);
        assert_ne!(spaced["digest"], split["digest"]);

        let raw = json!({"command":"git commit -m fix","cwd":"/repo",
            "sandbox_permissions":"require_escalated"});
        let escalated = record(raw);
        assert_eq!(escalated["input"], "git commit -m fix");
        let context = escalated["context"].as_array().unwrap();
        let cwd = json!("cwd: \"/repo\"");
        let escalation = json!("sandbox_permissions: \"require_escalated\"");
        assert!(context.contains(&cwd));
        assert!(context.contains(&escalation));
        assert_eq!(escalated["context_truncated"], false);
        let plain = record(json!({"command":"git commit -m fix"}));
        assert_ne!(plain["digest"], escalated["digest"]);

        // Without a command the whole input is shown as JSON, with no context.
        let edit = record(json!({"path":"/repo/a","content":"x"}));
        assert_eq!(edit["input"], r#"{"content":"x","path":"/repo/a"}"#);
        assert_eq!(edit["context"], json!([]));

        let mut wide = serde_json::Map::new();
        wide.insert("command".into(), json!("ls"));
        for index in 0..12 {
            let value = json!("v".repeat(600));
            wide.insert(format!("field_{index:02}"), value);
        }
        let wide = record(Value::Object(wide));
        assert_eq!(wide["context"].as_array().map(Vec::len), Some(MAX_CONTEXT));
        assert!(wide["context"][0].as_str().unwrap().len() <= MAX_TITLE);
        assert_eq!(wide["context_truncated"], true);
    }

    #[test]
    fn the_nonce_and_a_bounded_request_id_bind_the_digest() {
        let first = record_with(1, json!(9), json!("ls"));
        let again = record_with(2, json!(9), json!("ls"));
        assert_eq!(first["nonce"], 1);
        assert!(publishable(&first));
        assert_ne!(first["digest"], again["digest"]);

        let oversized = record_with(3, json!("r".repeat(MAX_ID + 1)), json!("ls"));
        assert!(oversized["request_id"].is_null());
        assert!(oversized["digest"].is_null());
        assert!(!publishable(&oversized));
        let longest = record_with(4, json!("r".repeat(MAX_ID)), json!("ls"));
        assert!(publishable(&longest));
        assert_eq!(longest["request_id"].as_str().map(str::len), Some(MAX_ID));
    }

    #[test]
    fn a_name_cut_at_a_space_keeps_no_trailing_space() {
        let name = format!("{} tail", "a".repeat(MAX_NAME - 1));
        let options = json!([{"optionId":"allow","name":name,"kind":"allow_once"}]);
        let keyed = keyed_options(&options);
        assert_eq!(keyed[0]["name"], "a".repeat(MAX_NAME - 1));
    }

    #[test]
    fn render_lines_fit_the_pane_and_keep_no_trailing_space() {
        let command = format!("git commit -m \"fix\"   \t\n{}", "x".repeat(300));
        let permission = record(json!({"command":command,"cwd":"/repo"}));
        let lines = render_lines(&permission, render_width(60));
        assert_eq!(lines[0], "─".repeat(40));
        assert_eq!(lines[1], "Permission requested: Run (execute)");
        assert_eq!(lines[2], "  | git commit -m \"fix\"");
        assert_eq!(width_of(&lines[3]), 59);
        assert!(lines[3].ends_with('…'));
        assert_eq!(lines[4], "  + cwd: \"/repo\"");
        assert_eq!(lines[5..], ["1 - Allow once", "2 - Reject"]);
        assert!(lines[1..].iter().all(|line| width_of(line) <= 59));
        assert!(lines.iter().all(|line| line.trim_end() == line));

        let narrow = render_lines(&permission, render_width(12));
        assert_eq!(narrow[1], "Permissio…");
        assert_eq!(render_width(usize::MAX), RENDER_WIDTH);
    }

    #[test]
    fn only_a_two_option_request_of_the_turn_in_a_pane_that_fits_is_answerable() {
        let permission = record(json!("ls"));
        assert_eq!(remote_refusal(&permission, 100, 24), None);
        let mut reject_only = permission.clone();
        reject_only["options"] = json!([permission["options"][1]]);
        let refusal = remote_refusal(&reject_only, 100, 24);
        assert_eq!(refusal, Some("incomplete_options"));
        let mut idle = permission.clone();
        idle["turn_id"] = Value::Null;
        assert_eq!(remote_refusal(&idle, 100, 24), Some("outside_turn"));
        let mut long_name = permission.clone();
        long_name["options"][0]["name"] = json!("n".repeat(MAX_NAME));
        assert_eq!(remote_refusal(&long_name, 100, 24), None);
        assert_eq!(remote_refusal(&long_name, 60, 24), Some("pane_too_small"));
        let fit = |rows| remote_refusal(&permission, 100, rows);
        let rows = render_lines(&permission, render_width(100)).len();
        assert_eq!(fit(rows), Some("pane_too_small"));
        assert_eq!(fit(rows + 1), None);
    }

    #[test]
    fn the_screen_must_show_exactly_the_render_with_nothing_after_it() {
        let permission = record(json!("git commit -m fix"));
        let render = render_lines(&permission, render_width(80)).join("\n");
        let (_, region) = render.split_once('\n').unwrap();
        assert!(shows_record(&format!("{region}\n\n"), &permission, 80));
        let after = format!("{region}\n[tool] Permission requested: ls\n");
        assert!(!shows_record(&after, &permission, 80));
        let missing = region.replace("\n2 - Reject", "");
        assert!(!shows_record(&missing, &permission, 80));

        // A line cut for one width does not match the render for another.
        let mut long = permission.clone();
        long["input"] = json!("y".repeat(150));
        let render = render_lines(&long, render_width(200)).join("\n");
        let (_, region) = render.split_once('\n').unwrap();
        assert!(shows_record(region, &long, 200));
        assert!(!shows_record(region, &long, 80));
    }

    #[test]
    fn any_paste_naming_the_tag_is_an_answer_attempt() {
        assert!(parse_answer("1").is_none());
        assert!(parse_answer(r#"{"tool_call_id":"call_1"}"#).is_none());
        let pad = "p".repeat(MAX_ANSWER);
        let oversized = format!(r#"{{"herdr_permission_answer":1,"pad":"{pad}"}}"#);
        for text in [
            "please explain herdr_permission_answer",
            r#"{"herdr_permission_answer":1"#,
            r#"{"nested":{"herdr_permission_answer":1}}"#,
            r#""herdr_permission_answer""#,
            oversized.as_str(),
        ] {
            assert_eq!(parse_answer(text), Some(Err("malformed_answer")));
        }
        let version = parse_answer(r#"{"herdr_permission_answer":2}"#);
        assert_eq!(version, Some(Err("unsupported_answer")));
    }

    #[test]
    fn answers_name_the_front_request_of_the_turn_in_progress() {
        let permission = record(json!("ls"));
        let text = answer_for_option(&permission, 0).unwrap();
        let answer = parse_answer(&text).unwrap().unwrap();
        let front = Some(&permission);
        assert_eq!(check_answer(front, Some(7), &answer), Ok("allow"));
        let later = check_answer(front, Some(8), &answer);
        assert_eq!(later, Err("turn_mismatch"));
        let idle = check_answer(front, None, &answer);
        assert_eq!(idle, Err("no_active_turn"));
        let mut unpublished = permission.clone();
        unpublished["digest"] = Value::Null;
        let refused = check_answer(Some(&unpublished), Some(7), &answer);
        assert_eq!(refused, Err("unpublished_permission"));
    }

    fn scratch(name: &str) -> PathBuf {
        let name = format!("herdr-acp-{name}-{}", std::process::id());
        let root = std::env::temp_dir().join(name);
        std::fs::create_dir_all(&root).unwrap();
        root
    }

    fn write_json(path: &Path, value: &Value) {
        std::fs::write(path, value.to_string()).unwrap();
    }

    #[test]
    fn load_pending_refuses_every_unbound_or_unpublished_journal() {
        let root = scratch("load");
        let launch = root.join("launch.json");
        let journal = root.join("journal.json");
        let load = || load_pending(&launch, "fixture");
        let pending = record(json!("ls"));
        let blocked = json!({"native_id":"fixture","lifecycle":"blocked",
            "pending_permission":pending,"pending_permission_count":1});

        assert_eq!(load(), Err("launch_record_unavailable"));
        let other = json!({"session_id":"other","journal":journal});
        write_json(&launch, &other);
        assert_eq!(load(), Err("launch_record_mismatch"));
        let relative = json!({"session_id":"fixture","journal":"journal.json"});
        write_json(&launch, &relative);
        assert_eq!(load(), Err("journal_unavailable"));
        let bound = json!({"session_id":"fixture","journal":journal});
        write_json(&launch, &bound);
        assert_eq!(load(), Err("journal_unavailable"));
        let oversized = vec![b' '; MAX_STATE_FILE as usize + 1];
        std::fs::write(&journal, oversized).unwrap();
        assert_eq!(load(), Err("journal_unavailable"));

        let mut snapshot = blocked.clone();
        snapshot["native_id"] = json!("other");
        write_json(&journal, &snapshot);
        assert_eq!(load(), Err("journal_mismatch"));
        let mut snapshot = blocked.clone();
        snapshot["lifecycle"] = json!("working");
        write_json(&journal, &snapshot);
        assert_eq!(load(), Err("journal_not_blocked"));
        // A driver from an earlier build writes no count at all.
        let earlier = json!({"native_id":"fixture","lifecycle":"blocked"});
        write_json(&journal, &earlier);
        assert_eq!(load(), Err("driver_unsupported"));
        let mut snapshot = blocked.clone();
        snapshot["pending_permission"] = Value::Null;
        snapshot["pending_permission_count"] = json!(0);
        write_json(&journal, &snapshot);
        assert_eq!(load(), Err("no_pending_permission"));
        snapshot["pending_permission_count"] = json!(1);
        write_json(&journal, &snapshot);
        assert_eq!(load(), Err("unpublished_permission"));

        write_json(&journal, &blocked);
        assert_eq!(load(), Ok(pending));
        assert!(lasting_refusal("driver_unsupported"));
        assert!(lasting_refusal("unpublished_permission"));
        assert!(!lasting_refusal("journal_not_blocked"));
        let _ = std::fs::remove_dir_all(root);
    }
}
