//! A pending ACP `session/request_permission`, published by the driver that
//! owns it and answered only by its identity. The DSH driver writes the record
//! and accepts answers; the guarded prompt answer reads the record and pastes
//! the identity. Only the launch-record lookup is DSH-specific, so a generic
//! ACP driver can reuse the rest.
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
const MAX_ID: usize = 256;
const MAX_TITLE: usize = 512;
const MAX_KIND: usize = 64;
const MAX_NAME: usize = 64;
const MAX_INPUT: usize = 4096;
const MAX_LOCATIONS: usize = 8;
const MAX_TOOL_CALLS: usize = 64;
const MAX_ANSWER: usize = 2048;
const MAX_STATE_FILE: u64 = 1024 * 1024;
const RENDER_LINE: usize = 120;
const RENDER_INPUT_LINES: usize = 6;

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

/// The command when the tool input carries one, otherwise its compact JSON.
fn input_text(raw: &Value) -> String {
    let command = &raw["command"];
    if let Some(text) = raw.as_str().or_else(|| command.as_str()) {
        return text.to_owned();
    }
    if let Some(parts) = command.as_array() {
        let words: Vec<&str> = parts.iter().filter_map(Value::as_str).collect();
        if !words.is_empty() && words.len() == parts.len() {
            return words.join(" ");
        }
    }
    raw.to_string()
}

fn empty_summary() -> Value {
    json!({"title":null,"kind":null,"input":null,"input_truncated":false,"locations":[]})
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
        let (input, truncated) = bounded(&multi_line(&input_text(raw)), MAX_INPUT);
        summary["input"] = json!(input);
        summary["input_truncated"] = json!(truncated);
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

/// The options a person can choose by digit, with DSH's own names.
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
            let name = bounded(name.trim(), MAX_NAME).0;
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

/// SHA-256, as lowercase hex, of the compact JSON array
/// `[[DIGEST_DOMAIN, session, turn_id, request_id, tool_call_id],
/// [title, kind, input], [[key, option_id, kind, name], ...]]`.
fn permission_digest(
    session: &str,
    turn_id: Option<u64>,
    request_id: &Value,
    tool_call_id: Option<&str>,
    summary: &Value,
    options: &[Value],
) -> String {
    let identity = json!([DIGEST_DOMAIN, session, turn_id, request_id, tool_call_id]);
    let tool = json!([summary["title"], summary["kind"], summary["input"]]);
    let options: Vec<Value> = options.iter().map(option_preimage).collect();
    let preimage = json!([identity, tool, options]);
    format!("{:x}", Sha256::digest(preimage.to_string().as_bytes()))
}

/// The bounded journal record for one permission request, built when it
/// arrives. `tool_call` is the summary remembered from earlier session
/// updates; fields in the request's own `toolCall` take precedence.
pub(crate) fn pending_record(
    session: &str,
    turn_id: Option<u64>,
    request: &Value,
    tool_call: Option<&Value>,
    received_at: f64,
) -> Value {
    let params = &request["params"];
    let tool_call_id = bounded_id(&params["toolCall"]["toolCallId"]);
    let summary = merge_tool_call(tool_call, &params["toolCall"]);
    let options = keyed_options(&params["options"]);
    let request_id = &request["id"];
    let digest = permission_digest(
        session,
        turn_id,
        request_id,
        tool_call_id,
        &summary,
        &options,
    );
    json!({"request_id":request_id,"tool_call_id":tool_call_id,"title":summary["title"],
        "kind":summary["kind"],"input":summary["input"],
        "input_truncated":summary["input_truncated"],"locations":summary["locations"],
        "options":options,"received_at":received_at,"turn_id":turn_id,"digest":digest})
}

fn clip(text: &str) -> String {
    let (mut line, truncated) = bounded(text, RENDER_LINE);
    if truncated {
        line.push('…');
    }
    line
}

/// The person-facing render: a rule, the title or command, then one option
/// per line, so Herdr's numbered-menu reader finds exactly the keyed options.
pub(crate) fn render_lines(record: &Value) -> Vec<String> {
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
    let mut lines = vec!["─".repeat(40), clip(&heading)];
    if let Some(input) = record["input"].as_str() {
        let mut rows = input.lines();
        for row in rows.by_ref().take(RENDER_INPUT_LINES) {
            lines.push(clip(&format!("  | {row}")));
        }
        if rows.next().is_some() || record["input_truncated"].as_bool() == Some(true) {
            lines.push(String::from("  | …"));
        }
    }
    for option in record["options"].as_array().into_iter().flatten() {
        let key = option["key"].as_str().unwrap_or_default();
        let name = option["name"].as_str().unwrap_or_default();
        lines.push(format!("{key}. {name}"));
    }
    lines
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

/// `None` for ordinary text. A tagged paste is always an answer attempt, so a
/// malformed one is refused rather than typed into the prompt.
pub(crate) fn parse_answer(text: &str) -> Option<Result<Answer, &'static str>> {
    let value: Value = serde_json::from_str(text.trim()).ok()?;
    value.get(ANSWER_TAG)?;
    if text.len() > MAX_ANSWER || value[ANSWER_TAG].as_u64() != Some(1) {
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

/// Accepts an answer only for the exact front request and returns the option
/// id to send; otherwise the reason it was refused.
pub(crate) fn check_answer<'a>(
    front: Option<&'a Value>,
    answer: &Answer,
) -> Result<&'a str, &'static str> {
    let Some(record) = front else {
        return Err("no_pending_permission");
    };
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
    let launch = read_state_json(&dsh_launch_record(session));
    let launch = launch.ok_or("launch_record_unavailable")?;
    if launch["session_id"].as_str() != Some(session) {
        return Err("launch_record_mismatch");
    }
    let journal = launch["journal"]
        .as_str()
        .map(Path::new)
        .filter(|path| path.is_absolute())
        .ok_or("journal_unavailable")?;
    let snapshot = read_state_json(journal).ok_or("journal_unavailable")?;
    if snapshot["native_id"].as_str() != Some(session) || snapshot["lifecycle"] != "blocked" {
        return Err("journal_not_blocked");
    }
    let pending = &snapshot["pending_permission"];
    if pending["tool_call_id"].as_str().is_none() || pending["digest"].as_str().is_none() {
        return Err("no_pending_permission");
    }
    Ok(pending.clone())
}
