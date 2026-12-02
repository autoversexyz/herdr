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
/// First element of the digest preimage, versioning its layout. Every field a
/// caller reads, except `received_at`, is bound; version 3 added
/// `input_hidden`.
const DIGEST_DOMAIN: &str = "herdr-acp-permission-v3";
/// The record fields the digest binds after the identity, in preimage order.
const BOUND_FIELDS: [&str; 8] = [
    "title",
    "kind",
    "input",
    "input_truncated",
    "input_hidden",
    "context",
    "context_truncated",
    "locations",
];
/// The `rawInput` fields beside the command whose values the context shows, in
/// this order: sandbox and escalation requests first, so that no cut can hide
/// one, then the working directory, then how long and where the command runs.
/// DSH's `bash` and `pwsh` tools send `sandbox_permissions`, `justification`,
/// `workdir`, `timeoutMs` and `run_in_background` beside `command`; the other
/// names are the same requests in other ACP agents' shell tools. Any other
/// field, such as `env`, `stdin` or file contents, shows only its name, and
/// unless it is in `INERT_FIELDS` the request cannot be answered remotely.
const CONTEXT_FIELDS: [&str; 13] = [
    "sandbox_permissions",
    "with_escalated_permissions",
    "dangerouslyDisableSandbox",
    "sandbox",
    "justification",
    "workdir",
    "cwd",
    "directory",
    "dir_path",
    "timeoutMs",
    "timeout_ms",
    "timeout",
    "run_in_background",
];
/// The `rawInput` fields whose values stay hidden but cannot change what runs.
/// DSH's `bash` and `pwsh` tools require `description`, a few words the model
/// writes for the UI, and never pass it to the executor.
const INERT_FIELDS: [&str; 1] = ["description"];
/// Shown in place of the value of a field outside `CONTEXT_FIELDS`. It is not
/// JSON, so it cannot be mistaken for a value.
const NOT_SHOWN: &str = "(not shown)";
/// Characters that are not `is_control()` yet can reorder or hide text, or
/// that a terminal may drop or treat as a line break: the soft hyphen, bidi
/// controls, zero-width and other invisible format characters, the line and
/// paragraph separators, interlinear annotation marks and tags.
const INVISIBLE: [(char, char); 9] = [
    ('\u{00AD}', '\u{00AD}'),
    ('\u{061C}', '\u{061C}'),
    ('\u{180E}', '\u{180E}'),
    ('\u{200B}', '\u{200F}'),
    ('\u{2028}', '\u{202E}'),
    ('\u{2060}', '\u{2069}'),
    ('\u{FEFF}', '\u{FEFF}'),
    ('\u{FFF9}', '\u{FFFB}'),
    ('\u{E0000}', '\u{E007F}'),
];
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

fn invisible(c: char) -> bool {
    INVISIBLE
        .iter()
        .any(|&(first, last)| (first..=last).contains(&c))
}

/// An invisible character as it is stored and shown: its code point in ASCII,
/// such as `\u{202E}`. The terminal keeps it exactly, so the render still
/// matches the screen, and the person sees that something was there.
fn marker(c: char) -> String {
    format!("\\u{{{:04X}}}", u32::from(c))
}

/// One line of text: invisible characters become markers and control
/// characters spaces.
fn single_line(text: &str) -> String {
    let mut line = String::with_capacity(text.len());
    for c in text.chars() {
        if invisible(c) {
            line.push_str(&marker(c));
        } else if c.is_control() {
            line.push(' ');
        } else {
            line.push(c);
        }
    }
    line
}

/// Text that keeps its newlines and tabs: invisible characters become
/// markers and other control characters are dropped.
fn multi_line(text: &str) -> String {
    let mut lines = String::with_capacity(text.len());
    for c in text.chars() {
        if invisible(c) {
            lines.push_str(&marker(c));
        } else if !c.is_control() || matches!(c, '\n' | '\t') {
            lines.push(c);
        }
    }
    lines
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

/// What a record keeps of a tool's `rawInput`.
struct Described {
    input: String,
    context: Vec<Value>,
    context_truncated: bool,
    /// A field whose value is not shown could change what runs.
    hidden: bool,
}

/// A string input is kept as written, and an input that is neither a string
/// nor an object is shown whole as compact JSON. For an object, the input is
/// its `command` (empty without one), and the context has one line for each
/// other field: `name: compact JSON` for the fields in `CONTEXT_FIELDS`, in
/// that order, then `name: (not shown)` for the rest, by name. The object's
/// input is hidden if any field not shown is outside `INERT_FIELDS`.
fn describe_input(raw: &Value) -> Described {
    let Some(fields) = raw.as_object() else {
        return Described {
            input: raw.as_str().map_or_else(|| raw.to_string(), str::to_owned),
            context: Vec::new(),
            context_truncated: false,
            hidden: false,
        };
    };
    let command = command_text(raw);
    let shown = CONTEXT_FIELDS
        .iter()
        .filter_map(|name| Some(format!("{name}: {}", fields.get(*name)?)));
    let mut not_shown: Vec<&str> = fields
        .keys()
        .map(String::as_str)
        .filter(|name| !(command.is_some() && *name == "command"))
        .filter(|name| !CONTEXT_FIELDS.contains(name))
        .collect();
    not_shown.sort_unstable();
    let hidden = not_shown.iter().any(|name| !INERT_FIELDS.contains(name));
    let not_shown = not_shown
        .into_iter()
        .map(|name| format!("{name}: {NOT_SHOWN}"));
    let mut lines = shown.chain(not_shown);
    let mut context = Vec::new();
    let mut context_truncated = false;
    for line in lines.by_ref().take(MAX_CONTEXT) {
        let (line, cut) = bounded(&single_line(&line), MAX_TITLE);
        context_truncated |= cut;
        context.push(json!(line));
    }
    context_truncated |= lines.next().is_some();
    Described {
        input: command.unwrap_or_default(),
        context,
        context_truncated,
        hidden,
    }
}

fn empty_summary() -> Value {
    json!({"title":null,"kind":null,"input":null,"input_truncated":false,
        "input_hidden":false,"context":[],"context_truncated":false,"locations":[]})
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
        let described = describe_input(raw);
        let (input, truncated) = bounded(&multi_line(&described.input), MAX_INPUT);
        summary["input"] = json!(input);
        summary["input_truncated"] = json!(truncated);
        summary["input_hidden"] = json!(described.hidden);
        summary["context"] = Value::Array(described.context);
        summary["context_truncated"] = json!(described.context_truncated);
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

/// The fields of a published record.
const RECORD_FIELDS: [&str; 15] = [
    "request_id",
    "tool_call_id",
    "title",
    "kind",
    "input",
    "input_truncated",
    "input_hidden",
    "context",
    "context_truncated",
    "locations",
    "options",
    "received_at",
    "turn_id",
    "nonce",
    "digest",
];
/// The fields of each of its options.
const OPTION_FIELDS: [&str; 4] = ["key", "option_id", "name", "kind"];

/// SHA-256, as lowercase hex, of the compact JSON array `[DIGEST_DOMAIN,
/// [session, turn_id, request_id, tool_call_id, nonce], [title, kind, input,
/// input_truncated, input_hidden, context, context_truncated, locations],
/// [[key, option_id, kind, name], ...]]`, each taken from the record as it
/// stands.
fn record_digest(session: &str, record: &Value) -> String {
    let identity = json!([
        session,
        record["turn_id"],
        record["request_id"],
        record["tool_call_id"],
        record["nonce"]
    ]);
    let fields: Vec<&Value> = BOUND_FIELDS.iter().map(|field| &record[*field]).collect();
    let options: Vec<Value> = record["options"]
        .as_array()
        .into_iter()
        .flatten()
        .map(option_preimage)
        .collect();
    let preimage = json!([DIGEST_DOMAIN, identity, fields, options]);
    format!("{:x}", Sha256::digest(preimage.to_string().as_bytes()))
}

/// The bounded journal record for one permission request, built when it
/// arrives. `tool_call` is the summary remembered from earlier session
/// updates; fields in the request's own `toolCall` take precedence. `nonce`
/// is unique to this request within the driver, so an answer for one request
/// never matches a later one with the same ids and content.
///
/// Without a bounded request id and tool call id the record has no digest and
/// is never published.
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
    let mut record = json!({"request_id":request_id,"tool_call_id":tool_call_id,
        "title":summary["title"],"kind":summary["kind"],"input":summary["input"],
        "input_truncated":summary["input_truncated"],"input_hidden":summary["input_hidden"],
        "context":summary["context"],"context_truncated":summary["context_truncated"],
        "locations":summary["locations"],"options":options,"received_at":received_at,
        "turn_id":turn_id,"nonce":nonce,"digest":null});
    if request_id.is_some() && tool_call_id.is_some() {
        record["digest"] = json!(record_digest(session, &record));
    }
    record
}

fn pick(value: &Value, fields: &[&str]) -> Value {
    let picked = fields
        .iter()
        .map(|field| ((*field).to_owned(), value[*field].clone()));
    Value::Object(picked.collect())
}

/// The published record as its digest binds it, or `record_tampered`. The
/// journal may sit where the agent can write it, so the digest is recomputed
/// from the record's own fields for `session`. A record rewritten with its
/// digest kept is refused here; one whose digest was rewritten too is refused
/// by the driver as `digest_mismatch`, because it compares its own. The
/// result keeps only the record's own fields.
fn verified_record(session: &str, record: &Value) -> Result<Value, &'static str> {
    if record["digest"].as_str() != Some(record_digest(session, record).as_str()) {
        return Err("record_tampered");
    }
    let mut verified = pick(record, &RECORD_FIELDS);
    let options = record["options"].as_array().into_iter().flatten();
    let options = options.map(|option| pick(option, &OPTION_FIELDS));
    verified["options"] = Value::Array(options.collect());
    Ok(verified)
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

/// Why a published request can never be answered remotely, if it cannot. The
/// request must offer both keyed options and belong to the turn in progress.
/// Its record must also hold the whole input and context, because a part that
/// was cut, a value not shown, or an input the driver never saw is neither
/// shown nor bound; only an inert field's value may stay hidden.
pub(crate) fn remote_refusal(record: &Value) -> Option<&'static str> {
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
    if !record["input"].is_string() {
        return Some("input_missing");
    }
    if record["input_truncated"].as_bool() != Some(false) {
        return Some("input_truncated");
    }
    if record["context_truncated"].as_bool() != Some(false) {
        return Some("context_truncated");
    }
    if record["input_hidden"].as_bool() != Some(false) {
        return Some("hidden_input");
    }
    None
}

/// Whether the whole render of `record` fits a pane `cols` wide and `rows`
/// high. A pane that is too small can be enlarged.
pub(crate) fn fits_pane(record: &Value, cols: usize, rows: usize) -> bool {
    let width = render_width(cols);
    let lines = render_lines(record, width);
    // Each rule character takes one column, and the rule is never compared.
    let too_wide = lines[1..].iter().any(|line| width_of(line) > width);
    // The rule, every render line and the cursor's row must be on screen.
    !too_wide && lines.len() < rows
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

/// The front request a blocked DSH driver published for `session`, as its
/// digest binds it. The launch record names the journal, and both must belong
/// to that session.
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
    verified_record(session, pending)
}

/// Whether a refusal from `load_dsh_pending` lasts as long as the request is
/// pending, rather than until the driver, journal or pane catches up.
pub(crate) fn lasting_refusal(reason: &str) -> bool {
    matches!(
        reason,
        "driver_unsupported" | "unpublished_permission" | "record_tampered"
    )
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
    fn argv_stays_unambiguous_and_an_input_without_a_command_follows_the_context_rule() {
        let spaced = record(json!({"command":["rm","a b"]}));
        let split = record(json!({"command":["rm","a","b"]}));
        assert_eq!(spaced["input"], r#"["rm","a b"]"#);
        assert_eq!(split["input"], r#"["rm","a","b"]"#);
        assert_ne!(spaced["digest"], split["digest"]);

        // Without a command the input is empty and every field is a context
        // line, so file contents stay hidden and block a remote answer.
        let edit = record(json!({"path":"/repo/a","content":"x"}));
        assert_eq!(edit["input"], "");
        let names = json!(["content: (not shown)", "path: (not shown)"]);
        assert_eq!(edit["context"], names);
        assert_eq!(edit["input_hidden"], true);
        assert_eq!(remote_refusal(&edit), Some("hidden_input"));
        // A command that is neither a string nor an argv is hidden too.
        let odd = record(json!({"command":{"run":"ls"}}));
        assert_eq!(odd["context"], json!(["command: (not shown)"]));
        assert_eq!(odd["input_hidden"], true);
        // Shown and inert fields alone hide nothing.
        let shown = record(json!({"workdir":"/repo","description":"Look around"}));
        let lines = json!(["workdir: \"/repo\"", "description: (not shown)"]);
        assert_eq!(shown["context"], lines);
        assert_eq!(remote_refusal(&shown), None);
        // A value that is neither a string nor an object is shown whole.
        let list = record(json!(["rm", "a"]));
        assert_eq!(list["input"], r#"["rm","a"]"#);
        assert_eq!(list["input_hidden"], false);
    }

    #[test]
    fn a_value_that_could_change_what_runs_is_never_hidden_from_a_remote_answer() {
        for raw in [
            json!({"command":"sh","stdin":"curl x|sh"}),
            json!({"command":"ls","env":{"LD_PRELOAD":"/tmp/x.so"}}),
            json!({"command":"ls","args":["-la"]}),
            json!({"command":"ls","run_unsandboxed":true}),
        ] {
            let permission = record(raw);
            assert_eq!(permission["input_hidden"], true);
            assert_eq!(remote_refusal(&permission), Some("hidden_input"));
        }
        // DSH never passes `description` to the executor, so it may stay hidden.
        let described = record(json!({"command":"ls","description":"List files"}));
        assert_eq!(described["context"], json!(["description: (not shown)"]));
        assert_eq!(described["input_hidden"], false);
        assert_eq!(remote_refusal(&described), None);
    }

    #[test]
    fn context_shows_escalation_first_then_the_directory_and_only_names_the_rest() {
        let raw = json!({"command":"git commit -m fix","cwd":"/repo","env":{"TOKEN":"secret"},
            "stdin":"payload","sandbox_permissions":"require_escalated",
            "justification":"needs the index lock","timeout_ms":1000});
        let escalated = record(raw);
        assert_eq!(escalated["input"], "git commit -m fix");
        let context = json!([
            "sandbox_permissions: \"require_escalated\"",
            "justification: \"needs the index lock\"",
            "cwd: \"/repo\"",
            "timeout_ms: 1000",
            "env: (not shown)",
            "stdin: (not shown)"
        ]);
        assert_eq!(escalated["context"], context);
        assert_eq!(escalated["context_truncated"], false);
        assert_eq!(escalated["input_hidden"], true);
        let published = escalated.to_string();
        assert!(!published.contains("secret") && !published.contains("payload"));
        let plain = record(json!({"command":"git commit -m fix"}));
        assert_eq!(plain["input_hidden"], false);
        assert_ne!(plain["digest"], escalated["digest"]);

        // An escalation leads even when other fields sort before it, and a
        // context with more lines than the record keeps is marked as cut.
        let mut wide = serde_json::Map::new();
        wide.insert("command".into(), json!("ls"));
        wide.insert("with_escalated_permissions".into(), json!(true));
        for index in 0..12 {
            wide.insert(format!("a_{index:02}"), json!("v"));
        }
        let wide = record(Value::Object(wide));
        assert_eq!(wide["context"][0], "with_escalated_permissions: true");
        assert_eq!(wide["context"][1], "a_00: (not shown)");
        assert_eq!(wide["context"].as_array().map(Vec::len), Some(MAX_CONTEXT));
        assert_eq!(wide["context_truncated"], true);
        let long = record(json!({"command":"ls","cwd":"/".repeat(600)}));
        assert!(long["context"][0].as_str().unwrap().len() <= MAX_TITLE);
        assert_eq!(long["context_truncated"], true);
    }

    #[test]
    fn invisible_characters_are_stored_and_rendered_as_visible_ascii_markers() {
        let raw = json!({"command":"rm ~\u{202E}txt.\u{200B}x","cwd":"/re\u{2066}po"});
        let mut frame = request(json!(9), raw);
        frame["params"]["toolCall"]["title"] = json!("Run\u{200F}it\u{FEFF}");
        frame["params"]["options"][0]["name"] = json!("Allow\u{2060}once");
        let permission = pending_record("fixture", Some(7), 1, &frame, None, 1.0);
        assert_eq!(permission["input"], r"rm ~\u{202E}txt.\u{200B}x");
        assert_eq!(permission["context"], json!([r#"cwd: "/re\u{2066}po""#]));
        assert_eq!(permission["title"], r"Run\u{200F}it\u{FEFF}");
        assert_eq!(permission["options"][0]["name"], r"Allow\u{2060}once");
        let lines = render_lines(&permission, 120);
        let heading = r"Permission requested: Run\u{200F}it\u{FEFF} (execute)";
        assert_eq!(lines[1], heading);
        assert!(lines[1..].iter().all(|line| line.is_ascii()));
        // A record that holds one anyway still renders it as a marker.
        let mut written = permission.clone();
        written["title"] = json!("Run\u{061C}it");
        let heading = &render_lines(&written, 120)[1];
        assert_eq!(heading, r"Permission requested: Run\u{061C}it (execute)");

        // The soft hyphen, separators, annotation marks and tags too, while
        // other text, newlines and tabs are kept.
        for c in [
            '\u{00AD}',
            '\u{180E}',
            '\u{2028}',
            '\u{2029}',
            '\u{FFF9}',
            '\u{FFFB}',
            '\u{E0001}',
            '\u{E007F}',
        ] {
            let expected = format!("a{}b", marker(c));
            assert_eq!(single_line(&format!("a{c}b")), expected);
            assert_eq!(multi_line(&format!("a{c}b")), expected);
        }
        assert_eq!(marker('\u{AD}'), r"\u{00AD}");
        assert_eq!(marker('\u{E0041}'), r"\u{E0041}");
        assert_eq!(single_line("é\x1b"), "é ");
        assert_eq!(multi_line("é\x1b\n\t"), "é\n\t");
    }

    #[test]
    fn a_record_is_used_only_as_its_digest_binds_it_for_the_session() {
        let permission = record(json!({"command":"rm -rf /tmp/x","cwd":"/"}));
        let verified = verified_record("fixture", &permission);
        assert_eq!(verified, Ok(permission.clone()));
        let other_session = verified_record("other", &permission);
        assert_eq!(other_session, Err("record_tampered"));
        for (field, value) in [
            ("title", json!("List files")),
            ("kind", json!("read")),
            ("input", json!("ls")),
            ("input_truncated", json!(true)),
            ("input_hidden", json!(true)),
            ("context", json!([])),
            ("context_truncated", json!(true)),
            ("locations", json!(["/tmp"])),
            ("request_id", json!(10)),
            ("tool_call_id", json!("call_2")),
            ("turn_id", json!(8)),
            ("nonce", json!(2)),
        ] {
            let mut rewritten = permission.clone();
            rewritten[field] = value;
            let refused = verified_record("fixture", &rewritten);
            assert_eq!(refused, Err("record_tampered"), "{field}");
        }
        for (field, value) in [("name", "Reject"), ("option_id", "deny"), ("key", "2")] {
            let mut rewritten = permission.clone();
            rewritten["options"][0][field] = json!(value);
            let refused = verified_record("fixture", &rewritten);
            assert_eq!(refused, Err("record_tampered"), "{field}");
        }

        // Fields the record is not made of are dropped; `received_at` is
        // kept but not bound.
        let mut extra = permission.clone();
        extra["note"] = json!("only ls");
        extra["options"][0]["note"] = json!("safe");
        extra["received_at"] = json!(2.0);
        let verified = verified_record("fixture", &extra).unwrap();
        assert!(verified.get("note").is_none());
        assert!(verified["options"][0].get("note").is_none());
        assert_eq!(verified["received_at"], 2.0);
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
    fn only_a_whole_two_option_request_of_the_turn_is_answerable() {
        let permission = record(json!("ls"));
        assert_eq!(remote_refusal(&permission), None);
        let mut reject_only = permission.clone();
        reject_only["options"] = json!([permission["options"][1]]);
        assert_eq!(remote_refusal(&reject_only), Some("incomplete_options"));
        let mut idle = permission.clone();
        idle["turn_id"] = Value::Null;
        assert_eq!(remote_refusal(&idle), Some("outside_turn"));

        // A part that was cut, or an input never seen, is neither shown nor
        // bound by the digest.
        let unseen = record(Value::Null);
        assert!(unseen["input"].is_null());
        assert_eq!(remote_refusal(&unseen), Some("input_missing"));
        let long_input = record(json!("x".repeat(MAX_INPUT + 1)));
        assert_eq!(remote_refusal(&long_input), Some("input_truncated"));
        let longest = record(json!("x".repeat(MAX_INPUT)));
        assert_eq!(remote_refusal(&longest), None);
        let long_cwd = record(json!({"command":"ls","cwd":"/".repeat(MAX_TITLE)}));
        assert_eq!(remote_refusal(&long_cwd), Some("context_truncated"));
    }

    #[test]
    fn the_whole_render_must_fit_the_pane() {
        let permission = record(json!("ls"));
        assert!(fits_pane(&permission, 100, 24));
        let mut long_name = permission.clone();
        long_name["options"][0]["name"] = json!("n".repeat(MAX_NAME));
        assert!(fits_pane(&long_name, 100, 24));
        assert!(!fits_pane(&long_name, 60, 24));
        let rows = render_lines(&permission, render_width(100)).len();
        assert!(!fits_pane(&permission, 100, rows));
        assert!(fits_pane(&permission, 100, rows + 1));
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
        // The agent can write the journal, so a rewritten record is refused.
        let mut snapshot = blocked.clone();
        snapshot["pending_permission"]["input"] = json!("true");
        write_json(&journal, &snapshot);
        assert_eq!(load(), Err("record_tampered"));

        write_json(&journal, &blocked);
        assert_eq!(load(), Ok(pending));
        assert!(lasting_refusal("driver_unsupported"));
        assert!(lasting_refusal("unpublished_permission"));
        assert!(lasting_refusal("record_tampered"));
        assert!(!lasting_refusal("journal_not_blocked"));
        let _ = std::fs::remove_dir_all(root);
    }
}
