# Guarded native prompt replies

The optional JSON API method `agent.prompt_answer` lets a client inspect a blocked
native menu and relay an externally authorized choice. Herdr supplies terminal
interpretation and guarded input; the caller owns authorization, durable audit,
retry custody and human interaction.

```sh
herdr agent prompt-answer '{"target":"w1:p1"}'
herdr agent prompt-answer '{"target":"w1:p1","expected_prompt":"TOKEN_FROM_PREVIEW","option":"2"}'
```

For a blocked pending launch without a native session, both calls require the
exact public pane ID as `target` and its matching `terminal_id`. The response
reports `startup: true` and the binding contains `native_session: null`.

```sh
herdr agent prompt-answer '{"target":"w1:p1","terminal_id":"term_1"}'
herdr agent prompt-answer '{"target":"w1:p1","terminal_id":"term_1","expected_prompt":"TOKEN_FROM_PREVIEW","option":"2"}'
```

The `native_prompt` response contains the dialog text, options, binding and
fingerprint. Established conversations require a blocked agent with a native
session and report `startup: false`. In both cases Herdr verifies the foreground
agent. The dialog region starts after the last horizontal rule when one exists,
and is limited to 32 lines and 4096 bytes. The fingerprint covers the full
detection screen, pane, terminal, harness, session and state transition.

Codex's `Folder access` startup trust dialog exposes its numbered options `1`
and `2`. Claude's unnumbered startup trust dialog exposes the same indices.
For both dialogs, Apply sends Enter if the requested option is already selected.
Otherwise it sends one arrow key and waits briefly for the marker to reach the
requested row. It sends Enter when the redraw confirms that selection and the
rest of the detection screen and the option labels still match. Each enqueue
checks the verified content revision under the terminal writer lock. If
navigation is queued and confirmation cannot proceed, the API returns
`native_prompt_partial`. Inspect the resulting state before considering another
attempt.

Other numbered menus require at least two distinct single-digit options, and
Apply sends one digit. DSH permission requests are the exception: Apply never
sends a digit to DSH (see below).

## DSH permission requests

The DSH driver (`herdr agent dsh`) owns the ACP transport, so it publishes the
structured request instead of leaving a menu to be parsed. While ACP
`session/request_permission` requests are pending, the driver journal (mode
0600) holds the front request as `pending_permission`, the number of queued
requests (at most 16) as `pending_permission_count`, and the outcome of the
latest answer as `last_permission_answer`. The record is cleared when the
request is answered, when the turn ends and when the driver exits.

```json
{"request_id": 3, "tool_call_id": "call_1",
 "title": "bash", "kind": "other",
 "input": "git commit -m fix", "input_truncated": false, "input_hidden": false,
 "context": ["sandbox_permissions: \"danger-full-access\"",
             "justification: \"Writing .git needs full access\"",
             "workdir: \"/repo\"", "description: (not shown)"],
 "context_truncated": false,
 "locations": [], "received_at": 1764633600.1, "turn_id": 7,
 "nonce": 1764633590000001,
 "options": [
   {"key": "1", "option_id": "allow-once", "name": "Allow once", "kind": "allow_once"},
   {"key": "2", "option_id": "reject-once", "name": "Reject", "kind": "reject_once"}],
 "digest": "<64 lowercase hex>"}
```

- `title`, `kind`, `input`, `context` and `locations` come from the request's
  `toolCall` and the earlier `tool_call` and `tool_call_update` session updates
  for the same `toolCallId`. The driver keeps at most 64 such summaries per turn.
  DSH sends the tool's arguments as `rawInput` on its `tool_call` and only the
  `toolCallId` on the permission request.
- `input` is the tool's `rawInput` as text. A string input is kept as written,
  and an input that is neither a string nor an object is compact JSON. For an
  object, the input is its `command`: a string as written, or an array of
  strings as compact JSON (`["rm","a b"]`), so argument boundaries stay
  visible. An object without such a `command` has an empty input, and all its
  fields go to `context`. The input is limited to 4096 bytes, and
  `input_truncated` reports a cut.
- `context` holds one line for each other field of an object input. Only these
  fields show their value, as `name: compact JSON`, in this order:
  - the sandbox and escalation requests `sandbox_permissions`,
    `with_escalated_permissions`, `dangerouslyDisableSandbox`, `sandbox` and
    `justification`, first so that no cut can hide them;
  - the working directory `workdir`, `cwd`, `directory` and `dir_path`;
  - how long and where the command runs: `timeoutMs`, `timeout_ms`, `timeout`
    and `run_in_background`.

  Every other field, such as `env`, `stdin`, `args`, file contents or a
  description, shows only its name, as `name: (not shown)`, in name order. The
  context keeps at most 8 lines of 512 bytes; `context_truncated` reports a cut
  or a dropped line.
- `input_hidden` is true when a field whose value is not shown could change
  what runs, which is any such field except `description`. Such a request is
  never answered remotely.
- DSH's `bash` and `pwsh` tools take `command`, `description`, `timeoutMs`,
  `workdir`, `run_in_background`, `sandbox_permissions` (`workspace-write` or
  `danger-full-access`) and `justification`, and DSH asks permission only for
  a `sandbox_permissions` wider than the session's mode. DSH writes
  `description` for its UI and never passes it to the command, so it is the
  one field that may stay hidden. The other names in the list are the same
  requests in other ACP agents' shell tools. DSH's `write` and `edit` tools
  take a path and file contents rather than a `command`, so their requests are
  answered only in the pane.
- Titles are limited to 512 bytes and option names to 64 bytes, trimmed again
  after the cut.
- Invisible characters become visible ASCII markers, such as `\u{202E}`, in
  the stored title, kind, input, context, locations and option names, so they
  can neither reorder nor hide text and the terminal keeps them exactly. These
  are the soft hyphen U+00AD, U+061C, U+180E, U+200B to U+200F, the separators
  and bidi controls U+2028 to U+202E, U+2060 to U+2069, U+FEFF, U+FFF9 to
  U+FFFB and the tags U+E0000 to U+E007F. Control characters become spaces,
  except that the input keeps its newlines and tabs and drops the others.
- `turn_id` is the ACP request id of the `session/prompt` in progress, or null
  for a request that arrived while no turn was in progress.
- `nonce` is a driver-local counter, seeded from the clock when the driver
  starts and advanced for every request. A request that DSH asks again with the
  same ids and content therefore gets a new digest, and an answer in flight for
  the earlier one is refused.
- `options` lists only what a person can choose by digit: `1` is the first
  `allow_once` option and `2` the first `reject_once` option, with DSH's own
  names. Other option kinds, such as `allow_always`, are not offered. If that
  first option's id is empty or longer than 256 bytes, its key is left out, so
  the request reads as `incomplete_options`.
- `digest` is the SHA-256, as lowercase hex, of the compact JSON array
  `["herdr-acp-permission-v3", [session_id, turn_id, request_id, tool_call_id,
  nonce], [title, kind, input, input_truncated, input_hidden, context,
  context_truncated, locations], [[key, option_id, kind, name], ...]]`, each
  taken from the record. It binds every field of the record except
  `received_at`.
- A request whose JSON-RPC id is neither a number nor a string of 1 to 256
  bytes, or whose tool call id is missing or longer than 256 bytes, has no
  digest and is never published: `pending_permission` stays null while
  `pending_permission_count` counts it, and the journal never holds the id. Such
  a request is answered in the pane.

### The pane render

The pane shows the front request after a horizontal rule:

```text
────────────────────────────────────────
Permission requested: bash (other)
  | git commit -m fix
  + sandbox_permissions: "danger-full-access"
  + justification: "Writing .git needs full access"
  + workdir: "/repo"
  + description: (not shown)
1 - Allow once
2 - Reject
```

That is the heading, up to six input lines after `  | `, up to four context
lines after `  + `, then one line per option. A cut or dropped line shows `…`.
Every line except the option lines is cut to `min(120, columns - 1)` estimated
columns, counting one column per ASCII character and two per other character,
so no line wraps. No line keeps trailing whitespace, control characters, tabs
included, show as spaces, and invisible characters show as their markers. A
multi-line command cannot imitate a context or option line, because each of
its lines starts with `  | `.

The ` - ` after the digit is deliberate. Herdr's generic numbered-menu reader,
in this server and in every earlier one, needs `.`, `)` or `]` right after the
digit, so no server reads this render as a menu to answer with a digit.

Output printed after the render, such as a `[tool]` line, message text or DSH's
own stderr, means the pane no longer ends with the request, and Herdr will not
answer it. The driver renders the request again once its own output has paused
for 250 ms, after the pane is resized, and after it refuses an identity answer.
It cannot see DSH's stderr, so such output keeps the request ineligible until
the next render or a person's answer.

A person can still press `1` or `2` in the pane, exactly as before.

### Preview and apply

For a DSH conversation, `agent.prompt_answer` reads the driver's launch record
for the native session to find the journal. It requires a blocked journal of
that session with a published front request that can be answered remotely (see
the refusals below).

The journal can sit where the agent can write it, for example inside its
workspace, so Herdr recomputes the record's digest from the record's own
fields and the binding's native session and refuses any mismatch as
`record_tampered`, a reason of its own so that a forged journal stands out. A
record rewritten with its digest kept is refused there, and one whose digest
was rewritten as well is refused by the driver as `digest_mismatch`, because
the driver compares the answer with its own record. Herdr also refuses a record
whose input or context was cut, whose input the driver never saw, or that
hides a value other than `description`, because those parts are neither shown
nor bound.

The region after the last horizontal rule must then equal the render of that
record for the pane's current width, line for line, followed only by blank
lines. Otherwise it returns `native_prompt_changed`; inspect again after the
driver has rendered the request again.

The preview's `options` are the record's `key` and `name`, and its `permission`
is the verified record, holding only the fields listed above. The fingerprint
covers the binding, the full screen and that record, so decide on `permission`
rather than on a separate read of the journal. Apply sends one bracketed paste
and no digit:

```json
{"digest":"…","herdr_permission_answer":1,"option_id":"allow-once","tool_call_id":"call_1"}
```

If the pane has not enabled bracketed paste, Apply returns
`native_prompt_unsupported` and sends nothing. The driver answers DSH only when
the paste names the front request of the turn in progress exactly. Otherwise it
prints the refusal, sends nothing to DSH, and records
`{"status": "refused", "source": "identity", "reason": …, "claimed": …}` with
one of these reasons: `no_active_turn`, `no_pending_permission`,
`unpublished_permission`, `turn_mismatch`, `tool_call_mismatch`,
`digest_mismatch`, `option_mismatch`, `malformed_answer` or
`unsupported_answer`. An accepted answer, or a person's digit, records
`{"status": "sent", "source": "identity" or "key", "request_id": …,
"tool_call_id": …, "digest": …, "outcome": …}`, with `request_id` null for an
unpublished request.

Pastes never act as keys. Any paste that contains `herdr_permission_answer`, in
a turn or at the idle prompt, is an answer attempt: a malformed one is refused
as `malformed_answer` and none is ever typed into the prompt. Type, rather than
paste, a prompt that has to mention the tag.

Like other menus, `input_queued` is transport acceptance only: read the journal
back to confirm the outcome.

### Refusals

For the reasons below, a `native_prompt_unavailable` message reads `no
published DSH permission request: <reason>`, except for `pane_too_small`, which
reads `the DSH permission request does not fit the pane: pane_too_small`. A
`native_prompt_unsupported` message reads `DSH permission request cannot be
answered remotely: <reason>`.

| Code | Reason | Meaning |
| --- | --- | --- |
| `native_prompt_unavailable` | `launch_record_unavailable`, `launch_record_mismatch`, `journal_unavailable`, `journal_mismatch`, `journal_not_blocked`, `no_pending_permission` | Nothing is published for this session now. Inspect again later. |
| `native_prompt_unavailable` | `pane_too_small` | An option line is wider than `min(120, columns - 1)`, or the render does not fit the pane's rows. Enlarge the pane, then inspect again. |
| `native_prompt_changed` | none | The pane does not show exactly the render, or the fingerprint changed. Inspect again. |
| `native_prompt_unsupported` | `driver_unsupported` | The driver was started from a build that publishes no requests. |
| `native_prompt_unsupported` | `unpublished_permission` | The request's id or tool call id is missing or too long. |
| `native_prompt_unsupported` | `record_tampered` | The record does not match its digest for this session: the journal was rewritten, or a driver with another digest layout wrote it. Treat it as a security signal. |
| `native_prompt_unsupported` | `incomplete_options` | The request lacks an `allow_once` or a `reject_once` option with an id of 1 to 256 bytes. |
| `native_prompt_unsupported` | `outside_turn` | The request arrived while no turn was in progress. |
| `native_prompt_unsupported` | `input_missing` | The driver saw no `rawInput` for the tool call: the request carries only its `toolCallId`, and no earlier summary was seen or it was evicted. |
| `native_prompt_unsupported` | `input_truncated` | The input was cut at 4096 bytes. |
| `native_prompt_unsupported` | `context_truncated` | A context line was cut, or the input has more than 8 fields beside its command. |
| `native_prompt_unsupported` | `hidden_input` | A field whose value is not shown could change what runs: any field outside the context list except `description`, such as `stdin`, `env`, `args`, file contents or an unknown escalation field. |

Every `native_prompt_unsupported` refusal lasts for as long as the request is
pending; answer such a request in the pane. `driver_unsupported` keeps the code
that the server returned for every DSH request before requests were published,
so a caller that holds those prompts as manual can keep doing so.

### Deploying and rolling back

A new driver can run under an old server. This happens when the new binary is
installed but the running server has not been restarted, and after the server
is rolled back while DSH workers started from this build are still running.
The old server has no DSH path, so it reads the region after the last rule
with its generic numbered-menu reader. That reader never matches the render,
so it normally returns `native_prompt_unsupported` and sends nothing.

The remaining hazard is output printed after the render that itself contains
numbered lines such as `1. …` and `2. …`. It can come from DSH's stderr, or from
message text in the moments before the driver renders the request again. The
old server can read those lines as a menu and send a digit, which the driver
cannot tell from a person's key, so the digit answers the front request. If a
person's key is already queued in the pane, the server's digit answers the next
request instead. So restart the Herdr server before starting DSH workers from a
new build, and do not roll the server back while DSH workers from this build
are running; stop them first, or answer their requests only in the pane.

Hygiene must hold, as manual, any DSH preview that lacks `permission`. Only a
server with this path returns `permission`, so that closes the window in both
deploy orders.

An old driver under a new server sends nothing either. A driver that writes the
launch record but publishes no requests is refused with `driver_unsupported`.
A driver older than the launch record gets `native_prompt_unavailable` with
`launch_record_unavailable`.

### Known limits

- The identity answer relies on the paste reaching the driver as one bracketed
  paste. If a paste is ever decoded as keys, its digits act as a person's keys:
  the `2` in `ESC [200~` rejects the front request, and a `1` or `2` in the
  digest answers it or the next one. This can happen if a split read makes
  crossterm take the leading `ESC` as an Escape key, which is very unlikely on
  Linux and macOS because Herdr writes the whole paste at once. It can also
  happen with Windows ConPTY, which may deliver a paste as key events and is
  unverified. Herdr refuses Apply when the pane has not enabled bracketed paste,
  but it cannot detect either case, so do not answer DSH requests remotely on
  Windows until this is verified.
- DSH's stderr reaches the pane unfiltered and unseen by the driver.
- Invisible characters become markers, but another character that the
  terminal drops or reorders in a title, command or option name keeps the
  render from ever matching. Such a request is answered in the pane.
- A person at the pane sees the same render, so a value that is not shown,
  such as a file's new contents, is hidden from them too. Before requests were
  published, the pane showed only the title.

`input_queued` records transport acceptance. Native acceptance remains
`unverified` until the caller reads back and reconciles the native state. Clients
must durably reserve their attempt before calling apply and treat timeouts as
ambiguous.

This adds an optional method without changing existing key-input methods or
frozen endpoint codecs. Clients must check the advertised method and installed
server compatibility before using it.
