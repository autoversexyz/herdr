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
structured request instead of leaving a menu to be parsed. While a turn is
waiting on ACP `session/request_permission`, the driver journal (mode 0600)
holds the front request as `pending_permission`, the number of queued requests
(at most 16) as `pending_permission_count`, and the outcome of the latest answer
as `last_permission_answer`. The record is cleared when the request is answered,
when the turn ends and when the driver exits.

```json
{"request_id": "permission-7", "tool_call_id": "call_1",
 "title": "Commit the fix", "kind": "execute",
 "input": "git commit -m fix", "input_truncated": false,
 "locations": [], "received_at": 1764633600.1, "turn_id": 7,
 "options": [
   {"key": "1", "option_id": "allow", "name": "Allow once", "kind": "allow_once"},
   {"key": "2", "option_id": "deny", "name": "Reject", "kind": "reject_once"}],
 "digest": "<64 lowercase hex>"}
```

- `title`, `kind`, `input` and `locations` come from the request's `toolCall`
  and the earlier `tool_call` and `tool_call_update` session updates for the
  same `toolCallId`. The driver keeps at most 64 such summaries per turn.
- `input` is the tool's `rawInput` as text: its `command` when that is a string
  or an array of strings, otherwise compact JSON. It is limited to 4096 bytes
  (`input_truncated` reports a cut), titles to 512 bytes and names to 64 bytes.
  A tool call or option id longer than 256 bytes is not published, so it can
  only be answered in the pane.
- `turn_id` is the ACP request id of the `session/prompt` in progress, the value
  the journal's `turn_id` takes when that turn settles.
- `options` lists only what a person can choose by digit: `1` is the first
  `allow_once` option and `2` the first `reject_once` option, with DSH's own
  names. Other option kinds, such as `allow_always`, are not offered.
- `digest` is the SHA-256, as lowercase hex, of the compact JSON array
  `[["herdr-acp-permission-v1", session_id, turn_id, request_id, tool_call_id],
  [title, kind, input], [[key, option_id, kind, name], ...]]`. It binds the
  request to its session, turn, tool call, displayed command and options.

The pane shows the same request after a horizontal rule: the title or tool call
id, up to six lines of input, then one option per line (`1. Allow once`). A
person can still press `1` or `2` in the pane, exactly as before.

For a DSH conversation, `agent.prompt_answer` reads the driver's launch record
for the native session to find the journal, and requires a blocked journal with
a pending request whose options the pane shows exactly. Otherwise it returns
`native_prompt_unavailable` or `native_prompt_changed`. The preview options are
the record's `key` and `name`, and the fingerprint also covers the record. Apply
sends one bracketed paste and no digit:

```json
{"digest":"…","herdr_permission_answer":1,"option_id":"allow","tool_call_id":"call_1"}
```

If the pane has not enabled bracketed paste, Apply returns
`native_prompt_unsupported` and sends nothing. The driver answers DSH only when
the paste names the front request of the active turn exactly. Otherwise it
prints the refusal, sends nothing to DSH, and records
`{"status": "refused", "source": "identity", "reason": …, "claimed": …}` with
one of these reasons: `no_active_turn`, `no_pending_permission`,
`tool_call_mismatch`, `digest_mismatch`, `option_mismatch`, `malformed_answer`
or `unsupported_answer`. An accepted answer, or a person's digit, records
`{"status": "sent", "source": "identity" or "key", "request_id": …,
"tool_call_id": …, "digest": …, "outcome": …}`. Pastes never act as keys, and an
answer pasted while DSH is idle is refused rather than typed into the prompt.

Like other menus, `input_queued` is transport acceptance only: read the journal
back to confirm the outcome. Drivers started from an earlier build publish no
record, so their requests stay manual.

`input_queued` records transport acceptance. Native acceptance remains
`unverified` until the caller reads back and reconciles the native state. Clients
must durably reserve their attempt before calling apply and treat timeouts as
ambiguous.

This adds an optional method without changing existing key-input methods or
frozen endpoint codecs. Clients must check the advertised method and installed
server compatibility before using it.
