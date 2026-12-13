# CLI and API reference

This reference documents the verified CLI commands, MCP tool catalogs, and Owner Observer NDJSON API of Agent Pool `0.5.1`.

## CLI commands

| Command | Purpose |
| --- | --- |
| `agent-pool serve --config PATH` | Run the persistent local resident (Unix sockets, SQLite store, background workers). |
| `agent-pool mcp [--config PATH]` | Run the stdio MCP frontend (legacy/managed catalog; omitting `--config` serves only catalog discovery and `get_status`). |
| `agent-pool mcp --owner-socket PATH --server-uid UID` | Run the Linux stdio MCP frontend for Pool Chat v1 (9 owner tools over kernel-authenticated owner ingress). |
| `agent-pool observe --config PATH` | Read one Owner Observer NDJSON request from stdin and write one JSON line using `owner_observer_credential_file`. |
| `agent-pool observe --socket PATH --server-uid UID` | Read one group-observer NDJSON request from stdin over Linux `[observer_socket]` without config or credentials. |
| `agent-pool hook bind --owner-socket PATH --server-uid UID [--harness codex\|claude-code]` | Bind the calling harness session from a `PostToolUse` JSON payload on stdin (default harness: `codex`). |
| `agent-pool check-version (--config PATH \| --owner-socket PATH --server-uid UID)` | Verify frontend/resident version match; exits nonzero on skew or unreachable resident. |
| `agent-pool repin --config PATH` | Approve upgraded Run/Bridge executable paths/hashes or rotated Bridge credential while the resident is stopped. |
| `agent-pool doctor [--json] [--config PATH]` | Print JSON readiness and qualification; adding `--config` also queries `managed_capacity` and `closed_pool_attention` via the owner observer grant. |
| `agent-pool contract export [--owner]` | Print the authoritative embedded MCP tool catalog (`--owner` exports the 9-tool Chat v1 owner catalog; default exports the 22-tool legacy/managed catalog). |
| `agent-pool contract readiness` | Print JSON list of unimplemented release-blocking tool names (`[]` when ready). |
| `agent-pool self-install --bundle DIR --home DIR --bin-dir DIR` | Install a verified `single-binary-v1` bundle without restarting services. |
| `agent-pool releases use VERSION --home DIR --bin-dir DIR` | Activate an already retained compatible version. |

### CLI examples

```sh
# Local readiness without live credentials
agent-pool doctor --json

# Export the Chat v1 owner MCP schema
agent-pool contract export --owner

# Query observer identity over Linux group socket
printf '{"schema_version":1,"operation":"identity","params":{}}\n' \
  | agent-pool observe --socket /run/agent-pool/observer.sock --server-uid <resident-uid>
```

## Pool Chat v1 MCP API

Requires Linux `[owner_ingress]` and Agent Run 0.33.0+. Every mutation takes `expected_revision` (from `pool_get`); owner mutations also take a stable `request_key` for exact-intent replay.

### Owner tools (9 tools, `schemas/owner-tools.json`)

| Tool | Purpose |
| --- | --- |
| `pool_start` | Create a chat pool and start 1–20 ordered Run seats (`{assignment, spec}`). Supports optional `acceptance`, `owner_address`, and `auto_resume` (default `true`). |
| `pool_list` | List pools across owners with optional `state` (`open`, `completed`, `closed`) and exclusive `after` cursor. |
| `pool_get` | Read `overview` (default), `history`, `members`, `proposal`, `votes`, `criteria`, or `content` (`field=purpose\|snapshot`). |
| `pool_post` | Broadcast to shared history; owner posts always wake every current admitted seat. |
| `pool_send_member` | Send directly to one exact current `member_id` or unique exact roster name. |
| `pool_replace` | Retire one seat and launch a fresh seat at `expected_revision`; returns the prior Run ID when admitted (cancel old execution in Run if needed). |
| `pool_add_members` | Append 1–20 fresh seats to an open, incomplete chat within the 20-seat limit; open proposals keep their existing electorate. See [add-members.md](add-members.md). |
| `pool_close` | Close the chat and revoke all seat authority; does not stop Run processes. |
| `pool_completion_get` | Read the immutable chat agreement (`section=header`) or historical managed completion pages (`section=content` with `after`). |

#### Example: `pool_start`

```json
{
  "request_key": "start-auth-review-1",
  "name": "auth-review",
  "purpose": "Implement and review token refresh error handling.",
  "acceptance": [
    { "id": "tests", "text": "Targeted unit and integration tests pass." },
    { "id": "review", "text": "Reviewer confirms no regression in retry paths." }
  ],
  "members": [
    {
      "assignment": "Implement the token refresh fix and tests.",
      "spec": {
        "provider": "claude",
        "model": "claude-sonnet-5-5",
        "profile": "implement",
        "workdir": "/path/to/repo"
      }
    },
    {
      "assignment": "Review the diff and verify edge cases.",
      "spec": {
        "provider": "codex",
        "model": "gpt-6-luna",
        "profile": "review",
        "workdir": "/path/to/repo"
      }
    }
  ]
}
```

Use wakeable Run profiles such as `implement` or `review`; Pool refuses `research` for start, replacement, and member addition because it cannot receive chat notices.

### Member tools (7 tools, relayed by Agent Run)

Run exposes these tools on ordinary chat workers' MCP and relays calls over Pool's private socket (`member_call_v1`); `pool_id` and `request_key` are supplied by the Run relay rather than tool arguments.

| Tool | Purpose |
| --- | --- |
| `pool_join` | Confirm the admitted seat at `expected_revision`. |
| `pool_get` | Inspect `overview`, `history`, `members`, `proposal`, `votes`, `criteria`, or `content`. |
| `pool_post` | Broadcast to shared history (optional `notify` list of exact member IDs, roster names, or roles limits who is woken; everyone can still read history). |
| `pool_send_member` | Message one exact current seat (by ID or unique exact roster name); visible to sender, recipient, and authorized owners. |
| `pool_notify_owner` | Escalate leader-only questions or decisions to the initiating owner. |
| `pool_propose` | Open a proposal after all current seats join; records the proposer's ready vote at the same revision (a sole joined seat completes immediately). |
| `pool_vote` | Vote `ready`, `block`, or `revoke` against exact `proposal_id` and `roster_key`. |

#### Example: `pool_vote` with structured acceptance

Read criterion IDs via `pool_get` (`section: "criteria"`), then send one check per ID for `ready`:

```json
{
  "expected_revision": 6,
  "proposal_id": "<proposal-id>",
  "roster_key": "<roster-key>",
  "choice": "ready",
  "checks": [
    { "criterion_id": "tests", "status": "met", "evidence": "All 14 refresh tests passed." },
    { "criterion_id": "review", "status": "met", "evidence": "Verified bounded retry and lock release." }
  ]
}
```

For free-text criteria, omit `checks` and pass `evidence` for `ready` or `block`. `revoke` always omits `checks`.

### Chat pagination notes

- `pool_get section=overview` shows up to 5 recently retired seats, each seat's latest notice status and earlier failure count, and flags current seats with messages held by Bridge for over 10 minutes.
- `pool_get section=members` pages all current and retired seats; pass the previous `next` string as `after` and the first page's `revision` as `expected_revision` (restart at page 1 if the revision changes).

## Legacy and managed MCP API (22 tools, `schemas/tools.json`)

Used when connecting through `agent-pool mcp --config PATH` with native Bridge assertions (external Bridge participants or P3 managed enrollments).

| Tools | Purpose |
| --- | --- |
| `get_status` | Credential-free product identity and qualification. |
| `pool_create`, `pool_list`, `pool_get` | Create and inspect persistent pools (`pool_get` sections: `overview`, `members`, `history`, `proposal`, `votes`, `criteria`, `content`, `deliveries`, `binding`). |
| `pool_update`, `pool_close` | Owner updates metadata or explicitly closes a pool. |
| `pool_add`, `pool_start_agent`, `pool_start_batch`, `pool_join` | Invite Bridge addresses, start Run agents/batches, and confirm membership. |
| `pool_enrollment_get`, `pool_enrollment_resolve` | Owner reads one P3 managed enrollment or closes an admitted-but-unbound enrollment as `retain_unassigned`. |
| `pool_member_update`, `pool_remove`, `pool_replace`, `pool_cancel_replacement` | Update assignments, revoke membership, or guard-replace an exact Run incarnation. |
| `pool_release_history` | Request release of a closed pool member's retained Run history pin. |
| `pool_post`, `pool_send_member`, `pool_notify_owner` | Member broadcast (optional `notify`), peer delivery, and owner contact. |
| `pool_propose`, `pool_vote` | Freeze result/criteria/roster and record unanimous acceptance. |

- All mutations require a stable `request_key`; existing-pool mutations also require `expected_revision`. Replay lost replies with the identical `request_key` and intent.
- Participant forward `history` accepts `wait_seconds` (0–25) and reverse paging (`reverse: true` with `before: <next_before>`).
- Owner `section=binding` with an exact `member_id` retrieves a current or removed native/Run mapping. Removed agents lose all Pool access; removal does not stop their OS process.

## Owner Observer NDJSON API

Both `agent-pool observe --config PATH` (full owner grant) and `agent-pool observe --socket PATH --server-uid UID` (Linux group socket) read one UTF-8 JSON line from stdin and emit one JSON envelope line (`<= 1 MiB`):

- Request: `{"schema_version":1,"operation":"<op>","params":{...}}`
- Success: `{"schema_version":1,"kind":"<kind>","data":{...}}`
- Failure: `{"schema_version":1,"kind":"<kind|error>","error":{"code":"...","outcome":"blocked|unavailable","detail":"..."}}`

| Operation | Owner grant (`--config`) | Group socket (`--socket`) | Notes |
| --- | --- | --- | --- |
| `identity` | Yes | Yes | Returns product, version, qualification, capabilities, `observed_at_unix_ms`. |
| `list` | Yes | Yes | Ascending pool ID pages (`after` optional). |
| `get` | All sections | Excludes `binding`, `run_proof`, `include_bindings`, `pin_recovery` | Sections: `overview`, `members`, `history` (supports `direction`/`before`/`through` windows), `proposal`, `votes`, `criteria`, `content`, `deliveries`, `decisions`, plus owner-only `binding`, `run_proof`. |
| `inventory_snapshot` | Yes | Yes | Snapshot-consistent retained totals (`total`, `open`, `completed`, `unknown`, `closed`) and bounded pool rows (`filter`: `all\|closed\|not_closed`, `limit`: 1–10). |
| `completion_get` | Yes | Yes | Reads digest-verified immutable completion or chat agreement sections (`header`, `content`, `roster`, `ballots`, `run_facts`, `notice`). |
| `enrollment_get` | Yes | Yes | Reads one P3 managed enrollment's state and per-job status without contacting Run. |
| `managed_capacity` | Yes | Refused (`unauthorized`) | Diagnostic headroom snapshot for managed namespaces/bootstraps/contexts/intents/requests. |
| `delivery_attention` | Yes | Refused (`unauthorized`) | Counts of closed pools and remaining unsettled/unresolved deliveries. |

### Example: `inventory_snapshot`

```json
{"schema_version":1,"operation":"inventory_snapshot","params":{"filter":"not_closed","limit":5}}
```

Pass the exact returned `next_cursor` along with the same `filter` and `limit` for subsequent pages; restart from page 1 if `stale` is returned. See [architecture.md](architecture.md#owner-hub-observation-v1) for complete field schemas and cursor rules.
