# Setup and operations

This guide covers platform support, installation, resident and frontend configuration, upgrades, re-pinning, and delivery recovery for Agent Pool `0.5.1`.

## Platform support and limits

Distinguish verified support from candidate or untested environments:

| Platform / feature | Status | Notes and limits |
| --- | --- | --- |
| Linux x86-64 (`x86_64-unknown-linux-gnu`) | **Release-qualified** | Qualified on one Linux x86-64 host (see [CHANGELOG.md](../CHANGELOG.md) 0.1.0). CI builds on Ubuntu 24.04; older GNU libc distributions are untested. |
| Apple Silicon macOS (`aarch64-apple-darwin`) | **Candidate (unqualified)** | Native CI checks and 7-day candidate artifacts exist, but macOS is not release-qualified or shipped in Linux-only releases. |
| Other OS / architectures (Windows, Linux arm64, x86-64 macOS) | **Unsupported** | Rejected by `install.sh` and `self-install` / `releases use`. |
| Pool Chat v1 (`[owner_ingress]`, `mcp --owner-socket`) | **Linux only** | Requires Linux `SO_PEERCRED`, full identity UID map (`/proc/self/uid_map`), and Agent Run 0.33.0+. Refused on macOS. |
| Group observer socket (`[observer_socket]`, `observe --socket`) | **Linux only** | Uses kernel peer UID admission (`SO_PEERCRED`). Refused on macOS. |
| Cross-user Run/Quota sockets (`run_peer_uid`, `quota_peer_uid`) | **Linux only** | Same-UID private sockets are the default everywhere; cross-UID opt-in requires Linux full identity UID map and strict ancestor permissions. |
| Managed attempt binding (`[managed_run_reader]`, `[managed_run_transport]`) | **Linux only, single UID** | Requires Linux `/proc/PID/exe` + mountinfo verification (`ext2/3/4`, `xfs`, `btrfs`, `tmpfs`; overlay/FUSE/network filesystems refused). Run, Pool, Bridge worker, and agents must share one UID; multi-UID is unsupported. |
| External Bridge-only participants (legacy mode) | **Supported without Run** | Leaving `run_socket` unset leaves external native-agent pools usable. |

## Installation

### From a GitHub release

`install.sh` downloads `SHA256SUMS`, the target manifest, and the single binary from `DKotsyuba/agent-pool`, verifies SHA-256 digests (`sha256sum` on Linux, `shasum -a 256` on macOS), and runs `self-install`. It uses `gh` if authenticated to `github.com` and falls back to HTTPS `curl`. Checksums are not cryptographic signatures; trust rests on the selected GitHub origin.

```sh
curl -fsSL https://github.com/DKotsyuba/agent-pool/releases/download/v0.5.1/install.sh -o install.sh
bash install.sh --version 0.5.1 --repo DKotsyuba/agent-pool
```

Optional flags:

- `--home /abs/path` — installation home (default: `$AGENT_POOL_HOME` or `$HOME/.agent-pool`)
- `--bin-dir /abs/path` — launcher directory (default: `$HOME/.local/bin`)

Verify the installed binary without live credentials:

```sh
~/.local/bin/agent-pool --version
~/.local/bin/agent-pool doctor --json
```

`self-install` and `releases use` preserve immutable version directories, refuse a different product or platform, check the state schema ceiling, and never register/restart services or modify host configuration.

### From source

Building requires the pinned Rust toolchain in [rust-toolchain.toml](../rust-toolchain.toml) (`1.101.0`) and `cargo-nextest` for the full gate. Set project-specific `TMPDIR`, `TMP`, `TEMP`, `CARGO_TARGET_DIR`, and `CARGO_BUILD_BUILD_DIR` before running checks:

```sh
cargo xtask prepare
cargo xtask check
cargo xtask package --out /absolute/package-directory
cargo xtask package verify /absolute/package-directory
```

Packaging requires a clean committed Git checkout and does not grant native or host qualification.

## Configuration

Provision explicit private paths and credentials using [config.example.toml](../config.example.toml). Every path must be absolute with no `..` components, and unknown TOML keys are rejected (`deny_unknown_fields`).

### Core resident and Bridge settings

- `socket_path` and `database_path`: private resident Unix socket and SQLite file inside existing `0700` directories owned by `expected_uid`.
- `expected_uid`: numeric local UID owning the resident, private sockets, and private credential files (`0600`).
- `bridge_registration_socket`, `bridge_core_socket`, `bridge_credential_file`, `bridge_producer_id`, `bridge_audience`: explicit Agent Bridge endpoints and grants.
  - Provision the Pool producer in Bridge with `SelfActor` registration, its assertion audience, direct-address `Message` delivery with `KeepAll`, kinds `agent_pool` and `pool.chat-digest`, delivery scopes, and `modes` including `auto` (for ordinary member notices and digests), `message` (for owner and urgent notices), and `inject` (for urgent publication capability).
- `bridge_server_executable` and `bridge_server_sha256`: canonical absolute path and lowercase SHA-256 of the pinned Bridge server build.
- Optional tuning:
  - `notice_ttl_secs` (default `86400`, 24 hours): lifetime of newly frozen ordinary public Bridge publications. Urgent notices have no expiry.
  - `stall_threshold_secs` (default `1200`, 20 minutes): minimum idle time before Pool queues one automatic owner stall notice per idle episode in an addressed open chat.

### Optional Agent Run and Agent Quota settings

- `run_socket`: Agent Run service/operator socket. Omit if using only external Bridge participants.
- `run_peer_uid` (Linux only): opt-in cross-UID Run socket when OS permissions already grant access. Every path ancestor from `/` must be root- or peer-owned without group/other write, the immediate parent must deny other access, and the socket must be owned by `run_peer_uid` without other access or special bits.
- `quota_socket`, `quota_peer_uid` (Linux only when different from `expected_uid`), and `auto_resume` (default `true`): enables automatic recovery of quota-exhausted chat seats once Agent Quota reports fresh usable capacity for the seat's provider/model. Can also be disabled per pool with `auto_resume: false` on `pool_start`. Failure notices still work without Quota or with `auto_resume = false`.

### Optional Pool Chat v1 owner ingress and session binding (Linux only)

Configure `[owner_ingress]` and point `run_socket` at Run's operator socket to serve ordinary Run chat pools:

```toml
[owner_ingress]
path = "/run/agent-pool/owner.sock"
gid = 1000           # provisioned group; resident must belong to it
mode = 0o660         # optional: 0o660 (default) or 0o600
allowed_uids = [1001]
host_id = "example-host" # host ID from local Bridge adapter config

[owner_ingress.stores]
1001 = { claude-code = "claude-owner-store", codex = "codex-owner-store" }
```

- The parent directory (e.g. `/run/agent-pool`) must already exist, be owned by `expected_uid` or root, deny group/other write, and deny other access (e.g. `0750`). Pool does not create or chmod it.
- The resident UID (`expected_uid`) is excluded from `allowed_uids`. Every allowlisted owner can inspect and manage chat pools and read historical completions.
- To bind the calling Claude Code or Codex session automatically after `pool_start`, configure a `PostToolUse` hook (e.g. in Crew), substituting your binary path, socket path, and resident UID:

```toml
[[hooks]]
name = "agent-pool-owner-bind"
runtimes = ["codex", "claude"]
command = ["/absolute/path/to/agent-pool", "hook", "bind", "--owner-socket", "/run/agent-pool/owner.sock", "--server-uid", "<resident-uid>", "--harness", "codex"]
timeout = 5

[hooks.codex]
event = "PostToolUse"
matcher = "^mcp__agent[-_]pool__pool_start$"

[hooks.claude]
event = "PostToolUse"
matcher = "^mcp__agent[-_]pool__pool_start$"
command = ["/absolute/path/to/agent-pool", "hook", "bind", "--owner-socket", "/run/agent-pool/owner.sock", "--server-uid", "<resident-uid>", "--harness", "claude-code"]
```

Only the kernel UID that started the pool can bind it. An explicit `owner_address` passed to `pool_start` takes precedence. Repeating the same binding is idempotent. Before first bind, the resident queues the latest 20 owner messages and completion notices (plus add-members notices) and delivers them on bind.

### Optional observer grants

- `owner_observer_credential_file`: private `0600` token enabling full owner observation (`agent-pool observe --config ...`) and resident capacity/closed-pool diagnostics in `agent-pool doctor --config ...`.
- `[observer_socket]` (Linux only): second read-only socket admitted solely by kernel `SO_PEERCRED` (`allowed_uids`, 1–32 UIDs) for local hubs via `agent-pool observe --socket PATH --server-uid UID`. Excludes bindings, Run proofs, `managed_capacity`, `delivery_attention`, and `pin_recovery`.

### Optional managed attempt binding (Linux only, single UID)

Configure `[managed_run_reader]` and `[managed_run_transport]` only when running pinned same-UID managed attempt binding (P1/P2/P3). Both sections must agree on the route (`run_store_id`, `run_route_id`, `bridge_store_id`, `bridge_route_id`, `producer`). See [config.example.toml](../config.example.toml) and [architecture.md](architecture.md#managed-attempt-binding-p-context-and-p1) for `frontend_enabled`, `egress_enabled` (`producer_scope_prefix`), and `enrollment_enabled` (`managed_role`).

## Running the resident and MCP frontends

Start the resident as its own long-lived process (for example via systemd):

```sh
agent-pool serve --config /absolute/private/agent-pool/config.toml
```

The resident recovers stale sockets on startup via persistent `<socket>.endpoint-lease` files (waiting up to 3 seconds on contention), so systemd units do not need `ExecStartPre=rm -f pool.sock`. Frontend stdin EOF never stops or restarts the resident.

Configure the MCP frontend in the native host rather than invoking it from an arbitrary shell:

- **Pool Chat v1 owner frontend (Linux):**
  ```sh
  agent-pool mcp --owner-socket /run/agent-pool/owner.sock --server-uid <resident-uid>
  ```
- **Legacy / managed native-assertion frontend:**
  ```sh
  agent-pool mcp --config /absolute/private/agent-pool/config.toml
  ```

After upgrading the binary or resident, check for frontend/resident skew with:

```sh
agent-pool check-version --owner-socket /run/agent-pool/owner.sock --server-uid <resident-uid>
# or
agent-pool check-version --config /absolute/private/agent-pool/config.toml
```

Exits nonzero if versions differ or the resident is unreachable. Active MCP sessions also check the resident catalog on init and at most once per 30 seconds, sending a `tools/list_changed` notification and reconnect guidance on skew.

## Upgrades, backups, and re-pinning

### Database schema upgrades (current schema: v25)

1. **Upgrade Pool before upgrading Agent Run.** Chat pools require Run 0.33.0+; legacy managed pools continue working with older Run.
2. **Take a private, WAL-consistent SQLite backup before opening the store with a newer Pool** (using SQLite's backup API or an offline snapshot after stopping the resident).
3. Pool migrates schemas v1–v24 transactionally to **v25** on first open. Older binaries refuse newer schema versions (e.g. 0.1.5 refuses v18+; 0.2.0 refuses v19+; 0.2.3 refuses v20+).
4. Restoring a pre-upgrade backup loses subsequent admissions and Run pin release tokens.
5. **Protect database files (`pool.sqlite`, `-wal`, `-shm`), dumps, and backups as credential-bearing data** (schema v17+ stores private Run pin release tokens).

### History pin release and retention

New Run admissions request durable history pins (`retain_history: true`), including replaced members; closure does not release pins automatically, so long-lived pools can accumulate retained Run history. After closing a pool, call `pool_release_history` per member. Run 0.32+ returns a one-time release bearer token only on original admission; if a token is missing (legacy or recovered admissions), owner deliveries show the exact non-secret offline recovery inputs, and submitting `pool_release_history` with a fresh `request_key` after offline release confirms the released pin.

### Operator re-pin after service upgrades or credential rotation

The resident never silently adopts a changed executable path, SHA-256, or Bridge credential digest. If a running resident detects a stored pin mismatch, it logs once that `agent-pool repin` is required and refuses only the affected managed route while legacy/observer work continues.

To approve an upgrade or rotated Bridge credential:

1. Stop the Pool resident and wait for it to exit.
2. Install and start the upgraded Run and/or Bridge service, and update any rotated Bridge credential at its existing path.
3. Update `bridge_server_executable` / `bridge_server_sha256` (and `[managed_run_transport]` / `[managed_run_reader]` paths and digests if changed) in Pool's config.
4. Run:
   ```sh
   agent-pool repin --config /absolute/private/agent-pool/config.toml
   ```
5. Start the Pool resident again.

`repin` verifies canonical non-interpreter executables, hashes them on disk, authenticates the live peers and stores, and increments the pin generation while preserving prior pins for unresolved in-flight work. Keep old binaries/credentials if unresolved prior intents still need reconciliation.

## Delivery preflight and recovery

Delivery is implemented by the shared `agent-mcp-delivery` crate (consumer-tested via `cargo xtask test delivery`). Existing installation directories must already be private (`0700`); permissions are never silently changed. Keep bundle files, installation/launcher directories, and ancestors trusted and non-writable by other users.

Run recovery as the installation owner after confirming no installer is running:

- **`existing installation lock missing`**: `standalone/install.lock` was removed while releases remain. Confirm no old installer holds the inode, create an empty `0600` regular file at that path, and retry.
- **`existing installation is missing current`**: the `standalone/current` symlink is gone while releases exist. Restore it as a relative link to the trusted last active release (`ln -sfn releases/VERSION standalone/current`) from deployment/state records, then retry.
- **`retained executable lacks owner read or execute permission`**: verify the retained binary against its trusted manifest, restore owner read/execute bits, and retry.
- **`release predates the state schema already in use`**: a release with an older state schema ceiling than the active state cannot be activated.
- **Interrupted install leftovers**: uniquely named temporary directories under `standalone/` or the bin directory can be inspected and removed once all installers have stopped. Launchers are replaced only when they contain `# agent-pool managed launcher v1`, and the previous launcher is restored on failure.

## CI artifacts and release workflow

- **CI (`.github/workflows/ci.yml`)** runs `cargo xtask check` on Ubuntu 24.04 (`x86_64-unknown-linux-gnu`) and `macos-26` (`aarch64-apple-darwin`), plus `cargo deny --locked check`. It uploads 7-day candidate artifacts (`candidate-linux-x86_64`; `candidate-macos-aarch64` on `main` and manual dispatch). Candidates are not published releases or qualification evidence.
- **Release (`.github/workflows/release.yml`)** runs only by manual `workflow_dispatch` on an annotated version tag (`vX.Y.Z`) with explicit `targets`: `paired` (both macOS and Linux) or `linux-only` (Linux only; does not qualify macOS). The default `select-targets` choice is rejected, pushing a tag alone never publishes, and an existing draft/release is never overwritten.
- **Manifest names**: macOS uses `release-manifest.json`; Linux uses `release-manifest-x86_64-unknown-linux-gnu.json`.
- **Observing a release**: `cargo xtask release wait --repo DKotsyuba/agent-pool --tag v0.5.1 --commit <40-hex-sha> --target x86_64-unknown-linux-gnu` (omit `--target` for the macOS default).
- Legacy Run pools are not automatically migrated into Agent Pool; source checks never alter running services or legacy Run pool data.

## Opt-in live synthetic tests

Four `#[ignore]`d cross-project tests exercise live synthetic Agent Run fixtures (`src/integrations.rs` and `src/runtime.rs`) and are excluded from `cargo xtask check`:

- `live_synthetic_run_batch` — requires a disposable Run home under `TMPDIR` with a `.pool-synthetic-run` marker, a fake-engine broker with capacity 3, and `AGENT_POOL_SYNTHETIC_RUN_HOME`.
- `live_synthetic_pool_outbox` — same fixture with the Pool MCP catalog selected; exercises admission and test-only history release.
- `live_synthetic_run_receipt_and_status` — fresh empty fixture with both receipt/status methods and `AGENT_POOL_SYNTHETIC_RUN_FIXTURE_BINARY`.
- `live_synthetic_pool_replacement` — fresh fixture with the conditioned batch API and a synthetic global `agent-pool` MCP entry using `/bin/true`; run with `--nocapture` for synthetic IDs.

The caller owns starting, stopping, and cleaning up the synthetic fake broker even on failure or timeout.
