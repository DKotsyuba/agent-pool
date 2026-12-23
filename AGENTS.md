# agent-pool — agent instructions

`rust-minijinja-v1` response profile. Read [docs/MCP_RESPONSE_STANDARD.md](docs/MCP_RESPONSE_STANDARD.md);
[docs/architecture.md](docs/architecture.md) is the behavior truth source.
[CLAUDE.md](CLAUDE.md) delegates directly to this file.

## Repository map and entry points

- **Workspace crates** (`Cargo.toml`):
  - `.` (`agent-pool` binary crate, `publish = false`, `autotests = false`)
  - `xtask` (`xtask/Cargo.toml`) — Rust-only developer, contract, packaging, and release automation (invoked via `.cargo/config.toml` alias `cargo xtask`).
  - Shared family crates pinned by exact commit rev in `Cargo.toml`: `agent-mcp-names`, `agent-mcp-presentation`, `agent-mcp-delivery`, `agent-mcp-xtask`, `agent-mcp-fs` (`DKotsyuba/agent-mcp-libs`), and `bridge-sdk` (`DKotsyuba/agent-bridge`).
- **Binary entry points (`src/`)**:
  - `src/main.rs` — CLI (`serve`, `mcp`, `observe`, `hook`, `check-version`, `repin`, `doctor`, `contract`, `self-install`, `releases`), stdio MCP `Handler`, `CURRENT_STATE_SCHEMA` (must stay in lockstep with `completion::SCHEMA_VERSION`).
  - `src/config.rs` — strict `#[serde(deny_unknown_fields)]` TOML loader, private file/socket/UID checks (`config.example.toml`).
  - `src/domain.rs`, `src/store.rs`, `src/store/chat.rs`, `src/store/chat_recovery.rs` — flat commands, views, and single-writer SQLite store (current schema v25 in `src/completion.rs`).
  - `src/runtime.rs`, `src/integrations.rs`, `src/peer_proof.rs` — resident supervisor, serial effect worker, Bridge/Run/Quota clients, Linux `/proc/PID/exe` peer proof.
  - `src/chat.rs`, `src/chat_recovery.rs`, `src/owner_hook.rs` — Pool Chat v1 (9 owner tools on Linux owner ingress, 7 member tools via Run relay, quota auto-resume, Crew `PostToolUse` owner-bind hook).
  - `src/managed_bridge.rs`, `src/managed_codec.rs`, `src/managed_egress.rs`, `src/managed_enrollment.rs`, `src/managed_ingress.rs`, `src/managed_run.rs`, `src/managed_session.rs`, `src/managed_state.rs` — P1/P2/P3 managed attempt binding, enrollment, egress, and re-pinning.
  - `src/completion.rs`, `src/completion_key.rs`, `src/completion_saga.rs`, `src/run_hold.rs`, `src/run_status.rs` — formal completion ledger (P3-C), per-store Ed25519 release keys, and Run status/hold clients.
  - `src/observer.rs`, `src/observer_socket.rs`, `src/service_catalog.rs` — owner observer NDJSON protocol, Linux group observer socket, and live frontend catalog/version probe.
  - `src/tools/mod.rs`, `src/response.rs`, `src/templates/*.j2` — authoritative Rust tool schemas (22 legacy/managed tools + derived chat catalogs) and strict embedded MiniJinja presenter.
- **Snapshots, tests, scripts, and skills**:
  - `schemas/tools.json` and `schemas/owner-tools.json` — exported snapshots checked by `cargo xtask contract check`; Rust is authoritative.
  - `tests/it/main.rs` — single integration-test binary combining `tests/delivery.rs`, `tests/installer.rs`, `tests/owner_hook.rs`, and `tests/protocol.rs`.
  - `install.sh` — single-binary-v1 shell bootstrap (checksum-verified download + `self-install`).
  - `skills/agent-pool/SKILL.md` — agent-facing capability boundary summary.

## Family metadata (`family.toml` and `.family/`)

- `family.toml` (at repository root) defines product identity (`agent-pool`), repository (`DKotsyuba/agent-pool`), env prefix (`AGENT_POOL_`), family standard (`1.0.0-rc.2`), response profile (`rust-minijinja-v1`), process/state/transport profiles, supported MCP revisions, candidate vs qualified targets (`x86_64-unknown-linux-gnu` qualified; `aarch64-apple-darwin` candidate), and release gating. It is embedded at compile time (`src/main.rs`) and enforced by `xtask`.
- `.family/origin.json` and `.family/baseline/` store template provenance and the three-way baseline used by `cargo xtask template diff` and `cargo xtask template upgrade --dry-run`. Leave managed files under `.family/` untouched unless running a reviewed template upgrade.

## Single workflow and checks

Set `TMPDIR`, `TMP`, `TEMP`, `CARGO_TARGET_DIR`, and `CARGO_BUILD_BUILD_DIR` to the approved project-specific scratch/build directories before running Cargo commands.

- **Inner loop**:
  - `cargo check -p agent-pool --all-targets --offline --locked`
  - `cargo nextest run -p agent-pool --offline --locked` (filter with `-E 'test(<name>)'` while iterating)
  - Focused suites: `cargo xtask test protocol`, `cargo xtask test delivery`, `cargo xtask test presentation`
- **Full non-mutating gate**: `cargo xtask check`
  - Runs `standard check`, `cargo fmt --all --check`, `cargo clippy --frozen --workspace --all-targets -- -D warnings`, `cargo nextest run --frozen --workspace --no-fail-fast`, `cargo doc --frozen --workspace --all-features --no-deps` (`RUSTDOCFLAGS="-D warnings"`), and `contract check` against `schemas/tools.json` and `schemas/owner-tools.json`.
  - `standard check` also runs `xtask/check-bridge-only.sh`, which refuses tracked code that writes text into an agent session without Agent Bridge; reviewed exceptions live in `bridge-only.allow`.
  - Requires `cargo-nextest`; set `XTASK_TEST_TMPFS=0` to keep test temporaries off tmpfs.
- **Supply-chain check**: `cargo deny --locked check` (configured in `deny.toml`).
- **Contract and tool scaffolding**:
  - `cargo xtask contract update` — explicitly refreshes `schemas/tools.json` and `schemas/owner-tools.json`.
  - `cargo xtask add-tool NAME --effect read|write|external-write --response entity|page|ack [--idempotent]` — adds a typed skeleton and fixture. Generated stubs stay unimplemented and release-blocking until reviewed and tested.
- **Test layout rules**:
  - Add every new `tests/*.rs` file as a module of `tests/it/main.rs` (`autotests = false` is enforced by `xtask`).
  - Any test acquiring `TEST_EXEC_HASH_LOCK` must be listed in the `exec-hash` override group in `.config/nextest.toml` (enforced by `xtask`).
  - Opt-in `live_synthetic_*` tests (`src/integrations.rs`, `src/runtime.rs`) stay ignored in `cargo xtask check` and require disposable fixtures under `TMPDIR`; callers own broker cleanup.

## Invariants

- Rust 2024, resolver 3, pinned toolchain (`rust-toolchain.toml` matches `rust-version`), committed `Cargo.lock`, `publish = false`, workspace lints (`unwrap_used`, `expect_used`, `print_stdout`, `dbg_macro`, `todo`, `unimplemented`, `unsafe_op_in_unsafe_fn`, `undocumented_unsafe_blocks` denied).
- No Python/Node scripting dependencies. No daemon/database without a product requirement.
- Normal MCP text uses strict embedded MiniJinja over small typed views; no raw JSON dumping.
- Preserve execution outcome, exact identifiers, pagination, and recovery even when rendering fails.
- `stdout` of `mcp` is protocol-only. Secrets never enter responses, logs, or diagnostics.
- Keep `src/completion.rs` (`SCHEMA_VERSION`) and `src/main.rs` (`CURRENT_STATE_SCHEMA`) in lockstep.

## Delivery, updates, and runbooks

- The product profile is resident + local SQLite state + `single-binary-v1`, as specified in [docs/architecture.md](docs/architecture.md).
- Package locally only from committed source: `cargo xtask package --out /abs/dir` and `cargo xtask package verify /abs/dir`.
- `cargo xtask release prepare VERSION` defaults to dry-run preview (`--apply` edits locally only) and never commits, tags, or pushes.
- The release publisher checks qualification, tag/source/run identity, `cargo-deny`, zero incomplete stubs, and actual payload bytes. Never flip qualification to make a pipeline green.
- No pruning, service restart, or host registration is implicit.
- Template updates (`cargo xtask template diff --from PATH`, `cargo xtask template upgrade --from PATH --dry-run`) are dry-run three-way plans; resolve conflicts through normal Git review.
- Do not claim native or host tests passed without evidence from those runs.
- **Runbooks and references**: [docs/index.md](docs/index.md), [docs/setup-and-operations.md](docs/setup-and-operations.md), [docs/cli-and-api.md](docs/cli-and-api.md), [docs/add-members.md](docs/add-members.md), [docs/FAMILY_CONTRACT.md](docs/FAMILY_CONTRACT.md), [SECURITY.md](SECURITY.md).
