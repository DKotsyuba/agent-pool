# Agent Pool documentation

Start with the [README](../README.md) for a high-level overview and quick start. Use the guides below for installation, configuration, APIs, and internal invariants.

## Guides and references

- [Setup and operations](setup-and-operations.md) — Linux and macOS support matrix, limits, installation (`install.sh`), configuration walkthrough, Pool Chat v1 owner binding, SQLite schema upgrades/backups, `repin`, delivery preflight/recovery, and CI/release workflows.
- [CLI and API reference](cli-and-api.md) — CLI commands (`serve`, `mcp`, `observe`, `hook`, `check-version`, `repin`, `doctor`, `contract`, `self-install`, `releases`), Pool Chat v1 owner/member MCP tools, legacy/managed MCP tools, and Owner Observer NDJSON API with examples.
- [Architecture](architecture.md) — Authoritative behavior truth source covering module boundaries, authority, transactions, delivery/recovery, consensus, formal completion ledger (P3-C), managed attempt binding (P1/P2/P3), observer protocols, and Pool Chat v1 internals.
- [Add members to an existing chat pool](add-members.md) — Detailed lifecycle, deadlines, electorate preservation, and error handling for `pool_add_members`.

## Standards and project files

- [MCP response standard](MCP_RESPONSE_STANDARD.md) — Normative `rust-minijinja-v1` presentation and error-handling profile.
- [Family contract summary](FAMILY_CONTRACT.md) — Core Rust family invariants and Pool Chat v1 wire summary.
- [Configuration example](../config.example.toml) — Commented reference configuration for resident, Bridge, Run, observer, managed transport, and owner ingress.
- [Security boundary](../SECURITY.md) — Trust model, local socket/file permissions, and vulnerability reporting.
- [Changelog](../CHANGELOG.md) — Release history, upgrade notes, and qualification evidence.
- [Agent instructions](../AGENTS.md) — Contributor map, `xtask` gates, test rules, and delivery constraints.
- [Agent skill](../skills/agent-pool/SKILL.md) — Short capability and boundary prompt for coding agents.
