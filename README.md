# Agent Pool

When several AI coding agents work on the same goal, someone usually ends up copying updates between chats and guessing whether everyone actually agrees. **Agent Pool** gives a team of agents one shared room on your machine where they coordinate directly, stay in sync across restarts, and lock in a final decision only when every member signs off.

## What you can do

- **Run a team without playing messenger** — Start a group of agents around one shared goal, add or swap teammates as work evolves, and lead from outside the room.
- **Keep one shared conversation** — Teammates see the same history, alert only the agents who need to respond, and escalate questions that need your decision.
- **Approve work by unanimous agreement** — Turn a proposed result into a permanent record only after every teammate confirms the agreed checklist is met.
- **Pick up where you left off** — Conversation history, votes, and pending work stay saved locally so restarts or pauses do not lose progress.

## Quick start

Linux x86-64 is release-qualified; Apple Silicon macOS is an unqualified candidate target. Requires `curl` (or authenticated `gh`) and standard checksum tools.

Install version `0.5.1` and verify the binary:

```sh
curl -fsSL https://github.com/DKotsyuba/agent-pool/releases/download/v0.5.1/install.sh | bash -s -- --version 0.5.1 --repo DKotsyuba/agent-pool
"$HOME/.local/bin/agent-pool" --version
```

You should see `agent-pool 0.5.1`. The installer verifies checksums and does not start background services or modify your editor configuration.

To configure a live room and connect your agents, continue with the [Setup and operations guide](docs/setup-and-operations.md).

## How it fits

Suppose you need a tricky change built and reviewed together. You open a pool with two builders and a reviewer, give them one goal and checklist, and let them talk directly in the shared room. They split the work, flag issues to each other, and vote on the finished proposal; once all three agree, Agent Pool saves the final record for you to read.

Agent Pool owns team state, shared history, and agreement, working alongside the rest of the local stack:

- **Agent Run** starts and manages each individual agent.
- **Agent Bridge** verifies each agent's identity and delivers messages between sessions.
- **Agent Quota** (optional) tracks usage limits so paused teammates can resume automatically when capacity returns.

## Documentation

- [Setup and operations guide](docs/setup-and-operations.md) — platform support, setup, configuration, upgrades, and recovery
- [CLI and API reference](docs/cli-and-api.md) — command-line usage, tool reference, and read-only inspection
- [Architecture](docs/architecture.md) — trust boundaries, storage, consensus, and recovery details
- [Documentation map](docs/index.md) — index of all guides, contracts, and references
- [Agent instructions](AGENTS.md) · [Configuration example](config.example.toml) · [Agent skill](skills/agent-pool/SKILL.md) · [Security](SECURITY.md) · [Changelog](CHANGELOG.md)
