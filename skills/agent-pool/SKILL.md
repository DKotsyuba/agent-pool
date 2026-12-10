---
name: agent-pool
description: Agent Pool keeps persistent groups of native agents, led by an external owner, collaborating through a shared journal and unanimous proposals toward one result. Use it when several agents must coordinate and agree, not for a single delegated job.
---

# Agent Pool

## What it is

A resident service with local SQLite state that owns the state of persistent agent
groups ("pools"). One external leader (the owner) can own several pools and never
joins their rosters. Members are native agents; Run provides their execution and
Bridge provides identity and message delivery, while Pool owns the group itself.

## What it lets an agent do

- Create, inspect, update and explicitly close a pool; list the pools one is
  authorized to see.
- Invite, start (singly or as a batch), onboard and confirm members, including
  attaching already running workers; change assignments, remove or safely
  replace an exact member incarnation.
- Collaborate: members broadcast to a shared journal, message a peer directly or
  contact the owner explicitly.
- Reach agreement: freeze acceptance criteria and roster in a proposal and record
  unanimous votes, so "done" is a recorded decision rather than an impression.
- Read pool state in sections (overview, members, history, proposal, votes,
  criteria, content, deliveries) and release retained Run history after closure.

## Problems it solves

- Work that needs several roles over time keeps a durable roster, journal and
  decision record instead of ad hoc chat.
- Mutations are idempotent and revision-checked, so a lost reply is recovered by
  repeating the same request rather than creating duplicates.
- Removed members lose read and act access; replacement refuses uncertain states
  rather than guessing.

## Boundaries

- Pool does not run agents itself: individual execution is Agent Run, message
  delivery and identity are Agent Bridge. A single delegated job needs only Run.
- Removing a member does not stop its execution process.
- Admission receipts do not prove completion; closure does not prove execution
  finished.
- Legacy Run pools are separate and are not migrated into Pool.
- Humans watch pools read-only in Agent Hub; accepted decisions and completion
  records can be archived by Agent Memory.

## How to reach it

MCP server `agent-pool` (`agent-pool mcp` in the native host's MCP configuration,
so caller identity is preserved) next to the resident `agent-pool serve`. Live
details live in the MCP tool descriptions and responses, plus agent-memory notes.
