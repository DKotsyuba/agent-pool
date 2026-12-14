# Add members to an existing chat pool

`pool_add_members` is an owner-ingress MCP tool with the same kernel-authenticated
owner group authority as chat `pool_replace`. It applies to ordinary Run chats.
Legacy and managed pools retain their existing start tools. The input is
`{pool_id, expected_revision, request_key, members}`. Each ordered member uses
the `pool_start` shape `{assignment, spec}`. The Run spec supplies provider,
model, profile, workdir, and optional task and effort. The profile supplies the
role. Pool uses the same Run lineage naming policy as start and replacement.

A call accepts 1–20 members within the existing limit of 20 current seats,
including seats pending admission or join. One pending launch batch per pool
keeps Run admission ordered. Closed and completed chats refuse new requests.
The expected revision fences first execution. An authorized replay with the
same pool, key and ordered intent returns the original seats and their current
admission state, even after the pool revision advances or the pool closes.
Reusing a key for changed intent or another roster launch command conflicts.

A single transaction appends stable seats, records the reservation in history,
advances the revision once and freezes the exact Run batch. It commits all seats
together. The existing reconciler pins the Run store, retries uncertain
admission using the same key and installs only a complete correlated receipt.
Run's accepted seats can subsequently fail independently during execution.
A definitive Run refusal in an open, incomplete chat retires the whole added
group, releases its seat capacity and records the outcome. The same key still
resolves to that failed batch. Use a fresh key for a corrected request. Closure
stops new dispatches and any uncertain submission uses receipt-only recovery.

In an open, incomplete chat the resident retires an added group if Run admission
remains unconfirmed after ten minutes. The overview identifies pending addition
and shows `admission_expired` after retirement. The journal distinguishes a
never-submitted batch from an unconfirmed possible submission. Pool stops
retrying that batch and leaves any Run process management to the owner. A fresh
key can reserve seats again. On a closed or completed pool, a late definitive
refusal records history and preserves the final roster state. In a completed
pool this can leave a current seat with no Run admission.

Admission installs the same Run binding and lineage-derived name as
`pool_start`. The same launch prompt identifies the membership and instructs
the newcomer to read `pool_get` and call `pool_join` at the current revision.
New seats have ten minutes from recorded admission to confirm membership.
The resident retires seats still unjoined at that deadline, frees their
capacity and queues a finish notice for their Run agents. Joined seats stay
in the roster and can propose once all remaining current seats have joined.
Roster and overview include new seats from reservation onward.

A successful join records the member ID, name, role and a bounded assignment
summary in shared history and sends a short notice to joined peers. Join,
refusal and deadline notices also go to the pool's bound owner address.
If the address is still unbound, first binding enqueues all of those notices
alongside the latest 20 ordinary owner notices.

An open proposal retains its exact electorate, ballots, quorum and criteria
through addition and newcomer joins. Its original voters can finish the
vote and agreement records their ballots. A new or superseding proposal
requires every current seat to have joined, at which point each is eligible
to vote. An added seat sees when it is outside the open proposal's electorate.
Trying to vote on that proposal returns `not_in_electorate`.
This lets voters finish the agreement they started and makes the
membership change explicit for subsequent decisions. Existing notice intents
keep their original recipients. If consensus finishes during launch, pending
work switches to receipt-only recovery. Any newly confirmed late admission
receives the completion notice.

Replacement reuses a seat's slot. Addition appends after the highest current
slot, since expired seats can leave gaps. Future membership removal paths must
preserve the order and distinct slots of the surviving seats.

The owner catalog exports with `agent-pool contract export --owner`. The
repository gate checks it against `schemas/owner-tools.json`.
