# Remote writer leases and fencing

Updated 2026-12-02. This document describes the remote SQLite witness lease
used by TlsInvocationAnchor and TlsCheckpointAnchor. It is a deployment
coordination mechanism for one checkpoint slot. It does not turn a normal
executor process into a TEE and does not make remote runtime storage
multi-host.

## Why a lease accompanies checkpoint CAS

A checkpoint generation CAS rejects a second writer only when it tries to
publish. Two workers can otherwise load the same checkpoint, execute against
independent in-memory ORAM controllers, and create conflicting next states.
The witness now grants one expiring writer lease per slot. Each successful
lease acquisition has a monotonically increasing fencing token. Every remote
checkpoint CAS and atomic invocation receipt/checkpoint commit must present the
current holder ID and fencing token. The witness checks them inside the same
SQLite IMMEDIATE transaction that changes checkpoint state or stores an
invocation receipt. A superseded or expired token cannot publish, even if its
expected checkpoint generation would otherwise match.

The token is not authentication. The witness first validates the mTLS client
certificate and its exact slot grant. The holder ID is a fresh 16-byte value
from the operating-system RNG; the fencing token is a positive SQLite-range
integer. Both are coordination fields inside the authenticated TLS request.

## Protocol and state transitions

The remote anchor wire envelope is protocol version 5. Version 4 and older
peers fail closed; upgrade the remote worker and witness together. The local
Unix anchor protocol is unchanged.

For each TlsInvocationAnchor or TlsCheckpointAnchor instance:

1. The client creates a fresh holder ID and requests a lease for its configured
   slot.
2. If no unexpired holder exists, the witness grants a token. If a holder is
   active, acquisition returns WriterLeaseAlreadyActive.
3. The client renews every 10 seconds. The witness permits renewal only when
   the slot, holder ID, token and unexpired lease all match.
4. Checkpoint CAS and invocation commit carry that same holder ID and token.
   The witness validates the lease and the checkpoint generation atomically
   with publication.
5. A successful drop attempts release. If the process crashes before release
   reaches the witness, the row remains until its 30-second expiry. If the
   release commits but its reply is lost, the lease is already available to a
   replacement even though the dropping client cannot confirm that outcome.
6. When an expired or released lease is taken over, the witness increments
   the token. Old-token renewals and state-changing requests are rejected;
   authorized read-only requests remain reads. Token counters and lease rows
   persist in SQLite across witness process restarts.

Lease acquisition fails quickly when another holder is active. The runtime
does not wait or retry startup until the old lease expires. A deployment
supervisor must retry worker startup after a crash. Normal graceful shutdown
attempts to release the lease; a witness that receives the release allows
immediate replacement.

The SQLite schema is version 5. writer_lease stores the slot, fencing token,
holder ID and expiry. witness_clock stores a persisted high-water mark for
the wall-clock time used by lease operations. An expired-lease rejection also
commits the newly observed high-water mark, so a later backward clock step
cannot revive a lease whose expiry the witness already observed.

## Enforced scope

The fence is enforced for:

- Remote TlsCheckpointAnchor::compare_and_swap.
- Remote TlsInvocationAnchor::commit, including receipt replay.

It is not applied to remote SSE journal or registry catalog CAS operations,
local Unix anchor calls, raw direct AnchorDatabase calls, storage-server
operations, or other executor side effects. Existing checkpoint-generation
CAS remains in place in addition to the lease fence. Read-only checkpoint and
receipt queries do not mutate anchored state; clients use their local lease
guard to fail closed after renewal loss.

The invocation pipeline publishes a successful response only after the
witness accepts the receipt/checkpoint transaction. That ordering is what
prevents a fenced worker from acknowledging its uncommitted ORAM state.
Arbitrary external effects performed by guest code or host integrations are
not rolled back or fenced by this anchor transaction.

## Clock, witness, and storage assumptions

The independent witness and its SQLite database are trusted. The witness must
provide serialized durable SQLite transactions, preserve its current database,
protect its master key, and use a clock that does not make unobserved forward
and backward jumps. The stored high-water mark prevents backward movement
after a lease operation has observed and committed a later time. It cannot
detect time that passes while the witness receives no request. A forward clock
jump can expire a lease early and reduce availability. A backward jump can
delay expiry until the clock catches up. Restoring an old witness database
rolls back lease counters, clock high-water state, receipts and checkpoints;
there is no hardware monotonic counter or remote replication.

The lease serializes authority to publish to one witness slot. It does not
replicate or locate snapshot files. Runtime snapshots remain in
OBLIVION_ANCHOR_STATE_DIR on each worker host. A replacement host cannot
restore the current ORAM state unless it can access the exact snapshot named
by the witness. An opt-in same-host shared-snapshot prototype exists (see [shared snapshots](REMOTE_SHARED_SNAPSHOTS.md)). Cross-host storage, multi-host recovery,
network partitions, and broader process failover are not evaluated here.

The 30-second lease is a bound for this prototype, not a measured service
availability target. The renewal loop has a 10-second interval and uses the
remote client's bounded five-second connection/I/O timeout. If the lease is
lost, writes fail closed; the adapter does not reacquire a token because its
in-memory ORAM may be stale. Restart and reload from the witness checkpoint
before continuing.

## Tests

Focused checks use a controllable witness timestamp for expiry, renewal,
takeover, stale fencing, clock rollback after observed expiry, and SQLite
reopen persistence. mTLS tests verify one active invocation writer, release on
drop, failed startup on an untrusted or unavailable witness, checkpoint
recovery, invocation receipt replay, and a stale invocation token rejected by
the real SQLite request handler.

Run:

    cargo test --locked -p oblivion-anchor -- --test-threads=1

These tests establish behavior of this implementation under the test witness
and clock. They are not a proof of lease safety under clock faults, database
rollback, malicious witness behavior, host compromise, or arbitrary external
side effects.

## Witness process kill tests (2026-12-26)

`crates/oblivion-anchor/tests/witness_commit_crash.rs` runs the real
`oblivion-anchor-remote` binary built with `test-failpoints`. It pauses at two
points around the final SQLite COMMIT of an invocation receipt, then sends
SIGKILL. It checks the client result and state after restart. Evidence here is
limited to a local witness process killed by SIGKILL. It says nothing about
power loss, kernel or filesystem failure, or separate hosts. Release binaries
built without the feature contain no failpoint strings.
