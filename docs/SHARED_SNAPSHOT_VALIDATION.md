# Shared snapshot recovery probe

The `shared-snapshot-probe` example exercises the real `oblivion-server`
executor worker against a loopback mTLS witness child process and an
operator-selected shared snapshot directory. The shell wrapper builds the
server binary and the probe with Cargo's locked dependency graph, then invokes
the probe:

```sh
mkdir -p /mnt/oblivion-probe/shared /var/tmp/oblivion-probe/private
chmod 700 /mnt/oblivion-probe/shared /var/tmp/oblivion-probe/private
scripts/probe-shared-snapshots.sh \
  --shared-root /mnt/oblivion-probe/shared \
  --private-root /var/tmp/oblivion-probe/private \
  --report /var/tmp/oblivion-probe/evidence.json
```

Both roots must already exist as absolute, real directories. They must not
overlap. The report path must not already exist, and its parent must be
writable. The probe refuses a pre-existing `slot-probe-state-v1`; it creates a
new mode-0700 slot and does not reuse or overwrite existing shared data. Use a
new empty slot root for each run. The private root holds ephemeral mTLS
credentials, the witness database, and separate A/B worker-local state
directories. Restrict that root to the operator account.

The probe runs four actual worker stages:

1. Worker A performs a signed stateful invocation. The probe checks response
   counter 1, witness generation 1, exactly one published encrypted snapshot,
   and restored ORAM state containing counter 1.
2. It stops witness process A through a private pipe-EOF shutdown and requires
   a clean zero exit. It starts witness process B with a new PID, the same
   SQLite file, the same TLS identity, and the same master key. The database
   key is sent through a fixed versioned stdin bootstrap and held in zeroizing
   buffers; it is not passed in arguments or environment variables. The child
   reports its loopback port and PID in a fixed readiness frame. Before a
   worker starts, an authenticated mTLS request checks that the checkpoint,
   snapshot ID, secret handle, and stored receipt survived the process
   restart. Worker B then starts with a different private state directory and
   replays the original signed request. The probe checks byte-identical
   response, the same receipt generation and snapshot ID, and an unchanged
   shared object set.
3. A new signed request advances state through B. The probe checks response
   counter 2, generation 2, two retained snapshots, and restored ORAM state
   containing counter 2.
4. The probe acquires a second, idle remote invocation anchor to hold the
   writer lease. It then confirms witness B is alive, sends SIGKILL, and
   requires bounded reaping. The retained holder still targets B's endpoint
   and cannot renew against a different endpoint.
5. Witness C starts with a distinct PID, opens the same database using the
   same TLS identity and key, and rejects immediate lease takeover while the
   persisted lease remains valid. The probe polls for expiry (up to 40
   seconds), requires takeover to succeed after at least 25 seconds, then
   releases both the recovered lease and stale holder. This relies on the
   configured 30-second lease TTL.
6. Before replay, C must preserve the exact generation-2 checkpoint, secret
   handle, both receipt responses, absent fresh receipt, ORAM counter, and
   two-object manifest including hashes.
7. A newly started worker replays the original request through witness C. The
   probe checks the byte-identical original response, generation 2, and no
   rollback or object deletion. It repeats the exact continuity checks after
   replay.
8. A missing-object fixture contains only the historical generation-1 shared
   snapshot while the worker-local state directory contains a valid
   generation-2 copy. The worker must exit before readiness with the
   allowlisted missing-object cause. A healthy replay through the original
   shared root must still succeed afterward.
9. A tampered-object fixture contains a byte-flipped generation-2 shared
   object and a valid generation-2 worker-local copy. The worker must exit
   before readiness with the allowlisted integrity cause. Another healthy
   replay through the original shared root must still succeed afterward.

The two fault slots are created under the private run directory. The
operator-selected shared root is read as the source for fixture copies and is
not modified by fault injection. Before and after each failure, the probe
checks the witness checkpoint generation, snapshot ID and secret handle, both
stored receipt responses, absence of a fresh receipt, the original two-object
set, and restored ORAM counter. It does not export private stderr; a bounded
stderr buffer is used only to classify the expected cause. The fault observer
rejects timeout, signal termination, readiness output, zero exit, and an
unrelated failure.

The worker readiness and request/response pipe protocol have bounded waits;
the probe terminates and reaps a worker on failure. The loopback witness has a
shutdown guard. A failed run exits nonzero and writes a failure outcome when
the probe has successfully claimed the requested report path. The report is
created exclusively, so concurrent or repeated use of the same report name
cannot silently replace prior evidence.

## Evidence format

The current JSON report uses `schema_version: 3`. Older thread and graceful
process evidence bundles retain their original schema-1 reports; the
fail-stop-only bundle retains schema 2. The current
report records:

- Git revision and dirty-tree state, plus SHA-256 hashes for the probe and
  worker binaries.
- Host OS, kernel release, architecture, effective UID and effective GID.
- Filesystem type, mount ID, and only allowlisted mount flags.
- `topology: "same_host"`, parent PID, witness child PIDs, clean process exit
  codes, the witness process restart kind, and the SIGKILL observation
  (including whether witness B was alive, the requested/observed signal, reap
  status, and elapsed time).
- Eleven named actions: nine successful recovery stages and two fail-closed
  fault cases. They include elapsed microseconds, worker label, readiness or
  pre-ready EOF, process status, observed generation where applicable,
  Boolean assertions, and the successful stages' sorted object lists.
- Snapshot basenames, byte lengths, numeric UID/GID, permission bits, and
  SHA-256 hashes.
- Overall outcome and an allowlisted failure code.

It does not include raw filesystem paths, mount sources, credentials, anchor
handles, request payloads, or worker logs. Snapshot basenames and hashes are
still operational metadata: handle the report as internal deployment evidence
and avoid publishing it if those names are sensitive. The report is evidence
from one run, not a statistical estimate.

The clean-source graceful A-to-B process-restart run is preserved separately
in the [graceful process evidence bundle](../experiments/results/shared-snapshot-recovery-graceful-process-20261226/).
The schema-3 writer-lease expiry and idle B-SIGKILL to C-reopen run is
preserved in the
[lease-recovery evidence bundle](../experiments/results/shared-snapshot-lease-recovery-20261226/).
The earlier schema-2 idle B-SIGKILL to C-reopen run is preserved in the
[fail-stop process evidence bundle](../experiments/results/shared-snapshot-recovery-failstop-20261226/).
The earlier service-thread run remains in the separate
[thread evidence bundle](../experiments/results/shared-snapshot-recovery-thread-20261226/).

## Scope and cleanup

A successful run proves only that this sequence worked for the observed
single-host filesystem, local process boundary, and recorded binaries. The
SIGKILL occurs only after the generation-2 commit is acknowledged and the
witness is idle; the kernel, filesystem, and storage cache remain alive. This
tests process death followed by SQLite reopen, not an in-flight SQLite
transaction or a witness restart while a worker is paused after snapshot
publication and before anchor commit. The schema-3 lease scenario separately
checks that a persisted lease blocks immediate takeover and permits takeover
after expiry, but it does not combine that lease sequence with the paused
commit-window worker. Power loss, storage failure, and crash durability also
remain untested. A `tmpfs` result is not
evidence about disk persistence. A local directory is not evidence about NFS,
SMB, FUSE, cross-host visibility, UID mapping, crash durability, network
partitions, storage restart, or concurrent-host behavior.
The probe checks one missing-object and one single-byte integrity-failure
fixture. It does not inject arbitrary storage deletion races, permission
changes, or network failures. Those require separate disposable fixtures and
explicit deployment evidence.

The probe leaves its shared slot and private run directory in place. This is
deliberate: shared snapshot storage is append-only while workers are active,
and a probe failure must not trigger automatic deletion of possibly current
state. After confirming that the probe's witness and all workers have stopped,
an operator can remove the unique `slot-probe-state-v1` directory and matching
private `probe-*` run directory. Do not remove shared snapshots while any
worker for that slot may still be running. Keep the JSON report separately if
it is part of the experiment record.

The underlying process-isolated executor is not a TEE. This probe checks
recovery behavior; it does not establish hardware-backed confidentiality,
cryptographic audit, anti-rollback against witness database restoration, or
production readiness. See [the shared snapshot contract](REMOTE_SHARED_SNAPSHOTS.md),
[security assumptions](SECURITY_ASSUMPTIONS.md), and [threat model](THREAT_MODEL.md).
