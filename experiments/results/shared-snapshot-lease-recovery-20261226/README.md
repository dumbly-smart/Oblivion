# Shared snapshot recovery probe: writer lease expiry

This bundle preserves one (trial count: 1) eleven-action schema-3 run from
clean source revision `fbe2fca57ef58e7d7cf56ac92f7754badf952dc5`. The raw report
is `evidence.json`; `SHA256SUMS` records its digest. It records the probe and
worker binary hashes, host, kernel, architecture, effective UID/GID and mount
filesystem/flags.

The probe used fresh private and shared roots under `/dev/shm` on one host. It
committed generation 1, gracefully restarted the witness, replayed the first
request, committed generation 2, acquired a live remote invocation lease, and
sent SIGKILL to witness B. Witness C opened the same SQLite database and
rejected immediate takeover while that lease remained active. After an
observed wait of 29,916,895 microseconds from the recovery polling start, C
granted a new lease. The exact checkpoint, both receipts, missing fresh
receipt, counter, two-object hash manifest, old-request replay, and missing
and tampered snapshot fail-closed fixtures then passed.

The old holder was still present in the probe process, but its renewal client
targeted B's dead, different loopback endpoint. The witness process was killed
after an acknowledged generation-2 commit; the lease holder itself was not
killed. This trial establishes one same-host observation that the persisted
30-second lease blocks takeover across process restart and that takeover
succeeds after expiry. It does not establish clock-fault safety, witness
database rollback resistance, in-flight commit recovery, storage failure,
power-loss durability, cross-host availability, or a reliability estimate.
The probe uses one host's `tmpfs`; it is not a performance sample. See
[the probe guide](../../../docs/SHARED_SNAPSHOT_VALIDATION.md).
