# Shared snapshot recovery probe: idle witness SIGKILL

This bundle preserves one (trial count: 1) eight-action schema-2 run from clean source
revision `4b95b2ecafc148877e01f3c5909110a0c5e3217d`. The raw report is
`evidence.json`; `SHA256SUMS` records its digest. The report marks the source
tree clean and records the probe and worker binary SHA-256 values.

The command was run through `scripts/probe-shared-snapshots.sh` with fresh
`--shared-root`, `--private-root`, and `--report` paths below a unique
`/dev/shm/oblivion-failstop.*` directory. Host OS, kernel, architecture,
effective UID/GID, and mount filesystem/flags are preserved in the report.

The probe used fresh private and shared roots under `/dev/shm` on one host.
All eight actions passed: worker A committed generation 1; witness B reopened
the same SQLite database and key and replayed A's request; B committed
generation 2; idle B was confirmed alive and killed with SIGKILL (signal 9),
then reaped; witness C reopened the same database and key with a distinct PID
and verified the exact checkpoint, both receipts, absence of a fresh receipt,
counter, and two-object manifest including hashes; the old request replayed
through C without changing that state; and missing-object and tampered-object
fixtures failed closed with healthy replays afterward.

This is one local functional run, not a performance sample or reliability
estimate. The SIGKILL occurred after the generation-2 commit was acknowledged
and while the witness was idle with no active request. The kernel, filesystem, and storage cache
remained alive. This result does not test an in-flight transaction, power loss,
storage failure, active-lease takeover, network filesystem behavior, or
cross-host recovery. `tmpfs` process-reopen success is not disk durability
evidence. See [the probe guide](../../../docs/SHARED_SNAPSHOT_VALIDATION.md).
