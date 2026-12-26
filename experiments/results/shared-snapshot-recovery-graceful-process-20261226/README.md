# Shared snapshot recovery probe: witness process restart

This bundle preserves one six-action run of the operator probe from clean
source revision `e11b7b0f85d6a845ec4fb5a5dbed9a69ba550bb9`. The raw versioned
report is `evidence.json`; `SHA256SUMS` records its digest.

The probe used fresh, separate roots under `/dev/shm`:

```sh
scripts/probe-shared-snapshots.sh \
  --shared-root /dev/shm/<run>/shared \
  --private-root /dev/shm/<run>/private \
  --report /dev/shm/<run>/evidence.json
```

All six actions passed: A committed counter 1, B replayed after a graceful
witness process restart, B committed counter 2, the old request replayed
without rollback, a missing current snapshot failed closed despite a valid
private copy, and a tampered current snapshot failed closed despite a valid
private copy. Each fault was followed by a healthy replay. The report records
two witness child PIDs and clean exit code 0 for both processes. B reopened the
same SQLite database with the same key and verified checkpoint/receipt
continuity before starting its worker.

This is one local `tmpfs`, same-host functional run. It is not a performance
sample or a reliability estimate. It does not establish disk crash durability,
abrupt crash behavior, NFS/SMB/FUSE semantics, separate-host recovery, or
network-failure handling. See the probe guide for the full scope.
