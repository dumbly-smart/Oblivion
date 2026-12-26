# Shared snapshot recovery probe: local tmpfs run

This bundle preserves one run of the operator probe from source revision
`20c8ddeec` (full revision in `evidence.json`). The source tree was clean when
the probe recorded provenance. The raw versioned report is in `evidence.json`.

The command used separate new roots under `/dev/shm`, with a new report path:

```sh
scripts/probe-shared-snapshots.sh \
  --shared-root /dev/shm/<run>/shared \
  --private-root /dev/shm/<run>/private \
  --report /dev/shm/<run>/evidence.json
```

The recorded filesystem is `tmpfs`; topology is `same_host`. The witness
service thread restarted against the same database file and key. All six
actions passed: A commit, B replay, B's next commit, old-request replay,
missing-current-object rejection despite a valid private copy, and
tampered-current-object rejection despite a valid private copy. Both fault
cases were followed by healthy replay and state-invariant checks. This is one
functional smoke run, not a performance sample or reliability estimate. It
does not establish disk crash durability, network-filesystem semantics,
separate-host recovery, or behavior under injected network failures. The
probe guide lists the exact scope and cleanup rules.
