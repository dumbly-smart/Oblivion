# Shared snapshot recovery probe: local tmpfs run

This bundle preserves one run of the operator probe from source revision
`cdc7cce38a08eabcb8e78541c6bf387b40ca3ac8`. The source tree was clean when
the probe recorded provenance. The raw versioned report is in `evidence.json`.

The command used separate new roots under `/dev/shm`, with a new report path:

```sh
scripts/probe-shared-snapshots.sh \
  --shared-root /dev/shm/<run>/shared \
  --private-root /dev/shm/<run>/private \
  --report /dev/shm/<run>/evidence.json
```

The recorded filesystem is `tmpfs`; topology is `same_host`. All four worker
actions passed: A commit, witness restart and B replay, B's next commit, and
replay of A's old request after state advanced. This is one functional smoke
run, not a performance sample or reliability estimate. It does not establish
disk crash durability, network-filesystem semantics, separate-host recovery,
or behavior under injected storage/network failures. The probe guide lists
the exact scope and cleanup rules.
