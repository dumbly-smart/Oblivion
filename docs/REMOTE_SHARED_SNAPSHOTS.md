# Shared snapshots for remote invocation workers

**Status:** implemented as an opt-in same-host filesystem prototype in commit
`702e1c987`. Tests exercised replacement workers with distinct local state
directories and a witness restart on the current host filesystem. This does
not verify NFS, SMB, FUSE, or cross-host deployment behavior.

## Purpose

The remote mTLS witness stores the current ORAM checkpoint ID and its protected
checkpoint handle. The worker stores the encrypted checkpoint bytes. With a
worker-local snapshot directory, a replacement process can recover on the
same host, but a process on another host cannot find those bytes. The optional
shared-snapshot mode lets replacement workers in one witness slot read and
publish checkpoint objects through an operator-provided shared POSIX
directory.

This mode does not replicate the witness database, make the witness highly
available, or turn a Rust process into a hardware TEE.

## Configuration

The worker keeps `OBLIVION_ANCHOR_STATE_DIR` local to its host. That directory
contains private checkpoint staging files and must remain restricted to the
worker account. `OBLIVION_SHARED_SNAPSHOT_DIR` is an additional absolute path
to an existing shared root. It is only intended to be accepted together with
all six `OBLIVION_INVOCATION_ANCHOR_MTLS_*` settings and without
`OBLIVION_ANCHOR_SOCKET`.

The root must already exist. Create one real, non-symlink child directory per
anchor slot, named `slot-<slot>`. For example, slot `server-state-v1` uses
`/srv/oblivion-snapshots/slot-server-state-v1`. The prefix makes even a slot
named `.` or `..` an ordinary child name. The root and per-slot directory must
be mounted at the same logical path on every worker. Do not point two separate
witness deployments at the same snapshot root.

The operator must configure ownership and permissions so all authorized
workers for the slot can read and publish files while unrelated identities
cannot. Published objects are created with mode 0600, so workers on different
hosts need compatible effective UID ownership mapping; shared group membership
alone does not grant access to these files. The runtime does not change
permissions on the operator's shared mount. Each worker's
`OBLIVION_ANCHOR_STATE_DIR` remains separate and private.

Example configuration:

```sh
OBLIVION_ANCHOR_STATE_DIR=/var/lib/oblivion/worker-a \
OBLIVION_SHARED_SNAPSHOT_DIR=/srv/oblivion-snapshots \
OBLIVION_INVOCATION_ANCHOR_MTLS_ADDRESS=10.0.0.5:7443 \
OBLIVION_INVOCATION_ANCHOR_MTLS_SERVER_NAME=witness.example \
OBLIVION_INVOCATION_ANCHOR_MTLS_SLOT=server-state-v1 \
OBLIVION_INVOCATION_ANCHOR_MTLS_CA_PEM=/etc/oblivion/witness-ca.pem \
OBLIVION_INVOCATION_ANCHOR_MTLS_CLIENT_CERT_PEM=/etc/oblivion/worker-cert.pem \
OBLIVION_INVOCATION_ANCHOR_MTLS_CLIENT_KEY_PEM=/etc/oblivion/worker-key.pem \
cargo run --locked -p oblivion-server -- executor-worker /var/lib/oblivion/run
```

For a replacement worker, set a different local state directory while
mounting the same shared root and using the same witness slot. The example
shows the configuration shape; the host-local integration tests do not verify
the semantics of a network-mounted filesystem.

## Publication and recovery order

The lifecycle is:

1. The worker loads the latest checkpoint ID and handle from the witness.
2. It selects exactly `<shared-root>/slot-<slot>/<snapshot-id>.snapshot`.
3. It stages a bounded private copy and calls `PathOram::restore` with the
   witness handle. Restore checks length, digest, snapshot format, and AEAD
   authentication before using the saved state.
4. For a new invocation, the worker writes a new encrypted checkpoint in its
   private local state directory.
5. It copies the complete file to a unique temporary file on the shared
   filesystem and syncs it. An atomic no-replace hard link publishes the final
   immutable name; the shared directory is synced before the witness is asked
   to commit the new ID and handle.
6. The witness atomically commits the response receipt and checkpoint
   reference. A replacement worker then uses that exact new object.

The checkpoint bytes are encrypted by the existing Path ORAM checkpoint code.
The witness-protected handle binds the ID's object to its generation, byte
length, digest, and one-use decryption key. A matching object name with
different bytes is a publication conflict; a changed, truncated, missing, or
stale object must fail restore. The worker must not fall back to a local file
when shared mode is configured.

Shared storage is append-only while workers run. The lease fences witness
transactions but cannot fence a delayed filesystem delete after a worker's
lease expires. Therefore live workers do not prune shared objects, including
after a failed or uncertain witness commit. This leaves historical snapshots
and may leave an orphan if publication succeeded before a crash or before the
first witness commit. If the witness has no checkpoint but slot objects exist,
startup remains fail-closed. Inspect and remove an orphan only while all
workers for the slot are stopped and after checking the current witness record.
Keep the object referenced by the current witness record.

## Security properties and limits

The shared filesystem is untrusted for object confidentiality and integrity.
Snapshot data is already encrypted, and the current witness handle supplies
the digest and key needed for restore authentication. Storage can still delete
or withhold an object and prevent service. Hard-link publication prevents a
cooperating publisher from overwriting an existing name; it does not stop a
privileged storage administrator from changing directory entries or file
contents.

Shared-storage observers can see snapshot IDs, approximate sizes, write
timing, and accumulated historical volume. The worker-to-witness mTLS channel
does not hide these filesystem observations. Snapshot creation still writes a
full ORAM checkpoint synchronously, so checkpoint cost and timing are visible.

The operator must provide atomic no-replace hard links, durable file and
directory `fsync`, read-after-write consistency, stable directory traversal,
and shared worker permissions. A local test with multiple processes using one
host directory only exercises that host filesystem. It does not verify NFS,
SMB, FUSE, network partitions, cross-host crash behavior, or high availability.
Do not describe remote-worker recovery as deployment-supported until it has
been checked on the intended filesystem and deployment.

The witness remains trusted with checkpoint handles and freshness. Restoring
an old witness database can roll back checkpoint references. Process isolation
and Wasmtime are not TEEs; a host administrator can inspect worker memory and
keys. Arbitrary external function side effects remain outside the atomic
receipt/checkpoint transaction. See [remote writer leases](REMOTE_WRITER_LEASES.md),
[the threat model](THREAT_MODEL.md), and [security assumptions](SECURITY_ASSUMPTIONS.md).

## Verification record

The implementation commit is `702e1c987`; overlap-preflight fix commit
`fa62f21a7` rejects nested private/shared paths and symlink aliases before
creating or chmodding directories. Nine snapshot helper tests cover same-ID
collision and idempotence, slot isolation, root and slot symlinks, object
symlinks, tampered and missing objects, overlap, and preflight rejection of
missing nested paths and symlink aliases. The full server suite passed after
the fix: library 2, binary 18, `epoch_sweep` 4, and pipeline 25 tests. One
isolated epoch test failed under competing Dense VM load, passed on retry, and
the complete server suite then passed. Server Clippy passed after the fix.
The full workspace test/Clippy, formatting, and diff checks passed for the
implementation commit before the fix; no post-fix full-workspace run is
claimed. The integration uses actual remote-mTLS replacement-worker recovery
with distinct local state directories and a witness restart.

The full command was:

```sh
TMPDIR=/dev/shm OBLIVION_TEST_TEMP_ROOT=/dev/shm/oblivion-shared-snapshot-tests \
  cargo test --locked --workspace -- --test-threads=1
```

All displayed suites passed; one existing million-operation ORAM stress test
remained intentionally ignored. Full workspace warning-denied Clippy passed:

```sh
TMPDIR=/dev/shm cargo clippy --locked --workspace --all-targets -- -D warnings
```

Formatting and `git diff --check` also passed. These checks ran on the current
host filesystem only.
