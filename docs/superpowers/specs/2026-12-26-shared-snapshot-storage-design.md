# Shared Snapshot Storage Design

## Intent

Allow a replacement remote-mTLS invocation worker with a different private
`OBLIVION_ANCHOR_STATE_DIR` to restore the exact ORAM checkpoint named by the
remote witness. This closes the current gap between remote checkpoint fencing
and worker-local snapshot files.

## Goals

- Keep each worker's runtime state and checkpoint staging files private and
  local.
- Allow workers for one remote anchor slot to read and publish snapshots in
  one operator-provided shared directory.
- Publish a completed snapshot before the witness can commit its reference.
- Never overwrite a snapshot object after publication.
- Preserve `PathOram::restore` checks for size, digest, snapshot format, and
  AEAD authentication against the handle returned by the trusted witness.
- Keep the existing local-anchor behavior unchanged.

## Non-goals

- Providing filesystem replication, high availability, or witness failover.
- Proving NFS, SMB, FUSE, or object-store semantics from a local filesystem
  test.
- Protecting availability when storage deletes or withholds an object.
- Adding a new snapshot RPC protocol to the witness.
- Making the worker process a TEE.

## Approaches

1. **Operator-provided shared POSIX directory (selected).** Workers publish
   encrypted snapshot files into a per-slot directory. This reuses the
   existing checkpoint format and authenticated witness handle, with no new
   network protocol. It requires the shared filesystem to provide atomic
   no-replace hard links, file and directory `fsync`, read-after-write
   consistency, and common worker permissions.
2. **Chunked mTLS snapshot RPC.** This would centralize objects at the witness
   service and avoid mounting storage on workers. It adds upload/download
   state, request limits, cleanup, and durability semantics to the witness
   protocol, so it is a separate implementation project.
3. **External object storage.** This introduces a provider/API dependency and
   requires a separate review of object versioning and conditional-write
   semantics. It is outside this increment.

The shared-directory approach is an engineering extension, not a claim that
arbitrary network filesystems satisfy its contract.

## Storage and publication contract

`OBLIVION_SHARED_SNAPSHOT_DIR` names an existing absolute shared root and is
accepted only with remote mTLS invocation-anchor settings. Each slot uses a
child directory named `slot-<slot>`; the prefix prevents values such as `.`
and `..` from becoming path traversal. The per-slot directory must already
exist and must not be a symlink. Each worker keeps
`OBLIVION_ANCHOR_STATE_DIR` local and mode-restricted; checkpoint generation
first writes there, then copies into a unique temporary file on the shared
filesystem. The temporary file is synced before an atomic no-replace hard link
publishes `<snapshot-id>.snapshot`. The shared directory is synced after
publication. Existing object names are accepted only when the existing bytes
match the staged bytes; otherwise publication fails closed. The shared store is
append-only for workers. Worker-side cleanup is unsafe because a delayed worker
can resume after its lease expires and prune a newer worker's object. Reclaim
old objects only in an offline maintenance window after all workers have
stopped and the current witness record has been checked.

The witness checkpoint record remains the authority for snapshot ID, key,
generation, digest, and size. A worker commits a checkpoint/receipt only after
the shared object is published. On restore, the worker selects exactly the
object named by the witness and lets `PathOram::restore` authenticate it. A
missing, altered, truncated, or stale object fails restore. The witness never
receives plaintext ORAM contents or the snapshot AEAD key from the filesystem;
the key remains inside the existing witness-protected checkpoint handle.

The per-slot writer lease serializes witness publication for remote workers,
but it cannot fence a filesystem delete performed after the witness call. A
snapshot object remains in shared storage when a commit is rejected,
indeterminate, or interrupted. Objects written before the first witness
checkpoint can leave an orphan; startup preserves the existing fail-closed
behavior when objects exist but the witness has no checkpoint. An operator
must inspect and remove such objects offline before retrying initialization.

## Trust and failure assumptions

The shared filesystem is untrusted for confidentiality and integrity. Snapshot
contents are already encrypted; the witness-held digest and AEAD handle detect
modification and substitution. The filesystem can still deny service. The
operator must provision the same shared root at the same logical location for
all replacement workers, restrict it to authorized worker identities, and
provide the listed POSIX durability and consistency behavior. Shared object
names, approximate sizes, write times, and retained historical volume are
visible to storage observers. Local tests can
exercise separate worker processes using one directory on the current host;
they cannot establish correctness for a remote filesystem implementation.

The witness, its SQLite state, master key, and lease clock remain trusted under
the current model. Restoring an old witness database can still roll back the
checkpoint reference. A normal Rust process is still not a TEE.

## Acceptance evidence

- A remote-mTLS worker publishes a real ORAM checkpoint into the shared
  per-slot directory and successfully commits its witness reference.
- A replacement worker with a different local state directory restores that
  checkpoint and continues stateful invocation correctly.
- Invocation receipt replay returns the stored response without creating a
  second snapshot.
- A same-name different-content publication fails without changing the
  original object.
- Workers never delete shared snapshots, including after a definite or
  indeterminate witness failure.
- Existing workspace tests, formatting, and lint checks pass.
- Documentation states that same-host tests do not verify network filesystem
  semantics or high availability.
