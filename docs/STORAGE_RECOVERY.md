# ORAM checkpoints and recovery

`FileBackend` provides real bounded bucket storage, and `PathOram::checkpoint`
provides a durable authenticated snapshot containing both encrypted buckets and
the trusted controller state needed to recover them. A bucket file alone cannot
be reopened as a valid controller. Freshness requires the latest checkpoint
handle from independently protected trusted storage.

## APIs

- `FileBackend::create(path, &config)` creates a new fixed-size ciphertext file
  and rejects existing paths. `open(path, &config)` validates its exact size.
  Bucket reads and writes validate the index and fixed length before allocation
  or I/O. `sync_all()` explicitly flushes the working bucket file.
- `PathOram::checkpoint(path)` scans and authenticates every bucket, verifies
  placement/uniqueness and controller bounds, encrypts the complete image, and
  atomically publishes it. It returns `TrustedCheckpoint` after the snapshot
  file and its containing directory have both been synchronized.
- `PathOram::checkpoint_anchored(path, snapshot_id, anchor)` reads the current
  anchor record, rejects a handle whose generation differs from this
  controller, publishes a checkpoint, then asks the adapter to atomically
  compare-and-swap the opaque snapshot identifier and new secret handle. IDs
  use only ASCII letters, digits, `.`, `_` and `-`. Use a new immutable snapshot
  path and matching ID for each generation. A failed
  definite CAS leaves an unanchored snapshot that can be discarded; the live
  controller generation remains retryable. The `CheckpointAnchor` trait is an
  integration contract, not an anchor implementation. Its backend must provide
  durable rollback-resistant secret storage, per-store identity binding, and
  unambiguous atomic CAS results. It must persist the snapshot ID and key-bearing
  handle as one record. If a remote operation has an ambiguous result,
  reload and reconcile the anchor before any retry or acknowledgment.
- `PathOram::restore(path, &trusted_checkpoint, backend)` requires an external
  trusted handle, checks exact length/digest/version/generation, authenticates
  the snapshot, validates its geometry and controller state, authenticates all
  buckets and verifies placement, uniqueness and nonce bounds. Only then does
  it populate the supplied backend and return a controller. Backend write
  failure returns an error and no controller; discard that partial backend and
  retry from the same authenticated snapshot into a fresh backend.
- `RecursiveOram::checkpoint`, `checkpoint_anchored` and `restore` are the same
  operations for the recursive position-map store, in `738631163`, `ced77d480` and
  `c39b46878`. The worker uses this store only when `OBLIVION_ORAM_STORE=recursive`
  is set (opt-in, not the default). Both stores use one copy of the
  `checkpoint_anchored` publication rules. See
  [Recursive store snapshots](#recursive-store-snapshots).
- `TrustedCheckpoint::generation()` and `snapshot_digest()` expose public
  identifiers. `to_secret_bytes()` exports an 88 byte **secret** handle into a
  zeroizing buffer; `from_secret_bytes(bytes)` imports it with fixed length and
  size bounds. Handle Debug is redacted. Do not log exported bytes.

Normal `PathOram::new`, `read`, `write`, `config` and backend access interfaces
remain compatible. A normal successful write updates the live store; it does
**not** promise persistence across a controller crash. Only an externally
published checkpoint establishes a recoverable point. Existing poisoned
controllers cannot checkpoint; recover from an earlier trusted checkpoint.

## Cryptography and nonce lifetime

Each checkpoint attempt generates a fresh OS random 256 bit key and uses
RustCrypto ChaCha20Poly1305 once with the all-zero 96 bit nonce. No public API
accepts a reusable snapshot encryption key. A failed attempt discards its key;
retrying generates a different key. The trusted handle holds this key, an exact
snapshot length, SHA-256 digest and generation. The snapshot header is 32 bytes:
`OBLSNAP1`, little endian u64 generation, u64 plaintext length, eight reserved
zero bytes. The whole header is authenticated as associated data; the encrypted
body ends with its 16 byte authentication tag.

The encrypted body contains configuration, bucket AEAD key, next nonce,
per-bucket versions, position map, stash contents and maximum stash size,
followed by all encrypted buckets. Bucket nonces must have their prescribed
zero prefix, be unique within the tree, and be below the saved next nonce.
Versions and bucket addresses remain bound by each bucket's AEAD.

Recovery always generates a **new bucket key** and re-encrypts the complete tree
before returning a controller. It preserves versions, position map, stash and
logical contents. The new key starts a new nonce domain with sequential nonces;
the original key is used only for decryption during recovery. This is necessary
because the pre-crash controller may have written under the old key after its
last checkpoint. Simply restoring an old next-nonce counter would reuse nonces.
Repeated recovery from a valid handle also gets fresh keys. OS entropy and
single-owner controller execution are required; restoring live controller RAM
snapshots while retaining keys/counters is outside this model.

### Recursive store snapshots

`RecursiveOram` snapshots have the same header, one-use snapshot key and 88 byte
handle format, with the tag `OBLRSNP1` in place of `OBLSNAP1`. Each store's
`restore` rejects the other's snapshot with `Authentication`
(`path_snapshot_is_rejected_by_recursive_restore_and_the_reverse`, `a0595e8e8`).
The handle does not say which store it belongs to. There is no conversion.

- The body holds the configuration, each level's key, next nonce, root version
  and stash, the top map, and every sealed bucket. Its exact layout is in the
  [checkpoint design](RECURSIVE_ORAM_CHECKPOINT_DESIGN_20261227.md#2-checkpoint-format).
- One audit (`56b9a0db0`) runs before a checkpoint is sealed and before restore
  writes anything. It checks the buckets, the stash and the position map together.
- Restore gives every level a new key and restarts its nonce counter
  (`restore_round_trip_preserves_state`, `c39b46878`).
- A failed bucket read or audit poisons the controller and publishes nothing
  (`checkpoint_corrupted_bucket_poisons_and_publishes_nothing`). A failed file
  publication does not poison it (`checkpoint_failed_publication_keeps_generation`).
- An image over 256 MiB is refused before any bucket is read
  (`checkpoint_rejects_oversized_image`). `RecursiveOram::new` has no such limit,
  so a caller must check that its geometry can be checkpointed.
- The library's anchored tests (`ced77d480`) use an in-memory anchor.
  `recursive_anchor_restart_restores_state` (`dcd6ead3c`) uses the local anchor
  service across a restart. The recursive store has not been tested with the mTLS
  anchor service, and a backend write failure during its restore has no test.

**Worker setting.** `OBLIVION_ORAM_STORE` selects the store that the worker
checkpoints and restores (`f179f6aec`). Unset or `path` means `PathOram`, the
default. `recursive` means `RecursiveOram`. Any other value stops the worker before
readiness. `recursive_durable_worker_survives_restart` (`b11b22cbf`) restores a
recursive snapshot in a new worker process, with the local anchor.

Changing the setting is not a migration. If the anchored snapshot was written by
the other store, the worker exits before readiness and leaves the snapshot and the
anchor record unchanged (`mode_mismatch_path_snapshot_refuses_recursive`,
`mode_mismatch_recursive_snapshot_refuses_path`). Setting the original value again
opens the same state. To start in the other mode, use a new state directory with a
new remote slot, or with a new local anchor database, because local mode uses one
fixed slot.

This format has had no independent cryptographic review.

## Publication and crash ordering

Checkpoint publication writes a randomly named temporary file in the target
directory, calls file `fsync`, renames it onto the requested path, then calls
containing-directory `fsync`. Temporary files are removed on errors before
rename. On Unix they are created with mode 0600. Filesystem support for durable
rename and file/directory synchronization is required. This is a local file
protocol, not a transaction across an external trusted anchor service.

An application that needs to acknowledge durable operations must implement this
ordering (the anchored helper covers only snapshot/handle publication):

1. Finish the writes and checkpoint into a **new, unique snapshot path**. Retain
   the prior snapshot and its trusted handle until the transition commits.
2. Durably and atomically publish the new handle and snapshot identifier to an
   external trusted storage/anchor service, using serialization or compare and
   swap to enforce one owner and the latest generation.
3. Acknowledge those operations only after that trusted publication succeeds.
   Older snapshots may then be retired according to the application's policy.

A crash before step 2 leaves the previous trusted checkpoint authoritative;
unacknowledged writes can be lost. A crash after step 2 recovers the new image.
An uncertain anchor publication requires querying that trusted service before
further acknowledgement or recovery. The library intentionally supplies no
anchor service or acknowledge-after-checkpoint wrapper. A local counter or file
next to the snapshots remains rollbackable and cannot serve as the external
trust anchor.

If rename succeeds but directory synchronization fails, checkpoint returns an
error and no new handle. The target image may have changed despite that error.
If an application overwrites its only snapshot before publishing its new handle,
a crash or anchor failure can leave an image/handle mismatch that **fails
closed** and cannot recover that image. New immutable snapshot names and
retaining the prior checkpoint avoid losing the last committed recovery point.
The caller must never silently choose an older handle when the latest anchor
and snapshot disagree.

Supplying the latest trusted handle rejects older, mixed, partial, modified or
truncated snapshots, including otherwise valid older ciphertext. **Rolling back
both the trusted handle and snapshot is not solved.** Preventing that requires
hardware monotonic state or an external service that resists rollback. AEAD
alone establishes authenticity, not freshness. Storing the secret handle next
to the snapshot in the same untrusted filesystem provides no rollback resistance.
The generation is checked against the trusted handle; it is not itself a
monotonic hardware counter.

## Bounds, overhead and leakage

The complete encrypted checkpoint is limited to 256 MiB, including header,
controller metadata and bucket ciphertext. Configurations near the separate
256 MiB bucket-storage cap may therefore be unable to checkpoint. A size failure
occurs before allocating the complete image. Working bucket files also obey
validated Config bounds; snapshots with a mismatched or excessive file length
are rejected before their payload allocation. Restore decodes only authenticated
and bounded dimensions and validates the entire state before backend mutation.

Checkpoint performs a full-tree read, snapshot encryption and full-image file
write. Recovery reads/authenticates the complete image and original tree, then
re-encrypts and writes the complete tree. Both are intentionally observable
maintenance phases and must be excluded from normal invocation trace claims.
They are linear in tree size and are synchronous; no latency bound is claimed.
Full-image buffers, validation maps, stashes and an optional memory backend can
consume several times the checkpoint size in RAM. This prototype favors clear
atomic recovery boundaries over incremental checkpoint efficiency.

**Snapshot length.** A `PathOram` snapshot grows by 8 bytes plus the block size
for each block in the stash (`encode_checkpoint` in `src/oram/recovery.rs`), so
its length reveals stash occupancy. Recursive snapshots pad the stash, so their
length depends only on the configuration
(`checkpoint_length_is_independent_of_stash`, `738631163`).

**Leaf reuse after restore.** Restore keeps every block's leaf, in both stores.
If the old controller accessed a block after the checkpoint and the restored one
accesses it again, both read the path of the same saved leaf. A storage observer
of both sessions can link the two accesses. For `PathOram` this follows from the
code: `restore` keeps the position map
(`restore_preserves_maps_versions_stash_and_rotates_keys_before_encrypting`), and
an access reads the path to the stored position. A recorded test
(`pathoram_restore_retains_observed_leaves`, `docs/ORACLE_OBSERVATIONS_20261227.md`)
observed identical bucket read sequences across a restore for 256 of 256 comparisons
at N = 64. The leaf is inferred from the bucket indices, since the position map is
private. A planner probe at N = 1,024 (200 of 200) is still not reproduced. Drawing new leaves during restore would remove this and
is not implemented for either store.

Untrusted storage can still deny availability. These APIs do not provide remote
attestation, process isolation, multi-writer coordination, transactional external
side effects, exactly-once invocation acknowledgements, or a hardware TEE.
