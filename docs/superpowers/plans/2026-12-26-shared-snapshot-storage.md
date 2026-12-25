# Shared Snapshot Storage Implementation Plan

> **For agentic workers:** execute each task as a small tested change; preserve the established commit-and-push workflow.

**Goal:** Let a remote-mTLS replacement worker restore the exact authenticated ORAM snapshot named by the witness from an operator-provided shared directory.

**Architecture:** Keep worker-local state and checkpoint staging private. Publish the encrypted snapshot into a per-slot shared POSIX directory using a synced temporary file and atomic no-replace hard link, then commit the witness record. Shared storage is append-only for workers because lease fencing does not fence delayed filesystem deletes. Restore uses the record's exact object path and the existing `PathOram::restore` authentication checks.

**Tech Stack:** Stable Rust, std filesystem APIs, existing Path ORAM checkpoint format, existing remote mTLS anchor and integration test harness.

**Spec:** `docs/superpowers/specs/2026-12-26-shared-snapshot-storage-design.md`

## Global Constraints

- The remote witness and its checkpoint handle remain trusted; ordinary WASM or Rust isolation is not a TEE.
- Snapshot ciphertext must be authenticated against the witness-protected digest and one-use key.
- Only remote mTLS workers may configure the shared snapshot root.
- Shared filesystem atomicity, `fsync`, common permissions, and read-after-write behavior are deployment assumptions.
- Keep the local-anchor path and its existing snapshot behavior intact.

## Review Focus

- A worker must not publish a witness reference before the complete snapshot is durable; test replacement recovery after a real commit.
- A same-name object must not be overwritten with different bytes; test immutable publication against a conflicting second publication.
- A missing or changed anchored object must fail closed through existing restore checks; retain and exercise recovery integrity coverage.
- A lease-expired worker must not delete a successor's object; shared storage remains append-only during worker operation.
- A separate local state directory must not affect snapshot lookup; run the existing mTLS worker lifecycle with distinct local directories.

---

### Task 1: Immutable shared snapshot publication helper

**Files:**

- Create `crates/oblivion-server/src/snapshot.rs` for shared-directory validation and immutable publication.
- Modify `crates/oblivion-server/src/lib.rs` to register the private module.
- Test in `crates/oblivion-server/src/snapshot.rs`.

**Interfaces:**

- `SnapshotStore::shared(root: &Path, slot: &str) -> Result<Self>` requires an existing absolute root and existing real `slot-{slot}` directory.
- `SnapshotStore::publish(&self, snapshot_id: &str, staged: &Path) -> Result<PathBuf>` returns the immutable object path or fails on a content conflict.
- `SnapshotStore::object_path(&self, snapshot_id: &str) -> Result<PathBuf>` validates IDs before constructing a path.
- `SnapshotStore::copy_to_private_staging(&self, snapshot_id: &str, staging_dir: &Path) -> Result<PathBuf>` returns a private, bounded copy for authenticated restore.
- Shared stores have no deletion operation.

- [ ] Write a unit test that publishes bytes then rejects a different payload under the same ID while preserving the original.
- [ ] Run that test and confirm it fails because `SnapshotStore` is not implemented.
- [ ] Implement bounded copy to a unique shared-filesystem temporary file, sync it, use no-replace hard link for publication, and sync the directory.
- [ ] Run the unit test and confirm it passes.
- [ ] Add a test for a matching existing object being idempotently accepted and for rejecting an unsafe ID.
- [ ] Run the snapshot helper test module.

### Task 2: Wire shared snapshots into the remote worker

**Files:**

- Modify `crates/oblivion-server/src/pipeline.rs`.
- Modify `crates/oblivion-server/tests/pipeline.rs`.

**Interfaces:**

- Add optional `OBLIVION_SHARED_SNAPSHOT_DIR` to remote mTLS config.
- Keep a local staging directory separate from the snapshot store's per-slot directory.
- Checkpoint to local staging, publish before anchor commit, restore by anchored snapshot ID, and prune only after successful commit.

- [ ] Adapt the existing remote durable worker test to set the shared root, use a different local state directory for each worker process, and inspect snapshots under the per-slot directory.
- [ ] Run the focused test and confirm it fails because the configuration is ignored or restore cannot find the prior worker's snapshot.
- [ ] Implement configuration validation and pipeline wiring; reject use of shared snapshots without complete remote mTLS settings.
- [ ] Run the focused lifecycle test and confirm real state recovery and receipt replay work.
- [ ] Preserve shared objects after rejection, indeterminate commit, and worker restart; no live worker may prune the shared store.
- [ ] Run relevant server and anchor tests.

### Task 3: Document deployment contract and verify

**Files:**

- Modify `README.md`, `docs/ANCHOR_SERVICE.md`, `docs/SECURITY_ASSUMPTIONS.md`, `docs/IMPLEMENTATION_STATUS.md`, and `docs/NEXT_STEPS.md`.
- Update `docs/EXPLANATION.md` if the environment and state lifecycle need cross-reference.

- [ ] Document setup, prefixed per-slot layout, required filesystem behavior, append-only retention, and operator permissions.
- [ ] State that local multi-process evidence does not verify remote filesystem semantics or high availability.
- [ ] Run `cargo fmt --all --check`, focused tests, `cargo test --locked --workspace -- --test-threads=1`, and `cargo clippy --locked --workspace --all-targets -- -D warnings`.
- [ ] Commit and push the tested implementation and documentation in small commits.
