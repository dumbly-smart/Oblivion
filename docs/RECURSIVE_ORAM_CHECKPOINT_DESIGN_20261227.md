# Recursive ORAM checkpoint, restore and opt-in runtime use

Status: design and plan only, dated 2026-12-27, written against `6d5ca4f44`.
Nothing here is implemented. No independent cryptographer has reviewed it. Sizes
are calculated from the layouts below unless a line says otherwise. The
[status update](#status-update-2026-12-27) at the end replaces this paragraph and
records what has been built since.

It covers the class (a) part of O11: checkpoint, restore and an opt-in runtime
mode for `RecursiveOram`. It extends
[RECURSIVE_ORAM_DESIGN.md](RECURSIVE_ORAM_DESIGN.md), whose symbols (N, B, S, K,
M_i, L_i, P_i) are reused, and follows [STORAGE_RECOVERY.md](STORAGE_RECOVERY.md).

**Expected benefit.** The runtime uses N = 8 and B = 64, where K = 0: there is no
map level. Accounted trusted bytes would go from 800 to 656, and bytes per access
from 2,528 to 2,656. The worker also checkpoints after each new invocation, which
buffers the whole image. This mode therefore exercises the integration. It does
not lower the worker's peak memory.

## 1. The gap

| Runtime need | `PathOram` | `RecursiveOram` today |
| --- | --- | --- |
| Checkpoint | `checkpoint(path)` | None |
| Restore | `restore(path, &trusted, backend)`, rekeys | None; a controller that exits loses its store |
| Anchored publish | `checkpoint_anchored(path, id, anchor)` | None |
| Generation counter | `checkpoint_generation` | None |
| Bucket key kept for export | `bucket_key` | Only inside the cipher object; the seed is dropped |
| Geometry accessors | `config()` | None public |
| Host adapter | `BlockStorage` impl in `oblivion-exec/src/host.rs` | None |
| Worker use | Concrete type in `pipeline.rs` | None |
| Size cap | `Config` rejects storage over 256 MiB | None. `new` accepts N = 2^18, B = 256 (about 592 MB), which could not be checkpointed |
| Whole-state check | Tree, stash and position map | `check_tree` ignores the stash and never compares a block's leaf with its map entry |

The last row matters most. A checkpoint must not seal, and a restore must not
accept, state that violates the controller's invariants. The current
`check_invariants` is too weak for that, so step 4 replaces its core.

Poisoning on access already matches: any error after the argument checks poisons
the controller. One difference stays. `PathOram` returns zeros for a lost block;
`RecursiveOram` returns `Integrity`. Never-written blocks read as zeros in both.

### Poisoning rules for the new operations

These copy `PathOram`.

| Event | Result | Poisons? |
| --- | --- | --- |
| Checkpoint on a poisoned controller | `Poisoned`, no storage I/O | Already poisoned |
| Image over 256 MiB | `Configuration`, before any read or allocation | No |
| Generation exhausted | `Exhausted` | No |
| Bucket read, authentication or audit failure | The typed error; nothing published | Yes |
| Randomness or file publication failure | Error; generation unchanged | No |
| Anchor definitely refused | Error; generation reset to the previous value; retry allowed | No |
| `AnchorCommitUnknown` | Error; restore from the latest anchor | Yes |
| Any restore failure | Error, no controller; discard the partial backend | Not applicable |

## 2. Checkpoint format

### File

| Part | Bytes | Content |
| --- | ---: | --- |
| Header | 32 | `OBLRSNP1`, generation `u64`, plaintext length `u64`, eight zero bytes |
| Body | plaintext length | ChaCha20-Poly1305 ciphertext of the plaintext below |
| Tag | 16 | Authentication tag |

Only the magic differs from `OBLSNAP1`. Integers are little-endian. As in
`PathOram`, each attempt draws a fresh 32-byte key from the OS, uses it once with
the all-zero nonce, and authenticates the whole header as associated data. A
retry draws a new key. The complete file is limited to `MAX_SNAPSHOT_BYTES`.

The tag `OBLRSNP1` also fixes Z = 4, eight leaves per map block, the 64-entry top
map limit, the `oblivion/rec-oram/v1` domain strings and the bucket layout.
Changing any of these needs a new tag.

### Plaintext

| Part | Bytes |
| --- | ---: |
| Configuration: blocks, block bytes, stash limit, each `u64` | 24 |
| For each level 0 to K: key 32, next nonce 8, root version 8, largest stash 8, stash count 8 | 64(K + 1) |
| For each level 0 to K: stash slots, padded to min(S, M_i) slots | sum of min(S, M_i) x (8 + P_i) |
| Top map, `u32` leaves | 4 M_K |
| Sealed buckets, all levels, in the store's global index order | sum of (2 L_i - 1) x (44 + 4(8 + P_i)) |

A stash slot uses the bucket slot encoding: address `u32`, leaf `u32`, payload.
Used slots come first in ascending address order. Unused slots are
`0xFFFFFFFF`, leaf 0, zero payload; anything else there is an `Integrity` error.

| N | B | Recursive snapshot bytes | `PathOram` snapshot bytes, empty stash |
| ---: | ---: | ---: | ---: |
| 8 | 64 | 5,724 | 5,060 |
| 2^10 | 64 | 753,252 | 671,556 |
| 2^14 | 64 | 11,852,312 | 10,747,716 |
| 2^18 | 64 | 189,365,772 | 171,966,276 |
| 2^18 | 256 | 592,042,764, over the limit | `Config` rejects it |

### Why each field is needed

| Field | Without it |
| --- | --- |
| Configuration | The geometry, and so every later length and bound, is unknown. K, M_i and L_i are derived, never stored |
| Level keys | The saved buckets cannot be opened |
| Next nonces | Saved bucket nonces cannot be bounded. They are never used to encrypt after restore |
| Root versions | Bucket freshness has no trusted starting point; every other bucket version comes from its parent |
| Largest stash | A private diagnostic, saved so that restore does not hide past occupancy |
| Stash contents with leaves | Blocks held only by the controller are lost, or lose their placement |
| Top map | The top-level blocks cannot be found |
| Sealed buckets | The data and lower map levels are lost |

All of these come from one moment and are covered by one handle. Anchoring only
root versions is not enough, as the earlier design states.

**Stash padding is a deliberate difference.** A `PathOram` snapshot grows by
8 + B bytes per stash block, so its length reveals stash occupancy, which the
earlier design calls private. An unrecorded scratch run confirmed this: N = 1,024
and B = 64 gave 671,556, 671,628 and 671,700 bytes for 0, 1 and 2 stash blocks.
The new format's length depends only on configuration. `PathOram` is not changed
here.

### Trusted handle

Reuse `TrustedCheckpoint` and its 88-byte export unchanged: `OBLTRST1`,
generation, snapshot length, SHA-256 digest, snapshot key. The digest covers the
header, so it also commits to the store type. Giving a handle to the wrong
`restore` fails with `Authentication` at the magic check. This keeps the anchor
wire format, witness database and `CheckpointAnchorRecord` unchanged. The cost is
that a handle does not name its store type; only the file does.

The handle stays secret. Its holder can decrypt any matching snapshot it can
read. The snapshot holds the bucket keys, so that holder can also open live
buckets the same controller seals later, until a restore changes the keys.
`PathOram` has the same property. The witness is already trusted with snapshot
confidentiality for this reason.

### Audit

One audit runs before a checkpoint is sealed, before restore writes anything, and
in `check_invariants`. For each level it checks that:

1. every bucket opens at the version its parent gives, starting from the root;
2. leaf buckets have zero child versions, and each parent's version equals the
   sum of its children's versions;
3. every address and leaf is in range, every tree block lies on the path to its
   own leaf, and no address repeats across tree **and stash**;
4. stash count <= largest stash <= min(S, M_i);
5. each map entry (or top-map entry) is assigned exactly when its child block
   exists, and then equals the child's leaf. Entries past M_(i-1) are unassigned;
6. all root versions are equal.

For an image, it also checks that each bucket nonce has a zero prefix, is below
the saved counter and is unique in its level. Checks 2 and 6 catch bugs. The
security argument does not rest on them.

### Checkpoint order

1. Reject a poisoned controller, then compute the exact size and reject one over
   the limit.
2. Encode the trusted state. Read every bucket once, in global index order, and
   check its length.
3. Audit the encoded image, not a second read of the backend.
4. Encrypt, digest and publish with the existing `atomic_publish`.
5. Advance the generation and return the handle.

The buffer is allocated with 16 spare bytes, as in `PathOram`, so adding the tag
does not reallocate and leave an unerased copy.

### Restore order

1. Check length, digest, header and tag against the handle.
2. Decode the configuration with the same bounds as `new`. Require the exact
   plaintext length before allocating from any decoded value.
3. Decode the trusted state and audit all buckets under the old keys. Nothing has
   been written yet.
4. Draw one new 32-byte seed and derive all level keys with the existing HKDF
   domains. Set every nonce counter to 0.
5. Re-encrypt each bucket's unchanged plaintext at its unchanged version. Write
   in global index order, which a fresh `MemoryBackend` requires.
6. Return the controller with the handle's generation.

| State | On restore |
| --- | --- |
| Bucket keys, every level | **New.** The old controller may have written after the checkpoint, so the saved counters may already be used under the old keys |
| Nonce counters | **Restart at 0**, safe only because the keys are new |
| Snapshot key | New at the next checkpoint attempt |
| Versions, leaves, top map, stash, contents | Preserved |

### What replay can and cannot do

With the latest handle, held outside attacker control, restore rejects older,
mixed, truncated or modified snapshots, and snapshots of the other store type.
After a restore, buckets sealed by the old controller, or by an earlier restore
of the same snapshot, fail because the keys differ. Within a session the existing
parent-version rule applies.

An attacker can still:

- **Roll back both the handle and the snapshot.** Restore then succeeds on old
  state. A witness or local anchor database that is rolled back has the same
  effect. This is the same limit as `PathOram`; nothing here improves it.
- Delete or withhold snapshots, or cause failures.
- See snapshot length, the generation and the time of each checkpoint or restore.
- Run two controllers from one handle, if it also controls who may restore. The
  anchor's compare-and-swap lets only one publish the next generation. It does
  not undo the storage accesses the other already made.
- **Link accesses across a restore.** See below.

**Leaf reuse after restore.** Path ORAM's argument needs each leaf to be revealed
once. Restore preserves leaves. If the old controller accessed block a after the
checkpoint, and the restored one accesses a again, both read the same path at
every level. A storage observer of both sessions can link them, and one that can
cause crashes can cause this. `PathOram` has the same behavior: a recorded test
(`docs/ORACLE_OBSERVATIONS_20261227.md`) saw identical bucket read sequences across a
restore for 256 of 256 comparisons at N = 64. A planner probe at N = 1,024 is not
reproduced.

The worker's protected class reads and writes all eight blocks in a fixed order,
so logical addresses there are already public. Library callers have no such
protection. Version 1 keeps the behavior, to match `PathOram`, and documents it
in the API. The fix is to give every block a new leaf and rebuild the trees
during restore. That is separate work and should cover both stores.

## 3. Opt-in integration

`OBLIVION_ORAM_STORE` selects the worker's store. Unset or `path` means
`PathOram`; `recursive` means `RecursiveOram`. Any other value, including empty
or non-Unicode, fails before readiness. The setting is trusted deployment
configuration, like the existing anchor settings.

| Crate | Change |
| --- | --- |
| `oblivion-store` | New `src/recursive/checkpoint.rs`. Shared snapshot helpers extracted from `oram/recovery.rs`. New `RecursiveOram` methods: `blocks`, `block_bytes`, `checkpoint`, `checkpoint_anchored`, `restore` |
| `oblivion-exec` | `impl<B: Backend + Send> BlockStorage for RecursiveOram<B>` |
| `oblivion-server` | New `src/worker_store.rs`; `pipeline.rs` uses it in place of the concrete type |
| `oblivion-anchor` | No source change, one new test |

**Use an enum, not a new public trait.** `BlockStorage` already lets the executor
use either store. Only the worker also needs `restore`, which is a constructor,
and trace draining from a concrete backend. A two-variant enum private to the
server covers both and keeps every `match` exhaustive:

```rust
pub(crate) enum StoreKind { Path, Recursive }
pub(crate) enum WorkerStore {
    Path(PathOram<MemoryBackend>),
    Recursive(RecursiveOram<MemoryBackend>),
}
// new(kind), restore(kind, path, &trusted), checkpoint(path), backend_mut(),
// and impl BlockStorage, each delegating to the active variant.
```

Inside `oblivion-store`, a `pub(crate)` trait gives one shared
`publish_anchored` function access to the generation, the poison flag and
`checkpoint`. One copy of the compare-and-swap rules is safer than two.

**Switching modes is not a migration.** If a slot's anchored snapshot was made by
the other store, restore fails and the worker exits before readiness, leaving the
snapshot and anchor as they were. There is no detection, conversion or fallback.
A new mode needs a new slot and state directory.

**What stays on `PathOram`:** the worker default, `oblivion-harness`, the
measurement examples, `shared-snapshot-probe` and all recorded evidence. The
`OBLSNAP1` bytes do not change.

**Observer.** Bucket sizes differ (332 bytes against 316 at N = 8), so an observer
can tell which store is in use. The mode is public. Existing attack results cover
`PathOram` only and do not carry over.

## 4. Ordered steps

Each step is one commit. Run the step's focused test first, then:

    G1  cargo fmt --all --check
    G2  cargo clippy --locked --workspace --all-targets -- -D warnings
    G3  cargo test --locked --workspace -- --test-threads=1

G2 rejects unused non-test code, so a step must not add a private helper that only
a later step uses. "Haiku" marks mechanical work; "Judgment" needs the planner or
an equivalent reviewer. If a Haiku step needs a choice this table does not make,
stop and ask.

| # | Files | Change | Proof | Gates | Who |
| ---: | --- | --- | --- | --- | --- |
| 1 | `store/src/oram/recovery.rs`, tests only | Pin the current format before touching it | New `path_snapshot_layout_is_pinned`: N = 8, B = 64 gives length 5,060 + 72 x stash blocks, and header bytes match magic, generation, length and zeros | G1-G3 | Haiku |
| 2 | `store/src/oram.rs`, `oram/recovery.rs` | Extract `pub(crate)` helpers: `seal_snapshot(path, tag, generation, plain)` and `open_snapshot(path, tag, &trusted)`; make `Decoder`, `put`, `validate_nonce` `pub(crate)`. `PathOram` calls them | Step 1 test and `tests/recovery.rs`, both unmodified | G1-G3 | Judgment |
| 3 | `store/src/recursive.rs` | Move `seal`, `open`, `decode_header` and slot decoding from the controller to `Level`. Add public `blocks()` and `block_bytes()` | `tests/recursive.rs` unmodified, plus an accessor test | G1-G3 | Haiku |
| 4 | `store/src/recursive.rs` | Add the audit from section 2 as one function over a bucket source. `check_invariants` uses it; it now reads in index order | Unit tests that build bad state: stash block also in tree, map entry with wrong leaf, assigned entry with no block, broken parent sum. The existing replay test still passes | G1-G3 | Judgment |
| 5 | `store/src/recursive/checkpoint.rs`, `recursive.rs` | Keep each level's key in `Zeroizing`; add the generation field, size calculation, encoding and `checkpoint(path)` | Lengths match the section 2 table for N = 8 and 2^10, and are equal for different stash counts; checkpoint reads each bucket once and writes none; oversize gives `Configuration` without poisoning; a corrupted bucket poisons and publishes nothing | G1-G3 | Judgment |
| 6 | same | `restore(path, &trusted, backend)` | Unit test: versions, top map, stash and contents preserved, every level key changed, each counter equals its bucket count, two restores get different keys. Oracle test across K = 0, 1 and 2 (N = 8, 300, 1,024) with writes, restore, more writes, second checkpoint | G1-G3 | Judgment |
| 7 | `store/tests/recursive_recovery.rs`, unit tests in `checkpoint.rs` | Port each checkpoint, restore and handle test in `tests/recovery.rs`. Add the malformed cases listed below | The tests themselves | G1-G3 | Haiku |
| 8 | `store/src/oram/recovery.rs`, `recursive/checkpoint.rs` | Move the body of `checkpoint_anchored` into shared `publish_anchored`; add the recursive method | Existing anchor tests unmodified; the same stale-writer, retry and indeterminate cases for `RecursiveOram` | G1-G3 | Judgment |
| 9 | `exec/src/host.rs`, `exec/tests/storage_schedule.rs` | Add the `BlockStorage` impl | The stateful guest gives the same results on both stores. Each recursive invocation has the same event count, directions and sizes for real and dummy inputs | G1-G3 | Haiku |
| 10 | `anchor/tests/local_service.rs` | Recursive copy of the test that restarts the anchor service, using `MemoryBackend` | The test itself | G1-G3 | Haiku |
| 11 | `server/src/worker_store.rs`, `main.rs`, `pipeline.rs` | Add the enum and wire it in: `WorkerState`, both constructors, restore, `finish`. Parse the setting in a pure function that takes `Option<&OsStr>` | Parser unit test; all existing server tests unmodified with the setting unset | G1-G3 | Judgment |
| 12 | `server/tests/pipeline.rs` | Process tests; remove the variable in every worker helper that clears settings | Invalid value fails before readiness. Recursive durable worker: invoke, restart, replay, next invocation (counter 1, 1, 2). Mode mismatch, both directions: exits before readiness, snapshot and anchor unchanged | G1-G3 | Judgment |
| 13 | `server/src/pipeline.rs` | Add `"oram_store":"recursive"` to the metadata configuration, only when selected | Demo metadata test: key present when recursive, absent by default | G1-G3 | Haiku |
| 14 | Docs below | Record status and limits from the finished code | Links resolve; every claim maps to a named test | G1 | Judgment |
| 15 | None | Full check on the final commit, including the long tier and remote server tests with failpoints | Commands below; report exit codes, failures and ignored tests | All | Haiku |

Paths are under `crates/`, with the `oblivion-` prefix dropped.

**Step 7 malformed cases.** Re-seal a changed plaintext with a test-only key, as
`replace_authenticated_plain` does. Each must fail with no backend write: blocks
of 0 and `u64::MAX`; wrong block size or stash limit; stash count over its limit
or over the largest stash; duplicate or out-of-range stash address; non-zero
unused slot; out-of-range top-map leaf; root version off by one; next nonce of 0;
one trailing byte. Also pass a `PathOram` snapshot and its handle to
`RecursiveOram::restore`, and the reverse.

**Step 14 docs.** Update STORAGE_RECOVERY, SECURITY_ASSUMPTIONS, THREAT_MODEL,
REQUIREMENTS_MATRIX (O11), IMPLEMENTATION_STATUS, NEXT_STEPS, COMPLETION_AUDIT and
the README settings. Change "no checkpoint" and "not used by the runtime" in the
two existing recursive documents to "opt-in". Document leaf reuse for both stores
and the `PathOram` length leak.

**Step 15 commands,** in addition to G1-G3:

    cargo test --locked --release -p oblivion-store --test recursive -- --ignored --exact oracle_one_hundred_thousand_operations_release_tier --test-threads=1
    cargo test --locked -p oblivion-server --features test-failpoints -- --test-threads=1

Steps 1 to 8 are useful alone as library work. Stopping there leaves the runtime
unchanged.

## 5. Non-goals and risks

### Non-goals

- Changing the default store, or migrating between stores.
- Changing `PathOram`'s format, or fixing its length leak here.
- Rollback resistance beyond the anchor, multi-host recovery, or shared writers.
- Streaming or incremental checkpoints.
- A file-backed recursive store. `FileBackend` needs one bucket size; the levels
  use two.
- New leaves on restore.
- Raising the 256 MiB limit, or adding a storage cap to `RecursiveOram::new`.
  Durable callers must check that a checkpoint fits before accepting writes; the
  worker's fixed N = 8 does.

### Risks

| Risk | Handling |
| --- | --- |
| **Checkpoint memory removes the recursion benefit.** Checkpoint and restore hold the whole image in controller memory: at least 189 MB at N = 2^18, against 27,632 accounted trusted bytes between checkpoints | State both figures together. Never quote the small one for a checkpointing deployment |
| **Not oblivious or constant-time.** Stash search, eviction, map access, audit and encoding depend on private data | Trusted by assumption, as today. No timing claim; the `PathOram` timing studies do not apply |
| **Deadline pressure.** Accesses and checkpoints do more work, and the worker checkpoints before each deadline-bound reply | No figure is claimed. Measure under a separate, frozen protocol before any performance statement |
| **Accounting is not memory use.** `trusted_bytes` counts one key per level, not the second copy step 5 keeps, nor the generation, buffers or allocator overhead | Keep the formula so recorded results stay comparable, and document what it omits |
| **Refactoring recovery code used by default** (steps 2 and 8) | Step 1 pins the format first; existing tests must pass unedited |
| **Old bucket keys inside snapshots** | Same as `PathOram`. Saving bucket plaintext instead would avoid storing keys, but would drop the second authentication check on restore |
| **Checkpoint is visible maintenance work** | Exclude it from invocation trace claims, as STORAGE_RECOVERY already requires |

### Alternative considered: a small encrypted state plus raw sealed buckets

Copying the already sealed buckets as they are would avoid buffering them. It was
rejected for version 1. Bucket nonces are write counters, so anyone who can read
the snapshots could see how many accesses happened and which paths changed between
two of them. Today a snapshot reveals only its length and generation. Streaming
the whole image in separately authenticated chunks avoids that leak, but needs
its own nonce and truncation design under a new tag.

### Open decisions for the owner

1. Is an integration with no memory benefit at N = 8 worth steps 9 to 13, or
   should work stop at step 8 until a larger N is planned?
   **Decided 2026-12-27:** steps 9 to 13 are built as an opt-in runtime mode. The
   default is unchanged (`PathOram`).
2. Should new leaves on restore be scheduled now, for both stores?
3. Should streaming come before any use at large N?

## Status update, 2026-12-27

This section replaces the "Nothing here is implemented" status at the top. The
text above is the design as written before the work, except for the pointer in
that status and the note under open decision 1.

| Steps | State | Evidence |
| --- | --- | --- |
| 1-3 | Done | `845ff1c3b`, `757001661`, `bf562b0f4` |
| 4 | Done | `56b9a0db0`, 13 `audit_*` unit tests |
| 5 | Done | `738631163`, 6 `checkpoint_*` unit tests in `src/recursive/checkpoint.rs` |
| 6 | Done | `c39b46878`, `restore_round_trip_preserves_state` and `restore_oracle_across_levels` |
| 7 | Done, with the gaps below | `a0595e8e8`, 21 tests in `tests/recursive_recovery.rs` |
| 8 | Done | `ced77d480`, 6 tests in `tests/recursive_anchored.rs` |
| 9 | Done | `c8ee5187c`, `recursive_store_matches_path_store` and `recursive_invocation_schedule_is_input_independent` |
| 10 | Done | `dcd6ead3c`, `recursive_anchor_restart_restores_state` in `crates/oblivion-anchor/tests/local_service_recursive.rs` |
| 11 | Done | `f179f6aec`, `oram_store_setting_parses` and `snapshots_restore_only_as_the_store_kind_that_wrote_them` |
| 12 | Done | `b11b22cbf`, `invalid_oram_store_fails_before_readiness`, `recursive_durable_worker_survives_restart`, `mode_mismatch_path_snapshot_refuses_recursive` and `mode_mismatch_recursive_snapshot_refuses_path` |
| 13 | Done | `a53a61e1e`, `demo_metadata_reports_oram_store` |
| 14 | Done in two passes | Steps 1-8 first, then the runtime mode with this table |
| 15 | Not recorded here | The full final check needs its own record |

The result is checkpoint and restore in the library, and an opt-in worker mode.
The worker uses `PathOram` unless `OBLIVION_ORAM_STORE=recursive` is set.

Limits of the runtime mode:

- It has not been measured. The worker's store is N = 8, B = 64 (`Config::new(8, 64)`
  in `crates/oblivion-server/src/pipeline.rs`), with no map level. The 800 and 656
  trusted bytes above are accounting, not measured process memory.
- The step 9 schedule test compares the direction and byte count of each storage
  event. It does not compare bucket indices or timing.
- The restart and mismatch tests use the local anchor. No test uses the recursive
  store with the mTLS witness.
- The `demo`, `demo-sse` and `demo-sweep` commands take the `oram_store` metadata
  key from the environment setting. `open-loop` passes the setting to its worker
  but never writes the key, so its metadata does not show which store ran.
- Local mode uses one fixed anchor slot, `server-state-v1`. A new mode there needs
  a new anchor database, not only a new slot name, and a new state directory.

Step 7 gaps: the re-sealed malformed cases use N = 8, which has no map level. The
`PathOram` test for a backend write failure during restore
(`partial_restore_failure_returns_no_controller_and_allows_fresh_retry`) has no
recursive counterpart.

Unchanged limits: restore keeps block leaves; the leaf-reuse and snapshot-length
observations are recorded in `docs/ORACLE_OBSERVATIONS_20261227.md` at N = 64, with
the N = 1,024 leaf probe not reproduced; no independent cryptographer has reviewed
this work.
