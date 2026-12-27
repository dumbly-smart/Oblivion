# Recursive position map and embedded bucket versions

Status: design dated 2026-12-26. A library that follows it was added in
`4476cd417` and measured in [RECURSIVE_ORAM_20261226.md](RECURSIVE_ORAM_20261226.md)
(`309d741bb`). Library checkpoint and restore were added on 2026-12-27, and the
worker can select the store with `OBLIVION_ORAM_STORE=recursive` (opt-in; the
default is `PathOram`), from a separate
[checkpoint design](RECURSIVE_ORAM_CHECKPOINT_DESIGN_20261227.md). The text below
is the original design; later changes are marked with that date. No independent
cryptographer has reviewed it, and it contains no simulation proof. It addresses the "Recursive map" part of requirement O11
(steps R1-R3 in [NEXT_STEPS.md](NEXT_STEPS.md)).

## Purpose

The current `PathOram` (`crates/oblivion-store/src/oram.rs`) keeps two trusted
arrays that grow with the number of logical blocks N:

- `position: Vec<usize>`, 8N bytes;
- `versions: Vec<u64>`, 8(2L - 1) bytes, where L is N rounded up to a power of
  two.

This design moves both into untrusted storage. The position map goes into
smaller ORAMs. Each bucket's version goes into its parent bucket. The controller
keeps a top map of at most 64 leaves, one root version per tree, the keys and
nonce counters, and one stash per tree.

It is a new controller type beside `PathOram`. `PathOram`, its bucket format,
its checkpoints and its recorded results do not change.

The trust model is the existing one in [THREAT_MODEL.md](THREAT_MODEL.md): the
executor holding the controller is trusted; storage, network and scheduler are
not. Processes only simulate that boundary.

### Terms

| Symbol | Meaning |
| --- | --- |
| N | Data blocks, 1 to 2^20 |
| B | Data payload bytes per block |
| Z | Block slots per bucket, 4 by default, the same at every level |
| Level 0 | The data tree |
| Level i, 1 to K | Map trees. Level i stores the leaves of the blocks of level i-1 |
| M_i | Blocks at level i: M_0 = N, M_i = ceil(M_(i-1) / 8) |
| L_i, h_i | Leaves at level i (M_i rounded up to a power of two), and height log2(L_i) |
| Top map | Leaves of the level K blocks, held by the controller |
| S | Stash limit per level, 128 blocks by default |

K is the smallest value for which M_K is at most 64. If N is at most 64, K is 0
and the top map holds the data leaves directly. At N = 2^20, K is 5, the maximum.

## 1. Block and bucket layout

All integers are little-endian unless stated otherwise.

### Block slot: 8 + P bytes

| Offset | Bytes | Field |
| ---: | ---: | --- |
| 0 | 4 | Block address, `u32`. `0xFFFFFFFF` marks an empty slot |
| 4 | 4 | The block's current leaf in this tree, `u32` |
| 8 | P | Payload. P = B at level 0 and P = 32 at levels 1 to K |

The slot is the same size as today's, whose 8-byte header holds a `u64` address.
Addresses and leaves are below 2^20, so both fit in a `u32`. An empty slot has
leaf 0 and an all-zero payload; anything else in it is an `Integrity` error.

Because each block carries its own leaf, eviction and placement checks need only
the opened buckets and the stash. They never look up another block's position.

### Map payload: 32 bytes

A map block holds eight `u32` leaves. Entry s of block a at level i is the leaf
of block 8a + s at level i-1. `0xFFFFFFFF` means *unassigned*: that child block
has never been accessed and does not exist. Top-map entries use the same
encoding.

### Bucket plaintext: 16 + Z(8 + P) bytes

| Offset | Bytes | Field |
| ---: | ---: | --- |
| 0 | 8 | Version of the left child bucket, `u64` |
| 8 | 8 | Version of the right child bucket, `u64` |
| 16 + j(8 + P) | 8 + P | Slot j, for j = 0 to Z-1 |

Buckets use today's heap numbering within each tree: the root is 0 and the
children of bucket b are 2b + 1 and 2b + 2. Leaf buckets have no children. They
keep both version fields, set to zero, so that every bucket in a tree has the
same size. A nonzero version field in a leaf bucket is an `Integrity` error.

### Sealed bucket: 44 + Z(8 + P) bytes

| Offset | Bytes | Field |
| ---: | ---: | --- |
| 0 | 12 | Nonce: four zero bytes, then the level's write counter as a big-endian `u64` |
| 12 | 16 + Z(8 + P) | ChaCha20-Poly1305 ciphertext |
| 28 + Z(8 + P) | 16 | Authentication tag |

With Z = 4:

- map bucket: 44 + 4 x 40 = **204 bytes**;
- data bucket, B = 64: 44 + 4 x 72 = **332 bytes**;
- data bucket, B = 256: 44 + 4 x 264 = **1,100 bytes**.

Each is 16 bytes larger than the current format for the same payload.

### Keys, domains and associated data

Each level has a 33-byte ASCII domain string:

| Level | Domain string |
| --- | --- |
| 0 | `oblivion/rec-oram/v1/level-0/data` |
| i, 1 to 5 | `oblivion/rec-oram/v1/level-<i>/pmap` |

Each level has its own bucket key. It is HKDF-SHA256 with salt `oblivion/v1`,
input a fresh 32-byte OS-random seed for the store, and info set to the domain
string followed by `/bucket-aead`. The seed is zeroized after derivation. Each
level also has its own nonce counter, which starts at 0 and never goes back
while its key is in use.

The associated data is always 53 bytes:

| Offset | Bytes | Field |
| ---: | ---: | --- |
| 0 | 33 | Domain string of the level |
| 33 | 4 | Level, `u32` |
| 37 | 8 | Bucket index within the tree, `u64` |
| 45 | 8 | Bucket version, `u64` |

All domain strings have the same length, so no field boundary is ambiguous. The
version is not sent in the clear: the controller supplies the version it
expects. Separate keys already separate the levels; the domain string and level
field are a second check.

### Initial state

Every bucket of every tree is written once, at version 0, with empty slots and
zero child versions. Root versions are 0. Every top-map entry is unassigned.
Setup therefore needs no O(N) trusted memory and no bulk load of the map. If any
setup write fails, no controller is returned.

## 2. Versions, verification and replay

### Rules

1. The controller holds one trusted version per tree, for its root bucket.
2. A path is opened from the root down. The root uses the trusted version. Each
   opened bucket then supplies the version for the next bucket on the path.
3. When a path is written back, the version of every bucket on it goes up by
   one. Each parent stores the new version of its on-path child and copies the
   version of its off-path child unchanged.
4. After the level's writes succeed, its trusted root version goes up by one.

"Only the root version is trusted" applies to **bucket versions**. The keys,
nonce counters, stashes and top map must also stay trusted.

Every write to a non-leaf bucket goes on to exactly one child. So a parent's
version always equals the sum of its two children's versions. Every access also
touches every tree once, so all root versions are equal between accesses. Both
are useful test invariants. Neither is a security check.

### Worked example

Take one tree with four leaves and seven buckets. The path to leaf 2 is buckets
0, 2, 5. The path to leaf 3 is buckets 0, 2, 6.

| Step | Trusted root version | Bucket 0 stores (v1, v2) | Bucket 2 stores (v5, v6) | Version of bucket 5 |
| --- | ---: | --- | --- | ---: |
| Setup | 0 | (0, 0) | (0, 0) | 0 |
| Access leaf 2 | 1 | (0, 1) | (1, 0) | 1 |
| Access leaf 3 | 2 | (0, 2) | (1, 1) | 1 |
| Access leaf 2 | 3 | (0, 3) | (2, 1) | 2 |

After the first access, storage saves the ciphertext of bucket 5 at version 1.
After the third, it puts that old ciphertext back. The next access is to leaf 2:

1. The controller opens bucket 0 with its trusted version, 3. This succeeds and
   gives version 3 for bucket 2.
2. It opens bucket 2 with version 3. This succeeds and gives version 2 for
   bucket 5.
3. It opens bucket 5 with version 2 in the associated data. The old ciphertext
   was sealed with version 1, so the tag check fails.
4. The access returns `Authentication`, returns no data and writes nothing more.
   The controller is poisoned.

Replaying more of the path does not help:

- **Old bucket 2 (version 2) with old bucket 5 (version 1).** The two agree with
  each other, but bucket 0 says bucket 2 is at version 3. It fails at bucket 2.
- **Old buckets 0, 2 and 5 together.** The trusted root version is 3. It fails
  at bucket 0.

The general argument is by induction down the path. If a parent is current, its
child versions are current, so only the current child opens. The base case is the
trusted root version. This relies on ChaCha20-Poly1305 integrity, secret keys,
no nonce reuse, and each (bucket, version) pair being sealed at most once under a
key. The last condition holds because versions only rise and a failed controller
never continues. This is a design argument, not a proof of the implementation.

### What detection covers

Within one live controller session, and when the bucket is next read:

- an older ciphertext of the same bucket, alone or with older ancestors;
- a write that storage acknowledged but dropped;
- a bucket moved to another index or another level;
- modified, truncated or wrongly sized buckets.

### What detection does not cover

- **Buckets that are not read.** A stale bucket off the current path stays
  unnoticed until an access reaches it. It cannot supply data before then.
- **Rollback across a restart.** In the example, restoring a controller with
  root version 2 and its matching state, along with the old storage, makes every
  check pass. The root version is trusted only because it sits in the trusted
  controller's memory, as in the existing threat model.
- **Partial anchoring.** Anchoring only the root versions is not enough to
  recover. The top map, stashes, keys and nonce counters must come from the same
  moment. An external anchor must commit to all of them together, as today's
  checkpoint handle does for `PathOram`. The guarantee is then no stronger than
  that anchor, and the current witness can itself be rolled back.
- **Denial of service.** Storage can always cause a failure.

The first version had no checkpoint or restore. As of 2026-12-27 there is library
checkpoint and restore (opt-in, selected by `OBLIVION_ORAM_STORE`), in `738631163` and
`c39b46878`. It has its own format tag, `OBLRSNP1`, saves all the state above, and
draws new bucket keys on restore, for the reason given in
[STORAGE_RECOVERY.md](STORAGE_RECOVERY.md). `restore_round_trip_preserves_state`
checks the kept state and the new keys. A controller that exits without a
checkpoint still loses its store. Restore keeps block leaves, so accesses can be
linked across it; see the
[checkpoint design](RECURSIVE_ORAM_CHECKPOINT_DESIGN_20261227.md).

## 3. Access algorithm

For data address a, level i uses block a_i = a >> 3i. The entry for block
a_(i-1) is entry a_(i-1) mod 8 of block a_i.

**Checks before any work.** A poisoned controller returns `Poisoned`. A bad
address returns `Address` and a wrong payload length returns `BlockSize`. None of
these does any I/O, and the last two do not poison.

**Randomness.** Before any I/O, draw 2(K + 1) leaves from the OS: for each level
i, a new leaf `new[i]` and a spare leaf `spare[i]`, uniform over the L_i leaves.
The number of draws is always the same.

**Top map.** Read entry a_K as `current`, then set that entry to `new[K]`.

**Levels.** Go through levels K, K-1, ..., 1, 0, always in that order. At each
level i:

1. If `current` is assigned, read the path to it. If not, read the path to
   `spare[i]`.
2. Read and open the h_i + 1 buckets from root to leaf, each before reading the
   next. Reject a block if its address or leaf is out of range, if its leaf does
   not pass through the bucket it was found in, or if its address is a duplicate
   in the path or stash. The error is `Integrity`.
3. Add these blocks to a working copy of the level's stash.
4. Find block a_i.
   - If `current` was assigned, the block must be present and its leaf must equal
     `current`. Otherwise it is an `Integrity` error.
   - If `current` was unassigned, the block must be absent. Create it: zeros at
     level 0, eight unassigned entries at a map level.
5. Set the block's own leaf to `new[i]`.
6. Change the payload.
   - Map level: take the entry for block a_(i-1) as the next `current`, and set
     it to `new[i-1]`.
   - Data level: copy the old payload as the result. For a write, replace it.
7. Evict from leaf to root. Each path bucket takes up to Z blocks whose leaf
   passes through it. What remains is the new stash.
8. If the new stash exceeds S, return `StashOverflow` before writing this level.
9. Seal all h_i + 1 buckets with their new versions and child versions.
10. Write them from root to leaf. Then store the new root version and stash.

Each level therefore gets exactly one path read and one path write: one
read-modify-write. A lookup and its remap are never separate accesses.

Step 4 also makes the first access to a block look like any other. A random
spare path is read, and later accesses use the assigned leaf. It also catches a
lost block, which the current `PathOram` would return as zeros.

Levels are written one after another, not held back until all levels have been
read. A failure at a lower level can thus leave higher levels already updated.
Section 6 covers this.

### What the observer sees

With one backend per level, a successful access produces this event sequence:

| Order | Events | Bucket indices |
| --- | --- | --- |
| Level K | h_K + 1 reads, then h_K + 1 writes | One root-to-leaf path, repeated |
| Level K-1 | h_(K-1) + 1 reads, then h_(K-1) + 1 writes | Same pattern |
| ... | ... | ... |
| Level 0 | h_0 + 1 reads, then h_0 + 1 writes | Same pattern |

The observer learns the public geometry, the level of each event, one leaf per
level, ciphertexts, the write counter in each nonce, and timing. Event count,
order, direction and size depend only on the geometry.

Reads and writes run the same steps. **With the same random leaves and the same
address sequence, a read and a write give identical levels, directions, bucket
indices, sizes and event counts.** With independent randomness the indices
differ between runs, as they do between any two accesses. A test must therefore
inject the same leaf sequence into both runs. The injection hook must exist only
in test builds.

The argument that the leaves hide addresses is the standard Path ORAM one. Each
revealed leaf was drawn uniformly, independently of the addresses, and is
replaced when it is used. It assumes no stash overflow, secure randomness and
AEAD, and it excludes timing. An identical trace in a test does not prove it.

## 4. Stash bound and trusted bytes

### Bound

Each level has its own stash, limited to S = 128 blocks after eviction. Going
over is an error, never a silent growth. The limit bounds memory. It does not
bound the probability of overflow.

Published results give context, not a guarantee for this code
([Stefanov et al., arXiv:1202.5150v3](https://arxiv.org/abs/1202.5150v3)):

- Theorem 1 bounds overflow by 14 x 0.6002^R for stash size R, but only for
  **Z = 5** and tree height ceil(log2 N). This design uses Z = 4, so the theorem
  does not apply.
- For Z = 4, their Figure 5 lists 89 blocks for failure probability 2^-80 and
  147 blocks for 2^-128. These are extrapolated from simulations up to 2^-26.
  S = 128 lies between them.

A store has K + 1 stashes. If each overflows with probability at most p on an
access, one of them overflows with probability at most (K + 1)p. No value of p is
claimed here.

### Measurement

Occupancy means blocks left in a level's stash after write-back. It excludes the
path held during the access, as the paper does. For each level, record:

- a histogram of occupancy after every measured access;
- the largest measured occupancy;
- the largest occupancy since setup, kept separately;
- the number of overflows. A run that overflows is reported, not replaced.

Rules for the measurement:

- **Touch all N addresses first.** Blocks are created on first access, so an
  untouched store is partly empty and understates occupancy.
- **Use at least three address orders:** uniform random, one repeated address,
  and bit-reversed order (below).
- **Treat a controller as the independent unit,** not an access. Use several
  fresh controllers per setting.
- **Do not turn zero observed overflows into a failure probability.**

The paper identifies round-robin order as the worst case for stash use. Plain
sequential order is round-robin at level 0 only, because it reuses each level 1
block eight times in a row. For N a power of two, bit-reversed order visits
address reverse(t mod N) at step t, reversing log2(N) bits. It is round-robin at
every level at once: any M_i consecutive steps visit M_i different blocks at
level i.

Occupancy is private. It must never go into an observer trace.

### Trusted bytes reported

| Item | Bytes |
| --- | ---: |
| Stash, configured maximum | sum over levels of min(S, M_i) x (8 + P_i) |
| Stash, current and largest | the same formula with measured block counts |
| Top map | 4 M_K |
| Root versions | 8(K + 1) |
| Bucket keys | 32(K + 1) |
| Nonce counters | 8(K + 1) |

The nonce counters are listed because reusing a nonce breaks the encryption.

Report separately the peak working memory of an access. At level i the working
stash can reach min(M_i, S + Z(h_i + 1) + 1) blocks. At N = 2^18 and B = 64,
level 0 can reach (128 + 76 + 1) x 72 = 14,760 bytes, compared with 9,216 bytes
for its stash limit. These figures count payload and headers only. They exclude
buffers, container overhead, allocator overhead and process memory.

## 5. Size and bandwidth

These are calculated values, not measurements. They use Z = 4 and S = 128. The
main table uses B = 64, the block size of the current runtime.

### Levels

| N | K | Blocks per level, level 0 first | Path buckets per level, level 0 first | Top-map entries |
| ---: | ---: | --- | --- | ---: |
| 2^10 | 2 | 1,024 / 128 / 16 | 11 / 8 / 5 | 16 |
| 2^14 | 3 | 16,384 / 2,048 / 256 / 32 | 15 / 12 / 9 / 6 | 32 |
| 2^18 | 4 | 262,144 / 32,768 / 4,096 / 512 / 64 | 19 / 16 / 13 / 10 / 7 | 64 |

### Bandwidth per access, B = 64

Bytes = 2 x (data path buckets x 332 + map path buckets x 204). The factor 2 is
one read and one write.

| N | Path buckets | Bucket transfers | Block slots moved | Arithmetic | Bytes per access | Current `PathOram` |
| ---: | ---: | ---: | ---: | --- | ---: | ---: |
| 2^10 | 11 + 13 = 24 | 48 | 192 | 2 x (3,652 + 2,652) | **12,608** | 6,952 |
| 2^14 | 15 + 27 = 42 | 84 | 336 | 2 x (4,980 + 5,508) | **20,976** | 9,480 |
| 2^18 | 19 + 46 = 65 | 130 | 520 | 2 x (6,308 + 9,384) | **31,384** | 12,008 |

"Block slots moved" is bucket transfers x 4 and includes empty slots. The last
column is 2 x (log2(N) + 1) x 316 bytes.

### Trusted bytes, B = 64

The stash column is the configured maximum: 128 x 72 = 9,216 at level 0,
128 x 40 = 5,120 at a map level with at least 128 blocks, and 40 M_i at a
smaller one.

| N | Stash | Top map | Versions, keys, counters: 48(K + 1) | Total | Current `PathOram` |
| ---: | --- | ---: | ---: | ---: | ---: |
| 2^10 | 9,216 + 5,120 + 640 = 14,976 | 64 | 144 | **15,184** | 33,824 |
| 2^14 | 9,216 + 2 x 5,120 + 1,280 = 20,736 | 128 | 192 | **21,056** | 402,464 |
| 2^18 | 9,216 + 3 x 5,120 + 2,560 = 27,136 | 256 | 240 | **27,632** | 6,300,704 |

The last column is 8N + 8(2N - 1) for the two arrays, 9,216 for the stash and 40
for the key and counter. At N = 2^18 that is 2,097,152 + 4,194,296 + 9,216 + 40.
It counts 8 header bytes per stash block, which `PrivateStats` leaves out.

At N = 2^18, trusted bytes fall by a factor of about 228 and bytes per access
rise by about 2.6. At N = 2^10 the factors are about 2.2 and 1.8, so recursion
gains little there.

### Larger blocks, B = 256

Only level 0 changes: 1,100-byte buckets and a stash of 128 x 264 = 33,792 bytes.

| N | Arithmetic | Bytes per access | Trusted bytes |
| ---: | --- | ---: | ---: |
| 2^10 | 2 x (12,100 + 2,652) | 29,504 | 39,760 |
| 2^14 | 2 x (16,500 + 5,508) | 44,016 | 45,632 |
| 2^18 | 2 x (20,900 + 9,384) | 60,568 | 52,208 |

### Storage and the 256 MiB limit

Storage is the sum over levels of (2 L_i - 1) x bucket bytes. `Config` rejects
stores over 256 MiB (268,435,456 bytes). Here the limit applies to the sum over
all levels.

| N | B = 64 | B = 256 |
| ---: | ---: | ---: |
| 2^10 | 737,948 | 2,310,044 |
| 2^14 | 11,831,120 | 36,996,176 |
| 2^18 | 189,337,988 | 591,990,404, **over the limit** |

The current `PathOram` also rejects N = 2^18 with B = 256, at 568,327,108 bytes.
The figures for that setting are calculations until the limit changes.

### Round trips

Each level's leaf comes from the level above, so an access has K + 1 dependent
path reads instead of one. On a remote backend this may cost more than the extra
bytes. It has not been measured.

## 6. Failure semantics

One poison flag covers the whole controller, not one level. Any error after the
argument checks sets it:

| Failure | Storage changed by this access? |
| --- | --- |
| Randomness unavailable | No |
| Backend read, `Authentication` or `Integrity` error at level i | Levels K to i+1 are already written |
| `StashOverflow` or `Exhausted` at level i | Levels K to i+1 are already written |
| Backend write error at level i | Levels K to i+1, and an unknown part of level i |

- The failed access returns its error and no data.
- Every later operation, including diagnostics, returns `Poisoned` with no I/O.
- There is no retry, no repair and no way to clear the flag. A write that
  reported failure may still have reached storage. Retrying could seal a second
  plaintext under the same version, and higher levels may already point to
  leaves that lower levels never adopted.
- `new` starts an empty store with new keys. It does not recover the old one.
  Since 2026-12-27, `restore` can build a new controller from an earlier
  checkpoint (`c39b46878`). The poisoned controller itself stays unusable, and
  writes made after that checkpoint are lost.

Poisoning even when nothing was written matches the current `PathOram`. It keeps
one rule in place of several cases.

Failures are visible. The trace stops early, and its length shows the level and
bucket where the access stopped. The matching-trace statement in section 3 covers
successful accesses only.

## 7. What is not claimed

- **No hardware isolation.** The controller is trusted by assumption. Neither a
  process nor Wasmtime is a TEE.
- **No rollback resistance across a restart.** The first version had no recovery
  at all. The library checkpoint and restore added on 2026-12-27 (opt-in; the
  worker uses it only when `OBLIVION_ORAM_STORE=recursive` is set; `738631163`, `c39b46878`) do not detect a rollback of both
  the trusted handle and the snapshot.
- **No constant-time or data-oblivious controller.** Stash search, eviction and
  map-entry access depend on private data. Trusted memory access is outside the
  observer's view by assumption.
- **No timing claim.** The existing ORAM timing studies covered `PathOram` only.
  Their results do not carry over.
- **No stash failure probability** for Z = 4 or for this implementation.
- **No constant trusted state.** The top map is at most 256 bytes, but the
  stashes, keys and versions grow with K, which is O(log N). Bandwidth is
  O(log^2 N) for a fixed block size.
- **No indistinguishability proof.** Matching traces, replay tests and oracle
  tests are regression evidence.
- **No multi-controller use.** Two controllers must not share a store. That part
  of O11 stays open.
- **Runtime integration is opt-in.** By default the worker and its checkpoints and
  anchors use `PathOram`. With `OBLIVION_ORAM_STORE=recursive` they use the recursive
  store, including `checkpoint_anchored` (`ced77d480`); the process tests are in
  `b11b22cbf`.

## Implementation notes

- **Backends.** Use one backend instance per level. `StorageEvent` has no level
  field, so a test of the order across levels needs a shared recorder that adds
  one. Do not change the recorded event format.
- **Bucket size.** `Config::bucket_bytes` uses 28 + Z(8 + B), without the 16
  version bytes. The new controller needs its own size calculation.
  `FileBackend` takes its geometry from `Config`, so it needs a constructor that
  accepts a bucket count and size. The first version can use memory backends only.
- **Diagnostic scan.** Walk each tree from the root and take each version from
  the parent. Check placement, uniqueness, the parent-sum rule, and that every
  block's leaf matches its map entry. The scan needs O(N) private memory and
  shows up in the trace, so it must stay out of measured runs.

Tests needed before O11 changes status:

1. Oracle comparison at N = 1, 64, 65, 1,000 and 1,024 with mixed reads and
   writes, covering K = 0 to 2 and partly filled map blocks, plus one N above
   4,096 so that K is 3.
2. The replay example in section 2 and both longer variants, at a map level and
   at level 0. Also a dropped write, and swaps between indices and levels.
3. Identical traces for reads and writes under injected leaves, with the exact
   sequence in section 3 and the byte counts in section 5.
4. A backend failure at each write position of one access. Each must poison the
   controller, and the next call must do no I/O.
5. A stash limit small enough to overflow, checking the error and the poisoning.
6. A size report that matches the section 5 formulas at all three N.

## Open points

1. **Storage limit.** N = 2^18 fits at B = 64 but not at B = 256. Raising the
   limit is a separate decision.
2. **Runtime use.** Library checkpoint and restore exist since 2026-12-27
   (`738631163`, `c39b46878`). The durable worker uses `PathOram` by default. The
   opt-in runtime mode, selected by `OBLIVION_ORAM_STORE=recursive` (`f179f6aec`),
   is steps 9 to 13 of the
   [checkpoint plan](RECURSIVE_ORAM_CHECKPOINT_DESIGN_20261227.md#4-ordered-steps)
   and is done. Step 15, the final check, has no record here.
3. **Stash limit.** S = 128 is carried over from `PathOram`. Reconsider it after
   the bit-reversed measurement. For a 2^-128 target, the paper's Z = 4
   extrapolation suggests 147.
