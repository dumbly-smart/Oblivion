# Two-server DPF PIR: decision (step F1)

Date: 2026-12-26. Repository head when reviewed: `2ea7f479d`. No code was
written for this note.

## Decision

**Go**, as an opt-in library module in `oblivion-pir`, built on `prio` 0.18.1.

The single reason: `prio` 0.18.1 meets the whole gate. It is maintained, its
licence permits use from this MIT project, and it ships a published DPF test
vector that also appears byte for byte in the CFRG specification repository.

The go covers the step specification below and nothing more. It does not change
the runtime registry, which holds five records and would send more bytes with a
DPF than it does now.

## Non-collusion statement

This statement must accompany every privacy claim about the backend:

> Two-server DPF PIR hides the requested index from one server only if the two
> servers do not collude. Anyone who holds both keys can recover the index.
> Separate processes on one host do not establish non-collusion. The hiding is
> computational: it relies on the pseudorandomness of the DPF's generator
> (fixed-key AES-128 and TurboSHAKE128 in `prio`).

The second half is a real change. A share in the existing XOR scheme is exactly
uniform, so under the same non-collusion assumption its privacy is
information-theoretic. The DPF gives that up in exchange for a shorter query.

## Candidates inspected

I read the licence files, manifests, sources and tests from the published crates
or from shallow clones made on 2026-12-26. "Vectors" means fixed DPF inputs and
expected DPF outputs, not a randomised round-trip test.

| Candidate | Version and date | Licence read | Vectors | Construction | Result |
| --- | --- | --- | --- | --- | --- |
| [`prio`](https://github.com/divviup/libprio-rs) (Rust) | 0.18.1, 2026-09-25; `main` at `4d36dfd70`, 2026-12-17 | `LICENSE`: MPL-2.0. `LICENSE-THIRD-PARTY` and `NOTICE`: Apache-2.0 and MIT parts. Manifest: `MPL-2.0 AND Apache-2.0 AND MIT` | **Yes** | Incremental DPF of Boneh, Boyle, Corrigan-Gibbs, Gilboa and Ishai | **Selected** |
| [`google/distributed_point_functions`](https://github.com/google/distributed_point_functions) (C++) | Tag v0.0.0, 2025-02-06; head `10ad1dc63`, 2026-12-11 | `LICENSE`: Apache-2.0 | None found for DPF keys; fixed outputs exist only for its AES hash | Same paper; also includes two-server PIR | Rejected: no DPF vectors; C++ and Bazel |
| [`myl7/fss`](https://github.com/myl7/fss) (C++/CUDA) | v2.0.0, 2026-11-09; head `9fb4845bf`, 2026-12-07 | `LICENSE.txt`: Apache-2.0 | None found for DPF; fixed cases cover hash and cipher primitives | Boyle, Gilboa and Ishai (CCS 2016), or Half-Tree | Rejected: no DPF vectors; not Rust |
| `dpf-fss` (Rust, older `myl7/fss`) | 0.6.1, 2024-01-27; newest upload 0.5.2, 2024-04-10 | `LICENSE`: Apache-2.0 | None; round trip only | README cites Boyle, Gilboa and Ishai (CCS 2016) | Rejected: unmaintained, no vectors |
| `fss-rs` (Rust, older `myl7/fss`) | 0.6.0, 2024-07-30 | `LICENSE`: Apache-2.0 | None; randomised correctness only | README cites Boyle, Gilboa and Ishai (CCS 2016) | Rejected: upstream moved to C++; no vectors |
| [`dpf`](https://github.com/MatanHamilis/DPF) (Rust) | 0.2.0, 2022-09-27 | **No licence file**; manifest says MIT | None | README cites Gilboa-Ishai and Boyle-Gilboa-Ishai | Rejected: unmaintained; README says "use at your own risk" |
| [`weikengchen/libdpf`](https://github.com/weikengchen/libdpf) (Rust, C, TypeScript) | Unreleased; head `8ceb5903a`, 2026-03-21 | **No licence file**; manifest says MIT, README says "OpenSSL-compatible licensing" | None; round trip and size only | README cites Boyle, Gilboa and Ishai (CCS 2016) | Rejected: licence unclear, no vectors |

I also cloned `OpenMined/sycret` (last commit 2021-10-13; its README says it is
not production-ready) and `osu-crypto/libOTe` (C++). I ruled both out on
maintenance or language and did not review their DPF code in depth. The search
covered crates.io and GitHub by keyword, so an unindexed library could be missing.

### Evidence for `prio` 0.18.1

- **Package.** The downloaded crate's SHA-256 is
  `162d6098987bb003e804d937ac50f8f514fa11edf4fa63a23d944cc7a6692b0c`, matching
  the crates.io checksum. The README lists the 0.18 series as supported.
- **Vector.** `src/vdaf/test_vec/18/IdpfBBCGGI21_0.json` has SHA-256
  `ba94344f7b32d479d0c0c29c12305ab75759279bf65abfb85a848339517c4087`. The file
  `test_vec/IdpfBBCGGI21_0.json` in `cfrg/draft-irtf-cfrg-vdaf` at `e1d1e1c38`
  has the same hash.
- **Tests run.** In a scratch directory, `cargo test --locked --features
  experimental,test-util --lib idpf` passed 13 tests, including the vector test.
  The same command with the filter `test_vec_poplar1` passed 7.
- **Use as a plain DPF.** Upstream's test `idpf_with_value_parameters` uses an
  empty inner value and says this is "emulating a DPF". The public `IdpfValue`
  trait accepts any Abelian group, so XOR blocks are a supported extension.
- **Advisories.** The RustSec database at `bc59f0e1a` has no entry for `prio`.
  The new dependency versions are all at or above the patched versions listed.

### Is it the reference construction?

Not literally. It implements the 2021 incremental DPF, whose authors include
Boyle, Gilboa and Ishai. Evaluated only at full depth with empty inner values, it
is an ordinary two-party DPF. It is not a transcription of their 2016
construction ([ePrint 2018/707](https://eprint.iacr.org/2018/707)), and the
documentation must cite [ePrint 2021/017](https://eprint.iacr.org/2021/017).

### Known weaknesses

1. The `idpf` module needs the `experimental` feature, which upstream excludes
   from semantic versioning. The version must be pinned exactly.
2. There is one direct DPF vector. It uses 10 bits, an all-zero index and
   prime-field values, and it fixes key generation but not evaluation outputs.
   The Poplar1 vectors use nonzero indices and exercise evaluation indirectly.
   No published vector covers XOR values, so steps 2 and 3 must cover them.
3. I found no independent audit of this module. "Vetted" here means specified by
   a CFRG draft and maintained by its implementers. The draft is not an RFC: the
   datatracker shows revision 22, while the crate targets revision 18.
4. `Idpf::gen` draws seeds from `rand::rng()`, a userspace generator seeded by
   the operating system, and offers no public way to supply `OsRng`.

## Licence policy

There is no `deny.toml`, and CI has no licence check, so no written policy
accepts or rejects any licence. The 203 external packages now in `Cargo.lock`
are all permissively licensed.

- MPL-2.0 is file-level copyleft. Section 3.3 allows a larger work under other
  terms. An unmodified dependency leaves Oblivion's own files under MIT.
- `prio` would be the first copyleft package in the main workspace. Anyone who
  distributes binaries must say where to get its source (section 3.2). Any
  modified `prio` file stays under MPL-2.0.
- A trial resolution on a copy of the workspace added 27 packages, including
  `prio`. The other 26 all offer a permissive licence.

This is an engineering reading, not legal advice.

## Step specification

Stop and return to no-go if a step's stop condition is met.

### Step 0: dependency

- Add `prio = { version = "=0.18.1", features = ["experimental"] }` to
  `oblivion-pir`, plus direct `subtle` 2 and a renamed `rand_core` 0.10, which
  the `IdpfValue` implementation needs.
- Record acceptance of MPL-2.0 and the source location in a third-party notice.
- **Stop if** the project owner does not accept MPL-2.0, or if the public API
  cannot be used without patching or copying `prio`.

### Step 1: construction and key-size bounds

Add `crates/oblivion-pir/src/dpf.rs`. Write no PRG, tree or correction-word code;
only the XOR value type and the PIR adapter belong here.

- Split `N` records into `M = ceil(N / 128)` blocks. The tree depth is
  `L = max(1, ceil(log2(M)))`.
- The inner value is an empty type. The leaf value is `[u8; 16]` under XOR, with
  negation as a no-op. For target `t`, the DPF point is block `t / 128` and the
  leaf value has only bit `t % 128` set.
- Pack leaf bits in the order `Database::answer` already reads:
  `byte[i / 8] >> (i % 8)`.
- Draw a fresh 16-byte nonce from `OsRng` for each query. Both servers receive
  the same nonce. Fix one context string for the protocol version.
- The message to one server is nonce, seed, then public share, with exact length
  `16 + 16 + ceil(2L / 8) + 16L + 16` bytes.
- `MAX_RECORDS` is 1,000,000, so `L <= 13` and a key is at most **260 bytes**.
  Compute the length from trusted geometry before allocating anything.
- Each server takes its party number from its provisioned slot, never from the key.
- Key types have no `Debug` or general serialization. Never log keys. The crate
  is edition 2024, so the call is written `r#gen`.

### Step 2: published vector

- Copy the vector into the tests with its source, licence and hash. Decode its
  public share and keys, then evaluate every prefix at all 10 levels. The merged
  result must equal the programmed value on the path and zero elsewhere.
- Seeded key generation is private to `prio`, so the generation half cannot run
  from Oblivion's tests. Rerun upstream's vector tests on every version change
  and record the command and result.
- **Stop if** any vector check fails.

### Step 3: exhaustive small-domain correctness

- For `N` in 1, 2, 5, 127, 128, 129, 255, 256, 257, 512, 513 and 1024, test every
  target. The XOR of the two expanded masks must be exactly the unit vector.
- Test the first, last and block-boundary targets at `N = 10,000` and
  `N = 1,000,000`.
- Reject `N = 0`, `N > MAX_RECORDS` and `t >= N` with typed errors.
- **Stop if** any target fails.

### Step 4: malformed-key rejection

- Return typed errors, without panicking, for empty, truncated and extended keys,
  for keys whose length belongs to another geometry, and for nonzero unused
  control bits. Never call the decoder with zero bits, because it would panic.
- A corrupted key of the right length cannot be recognised by one server. Test
  that it causes no panic, and do not claim that it is rejected. Detection comes
  from the authenticated transport and from checking recovered registry records
  against their pins.

### Step 5: database answers

- Expand each key to a mask of `ceil(N / 8)` bytes and pass it to the existing
  `Database::answer`. The scan stays linear and answers stay `B` bytes.
- Evaluate leaves in order with a bounded cache, not the unbounded map cache.
- For the same database and target, the recovered record must equal both the
  stored record and the result from `QueryPair`.
- Keep the module out of `secure`, whose version 1 frames fix the query length at
  `ceil(N / 8)`. A transport needs its own versioned design. Do not send DPF keys
  over the unauthenticated `wire` protocol.

### Step 6: upload comparison

Check actual encoded lengths against this table, which is calculated from the
formulas and has not been measured. Values are query bytes for **one** server.

| N | Basic XOR | Square-root row query | DPF |
| --- | --- | --- | --- |
| 5 | 1 | 1 | 65 |
| 64 | 8 | 1 | 65 |
| 1,024 | 128 | 4 | 97 |
| 10,000 | 1,250 | 13 | 162 |
| 100,000 | 12,500 | 40 | 211 |
| 1,000,000 | 125,000 | 125 | 260 |

- The DPF query is smaller than the basic query from `N = 777` upward. It is
  never smaller than the square-root query in this table.
- Compare totals too, because square-root answers are whole rows. For 10,000
  records of 1,024 bytes, both servers together transfer 4,548 bytes with basic
  XOR, 204,826 with square-root and 2,372 with the DPF.
- Report key generation, expansion and scan time separately. Run any timing
  campaign under a frozen protocol in a new output directory.

### Acceptance

The formatting, Clippy and serial workspace test gates pass, and steps 2 to 5
have focused tests. Then update P07 in the requirements matrix, the F1 row in
[next steps](NEXT_STEPS.md) and the [security assumptions](SECURITY_ASSUMPTIONS.md),
including the non-collusion statement. Until then, P07's DPF part stays open and
optional.

## What would reverse this decision

- The owner rejects MPL-2.0, or a stop condition above is met.
- `prio` removes or breaks the `idpf` module, or a security advisory affects it.
- The published vector is withdrawn or changed because of a construction flaw.

In any of these cases, P07's DPF part returns to open and optional. No fallback
to a hand-written DPF is permitted.

## Outcome (2026-12-27)

The project owner accepted the MPL-2.0 licence of `prio` 0.18.1 on 2026-12-27,
which satisfies step 0. The implementation is in `crates/oblivion-pir/src/dpf.rs`,
with tests in `crates/oblivion-pir/tests/dpf.rs` and `dpf_vector.rs`. Commits:
`6c783a435` (implementation) and `904d648cf` (review fixes). The notice is in
[THIRD_PARTY_NOTICES.md](../THIRD_PARTY_NOTICES.md).

Step results:

- **Step 0.** The public API works without patching. `prio` is pinned exactly and
  the lock file was regenerated. The PIR reference workspace lock file was
  regenerated too, and `--locked` passes there.
- **Step 1.** Geometry, key layout and context are implemented as specified. A key
  is at most 260 bytes. Party comes from the slot, never from the message. The
  `DpfQueryPair` type has no `Debug` implementation.
- **Step 2.** prio's published IDPF vector matches on every prefix of every level.
  Decoding uses prio's field types, because the vector is not XOR. A one-value
  mutation fails the test. Key generation is not checked, because prio keeps its
  seeded generator private.
- **Step 3.** Every target on 12 small domains gives the unit vector. At 10,000 and
  1,000,000 records, the first, last and block-boundary targets also give the unit
  vector, and their records are recovered.
- **Step 4.** Empty, truncated, extended, wrong-geometry and nonzero-unused-control-bit
  messages return `Error::Shape`. Every single-bit flip in both keys at N = 1,024
  gives either a mask or a typed error, with no panic. The test does not claim
  detection; see the next section.
- **Step 5.** The mask is expanded through a bounded cache of 64 entries and passed
  to the unchanged `Database::answer`. Recovered records equal those from the XOR
  scheme. Keys never enter `secure` or `wire`.
- **Step 6.** Message lengths match the table exactly, and DPF is smaller than the
  basic query from N = 777. Timing has since been measured under a frozen protocol
  (see [DPF_TIMING_RESULTS_20261227.md](DPF_TIMING_RESULTS_20261227.md)). At 1,000,000
  records, expansion takes about 11 ms per server against 6.2 ms for the scan, and
  key generation takes 8 µs against 259 µs for XOR.

Review: an Opus read-only review returned APPROVE WITH CHANGES. Its findings were
the lock file gap, the missing unit-vector checks at large sizes, the undocumented
party mapping, the byte-level-only corruption test, the RNG failure modes and the
wording of "optional". The fix commit addresses each one. The review found no
correctness or index-privacy defect.

Still open: independent cryptographic review of this module. The Azure window redesign is a
separate experiment ([results](AZURE_BAND_REDESIGN_RESULTS_20261227.md)).
