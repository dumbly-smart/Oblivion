# Recursive position-map ORAM library: implementation and measurements (2026-12-26)

Status: **library component, implemented and tested. Not used by the runtime or
by checkpoint recovery.** Design: [RECURSIVE_ORAM_DESIGN.md](RECURSIVE_ORAM_DESIGN.md).

> Reduces trusted controller metadata in a library component. It is not used by
> the runtime or by checkpoint recovery, and it does not make the controller
> oblivious.

## What is implemented

- `crates/oblivion-store/src/recursive.rs`: `RecursiveOram<B: Backend>`.
  - Each data and map block carries its own leaf, so eviction reads only the
    opened buckets and the stash.
  - Each bucket stores the versions of its two children. Only the root version is
    held by the controller. A replayed, swapped or truncated bucket fails
    authentication or the header check.
  - Map levels pack eight `u32` leaves per block. The top map has at most 64
    entries in controller memory.
  - Every access reads and writes one path on every level, top map first, in the
    same order each time.
  - Each level has its own HKDF-derived key, its own nonce counter, and a 53-byte
    associated-data string. The layout follows the design document.
  - Any error after an access starts poisons the controller. Setup returns no
    controller if any bucket write fails.
- `crates/oblivion-store/tests/recursive.rs`: 15 tests (14 run by default, 1
  long-tier test marked `#[ignore]`).
- `crates/oblivion-store/examples/recursive_measure.rs`: measurement tool used
  for the tables below. It refuses to overwrite its output file.
- `PathOram` (`src/oram.rs`) is unchanged.

## Tests

Command, run in debug mode with serial test execution:

    cargo test --locked -p oblivion-store --test recursive -- --test-threads=1

Result: 14 passed, 0 failed, 1 ignored.

Long tier, release mode, 100,000 random operations checked against a plain
in-memory model:

    cargo test --locked --release -p oblivion-store --test recursive -- --ignored --exact oracle_one_hundred_thousand_operations_release_tier --test-threads=1

Result: 1 passed (5.09 s).

What the tests cover:

- Round trips against a model, with one, two and three levels of map.
- Old-child replay, sibling swap, root replay and truncation are each rejected.
- Off-path child versions are preserved over 1,500 random operations, and
  `check_invariants` authenticates every bucket of every level from the root.
- Reads and writes have the same number of events and the same bytes per
  operation, independent of address and operation kind.
- An injected backend write failure poisons the controller, and later calls
  return `Poisoned`.
- Address and block-size errors are typed and do not poison the controller.

## Measurements

Command (release mode, fixed seeded workload of 5,000 operations per size,
64-byte blocks, stash limit 128):

    cargo run --locked --release -p oblivion-store --example recursive-measure -- experiments/results/recursive-oram-20261226/measure.json 5000

Raw output: `experiments/results/recursive-oram-20261226/measure.json`. A first
run with an inconsistent trusted-byte accounting was kept, unpublished, at
`experiments/results/recursive-oram-20261226/superseded-accounting-run1/`
with a note.

Trusted bytes are computed by each controller's accounting, not read from
process memory. Both sides use the rule from the design document: stash counted
as the configured maximum `min(S, blocks) x (8 + payload)` per level, including
the 8-byte headers, and a 32-byte key plus 8-byte counter per level. The
recursive figure includes the top map.

| N | Path ORAM trusted bytes | Recursive trusted bytes | Path bytes per access | Recursive bytes per access | Bandwidth increase |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 2^10 | 33,824 | 15,184 | 6,952 | 12,608 | 1.81x |
| 2^14 | 402,464 | 21,056 | 9,480 | 20,976 | 2.21x |
| 2^18 | 6,300,704 | 27,632 | 12,008 | 31,384 | 2.61x |

Bytes per access come from the untrusted backend trace: the sum of bytes read
and written by one operation, averaged over 5,000 operations. They include one
read and one write of every bucket on each path.

Latency, in-process `MemoryBackend`, trace disabled, release mode, 5,000
operations per size. These are not network or disk measurements.

| N | Path ORAM p50 / mean (µs) | Recursive p50 / mean (µs) | Ratio of means |
| ---: | --- | --- | ---: |
| 2^10 | 39.0 / 39.2 | 82.6 / 83.4 | 2.1x |
| 2^14 | 53.2 / 53.5 | 144.7 / 144.9 | 2.7x |
| 2^18 | 68.8 / 70.2 | 226.5 / 226.8 | 3.2x |

Storage at N = 2^18 with 64-byte blocks: recursive about 189.3 MB (180.6 MiB),
which fits under the 256 MiB limit in the design. Path ORAM at the same size:
about 165.7 MB (158.0 MiB).

## What the numbers mean

- At N = 2^18 the recursive store keeps about 228 times less trusted metadata
  than Path ORAM in this accounting (27,632 vs 6,300,704 bytes). It moves 2.6
  times as many bytes per access and takes about 3.2 times as long per access in
  memory. At N = 2^10 the trusted-byte gain is about 2.2 times, and the cost is
  1.8 times the bytes, so recursion gains little at that size.
- The trusted-byte figures are a count from the code's accounting, not a measured
  allocation. Allocator overhead, container overhead and process memory are
  excluded.
- The stash term is a configured maximum, not a measured peak. The code rejects
  any access that would leave more than 128 blocks in a stash with `StashOverflow`.
  This is an enforced limit. It is not a proof that the limit is never reached
  (see open points).

## Trust and leakage (not a claim of obliviousness)

- The storage observer sees each bucket read and written, with its byte size.
  Per-operation counts and sizes are the same for reads and writes, and the test
  above checks this in the bucket-level trace. That is an observed property,
  not a proof.
- Stash search, eviction and map-entry access depend on private data. They are
  not constant-time. The trusted controller's memory access is outside the
  storage observer's view by assumption, as in the design.
- Storage replay is detected only within one controller's session, because the
  root version and the keys are held in controller memory. Restarting the
  controller loses them. Nothing here provides rollback resistance across
  restarts.

## Open points

- **Stash bound.** The limit of 128 blocks per level is enforced but has no
  overflow bound proven here. The design's extrapolation for a 2^-128 target is
  not a proof.
- **No checkpoint or restore.** The library cannot be saved or resumed, so it
  cannot be used for durable state until a checkpoint format is designed and
  reviewed.
- **Not wired in.** The runtime, the checkpoint recovery path and all remote
  adapters still use `PathOram`. The matrix row for the recursive map stays
  open until a deployment uses it.
- **Setup cost.** Setup writes every bucket of every level, which is O(N) work
  and storage. It does not need trusted O(N) memory.
- **Single-threaded, single-owner controller.** No concurrency or multi-controller
  protocol.
