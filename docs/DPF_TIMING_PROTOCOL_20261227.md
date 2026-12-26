# DPF PIR timing protocol (step 6, frozen 2026-12-27)

This protocol is committed before any timing is collected. Its parameters, phases,
analysis and output location are fixed here. Changing any of them requires a new
protocol document and a new output directory.

## Question

How long do the parts of the opt-in DPF PIR backend take, measured separately:
key generation, selector expansion per server, and the linear scan per server? How do
they compare with the XOR scheme on the same database geometry?

## Boundary

- In-process, single-query measurements on one host, in release mode. No network,
  no TLS, no wire framing and no concurrent load are included.
- Not a throughput result, not a privacy result, and not a production claim.
- Measured CPU time is not the same as a provider bill. No prices are used.
- The host is not isolated. Load averages before and after each run are recorded.
  A run is valid only if its 1-minute load average before start is below 4.0.

## Geometries (fixed)

| Name | Records N | Record bytes | Database bytes |
| --- | ---: | ---: | ---: |
| g1 | 1,024 | 16 | 16 KiB |
| g2 | 10,000 | 16 | 156 KiB |
| g3 | 100,000 | 16 | 1.5 MiB |
| g4 | 1,000,000 | 16 | 15.3 MiB |
| g5 | 10,000 | 1,024 | 9.8 MiB (the XOR experiment's geometry) |

## Procedure (fixed)

- Seed `20261227`. Each geometry uses a deterministic database and target sequence
  from this seed.
- Trials: 30 per geometry. Each trial runs 16 queries, one after another.
- Per query, in this fixed order:
  1. `dpf_keygen`: `DpfQueryPair::generate(N, target)`, including its OS nonce.
  2. `dpf_expand_0` and `dpf_expand_1`: `selector_mask` for party 0 and party 1.
  3. `dpf_scan_0` and `dpf_scan_1`: `Database::answer` on the precomputed masks.
  4. `xor_keygen`: `QueryPair::generate(N, target)`.
  5. `xor_scan_0` and `xor_scan_1`: `Database::answer` on the XOR shares.
- Correctness gate, outside the timed sections: the recovered DPF record and the
  recovered XOR record must equal the stored record. A mismatch invalidates the run.
- Each timed section is measured with `std::time::Instant` in nanoseconds.
- Run pinned with `taskset -c 2`, release profile, `--locked`.

## Analysis (fixed)

- For each geometry and phase: the median and the 5th and 95th percentiles over the
  480 per-query samples, plus the median of the 30 per-trial medians.
- No significance tests and no claim of differences between phases beyond the
  reported spread. The 30 trials are the independent units; they are reported, not
  pooled into a test.
- A summary script reads the raw samples and writes `summary.json`. It does not
  change the raw data.

## Output (fixed)

- Config: `experiments/configs/dpf-timing-20261227.json`.
- Raw and summary directory: `experiments/results/dpf-timing-20261227/`. The
  example refuses to write into an existing directory.
- Files: `samples.jsonl` (one line per timed query per phase), `metadata.json`
  (git revision, cargo and rustc versions, CPU count, load averages before and
  after, config SHA-256, binary SHA-256), `summary.json`.

## Stop conditions

- Any correctness mismatch: discard the run and record it.
- Load average above 4.0 before the start: do not collect; wait for a quiet host.
- A missing output file or a failed hash check: do not analyse the run.
