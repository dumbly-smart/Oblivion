# DPF PIR timing results (step 6, 2026-12-27)

This report follows the frozen [timing protocol](DPF_TIMING_PROTOCOL_20261227.md).
The raw data are in `experiments/results/dpf-timing-20261227/`: `samples.jsonl`
(19,200 timed sections), `metadata.json` and `summary.json`. The summary was made
by [research/analysis/dpf_timing_summary.py](../research/analysis/dpf_timing_summary.py).
The config hash in the metadata matches the committed config.

## Boundary

- In-process, one query at a time, on one pinned CPU (`taskset -c 2`) of a
  24-CPU host, in release mode. Commit `ce298e973`, rustc 1.100.1.
- Load averages (1-minute): 2.93 before the run and 2.83 after it. Other
  workloads shared the host, which is why some trials are slower than others.
- No network, TLS, framing or concurrent load. Not a throughput result, not a
  privacy result, and no provider prices are involved.
- 30 trials per geometry, 16 queries per trial, so 480 samples per phase. Medians
  and 5th/95th percentiles are over the 480 samples. The trial-median range is the
  span of the 30 per-trial medians. No significance test is reported.

## Results (medians, microseconds)

A DPF query's server-side work has three parts: key generation (done by the
client), expansion of the key into a selector mask (per server), and the linear
scan (per server). The XOR baseline has key generation and the scan.

| Geometry (N × record bytes) | DPF keygen | DPF expand (server 0 / 1) | DPF scan (server 0 / 1) | XOR keygen | XOR scan (server 0 / 1) |
| --- | ---: | ---: | ---: | ---: | ---: |
| g1: 1,024 × 16 B | 2.3 | 9.2 / 9.1 | 6.4 / 4.2 | 0.6 | 6.4 / 4.2 |
| g2: 10,000 × 16 B | 2.9 | 106.7 / 105.7 | 61.3 / 58.3 | 2.6 | 61.8 / 61.3 |
| g3: 100,000 × 16 B | 3.9 | 1,093.2 / 1,093.6 | 609.5 / 605.3 | 23.0 | 609.3 / 605.7 |
| g4: 1,000,000 × 16 B | 8.0 | 10,982.4 / 11,128.7 | 6,227.3 / 6,231.0 | 258.5 | 6,203.6 / 6,234.8 |
| g5: 10,000 × 1,024 B | 3.4 | 105.3 / 104.6 | 198.0 / 198.1 | 3.1 | 198.2 / 198.0 |

For the expansion and scan phases, the 5th to 95th percentile range is within
about 15% of the median. Key generation has a wider relative spread at small
timings: at g4 the DPF key generation 95th percentile is 11.0 µs against a median of
8.0 µs. At g3 the expansion trial medians ranged from about 1,091 to 1,860 µs, so some
trials ran noticeably slower than the rest.

## What the numbers show

- **Per server, the DPF is slower than the XOR scan.** At 1,000,000 records,
  expansion plus scan is about 17.2 ms per server, against about 6.2 ms for the XOR
  scan. Expansion costs about 1.8 times the scan, and it grows roughly linearly with
  the number of 128-record blocks.
- **Key generation favours the DPF at large N.** It takes 8 µs against 259 µs for
  XOR at 1,000,000 records, because XOR key generation draws `N/8` random bytes from
  the OS. The DPF key is also much shorter on the wire: 260 bytes against 125,000
  bytes for XOR at that size (see the step 6 table in the decision note).
- **At small N the expansion still dominates.** At 1,024 records the expansion is about
  9 µs per server, and the scan is 4 to 6 µs per server.

These figures are one implementation on one host and do not describe a
deployment. They do not change the non-collusion requirement or the computational
privacy assumption recorded in [SECURITY_ASSUMPTIONS.md](SECURITY_ASSUMPTIONS.md).
