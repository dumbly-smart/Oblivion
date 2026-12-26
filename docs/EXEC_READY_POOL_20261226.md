# Opt-in single-use ready instances: implementation and measurement (2026-12-26)

Status: **opt-in, default 0.** The default executor still instantiates per call.
The option is not enabled by the runtime or the invocation path.

## Mechanism

`Executor::set_ready_instances(K)` with `K <= 16` keeps `K` pre-instantiated
`(Store, Instance)` pairs for each registered module. Each pair serves exactly one
call and is dropped when that call ends. Nothing is reused after a guest has run.

- At use, the pooled store receives a fresh `Host` (storage, deadline, limits,
  failure state). The fuel budget and epoch deadline are armed for that call.
- Before use, the store is bound to placeholder storage. Any guest host call on it
  fails, so a pre-instantiated instance cannot reach real state.
- The pool is refilled to `K` after each call, inside the padded interval. Refill
  time is excluded from `work_ns` and falls before the padding wait.
- A module whose pre-instantiation fails (for example, an unknown import) is
  rejected by `register` while `K > 0`. Pools therefore stay uniform. A failed
  refill at invocation time stops early, and that module then uses the per-call path
  until its pool refills.

Assumption: pre-instantiation runs any start function before the request. The only
host functions are `oblivion.read` and `oblivion.write`, and both fail on the
placeholder. The start function receives no request data. So pre-instantiation
changes when setup runs, not what it computes. Fuel bounds start-function work.

The per-call path, `execute_unpadded_baseline`, and the public API other than the
new methods are unchanged.

## Tests

Command (serial):

    cargo test --locked -p oblivion-exec --test ready -- --test-threads=1

Result: 8 passed, 0 failed.

- default 0 gives the same results as before, with no pool entries;
- counts above 16 are rejected and keep the previous setting;
- every module keeps the configured count at rest, before and after calls;
- a module registered after the setting gets a full pool;
- no memory carries over between calls (a probe module reads a byte, returns it and
  writes over it, and every call sees 0);
- a trap does not poison the next instance, for the trapping module or any other;
- pooled and per-call results match for `echo`, `sum` and `fibonacci`;
- a module with an unresolvable import is rejected at registration while pooling.

The existing executor suites also pass: `cargo test --locked -p oblivion-exec -- --test-threads=1`
reports 5, 8 and 5 passed in its three integration binaries. Clippy with `-D warnings`
passes for the crate, including the examples.

## Measurement

Command (release, 150 runs per module, three modules, 450 calls per K):

    cargo run --locked --release -p oblivion-exec --example ready_measure -- experiments/results/ready-pool-20261226/measure.json 150

Raw output: `experiments/results/ready-pool-20261226/measure.json`. Class: `Class::small()`
(deadline 100 ms, read at 50%, commit at 65%). Load average at start: 5.65.
Wall-clock on a shared machine. Not a network or production measurement.

| K per module | Calls | Pool setup per instance (ms) | Guest window `work_ms` p50 / p99 | Padding excess p50 / p99 / max (ms) | RSS change (KiB) |
| ---: | ---: | ---: | --- | --- | ---: |
| 0 | 450 | (per call) | 65.54 / 66.61 | 0.146 / 0.311 / 2.62 | 0 |
| 1 | 450 | 0.024 | 65.53 / 65.90 | 0.143 / 1.276 / 2.37 | 0 |
| 4 | 450 | 0.014 | 65.53 / 65.83 | 0.144 / 1.079 / 2.85 | 0 |
| 16 | 450 | 0.011 | 65.55 / 66.11 | 0.158 / 0.872 / 2.25 | 0 |

All 1,800 calls returned `Success`, and every pool ended at `K`.

## What this shows

- **Refill fits.** One refill takes about 0.01 to 0.02 ms per instance, against a
  35 ms padded interval (100 ms deadline minus the 65 ms commit). The maximum padding
  excess is 2.25 to 2.85 ms for every K. That is the same sleep jitter as K = 0, so
  refill does not push publication past the deadline in these runs.
- **No measurable gain in the guest window.** `work_ms` is about 65.5 ms for every K.
  The schedule fixes the window: reads begin at 50% and commit at 65% of the deadline.
  Per-call instantiation costs about 0.01 to 0.02 ms, which is under 0.2% of the 15 ms
  window, so there is little for a pool to save. This workload shows no benefit.
- **Padding p99 is higher with K > 0.** It is 0.87 to 1.28 ms, against 0.31 ms for K = 0.
  The cause is not established. The sample is 450 calls per configuration, the machine
  was loaded, and the maxima are similar, so this is not evidence of a regression. It
  is a point to recheck if the option is ever enabled.
- **Memory.** The RSS change is 0 KiB at page granularity. Untouched instance pages are
  not resident, so the virtual reservation was not measured.

## Decision

The plan allows reverting only if refill does not fit the padded interval. It fits,
so the option stays in, opt-in with default 0. It is not recommended for enabling.
The measurement shows no benefit on this workload, and the p99 difference is open.

## Claims not made

- No timing-privacy claim. The padded interval is wall-clock, and pool refill is
  per module. A per-module difference at the microsecond scale is not analysed here.
- No claim about real provisioning. Kubernetes and real runtime pools are outside
  the roadmap scope (matrix row A06).
- No claim beyond Linux on this machine.
