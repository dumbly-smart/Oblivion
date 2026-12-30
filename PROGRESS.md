# Project progress snapshot

**Updated:** 2026-12-30. This snapshot preserves the historical 2026-12-26 content date:
an opt-in same-host shared snapshot backend was added for remote
invocation workers (`702e1c987`, fix `fa62f21a7`), with real mTLS worker recovery tests
and SIGKILL-style local failpoint tests. The full validator at `40169a8f1` passed
(recorded in `docs/IMPLEMENTATION_STATUS.md`). Multi-host, NFS/SMB and power-loss
claims remain untested.

**Earlier update: 2026-12-02.** Remote invocation and checkpoint anchors now use
per-slot expiring writer leases and monotonically increasing fencing tokens.
The witness checks each token in the same transaction as checkpoint/receipt
publication. Protocol and SQLite schema are v5; local Unix protocol v2 is
unchanged. The serial workspace suite passed (214 passed, 0 failed, 1 ignored),
as did formatting and warning-denied workspace Clippy. A restart integration
test releases its writer-capable inspection adapter before starting the next
worker. Leases fence anchor writes but do not share worker-local snapshots or
make multi-host recovery safe. See [remote lease details](docs/REMOTE_WRITER_LEASES.md).

The socket study remains an independently verified control-only stop on
source commit `54ad771ba`. Across 30 trials, plaintext A scored AUC 1.000000
[1.000000, 1.000000]; encrypt-only B scored 0.566146 [0.516667, 0.616146].
B's interval lower endpoint is above chance, but its mean missed the frozen
0.70 positive-control threshold. The runner therefore withheld C–G. The first
capture was excluded after a verifier artifact-layout bug; both attempts and
the exclusion are retained. The complete source validator for that fix
passed all 10 commands, including 316 Python tests and the million-operation
ORAM stress test. Continue with other feasible roadmap items; do not weaken
this study's preregistered gate.

Historical status follows. Rust runtime source at the selected-scope gate was
`24ded25d` on
`codex/oblivion-research-platform`; the rank-64 study ran at `e7813b99`, and
the independent bundle verifier/tests were added in `d5d90054`. The frequency
secondary plan and verifier/tests were pushed in `80678c6d` and `22bb0024`.
The study protocol/config was frozen in `d5847766` before collection. The chronological record is
[docs/IMPLEMENTATION_STATUS.md](docs/IMPLEMENTATION_STATUS.md), and the full
requirement audit is [docs/REQUIREMENTS_MATRIX.md](docs/REQUIREMENTS_MATRIX.md).

## Current state

Oblivion is a functioning local Rust research prototype. It integrates a
fixed-shape epoch path, two-server XOR PIR, bounded Wasmtime execution, staged
Path ORAM state, signed registry rows, a separate attack harness, and optional
local or remote durability. This does not complete every extension in the
fourteen-week roadmap and does not make the system production-safe. Processes
and Wasmtime simulate a trusted-executor boundary; neither is a hardware TEE.

The latest Rust runtime change bounds concurrent remote mTLS connection handling:
four fixed TLS/frame workers share a queue capped at sixteen accepted sockets,
with a five-second I/O deadline that includes queue wait. SQLite operations
remain serialized through one connection. A full queue closes the newly
accepted connection. Per-certificate/per-slot token buckets default to 100
requests per second with burst 200. They reset on restart and do not cover TCP
accepts, TLS handshakes, IP-level limits, or multiple witness instances.
The latest research tooling adds independent verifiers for isolated ORAM
bundles, frequency analyses, and the rank-64 transition analysis. These
validate raw hashes, paired schedules where applicable, fixed event/frame
shape, process masks, target-only predictions, trial metrics, and bootstrap
statistics.

The first optional invocation-boundary size/timing study completed on the
local A–G component harness. Its independent verifier checked 8,404 raw-file
hashes, 1,680 session directories, and 13,440 truth rows. Plaintext A passed
at AUC 1.000; encrypt-only B scored 0.6896 [0.6531, 0.7260], below the frozen
0.70 gate, so C–G were withheld. The [report](docs/INVOCATION_BOUNDARY_ATTACK_20261030.md)
documents the result and local measurement boundary.

A second, informed follow-up collected fresh sessions and added six
session-normalized size/timing features. A again passed at AUC 1.000; B scored
0.69896 [0.66823, 0.73177], just below the unchanged 0.70 threshold. The
evaluator withheld C–G. A separate verifier reconstructed features from raw
observer frames, replayed all 960 control predictions, and checked 4,204 raw
file hashes. The full Python suite passed 272 tests with four existing skips;
the release harness built. Both studies use the local in-process observer,
not real network arrival times. See the [follow-up report](docs/INVOCATION_CONTEXT_ATTACK_20261030.md).

## Loopback transport implementation

The A–G component harness now has a separate `system-tcp` path that runs each
mode/session through a fresh worker process over loopback TCP. Its bounded
four-byte frame codec, inherited-pipe channel bootstrap, socket observer, and
actual registry/PIR/WASM/storage execution are covered by focused tests; all
seven mode response oracles passed. The socket observer is an application
boundary trace, not packet capture. Its local PIR pair and memory-backed ORAM
remain inside the worker. Full workspace format and warning-denied Clippy
passed; the initial serial full workspace test passed 203 tests with zero
failures and one ignored million-operation ORAM stress test. Follow-up review
hardening now rejects mode-incompatible frame prefixes before body reads and
uses one absolute 30-second deadline per frame. The latest serial full
workspace run passed 206 tests with zero failures and one ignored stress test.
No new attack result is claimed for these traces.
See [the protocol](docs/PROTOCOL.md), [the architecture](docs/ARCHITECTURE.md),
and [next steps](docs/NEXT_STEPS.md).

## Latest measurement

The latest completed independent ORAM leaf/timing study is the preregistered
2026-10-30 rank-64 Zipf/Markov replication. Plaintext and encrypt-only controls
scored mean ROC AUC 1.0000; Path ORAM scored 0.502474 with a 95%
trial-bootstrap interval [0.496502, 0.508492]. The interval includes chance:
the result is inconclusive for the fixed classifier, workload, host, and
handler-only timing boundary. It is not a security proof. The complete raw
bundle, source/binary hashes, independent verification, plot, preregistration,
and interpretation are indexed in [REPORTS.md](REPORTS.md).

A separate post-hoc frequency-only tag attack reused those same rank-64
sessions. Plaintext and encrypt-only controls both scored AUC 1.000; the ORAM
scorer measured 0.496447 [0.491316, 0.501515], inconclusive for this attack
and workload. It is not an independent replication. Its frozen analysis plan,
raw report/predictions, result interpretation, and independent verification
are linked from [REPORTS.md](REPORTS.md).

A preregistered fresh-seed replication then increased Markov address
persistence to 0.60 and collected 30 new trials. Both the collector's temporal
attacker controls and the frequency attack's controls passed. The frequency
scorer measured ORAM AUC 0.502248 [0.498132, 0.506253], with an interval
including chance. It is independent session evidence for this changed
workload, not a blind replication or a security proof. Its two verified
bundles and report are linked in [REPORTS.md](REPORTS.md).

The latest ORAM attack evaluation used a fresh seed and address persistence
0.80 for a preregistered one-step transition lookup. Its plaintext and
encrypt-only controls passed at AUC 0.898148 [0.895392, 0.900593]; Path ORAM
scored 0.502017 [0.497459, 0.506447]. The interval includes chance and mean
raw accuracy is below the profile-majority baseline. Its independent verifier
checked 1,440 raw files and 90 target-only prediction files and recomputed
trial metrics and intervals. The attack shares collection sessions with the
temporal study, uses no target-label features, and is not a published-attack
reproduction. See its [preregistration and report](docs/ORAM_RANK64_TRANSITION_REPLICATION_20261030.md).

The completed persistent SSE journal benchmark ran 30 trials at each of 64,
257, 1,024, and 4,093 postings, with five fresh-process reopens per index. Its
application-level encrypted journal-byte amplification ranged from 84.037× to
244.754×. This is not SQLite/WAL or physical storage write amplification; see
[the result report](docs/SSE_JOURNAL_BENCHMARK_20261028_RESULT.md).

## Verification status

Current source revision: `904d648cf` (DPF backend and review fixes on top of
`6c783a435`). The validator `.venv/bin/python scripts/validate.py
target/validation-20261227-dpf` exited 0 for all ten commands. The source digest
was `62a3003e9c33896d…` before and after the run. Commands and exit codes:

- `cargo fmt --all --check`: 0.
- `cargo clippy --locked --workspace --all-targets -- -D warnings`: 0.
- `cargo test --locked --workspace -- --test-threads=1`: 0. Total 299 passed, 0
  failed, 2 ignored.
- `cargo build --locked --release --workspace --bins --examples`: 0.
- Reference `research/oram_reference`: fmt, clippy, test and release build, all 0.
- `.venv/bin/python -m unittest discover -s research/tests`: 0. 362 tests, OK.
- `cargo test --locked --release -p oblivion-store million_operation_oracle -- --ignored --exact`:
  0. 1 passed in 114.9 s.

The PIR reference workspace `research/pir_reference/naive` was not part of the
validator. It builds with `cargo build --locked --offline`, exit 0, at this revision.

Not run for this revision: the CI failpoint commands (run locally at
`cbf581fe1`), and the hosted CI result for `904d648cf`, which is listed in
[docs/IMPLEMENTATION_STATUS.md](docs/IMPLEMENTATION_STATUS.md).

Earlier gate results remain valid only for their recorded revisions. See the
per-commit evidence in [docs/IMPLEMENTATION_STATUS.md](docs/IMPLEMENTATION_STATUS.md).

## Latest ORAM study

The rank-64 Zipf/Markov handler-timing study completed after the preregistration
and configuration were committed in `d5847766`:

- [Preregistration](docs/ORAM_RANK64_MARKOV_REPLICATION_PREREG_20261030.md)
- [Configuration](experiments/configs/oram-isolated-rank64-markov-replication-20261030.json)
- [Results](docs/ORAM_RANK64_MARKOV_REPLICATION_20261030.md)
- [Raw bundle and independent verification](experiments/results/oram-isolated-rank64-markov-replication-20261030/)
- [Post-hoc frequency-only result and verification](docs/ORAM_RANK64_FREQUENCY_ORIENTATION_SECONDARY_20261030.md)
- [Fresh-seed frequency replication, preregistration, and two verified bundles](docs/ORAM_RANK64_FREQUENCY_REPLICATION_20261030.md)
- [Fresh-seed transition attack replication and final verification](docs/ORAM_RANK64_TRANSITION_REPLICATION_20261030.md)

Its 30-trial positive controls passed at AUC 1.000; Path ORAM scored 0.502474
[0.496502, 0.508492]. Independent verification matched 1,440 raw hashes,
all 240 paired schedules, 90 prediction trials, and the captured executable
hashes. The output is immutable; a reproduction requires a new preregistered
seed and directory. The next active experiment should measure a separate
externally visible request/response boundary under a frozen protocol.

## Implemented components

- `oblivion-store`: Path ORAM with fixed encrypted buckets, memory and bounded
  file backends, trusted map/stash state, freshness checks, checkpoints, and a
  separate million-operation oracle tier.
- `oblivion-pir` and `oblivion-server`: fixed-record XOR PIR, authenticated
  worker transport, two worker processes, signed registry validation, and a
  local multi-component demo. PIR privacy requires that the two servers do
  not collude; the local process topology does not establish this assumption.
- `oblivion-exec` and `oblivion-batcher`: Wasmtime fuel/resource limits,
  fixed-size invocation and response envelopes, bounded scheduling, dummy
  work, and staged fixed-count ORAM state accesses.
- `oblivion-registry` and `oblivion-anchor`: signed fixed-size catalog records,
  local SQLite/Unix anchoring, and an optional single mTLS witness for catalog,
  SSE, checkpoint, and invocation freshness operations.
- `oblivion-sse`: constrained GGM-inspired search, persistent encrypted client
  journals, and explicit search-pattern/result-volume leakage documentation.
- `oblivion-harness` and `research/`: observer/label-separated traces,
  positive-control attacks, trial-level analysis, reproducible reports, and
  an autoscaling simulator rather than a production scaler.

## Remaining work in the active sequence

1. Preserve the historical 100 ms pipeline timeout record for source
   `24ded25d`; its original host-specific cause is not established. A separate
   current-head mixed-function test failure was traced to its three-client
   correctness workload occasionally crossing the default 100 ms runtime
   deadline. That test now requests 250 ms explicitly; the production default,
   runtime deadline behavior, and retry policy are unchanged.
2. The socket-trace study is preregistered before collection. Mode-selective
   TCP collection and strict trace extraction are implemented. A/B can be
   collected separately; the default still runs A–G. The parser validates
   schedule classes, ordered frame pairs, sizes, and timestamps, then joins
   labels only into evaluation metadata. The focused Python suite passes and a
   real release A/B smoke trace extracted 128 visible invocations. The A/B-only
   evaluator uses the frozen model, session split, 5,000-resample trial
   bootstrap, and both strict gates. The phased runner captures controls first,
   retains partial failures, hashes source/binary/config/raw files, requires a
   clean source worktree, and refuses target collection unless both gates are
   validated. Synthetic orchestration
   tests verify the failed-gate stop. The independent bundle verifier
   reconstructs raw features, session splits, models, trial metrics and
   bootstrap intervals, verifies the control receipt before target collection,
   and checks control-only stop-rule compliance. It passed focused adversarial
   tests and the full source validator. The accepted loopback study completed
   with A passing and B below the preregistered mean-AUC threshold; C–G were
   correctly withheld. See the control-only report. This result does not
   generalize to packet-capture or remote-network timing.
3. The optional extension scope from the 2026-12-26 completion plan is closed
   (see [COMPLETION_AUDIT.md](docs/COMPLETION_AUDIT.md) and
   [REPORTS.md](REPORTS.md)). The DPF PIR backend is an opt-in library (`6c783a435`).
   The owner accepted the MPL-2.0 licence of `prio` on 2026-12-27. Its independent
   cryptographic review is still open. The Azure window redesign ran on 2026-12-27
   (protocol `e603b9cb6`, results `95e41c6af`); the first window overloads the
   simulator. Deployment-dependent items stay open in
   [docs/NEXT_STEPS.md](docs/NEXT_STEPS.md), preserving the threat model.

Known boundaries remain: no hardware TEE or attestation; no proof that PIR
servers do not collude; a single trusted witness can be rolled back and sees
checkpoint handles that contain snapshot keys; SSE is not backward-private;
the autoscaler is a simulator; and measured attacks cover only their declared
features and workloads.

## 2026-12-30 final runtime review and ORAM observations

The latest committed base for this update is `26e36d515`. The runtime
integration through the recursive worker, mTLS witness, restart recovery,
open-loop metadata, commit-window failure tests, and release-tier recursive
oracle was reviewed. Open-loop metadata now preserves the configured execution
deadline when an environment override is set. The stash observations tests no
longer require OS-random workloads to produce different occupancies.
Path checkpoints are checked against each observed stash count, with a
deterministic production checkpoint/restore test for 0, 1, and 2 stash entries.
Recursive checkpoints already have deterministic length coverage for 0, 1, 2,
and 8 entries. The observations report now states that random cross-occupancy
comparisons are conditional.

Validation on this source:

| Command | Exit | Result |
| --- | ---: | --- |
| `cargo fmt --all --check` | 0 | clean |
| `cargo clippy --locked --workspace --all-targets -- -D warnings` | 0 | clean |
| `cargo test --locked --workspace -- --test-threads=1` | 0 | passed; 2 long-tier tests ignored by the debug suite |
| `cargo test --locked -p oblivion-server --features test-failpoints -- --test-threads=1` | 0 | passed, including commit-window failpoint tests |

The default workspace command does not enable the feature-gated commit-window
tests. The full project validator, Python research suite, and ignored release-tier
tests were not rerun in this pass. Earlier validation records above remain tied
to their stated source revisions.

Hosted CI run `52812703295` for `0f42b429f` failed before creating any jobs;
GitHub reported a workflow-file issue and exposed no job logs. A rerun was not
available. The local gates above passed, but hosted verification remains pending.
