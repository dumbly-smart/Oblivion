# Loopback TCP Invocation Attack: Control-Only Result

## Outcome

The preregistered positive-control gate failed, so the study stopped after
plaintext mode A and encrypt-only mode B. A passed; B did not reach the frozen
mean-AUC threshold. Modes C–G were not collected or scored. Their missing
scores are not evidence that the defenses resist this attacker.

| Mode | Mean per-trial ROC AUC [95% CI] | Balanced accuracy [95% CI] | Raw accuracy [95% CI] | Majority baseline [95% CI] | Gate |
| --- | ---: | ---: | ---: | ---: | --- |
| A: plaintext | 1.000000 [1.000000, 1.000000] | 1.000000 [1.000000, 1.000000] | 1.000000 [1.000000, 1.000000] | 0.500000 [0.500000, 0.500000] | Pass |
| B: encrypt-only | 0.566146 [0.516667, 0.616146] | 0.512500 [0.466667, 0.560417] | 0.512500 [0.466667, 0.560417] | 0.500000 [0.500000, 0.500000] | Fail: mean AUC below 0.70 |

Each mode has 480 training observations and 480 held-out observations, with
240 observations from each function class in both splits. The B interval's
lower endpoint is above 0.50, but its mean AUC is below 0.70. The frozen gate
requires both conditions, so no protected-mode comparison is valid under this
protocol.

## Frozen method

The question, modes, attacker, features, thresholds, and stop rule were frozen
before socket-study collection in the
[preregistration](SOCKET_INVOCATION_ATTACK_PREREG_20261030.md). The config is
[`socket-invocation-attack-20261030.json`](../experiments/configs/socket-invocation-attack-20261030.json):
30 trials, four sessions per trial, 16 opportunities per session, 100 ms
epochs, and seed `20261033`. Each session has eight dummy opportunities, four
calls to function ID 0, and four calls to function ID 4. Sessions 0–1 train
the per-mode classifier; sessions 2–3 are held out. The same deterministic
schedule is paired across modes.

The offline supervised attacker uses only six socket-observer features:
framed request bytes, framed response bytes, log response latency, robust
session-normalized response latency, log request interarrival, and
within-session response-latency rank. It does not use frame bodies, function
IDs, private labels, storage addresses, ORAM leaves, registry indices, or
executor diagnostics as model features. Training-session labels are the
declared auxiliary knowledge; held-out labels are kept in a separate file.

The classifier is a 500-tree Random Forest with depth 6, minimum leaf size 2,
balanced class weights, one worker, and seed `20261220`. Function ID 0 is the
positive ROC-AUC class. The primary metric is the unweighted mean of the 30
trial-level ROC-AUC values. Intervals are percentile bootstraps over trial
units, with 5,000 resamples and seed `20261221`. Each control must have mean
AUC at least 0.70 and lower 95% endpoint greater than 0.50.

## Collection and verification

The accepted collection ran from 2026-12-01 15:39:34.916961 UTC to
15:42:08.861545 UTC using source commit
[`54ad771ba`](https://github.com/dumbly-smart/Oblivion/commit/54ad771ba). The
source tree was clean. The release harness SHA-256 is
`a23157bb4eae72bb5e40246c8d1a695ea9124bd195787972932a09be1ab93406`.
The host was x86_64 Linux 6.18.65 with 24 logical CPUs; the platform did not
report a CPU model. The recorded 1/5/15-minute load averages before collection
were 3.545/3.115/3.091. The runtime was Rust 1.100.0 and Python 3.14.10, with
NumPy 2.5.4, SciPy 1.18.1, scikit-learn 1.9.1, and cryptography 50.0.2.

The collector exited 0 with status `stopped_control_failure`. Its independent
receipt verifies the A/B-only outcome, all 1,203 raw control files, 240
mode/session directories, paired schedules, 960 held-out predictions, source
and harness snapshots, and replayed metrics. The permanent raw bundle is
[`experiments/results/socket-invocation-attack-20261201-control-only/bundle/`](../experiments/results/socket-invocation-attack-20261201-control-only/bundle/);
the [independent receipt](../experiments/results/socket-invocation-attack-20261201-control-only/independent-verification.json)
and [collector receipt](../experiments/results/socket-invocation-attack-20261201-control-only/collector-verification-at-target-path.json)
are stored beside it. `observer.jsonl`, `storage-observer.jsonl`,
`private.jsonl`, and root `metrics.jsonl` are retained and integrity-checked;
they are not used to derive the socket attack features.

An earlier attempt on source commit `c576864d5` is preserved in
[`excluded-attempt-01/`](../experiments/results/socket-invocation-attack-20261201-control-only/excluded-attempt-01/)
with its rejected receipt and raw manifest. It stopped at verification because
the first verifier version expected only two per-session files and did not
allow the harness's additional observer and metrics files. It produced no
protected collection and contributes no score to this report. The verifier was
fixed and tested against the actual artifact layout before the accepted run.

## Scope and limitations

This observer is the worker's application-level loopback TCP boundary after
accept, not kernel packet capture, remote network timing, or a TEE. The worker
uses in-process PIR and memory-backed ORAM; this experiment does not test
two-server non-collusion or ORAM storage-trace privacy. The classifier is
informed by earlier local studies, uses only two synthetic function classes,
and has a fixed schedule and host. Its result applies only to the stated
workload, host, observer, split, and features.

The B score indicates some measured size/timing signal under this classifier,
but its mean does not satisfy the preregistered control threshold. Since the
positive-control gate failed, this study makes no comparison among C–G and no
claim about their privacy. It is not a security proof.

## Reproduction

Build the release harness and collect into a new ignored output directory from
a clean source tree:

```sh
cargo build --locked --release -p oblivion-harness
.venv/bin/python -m research.analysis.collect_socket_invocation_attack \
  experiments/configs/socket-invocation-attack-20261030.json \
  target/release/oblivion-harness \
  target/socket-invocation-attack-NEW
```

The runner refuses to overwrite an existing output. It verifies A/B first and
will collect C–G only if both controls pass. To replay the retained accepted
bundle and write a new receipt outside the bundle:

```sh
.venv/bin/python -m research.analysis.verify_socket_invocation_bundle \
  experiments/configs/socket-invocation-attack-20261030.json \
  experiments/results/socket-invocation-attack-20261201-control-only/bundle \
  target/socket-invocation-attack-verification-NEW.json
```
