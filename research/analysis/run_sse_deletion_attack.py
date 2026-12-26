"""Runs the SSE deletion-inference study in the order the preregistration gives:
control first, then protected modes only if the control gate passes.

Usage:
  .venv/bin/python research/analysis/run_sse_deletion_attack.py \
      ROOT COLLECTOR_BINARY CONFIG.json

ROOT must not exist. Every phase uses exclusive creates. Prediction receives
only observer and auxiliary paths; scoring alone opens private truth.
"""

from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import sse_deletion_attack as study  # noqa: E402

MODE_SCHEDULE = {
    'leaky_control': 'independent',
    'protected_independent': 'independent',
    'protected_fixed_lag': 'fixed-lag',
}
PROTECTED = ('protected_independent', 'protected_fixed_lag')
GATE = 0.90
TRIALS = 30
BASE_SEED = 20261226


def trial_dir(base: Path, trial: int) -> Path:
    return base / f'trial-{trial:02d}'


def phase_of(mode: str) -> str:
    return 'control' if mode == 'leaky_control' else 'protected'


def collect(root: Path, binary: Path, mode: str, trial: int, role: str) -> None:
    seed = BASE_SEED + trial
    schedule = study.make_schedule(seed, MODE_SCHEDULE[mode], role)
    phase = phase_of(mode)
    private = root / phase / 'private' / mode / f'trial-{trial:02d}'
    observer = root / phase / 'observer' / mode / f'trial-{trial:02d}'
    private.mkdir(parents=True, exist_ok=True)
    observer.mkdir(parents=True, exist_ok=True)
    schedule_path = private / f'{role}-schedule.json'
    with schedule_path.open('x') as handle:
        handle.write(json.dumps(schedule, sort_keys=True))
    observer_path = observer / f'{role}.jsonl'
    truth_path = private / f'{role}-truth.jsonl'
    result = subprocess.run(
        [str(binary), mode, str(schedule_path), str(observer_path), str(truth_path)],
        capture_output=True, text=True, timeout=600,
    )
    if result.returncode != 0:
        raise RuntimeError(f'collector failed for {mode} trial {trial} {role}: {result.stderr.strip()}')
    if role == 'profile':
        labels = {}
        for line in truth_path.read_text().splitlines():
            row = json.loads(line)
            if row.get('event') == 'search' or row['keyword'] != 'target' or row['t_ms'] < 1000:
                continue
            labels[row['address']] = 1 if row['operation'] == 'delete' else 0
        aux = root / phase / 'auxiliary' / mode / f'trial-{trial:02d}'
        aux.mkdir(parents=True, exist_ok=True)
        with (aux / 'profile-labels.json').open('x') as handle:
            handle.write(json.dumps(labels, sort_keys=True))


def truth_labels(truth_path: Path) -> dict[str, bool]:
    labels = {}
    for line in truth_path.read_text().splitlines():
        row = json.loads(line)
        if row.get('event') == 'search' or row['keyword'] != 'target' or row['t_ms'] < 1000:
            continue
        labels[row['address']] = row['operation'] == 'delete'
    return labels


def predict(root: Path, mode: str, trial: int) -> dict:
    """Observer and auxiliary inputs only. No private path is opened here."""
    phase = phase_of(mode)
    leaky = mode == 'leaky_control'
    obs = root / phase / 'observer' / mode / f'trial-{trial:02d}'
    aux = root / phase / 'auxiliary' / mode / f'trial-{trial:02d}'
    profile_rows = study.read_observer(obs / 'profile.jsonl', leaky)
    target_rows = study.read_observer(obs / 'target.jsonl', leaky)
    profile_labels = {k: int(v) for k, v in json.loads((aux / 'profile-labels.json').read_text()).items()}
    profile_window, pb, pf = study.scored_window(profile_rows)
    lag = study.estimate_lag(profile_window, profile_labels)
    profile_features = study.features(profile_window, pb, pf, lag, leaky)
    counts = study.fit_naive_bayes(profile_features, profile_labels)
    target_window, tb, tf = study.scored_window(target_rows)
    target_features = study.features(target_window, tb, tf, lag, leaky)
    predicted = {addr: study.predict_delete(counts, value) for addr, value in target_features.items()}
    return {'mode': mode, 'trial': trial, 'estimated_lag_ms': lag, 'predicted_delete': predicted}


def score(root: Path, mode: str, trial: int, predictions: dict) -> float:
    """Scoring is the only step that reads target truth."""
    phase = phase_of(mode)
    truth = truth_labels(root / phase / 'private' / mode / f'trial-{trial:02d}' / 'target-truth.jsonl')
    target_addresses = set(predictions['predicted_delete'])
    truth = {a: v for a, v in truth.items() if a in target_addresses}
    if len(truth) != 128:
        raise ValueError('truth does not cover the scored window')
    return study.balanced_accuracy(predictions['predicted_delete'], truth)


def write_json(path: Path, value) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('x') as handle:
        handle.write(json.dumps(value, indent=2, sort_keys=True) + '\n')


def run_mode(root: Path, binary: Path, mode: str) -> dict:
    scores = []
    per_trial = []
    for trial in range(TRIALS):
        for role in study.ROLES:
            collect(root, binary, mode, trial, role)
        predictions = predict(root, mode, trial)
        phase = phase_of(mode)
        pred_dir = root / f'{phase}-analysis' / 'predictions' / mode
        write_json(pred_dir / f'trial-{trial:02d}.json', predictions)
        accuracy = score(root, mode, trial, predictions)
        scores.append(accuracy)
        per_trial.append({'trial': trial, 'balanced_accuracy': accuracy,
                          'estimated_lag_ms': predictions['estimated_lag_ms']})
    mean, low, high = study.bootstrap_interval(scores)
    return {'mode': mode, 'mean': mean, 'ci_low': low, 'ci_high': high, 'trials': per_trial}


def main(argv: list[str]) -> int:
    if len(argv) != 4:
        print('usage: run_sse_deletion_attack.py ROOT COLLECTOR_BINARY CONFIG.json', file=sys.stderr)
        return 2
    root = Path(argv[1])
    binary = Path(argv[2])
    config = Path(argv[3])
    root.mkdir(parents=False, exist_ok=False)
    shutil.copyfile(config, root / 'config.json')
    control = run_mode(root, binary, 'leaky_control')
    write_json(root / 'control-analysis' / 'gate.json', control)
    if control['ci_low'] < GATE:
        report = {'control': control, 'protected': 'not evaluated: control gate failed'}
        write_json(root / 'report.json', report)
        print(f"control gate failed: lower bound {control['ci_low']!r} < {GATE}")
        return 1
    protected = {mode: run_mode(root, binary, mode) for mode in PROTECTED}
    write_json(root / 'protected-analysis' / 'metrics.json', protected)
    write_json(root / 'report.json', {'control': control, 'protected': protected})
    digest = hashlib.sha256((root / 'report.json').read_bytes()).hexdigest()
    print(f'report sha256 {digest}')
    return 0


if __name__ == '__main__':
    raise SystemExit(main(sys.argv))
