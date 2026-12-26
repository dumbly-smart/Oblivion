"""Runs the ORAM operation-type study in the preregistered order.

Usage:
  .venv/bin/python research/analysis/run_oram_operation_type.py ROOT CONFIG.json

Order: collect and predict the leaky-operation control, score it, check its gate.
Only if the gate passes are encrypt_only and path_oram collected and analysed.
Predictions and their digests for a phase are written before any scorer opens
truth. ROOT must not exist. The git tree must be clean at the start, so that
metadata records a real commit. Binaries come from target/release/examples and
must be built with --locked first.
"""

from __future__ import annotations

import datetime as dt
import gzip
import hashlib
import json
import os
import platform
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import oram_operation_type as study  # noqa: E402

REPO = Path(__file__).resolve().parents[2]
EXAMPLES = REPO / 'target' / 'release' / 'examples'
GATE = 0.90
TRIALS = 30
MODES_CONTROL = ('leaky_operation',)
MODES_EVALUATED = ('encrypt_only', 'path_oram')


def git(*args: str) -> str:
    return subprocess.run(['git', *args], cwd=REPO, capture_output=True, text=True, check=True).stdout.strip()


def require_clean_tree() -> tuple[str, str]:
    """Tracked files must be unmodified. Untracked output from earlier runs is
    allowed and is listed in metadata, so that it is not hidden."""
    if git('status', '--porcelain', '--untracked-files=no'):
        raise RuntimeError('tracked files must be unmodified before collection; commit first')
    return git('rev-parse', 'HEAD'), git('status', '--porcelain')


def sha256_file(path: Path) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def write_exclusive(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('x', encoding='utf-8') as handle:
        handle.write(text)


def copy_exclusive(source: Path, target: Path) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    with source.open('rb') as src, target.open('xb') as dst:
        shutil.copyfileobj(src, dst)


def gzip_exclusive(source: Path, target: Path) -> None:
    """Gzip with zero mtime and no stored file name, so output is reproducible."""
    target.parent.mkdir(parents=True, exist_ok=True)
    with source.open('rb') as src, target.open('xb') as raw:
        with gzip.GzipFile(filename='', mode='wb', fileobj=raw, mtime=0) as dst:
            shutil.copyfileobj(src, dst)


def harness_config(seed: int, mode: str) -> dict:
    config = {
        'version': 1, 'blocks': 32, 'bucket_capacity': 4, 'block_bytes': 64,
        'operations': study.ACCESSES, 'warmup': 16, 'trials': 2, 'seed': seed,
        'workload': 'configured_distribution',
        'address_distribution': {str(i): 1 / 32 for i in range(32)},
        'hot_addresses': list(range(16)), 'read_probability': 0.5,
    }
    if mode == 'path_oram':
        config['backend'] = 'isolated_process'
    return config


def phase_of(mode: str) -> str:
    return 'control' if mode in MODES_CONTROL else 'evaluated'


def run_trial(root: Path, scratch: Path, mode: str, trial: int, profile_seed: int, commands: list) -> None:
    phase = phase_of(mode)
    trial_name = f'trial-{trial:02d}'
    run = scratch / mode / trial_name
    config = harness_config(profile_seed, mode)
    run_config = scratch / mode / f'{trial_name}.config.json'
    run_config.parent.mkdir(parents=True, exist_ok=True)
    run_config.write_text(json.dumps(config, sort_keys=True), encoding='utf-8')
    if mode == 'path_oram':
        argv = [str(EXAMPLES / 'oram-measure'), str(run_config), str(run)]
    else:
        argv = [str(EXAMPLES / 'oram-control'), mode, str(run_config), str(run)]
    commands.append(' '.join(argv))
    result = subprocess.run(argv, capture_output=True, text=True, timeout=1800)
    if result.returncode != 0:
        raise RuntimeError(f'{argv[0]} failed for {mode} {trial_name}: {result.stderr.strip()}')
    base = root / phase
    private = base / 'private' / mode / trial_name
    for session, role in ((0, 'profile'), (1, 'target')):
        gzip_exclusive(run / f'isolated-observer-{session}.jsonl',
                       base / 'observer' / mode / trial_name / f'{role}.jsonl.gz')
        gzip_exclusive(run / f'private-{session}.jsonl', private / f'{role}.jsonl.gz')
    write_exclusive(private / 'run-config.json', run_config.read_text(encoding='utf-8'))
    copy_exclusive(run / 'isolated-service.json', private / 'service.json')
    copy_exclusive(run / 'summary.jsonl', private / 'summary.jsonl')
    labels = []
    for line in study.read_text(run / 'private-0.jsonl').splitlines():
        row = json.loads(line)
        labels.append({'step': row['step'], 'label': 1 if row['write'] else 0})
    labels.sort(key=lambda r: r['step'])
    write_exclusive(base / 'auxiliary' / mode / trial_name / 'profile-labels.jsonl',
                    ''.join(json.dumps(r, sort_keys=True) + '\n' for r in labels))


def profile_labels(path: Path) -> dict[int, int]:
    rows = [json.loads(line) for line in study.read_text(path).splitlines()]
    if any(set(row) != {'step', 'label'} for row in rows):
        raise ValueError('auxiliary labels must have exactly step and label')
    return {row['step']: row['label'] for row in rows}


def predict(root: Path, mode: str, trial: int) -> Path:
    """Prediction step. Reads observer and auxiliary files only. It never opens
    the private directory."""
    phase = phase_of(mode)
    trial_name = f'trial-{trial:02d}'
    obs = root / phase / 'observer' / mode / trial_name
    aux = root / phase / 'auxiliary' / mode / trial_name
    predicted = study.predict_session(obs / 'profile.jsonl.gz', obs / 'target.jsonl.gz',
                                      profile_labels(aux / 'profile-labels.jsonl'), mode)
    out = root / f'{phase}-analysis' / 'predictions' / mode / f'{trial_name}.json'
    write_exclusive(out, json.dumps({str(k): v for k, v in sorted(predicted.items())}, sort_keys=True))
    return out


def write_prediction_digests(root: Path, phase: str) -> None:
    """One digest file per analysis phase, written after all predictions in it and
    before any scorer runs."""
    analysis = root / f'{phase}-analysis'
    digests = {}
    for path in sorted((analysis / 'predictions').rglob('*.json')):
        digests[path.relative_to(analysis).as_posix()] = sha256_file(path)
    write_exclusive(analysis / 'predictions-sha256.json', json.dumps(digests, indent=2, sort_keys=True) + '\n')


def score(root: Path, mode: str, trial: int) -> float:
    """Scoring step. Reads stored predictions, checks their digest, and reads truth."""
    phase = phase_of(mode)
    trial_name = f'trial-{trial:02d}'
    analysis = root / f'{phase}-analysis'
    out = analysis / 'predictions' / mode / f'{trial_name}.json'
    digests = json.loads((analysis / 'predictions-sha256.json').read_text(encoding='utf-8'))
    relative = out.relative_to(analysis).as_posix()
    if sha256_file(out) != digests[relative]:
        raise ValueError(f'prediction digest mismatch for {mode} {trial_name}')
    predicted = {int(k): v for k, v in json.loads(out.read_text(encoding='utf-8')).items()}
    truth_rows = [json.loads(line) for line in study.read_text(
        root / phase / 'private' / mode / trial_name / 'target.jsonl.gz').splitlines()]
    truth = {row['step']: bool(row['write']) for row in truth_rows}
    return study.balanced_accuracy(predicted, truth)


def run_phase(root: Path, scratch: Path, modes: tuple, config: dict, commands: list, commit: str,
              untracked_at_start: str) -> dict:
    """Collect every trial of every mode in the phase, predict them all, write the
    digests, then score. Returns per-mode summaries."""
    start = dt.datetime.now(dt.timezone.utc)
    for mode in modes:
        for trial in range(TRIALS):
            run_trial(root, scratch, mode, trial, config['base_seed'] + 2 * trial, commands)
    for mode in modes:
        for trial in range(TRIALS):
            predict(root, mode, trial)
    phase = phase_of(modes[0])
    write_prediction_digests(root, phase)
    results = {}
    for mode in modes:
        scores = [score(root, mode, trial) for trial in range(TRIALS)]
        mean, low, high = study.bootstrap(scores)
        results[mode] = {'mode': mode, 'mean': mean, 'ci_low': low, 'ci_high': high, 'trial_scores': scores}
    write_phase_metadata(root, phase, modes, commands, commit, start, untracked_at_start)
    return results


def write_phase_metadata(root: Path, phase: str, modes: tuple, commands: list, commit: str,
                         start: dt.datetime, untracked_at_start: str) -> None:
    """metadata.json for one phase. It hashes every file the phase wrote, except
    metadata.json itself, and the frozen input files and binaries."""
    end = dt.datetime.now(dt.timezone.utc)
    written = {}
    for base in (root / phase, root / f'{phase}-analysis'):
        for path in sorted(base.rglob('*')):
            if path.is_file() and path.name != 'metadata.json':
                written[path.relative_to(root).as_posix()] = sha256_file(path)
    inputs = {
        'preregistration': REPO / 'docs' / 'ORAM_OPERATION_TYPE_PREREG_20261226.md',
        'configuration': REPO / 'experiments' / 'configs' / 'oram-operation-type-20261226.json',
        'Cargo.lock': REPO / 'Cargo.lock',
        'research/requirements.lock': REPO / 'research' / 'requirements.lock',
        'collector_python': REPO / 'research' / 'analysis' / 'run_oram_operation_type.py',
        'analyzer_python': REPO / 'research' / 'analysis' / 'oram_operation_type.py',
        'oram_control_binary': EXAMPLES / 'oram-control',
        'oram_measure_binary': EXAMPLES / 'oram-measure',
        'crates/oblivion-store/Cargo.toml': REPO / 'crates' / 'oblivion-store' / 'Cargo.toml',
    }
    for path in sorted((REPO / 'crates' / 'oblivion-store').rglob('*.rs')):
        inputs[path.relative_to(REPO).as_posix()] = path
    rust = subprocess.run(['rustc', '--version'], capture_output=True, text=True).stdout.strip()
    import numpy
    metadata = {
        'study': 'oram-operation-type-20261226',
        'phase': phase,
        'modes': list(modes),
        'status': 'completed',
        'start_utc': start.isoformat(),
        'end_utc': end.isoformat(),
        'commands': commands,
        'git_commit': commit,
        'tracked_tree_clean': True,
        'untracked_at_start': untracked_at_start.splitlines(),
        'rust': rust,
        'python': sys.version.split()[0],
        'numpy': numpy.__version__,
        'platform': platform.platform(),
        'cpu_model': next((line.split(':', 1)[1].strip() for line in
                           Path('/proc/cpuinfo').read_text().splitlines()
                           if line.startswith('model name')), 'unknown'),
        'allowed_cpus': next((line.split(':', 1)[1].strip() for line in
                              Path('/proc/self/status').read_text().splitlines()
                              if line.startswith('Cpus_allowed_list')), 'unknown'),
        'load_average': list(os.getloadavg()),
        'input_sha256': {name: sha256_file(path) for name, path in inputs.items()},
        'written_sha256': written,
    }
    write_exclusive(root / phase / 'metadata.json', json.dumps(metadata, indent=2, sort_keys=True) + '\n')


def main(argv: list[str]) -> int:
    if len(argv) != 3:
        print('usage: run_oram_operation_type.py ROOT CONFIG.json', file=sys.stderr)
        return 2
    root = Path(argv[1])
    config_text = Path(argv[2]).read_text(encoding='utf-8')
    config = json.loads(config_text)
    commit, untracked_at_start = require_clean_tree()
    root.mkdir(parents=False, exist_ok=False)
    write_exclusive(root / 'config.json', config_text)
    job = os.environ.get('CLAUDE_JOB_DIR')
    scratch_parent = Path(job, 'tmp') if job and Path(job, 'tmp').is_dir() else None
    commands: list[str] = []
    with tempfile.TemporaryDirectory(dir=scratch_parent) as scratch_name:
        scratch = Path(scratch_name)
        control = run_phase(root, scratch, MODES_CONTROL, config, commands, commit, untracked_at_start)
        gate = control['leaky_operation']
        write_exclusive(root / 'control-analysis' / 'gate.json',
                        json.dumps(gate, indent=2, sort_keys=True) + '\n')
        if gate['ci_low'] < GATE:
            write_exclusive(root / 'report.json', json.dumps({
                'control': gate, 'other_modes': 'not evaluated: control gate failed'},
                indent=2, sort_keys=True) + '\n')
            print(f"control gate failed: lower bound {gate['ci_low']!r} < {GATE}")
            return 1
        evaluated = run_phase(root, scratch, MODES_EVALUATED, config, commands, commit, untracked_at_start)
    write_exclusive(root / 'evaluated-analysis' / 'metrics.json',
                    json.dumps(evaluated, indent=2, sort_keys=True) + '\n')
    report = {'control': gate, 'evaluated': evaluated}
    write_exclusive(root / 'report.json', json.dumps(report, indent=2, sort_keys=True) + '\n')
    print('report sha256', sha256_file(root / 'report.json'))
    return 0


if __name__ == '__main__':
    raise SystemExit(main(sys.argv))
