"""Independent verifier for the ORAM operation-type bundle.

Shares no code with run_oram_operation_type.py or oram_operation_type.py. It
re-implements file reading, schema and shape checks, features, the exact-integer
naive Bayes rule, balanced accuracy and the trial bootstrap from the
preregistration text. It checks every recorded hash, recomputes every prediction
and score, and confirms the gate. It writes independent-verification.json, then
SHA256SUMS, which is the last file written.

Usage: .venv/bin/python research/analysis/verify_oram_operation_type_bundle.py ROOT
"""

import gzip
import hashlib
import json
import sys
from fractions import Fraction
from pathlib import Path

import numpy as np

REPO = Path(__file__).resolve().parents[2]
EXAMPLES = REPO / 'target' / 'release' / 'examples'
BIN_EDGES = [20, 22, 24, 26, 28, 30, 33, 36, 40, 44, 48, 53, 58, 64, 72, 80, 96, 128, 192, 256]
NUM_TRIALS = 30
ACCESSES = 1024
KS = {'event_count': 3, 'terminal_bucket': 63, 'recency': 8, 'read_time': 21, 'write_time': 22}
FEATURE_ORDER = ['event_count', 'terminal_bucket', 'recency', 'read_time', 'write_time']
EVENT_KEYS = {'step', 'direction', 'bucket', 'bytes', 'service_ns'}
FORBIDDEN = {'logical_address', 'is_write', 'label', 'latency_ns', 'stash', 'oracle_verified', 'seed', 'write'}


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def lines(path):
    path = Path(path)
    if path.name.endswith('.gz'):
        with gzip.open(path, 'rt', encoding='utf-8') as h:
            text = h.read()
    else:
        text = path.read_text(encoding='utf-8')
    return [json.loads(x) for x in text.splitlines()]


def expect_shape(events, mode, step, where):
    dirs = [e['direction'] for e in events]
    buckets = [e['bucket'] for e in events]
    if mode == 'leaky_operation':
        good = dirs in (['read'], ['read', 'write']) and len(set(buckets)) == 1
    elif mode == 'encrypt_only':
        good = dirs == ['read', 'write'] and len(set(buckets)) == 1
    else:
        r, w = buckets[:6], buckets[6:]
        good = dirs == ['read'] * 6 + ['write'] * 6 and r == w and r[0] == 0 and all(
            b in (2 * a + 1, 2 * a + 2) for a, b in zip(r, r[1:]))
    if not good:
        raise SystemExit(f'shape failure {where} step {step}: {dirs}')


def check_observer(rows, mode, where):
    grouped = {}
    last = -1
    for row in rows:
        if FORBIDDEN & set(row) or set(row) != EVENT_KEYS:
            raise SystemExit(f'schema failure {where}')
        if row['step'] < last or row['bytes'] != 316 or row['direction'] not in ('read', 'write'):
            raise SystemExit(f'row failure {where}')
        max_bucket = 62 if mode == 'path_oram' else 31
        if not 0 <= row['bucket'] <= max_bucket:
            raise SystemExit(f'bucket out of range {where}')
        last = row['step']
        grouped.setdefault(row['step'], []).append(row)
    if sorted(grouped) != list(range(ACCESSES)):
        raise SystemExit(f'steps incomplete {where}')
    for step, events in grouped.items():
        expect_shape(events, mode, step, where)
    return grouped


def features(grouped):
    last_read_step = {}
    out = []
    for step in range(ACCESSES):
        events = grouped[step]
        reads = [e for e in events if e['direction'] == 'read']
        writes = [e for e in events if e['direction'] == 'write']
        count = {1: 0, 2: 1, 12: 2}[len(events)]
        terminal = reads[-1]['bucket']
        if terminal in last_read_step:
            gap = step - last_read_step[terminal]
            if gap == 1:
                rec = 1
            elif gap <= 3:
                rec = 2
            elif gap <= 7:
                rec = 3
            elif gap <= 15:
                rec = 4
            elif gap <= 31:
                rec = 5
            elif gap <= 63:
                rec = 6
            else:
                rec = 7
        else:
            rec = 0
        last_read_step[terminal] = step

        def binned(evs):
            total, n = sum(e['service_ns'] for e in evs), len(evs)
            return sum(1 for edge in BIN_EDGES if total >= edge * n)

        rt = binned(reads)
        wt = binned(writes) if writes else 21
        out.append({'event_count': count, 'terminal_bucket': terminal, 'recency': rec,
                    'read_time': rt, 'write_time': wt})
    return out


def predict(profile_feats, profile_labels, target_feats):
    n1 = sum(profile_labels.values())
    n0 = ACCESSES - n1
    counts = {}
    for step, f in enumerate(profile_feats):
        lab = profile_labels[step]
        for name in FEATURE_ORDER:
            counts[(name, lab, f[name])] = counts.get((name, lab, f[name]), 0) + 1
    preds = []
    for f in target_feats:
        p1, p0 = Fraction(1), Fraction(1)
        for name in FEATURE_ORDER:
            p1 *= Fraction(counts.get((name, 1, f[name]), 0) + 1, n1 + KS[name])
            p0 *= Fraction(counts.get((name, 0, f[name]), 0) + 1, n0 + KS[name])
        preds.append(p1 > p0)
    return preds


def balanced(pred, truth):
    w = [i for i, t in enumerate(truth) if t]
    r = [i for i, t in enumerate(truth) if not t]
    return (sum(pred[i] for i in w) / len(w) + sum(not pred[i] for i in r) / len(r)) / 2


def main(root):
    root = Path(root)
    report = json.loads((root / 'report.json').read_text())
    config = json.loads((root / 'config.json').read_text())
    assert config['base_seed'] == 20270000
    failures = []

    # 1. Recorded hashes of frozen inputs and binaries, and of every written file.
    for phase in ('control', 'evaluated'):
        if not (root / phase).exists():
            continue
        meta = json.loads((root / phase / 'metadata.json').read_text())
        inputs = {
            'preregistration': REPO / 'docs' / 'ORAM_OPERATION_TYPE_PREREG_20261226.md',
            'configuration': REPO / 'experiments' / 'configs' / 'oram-operation-type-20261226.json',
            'Cargo.lock': REPO / 'Cargo.lock',
            'research/requirements.lock': REPO / 'research' / 'requirements.lock',
            'oram_control_binary': EXAMPLES / 'oram-control',
            'oram_measure_binary': EXAMPLES / 'oram-measure',
        }
        for name, path in inputs.items():
            if name in meta['input_sha256'] and sha(path) != meta['input_sha256'][name]:
                failures.append(f'{phase}: input hash changed {name}')
        for rel, digest in meta['written_sha256'].items():
            if sha(root / rel) != digest:
                failures.append(f'{phase}: written hash mismatch {rel}')
        if meta['tracked_tree_clean'] is not True:
            failures.append(f'{phase}: tree was not clean')

    # 2. Observer schema, shapes, labels, and identical operation sequence across modes.
    modes_by_phase = {'control': ['leaky_operation'], 'evaluated': ['encrypt_only', 'path_oram']}
    stored_scores = {}
    for phase, modes in modes_by_phase.items():
        if not (root / phase).exists():
            continue
        for mode in modes:
            scores = []
            for t in range(NUM_TRIALS):
                tn = f'trial-{t:02d}'
                obs = root / phase / 'observer' / mode / tn
                aux = root / phase / 'auxiliary' / mode / tn
                priv = root / phase / 'private' / mode / tn
                obs_profile = check_observer(lines(obs / 'profile.jsonl.gz'), mode, f'{mode} {tn} profile')
                obs_target = check_observer(lines(obs / 'target.jsonl.gz'), mode, f'{mode} {tn} target')
                truth_p = lines(priv / 'profile.jsonl.gz')
                truth_t = lines(priv / 'target.jsonl.gz')
                labels = {r['step']: r['label'] for r in lines(aux / 'profile-labels.jsonl')}
                truth_profile = [1 if r['write'] else 0 for r in sorted(truth_p, key=lambda r: r['step'])]
                if [labels[s] for s in range(ACCESSES)] != truth_profile:
                    failures.append(f'{mode} {tn}: auxiliary labels differ from private truth')
                tt = sorted(truth_t, key=lambda r: r['step'])
                stored_scores.setdefault(mode, {})[t] = {
                    'profile_addr': [r['logical_address'] for r in sorted(truth_p, key=lambda r: r['step'])],
                    'target_addr': [r['logical_address'] for r in tt],
                    'target_write': [bool(r['write']) for r in tt],
                    'profile_write': truth_profile,
                    'features_p': features(obs_profile),
                    'features_t': features(obs_target),
                }
                # 3. Recompute predictions and the score, and compare with the stored values.
                pred = predict(stored_scores[mode][t]['features_p'], labels,
                               stored_scores[mode][t]['features_t'])
                stored_pred = json.loads((root / f'{phase}-analysis' / 'predictions' / mode /
                                          f'{tn}.json').read_text())
                if [stored_pred[str(s)] for s in range(ACCESSES)] != pred:
                    failures.append(f'{mode} {tn}: predictions differ')
                scores.append(balanced(pred, stored_scores[mode][t]['target_write']))
            stored_scores[mode]['scores'] = scores

            # 4. Bootstrap interval, reproduced from the same seed.
            arr = np.asarray(scores)
            rng = np.random.default_rng(20270900)
            means = rng.choice(arr, (5000, NUM_TRIALS), replace=True).mean(axis=1)
            lo, hi = np.quantile(means, [0.025, 0.975])
            rec = report['control'] if phase == 'control' else report['evaluated'][mode]
            if abs(rec['mean'] - arr.mean()) > 1e-12 or abs(rec['ci_low'] - lo) > 1e-12 \
                    or abs(rec['ci_high'] - hi) > 1e-12:
                failures.append(f'{mode}: interval or mean does not match report')

    # 5. The address sequence and operation sequence agree across the evaluated modes
    #    for each trial and role, as the prereg requires.
    if 'encrypt_only' in stored_scores and 'path_oram' in stored_scores:
        for t in range(NUM_TRIALS):
            a, b = stored_scores['encrypt_only'][t], stored_scores['path_oram'][t]
            if a['target_write'] != b['target_write'] or a['target_addr'] != b['target_addr']:
                failures.append(f'trial {t}: target sequence differs between evaluated modes')
            if a['profile_addr'] != b['profile_addr'] or a['profile_write'] != b['profile_write']:
                failures.append(f'trial {t}: profile sequence differs between evaluated modes')

    # 6. The gate was passed, so the evaluated phase must exist, and vice versa.
    gate_ok = report['control']['ci_low'] >= 0.90
    if gate_ok != ((root / 'evaluated').exists()):
        failures.append('evaluated phase presence does not match the gate')

    verdict = {
        'status': 'verified' if not failures else 'failed',
        'failures': failures,
        'control_gate_ci_low': report['control']['ci_low'],
        'evaluated_modes': sorted(report.get('evaluated', {})),
    }
    (root / 'independent-verification.json').write_text(json.dumps(verdict, indent=2, sort_keys=True) + '\n')
    files = sorted(p for p in root.rglob('*') if p.is_file() and p.name != 'SHA256SUMS')
    sums = '\n'.join(f"{sha(p)}  {p.relative_to(root).as_posix()}" for p in files) + '\n'
    (root / 'SHA256SUMS').write_text(sums)
    print(json.dumps(verdict, indent=2, sort_keys=True))
    return 0 if not failures else 1


if __name__ == '__main__':
    raise SystemExit(main(sys.argv[1]))
