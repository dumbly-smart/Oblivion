"""Post-hoc plug-in information between truth and a classifier's predictions.

I(Y; Yhat) in bits from a 2x2 confusion table. Each trial gets a null from
label permutation within that trial, and the corrected value is raw minus the
null mean. Corrected values are not clipped. This is a summary of what the
classifier output carries about the label. It is not a bound on what an
observer could learn, and it is not total leakage.

Usage: .venv/bin/python research/analysis/prediction_information.py RESULT_ROOT OUTPUT_DIR
"""

import gzip
import json
import math
import random
import sys
from pathlib import Path

import numpy as np

PERMUTATIONS = 200
PERMUTATION_SEED = 20270950
BOOTSTRAP_SEED = 20270951
RESAMPLES = 5000


def mutual_information_bits(truth, pred):
    """Plug-in I(Y; Yhat) in bits. Zero counts contribute zero."""
    n = len(truth)
    counts = {}
    for y, p in zip(truth, pred):
        counts[(bool(y), bool(p))] = counts.get((bool(y), bool(p)), 0) + 1
    py = {v: sum(c for (y, _), c in counts.items() if y == v) for v in (False, True)}
    pp = {v: sum(c for (_, p), c in counts.items() if p == v) for v in (False, True)}
    total = 0.0
    for (y, p), c in counts.items():
        if c == 0:
            continue
        joint = c / n
        total += joint * math.log2(joint / ((py[y] / n) * (pp[p] / n)))
    return total


def trial_information(truth, pred, permutations=PERMUTATIONS, seed=PERMUTATION_SEED):
    """(raw, null mean, corrected) for one trial. Null: permute labels within the trial."""
    raw = mutual_information_bits(truth, pred)
    rng = random.Random(seed)
    labels = list(truth)
    null_values = []
    for _ in range(permutations):
        rng.shuffle(labels)
        null_values.append(mutual_information_bits(labels, pred))
    null = sum(null_values) / len(null_values)
    return raw, null, raw - null


def trial_bootstrap(values, seed=BOOTSTRAP_SEED):
    arr = np.asarray(values, dtype=float)
    rng = np.random.default_rng(seed)
    means = rng.choice(arr, (RESAMPLES, arr.size), replace=True).mean(axis=1)
    low, high = np.quantile(means, [0.025, 0.975])
    return float(arr.mean()), float(low), float(high)


def read_truth(path):
    with gzip.open(path, 'rt', encoding='utf-8') as handle:
        rows = [json.loads(line) for line in handle]
    return {row['step']: bool(row['write']) for row in rows}


def summarize(root, phase, mode, trials=30):
    per_trial = []
    for t in range(trials):
        name = f'trial-{t:02d}'
        predictions = json.loads((root / f'{phase}-analysis' / 'predictions' / mode / f'{name}.json')
                                 .read_text(encoding='utf-8'))
        truth = read_truth(root / phase / 'private' / mode / name / 'target.jsonl.gz')
        steps = range(len(truth))
        y = [truth[s] for s in steps]
        p = [predictions[str(s)] for s in steps]
        per_trial.append(trial_information(y, p))
    raw = [r for r, _, _ in per_trial]
    null = [n for _, n, _ in per_trial]
    corrected = [c for _, _, c in per_trial]
    out = {'mode': mode, 'trials': trials}
    for label, values in (('raw', raw), ('null', null), ('corrected', corrected)):
        mean, low, high = trial_bootstrap(values)
        out[label] = {'mean': mean, 'ci_low': low, 'ci_high': high}
    out['trial_corrected'] = corrected
    return out


def main(argv):
    if len(argv) != 3:
        print('usage: prediction_information.py RESULT_ROOT OUTPUT_DIR', file=sys.stderr)
        return 2
    root, out_dir = Path(argv[1]), Path(argv[2])
    out_dir.mkdir(parents=True, exist_ok=False)
    results = {
        'post_hoc': True,
        'note': ('Computed after the operation-type study from retained predictions. '
                 'Not the preregistered primary metric. Plug-in information about the label, '
                 'corrected by a within-trial permutation null. Not total leakage.'),
        'control': summarize(root, 'control', 'leaky_operation'),
        'evaluated': {mode: summarize(root, 'evaluated', mode) for mode in ('encrypt_only', 'path_oram')},
    }
    with (out_dir / 'report.json').open('x', encoding='utf-8') as handle:
        handle.write(json.dumps(results, indent=2, sort_keys=True) + '\n')
    print(json.dumps({k: v for k, v in results.items() if k != 'evaluated' and k != 'control'}))
    return 0


if __name__ == '__main__':
    raise SystemExit(main(sys.argv))
