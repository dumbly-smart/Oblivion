"""Analysis for the DP cover evaluation (docs/DP_COVER_EVALUATION_PREREG_20261226.md).

The classifier sees only released values and the declared mechanism. Private hypotheses
are read by the scorer only. The weights are rebuilt here from the design formulas and
checked against the manifest written by the Rust collector.

Usage: .venv/bin/python research/analysis/dp_cover.py RESULT_ROOT
"""

import json
import sys
from fractions import Fraction
from pathlib import Path

import numpy as np

SCALE = 1 << 62
TOTAL = 1 << 64
BOOTSTRAP_SEED = 20270980
RESAMPLES = 5000
POPULATION = 1024


def dp_weights(num, den, shift):
    """Integer weights for outputs 0..2*shift, rebuilt from docs/DP_COVER_DESIGN.md section 1."""
    term = SCALE
    total = SCALE
    j = 1
    while True:
        term = term * num // (den * j)
        if term == 0:
            break
        total += term
        j += 1
    e = total
    q = -(-(1 << 124) // e)
    t = [0] * (shift + 1)
    t[1] = TOTAL * q // (SCALE + q)
    for d in range(1, shift):
        t[d + 1] = t[d] * q // SCALE
    w = [0] * (2 * shift + 1)
    w[shift] = TOTAL - 2 * t[1]
    for d in range(1, shift):
        w[shift - d] = t[d] - t[d + 1]
        w[shift + d] = w[shift - d]
    w[0] = t[shift]
    w[2 * shift] = t[shift]
    if sum(w) != TOTAL:
        raise ValueError('weights do not sum to 2^64')
    return w


def mechanism(kind, params):
    if kind == 'exact':
        return {'kind': 'exact'}
    if kind == 'constant':
        return {'kind': 'constant', 'population': POPULATION}
    if kind == 'dp':
        return {'kind': 'dp', 'weights': dp_weights(params['epsilon_num'], params['epsilon_den'], params['shift']),
                'shift': params['shift']}
    raise ValueError(f'unknown mechanism {kind}')


def likelihood(model, released, hypothesis):
    """Scaled likelihood with a common denominator for each mechanism."""
    if model['kind'] == 'exact':
        return 1 if released == hypothesis else 0
    if model['kind'] == 'constant':
        return 1 if released == model['population'] else 0
    offset = released - hypothesis
    weights = model['weights']
    return weights[offset] if 0 <= offset < len(weights) else 0


def total_variation(weights, a, b):
    """TV between the shifted laws P_a(y) = w[y-a]/2^64 and P_b(y) = w[y-b]/2^64."""
    low = min(a, b)
    high = max(a, b) + len(weights)
    total = 0
    for y in range(low, high + 1):
        pa = weights[y - a] if 0 <= y - a < len(weights) else 0
        pb = weights[y - b] if 0 <= y - b < len(weights) else 0
        total += abs(pa - pb)
    return Fraction(total, 2 * TOTAL)


def exact_optimum(model, n, m):
    """(1 + TV)/2 for two balanced hypotheses."""
    if model['kind'] == 'dp':
        tv = total_variation(model['weights'], n, m)
    else:
        support = range(min(n, m) - 1, max(n, m) + 2)
        tv = Fraction(sum(abs(likelihood(model, y, n) - likelihood(model, y, m)) for y in support), 2)
    return float((1 + tv) / 2)


def classify(model, released, n, m):
    """Likelihood ratio with exact integers. Ties go to the lower hypothesis n."""
    ln = likelihood(model, released, n)
    lm = likelihood(model, released, m)
    return m if lm > ln else n


def balanced_accuracy(model, draws, n, m):
    """draws: iterable of (released, hypothesis) with hypothesis in {n, m}."""
    correct = {n: 0, m: 0}
    count = {n: 0, m: 0}
    for released, hypothesis in draws:
        count[hypothesis] += 1
        if classify(model, released, n, m) == hypothesis:
            correct[hypothesis] += 1
    return (correct[n] / count[n] + correct[m] / count[m]) / 2


def bootstrap(scores, seed=BOOTSTRAP_SEED):
    arr = np.asarray(scores, dtype=float)
    rng = np.random.default_rng(seed)
    means = rng.choice(arr, (RESAMPLES, arr.size), replace=True).mean(axis=1)
    low, high = np.quantile(means, [0.025, 0.975])
    return float(arr.mean()), float(low), float(high)


def write_exclusive(path, text):
    path = Path(path)
    if path.exists():
        raise FileExistsError(f'refusing to overwrite {path}')
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('x', encoding='utf-8') as handle:
        handle.write(text)


def read_jsonl(path):
    return [json.loads(line) for line in Path(path).read_text(encoding='utf-8').splitlines()]


def replicate_draws(root, mode, pair, replicate):
    stem = f'replicate-{replicate:02d}.jsonl'
    pair_dir = f'{pair[0]}-{pair[1]}'
    observer = read_jsonl(root / 'observer' / mode / pair_dir / stem)
    private = read_jsonl(root / 'private' / mode / pair_dir / stem)
    if any(set(row) != {'id', 'released'} for row in observer):
        raise ValueError(f'observer schema {mode} {pair} {replicate}')
    if any(set(row) != {'id', 'hypothesis'} for row in private):
        raise ValueError(f'private schema {mode} {pair} {replicate}')
    hypotheses = {row['id']: row['hypothesis'] for row in private}
    if [row['id'] for row in observer] != list(range(len(observer))) or len(hypotheses) != len(observer):
        raise ValueError(f'ids do not match {mode} {pair} {replicate}')
    return [(row['released'], hypotheses[row['id']]) for row in observer]


def main(argv):
    if len(argv) != 2:
        print('usage: dp_cover.py RESULT_ROOT', file=sys.stderr)
        return 2
    root = Path(argv[1])
    config = json.loads((root / 'config.json').read_text(encoding='utf-8'))
    manifest = json.loads((root / 'manifest.json').read_text(encoding='utf-8'))
    pairs = [tuple(p) for p in manifest['pairs']]
    replicates = manifest['replicates']
    draws = manifest['draws_per_hypothesis']
    models = {}
    for mode in manifest['modes']:
        models[mode['name']] = mechanism(mode['kind'], mode)
        if mode['kind'] == 'dp' and dp_weights(mode['epsilon_num'], mode['epsilon_den'], mode['shift']) != mode['weights']:
            raise SystemExit(f"weights for {mode['name']} do not match the independent rebuild")
    results = {}
    for mode in manifest['modes']:
        name = mode['name']
        results[name] = {}
        for pair in pairs:
            scores = []
            for replicate in range(replicates):
                rows = replicate_draws(root, name, pair, replicate)
                if len(rows) != 2 * draws:
                    raise SystemExit(f'row count {name} {pair} {replicate}')
                scores.append(balanced_accuracy(models[name], rows, *pair))
            mean, low, high = bootstrap(scores)
            optimum = exact_optimum(models[name], *pair)
            agrees = (low <= optimum <= high) or abs(mean - optimum) <= 0.01
            results[name][f'{pair[0]}-{pair[1]}'] = {
                'mean': mean, 'ci_low': low, 'ci_high': high,
                'exact_optimum': optimum, 'agrees_with_exact': agrees,
            }
    control_ok = all(results['unpadded'][k]['mean'] == 1.0 for k in results['unpadded'])
    report = {'config': config['study'], 'positive_control_passed': control_ok,
              'status': 'valid' if control_ok else 'invalid: unpadded control did not reach 1.0',
              'results': results}
    write_exclusive(root / 'analysis' / 'report.json', json.dumps(report, indent=2, sort_keys=True) + '\n')

    loads = [0, 8, 32, 128, 1024]
    cost = {}
    for mode in manifest['modes']:
        shift = mode.get('shift', 0)
        if mode['kind'] == 'exact':
            cost[mode['name']] = {str(n): n for n in loads}
        elif mode['kind'] == 'constant':
            cost[mode['name']] = {str(n): POPULATION for n in loads}
        else:
            cost[mode['name']] = {str(n): n + shift for n in loads}
    write_exclusive(root / 'analysis' / 'cost.json', json.dumps({
        'messages_per_epoch': cost,
        'crossover_population': {m['name']: m.get('shift') for m in manifest['modes'] if m['kind'] == 'dp'},
        'note': 'mean messages per epoch; dp_* is n + shift, fixed_rate is N, unpadded is n'}, indent=2, sort_keys=True) + '\n')
    print(report['status'])
    return 0 if control_ok else 1


if __name__ == '__main__':
    raise SystemExit(main(sys.argv))
