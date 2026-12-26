"""Independent verifier for the SSE deletion-inference bundle.

This file deliberately shares no code with sse_deletion_attack.py or
run_sse_deletion_attack.py. It re-implements the schedule generator, the
features, the classifier and the bootstrap from the preregistration text, then
recomputes every stored prediction, score and interval.

Usage: .venv/bin/python research/analysis/verify_sse_deletion_bundle.py ROOT
"""

import bisect
import hashlib
import json
import math
import sys
from pathlib import Path

import numpy as np

BASE_SEED = 20261226
EDGES = [math.log(4 / 3), math.log(2), math.log(4)]
MODE_SCHEDULE = {'leaky_control': 'independent', 'protected_independent': 'independent',
                 'protected_fixed_lag': 'fixed-lag'}


def draw(seed, schedule, role, stream, k):
    text = f'oblivion/sse-deletion-attack/v1|{seed}|{schedule}|{role}|{stream}|{k}'
    return int.from_bytes(hashlib.sha256(text.encode()).digest()[:8], 'big')


class Draws:
    def __init__(self, seed, schedule, role, stream):
        self.args = (seed, schedule, role, stream)
        self.k = 0

    def below(self, n):
        limit = 2 ** 64 - 2 ** 64 % n
        while True:
            value = draw(*self.args, self.k)
            self.k += 1
            if value < limit:
                return value % n


def schedule(seed, name, role):
    target = Draws(seed, name, role, 'target-times')
    background = Draws(seed, name, role, 'background-times')
    used = set()
    rows = [{'t_ms': i, 'keyword': 'target', 'operation': 'add', 'identifier': i + 1} for i in range(64)]
    if name == 'independent':
        accepted = []
        while len(accepted) < 128:
            u = target.below(600000)
            if u not in used:
                used.add(u)
                accepted.append(u)
        adds = sorted(1000 + u for u in accepted[:64])
        deletes = sorted(1000 + u for u in accepted[64:])
        rows += [{'t_ms': t, 'keyword': 'target', 'operation': 'add', 'identifier': 65 + i} for i, t in enumerate(adds)]
        rows += [{'t_ms': t, 'keyword': 'target', 'operation': 'delete', 'identifier': 1 + i} for i, t in enumerate(deletes)]
    else:
        pairs = []
        while len(pairs) < 64:
            u = target.below(570000)
            if u in used or u + 30000 in used:
                continue
            used.add(u)
            used.add(u + 30000)
            pairs.append(u)
        for i, t in enumerate(sorted(1000 + u for u in pairs)):
            rows.append({'t_ms': t, 'keyword': 'target', 'operation': 'add', 'identifier': 65 + i})
            rows.append({'t_ms': t + 30000, 'keyword': 'target', 'operation': 'delete', 'identifier': 65 + i})
    count = 0
    while count < 128:
        u = background.below(600000)
        if u in used:
            continue
        used.add(u)
        rows.append({'t_ms': 1000 + u, 'keyword': f'background-{count % 4}', 'operation': 'add',
                     'identifier': 1000 + count})
        count += 1
    return sorted(rows, key=lambda r: r['t_ms'])


def read_rows(path):
    return [json.loads(line) for line in path.read_text().splitlines()]


def window(rows):
    searches = [r for r in rows if r['event'] == 'search']
    base, final = searches
    base_set = set(base['addresses'])
    wanted = {a for a in final['addresses'] if a not in base_set}
    updates = sorted((r for r in rows if r['event'] == 'update' and r['address'] in wanted),
                     key=lambda r: r['t_ms'])
    if len(updates) != 128:
        raise ValueError('window size')
    return updates, base['t_ms'], final['t_ms']


def lag_of(updates, labels):
    counts = {}
    adds = [r['t_ms'] for r in updates if labels[r['address']] == 0]
    dels = [r['t_ms'] for r in updates if labels[r['address']] == 1]
    for a in adds:
        for d in dels:
            if d - a > 0:
                counts[d - a] = counts.get(d - a, 0) + 1
    best = max(counts.values())
    return min(d for d, c in counts.items() if c == best)


def feats(updates, tb, tf, lag, leaky):
    n = len(updates)
    span = tf - tb
    times = [r['t_ms'] for r in updates]
    present = set(times)
    out = {}
    for i, r in enumerate(updates):
        t = r['t_ms']
        prev = times[i - 1] if i else tb
        nxt = times[i + 1] if i + 1 < n else tf
        v = (bisect.bisect_right(EDGES, n * (t - prev) / span),
             bisect.bisect_right(EDGES, n * (nxt - t) / span),
             int(t - lag in present), int(t + lag in present))
        if leaky:
            v += (r['operation'],)
        out[r['address']] = v
    return out


def main(root):
    root = Path(root)
    report = json.loads((root / 'report.json').read_text())
    gate_path = root / 'control-analysis' / 'gate.json'
    gate = json.loads(gate_path.read_text())
    if gate['ci_low'] < 0.90:
        if (root / 'protected').exists() or report['protected'] != 'not evaluated: control gate failed':
            raise SystemExit('protected output exists though the gate failed')
    modes = ['leaky_control'] + (['protected_independent', 'protected_fixed_lag'] if gate['ci_low'] >= 0.90 else [])
    results = {}
    for mode in modes:
        phase = 'control' if mode == 'leaky_control' else 'protected'
        scores = []
        for trial in range(30):
            seed = BASE_SEED + trial
            leaky = mode == 'leaky_control'
            obs = root / phase / 'observer' / mode / f'trial-{trial:02d}'
            priv = root / phase / 'private' / mode / f'trial-{trial:02d}'
            aux = root / phase / 'auxiliary' / mode / f'trial-{trial:02d}'
            for role in ('profile', 'target'):
                expected = schedule(seed, MODE_SCHEDULE[mode], role)
                stored = json.loads((priv / f'{role}-schedule.json').read_text())
                if stored['updates'] != expected:
                    raise SystemExit(f'schedule mismatch {mode} {trial} {role}')
            prof_rows = read_rows(obs / 'profile.jsonl')
            targ_rows = read_rows(obs / 'target.jsonl')
            labels = {k: int(v) for k, v in json.loads((aux / 'profile-labels.json').read_text()).items()}
            pw, pb, pf = window(prof_rows)
            lag = lag_of(pw, labels)
            pfe = feats(pw, pb, pf, lag, leaky)
            counts = {}
            for addr, v in pfe.items():
                for pos, item in enumerate(v):
                    counts.setdefault(pos, {}).setdefault((labels[addr], item), 0)
                    counts[pos][(labels[addr], item)] += 1
            tw, tb, tf = window(targ_rows)
            tfe = feats(tw, tb, tf, lag, leaky)
            pred = {}
            for addr, v in tfe.items():
                num = den = 1
                for pos, item in enumerate(v):
                    num *= counts.get(pos, {}).get((1, item), 0) + 1
                    den *= counts.get(pos, {}).get((0, item), 0) + 1
                pred[addr] = num > den
            truth = {}
            for line in (priv / 'target-truth.jsonl').read_text().splitlines():
                r = json.loads(line)
                if r.get('event') == 'search' or r['keyword'] != 'target' or r['t_ms'] < 1000:
                    continue
                truth[r['address']] = r['operation'] == 'delete'
            deletes = [a for a, d in truth.items() if d]
            adds = [a for a, d in truth.items() if not d]
            acc = (sum(pred[a] for a in deletes) / len(deletes) + sum(not pred[a] for a in adds) / len(adds)) / 2
            scores.append(acc)
            stored_pred = json.loads((root / f'{phase}-analysis' / 'predictions' / mode /
                                      f'trial-{trial:02d}.json').read_text())
            if stored_pred['predicted_delete'] != pred or stored_pred['estimated_lag_ms'] != lag:
                raise SystemExit(f'prediction mismatch {mode} {trial}')
        rng = np.random.default_rng(20261290)
        means = rng.choice(np.asarray(scores), (5000, 30), replace=True).mean(axis=1)
        lo, hi = np.quantile(means, [0.025, 0.975])
        results[mode] = {'mean': float(np.mean(scores)), 'ci_low': float(lo), 'ci_high': float(hi)}
    stored = {'control': report['control']}
    for mode, values in results.items():
        if mode == 'leaky_control':
            if abs(values['ci_low'] - report['control']['ci_low']) > 1e-12:
                raise SystemExit('control interval mismatch')
        else:
            if abs(values['ci_low'] - report['protected'][mode]['ci_low']) > 1e-12:
                raise SystemExit(f'interval mismatch for {mode}')
    verdict = {'verified_modes': sorted(results), 'results': results, 'status': 'verified'}
    (root / 'independent-verification.json').write_text(json.dumps(verdict, indent=2, sort_keys=True) + '\n')
    print(json.dumps(verdict, indent=2, sort_keys=True))
    return 0


if __name__ == '__main__':
    raise SystemExit(main(sys.argv[1]))
