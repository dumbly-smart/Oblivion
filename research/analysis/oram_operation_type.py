"""ORAM operation-type inference: observer checks, features, classifier, scoring.

Implements docs/ORAM_OPERATION_TYPE_PREREG_20261226.md. The classifier reads
observer rows and auxiliary profile labels only. Truth is read by the scorer.
"""

from __future__ import annotations

import gzip
import json
from collections import Counter, defaultdict
from pathlib import Path

EDGES = [20, 22, 24, 26, 28, 30, 33, 36, 40, 44, 48, 53, 58, 64, 72, 80, 96, 128, 192, 256]
BUCKET_BYTES = 316
ACCESSES = 1024
EVENT_KEYS = {'step', 'direction', 'bucket', 'bytes', 'service_ns'}
TRUTH_KEYS = {'logical_address', 'is_write', 'label', 'latency_ns', 'stash', 'oracle_verified', 'seed', 'write'}
MODES = ('leaky_operation', 'encrypt_only', 'path_oram')
PATH_BUCKETS = 6

# Category counts K_f for each feature, in the fixed order of the prereg.
K = {'event_count': 3, 'terminal_bucket': 63, 'recency': 8, 'read_time': 21, 'write_time': 22}
FEATURES = tuple(K)


def read_text(path: Path) -> str:
    """Text of a plain or gzipped file. Gzip is read as bytes; no other encoding."""
    path = Path(path)
    if path.suffix == '.gz':
        with gzip.open(path, 'rt', encoding='utf-8') as handle:
            return handle.read()
    return path.read_text(encoding='utf-8')


def _is_int(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def read_observer(path: Path, mode: str) -> dict[int, list[dict]]:
    """Read one observer file, enforce its schema and event shape, and return
    events grouped by access step. Any truth field or missing or extra key is
    an error, not something to drop."""
    rows = [json.loads(line) for line in read_text(path).splitlines()]
    max_bucket = 62 if mode == 'path_oram' else 31
    last_step = -1
    grouped: dict[int, list[dict]] = defaultdict(list)
    for row in rows:
        if set(row) & TRUTH_KEYS:
            raise ValueError(f'{path}: truth field present {sorted(set(row) & TRUTH_KEYS)}')
        if set(row) != EVENT_KEYS:
            raise ValueError(f'{path}: keys {sorted(set(row) ^ EVENT_KEYS)}')
        step, bucket, size, service = row['step'], row['bucket'], row['bytes'], row['service_ns']
        if not (_is_int(step) and _is_int(bucket) and _is_int(size) and _is_int(service)):
            raise ValueError(f'{path}: non-integer field')
        if step < last_step:
            raise ValueError(f'{path}: steps decrease')
        if row['direction'] not in ('read', 'write'):
            raise ValueError(f'{path}: bad direction')
        if size != BUCKET_BYTES or not 0 <= bucket <= max_bucket or service < 0:
            raise ValueError(f'{path}: bad bytes, bucket or service time at step {step}')
        last_step = step
        grouped[step].append(row)
    if sorted(grouped) != list(range(ACCESSES)):
        raise ValueError(f'{path}: steps do not cover 0 to {ACCESSES - 1}')
    for step, events in grouped.items():
        check_shape(events, mode, step, path)
    return grouped


def check_shape(events: list[dict], mode: str, step: int, path) -> None:
    directions = [e['direction'] for e in events]
    buckets = [e['bucket'] for e in events]
    if mode == 'leaky_operation':
        ok = directions in (['read'], ['read', 'write']) and (len(set(buckets)) == 1)
    elif mode == 'encrypt_only':
        ok = directions == ['read', 'write'] and len(set(buckets)) == 1
    else:
        reads, writes = buckets[:PATH_BUCKETS], buckets[PATH_BUCKETS:]
        ok = (directions == ['read'] * PATH_BUCKETS + ['write'] * PATH_BUCKETS
              and reads == writes and _is_root_to_leaf(reads))
    if not ok:
        raise ValueError(f'{path}: unexpected event shape at step {step}: {directions}')


def _is_root_to_leaf(path_buckets: list[int]) -> bool:
    """Heap indexing: root 0, children of b are 2b+1 and 2b+2."""
    if path_buckets[0] != 0:
        return False
    for parent, child in zip(path_buckets, path_buckets[1:]):
        if child not in (2 * parent + 1, 2 * parent + 2):
            return False
    return True


def time_bin(total: int, count: int) -> int:
    """Bin of a mean of `count` values with integer `total`: the number of edges
    the mean is at or above. Equal to an edge goes to the upper bin."""
    return sum(1 for edge in EDGES if total >= edge * count)


def recency_bin(gap: int | None) -> int:
    if gap is None:
        return 0
    if gap == 1:
        return 1
    for index, upper in enumerate((3, 7, 15, 31, 63), start=2):
        if gap <= upper:
            return index
    return 7


def access_features(grouped: dict[int, list[dict]], mode: str) -> dict[int, dict]:
    """Features for every access in one session, in step order. Recency uses
    only earlier accesses in the same session."""
    last_seen: dict[int, int] = {}
    out: dict[int, dict] = {}
    for step in range(ACCESSES):
        events = grouped[step]
        reads = [e for e in events if e['direction'] == 'read']
        writes = [e for e in events if e['direction'] == 'write']
        count = len(events)
        event_count = {1: 0, 2: 1, 12: 2}.get(count)
        if event_count is None:
            raise ValueError(f'unexpected event count {count}')
        terminal = reads[-1]['bucket']
        gap = (step - last_seen[terminal]) if terminal in last_seen else None
        last_seen[terminal] = step
        read_total = sum(e['service_ns'] for e in reads)
        read_index = time_bin(read_total, len(reads))
        if writes:
            write_index = time_bin(sum(e['service_ns'] for e in writes), len(writes))
        else:
            write_index = 21
        out[step] = {
            'event_count': event_count,
            'terminal_bucket': terminal,
            'recency': recency_bin(gap),
            'read_time': read_index,
            'write_time': write_index,
        }
    return out


def fit(profile_features: dict[int, dict], labels: dict[int, int]) -> dict:
    """Counts for the naive Bayes rule. labels: 1 for write, 0 for read."""
    counts = {f: Counter() for f in FEATURES}
    totals = {1: 0, 0: 0}
    for step, values in profile_features.items():
        label = labels[step]
        totals[label] += 1
        for f in FEATURES:
            counts[f][(label, values[f])] += 1
    return {'counts': counts, 'n1': totals[1], 'n0': totals[0]}


def predict_write(model: dict, values: dict) -> bool:
    """Write iff prod(C1+1)/(N1+K) > prod(C0+1)/(N0+K), compared exactly.
    A tie is predicted as a read."""
    lhs_num = 1
    rhs_num = 1
    lhs_den = 1
    rhs_den = 1
    for f in FEATURES:
        lhs_num *= model['counts'][f][(1, values[f])] + 1
        rhs_num *= model['counts'][f][(0, values[f])] + 1
        lhs_den *= model['n1'] + K[f]
        rhs_den *= model['n0'] + K[f]
    return lhs_num * rhs_den > rhs_num * lhs_den


def balanced_accuracy(predicted: dict[int, bool], truth: dict[int, bool]) -> float:
    writes = [s for s, w in truth.items() if w]
    reads = [s for s, w in truth.items() if not w]
    if not writes or not reads:
        raise ValueError('both classes are required')
    return (sum(predicted[s] for s in writes) / len(writes)
            + sum(not predicted[s] for s in reads) / len(reads)) / 2


def predict_session(profile_path: Path, target_path: Path, profile_labels: dict[int, int], mode: str) -> dict[int, bool]:
    """Observer rows and profile labels only. Never given truth."""
    profile = access_features(read_observer(profile_path, mode), mode)
    target = access_features(read_observer(target_path, mode), mode)
    model = fit(profile, profile_labels)
    return {step: predict_write(model, values) for step, values in target.items()}


def bootstrap(scores: list[float], seed: int = 20270900):
    import numpy as np
    arr = np.asarray(scores, dtype=float)
    rng = np.random.default_rng(seed)
    means = rng.choice(arr, (5000, arr.size), replace=True).mean(axis=1)
    low, high = np.quantile(means, [0.025, 0.975])
    return float(arr.mean()), float(low), float(high)
