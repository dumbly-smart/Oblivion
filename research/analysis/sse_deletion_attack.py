"""SSE deletion-inference study: schedule generator, observer checks, features,
classifier and scoring, as preregistered in
docs/SSE_DELETION_ATTACK_PREREG_20261226.md.

This module never reads truth fields from observer input. Truth lives in the
private schedule only. The protocol is frozen; do not change thresholds,
features, classifier, seeds or direction after results are seen.
"""

from __future__ import annotations

import bisect
import hashlib
import math
from collections import Counter

LONG_HORIZON_MS = 600_000
SCHEDULE_NAMES = ('independent', 'fixed-lag')
ROLES = ('profile', 'target')
LAG_MS = 30_000
BASE_OFFSET_MS = 1_000
BASELINE_SEARCH_MS = 999
FINAL_SEARCH_MS = 601_000
PRELOAD = 64
SCORED = 128
BACKGROUND = 128
BIN_EDGES = (math.log(4 / 3), math.log(2), math.log(4))


def draw(trial_seed: int, schedule: str, role: str, stream: str, k: int) -> int:
    text = f'oblivion/sse-deletion-attack/v1|{trial_seed}|{schedule}|{role}|{stream}|{k}'
    return int.from_bytes(hashlib.sha256(text.encode('ascii')).digest()[:8], 'big')


class Stream:
    """Counter-based draws; every draw advances k, including rejected ones."""

    def __init__(self, trial_seed: int, schedule: str, role: str, name: str):
        self.trial_seed = trial_seed
        self.schedule = schedule
        self.role = role
        self.name = name
        self.k = 0

    def below(self, n: int) -> int:
        limit = 2**64 - (2**64 % n)
        while True:
            value = draw(self.trial_seed, self.schedule, self.role, self.name, self.k)
            self.k += 1
            if value < limit:
                return value % n


def make_schedule(trial_seed: int, schedule: str, role: str) -> dict:
    """Return the full private schedule for one session.

    Times are integer virtual milliseconds. Each update is a dict with time,
    keyword, operation ('add' or 'delete') and identifier.
    """
    if schedule not in SCHEDULE_NAMES:
        raise ValueError(f'unknown schedule {schedule!r}')
    if role not in ROLES:
        raise ValueError(f'unknown role {role!r}')
    target_times = Stream(trial_seed, schedule, role, 'target-times')
    background_times = Stream(trial_seed, schedule, role, 'background-times')
    used: set[int] = set()
    updates: list[dict] = []

    for index in range(PRELOAD):
        updates.append({'t_ms': index, 'keyword': 'target', 'operation': 'add', 'identifier': index + 1})

    scored_adds: list[int] = []
    scored_deletes: list[int] = []
    if schedule == 'independent':
        accepted: list[int] = []
        while len(accepted) < SCORED:
            u = target_times.below(LONG_HORIZON_MS)
            if u in used:
                continue
            used.add(u)
            accepted.append(u)
        adds = sorted(BASE_OFFSET_MS + u for u in accepted[:64])
        deletes = sorted(BASE_OFFSET_MS + u for u in accepted[64:])
        scored_adds = adds
        scored_deletes = deletes
        add_ids = list(range(65, 129))
        delete_ids = list(range(1, 65))
        for t, identifier in zip(scored_adds, add_ids):
            updates.append({'t_ms': t, 'keyword': 'target', 'operation': 'add', 'identifier': identifier})
        for t, identifier in zip(scored_deletes, delete_ids):
            updates.append({'t_ms': t, 'keyword': 'target', 'operation': 'delete', 'identifier': identifier})
    else:
        pairs: list[int] = []
        while len(pairs) < 64:
            u = target_times.below(570_000)
            if u in used or (u + LAG_MS) in used:
                continue
            used.add(u)
            used.add(u + LAG_MS)
            pairs.append(u)
        add_times = sorted(BASE_OFFSET_MS + u for u in pairs)
        for t, identifier in zip(add_times, range(65, 129)):
            updates.append({'t_ms': t, 'keyword': 'target', 'operation': 'add', 'identifier': identifier})
            updates.append({'t_ms': t + LAG_MS, 'keyword': 'target', 'operation': 'delete', 'identifier': identifier})

    background_accepted = 0
    while background_accepted < BACKGROUND:
        u = background_times.below(LONG_HORIZON_MS)
        if u in used:
            continue
        used.add(u)
        updates.append({
            't_ms': BASE_OFFSET_MS + u,
            'keyword': f'background-{background_accepted % 4}',
            'operation': 'add',
            'identifier': 1000 + background_accepted,
        })
        background_accepted += 1

    updates.sort(key=lambda row: row['t_ms'])
    times = [row['t_ms'] for row in updates]
    if len(set(times)) != len(times):
        raise AssertionError('two events share a time')
    return {
        'trial_seed': trial_seed,
        'schedule': schedule,
        'role': role,
        'baseline_search_ms': BASELINE_SEARCH_MS,
        'final_search_ms': FINAL_SEARCH_MS,
        'updates': updates,
    }


def schedule_lines(schedule: dict) -> str:
    """Canonical text form used by the test vectors."""
    lines = [
        f"{row['t_ms']}|{row['keyword']}|{row['operation']}|{row['identifier']}\n"
        for row in schedule['updates']
    ]
    return ''.join(lines)


def schedule_digest(schedule: dict) -> str:
    return hashlib.sha256(schedule_lines(schedule).encode('ascii')).hexdigest()


# Test vectors, from the preregistration, for non-study trial seed 1.
TEST_VECTORS = {
    ('independent', 'profile'): 'e6058844342f183119a7ce53faa4deda2e24d7f9b06595e3e22d92cd72972222',
    ('independent', 'target'): '47c677be84ff97d2ce18ee0fa5e291e053e261c4e732bc1433e3ced1e99d72d0',
    ('fixed-lag', 'profile'): '21ead0fc4cf11306bfa2058b7bcd736d12aa13df7a4a376e03e58985f89be6d3',
    ('fixed-lag', 'target'): '0c498c1356fd0da12bc286dda201f4f276438da0cb6f3f2f1e3cfa8735f4870b',
}


def counts_check(schedule: dict) -> Counter:
    return Counter((row['keyword'] == 'target', row['operation']) for row in schedule['updates'])


# ---------------------------------------------------------------------------
# Observer validation, features, classifier, scoring.
# ---------------------------------------------------------------------------

import bisect  # noqa: E402  (kept near its use for readability)
import json  # noqa: E402
from pathlib import Path  # noqa: E402

UPDATE_KEYS = {'event', 'seq', 't_ms', 'address', 'ciphertext', 'version'}
SEARCH_KEYS = {'event', 'seq', 't_ms', 'tag', 'addresses'}
HEX = set('0123456789abcdef')


def _is_hex(value: str, length: int) -> bool:
    return isinstance(value, str) and len(value) == length and set(value) <= HEX


def read_observer(path: Path, leaky: bool) -> list[dict]:
    """Read and strictly validate one observer file. Any extra or missing key
    is an error. Truth fields such as label, operation in a protected mode, or
    identifiers are rejected, not dropped."""
    rows = [json.loads(line) for line in Path(path).read_text().splitlines()]
    if len(rows) != 322:
        raise ValueError(f'{path}: expected 322 rows, found {len(rows)}')
    times = []
    for seq, row in enumerate(rows):
        if row.get('seq') != seq:
            raise ValueError(f'{path}: seq mismatch at {seq}')
        if row.get('event') == 'update':
            expected = UPDATE_KEYS | ({'operation'} if leaky else set())
            if set(row) != expected:
                raise ValueError(f'{path}: update row keys {sorted(set(row) ^ expected)}')
            if not _is_hex(row['address'], 64) or not _is_hex(row['ciphertext'], 48):
                raise ValueError(f'{path}: bad hex at seq {seq}')
            if leaky and row['operation'] not in (0, 1):
                raise ValueError(f'{path}: bad operation at seq {seq}')
        elif row.get('event') == 'search':
            if set(row) != SEARCH_KEYS:
                raise ValueError(f'{path}: search row keys {sorted(set(row) ^ SEARCH_KEYS)}')
            if not _is_hex(row['tag'], 64) or not all(_is_hex(a, 64) for a in row['addresses']):
                raise ValueError(f'{path}: bad search hex at seq {seq}')
        else:
            raise ValueError(f'{path}: unknown event at seq {seq}')
        times.append(row['t_ms'])
    if len(set(times)) != len(times) or times != sorted(times):
        raise ValueError(f'{path}: times not strictly increasing')
    if sum(row['event'] == 'update' for row in rows) != 320:
        raise ValueError(f'{path}: expected 320 updates')
    return rows


def scored_window(rows: list[dict]) -> tuple[list[dict], int, int]:
    """Return the scored updates W in time order, and (t_base, t_final).

    W is every address in the final search that is not in the baseline search.
    """
    searches = [row for row in rows if row['event'] == 'search']
    if len(searches) != 2:
        raise ValueError('expected exactly two searches')
    baseline, final = searches
    base_set = set(baseline['addresses'])
    window_addresses = [a for a in final['addresses'] if a not in base_set]
    if len(window_addresses) != 128:
        raise ValueError(f'window has {len(window_addresses)} addresses, expected 128')
    wanted = set(window_addresses)
    updates = [row for row in rows if row['event'] == 'update' and row['address'] in wanted]
    if len(updates) != 128:
        raise ValueError('window updates do not match window addresses')
    updates.sort(key=lambda row: row['t_ms'])
    return updates, baseline['t_ms'], final['t_ms']


def estimate_lag(profile_window: list[dict], profile_labels: dict[str, int]) -> int:
    """Most frequent positive time difference between a profile add and a
    later profile delete in W. Ties go to the smallest difference."""
    counts: Counter = Counter()
    adds = [row['t_ms'] for row in profile_window if profile_labels[row['address']] == 0]
    deletes = [row['t_ms'] for row in profile_window if profile_labels[row['address']] == 1]
    for add_time in adds:
        for delete_time in deletes:
            difference = delete_time - add_time
            if difference > 0:
                counts[difference] += 1
    if not counts:
        raise ValueError('no add-then-delete pairs in profile')
    best = max(counts.values())
    return min(d for d, c in counts.items() if c == best)


def features(window: list[dict], t_base: int, t_final: int, lag: int,
             leaky: bool) -> dict[str, tuple]:
    """Return a feature tuple per address. Gaps are scaled by n over D."""
    n = len(window)
    span = t_final - t_base
    times = [row['t_ms'] for row in window]
    present = set(times)
    out: dict[str, tuple] = {}
    for index, row in enumerate(window):
        t = row['t_ms']
        previous = times[index - 1] if index > 0 else t_base
        following = times[index + 1] if index + 1 < n else t_final
        gap_before = n * (t - previous) / span
        gap_after = n * (following - t) / span
        value = (
            bisect.bisect_right(BIN_EDGES, gap_before),
            bisect.bisect_right(BIN_EDGES, gap_after),
            int((t - lag) in present),
            int((t + lag) in present),
        )
        if leaky:
            value = value + (row['operation'],)
        out[row['address']] = value
    return out


def fit_naive_bayes(profile_features: dict[str, tuple], profile_labels: dict[str, int]) -> list[Counter]:
    """Counts A (adds) and R (deletes) per feature position and value."""
    width = len(next(iter(profile_features.values())))
    counts = [Counter() for _ in range(width)]
    for address, value in profile_features.items():
        label = profile_labels[address]
        for position, item in enumerate(value):
            counts[position][(label, item)] += 1
    return counts


def predict_delete(counts: list[Counter], value: tuple) -> bool:
    """Predict delete iff prod(R+1) > prod(A+1), using exact integers.
    A tie is predicted as an add."""
    numerator = 1
    denominator = 1
    for position, item in enumerate(value):
        numerator *= counts[position][(1, item)] + 1
        denominator *= counts[position][(0, item)] + 1
    return numerator > denominator


def balanced_accuracy(predicted: dict[str, bool], truth: dict[str, bool]) -> float:
    deletes = [a for a, d in truth.items() if d]
    adds = [a for a, d in truth.items() if not d]
    tp = sum(predicted[a] for a in deletes)
    tn = sum(not predicted[a] for a in adds)
    return (tp / len(deletes) + tn / len(adds)) / 2


def bootstrap_interval(scores: list[float], seed: int = 20261290) -> tuple[float, float, float]:
    import numpy as np
    arr = np.asarray(scores, dtype=float)
    rng = np.random.default_rng(seed)
    samples = rng.choice(arr, (5000, arr.size), replace=True)
    means = samples.mean(axis=1)
    low, high = np.quantile(means, [0.025, 0.975])
    return float(arr.mean()), float(low), float(high)
