"""Converts Azure Functions 2019 per-minute invocation counts to the simulator's
time,function CSV. Dataset: Shahrad et al., USENIX ATC 2020, CC-BY 4.0.

The archive is read in place with tarfile and never extracted. Function selection is
a fixed rule: rank by total count in the window, then by the row key, and take the
first `functions` rows with a positive total. Arrivals inside each minute are drawn
from a seeded uniform distribution. The output carries no private label, so it has no
inference score.

Usage: python -I research/simulation/azure_trace.py ARCHIVE CONFIG.json OUTPUT.csv MANIFEST.json
"""

import csv
import hashlib
import io
import json
import math
import random
import sys
import tarfile
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

KEY_FIELDS = ['HashOwner', 'HashApp', 'HashFunction', 'Trigger']
MAX_REQUESTS = 1_000_000


@dataclass
class Converted:
    rows: list = field(default_factory=list)      # (time seconds, function index)
    selected: list = field(default_factory=list)  # row keys in rank order
    minute_counts: dict = field(default_factory=dict)
    csv_text: str = ''


def _check_member(name):
    path = PurePosixPath(name)
    if not name or path.is_absolute() or any(part in ('', '..') for part in path.parts):
        raise ValueError('archive member path must be a relative path with no parent references')


def _read_table(archive, member):
    _check_member(member)
    with tarfile.open(archive, 'r:*') as tar:
        if member not in tar.getnames():
            raise ValueError(f'member not found: {member}')
        info = tar.getmember(member)
        if not info.isfile():
            raise ValueError('archive member is not a regular file')
        text = tar.extractfile(info).read().decode('utf-8')
    reader = csv.reader(io.StringIO(text))
    header = next(reader)
    if header[:4] != KEY_FIELDS:
        raise ValueError('unexpected key columns')
    minute_names = header[4:]
    if not minute_names or minute_names != [str(i) for i in range(1, len(minute_names) + 1)]:
        raise ValueError('minute columns must be 1..N')
    rows = []
    for line in reader:
        if len(line) != len(header):
            raise ValueError('row has the wrong number of fields')
        try:
            counts = [int(value) for value in line[4:]]
        except ValueError as error:
            raise ValueError('minute counts must be integers') from error
        if any(count < 0 for count in counts):
            raise ValueError('minute counts must be non-negative')
        rows.append((tuple(line[:4]), counts))
    return rows, len(minute_names)


def select(rows, start_minute, minutes, functions):
    if not (1 <= functions <= 16):
        raise ValueError('functions must be between 1 and 16 for the simulator')
    totals = []
    for key, counts in rows:
        total = sum(counts[start_minute:start_minute + minutes])
        if total > 0:
            totals.append((-total, key, counts))
    totals.sort()
    if len(totals) < functions:
        raise ValueError('not enough functions with positive counts in the window')
    chosen = totals[:functions]
    return [key for _, key, _ in chosen], [counts for _, _, counts in chosen]


def select_near_target(rows, start_minute, minutes, functions, target):
    """Band rule: the functions whose window total is closest to `target`, ties by row key."""
    if not (1 <= functions <= 16):
        raise ValueError('functions must be between 1 and 16 for the simulator')
    if target <= 0:
        raise ValueError('target_per_function must be positive')
    candidates = []
    for key, counts in rows:
        total = sum(counts[start_minute:start_minute + minutes])
        if total > 0:
            candidates.append((abs(total - target), key, counts))
    candidates.sort(key=lambda item: (item[0], item[1]))
    if len(candidates) < functions:
        raise ValueError('not enough functions with positive counts in the window')
    chosen = candidates[:functions]
    return [key for _, key, _ in chosen], [counts for _, _, counts in chosen]


def in_band_count(rows, start_minute, minutes, low, high):
    """Number of functions whose window total lies in [low, high]."""
    return sum(1 for _, counts in rows
               if low <= sum(counts[start_minute:start_minute + minutes]) <= high)


def convert(archive, member, start_minute, minutes, functions, seed, max_requests=MAX_REQUESTS,
            target_per_function=None):
    if not (0 < max_requests <= MAX_REQUESTS):
        raise ValueError('max_requests must be positive and at most 1,000,000')
    if minutes < 1 or start_minute < 0:
        raise ValueError('window must be non-empty and start at a non-negative minute')
    rows, width = _read_table(archive, member)
    if start_minute + minutes > width:
        raise ValueError('window exceeds the minute columns in the archive')
    if target_per_function is None:
        selected_keys, selected_counts = select(rows, start_minute, minutes, functions)
    else:
        selected_keys, selected_counts = select_near_target(
            rows, start_minute, minutes, functions, target_per_function)
    total = sum(sum(counts[start_minute:start_minute + minutes]) for counts in selected_counts)
    if total > max_requests:
        raise ValueError(f'{total} requests exceed the limit of {max_requests}')
    rng = random.Random(seed)
    out = Converted(selected=['|'.join(key) for key in selected_keys])
    for minute in range(minutes):
        for index, counts in enumerate(selected_counts):
            count = counts[start_minute + minute]
            out.minute_counts[(minute, index)] = count
            for _ in range(count):
                out.rows.append((minute * 60 + rng.random() * 60, index))
    out.rows.sort()
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator='\n')
    writer.writerow(['time', 'function'])
    for time, function in out.rows:
        writer.writerow([repr(float(time)), function])
    out.csv_text = buffer.getvalue()
    return out


def main(argv):
    if len(argv) != 5:
        print('usage: azure_trace.py ARCHIVE CONFIG.json OUTPUT.csv MANIFEST.json', file=sys.stderr)
        return 2
    archive, config_path, output, manifest = (Path(a) for a in argv[1:])
    config = json.loads(config_path.read_text(encoding='utf-8'))
    required = {'member', 'start_minute', 'minutes', 'functions', 'seed', 'max_requests'}
    allowed = required | {'target_per_function'}
    if not required <= set(config) <= allowed:
        raise ValueError(f'config keys must include {sorted(required)} and may add target_per_function')
    result = convert(archive, **config)
    for path in (output, manifest):
        if path.exists():
            raise FileExistsError(f'refusing to overwrite {path}')
    output.write_text(result.csv_text, encoding='utf-8')
    manifest.write_text(json.dumps({
        'config': config,
        'archive_sha256': hashlib.sha256(archive.read_bytes()).hexdigest(),
        'output_sha256': hashlib.sha256(output.read_bytes()).hexdigest(),
        'selected': result.selected,
        'requests': len(result.rows),
    }, indent=2, sort_keys=True) + '\n', encoding='utf-8')
    return 0


if __name__ == '__main__':
    raise SystemExit(main(sys.argv))
