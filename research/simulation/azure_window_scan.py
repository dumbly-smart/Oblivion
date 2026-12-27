"""Scans the Azure Functions 2019 day-1 per-minute counts for five-minute windows whose
per-function load lies in the band the simulator can serve at its configured per-function
capacity. Reads the archive in place, never extracts it, and refuses to overwrite output.

Band: 0.5x to 1.5x of per-function capacity. Per-function capacity is maximum instances
(8) divided by service time (0.2 s) = 40 requests per second, so over a 300 s window the
band is 6,000 to 18,000 requests. The selected window is the start with the most in-band
functions; ties go to the earliest start. The rule uses public counts only.

Usage: python -I research/simulation/azure_window_scan.py ARCHIVE OUTPUT.json
"""

import hashlib
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import azure_trace as at  # noqa: E402

MEMBER = 'invocations_per_function_md.anon.d01.csv'
MINUTES = 5
LOW = 6_000
HIGH = 18_000


def scan(rows, width):
    """Non-overlapping five-minute windows starting at multiples of five minutes."""
    per_start = [{'start_minute': s,
                  'in_band_functions': at.in_band_count(rows, s, MINUTES, LOW, HIGH)}
                 for s in range(0, width - MINUTES + 1, MINUTES)]
    best = max(per_start, key=lambda item: (item['in_band_functions'], -item['start_minute']))
    return best, per_start


def main(argv):
    if len(argv) != 3:
        print('usage: azure_window_scan.py ARCHIVE OUTPUT.json', file=sys.stderr)
        return 2
    archive, output = Path(argv[1]), Path(argv[2])
    if output.exists():
        raise FileExistsError(f'refusing to overwrite {output}')
    rows, width = at._read_table(archive, MEMBER)
    best, per_start = scan(rows, width)
    report = {
        'archive_sha256': hashlib.sha256(archive.read_bytes()).hexdigest(),
        'member': MEMBER,
        'minutes': MINUTES,
        'band_requests': [LOW, HIGH],
        'band_rule': '0.5x to 1.5x of 40 requests per second per function over 300 s',
        'selected': best,
        'windows': per_start,
    }
    output.write_text(json.dumps(report, indent=2, sort_keys=True) + '\n', encoding='utf-8')
    return 0


if __name__ == '__main__':
    raise SystemExit(main(sys.argv))
