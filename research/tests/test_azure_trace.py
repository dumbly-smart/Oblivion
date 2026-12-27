"""Tests for the Azure Functions 2019 per-minute count converter.

Uses small synthetic archives only. No download is needed.
"""
import csv
import io
import tarfile
import tempfile
import unittest
from pathlib import Path

import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'research' / 'simulation'))
import azure_trace as at  # noqa: E402

HEADER = ['HashOwner', 'HashApp', 'HashFunction', 'Trigger'] + [str(i) for i in range(1, 11)]


def make_archive(directory, rows, member='invocations.csv'):
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(HEADER)
    for row in rows:
        writer.writerow(row)
    data = buffer.getvalue().encode('utf-8')
    path = Path(directory) / 'archive.tar.xz'
    with tarfile.open(path, 'w:xz') as archive:
        info = tarfile.TarInfo(member)
        info.size = len(data)
        archive.addfile(info, io.BytesIO(data))
    return path


def row(name, counts, owner='o1'):
    return [owner, 'app1', name, 'http'] + [str(c) for c in counts] + ['0'] * (10 - len(counts))


class ConverterTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.rows = [
            row('fa', [3, 0, 2, 5, 1, 0, 0, 0, 0, 0]),
            row('fb', [1, 1, 0, 0, 4, 2, 0, 0, 0, 0]),
            row('fc', [0, 0, 0, 0, 0, 0, 9, 0, 0, 0]),
        ]
        self.archive = make_archive(self.dir, self.rows)

    def tearDown(self):
        self.tmp.cleanup()

    def convert(self, **kwargs):
        options = dict(member='invocations.csv', start_minute=0, minutes=6, functions=2,
                       seed=20270960, max_requests=1_000_000)
        options.update(kwargs)
        return at.convert(self.archive, **options)

    def test_counts_are_preserved_per_minute_and_function(self):
        out = self.convert()
        per_minute = {}
        for time, function in out.rows:
            minute = int(time // 60)
            per_minute[(minute, function)] = per_minute.get((minute, function), 0) + 1
        # Selection: totals over minutes 0 to 5 are fa=11, fb=8, fc=0. Two functions with
        # positive totals are selected by rank, so fa is 0 and fb is 1.
        self.assertEqual(out.selected, ['o1|app1|fa|http', 'o1|app1|fb|http'])
        expected = {(0, 0): 3, (1, 0): 0, (2, 0): 2, (3, 0): 5, (4, 0): 1, (5, 0): 0,
                    (0, 1): 1, (1, 1): 1, (2, 1): 0, (3, 1): 0, (4, 1): 4, (5, 1): 2}
        for key, value in expected.items():
            self.assertEqual(per_minute.get(key, 0), value, key)

    def test_output_is_deterministic(self):
        self.assertEqual(self.convert().csv_text, self.convert().csv_text)

    def test_output_is_sorted_and_within_horizon(self):
        out = self.convert()
        times = [t for t, _ in out.rows]
        self.assertEqual(times, sorted(times))
        self.assertTrue(all(0 <= t < 6 * 60 for t in times))

    def test_csv_has_the_simulator_header(self):
        text = self.convert().csv_text
        self.assertEqual(text.splitlines()[0], 'time,function')

    def test_malformed_count_is_rejected(self):
        bad_rows = [row('fa', [1, 2, 3, 4, 5, 6, 7, 8, 9, 0]), ['o', 'a', 'fx', 'http', 'x'] + ['0'] * 9]
        bad = make_archive(self.dir, bad_rows)
        with self.assertRaises(ValueError):
            at.convert(bad, member='invocations.csv', start_minute=0, minutes=6, functions=2,
                       seed=1, max_requests=1_000_000)

    def test_negative_count_is_rejected(self):
        bad = make_archive(self.dir, [row('fa', [-1, 0, 0, 0, 0, 0, 0, 0, 0, 0])])
        with self.assertRaises(ValueError):
            at.convert(bad, member='invocations.csv', start_minute=0, minutes=6, functions=2,
                       seed=1, max_requests=1_000_000)

    def test_request_limit_is_enforced(self):
        with self.assertRaises(ValueError):
            self.convert(max_requests=5)

    def test_member_path_traversal_is_rejected(self):
        evil = make_archive(self.dir, self.rows, member='../escape.csv')
        with self.assertRaises(ValueError):
            at.convert(evil, member='../escape.csv', start_minute=0, minutes=6, functions=2,
                       seed=1, max_requests=1_000_000)

    def test_absolute_member_name_is_rejected(self):
        evil = make_archive(self.dir, self.rows, member='/tmp/escape.csv')
        with self.assertRaises(ValueError):
            at.convert(evil, member='/tmp/escape.csv', start_minute=0, minutes=6, functions=2,
                       seed=1, max_requests=1_000_000)

    def test_target_selection_takes_functions_nearest_the_target(self):
        # Window totals over minutes 0 to 5: fa=11, fb=8, fc=0 (fc's count is outside it).
        rows, _ = at._read_table(self.archive, 'invocations.csv')
        keys, _ = at.select_near_target(rows, 0, 6, 2, target=10)
        self.assertEqual(keys, [('o1', 'app1', 'fa', 'http'), ('o1', 'app1', 'fb', 'http')])
        keys, _ = at.select_near_target(rows, 0, 6, 1, target=9)
        self.assertEqual(keys, [('o1', 'app1', 'fb', 'http')])

    def test_target_selection_skips_functions_with_no_requests(self):
        rows, _ = at._read_table(self.archive, 'invocations.csv')
        keys, _ = at.select_near_target(rows, 0, 6, 2, target=1)
        self.assertNotIn(('o1', 'app1', 'fc', 'http'), keys)

    def test_target_selection_needs_enough_functions(self):
        rows, _ = at._read_table(self.archive, 'invocations.csv')
        with self.assertRaises(ValueError):
            at.select_near_target(rows, 0, 6, 3, target=10)

    def test_target_must_be_positive(self):
        rows, _ = at._read_table(self.archive, 'invocations.csv')
        with self.assertRaises(ValueError):
            at.select_near_target(rows, 0, 6, 2, target=0)

    def test_in_band_count_uses_inclusive_bounds(self):
        rows, _ = at._read_table(self.archive, 'invocations.csv')
        # fa=11 and fb=8 are inside [8, 11]; fc has no requests in the window.
        self.assertEqual(at.in_band_count(rows, 0, 6, 8, 11), 2)
        self.assertEqual(at.in_band_count(rows, 0, 6, 9, 10), 0)

    def test_target_convert_selects_by_target_and_keeps_counts(self):
        out = self.convert(target_per_function=10)
        self.assertEqual(out.selected, ['o1|app1|fa|http', 'o1|app1|fb|http'])
        totals = [0, 0]
        for _, function in out.rows:
            totals[function] += 1
        self.assertEqual(totals, [11, 8])


if __name__ == '__main__':
    unittest.main()
