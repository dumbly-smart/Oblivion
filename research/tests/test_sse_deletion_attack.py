"""Required pre-collection tests for the SSE deletion-inference study.

These use only non-study trial seed 1 for schedule vectors and synthetic rows
elsewhere. They do not report classifier scores for study schedules.
"""
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'research' / 'analysis'))
import sse_deletion_attack as study  # noqa: E402
import run_sse_deletion_attack as runner  # noqa: E402

COLLECTOR = Path(os.environ.get('DELETION_ATTACK_BINARY', ROOT / 'target/release/examples/deletion_attack'))


def synthetic_observer(path: Path, leaky: bool, extra: dict | None = None) -> None:
    """A structurally valid 322-row file with 320 updates and two searches."""
    rows = []
    base = [f'{i:064x}' for i in range(64)]
    scored = [f'{1000 + i:064x}' for i in range(128)]
    for seq in range(322):
        if seq == 0:
            rows.append({'event': 'search', 'seq': seq, 't_ms': 999, 'tag': '0' * 64, 'addresses': base})
        elif seq == 321:
            rows.append({'event': 'search', 'seq': seq, 't_ms': 601000, 'tag': '0' * 64,
                         'addresses': base + scored})
        else:
            row = {'event': 'update', 'seq': seq, 't_ms': 1000 + seq, 'address': f'{seq:064x}',
                   'ciphertext': '0' * 48, 'version': 1}
            if leaky:
                row['operation'] = seq % 2
            rows.append(row)
    if extra:
        rows[5].update(extra)
    path.write_text('\n'.join(json.dumps(r) for r in rows) + '\n')


class VectorTest(unittest.TestCase):
    def test_four_schedule_digests_match_the_preregistration(self):
        for (schedule, role), want in study.TEST_VECTORS.items():
            got = study.schedule_digest(study.make_schedule(1, schedule, role))
            self.assertEqual(got, want, (schedule, role))

    def test_schedules_have_distinct_times_and_expected_counts(self):
        for schedule in study.SCHEDULE_NAMES:
            s = study.make_schedule(1, schedule, 'target')
            times = [row['t_ms'] for row in s['updates']]
            self.assertEqual(len(times), len(set(times)))
            self.assertEqual(len(times), 320)


class ObserverSchemaTest(unittest.TestCase):
    def test_protected_observer_rejects_an_operation_field(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'obs.jsonl'
            synthetic_observer(path, leaky=False, extra={'operation': 1})
            with self.assertRaises(ValueError):
                study.read_observer(path, leaky=False)

    def test_observer_rejects_a_truth_label_key(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'obs.jsonl'
            synthetic_observer(path, leaky=False, extra={'label': 'delete'})
            with self.assertRaises(ValueError):
                study.read_observer(path, leaky=False)

    def test_valid_protected_observer_is_accepted(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'obs.jsonl'
            synthetic_observer(path, leaky=False)
            self.assertEqual(len(study.read_observer(path, leaky=False)), 322)


class OutputRefusalTest(unittest.TestCase):
    def test_runner_refuses_an_existing_root(self):
        with tempfile.TemporaryDirectory() as tmp:
            config = Path(tmp) / 'config.json'
            config.write_text('{}')
            with self.assertRaises(FileExistsError):
                runner.main(['x', tmp, str(COLLECTOR), str(config)])

    @unittest.skipUnless(COLLECTOR.exists(), 'collector not built')
    def test_collector_refuses_to_overwrite_outputs(self):
        with tempfile.TemporaryDirectory() as tmp:
            schedule = Path(tmp) / 's.json'
            schedule.write_text(json.dumps(study.make_schedule(1, 'independent', 'target')))
            observer = Path(tmp) / 'o.jsonl'
            truth = Path(tmp) / 't.jsonl'
            observer.write_text('existing')
            result = subprocess.run([str(COLLECTOR), 'protected_independent', str(schedule),
                                     str(observer), str(truth)], capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(observer.read_text(), 'existing')


class ClassifierTest(unittest.TestCase):
    def test_hand_computed_naive_bayes_and_tie_rule(self):
        # Profile: value 'x' seen twice for deletes and once for adds; 'y' once each.
        features = {'a1': ('x',), 'a2': ('y',), 'd1': ('x',), 'd2': ('x',), 'd3': ('y',)}
        labels = {'a1': 0, 'a2': 0, 'd1': 1, 'd2': 1, 'd3': 1}
        counts = study.fit_naive_bayes(features, labels)
        # R(x)=2, A(x)=1: prod (R+1)=3 > prod (A+1)=2, so predict delete.
        self.assertTrue(study.predict_delete(counts, ('x',)))
        # R(y)=1, A(y)=1: tie, so predict add.
        self.assertFalse(study.predict_delete(counts, ('y',)))

    def test_balanced_accuracy_hand_example(self):
        truth = {'d1': True, 'd2': True, 'a1': False, 'a2': False}
        predicted = {'d1': True, 'd2': False, 'a1': False, 'a2': True}
        self.assertAlmostEqual(study.balanced_accuracy(predicted, truth), 0.5)

    def test_lag_estimate_picks_the_most_frequent_difference(self):
        window = [{'address': f'a{i}', 't_ms': 1000 + i * 10} for i in range(4)]
        window += [{'address': f'd{i}', 't_ms': 1000 + i * 10 + 500} for i in range(4)]
        labels = {f'a{i}': 0 for i in range(4)} | {f'd{i}': 1 for i in range(4)}
        window.sort(key=lambda row: row['t_ms'])
        self.assertEqual(study.estimate_lag(window, labels), 500)


class ControlGateTest(unittest.TestCase):
    def test_failed_control_gate_stops_before_protected_collection(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / 'root'
            config = Path(tmp) / 'config.json'
            config.write_text('{}')
            failed = {'mode': 'leaky_control', 'mean': 0.5, 'ci_low': 0.5, 'ci_high': 0.6, 'trials': []}
            with mock.patch.object(runner, 'run_mode', return_value=failed) as run_mode:
                status = runner.main(['x', str(root), str(COLLECTOR), str(config)])
            self.assertEqual(status, 1)
            self.assertEqual(run_mode.call_count, 1)
            report = json.loads((root / 'report.json').read_text())
            self.assertEqual(report['protected'], 'not evaluated: control gate failed')
            self.assertFalse((root / 'protected').exists())


if __name__ == '__main__':
    unittest.main()
