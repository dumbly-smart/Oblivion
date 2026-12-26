"""Required pre-collection tests for the ORAM operation-type study.

Synthetic data and non-study seeds only. Classifier scores are not reported
for study seeds 20270000 to 20270059.
"""
import json
import random
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'research' / 'analysis'))
import oram_operation_type as study  # noqa: E402
import run_oram_operation_type as runner  # noqa: E402

PATH = [0, 1, 3, 7, 15, 31]


def path_access(step, write_service, read_service=100):
    events = []
    for bucket in PATH:
        events.append({'step': step, 'direction': 'read', 'bucket': bucket, 'bytes': 316, 'service_ns': read_service})
    for bucket in PATH:
        events.append({'step': step, 'direction': 'write', 'bucket': bucket, 'bytes': 316, 'service_ns': write_service})
    return events


def write_session(path: Path, labels, mode='path_oram', write_mean_for=None):
    """Rows for 1,024 accesses. Write events of a write access take 34 ns (bin 7);
    write events of a read access take 55 ns (bin 12). Only the 6 write events
    differ, and the event count is 12 for both classes."""
    rows = []
    for step in range(1024):
        label = labels[step]
        service = 34 if label else 55
        rows.extend(path_access(step, service))
    lines = [json.dumps(row) for row in rows]
    path.write_text('\n'.join(lines) + '\n')


class SchemaTest(unittest.TestCase):
    def test_rejects_truth_fields(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'obs.jsonl'
            labels = [i % 2 for i in range(1024)]
            write_session(path, labels)
            rows = path.read_text().splitlines()
            bad = json.loads(rows[0]) | {'logical_address': 3}
            rows[0] = json.dumps(bad)
            path.write_text('\n'.join(rows) + '\n')
            with self.assertRaises(ValueError):
                study.read_observer(path, 'path_oram')

    def test_rejects_missing_key(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'obs.jsonl'
            write_session(path, [i % 2 for i in range(1024)])
            rows = path.read_text().splitlines()
            row = json.loads(rows[0])
            del row['service_ns']
            rows[0] = json.dumps(row)
            path.write_text('\n'.join(rows) + '\n')
            with self.assertRaises(ValueError):
                study.read_observer(path, 'path_oram')


class OverwriteTest(unittest.TestCase):
    def test_runner_refuses_an_existing_root_even_if_empty(self):
        with tempfile.TemporaryDirectory() as tmp:
            config = Path(tmp) / 'config.json'
            config.write_text('{"base_seed": 1}')
            with mock.patch.object(runner, 'require_clean_tree', return_value=('test', '')):
                with self.assertRaises(FileExistsError):
                    runner.main(['x', tmp, str(config)])

    def test_exclusive_writes_refuse_existing_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / 'a.json'
            runner.write_exclusive(target, '{}')
            with self.assertRaises(FileExistsError):
                runner.write_exclusive(target, '{}')


class PlantedSignalTest(unittest.TestCase):
    def test_timing_alone_is_recovered(self):
        rng = random.Random(7)
        labels = [rng.randrange(2) for _ in range(1024)]
        with tempfile.TemporaryDirectory() as tmp:
            profile = Path(tmp) / 'profile.jsonl'
            target = Path(tmp) / 'target.jsonl'
            write_session(profile, labels)
            write_session(target, labels)
            predicted = study.predict_session(profile, target,
                                              {i: labels[i] for i in range(1024)}, 'path_oram')
            truth = {i: bool(labels[i]) for i in range(1024)}
            self.assertGreaterEqual(study.balanced_accuracy(predicted, truth), 0.95)


class ShuffledLabelsTest(unittest.TestCase):
    def test_chance_on_independently_shuffled_labels(self):
        scores = []
        for trial in range(30):
            rng = random.Random(1000 + trial)
            labels = [rng.randrange(2) for _ in range(1024)]
            shuffled_profile = labels[:]
            shuffled_target = labels[:]
            rng.shuffle(shuffled_profile)
            rng.shuffle(shuffled_target)
            with tempfile.TemporaryDirectory() as tmp:
                profile = Path(tmp) / 'profile.jsonl'
                target = Path(tmp) / 'target.jsonl'
                write_session(profile, labels)
                write_session(target, labels)
                predicted = study.predict_session(profile, target,
                                                  {i: shuffled_profile[i] for i in range(1024)}, 'path_oram')
                truth = {i: bool(shuffled_target[i]) for i in range(1024)}
                scores.append(study.balanced_accuracy(predicted, truth))
        mean = sum(scores) / len(scores)
        self.assertTrue(0.48 <= mean <= 0.52, mean)


class ControlTest(unittest.TestCase):
    def test_leaky_control_reaches_exactly_one(self):
        examples = ROOT / 'target' / 'release' / 'examples'
        if not (examples / 'oram-control').exists():
            self.skipTest('oram-control not built')
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / 'root'
            root.mkdir()
            scratch = Path(tmp) / 'scratch'
            scratch.mkdir()
            commands = []
            runner.run_trial(root, scratch, 'leaky_operation', 0, 999, commands)
            runner.predict(root, 'leaky_operation', 0)
            runner.write_prediction_digests(root, 'control')
            self.assertEqual(runner.score(root, 'leaky_operation', 0), 1.0)


class HandComputedTest(unittest.TestCase):
    def test_timing_bins_and_recency_bins(self):
        # Mean exactly on an edge (20 ns) goes to the upper bin.
        self.assertEqual(study.time_bin(20, 1), 1)
        self.assertEqual(study.time_bin(19 * 3 + 2, 3), 0)  # mean 19.67, below 20
        self.assertEqual(study.time_bin(34 * 6, 6), 7)     # mean 34 in [33, 36)
        self.assertEqual(study.time_bin(55 * 6, 6), 12)    # mean 55 in [53, 58)
        self.assertEqual(study.time_bin(256 * 2, 2), 20)   # at 256 and above
        self.assertEqual(study.recency_bin(None), 0)
        self.assertEqual(study.recency_bin(1), 1)
        self.assertEqual(study.recency_bin(2), 2)
        self.assertEqual(study.recency_bin(3), 2)
        self.assertEqual(study.recency_bin(4), 3)
        self.assertEqual(study.recency_bin(64), 7)

    def test_unequal_class_denominators_and_tie_rule(self):
        values = {f: 0 for f in study.FEATURES}
        counts_empty = {f: study.Counter() for f in study.FEATURES}
        # Two profile writes, no reads, and an unseen value: the write class
        # has the larger denominator product, so the rule predicts read.
        model = {'counts': counts_empty, 'n1': 2, 'n0': 0}
        self.assertFalse(study.predict_write(model, values))
        # Equal class sizes, no counts: exact tie, predicted read.
        tied = {'counts': counts_empty, 'n1': 0, 'n0': 0}
        self.assertFalse(study.predict_write(tied, values))

    def test_label_direction_uses_write_as_positive(self):
        truth = {0: True, 1: False}
        predicted = {0: True, 1: False}
        self.assertEqual(study.balanced_accuracy(predicted, truth), 1.0)


class GateTest(unittest.TestCase):
    def test_failing_control_stops_before_other_modes(self):
        failed = {'leaky_operation': {'mode': 'leaky_operation', 'mean': 0.5, 'ci_low': 0.5,
                                      'ci_high': 0.6, 'trial_scores': []}}
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / 'root'
            config = Path(tmp) / 'config.json'
            config.write_text(json.dumps({'base_seed': 20270000}))
            with mock.patch.object(runner, 'require_clean_tree', return_value=('test', '')), \
                    mock.patch.object(runner, 'run_phase', return_value=failed) as run_phase:
                status = runner.main(['x', str(root), str(config)])
            self.assertEqual(status, 1)
            self.assertEqual(run_phase.call_count, 1)
            self.assertFalse((root / 'evaluated').exists())
            self.assertFalse((root / 'evaluated-analysis').exists())


if __name__ == '__main__':
    unittest.main()
