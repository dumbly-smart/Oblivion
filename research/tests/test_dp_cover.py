"""Pre-collection tests for the DP cover evaluation analyzer. Synthetic data and non-study seeds only."""
import json
import sys
import tempfile
import unittest
from fractions import Fraction
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'research' / 'analysis'))
import dp_cover as dc  # noqa: E402


class WeightsTests(unittest.TestCase):
    def test_weights_match_the_design_values(self):
        w = dc.dp_weights(1, 1, 15)
        self.assertEqual(sum(w), 2 ** 64)
        self.assertEqual(w[0], 4125291782306)
        self.assertEqual(w[15], 8524556932045589904)
        self.assertEqual(w, w[::-1])

    def test_total_variation_matches_brute_force(self):
        w = dc.dp_weights(1, 1, 2)

        def at(seq, y):
            return seq[y] if 0 <= y < len(seq) else 0

        brute = Fraction(0)
        for y in range(-3, len(w) + 4):
            brute += abs(Fraction(at(w, y), 2 ** 64) - Fraction(at(w, y - 1), 2 ** 64))
        self.assertEqual(dc.total_variation(w, 0, 1), brute / 2)


class ClassifierTests(unittest.TestCase):
    def test_disjoint_supports_give_exact_one(self):
        model = dc.mechanism('exact', None)
        self.assertEqual(dc.exact_optimum(model, 0, 64), 1.0)
        draws = [(0, 0)] * 50 + [(64, 64)] * 50
        self.assertEqual(dc.balanced_accuracy(model, draws, 0, 64), 1.0)

    def test_identical_distributions_give_one_half(self):
        model = dc.mechanism('constant', None)
        self.assertEqual(dc.exact_optimum(model, 0, 1), 0.5)
        draws = [(1024, 0)] * 50 + [(1024, 1)] * 50
        self.assertEqual(dc.balanced_accuracy(model, draws, 0, 1), 0.5)

    def test_ties_go_to_the_lower_hypothesis(self):
        model = dc.mechanism('constant', None)
        self.assertEqual(dc.classify(model, 1024, 0, 1), 0)


class AgreementTests(unittest.TestCase):
    def test_simulated_accuracy_matches_exact_optimum_within_interval(self):
        model = dc.mechanism('dp', dict(epsilon_num=1, epsilon_den=1, shift=15))
        rng = np.random.default_rng(20279999)  # non-study seed
        weights = np.array(model['weights'], dtype=float) / 2 ** 64
        scores = []
        for _ in range(30):
            draws = []
            for hypothesis in (0, 1):
                cover = rng.choice(len(weights), size=2000, p=weights / weights.sum())
                draws += [(int(hypothesis + c), hypothesis) for c in cover]
            scores.append(dc.balanced_accuracy(model, draws, 0, 1))
        mean, low, high = dc.bootstrap(scores, seed=20279998)
        exact = dc.exact_optimum(model, 0, 1)
        self.assertTrue(low - 0.01 <= exact <= high + 0.01, (mean, low, high, exact))

    def test_unpadded_control_reaches_exactly_one(self):
        model = dc.mechanism('exact', None)
        for low, high in [(0, 1), (8, 9), (32, 33), (128, 129), (0, 64), (0, 1024)]:
            draws = [(low, low)] * 20 + [(high, high)] * 20
            self.assertEqual(dc.balanced_accuracy(model, draws, low, high), 1.0)


class RefusalTests(unittest.TestCase):
    def test_analyzer_refuses_an_existing_directory(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(FileExistsError):
                dc.write_exclusive(Path(tmp), 'x')


if __name__ == '__main__':
    unittest.main()
