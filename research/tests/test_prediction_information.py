"""Tests for the post-hoc prediction-information estimator.

Controls first: an identity channel, an independent channel, and an asymmetric
channel with a hand-computed value. Synthetic data only.
"""
import math
import random
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'research' / 'analysis'))
import prediction_information as pi  # noqa: E402


class ChannelTests(unittest.TestCase):
    def test_identity_channel_gives_one_bit(self):
        truth = [i % 2 == 0 for i in range(1000)]
        self.assertAlmostEqual(pi.mutual_information_bits(truth, truth), 1.0, places=12)

    def test_independent_channel_corrects_to_about_zero(self):
        rng = random.Random(5)
        truth = [rng.random() < 0.5 for _ in range(1024)]
        pred = [rng.random() < 0.5 for _ in range(1024)]
        raw, null, corrected = pi.trial_information(truth, pred, permutations=200, seed=11)
        self.assertLess(abs(corrected), 0.02)
        self.assertGreater(raw, 0.0)           # finite-sample bias is positive
        self.assertAlmostEqual(corrected, raw - null, places=12)

    def test_asymmetric_channel_matches_hand_computed_value(self):
        # Joint counts over 400 items: (y,yhat) = (1,1):180 (1,0):20 (0,0):120 (0,1):80.
        truth = [True] * 200 + [False] * 200
        pred = [True] * 180 + [False] * 20 + [False] * 120 + [True] * 80
        expected = (0.45 * math.log2(0.45 / (0.5 * 0.65))
                    + 0.05 * math.log2(0.05 / (0.5 * 0.35))
                    + 0.30 * math.log2(0.30 / (0.5 * 0.35))
                    + 0.20 * math.log2(0.20 / (0.5 * 0.65)))
        self.assertAlmostEqual(pi.mutual_information_bits(truth, pred), expected, places=12)
        self.assertAlmostEqual(expected, 0.2140950, places=6)

    def test_negative_corrected_values_are_not_clipped(self):
        truth = [True, False] * 50
        pred = [False, True] * 50   # perfectly anti-correlated: raw is 1 bit
        raw, null, corrected = pi.trial_information(truth, pred, permutations=50, seed=3)
        self.assertAlmostEqual(raw, 1.0, places=12)
        self.assertGreater(corrected, 0.9)  # still positive; the point is no clipping
        neg_pred = [True] * 100
        raw2, null2, corrected2 = pi.trial_information(truth, neg_pred, permutations=50, seed=3)
        self.assertEqual(raw2, 0.0)
        self.assertLessEqual(corrected2, 0.0 + 1e-12)


if __name__ == '__main__':
    unittest.main()
