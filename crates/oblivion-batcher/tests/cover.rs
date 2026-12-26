//! Tests for the discrete DP cover sampler and its exact accountant.
//! The brute-force checks use their own floored Taylor bound, so they do not reuse
//! the code under test.

use oblivion_batcher::{DpCoverSampler, MAX_SHIFT};

const SCALE: i128 = 1 << 62;

/// Independent copy of the floored Taylor lower bound on exp(num/den) * 2^62.
fn lower_bound(num: u128, den: u128) -> u128 {
    let mut term: u128 = 1 << 62;
    let mut sum = term;
    let mut j = 1_u128;
    loop {
        term = term * num / (den * j);
        if term == 0 {
            return sum;
        }
        sum += term;
        j += 1;
    }
}

/// Weights with the mirror image, for output y in 0..=2s+1.
fn at(weights: &[u64], y: i64) -> i128 {
    if y < 0 || y as usize >= weights.len() {
        0
    } else {
        i128::from(weights[y as usize])
    }
}

/// Maximum of sum over a subset of outputs of (S*p - E*q), by enumerating every subset.
fn brute_max(weights: &[u64], e: i128, direction: bool) -> i128 {
    let outputs = weights.len() as i64 + 1; // y = 0..=2s+1
    let mut best = i128::MIN;
    for subset in 0_u32..(1 << outputs) {
        let mut total: i128 = 0;
        for y in 0..outputs {
            if subset & (1 << y) == 0 {
                continue;
            }
            let (p, q) = if direction {
                (at(weights, y), at(weights, y - 1))
            } else {
                (at(weights, y - 1), at(weights, y))
            };
            total += SCALE * p - e * q;
        }
        best = best.max(total);
    }
    best
}

fn ideal_bound(num: u32, den: u32, shift: u32) -> f64 {
    let q = (-(f64::from(num) / f64::from(den))).exp();
    2.0 * q.powi(shift as i32) / (1.0 + q)
}

#[test]
fn weights_sum_to_exactly_2_pow_64_and_are_symmetric() {
    for &(num, den, shift) in &[
        (1, 1, 15),
        (1, 20, 337),
        (1, 100, 1843),
        (1, 1, 1),
        (1, 4, 2),
    ] {
        let sampler = DpCoverSampler::new(num, den, shift).unwrap();
        let weights = sampler.weights();
        assert_eq!(weights.len(), 2 * shift as usize + 1);
        let total: u128 = weights.iter().map(|w| u128::from(*w)).sum();
        assert_eq!(total, 1_u128 << 64, "{num}/{den} s={shift}");
        for x in 0..weights.len() {
            assert_eq!(weights[x], weights[weights.len() - 1 - x]);
            assert!(weights[x] > 0, "every output has positive weight");
        }
    }
}

#[test]
fn brute_force_delta_matches_exact_integer_accounting_for_small_shifts() {
    for &(num, den) in &[(1_u32, 1_u32), (1, 4)] {
        for shift in 1..=3_u32 {
            let sampler = DpCoverSampler::new(num, den, shift).unwrap();
            let e = i128::try_from(lower_bound(u128::from(num), u128::from(den))).unwrap();
            let a = brute_max(sampler.weights(), e, true);
            let b = brute_max(sampler.weights(), e, false);
            let brute = a.max(b) as u128;
            assert_eq!(sampler.hockey_stick_max(), brute, "{num}/{den} s={shift}");
        }
    }
}

#[test]
fn design_worked_values_are_reproduced_exactly() {
    let cases = [
        (1, 1, 1, 22879005856715850123644627242213965824_u128),
        (1, 1, 2, 8416715889126782935704639592867652895),
        (1, 4, 1, 60908381466181994428068519945345494608),
        (1, 4, 2, 47435495181474380284984983311605827064),
    ];
    for (num, den, shift, expected) in cases {
        let sampler = DpCoverSampler::new(num, den, shift).unwrap();
        assert_eq!(
            sampler.hockey_stick_max(),
            expected,
            "{num}/{den} s={shift}"
        );
    }
}

#[test]
fn computed_delta_is_within_the_ideal_bound_plus_rounding() {
    for &(num, den, shift) in &[
        (1_u32, 1_u32, 15_u32),
        (1, 1, 14),
        (1, 20, 337),
        (1, 100, 1843),
    ] {
        let sampler = DpCoverSampler::new(num, den, shift).unwrap();
        let delta = sampler.hockey_stick_max() as f64 / 2f64.powi(126);
        let bound = ideal_bound(num, den, shift) + 1e-15;
        assert!(delta <= bound, "{num}/{den} s={shift}: {delta} > {bound}");
    }
}

#[test]
fn delta_within_is_conservative() {
    let sampler = DpCoverSampler::new(1, 1, 15).unwrap();
    assert!(sampler.delta_within(3, 10_000_000)); // 3e-7 is above 2.236e-7
    assert!(!sampler.delta_within(2, 10_000_000)); // 2e-7 is below 2.236e-7
    assert!(!sampler.delta_within(1, 0));
}

#[test]
fn boundary_draws_select_the_right_outputs() {
    let sampler = DpCoverSampler::new(1, 1, 15).unwrap();
    let w = sampler.weights();
    let mut cumulative = Vec::with_capacity(w.len() + 1);
    cumulative.push(0_u128);
    for weight in w {
        let last = *cumulative.last().unwrap();
        cumulative.push(last + u128::from(*weight));
    }
    // cumulative[x] is C_{x-1}; cumulative[x+1] is C_x.
    assert_eq!(sampler.index_for_draw(0), 0);
    assert_eq!(sampler.index_for_draw(w[0] - 1), 0);
    assert_eq!(sampler.index_for_draw(w[0]), 1);
    for x in 0..w.len() {
        let first = cumulative[x] as u64;
        let last = (cumulative[x + 1] - 1) as u64;
        assert_eq!(
            sampler.index_for_draw(first),
            x as u32,
            "first value for {x}"
        );
        assert_eq!(sampler.index_for_draw(last), x as u32, "last value for {x}");
    }
    assert_eq!(sampler.index_for_draw(u64::MAX), (w.len() - 1) as u32);
}

#[test]
fn invalid_parameters_are_rejected_before_use() {
    assert!(DpCoverSampler::new(0, 1, 15).is_err());
    assert!(DpCoverSampler::new(1, 0, 15).is_err());
    assert!(DpCoverSampler::new(2, 1, 15).is_err(), "epsilon above 1");
    assert!(DpCoverSampler::new(1, 1, 0).is_err());
    assert!(DpCoverSampler::new(1, 1, MAX_SHIFT + 1).is_err());
}

#[test]
fn composition_is_basic_and_rejects_zero_epochs() {
    let sampler = DpCoverSampler::new(1, 20, 337).unwrap();
    assert!(sampler.compose(0).is_err());
    let one = sampler.compose(1).unwrap();
    let twenty = sampler.compose(20).unwrap();
    assert_eq!(twenty.epsilon_num, 20);
    assert_eq!(twenty.epsilon_den, 20);
    assert_eq!(twenty.delta_units_per_epoch, one.delta_units_per_epoch * 20);
    assert!(
        sampler.compose(u32::MAX).is_ok(),
        "checked arithmetic does not overflow here"
    );
}

#[test]
fn samples_stay_in_range_and_have_mean_near_the_shift() {
    let sampler = DpCoverSampler::new(1, 1, 15).unwrap();
    let mut total = 0_u64;
    for _ in 0..2000 {
        let x = sampler.sample().unwrap();
        assert!(x <= 30);
        total += u64::from(x);
    }
    let mean = total as f64 / 2000.0;
    assert!((mean - 15.0).abs() < 0.5, "mean {mean}");
}

mod noised {
    use super::*;
    use oblivion_batcher::{ENVELOPE_BYTES, Endpoint, Error, NoisedBatcher, PAYLOAD_BYTES};
    use std::time::{Duration, Instant};

    fn batcher(slots: usize, start: Instant) -> NoisedBatcher {
        let cover = DpCoverSampler::new(1, 1, 15).unwrap();
        NoisedBatcher::new(slots, Duration::from_millis(10), start, cover).unwrap()
    }

    #[test]
    fn every_real_frame_appears_exactly_once_and_counts_match() {
        let start = Instant::now();
        let mut batcher = batcher(4, start);
        let mut frames = Vec::new();
        for slot in 0..4_u32 {
            let (mut client, _executor) = Endpoint::provision(slot).unwrap();
            let frame = client.send(0, &[slot as u8; PAYLOAD_BYTES]).unwrap();
            frames.push(frame.as_bytes().to_vec());
            batcher.submit(frame).unwrap();
        }
        let batch = batcher.emit(start + Duration::from_millis(10)).unwrap();
        assert_eq!(batch.private_real_count, 4);
        assert_eq!(batch.trusted_envelopes.len() as u64, batch.public_count);
        let cover = batch.public_count - batch.private_real_count;
        assert!(cover <= 30, "cover {cover} outside 0..=2s");
        for frame in &frames {
            let count = batch
                .trusted_envelopes
                .iter()
                .filter(|e| e.as_bytes().as_slice() == frame.as_slice())
                .count();
            assert_eq!(count, 1);
        }
        for envelope in &batch.trusted_envelopes {
            assert_eq!(envelope.as_bytes().len(), ENVELOPE_BYTES);
        }
    }

    #[test]
    fn duplicate_submission_is_rejected() {
        let start = Instant::now();
        let mut batcher = batcher(2, start);
        // A single client refuses to send twice in one epoch, so the duplicate comes
        // from a second endpoint that claims the same slot.
        let (mut client, _executor) = Endpoint::provision(0).unwrap();
        let (mut other, _other_executor) = Endpoint::provision(0).unwrap();
        let first = client.send(0, &[1; PAYLOAD_BYTES]).unwrap();
        let second = other.send(0, &[2; PAYLOAD_BYTES]).unwrap();
        batcher.submit(first).unwrap();
        assert!(matches!(batcher.submit(second), Err(Error::Duplicate)));
    }

    #[test]
    fn no_backlog_and_empty_epochs_still_emit_cover() {
        let start = Instant::now();
        let mut batcher = batcher(2, start);
        let (mut client, _executor) = Endpoint::provision(0).unwrap();
        batcher
            .submit(client.send(0, &[9; PAYLOAD_BYTES]).unwrap())
            .unwrap();
        let first = batcher.emit(start + Duration::from_millis(10)).unwrap();
        assert_eq!(first.private_real_count, 1);
        let mut total_cover = 0_u64;
        for epoch in 1..=20_u64 {
            let at = start + Duration::from_millis(10 * (epoch + 1));
            let batch = batcher.emit(at).unwrap();
            assert_eq!(batch.epoch, epoch);
            assert_eq!(batch.private_real_count, 0, "no real frame carried over");
            total_cover += batch.public_count;
        }
        assert!(total_cover > 0, "empty epochs must still emit cover");
    }

    #[test]
    fn early_emission_is_rejected() {
        let start = Instant::now();
        let mut batcher = batcher(1, start);
        assert!(matches!(batcher.emit(start), Err(Error::Early)));
    }
}
