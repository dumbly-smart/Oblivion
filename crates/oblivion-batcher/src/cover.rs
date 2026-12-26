//! Discrete two-sided geometric cover count with exact integer accounting.
//!
//! The released quantity is `real + X`, with `X = s + clamp(G, -s, s)` and
//! `X` in `0..=2s`. Epsilon is a rational `num/den` with `0 < num <= den`, so
//! floating point never enters the sampler or the accountant. The sampler draws
//! one `u64` from the operating-system RNG and maps it through the integer weight
//! table, which sums to exactly 2^64. Privacy statements apply to these integers,
//! not to an ideal real-valued distribution. See docs/DP_COVER_DESIGN.md.
//!
//! This module does not claim constant-time execution, ingress privacy or timing
//! privacy. The noise must be added by a trusted component.

use crate::Error;
use rand::RngCore;
use rand::rngs::OsRng;

/// Upper bound on the shift, so that the weight table allocation is bounded.
pub const MAX_SHIFT: u32 = 4096;

const SCALE: u128 = 1 << 62;
const TOTAL: u128 = 1 << 64;

/// Integer exponential-mechanism sampler for the discrete cover count.
#[derive(Clone, Debug)]
pub struct DpCoverSampler {
    epsilon_num: u32,
    epsilon_den: u32,
    shift: u32,
    weights: Vec<u64>,
}

/// Basic composition over `k` epochs: total epsilon as a rational and the
/// per-epoch delta in 2^-64 units, rounded up.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Composed {
    pub epsilon_num: u64,
    pub epsilon_den: u32,
    pub delta_units_per_epoch: u128,
}

impl DpCoverSampler {
    /// Builds the weight table. Parameters are validated before any allocation.
    pub fn new(epsilon_num: u32, epsilon_den: u32, shift: u32) -> Result<Self, Error> {
        if epsilon_num == 0 || epsilon_den == 0 || epsilon_num > epsilon_den {
            return Err(Error::Configuration);
        }
        if shift == 0 || shift > MAX_SHIFT {
            return Err(Error::Configuration);
        }
        let weights = build_weights(epsilon_num, epsilon_den, shift)?;
        Ok(Self {
            epsilon_num,
            epsilon_den,
            shift,
            weights,
        })
    }

    pub fn epsilon(&self) -> (u32, u32) {
        (self.epsilon_num, self.epsilon_den)
    }

    pub fn shift(&self) -> u32 {
        self.shift
    }

    /// Integer weights for outputs `0..=2*shift`, summing to exactly 2^64.
    pub fn weights(&self) -> &[u64] {
        &self.weights
    }

    /// Maps a uniform `u64` to the cover count. Visits the full table every
    /// time, with no early exit. This is a mapping, not randomness.
    pub fn index_for_draw(&self, draw: u64) -> u32 {
        let mut cumulative: u128 = 0;
        let mut count: u32 = 0;
        for weight in &self.weights {
            cumulative += u128::from(*weight);
            // X(u) counts the x with C_x <= u.
            if cumulative <= u128::from(draw) {
                count += 1;
            }
        }
        count
    }

    /// Draws one cover count from the operating-system RNG.
    pub fn sample(&self) -> Result<u32, Error> {
        let mut bytes = [0_u8; 8];
        OsRng
            .try_fill_bytes(&mut bytes)
            .map_err(|_| Error::Randomness)?;
        Ok(self.index_for_draw(u64::from_be_bytes(bytes)))
    }

    /// Exact hockey-stick maximum over events, in 2^-126 units. Both directions
    /// are computed and the larger is returned.
    pub fn hockey_stick_max(&self) -> u128 {
        let e = taylor_lower_bound(self.epsilon_num, self.epsilon_den);
        let (d_a, d_b) = directional_sums(&self.weights, e);
        d_a.max(d_b)
    }

    /// True when the exact delta is at most `num/den`. The right side is rounded
    /// down and the left side up, so the check is conservative.
    pub fn delta_within(&self, num: u64, den: u64) -> bool {
        if den == 0 {
            return false;
        }
        let left = self.hockey_stick_max().div_ceil(SCALE);
        let right = (TOTAL * u128::from(num)) / u128::from(den);
        left <= right
    }

    /// Basic composition over `k` epochs of one user's participation. The total
    /// epsilon is `k * num / den`, and the delta bound is `k` times the per-epoch
    /// delta, rounded up in 2^-64 units. Every multiplication is checked.
    pub fn compose(&self, k: u32) -> Result<Composed, Error> {
        if k == 0 {
            return Err(Error::Configuration);
        }
        let k64 = u64::from(k);
        let epsilon_num = k64
            .checked_mul(u64::from(self.epsilon_num))
            .ok_or(Error::Configuration)?;
        let per_epoch = self.hockey_stick_max().div_ceil(SCALE);
        let delta_units_per_epoch = per_epoch
            .checked_mul(u128::from(k))
            .ok_or(Error::Configuration)?;
        Ok(Composed {
            epsilon_num,
            epsilon_den: self.epsilon_den,
            delta_units_per_epoch,
        })
    }
}

/// Floored Taylor lower bound on `exp(num/den) * 2^62`. Every term is floored,
/// so the result never exceeds the true value.
fn taylor_lower_bound(num: u32, den: u32) -> u128 {
    let mut term = SCALE;
    let mut sum = SCALE;
    let mut j: u128 = 1;
    loop {
        term = term * u128::from(num) / (u128::from(den) * j);
        if term == 0 {
            break;
        }
        sum += term;
        j += 1;
    }
    sum
}

fn build_weights(num: u32, den: u32, shift: u32) -> Result<Vec<u64>, Error> {
    let e = taylor_lower_bound(num, den);
    // Q = ceil(2^124 / E) is an upper bound on q * 2^62.
    let q = (1_u128 << 124).div_ceil(e);
    let s = shift as usize;
    let mut t = vec![0_u128; s + 1];
    t[1] = (TOTAL * q) / (SCALE + q);
    if t[1] == 0 {
        return Err(Error::Configuration);
    }
    for d in 1..s {
        t[d + 1] = t[d] * q / SCALE;
    }
    let mut weights = vec![0_u64; 2 * s + 1];
    let centre = TOTAL.checked_sub(2 * t[1]).ok_or(Error::Configuration)?;
    weights[s] = u64::try_from(centre).map_err(|_| Error::Configuration)?;
    for d in 1..s {
        let w = t[d].checked_sub(t[d + 1]).ok_or(Error::Configuration)?;
        let w = u64::try_from(w).map_err(|_| Error::Configuration)?;
        weights[s - d] = w;
        weights[s + d] = w;
    }
    let boundary = u64::try_from(t[s]).map_err(|_| Error::Configuration)?;
    weights[0] = boundary;
    weights[2 * s] = boundary;
    let total: u128 = weights.iter().map(|w| u128::from(*w)).sum();
    if total != TOTAL {
        return Err(Error::Configuration);
    }
    Ok(weights)
}

/// Sums of positive parts for the two neighbouring laws. Returns `(D_a, D_b)`
/// in 2^-126 units. Each term is at most `S * w`, so each sum is at most 2^126.
pub(crate) fn directional_sums(weights: &[u64], e: u128) -> (u128, u128) {
    let n = weights.len();
    let w = |y: usize| -> u128 { if y < n { u128::from(weights[y]) } else { 0 } };
    let mut d_a: u128 = 0;
    let mut d_b: u128 = 0;
    // y runs over 0..=n, which covers the output range 0..=2s+1.
    for y in 0..=n {
        let here = w(y);
        let before = if y == 0 { 0 } else { w(y - 1) };
        let lhs_a = SCALE * here;
        let rhs_a = e * before;
        if lhs_a > rhs_a {
            d_a += lhs_a - rhs_a;
        }
        let lhs_b = SCALE * before;
        let rhs_b = e * here;
        if lhs_b > rhs_b {
            d_b += lhs_b - rhs_b;
        }
    }
    (d_a, d_b)
}

/// Slot value reserved for cover frames. It lies outside the enrolled range of at most
/// 1024 slots, so no cover frame can collide with a participant.
pub const COVER_SLOT: u32 = u32::MAX;

/// Output of one noised epoch.
///
/// Only `public_count` is meant for the untrusted observer. `trusted_envelopes`
/// are for the trusted downstream component, which must never release them in
/// order or with their slot headers. `private_real_count` is never released.
pub struct NoisedBatch {
    pub epoch: u64,
    /// Released value: real submissions plus cover, `real + X`.
    pub public_count: u64,
    /// Equal-length envelopes in shuffled order. Trusted downstream only.
    pub trusted_envelopes: Vec<crate::Envelope>,
    /// Real submissions this epoch. Trusted only.
    pub private_real_count: u64,
}

/// Epoch batcher whose emitted count carries discrete cover noise.
///
/// The queue shape and submission rules match `EpochBatcher`. Each enrolled slot
/// contributes at most one real frame per epoch. Empty slots are not padded to a
/// fixed size. Instead the batch holds `real + X` frames, where `X` comes from
/// `DpCoverSampler`. There is no backlog. The privacy claim covers only the released
/// count under the adjacency in docs/DP_COVER_DESIGN.md. It does not cover ingress
/// participation, timing or the trusted downstream.
pub struct NoisedBatcher {
    cover: DpCoverSampler,
    period: std::time::Duration,
    deadline: std::time::Instant,
    epoch: u64,
    pending: Vec<Option<crate::Envelope>>,
}

impl NoisedBatcher {
    pub fn new(
        slots: usize,
        period: std::time::Duration,
        start: std::time::Instant,
        cover: DpCoverSampler,
    ) -> Result<Self, Error> {
        if !(1..=1024).contains(&slots)
            || period < std::time::Duration::from_millis(2)
            || period > std::time::Duration::from_secs(60)
        {
            return Err(Error::Configuration);
        }
        Ok(Self {
            cover,
            period,
            deadline: start.checked_add(period).ok_or(Error::Configuration)?,
            epoch: 0,
            pending: vec![None; slots],
        })
    }

    pub fn submit(&mut self, frame: crate::Envelope) -> Result<(), Error> {
        if frame.kind() != 1 || frame.epoch() != self.epoch {
            return Err(Error::Epoch);
        }
        let slot = self
            .pending
            .get_mut(frame.slot() as usize)
            .ok_or(Error::Epoch)?;
        if slot.is_some() {
            return Err(Error::Duplicate);
        }
        *slot = Some(frame);
        Ok(())
    }

    pub fn emit(&mut self, now: std::time::Instant) -> Result<NoisedBatch, Error> {
        if now < self.deadline {
            return Err(Error::Early);
        }
        let next_epoch = self.epoch.checked_add(1).ok_or(Error::Exhausted)?;
        let next_deadline = self
            .deadline
            .checked_add(self.period)
            .ok_or(Error::Exhausted)?;
        // Draw the cover count before touching the queue, so randomness failure
        // keeps the pending frames for an explicit retry.
        let cover_count = self.cover.sample()?;
        let mut envelopes: Vec<crate::Envelope> = Vec::new();
        let mut real: u64 = 0;
        for frame in self.pending.iter().flatten() {
            envelopes.push(frame.clone());
            real += 1;
        }
        for _ in 0..cover_count {
            envelopes.push(crate::Envelope::cover(self.epoch, COVER_SLOT)?);
        }
        rand::seq::SliceRandom::shuffle(envelopes.as_mut_slice(), &mut OsRng);
        let batch = NoisedBatch {
            epoch: self.epoch,
            public_count: real + u64::from(cover_count),
            trusted_envelopes: envelopes,
            private_real_count: real,
        };
        self.pending.fill(None);
        self.epoch = next_epoch;
        self.deadline = next_deadline;
        Ok(batch)
    }
}
