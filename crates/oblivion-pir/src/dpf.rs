//! Experimental two-server DPF PIR (opt-in). The runtime does not use this module.
//!
//! Non-collusion: two-server DPF PIR hides the requested index from one server only
//! if the two servers do not collude. Anyone who holds both keys recovers the index.
//! Separate processes on one host do not establish non-collusion. The hiding is
//! computational: it relies on the pseudorandomness of the DPF generator in `prio`
//! 0.18.1 (fixed-key AES-128 and TurboSHAKE128). Unlike the XOR scheme in the crate
//! root, a single share is not information-theoretically uniform.
//!
//! Each server still scans every record, so database size, timing and dimensions are
//! public. Keys are not authenticated and must not be sent over the unauthenticated
//! `wire` protocol. The IDPF generator draws its seeds from `prio`'s internal
//! `rand::rng()`, because its public API offers no way to supply `OsRng`. That
//! generator panics if the OS cannot seed it, and it is not reseeded after a fork.
//! Repeated seed material in a forked or cloned process could make its queries
//! linkable. This was not tested.
//!
//! Construction: `prio`'s incremental DPF (Boneh, Boyle, Corrigan-Gibbs, Gilboa, Ishai,
//! ePrint 2021/017) evaluated at full depth with an empty inner value and a 16-byte
//! XOR leaf. The leaf for block `b` holds the 128 selector bits for records
//! `128 b .. 128 b + 127`, packed in the order `Database::answer` reads them.
//! See `docs/DPF_PIR_DECISION.md`.

use crate::{Database, Error, MAX_RECORDS};
use prio::codec::{CodecError, Decode, Encode, ParameterizedDecode};
use prio::idpf::{Idpf, IdpfInput, IdpfOutputShare, IdpfPublicShare, IdpfValue, RingBufferCache};
use prio::vdaf::xof::Seed;
use rand::{RngCore, rngs::OsRng};
use rand_core_10::Rng;
use std::io::{Cursor, Read};
use std::ops::{Add, AddAssign, Sub};
use subtle::{Choice, ConditionallyNegatable, ConditionallySelectable};

/// Records covered by one DPF leaf (one 16-byte block of selector bits).
pub const BLOCK_RECORDS: usize = 128;
const BLOCK_BYTES: usize = 16;
const NONCE_BYTES: usize = 16;
const SEED_BYTES: usize = 16;
/// Entries kept by the bounded evaluation cache for one key.
const EVAL_CACHE_ENTRIES: usize = 64;
/// Context bound into every IDPF operation. Changing it is a protocol change.
pub const DPF_CONTEXT: &[u8] = b"oblivion/pir/dpf/v1";

/// Inner tree levels carry no payload: the empty group.
#[derive(Clone, Copy)]
struct EmptyInner;

impl Add for EmptyInner {
    type Output = Self;
    fn add(self, _: Self) -> Self {
        Self
    }
}

impl AddAssign for EmptyInner {
    fn add_assign(&mut self, _: Self) {}
}

impl Sub for EmptyInner {
    type Output = Self;
    fn sub(self, _: Self) -> Self {
        Self
    }
}

impl ConditionallyNegatable for EmptyInner {
    fn conditional_negate(&mut self, _: Choice) {}
}

impl Encode for EmptyInner {
    fn encode(&self, _: &mut Vec<u8>) -> Result<(), CodecError> {
        Ok(())
    }
    fn encoded_len(&self) -> Option<usize> {
        Some(0)
    }
}

impl Decode for EmptyInner {
    fn decode(_: &mut Cursor<&[u8]>) -> Result<Self, CodecError> {
        Ok(Self)
    }
}

impl IdpfValue for EmptyInner {
    type ValueParameter = ();
    fn generate<S: Rng>(_: &mut S, _: &()) -> Self {
        Self
    }
    fn zero(_: &()) -> Self {
        Self
    }
    fn conditional_select(_: &Self, _: &Self, _: Choice) -> Self {
        Self
    }
}

/// Leaf value under XOR. Negation is the identity because every element is its own inverse.
#[derive(Clone, Copy)]
struct XorBlock([u8; BLOCK_BYTES]);

impl Add for XorBlock {
    type Output = Self;
    fn add(mut self, rhs: Self) -> Self {
        self += rhs;
        self
    }
}

// The group is (Z/2)^128 under XOR. Addition and subtraction are both XOR, so the
// operator lints about `^` in AddAssign and `+` in Sub do not apply here.
impl AddAssign for XorBlock {
    #[allow(clippy::suspicious_op_assign_impl)]
    fn add_assign(&mut self, rhs: Self) {
        for (a, b) in self.0.iter_mut().zip(rhs.0) {
            *a ^= b;
        }
    }
}

impl Sub for XorBlock {
    type Output = Self;
    #[allow(clippy::suspicious_arithmetic_impl)]
    fn sub(self, rhs: Self) -> Self {
        self + rhs
    }
}

impl ConditionallyNegatable for XorBlock {
    fn conditional_negate(&mut self, _: Choice) {}
}

impl Encode for XorBlock {
    fn encode(&self, bytes: &mut Vec<u8>) -> Result<(), CodecError> {
        bytes.extend_from_slice(&self.0);
        Ok(())
    }
    fn encoded_len(&self) -> Option<usize> {
        Some(BLOCK_BYTES)
    }
}

impl Decode for XorBlock {
    fn decode(bytes: &mut Cursor<&[u8]>) -> Result<Self, CodecError> {
        let mut out = [0u8; BLOCK_BYTES];
        bytes.read_exact(&mut out)?;
        Ok(Self(out))
    }
}

impl IdpfValue for XorBlock {
    type ValueParameter = ();
    fn generate<S: Rng>(seed_stream: &mut S, _: &()) -> Self {
        let mut out = [0u8; BLOCK_BYTES];
        seed_stream.fill_bytes(&mut out);
        Self(out)
    }
    fn zero(_: &()) -> Self {
        Self([0; BLOCK_BYTES])
    }
    fn conditional_select(a: &Self, b: &Self, choice: Choice) -> Self {
        let mut out = [0u8; BLOCK_BYTES];
        for (i, byte) in out.iter_mut().enumerate() {
            *byte = u8::conditional_select(&a.0[i], &b.0[i], choice);
        }
        Self(out)
    }
}

type Idpf16 = Idpf<EmptyInner, XorBlock>;

/// Blocks and tree depth for `count` records. The depth is at least one.
fn geometry(count: usize) -> Result<(usize, usize), Error> {
    if count == 0 || count > MAX_RECORDS {
        return Err(Error::Database);
    }
    let blocks = count.div_ceil(BLOCK_RECORDS);
    let levels = (blocks.next_power_of_two().trailing_zeros() as usize).max(1);
    Ok((blocks, levels))
}

/// Exact length of one server's query message for a database of `count` records:
/// nonce, seed, then the public share (packed control bits, 16 bytes per level and
/// the 16-byte leaf payload). Computed from trusted geometry before any allocation.
pub fn query_len(count: usize) -> Result<usize, Error> {
    let (_, levels) = geometry(count)?;
    Ok(NONCE_BYTES + SEED_BYTES + (2 * levels).div_ceil(8) + BLOCK_BYTES * levels + BLOCK_BYTES)
}

/// Input path for block `block`, most significant bit first.
fn path(block: usize, levels: usize) -> IdpfInput {
    let bits: Vec<bool> = (0..levels)
        .map(|level| (block >> (levels - 1 - level)) & 1 == 1)
        .collect();
    IdpfInput::from_bools(&bits)
}

fn message(nonce: &[u8], seed: &Seed<SEED_BYTES>, public: &[u8]) -> Vec<u8> {
    let seed_bytes: &[u8; SEED_BYTES] = seed.as_ref();
    let mut out = Vec::with_capacity(NONCE_BYTES + SEED_BYTES + public.len());
    out.extend_from_slice(nonce);
    out.extend_from_slice(seed_bytes);
    out.extend_from_slice(public);
    out
}

/// Secret-bearing query pair. `first` must go to party 0 and `second` to party 1.
/// Swapping them yields wrong selector masks, and no error is raised. The two keys
/// together identify the index. There is no Debug implementation and no general
/// serialization. Do not log either message.
pub struct DpfQueryPair {
    pub first: Vec<u8>,
    pub second: Vec<u8>,
}

impl DpfQueryPair {
    /// Generates keys for `index` in a database of `count` records. Both keys share one
    /// fresh nonce drawn from the operating system.
    pub fn generate(count: usize, index: usize) -> Result<Self, Error> {
        let (_, levels) = geometry(count)?;
        if index >= count {
            return Err(Error::Index);
        }
        let block = index / BLOCK_RECORDS;
        let offset = index % BLOCK_RECORDS;
        let mut leaf = [0u8; BLOCK_BYTES];
        leaf[offset / 8] |= 1 << (offset % 8);

        let mut nonce = [0u8; NONCE_BYTES];
        OsRng
            .try_fill_bytes(&mut nonce)
            .map_err(|_| Error::Randomness)?;

        let (public, seeds) = Idpf16::new((), ())
            .r#gen(
                &path(block, levels),
                std::iter::repeat_n(EmptyInner, levels - 1),
                XorBlock(leaf),
                DPF_CONTEXT,
                &nonce,
            )
            .map_err(|_| Error::Dpf)?;
        let public_bytes = public.get_encoded().map_err(|_| Error::Dpf)?;
        Ok(Self {
            first: message(&nonce, &seeds[0], &public_bytes),
            second: message(&nonce, &seeds[1], &public_bytes),
        })
    }
}

/// Expands one server's query message into its selector mask of `ceil(count / 8)`
/// bytes. `party` is the server's provisioned slot (0 or 1). It is never read from the
/// message. Both masks XOR to the unit vector for the target index.
pub fn selector_mask(message: &[u8], count: usize, party: usize) -> Result<Vec<u8>, Error> {
    if party > 1 {
        return Err(Error::Shape);
    }
    let (blocks, levels) = geometry(count)?;
    if message.len() != query_len(count)? {
        return Err(Error::Shape);
    }
    let (nonce, rest) = message.split_at(NONCE_BYTES);
    let (seed_bytes, public_bytes) = rest.split_at(SEED_BYTES);
    let seed = Seed::<SEED_BYTES>::get_decoded(seed_bytes).map_err(|_| Error::Shape)?;
    let public =
        IdpfPublicShare::<EmptyInner, XorBlock>::get_decoded_with_param(&levels, public_bytes)
            .map_err(|_| Error::Shape)?;

    let mask_len = count.div_ceil(8);
    let mut mask = vec![0u8; mask_len];
    let mut cache = RingBufferCache::new(EVAL_CACHE_ENTRIES);
    for block in 0..blocks {
        let output = Idpf16::new((), ())
            .eval(
                party,
                &public,
                &seed,
                &path(block, levels),
                DPF_CONTEXT,
                nonce,
                &mut cache,
            )
            .map_err(|_| Error::Dpf)?;
        let IdpfOutputShare::Leaf(XorBlock(bytes)) = output else {
            return Err(Error::Dpf);
        };
        // Every block starts inside the mask: block < blocks and count > (blocks - 1) * 128,
        // so (blocks - 1) * 16 < ceil(count / 8).
        let start = block * BLOCK_BYTES;
        let end = (start + BLOCK_BYTES).min(mask_len);
        mask[start..end].copy_from_slice(&bytes[..end - start]);
    }
    Ok(mask)
}

/// Answers one server's DPF query against `database`. Each answer is one record long.
pub fn answer(database: &Database, message: &[u8], party: usize) -> Result<Vec<u8>, Error> {
    let mask = selector_mask(message, database.count(), party)?;
    database.answer(&mask)
}
