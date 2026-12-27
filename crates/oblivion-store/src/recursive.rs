//! Recursive position-map Path ORAM with authenticated child versions.
//!
//! Layout and rules follow `docs/RECURSIVE_ORAM_DESIGN.md`. Data blocks and map
//! blocks carry their own leaf, so eviction needs no position map. Each bucket stores
//! the versions of its two children, so only the root version is trusted. The top map
//! (at most 64 leaves) stays in controller memory.
//!
//! This is a library. It is not a TEE, not constant-time, and not rollback resistant
//! across a controller restart. Storage access is visible at bucket granularity. The
//! controller poisons itself after any uncertain write.

mod checkpoint;

use crate::{Backend, Error};
use chacha20poly1305::{
    ChaCha20Poly1305, KeyInit, Nonce,
    aead::{Aead, Payload},
};
use hkdf::Hkdf;
use rand::{RngCore, rngs::OsRng};
use sha2::Sha256;
use std::collections::BTreeMap;
use zeroize::Zeroizing;

/// Real slots per bucket. Matches the non-recursive store.
const Z: usize = 4;
/// Eight `u32` leaves per map block.
const MAP_PAYLOAD: usize = 32;
const MAP_FANOUT_LOG: u32 = 3;
/// The controller holds at most this many top-map entries.
const TOP_LIMIT: usize = 64;
pub const MAX_BLOCKS: usize = 1 << 20;
pub const MAX_BLOCK_BYTES: usize = 256;
pub const DEFAULT_STASH_LIMIT: usize = 128;
const UNASSIGNED: u32 = u32::MAX;
const EMPTY_ADDRESS: u32 = u32::MAX;
const DOMAIN_LEN: usize = 33;
/// Bucket plaintext header: left and right child versions.
const HEADER: usize = 16;

/// Public counters. Stash and top-map sizes are private diagnostics.
#[derive(Clone, Debug, serde::Serialize)]
pub struct RecursiveStats {
    pub levels: usize,
    pub top_entries: usize,
    pub max_stash_blocks: Vec<usize>,
    /// Accounted bytes, not memory use. Omits the key copy kept for checkpoints, the
    /// checkpoint generation, buffers and allocator overhead.
    pub trusted_bytes: usize,
}

#[derive(Clone)]
struct Block {
    leaf: u32,
    payload: Zeroizing<Vec<u8>>,
}

struct Level {
    index: u32,
    domain: [u8; DOMAIN_LEN],
    payload: usize,
    blocks: usize,
    leaves: usize,
    height: usize,
    base: usize,
    /// The key inside `cipher`, kept because a checkpoint must save it.
    key: Zeroizing<[u8; 32]>,
    cipher: ChaCha20Poly1305,
    nonce: u64,
    root_version: u64,
    stash: BTreeMap<u32, Block>,
    max_stash: usize,
}

/// The random leaves one access draws for a level.
struct FreshLeaves {
    /// The accessed block's next leaf.
    new: usize,
    /// The path to read if the block has no leaf yet. Drawn even when it is not needed.
    spare: usize,
}

impl FreshLeaves {
    fn draw(leaves: usize) -> Result<Self, Error> {
        Ok(Self {
            new: random_leaf(leaves)?,
            spare: random_leaf(leaves)?,
        })
    }
}

/// What one path read produced for a level.
struct PathRead {
    leaf: usize,
    expected: Vec<u64>,
    children: Vec<(u64, u64)>,
}

impl Level {
    /// Sealed bucket size: nonce, child versions, slots and tag.
    fn bucket_bytes(&self) -> usize {
        12 + HEADER + Z * (8 + self.payload) + 16
    }

    fn decode_header(&self, depth: usize, plain: &[u8]) -> Result<(u64, u64), Error> {
        let left = u64::from_le_bytes(plain[0..8].try_into().map_err(|_| Error::Integrity)?);
        let right = u64::from_le_bytes(plain[8..16].try_into().map_err(|_| Error::Integrity)?);
        let is_leaf = depth == self.height;
        if is_leaf && (left != 0 || right != 0) {
            return Err(Error::Integrity);
        }
        Ok((left, right))
    }

    fn decode_slots_into(
        &self,
        heap: usize,
        depth: usize,
        plain: &[u8],
        candidate: &mut BTreeMap<u32, Block>,
    ) -> Result<(), Error> {
        let payload = self.payload;
        let height = self.height;
        let blocks = self.blocks;
        let leaves = self.leaves;
        for slot in 0..Z {
            let at = HEADER + slot * (8 + payload);
            let addr =
                u32::from_le_bytes(plain[at..at + 4].try_into().map_err(|_| Error::Integrity)?);
            let leaf = u32::from_le_bytes(
                plain[at + 4..at + 8]
                    .try_into()
                    .map_err(|_| Error::Integrity)?,
            );
            if addr == EMPTY_ADDRESS {
                if leaf != 0 || plain[at + 8..at + 8 + payload].iter().any(|b| *b != 0) {
                    return Err(Error::Integrity);
                }
                continue;
            }
            if addr as usize >= blocks
                || leaf as usize >= leaves
                || node(leaf as usize, depth, height) != heap
            {
                return Err(Error::Integrity);
            }
            let block = Block {
                leaf,
                payload: Zeroizing::new(plain[at + 8..at + 8 + payload].to_vec()),
            };
            if candidate.insert(addr, block).is_some() {
                return Err(Error::Integrity);
            }
        }
        Ok(())
    }

    fn aad(&self, heap: usize, version: u64) -> Vec<u8> {
        let mut aad = Vec::with_capacity(DOMAIN_LEN + 20);
        aad.extend_from_slice(&self.domain);
        aad.extend_from_slice(&self.index.to_le_bytes());
        aad.extend_from_slice(&(heap as u64).to_le_bytes());
        aad.extend_from_slice(&version.to_le_bytes());
        aad
    }

    fn seal(&mut self, heap: usize, version: u64, plain: &[u8]) -> Result<Vec<u8>, Error> {
        let counter = self.nonce;
        self.nonce = self.nonce.checked_add(1).ok_or(Error::Exhausted)?;
        let mut nonce = [0u8; 12];
        nonce[4..].copy_from_slice(&counter.to_be_bytes());
        let aad = self.aad(heap, version);
        let encrypted = self
            .cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: plain,
                    aad: &aad,
                },
            )
            .map_err(|_| Error::Authentication)?;
        let mut sealed = nonce.to_vec();
        sealed.extend_from_slice(&encrypted);
        Ok(sealed)
    }

    fn open(&self, heap: usize, version: u64, sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
        if sealed.len() != self.bucket_bytes() {
            return Err(Error::Authentication);
        }
        let aad = self.aad(heap, version);
        self.cipher
            .decrypt(
                Nonce::from_slice(&sealed[..12]),
                Payload {
                    msg: &sealed[12..],
                    aad: &aad,
                },
            )
            .map(Zeroizing::new)
            .map_err(|_| Error::Authentication)
    }
}

pub struct RecursiveOram<B: Backend> {
    backend: B,
    levels: Vec<Level>,
    top: Vec<u32>,
    stash_limit: usize,
    /// Generation of the last published checkpoint, or 0 if there is none.
    checkpoint_generation: u64,
    poisoned: bool,
}

impl<B: Backend> RecursiveOram<B> {
    /// Creates a fresh store and writes every bucket at version 0. No controller is
    /// returned if any setup write fails.
    pub fn new(
        blocks: usize,
        block_bytes: usize,
        stash_limit: usize,
        backend: B,
    ) -> Result<Self, Error> {
        let (levels, top_len) = fresh_levels(blocks, block_bytes, stash_limit)?;
        let mut store = Self {
            backend,
            levels,
            top: vec![UNASSIGNED; top_len],
            stash_limit,
            checkpoint_generation: 0,
            poisoned: false,
        };
        for level in 0..store.levels.len() {
            let count = 2 * store.levels[level].leaves - 1;
            for heap in 0..count {
                let plain = store.empty_bucket(level);
                let sealed = store.levels[level].seal(heap, 0, &plain)?;
                let global = store.levels[level].base + heap;
                store.backend.write_bucket(global, &sealed)?;
            }
        }
        Ok(store)
    }

    pub fn read(&mut self, address: usize) -> Result<Vec<u8>, Error> {
        self.access(address, None)
    }

    pub fn write(&mut self, address: usize, data: &[u8]) -> Result<(), Error> {
        self.access(address, Some(data)).map(|_| ())
    }

    pub fn is_poisoned(&self) -> bool {
        self.poisoned
    }

    /// Number of data blocks: the `blocks` argument the store was built with.
    pub fn blocks(&self) -> usize {
        self.levels[0].blocks
    }

    /// Data block size in bytes: the `block_bytes` argument the store was built with.
    pub fn block_bytes(&self) -> usize {
        self.levels[0].payload
    }

    /// Mutable access to the untrusted backend, for tests and transports. Tampering
    /// with ciphertext is detected on the next access that reads the altered bucket.
    pub fn backend_mut(&mut self) -> &mut B {
        &mut self.backend
    }

    pub fn stats(&self) -> RecursiveStats {
        let trusted = self.top.len() * 4
            + self
                .levels
                .iter()
                // Design rule: min(S, M_i) x (8 + P_i) stash bytes, plus 32-byte key and
                // 8-byte counter per level.
                .map(|l| 8 + 32 + 8 + l.blocks.min(self.stash_limit) * (8 + l.payload))
                .sum::<usize>();
        RecursiveStats {
            levels: self.levels.len(),
            top_entries: self.top.len(),
            max_stash_blocks: self.levels.iter().map(|l| l.max_stash).collect(),
            trusted_bytes: trusted,
        }
    }

    /// Audits the whole controller state: every bucket of every level from its root, the
    /// stash, and the position map. Expensive and PRIVATE: it reads the whole store.
    pub fn check_invariants(&mut self) -> Result<(), Error> {
        if self.poisoned {
            return Err(Error::Poisoned);
        }
        let backend = &mut self.backend;
        let result = audit(&self.levels, &self.top, self.stash_limit, |bucket| {
            backend.read_bucket(bucket)
        });
        if result.is_err() {
            self.poisoned = true;
        }
        result
    }

    fn access(&mut self, address: usize, data: Option<&[u8]>) -> Result<Vec<u8>, Error> {
        if self.poisoned {
            return Err(Error::Poisoned);
        }
        if address >= self.levels[0].blocks {
            return Err(Error::Address);
        }
        if data.is_some_and(|v| v.len() != self.levels[0].payload) {
            return Err(Error::BlockSize);
        }
        let result = self.access_inner(address, data);
        if result.is_err() {
            self.poisoned = true;
        }
        result
    }

    fn access_inner(&mut self, address: usize, data: Option<&[u8]>) -> Result<Vec<u8>, Error> {
        let top_level = self.levels.len() - 1;
        let indices: Vec<usize> = (0..=top_level)
            .map(|i| address >> (MAP_FANOUT_LOG as usize * i))
            .collect();
        // Every leaf is drawn before any state change or I/O, and the number of draws is
        // fixed. A randomness failure therefore leaves storage as it was.
        let fresh = self
            .levels
            .iter()
            .map(|level| FreshLeaves::draw(level.leaves))
            .collect::<Result<Vec<_>, _>>()?;
        let entry = self.top[indices[top_level]];
        let mut exists = entry != UNASSIGNED;
        let mut old_leaf = if exists {
            entry as usize
        } else {
            fresh[top_level].spare
        };
        let mut new_leaf = fresh[top_level].new;
        self.top[indices[top_level]] = new_leaf as u32;

        let mut previous = Vec::new();
        for level in (0..=top_level).rev() {
            let mut candidate = self.levels[level].stash.clone();
            let read = self.read_path(level, old_leaf, &mut candidate)?;
            let target = indices[level] as u32;
            let mut block = match candidate.remove(&target) {
                Some(found) => {
                    if !exists || found.leaf as usize != old_leaf {
                        return Err(Error::Integrity);
                    }
                    found
                }
                None => {
                    if exists {
                        return Err(Error::Integrity);
                    }
                    Block {
                        leaf: 0,
                        payload: Zeroizing::new(fresh_payload(level, self.levels[level].payload)),
                    }
                }
            };
            block.leaf = new_leaf as u32;
            if level == 0 {
                previous = block.payload.to_vec();
                if let Some(value) = data {
                    block.payload.copy_from_slice(value);
                }
            } else {
                let child_level = level - 1;
                let slot = indices[child_level] & 7;
                let at = 4 * slot;
                let stored = u32::from_le_bytes(
                    block.payload[at..at + 4]
                        .try_into()
                        .map_err(|_| Error::Integrity)?,
                );
                let child_exists = stored != UNASSIGNED;
                let child_old = if child_exists {
                    stored as usize
                } else {
                    fresh[child_level].spare
                };
                let child_new = fresh[child_level].new;
                block.payload[at..at + 4].copy_from_slice(&(child_new as u32).to_le_bytes());
                exists = child_exists;
                old_leaf = child_old;
                new_leaf = child_new;
            }
            candidate.insert(target, block);
            self.write_path(level, &read, candidate)?;
        }
        Ok(previous)
    }

    fn read_path(
        &mut self,
        level: usize,
        leaf: usize,
        candidate: &mut BTreeMap<u32, Block>,
    ) -> Result<PathRead, Error> {
        let height = self.levels[level].height;
        let mut expected = Vec::with_capacity(height + 1);
        let mut children = Vec::with_capacity(height + 1);
        let mut version = self.levels[level].root_version;
        for depth in 0..=height {
            let heap = node(leaf, depth, height);
            let global = self.levels[level].base + heap;
            let sealed = self.backend.read_bucket(global)?;
            let plain = self.levels[level].open(heap, version, &sealed)?;
            let (left, right) = self.levels[level].decode_header(depth, &plain)?;
            expected.push(version);
            children.push((left, right));
            self.levels[level].decode_slots_into(heap, depth, &plain, candidate)?;
            if depth < height {
                version = if node(leaf, depth + 1, height) == 2 * heap + 1 {
                    left
                } else {
                    right
                };
            }
        }
        Ok(PathRead {
            leaf,
            expected,
            children,
        })
    }

    fn write_path(
        &mut self,
        level: usize,
        read: &PathRead,
        mut candidate: BTreeMap<u32, Block>,
    ) -> Result<(), Error> {
        let height = self.levels[level].height;
        let payload = self.levels[level].payload;
        let mut new_versions = Vec::with_capacity(height + 1);
        for &old in &read.expected {
            new_versions.push(old.checked_add(1).ok_or(Error::Exhausted)?);
        }
        let mut plains: Vec<(usize, Zeroizing<Vec<u8>>)> = Vec::with_capacity(height + 1);
        for depth in (0..=height).rev() {
            let heap = node(read.leaf, depth, height);
            let chosen: Vec<u32> = candidate
                .iter()
                .filter(|(_, block)| node(block.leaf as usize, depth, height) == heap)
                .map(|(addr, _)| *addr)
                .take(Z)
                .collect();
            let mut plain = Zeroizing::new(vec![0u8; HEADER + Z * (8 + payload)]);
            for (slot, addr) in chosen.iter().enumerate() {
                let block = candidate.remove(addr).ok_or(Error::Integrity)?;
                let at = HEADER + slot * (8 + payload);
                plain[at..at + 4].copy_from_slice(&addr.to_le_bytes());
                plain[at + 4..at + 8].copy_from_slice(&block.leaf.to_le_bytes());
                plain[at + 8..at + 8 + payload].copy_from_slice(&block.payload);
            }
            for slot in chosen.len()..Z {
                let at = HEADER + slot * (8 + payload);
                plain[at..at + 4].copy_from_slice(&EMPTY_ADDRESS.to_le_bytes());
            }
            if depth < height {
                // The child on the path gets its new version. The off-path child keeps
                // the version read from this bucket.
                let next = node(read.leaf, depth + 1, height);
                let (left, right) = if next == 2 * heap + 1 {
                    (new_versions[depth + 1], read.children[depth].1)
                } else {
                    (read.children[depth].0, new_versions[depth + 1])
                };
                plain[0..8].copy_from_slice(&left.to_le_bytes());
                plain[8..16].copy_from_slice(&right.to_le_bytes());
            }
            plains.push((heap, plain));
        }
        if candidate.len() > self.stash_limit {
            return Err(Error::StashOverflow);
        }
        let mut sealed_out = Vec::with_capacity(height + 1);
        for (offset, (heap, plain)) in plains.iter().enumerate() {
            let depth = height - offset;
            let version = new_versions[depth];
            let sealed = self.levels[level].seal(*heap, version, plain)?;
            sealed_out.push((*heap, sealed));
        }
        for (heap, sealed) in sealed_out.into_iter().rev() {
            let global = self.levels[level].base + heap;
            self.backend.write_bucket(global, &sealed)?;
        }
        let lv = &mut self.levels[level];
        lv.root_version = new_versions[0];
        lv.max_stash = lv.max_stash.max(candidate.len());
        lv.stash = candidate;
        Ok(())
    }

    fn empty_bucket(&self, level: usize) -> Vec<u8> {
        let payload = self.levels[level].payload;
        let mut plain = vec![0u8; HEADER + Z * (8 + payload)];
        for slot in 0..Z {
            let at = HEADER + slot * (8 + payload);
            plain[at..at + 4].copy_from_slice(&EMPTY_ADDRESS.to_le_bytes());
        }
        plain
    }
}

/// Checks the whole state against `read`, a source of sealed buckets by global index.
/// Reads each bucket once, in index order. The version and root equality checks catch
/// bugs; freshness rests on opening each bucket at the version its parent gives.
fn audit<T: AsRef<[u8]>>(
    levels: &[Level],
    top: &[u32],
    stash_limit: usize,
    mut read: impl FnMut(usize) -> Result<T, Error>,
) -> Result<(), Error> {
    // Leaf of every block in the level below, or UNASSIGNED where the block is absent.
    let mut below: Vec<u32> = Vec::new();
    for level in levels {
        if level.root_version != levels[0].root_version
            || level.stash.len() > level.max_stash
            || level.max_stash > stash_limit.min(level.blocks)
        {
            return Err(Error::Integrity);
        }
        let mut found = vec![UNASSIGNED; level.blocks];
        // What this level's map blocks say about the level below. Data blocks say nothing.
        let fanout = if level.index == 0 {
            0
        } else {
            1 << MAP_FANOUT_LOG
        };
        let mut entries = vec![UNASSIGNED; level.blocks * fanout];
        let mut place = |address: u32, block: &Block| {
            let address = address as usize;
            let leaf = found.get_mut(address).ok_or(Error::Integrity)?;
            if *leaf != UNASSIGNED || block.leaf as usize >= level.leaves {
                return Err(Error::Integrity);
            }
            *leaf = block.leaf;
            let slots = &mut entries[address * fanout..(address + 1) * fanout];
            for (slot, bytes) in slots.iter_mut().zip(block.payload.as_chunks::<4>().0) {
                *slot = u32::from_le_bytes(*bytes);
            }
            Ok(())
        };
        for (address, block) in &level.stash {
            place(*address, block)?;
        }
        let mut versions = vec![0_u64; 2 * level.leaves - 1];
        versions[0] = level.root_version;
        for heap in 0..versions.len() {
            let depth = (heap + 1).ilog2() as usize;
            let sealed = read(level.base + heap)?;
            let plain = level.open(heap, versions[heap], sealed.as_ref())?;
            let (left, right) = level.decode_header(depth, &plain)?;
            if depth < level.height {
                if left.checked_add(right) != Some(versions[heap]) {
                    return Err(Error::Integrity);
                }
                versions[2 * heap + 1] = left;
                versions[2 * heap + 2] = right;
            }
            let mut blocks = BTreeMap::new();
            level.decode_slots_into(heap, depth, &plain, &mut blocks)?;
            for (address, block) in &blocks {
                place(*address, block)?;
            }
        }
        // Entries past the last block of the level below must be unassigned.
        below.resize(entries.len(), UNASSIGNED);
        if entries != below {
            return Err(Error::Integrity);
        }
        below = found;
    }
    if top != below {
        return Err(Error::Integrity);
    }
    Ok(())
}

/// Checks the configuration and derives the geometry: one empty, unused level per tree
/// and the length of the top map. `key` gives the bucket key of each level.
fn build_levels(
    blocks: usize,
    block_bytes: usize,
    stash_limit: usize,
    mut key: impl FnMut(u32) -> Result<Zeroizing<[u8; 32]>, Error>,
) -> Result<(Vec<Level>, usize), Error> {
    if !(1..=MAX_BLOCKS).contains(&blocks)
        || !(1..=MAX_BLOCK_BYTES).contains(&block_bytes)
        || !(1..=(1 << 20)).contains(&stash_limit)
    {
        return Err(Error::Configuration);
    }
    let mut map_levels = 0_usize;
    while blocks.div_ceil(1 << (MAP_FANOUT_LOG as usize * map_levels)) > TOP_LIMIT {
        map_levels += 1;
    }
    let top_len = blocks.div_ceil(1 << (MAP_FANOUT_LOG as usize * map_levels));
    let mut levels = Vec::with_capacity(map_levels + 1);
    let mut base = 0_usize;
    for index in 0..=map_levels {
        let (count, payload) = if index == 0 {
            (blocks, block_bytes)
        } else {
            (
                blocks.div_ceil(1 << (MAP_FANOUT_LOG as usize * index)),
                MAP_PAYLOAD,
            )
        };
        let leaves = count.next_power_of_two();
        let key = key(index as u32)?;
        let level = Level {
            index: index as u32,
            domain: domain_string(index as u32)?,
            payload,
            blocks: count,
            leaves,
            height: leaves.trailing_zeros() as usize,
            base,
            cipher: ChaCha20Poly1305::new_from_slice(key.as_ref())
                .map_err(|_| Error::Configuration)?,
            key,
            nonce: 0,
            root_version: 0,
            stash: BTreeMap::new(),
            max_stash: 0,
        };
        base = base
            .checked_add(2 * leaves - 1)
            .ok_or(Error::Configuration)?;
        levels.push(level);
    }
    Ok((levels, top_len))
}

/// `build_levels` with every key derived from a new random seed, which is then dropped.
fn fresh_levels(
    blocks: usize,
    block_bytes: usize,
    stash_limit: usize,
) -> Result<(Vec<Level>, usize), Error> {
    let mut seed = Zeroizing::new([0u8; 32]);
    OsRng
        .try_fill_bytes(seed.as_mut())
        .map_err(|_| Error::Randomness)?;
    build_levels(blocks, block_bytes, stash_limit, |level| {
        level_key(&seed, level)
    })
}

fn domain_string(level: u32) -> Result<[u8; DOMAIN_LEN], Error> {
    let text = if level == 0 {
        "oblivion/rec-oram/v1/level-0/data".to_string()
    } else {
        format!("oblivion/rec-oram/v1/level-{level}/pmap")
    };
    let bytes = text.as_bytes();
    if bytes.len() != DOMAIN_LEN {
        return Err(Error::Configuration);
    }
    let mut out = [0u8; DOMAIN_LEN];
    out.copy_from_slice(bytes);
    Ok(out)
}

fn level_key(seed: &[u8; 32], level: u32) -> Result<Zeroizing<[u8; 32]>, Error> {
    let domain = domain_string(level)?;
    let mut info = domain.to_vec();
    info.extend_from_slice(b"/bucket-aead");
    let mut key = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(Some(b"oblivion/v1"), seed)
        .expand(&info, key.as_mut())
        .map_err(|_| Error::Configuration)?;
    Ok(key)
}

fn fresh_payload(level: usize, payload: usize) -> Vec<u8> {
    if level == 0 {
        vec![0u8; payload]
    } else {
        vec![0xFF; payload]
    }
}

fn node(leaf: usize, depth: usize, height: usize) -> usize {
    ((1usize << depth) - 1) + (leaf >> (height - depth))
}

fn random_leaf(leaves: usize) -> Result<usize, Error> {
    #[cfg(test)]
    if let Some(injected) = tests::injected_leaf() {
        return injected;
    }
    let mut bytes = [0u8; 8];
    OsRng
        .try_fill_bytes(&mut bytes)
        .map_err(|_| Error::Randomness)?;
    Ok((u64::from_le_bytes(bytes) & (leaves as u64 - 1)) as usize)
}

#[cfg(test)]
mod tests {
    use super::{Block, HEADER, MAP_PAYLOAD, RecursiveOram, UNASSIGNED, Z, audit};
    use crate::{Backend, Error, MemoryBackend, StorageDirection};
    use std::{cell::RefCell, collections::VecDeque};
    use zeroize::Zeroizing;

    type Store = RecursiveOram<MemoryBackend>;

    thread_local! {
        static INJECTED: RefCell<Option<VecDeque<usize>>> = const { RefCell::new(None) };
    }

    /// Replaces the OS leaf source on this thread until dropped. Draws past the end of the
    /// list fail as if the OS source had failed.
    struct Injection;
    impl Injection {
        fn new(leaves: &[usize]) -> Self {
            INJECTED.set(Some(leaves.iter().copied().collect()));
            Self
        }
        fn unused(&self) -> usize {
            INJECTED.with_borrow(|leaves| leaves.as_ref().unwrap().len())
        }
    }
    impl Drop for Injection {
        fn drop(&mut self) {
            INJECTED.set(None);
        }
    }

    /// The next injected draw, or `None` when no injection is active.
    pub(super) fn injected_leaf() -> Option<Result<usize, Error>> {
        INJECTED.with_borrow_mut(|leaves| {
            leaves
                .as_mut()
                .map(|leaves| leaves.pop_front().ok_or(Error::Randomness))
        })
    }

    /// Trace without timestamps: direction, global bucket index and size.
    type Events = Vec<(StorageDirection, usize, usize)>;

    fn events(store: &mut Store) -> Events {
        let trace = store.backend.take_trace();
        trace
            .into_iter()
            .map(|e| (e.direction, e.bucket, e.bytes))
            .collect()
    }

    /// First global bucket, height and sealed bucket size of levels 0 to 2 at N = 1,024
    /// and B = 16, written out from the design rather than read from the controller.
    const GEOMETRY_1024: [(usize, usize, usize); 3] =
        [(0, 10, 140), (2_047, 7, 204), (2_302, 4, 204)];

    /// The design's section 3 sequence at N = 1,024, for one leaf per level (0 to 2): from
    /// the top level down, one path read root to leaf, then the same path written.
    fn design_sequence(leaves: [usize; 3]) -> Events {
        let mut expected = Vec::new();
        for level in [2, 1, 0] {
            let (base, height, bytes) = GEOMETRY_1024[level];
            for direction in [StorageDirection::Read, StorageDirection::Write] {
                for depth in 0..=height {
                    let heap = (1 << depth) - 1 + (leaves[level] >> (height - depth));
                    expected.push((direction, base + heap, bytes));
                }
            }
        }
        expected
    }

    /// A store with every even block written, checked to be valid before a test breaks it.
    /// 8 blocks have no map level; 300 blocks have one, whose last block has 4 spare entries.
    fn valid_store(blocks: usize) -> Store {
        let mut store = RecursiveOram::new(blocks, 16, 128, MemoryBackend::default()).unwrap();
        for address in (0..blocks).step_by(2) {
            store.write(address, &[address as u8; 16]).unwrap();
        }
        store.check_invariants().unwrap();
        store
    }

    /// A never-accessed 8-block store with blocks 0 and 1 added to its stash and top map.
    fn store_with_two_stash_blocks(stash_limit: usize, max_stash: usize) -> Store {
        let mut store = RecursiveOram::new(8, 16, stash_limit, MemoryBackend::default()).unwrap();
        for address in 0..2 {
            store.top[address as usize] = 3;
            store.levels[0].stash.insert(address, block(3));
        }
        store.levels[0].max_stash = max_stash;
        store
    }

    fn block(leaf: u32) -> Block {
        Block {
            leaf,
            payload: Zeroizing::new(vec![0; 16]),
        }
    }

    /// Offers each bucket plaintext of a level to `edit`, in index order. Re-seals the
    /// first one it reports as changed, at its unchanged version, and stops.
    fn edit_bucket(
        store: &mut Store,
        level: usize,
        mut edit: impl FnMut(usize, &mut [u8]) -> bool,
    ) {
        let base = store.levels[level].base;
        let mut versions = vec![store.levels[level].root_version];
        for heap in 0..2 * store.levels[level].leaves - 1 {
            let sealed = store.backend.read_bucket(base + heap).unwrap();
            let version = versions[heap];
            let mut plain = store.levels[level].open(heap, version, &sealed).unwrap();
            versions.extend([word(&plain, 0), word(&plain, 8)]);
            if edit(heap, &mut plain) {
                let sealed = store.levels[level].seal(heap, version, &plain).unwrap();
                store.backend.write_bucket(base + heap, &sealed).unwrap();
                return;
            }
        }
        panic!("no bucket was edited");
    }

    /// Changes the first map entry in the level 1 tree that `edit` accepts. `edit` gets
    /// the child address and its entry.
    fn edit_map_entry(store: &mut Store, edit: impl Fn(u32, u32) -> Option<u32>) {
        edit_bucket(store, 1, |_, plain| {
            for slot in 0..Z {
                let at = HEADER + slot * (8 + MAP_PAYLOAD);
                let address = half(plain, at);
                if address == UNASSIGNED {
                    continue;
                }
                for entry in 0..8 {
                    let at = at + 8 + 4 * entry;
                    if let Some(new) = edit(address * 8 + entry as u32, half(plain, at)) {
                        plain[at..at + 4].copy_from_slice(&new.to_le_bytes());
                        return true;
                    }
                }
            }
            false
        });
    }

    fn half(bytes: &[u8], at: usize) -> u32 {
        u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap())
    }

    fn word(bytes: &[u8], at: usize) -> u64 {
        u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap())
    }

    #[track_caller]
    fn assert_rejected(mut store: Store) {
        let result = store.check_invariants();
        assert!(matches!(result, Err(Error::Integrity)), "{result:?}");
        assert!(store.is_poisoned());
    }

    #[test]
    fn accessor_reports_configuration() {
        let store = RecursiveOram::new(300, 16, 128, MemoryBackend::default()).unwrap();
        assert_eq!(store.blocks(), 300);
        assert_eq!(store.block_bytes(), 16);
    }

    #[test]
    fn audit_accepts_valid_state() {
        // Zero, one and two map levels, unused and used.
        for blocks in [1, 8, 300, 1024] {
            let mut store = RecursiveOram::new(blocks, 16, 128, MemoryBackend::default()).unwrap();
            store.check_invariants().unwrap();
            for address in (0..blocks).step_by(3) {
                store.write(address, &[7; 16]).unwrap();
            }
            let mut order = Vec::new();
            let backend = &mut store.backend;
            audit(&store.levels, &store.top, store.stash_limit, |bucket| {
                order.push(bucket);
                backend.read_bucket(bucket)
            })
            .unwrap();
            let last = store.levels.last().unwrap();
            let total = last.base + 2 * last.leaves - 1;
            assert!(order.into_iter().eq(0..total), "reads each bucket in order");
        }
        store_with_two_stash_blocks(2, 2)
            .check_invariants()
            .unwrap();
    }

    #[test]
    fn audit_rejects_stash_block_also_in_tree() {
        let mut store = valid_store(8);
        let level = &mut store.levels[0];
        let address = (0..8)
            .step_by(2)
            .find(|a| !level.stash.contains_key(a))
            .unwrap();
        level
            .stash
            .insert(address, block(store.top[address as usize]));
        level.max_stash = level.stash.len();
        assert_rejected(store);
    }

    #[test]
    fn audit_rejects_stash_block_out_of_range() {
        let mut store = store_with_two_stash_blocks(3, 3);
        store.levels[0].stash.insert(8, block(3));
        assert_rejected(store);

        let mut store = store_with_two_stash_blocks(2, 2);
        store.levels[0].stash.insert(0, block(8));
        store.top[0] = 8;
        assert_rejected(store);
    }

    #[test]
    fn audit_rejects_map_entry_with_wrong_leaf() {
        let mut store = valid_store(8);
        store.top[0] ^= 1;
        assert_rejected(store);

        let mut store = valid_store(300);
        edit_map_entry(&mut store, |_, leaf| {
            (leaf != UNASSIGNED).then_some(leaf ^ 1)
        });
        assert_rejected(store);
    }

    #[test]
    fn audit_rejects_assigned_map_entry_without_block() {
        let mut store = valid_store(8);
        store.top[1] = 0;
        assert_rejected(store);

        let mut store = valid_store(300);
        edit_map_entry(&mut store, |child, leaf| {
            (child < 300 && leaf == UNASSIGNED).then_some(0)
        });
        assert_rejected(store);
    }

    #[test]
    fn audit_rejects_unassigned_map_entry_with_block() {
        let mut store = valid_store(8);
        store.top[0] = UNASSIGNED;
        assert_rejected(store);

        let mut store = valid_store(300);
        edit_map_entry(&mut store, |_, leaf| {
            (leaf != UNASSIGNED).then_some(UNASSIGNED)
        });
        assert_rejected(store);
    }

    #[test]
    fn audit_rejects_map_entry_past_last_block() {
        let mut store = valid_store(300);
        // The entry is in map block 37, which must be in the tree to be edited there.
        while store.levels[1].stash.contains_key(&37) {
            store.read(298).unwrap();
        }
        edit_map_entry(&mut store, |child, _| (child >= 300).then_some(0));
        assert_rejected(store);
    }

    #[test]
    fn audit_rejects_stash_count_above_limit() {
        // The same two blocks pass with a limit of 2 in audit_accepts_valid_state.
        assert_rejected(store_with_two_stash_blocks(1, 2));
    }

    #[test]
    fn audit_rejects_stash_count_above_recorded_largest() {
        assert_rejected(store_with_two_stash_blocks(2, 1));
    }

    #[test]
    fn audit_rejects_nonzero_child_version_in_leaf_bucket() {
        let mut store = valid_store(8);
        edit_bucket(&mut store, 0, |heap, plain| {
            plain[0] = 1;
            heap == 7
        });
        assert_rejected(store);
    }

    #[test]
    fn audit_rejects_broken_parent_sum() {
        // The root opens at its new version, but its children still add up to the old one.
        let mut store = valid_store(8);
        let sealed = store.backend.read_bucket(0).unwrap();
        let level = &mut store.levels[0];
        let plain = level.open(0, level.root_version, &sealed).unwrap();
        level.root_version += 1;
        let sealed = level.seal(0, level.root_version, &plain).unwrap();
        store.backend.write_bucket(0, &sealed).unwrap();
        assert_rejected(store);
    }

    #[test]
    fn audit_rejects_unequal_root_versions() {
        // One extra, otherwise valid, path rewrite in the data level only.
        let mut store = valid_store(300);
        let mut candidate = store.levels[0].stash.clone();
        let read = store.read_path(0, 0, &mut candidate).unwrap();
        store.write_path(0, &read, candidate).unwrap();
        assert_rejected(store);
    }

    #[test]
    fn audit_rejects_block_off_its_path() {
        // Move a block's leaf and its map entry together, so only its place is wrong.
        let mut store = valid_store(8);
        // Reading block 0 until it rests in a leaf bucket makes every other leaf off path.
        let mut moved = None;
        while moved.is_none() {
            store.read(0).unwrap();
            let leaf = store.top[0];
            edit_bucket(&mut store, 0, |heap, plain| {
                for slot in 0..Z {
                    let at = HEADER + slot * (8 + 16);
                    if heap >= 7 && half(plain, at) == 0 {
                        plain[at + 4..at + 8].copy_from_slice(&(leaf ^ 1).to_le_bytes());
                        moved = Some(leaf ^ 1);
                        return true;
                    }
                }
                // The last bucket is re-sealed unchanged when block 0 is higher up.
                heap == 14
            });
        }
        store.top[0] = moved.unwrap();
        assert_rejected(store);
    }

    #[test]
    fn failed_leaf_draw_changes_nothing() {
        // K = 2, so an access makes 2(K + 1) = 6 draws. Address 5 is assigned at every
        // level and address 900 at none.
        for address in [5, 900] {
            for allowed in 0..6 {
                let mut store =
                    RecursiveOram::new(1024, 16, 128, MemoryBackend::default()).unwrap();
                store.write(5, &[9; 16]).unwrap();
                let top = store.top.clone();
                store.backend.take_trace();

                let injection = Injection::new(&vec![0; allowed]);
                let error = store.write(address, &[1; 16]).unwrap_err();
                assert_eq!(injection.unused(), 0);
                drop(injection);

                let case = format!("address {address}, draw {allowed} fails");
                assert!(matches!(error, Error::Randomness), "{case}: {error:?}");
                assert_eq!(error.to_string(), "secure randomness unavailable");
                assert_eq!(events(&mut store), [], "{case}: no reads or writes");
                assert_eq!(store.top, top, "{case}");
                assert!(store.levels.iter().all(|l| l.root_version == 1), "{case}");
                assert!(matches!(store.read(5), Err(Error::Poisoned)), "{case}");
                assert_eq!(events(&mut store), [], "{case}: poisoned call does no I/O");
            }
        }
    }

    #[test]
    fn injected_leaves_give_the_design_trace_for_reads_and_writes() {
        // Per access: address, draws as [new, spare] for levels 0, 1, 2, and the leaf each
        // level must read. 701 shares the map blocks of 700 but is itself unassigned.
        let accesses = [
            (700, [[11, 1000], [22, 100], [3, 13]], [1000, 100, 13]),
            (700, [[511, 1], [77, 2], [9, 4]], [11, 22, 3]),
            (701, [[600, 321], [5, 6], [15, 7]], [321, 77, 9]),
            (700, [[0, 8], [127, 8], [0, 8]], [511, 5, 15]),
        ];
        let new = || {
            let mut store = RecursiveOram::new(1024, 16, 128, MemoryBackend::default()).unwrap();
            store.backend.take_trace();
            store
        };
        let (mut reader, mut writer) = (new(), new());
        for (step, (address, draws, leaves)) in accesses.into_iter().enumerate() {
            let expected = design_sequence(leaves);

            let injection = Injection::new(draws.as_flattened());
            reader.read(address).unwrap();
            assert_eq!(injection.unused(), 0, "read {step} makes all 6 draws");
            drop(injection);
            assert_eq!(events(&mut reader), expected, "read {step}");

            let injection = Injection::new(draws.as_flattened());
            writer.write(address, &[step as u8; 16]).unwrap();
            assert_eq!(injection.unused(), 0, "write {step} makes all 6 draws");
            drop(injection);
            assert_eq!(events(&mut writer), expected, "write {step}");
        }
        reader.check_invariants().unwrap();
        writer.check_invariants().unwrap();
    }

    /// Uses OS randomness and no injection, so it also runs against code that draws its
    /// leaves in another order.
    #[test]
    fn access_trace_keeps_the_design_shape() {
        let mut store = RecursiveOram::new(1024, 16, 128, MemoryBackend::default()).unwrap();
        store.backend.take_trace();
        for step in 0..200 {
            let address = step * 37 % 64;
            if step % 2 == 0 {
                store.write(address, &[step as u8; 16]).unwrap();
            } else {
                store.read(address).unwrap();
            }
            let trace = events(&mut store);
            // The last event of each level is the write of its leaf bucket.
            let leaf = |level: usize, last: usize| {
                let (base, height, _) = GEOMETRY_1024[level];
                trace[last].1 - base - ((1 << height) - 1)
            };
            assert_eq!(trace.len(), 48);
            assert_eq!(
                trace,
                design_sequence([leaf(0, 47), leaf(1, 25), leaf(2, 9)]),
                "step {step}"
            );
        }
    }
}
