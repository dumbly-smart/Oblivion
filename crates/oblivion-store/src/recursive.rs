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

use crate::{Backend, Error};
use chacha20poly1305::{
    ChaCha20Poly1305, KeyInit, Nonce,
    aead::{Aead, Payload},
};
use hkdf::Hkdf;
use rand::{RngCore, rngs::OsRng};
use sha2::Sha256;
use std::collections::{BTreeMap, BTreeSet};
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
    cipher: ChaCha20Poly1305,
    nonce: u64,
    root_version: u64,
    stash: BTreeMap<u32, Block>,
    max_stash: usize,
}

/// What one path read produced for a level.
struct PathRead {
    leaf: usize,
    expected: Vec<u64>,
    children: Vec<(u64, u64)>,
}

impl Level {
    fn decode_header(&self, depth: usize, plain: &[u8]) -> Result<(u64, u64), Error> {
        let left = u64::from_le_bytes(plain[0..8].try_into().map_err(|_| Error::Integrity)?);
        let right = u64::from_le_bytes(plain[8..16].try_into().map_err(|_| Error::Integrity)?);
        let is_leaf = depth == self.height;
        if is_leaf && (left != 0 || right != 0) {
            return Err(Error::Integrity);
        }
        Ok((left, right))
    }

    fn decode_slots(
        &self,
        heap: usize,
        depth: usize,
        plain: &[u8],
        seen: &mut BTreeSet<u32>,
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
            if !seen.insert(addr) {
                return Err(Error::Integrity);
            }
        }
        Ok(())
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
        let expected_len = 44 + Z * (8 + self.payload);
        if sealed.len() != expected_len {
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
        if !(1..=MAX_BLOCKS).contains(&blocks)
            || !(1..=MAX_BLOCK_BYTES).contains(&block_bytes)
            || !(1..=(1 << 20)).contains(&stash_limit)
        {
            return Err(Error::Configuration);
        }
        let mut seed = Zeroizing::new([0u8; 32]);
        OsRng
            .try_fill_bytes(seed.as_mut())
            .map_err(|_| Error::Randomness)?;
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
            let level = Level {
                index: index as u32,
                domain: domain_string(index as u32)?,
                payload,
                blocks: count,
                leaves,
                height: leaves.trailing_zeros() as usize,
                base,
                cipher: level_cipher(&seed, index as u32)?,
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
        let mut store = Self {
            backend,
            levels,
            top: vec![UNASSIGNED; top_len],
            stash_limit,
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

    /// Authenticates every bucket of every level from its root and checks placement
    /// and uniqueness. Expensive and PRIVATE: it reads the whole store.
    pub fn check_invariants(&mut self) -> Result<(), Error> {
        if self.poisoned {
            return Err(Error::Poisoned);
        }
        let result = (0..self.levels.len()).try_for_each(|level| self.check_tree(level));
        if result.is_err() {
            self.poisoned = true;
        }
        result
    }

    fn check_tree(&mut self, level: usize) -> Result<(), Error> {
        let mut seen: BTreeSet<u32> = BTreeSet::new();
        let mut pending = vec![(0_usize, self.levels[level].root_version)];
        while let Some((heap, version)) = pending.pop() {
            let depth = (usize::BITS - 1 - (heap + 1).leading_zeros()) as usize;
            let global = self.levels[level].base + heap;
            let sealed = self.backend.read_bucket(global)?;
            let plain = self.levels[level].open(heap, version, &sealed)?;
            let (left, right) = self.levels[level].decode_header(depth, &plain)?;
            self.levels[level].decode_slots(heap, depth, &plain, &mut seen)?;
            if 2 * heap + 1 < 2 * self.levels[level].leaves - 1 {
                pending.push((2 * heap + 1, left));
                pending.push((2 * heap + 2, right));
            }
        }
        Ok(())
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
        let entry = self.top[indices[top_level]];
        let mut exists = entry != UNASSIGNED;
        let mut old_leaf = if exists {
            entry as usize
        } else {
            random_leaf(self.levels[top_level].leaves)?
        };
        let mut new_leaf = random_leaf(self.levels[top_level].leaves)?;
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
                    random_leaf(self.levels[child_level].leaves)?
                };
                let child_new = random_leaf(self.levels[child_level].leaves)?;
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

fn level_cipher(seed: &[u8; 32], level: u32) -> Result<ChaCha20Poly1305, Error> {
    let domain = domain_string(level)?;
    let mut info = domain.to_vec();
    info.extend_from_slice(b"/bucket-aead");
    let mut key = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(Some(b"oblivion/v1"), seed)
        .expand(&info, key.as_mut())
        .map_err(|_| Error::Configuration)?;
    ChaCha20Poly1305::new_from_slice(key.as_ref()).map_err(|_| Error::Configuration)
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
    let mut bytes = [0u8; 8];
    OsRng
        .try_fill_bytes(&mut bytes)
        .map_err(|_| Error::Randomness)?;
    Ok((u64::from_le_bytes(bytes) & (leaves as u64 - 1)) as usize)
}

#[cfg(test)]
mod tests {
    use super::RecursiveOram;
    use crate::MemoryBackend;

    #[test]
    fn accessor_reports_configuration() {
        let store = RecursiveOram::new(300, 16, 128, MemoryBackend::default()).unwrap();
        assert_eq!(store.blocks(), 300);
        assert_eq!(store.block_bytes(), 16);
    }
}
