//! Whole-image checkpoints of the recursive store.
//!
//! The format follows section 2 of `docs/RECURSIVE_ORAM_CHECKPOINT_DESIGN_20261227.md`.
//! The file is a 32-byte header, the encrypted plaintext and a 16-byte tag, exactly as
//! for `PathOram` except for the magic, [`RECURSIVE_TAG`]. Plaintext integers are
//! little-endian and the parts are, in order:
//!
//! 1. blocks, block bytes and stash limit, each `u64`;
//! 2. for each level from 0: key (32 bytes), then next nonce, root version, largest
//!    stash and stash count, each `u64`;
//! 3. for each level from 0: min(stash limit, blocks) stash slots in the bucket slot
//!    encoding, used slots first in ascending address order;
//! 4. the top map, one `u32` leaf per entry;
//! 5. every sealed bucket, in global index order.
//!
//! Stash slots are padded, so the length depends only on the configuration.

use super::{EMPTY_ADDRESS, Level, RecursiveOram, audit};
use crate::oram::recovery::{HEADER as SNAPSHOT_HEADER, put, seal_snapshot, validate_nonce};
use crate::{Backend, Error, MAX_SNAPSHOT_BYTES, TrustedCheckpoint};
use std::{collections::BTreeSet, path::Path};
use zeroize::Zeroizing;

/// Header magic of recursive snapshots. It also fixes the bucket layout, four slots per
/// bucket, eight leaves per map block, the 64-entry top-map limit and the
/// `oblivion/rec-oram/v1` domains. Changing any of these needs a new tag.
const RECURSIVE_TAG: &[u8; 8] = b"OBLRSNP1";
/// Authentication tag appended to the encrypted plaintext.
const AEAD_TAG: usize = 16;

impl Level {
    fn bucket_count(&self) -> usize {
        2 * self.leaves - 1
    }

    fn stash_slots(&self, stash_limit: usize) -> usize {
        stash_limit.min(self.blocks)
    }
}

impl<B: Backend> RecursiveOram<B> {
    /// Writes the whole store to a new encrypted snapshot at `path`, atomically. This
    /// reads every bucket and holds the complete image in controller memory. It is
    /// visible maintenance work, separate from accesses.
    ///
    /// A fresh snapshot key is drawn on each attempt. Success means the file and its
    /// directory were synced. The caller must then durably store the returned handle in
    /// external trusted storage. The handle is SECRET: its holder can decrypt the snapshot
    /// and, through the bucket keys inside it, buckets this controller seals later.
    ///
    /// An image over `MAX_SNAPSHOT_BYTES` gives `Configuration` before any read. A failed
    /// bucket read or audit poisons the controller. A failed publication does not, and
    /// leaves the generation unchanged.
    pub fn checkpoint(&mut self, path: impl AsRef<Path>) -> Result<TrustedCheckpoint, Error> {
        if self.poisoned {
            return Err(Error::Poisoned);
        }
        let size = plaintext_bytes(&self.levels, self.top.len(), self.stash_limit)?;
        let generation = self
            .checkpoint_generation
            .checked_add(1)
            .ok_or(Error::Exhausted)?;
        let plain = match self.encode_checkpoint(size) {
            Ok(plain) => plain,
            Err(error) => {
                self.poisoned = true;
                return Err(error);
            }
        };
        let trusted = seal_snapshot(path.as_ref(), RECURSIVE_TAG, generation, plain)?;
        self.checkpoint_generation = generation;
        Ok(trusted)
    }

    /// Encodes and audits the image. `size` is its exact length from `plaintext_bytes`.
    fn encode_checkpoint(&mut self, size: usize) -> Result<Zeroizing<Vec<u8>>, Error> {
        // The spare bytes hold the authentication tag. Growing the buffer would leave an
        // unerased copy, so nothing below may exceed `size`.
        let mut plain = Zeroizing::new(Vec::with_capacity(size + AEAD_TAG));
        for n in [self.blocks(), self.block_bytes(), self.stash_limit] {
            put(&mut plain, n as u64);
        }
        for level in &self.levels {
            plain.extend_from_slice(level.key.as_ref());
            put(&mut plain, level.nonce);
            put(&mut plain, level.root_version);
            put(&mut plain, level.max_stash as u64);
            put(&mut plain, level.stash.len() as u64);
        }
        for level in &self.levels {
            let unused = level
                .stash_slots(self.stash_limit)
                .checked_sub(level.stash.len())
                .ok_or(Error::Integrity)?;
            for (address, block) in &level.stash {
                if block.payload.len() != level.payload {
                    return Err(Error::Integrity);
                }
                plain.extend_from_slice(&address.to_le_bytes());
                plain.extend_from_slice(&block.leaf.to_le_bytes());
                plain.extend_from_slice(&block.payload);
            }
            for _ in 0..unused {
                plain.extend_from_slice(&EMPTY_ADDRESS.to_le_bytes());
                let end = plain.len() + 4 + level.payload;
                plain.resize(end, 0);
            }
        }
        for leaf in &self.top {
            plain.extend_from_slice(&leaf.to_le_bytes());
        }
        let buckets = plain.len();
        for level in &self.levels {
            for heap in 0..level.bucket_count() {
                let sealed = self.backend.read_bucket(level.base + heap)?;
                if sealed.len() != level.bucket_bytes() {
                    return Err(Error::Authentication);
                }
                plain.extend_from_slice(&sealed);
            }
        }
        if plain.len() != size {
            return Err(Error::Integrity);
        }
        audit_image(&self.levels, &self.top, self.stash_limit, &plain[buckets..])?;
        Ok(plain)
    }
}

/// Exact plaintext length, or `Configuration` if the complete file would be over
/// `MAX_SNAPSHOT_BYTES`.
fn plaintext_bytes(levels: &[Level], top_len: usize, stash_limit: usize) -> Result<usize, Error> {
    levels
        .iter()
        .try_fold(24 + 4 * top_len, |total, level| {
            let stash = level
                .stash_slots(stash_limit)
                .checked_mul(8 + level.payload)?;
            let buckets = level.bucket_count().checked_mul(level.bucket_bytes())?;
            total
                .checked_add(64)?
                .checked_add(stash)?
                .checked_add(buckets)
        })
        .filter(|&n| n <= MAX_SNAPSHOT_BYTES - SNAPSHOT_HEADER - AEAD_TAG)
        .ok_or(Error::Configuration)
}

/// Audits the state against `buckets`, the bucket part of an image, whose length the
/// caller has checked. Also checks that each bucket nonce has a zero prefix, is below the
/// level's saved counter and is unique in its level.
fn audit_image(
    levels: &[Level],
    top: &[u32],
    stash_limit: usize,
    buckets: &[u8],
) -> Result<(), Error> {
    let mut sealed = Vec::new();
    let mut rest = buckets;
    for level in levels {
        let (part, tail) = rest
            .split_at_checked(level.bucket_count() * level.bucket_bytes())
            .ok_or(Error::Integrity)?;
        sealed.extend(part.chunks_exact(level.bucket_bytes()));
        rest = tail;
    }
    audit(levels, top, stash_limit, |bucket| {
        sealed.get(bucket).copied().ok_or(Error::Integrity)
    })?;
    for level in levels {
        let mut seen = BTreeSet::new();
        for bucket in &sealed[level.base..level.base + level.bucket_count()] {
            validate_nonce(bucket, level.nonce, &mut seen)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::super::{Block, UNASSIGNED};
    use super::*;
    use crate::oram::recovery::open_snapshot;
    use crate::{MemoryBackend, StorageDirection};
    use rand::{RngCore, rngs::OsRng};
    use std::{fs, path::PathBuf};

    type Store = RecursiveOram<MemoryBackend>;

    /// A private directory, so a test can see that no file at all was left behind.
    struct Directory(PathBuf);
    impl Directory {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "oblivion-recursive-checkpoint-{}-{}",
                std::process::id(),
                OsRng.next_u64()
            ));
            fs::create_dir(&path).unwrap();
            Self(path)
        }
        fn snapshot(&self) -> PathBuf {
            self.0.join("snapshot")
        }
        fn is_empty(&self) -> bool {
            fs::read_dir(&self.0).unwrap().next().is_none()
        }
    }
    impl Drop for Directory {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn store(blocks: usize) -> Store {
        RecursiveOram::new(blocks, 64, 128, MemoryBackend::default()).unwrap()
    }

    fn word(bytes: &[u8], at: usize) -> u64 {
        u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap())
    }

    #[test]
    fn checkpoint_lengths_match_design() {
        // Zero and two map levels, from the design's section 2 table.
        for (blocks, expected) in [(8, 5_724), (1 << 10, 753_252)] {
            let directory = Directory::new();
            let mut store = store(blocks);
            for generation in 1..=2 {
                store.backend.take_trace();
                let trusted = store.checkpoint(directory.snapshot()).unwrap();
                let bytes = fs::read(directory.snapshot()).unwrap();
                assert_eq!(bytes.len(), expected);
                assert_eq!(&bytes[..8], b"OBLRSNP1");
                assert_eq!(word(&bytes, 8), generation);
                assert_eq!(word(&bytes, 16), expected as u64 - 48);
                assert_eq!(bytes[24..32], [0; 8]);
                assert_eq!(trusted.generation(), generation);

                // One read of each bucket in global index order, and no writes.
                let last = store.levels.last().unwrap();
                let trace = store.backend.take_trace();
                assert!(trace.iter().all(|e| e.direction == StorageDirection::Read));
                assert!(
                    trace
                        .iter()
                        .map(|e| e.bucket)
                        .eq(0..last.base + last.bucket_count())
                );

                // Used state has the same length as fresh state.
                for address in 0..8 {
                    store.write(address, &[address as u8; 64]).unwrap();
                }
            }
        }
    }

    #[test]
    fn checkpoint_length_is_independent_of_stash() {
        const STASH: usize = 24 + 64;
        const SLOT: usize = 8 + 64;
        const TOP: usize = STASH + 8 * SLOT;
        let mut lengths = Vec::new();
        for count in [0, 1, 2, 8] {
            let directory = Directory::new();
            let mut store = store(8);
            for address in 0..count {
                store.top[address] = 3;
                let block = Block {
                    leaf: 3,
                    payload: Zeroizing::new(vec![address as u8 + 1; 64]),
                };
                store.levels[0].stash.insert(address as u32, block);
            }
            store.levels[0].max_stash = count;
            let trusted = store.checkpoint(directory.snapshot()).unwrap();
            lengths.push(fs::metadata(directory.snapshot()).unwrap().len());

            // The contents differ and sit where the layout says.
            let (plain, _) = open_snapshot(&directory.snapshot(), RECURSIVE_TAG, &trusted).unwrap();
            assert_eq!([0, 8, 16].map(|at| word(&plain, at)), [8, 64, 128]);
            assert_eq!(plain[24..56], store.levels[0].key[..]);
            assert_eq!(
                [56, 64, 72, 80].map(|at| word(&plain, at)),
                [15, 0, count as u64, count as u64]
            );
            for (index, slot) in plain[STASH..TOP].as_chunks::<SLOT>().0.iter().enumerate() {
                let (address, leaf, fill) = if index < count {
                    (index as u32, 3_u32, index as u8 + 1)
                } else {
                    (EMPTY_ADDRESS, 0, 0)
                };
                assert_eq!(slot[..4], address.to_le_bytes());
                assert_eq!(slot[4..8], leaf.to_le_bytes());
                assert_eq!(slot[8..], [fill; 64]);
            }
            for (index, entry) in plain[TOP..TOP + 32].as_chunks::<4>().0.iter().enumerate() {
                let leaf = if index < count { 3 } else { UNASSIGNED };
                assert_eq!(*entry, leaf.to_le_bytes());
            }
            let first = store.backend.read_bucket(0).unwrap();
            assert_eq!(plain[TOP + 32..TOP + 32 + first.len()], first[..]);
        }
        assert_eq!(lengths, [5_724; 4]);
    }

    #[test]
    fn checkpoint_rejects_poisoned_controller() {
        let directory = Directory::new();
        let mut store = store(8);
        store.poisoned = true;
        store.backend.take_trace();
        let result = store.checkpoint(directory.snapshot());
        assert!(matches!(result, Err(Error::Poisoned)), "{result:?}");
        assert!(store.backend.take_trace().is_empty());
        assert!(directory.is_empty());
        assert_eq!(store.checkpoint_generation, 0);
    }

    #[test]
    fn checkpoint_rejects_oversized_image() {
        let directory = Directory::new();
        let mut store = store(8);
        store.backend.take_trace();
        // Claim the data level of N = 2^18, B = 256 instead of writing its 575 MB.
        let level = &mut store.levels[0];
        (level.blocks, level.leaves, level.payload) = (1 << 18, 1 << 18, 256);
        let result = store.checkpoint(directory.snapshot());
        assert!(matches!(result, Err(Error::Configuration)), "{result:?}");
        assert!(store.backend.take_trace().is_empty());
        assert!(directory.is_empty());
        assert!(!store.is_poisoned());

        // With its real geometry back, the same controller can still checkpoint.
        let level = &mut store.levels[0];
        (level.blocks, level.leaves, level.payload) = (8, 8, 64);
        let trusted = store.checkpoint(directory.snapshot()).unwrap();
        assert_eq!(trusted.generation(), 1);
    }

    #[test]
    fn checkpoint_failed_publication_keeps_generation() {
        let directory = Directory::new();
        let mut store = store(8);
        let result = store.checkpoint(directory.0.join("missing").join("snapshot"));
        assert!(matches!(result, Err(Error::Backend(_))), "{result:?}");
        assert!(!store.is_poisoned());
        assert_eq!(store.checkpoint_generation, 0);
        let trusted = store.checkpoint(directory.snapshot()).unwrap();
        assert_eq!(trusted.generation(), 1);
    }

    #[test]
    fn checkpoint_corrupted_bucket_poisons_and_publishes_nothing() {
        // A changed byte, a wrong length, and a valid bucket whose nonce is not below the
        // saved counter.
        for mode in 0..3 {
            let directory = Directory::new();
            let mut store = store(8);
            let mut sealed = store.backend.read_bucket(14).unwrap();
            match mode {
                0 => sealed[20] ^= 1,
                1 => sealed.push(0),
                _ => store.levels[0].nonce = 14,
            }
            store.backend.write_bucket(14, &sealed).unwrap();
            let result = store.checkpoint(directory.snapshot());
            if mode < 2 {
                assert!(matches!(result, Err(Error::Authentication)), "{result:?}");
            } else {
                assert!(matches!(result, Err(Error::Integrity)), "{result:?}");
            }
            assert!(store.is_poisoned());
            assert!(directory.is_empty());
            assert_eq!(store.checkpoint_generation, 0);
        }
    }
}
