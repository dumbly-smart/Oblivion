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

use super::{Block, EMPTY_ADDRESS, Level, RecursiveOram, audit, build_levels, fresh_levels};
use crate::oram::recovery::{
    AnchoredStore, Decoder, HEADER as SNAPSHOT_HEADER, open_snapshot, publish_anchored, put,
    seal_snapshot, validate_nonce,
};
use crate::{Backend, CheckpointAnchor, Error, MAX_SNAPSHOT_BYTES, TrustedCheckpoint};
use std::{collections::BTreeSet, path::Path};
use zeroize::Zeroizing;

/// Header magic of recursive snapshots. It also fixes the bucket layout, four slots per
/// bucket, eight leaves per map block, the 64-entry top-map limit and the
/// `oblivion/rec-oram/v1` domains. Changing any of these needs a new tag.
const RECURSIVE_TAG: &[u8; 8] = b"OBLRSNP1";
/// Authentication tag appended to the encrypted plaintext.
const AEAD_TAG: usize = 16;
/// Plaintext bytes of the configuration, and of the fixed-size state of one level.
const CONFIG_BYTES: usize = 24;
const LEVEL_BYTES: usize = 64;

impl Level {
    fn bucket_count(&self) -> usize {
        2 * self.leaves - 1
    }

    fn stash_slots(&self, stash_limit: usize) -> usize {
        stash_limit.min(self.blocks)
    }
}

impl<B: Backend> AnchoredStore for RecursiveOram<B> {
    fn checkpoint_generation(&self) -> u64 {
        self.checkpoint_generation
    }
    fn set_checkpoint_generation(&mut self, generation: u64) {
        self.checkpoint_generation = generation;
    }
    fn poison(&mut self) {
        self.poisoned = true;
    }
    fn write_checkpoint(&mut self, path: &Path) -> Result<TrustedCheckpoint, Error> {
        self.checkpoint(path)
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

    /// Writes a checkpoint and publishes its handle through an external trusted anchor,
    /// under the same rules as `PathOram::checkpoint_anchored`. `path` must be a new,
    /// immutable snapshot path for each generation.
    ///
    /// An anchor that does not hold this controller's generation gives `AnchorConflict`
    /// before any bucket is read. If the anchor definitely refuses the new handle, the
    /// generation is unchanged and a retry is allowed. The refused snapshot can stay at
    /// `path` and is safe to discard. `AnchorCommitUnknown` poisons the controller;
    /// restore from the latest anchor.
    ///
    /// The anchor receives the SECRET handle and is trusted with snapshot confidentiality.
    /// Rolling back both the anchor and the snapshot is not detected.
    pub fn checkpoint_anchored<A: CheckpointAnchor>(
        &mut self,
        path: impl AsRef<Path>,
        snapshot_id: &str,
        anchor: &mut A,
    ) -> Result<TrustedCheckpoint, Error> {
        publish_anchored(self, path.as_ref(), snapshot_id, anchor)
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

    /// Rebuilds a controller from the snapshot at `path` and its trusted handle, and
    /// writes every bucket to `backend` in index order. `backend` should be fresh: its
    /// old contents are not read. Use only the latest handle, held in external trusted
    /// storage. Rolling back both the handle and the snapshot is not detected.
    ///
    /// The whole snapshot is authenticated and audited before the first write. Contents,
    /// leaves and versions are kept. Every bucket key is new, because the old controller
    /// may have used more nonces after the checkpoint. On any error no controller is
    /// returned, and a partly written backend must be discarded.
    ///
    /// Leaves are reused: if the old controller accessed a block after the checkpoint and
    /// the restored one accesses it again, both read the same paths. A storage observer
    /// of both sessions can link the two accesses.
    pub fn restore(
        path: impl AsRef<Path>,
        trusted: &TrustedCheckpoint,
        mut backend: B,
    ) -> Result<Self, Error> {
        let (plain, checkpoint_generation) = open_snapshot(path.as_ref(), RECURSIVE_TAG, trusted)?;
        let mut reader = Decoder {
            bytes: &plain,
            offset: 0,
        };
        let (blocks, block_bytes, stash_limit) =
            (reader.usize()?, reader.usize()?, reader.usize()?);
        // The bounds in `build_levels` keep this small, whatever the plaintext says.
        let (mut old, top_len) = build_levels(blocks, block_bytes, stash_limit, |index| {
            let mut state = Decoder {
                bytes: &plain,
                offset: CONFIG_BYTES + LEVEL_BYTES * index as usize,
            };
            let mut key = Zeroizing::new([0; 32]);
            key.copy_from_slice(state.take(32)?);
            Ok(key)
        })?;
        if plain.len() != plaintext_bytes(&old, top_len, stash_limit)? {
            return Err(Error::Integrity);
        }
        let top = decode_state(&mut reader, &mut old, top_len, stash_limit)?;
        let buckets = &plain[reader.offset..];
        audit_image(&old, &top, stash_limit, buckets)?;

        // The old keys only decrypt from here on. New keys make it safe to restart every
        // nonce counter at 0.
        let (mut levels, _) = fresh_levels(blocks, block_bytes, stash_limit)?;
        let mut rest = buckets;
        for (old, new) in old.into_iter().zip(&mut levels) {
            let (part, tail) = rest
                .split_at_checked(old.bucket_count() * old.bucket_bytes())
                .ok_or(Error::Integrity)?;
            rest = tail;
            // Versions in heap order: each bucket appends those of its two children.
            let mut versions = vec![old.root_version];
            for (heap, sealed) in part.chunks_exact(old.bucket_bytes()).enumerate() {
                let version = versions[heap];
                let body = old.open(heap, version, sealed)?;
                let (left, right) = old.decode_header((heap + 1).ilog2() as usize, &body)?;
                versions.extend([left, right]);
                let sealed = new.seal(heap, version, &body)?;
                backend.write_bucket(new.base + heap, &sealed)?;
            }
            new.root_version = old.root_version;
            new.max_stash = old.max_stash;
            new.stash = old.stash;
        }
        Ok(Self {
            backend,
            levels,
            top,
            stash_limit,
            checkpoint_generation,
            poisoned: false,
        })
    }
}

/// Decodes the per-level state and stashes into `levels`, whose keys are already set, and
/// returns the top map. The caller has checked the plaintext length. Ranges that `audit`
/// checks, such as addresses and leaves, are left to it.
fn decode_state(
    reader: &mut Decoder<'_>,
    levels: &mut [Level],
    top_len: usize,
    stash_limit: usize,
) -> Result<Vec<u32>, Error> {
    let mut counts = Vec::with_capacity(levels.len());
    for level in levels.iter_mut() {
        reader.take(level.key.len())?;
        level.nonce = reader.u64()?;
        level.root_version = reader.u64()?;
        level.max_stash = reader.usize()?;
        counts.push(reader.usize()?);
    }
    for (level, count) in levels.iter_mut().zip(counts) {
        let slots = level.stash_slots(stash_limit);
        if count > slots {
            return Err(Error::Integrity);
        }
        for slot in 0..slots {
            let address = decode_u32(reader)?;
            let leaf = decode_u32(reader)?;
            let payload = reader.take(level.payload)?;
            if slot >= count {
                if address != EMPTY_ADDRESS || leaf != 0 || payload.iter().any(|b| *b != 0) {
                    return Err(Error::Integrity);
                }
                continue;
            }
            // Strictly ascending, so no address repeats.
            if level
                .stash
                .last_key_value()
                .is_some_and(|(last, _)| *last >= address)
            {
                return Err(Error::Integrity);
            }
            let payload = Zeroizing::new(payload.to_vec());
            level.stash.insert(address, Block { leaf, payload });
        }
    }
    (0..top_len).map(|_| decode_u32(reader)).collect()
}

fn decode_u32(reader: &mut Decoder<'_>) -> Result<u32, Error> {
    let bytes = reader.take(4)?.try_into().map_err(|_| Error::Integrity)?;
    Ok(u32::from_le_bytes(bytes))
}

/// Exact plaintext length, or `Configuration` if the complete file would be over
/// `MAX_SNAPSHOT_BYTES`.
fn plaintext_bytes(levels: &[Level], top_len: usize, stash_limit: usize) -> Result<usize, Error> {
    levels
        .iter()
        .try_fold(CONFIG_BYTES + 4 * top_len, |total, level| {
            let stash = level
                .stash_slots(stash_limit)
                .checked_mul(8 + level.payload)?;
            let buckets = level.bucket_count().checked_mul(level.bucket_bytes())?;
            total
                .checked_add(LEVEL_BYTES)?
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
    use super::super::UNASSIGNED;
    use super::*;
    use crate::{MemoryBackend, StorageDirection};
    use rand::{Rng, RngCore, SeedableRng, rngs::OsRng, rngs::StdRng};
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

    /// Everything a restore must keep: top map, then per level the root version, largest
    /// stash, and each stash block's address, leaf and payload.
    type LevelState = (u64, usize, Vec<(u32, u32, Vec<u8>)>);
    fn kept_state(store: &Store) -> (Vec<u32>, Vec<LevelState>) {
        let levels = store.levels.iter().map(|level| {
            let stash = level.stash.iter();
            let stash =
                stash.map(|(address, block)| (*address, block.leaf, block.payload.to_vec()));
            (level.root_version, level.max_stash, stash.collect())
        });
        (store.top.clone(), levels.collect())
    }

    #[track_caller]
    fn assert_all_keys_differ(a: &Store, b: &Store) {
        assert_eq!(a.levels.len(), b.levels.len());
        for (a, b) in a.levels.iter().zip(&b.levels) {
            assert_ne!(a.key[..], b.key[..]);
        }
    }

    #[test]
    fn restore_round_trip_preserves_state() {
        for blocks in [8, 300, 1024] {
            let directory = Directory::new();
            let mut store = store(blocks);
            let mut expected = vec![[0_u8; 64]; blocks];
            // The last two blocks stay unwritten here.
            for (address, value) in expected.iter_mut().enumerate().take(blocks - 2) {
                *value = [(address % 255) as u8 + 1; 64];
                store.write(address, value).unwrap();
            }
            if blocks == 8 {
                // Without a map level, stash blocks can be added directly, so that the
                // stash is never empty.
                for (address, value) in expected.iter_mut().enumerate().skip(6) {
                    *value = [(address % 255) as u8 + 1; 64];
                    store.top[address] = 3;
                    let block = Block {
                        leaf: 3,
                        payload: Zeroizing::new(value.to_vec()),
                    };
                    store.levels[0].stash.insert(address as u32, block);
                }
                let level = &mut store.levels[0];
                level.max_stash = level.max_stash.max(level.stash.len());
            }
            store.checkpoint(directory.snapshot()).unwrap();
            let trusted = store.checkpoint(directory.snapshot()).unwrap();
            let kept = kept_state(&store);
            // The old controller goes on, which must not affect the restored one.
            store.write(0, &[0xEE; 64]).unwrap();

            let restore =
                || Store::restore(directory.snapshot(), &trusted, MemoryBackend::default());
            let mut restored = restore().unwrap();
            assert_eq!(kept_state(&restored), kept);
            assert_eq!(restored.checkpoint_generation, 2);
            assert_eq!(
                (
                    restored.blocks(),
                    restored.block_bytes(),
                    restored.stash_limit
                ),
                (blocks, 64, 128)
            );
            // One write of each bucket in global index order, and no reads.
            let last = restored.levels.last().unwrap();
            let total = last.base + last.bucket_count();
            let trace = restored.backend.take_trace();
            assert!(trace.iter().all(|e| e.direction == StorageDirection::Write));
            assert!(trace.iter().map(|e| e.bucket).eq(0..total));
            for level in &restored.levels {
                assert_eq!(level.nonce, level.bucket_count() as u64);
            }

            let again = restore().unwrap();
            assert_all_keys_differ(&store, &restored);
            assert_all_keys_differ(&store, &again);
            assert_all_keys_differ(&restored, &again);

            restored.check_invariants().unwrap();
            for (address, value) in expected.iter().enumerate() {
                assert_eq!(restored.read(address).unwrap(), value);
            }
        }
    }

    #[test]
    fn restore_oracle_across_levels() {
        for (map_levels, blocks) in [(0, 8), (1, 300), (2, 1024)] {
            let directory = Directory::new();
            let mut rng = StdRng::seed_from_u64(blocks as u64);
            let mut store = store(blocks);
            assert_eq!(store.levels.len(), map_levels + 1);
            let mut model = vec![[0_u8; 64]; blocks];
            for generation in 1..=3 {
                for _ in 0..100 {
                    let address = rng.gen_range(0..blocks);
                    if rng.gen_bool(0.6) {
                        let mut value = [0; 64];
                        rng.fill_bytes(&mut value);
                        store.write(address, &value).unwrap();
                        model[address] = value;
                    } else {
                        assert_eq!(store.read(address).unwrap(), model[address]);
                    }
                }
                let trusted = store.checkpoint(directory.snapshot()).unwrap();
                assert_eq!(trusted.generation(), generation);
                // Lost with the old controller.
                store.write(rng.gen_range(0..blocks), &[0xEE; 64]).unwrap();
                store = Store::restore(directory.snapshot(), &trusted, MemoryBackend::default())
                    .unwrap();
            }
            // Reading every block of the largest store would dominate the run time. The
            // round-trip test does that.
            for address in (0..blocks).step_by(blocks / 8) {
                assert_eq!(store.read(address).unwrap(), model[address]);
            }
            store.check_invariants().unwrap();
        }
    }
}
