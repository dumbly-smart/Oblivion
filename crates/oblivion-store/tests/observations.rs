//! Observation tests for two recorded limits (see docs/ORACLE_OBSERVATIONS_20261227.md).
//!
//! These tests MEASURE the current behaviour and assert exactly what was measured at
//! the stated boundary. They do not establish any security property. The ORAM leaves
//! come from OS randomness, so the counts differ between runs; the assertions hold for
//! every run, not for specific values. Each test prints its numbers (`--nocapture`).

use oblivion_store::{
    Backend, Config, Error, MemoryBackend, PathOram, RecursiveOram, StorageDirection,
};
use rand::RngCore;
use rand::rngs::OsRng;
use rand_chacha::ChaCha20Rng;
use rand_chacha::rand_core::SeedableRng;
use std::{cell::RefCell, collections::BTreeSet, path::PathBuf, rc::Rc};

/// Scratch directory under the cargo target dir, removed on drop.
struct Directory(PathBuf);
impl Directory {
    fn new() -> Self {
        let path = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!(
            "observations-{}-{}",
            std::process::id(),
            OsRng.next_u64()
        ));
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }
    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}
impl Drop for Directory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[derive(Default)]
struct Inner {
    buckets: Vec<Vec<u8>>,
    trace: Vec<(StorageDirection, usize)>,
}

/// Untrusted bucket storage that records every bucket access through the public
/// `Backend` trait. Clones share state, so the test can read the trace while a
/// controller owns one clone.
#[derive(Clone, Default)]
struct SharedStorage(Rc<RefCell<Inner>>);

impl SharedStorage {
    fn with_buckets(buckets: Vec<Vec<u8>>) -> Self {
        Self(Rc::new(RefCell::new(Inner {
            buckets,
            trace: Vec::new(),
        })))
    }
    fn bucket_contents(&self) -> Vec<Vec<u8>> {
        self.0.borrow().buckets.clone()
    }
    /// Drains the trace and returns the bucket indices read, in order.
    fn take_reads(&self) -> Vec<usize> {
        std::mem::take(&mut self.0.borrow_mut().trace)
            .into_iter()
            .filter(|(direction, _)| *direction == StorageDirection::Read)
            .map(|(_, bucket)| bucket)
            .collect()
    }
    fn clear_trace(&self) {
        self.0.borrow_mut().trace.clear();
    }
}

impl Backend for SharedStorage {
    fn read_bucket(&mut self, bucket: usize) -> Result<Vec<u8>, Error> {
        let mut inner = self.0.borrow_mut();
        let data = inner
            .buckets
            .get(bucket)
            .ok_or_else(|| Error::Backend("missing bucket".into()))?
            .clone();
        inner.trace.push((StorageDirection::Read, bucket));
        Ok(data)
    }
    fn write_bucket(&mut self, bucket: usize, bytes: &[u8]) -> Result<(), Error> {
        let mut inner = self.0.borrow_mut();
        inner.trace.push((StorageDirection::Write, bucket));
        if bucket == inner.buckets.len() {
            inner.buckets.push(bytes.to_vec());
        } else {
            *inner
                .buckets
                .get_mut(bucket)
                .ok_or_else(|| Error::Backend("sparse bucket write".into()))? = bytes.to_vec();
        }
        Ok(())
    }
}

/// The leaf implied by one access's read sequence. The reads are the root-to-leaf
/// path, so the last read is the leaf bucket. The heap numbering used here is the
/// layout read from the source (`Config::node`); the function asserts the whole
/// sequence matches that numbering, so a layout change fails the test.
fn leaf_from_reads(reads: &[usize], config: &Config) -> usize {
    let path_len = config.path_buckets();
    let height = path_len - 1;
    assert_eq!(
        reads.len(),
        path_len,
        "an access must read exactly one root-to-leaf path"
    );
    let leaf = reads[path_len - 1] - (config.leaves() - 1);
    for (depth, &bucket) in reads.iter().enumerate() {
        assert_eq!(
            bucket,
            ((1usize << depth) - 1) + (leaf >> (height - depth)),
            "read sequence is not the heap path of the inferred leaf"
        );
    }
    leaf
}

#[test]
fn pathoram_restore_retains_observed_leaves() {
    const BLOCKS: usize = 64;
    const BLOCK_BYTES: usize = 32;
    const TRIALS: usize = 4;

    let config = Config::new(BLOCKS, BLOCK_BYTES).unwrap();
    let directory = Directory::new();
    let mut compared = 0usize;
    let mut identical = 0usize;
    let mut distinct_leaves = BTreeSet::new();

    for trial in 0..TRIALS {
        let live_storage = SharedStorage::default();
        let mut live = PathOram::new(config.clone(), live_storage.clone()).unwrap();
        for address in 0..BLOCKS {
            live.write(address, &[address as u8; BLOCK_BYTES]).unwrap();
        }
        live_storage.clear_trace();

        let snapshot = directory.path(&format!("snapshot-{trial}"));
        let checkpoint = live.checkpoint(&snapshot).unwrap();
        // The checkpoint reads every bucket; discard that trace before the sweep.
        live_storage.clear_trace();
        // Restore into a new controller over a copy of the storage as it was at the
        // checkpoint. Restore authenticates every bucket against the snapshot.
        let restored_storage = SharedStorage::with_buckets(live_storage.bucket_contents());
        let mut restored =
            PathOram::restore(&snapshot, &checkpoint, restored_storage.clone()).unwrap();
        restored_storage.clear_trace();

        for address in 0..BLOCKS {
            // First access to this address after the checkpoint in each session. Each
            // address is accessed once per session, so its stored leaf is still the
            // checkpoint leaf when it is read.
            let before = live.read(address).unwrap();
            let before_reads = live_storage.take_reads();
            let after = restored.read(address).unwrap();
            let after_reads = restored_storage.take_reads();

            assert_eq!(before, vec![address as u8; BLOCK_BYTES]);
            assert_eq!(after, vec![address as u8; BLOCK_BYTES]);
            let before_leaf = leaf_from_reads(&before_reads, &config);
            let after_leaf = leaf_from_reads(&after_reads, &config);
            compared += 1;
            if before_reads == after_reads {
                identical += 1;
                assert_eq!(before_leaf, after_leaf);
            }
            distinct_leaves.insert(before_leaf);
        }
        println!(
            "pathoram_restore trial={trial} blocks={BLOCKS} leaves={} height={}",
            config.leaves(),
            config.path_buckets() - 1
        );
    }

    println!(
        "pathoram_restore_retains_observed_leaves: compared={compared} \
         identical_read_paths={identical} distinct_leaves_in_first_session={}",
        distinct_leaves.len()
    );
    // Measured boundary: the bucket-index read sequence seen at the Backend interface
    // for the first access to each address after the checkpoint, in the old session,
    // equals the one in the restored session.
    assert_eq!(
        identical, compared,
        "observed read paths differ after restore"
    );
}

/// Length of a PathOram snapshot file as a function of the stash occupancy, using
/// only public accessors. Fixed parts: 32-byte header, 88 bytes of configuration, key,
/// nonce, high-water mark and stash count, then 8 bytes per position and per version,
/// the stash entries, the sealed buckets and a 16-byte tag.
fn expected_pathoram_length(config: &Config, stash_blocks: usize) -> usize {
    136 + 8 * config.blocks()
        + 8 * config.bucket_count()
        + config.storage_bytes()
        + stash_blocks * (8 + config.block_bytes())
}

#[test]
fn pathoram_snapshot_length_tracks_stash() {
    const BLOCKS: usize = 64;
    const BLOCK_BYTES: usize = 32;
    const Z: usize = 2;
    const STASH_LIMIT: usize = 64;
    const STEPS: usize = 400;
    const EVERY: usize = 20;
    const TRIALS: usize = 4;

    let config = Config::with_parameters(BLOCKS, BLOCK_BYTES, Z, STASH_LIMIT).unwrap();
    let directory = Directory::new();
    let mut points = Vec::new();
    let mut max_stash_seen = 0;
    for trial in 0..TRIALS {
        // Each trial is a new store with its own OS-random leaves and bucket key.
        let mut store = PathOram::new(config.clone(), MemoryBackend::default()).unwrap();
        let mut workload = ChaCha20Rng::seed_from_u64(0x5354_4153_4801 + trial as u64);
        for step in 0..=STEPS {
            if step % EVERY == 0 {
                let stash = store.private_stats().stash_blocks;
                let path = directory.path(&format!("snapshot-{trial}-{step}"));
                store.checkpoint(&path).unwrap();
                let length = std::fs::metadata(&path).unwrap().len() as usize;
                assert_eq!(
                    length,
                    expected_pathoram_length(&config, stash),
                    "snapshot length at step {step} does not match the formula"
                );
                points.push((step, stash, length));
            }
            if step < STEPS {
                let address = (workload.next_u64() % BLOCKS as u64) as usize;
                store.write(address, &[step as u8; BLOCK_BYTES]).unwrap();
            }
        }
        max_stash_seen = max_stash_seen.max(store.private_stats().max_stash_blocks);
    }

    let stashes: BTreeSet<usize> = points.iter().map(|p| p.1).collect();
    for (step, stash, length) in &points {
        println!("pathoram_snapshot step={step} stash_blocks={stash} length={length}");
    }
    println!(
        "pathoram_snapshot_length_tracks_stash: checkpoints={} distinct_stash_occupancies={:?} \
         max_stash_blocks={} length_per_stash_block={} base_length={}",
        points.len(),
        stashes,
        max_stash_seen,
        8 + BLOCK_BYTES,
        expected_pathoram_length(&config, 0),
    );
    assert!(
        stashes.len() >= 2,
        "the workload did not reach two stash occupancies; the observation needs both"
    );
    // Two states with different stash occupancy: their lengths differ by exactly one
    // (8 + block bytes) slot per stash block of difference.
    let first = points[0];
    let later = points.iter().find(|p| p.1 != first.1).copied().unwrap();
    let stash_delta = later.1 as i64 - first.1 as i64;
    let length_delta = later.2 as i64 - first.2 as i64;
    println!(
        "pathoram_snapshot two_states: step {} stash {} length {} vs step {} stash {} length {}",
        first.0, first.1, first.2, later.0, later.1, later.2
    );
    assert_eq!(length_delta, stash_delta * (8 + BLOCK_BYTES) as i64);
}

#[test]
fn recursive_snapshot_length_does_not_track_stash() {
    const BLOCKS: usize = 64;
    const BLOCK_BYTES: usize = 32;
    const STASH_LIMIT: usize = 64;
    const STEPS: usize = 400;
    const EVERY: usize = 20;
    const TRIALS: usize = 4;

    let directory = Directory::new();
    let mut points = Vec::new();
    for trial in 0..TRIALS {
        // Each trial is a new store with its own OS-random leaves and bucket key.
        let mut store =
            RecursiveOram::new(BLOCKS, BLOCK_BYTES, STASH_LIMIT, MemoryBackend::default()).unwrap();
        let mut workload = ChaCha20Rng::seed_from_u64(0x5354_4153_4801 + trial as u64);
        for step in 0..=STEPS {
            if step % EVERY == 0 {
                let path = directory.path(&format!("snapshot-{trial}-{step}"));
                store.checkpoint(&path).unwrap();
                let length = std::fs::metadata(&path).unwrap().len() as usize;
                let high_water = store.stats().max_stash_blocks;
                println!(
                    "recursive_snapshot step={step} max_stash_blocks={high_water:?} length={length}"
                );
                points.push((high_water, length));
            }
            if step < STEPS {
                let address = (workload.next_u64() % BLOCKS as u64) as usize;
                store.write(address, &[step as u8; BLOCK_BYTES]).unwrap();
            }
        }
    }

    let lengths: BTreeSet<usize> = points.iter().map(|p| p.1).collect();
    let high_waters: BTreeSet<Vec<usize>> = points.iter().map(|p| p.0.clone()).collect();
    println!(
        "recursive_snapshot_length_does_not_track_stash: checkpoints={} distinct_lengths={:?} \
         distinct_high_water_marks={}",
        points.len(),
        lengths,
        high_waters.len()
    );
    assert!(
        high_waters.len() >= 2,
        "the workload did not raise the stash high-water mark; no two states to compare"
    );
    assert_eq!(
        lengths.len(),
        1,
        "recursive snapshot length varied across the measured states"
    );
}
