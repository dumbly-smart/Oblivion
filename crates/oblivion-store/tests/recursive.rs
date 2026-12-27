//! Tests for the recursive position-map Path ORAM. Design: docs/RECURSIVE_ORAM_DESIGN.md.

use oblivion_store::{Backend, Error, MemoryBackend, RecursiveOram, StorageDirection};
use rand::{RngCore, rngs::OsRng};
use std::path::PathBuf;

struct Directory(PathBuf);
impl Directory {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "oblivion-recursive-{}-{}",
            std::process::id(),
            OsRng.next_u64()
        ));
        std::fs::create_dir(&path).unwrap();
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

fn store(blocks: usize, block_bytes: usize) -> RecursiveOram<MemoryBackend> {
    let mut store = RecursiveOram::new(blocks, block_bytes, 128, MemoryBackend::default()).unwrap();
    store.backend_mut().take_trace();
    store
}

/// Deterministic xorshift, so every run uses the same logical sequence.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

fn run_oracle(
    store: &mut RecursiveOram<MemoryBackend>,
    blocks: usize,
    block_bytes: usize,
    ops: usize,
    seed: u64,
) {
    let mut model = vec![vec![0u8; block_bytes]; blocks];
    let mut rng = Rng(seed);
    for step in 0..ops {
        let address = (rng.next() % blocks as u64) as usize;
        if rng.next().is_multiple_of(2) {
            let got = store.read(address).unwrap();
            assert_eq!(got, model[address], "step {step} address {address}");
        } else {
            let value: Vec<u8> = (0..block_bytes)
                .map(|i| (rng.next() as u8) ^ (i as u8))
                .collect();
            store.write(address, &value).unwrap();
            model[address] = value;
        }
    }
}

#[test]
fn round_trip_matches_a_plain_model_across_map_levels() {
    // 300 blocks: one map level with 38 entries in the top map.
    let mut store = store(300, 32);
    run_oracle(&mut store, 300, 32, 2_000, 0x9e37_79b9_7f4a_7c15);
    store.check_invariants().unwrap();
}

#[test]
fn two_map_levels_round_trip() {
    // 1024 blocks: two map levels, top map of 16 entries.
    let mut store = store(1024, 16);
    run_oracle(&mut store, 1024, 16, 1_000, 0x1234_5678_9abc_def1);
    assert_eq!(store.stats().levels, 3);
    assert_eq!(store.stats().top_entries, 16);
    store.check_invariants().unwrap();
}

#[test]
fn oracle_five_thousand_operations_debug_tier() {
    let mut store = store(256, 16);
    run_oracle(&mut store, 256, 16, 5_000, 0x0bad_c0de_dead_beef);
    store.check_invariants().unwrap();
}

#[test]
#[ignore = "long tier: run with --release --ignored"]
fn oracle_one_hundred_thousand_operations_release_tier() {
    let mut store = store(256, 16);
    run_oracle(&mut store, 256, 16, 100_000, 0x0bad_c0de_dead_beef);
    store.check_invariants().unwrap();
}

#[test]
fn address_and_size_errors_are_typed() {
    let mut store = store(64, 8);
    assert!(matches!(store.read(64), Err(Error::Address)));
    assert!(matches!(store.write(0, &[0; 7]), Err(Error::BlockSize)));
    assert!(
        !store.is_poisoned(),
        "argument errors do not poison the controller"
    );
}

#[test]
fn stash_stays_within_the_limit() {
    let mut store = store(1024, 16);
    run_oracle(&mut store, 1024, 16, 2_000, 0x7777_7777_1111_2222);
    let stats = store.stats();
    assert!(
        stats.max_stash_blocks.iter().all(|&m| m <= 128),
        "{:?}",
        stats.max_stash_blocks
    );
}

/// Overflow with the smallest limit: one level (N = 8 has no map level), stash_limit = 1.
/// Overflow is random, and a debug probe (2026-12-27) measured 37 overflows in 25,190
/// writes, about 1.5e-3 per write. The loop allows 8,000 writes, so the chance of none
/// is about exp(-12). The stash only grows when an access cannot place blocks on its path.
#[test]
fn recursive_stash_overflow_is_typed_poisons_and_writes_nothing() {
    let directory = Directory::new();
    let mut store = RecursiveOram::new(8, 8, 1, MemoryBackend::default()).unwrap();
    let mut overflow = None;
    for op in 0..8_000usize {
        store.backend_mut().take_trace();
        match store.write(op % 8, &[op as u8; 8]) {
            Ok(()) => assert!(store.stats().max_stash_blocks.iter().all(|&m| m <= 1)),
            Err(error) => {
                overflow = Some(error);
                break;
            }
        }
    }
    assert!(
        matches!(overflow, Some(Error::StashOverflow)),
        "no overflow in 8,000 writes, or another error: {overflow:?}"
    );
    // One level, so the check runs before any write: the failing access read the four
    // buckets of its path (height 3) and wrote none.
    let trace = store.backend_mut().take_trace();
    assert_eq!(trace.len(), 4);
    assert!(trace.iter().all(|e| e.direction == StorageDirection::Read));
    // Poisoned: later calls fail before any I/O, and the checkpoint publishes no file.
    assert!(store.is_poisoned());
    assert!(matches!(store.read(0), Err(Error::Poisoned)));
    assert!(matches!(store.check_invariants(), Err(Error::Poisoned)));
    assert!(store.backend_mut().take_trace().is_empty());
    assert!(matches!(
        store.checkpoint(directory.path("after-overflow")),
        Err(Error::Poisoned)
    ));
    assert!(!directory.path("after-overflow").exists());
}

#[test]
fn trusted_bytes_stay_below_a_flat_position_map() {
    // 2^14 blocks: a flat u64 position map would need 8 * 2^14 bytes of trusted memory.
    // The stash term is a configured bound, so this is a bound, not a measurement.
    let store = RecursiveOram::new(1 << 14, 64, 128, MemoryBackend::default()).unwrap();
    let stats = store.stats();
    assert_eq!(stats.top_entries, 32);
    assert!(
        stats.trusted_bytes < 8 * (1 << 14),
        "{}",
        stats.trusted_bytes
    );
}

#[test]
fn every_operation_has_the_same_event_count_and_sizes_for_reads_and_writes() {
    // Each access reads one path and writes it back, once per level. The number of events
    // and the bytes moved must not depend on the address, the operation kind, or contents.
    let mut store = store(1024, 16);
    // (read events, write events, read bytes, write bytes) per operation.
    let mut shapes = Vec::new();
    for step in 0..40_u32 {
        let address = (step as usize * 37) % 1024;
        if step.is_multiple_of(2) {
            store.read(address).unwrap();
        } else {
            store.write(address, &[step as u8; 16]).unwrap();
        }
        let events = store.backend_mut().take_trace();
        let read_events: Vec<_> = events
            .iter()
            .filter(|e| e.direction == oblivion_store::StorageDirection::Read)
            .collect();
        let read_bytes: usize = read_events.iter().map(|e| e.bytes).sum();
        let write_bytes: usize = events.iter().map(|e| e.bytes).sum::<usize>() - read_bytes;
        shapes.push((
            read_events.len(),
            events.len() - read_events.len(),
            read_bytes,
            write_bytes,
        ));
    }
    let first = shapes[0];
    assert!(shapes.iter().all(|&(r, w, _, _)| r == w), "{shapes:?}");
    assert!(
        shapes.iter().all(|&s| s == first),
        "operations differ: {shapes:?}"
    );
}

/// Backend that fails on the chosen write, to test that failures poison the controller.
struct FailingBackend {
    inner: MemoryBackend,
    writes_until_failure: usize,
}
impl Backend for FailingBackend {
    fn read_bucket(&mut self, bucket: usize) -> Result<Vec<u8>, Error> {
        self.inner.read_bucket(bucket)
    }
    fn write_bucket(&mut self, bucket: usize, bytes: &[u8]) -> Result<(), Error> {
        if self.writes_until_failure == 0 {
            return Err(Error::Backend("injected write failure".into()));
        }
        self.writes_until_failure -= 1;
        self.inner.write_bucket(bucket, bytes)
    }
}

#[test]
fn injected_backend_failure_poisons_the_controller() {
    let backend = FailingBackend {
        inner: MemoryBackend::default(),
        writes_until_failure: usize::MAX,
    };
    let mut store = RecursiveOram::new(300, 16, 128, backend).unwrap();
    store.backend_mut().writes_until_failure = 3;
    let result = store.write(5, &[1; 16]);
    assert!(matches!(result, Err(Error::Backend(_))));
    assert!(store.is_poisoned());
    assert!(matches!(store.read(5), Err(Error::Poisoned)));
}

fn first_error_after_tamper(store: &mut RecursiveOram<MemoryBackend>) -> Option<Error> {
    for step in 0..500_usize {
        if let Err(error) = store.read((step * 13) % 64) {
            return Some(error);
        }
    }
    None
}

#[test]
fn old_child_replay_is_rejected() {
    // 64 blocks, a single data tree. Global bucket 1 is the left child of the root.
    let mut store = store(64, 16);
    let old = store.backend_mut().read_bucket(1).unwrap();
    for step in 0..100_u32 {
        store
            .write((step as usize * 7) % 64, &[step as u8; 16])
            .unwrap();
    }
    store.backend_mut().write_bucket(1, &old).unwrap();
    let error = first_error_after_tamper(&mut store);
    assert!(
        matches!(error, Some(Error::Authentication) | Some(Error::Integrity)),
        "{error:?}"
    );
    assert!(store.is_poisoned());
}

#[test]
fn sibling_swap_is_rejected() {
    let mut store = store(64, 16);
    for step in 0..50_u32 {
        store
            .write((step as usize * 3) % 64, &[step as u8; 16])
            .unwrap();
    }
    let left = store.backend_mut().read_bucket(1).unwrap();
    let right = store.backend_mut().read_bucket(2).unwrap();
    store.backend_mut().write_bucket(1, &right).unwrap();
    store.backend_mut().write_bucket(2, &left).unwrap();
    let error = first_error_after_tamper(&mut store);
    assert!(
        matches!(error, Some(Error::Authentication) | Some(Error::Integrity)),
        "{error:?}"
    );
}

#[test]
fn root_replay_is_rejected() {
    let mut store = store(64, 16);
    let old_root = store.backend_mut().read_bucket(0).unwrap();
    for step in 0..20_u32 {
        store.write(step as usize % 64, &[step as u8; 16]).unwrap();
    }
    store.backend_mut().write_bucket(0, &old_root).unwrap();
    let error = store.read(0);
    assert!(
        matches!(error, Err(Error::Authentication) | Err(Error::Integrity)),
        "{error:?}"
    );
}

#[test]
fn truncated_bucket_is_rejected() {
    let mut store = store(64, 16);
    store.write(1, &[9; 16]).unwrap();
    let mut bytes = store.backend_mut().read_bucket(0).unwrap();
    bytes.pop();
    store.backend_mut().write_bucket(0, &bytes).unwrap();
    assert!(matches!(store.read(1), Err(Error::Authentication)));
}

#[test]
fn off_path_versions_are_preserved_across_many_operations() {
    // Every child version stored in a parent must match the child's sealed version,
    // which check_invariants verifies for every bucket in every level.
    let mut store = store(1024, 16);
    run_oracle(&mut store, 1024, 16, 1_500, 0x5151_5151_5151_5151);
    store.check_invariants().unwrap();
}

#[test]
fn check_invariants_detects_a_replayed_child() {
    let mut store = store(64, 16);
    let old = store.backend_mut().read_bucket(1).unwrap();
    for step in 0..60_u32 {
        store
            .write((step as usize * 5) % 64, &[step as u8; 16])
            .unwrap();
    }
    store.backend_mut().write_bucket(1, &old).unwrap();
    assert!(store.check_invariants().is_err());
}

/// Design section 5: K is the smallest value for which ceil(N / 8^K) is at most 64, and
/// the top map holds those blocks. Returns (K, top-map entries).
fn design_levels(blocks: usize) -> (usize, usize) {
    let (mut k, mut m) = (0_usize, blocks);
    while m > 64 {
        m = m.div_ceil(8);
        k += 1;
    }
    (k, m)
}

/// Runs the oracle at one size and checks the level count and top map against the design.
fn check_oracle_at_size(blocks: usize, ops: usize, seed: u64) {
    let (k, top) = design_levels(blocks);
    let mut store = store(blocks, 16);
    run_oracle(&mut store, blocks, 16, ops, seed);
    let stats = store.stats();
    assert_eq!(stats.levels, k + 1, "N = {blocks}: levels are K + 1");
    assert_eq!(stats.top_entries, top, "N = {blocks}");
    store.check_invariants().unwrap();
}

#[test]
fn oracle_one_block_matches_model() {
    // N = 1: K = 0, and the top map holds the one data leaf.
    check_oracle_at_size(1, 500, 0x0102_0304_0506_0708);
}

#[test]
fn oracle_sixty_four_blocks_has_no_map_level() {
    // N = 64: K = 0.
    check_oracle_at_size(64, 1_000, 0x1111_2222_3333_4444);
}

#[test]
fn oracle_sixty_five_blocks_matches_model() {
    // N = 65: K = 1, and the top map holds 9 entries.
    check_oracle_at_size(65, 1_000, 0x5555_6666_7777_8888);
}

#[test]
fn oracle_one_thousand_blocks_matches_model() {
    // N = 1,000: K = 2, and the top map holds 16 entries.
    check_oracle_at_size(1_000, 1_000, 0x9999_aaaa_bbbb_cccc);
}

#[test]
fn oracle_above_4096_blocks_has_three_map_levels() {
    // N = 4,097 is the smallest N with K = 3: four levels and a top map of 9 entries.
    check_oracle_at_size(4_097, 1_000, 0xdddd_eeee_ffff_0001);
}

#[test]
fn exact_trusted_bytes_and_bytes_per_access_at_2_to_the_10() {
    // Design section 5, B = 64, N = 2^10: 15,184 trusted bytes and 12,608 bytes per access
    // (2 x (11 x 332 + 8 x 204 + 5 x 204)).
    let mut store = RecursiveOram::new(1 << 10, 64, 128, MemoryBackend::default()).unwrap();
    assert_eq!(store.stats().levels, 3);
    assert_eq!(store.stats().trusted_bytes, 15_184);
    store.backend_mut().take_trace();
    store.write(1, &[7; 64]).unwrap();
    let write_bytes: usize = store
        .backend_mut()
        .take_trace()
        .iter()
        .map(|e| e.bytes)
        .sum();
    store.read(1).unwrap();
    let read_bytes: usize = store
        .backend_mut()
        .take_trace()
        .iter()
        .map(|e| e.bytes)
        .sum();
    assert_eq!(write_bytes, 12_608);
    assert_eq!(read_bytes, 12_608);
}

#[test]
fn exact_trusted_bytes_and_bytes_per_access_at_2_to_the_14() {
    // Design section 5, B = 64, N = 2^14: 21,056 trusted bytes and 20,976 bytes per access
    // (2 x (15 x 332 + 27 x 204)). The N = 2^18 figures are not rebuilt here: the store
    // would need about 189 MB in a debug build. They are in
    // experiments/results/recursive-oram-20261226/measure.json.
    let mut store = RecursiveOram::new(1 << 14, 64, 128, MemoryBackend::default()).unwrap();
    assert_eq!(store.stats().levels, 4);
    assert_eq!(store.stats().trusted_bytes, 21_056);
    store.backend_mut().take_trace();
    store.write(1, &[7; 64]).unwrap();
    let write_bytes: usize = store
        .backend_mut()
        .take_trace()
        .iter()
        .map(|e| e.bytes)
        .sum();
    store.read(1).unwrap();
    let read_bytes: usize = store
        .backend_mut()
        .take_trace()
        .iter()
        .map(|e| e.bytes)
        .sum();
    assert_eq!(write_bytes, 20_976);
    assert_eq!(read_bytes, 20_976);
}

/// Backend that fails at write number `writes_until_failure` (0-based) and counts every
/// call, so a test can check that a poisoned controller does no I/O.
struct CountingFailingBackend {
    inner: MemoryBackend,
    writes_until_failure: usize,
    reads: usize,
    writes: usize,
}
impl Backend for CountingFailingBackend {
    fn read_bucket(&mut self, bucket: usize) -> Result<Vec<u8>, Error> {
        self.reads += 1;
        self.inner.read_bucket(bucket)
    }
    fn write_bucket(&mut self, bucket: usize, bytes: &[u8]) -> Result<(), Error> {
        self.writes += 1;
        if self.writes_until_failure == 0 {
            return Err(Error::Backend("injected write failure".into()));
        }
        self.writes_until_failure -= 1;
        self.inner.write_bucket(bucket, bytes)
    }
}

#[test]
fn backend_failure_at_each_write_of_an_access_poisons_the_controller() {
    // N = 300 with one map level: every access reads and writes 10 data buckets and
    // 7 map buckets, so 17 writes. The fault is injected at each of them in turn.
    const WRITES_PER_ACCESS: usize = 17;
    let backend = CountingFailingBackend {
        inner: MemoryBackend::default(),
        writes_until_failure: usize::MAX,
        reads: 0,
        writes: 0,
    };
    let mut clean = RecursiveOram::new(300, 16, 128, backend).unwrap();
    clean.backend_mut().reads = 0;
    clean.backend_mut().writes = 0;
    clean.write(5, &[1; 16]).unwrap();
    assert_eq!(clean.backend_mut().writes, WRITES_PER_ACCESS);
    assert_eq!(clean.backend_mut().reads, WRITES_PER_ACCESS);

    for position in 0..WRITES_PER_ACCESS {
        // Setup writes 1,150 buckets, so the fault is armed only after construction.
        let backend = CountingFailingBackend {
            inner: MemoryBackend::default(),
            writes_until_failure: usize::MAX,
            reads: 0,
            writes: 0,
        };
        let mut store = RecursiveOram::new(300, 16, 128, backend).unwrap();
        store.backend_mut().writes_until_failure = position;
        store.backend_mut().reads = 0;
        store.backend_mut().writes = 0;
        let result = store.write(5, &[1; 16]);
        assert!(
            matches!(result, Err(Error::Backend(_))),
            "position {position}: {result:?}"
        );
        // Writes 0 to `position` were attempted; the access stopped at the failure.
        assert_eq!(
            store.backend_mut().writes,
            position + 1,
            "position {position}"
        );
        assert!(store.is_poisoned(), "position {position}");

        let reads = store.backend_mut().reads;
        let writes = store.backend_mut().writes;
        assert!(
            matches!(store.read(5), Err(Error::Poisoned)),
            "position {position}"
        );
        assert!(matches!(store.write(5, &[2; 16]), Err(Error::Poisoned)));
        assert!(matches!(store.check_invariants(), Err(Error::Poisoned)));
        assert_eq!(
            store.backend_mut().reads,
            reads,
            "position {position}: poisoned read"
        );
        assert_eq!(
            store.backend_mut().writes,
            writes,
            "position {position}: poisoned write"
        );
    }
}

/// Backend that acknowledges the next write to `target` without storing it.
struct DroppingBackend {
    inner: MemoryBackend,
    target: Option<usize>,
}
impl Backend for DroppingBackend {
    fn read_bucket(&mut self, bucket: usize) -> Result<Vec<u8>, Error> {
        self.inner.read_bucket(bucket)
    }
    fn write_bucket(&mut self, bucket: usize, bytes: &[u8]) -> Result<(), Error> {
        if self.target == Some(bucket) {
            self.target = None;
            return Ok(());
        }
        self.inner.write_bucket(bucket, bytes)
    }
}

/// N = 300 at B = 32, so both trees have 204-byte buckets. The data tree is level 0 with
/// 1,023 buckets, so level 1 (the map tree, 127 buckets) starts at global bucket 1,023.
/// Heap node h of a level is global bucket base + h.
fn global(level: usize, heap: usize) -> usize {
    [0, 1_023][level] + heap
}

/// Runs `steps` random writes and keeps the plain model in step with them.
fn churn<B: Backend>(
    store: &mut RecursiveOram<B>,
    model: &mut [Vec<u8>],
    rng: &mut Rng,
    steps: usize,
) {
    let block_bytes = model[0].len();
    for step in 0..steps {
        let address = (rng.next() % model.len() as u64) as usize;
        let value: Vec<u8> = (0..block_bytes)
            .map(|i| (rng.next() as u8) ^ (step as u8) ^ (i as u8))
            .collect();
        store.write(address, &value).unwrap();
        model[address] = value;
    }
}

/// Reads until one read fails. Every successful read must match the model, so a silent
/// wrong read fails the test.
fn read_until_error<B: Backend>(store: &mut RecursiveOram<B>, model: &[Vec<u8>]) -> Error {
    for step in 0..500_usize {
        let address = (step * 7) % model.len();
        match store.read(address) {
            Ok(value) => assert_eq!(value, model[address], "silent wrong read at {address}"),
            Err(error) => return error,
        }
    }
    panic!("no read failed in 500 accesses");
}

/// Control: before any tampering, every block reads back as the model. A later failure
/// then comes from the tampering, not from a broken store.
fn assert_clean_reads<B: Backend>(store: &mut RecursiveOram<B>, model: &[Vec<u8>]) {
    for (address, value) in model.iter().enumerate() {
        assert_eq!(
            &store.read(address).unwrap(),
            value,
            "control read at {address}"
        );
    }
}

/// The tampered state must give a typed error, and the controller must then be poisoned.
fn assert_detected<B: Backend>(store: &mut RecursiveOram<B>, model: &[Vec<u8>], case: &str) {
    let error = read_until_error(store, model);
    assert!(
        matches!(error, Error::Authentication | Error::Integrity),
        "{case}: {error:?}"
    );
    assert!(store.is_poisoned(), "{case}");
    assert!(matches!(store.read(0), Err(Error::Poisoned)), "{case}");
}

/// Writes, keeps the bytes of `heaps` at `level` from before the writes, then puts those
/// old bytes back, so the controller sees replayed buckets.
fn replay_old_buckets(level: usize, heaps: &[usize]) {
    let case = format!("level {level}, heaps {heaps:?}");
    let mut store = store(300, 32);
    assert_eq!(
        store.backend_mut().read_bucket(1_149).unwrap().len(),
        204,
        "{case}"
    );
    assert!(store.backend_mut().read_bucket(1_150).is_err(), "{case}");
    let mut model = vec![vec![0u8; 32]; 300];
    let mut rng = Rng(0x3141_5926_5358_9793);
    churn(&mut store, &mut model, &mut rng, 60);
    let globals: Vec<usize> = heaps.iter().map(|&h| global(level, h)).collect();
    let old: Vec<Vec<u8>> = globals
        .iter()
        .map(|&g| store.backend_mut().read_bucket(g).unwrap())
        .collect();
    churn(&mut store, &mut model, &mut rng, 120);
    for (&g, bytes) in globals.iter().zip(&old) {
        let current = store.backend_mut().read_bucket(g).unwrap();
        assert_ne!(&current, bytes, "{case}: bucket {g} was not rewritten");
    }
    assert_clean_reads(&mut store, &model);
    for (&g, bytes) in globals.iter().zip(&old) {
        store.backend_mut().write_bucket(g, bytes).unwrap();
    }
    assert_detected(&mut store, &model, &case);
}

#[test]
fn replayed_single_child_is_rejected_at_each_level() {
    // Level 0 is the data tree; level 1 is a map level.
    for level in 0..2 {
        replay_old_buckets(level, &[1]);
    }
}

#[test]
fn replayed_child_with_grandchild_is_rejected_at_each_level() {
    // Heap 3 is the left child of heap 1, so the two are on one path.
    for level in 0..2 {
        replay_old_buckets(level, &[1, 3]);
    }
}

#[test]
fn replayed_child_grandchild_and_root_are_rejected_at_each_level() {
    // The trusted root version still says the child moved on, so the child fails first.
    for level in 0..2 {
        replay_old_buckets(level, &[0, 1, 3]);
    }
}

#[test]
fn dropped_write_is_detected_at_each_level() {
    for level in 0..2 {
        for heap in [0, 1] {
            let case = format!("level {level}, dropped heap {heap}");
            let backend = DroppingBackend {
                inner: MemoryBackend::default(),
                target: None,
            };
            let mut store = RecursiveOram::new(300, 32, 128, backend).unwrap();
            let mut model = vec![vec![0u8; 32]; 300];
            let mut rng = Rng(0x2718_2818_2845_9045);
            churn(&mut store, &mut model, &mut rng, 60);
            assert_clean_reads(&mut store, &model);
            store.backend_mut().target = Some(global(level, heap));
            assert_detected(&mut store, &model, &case);
            assert_eq!(
                store.backend_mut().target,
                None,
                "{case}: no write was dropped"
            );
        }
    }
}

#[test]
fn swapped_buckets_between_levels_are_rejected() {
    // Each pair puts a bucket of level 1 where level 0 expects its own, and the reverse.
    for (heap_a, heap_b) in [(0, 0), (1, 1)] {
        let case = format!("data heap {heap_a} with map heap {heap_b}");
        let mut store = store(300, 32);
        let mut model = vec![vec![0u8; 32]; 300];
        let mut rng = Rng(0x1357_9bdf_2468_ace0);
        churn(&mut store, &mut model, &mut rng, 60);
        assert_clean_reads(&mut store, &model);
        let a = global(0, heap_a);
        let b = global(1, heap_b);
        let bytes_a = store.backend_mut().read_bucket(a).unwrap();
        let bytes_b = store.backend_mut().read_bucket(b).unwrap();
        store.backend_mut().write_bucket(a, &bytes_b).unwrap();
        store.backend_mut().write_bucket(b, &bytes_a).unwrap();
        assert_detected(&mut store, &model, &case);
    }
}
