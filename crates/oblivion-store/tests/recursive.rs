//! Tests for the recursive position-map Path ORAM. Design: docs/RECURSIVE_ORAM_DESIGN.md.

use oblivion_store::{Backend, Error, MemoryBackend, RecursiveOram};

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
