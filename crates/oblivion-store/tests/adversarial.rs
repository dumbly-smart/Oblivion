use oblivion_store::{Backend, Config, Error, MemoryBackend, PathOram, StorageDirection};
use rand::{RngCore, rngs::OsRng};
use std::path::PathBuf;

struct Directory(PathBuf);
impl Directory {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "oblivion-adversarial-{}-{}",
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

#[test]
fn fixed_shape_and_fresh_ciphertext_for_reads_and_writes() {
    let config = Config::new(8, 16).unwrap();
    let expected_bytes = config.bucket_bytes();
    let mut store = PathOram::new(config, MemoryBackend::default()).unwrap();
    store.backend_mut().take_trace();
    let before = store.backend_mut().read_bucket(0).unwrap();
    store.backend_mut().take_trace();
    for step in 0..40 {
        if step % 2 == 0 {
            store.read(3).unwrap();
        } else {
            store.write(3, &[9; 16]).unwrap();
        }
        let trace = store.backend_mut().take_trace();
        assert_eq!(trace.len(), 8); // height 3: four reads, four writes
        for (i, event) in trace.iter().enumerate() {
            assert_eq!(event.version, 1);
            assert_eq!(event.bytes, expected_bytes);
            assert_eq!(
                event.direction,
                if i < 4 {
                    StorageDirection::Read
                } else {
                    StorageDirection::Write
                }
            );
        }
        assert_eq!(trace[0].bucket, 0);
        // Both phases traverse the same path; write order is root to leaf.
        assert_eq!(
            trace[..4].iter().map(|e| e.bucket).collect::<Vec<_>>(),
            trace[4..].iter().map(|e| e.bucket).collect::<Vec<_>>()
        );
    }
    assert_ne!(before, store.backend_mut().read_bucket(0).unwrap());
}

#[test]
fn corruption_and_replay_fail_closed() {
    for replay in [false, true] {
        let mut store =
            PathOram::new(Config::new(8, 16).unwrap(), MemoryBackend::default()).unwrap();
        let old_root = store.backend_mut().read_bucket(0).unwrap();
        store.write(0, &[8; 16]).unwrap();
        let mut damaged = if replay {
            old_root
        } else {
            store.backend_mut().read_bucket(0).unwrap()
        };
        if !replay {
            damaged[15] ^= 0x40;
        }
        store.backend_mut().write_bucket(0, &damaged).unwrap();
        assert!(matches!(store.read(0), Err(Error::Authentication)));
        assert!(matches!(store.read(0), Err(Error::Poisoned)));
    }
}

#[test]
fn truncated_or_substituted_bucket_is_rejected() {
    for replacement in [vec![0; 3], vec![0; 12]] {
        let mut store =
            PathOram::new(Config::new(2, 16).unwrap(), MemoryBackend::default()).unwrap();
        store.backend_mut().write_bucket(0, &replacement).unwrap();
        assert!(store.read(1).is_err());
        assert!(matches!(store.read(1), Err(Error::Poisoned)));
    }
    let mut store = PathOram::new(Config::new(2, 16).unwrap(), MemoryBackend::default()).unwrap();
    let other = store.backend_mut().read_bucket(1).unwrap();
    store.backend_mut().write_bucket(0, &other).unwrap();
    assert!(matches!(store.read(0), Err(Error::Authentication)));
}

#[derive(Default)]
struct FailingBackend {
    memory: MemoryBackend,
    writes_until_failure: Option<usize>,
    fail_read: bool,
}
impl Backend for FailingBackend {
    fn read_bucket(&mut self, bucket: usize) -> Result<Vec<u8>, Error> {
        if self.fail_read {
            return Err(Error::Backend("offline".into()));
        }
        self.memory.read_bucket(bucket)
    }
    fn write_bucket(&mut self, bucket: usize, bytes: &[u8]) -> Result<(), Error> {
        if let Some(remaining) = &mut self.writes_until_failure {
            if *remaining == 0 {
                return Err(Error::Backend("partial write".into()));
            }
            *remaining -= 1;
        }
        self.memory.write_bucket(bucket, bytes)
    }
}

#[test]
fn partial_write_and_read_failure_poison_controller() {
    let mut store = PathOram::new(Config::new(8, 16).unwrap(), FailingBackend::default()).unwrap();
    store.backend_mut().writes_until_failure = Some(1);
    assert!(matches!(store.write(1, &[1; 16]), Err(Error::Backend(_))));
    store.backend_mut().writes_until_failure = None;
    assert!(matches!(store.read(1), Err(Error::Poisoned)));
    let mut store = PathOram::new(Config::new(8, 16).unwrap(), FailingBackend::default()).unwrap();
    store.backend_mut().fail_read = true;
    assert!(matches!(store.read(1), Err(Error::Backend(_))));
    assert!(matches!(store.read(1), Err(Error::Poisoned)));
}

#[test]
fn invalid_configuration_and_inputs_are_bounded() {
    for (n, size) in [(0, 1), (1, 0), (usize::MAX, 8), (8, usize::MAX)] {
        assert!(Config::new(n, size).is_err());
    }
    assert!(Config::with_parameters(8, 16, 0, 128).is_err());
    let mut store = PathOram::new(Config::new(8, 16).unwrap(), MemoryBackend::default()).unwrap();
    store.backend_mut().take_trace();
    assert!(matches!(store.read(8), Err(Error::Address)));
    assert!(matches!(store.write(0, &[1]), Err(Error::BlockSize)));
    assert!(store.backend_mut().take_trace().is_empty());
    assert_eq!(store.read(0).unwrap(), vec![0; 16]);
}

/// Overflow with the smallest useful limit: Z = 1, stash_limit = 1, N = 8. Leaves are
/// drawn from OsRng, so the test writes until the overflow happens. A debug probe
/// (2026-12-27) overflowed in 200 of 200 fresh stores, all within 48 writes.
#[test]
fn path_oram_stash_overflow_is_typed_poisons_and_writes_nothing() {
    let directory = Directory::new();
    let config = Config::with_parameters(8, 8, 1, 1).unwrap();
    let path_buckets = config.leaves().trailing_zeros() as usize + 1;
    let mut store = PathOram::new(config, MemoryBackend::default()).unwrap();
    let mut overflow = None;
    for op in 0..2_000usize {
        store.backend_mut().take_trace();
        match store.write(op % 8, &[op as u8; 8]) {
            Ok(()) => assert!(store.private_stats().stash_blocks <= 1),
            Err(error) => {
                overflow = Some(error);
                break;
            }
        }
    }
    assert!(
        matches!(overflow, Some(Error::StashOverflow)),
        "no overflow in 2,000 writes, or another error: {overflow:?}"
    );
    // The check runs after eviction and before write-back: the failing access read one
    // path and wrote no bucket.
    let trace = store.backend_mut().take_trace();
    assert_eq!(trace.len(), path_buckets);
    assert!(trace.iter().all(|e| e.direction == StorageDirection::Read));
    // The controller is poisoned: later calls fail before any I/O, and no checkpoint is made.
    assert!(matches!(store.read(0), Err(Error::Poisoned)));
    assert!(matches!(store.write(0, &[1; 8]), Err(Error::Poisoned)));
    assert!(matches!(store.check_invariants(), Err(Error::Poisoned)));
    assert!(store.backend_mut().take_trace().is_empty());
    assert!(matches!(
        store.checkpoint(directory.path("after-overflow")),
        Err(Error::Poisoned)
    ));
    assert!(!directory.path("after-overflow").exists());
}
