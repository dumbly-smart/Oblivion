//! Checkpoint recovery tests for the recursive position-map store, ported from
//! `recovery.rs`, plus the malformed-snapshot cases of step 7 in
//! docs/RECURSIVE_ORAM_CHECKPOINT_DESIGN_20261227.md.
//!
//! Malformed snapshots are built by re-sealing a changed plaintext under a test-only
//! key. This follows `replace_authenticated_plain` in src/oram/recovery.rs, which is
//! private to that crate, so the same steps are repeated here through public handle
//! bytes. The recursive tag is private in src/recursive/checkpoint.rs, so its literal
//! bytes are copied below.

use chacha20poly1305::{
    ChaCha20Poly1305, KeyInit, Nonce,
    aead::{Aead, Payload},
};
use oblivion_store::{
    Backend, Config, Error, MemoryBackend, PathOram, RecursiveOram,
    TRUSTED_CHECKPOINT_HANDLE_BYTES, TrustedCheckpoint,
};
use rand::{RngCore, rngs::OsRng};
use sha2::{Digest, Sha256};
use std::{
    cell::Cell,
    fs,
    path::{Path, PathBuf},
    rc::Rc,
};

/// Copy of `RECURSIVE_TAG` in src/recursive/checkpoint.rs, which is private.
const RECURSIVE_TAG: &[u8; 8] = b"OBLRSNP1";
/// Magic of the exported handle, from `TrustedCheckpoint::to_secret_bytes`.
const HANDLE_TAG: &[u8; 8] = b"OBLTRST1";
const HEADER: usize = 32;
const HANDLE: usize = TRUSTED_CHECKPOINT_HANDLE_BYTES;

// Plaintext offsets for the baseline geometry: 8 blocks of 64 bytes, stash limit 128,
// one level, so the stash has min(128, 8) = 8 slots. Layout from the module comment in
// src/recursive/checkpoint.rs.
const BLOCKS_AT: usize = 0;
const BLOCK_BYTES_AT: usize = 8;
const STASH_LIMIT_AT: usize = 16;
const NONCE_AT: usize = 24 + 32;
const ROOT_VERSION_AT: usize = NONCE_AT + 8;
const MAX_STASH_AT: usize = ROOT_VERSION_AT + 8;
const STASH_COUNT_AT: usize = MAX_STASH_AT + 8;
const STASH_AT: usize = STASH_COUNT_AT + 8;
/// Address, leaf and a 64-byte payload.
const SLOT: usize = 4 + 4 + 64;
const TOP_AT: usize = STASH_AT + 8 * SLOT;

struct Directory(PathBuf);
impl Directory {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "oblivion-recursive-recovery-{}-{}",
            std::process::id(),
            OsRng.next_u64()
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}
impl Drop for Directory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Memory backend that counts writes. The counter outlives the backend, because
/// `restore` consumes it.
struct Counting {
    inner: MemoryBackend,
    writes: Rc<Cell<usize>>,
}
impl Counting {
    fn new() -> (Self, Rc<Cell<usize>>) {
        let writes = Rc::new(Cell::new(0));
        let backend = Self {
            inner: MemoryBackend::default(),
            writes: Rc::clone(&writes),
        };
        (backend, writes)
    }
}
impl Backend for Counting {
    fn read_bucket(&mut self, bucket: usize) -> Result<Vec<u8>, Error> {
        self.inner.read_bucket(bucket)
    }
    fn write_bucket(&mut self, bucket: usize, bytes: &[u8]) -> Result<(), Error> {
        self.writes.set(self.writes.get() + 1);
        self.inner.write_bucket(bucket, bytes)
    }
}

/// Memory backend that fails write number `fail_at` (0-based, counted over every write
/// it receives) and passes the others to the inner backend. The counter outlives the
/// backend, because `restore` consumes it.
struct FailingAt {
    inner: MemoryBackend,
    fail_at: usize,
    writes: Rc<Cell<usize>>,
}
impl Backend for FailingAt {
    fn read_bucket(&mut self, bucket: usize) -> Result<Vec<u8>, Error> {
        self.inner.read_bucket(bucket)
    }
    fn write_bucket(&mut self, bucket: usize, bytes: &[u8]) -> Result<(), Error> {
        let index = self.writes.get();
        self.writes.set(index + 1);
        if index == self.fail_at {
            return Err(Error::Backend("injected write failure".into()));
        }
        self.inner.write_bucket(bucket, bytes)
    }
}

fn word(value: u64) -> [u8; 8] {
    value.to_le_bytes()
}
fn half(value: u32) -> [u8; 4] {
    value.to_le_bytes()
}
fn set(plain: &mut [u8], at: usize, bytes: &[u8]) {
    plain[at..at + bytes.len()].copy_from_slice(bytes);
}

/// Decrypts the snapshot at `path` with the handle's key, applies `edit` to the
/// plaintext, and seals the result under a fresh test-only key. The header length is
/// updated to the edited plaintext. Returns the handle that matches the new file.
fn reseal(
    path: &Path,
    trusted: &TrustedCheckpoint,
    edit: impl FnOnce(&mut Vec<u8>),
) -> TrustedCheckpoint {
    let secret = trusted.to_secret_bytes();
    let key: [u8; 32] = secret[56..88].try_into().unwrap();
    let bytes = fs::read(path).unwrap();
    let mut header = bytes[..HEADER].to_vec();
    let cipher = ChaCha20Poly1305::new_from_slice(&key).unwrap();
    let mut plain = cipher
        .decrypt(
            Nonce::from_slice(&[0; 12]),
            Payload {
                msg: &bytes[HEADER..],
                aad: &header,
            },
        )
        .unwrap();
    edit(&mut plain);
    header[16..24].copy_from_slice(&word(plain.len() as u64));

    let mut new_key = [0; 32];
    OsRng.fill_bytes(&mut new_key);
    let cipher = ChaCha20Poly1305::new_from_slice(&new_key).unwrap();
    let sealed = cipher
        .encrypt(
            Nonce::from_slice(&[0; 12]),
            Payload {
                msg: &plain,
                aad: &header,
            },
        )
        .unwrap();
    let mut forged = header;
    forged.extend_from_slice(&sealed);
    fs::write(path, &forged).unwrap();

    let mut handle = [0; HANDLE];
    handle[..8].copy_from_slice(HANDLE_TAG);
    handle[8..16].copy_from_slice(&secret[8..16]);
    handle[16..24].copy_from_slice(&word(forged.len() as u64));
    handle[24..56].copy_from_slice(Sha256::digest(&forged).as_slice());
    handle[56..88].copy_from_slice(&new_key);
    TrustedCheckpoint::from_secret_bytes(&handle).unwrap()
}

/// A valid 8-block snapshot with two stash blocks, addresses 6 and 7, both at leaf 3.
/// The top map places them at leaf 3, and the tree is the untouched fresh tree.
fn baseline(directory: &Directory) -> (PathBuf, TrustedCheckpoint) {
    let mut store = RecursiveOram::new(8, 64, 128, MemoryBackend::default()).unwrap();
    let path = directory.path("baseline");
    let fresh = store.checkpoint(&path).unwrap();
    let trusted = reseal(&path, &fresh, |plain| {
        set(plain, MAX_STASH_AT, &word(2));
        set(plain, STASH_COUNT_AT, &word(2));
        for (slot, address) in [6_u32, 7].into_iter().enumerate() {
            let at = STASH_AT + slot * SLOT;
            set(plain, at, &half(address));
            set(plain, at + 4, &half(3));
            plain[at + 8..at + SLOT].fill(0x66 + 0x11 * slot as u8);
            set(plain, TOP_AT + 4 * address as usize, &half(3));
        }
    });
    (path, trusted)
}

// Plaintext offsets for N = 300, B = 64, stash limit 128: two levels. Level 0 has 128
// stash slots of 72 bytes and level 1 has 38 of 40 bytes. The top map has 38 entries.
// Lengths are from `plaintext_bytes` in src/recursive/checkpoint.rs.
const LEVEL1_AT: usize = 88;
const LEVEL1_KEY_AT: usize = LEVEL1_AT;
const LEVEL1_NONCE_AT: usize = LEVEL1_AT + 32;
const LEVEL1_ROOT_VERSION_AT: usize = LEVEL1_NONCE_AT + 8;
const LEVEL1_STASH_COUNT_AT: usize = LEVEL1_ROOT_VERSION_AT + 16;
const LEVEL0_KEY_AT: usize = 24;
const LEVEL1_STASH_AT: usize = 9_368;
const TOP300_AT: usize = 10_888;
const PLAINTEXT_300: usize = 376_584;
const AEAD_TAG_BYTES: usize = 16;

/// A fresh 300-block snapshot, re-sealed unchanged, so each case below changes one field.
/// Every top-map entry is unassigned, because the store has no writes.
fn baseline_300(directory: &Directory) -> (PathBuf, TrustedCheckpoint) {
    let mut store = RecursiveOram::new(300, 64, 128, MemoryBackend::default()).unwrap();
    let path = directory.path("baseline-300");
    let fresh = store.checkpoint(&path).unwrap();
    let trusted = reseal(&path, &fresh, |_| {});
    let bytes = fs::read(&path).unwrap();
    assert_eq!(bytes.len() - HEADER - AEAD_TAG_BYTES, PLAINTEXT_300);
    assert_eq!(&bytes[..8], RECURSIVE_TAG);
    (path, trusted)
}

/// Restores into a counting backend. Asserts that restore fails with an error that
/// `expected` accepts, and that no bucket was written.
fn assert_rejected(
    path: &Path,
    trusted: &TrustedCheckpoint,
    expected: impl FnOnce(&Error) -> bool,
) {
    let (backend, writes) = Counting::new();
    let before = writes.get();
    let error = match RecursiveOram::restore(path, trusted, backend) {
        Ok(_) => panic!("restore accepted a malformed snapshot"),
        Err(error) => error,
    };
    assert!(expected(&error), "unexpected error: {error:?}");
    assert_eq!(writes.get(), before, "a failed restore wrote buckets");
}

#[test]
fn checkpoint_then_restore_reproduces_reads() {
    let directory = Directory::new();
    let mut store = RecursiveOram::new(300, 64, 128, MemoryBackend::default()).unwrap();
    for address in 0..300 {
        store.write(address, &[address as u8; 64]).unwrap();
    }
    let checkpoint = store.checkpoint(directory.path("snapshot")).unwrap();
    assert_eq!(checkpoint.generation(), 1);
    // The live controller can continue. Restoring the older point must not reuse its
    // keys or nonces, even though writes happened after that checkpoint.
    store.write(0, &[99; 64]).unwrap();
    let mut restored = RecursiveOram::restore(
        directory.path("snapshot"),
        &checkpoint,
        MemoryBackend::default(),
    )
    .unwrap();
    for address in 0..300 {
        assert_eq!(restored.read(address).unwrap(), vec![address as u8; 64]);
    }
    restored.write(7, &[77; 64]).unwrap();
    restored.check_invariants().unwrap();
    let next = restored.checkpoint(directory.path("snapshot2")).unwrap();
    assert_eq!(next.generation(), 2);
    let mut again =
        RecursiveOram::restore(directory.path("snapshot2"), &next, MemoryBackend::default())
            .unwrap();
    assert_eq!(again.read(7).unwrap(), vec![77; 64]);
    assert_eq!(store.read(0).unwrap(), vec![99; 64]);
}

#[test]
fn trusted_handle_round_trips_and_is_redacted() {
    let directory = Directory::new();
    let mut store = RecursiveOram::new(8, 64, 128, MemoryBackend::default()).unwrap();
    store.write(3, &[55; 64]).unwrap();
    let trusted = store.checkpoint(directory.path("snapshot")).unwrap();
    assert_eq!(format!("{trusted:?}"), "TrustedCheckpoint([REDACTED])");
    let secret = trusted.to_secret_bytes();
    let parsed = TrustedCheckpoint::from_secret_bytes(secret.as_ref()).unwrap();
    assert_eq!(parsed.generation(), 1);
    assert_eq!(parsed.snapshot_digest(), trusted.snapshot_digest());
    let mut restored = RecursiveOram::restore(
        directory.path("snapshot"),
        &parsed,
        MemoryBackend::default(),
    )
    .unwrap();
    assert_eq!(restored.read(3).unwrap(), vec![55; 64]);
}

#[test]
fn handle_with_one_changed_byte_is_rejected() {
    let directory = Directory::new();
    let mut store = RecursiveOram::new(8, 64, 128, MemoryBackend::default()).unwrap();
    let trusted = store.checkpoint(directory.path("snapshot")).unwrap();
    let secret = trusted.to_secret_bytes();
    for at in 0..HANDLE {
        let mut bytes = secret.to_vec();
        bytes[at] ^= 1;
        match TrustedCheckpoint::from_secret_bytes(&bytes) {
            Err(_) => {}
            Ok(altered) => assert_rejected(&directory.path("snapshot"), &altered, |e| {
                matches!(e, Error::Authentication | Error::Integrity)
            }),
        }
    }
}

#[test]
fn snapshot_with_one_changed_byte_is_rejected() {
    let directory = Directory::new();
    let mut store = RecursiveOram::new(8, 64, 128, MemoryBackend::default()).unwrap();
    let trusted = store.checkpoint(directory.path("snapshot")).unwrap();
    let original = fs::read(directory.path("snapshot")).unwrap();
    let last = original.len() - 1;
    // The whole header, a stride through the body, and the final byte.
    let positions = (0..HEADER).chain((HEADER..last).step_by(97)).chain([last]);
    for at in positions {
        let mut bytes = original.clone();
        bytes[at] ^= 1;
        fs::write(directory.path("altered"), &bytes).unwrap();
        assert_rejected(&directory.path("altered"), &trusted, |e| {
            matches!(e, Error::Authentication)
        });
    }
}

#[test]
fn snapshot_of_wrong_length_is_rejected() {
    let directory = Directory::new();
    let mut store = RecursiveOram::new(8, 64, 128, MemoryBackend::default()).unwrap();
    let trusted = store.checkpoint(directory.path("snapshot")).unwrap();
    let original = fs::read(directory.path("snapshot")).unwrap();
    let truncated = original[..original.len() - 1].to_vec();
    let extended = [original.clone(), vec![0]].concat();
    for bytes in [truncated, extended, Vec::new()] {
        fs::write(directory.path("altered"), &bytes).unwrap();
        assert_rejected(&directory.path("altered"), &trusted, |e| {
            matches!(e, Error::Authentication)
        });
    }
}

#[test]
fn checkpoint_of_poisoned_store_writes_no_file() {
    let directory = Directory::new();
    let mut store = RecursiveOram::new(8, 64, 128, MemoryBackend::default()).unwrap();
    let mut sealed = store.backend_mut().read_bucket(14).unwrap();
    sealed[20] ^= 1;
    store.backend_mut().write_bucket(14, &sealed).unwrap();
    // The first attempt reads the damaged bucket and poisons the controller.
    assert!(matches!(
        store.checkpoint(directory.path("first")),
        Err(Error::Authentication)
    ));
    assert!(store.is_poisoned());
    assert!(matches!(
        store.checkpoint(directory.path("second")),
        Err(Error::Poisoned)
    ));
    assert!(!directory.path("first").exists());
    assert!(!directory.path("second").exists());
}

#[test]
fn forged_baseline_restores_with_its_stash_intact() {
    // Positive control: the re-sealing used by the malformed cases produces a snapshot
    // that is accepted when unchanged, so each rejection below comes from its one edit.
    let directory = Directory::new();
    let (path, trusted) = baseline(&directory);
    assert_eq!(&fs::read(&path).unwrap()[..8], RECURSIVE_TAG);
    // The counting backend must see writes on success, or the zero-write checks below
    // would pass vacuously.
    let (backend, writes) = Counting::new();
    let mut restored = RecursiveOram::restore(&path, &trusted, backend).unwrap();
    assert!(writes.get() > 0);
    assert_eq!(restored.read(6).unwrap(), vec![0x66; 64]);
    assert_eq!(restored.read(7).unwrap(), vec![0x77; 64]);
    assert_eq!(restored.read(0).unwrap(), vec![0; 64]);
    restored.check_invariants().unwrap();
}

#[test]
fn malformed_block_count_zero_is_rejected() {
    let directory = Directory::new();
    let (path, trusted) = baseline(&directory);
    let trusted = reseal(&path, &trusted, |plain| set(plain, BLOCKS_AT, &word(0)));
    assert_rejected(&path, &trusted, |e| matches!(e, Error::Configuration));
}

#[test]
fn malformed_block_count_max_is_rejected() {
    let directory = Directory::new();
    let (path, trusted) = baseline(&directory);
    let trusted = reseal(&path, &trusted, |plain| {
        set(plain, BLOCKS_AT, &word(u64::MAX))
    });
    assert_rejected(&path, &trusted, |e| matches!(e, Error::Configuration));
}

#[test]
fn malformed_wrong_block_size_is_rejected() {
    let directory = Directory::new();
    let (path, trusted) = baseline(&directory);
    let trusted = reseal(&path, &trusted, |plain| {
        set(plain, BLOCK_BYTES_AT, &word(32))
    });
    assert_rejected(&path, &trusted, |e| matches!(e, Error::Integrity));
}

#[test]
fn malformed_wrong_stash_limit_is_rejected() {
    let directory = Directory::new();
    let (path, trusted) = baseline(&directory);
    let trusted = reseal(&path, &trusted, |plain| {
        set(plain, STASH_LIMIT_AT, &word(4))
    });
    assert_rejected(&path, &trusted, |e| matches!(e, Error::Integrity));
}

#[test]
fn malformed_stash_count_above_limit_is_rejected() {
    let directory = Directory::new();
    let (path, trusted) = baseline(&directory);
    // Eight slots exist, min(stash limit, blocks), so a count of nine is over the limit.
    let trusted = reseal(&path, &trusted, |plain| {
        set(plain, STASH_COUNT_AT, &word(9))
    });
    assert_rejected(&path, &trusted, |e| matches!(e, Error::Integrity));
}

#[test]
fn malformed_stash_count_above_largest_stash_is_rejected() {
    let directory = Directory::new();
    let (path, trusted) = baseline(&directory);
    // Two blocks are stored but the recorded largest stash is one.
    let trusted = reseal(&path, &trusted, |plain| set(plain, MAX_STASH_AT, &word(1)));
    assert_rejected(&path, &trusted, |e| matches!(e, Error::Integrity));
}

#[test]
fn malformed_duplicate_stash_address_is_rejected() {
    let directory = Directory::new();
    let (path, trusted) = baseline(&directory);
    let trusted = reseal(&path, &trusted, |plain| {
        set(plain, STASH_AT + SLOT, &half(6))
    });
    assert_rejected(&path, &trusted, |e| matches!(e, Error::Integrity));
}

#[test]
fn malformed_out_of_range_stash_address_is_rejected() {
    let directory = Directory::new();
    let (path, trusted) = baseline(&directory);
    let trusted = reseal(&path, &trusted, |plain| {
        set(plain, STASH_AT + SLOT, &half(8))
    });
    assert_rejected(&path, &trusted, |e| matches!(e, Error::Integrity));
}

#[test]
fn malformed_nonzero_unused_stash_slot_is_rejected() {
    let directory = Directory::new();
    let (path, trusted) = baseline(&directory);
    // Slot 2 is unused. Its payload byte is the last word before the top map.
    let trusted = reseal(&path, &trusted, |plain| {
        plain[STASH_AT + 2 * SLOT + 8] = 1;
    });
    assert_rejected(&path, &trusted, |e| matches!(e, Error::Integrity));
}

#[test]
fn malformed_out_of_range_top_map_leaf_is_rejected() {
    let directory = Directory::new();
    let (path, trusted) = baseline(&directory);
    // Address 6 is at leaf 3, and eight leaves exist, so leaf 8 is out of range.
    let trusted = reseal(&path, &trusted, |plain| {
        set(plain, TOP_AT + 4 * 6, &half(8))
    });
    assert_rejected(&path, &trusted, |e| matches!(e, Error::Integrity));
}

#[test]
fn malformed_root_version_off_by_one_is_rejected() {
    let directory = Directory::new();
    let (path, trusted) = baseline(&directory);
    // The root bucket is sealed under version 0, so opening it with 1 fails.
    let trusted = reseal(&path, &trusted, |plain| {
        set(plain, ROOT_VERSION_AT, &word(1))
    });
    assert_rejected(&path, &trusted, |e| matches!(e, Error::Authentication));
}

#[test]
fn malformed_next_nonce_zero_is_rejected() {
    let directory = Directory::new();
    let (path, trusted) = baseline(&directory);
    let trusted = reseal(&path, &trusted, |plain| set(plain, NONCE_AT, &word(0)));
    assert_rejected(&path, &trusted, |e| matches!(e, Error::Integrity));
}

#[test]
fn malformed_one_trailing_byte_is_rejected() {
    let directory = Directory::new();
    let (path, trusted) = baseline(&directory);
    let trusted = reseal(&path, &trusted, |plain| plain.push(0));
    assert_rejected(&path, &trusted, |e| matches!(e, Error::Integrity));
}

#[test]
fn path_snapshot_is_rejected_by_recursive_restore_and_the_reverse() {
    let directory = Directory::new();
    let mut path_store =
        PathOram::new(Config::new(8, 64).unwrap(), MemoryBackend::default()).unwrap();
    let path_handle = path_store.checkpoint(directory.path("path")).unwrap();
    assert_rejected(&directory.path("path"), &path_handle, |e| {
        matches!(e, Error::Authentication)
    });

    let mut store = RecursiveOram::new(8, 64, 128, MemoryBackend::default()).unwrap();
    let recursive_handle = store.checkpoint(directory.path("recursive")).unwrap();
    let (backend, writes) = Counting::new();
    let before = writes.get();
    assert!(matches!(
        PathOram::restore(directory.path("recursive"), &recursive_handle, backend),
        Err(Error::Authentication)
    ));
    assert_eq!(writes.get(), before, "a failed restore wrote buckets");
}

#[test]
fn restore_write_failure_returns_no_controller_and_allows_retry() {
    let directory = Directory::new();
    let mut store = RecursiveOram::new(300, 64, 128, MemoryBackend::default()).unwrap();
    for address in 0..300 {
        store.write(address, &[address as u8; 64]).unwrap();
    }
    let trusted = store.checkpoint(directory.path("snapshot")).unwrap();
    // A successful restore writes each bucket once: 1,023 in the level 0 tree, then 127
    // in the level 1 tree. The failing indices below are taken from that order.
    let (backend, writes) = Counting::new();
    RecursiveOram::restore(directory.path("snapshot"), &trusted, backend).unwrap();
    assert_eq!(writes.get(), 1_150);
    for fail_at in [0, 1, 1_022, 1_023, 1_149] {
        let writes = Rc::new(Cell::new(0));
        let backend = FailingAt {
            inner: MemoryBackend::default(),
            fail_at,
            writes: Rc::clone(&writes),
        };
        let error = match RecursiveOram::restore(directory.path("snapshot"), &trusted, backend) {
            Ok(_) => panic!("restore succeeded although write {fail_at} failed"),
            Err(error) => error,
        };
        assert!(
            matches!(error, Error::Backend(_)),
            "write {fail_at}: unexpected error {error:?}"
        );
        assert_eq!(
            writes.get(),
            fail_at + 1,
            "write {fail_at}: restore kept writing after the failure"
        );
    }
    // The snapshot is unchanged, so a restore into a fresh backend returns the same contents.
    let mut restored = RecursiveOram::restore(
        directory.path("snapshot"),
        &trusted,
        MemoryBackend::default(),
    )
    .unwrap();
    for address in 0..300 {
        assert_eq!(restored.read(address).unwrap(), vec![address as u8; 64]);
    }
    restored.check_invariants().unwrap();
}

#[test]
fn forged_baseline_300_restores_with_a_map_level() {
    // Positive control for the N = 300 cases below: an unchanged re-seal is accepted, and
    // restore writes every bucket of both levels.
    let directory = Directory::new();
    let (path, trusted) = baseline_300(&directory);
    let (backend, writes) = Counting::new();
    let mut restored = RecursiveOram::restore(&path, &trusted, backend).unwrap();
    assert_eq!(writes.get(), 1_150);
    assert_eq!(restored.read(299).unwrap(), vec![0; 64]);
    restored.check_invariants().unwrap();
}

#[test]
fn malformed_300_level1_root_version_is_rejected() {
    let directory = Directory::new();
    let (path, trusted) = baseline_300(&directory);
    let trusted = reseal(&path, &trusted, |plain| {
        set(plain, LEVEL1_ROOT_VERSION_AT, &word(1))
    });
    assert_rejected(&path, &trusted, |e| matches!(e, Error::Integrity));
}

#[test]
fn malformed_300_level1_nonce_zero_is_rejected() {
    let directory = Directory::new();
    let (path, trusted) = baseline_300(&directory);
    let trusted = reseal(&path, &trusted, |plain| {
        set(plain, LEVEL1_NONCE_AT, &word(0))
    });
    assert_rejected(&path, &trusted, |e| matches!(e, Error::Integrity));
}

#[test]
fn malformed_300_level1_stash_count_above_slots_is_rejected() {
    let directory = Directory::new();
    let (path, trusted) = baseline_300(&directory);
    // Level 1 has min(128, 38) = 38 slots, so a count of 39 is over the slot count.
    let trusted = reseal(&path, &trusted, |plain| {
        set(plain, LEVEL1_STASH_COUNT_AT, &word(39))
    });
    assert_rejected(&path, &trusted, |e| matches!(e, Error::Integrity));
}

#[test]
fn malformed_300_level1_unused_stash_slot_is_rejected() {
    let directory = Directory::new();
    let (path, trusted) = baseline_300(&directory);
    // The store is fresh, so every level 1 slot is unused. Byte 8 of slot 0 is its payload.
    let trusted = reseal(&path, &trusted, |plain| {
        plain[LEVEL1_STASH_AT + 8] = 1;
    });
    assert_rejected(&path, &trusted, |e| matches!(e, Error::Integrity));
}

#[test]
fn malformed_300_top_map_leaf_past_level1_leaves_is_rejected() {
    let directory = Directory::new();
    let (path, trusted) = baseline_300(&directory);
    // Level 1 has 64 leaves, so leaf 64 is out of range.
    let trusted = reseal(&path, &trusted, |plain| set(plain, TOP300_AT, &half(64)));
    assert_rejected(&path, &trusted, |e| matches!(e, Error::Integrity));
}

#[test]
fn malformed_300_top_map_entry_without_block_is_rejected() {
    let directory = Directory::new();
    let (path, trusted) = baseline_300(&directory);
    // Entry 0 names leaf 3, but no level 1 block with address 0 exists.
    let trusted = reseal(&path, &trusted, |plain| set(plain, TOP300_AT, &half(3)));
    assert_rejected(&path, &trusted, |e| matches!(e, Error::Integrity));
}

#[test]
fn malformed_300_level_keys_swapped_is_rejected() {
    let directory = Directory::new();
    let (path, trusted) = baseline_300(&directory);
    let trusted = reseal(&path, &trusted, |plain| {
        for offset in 0..32 {
            plain.swap(LEVEL0_KEY_AT + offset, LEVEL1_KEY_AT + offset);
        }
    });
    assert_rejected(&path, &trusted, |e| matches!(e, Error::Authentication));
}
