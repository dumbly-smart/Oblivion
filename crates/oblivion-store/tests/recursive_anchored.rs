//! Anchored checkpoint tests for the recursive position-map store. They mirror the
//! `PathOram` anchor tests in `recovery.rs`.

use oblivion_store::{
    CheckpointAnchor, CheckpointAnchorRecord, Error, MemoryBackend, RecursiveOram,
    TrustedCheckpoint,
};
use rand::{RngCore, rngs::OsRng};
use std::{fs, path::PathBuf};

type Store = RecursiveOram<MemoryBackend>;

struct Directory(PathBuf);
impl Directory {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "oblivion-recursive-anchored-{}-{}",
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

/// How the next compare-and-swap with a matching generation fails.
#[derive(Clone, Copy)]
enum Fault {
    /// Definitely not committed.
    Refused,
    /// The result is unknown to the caller. `committed` says what really happened.
    Unknown { committed: bool },
}

/// The in-memory anchor of `recovery.rs`, with its two faults and call counters.
#[derive(Default)]
struct MemoryAnchor {
    record: Option<CheckpointAnchorRecord>,
    fault: Option<Fault>,
    loads: usize,
    swaps: usize,
}
impl MemoryAnchor {
    fn state(&self) -> Option<(String, Vec<u8>)> {
        let record = self.record.as_ref()?;
        Some((
            record.snapshot_id().to_owned(),
            record.secret_handle().to_vec(),
        ))
    }
}
impl CheckpointAnchor for MemoryAnchor {
    fn load(&mut self) -> Result<Option<CheckpointAnchorRecord>, Error> {
        self.loads += 1;
        self.record
            .as_ref()
            .map(|record| CheckpointAnchorRecord::new(record.snapshot_id(), record.secret_handle()))
            .transpose()
    }

    fn compare_and_swap(
        &mut self,
        expected_generation: Option<u64>,
        next_record: CheckpointAnchorRecord,
    ) -> Result<(), Error> {
        self.swaps += 1;
        let current_generation = self.record.as_ref().map(CheckpointAnchorRecord::generation);
        if current_generation != expected_generation {
            return Err(Error::AnchorConflict);
        }
        match self.fault.take() {
            Some(Fault::Refused) => return Err(Error::AnchorConflict),
            Some(Fault::Unknown { committed }) => {
                if committed {
                    self.record = Some(next_record);
                }
                return Err(Error::AnchorCommitUnknown);
            }
            None => self.record = Some(next_record),
        }
        Ok(())
    }
}

fn store(blocks: usize) -> Store {
    RecursiveOram::new(blocks, 64, 128, MemoryBackend::default()).unwrap()
}

/// Restores from what the anchor holds, as a restarted controller would.
fn restore_latest(directory: &Directory, anchor: &mut MemoryAnchor) -> Store {
    let record = anchor.load().unwrap().unwrap();
    let trusted = TrustedCheckpoint::from_secret_bytes(record.secret_handle()).unwrap();
    RecursiveOram::restore(
        directory.path(record.snapshot_id()),
        &trusted,
        MemoryBackend::default(),
    )
    .unwrap()
}

#[test]
fn recursive_anchored_first_publish_succeeds() {
    let directory = Directory::new();
    let mut store = store(8);
    let mut anchor = MemoryAnchor::default();
    for generation in 1..=2 {
        let name = format!("snapshot-{generation}");
        let trusted = store
            .checkpoint_anchored(directory.path(&name), &name, &mut anchor)
            .unwrap();
        assert_eq!(trusted.generation(), generation);
        assert!(directory.path(&name).exists());
        assert_eq!(
            anchor.state().unwrap(),
            (name, trusted.to_secret_bytes().to_vec())
        );
    }
}

#[test]
fn recursive_anchored_invalid_snapshot_id_is_rejected() {
    let directory = Directory::new();
    let mut store = store(8);
    let mut anchor = MemoryAnchor::default();
    let result = store.checkpoint_anchored(directory.path("invalid"), "../snapshot", &mut anchor);
    assert!(matches!(result, Err(Error::Configuration)), "{result:?}");
    assert!(!directory.path("invalid").exists());
    assert_eq!((anchor.loads, anchor.swaps), (0, 0));
    assert!(!store.is_poisoned());
}

#[test]
fn recursive_anchored_stale_writer_conflicts() {
    let directory = Directory::new();
    let mut current = store(8);
    let mut anchor = MemoryAnchor::default();
    current
        .checkpoint_anchored(directory.path("snapshot-1"), "snapshot-1", &mut anchor)
        .unwrap();
    // One stale writer is a generation behind, the other never published.
    let behind = restore_latest(&directory, &mut anchor);
    current
        .checkpoint_anchored(directory.path("snapshot-2"), "snapshot-2", &mut anchor)
        .unwrap();
    let anchored = anchor.state();
    let swaps = anchor.swaps;

    for mut stale in [behind, store(8)] {
        stale.backend_mut().take_trace();
        let result = stale.checkpoint_anchored(directory.path("stale"), "stale", &mut anchor);
        assert!(matches!(result, Err(Error::AnchorConflict)), "{result:?}");
        assert!(!directory.path("stale").exists());
        assert!(stale.backend_mut().take_trace().is_empty());
        assert!(!stale.is_poisoned());
        assert!(anchor.state() == anchored);
        assert_eq!(anchor.swaps, swaps);
    }

    // The current writer is not affected.
    let third = current
        .checkpoint_anchored(directory.path("snapshot-3"), "snapshot-3", &mut anchor)
        .unwrap();
    assert_eq!(third.generation(), 3);
}

#[test]
fn recursive_anchored_definite_non_commit_allows_retry() {
    let directory = Directory::new();
    let mut store = store(8);
    let mut anchor = MemoryAnchor::default();
    // Refused as the first generation, then with one already anchored.
    for generation in 1..=2 {
        store.write(3, &[generation as u8; 64]).unwrap();
        let before = anchor.state();
        anchor.fault = Some(Fault::Refused);
        let orphan = format!("orphan-{generation}");
        let result = store.checkpoint_anchored(directory.path(&orphan), &orphan, &mut anchor);
        assert!(matches!(result, Err(Error::AnchorConflict)), "{result:?}");
        assert!(!store.is_poisoned());
        assert!(anchor.state() == before);

        let name = format!("snapshot-{generation}");
        let retried = store
            .checkpoint_anchored(directory.path(&name), &name, &mut anchor)
            .unwrap();
        assert_eq!(retried.generation(), generation);
        let mut restored = restore_latest(&directory, &mut anchor);
        assert_eq!(restored.read(3).unwrap(), [generation as u8; 64]);
    }
}

#[test]
fn recursive_anchored_indeterminate_commit_poisons() {
    for committed in [false, true] {
        let directory = Directory::new();
        let mut store = store(8);
        store.write(0, &[1; 64]).unwrap();
        let mut anchor = MemoryAnchor {
            fault: Some(Fault::Unknown { committed }),
            ..MemoryAnchor::default()
        };
        let result = store.checkpoint_anchored(directory.path("snapshot"), "snapshot", &mut anchor);
        assert!(
            matches!(result, Err(Error::AnchorCommitUnknown)),
            "{result:?}"
        );

        assert!(store.is_poisoned());
        assert!(matches!(store.read(0), Err(Error::Poisoned)));
        assert!(matches!(store.write(0, &[2; 64]), Err(Error::Poisoned)));
        let result = store.checkpoint(directory.path("later"));
        assert!(matches!(result, Err(Error::Poisoned)), "{result:?}");
        // The generation check comes before the poison check, as in `PathOram`. The local
        // generation is 1 here, so an anchor without the commit is reported as a conflict.
        let anchored = anchor.state();
        let result = store.checkpoint_anchored(directory.path("later"), "later", &mut anchor);
        if committed {
            assert!(matches!(result, Err(Error::Poisoned)), "{result:?}");
        } else {
            assert!(matches!(result, Err(Error::AnchorConflict)), "{result:?}");
        }
        assert!(!directory.path("later").exists());
        assert!(anchor.state() == anchored);
        assert_eq!(anchor.swaps, 1);

        // Reloading the anchor settles it: a commit that happened can be restored.
        assert_eq!(anchor.record.is_some(), committed);
        if committed {
            let mut restored = restore_latest(&directory, &mut anchor);
            assert_eq!(restored.read(0).unwrap(), [1; 64]);
            let next = restored
                .checkpoint_anchored(directory.path("next"), "next", &mut anchor)
                .unwrap();
            assert_eq!(next.generation(), 2);
        }
    }
}

#[test]
fn recursive_anchored_restore_reproduces_state() {
    // Without and with a map level.
    for blocks in [8, 300] {
        let directory = Directory::new();
        let mut store = store(blocks);
        let mut anchor = MemoryAnchor::default();
        let value = |address: usize| [(address % 255) as u8 + 1; 64];
        // The last block stays unwritten.
        for address in 0..blocks - 1 {
            store.write(address, &value(address)).unwrap();
        }
        store
            .checkpoint_anchored(directory.path("snapshot-1"), "snapshot-1", &mut anchor)
            .unwrap();
        // Lost with the old controller.
        store.write(0, &[0xEE; 64]).unwrap();

        let mut restored = restore_latest(&directory, &mut anchor);
        restored.check_invariants().unwrap();
        for address in 0..blocks - 1 {
            assert_eq!(restored.read(address).unwrap(), value(address));
        }
        assert_eq!(restored.read(blocks - 1).unwrap(), [0; 64]);

        // The restored controller holds the anchored generation, so it can go on.
        let next = restored
            .checkpoint_anchored(directory.path("snapshot-2"), "snapshot-2", &mut anchor)
            .unwrap();
        assert_eq!(next.generation(), 2);
    }
}
