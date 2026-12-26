//! Shared snapshot objects for remote durable workers.
//!
//! Objects are immutable and append-only while workers are running. The
//! witness-protected checkpoint handle authenticates the selected object when
//! `PathOram::restore` opens the private copy produced here.

use oblivion_store::MAX_SNAPSHOT_BYTES;
use rand::{RngCore, rngs::OsRng};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read},
    path::{Component, Path, PathBuf},
};

const MAX_SNAPSHOT_ID_BYTES: usize = 96;
const TEMPORARY_SUFFIX_BYTES: usize = 16;
const COPY_BUFFER_BYTES: usize = 64 * 1024;

#[derive(Clone, Debug)]
pub(crate) struct SnapshotStore {
    root: PathBuf,
    directory: PathBuf,
}

impl SnapshotStore {
    /// Open a pre-provisioned, per-slot shared snapshot directory.
    pub(crate) fn open_shared(root: &Path, slot: &str) -> io::Result<Self> {
        if !root.is_absolute() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "shared snapshot root must be an absolute path",
            ));
        }
        if !valid_slot(slot) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "anchor slot is not a valid shared snapshot namespace",
            ));
        }
        require_real_directory(root, "shared snapshot root")?;
        let root = fs::canonicalize(root)?;
        let directory = root.join(format!("slot-{slot}"));
        require_real_directory(&directory, "shared snapshot slot directory")?;
        let directory = fs::canonicalize(directory)?;
        if !directory.starts_with(&root) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "shared snapshot slot directory escapes its root",
            ));
        }
        Ok(Self { root, directory })
    }

    /// Return whether a canonical private worker path overlaps either shared
    /// boundary directory. The caller supplies a canonical path.
    pub(crate) fn overlaps_path(&self, path: &Path) -> bool {
        path.starts_with(&self.root)
            || self.root.starts_with(path)
            || path.starts_with(&self.directory)
            || self.directory.starts_with(path)
    }

    /// Reject a proposed private worker state path that overlaps shared
    /// storage before the caller creates it or changes any permissions.
    pub(crate) fn ensure_private_state_path(&self, path: &Path) -> io::Result<()> {
        let prospective = canonicalize_prospective_path(path)?;
        if self.overlaps_path(&prospective) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "shared snapshot directory must not overlap the private worker state directory",
            ));
        }
        Ok(())
    }

    pub(crate) fn object_path(&self, snapshot_id: &str) -> io::Result<PathBuf> {
        if !valid_snapshot_id(snapshot_id) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid snapshot identifier",
            ));
        }
        Ok(self.directory.join(format!("{snapshot_id}.snapshot")))
    }

    /// Copy and publish a complete staged snapshot without replacing an
    /// existing object. Shared snapshots are deliberately never deleted by a
    /// worker: a delayed old lease holder cannot safely prune newer objects.
    pub(crate) fn publish(&self, snapshot_id: &str, staged: &Path) -> io::Result<PathBuf> {
        let target = self.object_path(snapshot_id)?;
        let staged_file = open_regular_file(staged)?;
        let staged_length = staged_file.metadata()?.len();
        if staged_length == 0 || staged_length > MAX_SNAPSHOT_BYTES as u64 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "staged snapshot has an invalid size",
            ));
        }

        let (temporary, mut target_file) = create_unique_file(&self.directory, "publish", "tmp")?;
        let mut guard = TemporaryFile::new(temporary.clone());
        let copied = copy_bounded(staged_file, &mut target_file, staged_length)?;
        if copied != staged_length {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "staged snapshot changed while being copied",
            ));
        }
        target_file.sync_all()?;
        drop(target_file);

        match fs::hard_link(&temporary, &target) {
            Ok(()) => {
                // The link creates the final name atomically and without
                // replacing an existing object on the same filesystem.
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                let existing = open_regular_file(&target)?;
                if existing.metadata()?.len() != staged_length
                    || !same_contents(open_regular_file(staged)?, existing)?
                {
                    return Err(io::Error::new(
                        io::ErrorKind::AlreadyExists,
                        "snapshot identifier already names different contents",
                    ));
                }
            }
            Err(error) => return Err(error),
        }
        fs::remove_file(&temporary)?;
        guard.disarm();
        File::open(&self.directory)?.sync_all()?;
        Ok(target)
    }

    /// Copy an exact shared object into a private, mode-restricted staging
    /// file. The caller still must authenticate it with the witness handle.
    pub(crate) fn copy_to_private_staging(
        &self,
        snapshot_id: &str,
        staging_directory: &Path,
    ) -> io::Result<PathBuf> {
        let object = self.object_path(snapshot_id)?;
        let source = open_regular_file(&object)?;
        let expected_length = source.metadata()?.len();
        if expected_length == 0 || expected_length > MAX_SNAPSHOT_BYTES as u64 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "shared snapshot has an invalid size",
            ));
        }
        let (staged_path, mut staged_file) =
            create_unique_file(staging_directory, "restore", "snapshot")?;
        let mut guard = TemporaryFile::new(staged_path.clone());
        let copied = copy_bounded(source, &mut staged_file, expected_length)?;
        if copied != expected_length {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "shared snapshot changed while being copied",
            ));
        }
        staged_file.sync_all()?;
        drop(staged_file);
        guard.disarm();
        Ok(staged_path)
    }

    pub(crate) fn has_any_objects(&self) -> io::Result<bool> {
        fs::read_dir(&self.directory)?
            .next()
            .transpose()
            .map(|entry| entry.is_some())
    }
}

fn canonicalize_prospective_path(path: &Path) -> io::Result<PathBuf> {
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };
    let mut resolved = PathBuf::new();
    for component in absolute.components() {
        match component {
            Component::RootDir | Component::Prefix(_) => resolved.push(component.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                resolved.pop();
            }
            Component::Normal(part) => {
                let candidate = resolved.join(part);
                match fs::symlink_metadata(&candidate) {
                    Ok(_) => resolved = fs::canonicalize(candidate)?,
                    Err(error) if error.kind() == io::ErrorKind::NotFound => {
                        resolved.push(part);
                    }
                    Err(error) => return Err(error),
                }
            }
        }
    }
    Ok(resolved)
}

fn valid_slot(slot: &str) -> bool {
    (1..=128).contains(&slot.len())
        && slot
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

fn valid_snapshot_id(snapshot_id: &str) -> bool {
    !snapshot_id.is_empty()
        && snapshot_id.len() <= MAX_SNAPSHOT_ID_BYTES
        && snapshot_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

fn require_real_directory(path: &Path, description: &str) -> io::Result<()> {
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.is_dir() || metadata.file_type().is_symlink() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{description} must be a real directory"),
        ));
    }
    Ok(())
}

fn open_regular_file(path: &Path) -> io::Result<File> {
    let before = fs::symlink_metadata(path)?;
    if !before.is_file() || before.file_type().is_symlink() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "snapshot object must be a regular non-symlink file",
        ));
    }
    let file = File::open(path)?;
    let opened = file.metadata()?;
    if !opened.is_file() || !same_file(&before, &opened) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "snapshot object changed while opening",
        ));
    }
    Ok(file)
}

#[cfg(unix)]
fn same_file(before: &fs::Metadata, opened: &fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    before.dev() == opened.dev() && before.ino() == opened.ino()
}

#[cfg(not(unix))]
fn same_file(before: &fs::Metadata, opened: &fs::Metadata) -> bool {
    before.len() == opened.len() && before.is_file() && opened.is_file()
}

fn create_unique_file(
    directory: &Path,
    purpose: &str,
    extension: &str,
) -> io::Result<(PathBuf, File)> {
    for _ in 0..8 {
        let mut suffix = [0; TEMPORARY_SUFFIX_BYTES];
        OsRng
            .try_fill_bytes(&mut suffix)
            .map_err(|_| io::Error::other("operating-system randomness unavailable"))?;
        let suffix = suffix
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        let path = directory.join(format!(".{purpose}-{suffix}.{extension}"));
        let mut options = OpenOptions::new();
        options.write(true).read(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        match options.open(&path) {
            Ok(file) => return Ok((path, file)),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "could not allocate a unique snapshot staging file",
    ))
}

fn copy_bounded(mut source: File, target: &mut File, expected_length: u64) -> io::Result<u64> {
    let limit = (MAX_SNAPSHOT_BYTES as u64).saturating_add(1);
    let mut limited = (&mut source).take(limit);
    let copied = io::copy(&mut limited, target)?;
    if copied != expected_length || copied > MAX_SNAPSHOT_BYTES as u64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "snapshot length does not match its bounded metadata",
        ));
    }
    Ok(copied)
}

fn same_contents(mut left: File, mut right: File) -> io::Result<bool> {
    let mut left_buffer = [0; COPY_BUFFER_BYTES];
    let mut right_buffer = [0; COPY_BUFFER_BYTES];
    loop {
        let left_count = left.read(&mut left_buffer)?;
        let right_count = right.read(&mut right_buffer)?;
        if left_count != right_count || left_buffer[..left_count] != right_buffer[..right_count] {
            return Ok(false);
        }
        if left_count == 0 {
            return Ok(true);
        }
    }
}

struct TemporaryFile {
    path: PathBuf,
    armed: bool,
}

impl TemporaryFile {
    fn new(path: PathBuf) -> Self {
        Self { path, armed: true }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for TemporaryFile {
    fn drop(&mut self) {
        if self.armed {
            let _ = fs::remove_file(&self.path);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT_DIRECTORY: AtomicU64 = AtomicU64::new(0);

    struct TestDirectory(PathBuf);

    impl TestDirectory {
        fn new() -> Self {
            let suffix = NEXT_DIRECTORY.fetch_add(1, Ordering::Relaxed);
            let base = std::env::var_os("OBLIVION_TEST_TEMP_ROOT")
                .map(PathBuf::from)
                .unwrap_or_else(std::env::temp_dir);
            fs::create_dir_all(&base).unwrap();
            let path = base.join(format!(
                "oblivion-shared-snapshot-{}-{suffix}",
                std::process::id()
            ));
            fs::create_dir(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for TestDirectory {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn store(root: &Path, slot: &str) -> SnapshotStore {
        let directory = root.join(format!("slot-{slot}"));
        fs::create_dir(&directory).unwrap();
        SnapshotStore::open_shared(root, slot).unwrap()
    }

    #[test]
    fn shared_publication_does_not_overwrite_a_different_object() {
        let root = TestDirectory::new();
        let store = store(&root.0, "server-state-v1");
        let first = root.0.join("first.snapshot");
        let second = root.0.join("second.snapshot");
        fs::write(&first, b"encrypted snapshot one").unwrap();
        fs::write(&second, b"encrypted snapshot two").unwrap();

        let published = store.publish("snap-fixed", &first).unwrap();
        let conflict = store.publish("snap-fixed", &second);

        assert_eq!(fs::read(&published).unwrap(), b"encrypted snapshot one");
        assert_eq!(conflict.unwrap_err().kind(), io::ErrorKind::AlreadyExists);
    }

    #[test]
    fn matching_publication_is_idempotent_and_ids_are_confined() {
        let root = TestDirectory::new();
        let store = store(&root.0, "server-state-v1");
        let staged = root.0.join("staged.snapshot");
        fs::write(&staged, b"same encrypted bytes").unwrap();

        let first = store.publish("snap-same", &staged).unwrap();
        let second = store.publish("snap-same", &staged).unwrap();

        assert_eq!(first, second);
        assert!(store.object_path("../outside").is_err());
        assert!(store.object_path(".").is_err());
    }

    #[test]
    fn slots_are_isolated_and_shared_directories_must_be_preprovisioned() {
        let root = TestDirectory::new();
        let first = store(&root.0, "one");
        let second = store(&root.0, "two");
        let first_object = first.object_path("snap-one").unwrap();
        let second_object = second.object_path("snap-two").unwrap();
        let first_directory = first_object.parent().unwrap();
        let second_directory = second_object.parent().unwrap();
        assert_ne!(first_directory, second_directory);
        assert_eq!(first_directory.file_name().unwrap(), "slot-one");
        assert_eq!(second_directory.file_name().unwrap(), "slot-two");

        assert!(SnapshotStore::open_shared(&root.0, "missing").is_err());
        assert!(SnapshotStore::open_shared(Path::new("relative"), "one").is_err());
    }

    #[cfg(unix)]
    #[test]
    fn shared_root_and_slot_directories_cannot_be_symlinks() {
        use std::os::unix::fs::symlink;

        let root = TestDirectory::new();
        let real_root = root.0.join("real-root");
        fs::create_dir(&real_root).unwrap();
        fs::create_dir(real_root.join("slot-real")).unwrap();
        let root_link = root.0.join("root-link");
        symlink(&real_root, &root_link).unwrap();
        assert!(SnapshotStore::open_shared(&root_link, "real").is_err());

        let slot_link = root.0.join("slot-link");
        fs::create_dir(&slot_link).unwrap();
        symlink(real_root.join("slot-real"), slot_link.join("slot-alias")).unwrap();
        assert!(SnapshotStore::open_shared(&slot_link, "alias").is_err());
    }

    #[test]
    fn shared_root_containing_private_worker_state_is_detected_as_overlap() {
        let parent = TestDirectory::new();
        let shared_root = parent.0.join("shared-root");
        fs::create_dir(&shared_root).unwrap();
        let shared = store(&shared_root, "server-state-v1");
        let worker_state = shared_root.join("worker-state");
        fs::create_dir(&worker_state).unwrap();

        assert!(shared.overlaps_path(&fs::canonicalize(&worker_state).unwrap()));
        assert!(shared.overlaps_path(&fs::canonicalize(&shared_root).unwrap()));
    }

    #[test]
    fn overlap_preflight_rejects_missing_nested_path_without_creating_it() {
        #[cfg(unix)]
        use std::os::unix::fs::PermissionsExt;

        let parent = TestDirectory::new();
        let shared_root = parent.0.join("shared-root");
        fs::create_dir(&shared_root).unwrap();
        let shared = store(&shared_root, "server-state-v1");
        let nested_state = shared_root.join("worker/new/state");
        let root_mode = fs::metadata(&shared_root).unwrap().permissions().mode();

        assert!(shared.ensure_private_state_path(&nested_state).is_err());

        assert!(!shared_root.join("worker").exists());
        assert_eq!(
            fs::metadata(&shared_root).unwrap().permissions().mode(),
            root_mode
        );
    }

    #[cfg(unix)]
    #[test]
    fn overlap_preflight_resolves_symlink_alias_without_creating_nested_path() {
        use std::os::unix::fs::symlink;

        let parent = TestDirectory::new();
        let shared_root = parent.0.join("shared-root");
        fs::create_dir(&shared_root).unwrap();
        let shared = store(&shared_root, "server-state-v1");
        let alias = parent.0.join("shared-alias");
        symlink(&shared_root, &alias).unwrap();
        let nested_state = alias.join("worker/new/state");

        assert!(shared.ensure_private_state_path(&nested_state).is_err());

        assert!(!shared_root.join("worker").exists());
    }

    #[cfg(unix)]
    #[test]
    fn shared_restore_rejects_a_symlinked_object() {
        use std::os::unix::fs::symlink;

        let root = TestDirectory::new();
        let store = store(&root.0, "server-state-v1");
        let staged = root.0.join("staged.snapshot");
        fs::write(&staged, b"encrypted snapshot").unwrap();
        let published = store.publish("snap-real", &staged).unwrap();
        let alias = store.object_path("snap-alias").unwrap();
        symlink(published, &alias).unwrap();
        let private_dir = root.0.join("private");
        fs::create_dir(&private_dir).unwrap();

        let result = store.copy_to_private_staging("snap-alias", &private_dir);

        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn private_copy_restores_only_the_snapshot_authenticated_by_its_handle() {
        use oblivion_store::{Config, MemoryBackend, PathOram};

        let root = TestDirectory::new();
        let store = store(&root.0, "server-state-v1");
        let private_dir = root.0.join("private");
        fs::create_dir(&private_dir).unwrap();
        let staged = private_dir.join("checkpoint.snapshot");
        let mut oram =
            PathOram::new(Config::new(8, 64).unwrap(), MemoryBackend::default()).unwrap();
        let mut block = vec![0; 64];
        block[..4].copy_from_slice(b"data");
        oram.write(0, &block).unwrap();
        let trusted = oram.checkpoint(&staged).unwrap();
        let published = store.publish("snap-authenticated", &staged).unwrap();

        let private_copy = store
            .copy_to_private_staging("snap-authenticated", &private_dir)
            .unwrap();
        let mut restored =
            PathOram::restore(&private_copy, &trusted, MemoryBackend::default()).unwrap();
        assert_eq!(restored.read(0).unwrap(), block);
        fs::remove_file(private_copy).unwrap();

        let mut tampered = fs::read(&published).unwrap();
        tampered[0] ^= 0x80;
        fs::write(&published, tampered).unwrap();
        let private_copy = store
            .copy_to_private_staging("snap-authenticated", &private_dir)
            .unwrap();
        assert!(PathOram::restore(&private_copy, &trusted, MemoryBackend::default()).is_err());
        fs::remove_file(private_copy).unwrap();

        fs::remove_file(&published).unwrap();
        assert_eq!(
            store
                .copy_to_private_staging("snap-authenticated", &private_dir)
                .unwrap_err()
                .kind(),
            io::ErrorKind::NotFound
        );
    }
}
