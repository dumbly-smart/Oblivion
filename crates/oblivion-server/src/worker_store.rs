//! The worker's ORAM store, selected once at startup by `OBLIVION_ORAM_STORE`.
//!
//! The setting is trusted deployment configuration. Changing it is not a migration:
//! a snapshot written by one store does not restore as the other.
use crate::Result;
use oblivion_exec::BlockStorage;
#[cfg(unix)]
use oblivion_store::TrustedCheckpoint;
use oblivion_store::{
    Config, Error, MemoryBackend, PathOram, RECURSIVE_DEFAULT_STASH_LIMIT, RecursiveOram,
};
use std::ffi::OsStr;
#[cfg(unix)]
use std::path::Path;

pub(crate) const ORAM_STORE_ENV: &str = "OBLIVION_ORAM_STORE";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum StoreKind {
    Path,
    Recursive,
}

impl StoreKind {
    /// Parses the value of `OBLIVION_ORAM_STORE`. An unset variable or `path` selects
    /// `PathOram`; `recursive` selects `RecursiveOram`. Any other value, including an
    /// empty or non-Unicode one, is an error.
    pub(crate) fn parse(setting: Option<&OsStr>) -> Result<Self> {
        match setting {
            None => Ok(Self::Path),
            Some(value) if value == "path" => Ok(Self::Path),
            Some(value) if value == "recursive" => Ok(Self::Recursive),
            Some(_) => {
                Err(format!("{ORAM_STORE_ENV} must be unset, \"path\" or \"recursive\"").into())
            }
        }
    }
}

pub(crate) enum WorkerStore {
    Path(PathOram<MemoryBackend>),
    Recursive(RecursiveOram<MemoryBackend>),
}

impl WorkerStore {
    pub(crate) fn new(kind: StoreKind, config: Config) -> std::result::Result<Self, Error> {
        let backend = MemoryBackend::default();
        match kind {
            StoreKind::Path => PathOram::new(config, backend).map(Self::Path),
            StoreKind::Recursive => RecursiveOram::new(
                config.blocks(),
                config.block_bytes(),
                RECURSIVE_DEFAULT_STASH_LIMIT,
                backend,
            )
            .map(Self::Recursive),
        }
    }

    /// Restores a snapshot written by the same kind of store. One written by the other
    /// kind fails with `Error::Authentication`.
    #[cfg(unix)]
    pub(crate) fn restore(
        kind: StoreKind,
        path: &Path,
        trusted: &TrustedCheckpoint,
    ) -> std::result::Result<Self, Error> {
        let backend = MemoryBackend::default();
        match kind {
            StoreKind::Path => PathOram::restore(path, trusted, backend).map(Self::Path),
            StoreKind::Recursive => {
                RecursiveOram::restore(path, trusted, backend).map(Self::Recursive)
            }
        }
    }

    #[cfg(unix)]
    pub(crate) fn checkpoint(
        &mut self,
        path: &Path,
    ) -> std::result::Result<TrustedCheckpoint, Error> {
        match self {
            Self::Path(store) => store.checkpoint(path),
            Self::Recursive(store) => store.checkpoint(path),
        }
    }

    pub(crate) fn backend_mut(&mut self) -> &mut MemoryBackend {
        match self {
            Self::Path(store) => store.backend_mut(),
            Self::Recursive(store) => store.backend_mut(),
        }
    }
}

impl BlockStorage for WorkerStore {
    fn block_bytes(&self) -> usize {
        match self {
            Self::Path(store) => BlockStorage::block_bytes(store),
            Self::Recursive(store) => BlockStorage::block_bytes(store),
        }
    }
    fn blocks(&self) -> usize {
        match self {
            Self::Path(store) => BlockStorage::blocks(store),
            Self::Recursive(store) => BlockStorage::blocks(store),
        }
    }
    fn read(&mut self, address: usize) -> wasmtime::Result<Vec<u8>> {
        match self {
            Self::Path(store) => BlockStorage::read(store, address),
            Self::Recursive(store) => BlockStorage::read(store, address),
        }
    }
    fn write(&mut self, address: usize, data: &[u8]) -> wasmtime::Result<()> {
        match self {
            Self::Path(store) => BlockStorage::write(store, address, data),
            Self::Recursive(store) => BlockStorage::write(store, address, data),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oram_store_setting_parses() {
        assert_eq!(StoreKind::parse(None).unwrap(), StoreKind::Path);
        assert_eq!(
            StoreKind::parse(Some(OsStr::new("path"))).unwrap(),
            StoreKind::Path
        );
        assert_eq!(
            StoreKind::parse(Some(OsStr::new("recursive"))).unwrap(),
            StoreKind::Recursive
        );
        for value in ["", "Recursive", "pathoram"] {
            assert!(
                StoreKind::parse(Some(OsStr::new(value))).is_err(),
                "{value:?}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn snapshots_restore_only_as_the_store_kind_that_wrote_them() {
        let directory = std::env::temp_dir().join(format!(
            "oblivion-worker-store-{:032x}",
            rand::random::<u128>()
        ));
        std::fs::create_dir(&directory).unwrap();
        for (kind, other) in [
            (StoreKind::Path, StoreKind::Recursive),
            (StoreKind::Recursive, StoreKind::Path),
        ] {
            let mut store = WorkerStore::new(kind, Config::new(8, 64).unwrap()).unwrap();
            assert_eq!((store.blocks(), store.block_bytes()), (8, 64));
            store.write(3, &[7; 64]).unwrap();
            let path = directory.join(format!("{kind:?}.snapshot"));
            let trusted = store.checkpoint(&path).unwrap();
            assert!(matches!(
                WorkerStore::restore(other, &path, &trusted),
                Err(Error::Authentication)
            ));
            let mut restored = WorkerStore::restore(kind, &path, &trusted).unwrap();
            assert_eq!(restored.read(3).unwrap(), [7; 64]);
        }
        std::fs::remove_dir_all(directory).unwrap();
    }
}
