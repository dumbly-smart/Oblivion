//! Client-filtered deletions for the constrained-GGM index.
//!
//! The encrypted posting is the existing `u64`. Bit 63 is the operation (1 =
//! delete); bits 0 to 62 are the document identifier. Search folds postings in
//! counter order, so the last operation for each identifier wins. The server is
//! unchanged and stores every update. See `docs/SSE_DELETION_DESIGN.md` for the
//! leakage statement and claim limits. This is not a simulation proof.

use std::collections::BTreeMap;

use crate::{
    Client, DocumentId, Error, IndexId, Limits, SearchRequest, SearchResponse, SearchSnapshot,
    UpdateRequest,
};

const OPERATION_DELETE: u64 = 1 << 63;

/// Largest identifier a deletable index accepts. Bit 63 carries the operation.
pub const MAX_DOCUMENT_ID: DocumentId = (1 << 63) - 1;

/// Client for an index with add and delete operations.
///
/// This type is distinct from [`Client`]. A deletable index is never opened
/// with the legacy client; the two formats are not interchangeable.
pub struct DeletableClient {
    inner: Client,
}

impl DeletableClient {
    pub fn new(limits: Limits) -> Result<Self, Error> {
        Ok(Self {
            inner: Client::new(limits)?,
        })
    }

    pub fn index_id(&self) -> IndexId {
        self.inner.index_id()
    }

    fn check_id(id: DocumentId) -> Result<(), Error> {
        if id > MAX_DOCUMENT_ID {
            return Err(Error::IdOutOfRange);
        }
        Ok(())
    }

    /// Prepare an add. An identifier of 2^63 or more is rejected and the
    /// client state is unchanged.
    pub fn prepare_add(&mut self, keyword: &[u8], id: DocumentId) -> Result<UpdateRequest, Error> {
        Self::check_id(id)?;
        self.inner.prepare_add(keyword, id)
    }

    /// Prepare a delete. Deleting an identifier that was never added is a
    /// no-op at search time.
    pub fn prepare_delete(
        &mut self,
        keyword: &[u8],
        id: DocumentId,
    ) -> Result<UpdateRequest, Error> {
        Self::check_id(id)?;
        self.inner.prepare_add(keyword, id | OPERATION_DELETE)
    }

    pub fn retry_pending(&self) -> Result<UpdateRequest, Error> {
        self.inner.retry_pending()
    }

    pub fn finish_update(&mut self, address: crate::Address) -> Result<(), Error> {
        self.inner.finish_add(address)
    }

    pub fn prepare_search(&self, keyword: &[u8]) -> Result<(SearchSnapshot, SearchRequest), Error> {
        self.inner.prepare_search(keyword)
    }

    /// Return the sorted identifiers that are live after folding every
    /// operation in counter order. The last operation for each identifier wins.
    pub fn finish_search(
        &self,
        snapshot: &SearchSnapshot,
        response: SearchResponse,
    ) -> Result<Vec<DocumentId>, Error> {
        let raw = self.inner.finish_search(snapshot, response)?;
        Ok(fold_operations(&raw))
    }
}

fn fold_operations(raw: &[u64]) -> Vec<DocumentId> {
    let mut live: BTreeMap<DocumentId, bool> = BTreeMap::new();
    for &value in raw {
        let id = value & MAX_DOCUMENT_ID;
        let deleted = value & OPERATION_DELETE != 0;
        live.insert(id, !deleted);
    }
    live.into_iter()
        .filter_map(|(id, alive)| alive.then_some(id))
        .collect()
}
