//! Bounded Merkle inclusion proofs for a verified registry catalog.
//!
//! Library only. The runtime already verifies the full catalog and does not use these
//! proofs. Encoding:
//!
//! - Leaf: `SHA-256(0x00 || index as u32 BE || record bytes)`. The leaf binds the
//!   position, so the same record at another position has a different leaf.
//! - Node: `SHA-256(0x01 || left || right)`.
//! - Odd nodes are carried up unchanged, never duplicated, so two catalogs of
//!   different length cannot share a root through duplication.
//! - Depth is `ceil(log2(count))`, at most [`MAX_DEPTH`] for `count <= MAX_RECORDS`.
//! - The signed root is a separate format with its own domain string. It binds the
//!   catalog version, the record count, the Merkle root and the catalog digest that the
//!   manifest signs. A client that holds an anchored digest can therefore compare it.
//!   A proof made for another count has a different root, so it is rejected.
//!
//! Privacy: a proof reveals the record's position and, through its length, the depth of
//! the path. Any private retrieval of a record must hide both (for example, a fixed-size
//! padded proof carried inside the retrieved record).
//!
//! The root signature is checked with the key the caller provides. The caller must use
//! the registry authority's key, as for catalog manifests.

use crate::{Error, MAX_RECORDS, RECORD_BYTES, Record, VerifiedRegistry};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};

/// Largest possible proof depth for a catalog of at most `MAX_RECORDS` records.
pub const MAX_DEPTH: usize = 16;
/// Largest possible inclusion proof encoding: index plus `MAX_DEPTH` siblings.
pub const MAX_PROOF_BYTES: usize = 4 + MAX_DEPTH * 32;

const ROOT_DOMAIN: &[u8] = b"oblivion/registry/root/v1";
const ROOT_MAGIC: &[u8; 8] = b"OBLROOT1";
/// Encoded signed root: magic, version, count, reserved, root, catalog digest, signature.
pub const ROOT_BYTES: usize = 8 + 8 + 4 + 4 + 32 + 32 + 64;
const LEAF_PREFIX: u8 = 0x00;
const NODE_PREFIX: u8 = 0x01;

/// The Merkle tree of a verified catalog. Stores only hashes.
pub struct CatalogTree {
    levels: Vec<Vec<[u8; 32]>>,
}

/// An inclusion proof: the record's position and the sibling hashes on its path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InclusionProof {
    index: u32,
    siblings: Vec<[u8; 32]>,
}

/// A signed root certificate for one catalog version.
pub struct SignedCatalogRoot;

/// A root whose signature has been checked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedRoot {
    version: u64,
    count: u32,
    root: [u8; 32],
    catalog_digest: [u8; 32],
}

impl VerifiedRegistry {
    /// Builds the inclusion tree of this verified catalog, in record order.
    pub fn catalog_tree(&self) -> Result<CatalogTree, Error> {
        CatalogTree::from_records(&self.records)
    }
}

impl CatalogTree {
    fn from_records(records: &[Record]) -> Result<Self, Error> {
        if records.is_empty() || records.len() > MAX_RECORDS {
            return Err(Error::RecordCount);
        }
        let leaves: Vec<[u8; 32]> = records
            .iter()
            .enumerate()
            .map(|(index, record)| leaf_hash(index as u32, &record.to_bytes()))
            .collect();
        let mut levels = vec![leaves];
        while levels.last().is_some_and(|level| level.len() > 1) {
            let current = levels.last().expect("non-empty by loop condition");
            let mut next = Vec::with_capacity(current.len().div_ceil(2));
            for pair in current.chunks(2) {
                match pair {
                    [left, right] => next.push(node_hash(left, right)),
                    [carried] => next.push(*carried),
                    _ => return Err(Error::Malformed),
                }
            }
            levels.push(next);
        }
        Ok(Self { levels })
    }

    pub fn count(&self) -> usize {
        self.levels[0].len()
    }

    pub fn root(&self) -> [u8; 32] {
        self.levels.last().expect("at least one level")[0]
    }

    /// Returns the proof for position `index`.
    pub fn prove(&self, index: usize) -> Result<InclusionProof, Error> {
        if index >= self.count() {
            return Err(Error::Inclusion);
        }
        let mut siblings = Vec::with_capacity(MAX_DEPTH);
        let mut position = index;
        for level in &self.levels[..self.levels.len() - 1] {
            if let Some(sibling) = sibling_position(position, level.len()) {
                siblings.push(level[sibling]);
            }
            position /= 2;
        }
        Ok(InclusionProof {
            index: u32::try_from(index).map_err(|_| Error::Inclusion)?,
            siblings,
        })
    }
}

impl InclusionProof {
    pub fn index(&self) -> u32 {
        self.index
    }

    pub fn siblings(&self) -> &[[u8; 32]] {
        &self.siblings
    }

    /// Encodes the proof as `index (4 bytes, BE) || siblings (32 bytes each)`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(4 + 32 * self.siblings.len());
        bytes.extend_from_slice(&self.index.to_be_bytes());
        for sibling in &self.siblings {
            bytes.extend_from_slice(sibling);
        }
        bytes
    }

    /// Decodes a proof. The length is checked before any allocation.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() < 4 || bytes.len() > MAX_PROOF_BYTES || !(bytes.len() - 4).is_multiple_of(32)
        {
            return Err(Error::Malformed);
        }
        let index = u32::from_be_bytes(bytes[..4].try_into().map_err(|_| Error::Malformed)?);
        let (chunks, remainder) = bytes[4..].as_chunks::<32>();
        if !remainder.is_empty() {
            return Err(Error::Malformed);
        }
        Ok(Self {
            index,
            siblings: chunks.to_vec(),
        })
    }
}

impl SignedCatalogRoot {
    /// Signs the root of a verified catalog. The version, count, Merkle root and catalog
    /// digest all come from `registry`, so the signature cannot describe another tree.
    /// `key` must be the registry authority's key.
    pub fn sign(registry: &VerifiedRegistry, key: &SigningKey) -> Result<Vec<u8>, Error> {
        let tree = registry.catalog_tree()?;
        let count = u32::try_from(tree.count()).map_err(|_| Error::RecordCount)?;
        let version = registry.version();
        let root = tree.root();
        let digest = *registry.catalog_digest();
        let signature = key
            .sign(&root_message(version, count, &root, &digest))
            .to_bytes();
        let mut encoded = Vec::with_capacity(ROOT_BYTES);
        encoded.extend_from_slice(ROOT_MAGIC);
        encoded.extend_from_slice(&version.to_be_bytes());
        encoded.extend_from_slice(&count.to_be_bytes());
        encoded.extend_from_slice(&[0; 4]);
        encoded.extend_from_slice(&root);
        encoded.extend_from_slice(&digest);
        encoded.extend_from_slice(&signature);
        Ok(encoded)
    }

    /// Verifies a signed root. Manifest bytes and other formats are rejected by their
    /// magic and length, and a signature over the manifest message does not verify here.
    pub fn verify(encoded: &[u8], key: &VerifyingKey) -> Result<VerifiedRoot, Error> {
        if encoded.len() != ROOT_BYTES || &encoded[..8] != ROOT_MAGIC || encoded[20..24] != [0; 4] {
            return Err(Error::Malformed);
        }
        let version = u64::from_be_bytes(encoded[8..16].try_into().map_err(|_| Error::Malformed)?);
        let count = u32::from_be_bytes(encoded[16..20].try_into().map_err(|_| Error::Malformed)?);
        if version == 0 || count == 0 || count as usize > MAX_RECORDS {
            return Err(Error::RecordCount);
        }
        let root: [u8; 32] = encoded[24..56].try_into().map_err(|_| Error::Malformed)?;
        let catalog_digest: [u8; 32] = encoded[56..88].try_into().map_err(|_| Error::Malformed)?;
        let signature =
            Signature::from_bytes(encoded[88..152].try_into().map_err(|_| Error::Malformed)?);
        key.verify_strict(
            &root_message(version, count, &root, &catalog_digest),
            &signature,
        )
        .map_err(|_| Error::Signature)?;
        Ok(VerifiedRoot {
            version,
            count,
            root,
            catalog_digest,
        })
    }
}

impl VerifiedRoot {
    pub fn version(&self) -> u64 {
        self.version
    }

    pub fn count(&self) -> u32 {
        self.count
    }

    pub fn root(&self) -> &[u8; 32] {
        &self.root
    }

    /// The catalog digest that the manifest signs (SHA-256 of the ordered record bytes).
    pub fn catalog_digest(&self) -> &[u8; 32] {
        &self.catalog_digest
    }

    /// Checks that `record` is the record with `expected_id`, at `proof.index()`, in the
    /// catalog this root commits to. The prover chooses the index, so the caller must
    /// pass the ID it asked for. This proves position, not absence.
    pub fn verify_inclusion(
        &self,
        expected_id: u32,
        record: &Record,
        proof: &InclusionProof,
    ) -> Result<(), Error> {
        if record.id() != expected_id
            || proof.index >= self.count
            || proof.siblings.len() > MAX_DEPTH
        {
            return Err(Error::Inclusion);
        }
        if record.version() != self.version {
            return Err(Error::VersionMismatch);
        }
        let mut hash = leaf_hash(proof.index, &record.to_bytes());
        let mut position = proof.index as usize;
        let mut width = self.count as usize;
        let mut used = 0;
        while width > 1 {
            if let Some(sibling) = sibling_position(position, width) {
                let sibling_hash = proof.siblings.get(used).ok_or(Error::Inclusion)?;
                hash = if sibling < position {
                    node_hash(sibling_hash, &hash)
                } else {
                    node_hash(&hash, sibling_hash)
                };
                used += 1;
            }
            position /= 2;
            width = width.div_ceil(2);
        }
        if used != proof.siblings.len() || hash != self.root {
            return Err(Error::Inclusion);
        }
        Ok(())
    }
}

/// The sibling position of `position` within a level of `width` nodes, if it has one.
/// An odd last node has no sibling; it is carried up.
fn sibling_position(position: usize, width: usize) -> Option<usize> {
    if position % 2 == 1 {
        Some(position - 1)
    } else if position + 1 < width {
        Some(position + 1)
    } else {
        None
    }
}

fn leaf_hash(index: u32, record: &[u8; RECORD_BYTES]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update([LEAF_PREFIX]);
    hasher.update(index.to_be_bytes());
    hasher.update(record);
    hasher.finalize().into()
}

fn node_hash(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update([NODE_PREFIX]);
    hasher.update(left);
    hasher.update(right);
    hasher.finalize().into()
}

fn root_message(version: u64, count: u32, root: &[u8; 32], catalog_digest: &[u8; 32]) -> Vec<u8> {
    let mut message = Vec::with_capacity(ROOT_DOMAIN.len() + 8 + 4 + 32 + 32);
    message.extend_from_slice(ROOT_DOMAIN);
    message.extend_from_slice(&version.to_be_bytes());
    message.extend_from_slice(&count.to_be_bytes());
    message.extend_from_slice(root);
    message.extend_from_slice(catalog_digest);
    message
}
