//! Tests for bounded catalog inclusion proofs. Design: crates/oblivion-registry/src/inclusion.rs.

use ed25519_dalek::{SigningKey, VerifyingKey};
use oblivion_registry::{
    CatalogTree, Error, InclusionProof, MAX_DEPTH, MAX_PROOF_BYTES, Record, SignedCatalogRoot,
    SignedRegistry, VerifiedRegistry, VerifiedRoot,
};
use sha2::{Digest, Sha256};

const VERSION: u64 = 7;

fn signing_key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn record(key: &SigningKey, id: u32, version: u64, tag: u8) -> Record {
    Record::sign(id, version, [tag; 32], [tag.wrapping_add(1); 32], 1, key).unwrap()
}

/// Records with IDs 0..count, strictly increasing, all at `version`.
fn records(key: &SigningKey, count: u32, version: u64) -> Vec<Record> {
    (0..count)
        .map(|id| record(key, id, version, id as u8 + 1))
        .collect()
}

/// Returns the signed manifest bytes and the verified catalog.
fn catalog(key: &SigningKey, count: u32, version: u64) -> (Vec<u8>, VerifiedRegistry) {
    let encoded = SignedRegistry::sign(version, records(key, count, version), key).unwrap();
    let verified = VerifiedRegistry::verify(&encoded, &key.verifying_key()).unwrap();
    (encoded, verified)
}

/// Signs the root of `registry` and verifies it with the same key.
fn root_for(key: &SigningKey, registry: &VerifiedRegistry) -> (CatalogTree, VerifiedRoot) {
    let encoded = SignedCatalogRoot::sign(registry, key).unwrap();
    let tree = registry.catalog_tree().unwrap();
    let verified = SignedCatalogRoot::verify(&encoded, &key.verifying_key()).unwrap();
    (tree, verified)
}

struct Setup {
    key: SigningKey,
    tree: CatalogTree,
    root: VerifiedRoot,
    records: Vec<Record>,
}

fn setup(count: u32) -> Setup {
    let key = signing_key(9);
    let (_, registry) = catalog(&key, count, VERSION);
    let (tree, root) = root_for(&key, &registry);
    Setup {
        records: records(&key, count, VERSION),
        key,
        tree,
        root,
    }
}

#[test]
fn every_index_verifies_for_sizes_one_two_three_five_eight() {
    for count in [1_u32, 2, 3, 5, 8] {
        let s = setup(count);
        for index in 0..count {
            let proof = s.tree.prove(index as usize).unwrap();
            s.root
                .verify_inclusion(index, &s.records[index as usize], &proof)
                .unwrap_or_else(|e| panic!("size {count} index {index}: {e:?}"));
        }
    }
}

#[test]
fn odd_and_non_power_of_two_sizes_verify() {
    for count in [7_u32, 9, 13, 16, 17] {
        let s = setup(count);
        for index in 0..count {
            let proof = s.tree.prove(index as usize).unwrap();
            assert!(
                s.root
                    .verify_inclusion(index, &s.records[index as usize], &proof)
                    .is_ok(),
                "size {count} index {index}"
            );
        }
    }
}

#[test]
fn proof_length_follows_the_tree_depth() {
    let s = setup(16);
    let proof = s.tree.prove(5).unwrap();
    assert_eq!(proof.siblings().len(), 4);
    assert!(proof.siblings().len() <= MAX_DEPTH);
}

#[test]
fn wrong_index_is_rejected() {
    let s = setup(5);
    let proof = s.tree.prove(2).unwrap();
    // The same record and siblings, presented at another position.
    let mut bytes = proof.to_bytes();
    bytes[..4].copy_from_slice(&3_u32.to_be_bytes());
    let moved = InclusionProof::from_bytes(&bytes).unwrap();
    assert_eq!(
        s.root.verify_inclusion(2, &s.records[2], &moved),
        Err(Error::Inclusion)
    );
}

#[test]
fn wrong_record_is_rejected() {
    let s = setup(5);
    let proof = s.tree.prove(1).unwrap();
    let other = record(&s.key, 1, VERSION, 200);
    assert_eq!(
        s.root.verify_inclusion(1, &other, &proof),
        Err(Error::Inclusion)
    );
}

#[test]
fn wrong_expected_id_is_rejected() {
    // The prover chooses the position. The caller must check the ID it asked for.
    let s = setup(5);
    let proof = s.tree.prove(1).unwrap();
    assert_eq!(
        s.root.verify_inclusion(4, &s.records[1], &proof),
        Err(Error::Inclusion)
    );
}

#[test]
fn wrong_sibling_is_rejected() {
    let s = setup(8);
    let proof = s.tree.prove(4).unwrap();
    let mut bytes = proof.to_bytes();
    bytes[10] ^= 1;
    let tampered = InclusionProof::from_bytes(&bytes).unwrap();
    assert_eq!(
        s.root.verify_inclusion(4, &s.records[4], &tampered),
        Err(Error::Inclusion)
    );
}

#[test]
fn missing_and_extra_siblings_are_rejected() {
    let s = setup(8);
    let proof = s.tree.prove(6).unwrap();
    let mut short = proof.to_bytes();
    short.truncate(short.len() - 32);
    let short = InclusionProof::from_bytes(&short).unwrap();
    assert_eq!(
        s.root.verify_inclusion(6, &s.records[6], &short),
        Err(Error::Inclusion)
    );

    let mut long = proof.to_bytes();
    long.extend_from_slice(&[0; 32]);
    let long = InclusionProof::from_bytes(&long).unwrap();
    assert_eq!(
        s.root.verify_inclusion(6, &s.records[6], &long),
        Err(Error::Inclusion)
    );
}

#[test]
fn wrong_count_is_rejected_when_the_sibling_shape_matches() {
    // Index 0 has the same number of siblings in an 8-record and a 7-record catalog.
    // The root hash still differs, so a proof from one must not verify against the other.
    let key = signing_key(9);
    let (_, eight) = catalog(&key, 8, VERSION);
    let tree8 = eight.catalog_tree().unwrap();
    let (_, seven) = catalog(&key, 7, VERSION);
    let (_, root7) = root_for(&key, &seven);
    let proof = tree8.prove(0).unwrap();
    assert_eq!(proof.siblings().len(), 3);
    assert_eq!(
        root7.verify_inclusion(0, &records(&key, 8, VERSION)[0], &proof),
        Err(Error::Inclusion)
    );
}

#[test]
fn index_at_or_beyond_the_count_is_rejected() {
    let s = setup(3);
    assert_eq!(s.tree.prove(3).err(), Some(Error::Inclusion));
    let mut bytes = s.tree.prove(2).unwrap().to_bytes();
    bytes[..4].copy_from_slice(&3_u32.to_be_bytes());
    let beyond = InclusionProof::from_bytes(&bytes).unwrap();
    assert_eq!(
        s.root.verify_inclusion(2, &s.records[2], &beyond),
        Err(Error::Inclusion)
    );
}

#[test]
fn wrong_version_is_rejected() {
    let s = setup(4);
    let proof = s.tree.prove(0).unwrap();
    let stale = record(&s.key, 0, VERSION + 1, 1);
    assert_eq!(
        s.root.verify_inclusion(0, &stale, &proof),
        Err(Error::VersionMismatch)
    );
}

#[test]
fn root_with_altered_version_fails_signature() {
    let key = signing_key(9);
    let (_, registry) = catalog(&key, 4, VERSION);
    let mut encoded = SignedCatalogRoot::sign(&registry, &key).unwrap();
    encoded[15] ^= 1; // low byte of the version field
    assert_eq!(
        SignedCatalogRoot::verify(&encoded, &key.verifying_key()),
        Err(Error::Signature)
    );
}

#[test]
fn root_with_wrong_key_is_rejected() {
    let key = signing_key(9);
    let (_, registry) = catalog(&key, 4, VERSION);
    let encoded = SignedCatalogRoot::sign(&registry, &key).unwrap();
    let other: VerifyingKey = signing_key(10).verifying_key();
    assert_eq!(
        SignedCatalogRoot::verify(&encoded, &other),
        Err(Error::Signature)
    );
}

#[test]
fn root_with_altered_root_hash_is_rejected() {
    let key = signing_key(9);
    let (_, registry) = catalog(&key, 4, VERSION);
    let mut encoded = SignedCatalogRoot::sign(&registry, &key).unwrap();
    encoded[30] ^= 1;
    assert_eq!(
        SignedCatalogRoot::verify(&encoded, &key.verifying_key()),
        Err(Error::Signature)
    );
}

#[test]
fn root_with_altered_catalog_digest_is_rejected() {
    let key = signing_key(9);
    let (_, registry) = catalog(&key, 4, VERSION);
    let mut encoded = SignedCatalogRoot::sign(&registry, &key).unwrap();
    encoded[70] ^= 1; // inside the catalog digest field
    assert_eq!(
        SignedCatalogRoot::verify(&encoded, &key.verifying_key()),
        Err(Error::Signature)
    );
}

#[test]
fn verified_root_exposes_the_manifest_digest() {
    let key = signing_key(9);
    let (_, registry) = catalog(&key, 4, VERSION);
    let (_, root) = root_for(&key, &registry);
    assert_eq!(root.catalog_digest(), registry.catalog_digest());
    assert_eq!(root.version(), VERSION);
    assert_eq!(root.count(), 4);
}

#[test]
fn oversized_or_misaligned_proofs_are_rejected_before_allocation() {
    let too_long = vec![0_u8; MAX_PROOF_BYTES + 32];
    assert_eq!(
        InclusionProof::from_bytes(&too_long).err(),
        Some(Error::Malformed)
    );
    let not_aligned = vec![0_u8; 4 + 33];
    assert_eq!(
        InclusionProof::from_bytes(&not_aligned).err(),
        Some(Error::Malformed)
    );
    let too_short = vec![0_u8; 3];
    assert_eq!(
        InclusionProof::from_bytes(&too_short).err(),
        Some(Error::Malformed)
    );
}

#[test]
fn signature_reused_from_the_manifest_is_rejected() {
    // Build a root certificate that reuses the manifest's digest and signature. The root
    // message has a different domain, so the signature must not verify.
    let key = signing_key(9);
    let encoded = SignedRegistry::sign(VERSION, records(&key, 2, VERSION), &key).unwrap();
    let mut forged = Vec::new();
    forged.extend_from_slice(b"OBLROOT1");
    forged.extend_from_slice(&VERSION.to_be_bytes());
    forged.extend_from_slice(&2_u32.to_be_bytes());
    forged.extend_from_slice(&[0; 4]);
    forged.extend_from_slice(&encoded[28..60]); // manifest digest as the root
    forged.extend_from_slice(&encoded[28..60]); // and as the catalog digest
    forged.extend_from_slice(&encoded[60..124]); // manifest signature
    assert_eq!(
        SignedCatalogRoot::verify(&forged, &key.verifying_key()),
        Err(Error::Signature)
    );
}

#[test]
fn signed_formats_cannot_be_confused() {
    let key = signing_key(9);
    let registry_bytes = SignedRegistry::sign(VERSION, records(&key, 2, VERSION), &key).unwrap();
    // A manifest is not a root certificate.
    assert_eq!(
        SignedCatalogRoot::verify(&registry_bytes, &key.verifying_key()).err(),
        Some(Error::Malformed)
    );
    // A root certificate is not a manifest.
    let registry = VerifiedRegistry::verify(&registry_bytes, &key.verifying_key()).unwrap();
    let root_bytes = SignedCatalogRoot::sign(&registry, &key).unwrap();
    assert_eq!(
        VerifiedRegistry::verify(&root_bytes, &key.verifying_key()).err(),
        Some(Error::Malformed)
    );
}

#[test]
fn zero_version_and_empty_count_are_rejected() {
    let key = signing_key(9);
    let mut bytes = vec![0_u8; 152];
    bytes[..8].copy_from_slice(b"OBLROOT1");
    // version 0 with count 1
    bytes[16..20].copy_from_slice(&1_u32.to_be_bytes());
    assert_eq!(
        SignedCatalogRoot::verify(&bytes, &key.verifying_key()).err(),
        Some(Error::RecordCount)
    );
    // version 1 with count 0
    bytes[8..16].copy_from_slice(&1_u64.to_be_bytes());
    bytes[16..20].copy_from_slice(&0_u32.to_be_bytes());
    assert_eq!(
        SignedCatalogRoot::verify(&bytes, &key.verifying_key()).err(),
        Some(Error::RecordCount)
    );
}

#[test]
fn two_leaf_root_matches_the_hand_computed_value() {
    // root = H(0x01 || H(0x00 || 0u32 || r0) || H(0x00 || 1u32 || r1))
    let key = signing_key(9);
    let (_, registry) = catalog(&key, 2, VERSION);
    let tree = registry.catalog_tree().unwrap();
    let r0 = record(&key, 0, VERSION, 1).to_bytes();
    let r1 = record(&key, 1, VERSION, 2).to_bytes();
    let leaf = |index: u32, bytes: &[u8]| -> [u8; 32] {
        let mut h = Sha256::new();
        h.update([0x00]);
        h.update(index.to_be_bytes());
        h.update(bytes);
        h.finalize().into()
    };
    let mut h = Sha256::new();
    h.update([0x01]);
    h.update(leaf(0, &r0));
    h.update(leaf(1, &r1));
    let expected: [u8; 32] = h.finalize().into();
    assert_eq!(tree.root(), expected);
}
