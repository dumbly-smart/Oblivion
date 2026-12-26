# Signed registry records

`oblivion-registry` provides a fixed-format Ed25519 registry representation.
`Record::sign` authenticates a function ID, registry version, module digest,
encrypted-location digest, and resource class. `SignedRegistry::sign` validates
all records, requires unique increasing IDs and one version, hashes the ordered
records, and signs a catalog manifest. `VerifiedRegistry::verify` checks the
manifest signature, exact encoded length, record count bound, catalog digest,
record signatures, record order, and version consistency before exposing a
lookup API.

The wire format is a 124-byte manifest header followed by 160-byte records.
Records are suitable as fixed-size PIR values. Callers must compare the recovered
record ID with their requested function ID and check the module digest against
the module they load. The location digest is an authenticated identifier; this
crate does not fetch or encrypt modules.

To accept a new signed catalog, first call `VerifiedRegistry::verify` with a
verifying key provisioned through an authenticated trusted channel. Then call
`activate` with a `RegistryVersionAnchor` adapter that atomically advances a
durable, rollback-resistant version. A signature authenticates old catalogs as
well as new ones; the external anchor is what rejects rollback. An anchor error
must distinguish definite non-commit from an ambiguous result, and the caller
must reconcile ambiguous results before retrying.

This crate does not manage signing-key custody, key rotation, threshold
approval, remote publication, module fetching, or a monotonic anchor service.
The `oblivion-server` process loads a signed registry manifest at startup, verifies it, and checks its record count against the PIR dispatch table. Compile-time deployment pins are still checked in the process path.
Single-record inclusion proofs are a library component; see below.

## Inclusion proofs (library, not used by the runtime)

A client that receives one record can check it against a signed root without the
full catalog. `CatalogTree` builds the Merkle tree of a `VerifiedRegistry`.
`SignedCatalogRoot::sign(&registry, &key)` signs a root certificate whose version,
count, root and catalog digest all come from that verified registry.
`SignedCatalogRoot::verify` checks the certificate, and
`VerifiedRoot::verify_inclusion(expected_id, &record, &proof)` checks one record.

- Leaf: `SHA-256(0x00 || index as u32 BE || 160-byte record)`. The index is part of
  the leaf, so a record at another position does not verify.
- Node: `SHA-256(0x01 || left || right)`.
- An unpaired node is carried up unchanged, never duplicated.
- Depth is at most 16 for up to 65,536 records. A proof is `index (4 bytes BE)`
  followed by 32-byte siblings. Its length is checked before any allocation, and
  its sibling count must match the tree shape for the signed count exactly.
- Root certificate (152 bytes): magic `OBLROOT1`, catalog version (u64 BE), record
  count (u32 BE), 4 reserved zero bytes, Merkle root (32 bytes), catalog digest
  (32 bytes, the SHA-256 that the manifest signs), and an Ed25519 signature over
  `"oblivion/registry/root/v1" || version || count || root || digest`. The domain
  string differs from the manifest's, so a manifest signature does not verify as a
  root, and the magic and length differ too.
- The prover chooses the position. `verify_inclusion` therefore takes the ID the
  caller asked for and rejects any other. A successful check proves that the record
  is at that position. It does not prove that no other record exists.

Privacy: a proof reveals the record's position, and its length reveals the depth of
the path. Any private retrieval must hide both, for example with a fixed-size padded
proof carried inside the retrieved record.

This is a library component. The runtime verifies the full catalog, and this path
does not use proofs. Key custody, root publication and the rollback anchor are
still outside this crate. The certificate binds the catalog digest, so a client that
holds an anchored digest can compare it. The signature alone does not show that the
catalog is the latest one; that needs the rollback anchor.

Ed25519 operations use RustCrypto's `ed25519-dalek`; verification calls its
strict verification method. See the [crate API documentation](https://docs.rs/ed25519-dalek/latest/ed25519_dalek/).
