# Client-filtered deletion for the constrained-GGM SSE index

Status: design and implementation plan, dated 2026-12-26. The library
operations and oracle test are described in the implementation sections below.
Nothing here has been reviewed by an independent cryptographer, and no simulation
proof exists.

## Construction

The append-only index already stores one encrypted `u64` per posting. Deletion
reuses that slot. The generic construction is the one in Bost, Minaud and
Ohrimenko, CCS 2017 (BMO17), section 4.3: an update is an encrypted
(operation, identifier) pair, and the client removes deleted identifiers when it
filters search results.

Fixed decisions:

- **Encoding.** Bit 63 of the encrypted `u64` is the operation: 1 means delete,
  0 means add. Bits 0 to 62 hold the document identifier. Identifiers of 2^63 or
  more are rejected before any client state changes (`Error::IdOutOfRange`).
- **Type separation.** `DeletableClient` wraps a private, freshly keyed `Client`.
  This is an API boundary, not cryptographic domain separation: KDF labels,
  associated data and wire version are shared. It has no persistence, migration
  or keyword rotation, so only epoch 0 is used. Before persistence is added,
  deletable indexes must get distinct KDF labels, associated data and a journal
  format tag. Existing add-only indexes keep their format and do not gain
  deletion.
- **Resolution.** Search folds the postings in counter order. Epochs are
  ascending, and within an epoch counters ascend. For each identifier the last
  operation wins. Deleting an absent identifier is a no-op.
- **No server cleanup.** The server stores every update, add and delete alike.
  Search cost stays proportional to all updates for the keyword, not to live
  documents.
- **Capacity.** Deletions consume posting and keyword limits in the same way as
  additions. Updates, not live documents, count toward capacity. A full index
  rejects deletions as well as additions.

## Leakage

This section lists what the construction reveals. It is a design statement. An
implementation test does not establish it.

Revealed by the update protocol to the server:

- the order, number and timing of updates;
- the ciphertext length, which is the same for adds and deletes, by construction;
- client or connection identity, index identity and storage growth;
- exact retries, which repeat the same bytes.

Revealed by a search for one keyword:

- a stable search tag, which reveals repeated searches, including searches for
  keywords with no updates;
- the times and number of all updates for that keyword, including deletions;
- the exact stored updates that match, their order, and how many were added
  since the previous search;
- constraint seeds, which let the server recompute those addresses later;
- the total volume, including deletions and updates that cancel each other.

If the application fetches documents, the fetches reveal the live IDs, their
number, and the changes between searches.

Without document fetches or other side information, the construction is not
intended to reveal which updates are deletions or how many results are live.
Fetches can reveal both: if one update separates two searches and an ID
disappears, that update was its deletion. Workload timing may also identify
deletions, for example deletions that follow additions by a fixed lag. Phase S4
tests that possibility empirically and does not assume it away.

## Wording

The implementation and its documents must use this claim and no stronger one:

> Follows the basic generic scheme B(Σ) of BMO17 section 4.3 (Algorithm 1),
> storing the operation in the index's own encrypted posting. It does not
> implement the cleanup variant B′(Σ). Against an honest-but-curious server,
> leakage is intended to fall within Type-II (update-pattern) backward privacy,
> plus search repetition. This is conditional on HMAC-SHA-256 and HKDF as PRFs,
> SHA-256 address derivation modeled as a random oracle, ChaCha20-Poly1305
> security, and correct, non-rolled-back client state. There is no simulation
> proof or independent review. A search reveals the times and number of all
> updates for the keyword, including deletions. It does not directly label
> deletions, but document fetches or workload timing may identify them. Nothing
> is erased from the server: deleted postings remain stored and decryptable with
> the client keys.

Do not write "is backward private", "provides Type-II backward privacy", or
"deleted from the server".

## Citation note

The CCS 2018 Mitra paper (DOI 10.1145/3243734.3243833) is now listed by the ACM
as a notice of removal dated 26 February 2026. The reason was not established.
This design does not rely on it.

## Implementation

- `crates/oblivion-sse/src/deletion.rs` adds `DeletableClient`, which delegates
  to `Client` with the encoded value.
- `Error::IdOutOfRange` is the only change to the error enum.
- The server, the wire format and `Client` are unchanged.
- The oracle test (`crates/oblivion-sse/tests/deletion.rs`) compares 100,000
  seeded mixed operations exactly against a `BTreeMap` model. The release build
  runs the full count. The debug build uses 10,000 operations to keep the common
  gate fast.
