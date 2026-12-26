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
- **Domain separation.** Deletion operations go through a separate wrapper type,
  `DeletableClient`. It is never opened with the legacy `Client`. There is no
  migration. Existing add-only indexes keep their format and do not gain deletion.
- **Resolution.** Search folds the postings in counter order. Epochs are
  ascending, and within an epoch counters ascend. For each identifier the last
  operation wins. Deleting an absent identifier is a no-op.
- **No server cleanup.** The server stores every update, add and delete alike.
  Search cost stays proportional to all updates for the keyword, not to live
  documents.
- **Capacity.** Deletions consume posting and keyword limits in the same way as
  additions. Updates, not live documents, count toward capacity.

## Leakage

This section lists what the construction reveals. It is a design statement. An
implementation test does not establish it.

Revealed by the update protocol to the server:

- the order and number of updates, and the update timing;
- the ciphertext length, which is the same for adds and deletes, by construction.

Revealed by a search for one keyword:

- the times and number of all updates for that keyword, including deletions;
- the total volume, including deletions and updates that cancel each other;
- search repetition for the same keyword;
- which document IDs were fetched afterward, if the application fetches
  documents.

Not revealed by the construction itself: which individual updates are deletions.
A workload with a characteristic timing pattern, for example deletions that
follow additions by a fixed lag, may let an attacker infer them. Phase S4 tests
that possibility empirically and does not assume it away.

## Wording

The implementation and its documents must use this claim and no stronger one:

> Follows the generic construction of BMO17 section 4.3. Leakage is intended to
> match Type-II (update-pattern) backward privacy, conditional on the stated PRF
> and AEAD assumptions and correct client state. There is no simulation proof or
> independent review of this implementation. A search reveals the times and
> number of all updates for the keyword, including deletions, although not which
> updates are deletions. Workload timing may still let an attacker infer them.
> Nothing is erased from the server.

Do not write "backward private" or "deleted from the server".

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
