# Security assumptions

Updated 2026-12-02. The primary runtime model is **TrustedExecutor**: trusted clients/executor, untrusted storage data, network and scheduling. Local processes simulate the trusted boundary. Wasmtime and process separation are not hardware TEEs and provide no confidentiality against the host administrator. See [THREAT_MODEL.md](THREAT_MODEL.md) for observation contracts.

## Cryptographic and state assumptions

RustCrypto supplies ChaCha20-Poly1305, HKDF-SHA256 and HMAC-SHA256; the project does not implement a replacement AEAD. Runtime secrets use OS entropy, with domain-separated keys. Deterministic workload seeds never initialize cryptographic randomness. Usual primitive assumptions, secret keys and per-key nonce uniqueness remain required. The system has no composition proof or cryptographic audit.

Path ORAM follows full-path read/remap/eviction, including remapping on reads. Bucket AEAD binds domain, bucket address and trusted version. Controller keys, position map, stash, bucket versions and nonce state must stay trusted. Trusted maps/version vectors cost O(N); stash containers and control flow are not constant-time. Statistical leaf diagnostics do not establish independence. Z=4 behavior is measured at particular configurations, not certified by bounds for other parameters.

Both memory and file backends are supported. An uncertain live backend failure poisons the controller; partial writes cannot be safely retried using its old state. Checkpoint/restore authenticates complete state and buckets against a secret externally retained `TrustedCheckpoint`. Restore validates before backend mutation and rotates to a fresh bucket key before continued encryption. This avoids reusing the saved old nonce counter under a key that may have been used after that checkpoint.

`PathOram::checkpoint_anchored` supplies ordered snapshot-ID/handle compare-and-swap through a caller-provided `CheckpointAnchor`. With both `OBLIVION_ANCHOR_SOCKET` and `OBLIVION_ANCHOR_STATE_DIR` configured, the worker takes a same-host per-slot advisory lock before restoring the latest authenticated snapshot or announcing readiness. A cooperating second worker for that slot fails startup; the kernel releases the lock when its owner exits. This protects use through the local client API only: raw protocol or direct database callers and separate hosts can bypass it. The lock file is adjacent to the Unix socket, so its parent directory must be writable by the executor account and trusted against replacement. The worker then uses signed receipt lookup before execution and atomic checkpoint/response commit before publication. A receipt hit runs reserved cover code and returns the stored response without repeating the real invocation. The anchor operator can distinguish lookup and commit traffic; durable misses additionally scan and write a full-tree snapshot, while receipt hits do not checkpoint that cover access. Successful commits and startup recovery prune unreferenced `*.snapshot` files, retaining the anchor-current snapshot; cleanup timing and file deletion are visible. The built-in client uses ephemeral identities, so restart retries require an application client to retain its key and ID. The adapter still needs independent rollback-resistant storage and a durable source of trust for its key; the current local SQLite service provides neither protection from old database backups nor host-root inspection resistance. Arbitrary external side effects are outside the transaction. Rolling back both handle and snapshot, cloning live keyed controller memory, or running uncoordinated writers violates freshness/nonce assumptions. A bucket file alone cannot recover controller state. Checkpoint maintenance is visible, synchronous and full-tree. See [STORAGE_RECOVERY.md](STORAGE_RECOVERY.md) and [INVOCATION_DURABILITY.md](INVOCATION_DURABILITY.md).

Standalone `PathOram::checkpoint_anchored` callers may use
`TlsCheckpointAnchor` to store their snapshot ID and handle in the independent
mTLS witness. The runtime worker also supports atomic `TlsInvocationAnchor`
operations when all six `OBLIVION_INVOCATION_ANCHOR_MTLS_*` settings and
`OBLIVION_ANCHOR_STATE_DIR` are configured. The 88-byte handle includes the snapshot decryption key, so the witness
process/operator can decrypt any snapshot it can access; the witness is trusted
with checkpoint confidentiality. SQLite encrypts the stored handle at rest,
but that does not protect it from the witness operator. TLS protects the handle
only from network observers. The configured client CA validates issuance, and
the versioned SHA-256 leaf-certificate policy limits each certificate to exact
slots. Policy changes require a witness restart. Remote checkpoint CAS reports
lost or malformed responses after sending as `AnchorCommitUnknown`; callers
must reload/reconcile before using the controller. Application-owned frame and
wire buffers are zeroized on drop as best effort, not as a guarantee against
copies in rustls, the allocator, kernel, or crash dumps. The single witness can
still be rolled back, compromised, or made unavailable.

## Restore and leaf reuse

Restore replaces bucket keys but keeps every block's leaf. This holds for
`PathOram`, which the durable worker uses by default
(`restore_preserves_maps_versions_stash_and_rotates_keys_before_encrypting`), and
for the opt-in `RecursiveOram` (`restore_round_trip_preserves_state`,
`c39b46878`). Path ORAM's argument needs each leaf to be revealed once. If the
old controller accessed a block after the checkpoint and the restored one
accesses it again, both read the path of the same saved leaf. A storage observer
of both sessions can link the two accesses, and one that can cause crashes can
cause this. A recorded test (`pathoram_restore_retains_observed_leaves`,
`docs/ORACLE_OBSERVATIONS_20261227.md`) saw identical bucket read sequences across a
restore for 256 of 256 comparisons at N = 64. A planner probe at N = 1,024 (200 of
200) is not reproduced. No test compares the storage
paths of two such sessions. The access-hiding assumption therefore covers one
controller session, not a restore boundary. Neither store draws new leaves on
restore.

A `PathOram` snapshot grows by 8 bytes plus the block size for each stash block
(`encode_checkpoint` in `crates/oblivion-store/src/oram/recovery.rs`), so its
length reveals stash occupancy.

## Recursive store checkpoints

`RecursiveOram` has checkpoint and restore. The worker uses this store only when
`OBLIVION_ORAM_STORE=recursive` is set (`f179f6aec`); it is opt-in and not the
default. Library callers and the opt-in worker add these assumptions:

- The caller keeps the latest handle in independent trusted storage. Rolling back
  both the handle and the snapshot is not detected.
- The handle is secret. Its holder can decrypt the snapshot and, with the bucket
  keys inside it, buckets that the same controller seals later. An anchor used
  with `checkpoint_anchored` (`ced77d480`) receives the handle and is trusted with
  snapshot confidentiality, as for `PathOram`.
- Only one controller continues from a handle. The anchor's generation check
  rejects a stale publisher (`recursive_anchored_stale_writer_conflicts`), but
  does not undo storage accesses that publisher already made.
- After `AnchorCommitUnknown` the controller is poisoned and the caller must
  reload the anchor (`recursive_anchored_indeterminate_commit_poisons`). If that
  commit did not happen, a later `checkpoint_anchored` call returns
  `AnchorConflict`, not `Poisoned`, because the generation check comes first.
- The whole image is held in controller memory during checkpoint and restore.
  `trusted_bytes` is accounting, not measured process memory, and excludes it.
- `OBLIVION_ORAM_STORE` is trusted deployment configuration. An invalid value stops
  the worker before readiness (`invalid_oram_store_fails_before_readiness`,
  `b11b22cbf`). Changing the value is not a migration: a snapshot from the other
  store fails with `Authentication` before readiness, and the snapshot and anchor
  record stay unchanged (`mode_mismatch_path_snapshot_refuses_recursive`,
  `mode_mismatch_recursive_snapshot_refuses_path`). There is no conversion or
  fallback.
- The mode is public. Bucket sizes differ between the stores, so a storage observer
  can tell which one is in use.
- `recursive_invocation_schedule_is_input_independent` (`c8ee5187c`) checks the
  direction and byte count of each storage event for real and dummy inputs. It does
  not check bucket indices or timing, and existing `PathOram` attack results do not
  carry over.
- The worker's restart and mismatch tests use the local anchor. The recursive store
  has not been tested with the mTLS witness.

The snapshot length depends only on the configuration
(`checkpoint_length_is_independent_of_stash`, `738631163`). The audit, encoding
and stash handling are not constant-time. The format has had no independent
cryptographic review. See [STORAGE_RECOVERY.md](STORAGE_RECOVERY.md) and the
[checkpoint design](RECURSIVE_ORAM_CHECKPOINT_DESIGN_20261227.md).

## Shared snapshot recovery

The optional shared snapshot backend is implemented and tested as a same-host
filesystem prototype. Distinct worker-local state directories restore the
exact witness-named snapshot across worker processes and witness restart on
the tested host filesystem. Snapshot ciphertext remains authenticated against
the witness-protected handle; storage can still delete data or deny service.
Published object names, approximate sizes, write timing and retained history
remain visible. Workers leave shared objects append-only because the anchor
lease does not fence filesystem deletion by a delayed process. Files are
created mode 0600, so replacement workers need compatible effective UID
ownership mapping. The tests do not establish NFS, SMB, FUSE or other
cross-host filesystem semantics. Startup rejects overlapping private and
shared paths, including missing nested paths and symlink aliases, before
directory creation or chmod. See
[REMOTE_SHARED_SNAPSHOTS.md](REMOTE_SHARED_SNAPSHOTS.md) and
[implementation status](IMPLEMENTATION_STATUS.md).

## PIR and invocation sessions

A single XOR query share is uniform under secure randomness. **Both shares reveal the target index.** The two servers must not collude; two local processes do not establish independent operators. Server work is linear in database bytes. PIR itself supplies no answer authenticity. The process pipeline checks complete recovered registry records against trusted pins. Invocation payload v2 carries a client Ed25519 signature over a domain-separated digest of canonical request fields and endpoint slot; the worker verifies it after channel authentication. This proves possession of the included key for that request, not user authorization. Durable mode loads a receipt before execution, then uses the same finish action for both a new invocation and a replay. A replay reuses the current checkpoint and saved response; idempotent finish returns the loaded receipt without advancing state. Ambiguous finishes use exact-response confirmation. Built-in clients currently generate ephemeral IDs and keys, so cross-session retries require an application to persist the identity and request. Receipt-hit versus miss traffic is visible to the anchor operator. Remote invocation mode requires the full mTLS setting group, `OBLIVION_ANCHOR_STATE_DIR`, and no local socket; it may also use `OBLIVION_SHARED_SNAPSHOT_DIR`. Remote checkpoint/invocation mutations carry a per-slot witness lease and fencing token; the token is checked atomically with publication. Shared snapshots support tested same-host replacement recovery, but not verified cross-host deployment. This does not make witness rollback, host failover, or arbitrary external effects safe. Workers can load an external signed registry and pinned public key from bounded files, verify the catalog before readiness, and check recovered PIR records against those pins. If `OBLIVION_REGISTRY_ANCHOR_SOCKET` is also configured, digest-bound monotonic catalog activation rejects a lower version or same-version content change before readiness. This floor is only as fresh as the local SQLite database: restoring an older database backup or allowing host root to replace the database defeats rollback protection. Publisher-key binding remains a deployment responsibility, and no hardware freshness source is implemented. See [REGISTRY.md](REGISTRY.md), [EXTERNAL_REGISTRY.md](EXTERNAL_REGISTRY.md), and [INVOCATION_DURABILITY.md](INVOCATION_DURABILITY.md).

Generic `oblivion_pir::secure` sessions encrypt both links, bind geometry/slot/direction/epoch/sequence and use fresh per-session roots. Their private-pipe bootstrap assumes trusted kernel delivery. The deliberately plaintext generic loopback tool provides no protection against a network observer who combines its shares. The genuine SimplePIR reference benchmark separately assumes its upstream LWE parameters and implementation; it is not the runtime backend or evidence of end-to-end integrity.

`oblivion_pir::dpf` is an opt-in two-server DPF backend built on `prio` 0.18.1 (MPL-2.0, accepted by the owner on 2026-12-27). It is not used by the runtime and its keys are not sent over the wire protocol. Two-server DPF PIR hides the requested index from one server only if the two servers do not collude. Anyone holding both keys recovers the index, and separate processes on one host do not establish non-collusion. The hiding is computational: it relies on the pseudorandomness of prio's DPF generator (fixed-key AES-128 and TurboSHAKE128). A single key is therefore not information-theoretically uniform, unlike an XOR share. Server scans are linear in database bytes, and the database size and dimensions are public. The generator draws seeds from prio's internal `rand::rng()`, not from `OsRng`. That generator panics if the OS cannot seed it, and it is not reseeded after a fork, so repeated seed material could make a forked or cloned process's queries linkable (not tested). Each nonce comes from `OsRng`. Tests cover prio's published IDPF vector on every prefix (evaluation only), exhaustive small-domain correctness, typed rejection of malformed keys, and no panic on corrupted keys. A corrupted key of the correct length is not detected by one server; detection comes from authenticated transport and record pins. No independent cryptographic review of this module has occurred. See [DPF_PIR_DECISION.md](DPF_PIR_DECISION.md) and [THIRD_PARTY_NOTICES.md](../THIRD_PARTY_NOTICES.md).

Invocation endpoints are move-only, use independent directional keys and enforce monotonic sending/receiving epochs. Replies must match the latest sent request, rejecting delayed unseen replies from an older epoch. The endpoint protocol supports one current request per channel. Fresh bootstrap is required after restart. Restoring session roots with reset epoch/sequence state is unsupported; store checkpoint support does not make invocation sessions durable.

## Executor, schedule and failures

Modules are provisioned as trusted bounded-byte/count deployments; no public arbitrary-upload service is exposed. Five bundled examples have fixed class I/O, guest fuel/memory/table/instance limits and host-call charges. Guest limits do not bound all compiler/JIT/host allocations. Epoch interruption cannot interrupt a blocked synchronous host call or mutex acquisition. Any remote backend needs independent I/O deadlines/admission control.

Protected execution reads a public working set into trusted staging at 5% of the deadline, runs guest imports within a namespace, then writes the entire working set at 65%. The pipeline worker defaults to 100 ms and accepts public `OBLIVION_EXECUTION_DEADLINE_MS` values from 2 through 1000. Guest failure discards staged mutations before physical commit. On successful backends every invocation makes the same M reads and M writes, costing O(M log N) bandwidth. This schedule does not establish crash-atomic commits, transactionality of external effects, or equal partial traces on active backend failure.

The trusted driver's publication boundary includes response AEAD and instrumentation preparation: `prepare_scheduled` returns private execution results after the public read/commit phases, then the driver prepares the ciphertext/logs before waiting until the 100 ms response deadline. The standalone `execute_scheduled` API still pads its own return. Client encrypted frames are prepared before public epoch emission, and server slots use epoch-arrival plus slot-index × 100 ms origins so serialization jitter does not accumulate across slots. Driver work overruns and observed publication lateness are distinct private diagnostics; any shared-host timer can wake late.

Wall-clock publication targets a class deadline; jitter, late PIR, resource contention and failed storage can miss it. Fixed invocation frames and scheduled phases do not hide cache/page faults, process startup, resource use, billing, client identity, public participation/cadence or all traffic correlation. More slots execute sequentially and have public order. The completed declared-feature joint attack does not prove joint indistinguishability.

## Ephemeral SSE

The GGM component assumes one authoritative ephemeral client, HMAC PRF/GGM expansion and independent HKDF-derived payload keys. Past search covers authorize exact committed prefixes, never future leaves. Counters advance before an update is exposed, and lost acknowledgments retry identical ciphertext. Each immutable posting uses its own derived key and a single fixed nonce; reusing an address for a different plaintext is forbidden. Search neither resets counters nor forgets old capabilities.

The legacy `Client` remains ephemeral. The optional `PersistentClient` stores keys, counters and the pending exact request in authenticated encrypted journal records and rejects tampering or stale generations when used with an anchor. It supports a local Unix SQLite adapter and a separate mTLS `TlsSseJournalAnchor` adapter for SSE journal state; the runtime can also use `TlsRegistryCatalogAnchor` for signed-catalog activation when all six remote settings are supplied. Standalone ORAM checkpoint callers can use `TlsCheckpointAnchor`; the runtime can use `TlsInvocationAnchor` for remote durable checkpoints and invocation receipts when all six `OBLIVION_INVOCATION_ANCHOR_MTLS_*` settings and `OBLIVION_ANCHOR_STATE_DIR` are configured. The witness receives the snapshot key handle and exact response. Remote invocation and checkpoint writers use an expiring per-slot lease with a fencing token, but the witness does not replicate snapshots or enable multi-host recovery. Local and remote registry anchors are mutually exclusive. The mTLS protocol is version 5, uses bounded 512 KiB frames, a five-second TCP connect timeout, and an absolute five-second TLS/frame I/O deadline shared by reads and writes after connect/accept. The absolute deadline includes the TLS handshake and cannot be reset by byte trickling. It authenticates both TLS peers from configured roots and fails closed when the witness is unavailable. After client-CA validation, the witness checks the DER leaf certificate SHA-256 fingerprint against a versioned exact-slot allowlist and then consumes one token from a process-local bucket for that certificate/slot. Defaults are 100 tokens/second and burst 200; the remote CLI override is all-or-none. Buckets reset on restart and are not coordinated between replicas. These limits do not protect TCP accepts or TLS handshakes. Four fixed workers handle TLS and frame I/O concurrently, with a bounded queue of sixteen accepted connections; queue time counts toward the absolute five-second I/O deadline. A full queue closes newly accepted connections. SQLite request dispatch is serialized through one connection. Four slow peers can occupy all workers until their deadlines expire. Unauthenticated traffic, per-IP filtering, and shared multi-replica accounting remain outside these controls. The policy file is bounded, loaded once at startup, and rejects malformed or empty configuration; policy changes require a witness restart. An indeterminate CAS is never silently retried. The witness sees the stable slot, index identifier, generation and journal digest for SSE operations, catalog version and digest for registry operations, and snapshot ID, generation, secret handle, lease holder ID, fencing token and lease operation for remote checkpoint/invocation operations. The handle includes the snapshot key, so the witness can decrypt snapshots it can access. The network observer sees peer endpoints, connection timing and approximate TLS record sizes; it cannot read lease fields through TLS but can observe their timing and TLS record shapes. The remote SSE adapter detects rollback of the application-side journal, and the registry adapter detects rollback of the locally anchored catalog version/digest, only while a separately administered witness preserves the latest committed state and master key. Rolling back or compromising the witness defeats this property; the service is not replicated and has no hardware monotonic counter. A persisted lease-clock high-water mark prevents a backward clock step from reviving an expiry only after later time has been observed and committed. It cannot measure elapsed time during periods without requests; forward jumps can expire leases early, backward jumps can delay expiry, and restoring an old database rolls back the clock and token counters. The runtime uses `TlsInvocationAnchor` for signed invocation receipts and checkpoints, with the same witness rollback and key-custody limits. An ordinary file beside the journal is not an anti-rollback anchor. Remote invocation/checkpoint writes carry a lease fence, but there is no distributed transaction spanning SSE mutation and its remote anchor. Key custody and anchor freshness remain caller responsibilities. There is still no backward privacy. The server can retain every historical capability. Search equality, result counts, posting access patterns, timing and later authorized update-to-query linkage remain exposed. Particular modifications are checked when a response arrives, but malicious acknowledgments, omission, denial of service and arbitrary active interaction lack a complete security theorem. The bounded anchor frame parser is separate from the client journal parser, which remains capped by its documented record limit. See [SSE_DESIGN.md](SSE_DESIGN.md), [ANCHOR_SERVICE.md](ANCHOR_SERVICE.md), [REMOTE_WRITER_LEASES.md](REMOTE_WRITER_LEASES.md), and the [persistent-state design](superpowers/specs/2026-10-26-sse-persistent-state-design.md).

## Empirical claims

SSE deletion (`DeletableClient`) assumes HMAC-SHA-256 and HKDF as PRFs, SHA-256 address derivation modeled as a random oracle, ChaCha20-Poly1305 security and correct, non-rolled-back client state. Its leakage is stated in [SSE_DELETION_DESIGN.md](SSE_DELETION_DESIGN.md) and is not proven. Its oracle test checks functional correctness only. Frequency/traffic attacks, bounded SSE count/likelihood/iterative/chosen-update methods, eight-class execution inference, joint A–G attacks, GGM capability controls and autoscaler inference test declared observations/auxiliary knowledge on synthetic data. Independent sessions and trial-level intervals limit some statistical errors; they do not establish cryptographic privacy or rule out stronger attackers. The original heuristic autoscaler noise policy has no adjacency/sensitivity/composition analysis and is not DP; bounded-DP analyses are scoped separately in [AUTOSCALER_DP.md](AUTOSCALER_DP.md). Its prices are hypothetical. No backward-privacy, global indistinguishability or production-safety guarantee is made.

The autoscaler research harness optionally authenticates per-user contribution IDs. Its HMAC mode shares verifier and signing secrets. Its Ed25519 mode keeps a public-only verifier registry class and loads client seeds from a separate permission-restricted file, using the maintained `cryptography` implementation. The batch experiment runner nevertheless holds the synthetic signer and verifier in one process, so it does not demonstrate a scheduler trust boundary. A valid signature proves possession of a key only; an external trusted registry must bind that key to a stable person. The runner supports basic sequential composition within an artifact and an opt-in local SQLite ledger for cross-run accounting over authenticated IDs; see [`PRIVACY_LEDGER.md`](PRIVACY_LEDGER.md). The ledger has no anti-rollback anchor, key lifecycle, or external identity issuer, so it is not a durable global privacy guarantee against a privileged operator. Replay and identity-key lifecycle are not implemented. Existing bounded-user studies did not use either authentication mode.

The final joint campaign and its earlier negative arrival-coupling result are retained separately in [SYSTEM_EXPERIMENTS.md](SYSTEM_EXPERIMENTS.md). [TRACE_VALIDATION.md](TRACE_VALIDATION.md) accepts genuine packet structural accounting only: a former packet classifier had no successful leaky control, was removed, and cannot support privacy claims. Stronger host observers, distribution drift and realistic licensed datasets remain open empirical obligations.
