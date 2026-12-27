# Extension design notes

21 October 2026. These sketches preserve optional roadmap work and clarify where the current construction would need to change. They are not security proofs or accepted benchmark comparisons. Janus-style backward privacy and an encrypted Circuit ORAM eviction path are not implemented. Client-filtered SSE deletion and a recursive position map were later implemented as libraries; their sections below state the limits.

## Backward privacy and a Janus-inspired direction

The CCS 2017 [Bost–Minaud–Ohrimenko paper](https://acmccs.github.io/papers/p1465-bostA.pdf) distinguishes backward-privacy strengths and develops Janus using puncturable encryption. Its objective concerns what later searches expose after deletion, separately from forward privacy of new updates. It does not erase information already learned by an observer.

The append-only `Client` in `oblivion-sse` has no deletion operation. A separate library type, `DeletableClient` (`crates/oblivion-sse/src/deletion.rs`, `b194fa545`), implements client-filtered deletion. It follows BMO17 section 4.3 and has no backward-privacy proof. It is not persisted, and the runtime does not use it. The server keeps every posting, including deleted ones. The design is specified in [SSE_DELETION_DESIGN.md](SSE_DELETION_DESIGN.md).

Neither client provides Janus-style backward privacy. Filtering deleted IDs at the client, as `DeletableClient` does, still exposes their old server addresses and response volume. Merely rotating future GGM roots would not revoke all previously released capabilities. Calling either operation backward privacy would be incorrect.

A future design would first select a precise deletion leakage function and threat model, then use a reviewed revocation/puncturing construction rather than inventing a modified AEAD. The client would require authoritative durable deletion/version state, exact retries, atomic mutation ordering and rollback protection. Tests would retain every historical request/ciphertext, delete/reinsert overlapping IDs and distinguish newly authorized results from old exposed information. Volume, deletion timing, rebuilds and update-to-search correlations must be recorded. This is a proposed engineering evaluation plan; it is not a claim that puncturing alone solves malicious-server security, client compromise or persistence.

The simpler permitted roadmap deliverable is this explanatory sketch. Implementing a backward-private scheme would require independent construction review and benchmarks; no Janus code is copied from OpenSSE.

## Circuit ORAM eviction comparison

[Circuit ORAM, ePrint 2014/672](https://eprint.iacr.org/2014/672), targets efficient oblivious circuits. The current store uses Path ORAM's full-path fetch/remap and deepest-first placement in ordinary trusted Rust structures. Replacing that placement with a different algorithm would require rechecking correctness, stash behavior and observable controller behavior; changing a function name would not reproduce Circuit ORAM.

A bounded future comparison would retain identical block/database/workload geometry, measure actual communication and stash distributions, and separately count circuit gates or oblivious-memory work where the deployment needs them. Ciphertext integrity/freshness, nonce management and failure poisoning must survive the new eviction path. Conditional moves/linear scans would need concrete controller implementation and compiler/side-channel analysis before claiming an oblivious controller. The existing 30-trial Path ORAM size study provides baseline data, not evidence for Circuit ORAM performance.

## Recursive position map and durability boundary

In the default `PathOram` store, the position map and bucket versions occupy O(N) trusted state. The `RecursiveOram` library (`crates/oblivion-store/src/recursive.rs`, `4476cd417`) stores map entries in smaller ORAMs until a top map of at most 64 entries fits in trusted memory. Every logical access then induces an access at each map level, so bandwidth/latency accounting must include the whole recursion chain; see [the measurements](RECURSIVE_ORAM_20261226.md). The runtime uses this store only when `OBLIVION_ORAM_STORE=recursive` is set. The default is still `PathOram`.

The [design](RECURSIVE_ORAM_DESIGN.md) specifies the map format and the per-level geometry, keys and nonces. The [checkpoint design](RECURSIVE_ORAM_CHECKPOINT_DESIGN_20261227.md) uses one authenticated snapshot for all levels. A partial update or mismatched restore across levels must fail closed; independently restoring each level can corrupt address knowledge. An external latest-handle anchor still controls freshness. Recursion does not solve whole-anchor replay, multiple writers or durable invocation acknowledgments.

Priority remains completing the accepted current-system evaluation. These extensions should be compared on measured deployment goals rather than treated as automatic improvements.
