# Superseded run 1 (not a run of record)

This directory was produced by the first collection of the ORAM operation-type
study on 2026-12-26. It is kept as evidence and is not the result of record.

Why it is superseded:

- Collected while the analysis code was uncommitted, so the tree was dirty.
  The preregistration requires a clean commit that contains the preregistration.
- Plain `.jsonl` files instead of gzipped observer and truth files, and no
  `metadata.json`, `predictions-sha256.json`, `metrics.json`, independent verifier
  or `SHA256SUMS`, all of which the frozen layout requires.
- Scored each trial immediately after predicting it. The preregistration requires
  all predictions and digests for a phase to be written before scoring.

Its report (sha256 f14f2324e23c00a9e8182fc060d9ae98814d2fa280d38bfb4042e4387c2fe6fe)
showed leaky_operation 1.000 [1.000, 1.000], encrypt_only 0.497 [0.490, 0.503] and
path_oram 0.498 [0.491, 0.504]. A fresh collection from a clean commit replaces it.
Service times and ORAM paths differ between runs, so this run is not a replication.
