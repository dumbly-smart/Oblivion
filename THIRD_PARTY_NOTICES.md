# Third-party notices

This file lists third-party code and data that Oblivion depends on or copies,
with the licence and provenance recorded at the time of inclusion. It is not
legal advice.

## prio 0.18.1 (optional DPF backend)

- Used by: `crates/oblivion-pir` (module `dpf`). The DPF API is always compiled into
  `oblivion-pir`, so `oblivion-server` and `oblivion-harness` also build `prio`. No
  runtime path calls it.
- Licence: Mozilla Public License 2.0 (MPL-2.0) for the crate's own files.
  `LICENSE-THIRD-PARTY` and `NOTICE` in the crate contain Apache-2.0 and MIT
  notices for parts of it.
- Source: crates.io, `prio` version `0.18.1`, pinned exactly as `=0.18.1` with the
  `experimental` feature. Package SHA-256
  `162d6098987bb003e804d937ac50f8f514fa11edf4fa63a23d944cc7a6692b0c`.
- Acceptance: the project owner accepted MPL-2.0 for this dependency on
  2026-12-27, after the decision note in [docs/DPF_PIR_DECISION.md](docs/DPF_PIR_DECISION.md).
- Obligations: MPL-2.0 is file-level copyleft. Oblivion's own files remain under
  its licence. Any modified `prio` file remains MPL-2.0. Anyone who distributes
  binaries that include `prio` must make the corresponding `prio` source available
  (MPL-2.0 section 3.2). This change distributes no binaries.
- Test data: `crates/oblivion-pir/tests/data/idpf_bbcggi21_0.json` is copied
  unchanged from the `prio` crate (`src/vdaf/test_vec/18/IdpfBBCGGI21_0.json`).
  SHA-256 `ba94344f7b32d479d0c0c29c12305ab75759279bf65abfb85a848339517c4087`.
  The same file appears in cfrg/draft-irtf-cfrg-vdaf at commit `e1d1e1c38`.
  It is shipped inside the `prio` crate. Whether the file carries its own licence
  header was not checked; it is treated as covered by the `prio` licence files.

Randomness of prio's DPF generator: seeds come from `rand::rng()` (rand 0.10.5), which
panics if the OS cannot seed it. It is not reseeded after a fork, so repeated seed
material in a forked or cloned process could make its queries linkable. This was not
tested. Query nonces come from the operating system.

Transitive packages added by `prio` and its features are listed in `Cargo.lock`.
The decision note reports them as permissively licensed. Those licences were
not re-checked when this notice was written.
