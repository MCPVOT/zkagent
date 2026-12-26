# Changelog

## 0.6.0+2026-12-26

### Added

- MCP tool surface reaches CLI parity: `zkagent_disclose`, `zkagent_publish`,
  `zkagent_verify_bundle` and `zkagent_ceremony` (one step per call: `init`, `contribute`,
  `verify`, `init_keys`, `contribute_keys`, `finish`), and `zkagent_verify` accepts an optional
  `disclosure_path`. A failed disclosure is `accepted: false` with `reason_code:
  "disclosure_reject"` and `proof_accepted: true`, so the two claims stay separate. Ten tools
  total; the module docs and `docs/EMBEDDING.md` list them.
- MCP tests: a ceremony round trip, and disclose → verify-with-disclosure → tampered
  disclosure refused → publish → verify_bundle (with replay) through the tool surface.

### Changed

- `zkagent-mcp` takes `zkagent-proofs` as a dev-dependency (the action Merkle root in the
  disclosure test).

## 0.5.3+2026-12-26

### Fixed

- `SeenExecutions::record` — the replay gate — takes an exclusive advisory lock on a sibling
  `<file>.lock` and re-reads the file under it, so two verifiers sharing one seen file can no
  longer both accept the same execution id; the seen file's temp name carries the pid and is
  fsynced before the rename.
- `write_json` and every ceremony file are written atomically (temp + fsync + rename); the
  ceremony module's private `write_atomic` duplicate is folded into the service helper.

### Security

- Dependency advisories from the new audit gate, all fixed by upgrading within the existing
  constraints except one documented ignore:
  `serde_json` 1.0.154 → 1.0.157 (RUSTSEC-2026-0649/0650/0659),
  `url` 2.5.8 → 2.5.9 (RUSTSEC-2026-0592, the `gateway` feature path),
  `ark-crypto-primitives` 0.5.0 → 0.5.1 (RUSTSEC-2026-0664 `MultiPath::verify`, which
  zkagent never calls — its own Merkle tree is in `zkagent-proofs::merkle` — and 0.5.0 was
  yanked), `ed25519-dalek` 2.2 → 3.0 pulling `curve25519-dalek` 5.1.1 (RUSTSEC-2026-0620,
  AVX-512 scalar-multiplication bug), `serde` 1.0.230 (1.0.229 was yanked).
- `.cargo/audit.toml` records the one remaining advisory: `tracing-subscriber` 0.2.25
  (RUSTSEC-2025-0055) is pulled in only by `ark-relations`' `std` feature; no zkagent code
  initialises a tracing subscriber or logs user input through it, and no fixed 0.2.x exists.
- The CI `dependency advisories` job gets `permissions: checks: write` so the action can
  publish its check run.

### Added

- CI job **ignored tests in release**: `cargo test --release --all-features -- --ignored` —
  the real-circuit ceremony parity test against `LibsnarkReduction` was `#[ignore]`d and so
  ran nowhere in CI.
- CI job **dependency advisories** (`rustsec/audit-check` against `Cargo.lock`).
- Release matrix gains `zkagent-linux-aarch64` (`aarch64-unknown-linux-gnu`, cross-linked with
  `gcc-aarch64-linux-gnu`) and `zkagent-macos-x86_64`; the `publish` job now runs only on
  tags, so `workflow_dispatch` builds all five targets without inventing a release.

### Changed

- `docs/ARCHITECTURE.md`: the replay-state limits paragraph says the lock and atomic writes
  instead of "assumes a single writer", which is no longer true.

## 0.5.2+2026-12-25

### Fixed

- `ceremony init` refuses to overwrite an existing table or transcript instead of destroying a
  ceremony in progress.
- `verify-session` totals use checked addition: a receipt pair whose sum overflows `u64` is now a
  reject (`overflows the session total`) rather than a saturating sum that can match a stored
  `total: 18446744073709551615`.
- A receipt dated after the verifier's clock is `reason_code: "future_receipt"` instead of being
  reported as `malformed_proof`.
- `zkagent-service` no longer panics on the ceremony dummy policy and no longer swallows a
  fingerprint error into `ok: true`.
- `write_atomic` uses a per-process temp name and fsyncs before the rename, so two contributors
  writing the same file cannot share a temp path.

### Changed

- `zkagent-proofs` denies `missing_docs`.
- `zkagent ceremony init --len` defaults to 16,384 powers (a table phase 2 can use), was 8,192;
  its help text now says both phases are commands instead of "phase 2 not built yet".
- Removed unused dependencies: `ark-bn254`, `ark-ec`, `ark-ff`, `ark-serialize`, `ark-std` from
  `zkagent-core` (it uses no arkworks crate) and `clap` from `zkagent-verifier`; crate manifests
  inherit `repository.workspace`.

## 0.5.1+2026-12-24

### Performance

- `qap_evaluations` batch-multiplies R1CS rows with >= 8 terms (G1 and G2); `ceremony init-keys`
  19.1 s -> 11.0 s, parity test still byte-equal to `LibsnarkReduction`.
- `QapEvaluations` serialises (`to_bytes`/`from_bytes`) and `keys_init` caches it at
  `<keys>.qap` under the table's 64-byte fingerprint, so a second `init-keys` on the same
  table is a load and a different table recomputes.

## 0.5.0+2026-12-24

### Added

- `zkagent verify-session` — cross-check a session index against its receipts (service + CLI +
  `zkagent_verify_session` MCP tool).
- `qap_evaluations` batch-multiplies R1CS rows with ≥8 terms (G1 and G2) instead of one
  scalar multiplication per entry: `ceremony init-keys` measured 11.0 s on 2 pinned cores
  (was 19.1 s before), with the parity test still byte-equal to `LibsnarkReduction`.
- Trusted-setup ceremony toolkit: `PowersOfTau`, `Transcript`, `qap_evaluations`,
  `finalize_keys`, `KeyComponents`, `setup_with_tau`, the `zkagent ceremony` CLI and the
  snarkjs fixture.

## 0.4.1+2026-11-08

### Changed

- **no functional change.** The prover, the circuit and the artefact format are identical to 0.4.0.

### Fixed

- **the 0.4.0 tag pointed at a commit that master does not contain**, because master received a
  squash merge and the tag was created on the branch. `git describe --tags` therefore reported
  `v0.3.1` on a tree that already carried 0.4.0's code. 0.4.1 is tagged on the merge commit, and
  `tools/check_version.py` now fails when the newest tag is not an ancestor of HEAD.

### Added

- `zkagent verify-session --index session.json [--json]` — cross-check a session index
  against the receipts it names: ordering, path containment, every field, the sums, and the
  sha256 Merkle root recomputed from the receipt files. Accept exits 0, a disagreement exits
  1 with `reason_code: "session_mismatch"` and the problems listed, an unreadable index
  exits 2. The decision lives in `zkagent-service::session::verify_session` so every shell
  gets the same rule; 9 unit tests cover the root construction, a tampered root, an
  out-of-order row, a wrong root, path escape, totals, and an unreadable index.
- the MCP server exposes the same check as `zkagent_verify_session` (`{"index_path": …}`),
  with a test that a matching index accepts and a tampered total rejects with
  `session_mismatch`.
- `setup` output now carries `vk_sha256` and `pk_sha256`, so a deployment can pin the
  verifying key (a substituted or re-generated key pair shows in one comparison); the CLI
  prints `--json` for setup too. `docs/CEREMONY.md` is the plan for the multi-party trusted
  setup, what a contribution transcript is, and what is not implemented yet.
- `zkagent-proofs::setup_with_tau(circuit, SetupScalars, g1, g2)` — ark-groth16's
  `generate_parameters_with_qap` with `t` as an argument instead of sampled inside the
  crate. This is the first piece a ceremony builds on. Tested for parity against the
  crate's own generator at the same tau (every field byte-equal), for a proof that
  verifies, and for a tau inside the evaluation domain being refused.
- `zkagent-proofs::PowersOfTau` — phase 1 of the ceremony: a table of `τ^i` in G1 and G2
  with `init`, `contribute(tau)` (multiplies entry `i` by `τ^i`, refuses zero) and
  `verify()` (sampled pairing check `e(g1[i], g2[0]) == e(g1[0], g2[i])`). Five tests:
  two contributions multiply to one secret, a contributed table verifies, zero is
  refused, a tampered entry fails. Tables also serialise (`to_bytes` / `from_bytes`,
  `fingerprint()`), and a `Transcript` chains one `TranscriptEntry` per contribution
  (`seq`, `contributor`, `note`, `at`, `table_sha256`, `prev`, `hash`) with a `verify`
  that re-checks numbering, the chain and the table's fingerprint — plus a JSON round-trip.
- `zkagent ceremony init|contribute|verify` — the phase-1 ceremony as three CLI steps over
  two files (`--table pot.bin`, `--transcript transcript.json`). `contribute` draws its tau
  from OS entropy and writes nothing if the table fails its pairing check; `verify` is
  read-only and exits 0 accept / 1 reject / 2 unreadable, with `--json` giving the usual
  verdict document plus `len`, `fingerprint`, `entries`, `head` and `problems`.
- `PowersOfTau::lagrange_g1(n)` / `lagrange_g2(n)` — the Lagrange basis in the exponent,
  computed with an inverse FFT over group points. This is the "prepare phase 2" step that
  turns monomial powers of τ into the Lagrange evaluations the QAP is written in; both
  groups match the closed form `L_k(τ) = (1/n) Σ_j ω^{-kj} τ^j` in tests.
- `qap_evaluations(circuit, table)` — the QAP polynomials at τ in the exponent for every
  variable (`u_g1`, `v_g1`, `v_g2`, `w_g1`) from the R1CS matrices and the Lagrange points,
  with libsnark's `u_{num_constraints + i}(τ)` term for the instance variables. Matches
  `LibsnarkReduction::instance_map_with_evaluation` on the real circuit (release-only test,
  ignored in debug because it takes ~22 s).
- `finalize_keys(table, qap_evaluations, alpha, beta, gamma, delta)` — assembles the
  Groth16 key pair from a finished powers-of-tau table and the QAP points, with
  `[τ^i·Z(τ)] = [τ^{n+i}] − [τ^i]` for the `h` query (the table must hold `2n − 1` powers).
  Asserted field-by-field equal to `setup_with_tau` at the same τ and scalars in the
  release-only test.
- `KeyComponents` — a phase-2 key in split form so a contribution is scalar multiplication
  only (`βu/γ`, `αv/γ`, `w/γ` scaled by `b/c`, `a/c`, `1/c`; the δ side by `b/d`, `a/d`,
  `1/d`; `h·1/d`). `contribute(a, b, c, d)` then `to_proving_key()`; asserted equal to a
  direct `setup_with_tau` at the multiplied scalars.
- `KeyComponents::to_bytes` / `from_bytes` — the component key serialises and round-trips
  (asserted in the release test).
- `zkagent ceremony init-keys | contribute-keys | finish` — the phase-2 CLI over
  `KeyComponents`: build the split key from a finished table (~19 s), apply a contribution
  with four fresh scalars, then write `vk.bin` (776 B) + `pk.bin` (1,449,328 B).
- `tools/crossverify/ceremony_fixture.py` — the independent-implementation check for
  ceremony-made keys: ceremony CLI → policy → prove → our verifier ACCEPT → `snarkjs groth16
  verify` accepts the same bytes and refuses a tampered public input.
- `CHANGELOG.md`, `VERSIONING.md`, and the version consistency gate in CI.
- a project mark: SVG, PNG 16 through 512, and an `.ico`.
- `.mailmap` and `AUTHORS`; one author is one identity again (45 commits, one row).
- `CONSTITUTION.md` and `AGENTS.md`; branch protection with four required checks and admins enforced.

All notable changes to this project. Format: `semver + date`, newest first. See
[VERSIONING.md](VERSIONING.md) for what each bump means. Entries before 0.4.0 were reconstructed
from git history.

## 0.4.0+2026-11-08

### Fixed

- **the prover sampled blinding from a fixed seed.** `StdRng::seed_from_u64(0xA6E7)` was used per
  proof, so the zero-knowledge argument did not hold: identical `r` and `s` across proofs. Now
  `OsRng`, sampled fresh for every proof.
- the release workflow never published: `macos-14` is retired in this runner group and `publish`
  depends on every build, so a green Linux and Windows pair never became a release.
- internal crate pins did not follow the workspace to 0.4.0, so the tag build failed on a caret
  requirement that cannot accept a new minor before 1.0.

### Added

- `SECURITY.md`, `CONTRIBUTING.md` completed with the threat model.

## 0.3.1+2026-11-05

### Changed

- the binary's version string matches the tag, so `zkagent --version` and the release agree.
- proving key cache across MCP calls (about 1.9x faster prove).

### Added

- selective disclosure: reveal one action with its Merkle path.
- session index: several receipts, one Merkle root, one total.

## 0.2.0+2026-11-02

### Added

- MCP server, wire types, IPFS bundle publishing.
- replay ledger keyed by execution id, failing closed on unreadable state.

## 0.1.0+2026-11-02

### Added

- first proof of the stack end to end: policy, receipt, Groth16 proof, verification.
