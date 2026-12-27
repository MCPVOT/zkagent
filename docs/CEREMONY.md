# Ceremony — the multi-party trusted setup, built and stated

Groth16 needs a circuit-specific setup, and whoever keeps the toxic waste
(α, β, γ, δ, τ) can forge proofs. Today `zkagent setup` is **single-party**
(`docs/ARCHITECTURE.md` §6 says so, the binary prints it, the README says it).
This document is the protocol for replacing that with a ceremony, what gets
published, and what each checkpoint proves. Both phases are now `zkagent
ceremony` commands — not a claim that a ceremony has been run.

## What has to be removed

| toxic element | what it lets its holder do |
|---|---|
| τ | evaluate the QAP polynomials at a point they know |
| α, β | cancel the linear-combination terms |
| γ, δ | forge proofs for statements nobody attested |

A single party who generates all five and then deletes them is asking to be
trusted. A ceremony makes that trust **at least one of N parties was honest**:
the final parameters are only sound if any one contributor destroyed its own
randomness.

## The two phases

1. **Phase 1 — powers of tau (universal, BN254).**
   A sequence of contributions that fixes τ in the exponent up to a circuit's
   degree: `{τ^i·G1}`, `{τ^i·G2}` up to the circuit size (here 7,442
   constraints → degree ≥ 8,192). This can be reused from a public BN254
   ceremony, checked against its published transcript hash, or run fresh.
2. **Phase 2 — circuit specific.**
   Each contributor multiplies its own random α, β, γ, δ and τ into the phase-1
   parameters; the result is the `pk.bin` / `vk.bin` pair. Contributions are
   separate processes on separate machines; the coordinator only relays files
   and cannot contribute without leaving a transcript entry.

## Contribution transcript (the thing a verifier checks)

Each step is a file with a hash chain — the snarkjs `zkey contribute` scheme,
which `tools/crossverify` already interoperates with:

```
entry_i = {
  prev: sha256(entry_{i-1}),
  contributor: <public id / signature>,
  contribution_hash: sha256(<bytes of the contributed file>),
  attestation: "I ran <binary> with fresh OS entropy; I destroyed my randomness."
}
```

The chain is worth what the weakest link is: an entry only proves a file was
hashed. What stops a lying coordinator from claiming an entry it made itself is
the ceremony design (public participants, recorded announcements), not the
hash. Write both down; the transcript is evidence, not a proof.

## What a deployment pins

`zkagent setup --json` now prints, and `zkagent_verify`/`setup` return:

```json
{
  "keys_dir": "keys",
  "verifying_key_bytes": 776,
  "proving_key_bytes": 1449328,
  "vk_sha256": "…64 hex…",
  "pk_sha256": "…64 hex…",
  "setup": "single-party (not a ceremony)"
}
```

A host that pins `vk_sha256` sees a re-generated or substituted key pair in one
comparison; the "single-party" line is the honest label; no code path changes it after a
ceremony — a host that pins `vk_sha256` is how a re-generated or substituted
key pair is noticed.

## Steps (automated by `zkagent ceremony`)

1. Publish the circuit fingerprint and the degree (7,442 constraints, 8,192).
2. Phase 1: adopt a public BN254 powers-of-tau (with its transcript) or run one —
   `ceremony init --len 16384`, then `ceremony contribute` per party,
   `ceremony verify` after every step.
3. Phase 2: at least 3 independent contributors, each on their own machine —
   `ceremony init-keys`, `ceremony contribute-keys` per party, `ceremony finish`
   per contribution round.
4. Verification: `snarkjs zkey verify` needs the circuit mirrored in circom,
   which it is not; the independent check that does run is
   `tools/crossverify/ceremony_fixture.py`, which has `snarkjs groth16 verify`
   accept the ceremony's own proof bytes.
5. Finalize: `ceremony finish` writes `vk.bin` / `pk.bin`; publish `vk_sha256`
   in the release notes and have `zkagent verify` print the pinned hash.

## Independent check

`tools/crossverify/ceremony_fixture.py` drives the whole path — `ceremony init → contribute →
init-keys → contribute-keys → finish`, then `policy`, `prove`, our own `verify` (ACCEPT), the
crossverify exporter, and `snarkjs groth16 verify` on the same bytes (OK), plus a tampered
public input (invalid proof). That is the evidence the ceremony's key arithmetic is standard
Groth16, not just self-consistent.

## Honest status

- **In place now (phase 2 CLI):** `zkagent ceremony init-keys --table pot.bin --keys comp.bin`
  (QAP evaluations + one random α/β/γ/δ from OS entropy; measured 2026-12-27 under
  `evox2-build-run` at 50 % CPU quota: **3.7 s cold, 3.1 s with the cached QAP**, so the
  `<keys>.qap` cache keyed by the table's fingerprint saves ~0.6 s — the key assembly
  dominates; a tampered cache header forces a recompute, see `docs/MEASUREMENTS.md`),
  `ceremony contribute-keys --keys comp.bin` (four fresh scalars), and
  `ceremony finish --keys comp.bin --out keys/` (writes `vk.bin` 776 B and `pk.bin`
  1,449,328 B — the sizes the single-party setup produces). Smoke-tested end to end.

- **Not yet done:** a ceremony with independent participants has not been run.
  `snarkjs zkey verify` cannot run because the circuit is not mirrored in circom; the
  independent check is `snarkjs groth16 verify` in
  `tools/crossverify/ceremony_fixture.py` (see above).
- **In place now:** `vk_sha256` / `pk_sha256` on setup output, so a deployment
  can pin the key pair and detect substitution.
- **In place now:** `zkagent_proofs::PowersOfTau` — phase 1 as a table of `τ^i` in G1 and G2:
  `init(len)`, `contribute(tau)` (multiplies entry `i` by `τ^i`; refuses zero), `verify()`
  (sampled pairing checks `e(g1[i], g2[0]) == e(g1[0], g2[i])`). Tests: two contributions
  multiply to one secret, a contributed table verifies, a zero contribution is refused, a
  tampered entry fails. Tables serialise (`to_bytes` / `from_bytes`, sha256 via
  `fingerprint()`); `Transcript` / `TranscriptEntry` chain one entry per contribution
  (`seq`, `contributor`, `note`, `at`, `table_sha256`, `prev`, `hash`), `verify(&table)`
  re-checks numbering, the hash chain and that the table matches the last entry, and JSON
  round-trips.
- **In place now:** the `zkagent ceremony` CLI over that machinery —
  `ceremony init --table pot.bin --transcript transcript.json [--len 16384]`
  (`--len` takes 2..=131,072, `MAX_TABLE_POWERS`; phase 2 needs at least 2n − 1 = 16,383),
  `ceremony contribute --table … --transcript … --contributor NAME [--note TEXT]`
  (a fresh tau from OS entropy; nothing is written if the pairing check fails),
  `ceremony verify --table … --transcript …` (exit 0 accept, 1 reject with the problems
  listed, 2 an unreadable file).
- **In place now (phase 2, first step):** `PowersOfTau::lagrange_g1(n)` / `lagrange_g2(n)` —
  the Lagrange basis evaluated in the exponent from the monomial powers, via an inverse FFT
  over group points (`ark-poly`'s `DomainCoeff` covers curve points). Both match the closed
  form `L_k(τ) = (1/n) Σ_j ω^{-kj} τ^j` in tests.
- **In place now (phase 2, second step):** `qap_evaluations(circuit, table)` — the QAP
  polynomials at τ in the exponent for every variable (`u_g1`, `v_g1`, `v_g2`, `w_g1`),
  built from the R1CS matrices and the Lagrange points (including libsnark's extra
  `u_{num_constraints + i}(τ)` term for the instance variables). Tested against
  `LibsnarkReduction::instance_map_with_evaluation` on the real 7,442-constraint circuit —
  every point equals `G·a[i]` (release test, `--ignored`).
- **In place now (phase 2, third step):** `finalize_keys(table, qap_evaluations, alpha,
  beta, gamma, delta)` — assembles the Groth16 `ProvingKey` (and its `vk`) from the table
  and the QAP points: `[τ^i·Z(τ)] = [τ^{n+i}] − [τ^i]` for the `h` query (so the table must
  hold `2n − 1` powers), the `l` and `gamma_abc` queries as `(βu + αv + w)/δ` and `/γ`. The
  same release test asserts every field equals `setup_with_tau` at the same τ and scalars.
- **In place now (phase 2, contributions):** `KeyComponents` — the key in split form
  (`βu/γ`, `αv/γ`, `w/γ` per instance; the same over δ per witness; `h_query`; `a`/`b`
  queries) so `contribute(a, b, c, d)` is pure scalar multiplication (`b/c`, `a/c`, `1/c`;
  `b/d`, `a/d`, `1/d`; `h·1/d`) and `to_proving_key()` sums the triples. Tested: initialize
  with (3,5,11,13), contribute (2,7,17,19), and the result equals a direct setup at
  (6,35,187,247) field by field. The CLI is `ceremony init-keys | contribute-keys |
  finish`, and the independent check is `tools/crossverify/ceremony_fixture.py`.
- **In place now:** `zkagent_proofs::setup_with_tau(circuit, SetupScalars { tau, alpha,
  beta, gamma, delta }, g1, g2)` — the first piece of the plan. Four tests pin it:
  `the_reproduced_setup_matches_ark_groth16_at_the_same_tau` builds the same key with
  `Groth16::generate_parameters_with_qap` and asserts every field is byte-equal; a proof
  made from the key verifies; a tau inside the evaluation domain is refused. A first draft
  was wrong in `l_query` (iterated to `qap_num_variables` instead of the vector's length),
  which is exactly the kind of slip that parity test exists to catch.
- **What this does not fix:** a ceremony raises the bar for soundness; it does
  not fix the three structural limits (agent-authored ledger, local replay
  guard, no execution binding) that `SECURITY.md` names.

## Scoping the native phase-2 path (read against `ark-groth16` 0.5.0)

The design note this implementation was built from; kept because the crate constraints it
describes are still true.

The internals the ceremony would build on, as they actually are:

- `Groth16::generate_parameters_with_qap(circuit, alpha, beta, gamma, delta, g1_generator,
  g2_generator, rng)` is `pub`. **The five toxic scalars are arguments** — good.
- **The evaluation point `t` is not an argument.** `generate_random_parameters_with_reduction`
  samples it inside (`domain.sample_element_outside_domain(rng)`), and the QAP map is
  computed at that `t` (`QAP::instance_map_with_evaluation(cs, &t)` returns the `a`, `b`, `c`
  vectors every query is built from). Today the crate cannot take a ceremony's τ.
- `ProvingKey`'s fields (`vk`, `beta_g1`, `delta_g1`, `a_query`, `b_g1_query`,
  `b_g2_query`, `h_query`, `l_query`) are all `pub`, and `VerifyingKey`'s are too — so a
  contributed key can be assembled and serialized without touching the crate.

So a native phase 2 is three separable pieces — all three are now in place (`setup_with_tau`,
`PowersOfTau`, `KeyComponents` / `finalize_keys`):

1. **Vendor the generator body** (~70 lines) into `zkagent-proofs` with `t: E::ScalarField`
   as a parameter instead of a sampled value. No circuit change, no API change for callers.
2. **Phase 1** — either adopt a public BN254 powers-of-tau covering degree ≥ 8,192
   (with its published transcript, re-checked) or run our own: the same generator body with
   `alpha, beta, gamma, delta` fixed and a contributed `t` is a powers-of-tau step.
3. **Phase 2 contribution** — the snarkjs zkey recipe, one process per party:
   `alpha ← a·alpha`, `beta ← b·beta`, `delta ← d·delta`, `t ← τ·t` (multiplying each
   query by the matching power), each contributor publishing only the file and its hash.

Testing that first, before any of it counts: freeze one `snarkjs` phase-2 fixture, re-derive
its final `.zkey` with the Rust code, and assert `snarkjs zkey verify` agrees. That is the
same independent-implementation trick `docs/CROSSVERIFY.md` used for proofs.

Estimate, before it was built: **2–3 focused days** for the three pieces plus the fixture
test; the risk sits in the contribution arithmetic, not in the plumbing. What was built
instead of a `.zkey` round-trip is the `ceremony_fixture.py` check above (`snarkjs groth16
verify` on our proof bytes), because `zkey verify` needs the circom mirror.

## Rehearsal (single machine, 2026-12-26)

A rehearsal, **not** a ceremony: one operator, three contributor names, to measure the steps
and catch a broken path before a real run. `zkagent 0.6.0`, release build, 50 % CPU quota.

| step | time | notes |
|---|---|---|
| `ceremony init` (16,384 powers) | < 1 s | `pot.bin` 1,572,872 B, transcript 19 B (no entries yet) |
| `ceremony contribute` × 3 | 12–13 s each | one fresh τ from OS entropy; transcript +1 entry |
| `ceremony verify` | 4 s | pairing consistency + transcript chain |
| `ceremony init-keys` | 36 s | QAP evaluations for the 7,442 constraints; a later run on the same table loads `<keys>.qap` (a quiet-host re-measure on 2026-12-27: 3.7 s cold / 3.1 s warm, `docs/MEASUREMENTS.md`) |
| `ceremony contribute-keys` × 2 | 4 s each | four fresh scalars |
| `ceremony finish` | 2 s | `vk.bin` 776 B, `pk.bin` 1,449,328 B — the single-party sizes |

The resulting key pair proved and verified the README fixture (`prove` 2 s, `verify`
ACCEPT). What remains is a real ceremony: independent parties, published transcripts, and a
`vk_sha256` registered in the release notes and checked by `zkagent verify`.
