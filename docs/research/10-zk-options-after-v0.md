# ZK options after v0: STARK, folding, PQ signatures, batch verification, MSM — December 2026

**Date.** 2026-12-27
**Purpose.** Price the six options the day's handoff asked about — STARK (Plonky3/Winterfell) on
this circuit, folding (Nova/SuperNova), post-quantum signatures (ML-DSA/SLH-DSA), Groth16 batch
verification, Pippenger MSM for the QAP, `PowersOfTau::contribute` batch-mul — and decide what,
if anything, v0 changes.
**Scope fence.** Proof-system and prover-weapon choices for the shipped statement. Not agent
frameworks, not product features.
**Method.** In-corpus reports 01 (stack audit, 2026-10-27) and 07 (benchmark numbers, 2026-10-28)
read in-tree; `ark-groth16` 0.5.0 `src/verifier.rs` read from the local cargo registry;
`zkagent-proofs::ceremony` read at master `2b41bb6`; external facts from the NIST FIPS 204/205
PDFs, IACR ePrint entries and GitHub repos listed in Sources, read 2026-12-27. Nothing below was
newly benchmarked **except** where a project measurement is named (`docs/MEASUREMENTS.md`).
Every "would cost / would save" figure without a measurement is labelled **analysis**.

**The one premise this report corrects.** The handoff listed `sunspot` under folding. `sunspot`
is not a folding toolkit: its README is "tools to prove and verify noir circuits on solana" —
ACIR → CCS → Groth16, no Nova [6]. The Nova-family tool for R1CS/Noir frontends is **Sonobe**
(PSE, Nova/HyperNova) [7]; `microsoft/Nova` is the reference implementation [5].

---

## 0. What the shipped stack is (so the options are priced against it)

| | value | source |
|---|---|---|
| proof system | Groth16 over BN254, arkworks 0.5.x, format 3 | `docs/ARCHITECTURE.md` |
| circuit | 7,442 constraints, 16 public inputs | `docs/MEASUREMENTS.md` |
| proof artifact | 128 B | `docs/MEASUREMENTS.md` |
| verify | ~11 ms wall, of which pairing check 1.9 ms, vk parse 2.0 ms, `process_vk` 1.6 ms, proof parse 0.3 ms | `docs/MEASUREMENTS.md` |
| prove | 0.43–0.64 s (parallel), 1.02–1.16 s (serial) | `docs/MEASUREMENTS.md` |
| setup | single-party 0.19 s, or the two-phase ceremony CLI (powers-of-tau + phase-2 keys) | `docs/CEREMONY.md` |
| authority | Ed25519 over `SHA256(POLICY_DOMAIN ‖ canonical policy)`; 32-byte key, 64-byte signature | `crates/zkagent-core/src/authority.rs` |

---

## 1. STARK (Plonky3 / Winterfell) vs Groth16 on the 7,442-constraint circuit

**What is measured, elsewhere.** Report 07's benchmark table (the 2026 IACR contract-validated
harness): on the same small workloads Plonky3 peaks at 11 MB and Winterfell at 8.3 MB; Winterfell
verifies in 0.36 ms and Groth16 in 1.4 ms; but a STARK proof is **not** constant-size — the zkVM
core STARK proof in that table is 5.67 MB against Groth16's 707 B (≈ 8,000×) [07 §2, §4]. A STARK
proof grows with circuit height and the FRI blow-up/query budget [07 §4].

**Projected on this circuit (analysis — no Plonky3 port exists).** The statement is a fixed-shape
R1CS of 7,442 constraints: a Plonky3 `uni-stark` AIR would need a fresh arithmetisation of every
gadget in `circuit.rs` (u64 comparisons via 16-bit limbs, MiMC7 trace root, the 8-slot allow-list,
the public-input binding) over a small field (BabyBear/KoalaBear/Goldilocks), i.e. the soundness
checklist re-derived on a different field. Proof size would be tens-to-low-hundreds of kB rather
than 128 B; verify would be a few ms; the prover would gain the mod-p field speed.

**What switching actually costs.** The whole `crates/zkagent-proofs` circuit layer (no code reuse
from the arkworks gadgets), a proof **format bump** (format 4), the snarkjs cross-verification
fixture (Circom/snarkjs does not target Plonky3; the independent-check story becomes Plonky3's own
verifier), and the ceremony tooling (a STARK needs no powers-of-tau). The one real gain is
**removing the trusted setup**.

**Stack health** (report 01, audited 2026-10-27): Plonky3 active (`p3-*` at 0.9.0-rc.2 then);
**winterfell stale** — last commit 2025-07-19, 15 months without one.

**Decision: stay Groth16 for v0.** Revisit only if a deployment cannot accept a trusted setup —
or as part of a post-quantum migration (§3). A second prover for the same public-input contract
would be a new crate beside `zkagent-proofs`, not a migration of it.

---

## 2. Folding (Nova / SuperNova, and what `sunspot` really is)

**What folding is for.** Incrementally verifiable computation: fold each step's instance into one
running instance instead of proving each step separately. Nova (ePrint 2021/370) introduced
folding schemes; a folded proof is O(|F|) group elements, O(log |F|) after compression [3][5].
SuperNova (ePrint 2022/1758) generalises it to non-uniform instruction sets (per-instruction
circuits) [4].

**Tooling, corrected.** `sunspot` [6] is a Noir→Solana **Groth16** toolbox (ACIR → CCS → Groth16
prover/verifier/Solana program), **not** a folding toolkit. The folding tool for R1CS/Noir/Circom
frontends is **Sonobe** (PSE; Nova/HyperNova) [7]; the reference implementation is
`microsoft/Nova` [5]. For post-quantum folding there is Neo/SuperNeo (lattice-based folding over
CCS, 2026) [8].

**What it would buy here: nothing for v0.** One receipt proves ≤ 8 actions in ~0.5 s; a session
chains receipts with a Merkle root over their trace roots in an unsigned JSON index
(`docs/ARCHITECTURE.md`, `session.rs`) — no proof recursion is needed to make that aggregate
credible, because every receipt is still individually verified. Folding would matter for one
**fixed-size proof over an unbounded sequence** (an agent's lifetime, say) — a product feature,
not a gap. Cost to get there: a second proof system next to Groth16 (a folding-friendly curve
cycle, not BN254) and the circuit again in the folding frontend.

**Decision: no folding in v0.**

---

## 3. Post-quantum signatures (ML-DSA / SLH-DSA)

**Sizes, from the standards.**

| scheme | public key | signature |
|---|---:|---:|
| ML-DSA-44 (FIPS 204) | 1,312 B | 2,420 B |
| ML-DSA-65 | 1,952 B | 3,309 B |
| ML-DSA-87 | 2,592 B | 4,627 B |
| SLH-DSA-SHA2-128s (FIPS 205) | 32 B | 7,856 B |
| SLH-DSA-SHA2-128f | 32 B | 17,088 B |
| SLH-DSA-SHA2-192s | 48 B | 16,224 B |
| SLH-DSA-SHA2-192f | 48 B | 35,664 B |
| SLH-DSA-SHA2-256s | 64 B | 29,792 B |
| SLH-DSA-SHA2-256f | 64 B | 49,856 B |

(FIPS 204 Table 2 [1]; FIPS 205 parameter-set sizes [2].) A policy file is a few hundred bytes;
a 2.4–7.9 kB signature is not a real cost, and verification of ML-DSA is sub-millisecond; SLH-DSA
is hash-bound and slower but still fits a verifier's budget.

**What a migration would touch.** `SignedPolicyFile.authority_pubkey` / `.signature` (hex),
`zkagent-core::authority` (`verify_policy_signature`, `policy_signing_message`, `SignatureBytes`
= 64 B, `SECRET_KEY_BYTES` = 32 B), the CLI `--authority-key` file format, and a format bump —
the same shape as the MCP-parity work.

**The part that makes it bigger than it looks: a PQ signature alone does not make the artifact
post-quantum.** Groth16 over BN254 is broken by a quantum adversary (Shor in G1/G2: soundness and
the setup's secret assumptions), so policies signed with ML-DSA could still be paired with forged
proofs. A PQ story is a full-stack migration: PQ proof system (STARK — §1 — or lattice folding
Neo/SuperNeo [8]) **and** PQ signatures **and** PQ hashing. The only cheap hedge is a **hybrid**
policy signature (Ed25519 + ML-DSA in one policy file), which hardens the signature component
only.

**Decision: no PQ change for v0; no "quantum safe" claim anywhere.** `SECURITY.md` carries no
quantum claim today (checked 2026-12-27) — keep it that way and add the migration note when a
PQ path is actually built.

---

## 4. Groth16 batch verification (`multi_pairing`, randomized batching)

**What one verify does** (`ark-groth16` 0.5.0 `verifier.rs`, read from the cargo registry [10]):
`prepare_inputs` builds one G1 point `Σ x_i · γ_abc[i]`, then **one** `multi_miller_loop` over
three pairs — `(a, b)`, `(prepared_inputs, -γ)`, `(c, -δ)` — **one** `final_exponentiation`,
compared with the precomputed `e(α, β)`.

**What batching k proofs is.** Choose random `ρ_i` (required: without weights two invalid proofs
can cancel), scale each proof's equation by `ρ_i` — multiply `a_i`, `prepared_inputs_i`, `c_i`
by `ρ_i` on G1 — and check **one** `multi_miller_loop` over `3k` pairs against
`e(α, β)^{Σ ρ_i}`. One final exponentiation instead of k; one prepared VK shared.

**What it saves here (analysis).** The measured pairing check is 1.9 ms of a ~11 ms verify; the
vk parse is 2.0 ms, `process_vk` 1.6 ms, proof parse 0.3 ms, process start the rest
(`docs/MEASUREMENTS.md`). The saving is `(k−1)` final exponentiations plus loop overhead — with a
two-receipt session it is order-1 ms, noise next to the per-call process start. It pays where `k`
is tens to hundreds (an auditor verifying a batch of bundles) and where the verifier is a
library call, not a CLI process. A `verify-batch` would be a new service/library API; the CLI
reports already treat one proof per invocation.

**Decision: not in v0.** Candidate only if a "verify many" surface appears.

---

## 5. Pippenger MSM for the QAP

**What `qap_evaluations` does today** (`zkagent-proofs/src/ceremony.rs:712`). For each matrix row
`k` with terms `(coeff, var)`: `acc[var] += L_k(τ) · coeff`. Rows with ≥ 8 terms build a
`BatchMulPreprocessing::new(L_k(τ), row.len())` table and `batch_mul(&scalars)`; shorter rows use
plain scalar multiplication. Cost is Σ over rows.

**The Pippenger shape.** Transpose: for each variable `i`, `u_i = Σ_j A[j][i] · L_j(τ)` is a
**variable-base MSM** over the Lagrange points with that column's coefficients —
`VariableBaseMSM::multi_scalar_mul(&lag_g1, &column)`. A windowed MSM is sublinear per term and
uses one window table for the whole column; the price is building the columns from the row-major
matrices (`to_matrices()` returns rows), O(nnz) memory and a transpose pass.

**Is it worth it? (analysis)** The QAP evaluation is now ~0.56 s of a 3.7 s cold `init-keys`
(measured 2026-12-27: cold median 3.695 s vs cached-QAP median 3.137 s — `docs/MEASUREMENTS.md`
"The QAP cache"), and `init-keys` runs once per ceremony because the cache covers the rest. So the
ceiling of any `qap_evaluations` optimisation is ~0.56 s of a one-time 3.7 s step. Pippenger could
plausibly cut a good part of it; **no prototype was built for this report**.

**Decision: candidate perf item, low priority.** Take it only if QAP evaluation becomes the
bottleneck again (e.g. a much larger circuit, or a machine where the 3.7 s matters).

---

## 6. `PowersOfTau::contribute` batch-mul

**What the code does** (`zkagent-proofs/src/ceremony.rs:88`): loop `i` over the table length,
`power *= tau`, then `g1[i] = g1[i] · power` and `g2[i] = g2[i] · power`; before the two
multiplications it tests `power.is_zero() || !power.inverse().is_some()`.

**Why batch-mul does not apply.** Every entry has a **different base** (each `g1[i]`/`g2[i]` is a
distinct point) and a **different scalar** (`τ^i`): that is k independent variable-base scalar
multiplications, not one MSM. `BatchMulPreprocessing` (the table trick used in `qap_evaluations`)
needs a common base; Pippenger's MSM sums `Σ s_i P_i` into one point, which is not the operation
here. No amount of windowing changes the shape.

**What is actually there to win (analysis, not measured).** The per-entry
`power.inverse().is_some()` is a full field inversion for every `i` — 16,384 inversions — when
`power.is_zero()` alone would do (in a field every non-zero element is invertible). An inversion
is hundreds of field multiplications, the same order as a scalar multiplication step; dropping
it is the cheap change, if a measurement shows it matters. `contribute` is 12–13 s in the
ceremony rehearsal (16,384 powers, both curves), runs once per contributor, and is already
outside the critical path of a ceremony that humans are driving.

**Decision: no batch-mul work. If anything, measure removing the per-entry inversion first.**

---

## 7. Verdict table

| # | Option | v0 decision | What would change it |
|---|---|---|---|
| 1 | STARK (Plonky3/Winterfell) instead of Groth16 | **stay Groth16** | a deployment that cannot accept a trusted setup; also the proof half of a PQ migration |
| 2 | Folding (Nova/SuperNova/Sonobe) | **no** | one fixed-size proof over an unbounded session sequence |
| 3 | PQ signatures (ML-DSA/SLH-DSA) | **no** (hybrid signature is the only cheap hedge) | a full PQ migration: PQ proof system + PQ signatures |
| 4 | Groth16 batch verification | **no** for 2-receipt sessions | batches of tens–hundreds of proofs, library-level verify |
| 5 | Pippenger MSM for the QAP | **candidate, low priority** | QAP evaluation (≈ 0.56 s of 3.7 s) becoming the bottleneck again |
| 6 | `PowersOfTau::contribute` batch-mul | **does not apply**; measure dropping the per-entry inversion | `contribute` cost on a slower host |

**What is not verified here.** No Plonky3 port, no Pippenger prototype, no batch-verify prototype
and no `contribute` timing experiment were built; the splitting of the 1.9 ms pairing cost into
Miller-loop vs final-exponentiation is not measured; ML-DSA/SLH-DSA verification times are
standard-level claims, not measured on our hardware; the folding and PQ statements rest on the
papers and repositories in Sources.

## Sources

1. NIST. *FIPS 204 — Module-Lattice-Based Digital Signature Standard* (ML-DSA; Table 2 sizes). https://tsapps.nist.gov/publication/get_pdf.cfm?pub_id=958463
2. NIST. *FIPS 205 — Stateless Hash-Based Digital Signature Standard* (SLH-DSA; parameter-set sizes). https://nvlpubs.nist.gov/nistpubs/fips/nist.fips.205.pdf
3. Kothapalli, Setty, Tzialla. *Nova: Recursive Zero-Knowledge Arguments from Folding Schemes.* IACR ePrint 2021/370. https://eprint.iacr.org/2021/370
4. Kothapalli, Setty. *SuperNova: Proving universal machine executions without universal circuits.* IACR ePrint 2022/1758. https://eprint.iacr.org/2022/1758
5. Microsoft. *Nova* (reference implementation). https://github.com/Microsoft/Nova
6. Reilabs. *sunspot* — "tools to prove and verify noir circuits on solana" (ACIR → CCS → Groth16). https://github.com/reilabs/sunspot
7. PSE. *Sonobe* — Nova/HyperNova folding for Noir/Circom circuits. https://github.com/privacy-scaling-explorations/sonobe
8. Nguyen, Setty. *Neo and SuperNeo: Post-quantum folding with pay-per-bit costs over small fields.* Microsoft Research, 2026. https://www.microsoft.com/en-us/research/wp-content/uploads/2026/10/Neo-and-SuperNeo.pdf
9. *Plonky3* (STARK toolkit) https://github.com/Plonky3/Plonky3 · *winterfell* (STARK prover/verifier) https://github.com/facebook/winterfell
10. arkworks. *ark-groth16 0.5.0, `src/verifier.rs`* — `verify_proof` = one `multi_miller_loop` over 3 pairs + one `final_exponentiation`; read from the local cargo registry, 2026-12-27.
11. Project files read 2026-12-27: `docs/MEASUREMENTS.md` (timings, proof sizes, QAP cache 3.695 s cold / 3.137 s warm), `docs/CEREMONY.md` (rehearsal: contribute 12–13 s, init-keys 36 s), `docs/research/07-zkml-zkvm-systems.md` (benchmark table, 5.67 MB zkVM STARK proof), `docs/research/01-proving-stack-landscape.md` (Plonky3 active; winterfell last commit 2025-07-19), `crates/zkagent-proofs/src/ceremony.rs` (qap_evaluations, PowersOfTau::contribute), `crates/zkagent-core/src/authority.rs` (Ed25519 policy signature).
