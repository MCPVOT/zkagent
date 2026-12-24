# Ceremony — the multi-party trusted setup, planned and stated

Groth16 needs a circuit-specific setup, and whoever keeps the toxic waste
(α, β, γ, δ, τ) can forge proofs. Today `zkagent setup` is **single-party**
(`docs/ARCHITECTURE.md` §6 says so, the binary prints it, the README says it).
This document is the protocol for replacing that with a ceremony, what gets
published, and what each checkpoint proves. It is a plan with the first pieces
in place — not a claim that a ceremony has been run.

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
comparison; the "single-party" line is the honest label until the ceremony
below is run and the flag becomes `ceremony:<id>`.

## Steps (proposed; not yet automated)

1. Publish the circuit fingerprint and the degree (7,442 constraints, 8,192).
2. Phase 1: adopt a public BN254 powers-of-tau (with its transcript) or run one.
3. Phase 2: at least 3 independent contributors, each on their own machine,
   each publishing a transcript entry and a signed attestation.
4. Verification: `snarkjs zkey verify` on the final `.zkey` (the independent
   implementation already used by `docs/CROSSVERIFY.md`).
5. Finalize: write `vk.bin` / `pk.bin`, publish `vk_sha256` in the release
   notes, and have `zkagent verify` print the pinned hash.

## Honest status

- **Not implemented** as a command: no `zkagent ceremony contribute` exists.
  A native arkworks phase-2 contribution is the open piece; snarkjs can do the
  whole ceremony only if the circuit is mirrored in circom, which it is not.
- **In place now:** `vk_sha256` / `pk_sha256` on setup output, so a deployment
  can pin the key pair and detect substitution.
- **What this does not fix:** a ceremony raises the bar for soundness; it does
  not fix the three structural limits (agent-authored ledger, local replay
  guard, no execution binding) that `SECURITY.md` names.
