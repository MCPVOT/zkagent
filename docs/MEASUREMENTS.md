# Measurements — raw method and output

Anything quoted in ARCHITECTURE.md §7 or the skill's `substrate-notes.md` should
trace back to a command here. Re-run and replace, never copy from memory.

## Measurement provenance

Numbers in this repository come from three different apparatuses, and only the
first is a claim about the shipped code.

| Kind | Apparatus | Cite it for |
|---|---|---|
| **project-measured** | the release binary in this repo, on the machine below | claims about this code |
| **research-probe** | a separate probe program on an **arkworks 0.6.0** tree | order-of-magnitude reasoning |
| **borrowed** | a paper or vendor benchmark | context only |

| Number | Value | Provenance |
|---|---|---|
| circuit size | 7 442 constraints, 16 public inputs | project-measured (`constraint_count_is_sane`) |
| probe circuit (research doc 05 §4.2) | 2 162 constraints, 9 public inputs | research probe on 0.6.0, earlier circuit shape |
| SMT non-membership gadget | `c(d) = 243·d + 2` | research probe on 0.6.0 — re-measure before budgeting |
| delegation hop | 1 021 constraints | research probe on 0.6.0 |
| zkVM proving floor | 3.3–16 GB RAM | borrowed benchmark |

The 2 162 figure and the 7 442 figure are both real; they measure different
circuits. Conflating them is the error, so neither is deleted. See
`docs/research/README.md#measurement-provenance`.

## Circuit size and public-input arity

```bash
cargo test -p zkagent-proofs constraint_count_is_sane -- --nocapture
```
```
constraints = 7442, instance variables = 17
test result: ok. 1 passed
```
17 instance variables = 16 public inputs + the constant-one slot. The test
asserts both numbers, so a regression fails rather than shifting silently.

The jump from 3 333 is the MiMC trace root (issue #7): seven internal 2-to-1
nodes over the eight padded digests at 660 constraints each = 4 620, replacing
the 511 constraints the old per-digest 64-bit decompositions cost. The issue's
own cost table priced "depth 3" as three nodes (1 980); a depth-3 tree over
eight leaves has seven, which is the number measured here.

A second test, `public_input_order_matches_the_allocation_order`, compares the
constraint system's `instance_assignment` to `public_inputs()` element by
element. It was verified to FAIL when the vector is deliberately permuted — the
defect class it exists for is a permuted vector, where every individual input is
correct and the proof still does not verify.

## Test suite

```bash
cargo test --workspace
```

Re-measured **2026-11-01 on Linux** (Omarchy, rustc 1.99.1, `CARGO_BUILD_JOBS=4`):

```
running 31 tests  ... test result: ok. 31 passed   (zkagent-core)
running 21 tests  ... test result: ok. 21 passed   (zkagent-ipfs)
running  7 tests  ... test result: ok.  7 passed   (zkagent-mcp)
running 18 tests  ... test result: ok. 18 passed   (zkagent-proofs)
running 11 tests  ... test result: ok. 11 passed   (zkagent-verifier)
running  9 tests  ... test result: ok.  9 passed   (zkagent-service, tests/service.rs)
running  5 tests  ... test result: ok.  5 passed   (zkagent-service, tests/bundle.rs)
TOTAL passed: 102  failed: 0
```

Two things the earlier `28 / 17 / 10` counts got wrong, both worth knowing:

- **The counts are stale.** The repository grew; `cargo test` alone also builds
  each crate's harness separately, so the per-crate lines are what to compare,
  not a remembered total.
- **Feature-gated test binaries report `running 0 tests` and `ok`.** The
  `tests/gateway.rs` binaries need `--all-features`; a zero-count `ok` is not a
  passing suite. Check the counts, not the colour.

The timings elsewhere in this file remain the **Windows** measurements; they have
not been re-taken on Linux, and per the provenance rule they must be labelled as
such until they are.

## End-to-end CLI, including negative controls

```bash
Z=target/debug/zkagent.exe
$Z setup  --seed 7 --out keys/
$Z policy --max-amount 1000 --max-per-action 300 --expires-at 2000 \
          --chain-id 1 --targets 3,7,9 --authority-key authority.hex --out policy.json
echo '{"total_amount":400,"action_count":2,"completed_at":1500,"chain_id":1,"execution_id":1001,"trace_root":"00…00"}' > receipt.json
# the trace_root value above is a placeholder: `prove` derives it from the
# private digests and writes the completed receipt back over this file.
echo '[{"target":3,"amount":250,"trace_digest":11},{"target":7,"amount":150,"trace_digest":22}]' > actions.json
$Z prove  --keys keys/ --policy policy.json --receipt receipt.json --actions actions.json --out proof.json
$Z verify --keys keys/ --policy policy.json --receipt receipt.json --proof proof.json --now 1600
$Z publish --keys keys/ --policy policy.json --receipt receipt.json \
           --proof proof.json --actions actions.json --out attestation.json --blocks blocks/
```
```
ACCEPT
circuit:   7442 constraints, 16 public inputs, format v3
pk.bin 1449328   vk.bin 776   proof.json 2319
```

Format 3, release build, measured on the seat (mcpvot, Ryzen 5 4600H, 2026-11-02):
setup 0.12 s, prove 0.680–0.694 s over three runs, verify 0.007 s, publish 0.021 s.
The earlier range in the timings table below (prove 0.66–0.70 s, verify 0.048–0.091 s)
was taken on a different machine before the MiMC trace root; it is history, not a
comparison, and the two must not be quoted as a speedup.

Negative controls, all exercised through the real binary:

| Command | Output | Exit |
|---|---|---|
| verify with `total_amount: 999` | `REJECT: public inputs do not match the supplied policy/receipt` | 1 |
| verify with a bumped `execution_id` (replay) | `REJECT: public inputs do not match the supplied policy/receipt` | 1 |
| verify the same proof again with `--seen ids.json` | `REJECT: execution id 1001 was already accepted (replay)` | 1 |
| verify with a corrupt `ids.json` | `error: replay state ids.json is unreadable (...); refusing to verify against an unknown set of accepted executions` | 2 |
| verify a policy with `max_amount` edited to 999999 | `REJECT: policy signature is not valid for this policy` | 1 |
| `policy` with no `--authority-key` and no `--seed` | `error: policy: no authorisation key. Pass --authority-key <path> ...` | 2 |
| `policy --seed 99` (demo path) | `warning: signing with DEMO seed 99. That key is reproducible ... forgeable by anyone` on stderr, policy still written | 0 |
| `policy --seed 5 --authority-key auth.hex` | `error: the argument '--seed <SEED>' cannot be used with '--authority-key <AUTHORITY_KEY>'` | 2 |
| verify without `--now` | `warning: --now not supplied, so the future-dating check is skipped` on stderr, then `ACCEPT` | 0 |
| verify with `execution_id: 0` | `REJECT: receipt has no execution id (0), so replay cannot be detected` | 1 |
| verify an expired receipt | `REJECT: policy was expired at the receipt's completion time` | 1 |
| prove with amount 400 (cap 300) | `error: policy rejected: action amount 400 exceeds per-action cap 300` | 2 |
| prove with target 4 (not in {3,7,9}) | `error: policy rejected: target 4 is not in the allow-list` | 2 |
| prove with 9 actions (max 8) | `error: policy rejected: 9 actions supplied, maximum is 8` | 2 |

The semantic checks run **before** the public-input binding. Otherwise every
specific defect is reported as the same generic "inputs do not match", because a
mismatched receipt fails binding for whatever reason it mismatched. Ordering the
cheap refusals first is what lets those messages name the real cause.

## Timings, serial vs parallel

`ark-groth16`'s `parallel` feature (rayon) is enabled in
`crates/zkagent-proofs/Cargo.toml`. Same artifacts, same machine:

| Run | Serial prove | Parallel prove |
|---|---|---|
| 1 | 1.024 s | 0.672 s |
| 2 | 1.017 s | 0.430 s |
| 3 | 1.164 s | 0.471 s |
| 4 | — | 0.599 s |
| 5 | — | 0.638 s |

Proving: **1.02–1.16 s serial → 0.43–0.64 s parallel** (~2×). Verification is one
pairing check and is unaffected: **0.048–0.091 s** including ~40 ms of process
startup. Setup with the parallel build: **0.187 s** (0.565 s on the earlier
serial build; both are dominated by the same NTT work).

Keeping `parallel` on is a deliberate trade: rayon in the dependency tree and a
little peak memory for ~2× proving. A memory-constrained box can build serial —
on the droplet, memory is the constraint (3 GB total), not CPU.

## Where `prove` actually spent its ~920 ms, and what fixed it

Measured **2026-11-04** (Ryzen 5 4600H, 6c/12t, release, `CARGO_BUILD_JOBS=4`,
2 actions, 7 442 constraints). Phase timers were temporary and are not in the
shipped code; the numbers are the reason the shipped code has the shape it has.

| Phase | Before | After |
|---|---|---|
| read + decompress `pk.bin` (1 449 328 B) | **734 ms** | **258 ms** |
| synthesize the circuit + `is_satisfied` | 26 ms | 25 ms |
| Groth16 (witness map + MSMs) | 149 ms | 132 ms |
| process start, policy parse, write proof | ~15 ms | ~15 ms |

The surprise is that the arithmetic was 19% of the command. `pk.bin` is 45 291
compressed points and decompressing one costs a field square root; arkworks'
`impl CanonicalDeserialize for Vec<Affine>` solves them **one at a time**,
whereas it already parallelises the on-curve/subgroup `batch_check` with rayon.
So the serial part was the square roots.

Two changes, both with the constraint system and the proof untouched:

1. `crates/zkagent-proofs/src/keyfile.rs` decompresses the fixed-width point
   blocks on the rayon pool (same bytes, same field order, same per-point
   validation; a test asserts the parallel reader equals the derived one and
   that re-serialising it reproduces the input byte for byte). **734 → 258 ms.**
   Dropping validation would take it to 87 ms — measured, rejected: the key is
   still checked, just checked in parallel.
2. `prove` used to synthesize the circuit twice (once to check the witness, once
   inside `Groth16::prove`). It now proves from the constraint system it already
   synthesised and checked. **175 → 157 ms of prover CPU.**

Before/after, alternating binaries so both see the same thermal state (6 runs
each; identical fixture, keys, policy and actions):

| | before | after |
|---|---|---|
| `prove` | 941 925 931 921 930 916 ms → mean **927**, range 916–941 | 423 446 439 441 436 439 ms → mean **437**, range 423–446 |
| `verify` | 11 13 13 11 14 12 ms → mean **12.3** | 12 11 11 11 11 9 ms → mean **10.8** |
| startup (`version`) | 6 ms | 5 ms |

`prove` is **2.12×** faster. `verify` is unchanged within noise — it was not
touched, and this run says so rather than claiming a win.

Artifacts are unchanged, checked rather than assumed: `setup --seed 7` still
produces `pk.bin` and `vk.bin` with the same sha256 as before the change, and
the `proof.json` for the fixture is byte-identical (sha256
`9763e5c6…1392cd3`).

*Update after the RNG fix:* that byte-identity was itself a defect. Blinding was drawn from a
fixed seed, so identical witnesses produced identical proofs. `r` and `s` now come from
`OsRng` on every call, so two proofs over this fixture differ and both verify. The sentence
above is kept as the record of the perf change, not as a property to preserve; the key files
from a seeded setup are still reproducible, and `--seed` is now explicitly test-only.

### Tried, measured, reverted

* **`lto = "fat"`** (was `"thin"`): prove 436 448 453 ms → mean 446 vs 430 with
  thin. Slightly worse, and the build went from ~25 s to 80 s. Reverted.
* **Rayon thread count** `RAYON_NUM_THREADS=1/2/4/6/8/12`: 2330 / 1489 / 1102 /
  1010 / 951 / 922 ms (best of 3). More than the 6 physical cores keeps helping
  — MSM is throughput-bound, not latency-bound — so the default (one thread per
  logical CPU) is already the right setting. No change made.
* **Verifier (11 ms)**: `vk` parse 2.0 ms (0.74 ms of it subgroup checks),
  proof parse 0.3 ms, `process_vk` 1.6 ms, pairing 1.9 ms, the rest process
  startup. Parallelising the vk parse and `process_vk` would recover roughly
  1.3 ms of 11 ms for two more custom parsers — not worth the surface. Left
  alone deliberately.

## The MCP server pays the key load once, not per call

A one-shot CLI pays the 258 ms decompress once and exits, which is why nothing
was cached. `zkagent-mcp` is the opposite: one process, many `tools/call`s, so it
paid the same 258 ms on **every** prove. Measured **2026-11-05** (same laptop,
release, `CARGO_BUILD_JOBS=4`, 2 actions) by driving the real binary over stdio —
one process, `initialize` → `zkagent_setup` → `zkagent_authorize` → repeated
`tools/call zkagent_prove` — with the client timing each request from write to
response.

The two binaries (`master` and `perf/mcp-keycache`) were **alternated**, five
rounds each with five prove calls per round, median per call index. The laptop's
load average was ~20 during the run, so single samples are worthless here; the
alternation is what makes the comparison fair.

| prove call | `master` | `perf/mcp-keycache` |
|---|---|---|
| 1 (cold) | 413 ms | 432 ms |
| 2 | 468 ms | 180 ms |
| 3 | 409 ms | 154 ms |
| 4 | 441 ms | 176 ms |
| 5 | 398 ms | 159 ms |

Warm calls: **438 → 158 ms** median, **280 ms per call saved** — the 258 ms
decompress plus the 1.45 MB read. The first call is unchanged within noise, which
is the point: the work did not move, it stopped being repeated.

A regenerated key is not served from cache. After the warm calls the harness ran
`zkagent_setup` again (seed 99) **in the same process** and proved again:

| | master | perf/mcp-keycache |
|---|---|---|
| prove right after a regeneration | 407 ms (median) | 416 ms (median) |
| vs. warm median | −31 ms | **+258 ms** |

On `master` a regeneration costs nothing extra because every call reloads anyway.
On the branch it costs exactly one reload — a full `pk.bin` parse — and the proof
that follows verifies against the **new** `vk.bin` (the harness verifies both
before and after regeneration; both `ACCEPT`). The deterministic version of the
same evidence is in the unit tests: two prove calls through the tool surface leave
`loads == 1`, a regeneration makes it 2, and a corrupt `pk.bin` is an error on
every call rather than a silent fall back to the cached key.

The cache is one slot, keyed by the canonical keys directory plus a fingerprint of
**both** key files: length, mtime (ns), ctime (ns) and an FNV-1a hash of the first
and last 4 KiB. Length alone cannot detect a rerun — `setup` rewrites `pk.bin` to
exactly 1 449 328 bytes every time — and the content probe is what makes a
same-length rewrite visible on a filesystem with coarse timestamps. One slot, not
an LRU: a server serves one workspace, and the entry is bounded at the size of one
parsed key (~3 MB of points) by construction. Retaining it does not show up in
RSS — `VmRSS` is 26.1 MB after two proves with the cache and 27.7 MB without it,
because the peak during a prove already holds the same structures.

Not cached: the verifying key used by `zkagent_verify` (2 ms of a 12 ms verify —
see above, deliberately left alone), and the policy (a few hundred bytes, and it
must be re-read to notice an edited one).

## The one measurement this project got wrong first

`keys/vk.bin` was **28 936 B** and every CLI `verify` said
`MalformedVerifyingKey`, while the unit test passed. Two causes stacked:

1. **The binary under test was stale.** `cargo test` builds test harnesses, not
   necessarily the standalone `zkagent.exe`, so the test passed against the new
   circuit while the CLI still ran the old one. When a test and the CLI disagree,
   check the binary — do not start doubting the test.
2. **The old circuit allocated public inputs with `UInt::new_input`,** which
   allocates **one public input per bit**: 896 of them. `verify_proof` then
   expected a 896-element vector and got the 14 the verifier actually has.

A vk's size is a fingerprint of its public-input count: **712 B = 15 inputs**,
28 936 B = 896. `constraint_count_is_sane` now asserts the arity, so the number
cannot drift quietly again.

## A second, subtler ordering bug found in review

Adding `execution_id` was allocated next to the other receipt scalars — the
natural place — while `public_inputs()` appended it after the allow-list. Every
individual input was correct; the proof still failed with `InvalidProof`,
because the circuit's public inputs are ordered by **allocation**, so the
verifier was supplying a permuted vector.

Two things follow, and both are now permanent:

1. **The circuit's allocation order IS the public-input order.** `public_inputs()`
   must mirror it, not tidy it.
2. A test (`public_input_order_matches_the_allocation_order`) compares the
   constraint system's `instance_assignment` to `public_inputs()` element by
   element. It was checked against a deliberately permuted vector and fails, so
   it is a guard rather than decoration.

## The QAP cache: cold vs warm `ceremony init-keys`

Measured **2026-12-27** on the EVO-X2 laptop, `zkagent 0.6.0` release binary, real
7,442-constraint circuit, under `evox2-build-run` (CPUQuota 50 %, `RAYON_NUM_THREADS=2`).
Three rounds, each in a fresh directory with its own 16,384-power table (`pot.bin`
1,572,872 B); the warm run is the second `init-keys` on the same table after the key file
was moved aside, so `<keys>.qap` is present:

| round | `init-keys`, no cache | `init-keys`, cache present | saved |
|---|---|---|---|
| 1 | 3 793 ms | 3 174 ms | 619 ms |
| 2 | 3 694 ms | 3 115 ms | 579 ms |
| 3 | 3 695 ms | 3 137 ms | 558 ms |

Cold writes `<keys>.qap` (1,186,992 B: 64-byte table fingerprint + QAP bytes); with the cache
present `keys_init` loads the evaluations instead of running `qap_evaluations`. The cache is
worth **~0.6 s of 3.7 s (≈16 %)**: `KeyComponents::initialize` (the scalar multiplications
over the key queries) dominates the command. The earlier `init-keys` 19.1 s → 11.0 s
batch-mul figure was measured on 2 pinned cores with `taskset`, not under this wrapper, so
the absolute times are not comparable round for round.

The header is the binding, not a hint: with one byte of the 64-byte fingerprint flipped,
`keys_init` takes the recompute branch and rewrites the cache
(`a_tampered_qap_cache_header_forces_a_recompute`, `#[ignore]` release test, ~10 s). The
test is mutation-checked: with the header comparison removed it fails.

## What is still not measured

* Peak RSS for **this** circuit under the parallel feature. (29 MB was measured
  serial on the droplet, for the smaller probe circuit.)
* Proving on the droplet for this circuit: the release binary here is a Windows
  PE, so the droplet needs its own `cargo build --release` (~3 min on 2 vCPU).
* Gas for an on-chain verifier: none exists yet.
