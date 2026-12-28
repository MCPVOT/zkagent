# Publish readiness — 2026-12-27

Run of the private→public checklist against `master` `0c6b536` (evidence gathered 2026-12-27).
Sections 1–4 can be run before the flip; §5 is the post-flip check. **Verdict: one blocker left —
`docs/HANDOFF-2026-12-27.md` names a person, local paths and sibling projects; move it out of the
tree before flipping.** Everything else passes, with two wording deviations noted below.

## 1. Secrets and hygiene

| check | result | evidence |
|---|---|---|
| no private key material in history | PASS | `git log -p --all \| grep -cE 'BEGIN [A-Z ]*PRIVATE KEY'` → `0` |
| no token-shaped strings in the tree | PASS | `grep -rInE 'ghp_…\|sk-…\|AKIA…\|xox[baprs]-'` → 0 hits |
| no `.env`, `keys/`, `*.pem`, `*.key`, `id_*` committed | PASS | `git ls-files` filtered for those names → empty |
| one commit identity | PASS (with `.mailmap`) | raw `git log --format='%an <%ae>'` shows two spellings — 24 `MCPVOT <mcpvot@users.noreply.github.com>` and 54 `VOT <22164026+MCPVOT@users.noreply.github.com>` (GitHub's noreply of the same account); `.mailmap` maps the second onto the first → `git shortlog -sne HEAD` = `78 MCPVOT <mcpvot@users.noreply.github.com>`. No personal address in history. |
| no other ecosystem's content | **FAIL — AGENTS.md fixed in this PR; HANDOFF open** | before this PR `AGENTS.md` §"EVO-X2 host safety" and §"Recurring loops" named a person, a private Hermes profile timer, another product and a local report path — rewritten to generic wording in this PR. `docs/HANDOFF-2026-12-27.md` still contains personal/local references (a SOUL.md path, `~/.hermes/profiles/...`, a local home path, a person's name, sibling projects) → **remove or move out of the tree before flipping**. |

## 2. Claims that must stay honest

| check | result | evidence |
|---|---|---|
| README still says the setup is single-party, not a ceremony | PASS | `README.md:128` "locally and single-party, discarding the toxic waste"; `:258` `"setup": "single-party (not a ceremony)"` |
| §5.3 "what the proof does NOT establish" present and current | PASS | `docs/ARCHITECTURE.md:290` §5.3; `:295` "It does not prove the actions actually happened." |
| known gaps stated, not deleted | PASS | `docs/ARCHITECTURE.md:316` §5.4 "Known gaps to close before \"public\"" |

## 3. Build and tests

| check | result | evidence |
|---|---|---|
| `cargo test` green on Linux and Windows | PASS | CI on `0c6b536` (PR #57): `test on ubuntu-latest` pass, `test on windows-latest` pass. Local 2026-12-27: `cargo fmt --check` rc 0, `cargo clippy --all-targets --all-features -- -D warnings` rc 0, `cargo test --all-features` rc 0, `RUSTDOCFLAGS="-D warnings" cargo doc --no-deps` rc 0 |
| release build green | PASS | local `target/release/zkagent` built 2026-12-27; latest `release.yml` run on `v0.6.0+2026-12-26` = success |
| timings refreshed, not copied | PASS | `docs/MEASUREMENTS.md` dated 2026-12-27 (verify 11 ms; prove 437 ms; init-keys 3.7 s cold / 3.1 s warm) |
| negative test per circuit constraint | PASS | C1 `per_action_overrun_fails` · C2 `total_over_cap_fails` · C3 `rejects_per_action_cap_above_total_cap` (core policy) · C4 `disallowed_target_fails` · C5 `sum_mismatch_fails` · C6 `action_count_mismatch_fails` · C7 `expired_execution_fails` · C8 `zero_execution_id_fails` · C9 `a_receipt_whose_root_is_not_the_merkle_root_of_its_digests_fails` |
| licence review | PASS (cargo-deny not installed) | `cargo metadata`: 144 packages, every one carries a licence field; the set is MIT / Apache-2.0 / BSD-2/3 / Unlicense / Unicode-3.0; the only copyleft mention is an *alternative* in `r-efi`'s `MIT OR Apache-2.0 OR LGPL-2.1-or-later` → MIT/Apache taken |

## 4. Repo mechanics

| check | result | evidence |
|---|---|---|
| LICENSE + Cargo.toml licence match | PASS, wording deviation | one `LICENSE` = MIT ("MIT License, Copyright (c) 2026 MCPVOT"); `Cargo.toml:21` `license = "MIT"`. The checklist says "LICENSE-MIT and LICENSE-APACHE present" — the repo is MIT-only (like the plugin). Keep MIT-only; the dual-licence wording is stale. |
| CI runs fmt + clippy + test on both OSes | PASS | `.github/workflows/ci.yml`: matrix `[ubuntu-latest, windows-latest]`, `cargo fmt --all -- --check` (:123), `cargo clippy --all-targets --all-features -- -D warnings` (:132), `cargo test --all-features` (:135) |
| branch protection: force push + deletion blocked | PASS | `gh api …/branches/master/protection`: `enforce_admins: true`, `allow_force_pushes: false`, `allow_deletions: false`, required checks = the five CI gates, PR required |
| tag only after the above | deviation | 10 tags exist pre-flip (`v0.1.0+2026-11-02` … `v0.6.0+2026-12-26`); the next tag after the flip follows the release procedure (bump `zkagent-*` only, then tag). |

## 5. After flipping (not run here)

- anon fetch of the repo URL renders the README;
- the private working copy still pushes;
- announce only what §2 permits.

## What this run changed in the tree

- `AGENTS.md`: the two host blocks rewritten without the person, the private profile name, the
  other product or the local report path.
- `docs/ARCHITECTURE.md`: two leftover `C1–C7` references corrected to `C1–C9` (:282, :631).

## Remaining before the flip

1. Remove or move `docs/HANDOFF-2026-12-27.md` out of the tree — it is a working note with local
   paths, a person's name and sibling projects, not a public document.
2. Licence wording: keep MIT-only (no file change needed unless dual licensing is wanted).
3. Flip visibility, then run §5.
