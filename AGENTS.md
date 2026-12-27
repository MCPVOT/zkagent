# Working in this repository

For a human or an agent making a change here. Architecture is in `docs/ARCHITECTURE.md`, the
non-negotiables are in `CONSTITUTION.md`, and the threat model is in `SECURITY.md`.

## Layout

```
crates/zkagent-core        vocabulary: policy, receipt, action, authority, replay state
crates/zkagent-proofs      circuit, prover, verifier, key files
crates/zkagent-verifier    verification of an artifact against a policy
crates/zkagent-service     the operations layer both the CLI and the MCP server call
crates/zkagent-cli         argument parsing, human output
crates/zkagent-mcp         MCP server
crates/zkagent-wire        wire types shared by host integrations
crates/zkagent-ipfs        bundle publishing
tools/leaderboard          contributor board: generator, attribution rules and their tests
examples/verify-it-yourself  a receipt anyone can check without this repo's code
```

The service layer is the only place that decides. The CLI and the MCP server parse and print; they
must not reimplement a verdict, a replay check or a cap check.

## Branches and merging

`master` is protected: required pull request, four required checks, admins enforced, no force push.
Direct pushes are refused at receive time with `GH006`. So:

```bash
git checkout -b <type>/<slug>
# ... change ...
git add -A && git commit -m "<type>: <what changed and why>"
git push -u origin <branch>
gh pr create --base master --fill
gh pr checks --watch
gh pr merge --squash
```

`strict` is on, so rebase if master moved while the PR was open.

## Gates before a PR

```bash
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-features
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps
python3 tools/leaderboard/test_generate.py
```

CI also cross-verifies a proof against an independent implementation and compiles the declared MSRV.
Those two catch interface drift that unit tests cannot.

## When adding a tool or a command

1. Put the decision in `zkagent-service`, not in the CLI.
2. Emit a verdict document shaped like the rest: `verdict`, `reason`, `reason_code`, `execution_id`,
   `format`. Exit codes stay `0` accept, `1` reject, `2` could not verify.
3. Refusals get a stable `reason_code` string, because callers branch on it and humans quote it.
4. Add a guard test that forces the failure: the happy path was never the risk.

## Things not to do

- Do not read secrets, `.env` files or keyrings. The proving key is public; the authority key is not.
- Do not shell out. The one subprocess this project needs is itself.
- Do not write outside the paths the host hands you.
- Do not edit `Cargo.lock` by hand, and do not bump the artifact format without a release.
- Do not merge with a red check, even as the administrator: the branch protection exists because
  that merge is easy to rationalise.

## Engineering lessons (2026-12-27 review)

Rules the codebase review (`docs/REVIEW-2026-12-27.md`) paid for. Keep them when touching the
same paths.

- **Bound a length prefix before allocating.** Every `from_bytes` in
  `zkagent-proofs::ceremony` parses a `u64` count out of a file another party wrote.
  `Vec::with_capacity(n)` on a hostile `n` (`u64::MAX / 2`) panics `capacity overflow`, or
  OOM-aborts, before a single point is decoded — reachable from `ceremony verify`,
  `contribute-keys`, `finish` and `keys_init` (the `<keys>.qap` cache). `take_count(c,
  entry_bytes)` is the pattern: `checked_mul`, compare with `c.len()`, then allocate. A
  hostile artifact is an `Err`, never a panic.
- **Record state last.** `verify_with_disclosure` writes the replay id only when the proof
  and any disclosure both accepted. Recording on the proof accept and refusing the
  disclosure afterwards burns the id: the corrected retry is told `already_accepted` about
  a command that answered reject.
- **A second claim is checked only against an accepted answer.** The disclosure is checked
  when the proof accepted and not otherwise. The CLI used to check it against a rejected
  proof and print `disclosure ACCEPT` beside `REJECT`.
- **If two shells would have to agree, the rule belongs in `zkagent-service`.** The CLI
  and the MCP server now both call `verify_with_disclosure`; before, one checked the
  disclosure only on accept and the other always.
- **A guard test must fail on the old code.** Mutation-check it before believing it: the
  QAP cache tamper test fails when the fingerprint comparison is removed, and the parser
  tests panic with `capacity overflow` without `take_count`.

## Attribution

`.mailmap` merges git identities so one person is one author. `.git-blame-ignore-revs` keeps a
formatting commit from owning every line. If you add a mechanical reformat, add its commit hash to
that file in the same PR.

## EVO-X2 host safety (2026-12-25)
Never use max CPU or RAM. Run every heavy build/test/compile/media command through `evox2-build-run ...` (CPUQuota=50%, MemoryHigh=6G, MemoryMax=8G, CARGO_BUILD_JOBS=1, RUST_TEST_THREADS=1); one heavy job at a time, never beside browser/Chromium automation or local LLM; check `sensors | grep Tctl` first. If the 2 s / 87 C thermal guard pauses or kills anything, stop and report — never raise quotas/threads or retry uncapped without Aldo. Full rules: repo AGENTS.md and skill evox2-build-thermal-firebreak.

## Recurring loops (`/loop`) — Hermes 1.1.1
- `/loop` is for **in-session timed re-runs** (each wakeup is a normal user-role turn reading fresh state). Use **cron** (`cronjob_manage` / `ofcrm-*.timer`) for unattended or cross-restart schedules, and `/goal` for one objective with a done condition.
- **One loop per session.** Fixed intervals floor 30s (use >=5m for status checks); omit the interval for self-paced 60–900s backoff on idle waits. Always set a stop plan: `--times N`, `--until <condition>`, or end the wakeup reply with `LOOP_COMPLETE` on its own line; default backstop `loops.max_ticks=100`.
- Manage with `/loop status`, `/loop pause`, `/loop resume`, `/loop stop`. Never loop the droplet browser lane, OnlyFans presence/billing flows, heavy builds, headless Chromium or local LLM on EVO-X2; every tick costs a full turn. Load skill `hermes-loops`; full guide `Reports/HERMES-LOOPS-RECURRING-2026-12-26.html`.
