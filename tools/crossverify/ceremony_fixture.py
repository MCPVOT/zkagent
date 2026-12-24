#!/usr/bin/env python3
"""Phase-2 cross-check: keys made by the ceremony CLI verify in snarkjs too.

`run.py` proves that a proof from the single-party setup is standard Groth16. This does the
same for a key pair assembled by `zkagent ceremony init-keys → contribute-keys → finish`:
the ceremony produces `vk.bin` / `pk.bin`, the CLI proves with them, our verifier must
accept, and then `snarkjs groth16 verify` must accept the same bytes and refuse a tampered
copy. If the ceremony's key arithmetic were wrong, the proof would not verify anywhere.
"""
from __future__ import annotations

import argparse
import json
import pathlib
import sys
import tempfile

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import run as base  # noqa: E402  (to_snarkjs, snark_verify, _run)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--cli", default="target/release/zkagent")
    ap.add_argument("--exporter", default="examples/crossverify/target/debug/zkagent-crossverify")
    ap.add_argument("--len", type=int, default=16384, help="powers in the table (2n for this circuit)")
    ap.add_argument("--keep", action="store_true")
    args = ap.parse_args()

    root = pathlib.Path(__file__).resolve().parents[2]
    cli = (root / args.cli).resolve()
    exporter = (root / args.exporter).resolve()
    for binary in (cli, exporter):
        if not binary.exists():
            print(f"FAIL: missing binary {binary}")
            return 1

    work = pathlib.Path(tempfile.mkdtemp(prefix="zkagent-ceremony-fixture-"))
    try:
        table, transcript, comp = work / "pot.bin", work / "transcript.json", work / "comp.bin"
        keys = work / "keys"
        ceremony = [
            [str(cli), "ceremony", "init", "--table", str(table), "--transcript", str(transcript), "--len", str(args.len)],
            [str(cli), "ceremony", "contribute", "--table", str(table), "--transcript", str(transcript), "--contributor", "fixture"],
            [str(cli), "ceremony", "init-keys", "--table", str(table), "--keys", str(comp)],
            [str(cli), "ceremony", "contribute-keys", "--keys", str(comp)],
            [str(cli), "ceremony", "finish", "--keys", str(comp), "--out", str(keys)],
        ]
        for step in ceremony:
            r = base._run(step, work)
            if r.returncode != 0:
                print("FAIL in ceremony step:", " ".join(step[1:4]))
                print(r.stdout[-400:], r.stderr[-800:])
                return 1

        base._run([str(cli), "policy", "--max-amount", "1000", "--max-per-action", "300",
                   "--expires-at", "2000", "--chain-id", "1", "--targets", "3,7,9",
                   "--seed", "99", "--out", str(work / "policy.json")], work)
        (work / "receipt.json").write_text(
            '{"total_amount":400,"action_count":2,"completed_at":1500,"chain_id":1,"execution_id":1001,'
            '"trace_root":"0000000000000000000000000000000000000000000000000000000000000000"}'
        )
        (work / "actions.json").write_text(
            '[{"target":3,"amount":250,"trace_digest":11},{"target":7,"amount":150,"trace_digest":22}]'
        )

        r = base._run([str(cli), "prove", "--keys", str(keys), "--policy", str(work / "policy.json"),
                       "--receipt", str(work / "receipt.json"), "--actions", str(work / "actions.json"),
                       "--out", str(work / "proof.json")], work)
        if r.returncode != 0:
            print("FAIL: prove with ceremony keys:", r.stderr[-800:])
            return 1

        r = base._run([str(cli), "verify", "--keys", str(keys), "--policy", str(work / "policy.json"),
                       "--receipt", str(work / "receipt.json"), "--proof", str(work / "proof.json"),
                       "--now", "1600"], work)
        if r.returncode != 0 or r.stdout.strip() != "ACCEPT":
            print("FAIL: our own verifier rejected the ceremony-key proof:", r.stdout, r.stderr[-400:])
            return 1

        r = base._run([str(exporter), str(keys), str(work / "proof.json")], work)
        if r.returncode != 0:
            print("FAIL: exporter:", r.stderr[-800:])
            return 1
        vk, proof, public = base.to_snarkjs(json.loads(r.stdout))

        ok = base.snark_verify(work, vk, proof, public)
        print(f"snarkjs on ceremony keys: {'PASS' if ok.returncode == 0 else 'FAIL'} — {base._verdict(ok)}")
        if ok.returncode != 0:
            return 1
        tampered = list(public)
        tampered[0] = str(int(tampered[0]) + 1)
        bad = base.snark_verify(work, vk, proof, tampered)
        print(f"snarkjs on tampered input: {'PASS' if bad.returncode != 0 else 'FAIL'} — {base._verdict(bad)}")
        return 0 if bad.returncode != 0 else 1
    finally:
        if not args.keep:
            import shutil

            shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
