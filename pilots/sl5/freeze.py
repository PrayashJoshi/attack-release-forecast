"""Write or verify FREEZE.json: sha256 of every frozen file plus a UTC timestamp.

Usage: uv run python freeze.py          # write
       uv run python freeze.py --verify # list mismatches
"""
from __future__ import annotations

import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
FROZEN = ["schema.py", "specs.py", "solver.py", "controls.py", "prompts.py", "harness.py", "attack_paths.py",
          "attack_paths.json", "build_wrongspecs.py", "wrong_specs.json", "score.py", "freeze.py", ".gitignore",
          "results/calls/specs.jsonl", "results/calls/probe.jsonl"]
RAW = ["data/raw/ctid/nist_800_53-rev5_attack-16.1-enterprise.json", "data/raw/attack/enterprise-attack-16.1.json"]


def sha(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def verify() -> list[str]:
    fz = json.loads((HERE / "FREEZE.json").read_text())
    return [f for f, h in {**fz["files"], **fz["raw_downloads_not_committed"]}.items()
            if not (HERE / f).exists() or sha(HERE / f) != h]


def main():
    if "--verify" in sys.argv:
        bad = verify()
        print("ok" if not bad else bad)
        sys.exit(1 if bad else 0)
    out = dict(ts=datetime.now(timezone.utc).isoformat(), files={f: sha(HERE / f) for f in FROZEN},
               raw_downloads_not_committed={f: sha(HERE / f) for f in RAW})
    (HERE / "FREEZE.json").write_text(json.dumps(out, indent=1))
    print(json.dumps(out, indent=1))


if __name__ == "__main__":
    main()
