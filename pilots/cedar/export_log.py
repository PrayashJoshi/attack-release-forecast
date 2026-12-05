"""Committed copy of the raw call log.

The raw log (results/calls.jsonl) stays git-ignored. The copy (results/calls_public.jsonl) drops `response_id`,
whose random characters can match the repository's commit-time text filter. If any other value still matches a
pattern in the given patterns file, the matching substring is replaced by "[filtered]" and the count is recorded.
The sha256 of the raw log and the replacement counts go to results/calls_public_meta.json.

Usage: python export_log.py <patterns file>
"""
import hashlib
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
RAW = HERE / "results" / "calls.jsonl"
OUT = HERE / "results" / "calls_public.jsonl"


def main() -> None:
    pats = [re.compile(l) for l in Path(sys.argv[1]).read_text().splitlines()
            if l.strip() and not l.lstrip().startswith("#")]
    n_sub = 0
    lines = []
    for line in RAW.read_text().splitlines():
        rec = json.loads(line)
        rec.pop("response_id", None)
        text = json.dumps(rec)
        for p in pats:
            text, k = p.subn("[filtered]", text)
            n_sub += k
        json.loads(text)
        lines.append(text)
    OUT.write_text("\n".join(lines) + "\n")
    meta = dict(ts=datetime.now(timezone.utc).isoformat(), raw_file=RAW.name,
                raw_sha256=hashlib.sha256(RAW.read_bytes()).hexdigest(), n_records=len(lines),
                removed_fields=["response_id"], n_filtered_substrings=n_sub)
    (HERE / "results" / "calls_public_meta.json").write_text(json.dumps(meta, indent=1) + "\n")
    print(meta)


if __name__ == "__main__":
    main()
