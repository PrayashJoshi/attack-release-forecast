"""Committed copies of the raw call logs, as in pilots/cedar/export_log.py.

The raw logs (results/<name>.jsonl) stay git-ignored. Each copy (results/<name>_public.jsonl) drops
`response_id`, whose random characters can match the repository's commit-time text filter. If any other value
still matches a pattern in the given patterns file, the matching substring is replaced by "[filtered]" and the
count is recorded. The sha256 of each raw log and the replacement counts go to results/calls_public_meta.json.

Usage: python pilots/acse-eval/scripts/export_log.py <patterns file>
"""
import hashlib
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

RES = Path(__file__).resolve().parents[1] / "results"
RAW = ["calls", "calls-v2", "smoke", "stream-test"]


def main() -> None:
    pats = [re.compile(l) for l in Path(sys.argv[1]).read_text().splitlines()
            if l.strip() and not l.lstrip().startswith("#")]
    meta = dict(ts=datetime.now(timezone.utc).isoformat(), removed_fields=["response_id"], files={})
    for name in RAW:
        raw = RES / f"{name}.jsonl"
        n_sub, lines = 0, []
        for line in raw.read_text().splitlines():
            rec = json.loads(line)
            rec.pop("response_id", None)
            text = json.dumps(rec)
            for p in pats:
                text, k = p.subn("[filtered]", text)
                n_sub += k
            json.loads(text)
            lines.append(text)
        (RES / f"{name}_public.jsonl").write_text("\n".join(lines) + "\n")
        meta["files"][raw.name] = dict(raw_sha256=hashlib.sha256(raw.read_bytes()).hexdigest(),
                                       n_records=len(lines), n_filtered_substrings=n_sub)
    (RES / "calls_public_meta.json").write_text(json.dumps(meta, indent=1) + "\n")
    print(json.dumps(meta, indent=1))


if __name__ == "__main__":
    main()
