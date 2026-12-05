"""Filter open-model policies into the natural wrong-spec set (mechanical rule, fixed before any test-writing call).

For every logged policy-writing call of the given prompt version:
- extract the policy text (Markdown fences stripped);
- parses: `cedar check-parse` succeeds (the spec-validity measure);
- valid: parses and validates against the task schema (`cedar validate`), needed for the solver comparison;
- relation to gold by cedar symcc + cvc5: equivalent / weaker (more permissive) / stronger / incomparable;
- vacuity: always-allows or always-denies on some action signature.
A policy is kept as a natural wrong spec if it is valid and not equivalent to the gold. Within a task, a kept policy
that the solver finds equivalent to an earlier kept one (sample order: family1 then family2, sample 0..4) is a
duplicate and is not kept again.

Usage: python filter_policies.py [--prompt-version N]  -> writes wrong_specs/open_model.json
"""
from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from cedar_runner import Task, check_parse, compare, vacuity, validate  # noqa: E402
from prompts import extract_policy  # noqa: E402
from tasks import TASKS  # noqa: E402

LOG = HERE / "results" / "calls.jsonl"


def main() -> None:
    a = argparse.ArgumentParser()
    a.add_argument("--prompt-version", type=int, default=1)
    args = a.parse_args()
    recs = [json.loads(x) for x in LOG.read_text().splitlines()]
    recs = [r for r in recs if r.get("phase") == "policies" and r.get("prompt_version") == args.prompt_version]
    latest = {}
    for r in recs:  # the last attempt of each job counts
        latest[r["job_key"]] = r
    out = dict(ts=datetime.now(timezone.utc).isoformat(), rule=__doc__.split("Usage:")[0].strip(),
               prompt_version=args.prompt_version, tasks={})
    for case_id in TASKS:
        t = Task.load(case_id)
        rows = sorted([r for r in latest.values() if r["case_id"] == case_id], key=lambda r: (r["family"], r["sample"]))
        kept_texts = []
        items = []
        for r in rows:
            text = extract_policy(r.get("parsed")) if r.get("ok_http") else None
            it = dict(job_key=r["job_key"], family=r["family"], model=r["request_model"], sample=r["sample"],
                      call_valid=r.get("valid"), invalid_reason=r.get("invalid_reason"), text=text)
            if text is None:
                it.update(parses=False, valid=False, relation="no_policy")
            else:
                it["parses"], pmsg = check_parse(text)
                it["valid"], vmsg = validate(text, t) if it["parses"] else (False, pmsg)
                it["validation_message"] = None if it["valid"] else vmsg
                if it["valid"]:
                    c = compare(text, t)
                    it["relation"], it["per_signature"] = c["relation"], c["per_signature"]
                    v = vacuity(text, t)
                    it["vacuous"], it["vacuity"] = v["vacuous"], v["per_signature"]
                else:
                    it["relation"] = "invalid"
            it["kept"] = False
            if it.get("valid") and it["relation"] not in ("equivalent", "error"):
                dup = next((j for j, k in kept_texts if compare(text, t, gold_text=k)["relation"] == "equivalent"), None)
                it["duplicate_of"] = dup
                if dup is None:
                    it["kept"] = True
                    it["id"] = f"{case_id}-open-{len(kept_texts):02d}"
                    kept_texts.append((it["id"], text))
            items.append(it)
        out["tasks"][case_id] = dict(items=items)
        print(case_id, [(i["family"][-1], i["sample"], i["parses"], i["valid"], i["relation"], i.get("vacuous"),
                         i["kept"]) for i in items])
    summ = {}
    for fam in ("family1", "family2", "pooled"):
        its = [i for d in out["tasks"].values() for i in d["items"] if fam == "pooled" or i["family"] == fam]
        valid = [i for i in its if i["valid"]]
        summ[fam] = dict(n=len(its), n_parse=sum(i["parses"] for i in its), n_valid=len(valid),
                         parse_rate=sum(i["parses"] for i in its) / len(its) if its else None,
                         n_equivalent=sum(i["relation"] == "equivalent" for i in valid),
                         n_weaker=sum(i["relation"] == "weaker" for i in valid),
                         n_weaker_nonvacuous=sum(i["relation"] == "weaker" and i.get("vacuous") is False for i in valid),
                         n_stronger=sum(i["relation"] == "stronger" for i in valid),
                         n_incomparable=sum(i["relation"] == "incomparable" for i in valid),
                         n_kept=sum(i["kept"] for i in its))
        v = summ[fam]
        v["weaker_nonvacuous_share_of_valid"] = v["n_weaker_nonvacuous"] / v["n_valid"] if v["n_valid"] else None
    out["summary"] = summ
    print(json.dumps(summ, indent=1))
    (HERE / "wrong_specs").mkdir(exist_ok=True)
    (HERE / "wrong_specs" / "open_model.json").write_text(json.dumps(out, indent=1))


if __name__ == "__main__":
    main()
