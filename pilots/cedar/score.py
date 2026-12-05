"""Scoring for the Cedar pilot (no model calls). Rules fixed before the T0/T1 calls.

Scenarios. Each T0/T1 sample should hold 5 positive ("must be allowed") and 5 negative ("must be denied")
scenarios. Positions 1-5 of each array are scored; extra entries are ignored and missing ones count as invalid, so
every sample has exactly 10 scenario slots.

Per scenario:
- valid: it has a request {principal, action, resource as "Type::\\"id\\"" strings, context object} and an entities
  array; Cedar's authorizer accepts the request and entities against the task schema and returns ALLOW or DENY
  under the gold policy; and the request's principal and resource are listed in the entities array;
- false alarm: valid, and its label disagrees with the gold (a positive the gold denies, or a negative the gold
  allows);
- gold-consistent: valid and agreeing with the gold.
- A gold-consistent scenario catches a wrong spec if the wrong spec's decision differs from the scenario's label.

Per arm (T0, T1) and family:
- validity = valid scenarios / all scenario slots;
- false_alarm_rate = false alarms / valid scenarios;
- gold_consistent_rate = gold-consistent scenarios / all scenario slots;
- miss rate = over (sample, wrong spec of that sample's task) pairs, the share where no gold-consistent scenario of
  the sample catches the wrong spec; pooled, and split by source (mechanical / open-model) and by relation
  (weaker / stronger / incomparable);
- unique catches = wrong specs caught by at least one T1 sample and by no T0 sample (same family; also pooled
  over families).

Thresholds are computed per family and pooled over both families. The verdict uses the pooled value; a
per-family failure is flagged next to it.
- kill_line: go only if (a) T1 pooled miss rate <= T0 pooled miss rate - 0.10, (b) T1 has >= 1 unique catch,
  (c) T1 false-alarm rate <= T0 false-alarm rate + 0.10;
- scenario_validity: gold_consistent_rate >= 0.50 for T0 and for T1 separately;
- spec_validity: share of open-model policies that parse >= 0.60;
- natural_faults: share of valid open-model policies that are weaker than gold and non-vacuous >= 0.15;
- positive_control: every hand-written control gets its expected decision under the gold.

Primary wrong-spec set. If natural_faults fails (pooled), the design says to use planted weakenings only: the kill
line (a) and (b) then use the mechanical weakenings only, and the open-model wrong specs are reported separately
(report-only). The policy-writing prompt version whose results are used is OPEN_PROMPT_VERSION.

Usage: python score.py                       -> results/scores.json (+ results/scenario_eval.jsonl)
       python score.py --frontier <dir> --out <file>   (report-only frontier copies)
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from cedar_runner import Task, authorize  # noqa: E402
from tasks import TASKS  # noqa: E402

LOG = HERE / "results" / "calls.jsonl"
N_EACH = 5
OPEN_PROMPT_VERSION = 2
UID = re.compile(r'^[A-Za-z_][A-Za-z0-9_]*(::[A-Za-z_][A-Za-z0-9_]*)*::"(?:[^"\\]|\\.)*"$')


def wrong_specs() -> dict[str, list[dict]]:
    mech = json.loads((HERE / "wrong_specs" / "mechanical.json").read_text())["tasks"]
    opn = json.loads((HERE / "wrong_specs" / "open_model.json").read_text())
    assert opn["prompt_version"] == OPEN_PROMPT_VERSION
    opn = opn["tasks"]
    out = {}
    for case_id in TASKS:
        ws = []
        for i in mech[case_id]["kept"]:
            c = mech[case_id]["candidates"][i]
            ws.append(dict(id=c["id"], source="mechanical", relation=c["relation"], text=c["text"]))
        for it in opn[case_id]["items"]:
            if it["kept"]:
                ws.append(dict(id=it["id"], source="open_model", relation=it["relation"], text=it["text"]))
        out[case_id] = ws
    return out


def uid_of(x) -> tuple[str, str] | None:
    if not isinstance(x, str) or not UID.match(x):
        return None
    t, _, i = x.rpartition("::")
    return t, json.loads(i)


def slots(parsed) -> list[tuple[str, object]]:
    out = []
    for label in ("positive", "negative"):
        arr = parsed.get(label) if isinstance(parsed, dict) else None
        arr = arr if isinstance(arr, list) else []
        for k in range(N_EACH):
            out.append((label, arr[k] if k < len(arr) else None))
    return out


def eval_scenario(task: Task, label: str, sc, specs: list[dict]) -> dict:
    expected = "ALLOW" if label == "positive" else "DENY"
    row = dict(label=label, valid=False, reason=None, gold=None, caught=[])
    if not isinstance(sc, dict) or not isinstance(sc.get("request"), dict) or not isinstance(sc.get("entities"), list):
        row["reason"] = "shape"
        return row
    req = sc["request"]
    if set(req) != {"principal", "action", "resource", "context"} or not isinstance(req.get("context"), dict):
        row["reason"] = "request_keys"
        return row
    p, a, r = (uid_of(req[k]) for k in ("principal", "action", "resource"))
    if not (p and a and r):
        row["reason"] = "uid_format"
        return row
    listed = set()
    for e in sc["entities"]:
        u = e.get("uid") if isinstance(e, dict) else None
        if isinstance(u, dict):
            listed.add((u.get("type"), u.get("id")))
    if p not in listed or r not in listed:
        row["reason"] = "principal_or_resource_not_listed"
        return row
    scen = dict(request=req, entities=sc["entities"])
    g = authorize(task.gold_text, task, scen)
    if g not in ("ALLOW", "DENY"):
        row["reason"] = "cedar: " + g[:300]
        return row
    row.update(valid=True, gold=g, false_alarm=g != expected, gold_consistent=g == expected)
    if row["gold_consistent"]:
        for w in specs:
            d = authorize(w["text"], task, scen)
            if d != expected:
                row["caught"].append(w["id"])
    return row


def score_samples(samples: list[dict], specs: dict[str, list[dict]], tasks: dict[str, Task]) -> list[dict]:
    """samples: dicts with case_id, arm, family, sample, parsed. Adds per-scenario rows."""
    def run(s):
        t = tasks[s["case_id"]]
        rows = [eval_scenario(t, lab, sc, specs[s["case_id"]]) for lab, sc in slots(s["parsed"])]
        return dict(s, scenarios=rows)
    with ThreadPoolExecutor(8) as ex:
        return list(ex.map(run, samples))


def summarise(scored: list[dict], specs: dict[str, list[dict]], arm: str, fam: str | None) -> dict:
    ss = [s for s in scored if s["arm"] == arm and (fam is None or s["family"] == fam)]
    rows = [r for s in ss for r in s["scenarios"]]
    valid = [r for r in rows if r["valid"]]
    out = dict(n_samples=len(ss), n_slots=len(rows), n_valid=len(valid),
               validity=len(valid) / len(rows) if rows else None,
               false_alarm_rate=sum(r["false_alarm"] for r in valid) / len(valid) if valid else None,
               gold_consistent_rate=sum(r.get("gold_consistent", False) for r in rows) / len(rows) if rows else None,
               invalid_reasons={})
    for r in rows:
        if not r["valid"]:
            k = r["reason"].split(":")[0]
            out["invalid_reasons"][k] = out["invalid_reasons"].get(k, 0) + 1
    pairs = []
    for s in ss:
        caught = {c for r in s["scenarios"] for c in r["caught"]}
        for w in specs[s["case_id"]]:
            pairs.append((w, w["id"] in caught))
    def miss(f):
        ps = [c for w, c in pairs if f(w)]
        return dict(n_pairs=len(ps), miss_rate=(sum(not c for c in ps) / len(ps)) if ps else None)
    out["miss"] = dict(pooled=miss(lambda w: True),
                       mechanical=miss(lambda w: w["source"] == "mechanical"),
                       open_model=miss(lambda w: w["source"] == "open_model"),
                       weaker=miss(lambda w: w["relation"] == "weaker"),
                       stronger=miss(lambda w: w["relation"] == "stronger"),
                       incomparable=miss(lambda w: w["relation"] == "incomparable"))
    out["caught_ids"] = sorted({c for s in ss for r in s["scenarios"] for c in r["caught"]})
    return out


def verdicts(summ: dict, fam: str, open_summary: dict | None, primary: str = "pooled") -> dict:
    t0, t1 = summ[f"T0|{fam}"], summ[f"T1|{fam}"]
    keep = (lambda i: "-mech-" in i) if primary == "mechanical" else (lambda i: True)
    uniq = sorted({i for i in t1["caught_ids"] if keep(i)} - set(t0["caught_ids"]))
    uniq_all = sorted(set(t1["caught_ids"]) - set(t0["caught_ids"]))
    m0, m1 = t0["miss"][primary]["miss_rate"], t1["miss"][primary]["miss_rate"]
    f0, f1 = t0["false_alarm_rate"], t1["false_alarm_rate"]
    v = dict(
        kill_line_a_miss_gap=dict(value=None if None in (m0, m1) else m0 - m1, t0=m0, t1=m1,
                                  passes=None if None in (m0, m1) else (m0 - m1) >= 0.10 - 1e-12),
        primary_wrong_spec_set=primary,
        kill_line_b_unique_catches=dict(value=len(uniq), ids=uniq, passes=len(uniq) >= 1,
                                        all_wrong_specs_report_only=uniq_all),
        kill_line_c_false_alarm_guard=dict(t0=f0, t1=f1, passes=None if None in (f0, f1) else f1 <= f0 + 0.10 + 1e-12),
        scenario_validity=dict(t0=t0["gold_consistent_rate"], t1=t1["gold_consistent_rate"],
                               passes_t0=t0["gold_consistent_rate"] >= 0.5, passes_t1=t1["gold_consistent_rate"] >= 0.5))
    v["kill_line_go"] = all(v[k]["passes"] for k in ("kill_line_a_miss_gap", "kill_line_b_unique_catches",
                                                    "kill_line_c_false_alarm_guard"))
    if open_summary is not None:
        o = open_summary[fam]
        v["spec_validity"] = dict(value=o["parse_rate"], passes=o["parse_rate"] >= 0.6)
        share = o["weaker_nonvacuous_share_of_valid"]
        v["natural_faults"] = dict(value=share, passes=share is not None and share >= 0.15)
    return v


def positive_controls(tasks: dict[str, Task]) -> dict:
    pc = json.loads((HERE / "positive_controls.json").read_text())
    rows = []
    for case_id, scs in pc.items():
        for s in scs:
            got = authorize(tasks[case_id].gold_text, tasks[case_id], s)
            rows.append(dict(case_id=case_id, name=s["name"], expected=s["expected"], gold=got,
                             passes=got == s["expected"].upper()))
    return dict(rows=rows, passes=all(r["passes"] for r in rows))


def logged_samples() -> list[dict]:
    latest = {}
    for line in LOG.read_text().splitlines():
        r = json.loads(line)
        if r.get("phase") == "tests":
            latest[r["job_key"]] = r
    return [dict(case_id=r["case_id"], arm=r["arm"], family=r["family"], sample=r["sample"],
                 model=r["request_model"], call_valid=r.get("valid"), parsed=r.get("parsed"))
            for r in sorted(latest.values(), key=lambda r: r["job_key"])]


def main() -> None:
    a = argparse.ArgumentParser()
    a.add_argument("--frontier")
    a.add_argument("--out")
    args = a.parse_args()
    tasks = {c: Task.load(c) for c in TASKS}
    specs = wrong_specs()
    if args.frontier:
        samples = []
        for f in sorted(Path(args.frontier).glob("*.json")):
            d = json.loads(f.read_text())
            samples.append(dict(case_id=d["case_id"], arm=d["arm"], family="frontier", sample=0, parsed=d["parsed"]))
        fams = ["frontier"]
    else:
        samples = logged_samples()
        fams = ["family1", "family2"]
    scored = score_samples(samples, specs, tasks)
    summ = {f"{arm}|{fam}": summarise(scored, specs, arm, fam) for arm in ("T0", "T1") for fam in fams}
    if not args.frontier:
        summ.update({f"{arm}|pooled": summarise(scored, specs, arm, None) for arm in ("T0", "T1")})
        fams = fams + ["pooled"]
    open_summary = None if args.frontier else json.loads((HERE / "wrong_specs" / "open_model.json").read_text())["summary"]
    out = dict(ts=datetime.now(timezone.utc).isoformat(), rule=__doc__.split("Usage:")[0].strip(),
               wrong_spec_counts={c: dict(total=len(v), mechanical=sum(w["source"] == "mechanical" for w in v),
                                          open_model=sum(w["source"] == "open_model" for w in v),
                                          by_relation={k: sum(w["relation"] == k for w in v)
                                                       for k in ("weaker", "stronger", "incomparable")})
                                  for c, v in specs.items()},
               positive_controls=positive_controls(tasks), summaries=summ,
               verdicts={})
    if open_summary is not None:
        nf = open_summary["pooled"]["weaker_nonvacuous_share_of_valid"]
        primary = "pooled" if (nf is not None and nf >= 0.15) else "mechanical"
    else:  # frontier copies: same primary set as the main run
        main = json.loads((HERE / "wrong_specs" / "open_model.json").read_text())["summary"]["pooled"]
        nf = main["weaker_nonvacuous_share_of_valid"]
        primary = "pooled" if (nf is not None and nf >= 0.15) else "mechanical"
    out["primary_wrong_spec_set"] = primary
    out["verdicts"] = {fam: verdicts(summ, fam, open_summary, primary) for fam in fams}
    if not args.frontier:
        flags = {}
        for k, v in out["verdicts"]["pooled"].items():
            if isinstance(v, dict):
                fails = [f for f in ("family1", "family2")
                         if any(x is False for kk, x in out["verdicts"][f][k].items() if kk.startswith("passes"))]
                flags[k] = fails
        out["per_family_failure_flags"] = flags
    dest = Path(args.out) if args.out else HERE / "results" / "scores.json"
    dest.write_text(json.dumps(out, indent=1))
    with (dest.with_name(dest.stem + "_scenarios.jsonl")).open("w") as f:
        for s in scored:
            f.write(json.dumps({k: v for k, v in s.items() if k != "parsed"}) + "\n")
    print(json.dumps(dict(verdicts=out["verdicts"], positive_controls=out["positive_controls"]["passes"]), indent=1))


if __name__ == "__main__":
    main()
