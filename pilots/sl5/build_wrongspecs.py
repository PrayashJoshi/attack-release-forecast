"""Build the frozen wrong-spec set: mechanical weakenings plus natural specs from the spec-writing calls.

Filter (mechanical, fixed before any test-writing call):
- Mechanical: keep a weakening if it is not equivalent to the reference (standalone, solver check within the
  scope bounds). Among mutually equivalent weakenings of one clause, keep the first in declaration order.
- Open-model: a spec "parses" if its source (after stripping Markdown code fences, if any) passes the
  restricted loader and evaluates to a Z3 Boolean on the symbolic instance within 120 s. Keep it as a natural
  wrong spec if it parses and is not equivalent to the reference (standalone). No deduplication among natural
  specs. Each kept spec also records its one-swap bundle relation (candidate plus the other clauses' references,
  against all three references): weaker, stronger, incomparable or equivalent; and its vacuity (true on every
  instance, or on none).
- Natural-fault count: valid open-model specs that are weaker (one-swap bundle) and not vacuously true.

Usage: uv run --with z3-solver python build_wrongspecs.py
"""
from __future__ import annotations

import json
import re
import signal
from pathlib import Path

import controls
import solver
import specs

HERE = Path(__file__).resolve().parent
SPEC_CALLS = HERE / "results" / "calls" / "specs.jsonl"
PARSE_TIMEOUT_S = 120


class _Timeout(Exception):
    pass


def _alarm(*_):
    raise _Timeout()


def strip_fences(code: str) -> str:
    m = re.search(r"```(?:python)?\s*\n(.*?)```", code, re.S)
    return m.group(1) if m else code


def try_parse(code: str):
    signal.signal(signal.SIGALRM, _alarm)
    signal.alarm(PARSE_TIMEOUT_S)
    try:
        specs.formula(code, solver.sym())
        return None
    except _Timeout:
        return "timeout"
    except Exception as e:  # noqa: BLE001 - any failure means the spec does not parse
        return f"{type(e).__name__}: {str(e)[:200]}"
    finally:
        signal.alarm(0)


def scored_spec_records():
    """First record per (clause, family, sample) with decoded arguments, else the last attempt."""
    recs = {}
    for line in SPEC_CALLS.read_text().splitlines():
        r = json.loads(line)
        key = (r["clause"], r["family"], r["sample"])
        if key not in recs or (recs[key].get("parsed") is None and r.get("parsed") is not None):
            recs[key] = r
    return [recs[k] for k in sorted(recs)]


def main():
    pc = controls.run()
    out = dict(rule=__doc__.split("Usage:")[0].strip(), positive_control=pc,
               positive_control_pass=all(r["pass_"] for r in pc), wrong_specs=[], open_model_specs=[])
    if not out["positive_control_pass"]:
        raise SystemExit("positive control failed: fix the harness first")
    for clause, ws in specs.MECHANICAL.items():
        kept = []
        for name, (op, src) in ws.items():
            cls = solver.classify(clause, src)
            entry = dict(id=f"{clause}/mech/{name}", clause=clause, source="mechanical", operator=op, code=src,
                         **cls)
            if cls["standalone"] == "equivalent":
                entry.update(kept=False, reason="equivalent to reference")
            else:
                f = specs.formula(src, solver.sym())
                dup = next((k for k in kept if solver.equivalent(f, specs.formula(k["code"], solver.sym()))), None)
                entry.update(kept=dup is None, reason=f"equivalent to {dup['id']}" if dup else "")
            if entry["kept"]:
                kept.append(entry)
            out["wrong_specs"].append(entry)
            print(entry["id"], entry["standalone"], entry["bundle"], entry["kept"], entry["reason"], flush=True)
    for r in scored_spec_records():
        clause, fam, s = r["clause"], r["family"], r["sample"]
        code = (r.get("parsed") or {}).get("code") if isinstance(r.get("parsed"), dict) else None
        entry = dict(id=f"{clause}/open/{fam}/{s}", clause=clause, source="open_model", family=fam, sample=s,
                     model=r["request_model"], call_ts=r["ts"], code=code)
        err = "no code returned" if not isinstance(code, str) else try_parse(strip_fences(code))
        entry["parses"] = err is None
        entry["parse_error"] = err
        if err is None:
            entry.update(solver.classify(clause, strip_fences(code)))
            entry["kept"] = entry["standalone"] != "equivalent"
            entry["natural_fault"] = entry["bundle"] == "weaker" and not entry["vacuous_true"]
        out["open_model_specs"].append(entry)
        print(entry["id"], entry["parses"], err, entry.get("standalone"), entry.get("bundle"), flush=True)
        if entry.get("kept"):
            out["wrong_specs"].append(dict(entry, source="open_model"))
    summary = {}
    for fam in sorted({e["family"] for e in out["open_model_specs"]}):
        es = [e for e in out["open_model_specs"] if e["family"] == fam]
        valid = [e for e in es if e["parses"]]
        nf = [e for e in valid if e["natural_fault"]]
        summary[fam] = dict(n=len(es), parses=len(valid), spec_validity=len(valid) / len(es) if es else None,
                            spec_validity_pass=bool(es) and len(valid) / len(es) >= 0.60,
                            equivalent_to_reference=sum(e["standalone"] == "equivalent" for e in valid),
                            bundle_relations={k: sum(e["bundle"] == k for e in valid)
                                              for k in ("weaker", "stronger", "incomparable", "equivalent")},
                            natural_faults=len(nf), natural_fault_share=len(nf) / len(valid) if valid else None,
                            natural_faults_pass=bool(valid) and len(nf) / len(valid) >= 0.15)
    kept = [w for w in out["wrong_specs"] if w.get("kept")]
    out["summary"] = dict(open_model=summary,
                          kept_total=len(kept),
                          kept_by_source={s: sum(w["source"] == s for w in kept) for s in ("mechanical", "open_model")},
                          kept_by_clause={c: sum(w["clause"] == c for w in kept) for c in specs.CLAUSES})
    (HERE / "wrong_specs.json").write_text(json.dumps(out, indent=1))
    print(json.dumps(out["summary"], indent=1))


if __name__ == "__main__":
    main()
