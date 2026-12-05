"""Cedar runner for the Cedar pilot: concrete request evaluation and symbolic policy comparison.

Tools (third-party, git-ignored under `third_party/`):
- Cedar CLI 4.10.0 (`cargo install cedar-policy-cli --locked --version 4.10.0 --features analyze`), whose
  `symcc` subcommand encodes Cedar policies to SMT-LIB per request signature (principal type, action, resource type);
- cvc5 1.4.2 from PyPI, run through `cvc5_shim.py` (see the `cvc5` wrapper in this folder).

Two modes:
- concrete: `authorize(policy, task, scenario)` runs Cedar's authorizer on one request with its entities and
  returns "ALLOW" or "DENY" (or an error string when the request or entities fail schema validation);
- symbolic: `compare(cand, gold, task)` checks, for every action signature in the task's schema, whether the two
  policy sets are equivalent and whether each implies the other (cedar symcc + cvc5).

Run as a script for the self-test: python cedar_runner.py
"""
from __future__ import annotations

import json
import os
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
CEDAR = Path(os.environ.get("CEDAR", ROOT / "third_party" / "cedar-tools" / "bin" / "cedar"))
CVC5 = Path(os.environ.get("CVC5", HERE / "cvc5"))
GOLD_DIR = ROOT / "third_party" / "cedar-synthesis-engine" / "dataset" / "gold-reference-dataset" / "cases"
TIMEOUT_S = 300


def _run(args: list[str], timeout: int = TIMEOUT_S) -> subprocess.CompletedProcess:
    env = dict(os.environ, CVC5=str(CVC5), NO_COLOR="1", CEDAR_ERROR_FORMAT="plain")
    return subprocess.run([str(CEDAR), *args], capture_output=True, text=True, timeout=timeout, env=env)


def _tmp(text: str, suffix: str) -> str:
    f = tempfile.NamedTemporaryFile("w", suffix=suffix, delete=False)
    f.write(text)
    f.close()
    return f.name


@dataclass
class Task:
    case_id: str
    requirement: str
    schema_text: str
    gold_text: str
    schema_path: str
    signatures: list[tuple[str, str, str]] = field(default_factory=list)  # (principal type, action uid, resource type)
    schema_json: dict = field(default_factory=dict)

    @classmethod
    def load(cls, case_id: str, gold_dir: Path = GOLD_DIR) -> "Task":
        d = gold_dir / case_id
        schema_path = d / "gold" / "schema.cedarschema"
        t = cls(case_id=case_id, requirement=(d / "requirement.md").read_text(),
                schema_text=schema_path.read_text(), gold_text=(d / "gold" / "gold.cedar").read_text(),
                schema_path=str(schema_path))
        t.schema_json = schema_to_json(t.schema_text)
        t.signatures = signatures(t.schema_json)
        return t


def schema_to_json(schema_text: str) -> dict:
    p = _run(["translate-schema", "--direction", "cedar-to-json", "--schema", _tmp(schema_text, ".cedarschema")])
    if p.returncode != 0:
        raise RuntimeError(p.stderr)
    return json.loads(p.stdout)


def signatures(schema_json: dict) -> list[tuple[str, str, str]]:
    """Every (principal type, action uid, resource type) that the schema allows, in a fixed order."""
    out = []
    for ns, body in schema_json.items():
        pre = f"{ns}::" if ns else ""
        for act, spec in sorted(body.get("actions", {}).items()):
            at = spec.get("appliesTo") or {}
            for pt in at.get("principalTypes", []):
                for rt in at.get("resourceTypes", []):
                    out.append((pre + pt, f'{pre}Action::"{act}"', pre + rt))
    return out


def validate(policy_text: str, task: Task) -> tuple[bool, str]:
    """Parse and type-check a policy set against the task schema."""
    p = _run(["validate", "--schema", task.schema_path, "--policies", _tmp(policy_text, ".cedar")])
    return p.returncode == 0, (p.stdout + p.stderr).strip()[:2000]


def _symcc(cmd: str, sig: tuple[str, str, str], task: Task, p1: str, p2: str) -> str:
    """'holds' / 'fails' / 'error: ...' for `cedar symcc <cmd> --policies1 p1 --policies2 p2` on one signature."""
    pt, act, rt = sig
    p = _run(["symcc", "--principal-type", pt, "--action", act, "--resource-type", rt, "--schema", task.schema_path,
              cmd, "--policies1", p1, "--policies2", p2])
    out = p.stdout + p.stderr
    if "VERIFIED" in out:
        return "holds"
    if "DOES NOT HOLD" in out:
        return "fails"
    return "error: " + out.strip()[:500]


def compare(cand_text: str, task: Task, gold_text: str | None = None) -> dict:
    """Symbolic comparison of a candidate policy set with the gold, per signature and overall.

    `implies(A, B)` holds when every request A allows, B also allows. The candidate is
    - equivalent: gold implies cand and cand implies gold on every signature;
    - weaker (more permissive): gold implies cand everywhere and cand does not imply gold somewhere;
    - stronger (more restrictive): cand implies gold everywhere and gold does not imply cand somewhere;
    - incomparable: otherwise."""
    g = _tmp(gold_text if gold_text is not None else task.gold_text, ".cedar")
    c = _tmp(cand_text, ".cedar")
    per = {}
    for sig in task.signatures:
        per["|".join(sig)] = dict(gold_implies_cand=_symcc("implies", sig, task, g, c),
                                  cand_implies_gold=_symcc("implies", sig, task, c, g))
    errs = [v for d in per.values() for v in d.values() if v.startswith("error")]
    if errs:
        return dict(relation="error", per_signature=per, error=errs[0])
    gic = all(d["gold_implies_cand"] == "holds" for d in per.values())
    cig = all(d["cand_implies_gold"] == "holds" for d in per.values())
    rel = {(True, True): "equivalent", (True, False): "weaker", (False, True): "stronger",
           (False, False): "incomparable"}[(gic, cig)]
    return dict(relation=rel, per_signature=per)


def authorize(policy_text: str, task: Task, scenario: dict) -> str:
    """Concrete evaluation. `scenario` holds `request` ({principal, action, resource, context}, Cedar JSON uids as
    "Type::\"id\"" strings or {type, id}) and `entities` (Cedar JSON entity list). Returns "ALLOW", "DENY" or an
    error string (schema-invalid request or entities, or a parse error)."""
    req = _tmp(json.dumps(scenario["request"]), ".json")
    ents = _tmp(json.dumps(scenario.get("entities", [])), ".json")
    p = _run(["authorize", "--policies", _tmp(policy_text, ".cedar"), "--schema", task.schema_path,
              "--entities", ents, "--request-json", req], timeout=60)
    out = (p.stdout + p.stderr).strip()
    first = out.splitlines()[0].strip() if out else ""
    if first in ("ALLOW", "DENY"):
        return first
    return "error: " + out[:500]


def vacuity(policy_text: str, task: Task) -> dict:
    """Per signature, whether the policy set always allows or always denies every well-formed request
    (cedar symcc always-allows / always-denies). `vacuous` is true if any signature is always-allow or
    always-deny."""
    f = _tmp(policy_text, ".cedar")
    per = {}
    for sig in task.signatures:
        pt, act, rt = sig
        row = {}
        for cmd in ("always-allows", "always-denies"):
            p = _run(["symcc", "--principal-type", pt, "--action", act, "--resource-type", rt,
                      "--schema", task.schema_path, cmd, "--policies", f])
            out = p.stdout + p.stderr
            row[cmd] = "holds" if "VERIFIED" in out else "fails" if "DOES NOT HOLD" in out else "error: " + out[:300]
        per["|".join(sig)] = row
    errs = [v for r in per.values() for v in r.values() if v.startswith("error")]
    return dict(vacuous=None if errs else any(v == "holds" for r in per.values() for v in r.values()),
                per_signature=per, error=errs[0] if errs else None)


def check_parse(policy_text: str) -> tuple[bool, str]:
    """Syntax only (no schema)."""
    p = _run(["check-parse", "--policies", _tmp(policy_text, ".cedar")])
    return p.returncode == 0, (p.stdout + p.stderr).strip()[:2000]


def _self_test() -> dict:
    """Runner check: one gold-equivalence check, one weakened-policy comparison, two concrete requests."""
    t = Task.load("case-001")
    weak = t.gold_text.replace(" && (context.onCorpNetwork)", "")
    reordered = t.gold_text.replace("((resource.contractValue >= 0)) && ((principal.roles.contains(Role::\"ContractAdmin\")))",
                                    "((principal.roles.contains(Role::\"ContractAdmin\"))) && ((resource.contractValue >= 0))")
    assert weak != t.gold_text and reordered != t.gold_text
    res = dict(signatures=t.signatures, gold_valid=validate(t.gold_text, t)[0],
               gold_vs_gold=compare(t.gold_text, t)["relation"],
               reordered_vs_gold=compare(reordered, t)["relation"],
               dropped_network_vs_gold=compare(weak, t)["relation"])
    ents = [
        {"uid": {"type": "User", "id": "alice"}, "attrs": {"conflictedCounterparties": [], "roles": [
            {"__entity": {"type": "Role", "id": "ContractAdmin"}}], "signingAuthority": 2}, "parents": []},
        {"uid": {"type": "User", "id": "cp"}, "attrs": {"conflictedCounterparties": [], "roles": [],
                                                         "signingAuthority": 0}, "parents": []},
        {"uid": {"type": "Contract", "id": "k1"}, "attrs": {
            "contractValue": 500000, "counterparty": {"__entity": {"type": "User", "id": "cp"}},
            "drafter": {"__entity": {"type": "User", "id": "cp"}},
            "effectiveDate": {"__extn": {"fn": "datetime", "arg": "2026-01-01"}}, "requiredAuthority": 1,
            "reviewer": {"__entity": {"type": "User", "id": "cp"}},
            "status": {"__entity": {"type": "ContractStatusValue", "id": "signed"}}}, "parents": []},
    ]
    ctx = {"currentDate": {"__extn": {"fn": "datetime", "arg": "2026-06-01"}}, "escalationApproved": False,
           "executeContractV8ReviewCompleted": False, "mfaUsed": True, "onCorpNetwork": True,
           "reviewContractScheduledEnd": {"__extn": {"fn": "datetime", "arg": "2026-06-02"}},
           "reviewContractScheduledStart": {"__extn": {"fn": "datetime", "arg": "2026-05-01"}}}
    req = {"principal": 'User::"alice"', "action": 'Action::"executeContract"', "resource": 'Contract::"k1"',
           "context": ctx}
    res["concrete_admin_on_network"] = authorize(t.gold_text, t, dict(request=req, entities=ents))
    off = dict(req, context=dict(ctx, onCorpNetwork=False))
    res["concrete_admin_off_network_gold"] = authorize(t.gold_text, t, dict(request=off, entities=ents))
    res["concrete_admin_off_network_weak"] = authorize(weak, t, dict(request=off, entities=ents))
    return res


if __name__ == "__main__":
    print(json.dumps(_self_test(), indent=1))
