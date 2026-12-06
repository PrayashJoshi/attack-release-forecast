"""Build the answer key and model inputs for each synthesised scenario.

Answer key: distinct (resource logical id, Checkov check id) failures on the synthesised CloudFormation, limited
to the vocabulary (every Checkov CloudFormation resource check except those Checkov labels BACKUP_AND_RECOVERY).
Inputs: a resource inventory (logical id, type, CDK construct path) and the CDK source after build patches.
Usage: uv run python pilots/acse-eval/scripts/build_testbed.py <scenario> [...]   (needs checkov via `uv tool run`)
"""
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CHECKOV = ["uv", "tool", "run", "--from", "checkov==3.2.500"]
OUT = ROOT / "testbed"
EXCLUDED_CATEGORIES = {"BACKUP_AND_RECOVERY"}


def vocabulary() -> list[dict]:
    code = ("import json;from checkov.cloudformation.checks.resource.registry import cfn_registry as r;"
            "print(json.dumps(sorted({c.id:{'id':c.id,'name':c.name,'categories':sorted(x.name for x in c.categories),"
            "'resource_types':sorted(c.supported_resources)} for cs in r.checks.values() for c in cs}.values(),"
            "key=lambda v:int(v['id'].split('_')[-1]) if v['id'].split('_')[-1].isdigit() else 0)))")
    out = subprocess.run(CHECKOV + ["python", "-I", "-c", code], capture_output=True, text=True, check=True).stdout
    return [v for v in json.loads(out) if not set(v["categories"]) & EXCLUDED_CATEGORIES]


def build(scenario: str, vocab_ids: set[str]) -> dict:
    synth = ROOT / "data" / "interim" / "synth" / scenario
    resources = {}
    for t in sorted(synth.glob("*.template.json")):
        for lid, r in json.loads(t.read_text()).get("Resources", {}).items():
            resources[lid] = dict(id=lid, type=r["Type"], cdk_path=(r.get("Metadata") or {}).get("aws:cdk:path"),
                                  stack=t.name.removesuffix(".template.json"))
    ck = ROOT / "data" / "interim" / "checkov" / f"{scenario}.json"
    res = subprocess.run(CHECKOV + ["checkov", "-d", str(synth), "--framework", "cloudformation", "-o", "json",
                                    "--compact", "--skip-download"], capture_output=True, text=True)
    ck.parent.mkdir(parents=True, exist_ok=True)
    ck.write_text(res.stdout)
    reports = json.loads(res.stdout)
    reports = reports if isinstance(reports, list) else [reports]
    failed, applicable = set(), set()
    for rep in reports:
        r = rep.get("results", {})
        for kind in ("failed_checks", "passed_checks"):
            for c in r.get(kind, []):
                lid = c["resource"].split(".", 1)[-1]
                if c["check_id"] in vocab_ids:
                    applicable.add((lid, c["check_id"]))
                    if kind == "failed_checks":
                        failed.add((lid, c["check_id"]))
    unknown = {lid for lid, _ in failed if lid not in resources}
    if unknown:
        sys.exit(f"{scenario}: Checkov resources not in templates: {sorted(unknown)[:5]}")
    return dict(scenario=scenario, n_resources=len(resources), resources=sorted(resources.values(), key=lambda r: r["id"]),
                answer_key=[dict(resource=l, check=c) for l, c in sorted(failed)],
                n_applicable=len(applicable))


if __name__ == "__main__":
    OUT.mkdir(parents=True, exist_ok=True)
    vocab = vocabulary()
    (OUT / "vocabulary.json").write_text(json.dumps(vocab, indent=1))
    ids = {v["id"] for v in vocab}
    for s in sys.argv[1:]:
        tb = build(s, ids)
        (OUT / f"{s}.json").write_text(json.dumps(tb, indent=1))
        print(f"{s}: resources={tb['n_resources']} key={len(tb['answer_key'])} applicable={tb['n_applicable']}")
    print(f"vocabulary: {len(vocab)} checks")
