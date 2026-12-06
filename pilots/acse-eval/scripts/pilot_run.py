"""Pilot: LLM threat-model runs on synthesised ACSE-Eval architectures, as capture occasions.

Per scenario: 6 lens runs (different instructions or input view) and 6 repeated runs of the STRIDE lens on CDK code.
Every run gets the same resource inventory and the same closed vocabulary of Checkov check ids, and must answer
with one forced tool call listing (resource id, check id) findings. Both arms use the same temperature, so the
only difference between arms is the lens.

Usage:
  uv run python pilots/acse-eval/scripts/pilot_run.py --smoke          # one call, written to pilots/acse-eval/results/smoke.jsonl
  uv run python pilots/acse-eval/scripts/pilot_run.py                  # the pilot, written to pilots/acse-eval/results/calls-v2.jsonl
  uv run python pilots/acse-eval/scripts/pilot_run.py --resume --workers 2   # rerun only jobs with no valid record yet
Failed attempts stay in the log; scoring uses the valid record of each job.
"""
from __future__ import annotations

import argparse
import json
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from ftm import llm

ROOT = Path(__file__).resolve().parents[1]
TESTBED = ROOT / "testbed"
OUT = ROOT / "results"
SCENARIOS = ["automated-security-response", "aws-vdi-architecture", "code-execution-platform", "crm-system",
             "datazone-arch"]
MODEL = "deepseek-v4-flash"
TEMPERATURE = 0.7
MAX_OUTPUT_TOKENS = 64000
N_REPEATS = 6
WORKERS_PER_KEY = 6
STREAM = True  # non-streaming calls are cut at about 60 s by the gateway (first pilot attempt, 2026-12-05)

# v1 asked for every weakness on every resource it affects: an exhaustive checklist audit. On the largest
# architecture deepseek-v4-flash reasoned through 16k and 32k output tokens without answering (2026-12-05).
# v2 asks for the weaknesses a threat model would contain, still in closed (resource, check) form.
PROMPT_VERSION = "v2-threat-model"
COMMON = (
    "You are a cloud security architect writing a threat model for the AWS system described in the input. "
    "List the security weaknesses you would put in this system's threat model. Write each as a finding: the "
    "resource it affects (an id from the resource inventory) and the check from the list below that best names "
    "the weakness. One finding per (resource, check) pair. Report only weaknesses the system actually has, as "
    "written.\n\n"
)
LENSES = {
    "stride": ("code", "Work through STRIDE (spoofing, tampering, repudiation, information disclosure, denial of "
                       "service, elevation of privilege) for each component and data flow."),
    "attacker": ("code", "Think as an external attacker, then as a malicious insider: what would each target first, "
                         "and which weaknesses would let them in, move laterally, or take data out?"),
    "dataflow": ("code", "Trace every data flow and trust boundary: where data enters, where it is stored, who can "
                         "read or change it, and whether it is encrypted and logged at each step."),
    "per_resource": ("code", "Go through the resource inventory one resource at a time and check each against "
                             "every check that applies to its type."),
    "auditor": ("code", "Act as a compliance auditor preparing for a security audit: look for missing encryption, "
                        "logging, least privilege and network isolation."),
    "stride_template": ("template", "Work through STRIDE (spoofing, tampering, repudiation, information "
                                    "disclosure, denial of service, elevation of privilege) for each component and "
                                    "data flow. The input is the deployed CloudFormation template, not source code."),
}


def vocabulary(scenario: str | None = None) -> list[dict]:
    """The check list. With a scenario: only checks whose resource types occur in it (attempt 2 onward), so the
    model does not walk through checks that cannot apply. The answer key is unaffected: such checks cannot fail."""
    vocab = json.loads((TESTBED / "vocabulary.json").read_text())
    if scenario is None:
        return vocab
    types = {r["type"] for r in json.loads((TESTBED / f"{scenario}.json").read_text())["resources"]}
    return [v for v in vocab if set(v["resource_types"]) & types]


def tool(resource_ids: list[str], check_ids: list[str]) -> dict:
    return {
        "type": "function",
        "name": "report_threat_model",
        "description": "Report the threat model's findings.",
        "parameters": {
            "type": "object",
            "properties": {"findings": {"type": "array", "items": {
                "type": "object",
                "properties": {"resource": {"type": "string", "enum": resource_ids},
                               "check": {"type": "string", "enum": check_ids},
                               "why": {"type": "string", "description": "One sentence."}},
                "required": ["resource", "check", "why"], "additionalProperties": False}}},
            "required": ["findings"], "additionalProperties": False,
        },
    }


def inputs(scenario: str, view: str) -> tuple[str, list[str]]:
    tb = json.loads((TESTBED / f"{scenario}.json").read_text())
    inv = "\n".join(f"{r['id']}\t{r['type']}\t{r['cdk_path']}" for r in tb["resources"])
    if view == "code":
        body = (ROOT / "cdk-synth" / "apps" / scenario / "cdk.ts").read_text()
        head = "AWS CDK source (TypeScript):"
    else:
        synth = ROOT / "data" / "interim" / "synth" / scenario
        body = "\n".join(json.dumps(json.loads(t.read_text()), separators=(",", ":"))
                         for t in sorted(synth.glob("*.template.json")))
        head = "CloudFormation template(s), minified:"
    text = f"Resource inventory (id, type, construct path):\n{inv}\n\n{head}\n{body}\n"
    return text, [r["id"] for r in tb["resources"]]


def jobs() -> list[dict]:
    out = []
    for s in SCENARIOS:
        for lens in LENSES:
            out.append(dict(scenario=s, arm="lens", lens=lens, rep=0))
        for rep in range(N_REPEATS):
            out.append(dict(scenario=s, arm="repeat", lens="stride", rep=rep))
    return out


def run(job: dict, cl, slot: str, vocab: list[dict] | None = None) -> dict:
    view, instruction = LENSES[job["lens"]]
    vocab = vocab if vocab is not None else vocabulary(job["scenario"])
    checks = "\n".join(f"{v['id']}: {v['name']}" for v in vocab)
    instructions = COMMON + instruction + "\n\nCheck list (id: description):\n" + checks
    text, resource_ids = inputs(job["scenario"], view)
    return llm.call(cl, MODEL, instructions, text, tool(resource_ids, [v["id"] for v in vocab]),
                    MAX_OUTPUT_TOKENS, meta=dict(job, view=view, model=MODEL, key_slot=slot, prompt_version=PROMPT_VERSION, vocab_size=len(vocab)), temperature=TEMPERATURE,
                    stream=STREAM)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--smoke", action="store_true")
    ap.add_argument("--resume", action="store_true", help="skip jobs that already have a valid record")
    ap.add_argument("--workers", type=int, default=WORKERS_PER_KEY, help="concurrent calls per key")
    args = ap.parse_args()
    cls = llm.clients()
    slots = list(cls)
    print("key slots:", slots, flush=True)
    todo = [dict(scenario="aws-vdi-architecture", arm="smoke", lens="stride", rep=0)] if args.smoke else jobs()
    path = OUT / ("smoke.jsonl" if args.smoke else "calls-v2.jsonl")  # calls.jsonl holds attempt 1 (stopped)
    if args.resume and path.exists():
        done = {(r["scenario"], r["arm"], r["lens"], r["rep"]) for r in map(json.loads, path.read_text().splitlines())
                if r.get("valid")}
        todo = [j for j in todo if (j["scenario"], j["arm"], j["lens"], j["rep"]) not in done]
        print(f"resume: {len(todo)} jobs without a valid record", flush=True)
    # Jobs alternate between key slots, so each account carries half the load.
    assigned = [(j, slots[i % len(slots)]) for i, j in enumerate(todo)]
    with ThreadPoolExecutor(args.workers * len(slots)) as ex:
        for rec in ex.map(lambda js: run(js[0], cls[js[1]], js[1]), assigned):
            llm.append_jsonl(path, rec)
            n = len(rec["parsed"]["findings"]) if isinstance(rec.get("parsed"), dict) and "findings" in rec["parsed"] else None
            print(rec["scenario"], rec["arm"], rec["lens"], rec["rep"], "valid" if rec["valid"] else rec["invalid_reason"],
                  "findings", n, "s", rec["latency_s"], flush=True)


if __name__ == "__main__":
    main()
