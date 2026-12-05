"""Model calls for the SL5 pilot: spec writing (natural wrong specs) and scenario writing (arms T0, T1).

Every call goes through the logged wrapper `ftm.llm.call` with stream=True on the primary key slot and is appended
as one JSONL line (ISO 8601 `ts`, model id, prompt hashes, tokens, cost, wall time, raw output).

Usage:
  uv run --with z3-solver python harness.py specs                    # 3 clauses x 5 samples x 2 families
  uv run --with z3-solver python harness.py tests --freeze-commit SHA  # T0 and T1: 3 clauses x 3 samples x 2 families
`tests` refuses to run unless FREEZE.json matches the files on disk.
A job whose call fails at the HTTP level or returns no decodable arguments is retried as a fresh call, at most
twice (all attempts stay in the log; the scored record is the first one with decoded arguments).
"""
from __future__ import annotations

import argparse
import json
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1] / "src"))
from ftm import llm  # noqa: E402

import prompts  # noqa: E402
from specs import CLAUSES  # noqa: E402

FAMILIES = {"family1": "deepseek-v4-flash", "family2": "qwen3.5-397b"}
SLOT = "primary"
TEMPERATURE = 0.7
MAX_OUTPUT_TOKENS = {"specs": 32000, "tests": 64000}
N_SPEC_SAMPLES = 5
N_TEST_SAMPLES = 3
MAX_JOB_TRIES = 3
WORKERS = 8
CALLS = HERE / "results" / "calls"


def run_job(cl, job, log):
    for attempt in range(1, MAX_JOB_TRIES + 1):
        meta = dict(pilot="sl5", prompt_version=prompts.PROMPT_VERSION, job_try=attempt, **job["meta"])
        rec = llm.call(cl, job["model"], job["instructions"], job["input"], job["tool"],
                       MAX_OUTPUT_TOKENS[job["meta"]["stage"]], meta=meta, temperature=TEMPERATURE, stream=True)
        rec["input_text"] = job["input"]
        llm.append_jsonl(log, rec)
        print(job["meta"], "try", attempt, "valid", rec["valid"], rec["invalid_reason"], rec["latency_s"], flush=True)
        if rec.get("parsed") is not None:
            return rec
    return rec


def spec_jobs():
    for clause, c in CLAUSES.items():
        for fam, model in FAMILIES.items():
            for s in range(N_SPEC_SAMPLES):
                yield dict(model=model, instructions=prompts.SPEC_INSTRUCTIONS, input=prompts.spec_task(c["text"]),
                           tool=prompts.SPEC_TOOL,
                           meta=dict(stage="specs", clause=clause, family=fam, sample=s))


def test_jobs():
    ap = json.loads((HERE / "attack_paths.json").read_text())
    for clause, c in CLAUSES.items():
        threat = prompts.threat_text(ap["clauses"][clause]["selected"])
        for fam, model in FAMILIES.items():
            for arm in ("T0", "T1"):
                for s in range(N_TEST_SAMPLES):
                    yield dict(model=model, instructions=prompts.TEST_INSTRUCTIONS,
                               input=prompts.test_task(c["text"], threat if arm == "T1" else None),
                               tool=prompts.TEST_TOOL,
                               meta=dict(stage="tests", arm=arm, clause=clause, family=fam, sample=s))


def check_freeze():
    import freeze
    bad = freeze.verify()
    if bad:
        sys.exit(f"FREEZE.json does not match files on disk: {bad}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("stage", choices=["specs", "tests"])
    ap.add_argument("--freeze-commit")
    args = ap.parse_args()
    if args.stage == "tests":
        if not args.freeze_commit:
            sys.exit("tests need --freeze-commit (the commit that holds FREEZE.json)")
        check_freeze()
        jobs = list(test_jobs())
        log = CALLS / "tests.jsonl"
        llm.append_jsonl(CALLS / "run_log.jsonl", dict(event="tests_start", freeze_commit=args.freeze_commit,
                                                       ts=llm.datetime.now(llm.timezone.utc).isoformat()))
    else:
        jobs = list(spec_jobs())
        log = CALLS / "specs.jsonl"
    cl = llm.client(slot=SLOT)
    with ThreadPoolExecutor(WORKERS) as ex:
        list(ex.map(lambda j: run_job(cl, j, log), jobs))


if __name__ == "__main__":
    main()
