"""Model calls for the Cedar pilot, through the logged `ftm.llm` wrapper on the secondary key slot, streaming.

Phases:
  policies  open-model policy writing: 3 tasks x 5 samples x 2 families (the natural wrong-spec pool)
  tests     T0 and T1 scenario writing: 3 tasks x 3 samples x 2 families x 2 arms; refuses to run unless
            FREEZE.json matches the files on disk and --commit names a commit that contains FREEZE.json

Every call is appended to results/calls.jsonl with an ISO 8601 `ts`, the model id, prompt hashes, tokens,
cost, wall time and raw output.

Usage: python run_calls.py policies [--prompt-version N]
       python run_calls.py tests --commit <hash>
"""
from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(HERE))
from ftm import llm  # noqa: E402

from cedar_runner import Task  # noqa: E402
from prompts import POLICY_SYSTEMS, POLICY_TOOL, SCENARIO_TOOL, T0_HEADER, policy_task, scenario_task  # noqa: E402
from tasks import TASKS  # noqa: E402

FAMILIES = {"family1": "deepseek-v4-flash", "family2": "qwen3.5-397b"}
KEY_SLOT = "secondary"
TEMPERATURE = 1.0
MAX_OUTPUT_TOKENS = 32000
N_POLICY_SAMPLES = 5
N_TEST_SAMPLES = 3
WORKERS = 6
LOG = HERE / "results" / "calls.jsonl"


def _one(job: dict) -> dict:
    cl = llm.client(slot=KEY_SLOT)
    rec = llm.call(cl, job["model"], job["instructions"], job["input"], job["tool"], MAX_OUTPUT_TOKENS,
                   meta=job["meta"], temperature=TEMPERATURE, stream=True)
    llm.append_jsonl(LOG, rec)
    m = job["meta"]
    print(m["phase"], m.get("arm", ""), m["case_id"], m["family"], m["sample"], "valid" if rec["valid"] else
          rec.get("invalid_reason"), rec["latency_s"], "s", rec.get("output_tokens"), "tok", flush=True)
    return rec


def done_keys() -> set:
    if not LOG.exists():
        return set()
    keys = set()
    for line in LOG.read_text().splitlines():
        r = json.loads(line)
        if r.get("ok_http"):
            keys.add(r.get("job_key"))
    return keys


def policy_jobs(prompt_version: int) -> list[dict]:
    jobs = []
    for case_id in TASKS:
        t = Task.load(case_id)
        inp = policy_task(t.requirement, t.schema_text)
        for fam, model in FAMILIES.items():
            for s in range(N_POLICY_SAMPLES):
                key = f"policies|v{prompt_version}|{case_id}|{fam}|{s}"
                jobs.append(dict(model=model, instructions=POLICY_SYSTEMS[prompt_version], input=inp, tool=POLICY_TOOL,
                                 meta=dict(job_key=key, phase="policies", prompt_version=prompt_version,
                                           case_id=case_id, family=fam, sample=s, pilot="cedar", key_slot=KEY_SLOT)))
    return jobs


def check_freeze(commit: str) -> dict:
    fz = json.loads((HERE / "FREEZE.json").read_text())
    bad = [f for f, h in fz["files"].items() if hashlib.sha256((ROOT / f).read_bytes()).hexdigest() != h]
    if bad:
        raise SystemExit(f"frozen files changed since FREEZE.json: {bad}")
    rel = (HERE / "FREEZE.json").relative_to(ROOT)
    p = subprocess.run(["git", "-C", str(ROOT), "show", f"{commit}:{rel}"], capture_output=True, text=True)
    if p.returncode != 0 or json.loads(p.stdout) != fz:
        raise SystemExit(f"commit {commit} does not contain this FREEZE.json")
    full = subprocess.run(["git", "-C", str(ROOT), "rev-parse", commit], capture_output=True, text=True).stdout.strip()
    return dict(freeze_ts=fz["ts"], freeze_commit=full)


def test_jobs(freeze: dict) -> list[dict]:
    ap = json.loads((HERE / "attack_paths.json").read_text())["tasks"]
    jobs = []
    for case_id in TASKS:
        t = Task.load(case_id)
        for arm in ("T0", "T1"):
            inp = scenario_task(t.requirement, t.schema_text, t.schema_json,
                                ap[case_id]["selected"] if arm == "T1" else None)
            for fam, model in FAMILIES.items():
                for s in range(N_TEST_SAMPLES):
                    key = f"tests|{arm}|{case_id}|{fam}|{s}"
                    jobs.append(dict(model=model, instructions=T0_HEADER, input=inp, tool=SCENARIO_TOOL,
                                     meta=dict(job_key=key, phase="tests", arm=arm, case_id=case_id, family=fam,
                                               sample=s, pilot="cedar", key_slot=KEY_SLOT, **freeze)))
    return jobs


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("phase", choices=["policies", "tests"])
    ap.add_argument("--prompt-version", type=int, default=1)
    ap.add_argument("--commit")
    a = ap.parse_args()
    if a.phase == "policies":
        jobs = policy_jobs(a.prompt_version)
    else:
        if not a.commit:
            raise SystemExit("tests need --commit <hash of the freeze commit>")
        jobs = test_jobs(check_freeze(a.commit))
    done = done_keys()
    jobs = [j for j in jobs if j["meta"]["job_key"] not in done]
    print(f"{len(jobs)} calls to make", flush=True)
    with ThreadPoolExecutor(WORKERS) as ex:
        list(ex.map(_one, jobs))


if __name__ == "__main__":
    main()
