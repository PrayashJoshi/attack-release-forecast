"""Write FREEZE.json: sha256 of every file frozen before the T0/T1 calls, plus a UTC timestamp.

Frozen: the gold policies, schemas and requirements of the three tasks (third-party, from the AutoCedar repository),
the full wrong-spec set (mechanical and open-model), attack_paths.json and its fit decisions, positive controls,
prompts, the call harness, the runner and the scoring code.
"""
import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(HERE))
from cedar_runner import GOLD_DIR  # noqa: E402
from tasks import TASKS  # noqa: E402

OWN = ["README.md", ".gitignore", "tasks.py", "cedar_runner.py", "cvc5_shim.py", "cvc5", "threat_select.py",
       "fit_decisions.json", "attack_paths.json", "positive_controls.json", "weaken.py", "filter_policies.py",
       "prompts.py", "run_calls.py", "score.py", "freeze.py", "wrong_specs/mechanical.json",
       "wrong_specs/open_model.json", "wrong_specs/open_model_v1.json", "export_log.py", "results/runner_selftest.json", "results/hosted_models_secondary.json"]


def main() -> None:
    files = [HERE / f for f in OWN]
    for c in TASKS:
        files += [GOLD_DIR / c / "requirement.md", GOLD_DIR / c / "gold" / "gold.cedar",
                  GOLD_DIR / c / "gold" / "schema.cedarschema"]
    out = dict(ts=datetime.now(timezone.utc).isoformat(),
               note="Frozen before any T0/T1 call. Paths are relative to the repository root; third_party/ is "
                    "git-ignored (AutoCedar repository at commit a0cf180977d799cf943514b67ffc260fc579b9a5).",
               files={str(f.relative_to(ROOT)): hashlib.sha256(f.read_bytes()).hexdigest() for f in files})
    (HERE / "FREEZE.json").write_text(json.dumps(out, indent=1) + "\n")
    print(json.dumps(out, indent=1))


if __name__ == "__main__":
    main()
