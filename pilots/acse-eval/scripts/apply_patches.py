"""Apply a scenario's minimal build patches to its working copy before synthesis.

Each patch replaces one exact string that must occur exactly once. Patches only make the published CDK app
synthesise (placeholder context values, a removed CDK v1 flag, a missing required property, an output that
cannot resolve). None changes a security-relevant setting; each carries its reason. The exception is a patch
with "kind": "plant": a deliberately planted flaw, used only where the natural answer key is too small.
Usage: python3 pilots/acse-eval/scripts/apply_patches.py <scenario> <workdir>
"""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
scenario, work = sys.argv[1], Path(sys.argv[2])

# Generic step: drop CDK v1 feature flags that CDK v2 rejects (aws-cdk-lib 2.195.0, cx-api FUTURE_FLAGS_EXPIRED).
# CDK v2 behaves as if each were enabled, so dropping a flag set to true changes nothing; a flag set to false is
# reported, because CDK v2 cannot honour it.
EXPIRED = ["@aws-cdk/aws-ecr-assets:dockerIgnoreSupport", "@aws-cdk/aws-ecs-patterns:removeDefaultDesiredCount",
           "@aws-cdk/aws-efs:defaultEncryptionAtRest", "@aws-cdk/aws-kms:defaultKeyPolicies",
           "@aws-cdk/aws-s3:grantWriteWithoutAcl", "@aws-cdk/aws-secretsmanager:parseOwnedSecretName",
           "@aws-cdk/core:enableStackNameDuplicates", "aws-cdk:enableDiffNoFail"]
cj = work / "cdk.json"
cfg = json.loads(cj.read_text())
ctx = cfg.get("context", {})
for k in EXPIRED:
    if k in ctx:
        v = ctx.pop(k)
        print(f"dropped expired CDK v1 flag {k}={v!r}" + ("" if v in (True, "true") else "  WARNING: was not true"),
              file=sys.stderr)
cj.write_text(json.dumps(cfg, indent=2, ensure_ascii=False))

# Generic step: lookups are disabled, so give the availability-zone context a deploy would have fetched
# (placeholder account 123456789012; three zones per region).
REGIONS = ["us-east-1", "us-east-2", "us-west-1", "us-west-2", "eu-west-1", "eu-central-1", "ap-southeast-1",
           "ap-northeast-1"]
zones = {f"availability-zones:account=123456789012:region={r}": [f"{r}a", f"{r}b", f"{r}c"] for r in REGIONS}
(work / "cdk.context.json").write_text(json.dumps(zones, indent=2))

pfile = ROOT / "patches" / f"{scenario}.json"
if not pfile.exists():
    sys.exit(0)
for p in json.loads(pfile.read_text())["patches"]:
    f = work / p["file"]
    text = f.read_text()
    n = text.count(p["old"])
    if n != 1:
        sys.exit(f"patch for {scenario}/{p['file']} matches {n} times: {p['old'][:60]!r}")
    f.write_text(text.replace(p["old"], p["new"]))
    print(f"{p.get('kind', 'build')} {scenario}/{p['file']}: {p['reason']}", file=sys.stderr)
