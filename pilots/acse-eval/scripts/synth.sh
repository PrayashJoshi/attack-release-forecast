#!/usr/bin/env bash
# Synthesise one ACSE-Eval CDK app to CloudFormation (no deployment, no AWS credentials).
# Usage: pilots/acse-eval/scripts/synth.sh <scenario>   -> pilots/acse-eval/data/interim/synth/<scenario>/*.template.json
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"   # pilots/acse-eval
REPO="$(cd "$ROOT/../.." && pwd)"
S="$1"
SRC="$REPO/data/raw/acse-eval/$S/cdk/cdk.ts"
WORK="$ROOT/cdk-synth/apps/$S"
OUT="$ROOT/data/interim/synth/$S"
mkdir -p "$WORK" "$OUT"
cp "$SRC" "$WORK/cdk.ts"
# cdk.json carries the app's context (account, names, flags); the --app flag below overrides its "app" entry.
cp "$REPO/data/raw/acse-eval/$S/cdk/cdk.json" "$WORK/cdk.json"
python3 -I "$ROOT/scripts/apply_patches.py" "$S" "$WORK"
cd "$WORK"
env -u AWS_PROFILE -u AWS_ACCESS_KEY_ID -u AWS_SECRET_ACCESS_KEY -u AWS_SESSION_TOKEN \
  CDK_DEFAULT_ACCOUNT=123456789012 CDK_DEFAULT_REGION=us-east-1 CDK_DISABLE_VERSION_CHECK=1 \
  npx cdk synth --quiet --no-notices --no-version-reporting --no-lookups \
    --app "npx ts-node --transpile-only cdk.ts" --output "$OUT"
