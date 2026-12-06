# ACSE-Eval pilot (exploratory, closed)

Question: if a model writes several threat models of the same cloud architecture, can the overlap between runs estimate how many threats every run missed? Each architecture is an AWS CDK app from ACSE-Eval. We generated its CloudFormation template, and the answer key is the set of Checkov checks that fail on that template. Each run saw either the CDK source code (code view) or the generated template (template view).

We closed the pilot for two reasons. First, Checkov lists the whole answer key deterministically, so this test bed needs no estimator. Second, most items were found by every run or by none. On the 4 architectures other than aws-vdi, every code-view run found 62 of the 105 key items, and no run found 18 of them. Overlap-based estimators such as Chao2 depend on items that some runs find and others miss, so they had little to work with.

## Data and tools

- ACSE-Eval (Hugging Face `ACSE-Eval/ACSE-Eval`, revision `9cd96f3d4c54f0ad4de11b5347b725fee4bb11e4`, CC BY-SA 4.0), downloaded to `data/raw/acse-eval/` at the repository root (git-ignored). Only the text files are fetched.
- `patches/`: build patches that make the published CDK apps synthesise. Each patch states its reason. One patch, marked `"kind": "plant"`, adds a deliberate flaw to aws-vdi-architecture, whose natural answer key had 2 items, below the minimum of 4.
- `cdk-synth/`: aws-cdk-lib 2.195.0, pinned to the dataset's release month. Checkov 3.2.500 runs with `uv tool run`.

## Pipeline

Run from the repository root.

1. `pilots/acse-eval/scripts/synth.sh <scenario>`: apply the patches, then run `cdk synth` with no AWS credentials and lookups disabled.
2. `uv run python pilots/acse-eval/scripts/build_testbed.py <scenario>...`: write the answer key, the resource inventory and the check vocabulary (the closed list of Checkov check IDs a run may cite) to `testbed/`.
3. `uv run python pilots/acse-eval/scripts/pilot_run.py`: make the model calls and log them to `results/calls-v2.jsonl` with ISO 8601 timestamps.
4. `uv run python pilots/acse-eval/scripts/pilot_score.py`: compute recall, Chao2, run-to-run overlap and the pilot's stop criteria, and write them to `results/calls-v2-score.json`.

The raw call logs stay git-ignored. `scripts/export_log.py` writes the committed copies (`results/*_public.jsonl`), which drop `response_id`; `results/calls_public_meta.json` records each raw log's SHA-256. `calls_public.jsonl` is attempt 1, which we stopped because the gateway cut non-streaming calls at about 60 seconds. `smoke_public.jsonl` and `stream-test_public.jsonl` are setup checks.

## Result

We fixed the thresholds before any model call. In attempt 2, 59 of 60 runs were valid after the runner was restarted once to retry failed runs. Each architecture had 6 lens runs, which differ in their instructions or input view, and 6 repeat runs of one fixed lens (STRIDE on CDK code).

- Median per-run recall was 0.905, above the threshold of 0.9, so this stop criterion fired. By architecture: aws-vdi 1.0, datazone 0.91, automated-security-response 0.76 (lens) and 0.81 (repeat), code-execution 0.76, crm-system 0.62.
- Chao2 came within 10% of the true count on 3 of 5 architectures: aws-vdi, datazone and automated-security-response. In those 3, no item was found by exactly one run, so the estimate equals the observed count. On the other two, Chao2 was off by +50% and +79% for lens runs, and by +32% and -35% for repeat runs.
- Lens runs overlapped more than repeat runs (median Jaccard difference +0.057). Chao2 assumes the runs are independent. The pilot's design counted on varied lenses to supply that independence, but here they made the runs less independent.

The files were moved here from the repository root on 2026-12-06. After the move, re-scoring `results/calls-v2_public.jsonl` reproduces `results/calls-v2-score.json` byte for byte.
