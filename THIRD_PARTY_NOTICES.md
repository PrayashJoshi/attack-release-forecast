# Third-party material

The MIT and CC BY 4.0 terms in `LICENSE` do not cover the third-party material listed here. It stays under its owners' terms.

## MITRE ATT&CK

Files in `forecast/`, `pilots/` and `submission/` contain or derive from MITRE ATT&CK® data.

© 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation.

MITRE's licence and disclaimers are reproduced in [forecast/bench/NOTICE](forecast/bench/NOTICE) and apply to every ATT&CK-derived file in this repository.

## MITRE CWE

`pilots/cedar/` uses entries from MITRE CWE™.

Copyright © 2006–2026, The MITRE Corporation.

The MITRE Corporation hereby grants you a non-exclusive, royalty-free license to use CWE for research, development, and commercial purposes. Any copy you make for such purposes is authorized on the condition that you reproduce MITRE's copyright designation and this license in any such copy. CWE is provided on an "as is" basis without warranty of any kind. Terms: https://cwe.mitre.org/about/termsofuse.html

## Other sources

| Source | Used in | Terms |
|---|---|---|
| [Technique Inference Engine](https://github.com/center-for-threat-informed-defense/technique-inference-engine), commit `42542d30` | TIE rankings and results in `forecast/` | Apache-2.0 |
| [CTID Mappings Explorer](https://github.com/center-for-threat-informed-defense/mappings-explorer) | `attack_paths.json` in `pilots/sl5/` and `pilots/cedar/` | Apache-2.0 |
| [AutoCedar](https://github.com/neselab/cedar-synthesis-engine), commit `a0cf1809`. Copyright 2026 AutoCedar Authors | Gold policies quoted, and weakened copies of them, in `pilots/cedar/` | Apache-2.0, copy in [pilots/cedar/LICENSE-Apache-2.0.txt](pilots/cedar/LICENSE-Apache-2.0.txt) |
| [ACSE-Eval](https://huggingface.co/datasets/ACSE-Eval/ACSE-Eval), revision `9cd96f3d` | `pilots/acse-eval/testbed/` and `patches/`, adapted from the dataset | [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/); the adapted files are shared under the same licence |
| Cunha and Macedo, [Alloy-LLM-Testing](https://github.com/haslab/Alloy-LLM-Testing), commit `1bc4409e` | Scenario prompts in `pilots/sl5/prompts.py` and `pilots/cedar/prompts.py` are adapted from their prompt | The source repository states no licence; the copied passages remain the authors' |
| [SL5 Standard](https://standard.sl5.org/) | Three clauses quoted in `pilots/sl5/` | Quoted with attribution; remains its authors' |
| CISA cybersecurity advisories | Technique IDs only, no advisory text | Published by CISA on cisa.gov |
| `acmart.cls` (ACM), `ACM-Reference-Format.bst` | `submission/sigconf/` | LaTeX Project Public License 1.3c; public domain |
