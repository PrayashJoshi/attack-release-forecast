# Rules for agents working in this repo

This repo holds the work for the Apart Research x SL5 Threat Intelligence & Threat Modelling sprint (Dec 4-6, 2026): a time-ordered ATT&CK release holdout (`forecast/`), its benchmark (`forecast/bench/`), closed pilots (`pilots/`) and the report (`submission/`). `rq.md` holds the research questions; `forecast/FREEZE.md` holds the analysis plan and its dated amendments.

## Sprint rules
- Public data only. Frame the work as defence or methodology, not new offensive capability. Study only adversaries that are already publicly attributed.
- Only work done during the sprint is judged. Mark preexisting code in `README.md`.
- The report goes on the organisers' official template: at most 8 pages excluding references and appendices.

## Integrity
- Never invent results, numbers, sources or citations. Report mismatches and failed attempts; never adjust a number to match an expectation.
- Never rewrite git history (no amend, rebase or force push).
- Secrets live in `.env` only (git-ignored).

## Visibility
- The repository stays private, always (organiser rule). Code, data and other artifacts reach the judges only through the Google Drive link in the submission. Never suggest a public repository or a public URL for the code.

## Authorship and submission
- `submission/draft.md` is the author's own draft. Do not edit, rewrite or expand it unless explicitly asked.
- `rq.md` is the author's. Edit it only when asked; report conflicts between it and the results instead.
- `submission/main.tex` is the adapted Apart template in ACM `sigconf` (`nonacm`) layout. Only when the author asks, port `draft.md` into it faithfully (same wording, claims and numbers; LaTeX mechanics, tables, figures and layout only). Flag gaps instead of filling them.
- Build with `cd submission && latexmk -pdf main.tex`. Build artifacts and `main-backup.tex` are git-ignored; never force-add them.
- Every number in the report traces to `forecast/results/` or `forecast/bench/`; every citation is checked before it enters `submission/references.bib`.
- Keep emails and Discord handles out of `submission/`.
