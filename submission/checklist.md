# Pre-Submission Checklist

**Event:** Threat Intelligence & Threat Modelling Hackathon (Apart Research x SL5), Dec 4-6, 2026
**Deadline:** Sunday, Dec 6, 2026, 11:59 PM AoE = **Monday, Dec 7, 2026, 11:59 UTC**
**Help:** Discord `#help-desk` or `sprints@apartresearch.com`

## 1. Report content and sprint rules
- [ ] Abstract written last by the author: 150-250 words, problem, approach, key results, main takeaway; matches the final results.
- [ ] Length: at most 8 pages of the official template, excluding references and appendices. In this two-column layout, aim for 4-6 pages.
- [ ] A research paper, not a product demo, readable by a judge outside the field (define ATT&CK, episode, Recall@20 plainly).
- [ ] Sections present: Introduction (question, why it matters, contributions), Related Work, Methods (replicable), Results (variance and baselines stated), Discussion and Limitations, Future Work, Conclusion.
- [ ] Theory-of-change paragraph: which decision or defender the result changes.
- [ ] Required appendix "Limitations and Dual-Use / Ethical Considerations": what the results do and do not establish; whether the method or outputs help an attacker more than a defender; data handling.
- [ ] The exploratory scoring of v10.1-v20.0 before the analysis plan is disclosed, and post-plan additions are labelled as such.
- [ ] Pre-existing versus sprint work disclosed in the report and in `README.md`.
- [ ] Every number traces to a file under `forecast/results/` or `forecast/bench/`; every citation checked (`references.bib` header says how).
- [ ] LLM Usage Statement: honest, in the author's voice; the final text is primarily the author's.
- [ ] Sprint rules: public data only, defence or methodology framing, only publicly attributed adversaries.

## 2. Formatting and PDF
- [ ] No placeholder left: `grep -n '\\ph{' submission/main.tex` returns nothing; title, short title, keywords filled.
- [ ] Figures and tables numbered, standalone captions, placed near first mention, legible in the PDF.
- [ ] One citation style throughout.
- [ ] Every link in the PDF works.
- [ ] Build: `cd submission && latexmk -pdf main.tex`; inspect every page; PDF at most 25 MB.

## 3. Code and supporting files (repository stays private)
- [ ] The repository is never made public. Code, data and the benchmark files go into a Google Drive folder linked in the submission.
- [ ] Build the Drive bundle from tracked files only (`git archive HEAD`), so no `.env`, git-excluded local files or raw call logs go in; check the archive before uploading.
- [ ] The paper quotes the SHA-256 of `forecast/bench/MANIFEST.json`, so the submission itself dates the v21 forecast.
- [ ] Optional: project image, slides, a 3-5 minute video.

## 4. Submission form
- [ ] Submit a clean baseline PDF early through the official form; resubmitting with the exact same title replaces it.
- [ ] Track: Track 1 (Threat Intelligence). Short project summary ready.
- [ ] Personal details entered in the browser only, never in repository files.
- [ ] Confirmation email received; open the attached PDF and check it is the right version.
