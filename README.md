# AI Software Code Reviewer & Secure Development Agent

UROP project, SRM Institute of Science and Technology (AY 2026–27, Odd semester)
Team: Shaik Akbar Basha (RA2411026010158), Dinesh Babu (RA2411026010681)

A hybrid code-review prototype that combines static analysis with a code LLM,
secure-coding retrieval (CWE / OWASP) and fix verification, with human approval
before any change is applied.

## Current status (end of week 1, 7 December 2026)

| Stage | Status |
| --- | --- |
| 1. Repository input (folder or Git URL) | Working |
| 2. Code structure (Tree-sitter functions, Python / Java / JavaScript) | Working |
| 3. Static analysis (Semgrep, 12 CWE/OWASP-tagged rules, incl. one taint-mode rule) | Working |
| Tested on a real project (DVPWA) | Done |
| OWASP Benchmark v1.2 baseline (configuration 1) | Done (see benchmarks/owasp) |
| LLM triage, configuration 3 (Step 2) | Code ready; run `notebooks/Step2_LLM_triage.ipynb` in Colab |
| Retrieval of CWE/OWASP guidance (Step 3) | Built and tested on CPU (see benchmarks/retrieval); effect on the LLM not measured yet |
| Evaluation script (precision, recall, F1 against ground truth) | Working |
| 4. LLM explanation (Qwen2.5-Coder) | Not started |
| 6–7. Fix generation and verification (tests + re-scan) | Not started |
| 8. Human approval screen | Not started |

So far this is the **static-analysis-only baseline**: configuration 1 of the
four we plan to compare.

## Project folder guide

| Folder | What is inside |
| --- | --- |
| `docs/reports/` | All reports as PDF: 01 progress report (Review 1 stage), 02 weekly report Week 1, 03 Experimentation Step 1, 04 Experimentation Step 2 (draft, results pending) |
| `docs/plan/` | Project plan from literature review to journal acceptance |
| `docs/literature/` | 12-paper literature survey: comparison table, research gap, research questions, benchmarks |
| `docs/presentation/` | Review 1 presentation (PPTX) |
| `docs/weekly-log.md` | Session-by-session work log |
| `reviewer/`, `run_review.py`, `evaluate.py` | Review pipeline, Stages 1-3 (input, Tree-sitter, Semgrep, report) |
| `rules/` | Our Semgrep rules (version 1 and 2) |
| `samples/` | Small test repository with 16 known issues |
| `benchmarks/owasp/` | OWASP Benchmark v1.2 scripts: answer key, scorer, LLM triage (Step 2) |
| `notebooks/` | Google Colab notebook for Step 2 (LLM on a T4 GPU) |
| `output/` | Saved results: sample, DVPWA and OWASP Benchmark baseline |

## Project layout

```
run_review.py            # runs stages 1-3 and writes the reports (--rules to pick a rule file)
evaluate.py              # scores a report against a ground-truth file
reviewer/
  ingest.py              # stage 1: load folder / clone Git URL, list source files
  structure.py           # stage 2: Tree-sitter function extraction
  static_scan.py         # stage 3: run Semgrep, convert to one finding format
  report.py              # JSON + Markdown report writer
rules/security-basics.yaml     # current rules (version 2, 12 rules)
rules/security-basics-v1.yaml  # first version (11 rules), kept for comparison
samples/vulnerable_app/  # test repository: app.py, services.py, UserDao.java, ui.js
samples/ground_truth.json      # 16 known issues + 6 safe look-alikes
output/sample_v1, sample_v2    # reports + scores on the sample, per rule version
output/dvpwa_v1, dvpwa_v2      # reports on the real DVPWA project, per rule version
docs/weekly-log.md       # weekly progress log
```

## Setup

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate    Linux/macOS: source .venv/bin/activate
pip install -r requirements.txt
```

Semgrep runs on Linux, macOS and WSL. On Windows, use WSL or the Semgrep Docker image.

## Run

```bash
# Review the sample repository with the local rules
python run_review.py samples/vulnerable_app

# Review any public Git repository, also using Semgrep's public rule pack (needs internet)
python run_review.py https://github.com/<owner>/<repo>.git --registry

# Score the report against the known issues
python evaluate.py output/review_report.json samples/ground_truth.json
```

## Results so far (static analysis only)

**Sample repository** (4 files, 16 known issues, 6 safe look-alikes):

| Rules | TP | FP | FN | Precision | Recall | F1 |
| --- | --- | --- | --- | --- | --- | --- |
| Version 1 | 12 | 3 | 4 | 0.800 | 0.750 | 0.774 |
| Version 2 | 14 | 3 | 2 | 0.824 | 0.875 | 0.848 |

**Real project: [DVPWA](https://github.com/anxolerd/dvpwa)** (25 files, 10,709 lines, 451 functions):
version 1 reported 1 issue; version 2 reported 3 (SQL injection in `Student.create`,
template autoescape disabled, MD5 password hash), all confirmed by manual inspection.
DVPWA has no official issue list, so recall cannot be computed for it.

We wrote the sample and the rules ourselves. These numbers show the pipeline and scoring work.
They are not research results. Remaining false positives (a password hint, a header name, an MD5
file checksum) need an understanding of what the code is for. That is the job planned for the LLM stage.

To reproduce:

```bash
python run_review.py samples/vulnerable_app --rules rules/security-basics-v1.yaml --out output/sample_v1
python run_review.py samples/vulnerable_app --out output/sample_v2
python evaluate.py output/sample_v2/review_report.json samples/ground_truth.json
python run_review.py https://github.com/anxolerd/dvpwa.git --out output/dvpwa_v2
```

## OWASP Benchmark v1.2 baseline (configuration 1: static analysis only)

Semgrep public Java rules on 2,740 test cases: TPR 0.882, FPR 0.417, precision 0.693,
F1 0.776, average Benchmark score 0.440. Injection categories have high recall but
FPR of 0.65-0.88; this is the problem the LLM stage will target.
Details and commands: `benchmarks/owasp/README.md`.

## Finding format

Each finding in `output/review_report.json` has:
`id, tool, rule_id, severity, file, start_line, end_line, function, message, cwe,
owasp, code`, plus fields reserved for later stages:
`llm_explanation, suggested_fix, verification, approval_status`.
