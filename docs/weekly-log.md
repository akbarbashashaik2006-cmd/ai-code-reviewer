# Weekly progress log

## Week of 1–7 December 2026

**Done**
- Prepared the Review 1 presentation and the progress report.
- Verified all 12 references against Crossref / arXiv records; listed corrections for the slides.
- Built Stages 1–3 of the prototype: repository input, Tree-sitter function extraction
  (Python, Java, JavaScript), Semgrep scan with 11 CWE/OWASP-tagged rules, and JSON + Markdown reports.
- Wrote a small sample repository with 13 known issues and an evaluation script (precision, recall, F1).
- First static-only baseline on the sample: 11 TP, 1 FP, 2 FN (precision 0.917, recall 0.846).

**Problems / observations**
- Static rules flagged a harmless `PASSWORD_HINT` string as a secret (false positive).
- No rule covers path traversal (CWE-22) or XSS (CWE-79), so both were missed.
- `semgrep --version` waits for the network when offline; the code now reads the package version instead.

**Also this week (5-hour work block)**
- Ran the prototype on DVPWA, a real deliberately vulnerable Python web app: 1 finding at first.
- Manual reading found a missed SQL injection (query built in a variable, executed later
  inside `async with`) and disabled template autoescaping.
- Replaced the Python SQL-injection pattern rules with one Semgrep taint-mode rule and added an
  autoescape rule: DVPWA now gives 3 findings, all confirmed by hand.
- Made the sample harder (services.py: 3 new issues, 3 safe look-alikes; 16 issues total).
  Version 1 rules: P 0.800 / R 0.750 / F1 0.774. Version 2 rules: P 0.824 / R 0.875 / F1 0.848.
- Read the base paper (Jaoua et al., MSR 2025) in full and wrote study notes.

**Next week**
- Read papers [6] and [8] in full and compare them with our design.
- Confirm the evaluation language and benchmark with the guide.
- Set up Qwen2.5-Coder and start Stage 4: LLM explanation and true/false judgement for each finding.

## Experimentation, Step 1 (7 December 2026): static-only baseline on OWASP Benchmark v1.2

**Done**
- Downloaded OWASP Benchmark v1.2 (2,740 Java test cases, 11 categories) and Semgrep's public Java rules.
- Wrote `benchmarks/owasp/prepare.py` (answer key to ground truth) and `score.py`
  (TP/FP/FN/TN, TPR, FPR, precision, F1 and Benchmark score per category).
- `run_review.py` now accepts several `--rules` options.
- Corrected the weak-hash rules' CWE tag from CWE-327 to CWE-328 (Use of Weak Hash); sample scores unchanged.

**Results (configuration 1, static analysis only)**
- Our own 12 rules: 0 findings on the Benchmark (they only match our sample's coding style).
- Semgrep public Java rules: 2,565 findings in 73 s. TPR 0.882, FPR 0.417, precision 0.693,
  F1 0.776, average Benchmark score 0.440.
- Injection categories: high recall (0.90-0.96) but very high FPR (0.65-0.88).
  API-misuse categories (weak encryption, cookies, randomness): perfect scores.

**Problems / observations**
- False alarms come from code where user input never reaches the query (e.g. an `if` whose
  condition is always true). Semgrep does not evaluate this.
- Benchmark comments give away the answer; they must be removed before the LLM step.

**Next step**
- Step 2: run Qwen2.5-Coder in Google Colab to confirm or reject each Semgrep finding in the
  injection categories (configuration 3).

## Experimentation, Step 2 setup (14 December 2026): LLM triage code

**Done**
- `benchmarks/owasp/prepare_code.py`: hides answer hints from the LLM (comments, hint strings,
  test-case names); verified on all 2,740 files.
- `benchmarks/owasp/llm_triage.py` and `apply_triage.py`; tested with a stand-in LLM.
- `notebooks/Step2_LLM_triage.ipynb` for Google Colab (Ollama + Qwen2.5-Coder 7B on a T4 GPU).

**Next**
- Run the pilot (120 test cases), then the full run (1,266), and write the Step 2 report.

## Experimentation, Step 3 (29 December 2026): retrieval of CWE/OWASP guidance

**Done**
- `reviewer/knowledge.py`: 938 CWE entries and 2,991 OWASP cheat-sheet passages; TF-IDF, BM25 and LSA+FAISS search.
- Test on 788 Semgrep rule messages labelled by the rule authors: BM25 best (hit@1 0.253, hit@5 0.552).
- `llm_triage.py --guidance` adds guidance to the prompt; prompts without it are unchanged (checked on 1,266 cases).

**Problems**
- Passages for other frameworks (Rails, Symfony) were returned for Java code; added a filter.
- XSS guidance is still weak.
- The Step 2 LLM run in Colab has not been done yet, so the effect of guidance is not known.

**Next**
- Run notebook cells 6 and 6b in Colab (same 120 cases without and with guidance).
