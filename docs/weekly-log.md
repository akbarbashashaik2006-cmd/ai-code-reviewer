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
