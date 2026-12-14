# OWASP Benchmark v1.2 experiments

Step 1 of the Experimentation stage: the static-analysis-only baseline (configuration 1).

## Data

- OWASP Benchmark for Java v1.2: https://github.com/OWASP-Benchmark/BenchmarkJava
  (commit cf1a3e9, cloned 7 Dec 2026). 2,740 test cases in 11 categories:
  1,415 real vulnerabilities and 1,325 false-alarm traps.
- Semgrep public rules: https://github.com/semgrep/semgrep-rules, folder `java/`
  (commit 8eb1ac1, 125 rule files). Semgrep 1.188.0.

## Reproduce

```bash
git clone --depth 1 https://github.com/OWASP-Benchmark/BenchmarkJava.git ../BenchmarkJava
git clone --depth 1 https://github.com/semgrep/semgrep-rules.git ../semgrep-rules

python benchmarks/owasp/prepare.py ../BenchmarkJava benchmarks/owasp/ground_truth.json

TESTCODE=../BenchmarkJava/src/main/java/org/owasp/benchmark/testcode
python run_review.py $TESTCODE --rules ../semgrep-rules/java --out output/owasp_config1_semgrep_rules
python benchmarks/owasp/score.py output/owasp_config1_semgrep_rules/review_report.json \
       benchmarks/owasp/ground_truth.json --csv output/owasp_config1_semgrep_rules/benchmark_scores.csv
```

## Matching rule

A test case counts as flagged when any finding in its file has a CWE accepted for its
category (see `ACCEPTED_CWES` in `score.py`). Findings without a CWE tag (for example
Semgrep's `hardcoded-conditional`, 161 findings) are ignored.

## Warning for the LLM steps

Test-case comments and strings reveal the answer (for example
"Simple if statement that assigns constant to bar on true condition",
"This_should_always_happen"). Remove comments, and do not show file names,
before giving code to an LLM.

## Step 2: LLM triage (configuration 3)

Run in Google Colab with a T4 GPU:
[open notebooks/Step2_LLM_triage.ipynb in Colab](https://colab.research.google.com/github/akbarbashashaik2006-cmd/ai-code-reviewer/blob/main/notebooks/Step2_LLM_triage.ipynb)

- `prepare_code.py`: removes comments, hint strings ("safe", "This_should_always_happen", ...)
  and test-case names; keeps line numbers. Checked on all 2,740 files: 0 syntax errors,
  0 line-number changes; the only hint-like word left is the real `X-XSS-Protection` header.
- `llm_triage.py`: one prompt per test case flagged by Semgrep in the six injection categories
  (1,266 test cases); Qwen2.5-Coder 7B via Ollama, temperature 0, JSON answer
  `{"verdict": "vulnerable" | "not_vulnerable", "reason": ...}`. Unclear answers keep the finding.
  Saves after every answer and resumes after a disconnect. `--limit-per-category N` for a pilot.
- `apply_triage.py`: removes findings judged `not_vulnerable` and compares configuration 3
  with configuration 1 per category (exact for a full run, estimated for a sample).

Checks done without a GPU (stand-in LLM): "always vulnerable" reproduces the Step 1 baseline
exactly; "always not_vulnerable" removes every injection finding; resume and sampling work.
