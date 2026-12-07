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
