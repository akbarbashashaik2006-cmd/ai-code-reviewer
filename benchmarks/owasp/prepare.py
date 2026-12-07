"""Convert the OWASP Benchmark v1.2 answer key into our ground-truth format.

The answer key (expectedresults-1.2.csv) has one line per test case:
    BenchmarkTest00001,pathtraver,true,22
meaning: test case file, category, whether it is a real vulnerability, and its CWE.

Usage:
    python benchmarks/owasp/prepare.py <path to BenchmarkJava> benchmarks/owasp/ground_truth.json
"""

from __future__ import annotations

import csv
import json
import sys
from pathlib import Path

TESTCODE_DIR = "src/main/java/org/owasp/benchmark/testcode"


def convert(benchmark_root: Path) -> dict:
    answer_key = benchmark_root / "expectedresults-1.2.csv"
    cases = []
    with answer_key.open(encoding="utf-8") as fh:
        for row in csv.reader(fh):
            if not row or row[0].startswith("#"):
                continue
            name, category, real, cwe = (value.strip() for value in row[:4])
            cases.append({
                "file": f"{name}.java",
                "category": category,
                "real_vulnerability": real == "true",
                "cwe": f"CWE-{cwe}",
            })
    return {
        "benchmark": "OWASP Benchmark for Java v1.2",
        "source": "https://github.com/OWASP-Benchmark/BenchmarkJava",
        "scan_folder": TESTCODE_DIR,
        "matching": "A test case counts as flagged when any finding in its file has a CWE "
                    "accepted for its category (see score.py).",
        "test_cases": cases,
    }


def main() -> None:
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    data = convert(Path(sys.argv[1]))
    Path(sys.argv[2]).write_text(json.dumps(data, indent=1) + "\n", encoding="utf-8")
    real = sum(c["real_vulnerability"] for c in data["test_cases"])
    print(f"{len(data['test_cases'])} test cases ({real} real, {len(data['test_cases']) - real} false-alarm traps)")


if __name__ == "__main__":
    main()
