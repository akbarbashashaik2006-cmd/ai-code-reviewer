"""Score a review report against the OWASP Benchmark v1.2 answer key.

How matching works (same idea as the official OWASP scorecards):
- Every test case is one Java file that is either a real vulnerability or a
  false-alarm trap for ONE category (e.g. SQL injection, CWE-89).
- A test case is "flagged" when at least one finding in that file has a CWE that
  is accepted for the test case's category (ACCEPTED_CWES below).
- Findings with other CWEs in the same file are ignored for that test case.

Per category we count TP, FP, FN, TN and report:
    TPR (recall)  = TP / (TP + FN)
    FPR           = FP / (FP + TN)
    precision     = TP / (TP + FP)
    F1            = 2 * precision * recall / (precision + recall)
    score         = TPR - FPR   (the Benchmark's own score; 0 = no better than guessing)

Usage:
    python benchmarks/owasp/score.py <review_report.json> benchmarks/owasp/ground_truth.json [--csv out.csv]
"""

from __future__ import annotations

import argparse
import csv
import json
from collections import defaultdict
from pathlib import PurePosixPath

# CWEs accepted for each Benchmark category. Close relatives are accepted because
# rule authors tag the same weakness differently (e.g. CWE-338 for weak randomness).
ACCEPTED_CWES = {
    "cmdi": {"CWE-78", "CWE-77"},
    "crypto": {"CWE-327", "CWE-326"},
    "hash": {"CWE-328", "CWE-916"},
    "ldapi": {"CWE-90"},
    "pathtraver": {"CWE-22", "CWE-23", "CWE-36", "CWE-73"},
    "securecookie": {"CWE-614"},
    "sqli": {"CWE-89", "CWE-564"},
    "trustbound": {"CWE-501"},
    "weakrand": {"CWE-330", "CWE-338"},
    "xpathi": {"CWE-643"},
    "xss": {"CWE-79", "CWE-80"},
}

CATEGORY_NAMES = {
    "cmdi": "Command injection", "crypto": "Weak encryption", "hash": "Weak hashing",
    "ldapi": "LDAP injection", "pathtraver": "Path traversal", "securecookie": "Insecure cookie",
    "sqli": "SQL injection", "trustbound": "Trust boundary", "weakrand": "Weak randomness",
    "xpathi": "XPath injection", "xss": "Cross-site scripting",
}


def finding_cwes(finding: dict) -> set[str]:
    return {c.split(":")[0].strip().upper() for c in finding.get("cwe", [])}


def safe_div(a: float, b: float) -> float:
    return a / b if b else 0.0


def score(report: dict, truth: dict) -> dict:
    # CWEs reported per test-case file name.
    cwes_by_file: dict[str, set[str]] = defaultdict(set)
    for finding in report["findings"]:
        cwes_by_file[PurePosixPath(finding["file"]).name] |= finding_cwes(finding)

    counts = defaultdict(lambda: {"TP": 0, "FP": 0, "FN": 0, "TN": 0})
    for case in truth["test_cases"]:
        flagged = bool(cwes_by_file.get(case["file"], set()) & ACCEPTED_CWES[case["category"]])
        real = case["real_vulnerability"]
        key = ("TP" if flagged else "FN") if real else ("FP" if flagged else "TN")
        counts[case["category"]][key] += 1

    expected_cwe = {case["category"]: case["cwe"] for case in truth["test_cases"]}
    rows = []
    for category in sorted(counts):
        c = counts[category]
        tpr = safe_div(c["TP"], c["TP"] + c["FN"])
        fpr = safe_div(c["FP"], c["FP"] + c["TN"])
        precision = safe_div(c["TP"], c["TP"] + c["FP"])
        f1 = safe_div(2 * precision * tpr, precision + tpr)
        rows.append({
            "category": category, "name": CATEGORY_NAMES[category],
            "cwe": expected_cwe[category],
            **c,
            "tpr": round(tpr, 3), "fpr": round(fpr, 3), "precision": round(precision, 3),
            "f1": round(f1, 3), "score": round(tpr - fpr, 3),
        })

    total = {k: sum(r[k] for r in rows) for k in ("TP", "FP", "FN", "TN")}
    micro_tpr = safe_div(total["TP"], total["TP"] + total["FN"])
    micro_fpr = safe_div(total["FP"], total["FP"] + total["TN"])
    micro_precision = safe_div(total["TP"], total["TP"] + total["FP"])
    return {
        "per_category": rows,
        "overall": {
            **total,
            "tpr": round(micro_tpr, 3),
            "fpr": round(micro_fpr, 3),
            "precision": round(micro_precision, 3),
            "f1": round(safe_div(2 * micro_precision * micro_tpr, micro_precision + micro_tpr), 3),
            # The official Benchmark score is the average of the per-category scores.
            "average_score": round(sum(r["score"] for r in rows) / len(rows), 3),
            "average_tpr": round(sum(r["tpr"] for r in rows) / len(rows), 3),
            "average_fpr": round(sum(r["fpr"] for r in rows) / len(rows), 3),
        },
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("report")
    parser.add_argument("truth")
    parser.add_argument("--csv", help="Also write the per-category table as CSV")
    args = parser.parse_args()
    with open(args.report, encoding="utf-8") as fh:
        report = json.load(fh)
    with open(args.truth, encoding="utf-8") as fh:
        truth = json.load(fh)
    result = score(report, truth)
    print(json.dumps(result, indent=2))
    if args.csv:
        with open(args.csv, "w", newline="", encoding="utf-8") as fh:
            writer = csv.DictWriter(fh, fieldnames=list(result["per_category"][0].keys()))
            writer.writeheader()
            writer.writerows(result["per_category"])


if __name__ == "__main__":
    main()
