"""Score a review report against a ground-truth file.

A finding is a true positive (TP) when its file, line and CWE match a known issue.
Findings that match nothing are false positives (FP); known issues that no finding
matches are false negatives (FN).

Usage:
    python evaluate.py output/review_report.json samples/ground_truth.json
"""

from __future__ import annotations

import json
import sys


def cwe_ids(finding: dict) -> set[str]:
    return {c.split(":")[0].strip() for c in finding["cwe"]}


def evaluate(report: dict, truth: dict) -> dict:
    issues = truth["issues"]
    matched_issues: set[int] = set()
    tp, fp = [], []

    for finding in report["findings"]:
        match = next(
            (i for i, issue in enumerate(issues)
             if i not in matched_issues
             and issue["file"] == finding["file"]
             and finding["start_line"] <= issue["line"] <= finding["end_line"]
             and issue["cwe"] in cwe_ids(finding)),
            None,
        )
        if match is None:
            fp.append(finding)
        else:
            matched_issues.add(match)
            tp.append(finding)

    fn = [issue for i, issue in enumerate(issues) if i not in matched_issues]
    precision = len(tp) / (len(tp) + len(fp)) if (tp or fp) else 0.0
    recall = len(tp) / len(issues) if issues else 0.0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) else 0.0
    return {
        "true_positives": len(tp),
        "false_positives": len(fp),
        "false_negatives": len(fn),
        "precision": round(precision, 3),
        "recall": round(recall, 3),
        "f1": round(f1, 3),
        "false_positive_details": [f"{f['id']} {f['file']}:{f['start_line']} {f['rule_id']}" for f in fp],
        "missed_issues": [f"{i['file']}:{i['line']} {i['cwe']} ({i['note']})" for i in fn],
    }


def main() -> None:
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    with open(sys.argv[1], encoding="utf-8") as fh:
        report = json.load(fh)
    with open(sys.argv[2], encoding="utf-8") as fh:
        truth = json.load(fh)
    print(json.dumps(evaluate(report, truth), indent=2))


if __name__ == "__main__":
    main()
