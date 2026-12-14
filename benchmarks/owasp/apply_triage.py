"""Apply the LLM's verdicts to the Semgrep baseline and compare the scores.

Configuration 1 (static only)  = every Semgrep finding is kept.
Configuration 3 (static + LLM) = findings in test cases that the LLM judged
                                 "not_vulnerable" are removed. "vulnerable",
                                 "unparsed" and "error" answers keep the finding.

If every flagged test case of a category was triaged, the configuration 3 numbers
are exact. If only a random sample was triaged (--limit-per-category), the rate at
which the LLM kept real and fake cases in the sample is applied to the whole
category, and the row is marked "estimated".

Usage:
    python benchmarks/owasp/apply_triage.py --report <review_report.json[.gz]> \
        --truth benchmarks/owasp/ground_truth.json --triage output/step2/triage_qwen7b.jsonl \
        --out output/step2/comparison.json
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from llm_triage import INJECTION_CATEGORIES, load_json, triage_units  # noqa: E402
from score import CATEGORY_NAMES, score  # noqa: E402


def metrics(tp: int, fp: int, fn: int, tn: int) -> dict:
    div = lambda a, b: a / b if b else 0.0  # noqa: E731
    tpr, fpr, precision = div(tp, tp + fn), div(fp, fp + tn), div(tp, tp + fp)
    return {"TP": tp, "FP": fp, "FN": fn, "TN": tn, "tpr": round(tpr, 3), "fpr": round(fpr, 3),
            "precision": round(precision, 3), "f1": round(div(2 * precision * tpr, precision + tpr), 3),
            "score": round(tpr - fpr, 3)}


def load_triage(path: str) -> dict[str, str]:
    verdicts = {}
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        if line.strip():
            record = json.loads(line)
            verdicts[record["file"]] = record["verdict"]
    return verdicts


def compare(report: dict, truth: dict, verdicts: dict[str, str]) -> dict:
    real = {c["file"]: c["real_vulnerability"] for c in truth["test_cases"]}
    baseline = {row["category"]: row for row in score(report, truth)["per_category"]}
    flagged = defaultdict(list)
    for unit in triage_units(report, truth, INJECTION_CATEGORIES):
        flagged[unit["category"]].append(unit["file"])

    rows, triage_summary = [], []
    for category, base in sorted(baseline.items()):
        base_m = metrics(base["TP"], base["FP"], base["FN"], base["TN"])
        total_real, total_fake = base["TP"] + base["FN"], base["FP"] + base["TN"]
        files = flagged.get(category, [])
        triaged = [f for f in files if f in verdicts]
        if category not in INJECTION_CATEGORIES or not triaged:
            rows.append({"category": category, "name": CATEGORY_NAMES[category], "mode": "not triaged",
                         "baseline": base_m, "config3": base_m})
            continue
        real_t = [f for f in triaged if real[f]]
        fake_t = [f for f in triaged if not real[f]]
        kept_real = sum(verdicts[f] != "not_vulnerable" for f in real_t)
        kept_fake = sum(verdicts[f] != "not_vulnerable" for f in fake_t)
        complete = len(triaged) == len(files)
        if complete:
            tp, fp = kept_real, kept_fake
        else:
            tp = round(base["TP"] * kept_real / len(real_t)) if real_t else base["TP"]
            fp = round(base["FP"] * kept_fake / len(fake_t)) if fake_t else base["FP"]
        rows.append({"category": category, "name": CATEGORY_NAMES[category],
                     "mode": "exact" if complete else f"estimated from {len(triaged)} of {len(files)}",
                     "baseline": base_m, "config3": metrics(tp, fp, total_real - tp, total_fake - fp)})
        triage_summary.append({
            "category": category, "triaged": len(triaged),
            "false_alarms_triaged": len(fake_t), "false_alarms_removed": len(fake_t) - kept_fake,
            "real_triaged": len(real_t), "real_wrongly_removed": len(real_t) - kept_real,
            "unparsed_or_error": sum(verdicts[f] in ("unparsed", "error") for f in triaged),
        })

    def overall(key: str) -> dict:
        tot = {k: sum(r[key][k] for r in rows) for k in ("TP", "FP", "FN", "TN")}
        m = metrics(tot["TP"], tot["FP"], tot["FN"], tot["TN"])
        m["average_score"] = round(sum(r[key]["score"] for r in rows) / len(rows), 3)
        injection = [r for r in rows if r["category"] in INJECTION_CATEGORIES]
        m["injection_average_score"] = round(sum(r[key]["score"] for r in injection) / len(injection), 3)
        return m

    return {"per_category": rows, "triage": triage_summary,
            "overall": {"baseline": overall("baseline"), "config3": overall("config3")},
            "any_estimated": any(r["mode"].startswith("estimated") for r in rows)}


def print_table(result: dict) -> None:
    print(f"{'Category':22}{'Mode':26}{'TPR 1->3':>14}{'FPR 1->3':>14}{'Prec 1->3':>14}{'Score 1->3':>14}")
    for r in result["per_category"]:
        b, c = r["baseline"], r["config3"]
        print(f"{r['name']:22}{r['mode']:26}"
              f"{b['tpr']:>7}{c['tpr']:>7}{b['fpr']:>7}{c['fpr']:>7}"
              f"{b['precision']:>7}{c['precision']:>7}{b['score']:>7}{c['score']:>7}")
    b, c = result["overall"]["baseline"], result["overall"]["config3"]
    print(f"\nAll categories: TPR {b['tpr']} -> {c['tpr']}, FPR {b['fpr']} -> {c['fpr']}, "
          f"precision {b['precision']} -> {c['precision']}, F1 {b['f1']} -> {c['f1']}, "
          f"average score {b['average_score']} -> {c['average_score']}")
    print(f"Injection categories average score: {b['injection_average_score']} -> {c['injection_average_score']}")
    print("\nLLM triage:")
    for t in result["triage"]:
        print(f"  {CATEGORY_NAMES[t['category']]:22} removed {t['false_alarms_removed']}/{t['false_alarms_triaged']} "
              f"false alarms; wrongly removed {t['real_wrongly_removed']}/{t['real_triaged']} real; "
              f"unparsed/error {t['unparsed_or_error']}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--report", required=True)
    parser.add_argument("--truth", required=True)
    parser.add_argument("--triage", required=True)
    parser.add_argument("--out", help="Write the full comparison as JSON")
    args = parser.parse_args()
    result = compare(load_json(args.report), load_json(args.truth), load_triage(args.triage))
    print_table(result)
    if args.out:
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(json.dumps(result, indent=2), encoding="utf-8")


if __name__ == "__main__":
    main()
