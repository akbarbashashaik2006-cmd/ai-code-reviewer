"""Step 3 - How well does retrieval find the right guidance?

Test A (CWE entries). Query = the message of a public Semgrep rule, with any CWE number
removed. Correct answer = the CWE that the rule's authors put in its metadata. We did not
write the queries or the labels. Only rules for programming languages are used, and
repeated messages are counted once.
    strict  = the exact CWE is in the top k
    related = the exact CWE, or its direct parent or child in CWE's own hierarchy

Test B (cheat-sheet passages). Query = CWE name + rule message for each rule that fired on
OWASP Benchmark. Correct answer = a passage from the cheat sheet(s) listed in
EXPECTED_SHEETS. This list is small and was written by us before running the test.

All methods use default settings. Nothing was tuned on these queries.

Usage: python benchmarks/retrieval/evaluate_retrieval.py --rules ../semgrep-rules \
           --cheatsheets ../CheatSheetSeries/cheatsheets --out output/step3/retrieval_scores.json
"""

from __future__ import annotations

import argparse
import gzip
import json
import re
import sys
import time
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from reviewer.knowledge import Searcher, load_cheat_sheets, load_cwe, sheets_for_java  # noqa: E402

LANGUAGES = ["python", "java", "javascript", "typescript", "go", "ruby", "php", "csharp", "scala", "kotlin", "c"]
METHODS = ["tfidf", "bm25", "lsa"]
EXPECTED_SHEETS = {
    "CWE-22": ["Path Traversal Prevention"],
    "CWE-78": ["OS Command Injection Defense"],
    "CWE-79": ["Cross Site Scripting Prevention"],
    "CWE-89": ["SQL Injection Prevention", "Query Parameterization"],
    "CWE-90": ["LDAP Injection Prevention"],
    "CWE-326": ["Cryptographic Storage"],
    "CWE-328": ["Cryptographic Storage", "Password Storage"],
    "CWE-330": ["Cryptographic Storage"],
    "CWE-614": ["Session Management", "Cookie Theft Mitigation"],
    "CWE-643": ["XPath Injection Prevention"],
}


def rule_queries(rules_root: Path, known: set[str]) -> list[dict]:
    seen, queries = set(), []
    for language in LANGUAGES:
        for path in sorted((rules_root / language).rglob("*.y*ml")):
            try:
                data = yaml.safe_load(path.read_text(encoding="utf-8"))
            except yaml.YAMLError:
                continue
            for rule in (data or {}).get("rules", []) if isinstance(data, dict) else []:
                labels = (rule.get("metadata") or {}).get("cwe") or []
                labels = labels if isinstance(labels, list) else [labels]
                gold = {m.group(0).upper() for x in labels if (m := re.search(r"CWE-\d+", str(x), re.I))} & known
                message = " ".join(re.sub(r"CWE[-\s]?\d+", "", str(rule.get("message", "")), flags=re.I).split())
                if gold and message and message not in seen:
                    seen.add(message)
                    queries.append({"rule": rule["id"], "language": language, "query": message, "gold": gold})
    return queries


def summarise(ranks: list[int | None]) -> dict:
    n = len(ranks)
    return {"queries": n, **{f"hit@{k}": round(sum(r is not None and r <= k for r in ranks) / n, 3) for k in (1, 3, 5, 10)},
            "mrr@10": round(sum(1 / r for r in ranks if r) / n, 3)}


def first_rank(ids: list[str], accepted: set[str]) -> int | None:
    return next((i for i, x in enumerate(ids, 1) if x in accepted), None)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--rules", required=True)
    parser.add_argument("--cheatsheets", required=True)
    parser.add_argument("--report", default="output/owasp_config1_semgrep_rules/review_report.json.gz")
    parser.add_argument("--out", required=True)
    args = parser.parse_args()

    cwe_docs, neighbours = load_cwe()
    sheets = load_cheat_sheets(Path(args.cheatsheets))
    names = {d.id: d.title for d in cwe_docs}
    queries = rule_queries(Path(args.rules), set(names))
    with gzip.open(args.report, "rt", encoding="utf-8") as fh:
        findings = json.load(fh)["findings"]
    fired = {(f["rule_id"], f["cwe"][0].split(":")[0], f["message"]) for f in findings if f["cwe"]}
    sheet_queries = sorted(q for q in fired if q[1] in EXPECTED_SHEETS)

    result = {"cwe_documents": len(cwe_docs), "cheat_sheets": len({d.source for d in sheets}),
              "cheat_sheet_passages": len(sheets), "test_a": {}, "test_b": {}, "test_b_java_filter": {}, "details_b": {}, "details_b_java_filter": {}, "misses_a": {}}
    for method in METHODS:
        searcher = Searcher(cwe_docs, method)
        strict, related, java, misses, t0 = [], [], [], [], time.perf_counter()
        for q in queries:
            ids = [d.id for d, _ in searcher.search(q["query"], 10)]
            rank = first_rank(ids, q["gold"])
            strict.append(rank)
            related.append(first_rank(ids, q["gold"] | {n for g in q["gold"] for n in neighbours.get(g, ())}))
            if q["language"] == "java":
                java.append(rank)
            if rank is None:
                misses.append({"rule": q["rule"], "gold": sorted(q["gold"]), "top3": ids[:3]})
        result["test_a"][method] = {"strict": summarise(strict), "related": summarise(related),
                                    "strict_java_only": summarise(java),
                                    "ms_per_query": round(1000 * (time.perf_counter() - t0) / len(queries), 2)}
        result["misses_a"][method] = misses

        # The Java filter was added AFTER seeing the unfiltered Test B result, so both are reported.
        for key, pool in (("b", sheets), ("b_java_filter", sheets_for_java(sheets))):
            searcher, ranks, details = Searcher(pool, method), [], []
            for rule, cwe, message in sheet_queries:
                hits = [d for d, _ in searcher.search(f"{names[cwe]} {message}", 10)]
                rank = first_rank([d.source for d in hits], set(EXPECTED_SHEETS[cwe]))
                ranks.append(rank)
                details.append({"rule": rule, "cwe": cwe, "rank": rank, "top3": [d.id for d in hits[:3]]})
            result[f"test_{key}"][method], result[f"details_{key}"][method] = summarise(ranks), details

    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    Path(args.out).write_text(json.dumps(result, indent=1), encoding="utf-8")
    print(json.dumps({k: v for k, v in result.items() if not k.startswith(("details", "misses"))}, indent=1))


if __name__ == "__main__":
    main()
