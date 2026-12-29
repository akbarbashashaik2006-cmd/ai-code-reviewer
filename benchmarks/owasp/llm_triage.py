"""Step 2 - LLM triage of Semgrep findings on OWASP Benchmark (configuration 3).

For every test case that Semgrep flagged in an injection category, the LLM gets
the test case's code (comments and hints removed, see prepare_code.py), the line(s)
Semgrep reported and the rule message. It answers whether untrusted input really
reaches the dangerous call. Findings judged "not_vulnerable" are removed later by
apply_triage.py.

Results are written to a JSON Lines file, one line per test case, as soon as each
answer arrives. If Colab disconnects, run the same command again: test cases that
are already in the file are skipped.

Usage:
    python benchmarks/owasp/llm_triage.py --report <review_report.json[.gz]> \
        --truth benchmarks/owasp/ground_truth.json \
        --testcode ../BenchmarkJava/src/main/java/org/owasp/benchmark/testcode \
        --out output/step2/triage_qwen7b.jsonl [--limit-per-category 20] [--dry-run]

Note: the answer key (ground truth) is used ONLY to know each test case's category,
so that we triage the findings that are scored. The LLM never sees the label.
"""

from __future__ import annotations

import argparse
import gzip
import json
import random
import sys
import time
import urllib.request
from collections import defaultdict
from pathlib import Path, PurePosixPath

sys.path.insert(0, str(Path(__file__).parent))
from prepare_code import numbered, prepare  # noqa: E402
from score import ACCEPTED_CWES, CATEGORY_NAMES  # noqa: E402

INJECTION_CATEGORIES = ["cmdi", "ldapi", "pathtraver", "sqli", "xpathi", "xss"]

SYSTEM_PROMPT = (
    "You are a careful application-security reviewer. A static analysis tool has reported "
    "a possible vulnerability in a Java servlet. Static tools often report false alarms "
    "because they do not work out what the code really does at run time. Read the code "
    "and decide whether data controlled by the HTTP request can actually reach the "
    "reported dangerous call in a way that makes the vulnerability exploitable. Trace the "
    "value step by step. Answer only with JSON."
)

USER_TEMPLATE = """Reported weakness: {cwe} ({name})
Rule message: {message}
Reported line(s) are marked with >> in the code below.

```java
{code}
```

Does request-controlled data really reach the reported call, so that this is a real {name} vulnerability?
Reply with JSON only, in this form:
{{"verdict": "vulnerable" or "not_vulnerable", "reason": "one or two short sentences"}}"""


def load_json(path: str) -> dict:
    opener = gzip.open if path.endswith(".gz") else open
    with opener(path, "rt", encoding="utf-8") as fh:
        return json.load(fh)


def triage_units(report: dict, truth: dict, categories: list[str]) -> list[dict]:
    """One unit per test case that Semgrep flagged for its own category."""
    category_of = {c["file"]: c["category"] for c in truth["test_cases"]}
    cwe_of = {c["file"]: c["cwe"] for c in truth["test_cases"]}
    units: dict[str, dict] = {}
    for finding in report["findings"]:
        name = PurePosixPath(finding["file"]).name
        category = category_of.get(name)
        if category not in categories:
            continue
        cwes = {c.split(":")[0].strip().upper() for c in finding.get("cwe", [])}
        if not cwes & ACCEPTED_CWES[category]:
            continue
        unit = units.setdefault(name, {
            "file": name, "category": category, "cwe": cwe_of[name],
            "lines": set(), "rules": set(), "messages": [],
        })
        unit["lines"].update(range(finding["start_line"], finding["end_line"] + 1))
        unit["rules"].add(finding["rule_id"])
        if finding["message"] not in unit["messages"]:
            unit["messages"].append(finding["message"])
    return sorted(units.values(), key=lambda u: u["file"])


def build_prompt(unit: dict, testcode: Path, guidance: str = "") -> str:
    source = (testcode / unit["file"]).read_text(encoding="utf-8")
    code = numbered(prepare(source), unit["lines"])
    prompt = USER_TEMPLATE.format(
        cwe=unit["cwe"], name=CATEGORY_NAMES[unit["category"]],
        message=" / ".join(unit["messages"])[:600], code=code,
    )
    if guidance:
        prompt = ("Reference guidance (general advice, not about this specific code):\n"
                  f"{guidance}\n\n---\n{prompt}")
    return prompt


def ask_ollama(model: str, prompt: str, host: str, timeout: int = 300) -> str:
    body = json.dumps({
        "model": model,
        "messages": [{"role": "system", "content": SYSTEM_PROMPT},
                     {"role": "user", "content": prompt}],
        "format": "json",
        "stream": False,
        "options": {"temperature": 0, "seed": 0, "num_ctx": 8192, "num_predict": 200},
    }).encode()
    request = urllib.request.Request(f"{host}/api/chat", data=body,
                                     headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return json.loads(response.read())["message"]["content"]


def parse_answer(text: str) -> tuple[str, str]:
    """Return (verdict, reason). Anything unclear counts as 'vulnerable' (the finding is kept)."""
    try:
        data = json.loads(text)
        verdict = str(data.get("verdict", "")).strip().lower().replace(" ", "_").replace("-", "_")
        reason = str(data.get("reason", "")).strip()
    except (json.JSONDecodeError, AttributeError):
        return "unparsed", text[:300]
    if verdict in ("vulnerable", "not_vulnerable"):
        return verdict, reason
    return "unparsed", text[:300]


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--report", required=True, help="Semgrep review_report.json or .json.gz")
    parser.add_argument("--truth", required=True)
    parser.add_argument("--testcode", required=True, help="Benchmark testcode folder")
    parser.add_argument("--out", required=True, help="JSON Lines file for the answers")
    parser.add_argument("--model", default="qwen2.5-coder:7b")
    parser.add_argument("--host", default="http://localhost:11434")
    parser.add_argument("--categories", nargs="+", default=INJECTION_CATEGORIES)
    parser.add_argument("--limit-per-category", type=int, default=0,
                        help="Random sample of N test cases per category (0 = all)")
    parser.add_argument("--seed", type=int, default=42, help="Seed for the random sample")
    parser.add_argument("--guidance", metavar="CHEATSHEETS_FOLDER",
                        help="Add retrieved CWE/OWASP guidance to every prompt (RAG)")
    parser.add_argument("--dry-run", action="store_true", help="Print one prompt and the counts; call no LLM")
    args = parser.parse_args()

    units = triage_units(load_json(args.report), load_json(args.truth), args.categories)
    if args.limit_per_category:
        by_category = defaultdict(list)
        for unit in units:
            by_category[unit["category"]].append(unit)
        rng = random.Random(args.seed)
        units = sorted((u for group in by_category.values()
                        for u in rng.sample(group, min(args.limit_per_category, len(group)))),
                       key=lambda u: u["file"])

    counts = defaultdict(int)
    for unit in units:
        counts[unit["category"]] += 1
    print(f"{len(units)} test cases to triage: {dict(sorted(counts.items()))}")

    testcode = Path(args.testcode)
    guidance: dict[str, tuple[str, list[str]]] = {}
    if args.guidance:
        sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
        from reviewer.knowledge import GuidanceStore
        store = GuidanceStore(Path(args.guidance))
        for unit in units:
            guidance[unit["file"]] = store.for_finding(unit["cwe"], " ".join(unit["messages"]))
    if args.dry_run:
        print("\n--- SYSTEM ---\n" + SYSTEM_PROMPT)
        print("\n--- USER (first test case) ---\n" + build_prompt(units[0], testcode, guidance.get(units[0]["file"], ("", []))[0]))
        return

    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    done = set()
    if out.exists():
        for line in out.read_text(encoding="utf-8").splitlines():
            if line.strip():
                done.add(json.loads(line)["file"])
    todo = [u for u in units if u["file"] not in done]
    print(f"{len(done)} already done, {len(todo)} to go (model {args.model})")

    started = time.time()
    with out.open("a", encoding="utf-8") as fh:
        for number, unit in enumerate(todo, start=1):
            t0 = time.time()
            text, sources = guidance.get(unit["file"], ("", []))
            try:
                answer = ask_ollama(args.model, build_prompt(unit, testcode, text), args.host)
                verdict, reason = parse_answer(answer)
            except Exception as error:  # network or server problem: record it and continue
                verdict, reason = "error", repr(error)[:300]
            record = {
                "file": unit["file"], "category": unit["category"], "cwe": unit["cwe"],
                "rules": sorted(unit["rules"]), "verdict": verdict, "reason": reason,
                "model": args.model, "guidance": sources, "seconds": round(time.time() - t0, 2),
            }
            fh.write(json.dumps(record) + "\n")
            fh.flush()
            if number % 10 == 0 or number == len(todo):
                rate = (time.time() - started) / number
                print(f"  {number}/{len(todo)} done, {rate:.1f} s each, "
                      f"about {rate * (len(todo) - number) / 60:.0f} min left")


if __name__ == "__main__":
    main()
