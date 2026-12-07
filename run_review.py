"""Run the review pipeline (Stages 1-3) on a folder or Git repository.

Usage:
    python run_review.py samples/vulnerable_app
    python run_review.py https://github.com/<owner>/<repo>.git --registry
"""

from __future__ import annotations

import argparse
import time
from datetime import datetime
from pathlib import Path

from reviewer.ingest import load_repository
from reviewer.report import build_report, write_json, write_markdown
from reviewer.static_scan import normalise_findings, run_semgrep, semgrep_version
from reviewer.structure import extract_functions

LOCAL_RULES = str(Path(__file__).parent / "rules" / "security-basics.yaml")


def main() -> None:
    parser = argparse.ArgumentParser(description="AI code reviewer - Stages 1-3")
    parser.add_argument("target", help="Path to a folder, or a Git URL")
    parser.add_argument("--out", default="output", help="Folder for the reports")
    parser.add_argument("--rules", action="append",
                        help="Semgrep rules file or folder; repeat to use several "
                             "(default: rules/security-basics.yaml)")
    parser.add_argument("--registry", action="store_true",
                        help="Also use Semgrep's public 'p/default' rules (needs internet)")
    args = parser.parse_args()

    configs = (args.rules or [LOCAL_RULES]) + (["p/default"] if args.registry else [])
    started = time.perf_counter()

    print(f"[1/3] Loading repository: {args.target}")
    repo = load_repository(args.target)
    print(f"      {len(repo.files)} source files: {repo.files_by_language()}")

    print("[2/3] Extracting functions with Tree-sitter")
    functions = extract_functions(repo)
    print(f"      {len(functions)} functions found")

    print("[3/3] Running Semgrep")
    findings = normalise_findings(run_semgrep(repo, configs), repo, functions)
    print(f"      {len(findings)} findings")

    metadata = {
        "generated_at": datetime.now().isoformat(timespec="seconds"),
        "semgrep_version": semgrep_version(),
        "rule_configs": [Path(c).name for c in configs],
        "runtime_seconds": round(time.perf_counter() - started, 2),
        "stages_completed": ["repository_input", "code_structure", "static_analysis"],
    }
    report = build_report(repo, functions, findings, metadata)

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    write_json(report, out / "review_report.json")
    write_markdown(report, out / "review_report.md")
    print(f"Done in {metadata['runtime_seconds']} s -> {out / 'review_report.md'}")


if __name__ == "__main__":
    main()
