"""Final output - writes the review as JSON (for later stages) and Markdown (for people)."""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path

from .ingest import Repository
from .static_scan import Finding
from .structure import FunctionInfo


def build_report(repo: Repository, functions: list[FunctionInfo], findings: list[Finding],
                 metadata: dict) -> dict:
    severity_counts = Counter(f.severity for f in findings)
    return {
        "metadata": metadata,
        "repository": {
            "source": repo.source,
            "files_by_language": repo.files_by_language(),
            "total_files": len(repo.files),
            "total_lines": sum(f.line_count for f in repo.files),
            "total_functions": len(functions),
        },
        "summary": {
            "total_findings": len(findings),
            "by_severity": {s: severity_counts.get(s, 0) for s in ("High", "Medium", "Low")},
            "by_cwe": dict(Counter(c.split(":")[0] for f in findings for c in f.cwe)),
        },
        "findings": [f.to_dict() for f in findings],
    }


def write_json(report: dict, path: Path) -> None:
    path.write_text(json.dumps(report, indent=2), encoding="utf-8")


def write_markdown(report: dict, path: Path) -> None:
    repo, summary, meta = report["repository"], report["summary"], report["metadata"]
    lines = [
        "# Code Review Report (Stages 1-3: static analysis only)",
        "",
        f"- Target: `{repo['source']}`",
        f"- Generated: {meta['generated_at']}",
        f"- Analyzer: Semgrep {meta['semgrep_version']} with rules: {', '.join(meta['rule_configs'])}",
        f"- Files reviewed: {repo['total_files']} "
        f"({', '.join(f'{lang}: {n}' for lang, n in repo['files_by_language'].items())}), "
        f"{repo['total_lines']} lines, {repo['total_functions']} functions",
        "",
        "## Summary",
        "",
        "| Severity | Findings |",
        "| --- | --- |",
    ]
    for severity, count in summary["by_severity"].items():
        lines.append(f"| {severity} | {count} |")
    lines += [f"| **Total** | **{summary['total_findings']}** |", "", "## Findings", ""]

    if not report["findings"]:
        lines.append("No findings.")
    for f in report["findings"]:
        location = f"{f['file']}:{f['start_line']}"
        if f["function"]:
            location += f" (in `{f['function']}`)"
        lines += [
            f"### {f['id']} - {f['severity']} - {f['rule_id']}",
            "",
            f"- Location: {location}",
            f"- CWE: {', '.join(f['cwe']) or '-'}",
            f"- OWASP: {', '.join(f['owasp']) or '-'}",
            f"- Analyzer message: {f['message']}",
            f"- LLM explanation / fix / verification: not implemented yet (Stages 4-7)",
            f"- Approval status: {f['approval_status']}",
            "",
            "```",
            f["code"],
            "```",
            "",
        ]
    path.write_text("\n".join(lines), encoding="utf-8")
