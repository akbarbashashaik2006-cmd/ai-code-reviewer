"""Stage 3 - Static analysis.

Runs Semgrep on the repository and converts its output into one simple,
tool-independent finding format that the later LLM stage will consume.
"""

from __future__ import annotations

import json
import subprocess
from dataclasses import asdict, dataclass
from pathlib import Path

from .ingest import Repository
from .structure import FunctionInfo, enclosing_function

# Semgrep severities mapped to the three levels we report.
SEVERITY = {"ERROR": "High", "WARNING": "Medium", "INFO": "Low"}
SEVERITY_ORDER = {"High": 0, "Medium": 1, "Low": 2}


@dataclass
class Finding:
    id: str                    # F001, F002, ...
    tool: str                  # which analyzer produced it
    rule_id: str
    severity: str              # High / Medium / Low
    file: str
    start_line: int
    end_line: int
    function: str | None       # enclosing function from Stage 2
    message: str
    cwe: list[str]
    owasp: list[str]
    code: str                  # the flagged lines
    # Filled in by later stages (not implemented yet):
    llm_explanation: str | None = None
    suggested_fix: str | None = None
    verification: str | None = None
    approval_status: str = "pending"

    def to_dict(self) -> dict:
        return asdict(self)


def semgrep_version() -> str:
    # Read the installed package version (calling `semgrep --version` can wait on the network).
    try:
        from importlib.metadata import version
        return version("semgrep")
    except Exception:
        return "unknown"


def run_semgrep(repo: Repository, configs: list[str]) -> dict:
    """Run Semgrep and return its raw JSON output."""
    cmd = ["semgrep", "scan", "--json", "--metrics=off", "--disable-version-check", "--quiet"]
    for config in configs:
        cmd += ["--config", config]
    cmd.append(str(repo.root))
    result = subprocess.run(cmd, capture_output=True, text=True)
    # Semgrep exits with 0 (no findings) or 1 (findings); anything else is an error.
    if result.returncode not in (0, 1):
        raise RuntimeError(f"Semgrep failed (exit {result.returncode}):\n{result.stderr}")
    return json.loads(result.stdout)


def _as_list(value) -> list[str]:
    if value is None:
        return []
    return [str(v) for v in value] if isinstance(value, list) else [str(value)]


def _read_lines(path: Path, start: int, end: int) -> str:
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    return "\n".join(lines[start - 1:end])


def normalise_findings(raw: dict, repo: Repository, functions: list[FunctionInfo]) -> list[Finding]:
    """Convert Semgrep results into our Finding format, sorted by severity then location."""
    findings: list[Finding] = []
    for result in raw.get("results", []):
        path = Path(result["path"])
        if not path.is_absolute():
            path = (Path.cwd() / path).resolve()
        relative = path.relative_to(repo.root).as_posix()
        start, end = result["start"]["line"], result["end"]["line"]
        extra = result.get("extra", {})
        metadata = extra.get("metadata", {})
        func = enclosing_function(functions, relative, start)
        findings.append(Finding(
            id="",
            tool="semgrep",
            rule_id=result["check_id"].split(".")[-1],
            severity=SEVERITY.get(extra.get("severity", "INFO"), "Low"),
            file=relative,
            start_line=start,
            end_line=end,
            function=func.name if func else None,
            message=" ".join(extra.get("message", "").split()),
            cwe=_as_list(metadata.get("cwe")),
            owasp=_as_list(metadata.get("owasp")),
            code=_read_lines(path, start, end),
        ))
    findings.sort(key=lambda f: (SEVERITY_ORDER[f.severity], f.file, f.start_line))
    for number, finding in enumerate(findings, start=1):
        finding.id = f"F{number:03d}"
    return findings
