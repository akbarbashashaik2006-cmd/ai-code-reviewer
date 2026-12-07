"""Stage 1 - Repository input.

Accepts a local folder or a Git URL, and lists the source files we can review,
grouped by programming language.
"""

from __future__ import annotations

import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

# File extensions we currently support, mapped to a language name.
LANGUAGE_BY_EXTENSION = {
    ".py": "python",
    ".java": "java",
    ".js": "javascript",
}

# Folders that never contain code we want to review.
SKIP_DIRS = {
    ".git", "node_modules", "venv", ".venv", "env", "__pycache__",
    "build", "dist", "target", ".idea", ".vscode",
}


@dataclass
class SourceFile:
    path: Path            # absolute path on disk
    relative_path: str    # path relative to the repository root
    language: str
    line_count: int


@dataclass
class Repository:
    root: Path
    source: str                       # what the user gave us (folder or URL)
    files: list[SourceFile] = field(default_factory=list)

    def files_by_language(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for f in self.files:
            counts[f.language] = counts.get(f.language, 0) + 1
        return counts


def is_git_url(target: str) -> bool:
    return target.startswith(("http://", "https://", "git@")) or target.endswith(".git")


def clone_repository(url: str) -> Path:
    """Shallow-clone a Git repository into a temporary folder and return its path."""
    workdir = Path(tempfile.mkdtemp(prefix="review_"))
    subprocess.run(
        ["git", "clone", "--depth", "1", url, str(workdir / "repo")],
        check=True, capture_output=True, text=True,
    )
    return workdir / "repo"


def load_repository(target: str) -> Repository:
    """Return a Repository with every supported source file found under `target`."""
    root = clone_repository(target) if is_git_url(target) else Path(target).resolve()
    if not root.is_dir():
        raise FileNotFoundError(f"Not a folder: {root}")

    repo = Repository(root=root, source=target)
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        if any(part in SKIP_DIRS for part in path.relative_to(root).parts):
            continue
        language = LANGUAGE_BY_EXTENSION.get(path.suffix.lower())
        if language is None:
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        repo.files.append(SourceFile(
            path=path,
            relative_path=path.relative_to(root).as_posix(),
            language=language,
            line_count=text.count("\n") + 1,
        ))
    return repo
