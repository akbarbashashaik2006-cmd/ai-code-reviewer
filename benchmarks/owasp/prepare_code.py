"""Prepare a Benchmark test case for the LLM without giving the answer away.

OWASP Benchmark files contain hints that reveal whether a test case is a real
vulnerability: comments ("assigns constant to bar on true condition"), string
literals ("This_should_always_happen", "safe", "moresafe") and the test-case
name. An LLM could read these instead of reasoning about the code, so we:

1. remove all comments (line numbers are kept, so reported lines still match);
2. replace string literals that contain hint words with neutral names
   (the same text always gets the same replacement, so comparisons still work);
3. replace the test-case name (BenchmarkTest00104) with "TestServlet" and
   the servlet URL (which contains the category) with "/endpoint";
4. drop package and import lines to save space.

The code's behaviour does not change: only names and text that the program never
checks are rewritten.
"""

from __future__ import annotations

import re

HINT_WORDS = re.compile(r"(?i)safe|should|never|always|vulnerab|benchmark|exploit|attack|danger|test")
CASE_NAME = re.compile(r"BenchmarkTest\d{5}")
SERVLET_URL = re.compile(r'@WebServlet\s*\(\s*value\s*=\s*"[^"]*"\s*\)')


def strip_java_comments(source: str) -> str:
    """Remove // and /* */ comments but keep every newline, so line numbers stay the same."""
    out: list[str] = []
    i, n = 0, len(source)
    in_string = in_char = in_line_comment = in_block_comment = False
    while i < n:
        ch = source[i]
        nxt = source[i + 1] if i + 1 < n else ""
        if in_line_comment:
            if ch == "\n":
                in_line_comment = False
                out.append(ch)
            i += 1
        elif in_block_comment:
            if ch == "*" and nxt == "/":
                in_block_comment = False
                i += 2
            else:
                if ch == "\n":
                    out.append(ch)
                i += 1
        elif in_string or in_char:
            out.append(ch)
            if ch == "\\" and i + 1 < n:          # keep escaped character as is
                out.append(nxt)
                i += 2
                continue
            if (in_string and ch == '"') or (in_char and ch == "'"):
                in_string = in_char = False
            i += 1
        else:
            if ch == "/" and nxt == "/":
                in_line_comment = True
                i += 2
            elif ch == "/" and nxt == "*":
                in_block_comment = True
                i += 2
            else:
                if ch == '"':
                    in_string = True
                elif ch == "'":
                    in_char = True
                out.append(ch)
                i += 1
    return "".join(out)


def neutralise_literals(source: str) -> str:
    """Replace string literals that contain hint words with text_1, text_2, ... (consistently)."""
    mapping: dict[str, str] = {}

    def replace(match: re.Match) -> str:
        body = match.group(1)
        if not HINT_WORDS.search(body):
            return match.group(0)
        if body not in mapping:
            mapping[body] = f"text_{len(mapping) + 1}"
        return f'"{mapping[body]}"'

    return re.sub(r'"((?:[^"\\\n]|\\.)*)"', replace, source)


def prepare(source: str) -> str:
    code = strip_java_comments(source)
    code = SERVLET_URL.sub('@WebServlet(value = "/endpoint")', code)
    code = CASE_NAME.sub("TestServlet", code)
    code = neutralise_literals(code)
    lines = code.split("\n")
    return "\n".join("" if re.match(r"\s*(package|import)\s", line) else line for line in lines)


def numbered(code: str, marked_lines: set[int]) -> str:
    """Show non-empty lines with their original line numbers; mark reported lines with >>."""
    shown = []
    for number, line in enumerate(code.split("\n"), start=1):
        if not line.strip():
            continue
        marker = ">>" if number in marked_lines else "  "
        shown.append(f"{marker}{number:4d} | {line.rstrip()}")
    return "\n".join(shown)
