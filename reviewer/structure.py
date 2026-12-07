"""Stage 2 - Code structure.

Uses Tree-sitter to find every function/method in each source file and the
line range it covers. Later stages use this to attach each finding to the
function it sits in, so the LLM can be given the whole function as context.
"""

from __future__ import annotations

from dataclasses import dataclass

import tree_sitter as ts
import tree_sitter_java
import tree_sitter_javascript
import tree_sitter_python

from .ingest import Repository

_GRAMMARS = {
    "python": tree_sitter_python.language(),
    "java": tree_sitter_java.language(),
    "javascript": tree_sitter_javascript.language(),
}

# Tree-sitter node types that represent a function in each language.
_FUNCTION_NODES = {
    "python": {"function_definition"},
    "java": {"method_declaration", "constructor_declaration"},
    "javascript": {"function_declaration", "method_definition"},
}

_CLASS_NODES = {
    "python": {"class_definition"},
    "java": {"class_declaration", "interface_declaration", "enum_declaration"},
    "javascript": {"class_declaration"},
}


@dataclass
class FunctionInfo:
    file: str          # relative path
    name: str          # e.g. "UserService.find_user" or "login"
    start_line: int    # 1-based, inclusive
    end_line: int      # 1-based, inclusive


def _node_name(node: ts.Node) -> str:
    name_node = node.child_by_field_name("name")
    if name_node is None or name_node.text is None:
        return "<anonymous>"
    return name_node.text.decode("utf-8", errors="replace")


def _walk(node: ts.Node, language: str, file: str, class_stack: list[str], out: list[FunctionInfo]) -> None:
    if node.type in _CLASS_NODES[language]:
        class_stack = class_stack + [_node_name(node)]
    elif node.type in _FUNCTION_NODES[language]:
        qualified = ".".join(class_stack + [_node_name(node)])
        out.append(FunctionInfo(
            file=file,
            name=qualified,
            start_line=node.start_point[0] + 1,
            end_line=node.end_point[0] + 1,
        ))
    for child in node.children:
        _walk(child, language, file, class_stack, out)


def extract_functions(repo: Repository) -> list[FunctionInfo]:
    """Return every function/method found in the repository."""
    functions: list[FunctionInfo] = []
    for source in repo.files:
        parser = ts.Parser(ts.Language(_GRAMMARS[source.language]))
        tree = parser.parse(source.path.read_bytes())
        _walk(tree.root_node, source.language, source.relative_path, [], functions)
    return functions


def enclosing_function(functions: list[FunctionInfo], file: str, line: int) -> FunctionInfo | None:
    """Return the innermost function in `file` that contains `line`, if any."""
    candidates = [f for f in functions if f.file == file and f.start_line <= line <= f.end_line]
    if not candidates:
        return None
    return min(candidates, key=lambda f: f.end_line - f.start_line)
