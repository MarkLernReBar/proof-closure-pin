"""Transitive statement-level AST symbol pinning against trusted source.

Given a trusted file (for example from ``main``) and a candidate branch file plus the
list of top-level symbols a proof surface imports, this module verifies using only
Python's standard ``ast`` module (before importing any candidate code) that:

1. Every declared symbol and every top-level statement transitively referenced by those
   symbols is byte-identical between trusted and candidate source.
2. Ambiguous bindings (duplicate definitions or shadowing of referenced names), star
   imports (top-level or nested), and unmodelled top-level binding constructs (``if``,
   ``for``, ``with``, ``match``, ``try``/``except*``, ``del``, ``type`` aliases,
   destructuring assignments) fail closed.
3. Outside the pinned closure, only provably import-inert statements may drift: ``pass``,
   string docstrings, and plain functions without default arguments or eagerly evaluated
   annotations wearing only decorators constructed from attribute chains over byte-pinned
   names with constant arguments. Every other module-level statement (including calls
   such as ``globals().update(...)`` or extra imports) is rigid and must byte-match
   trusted source exactly.
"""

from __future__ import annotations

import ast
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping, Sequence


class ProofSymbolPinningError(RuntimeError):
    """Raised when a permitted-drift file cannot be pinned safely."""


@dataclass(frozen=True)
class PinReport:
    """Structured inspection of pinned vs rigid vs inert module-level statements."""

    label: str
    pinned_bindings: tuple[tuple[str, ...], ...]
    rigid_count: int
    inert_count: int


#: Binding constructs that may only appear as modelled top-level statements.
_UNMODELLED_BINDINGS: tuple[type[ast.AST], ...] = tuple(
    binding
    for binding in (
        ast.FunctionDef,
        ast.AsyncFunctionDef,
        ast.ClassDef,
        ast.Assign,
        ast.AnnAssign,
        ast.AugAssign,
        ast.NamedExpr,
        ast.Import,
        ast.ImportFrom,
        ast.For,
        ast.AsyncFor,
        ast.With,
        ast.AsyncWith,
        ast.Match,
        ast.Try,
        getattr(ast, "TryStar", None),
        ast.Delete,
        getattr(ast, "TypeAlias", None),
    )
    if binding is not None
)


def _is_star_import(node: ast.AST) -> bool:
    return isinstance(node, ast.ImportFrom) and any(alias.name == "*" for alias in node.names)


def _bound_names(node: ast.stmt) -> tuple[str, ...]:
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
        for child in ast.walk(node):
            if _is_star_import(child):
                raise ProofSymbolPinningError("star imports cannot be pinned")
        return (node.name,)
    if isinstance(node, ast.Assign):
        names = [target.id for target in node.targets if isinstance(target, ast.Name)]
        if len(names) != len(node.targets):
            raise ProofSymbolPinningError("unsupported top-level assignment target")
        return tuple(names)
    if isinstance(node, ast.AnnAssign):
        if not isinstance(node.target, ast.Name):
            raise ProofSymbolPinningError("unsupported top-level annotated assignment target")
        return (node.target.id,)
    if isinstance(node, (ast.Import, ast.ImportFrom)):
        if _is_star_import(node):
            raise ProofSymbolPinningError("star imports cannot be pinned")
        names = []
        for alias in node.names:
            names.append(alias.asname or alias.name.split(".")[0])
        return tuple(names)
    for child in ast.walk(node):
        if isinstance(child, _UNMODELLED_BINDINGS):
            raise ProofSymbolPinningError(
                f"unsupported top-level {type(node).__name__} statement binds module state"
            )
    return ()


def _referenced_names(node: ast.AST) -> set[str]:
    names: set[str] = set()
    for child in ast.walk(node):
        if isinstance(child, ast.Name):
            names.add(child.id)
        elif isinstance(child, (ast.Global, ast.Nonlocal)):
            names.update(child.names)
    return names


def _statement_segment(source_text: str, node: ast.stmt) -> str:
    lines = source_text.splitlines(keepends=True)
    start = node.lineno
    for decorator in getattr(node, "decorator_list", ()):
        start = min(start, decorator.lineno)
    return "".join(lines[start - 1 : node.end_lineno])


def _is_inert_expression(node: ast.AST, pinned_names: set[str]) -> bool:
    """An expression whose import-time evaluation only reads byte-pinned objects and constants."""
    if isinstance(node, ast.Constant):
        return True
    if isinstance(node, ast.Name):
        return node.id in pinned_names
    if isinstance(node, ast.Attribute):
        return _is_inert_expression(node.value, pinned_names)
    if isinstance(node, ast.Call):
        if not _is_inert_expression(node.func, pinned_names):
            return False
        if any(isinstance(argument, ast.Starred) for argument in node.args):
            return False
        if any(keyword.arg is None for keyword in node.keywords):
            return False
        return all(_is_inert_expression(argument, pinned_names) for argument in node.args) and all(
            _is_inert_expression(keyword.value, pinned_names) for keyword in node.keywords
        )
    if isinstance(node, (ast.Tuple, ast.List)):
        return all(_is_inert_expression(element, pinned_names) for element in node.elts)
    return False


def _is_inert_top_level(
    statement: ast.stmt,
    pinned_names: set[str],
    postponed_annotations: bool,
) -> bool:
    """Whether a module-level statement cannot execute arbitrary code or mutate state at import."""
    if isinstance(statement, ast.Pass):
        return True
    if (
        isinstance(statement, ast.Expr)
        and isinstance(statement.value, ast.Constant)
        and isinstance(statement.value.value, str)
    ):
        return True
    if isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef)):
        if statement.name in {"__getattr__", "__dir__"}:
            return False
        if statement.decorator_list and not all(
            _is_inert_expression(decorator, pinned_names) for decorator in statement.decorator_list
        ):
            return False
        arguments = statement.args
        if arguments.defaults or any(default is not None for default in arguments.kw_defaults):
            return False
        if not postponed_annotations:
            for argument in (*arguments.posonlyargs, *arguments.args, *arguments.kwonlyargs):
                if argument.annotation is not None:
                    return False
            if arguments.vararg and arguments.vararg.annotation is not None:
                return False
            if arguments.kwarg and arguments.kwarg.annotation is not None:
                return False
            if statement.returns is not None:
                return False
        return True
    return False


def _statement_surface(
    label: str,
    source_bytes: bytes,
    symbols: Sequence[str],
) -> tuple[Mapping[tuple[str, ...], str], tuple[str, ...], int]:
    try:
        source_text = source_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ProofSymbolPinningError(f"{label} is not UTF-8 text: {exc}") from exc
    try:
        tree = ast.parse(source_text)
    except SyntaxError as exc:
        raise ProofSymbolPinningError(f"{label} is not valid Python: {exc}") from exc

    bindings: dict[str, list[ast.stmt]] = {}
    for statement in tree.body:
        for name in _bound_names(statement):
            bindings.setdefault(name, []).append(statement)
    for symbol in symbols:
        if symbol not in bindings:
            raise ProofSymbolPinningError(f"{label} does not bind {symbol} as a top-level statement")
    postponed_annotations = any(
        isinstance(statement, ast.ImportFrom)
        and statement.module == "__future__"
        and any(alias.name == "annotations" for alias in statement.names)
        for statement in tree.body
    )

    required: dict[tuple[str, ...], str] = {}
    visited: set[int] = set()
    stack = list(dict.fromkeys(symbols))
    while stack:
        name = stack.pop()
        statements = bindings.get(name)
        if not statements:
            continue
        if len(statements) != 1:
            raise ProofSymbolPinningError(
                f"{label} binds {name} with {len(statements)} ambiguous top-level statements"
            )
        statement = statements[0]
        if id(statement) in visited:
            continue
        visited.add(id(statement))
        key = tuple(sorted(set(_bound_names(statement))))
        required[key] = _statement_segment(source_text, statement)
        stack.extend(sorted(_referenced_names(statement)))

    pinned_names: set[str] = set()

    def _inert(statement: ast.stmt) -> bool:
        return _is_inert_top_level(statement, pinned_names, postponed_annotations)

    # First pass identifies byte-pinned names (pinned closure + rigid top-level bindings).
    for name, statements in bindings.items():
        statement = statements[0]
        if len(statements) == 1 and (id(statement) in visited or not _inert(statement)):
            pinned_names.add(name)

    rigid: list[str] = []
    inert_count = 0
    for statement in tree.body:
        if id(statement) in visited:
            continue
        if _inert(statement):
            inert_count += 1
        else:
            rigid.append(_statement_segment(source_text, statement))
    return required, tuple(sorted(rigid)), inert_count


def inspect_statement_surface(
    label: str,
    source_bytes: bytes,
    symbols: Sequence[str],
) -> PinReport:
    """Return a summary of pinned bindings, rigid statements, and inert statements."""
    if not symbols or any(not symbol.isidentifier() for symbol in symbols):
        raise ProofSymbolPinningError(f"{label} pins invalid symbol names")
    required, rigid, inert_count = _statement_surface(label, source_bytes, symbols)
    return PinReport(
        label=label,
        pinned_bindings=tuple(sorted(required)),
        rigid_count=len(rigid),
        inert_count=inert_count,
    )


def assert_pinned_statement_surface(
    label: str,
    trusted_bytes: bytes,
    candidate_bytes: bytes,
    symbols: Sequence[str],
) -> PinReport:
    """Refuse unless the pinned statements, their dependencies, and all rigid statements match."""
    if not symbols or any(not symbol.isidentifier() for symbol in symbols):
        raise ProofSymbolPinningError(f"{label} pins invalid symbol names")
    trusted_required, trusted_outside, _ = _statement_surface(label, trusted_bytes, symbols)
    candidate_required, candidate_outside, candidate_inert = _statement_surface(
        label, candidate_bytes, symbols
    )
    missing = sorted(trusted_required.keys() - candidate_required.keys())
    extra = sorted(candidate_required.keys() - trusted_required.keys())
    if missing or extra:
        detail = []
        if missing:
            detail.append("missing " + ", ".join(" ".join(key) for key in missing))
        if extra:
            detail.append("unexpected " + ", ".join(" ".join(key) for key in extra))
        raise ProofSymbolPinningError(
            f"{label} does not pin the same module-level statements: " + "; ".join(detail)
        )
    for key in sorted(trusted_required):
        if trusted_required[key] != candidate_required[key]:
            raise ProofSymbolPinningError(f"{label} drifts the pinned statement binding " + ", ".join(key))
    if trusted_outside != candidate_outside:
        raise ProofSymbolPinningError(
            f"{label} changes an executable module-level statement outside the pinned capture surface"
        )
    return PinReport(
        label=label,
        pinned_bindings=tuple(sorted(candidate_required)),
        rigid_count=len(candidate_outside),
        inert_count=candidate_inert,
    )


def verify_git_file_pin(
    repo_root: Path,
    relative_path: str,
    symbols: Sequence[str],
    *,
    trusted_ref: str = "main",
) -> PinReport:
    """Compare working-tree ``relative_path`` against ``git show <trusted_ref>:<relative_path>``."""
    proc = subprocess.run(
        ["git", "show", f"{trusted_ref}:{relative_path}"],
        cwd=repo_root,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    if proc.returncode != 0:
        detail = proc.stderr.decode("utf-8", errors="replace").strip()
        raise ProofSymbolPinningError(f"cannot read trusted {trusted_ref}:{relative_path}: {detail}")
    candidate_path = Path(repo_root) / relative_path
    if not candidate_path.is_file():
        raise ProofSymbolPinningError(f"candidate file is missing: {relative_path}")
    return assert_pinned_statement_surface(
        relative_path,
        proc.stdout,
        candidate_path.read_bytes(),
        symbols,
    )
