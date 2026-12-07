"""Content-addressed AST import-closure cache keys for validation legs.

Shaped like a remote-execution action key: a proof leg is reusable only when the
digest of every observable input equals a digest that already passed:

* command text, cwd, and external files named on the command line (``command_source``);
* declared ``inputs``, the static Python AST import closure (direct imports, relative
  imports, package ``__init__.py`` ancestors, ``import_module("...")`` / ``__import__``
  string literals, ``python -c`` inline bodies, and extensionless Python-shebang scripts);
* the data closure: git-visible files spelled by string constants in the import closure
  as relative paths or data-file basenames (`.yaml`, `.json`, `.md`, `.sql`, etc.);
* gitignored config files resolved at runtime (configurable ``.env`` / ``settings.ini``
  search paths);
* configurable global forcing pathspecs (such as ``conftest.py``, ``pyproject.toml``)
  and optional framework bootstrap pathspecs (such as Django app ``models.py`` / ``apps.py``
  / ``signals.py`` via :func:`django_closure_config`).

A leg whose only basis is declared inputs (for example ``npx vitest``) or a multi-segment
shell line containing an unfollowed program fails closed with ``inputs_unattested``
unless the caller explicitly attests ``closure_complete=True``. External authority tools
(``curl``, ``gh``, ``pip install``, ``npm ci``, ``yarn``, ``docker``) always refuse reuse.
"""

from __future__ import annotations

import ast
import hashlib
import json
import os
import re
import shlex
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Sequence

from proof_closure_pin.hashing import sha256_file

DOTTED_MODULE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)+$")
NON_MODULE_SUFFIXES = (
    ".py",
    ".sh",
    ".bash",
    ".js",
    ".mjs",
    ".cjs",
    ".ts",
    ".tsx",
    ".json",
    ".yaml",
    ".yml",
    ".md",
    ".txt",
    ".toml",
    ".ini",
    ".cfg",
)
SHELL_SCRIPT_SUFFIXES = (".sh", ".bash")
_ASSIGNMENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=(.*)$")
#: CPython argument-less short-flag cluster ending in ``c`` (``-c``, ``-Bc``, ``-Ic``,
#: attached or spaced). Excludes argument-taking flags (``-m``, ``-W``, ``-X``).
_DASH_C_CLUSTER = re.compile(r"^-[bBdEhiIOPqRsSuvVx]*c(.*)$")
#: CPython argument-less short-flag cluster ending in ``m`` (``-qm``, ``-Bm``, ``-qmpkg.a``).
_DASH_M_CLUSTER = re.compile(r"^-[bBdEhiIOPqRsSuvVx]*m(.*)$")
_PUNCTUATION = frozenset("();<>|&")

DATA_SUFFIXES = (
    ".yaml",
    ".yml",
    ".json",
    ".jsonl",
    ".md",
    ".toml",
    ".txt",
    ".html",
    ".sql",
    ".csv",
    ".ini",
    ".cfg",
    ".xml",
)
_MAX_REFERENCE_LENGTH = 400
DECOUPLE_FILENAMES = ("settings.ini", ".env")

DEFAULT_PYTHON_ROOTS: tuple[str, ...] = ("src", "")
DEFAULT_DATA_REFERENCE_ROOTS: tuple[str, ...] = ("", "src")
DEFAULT_GLOBAL_FORCING_PATHSPECS: tuple[str, ...] = (
    ":(glob)**/conftest.py",
    ":(glob)**/pytest.ini",
    ":(glob)**/pyproject.toml",
    ":(glob)**/setup.cfg",
    ".python-version",
)

LEG_KEY_SCHEMA = "proof-closure-leg-v1"
LEG_KEY_SALT = "2026-12-01"
LEG_RECEIPT_FILENAME = "proof-closure-leg-receipts-v1.json"


@dataclass(frozen=True)
class ClosureConfig:
    """Repository layout and forcing-set configuration for AST closure calculation."""

    python_roots: tuple[str, ...] = DEFAULT_PYTHON_ROOTS
    data_reference_roots: tuple[str, ...] = DEFAULT_DATA_REFERENCE_ROOTS
    global_forcing_pathspecs: tuple[str, ...] = DEFAULT_GLOBAL_FORCING_PATHSPECS
    framework_bootstrap_pathspecs: tuple[str, ...] = ()
    framework_root_prefix: str = ""
    decouple_search_dirs: tuple[str, ...] = ()
    env_glob_dirs: tuple[str, ...] = ()
    key_schema: str = LEG_KEY_SCHEMA
    key_salt: str = LEG_KEY_SALT
    receipt_filename: str = LEG_RECEIPT_FILENAME


DEFAULT_CONFIG = ClosureConfig()


def django_closure_config(
    *,
    backend_dir: str = "backend",
    settings_pkg: str = "app",
    extra_python_roots: tuple[str, ...] = (),
    frontend_dir: str = "frontend",
) -> ClosureConfig:
    """Build a :class:`ClosureConfig` tailored to a Django + optional frontend monorepo."""
    b = backend_dir.strip("/")
    f = frontend_dir.strip("/")
    python_roots = tuple(dict.fromkeys((b, *extra_python_roots, "")))
    data_roots = tuple(dict.fromkeys(("", b, *extra_python_roots, *([f] if f else ()))))
    forcing: list[str] = [
        ":(glob)**/conftest.py",
        ":(glob)**/pytest.ini",
        ":(glob)**/pyproject.toml",
        ":(glob)**/setup.cfg",
        f"{b}/{settings_pkg}/settings.py",
        f"{b}/{settings_pkg}/urls.py",
        f"{b}/{settings_pkg}/celery.py",
        f":(glob){b}/*/migrations/*.py",
        ".python-version",
    ]
    if f:
        forcing.extend(
            [
                f"{f}/package.json",
                f"{f}/vite.config.ts",
                f"{f}/vitest.config.ts",
                f":(glob){f}/tsconfig*.json",
                f":(glob){f}/eslint.config.*",
            ]
        )
    bootstrap = (
        f":(glob){b}/*/__init__.py",
        f":(glob){b}/*/models.py",
        f":(glob){b}/*/models/**/*.py",
        f":(glob){b}/*/apps.py",
        f":(glob){b}/*/signals.py",
        f":(glob){b}/*/receivers.py",
        f":(glob){b}/*/tasks.py",
        f":(glob){b}/*/checks.py",
        f":(glob){b}/*/admin.py",
        f":(glob){b}/**/fixtures/**",
        f":(glob){b}/templates/**",
        f":(glob){b}/*/templates/**",
    )
    return ClosureConfig(
        python_roots=python_roots,
        data_reference_roots=data_roots,
        global_forcing_pathspecs=tuple(forcing),
        framework_bootstrap_pathspecs=bootstrap,
        framework_root_prefix=f"{b}/",
        decouple_search_dirs=(b,),
        env_glob_dirs=(f,) if f else (),
    )


class LegKeyError(ValueError):
    pass


@dataclass(frozen=True)
class CommandTargets:
    repo_files: tuple[str, ...]
    modules: tuple[str, ...]
    inline_sources: tuple[str, ...]
    external_files: tuple[str, ...]


@dataclass(frozen=True)
class LegInputs:
    files: tuple[str, ...]
    #: "python_import_closure" | "declared_inputs" | "none"
    basis: str
    merkle: str
    command_source: str
    #: Concatenated text of shell scripts named by the command, scanned for authority.
    script_text: str


def git_visible(repo_root: Path, pathspecs: Sequence[str]) -> tuple[str, ...]:
    """Return tracked plus untracked-not-ignored files matching ``pathspecs``."""
    if not pathspecs:
        return ()
    result = subprocess.run(
        ["git", "ls-files", "-co", "--exclude-standard", "-z", "--", *pathspecs],
        cwd=repo_root,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    if result.returncode:
        detail = result.stderr.decode("utf-8", errors="replace").strip()
        raise LegKeyError(f"cannot list leg inputs: {detail}")
    return tuple(
        sorted(
            {
                item.decode("utf-8", errors="surrogateescape")
                for item in result.stdout.split(b"\0")
                if item
            }
        )
    )


def _shell_tokens(command: str) -> list[str]:
    """Tokenize a shell command while keeping operators separated and preserving mid-word '#'."""
    lexer = shlex.shlex(command, posix=True, punctuation_chars=True)
    lexer.whitespace_split = True
    lexer.commenters = ""
    return list(lexer)


def _tokens(command: str) -> list[str]:
    try:
        return _shell_tokens(command)
    except ValueError:
        return command.split()


def _segment_programs(tokens: Sequence[str]) -> list[str]:
    """Resolve the program basename of each token's own shell segment."""
    programs: list[str] = []
    current = ""
    expect_program = True
    skip_target = False
    for token in tokens:
        if token and set(token) <= _PUNCTUATION:
            if "<" in token or ">" in token:
                skip_target = True
            else:
                expect_program = True
                current = ""
            programs.append(current)
            continue
        if skip_target:
            skip_target = False
            programs.append(current)
            continue
        if expect_program and not _ASSIGNMENT.match(token):
            current = token.rsplit("/", 1)[-1]
            expect_program = False
        programs.append(current)
    return programs


def _classify_path(
    root: Path,
    value: str,
    cwd: str,
    search_roots: Sequence[str],
) -> tuple[str, str]:
    """Return ('file'|'directory', repo-relative), ('external', absolute), or ('', '')."""
    candidate = Path(value)
    if candidate.is_absolute():
        options = [candidate]
    else:
        options = [root / cwd / candidate, root / candidate]
        for extra_root in search_roots:
            if extra_root:
                options.append(root / extra_root / candidate)
    for option in options:
        try:
            resolved = option.resolve()
        except (OSError, RuntimeError):
            continue
        if not resolved.exists():
            continue
        try:
            relative = resolved.relative_to(root).as_posix()
        except ValueError:
            return ("external", str(resolved)) if resolved.is_file() else ("", "")
        if resolved.is_dir():
            return "directory", relative or "."
        return "file", relative
    return "", ""


def command_targets(
    repo_root: Path,
    command: str,
    cwd: str = ".",
    *,
    config: ClosureConfig = DEFAULT_CONFIG,
) -> CommandTargets:
    """Extract repo files, dotted modules, inline ``-c`` bodies, and external scripts from a command."""
    root = repo_root.resolve()
    tokens = _tokens(command)
    programs = _segment_programs(tokens)
    repo_files: set[str] = set()
    directories: set[str] = set()
    modules: set[str] = set()
    inline: list[str] = []
    external: set[str] = set()
    current_cwd = cwd
    for index, token in enumerate(tokens):
        previous = tokens[index - 1] if index else ""
        in_python_segment = PYTHON_PROGRAM.fullmatch(programs[index]) is not None
        previous_cluster = _DASH_C_CLUSTER.match(previous) if in_python_segment else None
        if previous_cluster is not None and not previous_cluster.group(1):
            inline.append(token)
        if previous == "cd":
            current_cwd = str(Path(current_cwd, token))
            continue
        if token and set(token) <= _PUNCTUATION:
            continue
        value = token.split("::", 1)[0]
        assignment = _ASSIGNMENT.match(value)
        m_cluster = _DASH_M_CLUSTER.match(token) if in_python_segment else None
        if assignment:
            value = assignment.group(1)
        elif value.startswith("-m") and len(value) > 2:
            value = value[2:]
        elif m_cluster is not None and m_cluster.group(1):
            value = m_cluster.group(1)
        else:
            cluster = _DASH_C_CLUSTER.match(token) if in_python_segment else None
            if cluster is not None and cluster.group(1):
                value = cluster.group(1)
                inline.append(value)
            elif cluster is not None:
                continue
            elif value.startswith("-"):
                value = value.split("=", 1)[1] if "=" in value else ""
        if not value:
            continue
        if DOTTED_MODULE.fullmatch(value) and not value.endswith(NON_MODULE_SUFFIXES):
            modules.add(value)
            continue
        kind, path = _classify_path(root, value, current_cwd, config.python_roots)
        if kind == "file":
            repo_files.add(path)
        elif kind == "directory":
            directories.add(path)
        elif kind == "external":
            external.add(path)
    if directories:
        repo_files.update(git_visible(repo_root, sorted(directories)))
    return CommandTargets(
        repo_files=tuple(sorted(repo_files)),
        modules=tuple(sorted(modules)),
        inline_sources=tuple(inline),
        external_files=tuple(sorted(external)),
    )


def _module_name(relative: str, python_roots: Sequence[str]) -> tuple[str, bool]:
    path = Path(relative)
    for root in sorted(python_roots, key=len, reverse=True):
        if root and not relative.startswith(f"{root}/"):
            continue
        inner = path.relative_to(root) if root else path
        parts = list(inner.with_suffix("").parts)
        is_package = bool(parts) and parts[-1] == "__init__"
        if is_package:
            parts = parts[:-1]
        return ".".join(parts), is_package
    return "", False


def _module_files(repo_root: Path, module: str, roots: Sequence[str]) -> list[str]:
    if not module or module.startswith("."):
        return []
    parts = module.split(".")
    found: list[str] = []
    for root in roots:
        stem = Path(root, *parts)
        for candidate in (stem.with_suffix(".py"), stem / "__init__.py"):
            if (repo_root / candidate).is_file():
                found.append(candidate.as_posix())
    return found


def _prefixes(module: str) -> list[str]:
    parts = module.split(".")
    return [".".join(parts[:end]) for end in range(1, len(parts) + 1)]


def _absolute_base(node: ast.ImportFrom, package: str) -> str | None:
    if not node.level:
        return node.module or ""
    parts = package.split(".") if package else []
    keep = len(parts) - (node.level - 1)
    if keep < 0:
        return None
    return ".".join([*parts[:keep], *([node.module] if node.module else [])])


def _is_dynamic_import(node: ast.Call) -> bool:
    if not node.args:
        return False
    func = node.func
    if isinstance(func, ast.Attribute):
        name = func.attr
    elif isinstance(func, ast.Name):
        name = func.id
    else:
        return False
    return name in {"import_module", "__import__"}


def _imported_modules(source: str, *, package: str, strings: set[str] | None = None) -> set[str]:
    found: set[str] = set()
    for node in ast.walk(ast.parse(source)):
        if strings is not None and isinstance(node, ast.Constant) and isinstance(node.value, str):
            strings.add(node.value)
        if isinstance(node, ast.Import):
            found.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            base = _absolute_base(node, package)
            if base is None:
                continue
            if base:
                found.add(base)
            found.update(
                f"{base}.{alias.name}" if base else alias.name
                for alias in node.names
                if alias.name != "*"
            )
        elif isinstance(node, ast.Call) and _is_dynamic_import(node):
            argument = node.args[0]
            if isinstance(argument, ast.Constant) and isinstance(argument.value, str):
                found.add(argument.value)
    return {name for name in found if name}


def _is_python_script(repo_root: Path, relative: str) -> bool:
    """Detect extensionless scripts with a Python shebang."""
    if Path(relative).suffix:
        return False
    try:
        with (repo_root / relative).open("rb") as handle:
            first = handle.readline(256)
    except OSError:
        return False
    return first.startswith(b"#!") and b"python" in first


def python_import_closure(
    repo_root: Path,
    *,
    seed_files: Iterable[str] = (),
    seed_modules: Iterable[str] = (),
    inline_sources: Iterable[str] = (),
    script_dirs: Iterable[str] = (),
    strings: set[str] | None = None,
    config: ClosureConfig = DEFAULT_CONFIG,
) -> tuple[str, ...]:
    """Return repository files statically reachable by import from the seeds."""
    roots = (*config.python_roots, *sorted(set(script_dirs) - {"", "."}))
    files: set[str] = set()
    seen_modules: set[str] = set()
    pending_files = [
        path for path in seed_files if path.endswith(".py") or _is_python_script(repo_root, path)
    ]
    pending_modules = list(seed_modules)
    for source in inline_sources:
        try:
            pending_modules.extend(_imported_modules(source, package="", strings=strings))
        except (SyntaxError, ValueError):
            continue
    while pending_files or pending_modules:
        if pending_modules:
            module = pending_modules.pop()
            for prefix in _prefixes(module):
                if prefix in seen_modules:
                    continue
                seen_modules.add(prefix)
                pending_files.extend(_module_files(repo_root, prefix, roots))
            continue
        relative = pending_files.pop()
        if relative in files:
            continue
        files.add(relative)
        module, is_package = _module_name(relative, config.python_roots)
        if module:
            pending_modules.append(module)
        package = module if is_package else module.rpartition(".")[0]
        try:
            source = (repo_root / relative).read_text(encoding="utf-8")
            pending_modules.extend(_imported_modules(source, package=package, strings=strings))
        except (OSError, UnicodeDecodeError, SyntaxError, ValueError):
            continue
    return tuple(sorted(files))


def data_references(
    strings: Iterable[str],
    visible: Sequence[str],
    *,
    config: ClosureConfig = DEFAULT_CONFIG,
) -> tuple[str, ...]:
    """Bind git-visible files spelled by string constants in the closure as paths or data basenames."""
    visible_set = set(visible)
    by_name: dict[str, list[str]] = {}
    for path in visible:
        if path.endswith(DATA_SUFFIXES):
            by_name.setdefault(path.rpartition("/")[2], []).append(path)
    bound: set[str] = set()
    for raw in strings:
        text = raw.strip()
        while text.startswith("./"):
            text = text[2:]
        text = text.rstrip("/")
        if not text or len(text) > _MAX_REFERENCE_LENGTH or "\n" in text:
            continue
        for root in config.data_reference_roots:
            candidate = f"{root}/{text}" if root else text
            if candidate in visible_set:
                bound.add(candidate)
        name = text.rpartition("/")[2]
        if name.endswith(DATA_SUFFIXES):
            bound.update(by_name.get(name, ()))
    return tuple(sorted(bound))


def decouple_config_file(repo_root: Path, search_dir: str) -> Path | None:
    """Resolve the first ``settings.ini`` or ``.env`` walking upward from ``search_dir``."""
    path = os.path.abspath(repo_root / search_dir)
    top = os.path.normcase(os.path.abspath(os.sep))
    while True:
        for name in DECOUPLE_FILENAMES:
            candidate = os.path.join(path, name)
            if os.path.isfile(candidate):
                return Path(candidate)
        parent = os.path.dirname(path)
        if not parent or parent == path or os.path.normcase(parent) == top:
            return None
        path = parent


def ignored_config_inputs(
    repo_root: Path,
    *,
    config: ClosureConfig = DEFAULT_CONFIG,
) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """Bind gitignored runtime config files inside and outside the repository by content."""
    root = repo_root.resolve()
    inside: set[str] = set()
    outside: set[str] = set()
    for search_dir in config.decouple_search_dirs:
        found = decouple_config_file(root, search_dir)
        if found is not None:
            resolved = found.resolve()
            try:
                inside.add(resolved.relative_to(root).as_posix())
            except ValueError:
                outside.add(str(resolved))
    for glob_dir in config.env_glob_dirs:
        directory = root / glob_dir if glob_dir else root
        if directory.is_dir():
            inside.update(
                path.relative_to(root).as_posix()
                for path in directory.glob(".env*")
                if path.is_file()
            )
    return tuple(sorted(inside)), tuple(sorted(outside))


def input_merkle(repo_root: Path, files: Iterable[str]) -> str:
    """Compute a SHA-256 Merkle digest over relative paths, symlink targets, exec bits, and file bytes."""
    digest = hashlib.sha256(b"proof-closure-leg-inputs-v1\0")
    for relative in sorted(set(files)):
        path = repo_root / relative
        digest.update(relative.encode("utf-8", errors="surrogateescape"))
        digest.update(b"\0")
        if path.is_symlink():
            digest.update(b"symlink\0")
            digest.update(os.readlink(path).encode("utf-8", errors="surrogateescape"))
            target = path.resolve()
            if target.is_file():
                digest.update(b"\0")
                digest.update(sha256_file(target).encode("ascii"))
        elif path.is_file():
            digest.update(b"file-x\0" if os.access(path, os.X_OK) else b"file\0")
            digest.update(sha256_file(path).encode("ascii"))
        else:
            digest.update(b"absent")
        digest.update(b"\0")
    return digest.hexdigest()


def resolve_leg_inputs(
    repo_root: Path,
    *,
    command: str,
    cwd: str = ".",
    declared: Sequence[str] = (),
    requires_test_database: bool = False,
    config: ClosureConfig = DEFAULT_CONFIG,
) -> LegInputs:
    """Compute the complete observable input closure and Merkle digest for one validation leg."""
    targets = command_targets(repo_root, command, cwd, config=config)
    python_targets = [
        path for path in targets.repo_files if path.endswith(".py") or _is_python_script(repo_root, path)
    ]
    script_dirs = sorted({Path(path).parent.as_posix() for path in python_targets})
    named_closure = python_import_closure(
        repo_root,
        seed_files=targets.repo_files,
        seed_modules=targets.modules,
        inline_sources=targets.inline_sources,
        script_dirs=script_dirs,
        config=config,
    )
    declared_files = git_visible(repo_root, tuple(declared))
    if named_closure:
        basis = "python_import_closure"
    elif declared_files:
        basis = "declared_inputs"
    else:
        basis = "none"
    files = set(declared_files) | set(named_closure) | set(targets.repo_files)
    reaches_framework = requires_test_database or (
        bool(config.framework_root_prefix)
        and any(path.startswith(config.framework_root_prefix) for path in files)
    )
    external_config: tuple[str, ...] = ()
    if basis != "none":
        forcing = git_visible(repo_root, config.global_forcing_pathspecs)
        bootstrap = (
            git_visible(repo_root, config.framework_bootstrap_pathspecs)
            if (reaches_framework and config.framework_bootstrap_pathspecs)
            else ()
        )
        strings: set[str] = set()
        closure = python_import_closure(
            repo_root,
            seed_files=(*targets.repo_files, *declared_files, *forcing, *bootstrap),
            seed_modules=targets.modules,
            inline_sources=targets.inline_sources,
            script_dirs=script_dirs,
            strings=strings,
            config=config,
        )
        files.update(forcing, bootstrap, closure)
        files.update(data_references(strings, git_visible(repo_root, (".",)), config=config))
        ignored_inside, external_config = ignored_config_inputs(repo_root, config=config)
        files.update(ignored_inside)
    source = hashlib.sha256(b"proof-closure-leg-command-source-v1\0")
    for part in (command, cwd):
        source.update(part.encode("utf-8", errors="surrogateescape"))
        source.update(b"\0")
    scripts: list[str] = []
    for external in targets.external_files:
        data = Path(external).read_bytes()
        source.update(external.encode("utf-8", errors="surrogateescape"))
        source.update(b"\0")
        source.update(hashlib.sha256(data).hexdigest().encode("ascii"))
        source.update(b"\0")
        if external.endswith(SHELL_SCRIPT_SUFFIXES):
            scripts.append(data.decode("utf-8", errors="replace"))
    for cfg_file in external_config:
        source.update(b"config\0")
        source.update(cfg_file.encode("utf-8", errors="surrogateescape"))
        source.update(b"\0")
        source.update(sha256_file(Path(cfg_file)).encode("ascii"))
        source.update(b"\0")
    for relative in targets.repo_files:
        if relative.endswith(SHELL_SCRIPT_SUFFIXES):
            scripts.append((repo_root / relative).read_text(encoding="utf-8", errors="replace"))
    ordered = tuple(sorted(files))
    return LegInputs(
        files=ordered,
        basis=basis,
        merkle=input_merkle(repo_root, ordered),
        command_source=source.hexdigest(),
        script_text="\n".join(scripts),
    )


_TOOL = r"(?:^|[\s;&|(/])(?:{names})(?=[\s;&|)]|$)"
BLOCKING_PATTERNS: tuple[tuple[str, re.Pattern[str], bool], ...] = (
    ("external_authority", re.compile(_TOOL.format(names="gh|aws|curl|wget|ssh|scp|playwright|selenium")), False),
    ("external_authority", re.compile(r"\b(?:npm|pnpm|yarn)\s+(?:install|i|ci|add)\b"), False),
    ("external_authority", re.compile(r"\byarn\b(?:\s+-\S+)*\s*(?=[;&|)]|$)"), False),
    (
        "external_authority",
        re.compile(r"\b(?:pip|pip3|uv|poetry|conda|brew)\s+(?:install|sync|add|update|upgrade|lock|remove|uninstall)\b"),
        False,
    ),
    (
        "external_authority",
        re.compile(r"\bgit\s+(?:-c\s+\S+\s+)*(?:push|fetch|pull|clone|ls-remote|submodule)\b"),
        False,
    ),
    ("ambient_container", re.compile(_TOOL.format(names="docker-compose|podman-compose|docker|podman|kubectl")), False),
    ("ambient_database", re.compile(_TOOL.format(names="psql|pg_dump|pg_restore|redis-cli")), False),
    ("ambient_database", re.compile(r"(?:^|[\s;&|(])[a-z_]*database_url="), False),
    ("ambient_database", re.compile(r"(?:^|[\s/])manage\.py(?=[\s;&|)]|$)"), True),
    ("ambient_database", re.compile(r"--reuse-db\b|--keepdb\b"), True),
    ("shell_substitution", re.compile(r"\$\(|`"), False),
)
_ENV_REFERENCE = re.compile(r"\$\{?([A-Za-z_][A-Za-z0-9_]*)")

PYTHON_PROGRAM = re.compile(r"^python(?:\d+(?:\.\d+)*)?$")
INERT_BUILTINS = frozenset(
    {"cd", "export", "true", "false", ":", "echo", "printf", "test", "[", "set", "unset", "pwd"}
)


def unfollowed_programs(command: str) -> tuple[str, ...]:
    """Return every shell segment program whose file reads the Python AST closure cannot follow."""
    try:
        tokens = _shell_tokens(command)
    except ValueError:
        return ("<unparseable>",)
    found: list[str] = []
    expect_program = True
    skip_target = False
    for token in tokens:
        if token and set(token) <= _PUNCTUATION:
            if "<" in token or ">" in token:
                skip_target = True
            else:
                expect_program = True
            continue
        if skip_target:
            skip_target = False
            continue
        if not expect_program or _ASSIGNMENT.match(token):
            continue
        expect_program = False
        name = token.rsplit("/", 1)[-1]
        if PYTHON_PROGRAM.fullmatch(name) or name in INERT_BUILTINS:
            continue
        found.append(name)
    return tuple(dict.fromkeys(found))


def leg_reuse_block_reason(
    *,
    command: str,
    script_text: str = "",
    allowed_environment: Sequence[str] = (),
    declared_environment: Sequence[str] = (),
    secret_markers: Sequence[str] = ("TOKEN", "SECRET", "PASSWORD", "API_KEY"),
    do_not_cache: bool = False,
    requires_test_database: bool = False,
    db_template_key: str = "",
    inputs: LegInputs,
    closure_complete: bool = False,
) -> str:
    """Return why a leg may not reuse a cached pass, or ``""`` when reuse is sound."""
    if do_not_cache:
        return "do_not_cache"
    lowered_command = command.lower()
    lowered_scripts = script_text.lower()
    database_waived = requires_test_database and bool(db_template_key)
    for reason, pattern, waivable in BLOCKING_PATTERNS:
        if waivable and database_waived:
            continue
        if pattern.search(lowered_command):
            return reason
        if reason != "shell_substitution" and pattern.search(lowered_scripts):
            return reason
    allowed = set(allowed_environment)
    for name in _ENV_REFERENCE.findall(command):
        if name not in allowed:
            return f"undeclared_environment:{name}"
    if any(marker in key for key in declared_environment for marker in secret_markers):
        return "secret_environment"
    if requires_test_database and not db_template_key:
        return "db_template_unkeyed"
    if inputs.basis == "none":
        return "no_inputs"
    if closure_complete:
        return ""
    if inputs.basis == "declared_inputs":
        return "inputs_unattested"
    if unfollowed_programs(command):
        return "inputs_unattested"
    return ""


def compose_leg_key(
    *,
    command: str,
    cwd: str = ".",
    timeout_seconds: float = 1200.0,
    context_fingerprint: str = "",
    toolchain_fingerprint: str = "",
    runner_policy: str = "",
    inputs: LegInputs,
    db_template_key: str = "",
    db_server: str = "",
    config: ClosureConfig = DEFAULT_CONFIG,
) -> str:
    """Compose the final SHA-256 content-addressed cache key for one validation leg."""
    payload = {
        "schema": config.key_schema,
        "salt": config.key_salt,
        "command": command,
        "cwd": cwd,
        "timeout_seconds": float(timeout_seconds),
        "context": context_fingerprint,
        "toolchain": toolchain_fingerprint,
        "runner_policy": runner_policy,
        "inputs": inputs.merkle,
        "input_basis": inputs.basis,
        "command_source": inputs.command_source,
        "db_template": db_template_key,
        "db_server": db_server,
    }
    return hashlib.sha256(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def default_leg_receipt_path(
    repo_root: Path,
    *,
    config: ClosureConfig = DEFAULT_CONFIG,
) -> Path:
    """Resolve one shared receipt store inside git's common directory across all linked worktrees."""
    result = subprocess.run(
        ["git", "rev-parse", "--git-common-dir"],
        cwd=repo_root,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    common = result.stdout.strip() if result.returncode == 0 else ""
    if not common:
        raise LegKeyError("cannot resolve the git common directory for leg receipts")
    path = Path(common)
    if not path.is_absolute():
        path = repo_root / path
    return path / config.receipt_filename
