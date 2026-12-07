"""Content key for migrated schema templates (pure stdlib, no database or Django import).

Computes a SHA-256 over everything that shapes a migrated database schema:

* every ``.py`` and ``.sql`` migration file under ``<project_dir>/*/migrations`` with
  cross-platform LF normalization;
* every first-party module a migration imports (one hop, module-level or inside a
  function) discovered by walking the migration AST;
* caller-declared support inputs (settings, lockfiles, migrate commands, signal receivers);
* database server major version and extension versions;
* migration-affecting environment variables.
"""

from __future__ import annotations

import ast
import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence

from proof_closure_pin.hashing import sha256_file

KEY_SCHEMA_VERSION = 1
DEFAULT_TEMPLATE_PREFIX = "schema_tpl_"
DEFAULT_MANIFEST_MARKER = "schema_template_manifest"
IGNORED_MIGRATION_PREFIXES = ("_", ".", "~")
MIGRATION_SUFFIXES = (".py", ".sql")
DEFAULT_MIGRATION_ENV = ("DJANGO_SETTINGS_MODULE",)


@dataclass(frozen=True)
class SchemaTarget:
    name: str
    abbrev: str
    project_dir: str
    settings_module: str
    support_inputs: tuple[str, ...] = ()
    env_keys: tuple[str, ...] = DEFAULT_MIGRATION_ENV
    template_prefix: str = DEFAULT_TEMPLATE_PREFIX
    manifest_marker: str = DEFAULT_MANIFEST_MARKER


def _digest(value: object) -> str:
    encoded = json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def migration_paths(root: Path, target: SchemaTarget) -> list[tuple[str, Path]]:
    """Return sorted ``(app/relative, path)`` pairs for every migration input."""
    found: list[tuple[str, Path]] = []
    for directory in sorted((Path(root) / target.project_dir).glob("*/migrations")):
        if not directory.is_dir():
            continue
        label = directory.parent.name
        for path in sorted(directory.rglob("*")):
            if not path.is_file() or "__pycache__" in path.parts:
                continue
            if path.suffix not in MIGRATION_SUFFIXES:
                continue
            if path.suffix == ".py" and path.stem.startswith(IGNORED_MIGRATION_PREFIXES):
                continue
            found.append((f"{label}/{path.relative_to(directory).as_posix()}", path))
    return found


def declared_migrations(migration_keys: Iterable[str]) -> set[tuple[str, str]]:
    """Return ``(app, name)`` for every top-level ``.py`` migration key."""
    declared: set[tuple[str, str]] = set()
    for key in migration_keys:
        app, _, relative = key.partition("/")
        if relative.endswith(".py") and "/" not in relative:
            declared.add((app, relative[: -len(".py")]))
    return declared


def _first_party_file(root: Path, target: SchemaTarget, dotted: str) -> Path | None:
    parts = dotted.split(".")
    base = Path(root) / target.project_dir
    if not ((base / parts[0]).is_dir() or (base / f"{parts[0]}.py").is_file()):
        return None
    module = base.joinpath(*parts)
    for candidate in (module.parent / f"{module.name}.py", module / "__init__.py"):
        if candidate.is_file():
            return candidate
    return None


def _imported_names(tree: ast.AST) -> list[str]:
    names: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.extend(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            names.append(node.module)
            names.extend(f"{node.module}.{alias.name}" for alias in node.names)
    return names


def imported_support_paths(
    root: Path,
    target: SchemaTarget,
    migrations: Sequence[tuple[str, Path]],
) -> set[Path]:
    """Return first-party files that migrations import (one hop, at any nesting depth)."""
    found: set[Path] = set()
    for _, path in migrations:
        if path.suffix != ".py":
            continue
        tree = ast.parse(path.read_bytes(), filename=str(path))
        for dotted in _imported_names(tree):
            resolved = _first_party_file(root, target, dotted)
            if resolved is None:
                continue
            if "migrations" in resolved.relative_to(root).parts:
                continue
            found.add(resolved)
    return found


def _support_paths(root: Path, target: SchemaTarget, migrations: Sequence[tuple[str, Path]]) -> list[Path]:
    declared = {Path(root) / relative for relative in target.support_inputs}
    return sorted(declared | imported_support_paths(root, target, migrations))


def input_paths(root: Path, target: SchemaTarget) -> set[str]:
    """Return repo-relative paths of every file feeding the schema template key."""
    root = Path(root)
    migrations = migration_paths(root, target)
    paths = {path for _, path in migrations} | set(_support_paths(root, target, migrations))
    return {path.relative_to(root).as_posix() for path in paths}


def server_digest(major: int, extensions: Iterable[tuple[str, str]]) -> str:
    return _digest({"major": int(major), "extensions": sorted([str(n), str(v)] for n, v in extensions)})


def key_environment(target: SchemaTarget, environ: Mapping[str, str]) -> dict[str, str]:
    values = {name: str(environ.get(name, "")) for name in target.env_keys}
    values["DJANGO_SETTINGS_MODULE"] = target.settings_module
    return values


@dataclass(frozen=True)
class SchemaKey:
    target: SchemaTarget
    migrations: dict[str, str]
    support: dict[str, str]
    server: str
    environment: dict[str, str]

    @property
    def support_digest(self) -> str:
        return _digest(self.support)

    @property
    def digest(self) -> str:
        return _digest(
            {
                "version": KEY_SCHEMA_VERSION,
                "target": self.target.name,
                "migrations": self.migrations,
                "support": self.support_digest,
                "server": self.server,
                "environment": self.environment,
            }
        )

    @property
    def template_name(self) -> str:
        return f"{self.target.template_prefix}{self.target.abbrev}_{self.digest[:24]}"


def compute_key(
    root: Path,
    target: SchemaTarget,
    *,
    server: str,
    environ: Mapping[str, str] = (),  # type: ignore[assignment]
) -> SchemaKey:
    env_map: Mapping[str, str] = dict(environ) if not isinstance(environ, Mapping) else environ
    root = Path(root)
    migrations = migration_paths(root, target)
    support = {
        path.relative_to(root).as_posix(): (sha256_file(path) if path.is_file() else "missing")
        for path in _support_paths(root, target, migrations)
    }
    return SchemaKey(
        target=target,
        migrations={key: sha256_file(path) for key, path in migrations},
        support=support,
        server=server,
        environment=key_environment(target, env_map),
    )


def manifest_text(key: SchemaKey, *, parent: str | None, built_at: str, last_used: str) -> str:
    return json.dumps(
        {
            key.target.manifest_marker: KEY_SCHEMA_VERSION,
            "target": key.target.name,
            "digest": key.digest,
            "migrations": key.migrations,
            "support_digest": key.support_digest,
            "server": key.server,
            "environment": key.environment,
            "parent": parent,
            "built_at": built_at,
            "last_used": last_used,
        },
        sort_keys=True,
        separators=(",", ":"),
    )


def parse_manifest(
    text: str | None,
    *,
    manifest_marker: str = DEFAULT_MANIFEST_MARKER,
) -> dict[str, Any] | None:
    if not text:
        return None
    try:
        value = json.loads(text)
    except ValueError:
        return None
    if not isinstance(value, dict) or value.get(manifest_marker) != KEY_SCHEMA_VERSION:
        return None
    if not isinstance(value.get("migrations"), dict):
        return None
    return value


def touched_manifest_text(manifest: Mapping[str, Any], last_used: str) -> str:
    return json.dumps({**dict(manifest), "last_used": last_used}, sort_keys=True, separators=(",", ":"))


def additive_parent(key: SchemaKey, manifests: Mapping[str, Mapping[str, Any]]) -> str | None:
    """Return the largest template whose migrations form a byte-identical strict subset."""
    best: str | None = None
    best_size = -1
    for name, manifest in sorted(manifests.items()):
        if name == key.template_name:
            continue
        if (
            manifest.get("target") != key.target.name
            or manifest.get("support_digest") != key.support_digest
            or manifest.get("server") != key.server
            or manifest.get("environment") != key.environment
        ):
            continue
        parent_migrations = manifest.get("migrations") or {}
        if len(parent_migrations) >= len(key.migrations):
            continue
        if any(key.migrations.get(k) != v for k, v in parent_migrations.items()):
            continue
        if len(parent_migrations) > best_size:
            best, best_size = name, len(parent_migrations)
    return best


def migration_drift(
    declared: set[tuple[str, str]],
    recorded: set[tuple[str, str]],
) -> tuple[tuple[tuple[str, str], ...], tuple[tuple[str, str], ...]]:
    """Return ``(missing, unexpected)`` migration tuples for declared apps."""
    labels = {label for label, _ in declared}
    scoped = {(app, name) for app, name in recorded if app in labels}
    return tuple(sorted(declared - scoped)), tuple(sorted(scoped - declared))
