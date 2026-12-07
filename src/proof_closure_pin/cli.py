"""Command-line interface for proof-closure-pin (pure Python stdlib)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Sequence

from proof_closure_pin import leg_key, receipts, runner, schema_key, symbol_pin


def _cmd_closure(args: argparse.Namespace) -> int:
    repo = Path(args.repo_root).resolve()
    config = (
        leg_key.django_closure_config(backend_dir=args.django_backend, settings_pkg=args.django_settings_pkg)
        if args.django_backend
        else leg_key.ClosureConfig(python_roots=tuple(args.python_root) if args.python_root else leg_key.DEFAULT_PYTHON_ROOTS)
    )
    inputs = leg_key.resolve_leg_inputs(
        repo,
        command=args.command,
        cwd=args.cwd,
        declared=tuple(args.declared or ()),
        requires_test_database=args.requires_db,
        config=config,
    )
    block_reason = leg_key.leg_reuse_block_reason(
        command=args.command,
        script_text=inputs.script_text,
        allowed_environment=runner.DEFAULT_ENV_KEYS,
        inputs=inputs,
        closure_complete=args.closure_complete,
        requires_test_database=args.requires_db,
        db_template_key=args.db_template_key,
    )
    key = (
        ""
        if block_reason
        else leg_key.compose_leg_key(
            command=args.command,
            cwd=args.cwd,
            toolchain_fingerprint=receipts.toolchain_fingerprint(repo),
            inputs=inputs,
            db_template_key=args.db_template_key,
            config=config,
        )
    )
    payload = {
        "reusable": not block_reason,
        "block_reason": block_reason,
        "leg_key": key,
        "basis": inputs.basis,
        "merkle": inputs.merkle,
        "file_count": len(inputs.files),
        "files": list(inputs.files),
    }
    print(json.dumps(payload, indent=2))
    return 0 if not block_reason or not args.strict else 1


def _cmd_pin(args: argparse.Namespace) -> int:
    try:
        if args.trusted:
            report = symbol_pin.assert_pinned_statement_surface(
                args.candidate,
                Path(args.trusted).read_bytes(),
                Path(args.candidate).read_bytes(),
                args.symbols,
            )
        else:
            report = symbol_pin.verify_git_file_pin(
                Path(args.repo_root).resolve(),
                args.candidate,
                args.symbols,
                trusted_ref=args.git_ref,
            )
    except symbol_pin.ProofSymbolPinningError as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, indent=2))
        return 1
    print(
        json.dumps(
            {
                "ok": True,
                "label": report.label,
                "pinned_bindings": [list(b) for b in report.pinned_bindings],
                "rigid_count": report.rigid_count,
                "inert_count": report.inert_count,
            },
            indent=2,
        )
    )
    return 0


def _cmd_schema_key(args: argparse.Namespace) -> int:
    target = schema_key.SchemaTarget(
        name=args.name,
        abbrev=args.abbrev,
        project_dir=args.project_dir,
        settings_module=args.settings_module,
        support_inputs=tuple(args.support_input or ()),
    )
    server = schema_key.server_digest(args.pg_major, [])
    key = schema_key.compute_key(Path(args.repo_root).resolve(), target, server=server, environ={})
    print(
        json.dumps(
            {
                "template_name": key.template_name,
                "digest": key.digest,
                "migration_count": len(key.migrations),
                "support_files": sorted(key.support),
            },
            indent=2,
        )
    )
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="proof-closure-pin",
        description="Content-addressed AST import-closure keys and transitive statement-level symbol pinning.",
    )
    sub = parser.add_subparsers(dest="subcommand", required=True)

    p_closure = sub.add_parser("closure", help="Compute AST import/data closure and reuse key for a command")
    p_closure.add_argument("command", help="Shell command to inspect")
    p_closure.add_argument("--repo-root", default=".", help="Git repository root")
    p_closure.add_argument("--cwd", default=".", help="Working directory relative to repo root")
    p_closure.add_argument("--declared", action="append", help="Additional declared input pathspec")
    p_closure.add_argument("--python-root", action="append", help="Python module root (repeatable)")
    p_closure.add_argument("--django-backend", default="", help="Enable Django bootstrap preset for this dir")
    p_closure.add_argument("--django-settings-pkg", default="app", help="Django settings package under backend dir")
    p_closure.add_argument("--closure-complete", action="store_true", help="Attest declared closure is complete")
    p_closure.add_argument("--requires-db", action="store_true", help="Command uses a keyed test database")
    p_closure.add_argument("--db-template-key", default="", help="Content digest of cloned schema template")
    p_closure.add_argument("--strict", action="store_true", help="Exit 1 if the command is not safely reusable")
    p_closure.set_defaults(func=_cmd_closure)

    p_pin = sub.add_parser("pin", help="Verify candidate file preserves pinned symbols and blocks import-time tampering")
    p_pin.add_argument("candidate", help="Candidate Python file path (repo-relative when using --git-ref)")
    p_pin.add_argument("--symbols", nargs="+", required=True, help="Top-level symbols to pin transitively")
    p_pin.add_argument("--trusted", default="", help="Path to trusted baseline Python file")
    p_pin.add_argument("--git-ref", default="main", help="Trusted git ref when --trusted is omitted")
    p_pin.add_argument("--repo-root", default=".", help="Git repository root")
    p_pin.set_defaults(func=_cmd_pin)

    p_schema = sub.add_parser("schema-key", help="Compute content-addressed schema template key for migrations")
    p_schema.add_argument("--repo-root", default=".", help="Repository root")
    p_schema.add_argument("--name", default="backend")
    p_schema.add_argument("--abbrev", default="be")
    p_schema.add_argument("--project-dir", default="backend")
    p_schema.add_argument("--settings-module", default="app.settings")
    p_schema.add_argument("--support-input", action="append", help="Extra support input relative path")
    p_schema.add_argument("--pg-major", type=int, default=16)
    p_schema.set_defaults(func=_cmd_schema_key)

    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
