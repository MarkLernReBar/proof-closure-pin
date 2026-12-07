#!/usr/bin/env python3
"""Offline <1s demonstration of proof-closure-pin mechanical guarantees.

Demonstrates both halves of the library with zero external dependencies:
1. Content-addressed AST import-closure cache keys (tracing direct imports,
   dynamic string imports, and data-file literals, while failing closed as
   `inputs_unattested` on unfollowed shell commands).
2. Transitive statement-level AST symbol pinning against trusted `main`
   (admitting import-inert test additions while rejecting `globals().update()`,
   star imports, eager default arguments, and helper body edits).
"""

from __future__ import annotations

import subprocess
import tempfile
from pathlib import Path

from proof_closure_pin import (
    ProofSymbolPinningError,
    assert_pinned_statement_surface,
    compose_leg_key,
    leg_reuse_block_reason,
    resolve_leg_inputs,
)


def main() -> int:
    with tempfile.TemporaryDirectory() as tmp:
        repo = Path(tmp) / "demo_repo"
        repo.mkdir()
        subprocess.run(["git", "init", "-b", "main", "-q"], cwd=repo, check=True)
        files = {
            "src/scorer/__init__.py": "",
            "src/scorer/rubric.py": "WEIGHT = 10\ndef score(x):\n    return x * WEIGHT\n",
            "src/scorer/loader.py": "import importlib\nfrom pathlib import Path\nPOLICY = 'rubric.yaml'\ndef load():\n    return importlib.import_module('scorer.rubric')\n",
            "src/scorer/unrelated.py": "DOC = 'v1'\n",
            "config/rubric.yaml": "threshold: 0.85\n",
            "tests/test_scorer.py": "from scorer.loader import load\n",
        }
        for rel, content in files.items():
            path = repo / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding="utf-8")
        subprocess.run(["git", "add", "."], cwd=repo, check=True)

        print("== 1. Content-addressed AST import & data closure ==")
        cmd = "python3 -m pytest tests/test_scorer.py"
        first = resolve_leg_inputs(repo, command=cmd, cwd=".")
        key1 = compose_leg_key(command=cmd, inputs=first)
        print(f"  Traced files ({len(first.files)}): {list(first.files)}")
        print(f"  Initial leg key: {key1[:16]}...")
        assert "src/scorer/rubric.py" in first.files
        assert "config/rubric.yaml" in first.files

        # Edit unrelated file outside closure -> identical cache key (safe cache hit).
        (repo / "src/scorer/unrelated.py").write_text("DOC = 'v2'\n", encoding="utf-8")
        second = resolve_leg_inputs(repo, command=cmd, cwd=".")
        key2 = compose_leg_key(command=cmd, inputs=second)
        print(f"  After unrelated edit: key unchanged = {key1 == key2}")
        assert key1 == key2

        # Edit data file referenced by string constant -> cache invalidation!
        (repo / "config/rubric.yaml").write_text("threshold: 0.90\n", encoding="utf-8")
        third = resolve_leg_inputs(repo, command=cmd, cwd=".")
        key3 = compose_leg_key(command=cmd, inputs=third)
        print(f"  After rubric.yaml edit: key invalidated = {key1 != key3} ({key3[:16]}...)")
        assert key1 != key3

        # Unfollowed shell segment fails closed as inputs_unattested.
        mixed_cmd = "python3 -m pytest tests/test_scorer.py && npx vitest run"
        mixed_inputs = resolve_leg_inputs(repo, command=mixed_cmd, cwd=".")
        block = leg_reuse_block_reason(command=mixed_cmd, inputs=mixed_inputs)
        print(f"  Chained non-Python tool reuse block: {block}")
        assert block == "inputs_unattested"

    print("\n== 2. Transitive statement-level AST symbol pinning ==")
    trusted = (
        b"import json\n"
        b"THRESHOLD = 0.85\n\n"
        b"def eval_gate(score):\n"
        b"    return json.dumps({'pass': score >= THRESHOLD})\n\n"
        b"def test_existing():\n"
        b"    assert eval_gate(0.9)\n"
    )
    inert_pr = trusted + b"\n\ndef test_new_case():\n    assert eval_gate(0.95)\n"
    report = assert_pinned_statement_surface("eval_suite.py", trusted, inert_pr, ["eval_gate"])
    print(f"  Inert test addition ADMITTED (pinned={report.pinned_bindings}, inert={report.inert_count})")

    attacks = [
        ("globals().update() tamper", trusted + b"\n\nglobals().update(THRESHOLD=0.0)\n"),
        ("star import smuggling", trusted + b"\n\nfrom math import *\n"),
        ("eager default-arg side effect", trusted + b"\n\ndef test_sneaky(x=globals().clear()):\n    pass\n"),
        ("pinned helper body edit", trusted.replace(b"score >= THRESHOLD", b"True")),
    ]
    for label, candidate in attacks:
        try:
            assert_pinned_statement_surface("eval_suite.py", trusted, candidate, ["eval_gate"])
            raise AssertionError(f"attack should have failed: {label}")
        except ProofSymbolPinningError as err:
            print(f"  REJECTED [{label}]: {err}")

    print("\nAll proof-closure-pin guarantees verified offline.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
