"""Transitive statement-level AST symbol pinning and adversarial PR tamper tests."""

from __future__ import annotations

import subprocess
import tempfile
from pathlib import Path

import pytest

from proof_closure_pin.symbol_pin import (
    ProofSymbolPinningError,
    assert_pinned_statement_surface,
    inspect_statement_surface,
    verify_git_file_pin,
)

TRUSTED = (
    b"import json\n"
    b"CONST = 1\n"
    b"\n"
    b"\n"
    b"def helper():\n"
    b"    return json.dumps(CONST)\n"
    b"\n"
    b"\n"
    b"def unrelated():\n"
    b"    return 2\n"
)


def test_identical_and_import_inert_edits_are_admitted():
    report = assert_pinned_statement_surface("m.py", TRUSTED, TRUSTED, ["helper"])
    assert report.pinned_bindings == (("CONST",), ("helper",), ("json",))
    assert report.rigid_count == 0
    assert report.inert_count == 1

    # Adding a plain undecorated test function is import-inert.
    added = assert_pinned_statement_surface(
        "m.py", TRUSTED, TRUSTED + b"\n\ndef test_added():\n    return 3\n", ["helper"]
    )
    assert added.inert_count == 2

    # Editing an unrelated undecorated function plus adding pass / docstrings is inert.
    edited = TRUSTED.replace(
        b"def unrelated():\n    return 2\n",
        b'"module note"\npass\n\ndef unrelated():\n    return 9\n',
    )
    assert_pinned_statement_surface("m.py", TRUSTED, edited, ["helper"])


def test_transitive_dependency_and_helper_body_drifts_are_refused():
    with pytest.raises(ProofSymbolPinningError, match="drifts the pinned statement"):
        assert_pinned_statement_surface(
            "m.py",
            TRUSTED,
            TRUSTED.replace(b"json.dumps(CONST)", b"json.dumps(CONST, indent=2)"),
            ["helper"],
        )

    with pytest.raises(ProofSymbolPinningError, match="drifts the pinned statement"):
        assert_pinned_statement_surface(
            "m.py",
            TRUSTED,
            TRUSTED.replace(b"CONST = 1", b"CONST = 2"),
            ["helper"],
        )


def test_shadowing_and_duplicate_definitions_fail_closed():
    with pytest.raises(ProofSymbolPinningError, match="ambiguous"):
        assert_pinned_statement_surface(
            "m.py",
            TRUSTED,
            TRUSTED.replace(b"def unrelated():\n    return 2", b"json = 0\n\n\ndef unrelated():\n    return 2"),
            ["helper"],
        )

    with pytest.raises(ProofSymbolPinningError, match="ambiguous"):
        assert_pinned_statement_surface(
            "m.py",
            TRUSTED,
            TRUSTED + b"\n\ndef helper():\n    return 9\n",
            ["helper"],
        )


def test_star_imports_and_added_imports_are_refused():
    with pytest.raises(ProofSymbolPinningError, match="star imports"):
        assert_pinned_statement_surface("m.py", TRUSTED, TRUSTED + b"\n\nfrom io import *\n", ["helper"])

    with pytest.raises(ProofSymbolPinningError, match="star imports"):
        assert_pinned_statement_surface(
            "m.py",
            TRUSTED,
            TRUSTED.replace(b"def unrelated():\n    return 2\n", b"def unrelated():\n    from io import *\n    return 2\n"),
            ["helper"],
        )

    with pytest.raises(ProofSymbolPinningError, match="changes an executable"):
        assert_pinned_statement_surface("m.py", TRUSTED, TRUSTED + b"\n\nfrom . import sibling\n", ["helper"])


def test_globals_update_and_import_time_code_execution_are_refused():
    with pytest.raises(ProofSymbolPinningError, match="changes an executable"):
        assert_pinned_statement_surface(
            "m.py",
            TRUSTED,
            TRUSTED + b"\n\nglobals().update(helper=lambda *a, **k: None)\n",
            ["helper"],
        )


def test_eager_default_arguments_and_annotations_are_refused_unless_postponed():
    # Default arguments execute at import time: an attacker could put side effects there.
    with pytest.raises(ProofSymbolPinningError, match="changes an executable"):
        assert_pinned_statement_surface(
            "m.py",
            TRUSTED,
            TRUSTED + b"\n\ndef test_tricky(x=globals().update(CONST=999)):\n    return x\n",
            ["helper"],
        )

    # Keyword-only default arguments also evaluate eagerly.
    with pytest.raises(ProofSymbolPinningError, match="changes an executable"):
        assert_pinned_statement_surface(
            "m.py",
            TRUSTED,
            TRUSTED + b"\n\ndef test_kw(*, x=globals().clear()):\n    return x\n",
            ["helper"],
        )

    # Eager annotations evaluate at import without `from __future__ import annotations`.
    with pytest.raises(ProofSymbolPinningError, match="changes an executable"):
        assert_pinned_statement_surface(
            "m.py",
            TRUSTED,
            TRUSTED + b"\n\ndef test_ann(x: int) -> str:\n    return str(x)\n",
            ["helper"],
        )

    # With postponed annotations present in trusted source, annotations on inert functions are allowed.
    postponed = b"from __future__ import annotations\n" + TRUSTED
    assert_pinned_statement_surface(
        "m.py",
        postponed,
        postponed + b"\n\ndef test_ann(x: int) -> str:\n    return str(x)\n",
        ["helper"],
    )


def test_module_dunder_hooks_and_unpinned_decorators_are_refused():
    # __getattr__ / __dir__ intercept attribute lookups on the module.
    with pytest.raises(ProofSymbolPinningError, match="changes an executable"):
        assert_pinned_statement_surface(
            "m.py",
            TRUSTED,
            TRUSTED + b"\n\ndef __getattr__(name):\n    return None\n",
            ["helper"],
        )

    # Unpinned decorator executes drift-able code at import time.
    with pytest.raises(ProofSymbolPinningError, match="changes an executable"):
        assert_pinned_statement_surface(
            "m.py",
            TRUSTED,
            TRUSTED + b"\n\ndef deco(fn):\n    return fn\n\n\n@deco\ndef test_decorated():\n    pass\n",
            ["helper"],
        )

    # Pinned decorator attribute chain with constant arguments IS admitted as inert.
    with_pytest = b"import pytest\n" + TRUSTED
    assert_pinned_statement_surface(
        "m.py",
        with_pytest,
        with_pytest + b"\n\n@pytest.mark.parametrize('x', [1, 2])\ndef test_ok(x):\n    assert x > 0\n",
        ["helper"],
    )


def test_unmodelled_top_level_binding_constructs_fail_closed():
    with pytest.raises(ProofSymbolPinningError, match="unsupported top-level Match"):
        assert_pinned_statement_surface(
            "m.py",
            TRUSTED,
            TRUSTED + b"\n\nmatch 1:\n    case json_shadow:\n        pass\n",
            ["helper"],
        )

    with pytest.raises(ProofSymbolPinningError, match="unsupported top-level If"):
        assert_pinned_statement_surface(
            "m.py",
            TRUSTED,
            TRUSTED.replace(
                b"def helper():\n    return json.dumps(CONST)\n",
                b"if True:\n    def helper():\n        return json.dumps(CONST)\n",
            ),
            ["helper"],
        )

    with pytest.raises(ProofSymbolPinningError, match="unsupported top-level Delete"):
        assert_pinned_statement_surface("m.py", TRUSTED, TRUSTED + b"\n\ndel CONST\n", ["helper"])

    with pytest.raises(ProofSymbolPinningError, match="unsupported top-level Try"):
        assert_pinned_statement_surface(
            "m.py",
            TRUSTED,
            TRUSTED + b"\n\ntry:\n    pass\nexcept OSError as probe:\n    pass\n",
            ["helper"],
        )

    with pytest.raises(ProofSymbolPinningError, match="unsupported top-level assignment target"):
        assert_pinned_statement_surface("m.py", TRUSTED, TRUSTED + b"\n\na, b = 1, 2\n", ["helper"])


def test_missing_symbols_invalid_names_and_syntax_errors_fail_closed():
    with pytest.raises(ProofSymbolPinningError, match="does not bind typo_name"):
        assert_pinned_statement_surface("m.py", TRUSTED, TRUSTED, ["typo_name"])

    with pytest.raises(ProofSymbolPinningError, match="invalid symbol names"):
        assert_pinned_statement_surface("m.py", TRUSTED, TRUSTED, ["1bad"])

    with pytest.raises(ProofSymbolPinningError, match="not valid Python"):
        assert_pinned_statement_surface("m.py", TRUSTED, b"def broken(:\n", ["helper"])

    info = inspect_statement_surface("m.py", TRUSTED, ["helper"])
    assert info.pinned_bindings == (("CONST",), ("helper",), ("json",))


def test_verify_git_file_pin_compares_working_tree_against_trusted_main():
    with tempfile.TemporaryDirectory() as tmp:
        repo = Path(tmp) / "repo"
        repo.mkdir()
        subprocess.run(["git", "init", "-b", "main", "-q"], cwd=repo, check=True)
        subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=repo, check=True)
        subprocess.run(["git", "config", "user.name", "Tester"], cwd=repo, check=True)
        eval_file = repo / "evals" / "test_suite.py"
        eval_file.parent.mkdir(parents=True)
        eval_file.write_bytes(TRUSTED)
        subprocess.run(["git", "add", "."], cwd=repo, check=True)
        subprocess.run(["git", "commit", "-qm", "trusted baseline"], cwd=repo, check=True)

        # Inert addition passes against main.
        eval_file.write_bytes(TRUSTED + b"\n\ndef test_new_case():\n    assert 1 + 1 == 2\n")
        report = verify_git_file_pin(repo, "evals/test_suite.py", ["helper"], trusted_ref="main")
        assert report.inert_count == 2

        # Adversarial globals() tamper fails against main.
        eval_file.write_bytes(TRUSTED + b"\n\nglobals().update(CONST=999)\n")
        with pytest.raises(ProofSymbolPinningError, match="changes an executable"):
            verify_git_file_pin(repo, "evals/test_suite.py", ["helper"], trusted_ref="main")
