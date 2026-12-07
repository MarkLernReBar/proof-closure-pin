"""End-to-end runner caching, timeout teardown, receipt validation, and CLI tests."""

from __future__ import annotations

import json
import os
import shlex
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import pytest

from proof_closure_pin import cli
from proof_closure_pin.receipts import ValidationReceiptStore
from proof_closure_pin.runner import (
    ProofPlanError,
    ProofSpec,
    load_proof_plan,
    run_proof_plan,
    validate_proof_receipt,
)


def _init_repo(root: Path) -> Path:
    repo = root / "repo"
    repo.mkdir()
    subprocess.run(["git", "init", "-b", "main", "-q"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.name", "Tester"], cwd=repo, check=True)
    (repo / "src" / "app").mkdir(parents=True)
    (repo / "src" / "app" / "__init__.py").write_text("", encoding="utf-8")
    (repo / "src" / "app" / "math_ops.py").write_text("FACTOR = 2\ndef scale(x):\n    return x * FACTOR\n", encoding="utf-8")
    (repo / "src" / "app" / "unrelated.py").write_text("NOTE = 'v1'\n", encoding="utf-8")
    (repo / "tests").mkdir()
    (repo / "tests" / "test_math.py").write_text(
        "import sys\nsys.path.insert(0, 'src')\nfrom app.math_ops import scale\nassert scale(3) == 6\n",
        encoding="utf-8",
    )
    subprocess.run(["git", "add", "."], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-qm", "init"], cwd=repo, check=True)
    return repo


def test_plan_validation_rejects_bad_fields_and_duplicates(tmp_path):
    plan = tmp_path / "plan.json"
    for bad in (
        {"schema_version": 2, "commands": [{"id": "a", "command": "true"}]},
        {"schema_version": 1, "commands": [{"id": "a", "command": "true", "timeout_seconds": 0}]},
        {"schema_version": 1, "commands": [{"id": "a", "command": "true", "parallel": True}]},
        {"schema_version": 1, "commands": [{"id": "a", "command": "true"}, {"id": "b", "command": "true"}]},
    ):
        plan.write_text(json.dumps(bad), encoding="utf-8")
        with pytest.raises(ProofPlanError):
            load_proof_plan(plan)


def test_runner_reuses_pass_across_unrelated_edits_and_reruns_on_transitive_dependency_edit():
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        repo = _init_repo(root)
        store = ValidationReceiptStore(root / "receipts.json")
        spec = ProofSpec(proof_id="math", command=f"{shlex.quote(sys.executable)} tests/test_math.py", hermetic=True)

        first = run_proof_plan(repo_root=repo, specs=(spec,), receipt_store=store)
        assert first["status"] == "passed"
        assert first["proofs"][0]["status"] == "passed"
        assert validate_proof_receipt(repo_root=repo, specs=(spec,), receipt=first) == []

        # Editing an unrelated file outside the AST import closure keeps the exact leg key -> cache hit.
        (repo / "src" / "app" / "unrelated.py").write_text("NOTE = 'v2'\n", encoding="utf-8")
        second = run_proof_plan(repo_root=repo, specs=(spec,), receipt_store=store)
        assert second["proofs"][0]["status"] == "reused"
        assert second["proofs"][0]["leg_key"] == first["proofs"][0]["leg_key"]
        assert validate_proof_receipt(repo_root=repo, specs=(spec,), receipt=second) == []

        # Editing a transitive dependency invalidates the key and triggers a rerun.
        (repo / "src" / "app" / "math_ops.py").write_text(
            "FACTOR = 2\ndef scale(x):\n    return (x + 0) * FACTOR\n", encoding="utf-8"
        )
        assert any("drifted" in f for f in validate_proof_receipt(repo_root=repo, specs=(spec,), receipt=second))
        third = run_proof_plan(repo_root=repo, specs=(spec,), receipt_store=store)
        assert third["proofs"][0]["status"] == "passed"
        assert third["proofs"][0]["leg_key"] != first["proofs"][0]["leg_key"]


@pytest.mark.skipif(os.name == "nt", reason="POSIX descendant signal test")
def test_timeout_stops_sigterm_resistant_descendant_cleanly():
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        repo = _init_repo(root)
        store = ValidationReceiptStore(root / "receipts.json")
        heartbeat = root / "hb.txt"
        child = (
            "import signal, time; from pathlib import Path; "
            "signal.signal(signal.SIGTERM, signal.SIG_IGN); "
            f"p = Path({str(heartbeat)!r});\n"
            "while True:\n p.write_text(str(time.monotonic())); time.sleep(0.01)"
        )
        parent = f"import subprocess, time; subprocess.Popen([{sys.executable!r}, '-c', {child!r}]); time.sleep(60)"
        spec = ProofSpec(
            proof_id="hang",
            command=shlex.join([sys.executable, "-c", parent]),
            timeout_seconds=0.4,
            do_not_cache=True,
        )
        started = time.monotonic()
        result = run_proof_plan(repo_root=repo, specs=(spec,), receipt_store=store)
        assert result["returncode"] == 124
        assert result["proofs"][0]["timed_out"] is True
        assert time.monotonic() - started < 8.0
        snap = heartbeat.read_text(encoding="utf-8") if heartbeat.exists() else ""
        time.sleep(0.1)
        assert (heartbeat.read_text(encoding="utf-8") if heartbeat.exists() else "") == snap


def test_cli_closure_pin_and_schema_key_subcommands(capsys):
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        repo = _init_repo(root)

        # closure: Python command is reusable
        rc = cli.main(["closure", "python3 tests/test_math.py", "--repo-root", str(repo), "--strict"])
        assert rc == 0
        out = json.loads(capsys.readouterr().out)
        assert out["reusable"] is True
        assert "src/app/math_ops.py" in out["files"]

        # closure: unattested shell command fails closed with --strict
        rc_unattested = cli.main(
            ["closure", "npx vitest run", "--repo-root", str(repo), "--declared", "tests/test_math.py", "--strict"]
        )
        assert rc_unattested == 1
        out_u = json.loads(capsys.readouterr().out)
        assert out_u["block_reason"] == "inputs_unattested"

        # pin: working tree vs main passes on inert edit and fails on globals tamper
        target = repo / "src" / "app" / "math_ops.py"
        original = target.read_text(encoding="utf-8")
        target.write_text(original + "\ndef extra_inert():\n    return 0\n", encoding="utf-8")
        assert cli.main(["pin", "src/app/math_ops.py", "--symbols", "scale", "--repo-root", str(repo)]) == 0
        assert json.loads(capsys.readouterr().out)["ok"] is True

        target.write_text(original + "\nglobals().update(FACTOR=0)\n", encoding="utf-8")
        assert cli.main(["pin", "src/app/math_ops.py", "--symbols", "scale", "--repo-root", str(repo)]) == 1
        assert json.loads(capsys.readouterr().out)["ok"] is False

        # schema-key
        mig = repo / "backend" / "users" / "migrations" / "0001_initial.py"
        mig.parent.mkdir(parents=True)
        mig.write_text("# m1\n", encoding="utf-8")
        assert cli.main(["schema-key", "--repo-root", str(repo)]) == 0
        sk = json.loads(capsys.readouterr().out)
        assert sk["template_name"].startswith("schema_tpl_be_")
        assert sk["migration_count"] == 1
