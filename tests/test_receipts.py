"""Fail-closed validation receipt store, inter-process lock, and toolchain probe tests."""

from __future__ import annotations

import json
import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from proof_closure_pin import receipts
from proof_closure_pin.receipts import ValidationReceiptStore, receipt_key, toolchain_fingerprint


class ValidationReceiptTests(unittest.TestCase):
    def test_lockfile_change_updates_toolchain_identity(self):
        with tempfile.TemporaryDirectory() as tmp, patch("proof_closure_pin.receipts.shutil.which", return_value=None):
            root = Path(tmp)
            req = root / "requirements.txt"
            req.write_text("pytest==8.3.0\n", encoding="utf-8")
            before = toolchain_fingerprint(root)
            req.write_text("pytest==8.4.0\n", encoding="utf-8")
            self.assertNotEqual(before, toolchain_fingerprint(root))

    def test_exact_passing_receipt_is_reused(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = ValidationReceiptStore(Path(tmp) / "receipts.json")
            key = receipt_key(
                command="python3 -m unittest example",
                authored_fingerprint="a" * 64,
                toolchain_fingerprint="b" * 64,
            )
            self.assertFalse(store.has_pass(key))
            store.record_pass(key, command="python3 -m unittest example")
            self.assertTrue(store.has_pass(key))

    def test_command_authored_toolchain_or_context_drift_invalidates_reuse(self):
        base = {
            "command": "python3 -m unittest example",
            "authored_fingerprint": "a" * 64,
            "toolchain_fingerprint": "b" * 64,
        }
        keys = {
            receipt_key(**base),
            receipt_key(**{**base, "command": "python3 -m unittest other"}),
            receipt_key(**{**base, "authored_fingerprint": "c" * 64}),
            receipt_key(**{**base, "toolchain_fingerprint": "d" * 64}),
            receipt_key(**base, context_fingerprint="e" * 64),
        }
        self.assertEqual(len(keys), 5)

    def test_failure_is_cleared_by_later_pass_or_explicit_clear(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = ValidationReceiptStore(Path(tmp) / "receipts.json")
            key = "a" * 64
            store.record_failure(key, command="false", returncode=1)
            self.assertTrue(store.has_failure(key))
            store.record_pass(key, command="true")
            self.assertFalse(store.has_failure(key))
            self.assertTrue(store.has_pass(key))
            store.record_failure(key, command="false", returncode=1)
            self.assertFalse(store.has_pass(key))
            store.clear_failure(key)
            self.assertFalse(store.has_failure(key))

    def test_key_lock_serializes_the_same_proof(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = ValidationReceiptStore(Path(tmp) / "receipts.json")
            first = store.key_lock("a" * 64)
            second = store.key_lock("a" * 64)
            try:
                self.assertTrue(first.try_acquire())
                self.assertFalse(second.try_acquire())
            finally:
                first.close()
                second.close()

    def test_malformed_and_overlapping_stores_fail_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "receipts.json"
            path.write_text(json.dumps({"schema_version": 1, "passes": []}), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "passes must be an object"):
                ValidationReceiptStore(path).has_pass("a" * 64)

            path.write_text(json.dumps({"schema_version": 1, "passes": {}, "failures": []}), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "failures must be an object"):
                ValidationReceiptStore(path).has_failure("a" * 64)

            path.write_text(json.dumps({"schema_version": 1, "passes": {"a" * 64: None}, "failures": {}}), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "pass record is invalid"):
                ValidationReceiptStore(path).has_pass("a" * 64)

            record = {"command": "true", "recorded_at": "2026-08-20T00:00:00+00:00"}
            failure = {**record, "returncode": 1}
            path.write_text(
                json.dumps({"schema_version": 1, "passes": {"a" * 64: record}, "failures": {"a" * 64: failure}}),
                encoding="utf-8",
            )
            with self.assertRaisesRegex(ValueError, "pass/failure keys overlap"):
                ValidationReceiptStore(path).has_pass("a" * 64)


class ToolchainProbeDeadlineTests(unittest.TestCase):
    @unittest.skipIf(os.name == "nt", "POSIX shell probe")
    def test_a_hanging_version_probe_raises_instead_of_blocking(self):
        with tempfile.TemporaryDirectory() as tmp:
            bin_dir = Path(tmp) / "bin"
            bin_dir.mkdir()
            for name in ("git", "node", "npm"):
                tool = bin_dir / name
                body = "exec /bin/sleep 30" if name == "npm" else "echo 1"
                tool.write_text(f"#!/bin/sh\n{body}\n", encoding="utf-8")
                tool.chmod(0o755)
            started = time.monotonic()
            with patch.dict(os.environ, {"PATH": str(bin_dir)}), patch.object(
                receipts, "PROBE_TIMEOUT_SECONDS", 0.5
            ):
                with self.assertRaisesRegex(ValueError, "toolchain probe timed out"):
                    receipts.toolchain_fingerprint(Path(tmp))
            self.assertLess(time.monotonic() - started, 10)
