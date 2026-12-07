"""Crash-safe validation receipt store and bounded toolchain fingerprinting."""

from __future__ import annotations

import hashlib
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Sequence

from proof_closure_pin.locks import InterProcessFileLock

RECEIPT_KEY_PATTERN = re.compile(r"^[0-9a-f]{64}$")
PROBE_TIMEOUT_SECONDS = 30.0

DEFAULT_LOCKFILES: tuple[str, ...] = (
    ".python-version",
    "pyproject.toml",
    "requirements.txt",
    "requirements-dev.txt",
    "uv.lock",
    "poetry.lock",
    "package-lock.json",
)
DEFAULT_TOOLCHAIN_PROBES: tuple[str, ...] = ("git", "node", "npm")
DEFAULT_RECEIPT_FILENAME = "proof-validation-receipts-v1.json"


def receipt_key(
    *,
    command: str,
    authored_fingerprint: str,
    toolchain_fingerprint: str,
    context_fingerprint: str = "",
) -> str:
    payload = {
        "authored_fingerprint": authored_fingerprint,
        "command": command,
        "context_fingerprint": context_fingerprint,
        "toolchain_fingerprint": toolchain_fingerprint,
    }
    return hashlib.sha256(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def toolchain_fingerprint(
    repo_root: Path,
    *,
    lockfiles: Sequence[str] = DEFAULT_LOCKFILES,
    tools: Sequence[str] = DEFAULT_TOOLCHAIN_PROBES,
) -> str:
    """Hash platform, Python interpreter, repo lockfiles, and bounded tool version probes."""
    digest = hashlib.sha256(b"proof-validation-toolchain-v1\0")
    digest.update(platform.platform().encode())
    digest.update(b"\0")
    digest.update(sys.executable.encode())
    digest.update(b"\0")
    digest.update(sys.version.encode())
    for relative in lockfiles:
        path = repo_root / relative
        digest.update(relative.encode())
        digest.update(b"\0")
        if path.is_file():
            digest.update(path.read_bytes())
        digest.update(b"\0")
    for executable in tools:
        resolved = shutil.which(executable)
        digest.update(executable.encode())
        digest.update(b"\0")
        digest.update((resolved or "<missing>").encode())
        digest.update(b"\0")
        if resolved:
            try:
                result = subprocess.run(
                    [resolved, "--version"],
                    cwd=repo_root,
                    text=True,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    check=False,
                    timeout=PROBE_TIMEOUT_SECONDS,
                )
            except subprocess.TimeoutExpired as exc:
                raise ValueError(
                    f"toolchain probe timed out after {PROBE_TIMEOUT_SECONDS:g}s: {resolved} --version"
                ) from exc
            digest.update(str(result.returncode).encode())
            digest.update(b"\0")
            digest.update(result.stdout.strip().encode())
        digest.update(b"\0")
    return digest.hexdigest()


def default_receipt_path(repo_root: Path, *, filename: str = DEFAULT_RECEIPT_FILENAME) -> Path:
    result = subprocess.run(
        ["git", "rev-parse", "--git-path", filename],
        cwd=repo_root,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    git_dir = result.stdout.strip() if result.returncode == 0 else ""
    if not git_dir:
        raise ValueError("cannot resolve git validation receipt path")
    path = Path(git_dir)
    return path if path.is_absolute() else repo_root / path


class ValidationReceiptStore:
    """Fail-closed JSON receipt store serialized across processes with atomic replacement."""

    def __init__(self, path: Path):
        self.path = path

    def _load(self) -> dict[str, Any]:
        if not self.path.exists():
            return {"schema_version": 1, "passes": {}, "failures": {}}
        try:
            payload = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise ValueError(f"validation receipt store is unreadable: {exc}") from exc
        if not isinstance(payload, dict) or payload.get("schema_version") != 1:
            raise ValueError("validation receipt store schema is invalid")
        if not isinstance(payload.get("passes"), dict):
            raise ValueError("validation receipt store passes must be an object")
        failures = payload.setdefault("failures", {})
        if not isinstance(failures, dict):
            raise ValueError("validation receipt store failures must be an object")
        self._validate_entries(payload["passes"], kind="pass")
        self._validate_entries(failures, kind="failure")
        if set(payload["passes"]) & set(failures):
            raise ValueError("validation receipt store pass/failure keys overlap")
        return payload

    @staticmethod
    def _validate_entries(entries: dict[str, Any], *, kind: str) -> None:
        expected = {"command", "recorded_at"}
        if kind == "failure":
            expected.add("returncode")
        for key, record in entries.items():
            if not isinstance(key, str) or not RECEIPT_KEY_PATTERN.fullmatch(key):
                raise ValueError(f"validation receipt store {kind} key is invalid")
            if not isinstance(record, dict) or set(record) != expected:
                raise ValueError(f"validation receipt store {kind} record is invalid")
            if not isinstance(record["command"], str) or not record["command"]:
                raise ValueError(f"validation receipt store {kind} command is invalid")
            recorded_at = record["recorded_at"]
            if not isinstance(recorded_at, str):
                raise ValueError(f"validation receipt store {kind} timestamp is invalid")
            try:
                parsed = datetime.fromisoformat(recorded_at)
            except ValueError as exc:
                raise ValueError(f"validation receipt store {kind} timestamp is invalid") from exc
            if parsed.tzinfo is None:
                raise ValueError(f"validation receipt store {kind} timestamp is invalid")
            if kind == "failure" and (
                not isinstance(record["returncode"], int)
                or isinstance(record["returncode"], bool)
                or record["returncode"] == 0
            ):
                raise ValueError("validation receipt store failure returncode is invalid")

    def key_lock(self, key: str) -> InterProcessFileLock:
        return InterProcessFileLock(self.path.with_name(f"{self.path.name}.{key}.lock"))

    def _write(self, mutate: Callable[[dict[str, Any]], None]) -> None:
        lock = InterProcessFileLock(self.path.with_name(f"{self.path.name}.write.lock"))
        try:
            lock.acquire(timeout_seconds=30)
            payload = self._load()
            mutate(payload)
            self.path.parent.mkdir(parents=True, exist_ok=True)
            fd, temporary = tempfile.mkstemp(prefix=f".{self.path.name}.", dir=self.path.parent)
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as handle:
                    json.dump(payload, handle, indent=2, sort_keys=True)
                    handle.write("\n")
                    handle.flush()
                    os.fsync(handle.fileno())
                os.replace(temporary, self.path)
            finally:
                if os.path.exists(temporary):
                    os.unlink(temporary)
        finally:
            lock.close()

    def has_pass(self, key: str) -> bool:
        return key in self._load()["passes"]

    def has_failure(self, key: str) -> bool:
        return key in self._load()["failures"]

    def record_pass(self, key: str, *, command: str) -> None:
        def mutate(payload: dict[str, Any]) -> None:
            payload["passes"][key] = {
                "command": command,
                "recorded_at": datetime.now(timezone.utc).isoformat(),
            }
            payload["failures"].pop(key, None)

        self._write(mutate)

    def record_failure(self, key: str, *, command: str, returncode: int) -> None:
        def mutate(payload: dict[str, Any]) -> None:
            payload["passes"].pop(key, None)
            payload["failures"][key] = {
                "command": command,
                "returncode": returncode,
                "recorded_at": datetime.now(timezone.utc).isoformat(),
            }

        self._write(mutate)

    def clear_failure(self, key: str) -> None:
        def mutate(payload: dict[str, Any]) -> None:
            payload["failures"].pop(key, None)

        self._write(mutate)
