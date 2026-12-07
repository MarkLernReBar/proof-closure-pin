"""Focused proof plan loader, bounded executor, and exact cache-reuse validator."""

from __future__ import annotations

import hashlib
import json
import math
import os
import re
import subprocess
import tempfile
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Sequence

from proof_closure_pin import leg_key
from proof_closure_pin.leg_key import DEFAULT_CONFIG, ClosureConfig
from proof_closure_pin.process_tree import isolated_process_group_kwargs, stop_process_tree
from proof_closure_pin.receipts import ValidationReceiptStore, toolchain_fingerprint

PLAN_SCHEMA_VERSION = 1
ID_PATTERN = re.compile(r"^[a-z0-9][a-z0-9._-]{0,79}$")
ENV_PATTERN = re.compile(r"^[A-Z][A-Z0-9_]*$")
DEFAULT_TIMEOUT_SECONDS = 1200.0
TIMED_OUT_RETURNCODE = 124

DEFAULT_ENV_KEYS = (
    "CI",
    "HOME",
    "LANG",
    "LC_ALL",
    "NODE_ENV",
    "PATH",
    "PYTHONHASHSEED",
    "PYTHONPATH",
    "TMPDIR",
    "TZ",
    "VIRTUAL_ENV",
)
SECRET_ENV_MARKERS = (
    "ACCESS_TOKEN",
    "API_KEY",
    "CLIENT_SECRET",
    "CREDENTIAL",
    "DATABASE_URL",
    "PASSWORD",
    "PRIVATE_KEY",
    "SECRET",
    "TOKEN",
)


class ProofPlanError(ValueError):
    """Raised when a proof plan fails schema or safety validation."""


class TimedOutProcess(subprocess.CompletedProcess[str]):
    """Returned when a command exceeded its bounded deadline and its process tree was stopped."""

    timed_out = True


@dataclass(frozen=True)
class ProofSpec:
    proof_id: str
    command: str
    cwd: str = "."
    hermetic: bool = False
    inputs: tuple[str, ...] = ()
    environment: tuple[str, ...] = ()
    closure_complete: bool = False
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS
    parallel: bool = False
    requires_test_database: bool = False
    do_not_cache: bool = False


def _parse_spec(raw: Any) -> ProofSpec:
    if not isinstance(raw, dict):
        raise ProofPlanError("proof command entry must be a JSON object")
    proof_id = str(raw.get("id") or "").strip()
    if not ID_PATTERN.fullmatch(proof_id):
        raise ProofPlanError(f"invalid proof id: {proof_id!r}")
    command = str(raw.get("command") or "").strip()
    if not command:
        raise ProofPlanError(f"proof {proof_id}: command must be non-empty")
    cwd = str(raw.get("cwd") or ".").strip() or "."
    hermetic = raw.get("hermetic", False)
    if not isinstance(hermetic, bool):
        raise ProofPlanError(f"proof {proof_id}: hermetic must be a boolean")
    closure_complete = raw.get("closure_complete", False)
    if not isinstance(closure_complete, bool):
        raise ProofPlanError(f"proof {proof_id}: closure_complete must be a boolean")
    parallel = raw.get("parallel", False)
    if not isinstance(parallel, bool):
        raise ProofPlanError(f"proof {proof_id}: parallel must be a boolean")
    if parallel and not hermetic:
        raise ProofPlanError(f"proof {proof_id}: parallel execution requires hermetic=true")
    do_not_cache = raw.get("do_not_cache", False)
    if not isinstance(do_not_cache, bool):
        raise ProofPlanError(f"proof {proof_id}: do_not_cache must be a boolean")
    requires_test_database = raw.get("requires_test_database", False)
    if not isinstance(requires_test_database, bool):
        raise ProofPlanError(f"proof {proof_id}: requires_test_database must be a boolean")
    timeout = raw.get("timeout_seconds", DEFAULT_TIMEOUT_SECONDS)
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not math.isfinite(timeout) or timeout <= 0:
        raise ProofPlanError(f"proof {proof_id}: timeout_seconds must be a positive finite number")
    inputs_raw = raw.get("inputs", ())
    if not isinstance(inputs_raw, list) or not all(isinstance(x, str) and x for x in inputs_raw):
        if inputs_raw != ():
            raise ProofPlanError(f"proof {proof_id}: inputs must be a list of non-empty strings")
    env_raw = raw.get("environment", ())
    if env_raw != () and (
        not isinstance(env_raw, list) or not all(isinstance(x, str) and ENV_PATTERN.fullmatch(x) for x in env_raw)
    ):
        raise ProofPlanError(f"proof {proof_id}: environment must list UPPER_SNAKE_CASE names")
    return ProofSpec(
        proof_id=proof_id,
        command=command,
        cwd=cwd,
        hermetic=hermetic,
        inputs=tuple(inputs_raw),
        environment=tuple(env_raw),
        closure_complete=closure_complete,
        timeout_seconds=float(timeout),
        parallel=parallel,
        requires_test_database=requires_test_database,
        do_not_cache=do_not_cache,
    )


def load_proof_plan(path: Path) -> tuple[ProofSpec, ...]:
    """Load and validate a JSON proof plan, failing closed on duplicates or invalid specs."""
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ProofPlanError(f"cannot load proof plan {path}: {exc}") from exc
    if not isinstance(payload, dict) or payload.get("schema_version") != PLAN_SCHEMA_VERSION:
        raise ProofPlanError("proof plan schema_version must be 1")
    raw_commands = payload.get("commands")
    if not isinstance(raw_commands, list) or not raw_commands:
        raise ProofPlanError("proof plan commands must be a non-empty list")
    specs: list[ProofSpec] = []
    seen_ids: set[str] = set()
    seen_commands: set[tuple[str, str]] = set()
    for item in raw_commands:
        spec = _parse_spec(item)
        if spec.proof_id in seen_ids:
            raise ProofPlanError(f"duplicate proof id: {spec.proof_id}")
        key = (spec.cwd, spec.command)
        if key in seen_commands:
            raise ProofPlanError(f"duplicate commands in proof plan: {spec.command!r}")
        seen_ids.add(spec.proof_id)
        seen_commands.add(key)
        specs.append(spec)
    return tuple(specs)


def _runner_policy_digest() -> str:
    digest = hashlib.sha256(b"proof-closure-runner-policy-v1\0")
    for mod_path in (Path(leg_key.__file__), Path(__file__)):
        digest.update(mod_path.name.encode("utf-8"))
        digest.update(b"\0")
        digest.update(mod_path.read_bytes())
        digest.update(b"\0")
    return digest.hexdigest()


def _env_fingerprint(spec: ProofSpec) -> tuple[dict[str, str], str]:
    allowed = tuple(sorted(set(DEFAULT_ENV_KEYS) | set(spec.environment)))
    subset = {k: os.environ[k] for k in allowed if k in os.environ}
    fp = hashlib.sha256(
        json.dumps({"allowed": allowed, "values": subset}, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()
    return subset, fp


def _run_bounded(command: str, *, cwd: Path, env: dict[str, str], timeout_seconds: float) -> subprocess.CompletedProcess[str]:
    process = subprocess.Popen(
        command,
        cwd=cwd,
        env=env,
        shell=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        **isolated_process_group_kwargs(),
    )
    try:
        stdout, stderr = process.communicate(timeout=timeout_seconds)
        return subprocess.CompletedProcess(command, process.returncode, stdout=stdout, stderr=stderr)
    except subprocess.TimeoutExpired:
        stop_process_tree(process)
        stdout = process.stdout.read() if process.stdout else ""
        stderr = process.stderr.read() if process.stderr else ""
        return TimedOutProcess(command, TIMED_OUT_RETURNCODE, stdout=stdout, stderr=stderr)


def _execute_one(
    repo_root: Path,
    spec: ProofSpec,
    *,
    store: ValidationReceiptStore,
    toolchain: str,
    runner_policy: str,
    config: ClosureConfig,
    db_template_key: str,
    db_server: str,
    runner: Callable[..., subprocess.CompletedProcess[str]] | None,
) -> dict[str, Any]:
    inputs = leg_key.resolve_leg_inputs(
        repo_root,
        command=spec.command,
        cwd=spec.cwd,
        declared=spec.inputs,
        requires_test_database=spec.requires_test_database,
        config=config,
    )
    env_values, context_fp = _env_fingerprint(spec)
    allowed_env = tuple(sorted(set(DEFAULT_ENV_KEYS) | set(spec.environment)))
    block_reason = leg_key.leg_reuse_block_reason(
        command=spec.command,
        script_text=inputs.script_text,
        allowed_environment=allowed_env,
        declared_environment=spec.environment,
        secret_markers=SECRET_ENV_MARKERS,
        do_not_cache=spec.do_not_cache,
        requires_test_database=spec.requires_test_database,
        db_template_key=db_template_key,
        inputs=inputs,
        closure_complete=spec.closure_complete,
    )
    key = ""
    if not block_reason:
        key = leg_key.compose_leg_key(
            command=spec.command,
            cwd=spec.cwd,
            timeout_seconds=spec.timeout_seconds,
            context_fingerprint=context_fp,
            toolchain_fingerprint=toolchain,
            runner_policy=runner_policy,
            inputs=inputs,
            db_template_key=db_template_key,
            db_server=db_server,
            config=config,
        )
        if store.has_pass(key):
            return {
                "proof_id": spec.proof_id,
                "command": spec.command,
                "cwd": spec.cwd,
                "status": "reused",
                "returncode": 0,
                "leg_key": key,
                "input_basis": inputs.basis,
                "input_count": len(inputs.files),
                "reuse_block_reason": "",
            }

    lock = store.key_lock(key or hashlib.sha256(spec.command.encode()).hexdigest())
    try:
        lock.acquire(timeout_seconds=spec.timeout_seconds + 30.0)
        if key and store.has_pass(key):
            return {
                "proof_id": spec.proof_id,
                "command": spec.command,
                "cwd": spec.cwd,
                "status": "reused",
                "returncode": 0,
                "leg_key": key,
                "input_basis": inputs.basis,
                "input_count": len(inputs.files),
                "reuse_block_reason": "",
            }
        run_env = env_values if spec.hermetic else dict(os.environ)
        exec_fn = runner or _run_bounded
        proc = exec_fn(
            spec.command,
            cwd=(repo_root / spec.cwd).resolve(),
            env=run_env,
            timeout_seconds=spec.timeout_seconds,
        )
        passed = proc.returncode == 0
        if key:
            if passed:
                store.record_pass(key, command=spec.command)
            else:
                store.record_failure(key, command=spec.command, returncode=proc.returncode)
        return {
            "proof_id": spec.proof_id,
            "command": spec.command,
            "cwd": spec.cwd,
            "status": "passed" if passed else "failed",
            "returncode": proc.returncode,
            "timed_out": bool(getattr(proc, "timed_out", False)),
            "leg_key": key,
            "input_basis": inputs.basis,
            "input_count": len(inputs.files),
            "reuse_block_reason": block_reason,
        }
    finally:
        lock.close()


def run_proof_plan(
    *,
    repo_root: Path,
    specs: Sequence[ProofSpec],
    receipt_store: ValidationReceiptStore | None = None,
    config: ClosureConfig = DEFAULT_CONFIG,
    db_template_key: str = "",
    db_server: str = "",
    max_workers: int = 4,
    runner: Callable[..., subprocess.CompletedProcess[str]] | None = None,
) -> dict[str, Any]:
    """Execute proof specs with parallel batching, serial barriers, and exact closure reuse."""
    store = receipt_store or ValidationReceiptStore(leg_key.default_leg_receipt_path(repo_root, config=config))
    toolchain = toolchain_fingerprint(repo_root)
    policy = _runner_policy_digest()
    results: list[dict[str, Any]] = []

    index = 0
    while index < len(specs):
        if specs[index].parallel:
            batch: list[ProofSpec] = []
            while index < len(specs) and specs[index].parallel:
                batch.append(specs[index])
                index += 1
            with ThreadPoolExecutor(max_workers=min(max_workers, len(batch))) as pool:
                futures = [
                    pool.submit(
                        _execute_one,
                        repo_root,
                        spec,
                        store=store,
                        toolchain=toolchain,
                        runner_policy=policy,
                        config=config,
                        db_template_key=db_template_key,
                        db_server=db_server,
                        runner=runner,
                    )
                    for spec in batch
                ]
                results.extend(future.result() for future in futures)
        else:
            results.append(
                _execute_one(
                    repo_root,
                    specs[index],
                    store=store,
                    toolchain=toolchain,
                    runner_policy=policy,
                    config=config,
                    db_template_key=db_template_key,
                    db_server=db_server,
                    runner=runner,
                )
            )
            index += 1

    failed = [row for row in results if row["returncode"] != 0]
    return {
        "schema_version": PLAN_SCHEMA_VERSION,
        "status": "failed" if failed else "passed",
        "returncode": failed[0]["returncode"] if failed else 0,
        "toolchain_fingerprint": toolchain,
        "runner_policy": policy,
        "proofs": results,
    }


def write_proof_receipt(path: Path, payload: dict[str, Any]) -> None:
    """Atomically write a structured proof receipt JSON file."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, indent=2, sort_keys=True)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def validate_proof_receipt(
    *,
    repo_root: Path,
    specs: Sequence[ProofSpec],
    receipt: dict[str, Any],
    config: ClosureConfig = DEFAULT_CONFIG,
    db_template_key: str = "",
    db_server: str = "",
) -> list[str]:
    """Recompute every closure key and verify a receipt still binds the current working tree."""
    findings: list[str] = []
    if receipt.get("schema_version") != PLAN_SCHEMA_VERSION:
        findings.append("proof receipt schema_version must be 1")
    if receipt.get("status") != "passed" or receipt.get("returncode") != 0:
        findings.append("proof receipt is not passing")
    rows = receipt.get("proofs")
    if not isinstance(rows, list):
        return [*findings, "proof receipt proofs must be a list"]
    by_id = {str(r.get("proof_id") or ""): r for r in rows if isinstance(r, dict)}
    if set(by_id) != {s.proof_id for s in specs}:
        return [*findings, "proof receipt command set does not match plan"]
    toolchain = toolchain_fingerprint(repo_root)
    policy = _runner_policy_digest()
    if receipt.get("toolchain_fingerprint") != toolchain:
        findings.append("toolchain fingerprint changed after execution")
    if receipt.get("runner_policy") != policy:
        findings.append("runner policy changed after execution")
    for spec in specs:
        row = by_id[spec.proof_id]
        if row.get("status") not in {"passed", "reused"}:
            findings.append(f"proof {spec.proof_id} did not pass")
            continue
        if not row.get("leg_key"):
            continue
        inputs = leg_key.resolve_leg_inputs(
            repo_root,
            command=spec.command,
            cwd=spec.cwd,
            declared=spec.inputs,
            requires_test_database=spec.requires_test_database,
            config=config,
        )
        _, context_fp = _env_fingerprint(spec)
        expected = leg_key.compose_leg_key(
            command=spec.command,
            cwd=spec.cwd,
            timeout_seconds=spec.timeout_seconds,
            context_fingerprint=context_fp,
            toolchain_fingerprint=toolchain,
            runner_policy=policy,
            inputs=inputs,
            db_template_key=db_template_key,
            db_server=db_server,
            config=config,
        )
        if row.get("leg_key") != expected:
            findings.append(f"proof {spec.proof_id} closure inputs drifted since receipt was recorded")
    return findings
