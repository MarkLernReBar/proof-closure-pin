"""Content-addressed AST import-closure cache keys and statement-level symbol pinning.

Pure Python standard library toolkit for reproducible proof caching and anti-tampering
eval verification:

* ``leg_key`` traces static Python imports, ``importlib.import_module`` string literals,
  data-file path/basename references, ignored ``.env`` configs, and shell command targets,
  failing closed on unattested shell segments (``inputs_unattested``) or stateful tools.
* ``symbol_pin`` proves that candidate branch edits preserve a trusted ``main``
  statement closure byte-for-byte while rejecting ``globals().update()``, star imports,
  eager default arguments, and shadow bindings, admitting only import-inert additions.
* ``schema_key`` computes content-addressed database schema template digests across
  migration files, one-hop first-party migration imports, support files, and server metadata.
* ``receipts`` and ``runner`` persist crash-safe locked validation receipts and execute
  bounded, parallel-capable proof plans with exact cache reuse.
"""

from __future__ import annotations

from proof_closure_pin.hashing import repository_bytes, sha256_file
from proof_closure_pin.leg_key import (
    ClosureConfig,
    CommandTargets,
    LegInputs,
    LegKeyError,
    command_targets,
    compose_leg_key,
    data_references,
    default_leg_receipt_path,
    django_closure_config,
    git_visible,
    input_merkle,
    leg_reuse_block_reason,
    python_import_closure,
    resolve_leg_inputs,
    unfollowed_programs,
)
from proof_closure_pin.locks import InterProcessFileLock, LockTimeoutError
from proof_closure_pin.receipts import (
    ValidationReceiptStore,
    default_receipt_path,
    receipt_key,
    toolchain_fingerprint,
)
from proof_closure_pin.runner import (
    ProofPlanError,
    ProofSpec,
    TimedOutProcess,
    load_proof_plan,
    run_proof_plan,
    validate_proof_receipt,
)
from proof_closure_pin.schema_key import (
    SchemaKey,
    SchemaTarget,
    additive_parent,
    compute_key,
    declared_migrations,
    manifest_text,
    migration_drift,
    parse_manifest,
    server_digest,
    touched_manifest_text,
)
from proof_closure_pin.symbol_pin import (
    PinReport,
    ProofSymbolPinningError,
    assert_pinned_statement_surface,
    inspect_statement_surface,
    verify_git_file_pin,
)

__version__ = "0.1.0"

__all__ = [
    "ClosureConfig",
    "CommandTargets",
    "InterProcessFileLock",
    "LegInputs",
    "LegKeyError",
    "LockTimeoutError",
    "PinReport",
    "ProofPlanError",
    "ProofSpec",
    "ProofSymbolPinningError",
    "SchemaKey",
    "SchemaTarget",
    "TimedOutProcess",
    "ValidationReceiptStore",
    "__version__",
    "additive_parent",
    "assert_pinned_statement_surface",
    "command_targets",
    "compose_leg_key",
    "compute_key",
    "data_references",
    "declared_migrations",
    "default_leg_receipt_path",
    "default_receipt_path",
    "django_closure_config",
    "git_visible",
    "input_merkle",
    "inspect_statement_surface",
    "leg_reuse_block_reason",
    "load_proof_plan",
    "manifest_text",
    "migration_drift",
    "parse_manifest",
    "python_import_closure",
    "receipt_key",
    "repository_bytes",
    "resolve_leg_inputs",
    "run_proof_plan",
    "server_digest",
    "sha256_file",
    "toolchain_fingerprint",
    "touched_manifest_text",
    "unfollowed_programs",
    "validate_proof_receipt",
    "verify_git_file_pin",
]
