# proof-closure-pin

**Pure-stdlib content-addressed AST import-closure cache keys and transitive statement-level symbol pinning against trusted `main`.**
It computes Bazel-style Merkle keys over Python imports, dynamic string imports, data-file literals, and schema migrations while failing closed on unattested shell tools, and it blocks adversarial pull-request tampering in shared evaluation files before any candidate code is imported.

[![CI](https://github.com/MarkLernReBar/proof-closure-pin/actions/workflows/ci.yml/badge.svg)](https://github.com/MarkLernReBar/proof-closure-pin/actions/workflows/ci.yml)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/downloads/)
[![Tests](https://img.shields.io/badge/tests-73%20passed%20(86%20subtests)-brightgreen.svg)](#verify-in-30-seconds)
[![Dependencies](https://img.shields.io/badge/deps-stdlib%20only-brightgreen.svg)](pyproject.toml)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

## Why standard approaches break

| Failure mode | What naive setups do | What proof-closure-pin guarantees mechanically |
| --- | --- | --- |
| Stale test cache hits on hidden reads | File-glob caches miss dynamic `importlib.import_module("...")` calls, data files opened by string path (`rubric.yaml`), or gitignored `.env` edits. | `resolve_leg_inputs()` walks Python ASTs across direct imports, string-literal dynamic imports, data-file path and basename literals, forcing pathspecs, and runtime `.env` files to build one SHA-256 Merkle key. |
| False cache hits on mixed shell pipelines | Caching a compound command like `python3 -m pytest && npx vitest` trusts Python imports to vouch for TypeScript reads. | `unfollowed_programs()` tokenizes shell segments with strict operator separation and fails closed with `inputs_unattested` unless the caller explicitly attests `closure_complete=True`. External network and package-install commands always block caching. |
| Eval tampering hidden in shared test files | Allowing pull requests to add unit tests in a file that also defines evaluation helpers lets an agent sneak in `globals().update()`, star imports, or eager default-argument side effects. | `assert_pinned_statement_surface()` parses trusted `main` and candidate ASTs without executing candidate code, requires byte-identical transitive dependencies for pinned symbols, and admits only provably import-inert statements outside that closure. |
| Silent schema drift on edited migrations | Comparing migration filename sets misses in-place edits to an existing migration file or a helper imported inside `forwards()`. | `schema_key.compute_key()` hashes every `.py` and `.sql` migration file (LF-normalized), one-hop first-party AST imports inside migrations, support inputs, database major version, and extensions. |
| Corrupt cache files and zombie timeouts | Parallel runs race on receipt JSON writes, and `subprocess.run(timeout=...)` leaves `SIGTERM`-resistant grandchildren running. | `ValidationReceiptStore` serializes writes via cross-platform `InterProcessFileLock` and `fsync` atomic replacement, while `runner.py` isolates each command in its own process group and reaps the full tree on timeout. |

## Verify in 30 seconds

Install the package (zero third-party runtime dependencies):

```sh
python3 -m pip install -e ".[dev]"
```

Run the test suite (73 test functions, 86 subtests, zero network calls):

```sh
PYTHONPATH=src pytest -q
```

Run the offline demonstration of AST closure caching, `inputs_unattested` fail-closed guards, and adversarial PR symbol-pinning rejection:

```sh
PYTHONPATH=src python3 examples/demo.py
```

Observed output from `examples/demo.py`:

```text
== 1. Content-addressed AST import & data closure ==
  Traced files (5): ['config/rubric.yaml', 'src/scorer/__init__.py', 'src/scorer/loader.py', 'src/scorer/rubric.py', 'tests/test_scorer.py']
  Initial leg key: 3292433c1ac53275...
  After unrelated edit: key unchanged = True
  After rubric.yaml edit: key invalidated = True (588fb4f3c17a4c9c...)
  Chained non-Python tool reuse block: inputs_unattested

== 2. Transitive statement-level AST symbol pinning ==
  Inert test addition ADMITTED (pinned=(('THRESHOLD',), ('eval_gate',), ('json',)), inert=2)
  REJECTED [globals().update() tamper]: eval_suite.py changes an executable module-level statement outside the pinned capture surface
  REJECTED [star import smuggling]: star imports cannot be pinned
  REJECTED [eager default-arg side effect]: eval_suite.py changes an executable module-level statement outside the pinned capture surface
  REJECTED [pinned helper body edit]: eval_suite.py does not pin the same module-level statements: missing THRESHOLD

All proof-closure-pin guarantees verified offline.
```

## Architecture

```mermaid
flowchart LR
  C["Shell command + repo tree"] --> T["leg_key.command_targets (shell lexer & flag clusters)"]
  T --> AST["leg_key.python_import_closure + data_references"]
  AST --> G["leg_key.leg_reuse_block_reason (fail-closed guard)"]
  G --> K["leg_key.compose_leg_key (SHA-256 action key)"]
  K --> S["receipts.ValidationReceiptStore (flock + fsync JSON)"]
  M["Trusted main vs candidate .py"] --> P["symbol_pin.assert_pinned_statement_surface"]
  P --> V["Transitive byte-pin + import-inert filter"]
  MIG["Migrations + support files"] --> SK["schema_key.compute_key (one-hop AST + additive parent)"]
```

## Core mechanics

### Content-addressed AST closure keys (`proof_closure_pin.leg_key`)

Inspect any validation command from the CLI:

```sh
proof-closure-pin closure "python3 -m pytest tests/test_scorer.py" --repo-root . --strict
```

`ClosureConfig` parameterizes Python module roots, data reference roots, forcing pathspecs (`conftest.py`, `pyproject.toml`), and framework bootstrap pathspecs. Call `django_closure_config(backend_dir="backend", settings_pkg="app")` for Django monorepos where `models.py`, `apps.py`, `signals.py`, and migrations load implicitly at startup.

Reuse blocks fail closed with explicit reason codes:

1. `external_authority` for `curl`, `wget`, `gh`, `aws`, `ssh`, `scp`, `playwright`, `selenium`, `pip install`, `uv sync`, `npm ci`, `npm i`, `yarn`, or remote `git` commands.
2. `ambient_container` for `docker`, `docker-compose`, `podman`, or `kubectl`.
3. `ambient_database` for `psql`, `pg_dump`, `pg_restore`, `redis-cli`, inline `*DATABASE_URL=` assignments, or unkeyed `manage.py` and `--reuse-db` commands.
4. `shell_substitution` for `$(...)` or backtick interpolation, and `undeclared_environment:<VAR>` for undeclared environment references.
5. `inputs_unattested` whenever the command has no traced Python closure or mixes Python with an unfollowed program (such as `npx`, `node`, `tsc`, or `bash`) without `closure_complete=True`.

### Transitive statement-level AST symbol pinning (`proof_closure_pin.symbol_pin`)

Verify that a candidate branch file did not tamper with evaluation helpers relative to trusted `main`:

```sh
proof-closure-pin pin evals/test_suite.py --symbols eval_gate --git-ref main
```

Before importing any candidate module, `assert_pinned_statement_surface()` enforces four invariants:

1. Every declared symbol and every top-level statement it transitively references must match trusted `main` byte-for-byte.
2. Duplicate top-level definitions, shadowed references, star imports (top-level or nested inside functions), `del`, destructuring assignments, and unmodelled top-level binding blocks (`if`, `for`, `with`, `match`, `try`, `type`) fail closed.
3. Outside the pinned closure, only provably import-inert statements may drift: `pass`, string docstrings, and plain functions without default arguments, without eager annotations (unless `from __future__ import annotations` is pinned), without `__getattr__` or `__dir__`, and carrying only decorators built from attribute chains over byte-pinned names with constant arguments.
4. Every other module-level statement is rigid and must byte-match trusted `main`, blocking `globals().update()`, top-level helper calls, and injected imports.

### Content-addressed schema template keys (`proof_closure_pin.schema_key`)

Compute a PostgreSQL-safe template name (`<=63` characters) over migration files, one-hop first-party imports inside migration functions, support files, server major version, and extension versions:

```sh
proof-closure-pin schema-key --repo-root . --project-dir backend --settings-module app.settings
```

`additive_parent()` selects the largest previously built template whose migrations form a byte-identical strict subset under matching support inputs, server version, and environment so incremental migrations clone instead of rebuilding from scratch.

## License

MIT. See [LICENSE](LICENSE).

<!-- PORTFOLIO_STACK_START -->
## Part of the Proof-Carrying Agents stack

This repository belongs to **Layer 5. Agentic software governance, release gates, and CI security** in Mark Lerner's open-source [Proof-Carrying Agents portfolio](https://github.com/MarkLernReBar). Every repository replaces prompt guesswork with a mechanical check you can verify offline.

| Repository | Mechanical guarantee |
| --- | --- |
| [phactory](https://github.com/MarkLernReBar/phactory) | Git-native agent ownership compiler, SHA-256 review packets, exact-head merge-queue finalizer, and behavioral-claims conflict guard |
| [jsx-ui-contract-guard](https://github.com/MarkLernReBar/jsx-ui-contract-guard) | Zero-browser TypeScript AST CI gate banning inert React buttons, raw visual tokens, and design-system drift with downward-only ratchets |
| [deliverable-release-gate](https://github.com/MarkLernReBar/deliverable-release-gate) | Fail-closed release harness proving HTML-to-workbook metric parity, citation completeness, SHA-256 sealing, and formula-safe XLSX export |
| [arch-check](https://github.com/MarkLernReBar/arch-check) | Executable AST tier boundaries, singular-authority owner gates, claim-verified YAML docs, and silent-exception baselines |
| **proof-closure-pin** (this repo) | Stdlib AST import-closure test caching and adversarial PR eval-tamper pinning |
| [pg-rls-shield](https://github.com/MarkLernReBar/pg-rls-shield) | PostgreSQL RLS SQL tripwire, 6 AST multi-DB/migration gates, tri-state Supavisor manager, and DDL auto-RLS event triggers |
| [devflow-agent-factory](https://github.com/MarkLernReBar/devflow-agent-factory) | Multi-IDE agent pack projector (Cursor, Claude, Codex, OpenCode) and YAML model router |

Explore all 6 layers and the complete 50-repository architecture map on the [MarkLernReBar profile](https://github.com/MarkLernReBar).
<!-- PORTFOLIO_STACK_END -->
