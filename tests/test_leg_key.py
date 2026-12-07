"""Content-addressed AST import-closure, data-closure, shell lexing, and fail-closed reuse tests."""

from __future__ import annotations

import os
import stat
import subprocess
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

from proof_closure_pin import leg_key
from proof_closure_pin.leg_key import (
    command_targets,
    django_closure_config,
    input_merkle,
    python_import_closure,
    resolve_leg_inputs,
)

DJANGO_CFG = django_closure_config(backend_dir="backend", settings_pkg="app", frontend_dir="frontend")


def _git_repo(root: Path, files: dict[str, str]) -> Path:
    repo = root / "repo"
    repo.mkdir()
    subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
    for relative, text in files.items():
        path = repo / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=repo, check=True)
    return repo


PACKAGE = {
    "pkg/__init__.py": "",
    "pkg/a.py": "from . import b\nfrom .sub import c\n",
    "pkg/b.py": "import pkg.d\n",
    "pkg/d.py": "",
    "pkg/sub/__init__.py": "",
    "pkg/sub/c.py": "",
    "pkg/unrelated.py": "",
    "tests/test_a.py": "from pkg import a\n",
}


class ImportClosureTests(unittest.TestCase):
    def test_closure_follows_absolute_relative_and_package_imports(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = _git_repo(Path(tmp), PACKAGE)
            closure = python_import_closure(repo, seed_files=["tests/test_a.py"])
            self.assertEqual(
                set(closure),
                {
                    "tests/test_a.py",
                    "pkg/__init__.py",
                    "pkg/a.py",
                    "pkg/b.py",
                    "pkg/d.py",
                    "pkg/sub/__init__.py",
                    "pkg/sub/c.py",
                },
            )

    def test_backend_root_resolves_django_style_imports(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = _git_repo(
                Path(tmp),
                {
                    "backend/billing/__init__.py": "",
                    "backend/billing/models.py": "",
                    "backend/billing/tests/test_m.py": "from billing.models import X\n",
                },
            )
            closure = python_import_closure(
                repo, seed_files=["backend/billing/tests/test_m.py"], config=DJANGO_CFG
            )
            self.assertIn("backend/billing/models.py", closure)
            self.assertIn("backend/billing/__init__.py", closure)

    def test_import_module_string_literal_is_followed(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = _git_repo(
                Path(tmp),
                {
                    **PACKAGE,
                    "tests/test_dyn.py": "import importlib\nimportlib.import_module('pkg.d')\n",
                },
            )
            closure = python_import_closure(repo, seed_files=["tests/test_dyn.py"])
            self.assertIn("pkg/d.py", closure)
            self.assertNotIn("pkg/a.py", closure)

    def test_unparseable_file_is_still_bound_by_content(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = _git_repo(Path(tmp), {"tests/test_bad.py": "def (:\n"})
            self.assertEqual(
                python_import_closure(repo, seed_files=["tests/test_bad.py"]),
                ("tests/test_bad.py",),
            )

    def test_extensionless_python_script_closure_is_followed(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = _git_repo(
                Path(tmp),
                {
                    **PACKAGE,
                    "scripts/tool": "#!/usr/bin/env python3\nfrom pkg import a\n",
                    "scripts/sibling": "#!/usr/bin/env python3\nimport helper\n",
                    "scripts/helper.py": "",
                    "scripts/run": "#!/bin/sh\necho hi\n",
                },
            )
            closure = python_import_closure(repo, seed_files=["scripts/tool"])
            self.assertTrue({"scripts/tool", "pkg/a.py", "pkg/d.py", "pkg/sub/c.py"} <= set(closure))
            self.assertIn(
                "scripts/helper.py",
                python_import_closure(repo, seed_files=["scripts/sibling"], script_dirs=["scripts"]),
            )
            self.assertEqual(python_import_closure(repo, seed_files=["scripts/run"]), ())
            inputs = resolve_leg_inputs(repo, command="python3 scripts/tool check", cwd=".")
            self.assertEqual(inputs.basis, "python_import_closure")
            self.assertIn("pkg/d.py", inputs.files)
            (repo / "pkg/d.py").write_text("X = 1\n", encoding="utf-8")
            again = resolve_leg_inputs(repo, command="python3 scripts/tool check", cwd=".")
            self.assertNotEqual(inputs.merkle, again.merkle)


class CommandTargetTests(unittest.TestCase):
    def test_cd_prefix_sets_cwd_and_pytest_node_ids_resolve(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = _git_repo(Path(tmp), {"backend/billing/tests/test_m.py": ""})
            targets = command_targets(
                repo, "cd backend && python -m pytest billing/tests/test_m.py::TestM -q", config=DJANGO_CFG
            )
            self.assertEqual(targets.repo_files, ("backend/billing/tests/test_m.py",))
            self.assertEqual(targets.modules, ())

    def test_dotted_modules_and_inline_sources_are_seeds(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = _git_repo(Path(tmp), PACKAGE)
            self.assertEqual(
                command_targets(repo, "python3 -m unittest pkg.tests.test_x -v").modules,
                ("pkg.tests.test_x",),
            )
            self.assertEqual(
                command_targets(repo, "python3 -B -c 'from pkg import a'").inline_sources,
                ("from pkg import a",),
            )

    def test_named_directory_expands_to_its_visible_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = _git_repo(Path(tmp), PACKAGE)
            targets = command_targets(repo, "python3 -m pytest pkg")
            self.assertIn("pkg/sub/c.py", targets.repo_files)
            self.assertNotIn("tests/test_a.py", targets.repo_files)

    def test_external_script_is_hashed_and_its_text_is_returned(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = _git_repo(root, PACKAGE)
            script = root / "outside" / "run.sh"
            script.parent.mkdir()
            script.write_text("docker compose exec backend-tests pytest\n", encoding="utf-8")
            command = f"bash {script}"
            first = resolve_leg_inputs(repo, command=command, cwd=".", declared=("pkg/a.py",))
            self.assertIn("docker compose", first.script_text)
            script.write_text("docker compose exec backend-tests pytest -x\n", encoding="utf-8")
            second = resolve_leg_inputs(repo, command=command, cwd=".", declared=("pkg/a.py",))
            self.assertNotEqual(first.command_source, second.command_source)

    def test_unspaced_separators_do_not_glue_a_module_onto_the_next_segment(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = _git_repo(Path(tmp), PACKAGE)
            cases = {
                "python3 -m pkg.a;python3 -m pkg.d": ("pkg.a", "pkg.d"),
                "python3 -m pkg.a&&python3 -m pkg.d": ("pkg.a", "pkg.d"),
                "python3 -m pkg.a|python3 -m pkg.d": ("pkg.a", "pkg.d"),
            }
            for command, expected in cases.items():
                with self.subTest(command=command):
                    self.assertEqual(command_targets(repo, command).modules, expected)

    def test_unspaced_redirect_does_not_glue_onto_the_file_it_follows(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = _git_repo(Path(tmp), PACKAGE)
            targets = command_targets(repo, "python3 pkg/a.py>/dev/null; python3 -m pkg.d")
            self.assertIn("pkg/a.py", targets.repo_files)
            self.assertIn("pkg.d", targets.modules)

    def test_attached_dash_m_module_form_is_bound(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = _git_repo(Path(tmp), PACKAGE)
            self.assertEqual(command_targets(repo, "python3 -mpkg.a").modules, ("pkg.a",))

    def test_dash_c_is_inline_only_after_a_python_interpreter(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = _git_repo(Path(tmp), {**PACKAGE, "pytest.ini": "[pytest]\n"})
            python_targets = command_targets(repo, "python3 -B -c 'from pkg import a'")
            self.assertEqual(python_targets.inline_sources, ("from pkg import a",))
            pytest_targets = command_targets(repo, "pytest -c pytest.ini")
            self.assertEqual(pytest_targets.repo_files, ("pytest.ini",))
            self.assertEqual(pytest_targets.inline_sources, ())

    def test_mid_word_hash_does_not_truncate_the_rest_of_the_line(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = _git_repo(Path(tmp), PACKAGE)
            targets = command_targets(repo, "python3 -m pkg.a -k x#y; python3 -m pkg.d")
            self.assertEqual(targets.modules, ("pkg.a", "pkg.d"))

    def test_attached_dash_c_is_inline_when_it_is_the_interpreters_own(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = _git_repo(Path(tmp), PACKAGE)
            targets = command_targets(repo, "python3 -m pkg.a; python3 -c'import pkg.d'")
            self.assertEqual(targets.modules, ("pkg.a",))
            self.assertEqual(targets.inline_sources, ("import pkg.d",))
            inputs = resolve_leg_inputs(repo, command="python3 -c'import pkg.d'", cwd=".")
            self.assertIn("pkg/d.py", inputs.files)

    def test_dash_c_after_the_childs_own_mode_selector_binds_a_path(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = _git_repo(Path(tmp), {**PACKAGE, "pkg/config.ini": "[pytest]\n"})
            targets = command_targets(repo, "python3 -m pytest -c pkg/config.ini pkg")
            self.assertIn("pkg/config.ini", targets.repo_files)
            self.assertEqual(targets.inline_sources, ("pkg/config.ini",))

    def test_dash_c_binds_the_interpreters_body_past_an_assignment_or_option_value(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = _git_repo(Path(tmp), PACKAGE)
            for command in (
                "FOO=1 python3 -c 'import pkg.d'",
                "python3 -W ignore -c 'import pkg.d'",
                "python3 -X dev -c 'import pkg.d'",
                "python3 -Bc 'import pkg.d'",
            ):
                with self.subTest(command=command):
                    targets = command_targets(repo, command)
                    self.assertIn("import pkg.d", targets.inline_sources)
                    inputs = resolve_leg_inputs(repo, command=command, cwd=".")
                    self.assertIn("pkg/d.py", inputs.files)

    def test_attached_dash_m_survives_a_leading_c_in_its_module_name(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = _git_repo(
                Path(tmp),
                {
                    **PACKAGE,
                    "cpkg/__init__.py": "",
                    "cpkg/mod.py": "",
                    "scripts/__init__.py": "",
                    "scripts/check_contracts.py": "",
                },
            )
            cases = {
                "python3 -mcpkg.mod": ("cpkg.mod",),
                "python3 -m pkg.a; python3 -mcpkg.mod": ("cpkg.mod", "pkg.a"),
                "python3 -mscripts.check_contracts": ("scripts.check_contracts",),
            }
            for command, expected_modules in cases.items():
                with self.subTest(command=command):
                    targets = command_targets(repo, command)
                    for module in expected_modules:
                        self.assertIn(module, targets.modules)
                    inputs = resolve_leg_inputs(repo, command=command, cwd=".")
                    self.assertIn("cpkg/mod.py" if "cpkg" in command else "scripts/check_contracts.py", inputs.files)

    def test_dash_x_option_value_with_a_c_still_binds_after_the_c_cluster_fix(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = _git_repo(Path(tmp), {"pycache_dir/marker.txt": "x"})
            targets = command_targets(repo, "python3 -Xpycache_prefix=pycache_dir -c 'print(1)'")
            self.assertIn("pycache_dir/marker.txt", targets.repo_files)

    def test_a_short_flag_cluster_ending_in_m_binds_its_module(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = _git_repo(Path(tmp), PACKAGE)
            for command in (
                "python3 -qmpkg.a",
                "python3 -Bm pkg.a",
                "python3 -Iqm pkg.a",
                "python3 -m pkg.b; python3 -qmpkg.a",
            ):
                with self.subTest(command=command):
                    self.assertIn("pkg.a", command_targets(repo, command).modules)


class InputSetTests(unittest.TestCase):
    FILES = {
        **PACKAGE,
        "conftest.py": "",
        "backend/billing/__init__.py": "",
        "backend/billing/models.py": "",
        "backend/billing/migrations/0001_initial.py": "",
        "backend/other/__init__.py": "",
        "backend/other/models.py": "",
    }

    def test_forcing_set_binds_conftest_and_migrations_for_every_reusable_leg(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = _git_repo(Path(tmp), self.FILES)
            inputs = resolve_leg_inputs(repo, command="python3 -m unittest pkg.a", cwd=".", config=DJANGO_CFG)
            self.assertEqual(inputs.basis, "python_import_closure")
            self.assertIn("conftest.py", inputs.files)
            self.assertIn("backend/billing/migrations/0001_initial.py", inputs.files)
            (repo / "backend/billing/migrations/0001_initial.py").write_text("# edited\n", encoding="utf-8")
            again = resolve_leg_inputs(repo, command="python3 -m unittest pkg.a", cwd=".", config=DJANGO_CFG)
            self.assertNotEqual(inputs.merkle, again.merkle)

    def test_django_bootstrap_set_binds_every_app_only_for_backend_legs(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = _git_repo(Path(tmp), self.FILES)
            package_leg = resolve_leg_inputs(repo, command="python3 -m unittest pkg.a", cwd=".", config=DJANGO_CFG)
            self.assertNotIn("backend/other/models.py", package_leg.files)
            backend_leg = resolve_leg_inputs(
                repo, command="python3 -m unittest billing.models", cwd=".", config=DJANGO_CFG
            )
            self.assertIn("backend/other/models.py", backend_leg.files)
            database_leg = resolve_leg_inputs(
                repo,
                command="printf ok",
                cwd=".",
                declared=("pkg/a.py",),
                requires_test_database=True,
                config=DJANGO_CFG,
            )
            self.assertIn("backend/other/models.py", database_leg.files)

    def test_no_basis_when_the_leg_names_nothing_visible(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = _git_repo(Path(tmp), self.FILES)
            inputs = resolve_leg_inputs(repo, command="python3 -c 'print(1)'", cwd=".")
            self.assertEqual(inputs.basis, "none")
            self.assertEqual(inputs.files, ())

    def test_declared_inputs_alone_are_a_basis(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = _git_repo(Path(tmp), self.FILES)
            inputs = resolve_leg_inputs(repo, command="npx vitest run", cwd=".", declared=("pkg",))
            self.assertEqual(inputs.basis, "declared_inputs")
            self.assertIn("pkg/sub/c.py", inputs.files)

    def test_a_file_read_by_path_literal_is_bound_and_its_edit_reruns(self):
        pin_test = (
            "from pathlib import Path\n"
            "ROOT = Path(__file__).resolve().parents[1]\n"
            "MASTER = (ROOT / 'POLICY.md').read_text()\n"
            "COPY = (ROOT / '.agents' / 'prompts/coordinator.md').read_text()\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            repo = _git_repo(
                Path(tmp),
                {
                    "POLICY.md": "single owner proof execution\n",
                    ".agents/prompts/coordinator.md": "audited plan\n",
                    ".alt/prompts/coordinator.md": "audited plan\n",
                    "docs/unrelated.md": "not named\n",
                    "checks/__init__.py": "",
                    "checks/test_pin.py": pin_test,
                },
            )
            command = "python3 -m unittest checks.test_pin"
            first = resolve_leg_inputs(repo, command=command, cwd=".")
            self.assertIn("POLICY.md", first.files)
            self.assertIn(".agents/prompts/coordinator.md", first.files)
            self.assertIn(".alt/prompts/coordinator.md", first.files)
            self.assertNotIn("docs/unrelated.md", first.files)
            (repo / "POLICY.md").write_text("changed policy\n", encoding="utf-8")
            second = resolve_leg_inputs(repo, command=command, cwd=".")
            self.assertNotEqual(first.merkle, second.merkle)

    def test_an_ignored_backend_env_change_reruns_the_leg(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = _git_repo(
                Path(tmp),
                {
                    ".gitignore": ".env\n.env.local\n",
                    "backend/billing/__init__.py": "",
                    "backend/billing/tests/test_m.py": "",
                },
            )
            command = "cd backend && python -m pytest billing/tests/test_m.py -q"

            def resolve():
                return resolve_leg_inputs(repo, command=command, cwd=".", config=DJANGO_CFG)

            absent = resolve()
            (repo / "backend/.env").write_text("DEBUG=1\n", encoding="utf-8")
            self.assertEqual(leg_key.git_visible(repo, ("backend/.env",)), ())
            present = resolve()
            self.assertIn("backend/.env", present.files)
            (repo / "backend/.env").write_text("DEBUG=0\n", encoding="utf-8")
            changed = resolve()
            (repo / "frontend").mkdir()
            (repo / "frontend/.env.local").write_text("VITE_API=http://127.0.0.1:8000\n", encoding="utf-8")
            frontend = resolve()
            self.assertIn("frontend/.env.local", frontend.files)
            self.assertEqual(len({absent.merkle, present.merkle, changed.merkle, frontend.merkle}), 4)


class MerkleTests(unittest.TestCase):
    def test_merkle_binds_path_content_exec_bit_and_absence_but_not_line_endings(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            target = repo / "a.py"
            target.write_bytes(b"A = 1\n")
            base = input_merkle(repo, ["a.py"])
            target.write_bytes(b"A = 1\r\n")
            self.assertEqual(base, input_merkle(repo, ["a.py"]))
            target.write_bytes(b"A = 2\n")
            changed = input_merkle(repo, ["a.py"])
            self.assertNotEqual(base, changed)
            if os.name != "nt":
                target.chmod(target.stat().st_mode | stat.S_IXUSR)
                self.assertNotEqual(changed, input_merkle(repo, ["a.py"]))
            target.unlink()
            self.assertNotEqual(changed, input_merkle(repo, ["a.py"]))
            self.assertNotEqual(input_merkle(repo, ["a.py"]), input_merkle(repo, ["b.py"]))


def _inputs(**overrides) -> leg_key.LegInputs:
    base = leg_key.LegInputs(
        files=("pkg/a.py",),
        basis="python_import_closure",
        merkle="0" * 64,
        command_source="1" * 64,
        script_text="",
    )
    return replace(base, **overrides)


def _reason(command: str, **overrides) -> str:
    arguments = dict(
        command=command,
        script_text="",
        allowed_environment=("HOME", "PATH"),
        declared_environment=(),
        secret_markers=("TOKEN", "SECRET"),
        do_not_cache=False,
        requires_test_database=False,
        db_template_key="",
        inputs=_inputs(),
        closure_complete=False,
    )
    arguments.update(overrides)
    return leg_key.leg_reuse_block_reason(**arguments)


class ReuseBlockTests(unittest.TestCase):
    def test_blocking_reasons_table(self):
        cases = [
            ("python3 -m unittest pkg.a", ""),
            ("python3 $HOME/tool.py", ""),
            ("gh pr list", "external_authority"),
            ("npx playwright test", "external_authority"),
            ("npm ci", "external_authority"),
            ("npm i lodash", "external_authority"),
            ("yarn i", "external_authority"),
            ("yarn", "external_authority"),
            ("yarn add lodash", "external_authority"),
            ("cd frontend && yarn && npm test", "external_authority"),
            ("git fetch origin", "external_authority"),
            ("curl -s https://example.com", "external_authority"),
            ("docker compose --profile test exec -T backend-tests python -m pytest x", "ambient_container"),
            ("CID=abc docker exec $CID pytest", "ambient_container"),
            ("psql -c 'select 1'", "ambient_database"),
            ("python backend/manage.py test billing", "ambient_database"),
            ("DATABASE_URL=postgres://x python -m pytest", "ambient_database"),
            ("python -m pytest --reuse-db backend/billing", "ambient_database"),
            ("true;TEST_DATABASE_URL=postgresql://h/x python -m pytest x", "ambient_database"),
            ("cd backend&&DATABASE_URL=x python -m pytest x", "ambient_database"),
            ("true&&APP_DATABASE_URL=x python -m pytest x", "ambient_database"),
            ("CID=$(cat id) python -m unittest x.y", "shell_substitution"),
            ("python -m unittest $SOME_SETTING.y", "undeclared_environment:SOME_SETTING"),
            ("docker-compose exec -T backend pytest x", "ambient_container"),
            ("podman-compose run x", "ambient_container"),
            ("pip install -r requirements.txt && python -m pytest x", "external_authority"),
            ("python -m pip3 install foo", "external_authority"),
            ("uv pip install foo", "external_authority"),
            ("uv sync", "external_authority"),
            ("poetry install", "external_authority"),
            ("conda install numpy", "external_authority"),
            ("brew install jq", "external_authority"),
            ("git -C . fetch origin", "external_authority"),
            ("git submodule update --init", "external_authority"),
            ("git ls-remote origin", "external_authority"),
            ("scp build.tar host:", "external_authority"),
            ("python3 -m unittest tests.test_uv_sync", ""),
        ]
        for command, expected in cases:
            with self.subTest(command=command):
                self.assertEqual(_reason(command), expected)

    def test_npm_yarn_install_blocks_even_with_closure_complete(self):
        for command in ("npm i lodash", "yarn i", "yarn", "yarn add lodash"):
            with self.subTest(command=command):
                self.assertEqual(_reason(command, closure_complete=True), "external_authority")
        self.assertEqual(_reason("yarn build", closure_complete=True), "")

    def test_declared_flags_environment_and_inputs(self):
        self.assertEqual(_reason("python3 -m unittest pkg.a", do_not_cache=True), "do_not_cache")
        self.assertEqual(
            _reason(
                "python3 -m unittest pkg.a",
                declared_environment=("API_TOKEN",),
                allowed_environment=("API_TOKEN",),
            ),
            "secret_environment",
        )
        self.assertEqual(_reason("true", inputs=_inputs(basis="none")), "no_inputs")
        self.assertEqual(_reason("printf ok", requires_test_database=True), "db_template_unkeyed")
        declared = _inputs(basis="declared_inputs")
        self.assertEqual(_reason("npx vitest run", inputs=declared), "inputs_unattested")
        self.assertEqual(_reason("npx vitest run", inputs=declared, closure_complete=True), "")

    def test_a_keyed_template_waives_only_the_database_category(self):
        keyed = dict(requires_test_database=True, db_template_key="k" * 64)
        for command in (
            "python backend/manage.py test billing",
            "python backend/manage.py test billing --keepdb",
            "python -m pytest --reuse-db backend/billing",
        ):
            with self.subTest(command=command):
                self.assertEqual(_reason(command, **keyed), "")
        for command in (
            "DATABASE_URL=postgresql://h/app python -m pytest x",
            "TEST_DATABASE_URL=postgresql://h/x python -m pytest x",
            "psql -c 'select 1' && python -m pytest x",
            "pg_dump app > dump.sql",
            "pg_restore -d run_x dump",
            "redis-cli flushall && python -m pytest x",
            "true;TEST_DATABASE_URL=postgresql://h/x python -m pytest x",
            "cd backend&&DATABASE_URL=x python -m pytest x",
        ):
            with self.subTest(command=command):
                self.assertEqual(_reason(command, **keyed), "ambient_database")
        self.assertEqual(_reason("docker exec x python manage.py test", **keyed), "ambient_container")

    def test_shell_script_named_by_the_command_is_scanned(self):
        self.assertEqual(
            _reason("bash run.sh", script_text="docker compose exec backend pytest\n"),
            "ambient_container",
        )
        self.assertEqual(_reason("bash run.sh", script_text='ROOT="$(pwd)"\n'), "inputs_unattested")
        self.assertEqual(
            _reason("bash run.sh", script_text='ROOT="$(pwd)"\n', closure_complete=True),
            "",
        )

    def test_a_python_segment_does_not_attest_a_chained_non_python_tool(self):
        command = (
            "python3.13 -m tools.design_contract && cd frontend && "
            "npx vitest run src/design/component.test.tsx"
        )
        with tempfile.TemporaryDirectory() as tmp:
            repo = _git_repo(
                Path(tmp),
                {
                    "tools/__init__.py": "",
                    "tools/design_contract.py": "",
                    "frontend/src/design/component.test.tsx": "import { Button } from './Button'\n",
                    "frontend/src/design/Button.tsx": "export const Button = 1\n",
                },
            )
            inputs = resolve_leg_inputs(repo, command=command, cwd=".")
        self.assertEqual(inputs.basis, "python_import_closure")
        self.assertNotIn("frontend/src/design/Button.tsx", inputs.files)
        self.assertEqual(leg_key.unfollowed_programs(command), ("npx",))
        self.assertEqual(_reason(command, inputs=inputs), "inputs_unattested")
        self.assertEqual(_reason(command, inputs=inputs, closure_complete=True), "")
        for ok_cmd in (
            "python3 -m unittest pkg.a",
            "/repo/.venv/bin/python -m unittest tests.test_locks",
            "cd backend && FOO=1 python3.11 -m pytest billing -q 2>&1",
            "export A=1; true && echo ok | python -m unittest pkg.a > out.txt",
        ):
            with self.subTest(command=ok_cmd):
                self.assertEqual(leg_key.unfollowed_programs(ok_cmd), ())
                self.assertEqual(_reason(ok_cmd), "")
        for bad_cmd, programs in (
            ("python3 -m unittest pkg.a; node x.js", ("node",)),
            ("python3 x.py|tsc --noEmit", ("tsc",)),
            ("cd frontend && npm test && make lint", ("npm", "make")),
            ("(sh run.sh)", ("sh",)),
            ("python3 -c 'unterminated", ("<unparseable>",)),
        ):
            with self.subTest(command=bad_cmd):
                self.assertEqual(leg_key.unfollowed_programs(bad_cmd), programs)
                self.assertEqual(_reason(bad_cmd), "inputs_unattested")


class LegKeyTests(unittest.TestCase):
    BASE = dict(
        command="python3 -m unittest pkg.a",
        cwd=".",
        timeout_seconds=1200.0,
        context_fingerprint="c" * 64,
        toolchain_fingerprint="t" * 64,
        runner_policy="r" * 64,
        db_template_key="",
        db_server="",
    )

    def test_key_is_stable_and_every_bound_field_changes_it(self):
        base = {**self.BASE, "inputs": _inputs()}
        key = leg_key.compose_leg_key(**base)
        self.assertRegex(key, r"^[0-9a-f]{64}$")
        self.assertEqual(key, leg_key.compose_leg_key(**base))
        for field, value in (
            ("command", "python3 -m unittest pkg.b"),
            ("cwd", "backend"),
            ("timeout_seconds", 60.0),
            ("context_fingerprint", "d" * 64),
            ("toolchain_fingerprint", "u" * 64),
            ("runner_policy", "s" * 64),
            ("inputs", _inputs(merkle="2" * 64)),
            ("inputs", _inputs(command_source="3" * 64)),
            ("inputs", _inputs(basis="declared_inputs")),
            ("db_template_key", "k" * 64),
            ("db_server", "s" * 64),
        ):
            with self.subTest(field=field, value=value):
                self.assertNotEqual(key, leg_key.compose_leg_key(**{**base, field: value}))

    def test_leg_receipts_live_in_the_common_dir_shared_by_worktrees(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = _git_repo(root, {"a.py": ""})
            subprocess.run(
                ["git", "-c", "user.email=p@example.com", "-c", "user.name=P", "commit", "-qm", "base"],
                cwd=repo,
                check=True,
            )
            subprocess.run(["git", "worktree", "add", "-q", "-b", "wt", str(root / "wt")], cwd=repo, check=True)
            main_path = leg_key.default_leg_receipt_path(repo)
            self.assertEqual(main_path.name, leg_key.LEG_RECEIPT_FILENAME)
            self.assertEqual(main_path.resolve(), leg_key.default_leg_receipt_path(root / "wt").resolve())
