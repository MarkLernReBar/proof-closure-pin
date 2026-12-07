"""Content-addressed schema template key tests (pure stdlib, no DB, no Django)."""

from __future__ import annotations

import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from proof_closure_pin import schema_key as keys
from proof_closure_pin.schema_key import SchemaTarget

TARGET = SchemaTarget(
    name="backend",
    abbrev="be",
    project_dir="backend",
    settings_module="app.settings",
    support_inputs=("backend/app/settings.py",),
    env_keys=("DJANGO_SETTINGS_MODULE", "TENANT_DB_ROUTING_ENABLED"),
)
SERVER = keys.server_digest(15, [("pg_trgm", "1.6"), ("vector", "0.8.0")])


def write(root: Path, relative: str, content: bytes) -> Path:
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(content)
    return path


class FixtureCase(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        write(self.root, "backend/app/settings.py", b"DEBUG = False\n")
        write(self.root, "backend/users/__init__.py", b"")
        write(self.root, "backend/users/migrations/__init__.py", b"")
        write(self.root, "backend/users/migrations/0001_initial.py", b"# users 1\n")
        write(self.root, "backend/users/migrations/0002_add_flag.py", b"# users 2\n")
        write(self.root, "backend/billing/migrations/0001_initial.py", b"# billing 1\n")

    def key(self, environ=None, server=SERVER):
        return keys.compute_key(self.root, TARGET, server=server, environ=environ or {})


class SchemaKeyTests(FixtureCase):
    def test_the_key_is_stable_when_nothing_changes(self):
        self.assertEqual(self.key().template_name, self.key().template_name)

    def test_in_place_edit_changes_the_template_name(self):
        before = self.key()
        write(self.root, "backend/users/migrations/0002_add_flag.py", b"# users 2 edited\n")
        after = self.key()
        self.assertEqual(set(before.migrations), set(after.migrations))
        self.assertNotEqual(before.template_name, after.template_name)

    def test_line_endings_do_not_change_the_key(self):
        before = self.key()
        write(self.root, "backend/users/migrations/0002_add_flag.py", b"# users 2\r\n")
        self.assertEqual(before.template_name, self.key().template_name)

    def test_loader_ignored_files_and_pycache_are_not_inputs(self):
        before = self.key()
        write(self.root, "backend/users/migrations/_scratch.py", b"x = 1\n")
        write(self.root, "backend/users/migrations/__pycache__/0001.cpython-311.pyc", b"\x00")
        self.assertEqual(before.template_name, self.key().template_name)

    def test_sql_file_under_migrations_is_an_input(self):
        before = self.key()
        write(self.root, "backend/users/migrations/sql/guard.sql", b"SELECT 1;\n")
        after = self.key()
        self.assertIn("users/sql/guard.sql", after.migrations)
        self.assertNotEqual(before.template_name, after.template_name)

    def test_function_level_first_party_import_is_hashed(self):
        write(self.root, "backend/tenancy/__init__.py", b"")
        write(self.root, "backend/tenancy/registry.py", b"PROFILES = ()\n")
        write(
            self.root,
            "backend/users/migrations/0003_seed.py",
            b"def forwards(apps, schema_editor):\n"
            b"    from tenancy.registry import PROFILES\n",
        )
        before = self.key()
        self.assertIn("backend/tenancy/registry.py", before.support)
        write(self.root, "backend/tenancy/registry.py", b"PROFILES = ('x',)\n")
        self.assertNotEqual(before.template_name, self.key().template_name)

    def test_module_level_import_of_a_models_package_is_hashed(self):
        write(self.root, "backend/billing/__init__.py", b"")
        write(self.root, "backend/billing/models/__init__.py", b"class M: pass\n")
        write(self.root, "backend/billing/migrations/0002_data.py", b"import billing.models\n")
        self.assertIn("backend/billing/models/__init__.py", self.key().support)

    def test_third_party_imports_are_not_inputs(self):
        write(
            self.root,
            "backend/users/migrations/0003_plain.py",
            b"from django.db import migrations\nimport uuid\n",
        )
        self.assertEqual(set(self.key().support), {"backend/app/settings.py"})

    def test_support_input_change_changes_the_key(self):
        before = self.key()
        write(self.root, "backend/app/settings.py", b"DEBUG = True\n")
        self.assertNotEqual(before.template_name, self.key().template_name)

    def test_a_missing_support_input_is_recorded_not_skipped(self):
        (self.root / "backend/app/settings.py").unlink()
        self.assertEqual(self.key().support["backend/app/settings.py"], "missing")

    def test_server_and_environment_are_part_of_the_key(self):
        base = self.key().template_name
        other_server = keys.server_digest(16, [("vector", "0.8.0")])
        self.assertNotEqual(base, self.key(server=other_server).template_name)
        routed = self.key(environ={"TENANT_DB_ROUTING_ENABLED": "true"})
        self.assertNotEqual(base, routed.template_name)

    def test_template_name_shape(self):
        name = self.key().template_name
        self.assertTrue(name.startswith("schema_tpl_be_"))
        self.assertLessEqual(len(name), 63)
        self.assertRegex(name, r"^[a-z0-9_]+$")

    def test_declared_migrations_exclude_sql_and_nested_files(self):
        declared = keys.declared_migrations(self.key().migrations)
        self.assertEqual(
            declared,
            {("users", "0001_initial"), ("users", "0002_add_flag"), ("billing", "0001_initial")},
        )


class ManifestAndParentTests(FixtureCase):
    def manifest_for(self, key):
        return keys.parse_manifest(keys.manifest_text(key, parent=None, built_at="t0", last_used="t0"))

    def test_manifest_round_trips_and_rejects_foreign(self):
        key = self.key()
        manifest = self.manifest_for(key)
        assert manifest is not None
        self.assertEqual(manifest["migrations"], key.migrations)
        self.assertEqual(manifest["support_digest"], key.support_digest)
        self.assertIsNone(keys.parse_manifest(None))
        self.assertIsNone(keys.parse_manifest("built by hand"))
        self.assertIsNone(keys.parse_manifest('{"schema_template_manifest": 999, "migrations": {}}'))
        touched = keys.parse_manifest(keys.touched_manifest_text(manifest, "t9"))
        assert touched is not None
        self.assertEqual(touched["last_used"], "t9")
        self.assertEqual(touched["built_at"], "t0")

    def test_additive_parent_selects_largest_byte_identical_strict_subset(self):
        first = self.key()
        write(self.root, "backend/users/migrations/0003_more.py", b"# users 3\n")
        second = self.key()
        write(self.root, "backend/users/migrations/0004_more.py", b"# users 4\n")
        newest = self.key()
        manifests = {
            first.template_name: self.manifest_for(first),
            second.template_name: self.manifest_for(second),
        }
        self.assertEqual(keys.additive_parent(newest, manifests), second.template_name)
        self.assertIsNone(keys.additive_parent(newest, {"schema_tpl_be_other": self.manifest_for(newest)}))

    def test_edited_older_migration_or_support_disqualifies_parent(self):
        old = self.key()
        write(self.root, "backend/users/migrations/0001_initial.py", b"# edited\n")
        write(self.root, "backend/users/migrations/0003_more.py", b"# users 3\n")
        self.assertIsNone(keys.additive_parent(self.key(), {old.template_name: self.manifest_for(old)}))


class DriftTests(unittest.TestCase):
    def test_drift_reports_both_directions_and_ignores_undeclared_apps(self):
        declared = {("users", "0001_initial"), ("users", "0002_add_flag")}
        recorded = {("users", "0001_initial"), ("users", "0009_ghost"), ("contenttypes", "0001_initial")}
        missing, unexpected = keys.migration_drift(declared, recorded)
        self.assertEqual(missing, (("users", "0002_add_flag"),))
        self.assertEqual(unexpected, (("users", "0009_ghost"),))
