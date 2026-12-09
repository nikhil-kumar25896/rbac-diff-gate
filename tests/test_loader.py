import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from rbac_gate import loader


def role(name="viewer"):
    return {"kind": "Role", "apiVersion": loader.RBAC_API,
            "metadata": {"name": name, "namespace": "sample"}, "rules": []}


class SnapshotTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name)
        self.directory = self.base / "snapshot"
        self.directory.mkdir()

    def write(self, name, value):
        path = self.directory / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(value, encoding="utf-8")
        return path

    def test_empty_directory_and_missing_or_invalid_file(self):
        self.assertEqual(loader.load_snapshot(self.directory), [])
        for path in [self.base / "absent", self.write("note.txt", "text")]:
            with self.subTest(path=path), self.assertRaises(loader.InputError):
                loader.load_snapshot(path)

    def test_nested_lists_in_json_and_ignored_non_rbac(self):
        bundle = {"kind": "List", "apiVersion": "v1", "items": [
            {"kind": "Namespace", "apiVersion": "v1", "metadata": {"name": "sample"}},
            {"kind": "List", "apiVersion": "v1", "items": [role()]},
        ]}
        self.write("deep/nested/list.JSON", json.dumps(bundle))
        self.write("deep/description.txt", "free text")
        with patch.object(loader, "yaml", None):
            self.assertEqual(loader.load_snapshot(self.directory), [role()])

    def test_typed_rbac_list_inherits_type_and_checks_conflicts(self):
        bundle = {"kind": "RoleList", "apiVersion": loader.RBAC_API, "items": [
            {"metadata": {"name": "viewer", "namespace": "sample"}, "rules": []}, role("second")
        ]}
        file = self.write("bundle.json", json.dumps(bundle))
        self.assertEqual(loader.load_snapshot(file), [role(), role("second")])
        bundle["items"][0]["kind"] = "ClusterRole"
        file.write_text(json.dumps(bundle))
        with self.assertRaisesRegex(loader.InputError, "mismatching item"):
            loader.load_snapshot(file)

    def test_workload_lists_validate_each_item_type(self):
        bundle = {"kind": "PodList", "apiVersion": "v1", "items": [{"metadata": {"name": "sample"}}]}
        file = self.write("pods.json", json.dumps(bundle))
        self.assertEqual(loader.load_snapshot(file), [])
        for item in (role(), {"kind": "List", "apiVersion": "v1", "items": [role()]}):
            bundle["items"] = [item]
            file.write_text(json.dumps(bundle))
            with self.assertRaisesRegex(loader.InputError, "mismatching item"):
                loader.load_snapshot(file)

    def test_rejects_duplicate_json_keys_and_resource_identity(self):
        file = self.write("role.json", '{"kind":"Role","kind":"Deployment"}')
        with self.assertRaisesRegex(loader.InputError, "duplicate mapping key"):
            loader.load_snapshot(file)
        file.write_text(json.dumps(role()))
        self.write("nested/duplicate.json", json.dumps(role()))
        with self.assertRaisesRegex(loader.InputError, "duplicate RBAC object identity"):
            loader.load_snapshot(self.directory)

    def test_rejects_malformed_objects_and_unsupported_rbac(self):
        for bad in ([], None, {"kind": "Pod"}, dict(role(), metadata={}),
                    dict(role(), kind="NewBinding"), dict(role(), apiVersion="other/v1"),
                    dict(role(), apiVersion=loader.RBAC_GROUP + "/v1beta1"),
                    {"kind": "List", "apiVersion": "v1", "items": {}},
                    {"kind": "Kustomization", "apiVersion": "kustomize.config.k8s.io/v1beta1"}):
            with self.subTest(bad=bad), self.assertRaisesRegex(loader.InputError, "bad.json"):
                loader.load_snapshot(self.write("bad.json", json.dumps(bad)))

    def test_reports_relative_filename_without_document_contents(self):
        self.write("nested/bad.json", "DEMO_PRIVATE_TEXT")
        with self.assertRaises(loader.InputError) as caught:
            loader.load_snapshot(self.directory)
        self.assertIn("nested/bad.json", str(caught.exception))
        self.assertNotIn("DEMO_PRIVATE_TEXT", str(caught.exception))
        self.assertNotIn(str(self.base), str(caught.exception))

    def test_symbolic_links_are_rejected_for_input_and_entries(self):
        regular = self.base / "outside.json"
        regular.write_text(json.dumps(role()))
        link = self.directory / "linked.json"
        link.symlink_to(regular)
        for path in (self.directory, link):
            with self.subTest(path=path), self.assertRaisesRegex(loader.InputError, "symbolic link"):
                loader.load_snapshot(path)

    def test_special_file_rejected_before_open(self):
        os.mkfifo(self.directory / "never-open.json")
        with self.assertRaisesRegex(loader.InputError, "regular file"):
            loader.load_snapshot(self.directory)

    def test_json_depth_number_and_byte_limits(self):
        content = json.dumps(role())
        with patch.object(loader, "MAX_FILE_BYTES", len(content) - 1):
            with self.assertRaisesRegex(loader.InputError, "byte limit"):
                loader.load_snapshot(self.write("bad.json", content))
        with self.assertRaisesRegex(loader.InputError, "structure exceeds"):
            loader.load_snapshot(self.write("bad.json", "[" * 68 + "0" + "]" * 68))
        with self.assertRaisesRegex(loader.InputError, "integer exceeds"):
            loader.load_snapshot(self.write("bad.json", "7" * 300))

    def test_cumulative_limits(self):
        self.write("one.json", json.dumps(role()))
        self.write("two.json", json.dumps(role("second")))
        for limit, value, error in (("MAX_ENTRIES", 1, "entry limit"), ("MAX_FILES", 1, "file limit"),
                                    ("MAX_SNAPSHOT_BYTES", 160, "byte limit")):
            with patch.object(loader, limit, value), self.assertRaisesRegex(loader.InputError, error):
                loader.load_snapshot(self.directory)

    def test_yaml_missing_dependency_has_actionable_error(self):
        with patch.object(loader, "yaml", None), self.assertRaisesRegex(loader.InputError, "requires PyYAML"):
            loader.load_snapshot(self.write("sample.yaml", "anything"))

    @unittest.skipIf(loader.yaml is None, "PyYAML is optional for JSON")
    def test_multi_document_yaml_and_empty_separators(self):
        file = self.write("resources.yml", """---
# empty
---
apiVersion: v1
kind: Namespace
metadata: {name: sample}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: {name: viewer, namespace: sample, creationTimestamp: 2026-11-30T12:42:00Z}
rules: []
---
""")
        expected = role()
        expected["metadata"]["creationTimestamp"] = "2026-11-30T12:42:00Z"
        self.assertEqual(loader.load_snapshot(file), [expected])

    @unittest.skipIf(loader.yaml is None, "PyYAML is optional for JSON")
    def test_malformed_yaml_and_excessive_structure(self):
        for text, error in (("kind: [broken", "invalid YAML"), ("kind: Pod\nkind: Role", "duplicate"),
                            ("a: &anchor value\nb: *anchor", "aliases"),
                            ("small: !!bool invalid", "tags"), ("null", "object"),
                            ("[" * 68 + "0" + "]" * 68, "structure exceeds"),
                            ("number: " + "2" * 400, "numeric scalar")):
            with self.subTest(error=error), self.assertRaisesRegex(loader.InputError, error):
                loader.load_snapshot(self.write("bad.yaml", text))
