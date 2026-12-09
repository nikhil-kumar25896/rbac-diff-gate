"""Exercise the CI snapshot reader using real Git trees in a temporary object store."""

from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from ci.compare import export_snapshot


PROJECT = Path(__file__).resolve().parents[1]


class GitSnapshotTests(unittest.TestCase):
    def setUp(self):
        workspace = tempfile.TemporaryDirectory()
        self.addCleanup(workspace.cleanup)
        self.root = Path(workspace.name)
        self.repo = self.root / "objects.git"
        subprocess.run(["git", "init", "--bare", "-q", str(self.repo)], check=True)
        self.blob = self.git("hash-object", "-w", "--stdin", data=b"fixture data\n")

    def git(self, *args, data=None):
        return subprocess.check_output(["git", "-C", str(self.repo), *args], input=data).strip()

    def tree(self, *entries):
        data = b"".join(mode + b" " + oid + b"\t" + name + b"\0" for mode, oid, name in entries)
        return self.git("mktree", "-z", data=data)

    def policy(self, *entries):
        manifests = self.tree(*entries)
        policy = self.tree((b"040000 tree", manifests, b"rbac"))
        return self.tree((b"040000 tree", policy, b"policy")).decode()

    def files_tree(self, files):
        entries = []
        for path in files:
            oid = self.git("hash-object", "-w", "--stdin", data=path.read_bytes())
            entries.append((b"100644 blob", oid, path.name.encode()))
        return self.tree(*entries)

    def repository_tree(self, manifests, include_scanner=False):
        rbac = self.files_tree(sorted(manifests.glob("*.json")))
        entries = [(b"040000 tree", self.tree((b"040000 tree", rbac, b"rbac")), b"policy")]
        if include_scanner:
            package = self.files_tree(sorted((PROJECT / "rbac_gate").glob("*.py")))
            runner = self.files_tree([PROJECT / "ci/compare.py"])
            entries.extend([(b"040000 tree", package, b"rbac_gate"), (b"040000 tree", runner, b"ci")])
        return self.tree(*entries)

    def commit(self, tree, *parents):
        args = ["-c", "user.name=CI fixture", "-c", "user.email=ci@example.invalid", "commit-tree", tree]
        for parent in parents:
            args.extend(["-p", parent])
        return self.git(*args, "-m", "temporary CI test")

    def checkout(self, label, commit):
        directory = self.root / label
        self.git("-c", "core.hooksPath=/dev/null", "worktree", "add", "-q", "--detach", str(directory), commit)
        return directory

    def test_export_reads_tracked_blobs_without_a_working_tree(self):
        nested = self.tree((b"100644 blob", self.blob, b"role binding.YAML"))
        rev = self.policy((b"040000 tree", nested, b"nested"), (b"100644 blob", self.blob, b"README"))
        output = self.root / "snapshot"
        self.assertTrue(export_snapshot(self.repo, output, rev))
        self.assertEqual((output / "nested/role binding.YAML").read_bytes(), b"fixture data\n")
        self.assertFalse((output / "README").exists())

    def test_missing_directory_returns_an_explicit_empty_snapshot(self):
        output = self.root / "snapshot"
        self.assertFalse(export_snapshot(self.repo, output, self.tree().decode()))
        self.assertEqual(list(output.iterdir()), [])

    def test_missing_revision_fails_closed(self):
        with self.assertRaisesRegex(ValueError, "expected Git snapshot"):
            export_snapshot(self.repo, self.root / "snapshot", "missing")

    def test_link_at_ancestor_or_inside_tree_fails_closed(self):
        ancestor = self.tree((b"120000 blob", self.blob, b"policy")).decode()
        nested = self.policy((b"120000 blob", self.blob, b"unrelated.md"))
        for i, revision in enumerate((ancestor, nested)):
            with self.subTest(revision=revision), self.assertRaises(ValueError):
                export_snapshot(self.repo, self.root / str(i), revision)

    def test_base_scanner_decides_real_pr_merge_snapshots(self):
        base_commit = self.commit(self.repository_tree(PROJECT / "policy/rbac", include_scanner=True))
        trusted = self.checkout("trusted", base_commit)
        for case, expected, message in (("after-safe", 0, "PASS"), ("after-risky", 1, "BLOCK")):
            with self.subTest(case=case):
                proposed = self.repository_tree(PROJECT / "examples" / case)
                feature = self.commit(proposed, base_commit)
                merge = self.commit(proposed, base_commit, feature)
                candidate = self.checkout(case, merge)
                result = subprocess.run([sys.executable, "-m", "ci.compare", str(candidate)], cwd=trusted,
                                        capture_output=True, text=True, timeout=20)
                self.assertEqual(result.returncode, expected, result.stdout + result.stderr)
                self.assertIn(message, result.stdout)

        wrong_merge = self.commit(proposed, feature, base_commit)
        candidate = self.checkout("wrong-parent", wrong_merge)
        result = subprocess.run([sys.executable, "-m", "ci.compare", str(candidate)], cwd=trusted,
                                capture_output=True, text=True, timeout=20)
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertIn("first parent", result.stderr)


if __name__ == "__main__":
    unittest.main()
