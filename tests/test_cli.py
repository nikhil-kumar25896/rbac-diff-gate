import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
BASE = ROOT / "policy" / "rbac"
SAFE = ROOT / "examples" / "after-safe"
RISKY = ROOT / "examples" / "after-risky"


def run(*args):
    return subprocess.run([sys.executable, "-B", "-m", "rbac_gate", *map(str, args)],
                          cwd=ROOT, capture_output=True, text=True, timeout=10)


class CLITests(unittest.TestCase):
    def test_change_to_binding_blocks_even_with_identical_role_rules(self):
        self.assertEqual((BASE / "roles.json").read_bytes(), (RISKY / "roles.json").read_bytes())
        result = run(BASE, RISKY, "--format", "json")
        self.assertEqual(result.returncode, 1, result.stderr + result.stdout)
        report = json.loads(result.stdout)
        self.assertEqual(report["decision"], "block")
        finding, = report["findings"]
        self.assertEqual(finding["subject"], "system:serviceaccount:checkout:checkout-reporter")
        self.assertEqual((finding["namespace"], finding["resource"], finding["verb"]),
                         ("checkout", "secrets", "list"))
        self.assertEqual(finding["via"], ["RoleBinding/checkout/secret-readers -> Role/checkout/secret-inventory"])

    def test_benign_change_and_revocation_pass(self):
        for before, after in ((BASE, SAFE), (BASE, BASE), (RISKY, BASE)):
            with self.subTest(after=after):
                result = run(before, after)
                self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
                self.assertTrue(result.stdout.startswith("PASS"))

    def test_text_report_supports_a_reviewer(self):
        result = run(BASE, RISKY)
        self.assertEqual(result.returncode, 1)
        for expected in ("BLOCK", "checkout-reporter", "list core/secrets",
                         "scope=checkout", "secret-readers", "secret-inventory"):
            self.assertIn(expected, result.stdout)

    def test_unreadable_input_cannot_pass(self):
        with tempfile.TemporaryDirectory() as temp:
            missing = Path(temp) / "missing"
            result = run(missing, BASE, "--format", "json")
        self.assertEqual(result.returncode, 2)
        self.assertEqual(json.loads(result.stdout)["decision"], "error")

    def test_incomplete_snapshot_is_distinct_from_clean(self):
        result = run(BASE, BASE / "bindings.json")
        self.assertEqual(result.returncode, 2)
        self.assertIn("ERROR", result.stderr)


if __name__ == "__main__":
    unittest.main()
