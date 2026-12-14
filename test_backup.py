import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


HOME = Path(__file__).resolve().parent


class BackupCliTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.store = Path(self.tmp.name) / "history"

    def run_cli(self, *args, code=0):
        completed = subprocess.run([sys.executable, str(HOME / "backup.py"),
                                    "--store", str(self.store), *map(str, args)],
                                   text=True, capture_output=True, timeout=5)
        self.assertEqual(completed.returncode, code, completed.stderr)
        return completed

    def save(self, version, source="access-sw-before.txt"):
        return self.run_cli("snapshot", "training", version, HOME / source)

    def test_offline_roundtrip_and_private_record(self):
        result = json.loads(self.save("before").stdout)
        self.assertEqual(result["version"], "before")
        self.assertNotIn("Training desk", json.dumps(result))
        verified = json.loads(self.run_cli("verify", "training", "before").stdout)
        self.assertEqual(verified["sha256"], result["sha256"])
        row, = json.loads(self.run_cli("list", "training").stdout)
        self.assertTrue(row["valid"])
        self.assertEqual((self.store / "training" / "before.json").stat().st_mode & 0o777, 0o600)

    def test_diff_reports_only_locations(self):
        self.save("before")
        self.save("after", "access-sw-after.txt")
        output = self.run_cli("diff", "training", "before", "after", code=1).stdout
        result = json.loads(output)
        self.assertFalse(result["byte_identical"])
        self.assertEqual([part["old_start"] for part in result["changes"]], [4, 6])
        self.assertNotIn("Training lab desk", output)
        same = self.run_cli("diff", "training", "after", "after")
        self.assertTrue(json.loads(same.stdout)["byte_identical"])

    def test_version_cannot_overwrite(self):
        original = self.save("before")
        self.run_cli("snapshot", "training", "before", HOME / "access-sw-after.txt", code=2)
        checked = json.loads(self.run_cli("verify", "training", "before").stdout)
        self.assertEqual(checked["sha256"], json.loads(original.stdout)["sha256"])
        self.assertEqual([f.name for f in (self.store / "training").iterdir()], ["before.json"])

    def test_corruption_is_visible_and_diff_refuses_it(self):
        self.save("before")
        path = self.store / "training" / "before.json"
        record = json.loads(path.read_text())
        record["body"] += "! tampering\n"
        path.write_text(json.dumps(record))
        self.assertIn("checksum mismatch", self.run_cli("verify", "training", "before", code=2).stderr)
        self.assertFalse(json.loads(self.run_cli("list", "training").stdout)[0]["valid"])
        self.run_cli("diff", "training", "before", "before", code=2)

    def test_possible_secret_never_saved_or_printed(self):
        path = self.store.parent / "unsafe.txt"
        path.write_text("username training secret artificial-sensitive-value\n")
        output = self.run_cli("snapshot", "training", "before", path, code=2)
        self.assertIn("possible credential", output.stderr)
        self.assertNotIn("artificial-sensitive-value", output.stdout + output.stderr)
        self.assertFalse(self.store.exists())

    def test_invalid_identifier_and_symlink_blocked(self):
        self.run_cli("snapshot", "..", "before", HOME / "access-sw-before.txt", code=2)
        linked = self.store.parent / "config.txt"
        linked.symlink_to(HOME / "access-sw-before.txt")
        self.run_cli("snapshot", "training", "before", linked, code=2)
        self.assertFalse(self.store.exists())
