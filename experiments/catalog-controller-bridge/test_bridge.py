"""Independent public synthetic projection and controller readback tests."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "synthetic-capability-lifecycle"))
from model import Capability, Catalog
from bridge import project, tool_id


def capability(version):
    return Capability("demo", "status", version, hashlib.sha256(version.encode()).hexdigest())


class BridgeTests(unittest.TestCase):
    def setUp(self):
        self.keys = [("demo", "status", v) for v in ("v1", "v2", "v3")]
        self.c = Catalog({"owner": {"catalog", "belt"}},
                         {"alice": {self.keys[0]}, "bob": {self.keys[2]}})
        for v in ("v1", "v2", "v3"):
            self.c.create("owner", self.c.generation, capability(v))
        for name, key in zip(("reader", "operator", "admin"), self.keys):
            self.c.put_belt("owner", self.c.generation, name, {key})
        self.selection = {"alice": "reader", "bob": "admin"}

    def test_snapshot_identity_and_selection(self):
        seed = project(self.c, self.selection)
        self.assertEqual(seed, project(self.c, dict(reversed(list(self.selection.items())))))
        self.assertEqual(self.c.generation, 6)
        self.assertEqual(seed["generation"], 1)
        self.assertEqual(seed["belts"]["reader"]["version"], 1)
        self.assertEqual(seed["principals"]["alice"]["grants"], [tool_id(capability("v1"))])
        self.assertNotEqual(tool_id(capability("v1")), tool_id(capability("v2")))
        other = Capability("demo", "status", "v1", "0" * 64)
        self.assertNotEqual(tool_id(other), tool_id(capability("v1")))

    def test_missing_history_and_selection(self):
        with self.assertRaisesRegex(ValueError, "INVALID_SELECTION"):
            project(self.c, {"alice": "missing", "bob": "admin"})
        del self.c.history[("reader", 1)]
        with self.assertRaisesRegex(ValueError, "MISSING_REVISION"):
            project(self.c, self.selection)

    def test_retirement_requires_new_nonempty_belt(self):
        before = project(self.c, self.selection)
        self.c.retire("owner", self.c.generation, self.keys[0])
        with self.assertRaisesRegex(ValueError, "EMPTY_BELT"):
            project(self.c, self.selection)
        self.c.put_belt("owner", self.c.generation, "reader", {self.keys[1]})
        after = project(self.c, self.selection)
        self.assertEqual(after["belts"]["reader"]["version"], 2)
        self.assertEqual(after["principals"]["alice"]["grants"], [])
        self.assertIn(tool_id(capability("v1")), before["belts"]["reader"]["tools"])

    @unittest.skipUnless(os.environ.get("BELTCTL"), "native controller requires BELTCTL")
    def test_native_selection_restart(self):
        seed = project(self.c, self.selection)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "seed.json").write_text(json.dumps(seed))
            def cli(op, *args, success=True):
                p = subprocess.run([os.environ["BELTCTL"], op, "-state", str(root / "state.json"), *args],
                                   capture_output=True, text=True, timeout=15)
                self.assertEqual(p.returncode == 0, success, p.stdout + p.stderr)
                return json.loads(p.stdout)
            self.assertEqual(cli("init", "-seed", str(root / "seed.json"))["status"], "INITIALIZED")
            self.assertTrue(cli("allow", "-principal", "alice", "-tool", tool_id(capability("v1")))["allowed"])
            self.assertEqual(cli("select", "-principal", "alice", "-belt", "operator", "-expected", "1")["status"], "COMMITTED")
            # Each CLI invocation starts a new process and reloads the durable state.
            state = cli("read")["state"]
            self.assertEqual(state["principals"]["alice"]["selected"], "operator")
            self.assertEqual(state["generation"], 2)
            self.assertFalse(cli("allow", "-principal", "alice", "-tool", tool_id(capability("v1")))["allowed"])
            stale = cli("select", "-principal", "alice", "-belt", "reader", "-expected", "1", success=False)
            self.assertEqual(stale["error_code"], "STALE_GENERATION")
            self.assertEqual(cli("read")["state"], state)
            self.assertEqual(cli("select", "-principal", "alice", "-belt", "reader", "-expected", "2")["status"], "COMMITTED")
            self.assertTrue(cli("allow", "-principal", "alice", "-tool", tool_id(capability("v1")))["allowed"])
            self.assertEqual(cli("revoke", "-principal", "alice", "-expected", "3")["status"], "COMMITTED")
            self.assertTrue(cli("read")["state"]["principals"]["alice"]["revoked"])
            self.assertFalse(cli("allow", "-principal", "alice", "-tool", tool_id(capability("v1")))["allowed"])

    @unittest.skipUnless(os.environ.get("BELTCTL"), "native controller requires BELTCTL")
    def test_native_readback_and_decisions(self):
        seed = project(self.c, self.selection)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "seed.json").write_text(json.dumps(seed))
            def cli(op, *args):
                p = subprocess.run([os.environ["BELTCTL"], op, "-state", str(root / "state.json"), *args],
                                   capture_output=True, text=True, timeout=15, check=True)
                return json.loads(p.stdout)
            self.assertEqual(cli("init", "-seed", str(root / "seed.json"))["status"], "INITIALIZED")
            self.assertEqual(cli("read")["generation"], seed["generation"])
            for principal in ("alice", "bob", "unknown"):
                for key in self.keys:
                    cap = self.c.records[key]
                    expected = key in self.c.visible(principal, self.selection.get(principal, "missing"))
                    actual = cli("allow", "-principal", principal, "-tool", tool_id(cap))["allowed"]
                    self.assertEqual(actual, expected, (principal, key))


if __name__ == "__main__":
    unittest.main()
