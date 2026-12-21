"""Synthetic catalog synchronization with the native disposable controller."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

root = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(root / "synthetic-capability-lifecycle"))
sys.path.insert(0, str(root / "catalog-controller-bridge"))
from model import Capability, Catalog
from bridge import project, tool_id


@unittest.skipUnless(os.environ.get("BELTCTL"), "native controller requires BELTCTL")
class CatalogSyncTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.keys = [("demo", "status", v) for v in ("v1", "v2", "v3")]
        self.c = Catalog({"owner": {"catalog", "belt"}},
                         {"alice": {self.keys[0]}, "bob": {self.keys[2]}})
        self.caps = [Capability("demo", "status", v, hashlib.sha256(v.encode()).hexdigest())
                     for v in ("v1", "v2", "v3")]
        for cap in self.caps:
            self.c.create("owner", self.c.generation, cap)
        for name, key in zip(("reader", "operator", "admin"), self.keys):
            self.c.put_belt("owner", self.c.generation, name, {key})
        self.selection = {"alice": "reader", "bob": "admin"}
        self.seed = self.root / "seed.json"
        self.seed.write_text(json.dumps(project(self.c, self.selection)))
        self.assertEqual(self.cli("init", "-seed", str(self.seed))["status"], "INITIALIZED")

    def cli(self, op, *args, error=None):
        p = subprocess.run([os.environ["BELTCTL"], op, "-state", str(self.root / "state.json"), *args],
                           capture_output=True, text=True, timeout=15)
        result = json.loads(p.stdout)
        self.assertEqual(p.returncode == 0, error is None, (p.stdout, p.stderr))
        if error is not None:
            self.assertEqual(result["error_code"], error)
        return result

    def snapshot(self):
        return self.cli("read")["state"]

    def test_apply_restart_stale_and_preserve_principals(self):
        before = self.snapshot()
        self.c.retire("owner", self.c.generation, self.keys[0])
        self.c.put_belt("owner", self.c.generation, "reader", {self.keys[1]})
        candidate = project(self.c, self.selection)
        # Deliberately different fixture grants must never replace controller grants.
        candidate["principals"]["alice"]["grants"] = [tool_id(self.caps[1])]
        candidate["principals"]["bob"]["revoked"] = True
        self.seed.write_text(json.dumps(candidate))
        self.assertEqual(self.cli("catalog-sync", "-seed", str(self.seed), "-expected", "1")["generation"], 2)
        after = self.snapshot()
        self.assertEqual(after["principals"], before["principals"])
        self.assertEqual(after["belts"]["reader"]["version"], 2)
        for who, cap in (("alice", self.caps[0]), ("alice", self.caps[1]), ("bob", self.caps[2])):
            expected = next(k for k, v in self.c.records.items() if v == cap) in self.c.visible(who, self.selection[who])
            self.assertEqual(self.cli("allow", "-principal", who, "-tool", tool_id(cap))["allowed"], expected)
        self.cli("catalog-sync", "-seed", str(self.seed), "-expected", "1", error="STALE_GENERATION")
        self.assertEqual(self.snapshot(), after)
        self.cli("catalog-sync", "-seed", str(self.seed), "-expected", "2", error="NO_CHANGE")
        self.assertEqual(self.snapshot(), after)

    def test_immutable_revision_and_gap(self):
        before = self.snapshot()
        candidate = project(self.c, self.selection)
        candidate["belts"]["reader"]["tools"] = [tool_id(self.caps[1])]
        self.seed.write_text(json.dumps(candidate))
        self.cli("catalog-sync", "-seed", str(self.seed), "-expected", "1", error="IMMUTABLE_BELT_VERSION")
        candidate["belts"]["reader"]["version"] = 3
        self.seed.write_text(json.dumps(candidate))
        self.cli("catalog-sync", "-seed", str(self.seed), "-expected", "1", error="BELT_VERSION_GAP")
        self.assertEqual(self.snapshot(), before)


if __name__ == "__main__":
    unittest.main()
