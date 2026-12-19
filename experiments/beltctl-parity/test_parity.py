"""Independent synthetic oracle for the existing Go beltctl CLI."""
import concurrent.futures
import json
import os
from pathlib import Path
import subprocess
import tempfile
import threading
import unittest


class BeltParity(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name)
        self.state = str(root / "state.json")
        self.seed = str(root / "seed.json")
        self.belts = {"reader": ["demo.status"], "operator": ["demo.other"],
                      "admin": ["demo.admin"]}
        self.grants = {"alice": ["demo.status", "demo.other"], "bob": ["demo.admin"]}
        self.selected = {"alice": "reader", "bob": "admin"}
        self.revoked = set()
        self.generation = 1
        seed = {"schema": "g1-go-belt-controller/v1", "generation": 1,
                "belts": {k: {"version": 1, "tools": v} for k, v in self.belts.items()},
                "principals": {k: {"selected": v, "revoked": False, "grants": self.grants[k]}
                               for k, v in self.selected.items()}}
        Path(self.seed).write_text(json.dumps(seed))
        self.assertEqual(self.cli("init", "-seed", self.seed)["status"], "INITIALIZED")

    def cli(self, op, *args, denied=False):
        result = subprocess.run([os.environ["BELTCTL"], op, "-state", self.state, *args],
                                text=True, capture_output=True, timeout=15)
        self.assertEqual(result.returncode == 0, not denied, result.stdout + result.stderr)
        return json.loads(result.stdout)

    def verify(self):
        snapshot = self.cli("read")
        self.assertEqual(snapshot["generation"], self.generation)
        for principal in ("alice", "bob", "unknown"):
            for tool in ("demo.status", "demo.other", "demo.admin", "demo.unknown"):
                expected = (principal in self.selected and principal not in self.revoked
                            and tool in self.grants[principal]
                            and tool in self.belts[self.selected[principal]])
                decision = self.cli("allow", "-principal", principal, "-tool", tool)
                self.assertEqual(decision["allowed"], expected, (principal, tool))

    def test_select_revoke_stale_and_readback(self):
        self.verify()
        self.cli("select", "-principal", "alice", "-belt", "operator", "-expected", "1")
        self.selected["alice"] = "operator"
        self.generation = 2
        self.verify()
        stale = self.cli("revoke", "-principal", "alice", "-expected", "1", denied=True)
        self.assertEqual(stale["error_code"], "STALE_GENERATION")
        self.cli("revoke", "-principal", "alice", "-expected", "2")
        self.revoked.add("alice")
        self.generation = 3
        self.verify()

    def test_concurrent_writers(self):
        barrier = threading.Barrier(2)
        def select(belt):
            barrier.wait(timeout=5)
            p = subprocess.run([os.environ["BELTCTL"], "select", "-state", self.state,
                                "-principal", "alice", "-belt", belt, "-expected", "1"],
                               text=True, capture_output=True, timeout=15)
            return p.returncode, json.loads(p.stdout)
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            outcomes = list(pool.map(select, ("operator", "admin")))
        self.assertCountEqual([x[1]["status"] for x in outcomes], ["COMMITTED", "DENY"])
        self.assertEqual(next(x[1]["error_code"] for x in outcomes if x[1]["status"] == "DENY"),
                         "STALE_GENERATION")
        self.assertEqual(self.cli("read")["generation"], 2)


if __name__ == "__main__":
    unittest.main()
