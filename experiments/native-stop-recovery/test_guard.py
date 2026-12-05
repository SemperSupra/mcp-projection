"""Unit tests for R20 native stop-error isolation and idempotent recovery re-entry."""
import hashlib
import json
import os
from pathlib import Path
import subprocess as sp
import sys
import tempfile
import time
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import guard
import guard_core


class GuardRecoveryTests(unittest.TestCase):
    def _setup_lease(self, root):
        prefix = "tb-smoke-abcdef012345"
        now = time.time()
        state = {"prefix": prefix, "issued_at": now - 120, "expires_at": now - 10}
        cell_json = root / "cell.json"
        raw = json.dumps(state).encode()
        cell_json.write_bytes(raw)
        digest = hashlib.sha256(raw).hexdigest()

        lease_py = root / "lease.py"
        lease_py.write_text("def validate(root, state, issued_at): pass\n")

        cell_py = root / "cell.py"
        cell_py.write_text(
            "import json\nfrom pathlib import Path\n"
            "def engine(state, *args):\n"
            "    if args[0] == 'cp':\n"
            "        Path(args[2]).write_text('{\"ok\":true}\\n')\n"
            "def stop(root):\n"
            "    (root / 'cleanup.json').write_text(json.dumps({"
            "'engine_ready': True, 'fixture_credentials_removed': True, "
            "'absent': {'gateway': True, 'fixture': True, 'network': True}}))\n"
        )
        (root / "token-alpha.txt").write_text("secret-synthetic")
        return prefix, digest, lease_py, cell_py

    def test_nominal_single_attempt(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            prefix, digest, lease_py, cell_py = self._setup_lease(root)
            orig_run = guard_core.sp.run
            guard_core.sp.run = lambda *a, **kw: sp.CompletedProcess(a[0], 0)
            old_argv = sys.argv
            try:
                sys.argv = ["guard.py", "expire", str(root), digest, str(lease_py), str(cell_py), prefix]
                os.environ["R20_STOP_GATEWAY_FAULT"] = "0"
                rc = guard.run_with_fault()
            finally:
                sys.argv = old_argv
                guard_core.sp.run = orig_run
            self.assertEqual(rc, 0)
            receipt = json.loads((root / "expiry-receipt.json").read_text())
            self.assertEqual(receipt["attempt"], 1)
            self.assertTrue(receipt["cleanup_pass"])
            self.assertTrue(receipt["witness_pass"])
            self.assertFalse((root / "token-alpha.txt").exists())
            journal = [json.loads(x) for x in (root / "expiry-journal.jsonl").read_text().splitlines()]
            self.assertEqual(len(journal), 1)

    def test_stop_gateway_fault_then_recovery_converges(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            prefix, digest, lease_py, cell_py = self._setup_lease(root)
            orig_run = guard_core.sp.run
            guard_core.sp.run = lambda *a, **kw: sp.CompletedProcess(a[0], 0)
            old_argv = sys.argv
            try:
                sys.argv = ["guard.py", "expire", str(root), digest, str(lease_py), str(cell_py), prefix]
                os.environ["R20_STOP_GATEWAY_FAULT"] = "1"
                rc1 = guard.run_with_fault()
                self.assertEqual(rc1, 255)
                r1 = json.loads((root / "expiry-receipt.json").read_text())
                self.assertEqual(r1["attempt"], 1)
                self.assertFalse(r1["cleanup_pass"])
                self.assertEqual(
                    r1["errors"],
                    [
                        {"stage": "stop_gateway", "class": "CalledProcessError"},
                        {"stage": "capture_witness", "class": "PrerequisiteUnverified"},
                    ],
                )
                self.assertIn("fixture", r1["stopped_at"])
                self.assertIn("network", r1["stopped_at"])
                self.assertNotIn("gateway", r1["stopped_at"])
                self.assertFalse((root / "token-alpha.txt").exists())

                # Recovery re-entry: must NOT crash with FileExistsError and must converge cleanup_pass=True.
                rc2 = guard.run_with_fault()
                self.assertEqual(rc2, 0)
                r2 = json.loads((root / "expiry-receipt.json").read_text())
                self.assertEqual(r2["attempt"], 2)
                self.assertTrue(r2["cleanup_pass"])
                self.assertTrue(r2["witness_pass"])
                self.assertIn("gateway", r2["stopped_at"])
                journal = [json.loads(x) for x in (root / "expiry-journal.jsonl").read_text().splitlines()]
                self.assertEqual([x["attempt"] for x in journal], [1, 2])
            finally:
                sys.argv = old_argv
                guard_core.sp.run = orig_run
                os.environ.pop("R20_STOP_GATEWAY_FAULT", None)


if __name__ == "__main__":
    unittest.main()
