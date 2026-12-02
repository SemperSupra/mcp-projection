"""Exercise activation cleanup and receipt handling with synthetic processes."""
import argparse
import contextlib
import io
import json
import os
from pathlib import Path
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import activate


class FinalWitnessCapture(unittest.TestCase):
    def run_fixture(self, *, mode="activate-live", copy_behavior="success", probe_error=None,
                    terminate_error=None, stop_error=None):
        with tempfile.TemporaryDirectory() as directory:
            venue = Path(directory)
            root = venue / "state"
            binary = venue / "fake-client"
            binary.touch()
            live = mode == "activate-live"
            args = argparse.Namespace(
                mode=mode, state=root, issuer=binary, client=binary,
                client_sha256=activate.sha(binary), ttl=120, port=39200, engine="docker",
                tunnel_id="tunnel_" + "a" * 32 if live else None,
                runtime_key_file=binary if live else None, confirm_dedicated_fixture=live,
            )

            def start(*_):
                root.mkdir()
                (root / "cell.json").touch()

            def launch(*_, **__):
                (root / "activation-health.url").write_text("http://127.0.0.1:8000/")
                (root / "proxy-info.json").write_text(json.dumps({
                    "backend": "go-in-memory", "mcp_url": "http://127.0.0.1:8000/v1/mcp/fixture",
                }))
                return SimpleNamespace(pid=42, poll=lambda: None)

            def probe(*_, **__):
                if probe_error is not None:
                    raise probe_error
                (root / "native.jsonl").write_text("{}\n")
                if copy_behavior == "preexisting":
                    (root / "native-final.jsonl").write_text("{}\n")

            def copy(*_):
                if copy_behavior == "failure":
                    raise subprocess.CalledProcessError(1, ["fake-copy"])
                if copy_behavior == "success":
                    (root / "native-final.jsonl").write_text("{}\n")
                elif copy_behavior == "empty":
                    (root / "native-final.jsonl").touch()
                elif copy_behavior == "truncated":
                    (root / "native-final.jsonl").write_text("{}")
                elif copy_behavior == "oversized":
                    (root / "native-final.jsonl").write_bytes(b"x" * (1 << 20) + b"\n")
                elif copy_behavior == "symlink":
                    (root / "native-final.jsonl").symlink_to(root / "native.jsonl")

            clock = iter((0, 0, 95))
            error = None
            with contextlib.ExitStack() as stack:
                stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
                stack.enter_context(patch.dict(os.environ))
                for obj, name, options in [
                    (argparse.ArgumentParser, "parse_args", {"return_value": args}),
                    (activate, "validate_key", {"return_value": binary}),
                    (activate.os, "umask", {}),
                    (activate.signal, "signal", {}),
                    (activate.cell, "start", {"side_effect": start}),
                    (activate.cell, "state", {"return_value": {"prefix": "test", "expires_at": 100}}),
                    (activate.cell, "probe", {"side_effect": probe}),
                    (activate.cell, "engine", {"side_effect": copy}),
                    (activate.sp, "Popen", {"side_effect": launch}),
                    (activate, "invoke_native", {"return_value": SimpleNamespace(returncode=0)}),
                    (activate, "terminate", {"return_value": True, "side_effect": terminate_error}),
                ]:
                    stack.enter_context(patch.object(obj, name, **options))
                stack.enter_context(patch.object(activate, "time", SimpleNamespace(
                    time=lambda: next(clock), sleep=lambda _: None,
                )))
                stop = stack.enter_context(patch.object(activate.cell, "stop", side_effect=stop_error))
                try:
                    activate.main()
                except Exception as exc:
                    error = exc
                stop.assert_called_once_with(root)

            self.assertFalse((root / "activation-profile.yaml").exists())
            receipt = json.loads((root / "activation.json").read_text())
            self.assertIs(receipt["fixture_cleanup_verified"], stop_error is None)
            self.assertTrue(receipt["profile_cleanup_verified"])
            return receipt, error

    def test_live_requires_final_witness(self):
        for behavior in ("failure", "missing", "empty", "truncated", "oversized", "symlink", "preexisting"):
            with self.subTest(behavior=behavior):
                receipt, error = self.run_fixture(copy_behavior=behavior)
                self.assertIsInstance(error, RuntimeError)
                self.assertEqual(receipt["failure_class"], "NativeFinalWitnessUnavailable")
                self.assertIs(receipt["native_final_witness_captured"], False)
                self.assertNotIn("native_final_sha256", receipt)

    def test_live_records_successful_capture(self):
        receipt, error = self.run_fixture()
        self.assertIsNone(error)
        self.assertIs(receipt["native_final_witness_captured"], True)
        import hashlib
        expected = hashlib.sha256(b"{}\n").hexdigest()
        self.assertEqual(receipt["native_baseline_sha256"], expected)
        self.assertEqual(receipt["native_final_sha256"], expected)

    def test_failed_capture_preserves_existing_failure(self):
        original = ValueError("preflight error")
        receipt, error = self.run_fixture(copy_behavior="failure", probe_error=original)
        self.assertIs(error, original)
        self.assertEqual(receipt["failure_class"], "ValueError")

    def test_termination_exception_still_cleans_fixture_and_profiles(self):
        receipt, error = self.run_fixture(terminate_error=OSError("fixture termination"))
        self.assertIsInstance(error, RuntimeError)
        self.assertFalse(receipt["tunnel_process_stopped"])
        self.assertFalse(receipt["native_final_witness_captured"])
        self.assertTrue(receipt["fixture_cleanup_verified"])
        self.assertIn("terminate:OSError", receipt["cleanup_errors"])
        self.assertEqual(receipt["failure_class"], "CleanupUnverified")

    def test_stop_exception_preserves_primary_error(self):
        primary = ValueError("preflight error")
        receipt, error = self.run_fixture(probe_error=primary, stop_error=RuntimeError("cleanup failed"))
        self.assertIs(error, primary)
        self.assertFalse(receipt["fixture_cleanup_verified"])
        self.assertEqual(receipt["failure_class"], "ValueError")
        self.assertIn("fixture:RuntimeError", receipt["cleanup_errors"])

    def test_stop_exception_blocks_success(self):
        receipt, error = self.run_fixture(stop_error=RuntimeError("cleanup failed"))
        self.assertIsInstance(error, RuntimeError)
        self.assertFalse(receipt["fixture_cleanup_verified"])
        self.assertEqual(receipt["failure_class"], "CleanupUnverified")

    def test_local_copy_failure_remains_optional(self):
        receipt, error = self.run_fixture(mode="qualify-local", copy_behavior="failure")
        self.assertIsNone(error)
        self.assertNotIn("native_final_witness_captured", receipt)
