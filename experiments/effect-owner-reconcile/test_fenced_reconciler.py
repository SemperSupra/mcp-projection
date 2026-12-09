#!/usr/bin/env python3
"""DOE qualification tests for FencedEffectReceiver (preserving donor reconciler.py unmodified)."""
import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import fenced_reconciler as fr  # noqa: E402
import reconciler as donor  # noqa: E402


class TestFencedEffectReceiverDOE(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="fenced_doe_"))
        self.owner_tok = "owner-secret-tok-r50"
        self.owner_dig = hashlib.sha256(self.owner_tok.encode()).hexdigest()

    def test_1_strict_epoch_admission_vs_donor(self):
        d = donor.EffectReceiver(self.tmp / "donor.json", self.owner_dig)
        d.admit_call(2, "op-future")  # Donor baseline failure: admits future epoch 2

        f = fr.FencedEffectReceiver(self.tmp / "fenced.json", self.owner_dig)
        with self.assertRaises(fr.FencedError) as ctx:
            f.admit_call(2, "op-future", "att-1")
        self.assertEqual(ctx.exception.code, "EPOCH_FUTURE_UNADMITTED")
        with self.assertRaises(fr.FencedError) as ctx0:
            f.admit_call(0, "op-stale", "att-1")
        self.assertEqual(ctx0.exception.code, "EPOCH_INVALID")
        rec = f.admit_call(1, "op-cur", "att-1")
        self.assertEqual(rec["epoch"], 1)

    def test_2_immutable_binding(self):
        f = fr.FencedEffectReceiver(self.tmp / "fenced.json", self.owner_dig)
        f.admit_call(1, "op-1", "att-1")
        with self.assertRaises(fr.FencedError) as ctx:
            f.backend_terminal("op-1", "att-WRONG", 1, 1, "committed")
        self.assertEqual(ctx.exception.code, "BINDING_MISMATCH")
        f.client_cancel("op-1", "att-1")
        with self.assertRaises(fr.FencedError) as ctx2:
            f.reconcile_effect_owner("op-1", "att-1", 99, "ckpt-001", "ws-toolbelt-r28", "actor-primary", 1, "committed", self.owner_tok)
        self.assertEqual(ctx2.exception.code, "CHECKPOINT_BINDING_MISMATCH")

    def test_3_legacy_persisted_state_quarantine(self):
        legacy_path = self.tmp / "legacy.json"
        legacy_path.write_text(json.dumps({
            "checkpoint_id": "ckpt-001", "workset_id": "ws-toolbelt-r28",
            "actor_id": "actor-primary", "generation": 1, "epoch": 1,
            "operations": {"op-old": {"op_id": "op-old", "epoch": 1, "checkpoint_id": "ckpt-001", "workset_id": "ws-toolbelt-r28", "actor_id": "actor-primary", "generation": 1, "status": "inflight"}},
            "reconciliations": [],
        }))
        f = fr.FencedEffectReceiver(legacy_path, self.owner_dig)
        with self.assertRaises(fr.FencedError) as ctx:
            f.admit_call(1, "op-new", "att-2")
        self.assertEqual(ctx.exception.code, "UNCERTAIN_EFFECT_PENDING")
        f.reconcile_effect_owner("op-old", "legacy-op-old", 1, "ckpt-001", "ws-toolbelt-r28", "actor-primary", 1, "aborted", self.owner_tok)
        f.admit_call(1, "op-new", "att-2")

    def test_4_stale_receiver_cas_prevents_rollback(self):
        d_path = self.tmp / "donor.json"
        d_a = donor.EffectReceiver(d_path, self.owner_dig)
        d_b = donor.EffectReceiver(d_path, self.owner_dig)
        d_b.advance_epoch(2, 2)
        d_b.admit_call(2, "op-b")
        d_a.admit_call(1, "op-a")  # Donor loses op-b!
        self.assertNotIn("op-b", json.loads(d_path.read_text())["operations"])

        f_path = self.tmp / "fenced.json"
        f_a = fr.FencedEffectReceiver(f_path, self.owner_dig)
        f_b = fr.FencedEffectReceiver(f_path, self.owner_dig)
        f_b.advance_epoch(2, 2)
        f_b.admit_call(2, "op-b", "att-b")
        with self.assertRaises(fr.FencedError) as ctx:
            f_a.admit_call(1, "op-a", "att-a")
        self.assertEqual(ctx.exception.code, "STALE_RECEIVER_STATE")
        self.assertIn("op-b", json.loads(f_path.read_text())["operations"])

    def test_5_crash_recovery_from_bak(self):
        f_path = self.tmp / "fenced.json"
        f = fr.FencedEffectReceiver(f_path, self.owner_dig)
        f.admit_call(1, "op-1", "att-1")
        f.backend_terminal("op-1", "att-1", 1, 1, "committed")
        f_path.write_text("{corrupt_json", encoding="utf-8")
        f_path.with_suffix(".tmp").write_text("{partial", encoding="utf-8")
        f2 = fr.FencedEffectReceiver(f_path, self.owner_dig)
        self.assertIn("op-1", f2.state["operations"])

    def test_6_release_vs_admission_race(self):
        f_path = self.tmp / "fenced.json"
        f1 = fr.FencedEffectReceiver(f_path, self.owner_dig)
        seq_before = f1.seen_seq
        f2 = fr.FencedEffectReceiver(f_path, self.owner_dig)
        f2.admit_call(1, "op-race", "att-race")
        ok, reason = f1.can_release_compute(True, 1, seq_before)
        self.assertFalse(ok)
        self.assertEqual(reason, "STALE_RELEASE_OBSERVATION")

    def test_7_independent_effect_verification(self):
        def verifier(op_id, outcome, digest):
            return digest == hashlib.sha256(f"{op_id}:{outcome}:verified".encode()).hexdigest()

        f = fr.FencedEffectReceiver(self.tmp / "fenced.json", self.owner_dig, expected_effect_verifier=verifier)
        f.admit_call(1, "op-eff", "att-1")
        with self.assertRaises(fr.FencedError) as ctx:
            f.backend_terminal("op-eff", "att-1", 1, 1, "committed", effect_digest="forged")
        self.assertEqual(ctx.exception.code, "EFFECT_VERIFICATION_FAILED")
        good_dig = hashlib.sha256(b"op-eff:committed:verified").hexdigest()
        f.backend_terminal("op-eff", "att-1", 1, 1, "committed", effect_digest=good_dig)


if __name__ == "__main__":
    unittest.main()
