"""Unit and invariant tests for R28 effect-owner reconciliation and epoch fencing."""
import hashlib
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from reconciler import EffectReceiver, ReceiverError


class EffectReconcilerTests(unittest.TestCase):
    def setUp(self):
        self.owner_secret = "synthetic-effect-owner-token-r28"
        self.owner_digest = hashlib.sha256(self.owner_secret.encode()).hexdigest()

    def test_stale_epoch_and_client_cancel_uncertain_block_new_incarnation(self):
        with tempfile.TemporaryDirectory() as d:
            state_path = Path(d) / "receiver.json"
            rx = EffectReceiver(state_path, self.owner_digest)

            with self.assertRaises(ReceiverError) as ctx:
                rx.admit_call(epoch=0, op_id="op-0")
            self.assertEqual(ctx.exception.code, "EPOCH_STALE")

            op = rx.admit_call(epoch=1, op_id="op-1")
            self.assertEqual(op["status"], "inflight")

            canceled = rx.client_cancel("op-1")
            self.assertEqual(canceled["status"], "uncertain_inflight")
            self.assertFalse(rx.can_release_compute(process_stopped=True))

            with self.assertRaises(ReceiverError) as ctx2:
                rx.advance_epoch(new_epoch=2, new_generation=2)
            self.assertEqual(ctx2.exception.code, "UNCERTAIN_EFFECT_PENDING")

            # Simulated process restart: reload from disk and verify fence still holds.
            rx2 = EffectReceiver(state_path, self.owner_digest)
            with self.assertRaises(ReceiverError) as ctx3:
                rx2.admit_call(epoch=1, op_id="op-2")
            self.assertEqual(ctx3.exception.code, "UNCERTAIN_EFFECT_PENDING")

    def test_fabricated_or_mismatched_reconciliation_rejected_then_valid_unblocks(self):
        with tempfile.TemporaryDirectory() as d:
            state_path = Path(d) / "receiver.json"
            rx = EffectReceiver(state_path, self.owner_digest)
            rx.admit_call(epoch=1, op_id="op-1")
            rx.client_cancel("op-1")

            with self.assertRaises(ReceiverError) as ctx:
                rx.reconcile_effect_owner("op-1", "ckpt-001", "ws-toolbelt-r28", "actor-primary", 1, "committed", "forged-token")
            self.assertEqual(ctx.exception.code, "OWNER_ATTESTATION_INVALID")

            with self.assertRaises(ReceiverError) as ctx2:
                rx.reconcile_effect_owner("op-1", "ckpt-wrong", "ws-toolbelt-r28", "actor-primary", 1, "committed", self.owner_secret)
            self.assertEqual(ctx2.exception.code, "CHECKPOINT_BINDING_MISMATCH")

            res = rx.reconcile_effect_owner("op-1", "ckpt-001", "ws-toolbelt-r28", "actor-primary", 1, "committed", self.owner_secret)
            self.assertEqual(res["status"], "reconciled_terminal")
            self.assertEqual(res["outcome"], "committed")
            self.assertFalse(rx.can_release_compute(process_stopped=False))
            self.assertTrue(rx.can_release_compute(process_stopped=True))

            rx.advance_epoch(new_epoch=2, new_generation=2)
            self.assertEqual(rx.state["checkpoint_id"], "ckpt-001")
            op2 = rx.admit_call(epoch=2, op_id="op-2")
            self.assertEqual(op2["generation"], 2)


if __name__ == "__main__":
    unittest.main()
