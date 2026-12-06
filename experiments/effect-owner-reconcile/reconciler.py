#!/usr/bin/env python3
"""Receiver-side lease/epoch fencing and effect-owner terminal reconciliation."""
import hashlib
import json
from pathlib import Path


class ReceiverError(ValueError):
    """Fail-closed domain error with stable classification code."""

    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


class EffectReceiver:
    """Durable receiver enforcing epoch fencing and effect-owner reconciliation."""

    def __init__(self, state_path, expected_owner_digest):
        self.state_path = Path(state_path)
        self.expected_owner_digest = expected_owner_digest
        if self.state_path.exists():
            self.state = json.loads(self.state_path.read_text())
        else:
            self.state = {
                "checkpoint_id": "ckpt-001",
                "workset_id": "ws-toolbelt-r28",
                "actor_id": "actor-primary",
                "generation": 1,
                "epoch": 1,
                "operations": {},
                "reconciliations": [],
            }
            self._persist()

    def _persist(self):
        tmp = self.state_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.state, sort_keys=True) + "\n")
        tmp.replace(self.state_path)

    def _has_unresolved(self):
        return any(
            op["status"] in ("inflight", "uncertain_inflight")
            for op in self.state["operations"].values()
        )

    def admit_call(self, epoch, op_id):
        if type(epoch) is not int or epoch < self.state["epoch"]:
            raise ReceiverError("EPOCH_STALE", f"stale epoch {epoch} < {self.state['epoch']}")
        if self._has_unresolved():
            raise ReceiverError("UNCERTAIN_EFFECT_PENDING", "unresolved inflight/uncertain effect blocks admission")
        if op_id in self.state["operations"]:
            raise ReceiverError("DUPLICATE_OP_ID", f"operation {op_id} already recorded")
        self.state["operations"][op_id] = {
            "op_id": op_id,
            "epoch": epoch,
            "checkpoint_id": self.state["checkpoint_id"],
            "workset_id": self.state["workset_id"],
            "actor_id": self.state["actor_id"],
            "generation": self.state["generation"],
            "status": "inflight",
        }
        self._persist()
        return self.state["operations"][op_id]

    def client_cancel(self, op_id):
        op = self.state["operations"].get(op_id)
        if not op or op["status"] != "inflight":
            raise ReceiverError("INVALID_STATE", "cannot mark client_cancel on non-inflight operation")
        op["status"] = "uncertain_inflight"
        self._persist()
        return op

    def backend_terminal(self, op_id, outcome):
        if outcome not in ("committed", "aborted"):
            raise ReceiverError("INVALID_OUTCOME", "outcome must be committed or aborted")
        op = self.state["operations"].get(op_id)
        if not op or op["status"] != "inflight":
            raise ReceiverError("INVALID_STATE", "cannot mark backend_terminal on non-inflight operation")
        op["status"] = "terminal"
        op["outcome"] = outcome
        self._persist()
        return op

    def reconcile_effect_owner(self, op_id, checkpoint_id, workset_id, actor_id, generation, outcome, owner_token):
        if not isinstance(owner_token, str) or not owner_token:
            raise ReceiverError("OWNER_ATTESTATION_INVALID", "missing owner token")
        if hashlib.sha256(owner_token.encode()).hexdigest() != self.expected_owner_digest:
            raise ReceiverError("OWNER_ATTESTATION_INVALID", "owner token digest mismatch")
        if outcome not in ("committed", "aborted"):
            raise ReceiverError("INVALID_OUTCOME", "outcome must be committed or aborted")
        op = self.state["operations"].get(op_id)
        if not op or op["status"] != "uncertain_inflight":
            raise ReceiverError("INVALID_STATE", "operation is not uncertain_inflight")
        if (
            checkpoint_id != op["checkpoint_id"]
            or workset_id != op["workset_id"]
            or actor_id != op["actor_id"]
            or generation != op["generation"]
        ):
            raise ReceiverError("CHECKPOINT_BINDING_MISMATCH", "reconciliation binding does not match immutable checkpoint")
        op["status"] = "reconciled_terminal"
        op["outcome"] = outcome
        self.state["reconciliations"].append(
            {
                "op_id": op_id,
                "checkpoint_id": checkpoint_id,
                "workset_id": workset_id,
                "actor_id": actor_id,
                "generation": generation,
                "outcome": outcome,
            }
        )
        self._persist()
        return op

    def advance_epoch(self, new_epoch, new_generation):
        if self._has_unresolved():
            raise ReceiverError("UNCERTAIN_EFFECT_PENDING", "cannot advance incarnation while uncertain effect remains")
        if type(new_epoch) is not int or new_epoch <= self.state["epoch"]:
            raise ReceiverError("EPOCH_STALE", "new_epoch must strictly advance")
        if type(new_generation) is not int or new_generation <= self.state["generation"]:
            raise ReceiverError("GENERATION_STALE", "new_generation must strictly advance")
        self.state["epoch"] = new_epoch
        self.state["generation"] = new_generation
        self._persist()

    def can_release_compute(self, process_stopped):
        return bool(process_stopped is True and not self._has_unresolved())
