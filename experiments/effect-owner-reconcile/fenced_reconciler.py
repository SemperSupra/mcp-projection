#!/usr/bin/env python3
"""TRIZ-hardened durable receiver with strict epoch fencing, immutable binding,
CAS state_seq + lockfile, legacy state quarantine, crash recovery, and fenced compute release."""
import hashlib
import json
import os
import shutil
import time
from pathlib import Path


class FencedError(ValueError):
    """Fail-closed domain error with stable classification code."""

    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


class FencedEffectReceiver:
    """Durable receiver enforcing strict current-epoch admission, immutable
    (op_id, attempt_id, epoch, generation) binding, CAS state_seq, and fenced release."""

    SCHEMA_VERSION = 2

    def __init__(self, state_path, expected_owner_digest, expected_effect_verifier=None):
        self.state_path = Path(state_path)
        self.lock_path = self.state_path.with_suffix(".lock")
        self.expected_owner_digest = expected_owner_digest
        self.expected_effect_verifier = expected_effect_verifier
        self._load_or_init()

    def _acquire_lock(self, timeout_s=2.0):
        deadline = time.monotonic() + timeout_s
        while True:
            try:
                fd = os.open(str(self.lock_path), os.O_CREAT | os.O_EXCL | os.O_WRONLY)
                os.write(fd, f"{os.getpid()}".encode("ascii"))
                os.close(fd)
                return
            except FileExistsError:
                if time.monotonic() >= deadline:
                    raise FencedError("LOCK_TIMEOUT", "could not acquire receiver lock")
                time.sleep(0.01)

    def _release_lock(self):
        try:
            self.lock_path.unlink()
        except FileNotFoundError:
            pass

    def _read_disk_state(self):
        raw = self.state_path.read_text(encoding="utf-8")
        data = json.loads(raw)
        if not isinstance(data, dict):
            raise FencedError("CORRUPT_STATE", "state root is not a dict")
        return data

    def _migrate_or_quarantine_legacy(self, data):
        if "schema_version" not in data:
            ops = data.get("operations", {})
            for op_id, op in ops.items():
                if op.get("status") in ("inflight", "uncertain_inflight"):
                    op["status"] = "legacy_quarantined"
                    op["quarantine_reason"] = "legacy_unresolved_without_attempt_binding"
                if "attempt_id" not in op:
                    op["attempt_id"] = f"legacy-{op_id}"
            data["schema_version"] = self.SCHEMA_VERSION
            data["state_seq"] = int(data.get("state_seq", 0)) + 1
            data.setdefault("legacy_migrated", True)
        if data.get("schema_version") != self.SCHEMA_VERSION:
            raise FencedError("UNSUPPORTED_SCHEMA", f"unsupported schema_version {data.get('schema_version')}")
        return data

    def _load_or_init(self):
        self._acquire_lock()
        try:
            if self.state_path.exists():
                try:
                    data = self._read_disk_state()
                except (json.JSONDecodeError, UnicodeDecodeError) as exc:
                    bak = self.state_path.with_suffix(".bak")
                    if bak.exists():
                        data = json.loads(bak.read_text(encoding="utf-8"))
                    else:
                        raise FencedError("CORRUPT_STATE", f"unrecoverable state: {exc}") from exc
                migrated = self._migrate_or_quarantine_legacy(data)
                self.state = migrated
                self.seen_seq = migrated["state_seq"]
                if migrated.get("legacy_migrated"):
                    self._persist_locked(expected_seq=None)
            else:
                self.state = {
                    "schema_version": self.SCHEMA_VERSION,
                    "state_seq": 1,
                    "checkpoint_id": "ckpt-001",
                    "workset_id": "ws-toolbelt-r28",
                    "actor_id": "actor-primary",
                    "generation": 1,
                    "epoch": 1,
                    "operations": {},
                    "reconciliations": [],
                }
                self.seen_seq = 0
                self._persist_locked(expected_seq=None)
        finally:
            self._release_lock()

    def _persist_locked(self, expected_seq):
        if expected_seq is not None and self.state_path.exists():
            disk = self._read_disk_state()
            if disk.get("state_seq") != expected_seq:
                raise FencedError(
                    "STALE_RECEIVER_STATE",
                    f"CAS mismatch: in-memory seq={expected_seq} != disk seq={disk.get('state_seq')}",
                )
        self.state["state_seq"] = int(self.state.get("state_seq", 0)) + 1
        payload = json.dumps(self.state, sort_keys=True) + "\n"
        tmp = self.state_path.with_suffix(".tmp")
        bak = self.state_path.with_suffix(".bak")
        if self.state_path.exists():
            shutil.copy2(self.state_path, bak)
        with open(tmp, "w", encoding="utf-8") as f:
            f.write(payload)
            f.flush()
            os.fsync(f.fileno())
        tmp.replace(self.state_path)
        self.seen_seq = self.state["state_seq"]

    def _refresh_and_check_cas(self):
        if not self.state_path.exists():
            raise FencedError("MISSING_STATE", "state file disappeared")
        disk = self._read_disk_state()
        if disk.get("state_seq") != self.seen_seq:
            raise FencedError(
                "STALE_RECEIVER_STATE",
                f"stale receiver: seen_seq={self.seen_seq} != disk={disk.get('state_seq')}",
            )
        self.state = disk

    def _has_unresolved(self):
        return any(
            op["status"] in ("inflight", "uncertain_inflight", "legacy_quarantined")
            for op in self.state["operations"].values()
        )

    def admit_call(self, epoch, op_id, attempt_id):
        if type(epoch) is not int or epoch < 1:
            raise FencedError("EPOCH_INVALID", "epoch must be positive int")
        if not isinstance(attempt_id, str) or not attempt_id:
            raise FencedError("ATTEMPT_INVALID", "attempt_id must be non-empty str")
        self._acquire_lock()
        try:
            self._refresh_and_check_cas()
            if epoch != self.state["epoch"]:
                code = "EPOCH_STALE" if epoch < self.state["epoch"] else "EPOCH_FUTURE_UNADMITTED"
                raise FencedError(code, f"epoch {epoch} != current {self.state['epoch']}")
            if self._has_unresolved():
                raise FencedError("UNCERTAIN_EFFECT_PENDING", "unresolved effect blocks admission")
            if op_id in self.state["operations"]:
                raise FencedError("DUPLICATE_OP_ID", f"operation {op_id} already recorded")
            record = {
                "op_id": op_id,
                "attempt_id": attempt_id,
                "epoch": self.state["epoch"],
                "checkpoint_id": self.state["checkpoint_id"],
                "workset_id": self.state["workset_id"],
                "actor_id": self.state["actor_id"],
                "generation": self.state["generation"],
                "status": "inflight",
            }
            self.state["operations"][op_id] = record
            self._persist_locked(expected_seq=self.seen_seq)
            return dict(record)
        finally:
            self._release_lock()

    def client_cancel(self, op_id, attempt_id):
        self._acquire_lock()
        try:
            self._refresh_and_check_cas()
            op = self.state["operations"].get(op_id)
            if not op or op["status"] != "inflight":
                raise FencedError("INVALID_STATE", "cannot cancel non-inflight operation")
            if op["attempt_id"] != attempt_id or op["epoch"] != self.state["epoch"]:
                raise FencedError("BINDING_MISMATCH", "attempt/epoch mismatch on cancel")
            op["status"] = "uncertain_inflight"
            self._persist_locked(expected_seq=self.seen_seq)
            return dict(op)
        finally:
            self._release_lock()

    def backend_terminal(self, op_id, attempt_id, epoch, generation, outcome, effect_digest=None):
        if outcome not in ("committed", "aborted"):
            raise FencedError("INVALID_OUTCOME", "invalid outcome")
        self._acquire_lock()
        try:
            self._refresh_and_check_cas()
            op = self.state["operations"].get(op_id)
            if not op or op["status"] != "inflight":
                raise FencedError("INVALID_STATE", "operation not inflight")
            if (
                op["attempt_id"] != attempt_id
                or op["epoch"] != epoch
                or op["generation"] != generation
                or epoch != self.state["epoch"]
                or generation != self.state["generation"]
            ):
                raise FencedError("BINDING_MISMATCH", "terminal binding/epoch/generation mismatch")
            if self.expected_effect_verifier and not self.expected_effect_verifier(op_id, outcome, effect_digest):
                raise FencedError("EFFECT_VERIFICATION_FAILED", "independent effect verification failed")
            op["status"] = "terminal"
            op["outcome"] = outcome
            op["effect_digest"] = effect_digest
            self._persist_locked(expected_seq=self.seen_seq)
            return dict(op)
        finally:
            self._release_lock()

    def reconcile_effect_owner(
        self, op_id, attempt_id, epoch, checkpoint_id, workset_id, actor_id, generation, outcome, owner_token, effect_digest=None
    ):
        if not isinstance(owner_token, str) or not owner_token:
            raise FencedError("OWNER_ATTESTATION_INVALID", "missing owner token")
        if hashlib.sha256(owner_token.encode()).hexdigest() != self.expected_owner_digest:
            raise FencedError("OWNER_ATTESTATION_INVALID", "owner token digest mismatch")
        if outcome not in ("committed", "aborted"):
            raise FencedError("INVALID_OUTCOME", "invalid outcome")
        self._acquire_lock()
        try:
            self._refresh_and_check_cas()
            op = self.state["operations"].get(op_id)
            if not op or op["status"] not in ("uncertain_inflight", "inflight", "legacy_quarantined"):
                raise FencedError("INVALID_STATE", "operation not reconcilable")
            if (
                attempt_id != op["attempt_id"]
                or epoch != op["epoch"]
                or checkpoint_id != op["checkpoint_id"]
                or workset_id != op["workset_id"]
                or actor_id != op["actor_id"]
                or generation != op["generation"]
            ):
                raise FencedError("CHECKPOINT_BINDING_MISMATCH", "immutable binding mismatch")
            if self.expected_effect_verifier and not self.expected_effect_verifier(op_id, outcome, effect_digest):
                raise FencedError("EFFECT_VERIFICATION_FAILED", "independent effect verification failed")
            op["status"] = "reconciled_terminal"
            op["outcome"] = outcome
            op["effect_digest"] = effect_digest
            self.state["reconciliations"].append({
                "op_id": op_id,
                "attempt_id": attempt_id,
                "epoch": epoch,
                "checkpoint_id": checkpoint_id,
                "workset_id": workset_id,
                "actor_id": actor_id,
                "generation": generation,
                "outcome": outcome,
                "effect_digest": effect_digest,
            })
            self._persist_locked(expected_seq=self.seen_seq)
            return dict(op)
        finally:
            self._release_lock()

    def advance_epoch(self, new_epoch, new_generation):
        self._acquire_lock()
        try:
            self._refresh_and_check_cas()
            if self._has_unresolved():
                raise FencedError("UNCERTAIN_EFFECT_PENDING", "cannot advance while unresolved")
            if type(new_epoch) is not int or new_epoch != self.state["epoch"] + 1:
                raise FencedError("EPOCH_ADVANCE_INVALID", "new_epoch must increment by 1")
            if type(new_generation) is not int or new_generation != self.state["generation"] + 1:
                raise FencedError("GENERATION_ADVANCE_INVALID", "new_generation must increment by 1")
            self.state["epoch"] = new_epoch
            self.state["generation"] = new_generation
            self._persist_locked(expected_seq=self.seen_seq)
            return self.seen_seq
        finally:
            self._release_lock()

    def can_release_compute(self, process_stopped, expected_epoch, expected_seq):
        if process_stopped is not True:
            return False, "PROCESS_NOT_STOPPED"
        self._acquire_lock()
        try:
            disk = self._read_disk_state()
            if disk.get("state_seq") != expected_seq:
                return False, "STALE_RELEASE_OBSERVATION"
            if disk.get("epoch") != expected_epoch:
                return False, "EPOCH_CHANGED_BEFORE_RELEASE"
            if any(op["status"] in ("inflight", "uncertain_inflight", "legacy_quarantined") for op in disk["operations"].values()):
                return False, "UNRESOLVED_EFFECT"
            return True, "SAFE_TO_RELEASE"
        finally:
            self._release_lock()
