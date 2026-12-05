#!/usr/bin/env python3
"""Native deadline guard with append-only expiry journal and idempotent recovery re-entry.
State digest binds the units to the observed lease; expiry is sticky.
Not a production credential store or a hostile-host security boundary."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import stat
import subprocess as sp
import sys
import time


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _fsync_dir(directory):
    if hasattr(os, "O_DIRECTORY"):
        fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def durable_write(path, data):
    with path.open("x") as f:
        f.write(json.dumps(data, sort_keys=True) + "\n")
        f.flush()
        os.fsync(f.fileno())
    _fsync_dir(path.parent)


def append_journal(path, data):
    if path.is_symlink():
        raise ValueError("journal path is symlink")
    with path.open("a") as f:
        f.write(json.dumps(data, sort_keys=True) + "\n")
        f.flush()
        os.fsync(f.fileno())
    _fsync_dir(path.parent)


def atomic_replace_json(path, data):
    tmp = path.with_name(f"{path.name}.tmp.{os.getpid()}")
    with tmp.open("w") as f:
        f.write(json.dumps(data, sort_keys=True) + "\n")
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)
    _fsync_dir(path.parent)


def finish(root, state, prefix, digest, marker, cell_path):
    """Continue independent owned shutdown stages even when stop or evidence fails.

    Append each attempt to expiry-journal.jsonl and atomically update
    expiry-receipt.json so recovery re-entry after a transient stop failure
    never crashes on exclusive file creation.
    """
    stopped = {}
    errors = []
    witness_sha = None
    cleanup = None
    cell = None

    journal_path = root / "expiry-journal.jsonl"
    if journal_path.is_symlink():
        raise ValueError("invalid journal symlink")
    prior_attempts = len(journal_path.read_text().splitlines()) if journal_path.exists() else 0
    attempt_no = prior_attempts + 1

    def attempt(stage, fn):
        try:
            return True, fn()
        except Exception as exc:
            errors.append({"stage": stage, "class": type(exc).__name__})
            return False, None

    loaded, cell = attempt("load_cell", lambda: load_module("pinned_cell", cell_path))

    def stop(name):
        def run():
            sp.run(["systemctl", "--user", "stop", prefix + "-" + name + ".service"], check=True, capture_output=True, timeout=20)
            stopped[name] = time.time()
        return attempt("stop_" + name, run)[0]

    ingress_tunnel = stop("tunnel")
    ingress_gateway = stop("gateway")

    def capture():
        witness = root / "expiry-native.jsonl"
        if witness.exists() and not witness.is_symlink() and witness.is_file() and witness.stat().st_size <= 1048576:
            return hashlib.sha256(witness.read_bytes()).hexdigest()
        cell.engine(state, "cp", prefix + "-fixture:/evidence/direct.jsonl", str(witness))
        if witness.is_symlink() or not witness.is_file() or witness.stat().st_size > 1048576:
            raise ValueError("invalid bounded witness")
        return hashlib.sha256(witness.read_bytes()).hexdigest()

    if loaded and ingress_tunnel and ingress_gateway:
        witness_pass, witness_sha = attempt("capture_witness", capture)
    else:
        witness_pass = False
        errors.append({"stage": "capture_witness", "class": "PrerequisiteUnverified"})

    fixture = stop("fixture")
    network = stop("network")

    def cell_cleanup():
        cell.stop(root)
        result = json.loads((root / "cleanup.json").read_text())
        if not (
            result["engine_ready"] is True
            and result["fixture_credentials_removed"] is True
            and all(v is True for v in result["absent"].values())
            and set(result["absent"]) == {"gateway", "fixture", "network"}
        ):
            raise RuntimeError("native cleanup unverified")
        return result

    cell_pass = False
    if loaded:
        cell_pass, cleanup = attempt("native_cell_cleanup", cell_cleanup)
    else:
        errors.append({"stage": "native_cell_cleanup", "class": "PrerequisiteUnverified"})

    credentials = (
        "local-profile.yaml", "local-control.key", "health.url", "proxy-info.json",
        "private.pem", "token-alpha.txt", "token-beta.txt", "token-revoked.txt",
        "token-wrong-audience.txt", "token-wrong-issuer.txt", "token-expired.txt",
        "token-forged.txt", "auth-header", "tunnel.yaml",
    )
    credentials_pass = True
    for name in credentials:
        def remove():
            p = root / name
            p.unlink(missing_ok=True)
            if p.exists() or p.is_symlink():
                raise RuntimeError("credential remains")
        ok, _ = attempt("unlink_" + name, remove)
        credentials_pass = credentials_pass and ok

    cleanup_pass = ingress_tunnel and ingress_gateway and fixture and network and cell_pass and credentials_pass
    receipt = {
        "attempt": attempt_no,
        "prefix": prefix,
        "state_sha256": digest,
        "deadline": state["expires_at"],
        "triggered_at": marker["observed"],
        "cleanup_completed_at": time.time(),
        "stopped_at": stopped,
        "witness_sha256": witness_sha,
        "witness_pass": witness_pass,
        "cleanup": cleanup,
        "cleanup_pass": cleanup_pass,
        "errors": errors,
        "credentials_absent": credentials_pass,
    }
    append_journal(journal_path, receipt)
    atomic_replace_json(root / "expiry-receipt.json", receipt)
    return 0 if cleanup_pass and witness_pass else 255


def main():
    if len(sys.argv) != 7:
        return 255
    mode, root_s, digest, lease_path, cell_path, prefix = sys.argv[1:]
    root = Path(root_s)
    if mode not in ("check", "expire") or not re.fullmatch(r"[a-f0-9]{64}", digest) or not re.fullmatch(r"tb-smoke-[a-f0-9]{12}", prefix):
        return 255
    if root.resolve() != root or root.is_symlink():
        return 255
    if hasattr(os, "getuid"):
        if root.stat().st_uid != os.getuid() or stat.S_IMODE(root.stat().st_mode) != 0o700:
            return 255
    state_path = root / "cell.json"
    if state_path.is_symlink() or not state_path.is_file():
        return 255
    raw = state_path.read_bytes()
    if hashlib.sha256(raw).hexdigest() != digest:
        return 255
    state = json.loads(raw)
    if state.get("prefix") != prefix:
        return 255
    lease = load_module("pinned_lease", lease_path)
    lease.validate(root, state, state["issued_at"])
    expired = root / "expired.json"
    now = time.time()
    if mode == "check":
        return 1 if expired.exists() or expired.is_symlink() or now >= state["expires_at"] else 0
    if now < state["expires_at"]:
        return 255
    if not expired.exists() and not expired.is_symlink():
        durable_write(expired, {"prefix": prefix, "state_sha256": digest, "deadline": state["expires_at"], "observed": now})
    if expired.is_symlink() or not expired.is_file():
        return 255
    marker = json.loads(expired.read_text())
    if marker.get("prefix") != prefix or marker.get("state_sha256") != digest:
        return 255
    return finish(root, state, prefix, digest, marker, cell_path)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:
        print(type(exc).__name__, file=sys.stderr)
        sys.exit(255)
