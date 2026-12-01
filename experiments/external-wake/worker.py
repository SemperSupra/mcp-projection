#!/usr/bin/env python3
"""Fixed synthetic effect: commit one tiny file exactly once; no network or other actions."""
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import time

def main():
    if len(sys.argv) != 4 or sys.argv[2] not in ("first", "repeat", "conflict") or sys.argv[3] not in ("v1", "v2"):
        raise SystemExit(2)
    root = Path(sys.argv[1]).resolve(strict=True)
    phase, revision = sys.argv[2:]
    if root.name.startswith("synthetic-wake-") is False:
        raise SystemExit(2)
    effect = json.dumps({"schema": "synthetic-effect/v1", "occurrence": "fixture-occurrence-001",
        "revision": revision, "value": "PUBLIC_SYNTHETIC_" + revision}, sort_keys=True).encode() + b"\n"
    target = root / "effect.json"
    with tempfile.NamedTemporaryFile(dir=root, prefix="stage-", delete=False) as fp:
        temp = Path(fp.name)
        fp.write(effect)
        fp.flush()
        os.fsync(fp.fileno())
    try:
        try:
            os.link(temp, target)
            disposition = "COMMITTED"
            fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
        except FileExistsError:
            disposition = "NOOP" if target.read_bytes() == effect else "CONFLICT"
    finally:
        temp.unlink()
    record = {"schema": "synthetic-worker-attempt/v1", "phase": phase, "revision": revision,
        "disposition": disposition, "effect_sha256": hashlib.sha256(target.read_bytes()).hexdigest(),
        "uid": os.getuid(), "invocation_id": os.getenv("INVOCATION_ID"), "at_ns": time.time_ns()}
    with tempfile.NamedTemporaryFile(dir=root, prefix="attempt-", mode="w", delete=False) as fp:
        path = Path(fp.name)
        json.dump(record, fp, sort_keys=True)
        fp.flush()
        os.fsync(fp.fileno())
    os.replace(path, root / (phase + ".json"))

if __name__ == "__main__":
    main()
