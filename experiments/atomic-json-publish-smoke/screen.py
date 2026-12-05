#!/usr/bin/env python3
"""Generic synthetic POSIX process-interruption smoke; not power-loss proof."""
import hashlib
import json
import os
from pathlib import Path
import platform
import signal
import subprocess
import sys
import tempfile

OLD = b'{"revision":1,"status":"old"}\n'
NEW = b'{"revision":2,"status":"new"}\n'
STAGES = ("open", "partial", "file_sync", "publish", "dir_sync", "nominal")


def require(ok, label):
    if not ok:
        raise RuntimeError(label)


def child(method, stage, directory):
    root = Path(directory)
    dest = root / "state.json"
    temp = root / "state.tmp"
    target = temp if method == "atomic" else dest

    def stop_here(name):
        if stage == name:
            os.kill(os.getpid(), signal.SIGKILL)

    with target.open("xb" if method == "atomic" else "wb") as stream:
        stop_here("open")
        stream.write(NEW[:9])
        stream.flush()
        os.fsync(stream.fileno())
        stop_here("partial")
        stream.write(NEW[9:])
        stream.flush()
        os.fsync(stream.fileno())
        stop_here("file_sync")
    if method == "atomic":
        os.replace(temp, dest)
    stop_here("publish")
    fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
        stop_here("dir_sync")
    finally:
        os.close(fd)


def screen():
    rows = []
    for method in ("direct", "atomic"):
        for stage in STAGES:
            with tempfile.TemporaryDirectory() as directory:
                dest = Path(directory) / "state.json"
                dest.write_bytes(OLD)
                p = subprocess.run(
                    [sys.executable, __file__, "--child", method, stage, directory],
                    timeout=10,
                    check=False,
                )
                actual = dest.read_bytes()
                status = "old" if actual == OLD else "new" if actual == NEW else "invalid"
                expected = (
                    ("old" if stage in ("open", "partial", "file_sync") else "new")
                    if method == "atomic" else
                    ("invalid" if stage in ("open", "partial") else "new")
                )
                require(p.returncode == (0 if stage == "nominal" else -signal.SIGKILL),
                        "child exit")
                require(status == expected, "file state")
                if status != "invalid":
                    require(json.loads(actual)["revision"] in (1, 2), "JSON revision")
                rows.append(dict(method=method, stage=stage, child_exit=p.returncode,
                                 state=status, expected=expected,
                                 orphan_temp=(Path(directory) / "state.tmp").exists(),
                                 bytes_sha256=hashlib.sha256(actual).hexdigest()))
    require(len(rows) == 12, "matrix size")
    require(sum(r["state"] == "invalid" for r in rows if r["method"] == "direct") == 2,
            "weak control")
    require(all(r["state"] != "invalid" for r in rows if r["method"] == "atomic"),
            "atomic state")
    return dict(schema="atomic-json-smoke/1", architecture=platform.machine(),
                python=platform.python_version(), source_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                cells=len(rows), rows=rows)


if __name__ == "__main__":
    if len(sys.argv) == 5 and sys.argv[1] == "--child":
        child(*sys.argv[2:])
    elif len(sys.argv) == 1:
        print(json.dumps(screen(), sort_keys=True, indent=2))
    else:
        sys.exit("invalid arguments")
