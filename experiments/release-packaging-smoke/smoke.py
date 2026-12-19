"""Disposable public controller packaging smoke."""
import json
import os
from pathlib import Path
import subprocess
import tempfile

with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    seed = {
        "schema": "g1-go-belt-controller/v1", "generation": 1,
        "belts": {
            "reader": {"version": 1, "tools": ["demo.status"]},
            "operator": {"version": 1, "tools": ["demo.other"]},
            "admin": {"version": 1, "tools": ["demo.admin"]},
        },
        "principals": {
            "alice": {"selected": "reader", "revoked": False, "grants": ["demo.status"]},
            "bob": {"selected": "admin", "revoked": False, "grants": ["demo.admin"]},
        },
    }
    (root / "seed.json").write_text(json.dumps(seed))
    def run(op, *args):
        p = subprocess.run([os.environ["BELTCTL"], op, "-state", str(root / "state.json"), *args],
                           capture_output=True, text=True, timeout=15, check=True)
        return json.loads(p.stdout)
    if run("init", "-seed", str(root / "seed.json"))["status"] != "INITIALIZED":
        raise RuntimeError("initialization failed")
    if run("read")["generation"] != 1:
        raise RuntimeError("readback failed")
    if run("allow", "-principal", "alice", "-tool", "demo.status")["allowed"] is not True:
        raise RuntimeError("initial selection failed")
    run("select", "-principal", "alice", "-belt", "operator", "-expected", "1")
    if run("allow", "-principal", "alice", "-tool", "demo.status")["allowed"] is not False:
        raise RuntimeError("selection readback failed")
    print("Disposable CLI packaging smoke PASS")
