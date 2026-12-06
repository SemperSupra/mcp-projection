#!/usr/bin/env python3
"""Actual local file publication and a sampled time boundary, not a hard atomic fence."""
import ast
import hashlib
import json
import os
from pathlib import Path
import platform
import sys
import tempfile
import time

DONOR = "3cc699fe67c77fdc3ababe18e43db9ebb8fa253f"
def require(ok, label):
    if not ok:
        raise RuntimeError(label)
def load_gate(path):
    raw = Path(path).read_bytes()
    blob = hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()
    require(blob == DONOR, "source identity")
    classes = [n for n in ast.parse(raw).body if isinstance(n, ast.ClassDef) and n.name == "DeadlineGate"]
    require(len(classes) == 1, "gate definition")
    scope = {}
    exec(compile(ast.Module(body=classes, type_ignores=[]), "<pinned-public-gate>", "exec"), scope)
    return scope["DeadlineGate"]
def clocks():
    return time.time_ns(), time.clock_gettime_ns(time.CLOCK_BOOTTIME)
def wait_past(boot_limit, deadline):
    stop = time.monotonic() + 4
    while True:
        wall, boot = clocks()
        if wall >= deadline + 20_000_000 and boot >= boot_limit + 20_000_000:
            return
        require(time.monotonic() < stop, "clock wait budget")
        time.sleep(0.005)
def trial(Gate, policy, phase):
    with tempfile.TemporaryDirectory() as d:
        root = Path(d)
        stage, target = root / "staged", root / "effect"
        data = b"synthetic immutable effect\n"
        with stage.open("xb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        wall, boot = clocks()
        deadline = wall + 750_000_000
        gate = Gate(deadline, wall, boot)
        boot_limit = gate.boot_limit
        admit = clocks()
        require(gate.permit(*admit), "positive admission")
        # In the late scenario, either staging/dispatch is delayed before
        # the boundary check, or dispatch is delayed after the last check.
        if phase == "late" and policy != "check_then_delay":
            wait_past(boot_limit, deadline)
        checked = clocks()
        allowed = True if policy == "admit_only" else gate.permit(*checked)
        if phase == "late" and policy == "check_then_delay":
            wait_past(boot_limit, deadline)
        effect_start = effect_end = None
        if allowed:
            effect_start = clocks()
            os.link(stage, target)
            effect_end = clocks()
        present = target.is_file()
        require(present == allowed, "independent file inventory")
        if present:
            require(target.read_bytes() == data, "independent exact effect")
        def rel(pair):
            return None if pair is None else {"wall_ns":pair[0]-deadline,"boot_ns":pair[1]-boot_limit}
        late = present and effect_start[0] >= deadline and effect_start[1] >= boot_limit
        timely = present and effect_end[0] < deadline and effect_end[1] < boot_limit
        row = dict(policy=policy,phase=phase,admitted=True,allowed=allowed,present=present,
            effect_sha256=hashlib.sha256(target.read_bytes()).hexdigest() if present else None,
            admit=rel(admit),checked=rel(checked),effect_start=rel(effect_start),effect_end=rel(effect_end),
            late_effect=bool(late),timely_effect=bool(timely))
        if phase == "early":
            require(timely, "positive early effect")
        elif policy == "recheck":
            require(not present and not allowed, "late boundary denial")
        else:
            require(late, "late effect negative control")
        return row
def main():
    Gate = load_gate(sys.argv[1])
    rows = [trial(Gate,p,s) for p in ("admit_only","recheck","check_then_delay") for s in ("early","late")]
    require(len(rows) == 6, "matrix")
    print(json.dumps({"schema":"generic-clock-effect-smoke/1","arch":platform.machine(),
        "python":platform.python_version(),"donor_blob":DONOR,"rows":rows},sort_keys=True,indent=2))
if __name__ == "__main__":
    main()
