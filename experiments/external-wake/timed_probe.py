#!/usr/bin/env python3
"""Exercise actual native transient systemd timers on a disposable standard hosted Linux VM."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import uuid

def require(ok, label):
    if not ok:
        raise AssertionError(label)

def native(*args, check=True):
    return subprocess.run(list(args), text=True, capture_output=True, timeout=12, check=check)

def main():
    require(os.getenv("GITHUB_ACTIONS") == "true", "hosted qualification only")
    require(os.getenv("RUNNER_ENVIRONMENT") == "github-hosted", "standard hosted venue only")
    require(os.getuid() != 0, "controller must not be root")
    output = Path(sys.argv[1]).resolve()
    scratch = Path(os.environ["RUNNER_TEMP"]).resolve()
    worker = Path(__file__).with_name("worker.py").resolve()
    user = str(os.getuid())
    group = str(os.getgid())
    units = []
    attempts = []
    with tempfile.TemporaryDirectory(prefix="synthetic-wake-", dir=scratch) as name:
        root = Path(name)
        try:
            baseline = None
            for phase, rev, expected in (("first", "v1", "COMMITTED"), ("repeat", "v1", "NOOP"), ("conflict", "v2", "CONFLICT")):
                unit = "synthetic-wake-" + uuid.uuid4().hex
                units.append(unit)
                marker = root / (phase + ".json")
                require(not marker.exists(), "no previous attempt marker")
                before = time.monotonic()
                native("sudo", "-n", "systemd-run", "--quiet", "--unit=" + unit,
                       "--on-active=2s", "--timer-property=AccuracySec=100ms",
                       "--remain-after-exit", "--uid=" + user, "--gid=" + group,
                       "--property=NoNewPrivileges=yes", "--property=PrivateNetwork=yes",
                       "--property=ProtectSystem=strict", "--property=ReadWritePaths=" + name,
                       "--property=RuntimeMaxSec=15s", "--property=TimeoutStartSec=10s",
                       "/usr/bin/python3", "-I", str(worker), name, phase, rev)
                require(not marker.exists(), "timer did not execute inline")
                deadline = before + 20
                while time.monotonic() < deadline and not marker.exists():
                    time.sleep(0.1)
                require(marker.exists(), "native timer readiness deadline")
                elapsed = time.monotonic() - before
                require(1.0 <= elapsed <= 20, "bounded independent timer elapsed")
                attempt = json.loads(marker.read_text())
                require(attempt["phase"] == phase and attempt["revision"] == rev and attempt["uid"] == os.getuid(), "worker identity")
                require(attempt["disposition"] == expected, "expected synthetic effect state")
                require(bool(attempt["invocation_id"]), "native service invocation identity")
                payload = (root / "effect.json").read_bytes()
                if baseline is None:
                    baseline = payload
                require(payload == baseline, "original committed effect preserved")
                require(attempt["effect_sha256"] == hashlib.sha256(baseline).hexdigest(), "independent effect digest")
                # Wait until provider records the service as finished, then stop both transient units.
                deadline = time.monotonic() + 8
                while time.monotonic() < deadline:
                    status = native("systemctl", "show", unit + ".service", "-p", "SubState", "-p", "Result", "-p", "ExecMainStatus").stdout
                    if "SubState=exited" in status:
                        break
                    time.sleep(0.1)
                require("SubState=exited" in status and "Result=success" in status and "ExecMainStatus=0" in status, "native terminal service state")
                native("sudo", "-n", "systemctl", "stop", unit + ".timer", unit + ".service")
                require(native("systemctl", "is-active", unit + ".timer", check=False).returncode != 0, "timer inactive")
                require(native("systemctl", "is-active", unit + ".service", check=False).returncode != 0, "service inactive")
                attempts.append({**attempt, "elapsed_ms": round(elapsed * 1000, 3), "native_service_result": "success", "timer_inactive": True, "service_inactive": True})
            require(len({x["invocation_id"] for x in attempts}) == 3, "three separate native invocations")
            require(len(list(root.glob("effect.json"))) == 1, "one synthetic committed effect")
            require(not list(root.glob("stage-*")), "no partial effect stages")
            receipt = {"schema": "synthetic-native-wake/v1", "source_commit": os.getenv("QUALIFICATION_SHA"),
                "run_id": os.getenv("GITHUB_RUN_ID"), "attempts": attempts, "unique_effects": 1,
                "mode": "native transient systemd timers, fixed public file effect",
                "actual_provider_task_delivery": "NOT_TESTED", "production_cutover": "NOT_AUTHORIZED"}
        finally:
            for unit in units:
                native("sudo", "-n", "systemctl", "stop", unit + ".timer", unit + ".service", check=False)
    require(not root.exists(), "scratch removed")
    receipt["scratch_removed"] = True
    output.write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n")
    print("SYNTHETIC_NATIVE_WAKE_PASS 3_INVOCATIONS ONE_EFFECT")

if __name__ == "__main__":
    main()
