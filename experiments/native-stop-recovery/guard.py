#!/usr/bin/env python3
"""R20 synthetic fault wrapper around R20 idempotent-recovery guard_core."""
import os
from pathlib import Path
import subprocess as sp
import sys
import guard_core


def run_with_fault():
    fault = os.getenv("R20_STOP_GATEWAY_FAULT", "0")
    if fault not in ("0", "1"):
        return 255
    if fault == "1" and len(sys.argv) == 7 and sys.argv[1] == "expire":
        root = Path(sys.argv[2])
        prefix = sys.argv[6]
        flag = root / "stop-gateway-fault-injected.flag"
        original_run = guard_core.sp.run

        def checked_run(cmd, *args, **kwargs):
            if cmd == ["systemctl", "--user", "stop", f"{prefix}-gateway.service"] and not flag.exists():
                with flag.open("x") as f:
                    f.write("injected\n")
                raise sp.CalledProcessError(1, cmd, stderr=b"synthetic stop gateway failure")
            return original_run(cmd, *args, **kwargs)

        guard_core.sp.run = checked_run
        try:
            return guard_core.main()
        finally:
            guard_core.sp.run = original_run
    return guard_core.main()


if __name__ == "__main__":
    try:
        sys.exit(run_with_fault())
    except Exception as exc:
        print(type(exc).__name__, file=sys.stderr)
        sys.exit(255)
