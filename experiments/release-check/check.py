"""Run public synthetic release checks and emit a portable receipt."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
import time

SUITES = ("synthetic-capability-lifecycle", "catalog-administration",
          "catalog-controller-bridge", "catalog-sync-qualification",
          "controller-mcp", "integrated-catalog")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--receipt", required=True, type=Path)
    parser.add_argument("--source", required=True)
    args = parser.parse_args()
    controller = Path(os.environ["BELTCTL"]).resolve()
    root = Path(__file__).resolve().parents[2]
    results = []
    for suite in SUITES:
        started = time.monotonic()
        try:
            run = subprocess.run([sys.executable, "-m", "unittest", "discover",
                                  "-s", str(root / "experiments" / suite), "-v"],
                                 cwd=root, capture_output=True, text=True, timeout=90)
            code = run.returncode
            output = run.stdout + run.stderr
        except subprocess.TimeoutExpired:
            code, output = 124, "TIMEOUT"
        results.append({"suite": suite, "exit_code": code,
                        "elapsed_seconds": round(time.monotonic() - started, 3),
                        "output_sha256": hashlib.sha256(output.encode()).hexdigest()})
        print(suite, "PASS" if code == 0 else "FAIL", flush=True)
        if code:
            print(output[-4000:], file=sys.stderr, flush=True)
    receipt = {"schema": "public-toolbelt-release-check/v1", "source": args.source,
               "architecture": platform.machine(), "python": platform.python_version(),
               "controller_sha256": hashlib.sha256(controller.read_bytes()).hexdigest(),
               "scope": "synthetic-only", "suites": results,
               "passed": all(r["exit_code"] == 0 for r in results)}
    args.receipt.parent.mkdir(parents=True, exist_ok=True)
    args.receipt.write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n")
    return 0 if receipt["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
