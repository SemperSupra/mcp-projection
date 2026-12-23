"""Run public synthetic release checks and emit a portable receipt.

Successor to PR #114 (schema v2): adds the four suites #114 omitted
(lifecycle-native, beltctl-parity, release-packaging-smoke,
controller-release-bundle) and a zero-test guard — a unittest suite
that reports 0 tests run fails even when discovery exits 0, and test
counts are recorded in the receipt.

Excluded deliberately: beltctl-parity's wheels job downloads from
PyPI and compares live release metadata (verify_pypi_metadata.py);
it needs network access at check time and duplicates the hash-pinned
SDK install this workflow already performs. It stays qualified by
its own workflow.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import sys
import tempfile
import time

UNITTEST_SUITES = ("synthetic-capability-lifecycle", "catalog-administration",
                   "catalog-controller-bridge", "catalog-sync-qualification",
                   "controller-mcp", "integrated-catalog",
                   "lifecycle-native", "beltctl-parity")

# Script-entry suites from the stack: (name, argv builder, pass marker).
# Each counts as one check; the zero-test guard does not apply because
# they are not unittest suites — exit code plus marker is the oracle.
def _script_suites(root, controller, source, tmp):
    return (
        ("release-packaging-smoke",
         [sys.executable, str(root / "experiments" / "release-packaging-smoke" / "smoke.py")],
         "Disposable CLI packaging smoke PASS"),
        ("controller-release-bundle",
         [sys.executable, str(root / "experiments" / "controller-release-bundle" / "package.py"),
          "--binary", str(controller), "--output", str(Path(tmp) / "bundle"),
          "--source", source],
         "Bundle verified"),
    )


_RAN = re.compile(r"^Ran (\d+) tests? in ", re.MULTILINE)


def _run(argv, root, timeout=90):
    started = time.monotonic()
    try:
        run = subprocess.run(argv, cwd=root, capture_output=True, text=True,
                             timeout=timeout)
        code, output = run.returncode, run.stdout + run.stderr
    except subprocess.TimeoutExpired:
        code, output = 124, "TIMEOUT"
    return code, output, round(time.monotonic() - started, 3)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--receipt", required=True, type=Path)
    parser.add_argument("--source", required=True)
    args = parser.parse_args()
    controller = Path(os.environ["BELTCTL"]).resolve()
    root = Path(__file__).resolve().parents[2]
    results = []
    for suite in UNITTEST_SUITES:
        code, output, elapsed = _run(
            [sys.executable, "-m", "unittest", "discover",
             "-s", str(root / "experiments" / suite), "-v"], root)
        match = _RAN.search(output)
        tests_run = int(match.group(1)) if match else None
        if code == 0 and not tests_run:
            # Zero-test guard: discovery exited 0 but ran nothing
            # (some Python versions exit 5 here instead; both fail,
            # and tests_run is recorded either way).
            code = 3
        results.append({"suite": suite, "kind": "unittest",
                        "exit_code": code, "tests_run": tests_run,
                        "elapsed_seconds": elapsed,
                        "output_sha256": hashlib.sha256(output.encode()).hexdigest()})
        print(suite, "PASS" if code == 0 else "FAIL", f"tests={tests_run}",
              flush=True)
        if code:
            print(output[-4000:], file=sys.stderr, flush=True)
    with tempfile.TemporaryDirectory() as tmp:
        for suite, argv, marker in _script_suites(root, controller,
                                                  args.source, tmp):
            code, output, elapsed = _run(argv, root)
            if code == 0 and marker not in output:
                code = 4  # script exited 0 without its pass marker
            results.append({"suite": suite, "kind": "script",
                            "exit_code": code, "checks_run": 1,
                            "elapsed_seconds": elapsed,
                            "output_sha256": hashlib.sha256(output.encode()).hexdigest()})
            print(suite, "PASS" if code == 0 else "FAIL", flush=True)
            if code:
                print(output[-4000:], file=sys.stderr, flush=True)
    receipt = {"schema": "public-toolbelt-release-check/v2",
               "source": args.source,
               "architecture": platform.machine(),
               "python": platform.python_version(),
               "controller_sha256": hashlib.sha256(controller.read_bytes()).hexdigest(),
               "scope": "synthetic-only", "suites": results,
               "tests_run_total": sum(r.get("tests_run") or 0 for r in results),
               "passed": all(r["exit_code"] == 0 for r in results)}
    args.receipt.parent.mkdir(parents=True, exist_ok=True)
    args.receipt.write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n")
    return 0 if receipt["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
