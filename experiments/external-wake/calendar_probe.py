#!/usr/bin/env python3
"""Public-synthetic calendar oracle qualification; no live tasks or scheduling."""
import json
import os
import re
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path
import sys

UTC = timezone.utc
ENV = {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "TZ": "UTC"}

def require(ok, label):
    if not ok:
        raise AssertionError(label)

def native_calendar(expr, base, expected):
    proc = subprocess.run(
        ["systemd-analyze", "calendar", "--base-time=" + base,
         "--iterations=" + str(len(expected)), expr],
        text=True, capture_output=True, timeout=10, env=ENV,
    )
    require(proc.returncode == 0, "native calendar evaluation")
    found = re.findall(r"(?:Next elapse|Iteration #\d+):\s+\w{3} (\d{4}-\d\d-\d\d \d\d:\d\d:\d\d) UTC", proc.stdout)
    require(found == expected, "native calendar expected UTC sequence")
    return found

def fixed_utc_occurrence(start, seconds, ordinal, count=None, until=None):
    """Finite boundary reference only; not an RRULE parser or delivery engine."""
    require(start.tzinfo == UTC and seconds > 0 and ordinal >= 1, "fixed UTC inputs")
    if count is not None and ordinal > count:
        return None
    instant = start + timedelta(seconds=seconds * (ordinal - 1))
    return None if until is not None and instant > until else instant

def main():
    cases = {}
    cases["spring_gap"] = native_calendar("*-*-* 02:30:00 Europe/Berlin",
        "2026-03-28 00:00:00 UTC", ["2026-03-28 01:30:00", "2026-03-30 00:30:00", "2026-03-31 00:30:00"])
    cases["fall_fold"] = native_calendar("*-*-* 02:30:00 Europe/Berlin",
        "2026-10-24 00:00:00 UTC", ["2026-10-24 00:30:00", "2026-10-25 00:30:00", "2026-10-26 01:30:00"])
    cases["weekly_dst"] = native_calendar("Fri *-*-* 08:00:00 Europe/Berlin",
        "2026-03-27 00:00:00 UTC", ["2026-03-27 07:00:00", "2026-04-03 06:00:00", "2026-04-10 06:00:00"])
    cases["utc_daily"] = native_calendar("*-*-* 12:00:00 UTC",
        "2026-03-28 00:00:00 UTC", ["2026-03-28 12:00:00", "2026-03-29 12:00:00", "2026-03-30 12:00:00"])
    bad = subprocess.run(["systemd-analyze", "calendar", "not-a-calendar"], capture_output=True, timeout=10, env=ENV)
    require(bad.returncode != 0, "malformed calendar rejected")
    start = datetime(2026, 1, 1, 0, 0, tzinfo=UTC)
    require(fixed_utc_occurrence(start, 3600, 1, count=2) == start, "inclusive first occurrence")
    require(fixed_utc_occurrence(start, 3600, 2, count=2) == start + timedelta(hours=1), "last count")
    require(fixed_utc_occurrence(start, 3600, 3, count=2) is None, "count exhaustion")
    require(fixed_utc_occurrence(start, 3600, 2, until=start + timedelta(hours=1)) is not None, "inclusive until")
    require(fixed_utc_occurrence(start, 3600, 3, until=start + timedelta(hours=1)) is None, "until exhaustion")
    receipt = {"schema": "synthetic-calendar-reference/v1", "source_commit": os.getenv("QUALIFICATION_SHA", "local"),
        "run_id": os.getenv("GITHUB_RUN_ID", "local"), "native_calendar_cases": cases,
        "checks_passed": 10, "scope": "native calendar and finite fixed-UTC boundary reference only",
        "live_task_equivalence": "NOT_TESTED", "actual_delivery": "NOT_TESTED"}
    Path(sys.argv[1]).write_text(json.dumps(receipt, sort_keys=True, indent=2) + "\n")
    print("SYNTHETIC_CALENDAR_REFERENCE_PASS 10")

if __name__ == "__main__":
    main()
