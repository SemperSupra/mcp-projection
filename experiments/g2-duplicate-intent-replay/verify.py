#!/usr/bin/env python3
"""Independent verifier for the exact-source duplicate-ingest receipt."""
import hashlib
import json
import pathlib
import subprocess

r = json.loads(pathlib.Path("out/receipt.json").read_text())
assert r["schema"] == "toolbelt-g2-duplicate-intent-replay/v1"
assert r["source_revision"] == "e8d35cd15a60e7e3db2533205160cb2de7fafec3"
source = pathlib.Path("candidate/experiments/g2-extauthz-durable-intent/run.py")
assert subprocess.check_output(["git", "-C", "candidate", "rev-parse", "HEAD"], text=True).strip() == r["source_revision"]
assert hashlib.sha256(source.read_bytes()).hexdigest() == r["source_sha256"]
assert r["result"] == "IDENTICAL_DUPLICATE_REJECTED_WITH_UNCHANGED_SINGLE_INTENT"
assert r["pass"] is True and r["http_statuses"] == [204, 503]
assert r["intent_rows"] == 1 and r["stored_timestamp_present"] is True
assert r["stored_request_sha256"] == r["expected_request_sha256"]
assert r["stored_tool_sha256"] == r["expected_tool_sha256"]
assert r["schema_columns"] == ["request_sha256", "tool_sha256", "admitted_at"]
assert r["authorization_headers_received"] == [False, False]
assert r["request_has_authorization_header"] is False
assert r["identical_request_bytes"] is True and r["identity_fields_present"] is False
assert r["upstream_effect_exercised"] is False
assert r["crash_semantics_exercised"] is False
assert r["production_network_exposure_proven"] is False
assert r["g2_full_acceptance"] is False
root = pathlib.Path("out")
expected = "%s  receipt.json" % hashlib.sha256((root / "receipt.json").read_bytes()).hexdigest()
assert (root / "SHA256SUMS").read_text().splitlines() == [expected]
print("INDEPENDENT_DUPLICATE_INGEST_REPLAY_RECEIPT=PASS")
