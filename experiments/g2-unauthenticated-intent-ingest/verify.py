#!/usr/bin/env python3
"""Independent structural and integrity verifier for the unauthenticated-ingest receipt."""
import hashlib
import json
import pathlib
import sys
import subprocess

r = json.loads(pathlib.Path("out/receipt.json").read_text())
assert r["schema"] == "toolbelt-g2-unauthenticated-intent-ingest/v1"
assert r["source_revision"] == "e8d35cd15a60e7e3db2533205160cb2de7fafec3"
assert len(r["source_sha256"]) == 64
source = pathlib.Path("candidate/experiments/g2-extauthz-durable-intent/run.py")
assert subprocess.check_output(["git", "-C", "candidate", "rev-parse", "HEAD"], text=True).strip() == r["source_revision"]
assert hashlib.sha256(source.read_bytes()).hexdigest() == r["source_sha256"]
assert r["result"] == "UNAUTHENTICATED_INTENT_INGESTION_REPRODUCED" and r["pass"] is True
assert r["http_status"] == 204 and r["intent_rows"] == 1
assert r["stored_request_sha256"] == r["expected_request_sha256"]
assert r["stored_tool_sha256"] == r["expected_tool_sha256"]
assert r["schema_columns"] == ["request_sha256", "tool_sha256", "admitted_at"]
assert r["stored_timestamp_present"] is True and r["identity_fields_present"] is False
assert r["request_has_authorization_header"] is False
assert r["authorization_header_received"] is False
assert r["upstream_effect_exercised"] is False
assert r["production_network_exposure_proven"] is False
assert r["g2_full_acceptance"] is False
root = pathlib.Path("out")
sum_path = root / "SHA256SUMS"
lines = sum_path.read_text().splitlines()
assert lines == ["%s  receipt.json" % hashlib.sha256((root / "receipt.json").read_bytes()).hexdigest()]
print("INDEPENDENT_UNAUTHENTICATED_INGEST_RECEIPT=PASS")
