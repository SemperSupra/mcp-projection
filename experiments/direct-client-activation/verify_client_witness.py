#!/usr/bin/env python3
"""Correlate a disposable live fixture's client results with host witnesses.
Offline evidence check, not a credential, client-identity or hosted-service attestation.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys

MAX_BYTES = 1 << 20
NONCE = re.compile(r"[a-z0-9]{16,48}\Z")
INSTANCE = re.compile(r"[0-9a-f]{32}\Z")
PAYLOAD = b"toolbelt-direct-synthetic-fixture\n" * 4096
PAYLOAD_HASH = hashlib.sha256(PAYLOAD).hexdigest()
ORDER = (("storage", "status"), ("shell", "status"),
         ("storage", "copy_fixture"), ("shell", "pty_fixture"),
         ("storage", "copy_fixture"), ("shell", "pty_fixture"))


class InvalidEvidence(ValueError):
    pass


def need(ok, reason):
    if not ok:
        raise InvalidEvidence(reason)


def read_bytes(path):
    with Path(path).open("rb") as f:
        raw = f.read(MAX_BYTES + 1)
    need(len(raw) <= MAX_BYTES, "EVIDENCE_SIZE_LIMIT")
    return raw


def unique_object(items):
    result = {}
    for key, value in items:
        need(key not in result, "DUPLICATE_JSON_FIELD")
        result[key] = value
    return result


def bad_constant(_):
    raise InvalidEvidence("NONFINITE_JSON")


def parse(raw):
    return json.loads(raw, object_pairs_hook=unique_object, parse_constant=bad_constant)


def rows(raw):
    return [parse(line) for line in raw.splitlines()]


def check_rows(items, nonce, instance, mode):
    expected = ORDER if mode == "full" else ORDER[:2]
    need(isinstance(items, list) and len(items) == len(expected), "WITNESS_COUNT")
    for i, (row, (role, operation)) in enumerate(zip(items, expected)):
        need(isinstance(row, dict), "ROW_SCHEMA")
        common = {"instance": instance, "nonce": nonce, "role": role,
                  "operation": operation, "ok": True}
        if operation == "status":
            specific = {"read_only": True}
            if role == "storage":
                specific["sha256"] = PAYLOAD_HASH
            else:
                specific["identity"] = "fixture-only"
        else:
            specific = {"replay": i >= 4, "sha256": PAYLOAD_HASH if role == "storage"
                        else hashlib.sha256(nonce.encode("ascii")).hexdigest()}
            if role == "storage":
                specific["bytes"] = len(PAYLOAD)
            elif i < 4:
                specific["pty_native_witness"] = True
        wanted = dict(common, **specific)
        # True must not be accepted as integer 1 (nor vice versa).
        need(set(row) == set(wanted) and all(type(row[k]) is type(v) and row[k] == v
                                              for k, v in wanted.items()), "ROW_MISMATCH")
    return len(items)


def correlate(activation, baseline_raw, final_raw, client, nonce, mode):
    need(mode in ("read-only", "full"), "MODE")
    need(isinstance(nonce, str) and NONCE.fullmatch(nonce), "NONCE_FORMAT")
    need(isinstance(activation, dict) and activation.get("mode") == "activate-live"
         and all(activation.get(k) is True for k in ("hosted_runtime_ready",
             "tunnel_process_stopped", "fixture_cleanup_verified",
             "native_final_witness_captured"))
         and "failure_class" not in activation, "LIVE_RECEIPT_REQUIRED")
    checks = activation.get("checks")
    need(isinstance(checks, list) and all(isinstance(c, dict) and c.get("pass") is True
         for c in checks), "ACTIVATION_CHECK_FAILED")
    need({"fixture_started", "native_gateway_preflight", "official_doctor",
          "native_runtime_ready_and_poll_observed"} <= {c.get("name") for c in checks},
         "ACTIVATION_CHECK_MISSING")
    need(baseline_raw.endswith(b"\n") and final_raw.startswith(baseline_raw)
         and final_raw.endswith(b"\n"), "BASELINE_PREFIX")
    base, final = rows(baseline_raw), rows(final_raw)
    need(len(base) == len(ORDER) and isinstance(base[0], dict), "BASELINE_COUNT")
    instance, old_nonce = base[0].get("instance"), base[0].get("nonce")
    need(isinstance(instance, str) and INSTANCE.fullmatch(instance), "INSTANCE_FORMAT")
    need(isinstance(old_nonce, str) and NONCE.fullmatch(old_nonce) and old_nonce != nonce,
         "FRESH_NONCE_REQUIRED")
    check_rows(base, old_nonce, instance, "full")
    delta = final[len(base):]
    # Dedicated lease: reject unrelated/interleaved operations, including old-nonce replays.
    count = check_rows(delta, nonce, instance, mode)
    check_rows(client, nonce, instance, mode)
    need(client == delta, "CLIENT_NATIVE_MISMATCH")
    baseline_sha = hashlib.sha256(baseline_raw).hexdigest()
    final_sha = hashlib.sha256(final_raw).hexdigest()
    need(activation.get("native_baseline_sha256") == baseline_sha, "BASELINE_DIGEST_MISMATCH")
    need(activation.get("native_final_sha256") == final_sha, "FINAL_DIGEST_MISMATCH")
    return {"status": "CORRELATED", "mode": mode, "calls": count,
            "fresh_nonce": True, "baseline_sha256": baseline_sha,
            "native_final_sha256": final_sha, "capture_digest_matched": True,
            "client_identity_attested": False, "hosted_service_independently_attested": False}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--state", type=Path, required=True)
    p.add_argument("--client-results", type=Path, required=True,
                   help="JSON array of actual decoded tool result objects, in order")
    p.add_argument("--nonce", required=True)
    p.add_argument("--mode", choices=("read-only", "full"), required=True)
    a = p.parse_args()
    try:
        result = correlate(parse(read_bytes(a.state / "activation.json")),
                           read_bytes(a.state / "native.jsonl"),
                           read_bytes(a.state / "native-final.jsonl"),
                           parse(read_bytes(a.client_results)), a.nonce, a.mode)
        print(json.dumps(result, sort_keys=True))
        return 0
    except InvalidEvidence as e:
        print(json.dumps({"status": "REJECTED", "reason": str(e)}))
    except (OSError, ValueError, TypeError, RecursionError):
        print('{"status":"REJECTED","reason":"EVIDENCE_UNREADABLE_OR_INVALID"}')
    return 1


if __name__ == "__main__":
    sys.exit(main())
