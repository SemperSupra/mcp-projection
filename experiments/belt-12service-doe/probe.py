#!/usr/bin/env python3
"""Verify 12-service / 60-tool / 3-belt per-principal isolation + pre-commit deadline + reconciliation."""
import argparse
import hashlib
import itertools
import json
from pathlib import Path
import time

SEQ = itertools.count(1)
OWNER_SECRET = "synthetic-effect-owner-token-r30"
OWNER_DIGEST = hashlib.sha256(OWNER_SECRET.encode()).hexdigest()


def parse_tool(status, body):
    res = body.get("result", {})
    payload = json.loads(res["content"][0]["text"])
    return status, payload


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ns = ap.parse_args()

    from modern_mcp import rpc
    import make_issuer

    now = int(time.time())
    tokens = {
        "read": make_issuer.sign({"iss": "https://issuer.invalid/m1", "aud": "m1-synthetic-client", "sub": "reader", "belt": "read", "iat": now, "exp": now + 300}),
        "ops": make_issuer.sign({"iss": "https://issuer.invalid/m1", "aud": "m1-synthetic-client", "sub": "operator", "belt": "ops", "iat": now, "exp": now + 300}),
        "admin": make_issuer.sign({"iss": "https://issuer.invalid/m1", "aud": "m1-synthetic-client", "sub": "admin", "belt": "admin", "iat": now, "exp": now + 300}),
    }

    checks = []

    def ck(name, cond, detail=None):
        checks.append({"name": name, "pass": bool(cond), "detail": detail})
        if not cond:
            raise AssertionError(f"check failed: {name} ({detail})")

    expected = {
        "read": {f"svc{i:02d}_t{j}" for i in range(1, 5) for j in range(1, 6)},
        "ops": {f"svc{i:02d}_t{j}" for i in range(5, 9) for j in range(1, 6)},
        "admin": {f"svc{i:02d}_t{j}" for i in range(9, 13) for j in range(1, 6)},
    }

    for belt, tok in tokens.items():
        s, body = rpc("tools/list", next(SEQ), tok, {})
        names = {t["name"] for t in body.get("result", {}).get("tools", [])}
        ck(f"belt_{belt}_sees_20_tools", s == 200 and names == expected[belt], {"count": len(names)})

    # Positive in-belt invocation on each belt
    for belt, tool in (("read", "svc01_t1"), ("ops", "svc05_t2"), ("admin", "svc10_t3")):
        s, body = rpc("tools/call", next(SEQ), tokens[belt], {"name": tool, "arguments": {}}, name=tool)
        _, p = parse_tool(s, body)
        ck(f"in_belt_{belt}_{tool}", s == 200 and p.get("ok") is True, p)

    # Cross-belt denial checks
    for belt, forbidden in (("read", "svc05_t1"), ("ops", "svc09_t1"), ("admin", "svc01_t1")):
        s, body = rpc("tools/call", next(SEQ), tokens[belt], {"name": forbidden, "arguments": {}}, name=forbidden)
        ck(f"cross_belt_denied_{belt}_{forbidden}", s in (401, 403, 404) or "error" in body, {"http": s, "body": body})

    # Admin pre-commit deadline + EffectReceiver lifecycle on svc09_t5
    _, d_past = parse_tool(*rpc("tools/call", next(SEQ), tokens["admin"], {
        "name": "svc09_t5", "arguments": {"action": "admit", "epoch": 1, "op_id": "op-late", "deadline_ns": time.time_ns() - 1_000_000},
    }, name="svc09_t5"))
    ck("admin_deadline_exceeded_denied", d_past.get("ok") is False and d_past.get("code") == "DEADLINE_EXCEEDED", d_past)

    future_ns = time.time_ns() + 60_000_000_000
    _, d_ok = parse_tool(*rpc("tools/call", next(SEQ), tokens["admin"], {
        "name": "svc09_t5", "arguments": {"action": "admit", "epoch": 1, "op_id": "op-1", "deadline_ns": future_ns},
    }, name="svc09_t5"))
    ck("admin_admit_before_deadline", d_ok.get("ok") is True and d_ok.get("status") == "inflight", d_ok)

    _, d_cancel = parse_tool(*rpc("tools/call", next(SEQ), tokens["admin"], {
        "name": "svc09_t5", "arguments": {"action": "client_cancel", "op_id": "op-1"},
    }, name="svc09_t5"))
    ck("admin_cancel_uncertain", d_cancel.get("status") == "uncertain_inflight", d_cancel)

    _, d_rec = parse_tool(*rpc("tools/call", next(SEQ), tokens["admin"], {
        "name": "svc09_t5", "arguments": {
            "action": "reconcile_owner", "op_id": "op-1", "checkpoint_id": "ckpt-001",
            "workset_id": "ws-toolbelt-r28", "actor_id": "actor-primary", "generation": 1,
            "outcome": "committed", "owner_token": OWNER_SECRET,
        },
    }, name="svc09_t5"))
    ck("admin_reconcile_terminal", d_rec.get("status") == "reconciled_terminal", d_rec)

    Path(ns.out).write_text(json.dumps({"all_pass": True, "checks": checks}, indent=2, sort_keys=True) + "\n")


if __name__ == "__main__":
    main()
