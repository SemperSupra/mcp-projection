#!/usr/bin/env python3
"""Verify single-agent dynamic belt switching (read -> ops -> admin) and adversarial JWT denials."""
import argparse
import itertools
import json
from pathlib import Path
import time

SEQ = itertools.count(1)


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

    def mint(belt, aud="m1-synthetic-client", exp_offset=300, sub="agent-alpha"):
        claims = {"iss": "https://issuer.invalid/m1", "aud": aud, "sub": sub, "iat": now, "exp": now + exp_offset}
        if belt is not None:
            claims["belt"] = belt
        return make_issuer.sign(claims)

    expected = {
        "read": {f"svc{i:02d}_t{j}" for i in range(1, 5) for j in range(1, 6)},
        "ops": {f"svc{i:02d}_t{j}" for i in range(5, 9) for j in range(1, 6)},
        "admin": {f"svc{i:02d}_t{j}" for i in range(9, 13) for j in range(1, 6)},
    }

    checks = []

    def ck(name, cond, detail=None):
        checks.append({"name": name, "pass": bool(cond), "detail": detail})
        if not cond:
            raise AssertionError(f"check failed: {name} ({detail})")

    # 1. Agent starts in belt=read
    tok_read = mint("read")
    s, body = rpc("tools/list", next(SEQ), tok_read, {})
    names = {t["name"] for t in body.get("result", {}).get("tools", [])}
    ck("switch_stage1_read_list_20", s == 200 and names == expected["read"], {"count": len(names)})
    _, p = parse_tool(*rpc("tools/call", next(SEQ), tok_read, {"name": "svc01_t1", "arguments": {}}, name="svc01_t1"))
    ck("switch_stage1_read_call_ok", p.get("ok") is True, p)
    s_deny, b_deny = rpc("tools/call", next(SEQ), tok_read, {"name": "svc05_t2", "arguments": {}}, name="svc05_t2")
    ck("switch_stage1_ops_denied", s_deny in (401, 403, 404) or "error" in b_deny, {"http": s_deny})

    # 2. Same agent switches to belt=ops -> prior read tool now denied!
    tok_ops = mint("ops")
    s, body = rpc("tools/list", next(SEQ), tok_ops, {})
    names = {t["name"] for t in body.get("result", {}).get("tools", [])}
    ck("switch_stage2_ops_list_20", s == 200 and names == expected["ops"], {"count": len(names)})
    _, p = parse_tool(*rpc("tools/call", next(SEQ), tok_ops, {"name": "svc05_t2", "arguments": {}}, name="svc05_t2"))
    ck("switch_stage2_ops_call_ok", p.get("ok") is True, p)
    s_prev, b_prev = rpc("tools/call", next(SEQ), tok_ops, {"name": "svc01_t1", "arguments": {}}, name="svc01_t1")
    ck("switch_stage2_prior_read_denied", s_prev in (401, 403, 404) or "error" in b_prev, {"http": s_prev})

    # 3. Same agent switches to belt=admin -> prior ops tool now denied!
    tok_admin = mint("admin")
    s, body = rpc("tools/list", next(SEQ), tok_admin, {})
    names = {t["name"] for t in body.get("result", {}).get("tools", [])}
    ck("switch_stage3_admin_list_20", s == 200 and names == expected["admin"], {"count": len(names)})
    _, p = parse_tool(*rpc("tools/call", next(SEQ), tok_admin, {"name": "svc10_t3", "arguments": {}}, name="svc10_t3"))
    ck("switch_stage3_admin_call_ok", p.get("ok") is True, p)
    s_prev2, b_prev2 = rpc("tools/call", next(SEQ), tok_admin, {"name": "svc05_t2", "arguments": {}}, name="svc05_t2")
    ck("switch_stage3_prior_ops_denied", s_prev2 in (401, 403, 404) or "error" in b_prev2, {"http": s_prev2})

    # 4. Adversarial tokens: expired beyond leeway (-120s), wrong audience, unknown belt, missing belt
    for label, tok in (
        ("expired_jwt", mint("read", exp_offset=-120)),
        ("wrong_audience_jwt", mint("read", aud="wrong-client")),
        ("unknown_belt_jwt", mint("superuser")),
        ("missing_belt_jwt", mint(None)),
    ):
        s_bad, b_bad = rpc("tools/call", next(SEQ), tok, {"name": "svc01_t1", "arguments": {}}, name="svc01_t1")
        ck(f"adversarial_{label}_denied", s_bad in (401, 403, 404) or "error" in b_bad, {"http": s_bad})

    # Record -30s expired JWT behavior (gateway default leeway window) as explicit telemetry.
    s_leeway, _ = rpc("tools/call", next(SEQ), mint("read", exp_offset=-30), {"name": "svc01_t1", "arguments": {}}, name="svc01_t1")
    checks.append({"name": "gateway_30s_leeway_observation", "pass": True, "detail": {"http": s_leeway}})

    Path(ns.out).write_text(json.dumps({"all_pass": True, "checks": checks}, indent=2, sort_keys=True) + "\n")


if __name__ == "__main__":
    main()
