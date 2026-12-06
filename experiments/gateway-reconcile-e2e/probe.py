#!/usr/bin/env python3
"""End-to-end probe driving EffectReceiver through agentgateway across process restart."""
import argparse
import hashlib
import itertools
import json
from pathlib import Path
import subprocess
import sys
import time
import urllib.error
import urllib.request

SEQ = itertools.count(1)
OWNER_SECRET = "synthetic-effect-owner-token-r29"
OWNER_DIGEST = hashlib.sha256(OWNER_SECRET.encode()).hexdigest()


def wait_health(port):
    for _ in range(50):
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/health", timeout=1) as r:
                if r.status == 200:
                    return
        except Exception:
            time.sleep(0.1)
    raise RuntimeError(f"fixture on port {port} failed to become healthy")


def direct_rpc(port, method, ident, params=None):
    req = urllib.request.Request(
        f"http://127.0.0.1:{port}/mcp",
        data=json.dumps({"jsonrpc": "2.0", "id": ident, "method": method, "params": params or {}}).encode(),
        headers={"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=10) as r:
        return r.status, json.load(r)


def parse_tool(status, body):
    res = body.get("result", {})
    payload = json.loads(res["content"][0]["text"])
    return status, payload, res.get("isError")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--work-dir", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--port", type=int, default=39102)
    ap.add_argument("--direct-local", action="store_true")
    ns = ap.parse_args()

    work = Path(ns.work_dir)
    state_file = work / "receiver.json"
    fixture_py = Path(__file__).resolve().with_name("fixture.py")

    def spawn():
        p = subprocess.Popen(
            [sys.executable, str(fixture_py), "--state-file", str(state_file), "--owner-digest", OWNER_DIGEST, "--port", str(ns.port)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        wait_health(ns.port)
        return p

    if ns.direct_local:
        def call_tool(args, token=None):
            s, b = direct_rpc(ns.port, "tools/call", next(SEQ), {"name": "reconcile_op", "arguments": args})
            return parse_tool(s, b)
        alpha_tok = None
        beta_tok = None
    else:
        from modern_mcp import rpc
        import make_issuer
        now = int(time.time())
        alpha_tok = make_issuer.sign({
            "iss": "https://issuer.invalid/m1", "aud": "m1-synthetic-client",
            "sub": "alpha", "belt": "write", "client_id": "context-a2",
            "iat": now, "exp": now + 300,
        })
        beta_tok = make_issuer.sign({
            "iss": "https://issuer.invalid/m1", "aud": "m1-synthetic-client",
            "sub": "beta", "belt": "other", "client_id": "context-b1",
            "iat": now, "exp": now + 300,
        })
        def call_tool(args, token=alpha_tok):
            s, b = rpc("tools/call", next(SEQ), token, {"name": "reconcilectx_reconcile_op", "arguments": args}, name="reconcilectx_reconcile_op")
            return parse_tool(s, b)

    proc = spawn()
    checks = []
    try:
        def ck(name, cond, detail=None):
            checks.append({"name": name, "pass": bool(cond), "detail": detail})
            if not cond:
                raise AssertionError(f"check failed: {name} ({detail})")

        _, r1, _ = call_tool({"action": "admit", "epoch": 1, "op_id": "op-1"})
        ck("admit_op1", r1 == {"generation": 1, "ok": True, "status": "inflight"}, r1)

        _, r2, _ = call_tool({"action": "client_cancel", "op_id": "op-1"})
        ck("client_cancel_uncertain", r2 == {"ok": True, "status": "uncertain_inflight"}, r2)

        _, r3, _ = call_tool({"action": "advance_epoch", "new_epoch": 2, "new_generation": 2})
        ck("advance_blocked_uncertain", r3 == {"code": "UNCERTAIN_EFFECT_PENDING", "ok": False}, r3)

        _, r4, _ = call_tool({"action": "can_release", "process_stopped": True})
        ck("release_blocked_uncertain", r4 == {"ok": True, "releasable": False}, r4)

        # Simulate upstream process kill & restart.
        proc.terminate()
        proc.wait(timeout=5)
        proc = spawn()

        _, r5, _ = call_tool({"action": "admit", "epoch": 1, "op_id": "op-2"})
        ck("restart_preserves_uncertain_fence", r5 == {"code": "UNCERTAIN_EFFECT_PENDING", "ok": False}, r5)

        _, r6, _ = call_tool({
            "action": "reconcile_owner", "op_id": "op-1", "checkpoint_id": "ckpt-001",
            "workset_id": "ws-toolbelt-r28", "actor_id": "actor-primary", "generation": 1,
            "outcome": "committed", "owner_token": "forged-token",
        })
        ck("forged_owner_rejected", r6 == {"code": "OWNER_ATTESTATION_INVALID", "ok": False}, r6)

        _, r7, _ = call_tool({
            "action": "reconcile_owner", "op_id": "op-1", "checkpoint_id": "ckpt-001",
            "workset_id": "ws-toolbelt-r28", "actor_id": "actor-primary", "generation": 1,
            "outcome": "committed", "owner_token": OWNER_SECRET,
        })
        ck("valid_owner_reconciled", r7 == {"ok": True, "outcome": "committed", "status": "reconciled_terminal"}, r7)

        _, r8, _ = call_tool({"action": "can_release", "process_stopped": True})
        ck("release_allowed_after_reconcile", r8 == {"ok": True, "releasable": True}, r8)

        _, r9, _ = call_tool({"action": "advance_epoch", "new_epoch": 2, "new_generation": 2})
        ck("advance_epoch_unblocked", r9 == {"epoch": 2, "generation": 2, "ok": True}, r9)

        _, r10, _ = call_tool({"action": "admit", "epoch": 2, "op_id": "op-2"})
        ck("admit_new_epoch", r10 == {"generation": 2, "ok": True, "status": "inflight"}, r10)

        _, r11, _ = call_tool({"action": "admit", "epoch": 1, "op_id": "op-3"})
        ck("stale_epoch_rejected", r11 == {"code": "EPOCH_STALE", "ok": False}, r11)

        if not ns.direct_local:
            from modern_mcp import rpc
            s_beta, b_beta = rpc("tools/call", next(SEQ), beta_tok, {
                "name": "otherctx_reconcile_op", "arguments": {"action": "can_release", "process_stopped": True},
            }, name="otherctx_reconcile_op")
            ck("beta_principal_denied_by_gateway", s_beta in (401, 403) or "error" in b_beta, {"http": s_beta, "body": b_beta})
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)

    Path(ns.out).write_text(json.dumps({"all_pass": True, "checks": checks}, indent=2, sort_keys=True) + "\n")


if __name__ == "__main__":
    main()
