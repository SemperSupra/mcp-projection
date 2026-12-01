# Direct-client smoke workcell — isolated RDTE, not production

This is the host-side integration candidate for a real client → secure tunnel → Agentgateway → actual rclone and remote-shell MCP operation. It deliberately does not install a client plugin, provision a tunnel or obtain an OpenAI key. A local deterministic probe verifies the joined path but is not a ChatGPT acceptance receipt.

Source dependencies: storage/shell qualification R5 `f348f713ffaa712230a0fffb5bcca318dff3b09e`; synthetic issuer helper `ea198e844e6989fc1a9bea77ab6367725d34ac9a`; Agentgateway digest `sha256:60216aafb03d37f94e952ff3d51d2f630a65b10ecaebdc0a864882f92610c45b`; rclone 1.76.0, rclone-mcp 2.1.0, remote-shell-mcp exact upstream `e2e35f639e29c9fa152ee0abf1e1bfeb6b6dd5f5`. Base images/dependency resolution remain candidate build inputs, not production supply-chain acceptance.

## Disposable venue only

Build on an admitted isolated Linux VM/CI workcell, not on an always-on edge or physical production host. No private source, personal accounts, host files, Docker socket in container, broad raw shell, or existing service/tunnel changes. Local gateway is loopback-published; upstream container has no published port. Dedicated 1–20 minute fixture lease, generated synthetic SSH/RC/auth keys, fixed synthetic source, destination and terminal operation. Shared machine lease token is **not** per-human identity. Never reuse an existing privileged tunnel or bearer. Real live write entitlements and provider consent are separate gates.

On the exact candidate checkout with Docker installed, from repo root:

```sh
git clone https://github.com/SemperSupra/mcp-projection.git qualified
git -C qualified checkout --detach f348f713ffaa712230a0fffb5bcca318dff3b09e
git clone https://github.com/SemperSupra/agent-dispatch.git prior-auth
git -C prior-auth checkout --detach ea198e844e6989fc1a9bea77ab6367725d34ac9a
docker build -f experiments/direct-client-smoke/Dockerfile -t toolbelt-direct-fixture:rdte .
docker pull cr.agentgateway.dev/agentgateway@sha256:60216aafb03d37f94e952ff3d51d2f630a65b10ecaebdc0a864882f92610c45b
STATE="$(mktemp -d)/cell"
python3 experiments/direct-client-smoke/cell.py start "$STATE" --issuer prior-auth/experiments/mcp-jwt-authz/make_issuer.py --ttl 900
python3 experiments/direct-client-smoke/cell.py probe "$STATE"
```

The operator must retain the state path and run the verified stop procedure, including on failure. CI uses an EXIT trap. Do not copy the whole state directory into evidence: only `probe.json`, `native.jsonl`, `cleanup.json` and image/source identifiers. Local preflight is required on the exact venue; the Podman option is a candidate until tested. Source clones use public fixture repositories; use SSH-only Git where the operator's policy requires it.

## Direct client activation — separate admitted fixture tunnel

Recover an actual dedicated test tunnel ID and authorized short-lived/runtime credential from the operator's existing secret custody; **never** place them in Git, chat, runner secrets or public artifacts. Use official `tunnel-client` native help and current supported version. Verify workspace association, Tunnels Read+Use, no additional charge, and that no other tunnel runtime is displaced.

```sh
python3 experiments/direct-client-smoke/cell.py profile "$STATE" --tunnel-id "$TOOLBELT_SMOKE_TUNNEL_ID"
tunnel-client run --profile-file "$STATE/tunnel.yaml"
```

The profile references `CONTROL_PLANE_API_KEY` from the operator environment and a mode-0600 synthetic fixture bearer header file; it does not contain credential values. A static upstream bearer is scoped only to this short-lived fixture; connector-provided conflicting authorization must fail closed. Only start after operator authorization and actual native config/doctor validation. Run foreground in the admitted disposable venue; stop the tunnel before removing cell resources. No public ingress or fallback proxy.

In the entitled ChatGPT web workspace, Plugins → Add custom MCP server → Tunnel → select the actual dedicated test tunnel; review the four discovered tools and the risk warning; install/select it in a new chat. Use a fresh 16–48 lowercase alphanumeric nonce, different from any local test. Invoke `storage_status` and `shell_status` (read-only), then if full write support and approval exist, `storage_copy_fixture` and `shell_pty_fixture`. Do not mislabel write effects as read-only. Repeat the two mutations with the same nonce and require replay=true; reject unrelated tool/path/command. Local client results, ChatGPT direct results, and native readback must match the same instance and nonce; local deterministic probe is NOT the actual client. Capture only sanitized receipts.

Before teardown, independently copy the synthetic native JSONL witness:
```sh
# Use exact container name from cell.json, not broad discovery.
python3 - "$STATE" <<'PY'
import json,pathlib,subprocess,sys
p=pathlib.Path(sys.argv[1]);s=json.loads((p/"cell.json").read_text())
subprocess.run([s["engine"],"cp",s["prefix"]+"-fixture:/evidence/direct.jsonl",str(p/"native-final.jsonl")],check=True)
PY
python3 experiments/direct-client-smoke/cell.py stop "$STATE"
```

Verify lease expiry/cleanup and remove the temporary registration if desired via supported client control. Never replay a denied tunnel or use existing Pandora's control-plane key for this fixture. Actual ChatGPT connection/consent and per-principal production authorization remain outside the lab harness.
