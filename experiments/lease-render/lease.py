#!/usr/bin/env python3
"""Public-synthetic finite-lease material and deterministic Quadlet renderer.
Derived from the exact published cell.py and R13 Quadlet workcell.
No container engine, provider, shell execution, or systemd effect in render().
Only prepare() invokes the pinned synthetic issuer. No live credentials.
"""
import importlib.util
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import stat
import time

IMAGE = "cr.agentgateway.dev/agentgateway@sha256:60216aafb03d37f94e952ff3d51d2f630a65b10ecaebdc0a864882f92610c45b"
FIXTURE = "toolbelt-direct-fixture:rdte"

def safe_root(root):
    if not isinstance(root, Path) or not root.is_absolute() or root.resolve() != root or not re.fullmatch(r"/[A-Za-z0-9_./-]+", str(root)):
        raise ValueError("unsafe lease path")
    return root

def validate(root, state, now):
    safe_root(root)
    if not isinstance(state, dict) or set(state) != {"schema","prefix","engine","port","issued_at","expires_at","ttl","fixture_image","gateway_image"}:
        raise ValueError("invalid state fields")
    if (state["schema"] != "synthetic-quadlet-lease/1" or state["engine"] != "podman"
            or state["fixture_image"] != FIXTURE or state["gateway_image"] != IMAGE
            or not isinstance(state["prefix"], str) or not re.fullmatch("tb-smoke-[0-9a-f]{12}", state["prefix"])):
        raise ValueError("invalid lease identity")
    if any(type(state[k]) is not int for k in ("port","issued_at","expires_at","ttl")):
        raise ValueError("invalid lease numeric type")
    if not (1024 <= state["port"] <= 65535 and 60 <= state["ttl"] <= 1200
            and state["expires_at"] == state["issued_at"] + state["ttl"]
            and state["issued_at"] <= now < state["expires_at"]):
        raise ValueError("invalid or expired lease")

def prepare(root, issuer, port, ttl):
    """Exclusive fresh root, local-only issuer, no native runtime calls."""
    safe_root(root)
    if not root.parent.is_dir() or root.exists() or root.is_symlink():
        raise ValueError("existing or missing lease location")
    issued = int(time.time())
    prefix = "tb-smoke-" + secrets.token_hex(6)
    s = {"schema":"synthetic-quadlet-lease/1", "prefix":prefix, "engine":"podman",
         "port":port, "issued_at":issued, "expires_at":issued+ttl, "ttl":ttl,
         "fixture_image":FIXTURE, "gateway_image":IMAGE}
    validate(root, s, issued)
    root.mkdir(mode=0o700, exist_ok=False)
    previous = os.umask(0o077)
    try:
        (root/"cell.json").write_text(json.dumps(s)+"\n")
        # Exact existing fixture issuer helper, not a production user identity.
        spec=importlib.util.spec_from_file_location("fixture_issuer",issuer);mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod)
        old=os.getcwd();os.chdir(root)
        try:
            mod.main()
            now=issued
            claims={"iss":"https://issuer.invalid/m1","aud":"m1-synthetic-client","sub":"alpha","iat":now,"exp":s["expires_at"],"cell":prefix}
            (root/"token-alpha.txt").write_text(mod.sign(claims))
            (root/"token-beta.txt").write_text(mod.sign(dict(claims,sub="beta")))
            (root/"auth-header").write_text("Bearer "+(root/"token-alpha.txt").read_text())
            # No additional token issuance after starting this lease.
            (root/"private.pem").unlink()
        finally:os.chdir(old)
        config="""binds:
- port: 39200
  listeners:
  - routes:
    - matches:
      - path:
          exact: /mcp
      policies:
        mcpAuthentication:
          mode: strict
          issuer: https://issuer.invalid/m1
          audiences: [m1-synthetic-client]
          jwks:
            file: /keys/jwks.json
          resourceMetadata:
            resource: http://127.0.0.1:__PORT__/mcp
            scopesSupported: [fixture]
            bearerMethodsSupported: [header]
        mcpAuthorization:
          rules:
          - 'jwt.sub == "alpha" && jwt.cell == "__CELL__" && mcp.tool.target == "storage" && (mcp.tool.name == "status" || mcp.tool.name == "copy_fixture")'
          - 'jwt.sub == "alpha" && jwt.cell == "__CELL__" && mcp.tool.target == "shell" && (mcp.tool.name == "status" || mcp.tool.name == "pty_fixture")'
      backends:
      - mcp:
          targets:
          - name: storage
            mcp:
              host: http://fixture:8080/storage/mcp
          - name: shell
            mcp:
              host: http://fixture:8080/shell/mcp
""".replace("__CELL__",prefix).replace("__PORT__",str(port))
        (root/"config.yaml").write_text(config);(root/"config.yaml").chmod(0o644);(root/"jwks.json").chmod(0o644)
        if (root/"private.pem").exists() or any((root/n).stat().st_mode & 0o077 for n in ("token-alpha.txt", "token-beta.txt", "auth-header", "cell.json")):
            raise RuntimeError("lease credential permissions")
        return s
    except BaseException:
        shutil.rmtree(root)
        raise
    finally:
        os.umask(previous)

def render(root, state, now):
    """Pure rendering given exact observed time, no file writes."""
    validate(root, state, now)
    prefix, port = state["prefix"], state["port"]
    gateway, fixture = prefix+"-gateway", prefix+"-fixture"
    gun, fun, nun = gateway+".service", fixture+".service", prefix+"-network.service"
    ttl = state["ttl"]
    # Fixed allowlisted images, paths, network alias, loopback and limits.
    docs = [
        (prefix + ".network", nun, f"""[Network]
NetworkName={prefix}
Label=toolbelt.fixture={prefix}
"""),
        (fixture + ".container", fun, f"""[Container]
Image=localhost/{FIXTURE}
ContainerName={fixture}
Pull=never
Label=toolbelt.fixture={prefix}
Network={prefix}.network
RunInit=true
NoNewPrivileges=true
Environment=DIRECT_FIXTURE_TTL={ttl}
PodmanArgs=--network-alias=fixture --memory=768m --cpus=1 --pids-limit=128

[Service]
Restart=no
TimeoutStartSec=90
TimeoutStopSec=30
"""),
        (gateway + ".container", gun, f"""[Unit]
Requires={fun}
After={fun}

[Container]
Image={IMAGE}
ContainerName={gateway}
Pull=never
Label=toolbelt.fixture={prefix}
Network={prefix}.network
PublishPort=127.0.0.1:{port}:39200
ReadOnly=true
DropCapability=ALL
NoNewPrivileges=true
Volume={root}/config.yaml:/config.yaml:ro
Volume={root}/jwks.json:/keys/jwks.json:ro
PodmanArgs=--memory=256m --cpus=1 --pids-limit=64
Exec=-f /config.yaml

[Service]
Restart=no
TimeoutStartSec=90
TimeoutStopSec=30
""")]
    return docs

def publish(qdir, docs, owned):
    """Exclusive per-file creation; NOOP only for this process's known exact
    writes. Existing unowned files or modified files are a conflict."""
    paths = [qdir / name for name, _, _ in docs]
    if any(p.exists() or p.is_symlink() for p in paths):
        if paths == [p for p, _ in owned] and all(not p.is_symlink() and p.is_file()
                and p.read_text() == content for p, (_, _, content) in zip(paths, docs)):
            return "NOOP"
        raise FileExistsError("unit path conflict")
    if owned:
        raise RuntimeError("previous unit ownership must be reconciled")
    for path, (_, unit, content) in zip(paths, docs):
        with path.open("x") as stream:
            owned.append((path,unit))
            stream.write(content)
    return "CREATED"
