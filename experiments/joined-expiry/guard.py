#!/usr/bin/env python3
"""Native deadline guard for one owned public-synthetic lease.
State digest binds the units to the observed lease; expiry is sticky.
Not a production credential store or a hostile-host security boundary."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import stat
import subprocess as sp
import sys
import time

def load_module(name,path):
    spec=importlib.util.spec_from_file_location(name,path)
    mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod)
    return mod

def durable_write(path,data):
    with path.open("x") as f:
        f.write(json.dumps(data,sort_keys=True)+"\n")
        f.flush();os.fsync(f.fileno())
    fd=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY)
    try:os.fsync(fd)
    finally:os.close(fd)

def main():
    if len(sys.argv)!=7:return 255
    mode,root_s,digest,lease_path,cell_path,prefix=sys.argv[1:]
    root=Path(root_s)
    if mode not in ("check","expire") or not re.fullmatch(r"[a-f0-9]{64}",digest) or not re.fullmatch(r"tb-smoke-[a-f0-9]{12}",prefix):return 255
    if root.resolve()!=root or root.is_symlink() or root.stat().st_uid!=os.getuid() or stat.S_IMODE(root.stat().st_mode)!=0o700:return 255
    state_path=root/"cell.json"
    if state_path.is_symlink() or not state_path.is_file():return 255
    raw=state_path.read_bytes()
    if hashlib.sha256(raw).hexdigest()!=digest:return 255
    state=json.loads(raw)
    if state.get("prefix")!=prefix:return 255
    lease=load_module("pinned_lease",lease_path)
    lease.validate(root,state,state["issued_at"])
    expired=root/"expired.json"
    now=time.time()
    if mode=="check":
        return 1 if expired.exists() or expired.is_symlink() or now>=state["expires_at"] else 0
    if now<state["expires_at"]:return 255
    if not expired.exists() and not expired.is_symlink():
        durable_write(expired,{"prefix":prefix,"state_sha256":digest,"deadline":state["expires_at"],"observed":now})
    if expired.is_symlink() or not expired.is_file():return 255
    marker=json.loads(expired.read_text())
    if marker.get("prefix")!=prefix or marker.get("state_sha256")!=digest:return 255
    cell=load_module("pinned_cell",cell_path)
    stopped={}
    def stop(name):
        sp.run(["systemctl","--user","stop",prefix+"-"+name+".service"],check=True,capture_output=True,timeout=20)
        stopped[name]=time.time()
    stop("tunnel")
    stop("gateway")
    # Read-only native witness snapshot after ingress stops and before fixture
    # destruction. This is not a guarantee of all in-flight effect completion.
    witness=root/"expiry-native.jsonl"
    cell.engine(state,"cp",prefix+"-fixture:/evidence/direct.jsonl",str(witness))
    if witness.is_symlink() or not witness.is_file() or witness.stat().st_size>1048576:return 255
    witness_sha=hashlib.sha256(witness.read_bytes()).hexdigest()
    stop("fixture")
    stop("network")
    cell.stop(root)
    for name in ("local-profile.yaml","local-control.key","health.url","proxy-info.json"):
        (root/name).unlink(missing_ok=True)
    if any((root/name).exists() for name in ("local-profile.yaml","local-control.key","health.url","proxy-info.json","auth-header")):return 255
    cleanup=json.loads((root/"cleanup.json").read_text())
    if not (cleanup["engine_ready"] is True and cleanup["fixture_credentials_removed"] is True and all(v is True for v in cleanup["absent"].values())):return 255
    durable_write(root/"expiry-receipt.json",{"prefix":prefix,"state_sha256":digest,"deadline":state["expires_at"],
        "triggered_at":marker["observed"],"cleanup_completed_at":time.time(),"stopped_at":stopped,"witness_sha256":witness_sha,"cleanup":cleanup})
    return 0

if __name__=="__main__":
    try:sys.exit(main())
    except Exception as exc:
        print(type(exc).__name__,file=sys.stderr);sys.exit(255)
