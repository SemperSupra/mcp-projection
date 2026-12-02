#!/usr/bin/env python3
"""Actual two-compartment remote-shell MCP qualification, public synthetic only.

Controller and target are separate disposable containers per lease. This is
not an administrative service or a persistent-host revocation guarantee.
"""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import secrets
import subprocess as sp
import sys
import tempfile
import time

OUT = Path(sys.argv[1]).resolve()
OUT.mkdir(parents=True, exist_ok=True)
receipt = {"schema": "elevated-session-isolation/1", "source": os.getenv("GITHUB_SHA"),
           "run": os.getenv("GITHUB_RUN_ID"), "checks": [], "events": []}
PIN = "02ec94f249d1c1a8181813f6519b7b91db5ab2ca"
# Reuse exact already-qualified client protocol implementation, not a new MCP stack.
qualified = Path("qualified/experiments/elevated-terminal/linux_probe.py")
spec = importlib.util.spec_from_file_location("r05_client", qualified)
prior = importlib.util.module_from_spec(spec)
spec.loader.exec_module(prior)

def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()

def save():
    (OUT / "receipt.json").write_text(json.dumps(receipt, indent=2) + "\n")

def ck(name, result):
    receipt["checks"].append({"name": name, "pass": bool(result)})
    save()
    print(name, "PASS" if result else "FAIL", flush=True)
    if not result:
        raise RuntimeError(name)

def event(lease, kind, witness=None):
    rows = receipt["events"]
    body = {"seq":len(rows)+1,"lease":lease,"event":kind,
            "previous":rows[-1]["sha256"] if rows else "0"*64}
    if witness is not None:
        body["witness_sha256"] = hashlib.sha256(witness.encode()).hexdigest()
    rows.append(dict(body,sha256=hashlib.sha256(canonical(body)).hexdigest()))
    save()

def verify(rows, anchor, count):
    if len(rows) != count:
        return False
    previous = "0"*64
    for i, row in enumerate(rows,1):
        body = {k:v for k,v in row.items() if k != "sha256"}
        if body.get("seq") != i or body.get("previous") != previous:
            return False
        previous = hashlib.sha256(canonical(body)).hexdigest()
        if row.get("sha256") != previous:
            return False
    return previous == anchor

def run(*a, input=None, check=True, timeout=25):
    return sp.run(a,input=input,text=True,capture_output=True,check=check,timeout=timeout)

def val(*a):
    return run(*a).stdout.strip()

def wait_file(container,path):
    for _ in range(100):
        if run("docker","exec",container,"test","-s",path,check=False).returncode == 0:
            return
        time.sleep(.15)
    raise RuntimeError("fixture not ready")

class Lease:
    def __init__(self,label,prefix,tmp):
        self.label=label
        self.net=prefix+"-"+label
        self.target=self.net+"-target"
        self.controller=self.net+"-controller"
        self.m=None
        self.tmp=tmp/label
        self.tmp.mkdir(mode=0o700)
    def start(self):
        run("docker","network","create","--internal",self.net)
        run("docker","run","-d","--rm","--name",self.target,"--network",self.net,
            "--memory","256m","--pids-limit","96","toolbelt-elevation:rdte")
        wait_file(self.target,"/etc/ssh/ssh_host_ed25519_key.pub")
        key=self.tmp/"client"
        run("ssh-keygen","-q","-t","ed25519","-N","","-f",str(key))
        run("docker","exec","-i",self.target,"sh","-ec",
            "cat >/home/mcpfixture/.ssh/authorized_keys; chown mcpfixture:mcpfixture /home/mcpfixture/.ssh/authorized_keys; chmod 600 /home/mcpfixture/.ssh/authorized_keys",
            input=Path(str(key)+".pub").read_text())
        pub=val("docker","exec",self.target,"cat","/etc/ssh/ssh_host_ed25519_key.pub")
        self.hostkey_digest=hashlib.sha256(pub.encode()).hexdigest()
        run("docker","run","-d","--rm","--name",self.controller,"--network",self.net,
            "--read-only","--tmpfs","/tmp:rw,nosuid,nodev,mode=1777,size=32m",
            "--user","65532:65532","--cap-drop","ALL","--security-opt","no-new-privileges",
            "--memory","128m","--pids-limit","64","-e","HOME=/tmp","-e","XDG_CONFIG_HOME=/tmp/xdg",
            "-e","REMOTE_SHELL_MCP_FORMAT=json","toolbelt-elevated-controller:rdte",
            "-addr","127.0.0.1:19876","-state","/tmp/state.json","-lock","/tmp/daemon.lock",
            "-handle","/tmp/daemon.json","-format","json")
        wait_file(self.controller,"/tmp/daemon.json")
        # Only the disposable lease's synthetic private key; never put it in logs or artifacts.
        run("docker","exec","-i",self.controller,"sh","-ec","umask 077; cat >/tmp/client",
            input=key.read_text())
        key.unlink()
        run("docker","exec","-i",self.controller,"sh","-ec","umask 077; cat >/tmp/known",
            input=f"{self.target} {pub}\n[{self.target}]:22 {pub}\n")
        ins=json.loads(val("docker","inspect",self.target,self.controller))
        net=json.loads(val("docker","network","inspect",self.net))[0]
        ck(self.label+"_isolated_boundary",net["Internal"] and len(net["Containers"])==2 and
           all(not x["HostConfig"]["Privileged"] and not x["Mounts"] and
               set(x["NetworkSettings"]["Networks"])=={self.net} and
               not x["HostConfig"].get("PortBindings") for x in ins)
           and ins[1]["Config"]["User"]=="65532:65532" and ins[1]["HostConfig"]["ReadonlyRootfs"])
        self.args=["docker","exec","-i",self.controller,"/usr/local/bin/remote-shell-mcp",
                   "-no-spawn","-handle","/tmp/daemon.json"]
        self.env={"PATH":os.environ["PATH"],"HOME":str(self.tmp),"LANG":"C.UTF-8"}
        self.m=prior.MCP(self.args,self.env)
        event(self.label,"compartment-ready")
    def connect(self):
        ck(self.label+"_pinned_ssh",self.m.call("ssh_connect",{"id":"same-id","spec":{
            "user":"mcpfixture","addresses":[self.target+":22"],
            "auth":{"key_path":"/tmp/client"},"known_hosts_path":"/tmp/known","insecure":False}})[0])
    def command(self,c):
        ok,r=self.m.call("ssh_exec",{"session_id":"same-id","command":c})
        return ok,json.dumps(r)
    def native(self,*a):
        return val("docker","exec",self.target,*a)
    def stop(self):
        if self.m:
            self.m.close()
            self.m=None
        for c in (self.controller,self.target):
            run("docker","rm","-f",c,check=False)
        run("docker","network","rm",self.net,check=False)
        return all(run("docker","inspect",c,check=False).returncode!=0 for c in (self.controller,self.target)) and run("docker","network","inspect",self.net,check=False).returncode!=0

def main():
    if os.getenv("GITHUB_ACTIONS")!="true" or os.getenv("RUNNER_ENVIRONMENT")!="github-hosted" or os.getenv("GITHUB_REPOSITORY")!="SemperSupra/mcp-projection":
        raise RuntimeError("designated disposable hosted CI only")
    ck("qualified_source_pin",val("git","-C","qualified","rev-parse","HEAD")==PIN)
    with tempfile.TemporaryDirectory(prefix="elevation-r06-") as directory:
        prefix="elev-r06-"+secrets.token_hex(5)
        a,b=Lease("alpha",prefix,Path(directory)),Lease("beta",prefix,Path(directory))
        try:
            a.start()
            a.connect()
            # Prior observation: sharing one daemon handle is one privilege domain.
            # Here both clients use a separate controller/target pair.
            b.start()
            ck("distinct_host_keys",a.hostkey_digest!=b.hostkey_digest)
            ok,r=b.command("printf WRONG_DOMAIN")
            ck("unbound_beta_cannot_use_alpha_session_id",not ok)
            b.connect()
            a.native("sh","-ec","printf ALPHA >/home/mcpfixture/identity")
            b.native("sh","-ec","printf BETA >/home/mcpfixture/identity")
            ok,ra=a.command("cat ~/identity")
            ok2,rb=b.command("cat ~/identity")
            ck("same_session_id_distinct_native_effects",ok and ok2 and "ALPHA" in ra and "BETA" not in ra and "BETA" in rb and "ALPHA" not in rb)
            event("alpha","session-bound","ALPHA")
            event("beta","session-bound","BETA")
            # Deliberately grant elevation only in disposable alpha.
            run("docker","exec","-i",a.target,"sh","-ec",
                "umask 077; cat >/tmp/fixture-sudoers; chmod 0440 /tmp/fixture-sudoers; visudo -cf /tmp/fixture-sudoers >/dev/null; mv /tmp/fixture-sudoers /etc/sudoers.d/fixture-elevation",
                input="mcpfixture ALL=(root) NOPASSWD: ALL\n")
            ok,r=a.command("sudo -n /bin/sh -c 'umask 077; printf ALPHA-ROOT >/root/lease-witness; id -u'")
            ck("alpha_native_root_effect",ok and a.native("cat","/root/lease-witness")=="ALPHA-ROOT" and a.native("stat","-c","%u:%a","/root/lease-witness")=="0:600")
            ok,r=b.command("if sudo -n true 2>/dev/null; then printf UNEXPECTED_ADMIN; else printf STANDARD_DENIED; fi")
            ck("beta_elevation_denied",ok and "STANDARD_DENIED" in r and "UNEXPECTED_ADMIN" not in r and run("docker","exec",b.target,"test","!","-e","/root/lease-witness",check=False).returncode==0)
            event("alpha","elevated-effect","ALPHA-ROOT")
            event("beta","elevation-denied")
            # Independent supervisor owns receipts, and can destroy alpha even
            # while beta remains running. No host files are mounted into targets.
            ck("alpha_external_revocation",a.stop())
            event("alpha","revoked")
            ck("revoked_controller_cannot_reconnect",run(*a.args,"--version",check=False).returncode!=0)
            ok,r=b.command("cat ~/identity")
            ck("beta_unaffected_by_alpha_revocation",ok and "BETA" in r)
            event("beta","still-available","BETA")
            ck("beta_external_revocation",b.stop())
            event("beta","revoked")
            anchor=receipt["events"][-1]["sha256"]
            count=len(receipt["events"])
            receipt["audit_anchor_sha256"]=anchor
            receipt["audit_event_count"]=count
            ck("external_audit_survives_fixture_destruction",verify(receipt["events"],anchor,count))
            changed=json.loads(json.dumps(receipt["events"]))
            changed[0]["lease"]="other"
            ck("audit_mutation_rejected",not verify(changed,anchor,count))
            ck("audit_truncation_rejected",not verify(receipt["events"][:-1],anchor,count))
            reordered=receipt["events"][:]
            reordered[1],reordered[2]=reordered[2],reordered[1]
            ck("audit_reordering_rejected",not verify(reordered,anchor,count))
        except Exception as e:
            receipt["failure_class"]=type(e).__name__
            raise
        finally:
            # Even partially created fixtures are retired; preserve primary failure.
            cleanup=[]
            for lease in (a,b):
                try:cleanup.append(lease.stop())
                except Exception:cleanup.append(False)
            receipt["cleanup_verified"]=all(cleanup)
            receipt["all_pass"]=bool(receipt["checks"]) and all(c["pass"] for c in receipt["checks"]) and receipt["cleanup_verified"] and "failure_class" not in receipt
            save()
    if not receipt["all_pass"]:raise RuntimeError("qualification incomplete")

if __name__=="__main__":
    try:main()
    except Exception as e:
        print(type(e).__name__,file=sys.stderr)
        sys.exit(1)
