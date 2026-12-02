#!/usr/bin/env python3
"""Actual selected MCP client/daemon isolation and independent fixture revocation.
Public synthetic hosted CI only. No provider, production grant or host root.
"""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import secrets
import signal
import socket
import subprocess as sp
import sys
import tempfile
import threading
import time

OUT = Path(sys.argv[1]).resolve()
OUT.mkdir(parents=True, exist_ok=True)
helper_path = Path(sys.argv[2]).resolve()
spec = importlib.util.spec_from_file_location("qualified_elevation", helper_path)
helper = importlib.util.module_from_spec(spec)
spec.loader.exec_module(helper)
run, val, wait_port, MCP, extract = helper.run, helper.val, helper.wait_port, helper.MCP, helper.extract
receipt = {"schema": "elevated-session-isolation/1", "source": os.getenv("GITHUB_SHA"),
           "run": os.getenv("GITHUB_RUN_ID"), "helper_sha256": hashlib.sha256(helper_path.read_bytes()).hexdigest(),
           "scope": "two distinct disposable target and daemon contexts, not persistent-host containment",
           "checks": []}

def save():
    (OUT / "receipt.json").write_text(json.dumps(receipt, indent=2) + "\n")

def ck(name, result):
    receipt["checks"].append({"name": name, "pass": bool(result)})
    save()
    print(name, "PASS" if result else "FAIL", flush=True)
    if not result:
        raise RuntimeError(name)

def digest(value):
    return hashlib.sha256(value.encode()).hexdigest()

class Cell:
    def __init__(self, path, label):
        self.path = path
        path.mkdir(mode=0o700)
        self.label = label
        self.name = "elevation-isolation-" + label + "-" + secrets.token_hex(5)
        self.key = path / "client"
        self.known = path / "known"
        self.handle = path / "daemon.json"
        self.daemon = None
        self.mcp = None
        self.started = False
        self.session = "fixture-" + label
        self.shell = {"session_id": self.session, "shell_id": "terminal-" + label}
        self.network = self.name + "-net"
        self.network_created = False
    def root(self, *args, **kw):
        return run("docker","exec",self.name,*args,**kw)
    def start(self):
        run("ssh-keygen","-q","-t","ed25519","-N","","-f",str(self.key))
        run("docker","network","create",self.network)
        self.network_created = True
        run("docker","run","-d","--rm","--name",self.name,"--network",self.network,
            "--memory","256m","--pids-limit","96","--publish","127.0.0.1::22","toolbelt-elevation:rdte")
        self.started = True
        ins = json.loads(val("docker","inspect",self.name))[0]
        bindings = ins["NetworkSettings"]["Ports"]["22/tcp"]
        ck(self.label+"_isolated_target",
           not ins["HostConfig"]["Privileged"] and not ins["Mounts"] and
           ins["HostConfig"]["NetworkMode"] == self.network and len(bindings)==1 and
           bindings[0]["HostIp"] == "127.0.0.1")
        self.port = int(bindings[0]["HostPort"])
        wait_port(self.port)
        run("docker","exec","-i",self.name,"sh","-ec",
            "cat >/home/mcpfixture/.ssh/authorized_keys; chown mcpfixture:mcpfixture /home/mcpfixture/.ssh/authorized_keys; chmod 600 /home/mcpfixture/.ssh/authorized_keys",
            input=Path(str(self.key)+".pub").read_text())
        self.hostkey = self.root("cat","/etc/ssh/ssh_host_ed25519_key.pub").stdout.strip()
        self.known.write_text(f"[127.0.0.1]:{self.port} {self.hostkey}\n")
        receipt[self.label+"_host_identity_sha256"] = digest(self.hostkey)
        receipt[self.label+"_client_identity_sha256"] = digest(Path(str(self.key)+".pub").read_text())
        self.ssh = self.native_args(self.key, self.known)
        ck(self.label+"_normal_identity",int(val(*self.ssh,"id -u"))>0)
        ck(self.label+"_no_initial_sudo",run(*self.ssh,"sudo -n true",check=False).returncode!=0)
        with socket.socket() as sock:
            sock.bind(("127.0.0.1",0))
            port = sock.getsockname()[1]
        env = {"PATH":os.environ["PATH"],"HOME":str(self.path),
               "XDG_CONFIG_HOME":str(self.path/"xdg"),"REMOTE_SHELL_MCP_FORMAT":"json","LANG":"C.UTF-8"}
        self.daemon = sp.Popen([os.environ["REMOTE_SHELL_DAEMON"],"-addr",f"127.0.0.1:{port}",
                                "-state",str(self.path/"state.json"),"-lock",str(self.path/"daemon.lock"),
                                "-handle",str(self.handle),"-format","json"],
                               env=env,stdout=sp.DEVNULL,stderr=sp.DEVNULL,start_new_session=True)
        wait_port(port,self.daemon)
        for _ in range(50):
            if self.handle.exists():break
            time.sleep(.1)
        ck(self.label+"_private_handle",self.handle.is_file() and self.handle.stat().st_mode & 0o777==0o600)
        self.mcp = MCP([os.environ["REMOTE_SHELL_BIN"],"-no-spawn","-handle",str(self.handle)],env)
        cfg = {"user":"mcpfixture","addresses":[f"127.0.0.1:{self.port}"],
               "auth":{"key_path":str(self.key)},"known_hosts_path":str(self.known),"insecure":False}
        ck(self.label+"_pinned_connection",self.mcp.call("ssh_connect",{"id":self.session,"spec":cfg})[0])
    def native_args(self,key,known):
        return ["ssh","-F","/dev/null","-i",str(key),"-o","IdentitiesOnly=yes","-o","BatchMode=yes",
                "-o","StrictHostKeyChecking=yes","-o","GlobalKnownHostsFile=/dev/null",
                "-o",f"UserKnownHostsFile={known}","-o","ConnectTimeout=3","-p",str(self.port),"mcpfixture@127.0.0.1"]
    def write(self, text):
        if not self.mcp.call("ssh_shell_write",dict(self.shell,data=text+"\n"))[0]:
            raise RuntimeError("PTY write rejected")
    def read_until(self, marker):
        acc = ""
        for _ in range(20):
            _,r = self.mcp.call("ssh_shell_read",dict(self.shell,timeout_ms=500))
            value = extract(r,"data")
            if isinstance(value,str):acc += value
            if marker in acc:return acc
        return acc
    def effect(self, marker):
        ok,result = self.mcp.call("ssh_exec",{"session_id":self.session,"command":"printf %s "+marker})
        return ok and marker in json.dumps(result)
    def expire(self):
        # External supervisor destroys only the exact disposable owned target.
        run("docker","rm","-f",self.name,check=False,timeout=12)
        if self.daemon and self.daemon.poll() is None:
            os.killpg(self.daemon.pid,signal.SIGKILL)
            self.daemon.wait(timeout=5)
    def cleanup(self):
        if self.mcp:
            try:self.mcp.close()
            except Exception:
                if self.mcp.p.poll() is None:
                    os.killpg(self.mcp.p.pid,signal.SIGKILL);self.mcp.p.wait(timeout=5)
        if self.daemon and self.daemon.poll() is None:
            os.killpg(self.daemon.pid,signal.SIGKILL);self.daemon.wait(timeout=5)
        if self.started:
            run("docker","rm","-f",self.name,check=False,timeout=15)
        if self.network_created:
            run("docker","network","rm",self.network,check=False,timeout=15)
        return (not self.started or run("docker","inspect",self.name,check=False).returncode!=0) and \
               (not self.network_created or run("docker","network","inspect",self.network,check=False).returncode!=0) and \
               (self.daemon is None or self.daemon.poll() is not None) and \
               (self.mcp is None or self.mcp.p.poll() is not None)

def main():
    if os.getenv("GITHUB_ACTIONS")!="true" or os.getenv("RUNNER_ENVIRONMENT")!="github-hosted" or os.getenv("GITHUB_REPOSITORY")!="SemperSupra/mcp-projection":
        raise RuntimeError("requires designated disposable hosted CI")
    cells=[]
    timer=None
    with tempfile.TemporaryDirectory(prefix="elevation-isolation-") as directory:
        root=Path(directory)
        try:
            a=Cell(root/"a","a");cells.append(a);a.start()
            b=Cell(root/"b","b");cells.append(b);b.start()
            ck("distinct_native_host_and_client_identities",
               a.hostkey!=b.hostkey and Path(str(a.key)+".pub").read_bytes()!=Path(str(b.key)+".pub").read_bytes())
            ck("other_principal_key_denied",run(*a.native_args(b.key,a.known),"id -u",check=False).returncode!=0)
            bad_known=b.path/"wrong-known"
            bad_known.write_text(f"[127.0.0.1]:{b.port} {a.hostkey}\n")
            ck("other_target_host_pin_denied",run(*b.native_args(b.key,bad_known),"id -u",check=False).returncode!=0)
            ck("a_session_operates",a.effect("A_SESSION_OK"))
            ck("b_session_operates",b.effect("B_SESSION_OK"))
            for origin,target in ((a,b),(b,a)):
                ok,_=origin.mcp.call("ssh_exec",{"session_id":target.session,
                    "command":"printf %s cross > /home/mcpfixture/cross-witness"})
                ck(origin.label+"_cannot_execute_other_session",not ok)
            ck("cross_session_effect_absent",all(c.root("test","!","-e","/home/mcpfixture/cross-witness",check=False).returncode==0 for c in cells))
            # Explicit native privilege grant only inside isolated fixture A.
            run("docker","exec","-i",a.name,"sh","-ec",
                "umask 077; cat >/tmp/fixture-sudoers; chmod 0440 /tmp/fixture-sudoers; visudo -cf /tmp/fixture-sudoers >/dev/null; mv /tmp/fixture-sudoers /etc/sudoers.d/fixture-elevation",
                input="mcpfixture ALL=(root) NOPASSWD: ALL\n")
            ck("a_pty_open",a.mcp.call("ssh_shell_open",dict(a.shell,rows=24,cols=80,term="xterm"))[0])
            a.write("stty -echo; printf '%s%s\\n' ECHO_ OFF")
            ck("a_pty_echo_disabled","ECHO_OFF" in a.read_until("ECHO_OFF"))
            a.write("sudo -n /bin/bash --noprofile --norc -i")
            a.write("if test \"$(id -u)\" = 0 && test -t 0; then printf '%s%s\\n' ELEVATED_ PTY; fi")
            ck("a_native_root_pty","ELEVATED_PTY" in a.read_until("ELEVATED_PTY"))
            ck("b_remains_unprivileged",int(val(*b.ssh,"id -u"))>0 and run(*b.ssh,"sudo -n true",check=False).returncode!=0)
            a.write("umask 077; printf %s fixture-effect > /root/effect; printf '%s%s\\n' EFFECT_ DONE")
            ck("a_root_effect_observed","EFFECT_DONE" in a.read_until("EFFECT_DONE"))
            observed=a.root("cat","/root/effect").stdout.strip()
            ck("independent_root_effect",observed=="fixture-effect" and a.root("stat","-c","%u:%a","/root/effect").stdout.strip()=="0:600")
            # The supervisor receipt exists outside the target. An admin can
            # modify target-local evidence; preserve the prior independent
            # observation. This is not a tamperproof host-root audit claim.
            audit=OUT/"external-witness.json"
            audit.write_text(json.dumps({"schema":"external-fixture-witness/1",
                "target_identity_sha256":receipt["a_host_identity_sha256"],
                "effect_sha256":digest(observed),"observed_owner_mode":"0:600"},sort_keys=True)+"\n")
            before=hashlib.sha256(audit.read_bytes()).hexdigest()
            a.write("printf %s fixture-changed > /root/effect; printf '%s%s\\n' CHANGE_ DONE")
            ck("a_can_change_local_effect","CHANGE_DONE" in a.read_until("CHANGE_DONE") and a.root("cat","/root/effect").stdout.strip()=="fixture-changed")
            ck("external_prior_witness_unchanged",hashlib.sha256(audit.read_bytes()).hexdigest()==before)
            receipt["external_witness_sha256"]=before
            ck("b_root_effect_absent",b.root("test","!","-e","/root/effect",check=False).returncode==0)
            # Expire only A. No reconnect, and no loss of B's native context.
            ended=threading.Event()
            errors=[]
            def expire():
                try:a.expire()
                except Exception as exc:errors.append(type(exc).__name__)
                finally:ended.set()
            timer=threading.Timer(2.0,expire);timer.start()
            ck("a_external_lease_ended",ended.wait(20) and not errors)
            ck("a_target_gone",run("docker","inspect",a.name,check=False).returncode!=0)
            ck("a_native_reconnect_denied",run(*a.ssh,"id -u",check=False,timeout=8).returncode!=0)
            ck("a_daemon_terminated",a.daemon.poll() is not None)
            ck("b_session_continues_after_a_revocation",b.effect("B_STILL_ALIVE"))
            ck("b_still_nonroot",int(val(*b.ssh,"id -u"))>0 and run(*b.ssh,"sudo -n true",check=False).returncode!=0)
        except Exception as exc:
            receipt["failure_class"]=type(exc).__name__
            raise
        finally:
            if timer:
                timer.cancel();timer.join(timeout=20)
            cleanup=[]
            for cell in reversed(cells):
                try:cleanup.append(cell.cleanup())
                except Exception:cleanup.append(False)
            receipt["cleanup_verified"]=bool(cleanup) and all(cleanup)
            receipt["all_pass"]=bool(receipt["checks"]) and all(c["pass"] for c in receipt["checks"]) and receipt["cleanup_verified"] and "failure_class" not in receipt
            save()
    if not receipt["all_pass"]:raise RuntimeError("qualification incomplete")

if __name__=="__main__":
    try:main()
    except Exception as exc:
        print(type(exc).__name__,file=sys.stderr)
        sys.exit(1)
