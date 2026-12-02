#!/usr/bin/env python3
"""Public-hosted fixture: actual native SSH/PTY and selected remote-shell MCP.
Do not use on a persistent host. No host administration proxy is installed.
"""
import json
import os
from pathlib import Path
import re
import select
import secrets
import signal
import socket
import subprocess as sp
import sys
import tempfile
import threading
import time

OUT = Path(sys.argv[1])
OUT.mkdir(parents=True, exist_ok=True)
receipt = {"schema": "native-elevation-fixture/1", "os": "linux",
           "source": os.getenv("GITHUB_SHA"), "run": os.getenv("GITHUB_RUN_ID"),
           "scope": "disposable-container-only", "checks": []}

def save():
    (OUT / "receipt.json").write_text(json.dumps(receipt, indent=2) + "\n")

def ck(name, result):
    receipt["checks"].append({"name": name, "pass": bool(result)})
    save()
    print(name, "PASS" if result else "FAIL", flush=True)
    if not result:
        raise RuntimeError(name)

def run(*args, input=None, check=True, timeout=20):
    return sp.run(args, input=input, text=True, capture_output=True, check=check, timeout=timeout)

def val(*args):
    return run(*args).stdout.strip()

def wait_port(port, proc=None):
    for _ in range(80):
        if proc is not None and proc.poll() is not None:
            raise RuntimeError("child exited")
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=.2):
                return
        except OSError:
            time.sleep(.15)
    raise RuntimeError("listener unavailable")

class MCP:
    def __init__(self, args, env):
        self.p = sp.Popen(args, stdin=sp.PIPE, stdout=sp.PIPE,
                          stderr=sp.DEVNULL, env=env, start_new_session=True)
        self.n = 0
        self.buf = b""
        a = self.rpc("initialize", {"protocolVersion":"2024-11-05","capabilities":{},
                                    "clientInfo":{"name":"elevation-fixture","version":"1"}})
        if not a.get("result",{}).get("protocolVersion"):
            raise RuntimeError("MCP initialize")
        self.send({"jsonrpc":"2.0","method":"notifications/initialized"})
        self.tools = {x["name"] for x in self.rpc("tools/list",{}).get("result",{}).get("tools",[])}
    def send(self, value):
        self.p.stdin.write((json.dumps(value)+"\n").encode())
        self.p.stdin.flush()
    def rpc(self, method, params):
        self.n += 1
        self.send({"jsonrpc":"2.0","id":self.n,"method":method,"params":params})
        end=time.monotonic()+12
        while time.monotonic()<end:
            if b"\n" not in self.buf:
                if not select.select([self.p.stdout],[],[],max(.01,end-time.monotonic()))[0]:
                    break
                data=os.read(self.p.stdout.fileno(),65536)
                if not data:
                    raise RuntimeError("MCP EOF")
                self.buf+=data
            while b"\n" in self.buf:
                line,self.buf=self.buf.split(b"\n",1)
                try:r=json.loads(line)
                except ValueError:continue
                if r.get("id")==self.n:return r
        raise TimeoutError("MCP response")
    def call(self, name, args):
        if name not in self.tools:
            raise RuntimeError("tool absent")
        r=self.rpc("tools/call",{"name":name,"arguments":args})
        obj=r.get("result",{})
        content=obj.get("structuredContent")
        if content is None:
            content="\n".join(x.get("text","") for x in obj.get("content",[]) if x.get("type")=="text")
            try:content=json.loads(content)
            except (TypeError,ValueError):pass
        return not ("error" in r or obj.get("isError") or
                    (isinstance(content,dict) and content.get("success") is False)),content
    def close(self):
        try:
            self.p.stdin.close()
            self.p.wait(3)
        except Exception:
            if self.p.poll() is None:
                os.killpg(self.p.pid,signal.SIGKILL)
                self.p.wait(3)

def extract(obj,k):
    if isinstance(obj,dict):
        if k in obj:return obj[k]
        for v in obj.values():
            found=extract(v,k)
            if found is not None:return found
    if isinstance(obj,list):
        for v in obj:
            found=extract(v,k)
            if found is not None:return found
    return None

def main():
    if os.getenv("GITHUB_ACTIONS")!="true" or os.getenv("RUNNER_ENVIRONMENT")!="github-hosted" or os.getenv("GITHUB_REPOSITORY")!="SemperSupra/mcp-projection":
        raise RuntimeError("requires designated disposable hosted CI")
    name="toolbelt-elevation-"+secrets.token_hex(6)
    image="toolbelt-elevation:rdte"
    daemon=m=None
    started=False
    timer=None
    expired=threading.Event()
    with tempfile.TemporaryDirectory(prefix="elevation-fixture-") as directory:
        tmp=Path(directory)
        try:
            key=tmp/"client"
            run("ssh-keygen","-q","-t","ed25519","-N","","-f",str(key))
            run("docker","run","-d","--rm","--name",name,"--memory","256m",
                "--pids-limit","96","--publish","127.0.0.1::22",image)
            started=True
            ins=json.loads(val("docker","inspect",name))[0]
            bindings=ins["NetworkSettings"]["Ports"]["22/tcp"]
            ck("isolated_container",not ins["HostConfig"]["Privileged"] and not ins["Mounts"]
               and ins["HostConfig"]["NetworkMode"]!="host" and len(bindings)==1
               and bindings[0]["HostIp"]=="127.0.0.1")
            port=int(bindings[0]["HostPort"])
            receipt["fixture_image"]=ins["Image"]
            wait_port(port)
            def root(*args,**kw):
                return run("docker","exec",name,*args,**kw)
            ck("independent_supervisor_uid",root("id","-u").stdout.strip()=="0")
            run("docker","exec","-i",name,"sh","-ec",
                "cat >/home/mcpfixture/.ssh/authorized_keys; chown mcpfixture:mcpfixture /home/mcpfixture/.ssh/authorized_keys; chmod 600 /home/mcpfixture/.ssh/authorized_keys",
                input=Path(str(key)+".pub").read_text())
            hostkey=root("cat","/etc/ssh/ssh_host_ed25519_key.pub").stdout.strip()
            known=tmp/"known"
            known.write_text(f"[127.0.0.1]:{port} {hostkey}\n")
            ssh=["ssh","-F","/dev/null","-i",str(key),"-o","IdentitiesOnly=yes","-o","BatchMode=yes",
                 "-o","StrictHostKeyChecking=yes","-o","GlobalKnownHostsFile=/dev/null",
                 "-o",f"UserKnownHostsFile={known}","-o","ConnectTimeout=3","-p",str(port),"mcpfixture@127.0.0.1"]
            ck("native_normal_uid",int(val(*ssh,"id -u"))>0)
            ck("native_unauthorized_sudo_denied",run(*ssh,"sudo -n true",check=False).returncode!=0)
            with socket.socket() as s:
                s.bind(("127.0.0.1",0));dp=s.getsockname()[1]
            handle=tmp/"daemon.json"
            env={"PATH":os.environ["PATH"],"HOME":str(tmp),"XDG_CONFIG_HOME":str(tmp/"xdg"),
                 "REMOTE_SHELL_MCP_FORMAT":"json","LANG":"C.UTF-8"}
            daemon=sp.Popen([os.environ["REMOTE_SHELL_DAEMON"],"-addr",f"127.0.0.1:{dp}",
                             "-state",str(tmp/"state.json"),"-lock",str(tmp/"daemon.lock"),
                             "-handle",str(handle),"-format","json"],
                            env=env,stdout=sp.DEVNULL,stderr=sp.DEVNULL,start_new_session=True)
            wait_port(dp,daemon)
            for _ in range(50):
                if handle.exists():break
                time.sleep(.1)
            ck("daemon_handle_private",handle.is_file() and handle.stat().st_mode & 0o777==0o600)
            m=MCP([os.environ["REMOTE_SHELL_BIN"],"-no-spawn","-handle",str(handle)],env)
            spec={"user":"mcpfixture","addresses":[f"127.0.0.1:{port}"],
                  "auth":{"key_path":str(key)},"known_hosts_path":str(known),"insecure":False}
            ck("mcp_pinned_host_connect",m.call("ssh_connect",{"id":"fixture","spec":spec})[0])
            shell={"session_id":"fixture","shell_id":"elevated"}
            ck("mcp_pty_open",m.call("ssh_shell_open",dict(shell,rows=24,cols=80,term="xterm"))[0])
            def write(data):
                if not m.call("ssh_shell_write",dict(shell,data=data+"\n"))[0]:
                    raise RuntimeError("PTY write")
            def read_until(marker):
                acc=""
                for _ in range(20):
                    _,r=m.call("ssh_shell_read",dict(shell,timeout_ms=500))
                    data=extract(r,"data")
                    if isinstance(data,str):acc+=data
                    if marker in acc:return acc
                return acc
            write("stty -echo; printf '%s%s\\n' ECHO_ OFF")
            ck("pty_echo_disabled","ECHO_OFF" in read_until("ECHO_OFF"))
            write("if test -t 0 && test -t 1 && test \"$(id -u)\" != 0; then printf '%s%s\\n' NORMAL_ PTY; fi")
            ck("mcp_normal_pty","NORMAL_PTY" in read_until("NORMAL_PTY"))
            # Grant lives ONLY in this disposable isolated container. No host sudoers.
            run("docker","exec","-i",name,"sh","-ec",
                "umask 077; cat >/tmp/fixture-sudoers; chmod 0440 /tmp/fixture-sudoers; visudo -cf /tmp/fixture-sudoers >/dev/null; mv /tmp/fixture-sudoers /etc/sudoers.d/fixture-elevation",
                input="mcpfixture ALL=(root) NOPASSWD: ALL\n")
            write("sudo -n /bin/bash --noprofile --norc -i")
            write("if test \"$(id -u)\" = 0 && test -t 0; then printf '%s%s\\n' ELEVATED_ PTY; fi")
            ck("mcp_native_root_pty","ELEVATED_PTY" in read_until("ELEVATED_PTY"))
            write("umask 077; printf %s fixture-elevated > /root/elevation-witness; chmod 600 /root/elevation-witness; printf '%s%s\\n' EFFECT_ DONE")
            ck("elevated_command_effect","EFFECT_DONE" in read_until("EFFECT_DONE"))
            ck("independent_root_owned_effect",
               root("cat","/root/elevation-witness").stdout.strip()=="fixture-elevated"
               and root("stat","-c","%u:%a","/root/elevation-witness").stdout.strip()=="0:600")
            root("rm","-f","/etc/sudoers.d/fixture-elevation")
            ck("new_elevation_denied_after_policy_removal",run(*ssh,"sudo -n true",check=False).returncode!=0)
            write("if test \"$(id -u)\" = 0; then printf '%s%s\\n' STILL_ ROOT; fi")
            ck("existing_elevated_shell_survives_policy_removal","STILL_ROOT" in read_until("STILL_ROOT"))
            # Observed limitation: revoke new privilege != terminate existing root process.
            # An external lease supervisor destroys the disposable isolation boundary.
            def expire():
                try:run("docker","rm","-f",name,timeout=12)
                finally:expired.set()
            timer=threading.Timer(2.0,expire)
            timer.start()
            ck("external_lease_expired",expired.wait(15))
            ck("fixture_destroyed",run("docker","inspect",name,check=False).returncode!=0)
            ck("native_reconnect_denied",run(*ssh,"id -u",check=False,timeout=8).returncode!=0)
            # Do not infer persistent-host process revocation from container destruction.
        except Exception as e:
            receipt["failure_class"]=type(e).__name__
            save()
            raise
        finally:
            if timer:
                timer.cancel();timer.join(timeout=15)
            if m:
                m.close()
            if daemon and daemon.poll() is None:
                os.killpg(daemon.pid,signal.SIGKILL);daemon.wait(5)
            if started:
                run("docker","rm","-f",name,check=False,timeout=15)
            receipt["cleanup_verified"]=(not started or run("docker","inspect",name,check=False).returncode!=0) and (daemon is None or daemon.poll() is not None)
            receipt["all_pass"]=bool(receipt["checks"]) and all(c["pass"] for c in receipt["checks"]) and receipt["cleanup_verified"] and "failure_class" not in receipt
            save()
    if not receipt["all_pass"]:raise RuntimeError("qualification incomplete")

if __name__=="__main__":
    try:main()
    except Exception as e:
        print(type(e).__name__,file=sys.stderr)
        sys.exit(1)
