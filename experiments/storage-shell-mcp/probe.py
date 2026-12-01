#!/usr/bin/env python3
"""Disposable loopback candidate qualification. No production credentials."""
import os, sys, json, subprocess as sp, tempfile, pathlib, hashlib, time, secrets, socket, select, re, signal, base64, urllib.request, urllib.error
P=pathlib.Path
lane=sys.argv[1]
out=P(sys.argv[2]);out.mkdir(parents=True,exist_ok=True)
receipt={"lane":lane,"source":os.environ.get("GITHUB_SHA"),"run":os.environ.get("GITHUB_RUN_ID"),"checks":[],"tools":[],"versions":{},"credential_scope":"runtime-generated fixture only"}
def save(): (out/"receipt.json").write_text(json.dumps(receipt,indent=2)+"\n")
def check(name,condition,detail=None):
    item={"name":name,"pass":bool(condition)}
    if detail is not None:item["detail"]=detail
    receipt["checks"].append(item);save();print(name, "PASS" if condition else "FAIL",flush=True)
    return bool(condition)
def run(*a,**kw): return sp.run(a,check=True,text=True,capture_output=True,timeout=60,**kw).stdout.strip()
def port():
    with socket.socket() as s:s.bind(("127.0.0.1",0));return s.getsockname()[1]
def ready(p,proc):
    for i in range(100):
        if proc.poll() is not None:raise RuntimeError("fixture exited")
        try:
            with socket.create_connection(("127.0.0.1",p),timeout=.2):return
        except OSError:time.sleep(.1)
    raise RuntimeError("fixture not ready")
class MCP:
    def __init__(self,args,env):
        self.err=open(tmp/"mcp.stderr","ab")
        self.p=sp.Popen(args,stdin=sp.PIPE,stdout=sp.PIPE,stderr=self.err,env=env,start_new_session=True)
        self.n=0;self.buf=b""
        self.init=self.rpc("initialize",{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"fixture-client","version":"1"}})
        self.send({"jsonrpc":"2.0","method":"notifications/initialized"})
        self.tools=self.rpc("tools/list",{}).get("result",{}).get("tools",[])
        receipt["tools"]=[{"name":t["name"],"inputSchema":t.get("inputSchema")} for t in self.tools]
        check("mcp_initialize",bool(self.init.get("result",{}).get("protocolVersion")),self.init.get("result",{}).get("protocolVersion"))
        check("mcp_discovery",len(self.tools)>0,len(self.tools))
    def send(self,msg):
        self.p.stdin.write((json.dumps(msg)+"\n").encode());self.p.stdin.flush()
    def rpc(self,method,params):
        self.n+=1;ident=self.n
        self.send({"jsonrpc":"2.0","id":ident,"method":method,"params":params})
        end=time.monotonic()+35
        while time.monotonic()<end:
            if b"\n" not in self.buf:
                if not select.select([self.p.stdout],[],[],max(.1,end-time.monotonic()))[0]:break
                b=os.read(self.p.stdout.fileno(),65536)
                if not b:raise RuntimeError("MCP process closed")
                self.buf+=b
            while b"\n" in self.buf:
                line,self.buf=self.buf.split(b"\n",1)
                try:r=json.loads(line)
                except ValueError:continue
                if r.get("id")==ident:return r
        raise TimeoutError("MCP response timeout: "+method)
    def call(self,name,args):
        if name not in {t["name"] for t in self.tools}:raise ValueError("tool absent: "+name)
        r=self.rpc("tools/call",{"name":name,"arguments":args})
        obj=r.get("result",{})
        content=obj.get("structuredContent")
        if content is None:
            texts=[x.get("text","") for x in obj.get("content",[]) if x.get("type")=="text"]
            content="\n".join(texts)
            try:content=json.loads(content)
            except (TypeError,ValueError):pass
        return not ("error" in r or obj.get("isError") or (isinstance(content,dict) and content.get("success") is False)),content
    def close(self):
        try:self.p.stdin.close();self.p.wait(3)
        except Exception:
            try:os.killpg(self.p.pid,signal.SIGTERM);self.p.wait(3)
            except Exception:
                try:os.killpg(self.p.pid,signal.SIGKILL);self.p.wait(3)
                except ProcessLookupError:pass
        self.err.close()
def record_call(m,name,args):
    ok,res=m.call(name,args)
    return ok,res
def extract(x,k):
    if isinstance(x,dict):
        if k in x:return x[k]
        for v in x.values():
            r=extract(v,k)
            if r is not None:return r
    if isinstance(x,list):
        for v in x:
            r=extract(v,k)
            if r is not None:return r
    return None
def has(x,s):return s in json.dumps(x)
def ssh_test():
    global m
    receipt["versions"]["ssh_mcp"]=run("go","version","-m",os.environ["SSH_MCP_BIN"]).splitlines()[:3]
    m=MCP([os.environ["SSH_MCP_BIN"],"--allowed-hosts","127.0.0.1","--command-timeout","10s"],env)
    conn={"connection_id":"fixture","host":"127.0.0.1","port":sshport,"username":"mcpfixture","private_key_path":str(key)}
    ok,r=record_call(m,"ssh_connect",dict(conn,connection_id="wrong-key",private_key_path=str(badkey)));check("wrong_key_rejected",not ok)
    ok,r=record_call(m,"ssh_connect",dict(conn,connection_id="blocked",host="192.0.2.1"));check("non_allowlisted_host_rejected",not ok)
    ok,r=record_call(m,"ssh_connect",conn);check("ssh_key_authenticated",ok)
    if not ok:raise RuntimeError("SSH connect failed")
    def cmd(c,**kwargs):return record_call(m,"ssh_execute",{"connection_id":"fixture","command":c,**kwargs})
    ok,r=cmd("id -un");check("real_remote_identity",ok and has(r,"mcpfixture"))
    ok,r=cmd("mkdir -p rdte && cd rdte && export RDTE_STATE=fixture-state");check("shell_state_set",ok)
    ok,r=cmd("printf '%s|%s' \"$PWD\" \"$RDTE_STATE\"");check("shell_state_persists",ok and has(r,"fixture-state") and has(r,"/rdte"))
    ok,r=cmd("printf '%s' fixture-bytes > witness.txt");check("remote_file_write",ok)
    witness=run(*sshbase,"cat rdte/witness.txt");check("independent_ssh_readback",witness=="fixture-bytes",witness)
    ok,r=cmd("test -t 0 && printf PTY_OK",enable_pty=True);check("pty_allocated",ok and has(r,"PTY_OK"))
    ok,r=cmd("sh -c 'exit 7'");check("nonzero_exit_observed",extract(r,"exit_code")==7,extract(r,"exit_code"))
    ok,r=record_call(m,"ssh_close",{"connection_id":"fixture"});check("ssh_close",ok)
    ok,r=cmd("printf SHOULD_NOT_RUN");check("closed_session_rejected",not ok)
def http_json(url,auth=None,body=None):
    data=json.dumps(body or {}).encode()
    headers={"Content-Type":"application/json"}
    if auth:headers["Authorization"]="Basic "+base64.b64encode(auth.encode()).decode()
    req=urllib.request.Request(url,data=data,headers=headers)
    with urllib.request.urlopen(req,timeout=10) as r:return json.load(r)
def rclone_test():
    global m,rc
    receipt["versions"]["rclone"]=run("rclone","version").splitlines()[0]
    receipt["versions"]["rclone_mcp"]=os.environ["RCLONE_MCP_VERSION"]
    source=tmp/"source";source.mkdir();payload=b"ephemeral-mcp-byte-transfer\n"*4096
    (source/"payload.bin").write_bytes(payload)
    config=tmp/"rclone.conf";config.write_text("[fixture]\ntype = sftp\nhost = 127.0.0.1\nuser = mcpfixture\nport = "+str(sshport)+"\nkey_file = "+str(key)+"\nknown_hosts_file = "+str(known)+"\n")
    config.chmod(0o600)
    rcport=port();pw=secrets.token_urlsafe(32)
    rcenv=dict(env,RCLONE_CONFIG=str(config),RCLONE_RC_USER="fixture",RCLONE_RC_PASS=pw)
    rc=sp.Popen(["rclone","rcd","--rc-addr","127.0.0.1:"+str(rcport)],env=rcenv,stdout=sp.DEVNULL,stderr=sp.DEVNULL,start_new_session=True)
    ready(rcport,rc)
    url="http://127.0.0.1:"+str(rcport);auth="fixture:"+pw
    try:http_json(url+"/operations/list",body={"fs":str(source),"remote":""});denied=False
    except urllib.error.HTTPError as e:denied=e.code==401
    check("rc_unauthenticated_denied",denied)
    check("rc_auth_works","version" in http_json(url+"/core/version",auth))
    mcpenv=dict(env,RCLONE_URL=url,RCLONE_USER="fixture",RCLONE_PASS=pw,RCLONE_CONFIG=str(config))
    m=MCP([os.environ["RCLONE_MCP_BIN"]],mcpenv)
    names={t["name"] for t in m.tools}
    ok,r=m.call("operations_list",{"fs":str(source),"remote":""});check("mcp_list",ok and has(r,"payload.bin"))
    # Discover native copy tool; use actual MCP schema, not direct RC transfer.
    if "operations_copyfile" in names:
        tool="operations_copyfile";args={"srcFs":str(source),"srcRemote":"payload.bin","dstFs":"fixture:","dstRemote":"payload.bin"}
    elif "sync_copy" in names:
        tool="sync_copy";args={"srcFs":str(source),"dstFs":"fixture:"}
    else:raise RuntimeError("copy tool absent")
    schema=next(t["inputSchema"] for t in m.tools if t["name"]==tool)
    props=schema.get("properties",{})
    args={k:v for k,v in args.items() if k in props}
    if "run_in_background" in props:args["run_in_background"]=True
    ok,r=m.call(tool,args);check("mcp_copy_accepted",ok,tool)
    job=extract(r,"jobid") or extract(r,"job_id")
    if job is not None and "job_status" in names:
        for i in range(50):
            ok,r=m.call("job_status",{"jobid":job})
            if extract(r,"finished"):break
            time.sleep(.2)
        check("mcp_job_completed",ok and bool(extract(r,"finished")) and extract(r,"success") is True)
    else:receipt["async_job"]="not observed"
    for i in range(50):
        try:dst=run(*sshbase,"sha256sum payload.bin").split()[0];break
        except sp.CalledProcessError:time.sleep(.2)
    else:dst=""
    digest=hashlib.sha256(payload).hexdigest()
    check("cross_backend_integrity",dst==digest,{"bytes":len(payload),"source_sha256":digest,"destination_sha256":dst})
    check("source_retained",(source/"payload.bin").read_bytes()==payload)
    ok,r=m.call("operations_list",{"fs":"fixture:","remote":""});check("mcp_destination_list",ok and has(r,"payload.bin"))
    m.close();m=None
    check("rc_survives_mcp_disconnect",rc.poll() is None and "version" in http_json(url+"/core/version",auth))
    m=MCP([os.environ["RCLONE_MCP_BIN"]],dict(mcpenv,RCLONE_READ_ONLY="true"))
    check("read_only_copy_not_discovered",not ({"operations_copyfile","sync_copy"} & {t["name"] for t in m.tools}))
m=rc=sshd=None
with tempfile.TemporaryDirectory(prefix="mcp-fixture-") as d:
    tmp=P(d);tmp.chmod(0o700);env={k:v for k,v in os.environ.items() if k in ("PATH","HOME","LANG","LC_ALL","GITHUB_SHA","GITHUB_RUN_ID")}
    key=tmp/"client";badkey=tmp/"bad";hostkey=tmp/"host";known=tmp/"known_hosts"
    try:
        for k in (key,badkey,hostkey):run("ssh-keygen","-q","-t","ed25519","-N","","-f",str(k))
        sshport=port()
        run("sudo","useradd","-m","-s","/bin/bash","mcpfixture")
        # Unlock account with a random password hash; password auth remains disabled.
        pw_hash=run("openssl","passwd","-6",secrets.token_hex(24))
        run("sudo","usermod","-p",pw_hash,"mcpfixture")
        home=P("/home/mcpfixture")
        run("sudo","install","-d","-m","700","-o","mcpfixture",str(home/".ssh"))
        run("sudo","install","-m","600","-o","mcpfixture",str(key)+".pub",str(home/".ssh/authorized_keys"))
        run("sudo","mkdir","-p","/run/sshd")
        cfg=tmp/"sshd_config"
        cfg.write_text(f"Port {sshport}\nListenAddress 127.0.0.1\nHostKey {hostkey}\nPidFile {tmp}/sshd.pid\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nPermitRootLogin no\nPubkeyAuthentication yes\nAuthenticationMethods publickey\nAllowUsers mcpfixture\nDisableForwarding yes\nUsePAM no\nSubsystem sftp internal-sftp\n")
        known.write_text(f"[127.0.0.1]:{sshport} "+P(str(hostkey)+".pub").read_text())
        sshd=sp.Popen(["sudo","/usr/sbin/sshd","-D","-e","-f",str(cfg)],stdout=sp.DEVNULL,stderr=sp.DEVNULL,start_new_session=True)
        ready(sshport,sshd)
        sshbase=["ssh","-i",str(key),"-o","IdentitiesOnly=yes","-o","BatchMode=yes","-o","StrictHostKeyChecking=yes","-o","UserKnownHostsFile="+str(known),"-p",str(sshport),"mcpfixture@127.0.0.1"]
        check("native_ssh_fixture",run(*sshbase,"id -un")=="mcpfixture")
        if lane=="ssh":ssh_test()
        elif lane=="rclone":rclone_test()
        else:raise RuntimeError("invalid lane")
    except Exception as e:
        # Keep exception class only: never emit command arguments or credential-bearing errors.
        check("execution_completed",False,type(e).__name__)
    finally:
        if m:m.close()
        if rc:
            try:os.killpg(rc.pid,signal.SIGTERM);rc.wait(5)
            except Exception:rc.kill();rc.wait()
        if sshd:
            try:run("sudo","kill","-TERM",str(sshd.pid));sshd.wait(5)
            except Exception:pass
        sp.run(["sudo","pkill","-KILL","-u","mcpfixture"],capture_output=True)
        sp.run(["sudo","userdel","-r","mcpfixture"],capture_output=True)
        check("fixture_account_removed",sp.run(["id","mcpfixture"],capture_output=True).returncode!=0)
        check("mcp_and_rc_stopped",(m is None or m.p.poll() is not None) and (rc is None or rc.poll() is not None))
        save()
receipt["all_pass"]=all(c["pass"] for c in receipt["checks"]);save()
sys.exit(0 if receipt["all_pass"] else 1)
