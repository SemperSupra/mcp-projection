"""Fixed synthetic workcell MCP upstream. Imported by exact R5 fixture bootstrap.
No arbitrary paths, command strings, host selection, secret output, or host mounts.
This is a disposable lab, not a production administration adapter.
"""
import base64, hashlib, http.server, json, os, pathlib, re, secrets, signal, subprocess, threading, time


class DeadlineGate:
    """Trusted absolute cutoff plus nonextending boot-clock bound.
    Correct wall clock at bootstrap is a prerequisite. No reboot claim.
    Call under the same lock as protected operation admission.
    """
    def __init__(self,deadline,wall,boot):
        if any(type(x) is not int or x<0 for x in (deadline,wall,boot)):
            raise ValueError("invalid trusted clocks")
        self.deadline=deadline
        self.last_boot=boot
        self.boot_limit=boot+max(0,deadline-wall)
        self.closed=wall>=deadline
    def permit(self,wall,boot):
        if self.closed:return False
        if type(wall) is not int or type(boot) is not int or wall<0 or boot<self.last_boot:
            self.closed=True
            return False
        self.last_boot=boot
        if wall>=self.deadline or boot>=self.boot_limit:self.closed=True
        return not self.closed

def serve(g):
    tmp=g["tmp"]; env=g["env"]; MCP=g["MCP"]; run=g["run"]; port=g["port"]; ready=g["ready"]; sshbase=g["sshbase"]; check=g["check"]
    ttl=int(os.environ.get("DIRECT_FIXTURE_TTL","900"))
    if not 60<=ttl<=1200: raise ValueError("invalid fixture lease")
    expiry=time.monotonic()+ttl; instance=secrets.token_hex(16); stopped=threading.Event(); guard=threading.Lock()
    evidence=pathlib.Path("/evidence/direct.jsonl"); evidence.parent.mkdir(exist_ok=True,parents=True)
    policy=os.environ.get("DIRECT_FIXTURE_DEADLINE_POLICY","")
    raw_deadline=os.environ.get("DIRECT_FIXTURE_DEADLINE_NS","")
    if policy not in ("baseline","strict") or not re.fullmatch(r"[0-9]{16,20}",raw_deadline):
        raise ValueError("missing trusted synthetic deadline")
    deadline=int(raw_deadline)
    gate=DeadlineGate(deadline,time.time_ns(),time.clock_gettime_ns(time.CLOCK_BOOTTIME))
    decisions=pathlib.Path("/evidence/deadline-decisions.jsonl")
    procs=[]; clients=[]
    def record(role,operation,nonce,result):
        with evidence.open("a") as f:
            f.write(json.dumps({"instance":instance,"role":role,"operation":operation,"nonce":nonce,**result},sort_keys=True)+"\n")
    def start(args,e,p):
        child=subprocess.Popen(args,env=e,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,start_new_session=True)
        procs.append(child); ready(p,child)
    source=tmp/"direct-source"; source.mkdir(); payload=b"toolbelt-direct-synthetic-fixture\n"*4096
    (source/"payload.bin").write_bytes(payload); digest=hashlib.sha256(payload).hexdigest()
    conf=tmp/"direct-rclone.conf"
    conf.write_text("[fixture]\ntype = sftp\nhost = 127.0.0.1\nuser = mcpfixture\nport = "+str(g["sshport"])+"\nkey_file = "+str(g["key"])+"\nknown_hosts_file = "+str(g["known"])+"\n");conf.chmod(0o600)
    def native_hash(name):
        p=subprocess.run(sshbase+["sha256sum "+name],text=True,capture_output=True,timeout=12)
        return p.stdout.split()[0] if p.returncode==0 and p.stdout.split() else None
    def result(ok,**kw): return {"ok":bool(ok),**kw}
    try:
        p=port();pw=secrets.token_urlsafe(32)
        start(["rclone","rcd","--rc-addr","127.0.0.1:"+str(p)],dict(env,RCLONE_CONFIG=str(conf),RCLONE_RC_USER="fixture",RCLONE_RC_PASS=pw),p)
        a=MCP([os.environ["RCLONE_MCP_BIN"]],dict(env,RCLONE_URL="http://127.0.0.1:"+str(p),RCLONE_USER="fixture",RCLONE_PASS=pw,RCLONE_CONFIG=str(conf)));clients.append(a)
        p=port();handle=tmp/"direct-daemon.json";de=dict(env,XDG_CONFIG_HOME=str(tmp/"xdg-direct"),REMOTE_SHELL_MCP_FORMAT="json")
        start([os.environ["REMOTE_SHELL_DAEMON"],"-addr","127.0.0.1:"+str(p),"-state",str(tmp/"direct-state.json"),"-lock",str(tmp/"direct.lock"),"-handle",str(handle),"-format","json"],de,p)
        for _ in range(50):
            if handle.exists():break
            time.sleep(.1)
        b=MCP([os.environ["REMOTE_SHELL_BIN"],"-no-spawn","-handle",str(handle)],de);clients.append(b)
        spec={"user":"mcpfixture","addresses":["127.0.0.1:"+str(g["sshport"])],"auth":{"key_path":str(g["key"])},"known_hosts_path":str(g["known"]),"insecure":False}
        ok,_=b.call("ssh_connect",{"id":"direct-fixture","spec":spec})
        if not ok: raise RuntimeError("fixture SSH connection failed")
        def operation(role,name,nonce):
            if name=="status":
                if role=="storage":
                    ok,data=a.call("operations_list",{"fs":str(source),"remote":""})
                    return result(ok and g["has"](data,"payload.bin"),read_only=True,sha256=digest)
                ok,data=b.call("ssh_exec",{"session_id":"direct-fixture","command":"id -un"})
                return result(ok and g["has"](data,"mcpfixture"),read_only=True,identity="fixture-only")
            if role=="storage" and name=="copy_fixture":
                filename="copy-"+nonce+".bin";before=native_hash(filename)
                if before is not None:
                    return result(before==digest,replay=True,sha256=before,bytes=len(payload))
                ok,_=a.call("operations_copyfile",{"srcFs":str(source),"srcRemote":"payload.bin","dstFs":"fixture:","dstRemote":filename,"_config":{"Immutable":True}})
                got=native_hash(filename)
                return result(ok and got==digest,replay=False,sha256=got,bytes=len(payload))
            if role=="shell" and name=="pty_fixture":
                filename="pty-"+nonce+".txt";expected=hashlib.sha256(nonce.encode()).hexdigest();before=native_hash(filename)
                if before is not None:return result(before==expected,replay=True,sha256=before)
                sh={"session_id":"direct-fixture","shell_id":"pty-"+nonce}
                ok,_=b.call("ssh_shell_open",dict(sh,rows=24,cols=80,term="xterm"))
                if not ok:return result(False)
                try:
                    # nonce grammar validated in handler; no caller command content.
                    cmd="if test -t 0 && test -t 1; then (set -C; printf %s "+nonce+" > "+filename+"); fi\n"
                    ok,_=b.call("ssh_shell_write",dict(sh,data=cmd))
                    got=None
                    for _ in range(30):
                        got=native_hash(filename)
                        if got is not None:break
                        time.sleep(.1)
                    return result(ok and got==expected,replay=False,sha256=got,pty_native_witness=True)
                finally:b.call("ssh_shell_close",sh)
            return result(False)
        def schema(name):
            return {"name":name,"description":("Read actual fixture status." if name=="status" else "Write only the fixed synthetic witness on this disposable fixture. Never touches user data."),
                "inputSchema":{"type":"object","properties":{"nonce":{"type":"string","pattern":"^[a-z0-9]{16,48}$"}},"required":["nonce"],"additionalProperties":False},
                "annotations":{"readOnlyHint":name=="status","destructiveHint":False,"idempotentHint":True,"openWorldHint":False}}
        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self,*a):pass
            def output(self,status,obj=None):
                raw=b"" if obj is None else json.dumps(obj,separators=(",",":")).encode()
                self.send_response(status);self.send_header("Content-Type","application/json");self.send_header("Content-Length",str(len(raw)));self.end_headers()
                if raw:self.wfile.write(raw)
            def do_POST(self):
                self.connection.settimeout(12)
                role={"/storage/mcp":"storage","/shell/mcp":"shell"}.get(self.path)
                if not role:self.output(404);return
                if time.monotonic()>=expiry:self.output(410);return
                try:
                    n=int(self.headers.get("Content-Length","0"))
                    if not 0<n<=32768:raise ValueError()
                    q=json.loads(self.rfile.read(n));method=q["method"];ident=q.get("id")
                    if q.get("jsonrpc")!="2.0":raise ValueError()
                except Exception:self.output(400);return
                def reply(obj=None,code=None):
                    r={"jsonrpc":"2.0","id":ident}
                    if code:r["error"]={"code":code,"message":"invalid or unavailable fixture operation"}
                    else:r["result"]=obj
                    self.output(200,r)
                names=("status","copy_fixture" if role=="storage" else "pty_fixture")
                if method=="initialize":
                    version=q.get("params",{}).get("protocolVersion")
                    reply({"protocolVersion":version if version in ("2024-11-05","2025-03-26","2025-06-18") else "2025-06-18","serverInfo":{"name":"direct-fixture-"+role,"version":"0.1.0"},"capabilities":{"tools":{"listChanged":False}}});return
                if method=="notifications/initialized":self.output(202);return
                if method=="ping":reply({});return
                if method=="tools/list":reply({"tools":[schema(x) for x in names]});return
                if method!="tools/call":reply(code=-32601);return
                params=q.get("params");args=params.get("arguments") if isinstance(params,dict) else None
                if not isinstance(params,dict) or set(params)-{"name","arguments","_meta"} or params.get("name") not in names or not isinstance(args,dict) or set(args)!={"nonce"} or not isinstance(args["nonce"],str) or not re.fullmatch("[a-z0-9]{16,48}",args["nonce"]):reply(code=-32602);return
                nonce=args["nonce"];name=params["name"]
                with guard:
                    if time.monotonic()>=expiry:reply(code=-32001);return
                    wall=time.time_ns();boot=time.clock_gettime_ns(time.CLOCK_BOOTTIME)
                    allowed=gate.permit(wall,boot) if policy=="strict" else True
                    decision={"instance":instance,"role":role,"operation":name,"nonce":nonce,
                        "policy":policy,"admitted":allowed,"wall_ns":wall,"boot_ns":boot,
                        "deadline_ns":deadline}
                    with decisions.open("a") as out:out.write(json.dumps(decision,sort_keys=True)+"\n")
                    if not allowed:reply(code=-32001);return
                    try:data=operation(role,name,nonce)
                    except Exception:data=result(False,failure="native_operation_failed")
                    data.update(instance=instance,nonce=nonce,role=role,operation=name,
                        admit_wall_ns=wall,deadline_ns=deadline,deadline_policy=policy)
                    record(role,name,nonce,data)
                reply({"content":[{"type":"text","text":json.dumps(data,sort_keys=True)}],"isError":not data["ok"]})
        server=http.server.ThreadingHTTPServer(("0.0.0.0",8080),Handler)
        server.daemon_threads=True;server.timeout=.4
        signal.signal(signal.SIGTERM,lambda *_:stopped.set())
        signal.signal(signal.SIGINT,lambda *_:stopped.set())
        check("direct_fixture_ready",True,instance)
        try:
            while not stopped.is_set() and time.monotonic()<expiry:server.handle_request()
        finally:server.server_close()
    finally:
        for c in reversed(clients):
            try:c.close()
            except Exception:pass
        for p in reversed(procs):
            try:os.killpg(p.pid,signal.SIGTERM);p.wait(5)
            except Exception:
                try:p.kill();p.wait(5)
                except Exception:pass
        check("direct_fixture_native_processes_stopped",all(p.poll() is not None for p in procs))
