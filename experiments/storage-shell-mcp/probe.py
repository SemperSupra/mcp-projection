#!/usr/bin/env python3
"""Disposable loopback candidate qualification. No production credentials."""
import os, sys, json, subprocess as sp, tempfile, pathlib, hashlib, time, secrets, socket, select, re, signal, base64, urllib.request, urllib.error, shlex, shutil
P=pathlib.Path
lane=sys.argv[1]
out=P(sys.argv[2]);out.mkdir(parents=True,exist_ok=True)
receipt={"lane":lane,"source":os.environ.get("GITHUB_SHA"),"run":os.environ.get("GITHUB_RUN_ID"),"checks":[],"tools":[],"versions":{},"credential_scope":"runtime-generated fixture only"}
try:
    receipt["pr_head"]=json.loads(P(os.environ["GITHUB_EVENT_PATH"]).read_text())["pull_request"]["head"]["sha"]
except (KeyError, OSError, ValueError):pass
def save(): (out/"receipt.json").write_text(json.dumps(receipt,indent=2)+"\n")
def check(name,condition,detail=None):
    item={"name":name,"pass":bool(condition)}
    if detail is not None:item["detail"]=detail
    receipt["checks"].append(item);save();print(name, "PASS" if condition else "FAIL",flush=True)
    return bool(condition)
def run(*a,**kw):
    # Capture only the native executable class, never argv containing credentials.
    label=(str(a[1]) if len(a)>1 and a[0]=="sudo" else str(a[0]))
    receipt["native_step"]=P(label).name
    save()
    return sp.run(a,check=True,text=True,capture_output=True,timeout=90,**kw).stdout.strip()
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
        return not ("error" in r or obj.get("isError") or (name!="job_status" and isinstance(content,dict) and content.get("success") is False)),content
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
    native=run(*sshbase[:-1],"-tt",sshbase[-1],"test -t 0 && test -t 1 && printf NATIVE_PTY_OK")
    check("native_pty_baseline","NATIVE_PTY_OK" in native)
    ok,r=cmd("for fd in 0 1 2; do if test -t $fd; then printf TTY_%s $fd; else printf PIPE_%s $fd; fi; done; printf END",enable_pty=True,pty_rows=24,pty_cols=80)
    flags=[x for x in ("TTY_0","TTY_1","TTY_2","PIPE_0","PIPE_1","PIPE_2","END") if has(r,x)]
    check("pty_allocated",ok and all(x in flags for x in ("TTY_0","TTY_1","TTY_2")),{"flags":flags,"exit_code":extract(r,"exit_code")})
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
    rclone_resilience(mcpenv,source,url,auth,config)
    m.close();m=None
    check("rc_survives_mcp_disconnect",rc.poll() is None and "version" in http_json(url+"/core/version",auth))
    m=MCP([os.environ["RCLONE_MCP_BIN"]],dict(mcpenv,RCLONE_READ_ONLY="true"))
    check("read_only_copy_not_discovered",not ({"operations_copyfile","sync_copy"} & {t["name"] for t in m.tools}))
    m.close();m=None
    rclone_http_test(mcpenv,source)


def rclone_resilience(mcpenv,source,rcurl,auth,config):
    global m,s3proc
    receipt["security_findings"]=[]
    def finding(name,observed):
        receipt["security_findings"].append({"name":name,"observed":bool(observed),"classification":"raw candidate boundary, not a production security pass"});save()
    def cp(src,dstfs,dst,**kw):
        return m.call("operations_copyfile",dict(srcFs=str(source),srcRemote=src,dstFs=dstfs,dstRemote=dst,**kw))
    def remote_hash(path):
        try:return run(*sshbase,"sha256sum "+shlex.quote(path)).split()[0]
        except sp.CalledProcessError:return None
    def waitjob(jobid,limit=60):
        for i in range(limit):
            ok,r=m.call("job_status",{"jobid":jobid})
            if extract(r,"finished"):return r
            time.sleep(.2)
        return {}
    # Use distinct source and destination bytes, not a same-name false-positive.
    old=b"original-destination";new=b"replacement-content-is-distinct"
    (source/"conflict.bin").write_bytes(new)
    run(*sshbase,"printf %s original-destination > conflict.bin")
    ok,r=cp("conflict.bin","fixture:","conflict.bin",_config={"Immutable":True})
    preserved=remote_hash("conflict.bin")==hashlib.sha256(old).hexdigest()
    check("immutable_conflict_preserves_destination",preserved,{"copy_reported_success":ok})
    # Explicitly exercise normal overwrite in our disposable fixture.
    ok,r=cp("conflict.bin","fixture:","conflict.bin")
    replaced=remote_hash("conflict.bin")==hashlib.sha256(new).hexdigest()
    check("explicit_fixture_overwrite",ok and replaced)
    finding("ordinary_copy_can_overwrite",replaced)
    ok,r=cp("missing.bin","fixture:","missing.bin")
    check("missing_source_is_error",not ok and remote_hash("missing.bin") is None)
    # Force a real transfer to remain in flight long enough to cancel.
    data=secrets.token_bytes(4*1024*1024);(source/"large.bin").write_bytes(data)
    expected=hashlib.sha256(data).hexdigest()
    check("large_fixture_created",(source/"large.bin").stat().st_size==len(data))
    http_json(rcurl+"/core/bwlimit",auth,{"rate":"128k"})
    try:
        ok,r=cp("large.bin","fixture:","cancelled.bin",run_in_background=True)
        jid=extract(r,"jobid") or extract(r,"job_id")
        check("throttled_async_job_started",ok and jid is not None)
        if jid is None:raise RuntimeError("no job id")
        ok,r=m.call("job_status",{"jobid":jid})
        native=http_json(rcurl+"/job/status",auth,{"jobid":jid})
        state={"mcp_response_ok":ok,"mcp_finished":extract(r,"finished"),"mcp_success":extract(r,"success"),"native_finished":native.get("finished"),"native_success":native.get("success"),"native_id_matches":native.get("id")==jid}
        check("job_observed_in_flight",ok and extract(r,"finished") is False and native.get("finished") is False and native.get("id")==jid,state)
        m.close();m=None
        m=MCP([os.environ["RCLONE_MCP_BIN"]],mcpenv)
        ok,r=m.call("job_status",{"jobid":jid})
        native=http_json(rcurl+"/job/status",auth,{"jobid":jid})
        state={"mcp_response_ok":ok,"mcp_finished":extract(r,"finished"),"mcp_success":extract(r,"success"),"native_finished":native.get("finished"),"native_success":native.get("success"),"native_id_matches":native.get("id")==jid}
        check("job_visible_after_client_restart",ok and extract(r,"finished") is False and native.get("finished") is False and native.get("id")==jid and extract(r,"id") in (None,jid),state)
        ok,r=m.call("job_stop",{"jobid":jid})
        terminal=waitjob(jid)
        check("cancel_terminal_failure",ok and extract(terminal,"finished") is True and extract(terminal,"success") is False)
        check("cancel_did_not_commit_complete_file",remote_hash("cancelled.bin")!=expected)
    finally:http_json(rcurl+"/core/bwlimit",auth,{"rate":"off"})
    started=time.monotonic()
    ok,r=cp("large.bin","fixture:","cancelled.bin",run_in_background=True)
    jid=extract(r,"jobid") or extract(r,"job_id")
    terminal=waitjob(jid) if jid is not None else {}
    elapsed=time.monotonic()-started
    check("cancel_retry_verified_integrity",ok and extract(terminal,"success") is True and remote_hash("cancelled.bin")==expected,{"bytes":len(data),"elapsed_seconds":round(elapsed,3)})
    check("large_source_retained",hashlib.sha256((source/"large.bin").read_bytes()).hexdigest()==expected)
    # Shared RC jobs and path scope are intentionally examined only with benign
    # fixture canaries. No actual config/password/host data is requested.
    outside=tmp/"other-fixture-root";outside.mkdir();(outside/"nonsecret-canary.txt").write_text("synthetic")
    ok,r=m.call("operations_list",{"fs":str(outside),"remote":"","run_in_background":True})
    job=extract(r,"jobid") or extract(r,"job_id")
    if job is not None:waitjob(job)
    m2=MCP([os.environ["RCLONE_MCP_BIN"]],dict(mcpenv,RCLONE_READ_ONLY="true"))
    try:
        ok,r=m2.call("operations_list",{"fs":str(outside),"remote":""})
        finding("read_only_mode_not_path_isolation",ok and has(r,"nonsecret-canary.txt"))
        if job is not None:
            ok,r=m2.call("job_status",{"jobid":job})
            finding("shared_rc_job_result_visible_to_second_client",ok and has(r,"nonsecret-canary.txt"))
    finally:m2.close()
    # Real S3 protocol with generated fixture access/secret keys, not AWS.
    store=tmp/"s3-store";store.mkdir();(store/"fixture-bucket").mkdir()
    sport=port();access="fixture"+secrets.token_hex(8);secret=secrets.token_hex(24)
    s3env=dict(env,RCLONE_AUTH_KEY='"'+access+','+secret+'"')
    s3proc=sp.Popen(["rclone","serve","s3",str(store),"--addr","127.0.0.1:"+str(sport)],env=s3env,stdout=sp.DEVNULL,stderr=sp.DEVNULL,start_new_session=True)
    ready(sport,s3proc)
    endpoint="http://127.0.0.1:"+str(sport)
    check("s3_anonymous_denied",http_status(endpoint) in (401,403))
    # Named remote credentials only in temporary config. RC dynamic inline
    # config is not needed for this fixture.
    with config.open("a") as f:
        f.write("\n[s3fixture]\ntype = s3\nprovider = Rclone\nendpoint = "+endpoint+"\naccess_key_id = "+access+"\nsecret_access_key = "+secret+"\nuse_multipart_uploads = false\n")
        f.write("\n[s3bad]\ntype = s3\nprovider = Rclone\nendpoint = "+endpoint+"\naccess_key_id = "+access+"\nsecret_access_key = incorrectfixturekey\nuse_multipart_uploads = false\n")
    # Use native config reload through a new RC process only if the existing
    # daemon cannot see the new remotes. Prefer native config/env at startup.
    # Inline fs is tested with the exact fixture endpoint and ephemeral keys
    # already held inside the worker, never included in the receipt.
    spec={"type":"s3","provider":"Rclone","endpoint":endpoint,"access_key_id":access,"secret_access_key":secret,"use_multipart_uploads":"false","_root":"fixture-bucket"}
    bad=dict(spec,secret_access_key="incorrectfixturekey")
    ok,r=m.call("operations_list",{"fs":bad,"remote":""})
    check("s3_invalid_signature_denied",not ok)
    ok,r=m.call("operations_copyfile",{"srcFs":str(source),"srcRemote":"payload.bin","dstFs":spec,"dstRemote":"payload.bin"})
    actual=store/"fixture-bucket"/"payload.bin"
    check("s3_actual_protocol_copy_verified",ok and actual.exists() and hashlib.sha256(actual.read_bytes()).hexdigest()==hashlib.sha256((source/"payload.bin").read_bytes()).hexdigest())
    ok,r=m.call("operations_copyfile",{"srcFs":spec,"srcRemote":"payload.bin","dstFs":"fixture:","dstRemote":"s3-roundtrip.bin"})
    check("s3_to_sftp_roundtrip_verified",ok and remote_hash("s3-roundtrip.bin")==hashlib.sha256((source/"payload.bin").read_bytes()).hexdigest())

def http_status(url,token=None):
    req=urllib.request.Request(url,headers={"Authorization":"Bearer "+token} if token else {})
    try:
        with urllib.request.urlopen(req,timeout=3) as r:return r.status
    except urllib.error.HTTPError as e:return e.code
def rclone_http_test(mcpenv,source):
    global http_proc
    p=port();token=secrets.token_urlsafe(32)
    url="http://127.0.0.1:"+str(p)+"/mcp"
    http_proc=sp.Popen([os.environ["RCLONE_MCP_BIN"],"http","--host","127.0.0.1","--port",str(p),"--read-only"],env=dict(mcpenv,RCLONE_MCP_TOKEN=token),stdout=sp.DEVNULL,stderr=sp.DEVNULL,start_new_session=True)
    ready(p,http_proc)
    check("mcp_http_missing_token_denied",http_status(url)==401)
    check("mcp_http_bad_token_denied",http_status(url,"wrong")==401)
    session=None;seq=0;protocol="2024-11-05"
    def call(method,params,notify=False):
        nonlocal session,seq,protocol
        seq+=1;msg={"jsonrpc":"2.0","method":method,"params":params}
        if not notify:msg["id"]=seq
        headers={"Authorization":"Bearer "+token,"Content-Type":"application/json","Accept":"application/json, text/event-stream","MCP-Protocol-Version":protocol}
        if session:headers["Mcp-Session-Id"]=session
        req=urllib.request.Request(url,data=json.dumps(msg).encode(),headers=headers)
        try:
            with urllib.request.urlopen(req,timeout=12) as res:
                session=res.headers.get("Mcp-Session-Id") or session
                if notify:return {}
                if "text/event-stream" in res.headers.get("Content-Type",""):
                    while True:
                        line=res.readline()
                        if not line:break
                        if line.startswith(b"data:"):
                            obj=json.loads(line[5:])
                            if obj.get("id")==seq:return obj
                    return {}
                return json.load(res)
        except urllib.error.HTTPError as e:return {"http_error":e.code}
    r=call("initialize",{"protocolVersion":protocol,"capabilities":{},"clientInfo":{"name":"http-fixture","version":"1"}})
    protocol=r.get("result",{}).get("protocolVersion",protocol)
    check("mcp_http_authenticated_init",bool(session and r.get("result",{}).get("protocolVersion")),protocol)
    call("notifications/initialized",{},notify=True)
    r=call("tools/list",{});names={t["name"] for t in r.get("result",{}).get("tools",[])}
    check("mcp_http_read_only_discovery","operations_list" in names and "operations_copyfile" not in names,len(names))
    r=call("tools/call",{"name":"operations_list","arguments":{"fs":str(source),"remote":""}})
    check("mcp_http_authenticated_read",has(r,"payload.bin") and not r.get("result",{}).get("isError"))
    r=call("tools/call",{"name":"operations_copyfile","arguments":{"srcFs":str(source),"srcRemote":"payload.bin","dstFs":"fixture:","dstRemote":"denied.bin"}})
    check("mcp_http_direct_write_denied",bool(r.get("error") or r.get("http_error") or r.get("result",{}).get("isError")))
    check("denied_destination_absent",run(*sshbase,"test ! -e denied.bin && printf ABSENT")=="ABSENT")
    if session:
        req=urllib.request.Request(url,method="DELETE",headers={"Authorization":"Bearer "+token,"Mcp-Session-Id":session,"MCP-Protocol-Version":protocol})
        with urllib.request.urlopen(req,timeout=10) as res:check("mcp_http_session_closed",res.status in (200,204))
        r=call("tools/list",{});check("mcp_http_closed_session_denied",r.get("http_error")==404)
def remote_shell_test():
    global m,rc
    receipt["versions"]["remote_shell_mcp"]=run("go","version","-m",os.environ["REMOTE_SHELL_BIN"]).splitlines()[:3]
    p=port();handle=tmp/"daemon.json"
    daemon_env=dict(env,REMOTE_SHELL_MCP_FORMAT="json",XDG_CONFIG_HOME=str(tmp/"xdg"))
    rc=sp.Popen([os.environ["REMOTE_SHELL_DAEMON"],"-addr","127.0.0.1:"+str(p),"-state",str(tmp/"state.json"),"-lock",str(tmp/"daemon.lock"),"-handle",str(handle),"-format","json"],env=daemon_env,stdout=sp.DEVNULL,stderr=sp.DEVNULL,start_new_session=True)
    ready(p,rc)
    for i in range(50):
        if handle.exists():break
        time.sleep(.1)
    check("daemon_handle_private",handle.exists() and handle.stat().st_mode & 0o777==0o600)
    url="http://127.0.0.1:"+str(p)+"/sse"
    check("daemon_no_bearer_denied",http_status(url)==401)
    check("daemon_wrong_bearer_denied",http_status(url,"wrong")==401)
    args=[os.environ["REMOTE_SHELL_BIN"],"-no-spawn","-handle",str(handle)]
    m=MCP(args,daemon_env)
    spec={"user":"mcpfixture","addresses":["127.0.0.1:"+str(sshport)],"auth":{"key_path":str(key)},"known_hosts_path":str(known),"insecure":False}
    wrong=tmp/"wrong_hosts";wrong.write_text(f"[127.0.0.1]:{sshport} "+P(str(badkey)+".pub").read_text())
    ok,r=m.call("ssh_connect",{"id":"wrong-host-key","spec":dict(spec,known_hosts_path=str(wrong))});check("wrong_host_key_rejected",not ok)
    ok,r=m.call("ssh_connect",{"id":"fixture","spec":spec});check("pinned_host_key_authenticated",ok)
    if not ok:raise RuntimeError("connect failed")
    ok,r=m.call("ssh_exec",{"session_id":"fixture","command":"id -un"});check("native_remote_identity",ok and has(r,"mcpfixture"))
    receipt["security_findings"]=[]
    ok,r=m.call("ssh_connect",{"id":"wrong-key","spec":dict(spec,auth={"key_path":str(badkey)})});check("remote_shell_wrong_user_key_rejected",not ok)
    ok,r=m.call("ssh_exec",{"session_id":"fixture","command":"id -u; test ! -w /etc/passwd && printf NONROOT"});check("remote_fixture_nonroot",ok and has(r,"NONROOT"))
    ok,r=m.call("ssh_file_write",{"session_id":"fixture","path":"sftp-witness.txt","data":"mcp-sftp-roundtrip"});check("mcp_sftp_write",ok)
    ok,r=m.call("ssh_file_read",{"session_id":"fixture","path":"sftp-witness.txt"});check("mcp_sftp_read",ok and has(r,"mcp-sftp-roundtrip"))
    check("mcp_sftp_independent_readback",run(*sshbase,"cat sftp-witness.txt")=="mcp-sftp-roundtrip")
    # Key revocation denies new native connections but doesn't revoke an
    # existing authenticated channel. Measure the limitation, not a bypass.
    authfile="/home/mcpfixture/.ssh/authorized_keys"
    run("sudo","mv",authfile,authfile+".saved")
    try:
        ok,r=m.call("ssh_connect",{"id":"revoked","spec":spec});check("revoked_key_new_session_denied",not ok)
        ok,r=m.call("ssh_exec",{"session_id":"fixture","command":"printf EXISTING_SESSION"})
        receipt["security_findings"].append({"name":"key_revocation_does_not_end_existing_session","observed":ok and has(r,"EXISTING_SESSION")});save()
    finally:run("sudo","mv",authfile+".saved",authfile)
    # A second client on the same daemon token must be treated as the same
    # privilege domain. No production multi-principal claim.
    second=MCP(args,daemon_env)
    try:
        ok,r=second.call("ssh_info",{"id":"fixture"})
        receipt["security_findings"].append({"name":"same_daemon_token_clients_share_session_namespace","observed":ok});save()
    finally:second.close()

    shell={"session_id":"fixture","shell_id":"terminal"}
    ok,r=m.call("ssh_shell_open",dict(shell,rows=24,cols=80,term="xterm"));check("interactive_shell_open",ok)
    if not ok:raise RuntimeError("shell open failed")
    def write(data):
        return m.call("ssh_shell_write",dict(shell,data=data))
    def read_until(marker):
        acc=""
        for i in range(15):
            ok,r=m.call("ssh_shell_read",dict(shell,timeout_ms=500))
            data=extract(r,"data")
            if isinstance(data,str):acc+=data
            if marker in acc:return acc
        return acc
    write("stty -echo; printf '%s%s\\n' ECHO_ OFF\n")
    read_until("ECHO_OFF")
    ok,r=write("mkdir -p rdte; cd rdte; export RDTE_STATE=fixture-state; if test -t 0 && test -t 1; then printf '%s%s\\n' PTY_ OK; fi\n")
    output=read_until("PTY_OK");check("real_interactive_pty",ok and "PTY_OK" in output)
    ok,r=m.call("ssh_shell_resize",dict(shell,rows=37,cols=91));check("pty_resize_accepted",ok)
    write("stty size; printf '%s%s\\n' SIZE_ END\n")
    output=read_until("SIZE_END");check("pty_size_native_observed","37 91" in output)
    write("printf '%s' \"$RDTE_STATE\" > witness.txt; printf '%s%s\\n' WRITE_ END\n")
    read_until("WRITE_END");check("interactive_native_file_readback",run(*sshbase,"cat rdte/witness.txt")=="fixture-state")
    m.close();m=None
    check("persistent_daemon_after_client_disconnect",rc.poll() is None)
    m=MCP(args,daemon_env)
    write("printf '%s|%s\\n' \"$PWD\" \"$RDTE_STATE\"; printf '%s%s\\n' REATTACH_ END\n")
    output=read_until("REATTACH_END");check("pty_reattach_state_preserved","/rdte|fixture-state" in output)
    # Native Mosh inside the actual MCP-controlled PTY. Use only a copied
    # disposable fixture key and a loopback-only server; never real credentials.
    receipt["phase"]="mosh_fixture_install";save()
    if not shutil.which("mosh"):
        run("sudo","apt-get","update","-qq")
        run("sudo","apt-get","install","-y","--no-install-recommends","mosh")
    receipt["versions"]["mosh"]=run("mosh","--version").splitlines()[0]
    receipt["phase"]="mosh_fixture_connection";save()
    nested_key="/home/mcpfixture/.ssh/mosh-test-key"
    nested_known="/home/mcpfixture/.ssh/mosh-test-known"
    run("sudo","install","-m","600","-o","mcpfixture",str(key),nested_key)
    run("sudo","install","-m","600","-o","mcpfixture",str(known),nested_known)
    # Bind UDP to loopback via the SSH connection; no externally accessible endpoint.
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as udp:
        udp.bind(("127.0.0.1",0));udpport=udp.getsockname()[1]
    sshcmd=f"ssh -p {sshport} -i {nested_key} -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile={nested_known}"
    moshcmd="LC_ALL=C.UTF-8 mosh --no-init --bind-server=ssh --port="+str(udpport)+" --ssh="+shlex.quote(sshcmd)+" mcpfixture@127.0.0.1"
    ok,r=write(moshcmd+"\n");check("mosh_command_sent_over_mcp",ok)
    # Wait for the nested terminal to start; no blind replay of input.
    for i in range(20):
        time.sleep(.25)
        ok,r=m.call("ssh_shell_read",dict(shell,timeout_ms=250))
        if has(r,"mcpfixture@"):break
    ok,r=write("if test -t 0; then ps -o comm= -p \"$PPID\" > ~/mosh-witness.txt; fi\n")
    witness=""
    for i in range(30):
        try:witness=run(*sshbase,"cat ~/mosh-witness.txt").strip()
        except sp.CalledProcessError:time.sleep(.25);continue
        if witness:break
        time.sleep(.25)
    check("mosh_actual_remote_shell",witness=="mosh-server",{"native_parent_is_mosh_server":witness=="mosh-server"})
    if witness=="mosh-server":
        # Inject a bounded fault on the specific loopback UDP port only.
        # Always restore the runner's rule; never affect external traffic.
        rule=["OUTPUT","-o","lo","-p","udp","--dport",str(udpport),"-j","DROP"]
        applied=False
        try:
            run("sudo","iptables","-I",*rule);applied=True
            check("mosh_udp_fault_installed",sp.run(["sudo","iptables","-C",*rule],capture_output=True).returncode==0)
            ok,r=write("printf RECOVERED > ~/mosh-recovery.txt\n");check("mosh_input_queued_during_fault",ok)
            time.sleep(3)
            check("fault_prevents_remote_execution",run(*sshbase,"test ! -e ~/mosh-recovery.txt && printf ABSENT")=="ABSENT")
        finally:
            if applied:run("sudo","iptables","-D",*rule)
        recovered=False
        for i in range(40):
            try:recovered=run(*sshbase,"cat ~/mosh-recovery.txt")=="RECOVERED"
            except sp.CalledProcessError:pass
            if recovered:break
            time.sleep(.25)
        check("mosh_recovery_after_udp_restored",recovered)
        write("exit\n");time.sleep(1)
        write("printf '%s%s\\n' MOSH_RETURN_ END\n")
        output=read_until("MOSH_RETURN_END")
        check("mosh_exit_returns_to_outer_pty","MOSH_RETURN_END" in output)
    ok,r=m.call("ssh_shell_close",shell);check("interactive_shell_closed",ok)
    ok,r=write("printf SHOULD_NOT_RUN\n");check("closed_shell_write_denied",not ok)
    ok,r=m.call("ssh_disconnect",{"id":"fixture"});check("ssh_session_closed",ok)
    ok,r=m.call("ssh_exec",{"session_id":"fixture","command":"printf CLOSED"});check("disconnected_execution_denied",not ok)

m=rc=sshd=http_proc=s3proc=None
with tempfile.TemporaryDirectory(prefix="mcp-fixture-") as d:
    tmp=P(d);tmp.chmod(0o700);env={k:v for k,v in os.environ.items() if k in ("PATH","HOME","LANG","LC_ALL","GITHUB_SHA","GITHUB_RUN_ID")}
    key=tmp/"client";badkey=tmp/"bad";hostkey=tmp/"host";known=tmp/"known_hosts"
    try:
        receipt["phase"]="fixture_key_generation";save()
        for k in (key,badkey,hostkey):run("ssh-keygen","-q","-t","ed25519","-N","","-f",str(k))
        sshport=port()
        receipt["phase"]="fixture_account_setup";save()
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
        receipt["phase"]="fixture_sshd_start";save()
        sshd=sp.Popen(["sudo","/usr/sbin/sshd","-D","-e","-f",str(cfg)],stdout=sp.DEVNULL,stderr=sp.DEVNULL,start_new_session=True)
        ready(sshport,sshd)
        sshbase=["ssh","-i",str(key),"-o","IdentitiesOnly=yes","-o","BatchMode=yes","-o","StrictHostKeyChecking=yes","-o","UserKnownHostsFile="+str(known),"-p",str(sshport),"mcpfixture@127.0.0.1"]
        receipt["phase"]="fixture_native_auth";save()
        check("native_ssh_fixture",run(*sshbase,"id -un")=="mcpfixture")
        receipt["phase"]="candidate_exercise";save()
        if lane=="ssh":ssh_test()
        elif lane=="rclone":rclone_test()
        elif lane=="remote-shell":remote_shell_test()
        else:raise RuntimeError("invalid lane")
    except Exception as e:
        # Keep exception class only: never emit command arguments or credential-bearing errors.
        check("execution_completed",False,{"class":type(e).__name__,"native_step":receipt.get("native_step"),"phase":receipt.get("phase")})
    finally:
        if m:m.close()
        if s3proc:
            try:os.killpg(s3proc.pid,signal.SIGTERM);s3proc.wait(5)
            except Exception:s3proc.kill();s3proc.wait()
            check("s3_fixture_stopped",s3proc.poll() is not None)
        if http_proc:
            try:os.killpg(http_proc.pid,signal.SIGTERM);http_proc.wait(5)
            except Exception:http_proc.kill();http_proc.wait()
        if rc:
            try:os.killpg(rc.pid,signal.SIGTERM);rc.wait(5)
            except Exception:rc.kill();rc.wait()
        if sshd:
            try:
                pid=(tmp/"sshd.pid").read_text().strip()
                run("sudo","kill","-TERM",pid);sshd.wait(5)
            except Exception:pass
            try:
                with socket.create_connection(("127.0.0.1",sshport),timeout=.5):closed=False
            except OSError:closed=True
            check("sshd_listener_closed",closed)
        sp.run(["sudo","pkill","-KILL","-u","mcpfixture"],capture_output=True)
        sp.run(["sudo","userdel","-r","mcpfixture"],capture_output=True)
        check("fixture_account_removed",sp.run(["id","mcpfixture"],capture_output=True).returncode!=0)
        check("http_mcp_stopped",http_proc is None or http_proc.poll() is not None)
        check("mcp_and_rc_stopped",(m is None or m.p.poll() is not None) and (rc is None or rc.poll() is not None))
        save()
receipt["all_pass"]=all(c["pass"] for c in receipt["checks"]);save()
sys.exit(0 if receipt["all_pass"] else 1)
