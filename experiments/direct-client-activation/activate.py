#!/usr/bin/env python3
"""Lease-owned fixture activation through official tunnel-client.
Local native dev-proxy qualification is NOT an OpenAI-hosted or ChatGPT proof.
Live mode requires an independently admitted isolated venue and dedicated tunnel.
"""
import argparse, hashlib, json, os, pathlib, re, secrets, signal, stat, subprocess as sp, sys, time, urllib.parse
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]/"direct-client-smoke"))
import cell

def minimal_env():
    # Prevent ambient provider keys, API base URL overrides and preexisting
    # profiles from being inherited by the fixture or native tunnel process.
    return {k:v for k,v in os.environ.items() if k in ("PATH","HOME","USER","LOGNAME","LANG","LC_ALL","SSL_CERT_FILE","SSL_CERT_DIR","GITHUB_SHA","GITHUB_RUN_ID","GITHUB_EVENT_PATH","XDG_RUNTIME_DIR","DBUS_SESSION_BUS_ADDRESS")}

def sha(path):
    h=hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda:f.read(1<<20),b""):h.update(chunk)
    return h.hexdigest()

def witness_hash(path):
    # A fixture-owned state directory is still not authority to accept
    # symlinks, special files, empty captures or unbounded evidence.
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as f:
        meta=os.fstat(f.fileno())
        if not stat.S_ISREG(meta.st_mode) or meta.st_nlink!=1:
            raise ValueError("witness must be a regular single-link file")
        raw=f.read((1<<20)+1)
    if not raw or len(raw)>(1<<20) or not raw.endswith(b"\n"):
        raise ValueError("witness capture missing, truncated or oversized")
    return hashlib.sha256(raw).hexdigest()

def validate_key(path):
    if path.is_symlink():raise ValueError("credential reference cannot be a symlink")
    p=path.resolve(strict=True);s=p.stat()
    if not stat.S_ISREG(s.st_mode) or s.st_uid!=os.getuid() or s.st_mode&0o077 or s.st_size<16:
        raise ValueError("runtime key must be owner-only regular file")
    return p

def loopback_url(value,path_prefix):
    u=urllib.parse.urlsplit(value)
    if u.scheme!="http" or u.hostname!="127.0.0.1" or not u.port or u.username or u.password or u.query or u.fragment or not (u.path or "/").startswith(path_prefix):
        raise ValueError("unexpected non-loopback or malformed native endpoint")
    return value

def invoke_native(binary,*args,timeout=25):
    # No raw stdout/stderr from credentials, configuration or provider metadata.
    return sp.run([str(binary),*args],env=minimal_env(),stdout=sp.PIPE,stderr=sp.DEVNULL,timeout=timeout,check=False)

def terminate(proc):
    if proc is None:return True
    if proc.poll() is None:
        try:os.killpg(proc.pid,signal.SIGTERM);proc.wait(8)
        except (OSError,sp.TimeoutExpired):
            if proc.poll() is None:
                os.killpg(proc.pid,signal.SIGKILL);proc.wait(5)
    return proc.poll() is not None

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("mode",choices=("qualify-local","activate-live"))
    ap.add_argument("--state",required=True,type=pathlib.Path)
    ap.add_argument("--issuer",required=True,type=pathlib.Path)
    ap.add_argument("--client",required=True,type=pathlib.Path)
    ap.add_argument("--client-sha256",required=True)
    ap.add_argument("--ttl",type=int,default=900)
    ap.add_argument("--port",type=int,default=39200)
    ap.add_argument("--engine",choices=("docker","podman"),default="docker")
    ap.add_argument("--tunnel-id")
    ap.add_argument("--runtime-key-file",type=pathlib.Path)
    ap.add_argument("--confirm-dedicated-fixture",action="store_true")
    a=ap.parse_args();root=a.state.resolve();binary=a.client.resolve(strict=True)
    live=a.mode=="activate-live"
    if root.exists():ap.error("refuse existing state; reconcile prior lease first")
    if not re.fullmatch("[0-9a-f]{64}",a.client_sha256) or sha(binary)!=a.client_sha256:ap.error("native client digest mismatch")
    if live:
        if not a.confirm_dedicated_fixture or not a.runtime_key_file or not re.fullmatch(r"tunnel_(?:[a-z0-9]{4}_)?[a-z0-9]{32}",a.tunnel_id or ""):
            ap.error("live requires admitted dedicated fixture tunnel, runtime key file and explicit confirmation")
        keyfile=validate_key(a.runtime_key_file)
    elif a.runtime_key_file or a.tunnel_id or a.confirm_dedicated_fixture:ap.error("local qualification cannot accept real tunnel credentials")
    # Discard ambient credentials before running existing cell helpers.
    env=minimal_env();os.environ.clear();os.environ.update(env);os.umask(0o077)
    proc=None;record={"mode":a.mode,"source":env.get("GITHUB_SHA"),"run":env.get("GITHUB_RUN_ID"),"native_client_sha256":a.client_sha256,"hosted_tunnel":live,"chatgpt_direct_verified":False,"checks":[]}
    def ck(name,ok,detail=None):
        record["checks"].append({"name":name,"pass":bool(ok),"detail":detail})
        if root.exists():(root/"activation.json").write_text(json.dumps(record,indent=2)+"\n")
        print(name,"PASS" if ok else "FAIL",flush=True)
        if not ok:raise RuntimeError(name)
    def interrupted(*_):raise KeyboardInterrupt
    signal.signal(signal.SIGTERM,interrupted);signal.signal(signal.SIGINT,interrupted)
    try:
        # Source is pinned externally in CI or operator receipt; no build/install on production host.
        cell.start(root,a.engine,a.issuer.resolve(strict=True),a.port,a.ttl)
        ck("fixture_started",True)
        # Native healthurl.NormalizeBaseURL strips readiness suffix and slash;
        # the origin-only form is valid, but never accept remote origins.
        for url in ("http://127.0.0.1:8080","http://127.0.0.1:8080/readyz"):
            loopback_url(url,"/")
        for url in ("http://192.0.2.1:8080/","http://127.0.0.1:8080/?secret=x","http://user@127.0.0.1:8080/"):
            try:loopback_url(url,"/")
            except ValueError:continue
            raise RuntimeError("loopback validation accepted invalid URL")
        ck("loopback_url_regression",True)
        s=cell.state(root)
        profile=root/"activation-profile.yaml";health=root/"activation-health.url"
        gateway="http://127.0.0.1:"+str(a.port)+"/mcp"
        mcp={"server_urls":[{"channel":"main","url":gateway}],"oauth_discovery":"disabled","max_concurrent_requests":2,"discovery_extra_headers":{"Authorization":"file:"+str(root/"auth-header")}}
        if live:
            mcp["extra_headers"]={"Authorization":"file:"+str(root/"auth-header")}
            data={"config_version":1,"control_plane":{"base_url":"https://api.openai.com","tunnel_id":a.tunnel_id,"api_key":"file:"+str(keyfile)},"health":{"listen_addr":"127.0.0.1:0","url_file":str(health)},"admin_ui":{"open_browser":False},"mcp":mcp}
        else:
            # Official dev proxy overrides the control plane with its own local
            # in-memory engine; the profile also disallows an external default.
            keyfile=root/"local-control.key";keyfile.write_text(secrets.token_hex(32));keyfile.chmod(0o600)
            data={"config_version":1,"control_plane":{"base_url":"http://127.0.0.1:1","tunnel_id":"tunnel_"+secrets.token_hex(16),"api_key":"file:"+str(keyfile)},"mcp":mcp,"admin_ui":{"open_browser":False}}
        profile.write_text(json.dumps(data,indent=2)+"\n");profile.chmod(0o600)
        if live:
            # First verify actual gateway and native fixture before tunnel activation.
            cell.probe(root)
            record["native_baseline_sha256"]=witness_hash(root/"native.jsonl")
            ck("native_gateway_preflight",True)
            ck("official_doctor",invoke_native(binary,"doctor","--profile-file",str(profile),"--json",timeout=60).returncode==0)
            cmd=[str(binary),"run","--profile-file",str(profile)]
        else:
            info=root/"proxy-info.json"
            cmd=[str(binary),"dev","proxy","--backend","go","--listen","127.0.0.1:0","--profile-file",str(profile),"--health-url-file",str(health),"--url-file",str(info),"--readiness-timeout","40s","--duration",str(a.ttl)+"s"]
        proc=sp.Popen(cmd,env=minimal_env(),start_new_session=True,stdout=sp.DEVNULL,stderr=sp.DEVNULL)
        deadline=min(s["expires_at"]-5,time.time()+90)
        ready=False
        while time.time()<deadline and proc.poll() is None:
            if health.exists() and (live or info.exists()):
                # Native health tool tests liveness, readiness and real observed poll.
                # A fixture poll is never called a hosted poll.
                health_url=health.read_text().strip()
                u=urllib.parse.urlsplit(health_url)
                valid_health=u.scheme=="http" and u.hostname=="127.0.0.1" and bool(u.port) and not (u.username or u.password or u.query or u.fragment) and u.path in ("","/","/readyz","/healthz")
                if not valid_health:ck("native_health_url_boundary",False,{"scheme_http":u.scheme=="http","loopback":u.hostname=="127.0.0.1","port_present":bool(u.port),"path_kind":"empty" if not u.path else "unexpected","query_present":bool(u.query)})
                try:r=invoke_native(binary,"health","--url-file",str(health),"--pid",str(proc.pid),"--require-control-plane-poll","--json",timeout=5)
                except sp.TimeoutExpired:r=None
                if r and r.returncode==0:ready=True;break
            time.sleep(.5)
        ck("native_runtime_ready_and_poll_observed",ready,{"process_exit":proc.poll()})
        if not live:
            metadata=json.loads(info.read_text())
            ck("official_local_go_backend",metadata.get("backend")=="go-in-memory",{"observed_expected_backend":metadata.get("backend")=="go-in-memory"})
            endpoint=loopback_url(metadata["mcp_url"],"/v1/mcp/")
            cell.probe(root,endpoint=endpoint)
            ck("native_tunnel_path_fixture_probe",True)
        else:
            print("HOSTED_RUNTIME_READY; ChatGPT direct verification pending. Register/select the dedicated test tunnel on ChatGPT web; use a fresh nonce and correlate native witness. Stop with Ctrl-C before lease expiry.",flush=True)
            record["hosted_runtime_ready"]=True
            (root/"activation.json").write_text(json.dumps(record,indent=2)+"\n")
            # This is an operator-owned foreground runtime, not a background task.
            while time.time()<s["expires_at"]-5 and proc.poll() is None:time.sleep(.5)
            exit_code=proc.poll()
            if exit_code is not None:ck("tunnel_runtime_unexpected_exit",False,exit_code)
    except KeyboardInterrupt:
        record["operator_stop"]=True
        if not live or record.get("hosted_runtime_ready") is not True:
            record["failure_class"]="KeyboardInterrupt"
            raise
    except Exception as e:
        record["failure_class"]=type(e).__name__
        raise
    finally:
        primary_error=sys.exc_info()[0] is not None
        record["cleanup_errors"]=[]
        if live:record["native_final_witness_captured"]=False
        record["tunnel_process_stopped"]=False
        try:record["tunnel_process_stopped"]=terminate(proc) is True
        except Exception as e:record["cleanup_errors"].append("terminate:"+type(e).__name__)
        record["fixture_cleanup_verified"]=False
        if root.exists():
            if (root/"cell.json").exists():
                # Do not capture a final witness while the tunnel may still
                # be writing. Always attempt owned fixture cleanup separately.
                if record["tunnel_process_stopped"]:
                    try:
                        s=cell.state(root)
                        final_witness=root/"native-final.jsonl"
                        if live and (final_witness.exists() or final_witness.is_symlink()):
                            raise ValueError("unexpected preexisting final witness")
                        cell.engine(s,"cp",s["prefix"]+"-fixture:/evidence/direct.jsonl",str(final_witness))
                        if live:
                            record["native_final_sha256"]=witness_hash(final_witness)
                            record["native_final_witness_captured"]=True
                    except Exception as e:record["cleanup_errors"].append("capture:"+type(e).__name__)
                try:cell.stop(root);record["fixture_cleanup_verified"]=True
                except Exception as e:record["cleanup_errors"].append("fixture:"+type(e).__name__)
            record["profile_cleanup_verified"]=True
            for n in ("activation-profile.yaml","activation-health.url","proxy-info.json","local-control.key"):
                try:(root/n).unlink(missing_ok=True)
                except OSError:
                    record["profile_cleanup_verified"]=False
                    record["cleanup_errors"].append("profile:OSError")
            if not (record["tunnel_process_stopped"] and record["fixture_cleanup_verified"] and record["profile_cleanup_verified"]):
                record.setdefault("failure_class","CleanupUnverified")
            elif live and not record["native_final_witness_captured"]:
                record.setdefault("failure_class","NativeFinalWitnessUnavailable")
            (root/"activation.json").write_text(json.dumps(record,indent=2)+"\n")
        if not primary_error:
            if not (record["tunnel_process_stopped"] and record["fixture_cleanup_verified"] and record.get("profile_cleanup_verified") is True):
                raise RuntimeError("cleanup not verified; reconcile exact state")
            if live and not record["native_final_witness_captured"]:
                raise RuntimeError("final native witness capture not verified")
if __name__=="__main__":main()
