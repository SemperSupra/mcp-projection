#!/usr/bin/env python3
"""Public-safe provider probes; no personal credential acquisition or writes."""
import os,sys,json,time,base64,hashlib,subprocess as sp,urllib.request,urllib.error,urllib.parse,pathlib,tempfile,select
P=pathlib.Path
lane=sys.argv[1]; out=P(sys.argv[2]);out.mkdir(parents=True,exist_ok=True)
rec={"lane":lane,"source":os.environ.get("GITHUB_SHA"),"run":os.environ.get("GITHUB_RUN_ID"),"checks":[],"observations":[],"personal_credentials":False,"provider_mutation":False}
def save(): (out/"receipt.json").write_text(json.dumps(rec,indent=2)+"\n")
def check(n,v,d=None):
    item={"name":n,"pass":bool(v)}
    if d is not None:item["detail"]=d
    rec["checks"].append(item);save();print(n,"PASS" if v else "FAIL",flush=True)
def observe(n,status,kind,detail=None):
    item={"provider":n,"http_status":status,"classification":kind}
    if detail is not None:item["detail"]=detail
    rec["observations"].append(item);save();print(n,status,kind,flush=True)
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):return None
opener=urllib.request.build_opener(NoRedirect)
def fetch(url,headers=None):
    try:
        req=urllib.request.Request(url,headers={"User-Agent":"public-toolbelt-qualification/1","Accept":"application/json",**(headers or {})})
        with opener.open(req,timeout=20) as r:
            raw=r.read(8*1024*1024+1)
            if len(raw)>8*1024*1024:return r.status,None,{}
            try:data=json.loads(raw)
            except ValueError:data=None
            return r.status,data,dict(r.headers)
    except urllib.error.HTTPError as e:return e.code,None,{}
    except (OSError,ValueError):return None,None,{}
def api(url,token=None):
    h={"X-GitHub-Api-Version":"2022-11-28","Accept":"application/vnd.github+json"}
    if token:h["Authorization"]="Bearer "+token
    return fetch(url,h)
def mcp(token,expected):
    env={k:os.environ[k] for k in ("PATH","HOME","LANG","LC_ALL") if k in os.environ}
    env.update(GITHUB_PERSONAL_ACCESS_TOKEN=token,GITHUB_TOOLSETS="repos",GITHUB_READ_ONLY="1")
    p=sp.Popen([os.environ["GH_MCP_BIN"],"stdio","--read-only"],env=env,stdin=sp.PIPE,stdout=sp.PIPE,stderr=sp.DEVNULL,start_new_session=True)
    buf=b"";seq=0
    def send(obj):p.stdin.write((json.dumps(obj)+"\n").encode());p.stdin.flush()
    def call(method,params):
        nonlocal seq,buf
        seq+=1;send({"jsonrpc":"2.0","id":seq,"method":method,"params":params});end=time.monotonic()+35
        while time.monotonic()<end:
            if b"\n" not in buf:
                if not select.select([p.stdout],[],[],max(.1,end-time.monotonic()))[0]:break
                data=os.read(p.stdout.fileno(),65536)
                if not data:break
                buf+=data
            while b"\n" in buf:
                line,buf=buf.split(b"\n",1)
                try:r=json.loads(line)
                except ValueError:continue
                if r.get("id")==seq:return r
        return {}
    try:
        init=call("initialize",{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"native-provider-probe","version":"1"}})
        if not init.get("result"):return {"initialized":False,"ok":False,"match":False,"explicit_error":False}
        send({"jsonrpc":"2.0","method":"notifications/initialized"})
        listing=call("tools/list",{});names=[t["name"] for t in listing.get("result",{}).get("tools",[])]
        if "get_file_contents" not in names:return {"initialized":True,"tools":len(names),"ok":False,"match":False,"explicit_error":False}
        r=call("tools/call",{"name":"get_file_contents","arguments":{"owner":"SemperSupra","repo":"mcp-projection","path":"README.md","ref":"refs/heads/main"}})
        result=r.get("result",{});ok=bool(result) and not result.get("isError") and "error" not in r
        # Compare actual file data, not merely the requested name.
        observed=json.dumps(result)
        match=any(x in observed for x in expected if x)
        return {"initialized":True,"tools":len(names),"ok":ok,"match":match,"explicit_error":bool(r.get("error") or result.get("isError")),"write_tools_absent":not bool(set(names)&{"create_or_update_file","push_files","delete_file","create_branch"})}
    finally:
        try:p.stdin.close();p.wait(3)
        except Exception:p.terminate();p.wait(5)
def github():
    token=os.environ["JOB_READ_TOKEN"]; base="https://api.github.com"
    st,data,_=api(base+"/installation/repositories?per_page=30",token)
    check("actual_job_installation_identity",st==200 and any(x.get("full_name")=="SemperSupra/mcp-projection" for x in (data or {}).get("repositories",[])),st)
    st,data,_=api(base+"/repos/SemperSupra/mcp-projection/contents/README.md?ref=main",token)
    check("authenticated_native_read",st==200 and (data or {}).get("type")=="file",st)
    if st!=200:return
    raw=base64.b64decode(data["content"]);digest=hashlib.sha256(raw).hexdigest()
    expected=[data["sha"],base64.b64encode(raw).decode(),raw.decode().splitlines()[-1]]
    rec["github_readback"]={"bytes":len(raw),"sha256":digest,"git_blob":data["sha"]}
    wrong="synthetic-invalid-token-not-a-credential"
    st,_,_=api(base+"/repos/SemperSupra/mcp-projection/contents/README.md?ref=main",wrong)
    check("invalid_native_token_denied",st==401,st)
    a=mcp(token,expected)
    check("official_mcp_initializes",a.get("initialized"),a.get("tools"))
    check("official_mcp_live_file_read",a.get("ok") and a.get("match"))
    check("official_mcp_read_only_surface",a.get("write_tools_absent"))
    b=mcp(wrong,expected)
    check("official_mcp_invalid_token_denied",b.get("initialized") and not b.get("ok") and b.get("explicit_error"))
    rec["mcp"]={"valid":a,"invalid":b}
    save()
def b64(s):return base64.urlsafe_b64decode(s+"="*((4-len(s)%4)%4))
def der(tag,v):
    n=len(v);l=bytes([n]) if n<128 else bytes([128+(n.bit_length()+7)//8])+n.to_bytes((n.bit_length()+7)//8,"big")
    return bytes([tag])+l+v
def integer(v):
    v=v.lstrip(b"\0") or b"\0"
    if v[0]&128:v=b"\0"+v
    return der(2,v)
def verify_jwt(token,jwks,audience):
    h,c,s=token.split(".");head=json.loads(b64(h));claims=json.loads(b64(c))
    if head.get("alg")!="RS256":return False,claims
    k=next((x for x in jwks.get("keys",[]) if x.get("kid")==head.get("kid") and x.get("kty")=="RSA"),None)
    if not k:return False,claims
    rsa=der(48,integer(b64(k["n"]))+integer(b64(k["e"])))
    alg=bytes.fromhex("300d06092a864886f70d0101010500");pub=der(48,alg+der(3,b"\0"+rsa))
    with tempfile.TemporaryDirectory() as d:
        path=P(d);(path/"pub.der").write_bytes(pub);(path/"sig").write_bytes(b64(s));(path/"message").write_bytes((h+"."+c).encode())
        ok=sp.run(["openssl","dgst","-sha256","-keyform","DER","-verify",str(path/"pub.der"),"-signature",str(path/"sig"),str(path/"message")],stdout=sp.DEVNULL,stderr=sp.DEVNULL).returncode==0
    aud=claims.get("aud");aud=[aud] if isinstance(aud,str) else aud or []
    now=time.time()
    return ok and claims.get("iss")=="https://token.actions.githubusercontent.com" and audience in aud and claims.get("nbf",0)<=now+30 and claims.get("exp",0)>now,claims
def oidc():
    url=os.environ["ACTIONS_ID_TOKEN_REQUEST_URL"];tok=os.environ["ACTIONS_ID_TOKEN_REQUEST_TOKEN"];p=urllib.parse.urlsplit(url)
    check("native_issuer_endpoint",p.scheme=="https" and (p.hostname or "").endswith(".actions.githubusercontent.com"))
    if not rec["checks"][-1]["pass"]:return
    st,jwks,_=fetch("https://token.actions.githubusercontent.com/.well-known/jwks")
    check("native_public_jwks",st==200 and bool((jwks or {}).get("keys")))
    aud="urn:toolbelt:fixture"
    sep="&" if "?" in url else "?"
    st,res,_=fetch(url+sep+urllib.parse.urlencode({"audience":aud}),{"Authorization":"Bearer "+tok})
    check("native_short_lived_assertion_minted",st==200 and bool((res or {}).get("value")),st)
    if st!=200 or not res:return
    t=res["value"];ok,c=verify_jwt(t,jwks or {},aud)
    check("issuer_signature_audience_and_time_verified",ok)
    check("workload_repository_bound",c.get("repository")=="SemperSupra/mcp-projection")
    wrong,_=verify_jwt(t,jwks or {},"urn:toolbelt:wrong")
    check("wrong_audience_rejected",not wrong)
    life=c.get("exp",0)-c.get("iat",0)
    check("short_token_lifetime",0<life<=3600,life)
    rec["oidc"]={"issuer":c.get("iss"),"audience":aud,"lifetime_seconds":life,"exchange_performed":False};save()
def public():
    # Fixed read-only public endpoints. A denial is not an authenticated provider pass.
    probes=[
      ("GitLab","https://gitlab.com/api/v4/projects/gitlab-org%2Fgitlab",lambda d:isinstance(d,dict) and d.get("path_with_namespace")=="gitlab-org/gitlab","PUBLIC_READ"),
      ("OpenRouter","https://openrouter.ai/api/v1/models",lambda d:isinstance(d,dict) and len(d.get("data",[]))>0,"PUBLIC_READ"),
      ("Hugging Face","https://huggingface.co/api/models/openai-community/gpt2",lambda d:isinstance(d,dict) and d.get("id")=="openai-community/gpt2","PUBLIC_READ"),
      ("Google Drive discovery","https://www.googleapis.com/discovery/v1/apis/drive/v3/rest",lambda d:isinstance(d,dict) and d.get("name")=="drive","PUBLIC_DISCOVERY"),
      ("Google Apps Script discovery","https://script.googleapis.com/$discovery/rest?version=v1",lambda d:isinstance(d,dict) and d.get("name")=="script","PUBLIC_DISCOVERY"),
      ("Kaggle","https://www.kaggle.com/api/v1/datasets/list?search=iris&page=1",lambda d:isinstance(d,list) and len(d)>0,"PUBLIC_READ"),
      ("Cloudflare public IPs","https://api.cloudflare.com/client/v4/ips",lambda d:isinstance(d,dict) and d.get("success") and bool(d.get("result",{}).get("ipv4_cidrs")),"PUBLIC_READ")]
    for name,url,validate,kind in probes:
        st,d,_=fetch(url);observe(name,st,kind if st==200 and validate(d) else "UNVERIFIED_RESPONSE")
    for name,url in [
      ("OpenAI","https://api.openai.com/v1/models"),
      ("Gemini","https://generativelanguage.googleapis.com/v1beta/models"),
      ("DeepSeek","https://api.deepseek.com/v1/models"),
      ("Google Drive account","https://www.googleapis.com/drive/v3/about?fields=storageQuota"),
      ("Cloudflare token verification","https://api.cloudflare.com/client/v4/user/tokens/verify"),
      ("OCI Identity","https://identity.us-ashburn-1.oraclecloud.com/20160918/regions")]:
        st,_,_=fetch(url);observe(name,st,"AUTH_REQUIRED" if st in (400,401,403) else "UNVERIFIED_RESPONSE")
    # Real public registry authorization token, not a Docker user login.
    q=urllib.parse.urlencode({"service":"registry.docker.io","scope":"repository:library/alpine:pull"})
    st,d,_=fetch("https://auth.docker.io/token?"+q)
    token=(d or {}).get("token") or (d or {}).get("access_token")
    observe("Docker Hub public pull token",st,"PUBLIC_SCOPED_TOKEN_MINTED" if st==200 and token else "UNVERIFIED_RESPONSE")
    if token:
        st,d,h=fetch("https://registry-1.docker.io/v2/library/alpine/manifests/3.22",{"Authorization":"Bearer "+token,"Accept":"application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json"})
        observe("Docker Registry manifest",st,"AUTHENTICATED_PUBLIC_READ" if st==200 and isinstance(d,dict) and bool(d.get("manifests")) else "UNVERIFIED_RESPONSE")
    check("public_sweep_observations_recorded",len(rec["observations"])>=14,len(rec["observations"]))
try:
    {"github":github,"oidc":oidc,"public":public}[lane]()
except Exception as e:check("probe_completed",False,type(e).__name__)
rec["all_checks_pass"]=bool(rec["checks"]) and all(c["pass"] for c in rec["checks"]);save()
sys.exit(0 if rec["all_checks_pass"] else 1)
