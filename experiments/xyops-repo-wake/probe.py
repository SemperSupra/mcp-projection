#!/usr/bin/env python3
"""Public-only native xyOps repository observation; derived from the existing public Foundry harness."""
import gzip
import http.cookiejar
import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

ROOT="http://127.0.0.1:15522"
EVD=Path("evidence")
EVD.mkdir(exist_ok=True)
JAR=http.cookiejar.CookieJar()
HTTP=urllib.request.build_opener(urllib.request.HTTPCookieProcessor(JAR))
SESSION=None
CSRF=None
CHECKS=[]

def check(ok,label,detail=None):
    CHECKS.append({"name":label,"pass":bool(ok),
                   **({"detail":detail} if detail is not None else {})})
    if not ok:raise RuntimeError(label+": "+str(detail)[:220])

def request(path,obj=None,raw=False):
    h={}
    if SESSION:h["X-Session-ID"]=SESSION
    if obj is not None:
        h["Content-Type"]="application/json"
        if CSRF:h["X-CSRF-Token"]=CSRF
    q=urllib.request.Request(ROOT+path,headers=h,
             data=json.dumps(obj).encode() if obj is not None else None)
    try:
        with HTTP.open(q,timeout=20) as r:
            data=r.read(800000)
            if r.headers.get("Content-Encoding","").lower()=="gzip":
                data=gzip.decompress(data)
            if raw:return r.status,data
            return r.status,json.loads(data)
    except urllib.error.HTTPError as e:
        data=e.read(800000)
        if raw:return e.code,data
        try:return e.code,json.loads(data)
        except Exception:return e.code,{"code":-99,"description":"non-JSON error"}

def api(path,obj=None):
    status,data=request(path,obj)
    if status!=200 or data.get("code")!=0:
        raise RuntimeError(f"{path}: HTTP {status} code {data.get('code')} {str(data.get('description'))[:150]}")
    return data

def job_status(id_):
    return api("/api/app/get_job/v1?id="+urllib.parse.quote(id_)).get("job",{})

def job_output(id_):
    status,data=request("/api/app/get_job_log/v1?id="+urllib.parse.quote(id_),raw=True)
    return data.decode("utf-8","replace") if status==200 else ""

def job_wait(id_,timeout=65):
    until=time.monotonic()+timeout
    job={}
    while time.monotonic()<until:
        job=job_status(id_)
        if job.get("complete") or job.get("state") in ("complete","completed","failed"):break
        time.sleep(2)
    check(bool(job.get("complete") or job.get("state") in ("complete","completed","failed")),
          "job completed",{"job_id":id_,"state":job.get("state")})
    return job

def marker_wait(id_,marker,timeout=30):
    until=time.monotonic()+timeout
    result=""
    while time.monotonic()<until:
        result=job_output(id_)
        if marker in result:return True
        time.sleep(2)
    return False


import hashlib
import re
import sys

LOGICAL="public-repo-observation-001"
BLOBS={"v1":"339142f38928f8546cea45993c8100e5eb0998c5","v2":"1bce28b43ad3893d6849008d2b6b763bdd9a66a8"}

def login():
    global SESSION,CSRF
    auth=api("/api/user/login",{"username":"admin","password":"admin"})
    SESSION=auth.get("session_id")
    CSRF=auth.get("csrf_token")
    check(bool(SESSION or list(JAR)) and bool(CSRF),"disposable local login")

def get_event(eid):
    return api("/api/app/get_event/v1?id="+urllib.parse.quote(eid)).get("event",{})

def history(eid):
    q=urllib.parse.urlencode({"query":"event:"+eid,"limit":50})
    return [x for x in api("/api/app/search_jobs/v1?"+q).get("rows",[]) if x.get("source")=="scheduler"]

def current_due():
    return (int(time.time())//60+2)*60

def trigger(due):
    return [{"type":"single","enabled":True,"epoch":due}]

def check_event(eid,rev,due,enabled):
    current=get_event(eid)
    check(current.get("id")==eid and current.get("plugin")=="public_repo_observe","native event identity/profile")
    check(current.get("params")=={"revision":rev,"logical_id":LOGICAL},"native parameter readback")
    check(current.get("enabled") is enabled,"native enable state")
    check(any(t.get("type")=="single" and t.get("epoch")==due and t.get("enabled") for t in current.get("triggers",[])),"native scheduled epoch")
    check(type(current.get("revision")) is int,"native event revision")
    return current

def wait_result(eid,prior_ids,rev,due):
    until=time.monotonic()+175
    while time.monotonic()<until:
        fresh=[x for x in history(eid) if x.get("id") not in prior_ids]
        if fresh:break
        time.sleep(2)
    else: raise RuntimeError("no native scheduler occurrence within bound")
    check(len(fresh)==1 and bool(fresh[0].get("id")),"one new native scheduler job")
    jid=fresh[0]["id"]
    job=job_wait(jid)
    check(job.get("code")==0,"actual public observation succeeded")
    desc=str(job.get("description",""))
    match=re.fullmatch(r"PUBLIC_REPO_OBS (v[12]) ([a-f0-9]{40}) (\d+) ([a-f0-9]{64})",desc)
    check(bool(match),"native job stores bounded observation receipt")
    version,blob,epoch,key=match.groups()
    expected=hashlib.sha256(("public-repo-observation/v1\n"+LOGICAL+"\n"+str(due)).encode()).hexdigest()
    check(version==rev and blob==BLOBS[rev],"public revision and actual Git blob")
    check(int(epoch)==due and key==expected,"native due epoch and stable occurrence identity")
    return {"job_id":jid,"native_event_id":eid,"source":"scheduler","revision":version,"blob":blob,"scheduled_epoch":int(epoch),"occurrence_key":key,"code":0}

def set_state(eid,expected,changes):
    # No retries if this write is ambiguous.
    api("/api/app/update_event/v1",{"id":eid,"revision":expected,**changes})
    current=get_event(eid)
    check(current.get("revision")==expected+1,"native sequential revision readback")
    return current

def run():
    login()
    created=api("/api/app/create_plugin/v1",{"id":"public_repo_observe","title":"Bounded public repository observation","enabled":True,"type":"event","command":"/opt/xyops-rdte/repo-observer","params":[{"id":"revision","type":"text","title":"Fixture revision","value":""},{"id":"logical_id","type":"text","title":"Logical responsibility","value":""}]}).get("plugin",{})
    check(created.get("id")=="public_repo_observe","native fixed plugin registered")
    due1=current_due()
    requested="aw_"+hashlib.sha256(LOGICAL.encode()).hexdigest()[:24]
    spec={"id":requested,"title":"Public repository observation","enabled":False,"category":"general","targets":["main"],"algo":"random","plugin":"public_repo_observe","params":{"revision":"v1","logical_id":LOGICAL},"triggers":trigger(due1)}
    e=api("/api/app/create_event/v1",spec).get("event",{})
    eid=e.get("id")
    check(bool(eid),"one native event created disabled")
    explicit_id_honored=eid==requested
    state=check_event(eid,"v1",due1,False)
    # Repeat desired-state observation, not an unsafe second create.
    repeated=check_event(eid,"v1",due1,False)
    check(state["revision"]==repeated["revision"],"same desired state needs no update")
    check(not history(eid),"disabled event has no execution history")
    state=set_state(eid,state["revision"],{"enabled":True})
    first=wait_result(eid,set(),"v1",due1)
    state=get_event(eid)
    state=set_state(eid,state["revision"],{"enabled":False})
    check_event(eid,"v1",due1,False)
    due2=current_due()
    check(due2>due1,"successor is a different occurrence")
    state=set_state(eid,state["revision"],{"params":{"revision":"v2","logical_id":LOGICAL},"triggers":trigger(due2)})
    check_event(eid,"v2",due2,False)
    status,denied=request("/api/app/update_event/v1",{"id":eid,"revision":state["revision"]-1,"enabled":True})
    check(status!=200 or denied.get("code")!=0,"stale revision write rejected")
    check_event(eid,"v2",due2,False)
    state=set_state(eid,state["revision"],{"enabled":True})
    second=wait_result(eid,{first["job_id"]},"v2",due2)
    state=get_event(eid)
    state=set_state(eid,state["revision"],{"enabled":False})
    check_event(eid,"v2",due2,False)
    check(first["occurrence_key"]!=second["occurrence_key"],"distinct intended occurrences")
    check({x.get("id") for x in history(eid)}=={first["job_id"],second["job_id"]},"exact two scheduled read-only results")
    all_events=api("/api/app/get_events/v1").get("rows",[])
    check(len([x for x in all_events if x.get("plugin")=="public_repo_observe"])==1,"one logical native event across revision")
    return {"status":"PASS","checks":CHECKS,"source_commit":os.environ.get("QUALIFICATION_SHA"),"run_id":os.environ.get("GITHUB_RUN_ID"),"explicit_native_id_honored":explicit_id_honored,"one_event_two_revisions":True,"results":[first,second],"final_disabled":True,"private_tasks":"NOT_TESTED","notification_delivery":"NOT_TESTED"}

if __name__=="__main__":
    try: result=run()
    except Exception as e:result={"status":"FAIL","checks":CHECKS,"failure_type":type(e).__name__,"reason":str(e)[:250],"source_commit":os.environ.get("QUALIFICATION_SHA"),"run_id":os.environ.get("GITHUB_RUN_ID")}
    (EVD/"repo-wake-receipt.json").write_text(json.dumps(result,indent=2,sort_keys=True)+"\n")
    print("XYOPS_PUBLIC_REPO_WAKE",result["status"],len(CHECKS))
    if result["status"]!="PASS": print(result["reason"])
    sys.exit(0 if result["status"]=="PASS" else 1)
