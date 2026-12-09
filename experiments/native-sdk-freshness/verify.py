#!/usr/bin/env python3
"""Raw observer rescore, not independent actor or production authorization."""
import json,copy,sys
from pathlib import Path
SDK="028bb33f610e482a2effb03dc6e7cc5584638fc1"
LEGACY="2025-11-25"; MODERN="2026-07-28"
def req(ok,why):
    if not ok: raise ValueError(why)
def page(p,names,desc,more,count):
    req(p["names"]==names and p["descriptions"]==desc and p["more"] is more and type(p["list_count"]) is int and p["list_count"]==count,"page")
def verify(d):
    req(d["sdk"]==SDK,"sdk")
    expected={(v,t,m) for v in (LEGACY,MODERN) for t in (0,60000) for m in (False,True)}
    req(len(d["cache"])==8 and {(r["version"],r["ttl"],r["mutation"]) for r in d["cache"]}==expected,"cases")
    for r in d["cache"]:
        v,t,m=r["version"],r["ttl"],r["mutation"]
        req(type(m) is bool and type(t) is int,"case types")
        rev="r2" if m else "r1"; hit=v==MODERN and t>0
        count=1 if hit else 2
        page(r["first"],["demo_read"],["r1"],False,1)
        page(r["second"],["demo_read"],["r1" if hit else rev],False,count)
        page(r["fresh"],["demo_read"],[rev],False,count+1)
        req(r["call"]==f"demo_read:{rev}:fixture-read" and type(r["calls"]) is int and r["calls"]==1,"read")
        if v==MODERN:
            for p in (r["first"],r["second"],r["fresh"]):
                req(p["ttl"]==t and p["scope"]=="private","cache hints")
    req(len(d["mixed"])==2 and {r["ttl"] for r in d["mixed"]}=={0,60000},"mixed cases")
    for r in d["mixed"]:
        for name,names,rev,more,count in (("first",["a_read","b_read"],"r1",True,1),("second",["c_read","d_read"],"r2",False,2),("fresh_first",["a_read","b_read"],"r2",True,3),("fresh_second",["c_read","d_read"],"r2",False,4)):
            p=r[name];page(p,names,[rev,rev],more,count)
            req(p["ttl"]==r["ttl"] and p["scope"]=="private","mixed hints")
def main():
    d=json.loads(Path(sys.argv[1]).read_text())
    verify(d)
    muts=[]
    for field,value in (("call","demo_read:r0:fixture-read"),("calls",2)):
        x=copy.deepcopy(d);x["cache"][0][field]=value;muts.append(x)
    x=copy.deepcopy(d);x["cache"][7]["second"]["descriptions"]=["r2"];muts.append(x)
    x=copy.deepcopy(d);x["cache"][4]["fresh"]["scope"]="public";muts.append(x)
    x=copy.deepcopy(d);x["mixed"][0]["first"]["descriptions"]=["r2","r2"];muts.append(x)
    for x in muts:
        req(x!=d,"no-op mutation")
        try:verify(x)
        except (ValueError,TypeError,KeyError):continue
        raise RuntimeError("incorrectly accepted mutation")
    print("R41_ORACLE=10/10 observations, 5/5 mutations rejected")
    print("R41_CACHE="+json.dumps([{"version":r["version"],"ttl":r["ttl"],"mutation":r["mutation"],"second_description":r["second"]["descriptions"][0],"second_list_count":r["second"]["list_count"],"fresh_description":r["fresh"]["descriptions"][0],"fresh_list_count":r["fresh"]["list_count"]} for r in d["cache"]],sort_keys=True))
    print("R41_MIXED="+json.dumps([{"ttl":r["ttl"],"observed":r["first"]["descriptions"]+r["second"]["descriptions"],"fresh":r["fresh_first"]["descriptions"]+r["fresh_second"]["descriptions"]} for r in d["mixed"]],sort_keys=True))
if __name__=="__main__":main()
