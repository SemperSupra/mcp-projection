#!/usr/bin/env python3
"""Independent raw-observation rescore, not an authority or security verifier."""
import copy,json,sys
from pathlib import Path
NAMES=[f"svc{i:02d}_t{j}" for i in range(1,13) for j in range(1,6)]
TARGET=NAMES[-1]
def demand(ok,msg):
    if not ok: raise ValueError(msg)
def verify(d):
    demand(d["protocol"]=="2025-11-25" and d["sdk"]=="v1.9.1@028bb33f610e482a2effb03dc6e7cc5584638fc1","source/protocol")
    expected={"single":("TRAVERSED",60),"paged":("TRAVERSED",60),"empty-middle":("TRAVERSED",60),"rpc-error":("HOLD_SDK_ERROR",20),"duplicate":("HOLD_DUPLICATE",20),"cycle":("HOLD_DUPLICATE",40),"silent-drift":("TRAVERSED",60)}
    demand(len(d["catalog"])==7 and {r["scenario"] for r in d["catalog"]}==set(expected),"catalog cases")
    for r in d["catalog"]:
        status,n=expected[r["scenario"]]
        demand(r["status"]==status and len(r["tools"])==n,"catalog result")
        demand([t["name"] for t in r["tools"]]==NAMES[:n],"names")
        for t in r["tools"]:
            want="integer" if r["scenario"]=="silent-drift" and t["name"]==TARGET else "string"
            demand(t["inputSchema"]["properties"]["query"]["type"]==want,"schema")
    demand(len(d["projection"])==2 and [r["arm"] for r in d["projection"]]==["full","compact-selected"],"arms")
    full,compact=d["projection"]
    demand(full["tools"]==compact["tools"],"changed catalog between arms")
    for r in (full,compact):
        demand([t["name"] for t in r["tools"]]==NAMES,"projection names")
        demand(r["selected"]==TARGET and r["response"]==TARGET+":fixture-read" and type(r["calls"]) is int and r["calls"]==1,"native result")
        demand(type(r["bytes"]) is int and r["bytes"]==len(json.dumps(r["presented"],ensure_ascii=False,separators=(",",":")).encode()),"byte count")
    demand(full["presented"]=={"tools":full["tools"]},"full presentation")
    demand(compact["presented"]=={"index":[{"name":t["name"],"description":t["description"]} for t in compact["tools"]],"hydrated":compact["tools"][-1]},"compact presentation")
    demand(compact["presented"]["hydrated"]["inputSchema"]["properties"]["query"]["type"]=="string","hydration")
    demand(compact["bytes"]<full["bytes"],"byte reduction")
def main():
    d=json.loads(Path(sys.argv[1]).read_text())
    verify(d)
    mutants=[]
    for field,value in (("selected","svc01_t1"),("response","wrong"),("calls",2),("bytes",0)):
        m=copy.deepcopy(d);m["projection"][1][field]=value;mutants.append(m)
    m=copy.deepcopy(d);m["projection"][1]["presented"]["hydrated"]["inputSchema"]["properties"]["query"]["type"]="integer";mutants.append(m)
    m=copy.deepcopy(d);m["catalog"][3]["status"]="TRAVERSED";mutants.append(m)
    m=copy.deepcopy(d);m["catalog"][6]["tools"][-1]["inputSchema"]["properties"]["query"]["type"]="string";mutants.append(m)
    for m in mutants:
        try:verify(m)
        except (ValueError,KeyError,TypeError):continue
        raise RuntimeError("incorrectly accepted mutation")
    print("R40_ORACLE=9/9 observations, 7/7 mutations rejected")
if __name__=="__main__":main()
