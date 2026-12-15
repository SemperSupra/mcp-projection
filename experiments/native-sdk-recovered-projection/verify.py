"""Independent raw scorer for the R40/R45 composition. No summary-flag trust."""
import copy
import json
import sys

SDK="028bb33f610e482a2effb03dc6e7cc5584638fc1"
TARGET="svc12_t5"
NAMES=[f"svc{i:02d}_t{j}" for i in range(1,13) for j in range(1,6)]

def require(ok, label):
    if not ok:
        raise ValueError(label)

def compact_size(x):
    return len(json.dumps(x,separators=(",",":"),ensure_ascii=False).encode("utf-8"))

def verify(report):
    require(set(report)=={"sdk","protocol","rows"} and report["sdk"]==SDK and report["protocol"]=="2026-07-28","identity")
    expected=[
      ("stable",[(["r1"]*3,0,"TRAVERSED",[1,2,3])],"ADVISORY_USE","r1"),
      ("mixed-control",[(["r1","r2","r2"],1,"CONTROL_MIXED",[1,2,3])],"CONTROL_MIXED_NO_CALL",None),
      ("recover",[(["r1"],1,"HOLD_CHANGE",[1]),(["r2"]*3,0,"TRAVERSED",[2,3,4])],"ADVISORY_RECOVERED","r2"),
      ("second-crossing",[(["r1"],1,"HOLD_CHANGE",[1]),(["r2"],1,"HOLD_CHANGE",[2])],"HOLD",None),
    ]
    require(len(report["rows"])==len(expected),"row count")
    for row,(kind,scans,decision,rev) in zip(report["rows"],expected):
        require(row["case"]==kind and row["decision"]==decision,"case/decision")
        require(row["sessions"]==len(scans)==row["closes"]==len(row["scans"]),"session bound")
        last=[]
        for scan,(revs,end,status,counts) in zip(row["scans"],scans):
            require(scan["start"]==0 and scan["end"]==end and scan["ack"] is True and scan["status"]==status,"change marker")
            require(len(scan["pages"])==len(revs),"page count")
            last=[]
            for j,(page,revision,count) in enumerate(zip(scan["pages"],revs,counts)):
                require(page["more"] is (j<2) and page["list_count"]==count,"native list count/continuation")
                tools=page["tools"]
                require([t["name"] for t in tools]==NAMES[20*j:20*(j+1)],"exact catalog names")
                for t in tools:
                    require(t["description"]==f"{revision}: synthetic read {t['name']}","revision marker")
                    schema=t["inputSchema"]
                    props=schema["properties"]
                    typ="integer" if revision=="r2" and t["name"]==TARGET else "string"
                    require(set(props)=={"query"} and props["query"]["type"]==typ,"selected schema/type")
                last.extend(tools)
        if rev is None:
            require(row["projection"] is None and row["calls"]==0,"held/control must not call")
        else:
            p=row["projection"];pres=p["presented"]
            require(row["calls"]==1 and p["is_error"] is False,"read observation")
            require(pres["index"]==[dict(name=t["name"],description=t["description"]) for t in last] and len(last)==60,"lossless compact names")
            require(pres["selected"]==last[-1] and last[-1]["name"]==TARGET,"exact native selected definition")
            require(p["full_bytes"]==compact_size({"tools":last}) and p["compact_bytes"]==compact_size(pres) and p["compact_bytes"]<p["full_bytes"],"presentation sizes")
            require(p["query_type"]==("integer" if rev=="r2" else "string"),"query type")
            require(p["response"]==f"{TARGET}:{rev}:"+("7" if rev=="r2" else "fixture-read"),"read witness")
    return True

def main():
    with open(sys.argv[1],encoding="utf-8") as f: r=json.load(f)
    verify(r)
    for i,path,value in [
      (1,("scans",0,"end"),0),
      (1,("scans",0,"pages",1,"tools",0,"description"),"r1: synthetic read svc05_t1"),
      (2,("scans",1,"pages",2,"tools",19,"inputSchema","properties","query","type"),"string"),
      (2,("projection","presented","index",59,"name"),"wrong"),
      (2,("projection","presented","selected","name"),"wrong"),
      (2,("projection","response"),"wrong"),
      (3,("calls",),1),
      (3,("sessions",),3),
      (0,("scans",0,"pages",0,"more"),False),
      (2,("projection","compact_bytes"),0),
    ]:
        m=copy.deepcopy(r);node=m["rows"][i]
        for k in path[:-1]: node=node[k]
        node[path[-1]]=value
        try: verify(m)
        except (ValueError,TypeError,KeyError,IndexError): continue
        raise SystemExit("HOLD accepted mutated record")
    print("R46_ORACLE=4/4 rows; 10/10 altered records refused")

if __name__=="__main__": main()
