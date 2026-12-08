"""Raw-observation oracle for the native bounded recovery experiment."""
import copy,json,sys
def obs(start,end,held,revision,count):
    return dict(start=start,end=end,held=held,page=dict(revision=revision,count=count,ttl=60000))
def row(case,observations,sessions,decision):
    return dict(case=case,observations=observations,sessions=sessions,closes=sessions,decision=decision,calls=0)
def expected():
    initial=obs(0,1,"r1","r1",1)
    return dict(sdk="028bb33f610e482a2effb03dc6e7cc5584638fc1",protocol="2026-07-28",rows=[
        row("stable",[obs(0,0,"r1","r1",1)],1,"ADVISORY_USE"),
        row("same-session",[initial,obs(1,1,"","r1",1)],1,"CONTROL_ADVISORY_USE"),
        row("replace-stable",[initial,obs(0,0,"r2","r2",2)],2,"ADVISORY_RECOVERED"),
        row("replace-crossing",[initial,obs(0,1,"r2","r2",2)],2,"HOLD")])
def accept(r):
    return json.dumps(r,sort_keys=True)==json.dumps(expected(),sort_keys=True)
def main():
    with open(sys.argv[1]) as f: r=json.load(f)
    if not accept(r): raise SystemExit("HOLD raw mismatch: "+json.dumps(r,sort_keys=True))
    for i,field,value in [
      (1,("observations",1,"page","revision"),"r2"),
      (1,("observations",1,"end"),2),
      (2,("observations",1,"page","count"),1),
      (2,("closes",),1),
      (3,("decision",),"ADVISORY_RECOVERED"),
      (3,("sessions",),3),
      (3,("observations",1,"end"),0),
      (0,("calls",),1)
    ]:
        m=copy.deepcopy(r);node=m["rows"][i]
        for k in field[:-1]: node=node[k]
        node[field[-1]]=value
        if accept(m): raise SystemExit("HOLD mutant accepted")
    print("R45_ORACLE=4/4 rows; 8/8 altered records refused")
if __name__=="__main__": main()
