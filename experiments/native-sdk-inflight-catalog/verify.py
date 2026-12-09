"""Raw-observation oracle, independent of the Go fixture logic."""
import copy,json,sys
def page(revision,count,ttl):
    return dict(revision=revision,count=count,ttl=ttl)
def expected():
    rows=[]
    for ttl in (0,60000):
        for crossing in (False,True):
            stale=bool(ttl and crossing)
            rows.append(dict(ttl=ttl,crossing=crossing,ack=True,epoch_start=0,
                 epoch_return=int(crossing),epoch_after=1,held_revision="r1",
                 first=page("r1",1,ttl),
                 second=page("r1" if stale else "r2",1 if stale else 2,ttl),
                 fresh=page("r2",2 if stale else 3,ttl),calls=0))
    return dict(sdk="028bb33f610e482a2effb03dc6e7cc5584638fc1",protocol="2026-07-28",rows=rows)
def accept(x):
    return json.dumps(x,sort_keys=True)==json.dumps(expected(),sort_keys=True)
def main():
    with open(sys.argv[1]) as f: r=json.load(f)
    if not accept(r): raise SystemExit("HOLD raw mismatch: "+json.dumps(r,sort_keys=True))
    for i,field,value in [
      (3,("epoch_return",),0),(3,("second","revision"),"r2"),
      (3,("second","count"),2),(2,("second","revision"),"r1"),
      (1,("fresh","revision"),"r1"),(0,("calls",),1),(0,("ack",),False)
    ]:
        m=copy.deepcopy(r);node=m["rows"][i]
        for k in field[:-1]: node=node[k]
        node[field[-1]]=value
        if accept(m): raise SystemExit("HOLD mutant accepted")
    print("R43_ORACLE=4/4 rows; 7/7 altered records refused")
if __name__=="__main__": main()
