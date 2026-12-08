"""Independent deterministic scorer for public read-only observations."""
import copy
import json
import sys

SDK = "028bb33f610e482a2effb03dc6e7cc5584638fc1"

def eq(a, b):
    if type(a) is not type(b):
        return False
    if isinstance(a, dict):
        return a.keys() == b.keys() and all(eq(a[k], b[k]) for k in a)
    if isinstance(a, list):
        return len(a) == len(b) and all(eq(x, y) for x, y in zip(a, b))
    return a == b

def page(rev, count):
    return dict(name="demo_read", revision=rev, count=count, ttl=60000, scope="private")

def expected():
    return dict(sdk=SDK, protocol="2026-07-28", notify=[
        dict(subscribed=False, ack=False, changed=False, first=page("r1",1),
             second=page("r1",1),fresh=page("r2",2)),
        dict(subscribed=True, ack=True, changed=True, first=page("r1",1),
             second=page("r2",2),fresh=page("r2",3)),
    ], binding=[
        dict(guard=False,expected="r1",initial=page("r1",1),current=page("r2",2),
             error=False,witness="READ:r2",attempts=1,reads=1),
        dict(guard=True,expected="r1",initial=page("r1",1),current=page("r2",2),
             error=True,witness="HOLD:r2",attempts=1,reads=0),
        dict(guard=True,expected="r2",initial=page("r1",1),current=page("r2",2),
             error=False,witness="READ:r2",attempts=1,reads=1),
    ])

def accepted(report):
    return eq(report,expected())

def main():
    with open(sys.argv[1],encoding="utf-8") as f:
        report=json.load(f)
    if not accepted(report):
        raise SystemExit("HOLD: raw observation mismatch: "+json.dumps(report,sort_keys=True))
    for group,i,path,value in [
        ("notify",1,("ack",),False),
        ("notify",1,("changed",),False),
        ("notify",1,("second","revision"),"r1"),
        ("notify",0,("second","count"),2),
        ("binding",1,("error",),False),
        ("binding",1,("reads",),1),
        ("binding",2,("witness",),"READ:r1"),
    ]:
        mutant=copy.deepcopy(report)
        node=mutant[group][i]
        for key in path[:-1]:
            node=node[key]
        node[path[-1]]=value
        if accepted(mutant):
            raise SystemExit("HOLD: accepted mutated record")
    print("R42_ORACLE=5/5 rows; 7/7 altered records refused")

if __name__=="__main__":
    main()
