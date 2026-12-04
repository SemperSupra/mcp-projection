#!/usr/bin/env python3
"""Bounded synthetic publication worker; no native service operations."""
import json
import os
from pathlib import Path
import signal
import sys
import time

root,qdir,lease_dir,txn_dir,mode,boundary=sys.argv[1:]
root=Path(root);qdir=Path(qdir);boundary=int(boundary)
sys.path.insert(0,lease_dir)
sys.path.insert(0,txn_dir)
import lease
import transaction
state=json.loads((root/"cell.json").read_text())
docs=lease.render(root,state,int(time.time()))
def die(count):
    if count==boundary:os.kill(os.getpid(),signal.SIGKILL)
try:
    if mode=="stage":
        orig=transaction.write_new
        count=0
        def wrapped(path,data):
            global count
            orig(path,data)
            if path.parent==root/"journal" and path.name!="plan.json":
                count+=1
                die(count)
        transaction.write_new=wrapped
        result=transaction.publish(root,qdir,docs)
    elif mode=="publish":
        result=transaction.publish(root,qdir,docs,die)
    elif mode=="rollback":
        result=transaction.rollback(root,qdir,docs)
    else:raise ValueError("unrecognized mode")
    print(json.dumps(result))
except (transaction.Conflict,FileExistsError):
    print(json.dumps({"status":"HOLD"}))
    sys.exit(3)
