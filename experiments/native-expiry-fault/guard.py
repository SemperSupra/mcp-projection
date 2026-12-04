#!/usr/bin/env python3
"""R19 synthetic fault wrapper around exact R18 failure-isolation guard."""
import os
from pathlib import Path
import sys
import guard_core

original=guard_core.load_module
fault=os.getenv("R19_WITNESS_FAULT","0")
if fault not in ("0","1"):sys.exit(255)
if fault=="1" and len(sys.argv)==7 and sys.argv[1]=="expire":
    root=Path(sys.argv[2])
    prefix=sys.argv[6]
    def load(name,path):
        mod=original(name,path)
        if name=="pinned_cell":
            engine=mod.engine
            def checked(state,*args):
                if (state.get("prefix")==prefix and args==("cp",prefix+"-fixture:/evidence/direct.jsonl",str(root/"expiry-native.jsonl"))):
                    raise RuntimeError("synthetic witness capture interruption")
                return engine(state,*args)
            mod.engine=checked
        return mod
    guard_core.load_module=load
try:sys.exit(guard_core.main())
except Exception as exc:
    print(type(exc).__name__,file=sys.stderr);sys.exit(255)
