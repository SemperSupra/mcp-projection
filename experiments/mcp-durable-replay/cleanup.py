#!/usr/bin/env python3
"""Clean only fixture children tied to the exact disposable directory."""
import json
import os
from pathlib import Path
import signal
import socket
import sys
import time

root, fixture, output = (Path(arg).resolve() for arg in sys.argv[1:])

def owned():
 result=[]
 for process in Path('/proc').glob('[0-9]*'):
  try:
   args=(process/'cmdline').read_bytes().split(b'\0')
   args=[v.decode() for v in args if v]
   if len(args)<2 or args[1]!=str(fixture) or '--directory' not in args:continue
   directory=Path(args[args.index('--directory')+1]).resolve()
   if directory.parent==root/'replay-cells':result.append(int(process.name))
  except (OSError,ValueError,UnicodeDecodeError,IndexError):continue
 return result

left=owned()
for pid in left:
 try:os.kill(pid,signal.SIGKILL)
 except ProcessLookupError:pass
for _ in range(100):
 remaining=owned()
 if not remaining:break
 time.sleep(.02)
ports={}
for port in (39101,39102,39103,39200):
 with socket.socket() as connection:
  connection.settimeout(.2)
  ports[str(port)]=connection.connect_ex(('127.0.0.1',port))!=0
result={'owned_remnants_killed':len(left),'remaining_owned_processes':len(remaining),'ports_closed':ports}
result['passed']=not remaining and all(ports.values())
output.write_text(json.dumps(result,sort_keys=True,indent=2)+'\n')
raise SystemExit(0 if result['passed'] else 1)
