#!/usr/bin/env python3
"""Candidate: journaled create-only publication of fixed synthetic unit files.

Trusted local directory; all cooperating writers take the same flock. The
staged inode is the ownership witness, not a same-name or same-byte file.
Only publish and rollback unit source files, never run systemd here.
"""
import contextlib
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import stat

class Conflict(RuntimeError):pass

def sha(data):return hashlib.sha256(data).hexdigest()

def fsync_dir(path):
    fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:os.fsync(fd)
    finally:os.close(fd)

def regular(path):
    st=path.lstat()
    if not stat.S_ISREG(st.st_mode) or st.st_uid!=os.getuid():
        raise Conflict("not owned regular file")
    return st

def exists(path):return path.exists() or path.is_symlink()

def trusted(path):
    st=path.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid!=os.getuid() or st.st_mode&0o022:
        raise Conflict("untrusted directory")
    return st

def write_new(path,data):
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,"wb") as stream:
        stream.write(data);stream.flush();os.fsync(stream.fileno())

def plan_for(qdir,docs):
    st=trusted(qdir)
    names=[name for name,_,_ in docs]
    if len(names)!=3 or len(set(names))!=len(names) or not all(re.fullmatch(r"tb-smoke-[0-9a-f]{12}(?:-(?:gateway|fixture))?\.(?:container|network)",n) for n in names):
        raise Conflict("unexpected plan scope")
    return {"schema":"synthetic-publication-journal/1","directory":[st.st_dev,st.st_ino],
        "files":[{"name":name,"sha256":sha(content.encode())} for name,_,content in docs]}

@contextlib.contextmanager
def locked(root):
    trusted(root)
    fd=os.open(root/"publish.lock",os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW,0o600)
    try:
        st=os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid!=os.getuid() or st.st_nlink!=1:raise Conflict("lock identity")
        fcntl.flock(fd,fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)

def stage(root,qdir,docs,plan):
    journal=root/"journal"
    if not exists(journal):
        journal.mkdir(mode=0o700)
        for name,_,content in docs:
            write_new(journal/name,content.encode())
        # Manifest is the commit marker. No targets can be created before it.
        write_new(journal/"plan.json",(json.dumps(plan,sort_keys=True)+"\n").encode())
        fsync_dir(journal);fsync_dir(root)
    trusted(journal)
    marker=journal/"plan.json"
    if not exists(marker):raise Conflict("incomplete staging; hold before effects")
    regular(marker)
    if json.loads(marker.read_text())!=plan:raise Conflict("journal plan mismatch")
    for item in plan["files"]:
        p=journal/item["name"]
        st=regular(p)
        if st.st_nlink not in (1,2) or sha(p.read_bytes())!=item["sha256"]:
            raise Conflict("staging identity drift")
    return journal

def same_inode(a,b):
    if not exists(b):return False
    aa,bb=regular(a),regular(b)
    return (aa.st_dev,aa.st_ino)==(bb.st_dev,bb.st_ino)

def publish(root,qdir,docs,after_link=lambda count:None):
    with locked(root):
        plan=plan_for(qdir,docs)
        journal=stage(root,qdir,docs,plan)
        # Reconcile the complete set before creating any missing target.
        for item in plan["files"]:
            name=item["name"];target=qdir/name
            if exists(target) and not same_inode(journal/name,target):
                raise Conflict("foreign target")
        made=0
        for item in plan["files"]:
            name=item["name"];target=qdir/name
            if not exists(target):
                os.link(journal/name,target,follow_symlinks=False)
                fsync_dir(qdir)
                made+=1
                after_link(made)
        if not all(same_inode(journal/i["name"],qdir/i["name"]) and sha((qdir/i["name"]).read_bytes())==i["sha256"] for i in plan["files"]):
            raise Conflict("readback mismatch")
        return {"status":"CREATED_OR_RECOVERED" if made else "NOOP","created":made,"verified":True}

def rollback(root,qdir,docs):
    with locked(root):
        plan=plan_for(qdir,docs)
        journal=root/"journal"
        trusted(journal);regular(journal/"plan.json")
        if json.loads((journal/"plan.json").read_text())!=plan:raise Conflict("rollback plan mismatch")
        removed=0;foreign=[]
        for item in reversed(plan["files"]):
            name=item["name"];src=journal/name;target=qdir/name
            regular(src)
            if sha(src.read_bytes())!=item["sha256"]:raise Conflict("rollback staging drift")
            if exists(target):
                try:owned=same_inode(src,target)
                except Conflict:owned=False
                if owned:target.unlink();fsync_dir(qdir);removed+=1
                else:foreign.append(name)
        return {"status":"HOLD_FOREIGN" if foreign else "ROLLED_BACK",
                "removed":removed,"foreign":foreign}
