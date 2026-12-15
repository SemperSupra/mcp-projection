#!/usr/bin/env python3
"""Synthetic SQLite transaction proof. Not a service or an authentication provider."""
import csv
import hashlib
import html
import json
import os
import pathlib
import re
import sqlite3
import subprocess
import sys
import tempfile
import time
import uuid

SCHEMA = """
CREATE TABLE messages(
 principal TEXT NOT NULL,
 request_key TEXT NOT NULL,
 message_id TEXT NOT NULL UNIQUE,
 envelope TEXT NOT NULL,
 fingerprint TEXT NOT NULL,
 created_ns INTEGER NOT NULL,
 acked_ns INTEGER,
 PRIMARY KEY(principal, request_key)
);
"""

def require(value, message):
    if not value:
        raise AssertionError(message)

class Conflict(Exception):
    pass

def connect(path):
    db = sqlite3.connect(path, timeout=12, isolation_level=None)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA busy_timeout=12000")
    db.execute("PRAGMA synchronous=FULL")
    return db

def envelope_bytes(value):
    if not isinstance(value, dict) or set(value) != {"recipient", "body", "correlation"}:
        raise ValueError("invalid envelope")
    if any(not isinstance(value[k], str) for k in value):
        raise ValueError("invalid field type")
    if not 1 <= len(value["recipient"]) <= 128 or not 1 <= len(value["body"]) <= 4000 or len(value["correlation"]) > 128:
        raise ValueError("envelope outside bounds")
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))

def send(path, principal, key, envelope, fault="none"):
    # Synthetic test harness supplies a trusted scope. Production must derive
    # it from verified authorization context, never a caller's actor label.
    if principal not in ("principal-a", "principal-b"):
        raise ValueError("missing or unverified scope")
    if not isinstance(key, str) or not re.fullmatch(r"[a-zA-Z0-9._-]{1,128}", key):
        raise ValueError("invalid request key")
    wire = envelope_bytes(envelope)
    digest = hashlib.sha256(wire.encode()).hexdigest()
    db = connect(path)
    try:
        db.execute("BEGIN IMMEDIATE")
        changed = db.execute(
            "INSERT INTO messages(principal,request_key,message_id,envelope,fingerprint,created_ns) "
            "VALUES (?,?,?,?,?,?) ON CONFLICT(principal,request_key) DO NOTHING",
            (principal, key, str(uuid.uuid4()), wire, digest, time.time_ns())
        ).rowcount
        if fault == "before_commit":
            require(changed == 1, "fault must target a new row")
            os._exit(73)
        row = dict(db.execute(
            "SELECT message_id,envelope,fingerprint,created_ns,acked_ns FROM messages "
            "WHERE principal=? AND request_key=?", (principal, key)).fetchone())
        if row["fingerprint"] != digest or row["envelope"] != wire:
            raise Conflict("REQUEST_KEY_PAYLOAD_CONFLICT")
        db.execute("COMMIT")
        if fault == "after_commit":
            require(changed == 1, "fault must target a new row")
            os._exit(74)
        return {"message_id":row["message_id"], "created":changed == 1,
                "created_ns":row["created_ns"], "acked_ns":row["acked_ns"]}
    except BaseException:
        if db.in_transaction:
            db.execute("ROLLBACK")
        raise
    finally:
        db.close()

def lookup(path, principal, key):
    with connect(path) as db:
        row = db.execute("SELECT * FROM messages WHERE principal=? AND request_key=?",
                         (principal, key)).fetchone()
        return dict(row) if row else None

def count(path):
    with connect(path) as db:
        return db.execute("SELECT COUNT(*) FROM messages").fetchone()[0]

def run_worker():
    path, principal, key, raw, fault, gate, ready = sys.argv[2:]
    if gate != "-":
        pathlib.Path(ready).touch(exist_ok=False)
        deadline = time.monotonic() + 15
        while not pathlib.Path(gate).exists():
            require(time.monotonic() < deadline, "barrier timed out")
            time.sleep(.01)
    print(json.dumps(send(path, principal, key, json.loads(raw), fault), sort_keys=True), flush=True)

def cmd(path, key, env, fault="none", gate="-", ready="-"):
    return [sys.executable, __file__, "worker", str(path), "principal-a", key,
            json.dumps(env), fault, str(gate), str(ready)]

def proof(out):
    out.mkdir(parents=True, exist_ok=False)
    results = []
    def record(name, evidence):
        results.append({"case":name,"result":"PASS","evidence":evidence})
        print(name + "=PASS", flush=True)
    env = {"recipient":"recipient-a","body":"Synthetic payload.","correlation":"related-work"}
    with tempfile.TemporaryDirectory(prefix="sqlite-replay-proof-") as tmp:
        base=pathlib.Path(tmp)
        path=base/"fixture.sqlite"
        with sqlite3.connect(path) as db:
            require(db.execute("PRAGMA journal_mode=WAL").fetchone()[0] == "wal", "WAL required")
            db.executescript(SCHEMA)
        gate=base/"go"
        ready=[base/("ready-"+str(i)) for i in range(2)]
        workers=[subprocess.Popen(cmd(path,"race-key",env,gate=gate,ready=r),stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True) for r in ready]
        try:
            deadline=time.monotonic()+15
            while not all(r.exists() for r in ready):
                require(time.monotonic()<deadline and all(p.poll() is None for p in workers),"worker readiness failed")
                time.sleep(.01)
            gate.touch(exist_ok=False)
            replies=[]
            for p in workers:
                stdout,stderr=p.communicate(timeout=20)
                require(p.returncode==0,"race worker failed: "+stderr[:300])
                replies.append(json.loads(stdout))
            require(sum(r["created"] for r in replies)==1 and len({r["message_id"] for r in replies})==1 and count(path)==1,"concurrent duplicate")
            require(replies[0]["created_ns"]==replies[1]["created_ns"],"timestamp changed")
        finally:
            for p in workers:
                if p.poll() is None:
                    p.kill()
                    p.communicate()
        identity=replies[0]["message_id"]
        record("CONCURRENT_IDENTICAL_RETRY", {"contenders":2,"inserted":1,"message_id":identity,"rows":count(path)})
        before=lookup(path,"principal-a","race-key")
        for field in ("recipient","body","correlation"):
            altered=dict(env)
            altered[field]+="-changed"
            try:
                send(path,"principal-a","race-key",altered)
            except Conflict:
                pass
            else:
                raise AssertionError("altered payload accepted")
        require(lookup(path,"principal-a","race-key")==before and count(path)==1,"conflict changed state")
        record("ALTERED_ENVELOPE_CONFLICT", {"fields_rejected":3,"original_unchanged":True})
        related=send(path,"principal-a","second-key",env)
        require(related["message_id"]!=identity and count(path)==2,"correlation wrongly treated as unique")
        record("CORRELATION_NOT_IDEMPOTENCY_KEY", {"same_correlation":True,"distinct_keys":2,"distinct_ids":True})
        scoped=send(path,"principal-b","race-key",env)
        require(scoped["message_id"]!=identity and count(path)==3,"principal scoping failure")
        for principal in ("","unverified-label"):
            try:
                send(path,principal,"race-key",env)
            except ValueError:
                pass
            else:
                raise AssertionError("unverified scope accepted")
        require(count(path)==3,"invalid scope effect")
        record("SYNTHETIC_SCOPE_ISOLATION", {"distinct_verified_fixture_scopes":2,"invalid_scope_denials":2})
        lost=subprocess.run(cmd(path,"lost-reply",env,"after_commit"),capture_output=True,timeout=20)
        require(lost.returncode==74 and not lost.stdout,"postcommit interruption not observed")
        original=lookup(path,"principal-a","lost-reply")
        require(original is not None and count(path)==4,"committed effect missing")
        retry=send(path,"principal-a","lost-reply",env)
        require(not retry["created"] and retry["message_id"]==original["message_id"] and count(path)==4,"postcommit replay duplicated effect")
        record("COMMITTED_REPLY_LOSS", {"exit":74,"message_id":retry["message_id"],"retry_created":False})
        aborted=subprocess.run(cmd(path,"aborted",env,"before_commit"),capture_output=True,timeout=20)
        require(aborted.returncode==73 and not aborted.stdout,"precommit interruption not observed")
        require(lookup(path,"principal-a","aborted") is None and count(path)==4,"uncommitted effect visible")
        replacement=send(path,"principal-a","aborted",env)
        require(replacement["created"] and count(path)==5,"precommit recovery failed")
        record("PRECOMMIT_INTERRUPTION", {"exit":73,"rolled_back":True,"retry_created":True})
        # Test oracle sets an acknowledgement on our own disposable row.
        with connect(path) as db:
            db.execute("UPDATE messages SET acked_ns=? WHERE principal=? AND request_key=?",
                       (123456789,"principal-a","race-key"))
        replay=send(path,"principal-a","race-key",env)
        require(not replay["created"] and replay["message_id"]==identity and replay["acked_ns"]==123456789 and count(path)==5,"replay replaced acknowledged row")
        record("ACK_STATE_PRESERVED", {"message_id":identity,"acked_ns":replay["acked_ns"],"rows":count(path)})
        with connect(path) as db:
            require(db.execute("PRAGMA integrity_check").fetchone()[0]=="ok","SQLite integrity")
        final=count(path)
    summary={"schema":"synthetic-message-replay-proof/v1","sqlite":sqlite3.sqlite_version,
             "architecture":os.uname().machine,"case_count":len(results),"final_rows":final,
             "scope":"Disposable native SQLite model; no D1/provider/authentication or deployment proof.",
             "retention_limit":"Replay safety requires retaining the request-key record or an explicit equivalent tombstone/window.",
             "cases":results}
    (out/"qualification.json").write_text(json.dumps(summary,indent=2,sort_keys=True)+"\n")
    with (out/"cases.csv").open("w",newline="") as f:
        writer=csv.writer(f);writer.writerow(["case","result"]);writer.writerows([[x["case"],x["result"]] for x in results])
    rows="".join("<tr><td>"+html.escape(r["case"].replace("_"," ").title())+"</td><td>PASS</td></tr>" for r in results)
    (out/"index.html").write_text('<!doctype html><meta charset="utf-8"><title>Synthetic replay qualification</title><style>body{font:18px system-ui;background:#f3f5f8;color:#182b3c;margin:40px}main{max-width:1000px;background:white;padding:36px;border-radius:12px}table{width:100%;border-collapse:collapse}td,th{padding:14px;text-align:left;border-bottom:1px solid #dce3e9}small{color:#496174}</style><main><small>PUBLIC WORK SAMPLE / NATIVE SQLITE</small><h1>Message request replay qualification</h1><p>'+str(len(results))+' checks passed · '+html.escape(summary["architecture"])+' · one atomic request record per synthetic principal and key</p><table><thead><tr><th>Native test</th><th>Result</th></tr></thead><tbody>'+rows+'</tbody></table><h2>Scope</h2><p>Correlation groups related messages; a separate stable request key suppresses identical retries. Altered requests fail closed. Controlled interruption before and after commit tested. This is a disposable local SQLite reference, not a deployed service, D1 qualification, actor authentication, or universal exactly-once proof.</p></main>')
    print("SYNTHETIC_REPLAY_QUALIFICATION=PASS cases="+str(len(results)))

if __name__=="__main__":
    if len(sys.argv)>1 and sys.argv[1]=="worker":
        run_worker()
    else:
        require(len(sys.argv)==2,"usage: replay_proof.py OUTPUT")
        proof(pathlib.Path(sys.argv[1]))
