#!/usr/bin/env python3
"""Public artifact handoff/recovery rep; not a task database or distributed lock."""
import argparse
import hashlib
import html
import json
import os
import pathlib
import re
import signal
import stat
import subprocess
import sys
import zipfile

SOURCES = {
    "amd64": (16733780639, "74eec6a301a2b2ba3fe43490212b22eef1024d46d997496c07d054e498640ec7", 16724208493),
    "arm64": (16732497674, "345f3bd880702365a41814376b7ce22fab401b15815a771664477c11e7f6108c", 16723754920),
}
EXPECTED = {"golang/go": 23096959, "podman-container-tools/podman": 109145553,
            "modelcontextprotocol/go-sdk": 971300888}
PRODUCER_RUN = 49249891765
PRODUCER_HEAD = "54dd8b2cf06df11a50cc6cecbcc80ac3222301e5"

def require(condition, message):
    if not condition:
        raise ValueError(message)

def sha(data):
    return hashlib.sha256(data).hexdigest()

def canonical(value):
    return (json.dumps(value, sort_keys=True, indent=2, ensure_ascii=True) + "\n").encode()

def write_exclusive(path, data):
    with path.open("xb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())

def zip_files(path, allowed):
    with zipfile.ZipFile(path) as z:
        entries = z.infolist()
        require(len(entries) == len(allowed) and {i.filename for i in entries} == allowed, "unexpected ZIP manifest")
        require(sum(i.file_size for i in entries) <= 8 * 1024 * 1024, "ZIP size")
        require(all(not i.is_dir() and not stat.S_ISLNK(i.external_attr >> 16) for i in entries), "invalid ZIP entry")
        return {i.filename: z.read(i) for i in entries}

def source(root, arch):
    aid, expected_sha, original_aid = SOURCES[arch]
    p = root / (arch + ".zip")
    meta = json.loads((root / (arch + ".meta.json")).read_bytes())
    require(meta["id"] == aid and not meta["expired"], "artifact identity")
    require(meta["workflow_run"]["id"] == PRODUCER_RUN and meta["workflow_run"]["head_sha"] == PRODUCER_HEAD, "artifact ancestry")
    require(meta["digest"] == "sha256:" + expected_sha and sha(p.read_bytes()) == expected_sha, "archive checksum")
    allowed = {"SHA256SUMS", "consumer-receipt.json", "index.html", "observations.json", "repositories.csv"}
    if arch == "amd64":
        allowed.add("preview.png")
    files = zip_files(p, allowed)
    seen = set()
    for line in files["SHA256SUMS"].decode().splitlines():
        m = re.fullmatch(r"([a-f0-9]{64})  ([a-zA-Z0-9_.-]+)", line)
        require(m and m[2] in allowed - {"SHA256SUMS"} and m[2] not in seen, "file manifest")
        require(sha(files[m[2]]) == m[1], "file checksum")
        seen.add(m[2])
    require(seen == allowed - {"SHA256SUMS"}, "incomplete manifest")
    receipt = json.loads(files["consumer-receipt.json"])
    require(receipt["architecture"] == arch and receipt["artifact_id"] == original_aid and receipt["native_image_import"] is True and receipt["rebuild"] is False, "producer receipt")
    require(receipt["missing_credential_denied"] is True and receipt["outside_allowlist_denied"] is True and receipt["public_observations"] == 3, "producer controls")
    require(receipt["authentication_mode"] == "temporary job-scoped read-only token" and receipt["no_personal_credentials"] is True, "auth provenance")
    data = json.loads(files["observations.json"])
    require(data["schema"] == "public-repository-observation/v1" and data["nonallowlisted_denied"] is True, "observation schema")
    rows = data["repositories"]
    require(len(rows) == 3 and {r["full_name"]:r["id"] for r in rows} == EXPECTED, "public repository identities")
    require(all(r["private"] is False and r["visibility"] == "public" and r["stargazers_count"] >= 0 and r["forks_count"] >= 0 for r in rows), "public observation bounds")
    keep = ("id", "full_name", "stargazers_count", "forks_count", "observed_utc")
    return {"architecture":arch, "artifact_id":aid, "archive_sha256":expected_sha,
            "repositories":sorted([{k:r[k] for k in keep} for r in rows], key=lambda r:r["full_name"])}

def report(inputs):
    indexed = {r["architecture"]: {x["full_name"]:x for x in r["repositories"]} for r in inputs["sources"]}
    require(set(indexed) == set(SOURCES), "source architectures")
    rows = []
    for name in sorted(EXPECTED):
        a,b = indexed["amd64"][name],indexed["arm64"][name]
        require(a["id"] == b["id"] == EXPECTED[name], "identity disagreement")
        rows.append({"repository":name,"id":EXPECTED[name],"amd64":a,"arm64":b,
                     "metrics_agree":all(a[k]==b[k] for k in ("stargazers_count","forks_count"))})
    return {"schema":"public-oci-comparison/v1","producer_run":PRODUCER_RUN,"producer_head":PRODUCER_HEAD,
            "input_artifacts":[r["artifact_id"] for r in inputs["sources"]],
            "source_authentication":"temporary job-scoped read-only token",
            "recovery_authentication":"temporary job-scoped artifact-read token; no live provider observation in recovery",
            "repositories":rows}

def verify_checkpoint(root, expected):
    manifest_bytes = (root/"manifest.json").read_bytes()
    require(sha(manifest_bytes) == expected, "checkpoint digest mismatch")
    manifest = json.loads(manifest_bytes)
    require(manifest["phase"] == "staged_uncommitted" and manifest["interrupted_signal"] == "SIGKILL", "checkpoint phase")
    require(set(manifest["files"]) == {"inputs.json", "report.pending.json"}, "checkpoint manifest")
    for name,digest in manifest["files"].items():
        require(sha((root/name).read_bytes()) == digest, "checkpoint file integrity")
    pending = (root/"report.pending.json").read_bytes()
    require(pending == canonical(report(json.loads((root/"inputs.json").read_bytes()))), "deterministic recomputation")
    return pending

def commit(root, out, expected):
    data = verify_checkpoint(root, expected)
    target = out/"report.json"
    temp = out/("candidate-"+str(os.getpid()))
    write_exclusive(temp,data)
    try:
        try:
            os.link(temp,target)  # Atomic no-overwrite publication within one disposable filesystem.
            result = "committed"
        except FileExistsError:
            require(target.read_bytes() == data, "conflicting committed product")
            result = "duplicate"
    finally:
        temp.unlink()
    print(json.dumps({"outcome":result,"sha256":sha(data)}))

def stage(root, out):
    out.mkdir()
    inputs={"schema":"public-recovery-inputs/v1","sources":[source(root,a) for a in SOURCES]}
    write_exclusive(out/"inputs.json",canonical(inputs))
    p = subprocess.run([sys.executable,__file__,"interrupt",str(out)],check=False)
    require(p.returncode == -signal.SIGKILL, "expected controlled interruption not observed")
    require(not (out/"report.json").exists(), "unexpected committed result")
    require((out/"report.pending.json").read_bytes() == canonical(report(inputs)), "staged work not intact")
    manifest={"phase":"staged_uncommitted","interrupted_signal":"SIGKILL",
              "files":{name:sha((out/name).read_bytes()) for name in ("inputs.json","report.pending.json")}}
    write_exclusive(out/"manifest.json",canonical(manifest))
    print("CONTROLLED_INTERRUPTION_AND_STAGED_CHECKPOINT=PASS")

def interrupt(out):
    write_exclusive(out/"report.pending.json",canonical(report(json.loads((out/"inputs.json").read_bytes()))))
    os.kill(os.getpid(),signal.SIGKILL)

def recover(root,out,expected):
    out.mkdir()
    pending=verify_checkpoint(root,expected)
    require(not (root/"report.json").exists(), "checkpoint includes committed result")
    args=[sys.executable,__file__,"commit",str(root),str(out),expected]
    workers=[subprocess.Popen(args,stdout=subprocess.PIPE,text=True) for _ in range(2)]
    results=[]
    for p in workers:
        stdout,_=p.communicate(timeout=20)
        require(p.returncode==0,"consumer worker failed")
        results.append(json.loads(stdout))
    require(sorted(r["outcome"] for r in results)==["committed","duplicate"],"duplicate publication control")
    target=out/"report.json"
    before=target.stat()
    replay=subprocess.run(args,capture_output=True,text=True,check=True,timeout=20)
    require(json.loads(replay.stdout)["outcome"]=="duplicate","retry not idempotent")
    wrong=("0" if expected[0]!="0" else "1")+expected[1:]
    rejected=subprocess.run(args[:-1]+[wrong],capture_output=True,check=False,timeout=20)
    require(rejected.returncode!=0,"wrong checkpoint accepted")
    after=target.stat()
    require(before.st_ino==after.st_ino and before.st_mtime_ns==after.st_mtime_ns and target.read_bytes()==pending,"committed bytes changed")
    require(all(r["sha256"]==sha(pending) for r in results),"worker digest mismatch")
    require({p.name for p in out.iterdir()}=={"report.json"},"unexpected worker residue")
    data=json.loads(pending)
    rows=[]
    for r in data["repositories"]:
        a,b=r["amd64"],r["arm64"]
        rows.append("<tr><td>"+html.escape(r["repository"])+"</td><td>"+str(a["stargazers_count"])+"</td><td>"+str(b["stargazers_count"])+"</td><td>"+str(a["forks_count"])+"</td><td>"+str(b["forks_count"])+"</td><td>"+("Match" if r["metrics_agree"] else "Different observation")+"</td></tr>")
    page='<!doctype html><meta charset="utf-8"><title>Public artifact recovery</title><style>body{font:18px system-ui;background:#f2f5f8;color:#182b3c;margin:40px}main{max-width:1120px;background:white;padding:36px;border-radius:12px}table{width:100%;border-collapse:collapse;font-size:15px}th,td{text-align:left;padding:14px;border-bottom:1px solid #dce3e9}small{color:#496174}</style><main><small>PUBLIC WORK SAMPLE / RECOVERED EVIDENCE</small><h1>Native product comparison</h1><p>Real public repository observations recovered from two prior native OCI consumer artifacts. No fresh API observation in this recovery.</p><table><thead><tr><th>Repository</th><th>x64 stars</th><th>ARM64 stars</th><th>x64 forks</th><th>ARM64 forks</th><th>Comparison</th></tr></thead><tbody>'+''.join(rows)+'</tbody></table><h2>Recovery qualification</h2><p>Prior worker deliberately interrupted after staging; fresh consumer verified checkpoint, reconstructed product and committed once. Concurrent duplicate, retry and wrong checkpoint rejected without replacement.</p><p>Scope: local atomic publication per disposable consumer, not a distributed lock or task scheduler.</p></main>'
    write_exclusive(out/"index.html",page.encode())
    receipt={"schema":"public-artifact-recovery-receipt/v1","checkpoint_sha256":expected,"product_sha256":sha(pending),
             "controlled_interruption_recovered":True,"fresh_consumer":True,"local_atomic_commit":True,"concurrent_duplicate_noop":True,
             "retry_noop":True,"wrong_checkpoint_denied":True,"publication_scope":"one disposable consumer filesystem; no distributed exactly-once claim",
             "consumer_architecture":os.uname().machine}
    write_exclusive(out/"recovery-receipt.json",canonical(receipt))
    print("RECOVERY=PASS CONCURRENT_DUPLICATE_NOOP=PASS RETRY_NOOP=PASS WRONG_CHECKPOINT_DENIED=PASS")

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("mode",choices=["stage","interrupt","commit","recover"])
    parser.add_argument("root",type=pathlib.Path)
    parser.add_argument("out",type=pathlib.Path,nargs="?")
    parser.add_argument("expected",nargs="?")
    a=parser.parse_args()
    if a.mode=="stage": stage(a.root,a.out)
    elif a.mode=="interrupt": interrupt(a.root)
    elif a.mode=="commit": commit(a.root,a.out,a.expected)
    else: recover(a.root,a.out,a.expected)
if __name__=="__main__":
    main()
