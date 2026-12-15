#!/usr/bin/env python3
"""Public-only G3 paired direct-vs-native-gateway measurement, not production acceptance.

All endpoints, identities, workloads and policy grants are synthetic. Upstreams,
gateway and direct baseline execute in one disposable runner, with the same
operations and JSON-RPC response checks. Numeric performance is venue-bound.
"""
import argparse
import contextlib
import csv
import hashlib
import html
import importlib.util
import json
import multiprocessing
import os
import pathlib
import random
import resource
import statistics
import subprocess
import sys
import tempfile
import time
import urllib.request

CASES = (
    ("alpha", "research", "research.search"),
    ("beta", "operations", "operations.read"),
)
WARMUPS = 8
PAIRS = 72
BOOTSTRAP = 1200
SEED = 20261214

def canonical(x):
    return json.dumps(x, sort_keys=True, separators=(",", ":")).encode()

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def percentile(seq, p):
    s = sorted(seq)
    if not s:
        raise ValueError("empty sample")
    n = (len(s)-1)*p
    lower, upper = int(n), min(int(n)+1,len(s)-1)
    return s[lower] + (s[upper]-s[lower]) * (n-lower)

def summarize(values):
    return {"n": len(values), "mean_ms": round(statistics.mean(values), 4),
            "median_ms": round(percentile(values, .5), 4),
            "p95_ms": round(percentile(values, .95), 4),
            "min_ms": round(min(values), 4), "max_ms": round(max(values), 4),
            "sequential_service_time_ops_per_s":
                round(len(values) * 1000 / sum(values), 2)}

def paired_interval(pairs, seed):
    deltas = [g-d for d,g in pairs]
    ratios = [g/d for d,g in pairs]
    rng = random.Random(seed)
    means, relative = [], []
    for _ in range(BOOTSTRAP):
        indices = [rng.randrange(len(pairs)) for _ in pairs]
        means.append(statistics.mean(deltas[i] for i in indices))
        a = sum(pairs[i][0] for i in indices)
        b = sum(pairs[i][1] for i in indices)
        relative.append(b/a)
    return {"paired_mean_extra_ms": round(statistics.mean(deltas), 4),
            "paired_mean_extra_ms_95pct_bootstrap":
                [round(percentile(means, .025),4), round(percentile(means,.975),4)],
            "paired_gateway_direct_mean_latency_ratio":
                round(statistics.mean(p[1] for p in pairs) /
                      statistics.mean(p[0] for p in pairs),4),
            "paired_ratio_95pct_bootstrap":
                [round(percentile(relative,.025),4),round(percentile(relative,.975),4)],
            "median_individual_ratio": round(percentile(ratios,.5),4),
            "bootstrap_samples":BOOTSTRAP,"bootstrap_seed":seed,
            "note":"Paired bootstrap is a same-run descriptive interval, not a population or production SLA"}

def status_rss(pid):
    try:
        for line in pathlib.Path(f"/proc/{pid}/status").read_text().splitlines():
            if line.startswith("VmRSS:"):
                return int(line.split()[1])
    except (OSError,ValueError,IndexError):
        return None
    return None

def docker_sample(name):
    try:
        r = subprocess.run(
            ["docker","stats","--no-stream","--format",
             "{{.CPUPerc}}|{{.MemUsage}}|{{.NetIO}}",name],
            capture_output=True,text=True,timeout=12,check=True)
        return r.stdout.strip()[:160]
    except (OSError,subprocess.SubprocessError):
        return "UNAVAILABLE"

def direct_call(address, port, svc, op, counter):
    q={"jsonrpc":"2.0","id":counter,"method":"tools/call",
       "params":{"name":op,"arguments":{"nonce":svc+":"+op}}}
    request=urllib.request.Request(
        f"http://{address}:{port}/mcp",data=canonical(q),
        headers={"Content-Type":"application/json","Accept":"application/json"})
    with urllib.request.urlopen(request,timeout=8) as response:
        return response.status,json.load(response)

def extract(response, svc, op):
    status, payload=response
    if status != 200 or "error" in payload:
        raise AssertionError("MCP_HTTP_REJECTED")
    result=payload.get("result")
    if type(result) is not dict or result.get("isError") is not False:
        raise AssertionError("MCP_RESULT_ERROR")
    text=result["content"][0]["text"]
    value=json.loads(text)
    if value["service"] != svc or value["tool"] != op:
        raise AssertionError("MCP_IDENTITY_MISMATCH")
    expected = 1 + (int(sha((svc+":"+op).encode())[:8],16) % 97)
    if value["value"] != expected:
        raise AssertionError("MCP_VALUE_MISMATCH")
    return value

def chart(out, summaries):
    groups=[]
    peak=max(max(v["direct"]["p95_ms"],v["gateway"]["p95_ms"])
             for v in summaries.values())
    for i, (name,item) in enumerate(summaries.items()):
        y=105+i*150
        for j, key in enumerate(("direct","gateway")):
            stat=item[key]
            width=round(350*stat["p95_ms"]/peak)
            bg="#247c93" if key=="gateway" else "#718a9f"
            z=y+j*41
            groups.append(f'<text x="27" y="{z+20}" font-size="15" fill="#20455c">'
                          f'{html.escape(name)} / {key}</text>'
                          f'<rect x="260" y="{z}" width="350" height="23" rx="5" fill="#deebf1"/>'
                          f'<rect x="260" y="{z}" width="{width}" height="23" rx="5" fill="{bg}"/>'
                          f'<text x="624" y="{z+18}" font-size="14" fill="#20455c">'
                          f'{stat["p95_ms"]:.2f} ms</text>')
    return ('<svg xmlns="http://www.w3.org/2000/svg" width="730" height="475" '
            'viewBox="0 0 730 475" role="img" aria-label="Measured G3 p95 latency comparison">'
            '<rect width="730" height="475" rx="18" fill="#f3f7fa"/>'
            '<text x="27" y="46" font-family="Arial,sans-serif" font-size="26" '
            'font-weight="bold" fill="#173449">G3 paired latency · p95</text>'
            '<g font-family="Arial,sans-serif">'+''.join(groups)+'</g>'
            '<text x="27" y="435" font-family="Arial,sans-serif" font-size="14" '
            'fill="#405769">One runner, synthetic MCP. Descriptive only; no SLA implied.</text></svg>')

def main():
    parser=argparse.ArgumentParser()
    for flag in ("donor","oracle","g1","out"):
        parser.add_argument("--"+flag,type=pathlib.Path,required=True)
    a=parser.parse_args()
    out=a.out.resolve()
    out.mkdir(parents=True,exist_ok=True)
    donor=a.donor.resolve()
    sys.path.insert(0,str(donor/"experiments/mcp-toolbelt-timeline"))
    import qualify as gateway
    sys.path.insert(0,str(a.oracle.resolve()/"experiments/mcp-toolbelt-bakeoff"))
    import qualification_oracle as oracle
    spec=importlib.util.spec_from_file_location(
        "g1_donor",str(a.g1.resolve()/"experiments/g1-twelve-upstream/run.py"))
    g1=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(g1)
    gateway.NETWORK="public-g3-paired-net"
    gateway.CONTAINER="public-g3-paired-native"
    checks,observations=[],{}
    summary,rows={},[]
    receipt={
        "schema":"public-g3-paired-native-v1","pass":False,
        "gateway_image":gateway.IMAGE,"checks":checks,"observations":observations,
        "architecture":os.uname().machine,"sample_count_per_case":PAIRS,
        "warmups_per_path_per_case":WARMUPS,"bootstrap_replicates":BOOTSTRAP,
        "sequence_seed":SEED,"summary":summary,
        "limitations":["public-only issuer, generated identities, generated upstreams",
            "direct baseline bypasses authn/authz: relative cost includes native policy",
            "sequential service-time-derived throughput, not parallel saturation",
            "single ephemeral runner cannot establish production performance or SLA",
            "no 24-hour soak, real tenant, native belt manager or workset admission"]}
    def check(name,good):
        checks.append({"name":name,"pass":bool(good)})
        if not good:
            raise AssertionError(name)
    original=pathlib.Path.cwd()
    try:
        with tempfile.TemporaryDirectory() as tmp, contextlib.ExitStack() as stack:
            root=pathlib.Path(tmp)
            os.chdir(root)
            stack.callback(os.chdir,original)
            gateway.docker("network","create",gateway.NETWORK)
            stack.callback(gateway.docker,"network","rm",gateway.NETWORK,check=False)
            address=gateway.docker("network","inspect","-f",
                "{{(index .IPAM.Config 0).Gateway}}",gateway.NETWORK,capture=True).stdout.strip()
            ctx=multiprocessing.get_context("fork")
            workers={name:g1.start_worker(ctx,name,address,root,stack) for name in oracle.NAMES}
            ports={name:entry[0] for name,entry in workers.items()}
            logs={name:entry[1] for name,entry in workers.items()}
            check("twelve_live_independent_upstreams",len(workers)==12 and
                  len(set(p.pid for _,_,p in workers.values()))==12 and
                  all(p.is_alive() for _,_,p in workers.values()))
            catalog=[(name,tool) for name,port in ports.items()
                     for tool in g1.direct_catalog(address,port)]
            check("sixty_native_direct_tools",len(catalog)==60)
            active={"alpha":"research","beta":"operations"}
            config,allowed=g1.create_config(address,ports,oracle,active)
            (root/"config.yaml").write_text(config)
            (root/"config.yaml").chmod(0o644)
            subprocess.run([sys.executable,
                str(donor/"experiments/mcp-jwt-authz/make_issuer.py")],
                check=True,timeout=15,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            (root/"jwks.json").chmod(0o644)
            tokens={name:(root/("token-"+name+".txt")).read_text()
                    for name in ("alpha","beta","revoked")}
            stack.callback(gateway.docker,"rm","-f",gateway.CONTAINER,check=False)
            gateway.start_gateway(root)
            arch=subprocess.run(
                ["docker","image","inspect","--format","{{.Architecture}}",gateway.IMAGE],
                check=True,capture_output=True,text=True,timeout=10).stdout.strip()
            check("native_gateway_matches_runner_arch",
                  (os.uname().machine,arch) in (("x86_64","amd64"),("aarch64","arm64")))
            observations["gateway_arch"]=arch
            observations["python_maxrss_kb_before"]=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
            observations["gateway_stats_before"]=docker_sample(gateway.CONTAINER)
            observations["worker_rss_kb_before"]={
                name:status_rss(proc.pid) for name,(_,_,proc) in workers.items()}
            sessions={}
            for principal,belt,target in CASES:
                status,body,session=gateway.initialize(tokens[principal])
                check("native_initialize_"+principal,status==200 and bool(session))
                sessions[principal]=session
                status,tools=gateway.discover(tokens[principal],session)
                check("native_discover_"+principal,
                      status==200 and target.replace(".","_",1) in
                      [tool["name"] for tool in tools])
                check("oracle_belt_membership_"+principal,
                      oracle.evaluate("agent:"+principal,belt,target,belt))
            # Untitled synthetic direct baseline intentionally bypasses gateway auth.
            # Both paths use the same JSON-RPC tool arguments, same underlying servers,
            # same Python HTTP transport family, and evaluate identical result values.
            for case_i,(principal,belt,target) in enumerate(CASES):
                svc,op=target.split(".",1)
                def perform(path, request_id):
                    if path=="direct":
                        return direct_call(address,ports[svc],svc,op,request_id)
                    status,body,_=gateway.client.call("tools/call",request_id,
                            tokens[principal],sessions[principal],
                            {"name":svc+"_"+op,
                             "arguments":{"nonce":svc+":"+op}})
                    return status,body
                for path in ("direct","gateway"):
                    for i in range(WARMUPS):
                        extract(perform(path,100+i),svc,op)
                check("warmups_"+principal,True)
                direct_times,gateway_times=[],[]
                ordered=[]
                rng=random.Random(SEED+case_i)
                for index in range(PAIRS):
                    order=("direct","gateway") if rng.getrandbits(1) else ("gateway","direct")
                    timings={}
                    for path in order:
                        start=time.perf_counter_ns()
                        response=perform(path,1000+index)
                        duration_ms=(time.perf_counter_ns()-start)/1_000_000
                        extract(response,svc,op)
                        timings[path]=duration_ms
                        rows.append({"case":principal+"-"+belt,"pair":index,
                                     "path":path,"order":"/".join(order),
                                     "latency_ms":f"{duration_ms:.6f}",
                                     "tool":target})
                    ordered.append((timings["direct"],timings["gateway"]))
                    direct_times.append(timings["direct"])
                    gateway_times.append(timings["gateway"])
                name=principal+"-"+belt
                summary[name]={"tool":target,"direct":summarize(direct_times),
                               "gateway":summarize(gateway_times),
                               "paired":paired_interval(ordered,SEED+case_i),
                               "n_pairs":PAIRS,"warmup_per_path":WARMUPS,
                               "order":"predeclared seeded pair order"}
                check("paired_same_case_and_n_"+name,
                      len(direct_times)==len(gateway_times)==len(ordered)==PAIRS)
            # Sample selected denied work, ensure no unauthorized upstream effect.
            before=g1.receipt_counts(logs)
            status,payload,_=gateway.client.call("tools/call",8001,
                    tokens["alpha"],sessions["alpha"],
                    {"name":"operations_write","arguments":{"nonce":"operations:write"}})
            check("cross_belt_invocation_denied",status in (400,401,403,404) or
                  "error" in payload or payload.get("result",{}).get("isError"))
            check("cross_belt_no_upstream_effect",before==g1.receipt_counts(logs))
            expect=2*(WARMUPS+PAIRS)
            counts=g1.receipt_counts(logs)
            check("exact_authorized_service_effects",
                  counts["research"]==expect and counts["operations"]==expect and
                  sum(counts.values())==expect*2)
            receipt["effects"]=counts
            observations["python_maxrss_kb_after"]=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
            observations["gateway_stats_after"]=docker_sample(gateway.CONTAINER)
            observations["worker_rss_kb_after"]={
                name:status_rss(proc.pid) for name,(_,_,proc) in workers.items()}
            observations["native_config_bytes"]=len(config.encode())
            observations["native_config_sha256"]=sha(config.encode())
            observations["source_reuse"]="pinned G1 donor and pinned public neutral oracle"
            observations["actual_runner_arch"]=os.uname().machine
            receipt["pass"]=True
    except Exception as e:
        receipt["failure_class"]=type(e).__name__
        if isinstance(e,AssertionError) and e.args and isinstance(e.args[0],str):
            receipt["failed_check"]=e.args[0][:120]
    finally:
        os.chdir(original)
        (out/"receipt.json").write_text(json.dumps(receipt,sort_keys=True,indent=2)+"\n")
        print("G3_NATIVE_RESULT",json.dumps({
            "pass":receipt["pass"],"architecture":receipt["architecture"],
            "checks":len(checks),"cases":list(summary),
            "failure_class":receipt.get("failure_class"),
            "failed_check":receipt.get("failed_check")},sort_keys=True),flush=True)
    if not receipt["pass"]:
        return 1
    with (out/"measurements.csv").open("w",newline="") as f:
        writer=csv.DictWriter(f,fieldnames=("case","pair","path","order","latency_ms","tool"))
        writer.writeheader()
        writer.writerows(rows)
    (out/"summary.json").write_text(json.dumps(summary,indent=2,sort_keys=True)+"\n")
    (out/"latency.svg").write_text(chart(out,summary))
    table_rows=[]
    for name,item in summary.items():
        d,g=item["direct"],item["gateway"]
        ci=item["paired"]["paired_mean_extra_ms_95pct_bootstrap"]
        table_rows.append(
            "<tr><td>"+html.escape(name)+"</td><td>"+html.escape(item["tool"])+
            "</td><td>"+f'{d["median_ms"]:.2f}'+"</td><td>"+f'{g["median_ms"]:.2f}'+
            "</td><td>"+f'{d["p95_ms"]:.2f}'+"</td><td>"+f'{g["p95_ms"]:.2f}'+
            "</td><td>"+f'{item["paired"]["paired_mean_extra_ms"]:.2f}'+
            f' [{ci[0]:.2f}, {ci[1]:.2f}]'+"</td></tr>")
    page=(
      '<!doctype html><html lang="en"><meta charset="utf-8">'
      '<meta name="viewport" content="width=device-width,initial-scale=1">'
      '<title>Tool Belt G3 paired native benchmark</title>'
      '<style>body{margin:0;background:#edf3f7;color:#173449;font:16px Arial,sans-serif}'
      'main{max-width:1180px;margin:0 auto;padding:42px 25px}'
      'h1{font-size:36px;margin:4px 0 15px}'
      'article{background:white;border:1px solid #cbdce6;border-radius:12px;padding:24px;margin-top:24px}'
      'table{width:100%;border-collapse:collapse;min-width:780px}'
      'th,td{text-align:left;padding:14px 10px;border-bottom:1px solid #dfeaf1;font-size:13px}'
      'th{color:#536b7c;font-size:11px;text-transform:uppercase;letter-spacing:.5px}'
      '.scroll{overflow-x:auto}.lead{color:#425d70;line-height:1.55;max-width:950px}'
      'img{width:100%;max-width:730px}a{color:#176982}'
      '</style><main><p>PUBLIC SYNTHETIC · NATIVE RUNTIME PERFORMANCE SCREEN</p>'
      '<h1>Tool Belt · G3 paired measurements</h1>'
      '<p class="lead">One public '+html.escape(receipt["architecture"])+
      ' runner. Direct MCP calls and native digest-pinned Agentgateway JWT/CEL calls '
      'execute the same read-only synthetic operation against the same upstreams. '
      'Each case uses 8 warmups per path, 72 seeded order-balanced pairs, '
      'and a descriptive 95% paired bootstrap interval.</p>'
      '<article><img src="latency.svg" alt="Measured p95 latency"></article>'
      '<article><h2>Latency in milliseconds</h2><div class="scroll"><table><thead>'
      '<tr><th>Principal / belt</th><th>MCP tool</th><th>Direct median</th>'
      '<th>Gateway median</th><th>Direct p95</th><th>Gateway p95</th>'
      '<th>Mean added time [95% interval]</th></tr></thead><tbody>'
      +''.join(table_rows)+'</tbody></table></div></article>'
      '<p class="lead">The direct baseline bypasses authentication and authorization. '
      'Throughput values are sequential service-time estimates, not measured concurrency '
      'or production capacity. No production SLA, real tenant integration, persistent '
      'belt manager, or hard-gate acceptance is claimed.</p>'
      '<p><a href="measurements.csv">Raw CSV</a> · '
      '<a href="summary.json">Summary JSON</a> · '
      '<a href="receipt.json">Native provenance/receipt</a></p></main></html>'
    )
    (out/"index.html").write_text(page)
    return 0

if __name__=="__main__":
    sys.exit(main())
