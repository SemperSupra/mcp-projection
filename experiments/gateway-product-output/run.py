#!/usr/bin/env python3
"""Public-synthetic product workcell: native gateway, real tool calls, output assets."""
import argparse, contextlib, csv, hashlib, html, io, json, os, pathlib, sys, tempfile, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

DATA = {
    "alpha": ("Capacity throughput", ["Mon","Tue","Wed","Thu","Fri","Sat"], [12,18,14,24,20,16]),
    "beta": ("Inventory movement", ["A","B","C","D","E","F"], [28,15,22,10,19,26]),
}
EXPECTED = {"alpha": (104,24,17.33), "beta": (120,28,20.0)}
def digest(b): return hashlib.sha256(b).hexdigest()
def canonical(x): return json.dumps(x, sort_keys=True, separators=(",",":")).encode()
def summary(label):
    title, names, values = DATA[label]
    return {"label":label,"title":title,"periods":names,"values":values,"total":sum(values),
            "peak":max(values),"mean":round(sum(values)/len(values),2)}
def svg(s):
    title=html.escape(s["title"])
    items=[]
    for i,(name,value) in enumerate(zip(s["periods"],s["values"])):
        x=72+i*100; height=value*6; y=245-height
        items.append(f'<rect x="{x}" y="{y}" width="62" height="{height}" rx="7" fill="#287c9b"/>'
                     f'<text x="{x+31}" y="{y-9}" text-anchor="middle" fill="#173449" font-weight="600">{value}</text>'
                     f'<text x="{x+31}" y="267" text-anchor="middle" fill="#405769">{html.escape(name)}</text>')
    return ('<svg xmlns="http://www.w3.org/2000/svg" width="720" height="340" viewBox="0 0 720 340" '
            'role="img" aria-label="'+title+'"><rect width="720" height="340" rx="14" fill="#f3f7fa"/>'
            '<g font-family="Arial,sans-serif" font-size="16"><text x="34" y="39" font-size="24" font-weight="bold" fill="#173449">'+title+'</text>'
            '<path d="M45 245 H680" stroke="#b3c5d0" stroke-width="1"/>'+''.join(items)+
            f'<text x="34" y="309" font-size="17" fill="#173449">Total {s["total"]} · Peak {s["peak"]} · Mean {s["mean"]:.2f}</text></g></svg>')
SCHEMAS = {
    "analyze":{"type":"object","properties":{},"additionalProperties":False},
    "render":{"type":"object","properties":{"summary":{"type":"object"}},"required":["summary"],"additionalProperties":False},
}
class Upstream:
    def __init__(self,label):
        self.label=label;self.lock=threading.Lock();self.effects={"analyze":0,"render":0}
    def execute(self,name,args):
        s=summary(self.label)
        if name=="analyze" and args=={}:
            result=s
        elif name=="render" and args=={"summary":s}:
            result={"summary_sha256":digest(canonical(s)),"svg":svg(s)}
        else:
            raise ValueError("invalid tool input")
        with self.lock:
            self.effects[name]+=1
        return result
class Handler(BaseHTTPRequestHandler):
    def log_message(self,*_): pass
    def respond(self, obj, status=200):
        b=canonical(obj);self.send_response(status);self.send_header("Content-Type","application/json")
        self.send_header("Content-Length",str(len(b)));self.end_headers();self.wfile.write(b)
    def do_GET(self):
        self.send_response(200 if self.path=="/health" else 405);self.end_headers()
    def do_POST(self):
        if self.path!="/mcp": self.send_error(404);return
        try:
            n=int(self.headers.get("Content-Length","0"))
            if not 0<n<=32768: raise ValueError()
            q=json.loads(self.rfile.read(n));method=q["method"];op=self.server.operation
            if method=="initialize":
                result={"protocolVersion":"2025-06-18","capabilities":{"tools":{}},"serverInfo":{"name":op.label,"version":"1"}}
            elif method=="tools/list":
                result={"tools":[{"name":name,"description":"Analyze generated dataset" if name=="analyze" else "Render analyzed dataset as SVG","inputSchema":schema} for name,schema in SCHEMAS.items()]}
            elif method=="tools/call":
                try:
                    value=op.execute(q["params"]["name"],q["params"].get("arguments",{}))
                    result={"isError":False,"content":[{"type":"text","text":json.dumps(value)}]}
                except (ValueError,KeyError,TypeError):
                    result={"isError":True,"content":[{"type":"text","text":"input refused"}]}
            elif method.startswith("notifications/"):
                self.send_response(202);self.end_headers();return
            else:
                self.respond({"jsonrpc":"2.0","id":q.get("id"),"error":{"code":-32601,"message":"Method not found"}});return
            self.respond({"jsonrpc":"2.0","id":q.get("id"),"result":result})
        except (ValueError,KeyError,TypeError,AttributeError): self.send_error(400)
def start_server(op,address,stack):
    server=ThreadingHTTPServer((address,0),Handler);server.operation=op
    thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
    def close():
        server.shutdown();server.server_close();thread.join(3)
    stack.callback(close);return server.server_address[1]
def config(address,ports):
    lines=["binds:","- port: 39200","  listeners:","  - routes:","    - matches:","      - path:","          exact: /mcp",
           "      policies:","        mcpAuthentication:","          mode: strict","          issuer: https://issuer.invalid/m1",
           "          audiences: [m1-synthetic-client]","          jwks:","            file: /keys/jwks.json",
           "          resourceMetadata:","            resource: http://127.0.0.1:39200/mcp","            scopesSupported: [read:all]",
           "            bearerMethodsSupported: [header]","        mcpAuthorization:","          rules:"]
    for label in ports:
        for tool in SCHEMAS:
            lines.append(f'          - \'jwt.sub == "{label}" && mcp.tool.target == "{label}" && mcp.tool.name == "{tool}"\'')
    lines+=["      backends:","      - mcp:","          targets:"]
    for label,port in ports.items():
        lines+=["          - name: "+label,"            mcp:",f"              host: http://{address}:{port}/mcp"]
    return "\n".join(lines)+"\n"
def extract(status,body):
    assert status==200 and "error" not in body and not body.get("result",{}).get("isError"),"authorized call failed"
    contents=body["result"]["content"]
    assert len(contents)==1 and contents[0]["type"]=="text","unexpected product shape"
    return json.loads(contents[0]["text"])
def refused(status,body):
    return status in (401,403) or (status in (400,404) and "error" in body) or (status==200 and ("error" in body or body.get("result",{}).get("isError") is True))
def main():
    parser=argparse.ArgumentParser();parser.add_argument("--donor",type=pathlib.Path,required=True);parser.add_argument("--out",type=pathlib.Path,required=True)
    a=parser.parse_args();out=a.out.resolve();out.mkdir(parents=True,exist_ok=True)
    donor=a.donor.resolve();sys.path.insert(0,str(donor/"experiments/mcp-toolbelt-timeline"))
    import qualify as gateway
    gateway.NETWORK="public-product-output-net";gateway.CONTAINER="public-product-output"
    checks=[];products={};ops={label:Upstream(label) for label in DATA}
    def check(name,condition):
        checks.append({"name":name,"pass":bool(condition)})
        if not condition: raise AssertionError(name)
    previous=pathlib.Path.cwd()
    result={"schema":"public-toolbelt-product-output/v1","pass":False,"checks":checks,"products":products,"gateway_image":gateway.IMAGE}
    try:
        with tempfile.TemporaryDirectory() as tmp, contextlib.ExitStack() as stack:
            root=pathlib.Path(tmp);os.chdir(root);stack.callback(os.chdir,previous)
            gateway.docker("network","create",gateway.NETWORK)
            stack.callback(gateway.docker,"network","rm",gateway.NETWORK,check=False)
            address=gateway.docker("network","inspect","-f","{{(index .IPAM.Config 0).Gateway}}",gateway.NETWORK,capture=True).stdout.strip()
            ports={label:start_server(op,address,stack) for label,op in ops.items()}
            conf=root/"config.yaml";conf.write_text(config(address,ports));conf.chmod(0o644)
            gateway.subprocess.run([sys.executable,str(donor/"experiments/mcp-jwt-authz/make_issuer.py")],check=True,timeout=15,stdout=gateway.subprocess.DEVNULL,stderr=gateway.subprocess.DEVNULL)
            (root/"jwks.json").chmod(0o644)
            stack.callback(gateway.docker,"rm","-f",gateway.CONTAINER,check=False)
            gateway.start_gateway(root)
            tokens={label:(root/("token-"+label+".txt")).read_text() for label in ("alpha","beta","revoked")}
            sessions={}
            for label in ("alpha","beta","revoked"):
                status,body,session=gateway.initialize(tokens[label])
                check(label+"_initialize",status==200 and bool(session))
                sessions[label]=session
                status,tools=gateway.discover(tokens[label],session)
                check(label+"_catalog",status==200 and sorted(x["name"] for x in tools)==([] if label=="revoked" else [label+"_analyze",label+"_render"]))
            def call(label,target,tool,args):
                status,body,_=gateway.client.call("tools/call",5,tokens[label],sessions[label],{"name":target+"_"+tool,"arguments":args})
                return status,body
            # Run two actual work products, each composed from analyze -> render.
            for label in ("alpha","beta"):
                s=extract(*call(label,label,"analyze",{}))
                check(label+"_numeric_oracle", (s["total"],s["peak"],s["mean"])==EXPECTED[label] and s["label"]==label)
                product=extract(*call(label,label,"render",{"summary":s}))
                check(label+"_render_binding",product["summary_sha256"]==digest(canonical(s)))
                raw=product["svg"].encode()
                check(label+"_visual_output",raw.startswith(b'<svg ') and f'Total {s["total"]}'.encode() in raw and raw.endswith(b'</svg>'))
                (out/(label+"-report.svg")).write_bytes(raw)
                with (out/(label+"-data.csv")).open("w",newline="") as f:
                    writer=csv.writer(f);writer.writerow(["period","value"]);writer.writerows(zip(s["periods"],s["values"]))
                (out/(label+"-summary.json")).write_text(json.dumps(s,indent=2)+"\n")
                products[label]={"summary":s,"svg_sha256":digest(raw),"summary_sha256":product["summary_sha256"]}
                print("PRODUCT_GENERATED",label,"total="+str(s["total"]),"svg_sha256="+digest(raw),flush=True)
            before={k:v.effects.copy() for k,v in ops.items()}
            for label,target in (("alpha","beta"),("beta","alpha"),("revoked","alpha")):
                status,body=call(label,target,"analyze",{})
                check(label+"_foreign_"+target+"_denied",refused(status,body))
            check("zero_forbidden_effects",all(v.effects==before[k] for k,v in ops.items()))
            check("exact_four_authorized_effects",all(v.effects=={"analyze":1,"render":1} for v in ops.values()))
            result["effects"]={k:v.effects.copy() for k,v in ops.items()}
        result["pass"]=True
    except Exception as exc:
        result["failure_class"]=type(exc).__name__
        if isinstance(exc,AssertionError) and exc.args:result["failed_check"]=str(exc.args[0])
    finally:
        os.chdir(previous)
        (out/"receipt.json").write_text(json.dumps(result,indent=2,sort_keys=True)+"\n")
    print("PRODUCT_RECEIPT",json.dumps(result,sort_keys=True),flush=True)
    if not result["pass"]:return 1
    cards=[]
    for label,p in products.items():
        s=p["summary"]
        cards.append(f'<article><p class="eyebrow">BELT {label.upper()} · GENERATED DATA</p><h2>{html.escape(s["title"])}</h2><p class="metrics">Total <strong>{s["total"]}</strong> · Peak <strong>{s["peak"]}</strong> · Mean <strong>{s["mean"]:.2f}</strong></p><img src="{label}-report.svg" alt="{html.escape(s["title"])} chart"><p>Native MCP analyze → render · 2 authorized calls</p><a href="{label}-data.csv">CSV</a> · <a href="{label}-summary.json">JSON</a> · <a href="{label}-report.svg">SVG</a></article>')
    (out/"index.html").write_text('<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Tool Belt workload output</title><style>body{margin:0;background:#eaf1f5;color:#173449;font:16px Arial,sans-serif}main{max-width:1300px;margin:auto;padding:44px 35px}h1{font-size:38px;margin:12px 0}h2{font-size:25px;margin:6px 0}p{line-height:1.55}.eyebrow{letter-spacing:1.4px;font-size:12px;font-weight:bold;color:#287c9b}.status{background:white;border:1px solid #c6d9e3;border-radius:12px;padding:20px;margin:25px 0}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(360px,1fr));gap:22px}article{background:white;border:1px solid #c6d9e3;border-radius:16px;padding:24px}img{width:100%;height:auto}.metrics{color:#405769}a{color:#185b82}footer{margin-top:24px;color:#405769}</style><main><p class="eyebrow">PUBLIC SYNTHETIC · NATIVE RUNTIME WORK PRODUCT</p><h1>Tool Belt | Workload results</h1><p>Two independent scoped tool belts produced actual reports through a digest-pinned MCP gateway.</p><div class="status"><strong>4 authorized tool effects · 0 forbidden effects</strong><br>Three cross-belt / revoked-principal requests refused; generated public inputs only.</div><section class="grid">'+''.join(cards)+'</section><footer>Evaluation artifact, not a deployed production interface. <a href="receipt.json">Runtime receipt</a></footer></main></html>')
    return 0
if __name__=="__main__":sys.exit(main())
