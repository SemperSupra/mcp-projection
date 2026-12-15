"""Independent provider readback and actual report rendering; stdlib only."""
import csv, html, json, pathlib, sys, urllib.request, xml.etree.ElementTree as ET
out = pathlib.Path(sys.argv[1])
job_token = pathlib.Path(sys.argv[2]).read_text() if len(sys.argv) == 3 else ""
auth_mode = "job-scoped read-only token" if job_token else "anonymous public GET"
r = json.loads((out / "observations.json").read_text())
assert r["schema"] == "public-repository-observation/v1"
assert r["transport"] == "mcp-streamable-http" and r["nonallowlisted_denied"] is True
expected = ["golang/go", "podman-container-tools/podman", "modelcontextprotocol/go-sdk"]
expected_ids = {"golang/go":23096959,"podman-container-tools/podman":109145553,"modelcontextprotocol/go-sdk":971300888}
rows = r["repositories"]
assert [x["full_name"] for x in rows] == expected
assert {x["full_name"]:x["id"] for x in rows} == expected_ids
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
for row in rows:
    req = urllib.request.Request("https://api.github.com/repos/" + row["full_name"], headers={"Accept":"application/vnd.github+json","User-Agent":"public-observer-independent-oracle","X-GitHub-Api-Version":"2022-11-28"})
    if job_token:
        req.add_header("Authorization", "Bearer " + job_token)
    with opener.open(req, timeout=15) as resp:
        assert resp.status == 200
        other = json.loads(resp.read(262145))
    for key in ("id", "full_name", "visibility", "private", "default_branch", "archived"):
        assert row[key] == other[key], (row["full_name"], key)
    assert row["visibility"] == "public" and row["private"] is False
    assert row["stargazers_count"] >= 0 and row["forks_count"] >= 0
    print("INDEPENDENT_IDENTITY_MATCH", row["full_name"])
with (out / "repositories.csv").open("w", newline="") as f:
    fields = ["full_name","id","visibility","default_branch","archived","stargazers_count","forks_count","observed_utc"]
    w = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
    w.writeheader(); w.writerows(rows)
esc = lambda x: html.escape(str(x), quote=True)
maxstars = max(1, max(x["stargazers_count"] for x in rows))
svg = ['<svg xmlns="http://www.w3.org/2000/svg" width="1000" height="410" viewBox="0 0 1000 410"><rect width="1000" height="410" fill="#f3f6f9"/><text x="40" y="46" font-family="sans-serif" font-size="26" fill="#17283c">Public upstream repository observation</text><text x="40" y="78" font-family="sans-serif" font-size="15" fill="#41556b">Live read-only MCP observations · GitHub stars (snapshot)</text>']
for i, row in enumerate(rows):
    y = 116 + 92*i
    width = max(1, round(650*row["stargazers_count"]/maxstars))
    svg.append(f'<text x="40" y="{y}" font-family="sans-serif" font-size="17" fill="#17283c">{esc(row["full_name"])}</text><rect x="40" y="{y+12}" width="{width}" height="28" rx="4" fill="#246fa4"/><text x="{width+54}" y="{y+32}" font-family="sans-serif" font-size="15" fill="#17283c">{row["stargazers_count"]:,}</text>')
svg.append(f'<text x="40" y="395" font-family="sans-serif" font-size="13" fill="#41556b">Identity independently verified · {esc(auth_mode)} · no repository writes</text></svg>')
(out / "report.svg").write_text("".join(svg))
ET.parse(out / "report.svg")
table = "".join("<tr>"+"".join("<td>"+esc(x)+"</td>" for x in [a["full_name"],a["id"],a["default_branch"],a["stargazers_count"],a["forks_count"],a["observed_utc"]])+"</tr>" for a in rows)
(out / "index.html").write_text('<!doctype html><html lang="en"><meta charset="utf-8"><title>Public repository report</title><style>body{font:16px system-ui;color:#17283c;max-width:1080px;margin:40px auto;padding:0 24px}img{width:100%;height:auto}table{border-collapse:collapse;width:100%;font-size:14px}td,th{padding:10px;border-bottom:1px solid #d5dde5;text-align:left}h1{font-size:30px}small{color:#41556b}</style><h1>Public repository report</h1><p>Actual read-only MCP results with independent public provider identity verification.</p><img src="report.svg" alt="Repository stars comparison"><table><thead><tr><th>Repository</th><th>ID</th><th>Branch</th><th>Stars</th><th>Forks</th><th>Observed UTC</th></tr></thead><tbody>'+table+'</tbody></table><p><small>Counts may change. Source: public GitHub API. Authentication: '+esc(auth_mode)+'. No repository changes.</small></p></html>')
print("ACTUAL_PRODUCT_REPORT=PASS")
