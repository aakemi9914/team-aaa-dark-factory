#!/usr/bin/env python3
"""Exercise dashboard JavaScript against the real HTTP API with a minimal offline DOM.

Node is optional for the service, but required for this interaction check. This is not a
rendering/layout test: it verifies controls, visibility, filtering, testids and row order.
"""
import http.client
import json
import os
import re
import shutil
import signal
import socket
import subprocess
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent
assert shutil.which("node"), "dashboard_check.py requires an installed Node.js runtime"
state = tempfile.TemporaryDirectory(prefix="exposure-dashboard-")
with socket.socket() as sock:
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
process = subprocess.Popen(["python3", str(ROOT / "service.py")], cwd="/", env={**os.environ,
    "PORT": str(port), "STATE_PATH": state.name + "/state.db", "NO_PROXY": "*", "no_proxy": "*"})


def call(method, path, body=None, token=None, key=None):
    headers = {}
    raw = json.dumps(body).encode() if body is not None else b""
    if token:
        headers["Authorization"] = "Bearer " + token
    if key:
        headers["Idempotency-Key"] = key
    if body is not None:
        headers["Content-Type"] = "application/json"
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    connection.request(method, path, raw, headers)
    response = connection.getresponse()
    data = response.read()
    connection.close()
    assert response.status in (200, 201, 204), (path, response.status, data)
    return json.loads(data) if data else None


try:
    for _ in range(200):
        try:
            call("GET", "/health")
            break
        except OSError:
            time.sleep(.02)
    call("POST", "/_test/reset", {"teams": [{"team_id": "t", "token": "team"}],
        "deployments": [{"deployment_id": "d1", "team_id": "t", "criticality": 3, "windows": list(range(7))}],
        "feed_token": "feed", "scanner_token": "scan", "ops_token": "ops"})
    call("POST", "/releases", {"package": "lib", "version": "1.0.0", "day": 0}, "feed", "r0")
    call("POST", "/releases", {"ecosystem": "heron", "package": "lib", "version": "1.0", "day": 0}, "feed", "r1")
    for index in range(51):
        call("POST", "/advisories", {"advisory_id": f"A{index:03}", "package": "lib",
            "ranges": [{"introduced": None, "fixed": "2.0.0"}], "severity": 90,
            "likelihood": 100, "day": 0}, "feed", f"a{index}")
    call("POST", "/advisories/A000/exploited", {"day": 0}, "feed", "exploit")
    call("POST", "/advisories", {"advisory_id": "H1", "ecosystem": "heron", "package": "lib",
        "ranges": [{"introduced": None, "fixed": "2.0"}], "severity": 90,
        "likelihood": 100, "day": 0}, "feed", "heron-advisory")
    call("POST", "/deployments/d1/scans", {"day": 0, "packages": [
        {"package": "lib", "version": "1.0.0"}]}, "scan", "scan")
    call("POST", "/deployments/d1/scans", {"day": 1, "packages": [
        {"package": "lib", "version": "1.0.0"}, {"ecosystem": "heron", "package": "lib", "version": "1.0"}]}, "scan", "scan-heron")
    dashboard = None
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    connection.request("GET", "/dashboard")
    response = connection.getresponse()
    dashboard = response.read().decode()
    connection.close()
    script = re.search(r"<script>(.*?)</script>", dashboard, re.S).group(1)
    javascript = r'''
class Node {
  constructor(id='', tag='div') { this.id=id; this.tagName=tag.toUpperCase(); this.hidden=false;
    this.value=''; this.textContent=''; this.children=[]; this.dataset={}; this.handlers={}; }
  replaceChildren(...children) { this.children=children; }
  append(...children) { this.children.push(...children); }
  addEventListener(name, handler) { this.handlers[name]=handler; }
}
const ids=['token','open','refresh','error','fleet','summary','ecosystem','exposures'];
const nodes=Object.fromEntries(ids.map(id=>[id,new Node(id,id==='ecosystem'?'select':'div')]));
nodes.fleet.hidden=true; nodes.error.hidden=true;
globalThis.document={getElementById:id=>nodes[id],createElement:tag=>new Node('',tag)};
const nativeFetch=globalThis.fetch;
globalThis.fetch=(url,options)=>nativeFetch(new URL(url,'http://127.0.0.1:PORT'),options)
  .then(async response=>({ok:response.ok,status:response.status,json:()=>response.json()}));
SCRIPT
const assert=(condition,message)=>{if(!condition)throw Error(message)};
assert(!nodes.fleet.children.length,'fleet populated before open');
nodes.token.value='ops'; await nodes.open.handlers.click();
assert(!nodes.fleet.hidden && nodes.error.hidden,'successful open visibility: '+JSON.stringify({fleet:nodes.fleet.hidden,error:nodes.error.hidden,message:nodes.error.textContent}));
const values=Object.fromEntries(nodes.summary.children.map(n=>[n.dataset.testid,n.textContent]));
assert(Object.keys(values).length===5,'five dynamic summary testids');
for(const [id,value] of Object.entries(values))assert(/^\d+$/.test(value),id+' not integer');
assert(values['summary-exploited-open']==='1','exploited summary');
assert(nodes.exposures.children.length===50,'first 50 rows');
assert(nodes.exposures.children[0].dataset.testid==='exposure-d1/A000','row ordering');
const first=nodes.exposures.children.find(n=>n.dataset.testid==='exposure-d1/A000').children;
assert(first[0].textContent==='plain lib','ecosystem and package');
assert(first[1].textContent==='1.0.0','retained version');
assert(/^\d+$/.test(first[2].textContent),'plain decimal deadline');
assert(first[3].textContent==='exploited','exploited state');
assert(nodes.exposures.children[49].dataset.testid==='exposure-d1/A049','exact first page');
assert(nodes.token.value==='ops','open preserves token');
nodes.ecosystem.value='heron'; await nodes.ecosystem.handlers.change();
assert(nodes.ecosystem.value==='heron' && nodes.exposures.children.length===1 && nodes.exposures.children[0].dataset.testid==='exposure-d1/H1','ecosystem filter: '+JSON.stringify({value:nodes.ecosystem.value,count:nodes.exposures.children.length,rows:nodes.exposures.children.map(n=>n.dataset.testid),message:nodes.error.textContent}));
nodes.ecosystem.value=''; await nodes.refresh.handlers.click();
assert(nodes.token.value==='ops' && nodes.exposures.children.length===50,'refresh preserves controls: '+nodes.error.textContent);
nodes.token.value='wrong'; await nodes.refresh.handlers.click();
assert(nodes.fleet.hidden && !nodes.error.hidden && nodes.error.textContent,'auth failure hides all fleet');
nodes.token.value='ops'; await nodes.open.handlers.click();
assert(!nodes.fleet.hidden && nodes.error.hidden,'recovery after auth failure');
console.log('PASS: dashboard open/refresh/auth/filter, five summaries, 50 ordered rows and dynamic testids');
'''.replace("PORT", str(port)).replace("SCRIPT", script)
    subprocess.run(["node", "--input-type=module", "-"], input=javascript, text=True,
                   cwd=state.name, env={**os.environ, "NO_PROXY": "*", "no_proxy": "*"}, check=True, timeout=30)
finally:
    process.send_signal(signal.SIGKILL)
    process.wait()
    state.cleanup()
