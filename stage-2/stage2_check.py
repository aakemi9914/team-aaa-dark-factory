#!/usr/bin/env python3
"""Stage-2 HTTP behavior and transfer checks; no event-harness dependency."""
import http.client
import json
import os
import signal
import subprocess
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent
state = tempfile.TemporaryDirectory()
port = 18922
env = {**os.environ, "PORT": str(port), "STATE_PATH": state.name + "/state.db", "NO_PROXY": "*", "no_proxy": "*"}
proc = subprocess.Popen(["python3", str(ROOT / "service.py")], cwd="/", env=env)
count = 0


def call(method, path, body=None, token=None, key=None):
    global count
    headers = {}
    if token is not None:
        headers["Authorization"] = "Bearer " + token
    if key is not None:
        headers["Idempotency-Key"] = key
    raw = json.dumps(body).encode() if body is not None else b""
    if body is not None:
        headers["Content-Type"] = "application/json"
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    conn.request(method, path, raw, headers)
    response = conn.getresponse()
    data = response.read()
    result = json.loads(data) if data and response.getheader("Content-Type", "").startswith("application/json") else None
    count += 1
    return response.status, result, data


def expect(status, method, path, body=None, token=None, key=None):
    actual, result, _ = call(method, path, body, token, key)
    assert actual == status, (method, path, actual, result)
    return result


for _ in range(100):
    try:
        if call("GET", "/health")[0] == 200:
            break
    except OSError:
        time.sleep(.03)
else:
    raise RuntimeError("service not healthy")

reset = {"teams": [{"team_id": "t1", "token": "team"}], "deployments": [
    {"deployment_id": f"d{i}", "team_id": "t1", "criticality": 3, "windows": list(range(7))} for i in range(1, 6)],
    "feed_token": "feed", "scanner_token": "scan", "ops_token": "ops"}
expect(204, "POST", "/_test/reset", reset)
for eco, versions in {"plain": ["1.0.0", "2.0.0"], "wren": ["1.0.0-rc.1", "1.0.0"], "heron": ["1.9", "2.0"], "crane": ["1.0~rc1", "1.0"]}.items():
    for index, version in enumerate(versions):
        expect(201, "POST", "/releases", {"ecosystem": eco, "package": "libz", "version": version, "day": 0}, "feed", f"release-{eco}-{index}")
    expect(201, "POST", "/advisories", {"advisory_id": "A-" + eco, "ecosystem": eco, "package": "libz", "ranges": [{"introduced": None, "fixed": versions[1]}], "severity": 90, "likelihood": 1000, "day": 0}, "feed", "adv-" + eco)
# Equivalent spellings are the same release and retain the original release text.
expect(409, "POST", "/releases", {"ecosystem": "heron", "package": "libz", "version": "2.0.0", "day": 0}, "feed", "duplicate")
expect(200, "POST", "/deployments/d1/scans", {"day": 0, "packages": [{"ecosystem": eco, "package": "libz", "version": version} for eco, version in [("crane", "1.0~rc1"), ("heron", "1.9.0"), ("plain", "1.0.0"), ("wren", "1.0.0-rc.1+build")]]}, "scan", "scan1")
expect(200, "POST", "/deployments/d2/scans", {"day": 0, "packages": [{"ecosystem": "heron", "package": "libz", "version": "1.9"}]}, "scan", "scan2")
plan = expect(201, "POST", "/plans", {"day": 1, "slots": 4}, "ops", "plan1")["plan"]
assert len(plan["upgrades"]) == 5, plan
assert next(u for u in plan["upgrades"] if u["ecosystem"] == "wren")["version"] == "1.0.0"
assert next(u for u in plan["upgrades"] if u["ecosystem"] == "crane")["version"] == "1.0"
# Freeze suppresses d2, and yank returns the original release spelling.
expect(401, "POST", "/freezes", {"deployment_id": "d2", "from": 2, "until": 3, "day": 2}, "wrong", "freeze-auth")
expect(201, "POST", "/freezes", {"deployment_id": "d2", "from": 2, "until": 3, "day": 2}, "team", "freeze1")
expect(200, "POST", "/yanks", {"ecosystem": "heron", "package": "libz", "version": "2.0.0", "day": 2}, "feed", "yank1")
plan = expect(201, "POST", "/plans", {"day": 2, "slots": 4}, "ops", "plan2")["plan"]
assert len(plan["upgrades"]) == 3 and all(u["ecosystem"] != "heron" for u in plan["upgrades"]), plan
exposures = expect(200, "GET", "/exposures?ecosystem=heron", token="ops")
assert len(exposures["exposures"]) == 2 and all(e["ecosystem"] == "heron" for e in exposures["exposures"])
expect(422, "GET", "/exposures?ecosystem=other", token="ops")
expect(422, "POST", "/releases", {"ecosystem": "wren", "package": "libz", "version": "1.0.0-01", "day": 2}, "feed", "invalid")
# Dashboard is local, unauthenticated and starts with fleet fields hidden.
status, _, dashboard = call("GET", "/dashboard")
assert status == 200 and b"dashboard-token" in dashboard
assert b'data-testid="summary-day"' not in dashboard
assert b'data-testid="exposure-' not in dashboard
assert b"src=\"http" not in dashboard and b"href=\"http" not in dashboard
snapshot = call("GET", "/_test/export")[1]
expect(204, "POST", "/_test/import", snapshot)
# New-operation and exact cached retries survive a forced process restart.
proc.send_signal(signal.SIGKILL)
proc.wait()
proc = subprocess.Popen(["python3", str(ROOT / "service.py")], cwd="/", env=env)
for _ in range(100):
    try:
        if call("GET", "/health")[0] == 200:
            break
    except OSError:
        time.sleep(.03)
expect(200, "POST", "/yanks", {"ecosystem": "heron", "package": "libz", "version": "2.0.0", "day": 2}, "feed", "yank1")
expect(201, "POST", "/freezes", {"deployment_id": "d2", "from": 2, "until": 3, "day": 2}, "team", "freeze1")
assert expect(201, "POST", "/plans", {"day": 2, "slots": 4}, "ops", "plan2")["plan"] == plan
# A completed freeze retry must still succeed after the team token rotates.
expect(200, "POST", "/tokens", {"team_id": "t1", "token": "team-rotated", "day": 3}, "ops", "rotate-t1")
assert expect(201, "POST", "/freezes", {"deployment_id": "d2", "from": 2, "until": 3, "day": 2}, "team-rotated", "freeze1")["freeze"]["deployment_id"] == "d2"
# A forged shared-slot plan import is rejected atomically.
forged = call("GET", "/_test/export")[1]
forged["tables"]["plans"].append({"day": 9, "body": json.dumps({"day": 9, "slots": 1, "upgrades": [
    {"deployment_id": "d1", "ecosystem": "wren", "package": "libz", "version": "1.0.0"},
    {"deployment_id": "d3", "ecosystem": "plain", "package": "libz", "version": "2.0.0"},
    {"deployment_id": "d4", "ecosystem": "plain", "package": "libz", "version": "2.0.0"}]}, separators=(",", ":"))})
import hashlib
payload = {"format": forged["format"], "tables": forged["tables"]}
forged["sha256"] = hashlib.sha256(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
expect(422, "POST", "/_test/import", forged)
print(f"Stage-2 checks: {count} HTTP requests passed")
proc.send_signal(signal.SIGKILL)
proc.wait()
state.cleanup()
