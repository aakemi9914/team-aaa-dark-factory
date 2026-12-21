#!/usr/bin/env python3
"""Genuine frozen stage-1 snapshot takeover through public HTTP, including exact retries."""
import http.client
import json
import os
import signal
import subprocess
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent
LEGACY = ROOT.parent / "stage-1" / "service.py"
SERVICE = ROOT / "service.py"
state = tempfile.TemporaryDirectory(prefix="exposure-takeover-")


def service(script, port, database):
    process = subprocess.Popen(["python3", str(script)], cwd="/", env={**os.environ,
        "PORT": str(port), "STATE_PATH": str(database), "NO_PROXY": "*", "no_proxy": "*"})
    for _ in range(200):
        try:
            if request(port, "GET", "/health")[0] == 200:
                return process
        except OSError:
            time.sleep(.02)
    raise RuntimeError("service not healthy")


def request(port, method, path, body=None, token=None, key=None):
    headers = {}
    raw = json.dumps(body, sort_keys=True, separators=(",", ":")).encode() if body is not None else b""
    if body is not None:
        headers["Content-Type"] = "application/json"
    if token is not None:
        headers["Authorization"] = "Bearer " + token
    if key is not None:
        headers["Idempotency-Key"] = key
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=15)
    connection.request(method, path, raw, headers)
    response = connection.getresponse()
    data = response.read()
    connection.close()
    return response.status, json.loads(data) if data else None


def expect(port, status, method, path, body=None, token=None, key=None):
    actual, result = request(port, method, path, body, token, key)
    assert actual == status, (method, path, actual, result)
    return result


old = new = None
try:
    old = service(LEGACY, 18931, Path(state.name) / "old.sqlite3")
    reset = {"teams": [{"team_id": "t1", "token": "team"}], "deployments": [
        {"deployment_id": "d1", "team_id": "t1", "criticality": 5, "windows": list(range(7))}],
        "feed_token": "feed", "scanner_token": "scan", "ops_token": "ops"}
    expect(18931, 204, "POST", "/_test/reset", reset)
    release = expect(18931, 201, "POST", "/releases", {"package": "lib", "version": "1.0.0", "day": 0}, "feed", "r0")
    expect(18931, 201, "POST", "/releases", {"package": "lib", "version": "2.0.0", "day": 0}, "feed", "r1")
    advisory = expect(18931, 201, "POST", "/advisories", {"advisory_id": "A1", "package": "lib",
        "ranges": [{"introduced": None, "fixed": "2.0.0"}], "severity": 95, "likelihood": 800, "day": 0}, "feed", "a0")
    scan = expect(18931, 200, "POST", "/deployments/d1/scans", {"day": 0, "packages": [{"package": "lib", "version": "1.0.0"}]}, "scan", "s0")
    plan = expect(18931, 201, "POST", "/plans", {"day": 0, "slots": 1}, "ops", "p0")
    assert "ecosystem" not in plan["plan"]["upgrades"][0]
    empty = expect(18931, 201, "POST", "/plans", {"day": 1, "slots": 0}, "ops", "p1")
    expect(18931, 200, "POST", "/tokens", {"day": 1, "role": "feed", "token": "feed2"}, "ops", "token")
    document = expect(18931, 200, "GET", "/_test/export")
    assert document["format"] == "exposure-stage-1-v1"
    old.send_signal(signal.SIGKILL)
    old.wait()
    old = None

    new = service(SERVICE, 18932, Path(state.name) / "new.sqlite3")
    expect(18932, 204, "POST", "/_test/import", document)
    # Old cached response bodies, including an empty plan, remain byte-for-byte equivalent JSON.
    assert expect(18932, 201, "POST", "/releases", {"package": "lib", "version": "1.0.0", "day": 0}, "feed2", "r0") == release
    assert expect(18932, 201, "POST", "/advisories", {"advisory_id": "A1", "package": "lib", "ranges": [{"introduced": None, "fixed": "2.0.0"}], "severity": 95, "likelihood": 800, "day": 0}, "feed2", "a0") == advisory
    assert expect(18932, 200, "POST", "/deployments/d1/scans", {"day": 0, "packages": [{"package": "lib", "version": "1.0.0"}]}, "scan", "s0") == scan
    assert expect(18932, 201, "POST", "/plans", {"day": 0, "slots": 1}, "ops", "p0") == plan
    assert expect(18932, 201, "POST", "/plans", {"day": 1, "slots": 0}, "ops", "p1") == empty
    new.send_signal(signal.SIGKILL)
    new.wait()
    new = service(SERVICE, 18932, Path(state.name) / "new.sqlite3")
    assert expect(18932, 201, "POST", "/plans", {"day": 0, "slots": 1}, "ops", "p0") == plan
    # The quarter continues; new ecosystem-bearing operations use stage-2 behavior.
    expect(18932, 201, "POST", "/releases", {"ecosystem": "heron", "package": "lib", "version": "2.0", "day": 2}, "feed2", "new-eco")
    exposures = expect(18932, 200, "GET", "/exposures", token="ops")["exposures"]
    assert len(exposures) == 1 and exposures[0]["ecosystem"] == "plain"
    transferred = expect(18932, 200, "GET", "/_test/export")
    assert transferred["format"] == "exposure-stage-2-v1"
    assert all(row["ecosystem"] == "plain" for row in transferred["tables"]["releases"][:2])
    # A post-takeover stage-2 snapshot must itself re-import, retaining exact old responses.
    third = service(SERVICE, 18933, Path(state.name) / "third.sqlite3")
    try:
        expect(18933, 204, "POST", "/_test/import", transferred)
        assert expect(18933, 201, "POST", "/plans", {"day": 0, "slots": 1}, "ops", "p0") == plan
        assert expect(18933, 201, "POST", "/plans", {"day": 1, "slots": 0}, "ops", "p1") == empty
        assert expect(18933, 201, "POST", "/releases", {"package": "lib", "version": "1.0.0", "day": 0}, "feed2", "r0") == release
        assert expect(18933, 200, "POST", "/deployments/d1/scans", {"day": 0, "packages": [{"package": "lib", "version": "1.0.0"}]}, "scan", "s0") == scan
        third.send_signal(signal.SIGKILL)
        third.wait()
        third = service(SERVICE, 18933, Path(state.name) / "third.sqlite3")
        assert expect(18933, 201, "POST", "/plans", {"day": 0, "slots": 1}, "ops", "p0") == plan
    finally:
        third.send_signal(signal.SIGKILL)
        third.wait()
    print("PASS: genuine stage-1 takeover, exact pre-export retries before/after SIGKILL, continued stage-2 operations, post-takeover re-import")
finally:
    for process in (old, new):
        if process is not None:
            process.send_signal(signal.SIGKILL)
            process.wait()
    state.cleanup()
