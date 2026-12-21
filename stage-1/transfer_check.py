#!/usr/bin/env python3
"""Genuine maximum-volume, 180-day snapshot transfers over loopback HTTP.

Only public HTTP calls create the fixture. No direct database population. A separate
process serves requests; each measured export follows a hard restart (no warm cache).
"""
import argparse
import hashlib
import http.client
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--service", type=Path, default=Path(__file__).with_name("service.py"))
    parser.add_argument("--port", type=int, help="Check an already-running isolated service instead")
    parser.add_argument("--container-tool", help="Podman/Docker executable for hard-restarting an owned container")
    parser.add_argument("--container-name", help="Existing container created by this caller; never shared")
    parser.add_argument("--repeat", type=int, default=3)
    parser.add_argument("--no-deadlines", action="store_true", help="Record a failing baseline without stopping")
    parser.add_argument("--all-nonzero", action="store_true", help="Use slots1000 on all180days")
    args = parser.parse_args()
    assert args.repeat > 0
    assert bool(args.container_tool) == bool(args.container_name)
    assert args.port is not None if args.container_tool else True
    with tempfile.TemporaryDirectory(prefix="exposure-transfer-") as directory:
        process = None
        port = args.port
        if port is None:
            with socket.socket() as sock:
                sock.bind(("127.0.0.1", 0))
                port = sock.getsockname()[1]

        def call(method, path, value=None, token=None, key=None, expected=200):
            raw = value if type(value) is bytes else encode(value) if value is not None else None
            headers = {"Content-Type": "application/json"}
            if token:
                headers["Authorization"] = "Bearer " + token
            if key:
                headers["Idempotency-Key"] = key
            connection = http.client.HTTPConnection("127.0.0.1", port, timeout=120)
            start = time.perf_counter()
            try:
                connection.request(method, path, raw, headers)
                response = connection.getresponse()
                data = response.read()
                elapsed = time.perf_counter() - start
                assert response.status == expected, (path, response.status, data[:200])
                return data, elapsed
            finally:
                connection.close()

        def start():
            nonlocal process
            if args.port is None:
                process = subprocess.Popen([sys.executable, str(args.service.resolve())], env={**os.environ,
                    "PORT": str(port), "STATE_PATH": str(Path(directory) / "state.sqlite3")},
                    stdout=subprocess.DEVNULL)
            ready()

        def ready():
            deadline = time.monotonic() + 60
            while True:
                try:
                    call("GET", "/health")
                    return
                except (OSError, http.client.HTTPException):
                    if process is not None and process.poll() is not None:
                        raise AssertionError("service exited before ready")
                    if time.monotonic() > deadline:
                        raise AssertionError("service did not become healthy")
                    time.sleep(0.01)

        def stop():
            nonlocal process
            if process is not None:
                process.kill()
                process.wait(timeout=10)
                process = None

        try:
            start()
            call("POST", "/_test/reset", {"teams": [{"team_id": "t", "token": "team"}],
                "deployments": [{"deployment_id": f"d{i:03}", "team_id": "t", "criticality": 3,
                    "windows": list(range(7))} for i in range(300)],
                "feed_token": "feed", "scanner_token": "scan", "ops_token": "ops"}, expected=204)
            for i in range(3000):
                value = {"package": "lib", "version": f"1.0.{i}" if i < 2999 else "2.0.0", "day": 0}
                call("POST", "/releases", value, "feed", f"release-{i}", 201)
            for i in range(600):
                call("POST", "/advisories", {"advisory_id": f"A{i:03}", "package": "lib",
                    "ranges": [{"introduced": None, "fixed": "2.0.0"}], "severity": 90,
                    "likelihood": 100, "day": 0}, "feed", f"advisory-{i}", 201)
            call("POST", "/advisories/A000/exploited", {"day": 0}, "feed", "exploit")
            first_scan = None
            for i in range(300):
                result, _ = call("POST", f"/deployments/d{i:03}/scans", {"day": 0,
                    "packages": [{"package": "lib", "version": "1.0.0"}]}, "scan", f"scan-{i}")
                if i == 0:
                    first_scan = result
            for day in range(180):
                result, _ = call("POST", "/plans", {"day": day,
                    "slots": 1000 if args.all_nonzero or day < 4 else 0}, "ops", f"plan-{day}", 201)
                plan = json.loads(result)["plan"]
                assert len(plan["upgrades"]) == (300 if args.all_nonzero or day < 4 else 0)
            before, _ = call("GET", "/summary", token="ops")
            assert json.loads(before)["open_exposures"] == 180000
            exports, imports = [], []
            document = None
            for _ in range(args.repeat):
                if args.container_tool:
                    subprocess.run([args.container_tool, "kill", "--signal", "KILL", args.container_name], check=True)
                    subprocess.run([args.container_tool, "start", args.container_name], check=True)
                    # Health only gates startup; export remains cold across restarts.
                    ready()
                elif args.port is None:
                    stop()
                    start()
                raw, elapsed = call("GET", "/_test/export")
                exports.append(elapsed)
                current = json.loads(raw)
                assert len(current["tables"]["events"]) == 4081
                assert len(current["tables"]["plans"]) == 180
                assert len(current["tables"]["exposures"]) == 180000
                payload = {key: current[key] for key in ("format", "tables")}
                assert current["sha256"] == hashlib.sha256(encode(payload)).hexdigest()
                if document is None:
                    document = current
                    print(f"Fixture:4081events/180plans/180000exposures/{len(raw)}bytes", flush=True)
                else:
                    assert current == document
                _, elapsed = call("POST", "/_test/import", raw, expected=204)
                imports.append(elapsed)
                after, _ = call("GET", "/summary", token="ops")
                assert after == before
                retried, _ = call("POST", "/deployments/d000/scans", {"day": 0,
                    "packages": [{"package": "lib", "version": "1.0.0"}]}, "scan", "scan-0")
                assert retried == first_scan
                transferred, _ = call("GET", "/_test/export")
                assert json.loads(transferred) == document
                print(f"Cold export {exports[-1]:.3f}s; genuine import {imports[-1]:.3f}s; exact transfer/retry PASS", flush=True)
            print("Export seconds:", exports, "Import seconds:", imports, flush=True)
            if not args.no_deadlines:
                assert max(exports) < 1, exports
                assert max(imports) < 10, imports
            print("PASS genuine full-history transfers" + (" (deadlines not enforced)" if args.no_deadlines else " and deadlines"))
        finally:
            stop()


if __name__ == "__main__":
    main()
