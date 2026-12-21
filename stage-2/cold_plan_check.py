#!/usr/bin/env python3
"""Time the first full-volume non-empty plan after a hard process/container restart.

The caller supplies an already-populated isolated service and owns any named
container. Health is the only request before the timed plan.
"""
import argparse
import http.client
import json
import subprocess
import time


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--day", type=int, required=True)
    parser.add_argument("--key", required=True)
    parser.add_argument("--container-tool", required=True)
    parser.add_argument("--container-name", required=True)
    args = parser.parse_args()

    def call(method, path, value=None, key=None):
        connection = http.client.HTTPConnection("127.0.0.1", args.port, timeout=20)
        headers = {"Authorization": "Bearer ops"}
        if key:
            headers["Idempotency-Key"] = key
        raw = json.dumps(value).encode() if value is not None else None
        start = time.perf_counter()
        try:
            connection.request(method, path, raw, headers)
            response = connection.getresponse()
            data = response.read()
            return response.status, json.loads(data) if data else None, time.perf_counter() - start
        finally:
            connection.close()

    subprocess.run([args.container_tool, "kill", "--signal", "KILL", args.container_name], check=True)
    subprocess.run([args.container_tool, "start", args.container_name], check=True)
    deadline = time.monotonic() + 60
    while True:
        try:
            if call("GET", "/health")[0] == 200:
                break
        except (OSError, http.client.HTTPException):
            pass
        if time.monotonic() > deadline:
            raise AssertionError("service did not become healthy")
        time.sleep(0.01)
    status, result, elapsed = call("POST", "/plans", {"day": args.day, "slots": 1000}, args.key)
    assert status == 201, (status, result)
    assert len(result["plan"]["upgrades"]) == 300, result
    print(f"Restart-cold non-empty plan: {elapsed:.3f}s; 300 upgrades")
    assert elapsed < 1, elapsed
    print("PASS restart-cold non-empty planning deadline")


if __name__ == "__main__":
    main()
