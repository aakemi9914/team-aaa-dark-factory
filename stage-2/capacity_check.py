#!/usr/bin/env python3
"""Synthetic capacity fixture from the documented stage-2 volume limits."""
import tempfile
import sys
import time
from pathlib import Path
from service import Store, dumps


def main():
    with tempfile.TemporaryDirectory(prefix="exposure-capacity-") as directory:
        s = Store(str(Path(directory) / "state.sqlite3"))
        reset = {"teams": [{"team_id": f"t{i}", "token": f"team{i}"} for i in range(20)],
                 "deployments": [{"deployment_id": f"d{i:03}", "team_id": f"t{i % 20}", "criticality": i % 5 + 1, "windows": list(range(7))} for i in range(300)],
                 "feed_token": "feed", "scanner_token": "scanner", "ops_token": "ops"}
        s.request("POST", "/_test/reset", {}, dumps(reset).encode())
        # Build max-volume fixture directly. Timed calls below use public dispatch.
        s.execute("BEGIN")
        for p in range(100):
            package = f"p{p:03}"
            for release in range((3000 if p == 0 else 0) if '--concentrated' in sys.argv else 30):
                s.execute("INSERT INTO releases VALUES (?,?,?,?,?)", ("plain", package, f"1.{release}.0", dumps([[1, release, 0]]), 0))
            if '--concentrated' in sys.argv and p != 0:
                continue
            for a in range((600 if p == 0 else 0) if '--concentrated' in sys.argv else 6):
                s.execute("INSERT INTO advisories VALUES (?,?,?,?,?,?,?,NULL)", (f"A{p:03}-{a}", "plain", package, dumps([{"introduced": None, "fixed": f"1.{a % 6 + 1}.0"}]), 70 + a % 6, 100, 0))
        for d in range(300):
            for p in range(1 if '--concentrated' in sys.argv else 30):
                package = f"p{p:03}"
                s.execute("INSERT INTO packages VALUES (?,?,?,?,?)", (f"d{d:03}", "plain", package, "1.0.0", dumps([[1, 0, 0]])))
                for a in range((600 if p == 0 else 0) if '--concentrated' in sys.argv else 6):
                    s.execute("INSERT INTO exposures VALUES (?,?,?,?)", (f"d{d:03}", f"A{p:03}-{a}", 0, 30))
        s.execute("COMMIT")
        if '--http' in sys.argv:
            import concurrent.futures
            import threading
            import http.client
            import json
            from service import Server, Handler
            server = Server(("127.0.0.1", 0), Handler)
            server.store = s
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            barrier = threading.Barrier(50)
            def read_summary(_):
                barrier.wait(timeout=10)
                start = time.perf_counter()
                connection = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=10)
                try:
                    connection.request("GET", "/summary", headers={"Authorization": "Bearer ops"})
                    response = connection.getresponse()
                    result = json.loads(response.read())
                    assert response.status == 200
                finally:
                    connection.close()
                return time.perf_counter() - start, result
            try:
                with concurrent.futures.ThreadPoolExecutor(max_workers=50) as pool:
                    readings = list(pool.map(read_summary, range(50)))
                assert all(result == readings[0][1] for _, result in readings)
                expected_count = 180000 if '--concentrated' in sys.argv else 54000
                assert readings[0][1]["open_exposures"] == expected_count
                maximum = max(elapsed for elapsed, _ in readings)
                print(f"50 concurrent cold HTTP summaries: max {maximum:.3f}s; exposures {expected_count}; range {sorted(round(e,3) for e,_ in readings)}")
                assert maximum < 1, maximum
                connection = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=10)
                start = time.perf_counter()
                connection.request("POST", "/plans", dumps({"day": 30, "slots": 1000}),
                                   {"Authorization": "Bearer ops", "Idempotency-Key": "http-plan"})
                response = connection.getresponse()
                result = json.loads(response.read())
                elapsed = time.perf_counter() - start
                connection.close()
                assert response.status == 201, result
                assert len(result["plan"]["upgrades"]) == (300 if '--concentrated' in sys.argv else 1000)
                print(f"Cold HTTP plan: {elapsed:.3f}s; upgrades {len(result['plan']['upgrades'])}")
                assert elapsed < 1, elapsed
            finally:
                server.shutdown()
                server.server_close()
                thread.join()
        cases = [("GET", "/summary", "ops", None), ("GET", "/exposures?limit=500", "ops", None),
                 ("POST", "/plans", "ops", {"day": 31, "slots": 1000}),
                 ("POST", "/deployments/d000/scans", "scanner", {"day": 31, "packages": []})]
        for method, path, token, body in cases:
            start = time.perf_counter()
            status, response = s.request(method, path, {"Authorization": "Bearer " + token, "Idempotency-Key": path}, dumps(body).encode())
            elapsed = time.perf_counter() - start
            assert status in (200, 201), (status, response)
            if path == "/plans":
                assert len(response["plan"]["upgrades"]) == (300 if '--concentrated' in sys.argv else 1000)
            print(f"{method} {path}: {elapsed:.3f}s")
            assert elapsed < 1, (path, elapsed)
        s.db.close()
        population = 180000 if '--concentrated' in sys.argv else 54000
        package_count, installed_count = (1, 300) if '--concentrated' in sys.argv else (100, 9000)
        print(f"PASS: capacity fixture 20 teams, 300 deployments, {package_count} packages, 3000 releases, 600 advisories, {installed_count} installed packages, {population} exposures")


if __name__ == "__main__":
    main()
