#!/usr/bin/env python3
"""Builder's independent, specification-derived HTTP checks; no external dependencies."""
import concurrent.futures
import copy
import itertools
import hashlib
import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import time
import urllib.error
import urllib.request

ROOT = Path(__file__).resolve().parent
RESET = {
    "teams": [{"team_id": "t1", "token": "team1"}, {"team_id": "t2", "token": "team2"}],
    "deployments": [{"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": list(range(7))},
                    {"deployment_id": "d2", "team_id": "t2", "criticality": 5, "windows": [1]}],
    "feed_token": "feed", "scanner_token": "scanner", "ops_token": "ops"
}


class Client:
    def __init__(self, port):
        self.base = f"http://127.0.0.1:{port}"
        self.keys = itertools.count()
        self.count = 0

    def call(self, path, body=None, token=None, key=True, status=200, code=None, method=None):
        data = json.dumps(body).encode() if body is not None else None
        headers = {"Content-Type": "application/json"}
        if token:
            headers["Authorization"] = "Bearer " + token
        if key is True:
            key = "k" + str(next(self.keys))
        if key:
            headers["Idempotency-Key"] = key
        req = urllib.request.Request(self.base + path, data=data, headers=headers, method=method or ("POST" if data is not None else "GET"))
        try:
            response = urllib.request.urlopen(req, timeout=5)
        except urllib.error.HTTPError as e:
            response = e
        with response:
            raw = response.read()
            result = json.loads(raw) if raw else None
            assert response.status == status, (path, body, response.status, result, status)
            if code:
                assert result["error"]["code"] == code, (path, result, code)
            self.count += 1
            return result


def main():
    with tempfile.TemporaryDirectory(prefix="exposure-own-check-") as directory:
        sock = socket.socket()
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
        sock.close()
        c = Client(port)
        log = open(Path(directory) / "server.log", "w+")
        process = None

        def start():
            p = subprocess.Popen(["python3", str(ROOT / "service.py")], env={**os.environ, "PORT": str(port), "STATE_PATH": str(Path(directory) / "state.sqlite3")}, stdout=log, stderr=log)
            for _ in range(100):
                try:
                    c.call("/health")
                    return p
                except (OSError, AssertionError):
                    if p.poll() is not None:
                        break
                    time.sleep(.02)
            raise AssertionError("service failed to start")

        try:
            process = start()
            c.call("/_test/import", c.call("/_test/export"), status=204)
            c.call("/_test/reset", RESET, status=204)
            bad = copy.deepcopy(RESET)
            bad["teams"][0]["extra"] = True
            c.call("/_test/reset", bad, status=422, code="validation_failed")
            c.call("/summary", token="ops")
            c.call("/deployments/missing/changes", {}, status=401, code="unauthenticated")
            c.call("/deployments/missing/changes", {}, "feed", status=403, code="forbidden")
            c.call("/deployments/missing/changes", {}, "ops", status=404, code="not_found")
            c.call("/deployments/d2", token="team1", status=404, code="not_found")
            for invalid in ["01.0.0", "1.0", "1.0.0-beta", "1.0.0\n", "١.0.0", "1000000000.0.0"]:
                c.call("/releases", {"package": "lib", "version": invalid, "day": 0}, "feed", status=422)
            c.call("/releases", {"package": "lib", "version": "1.0.0", "day": True}, "feed", status=422)
            release = {"package": "lib", "version": "1.0.0", "day": 0}
            c.call("/releases", release, "feed", key=False, status=422)
            first = c.call("/releases", release, "feed", key="release", status=201)
            assert c.call("/releases", release, "feed", key="release", status=201) == first
            c.call("/releases", {**release, "version": "1.1.0"}, "feed", key="release", status=409, code="idempotency_key_reuse")
            for v in ["1.9.0", "1.10.0", "2.0.0"]:
                c.call("/releases", {**release, "version": v}, "feed", status=201)
            c.call("/deployments/d1/scans", {"packages": [{"package": "lib", "version": "1.0.0"}], "day": 1}, "scanner")
            advisory = {"advisory_id": "A1", "package": "lib", "ranges": [{"introduced": None, "fixed": "1.10.0"}], "severity": 95, "likelihood": 600, "day": 2}
            c.call("/advisories", advisory, "feed", status=201)
            exposure = c.call("/exposures", token="team1")["exposures"][0]
            assert (exposure["opened_day"], exposure["fix_by"]) == (2, 9)
            c.call("/deployments/d1/scans", {"packages": [{"package": "lib", "version": "1.9.0"}], "day": 3}, "scanner")
            e = c.call("/exposures?limit=1&after=d0/A0", token="ops")["exposures"][0]
            assert e["opened_day"] == 2 and e["version"] == "1.9.0"
            c.call("/exposures?after=bad", token="ops", status=422)
            c.call("/exposures?limit=501", token="ops", status=422)
            c.call("/exposures?deployment_id=d2", token="team1", status=404)
            c.call("/advisories/A1/exploited", {"day": 4}, "feed")
            c.call("/deployments/d1/changes", {"day": 10, "criticality": 5}, "ops")
            summary = c.call("/summary", token="ops")
            assert summary == {"day": 10, "open_exposures": 1, "overdue": 1, "exploited_open": 1, "risk": 23750}, summary
            plan = c.call("/plans", {"day": 10, "slots": 2}, "ops", key="plan", status=201)
            assert plan["plan"]["upgrades"] == [{"deployment_id": "d1", "ecosystem": "plain", "package": "lib", "version": "1.10.0"}], plan
            assert c.call("/deployments/d1", token="ops")["deployment"]["packages"][0]["version"] == "1.9.0"
            c.call("/plans", {"day": 10, "slots": 1}, "ops", status=409, code="already_planned")
            c.call("/deployments/d1/scans", {"day": 10, "packages": [{"package": "lib", "version": "1.10.0"}]}, "scanner")
            assert c.call("/summary", token="ops")["open_exposures"] == 0
            c.call("/deployments/d1/scans", {"day": 11, "packages": [{"package": "lib", "version": "1.0.0"}]}, "scanner")
            e = c.call("/exposures", token="ops")["exposures"][0]
            assert e["opened_day"] == 11 and e["fix_by"] == 18
            # Refusals are cached, including unknown releases and stale-time errors.
            scan = {"day": 12, "packages": [{"package": "lib", "version": "3.0.0"}]}
            failure = c.call("/deployments/d1/scans", scan, "scanner", key="failed-scan", status=409, code="unknown_release")
            c.call("/releases", {**release, "version": "3.0.0", "day": 13}, "feed", status=201)
            assert c.call("/deployments/d1/scans", scan, "scanner", key="failed-scan", status=409) == failure
            assert c.call("/releases", release, "feed", key="release", status=201) == first
            c.call("/tokens", {"role": "feed", "token": "newfeed", "day": 13}, "ops")
            c.call("/releases", release, "feed", key="release", status=401)
            assert c.call("/releases", release, "newfeed", key="release", status=201) == first
            c.call("/tokens", {"team_id": "t1", "token": "feed", "day": 13}, "ops", status=409, code="token_taken")
            c.call("/tokens", {"role": "ops", "token": "newops", "day": 13}, "ops", status=422)
            c.call("/deployments/d1/scans", {"day": 13, "packages": [{"package": "lib", "version": "1.0.0"}, {"package": "lib", "version": "1.9.0"}]}, "scanner", status=422)
            # Concurrent exact retry must be one mutation and all identical responses.
            concurrent_release = {"package": "lib", "version": "4.0.0", "day": 14}
            with concurrent.futures.ThreadPoolExecutor(max_workers=50) as pool:
                results = list(pool.map(lambda _: c.call("/releases", concurrent_release, "newfeed", key="parallel", status=201), range(50)))
            assert all(r == results[0] for r in results)
            # Preserve genuinely historical responses after later scans, settings and tokens.
            old_change = c.call("/deployments/d1/changes", {"day": 14, "windows": [0, 2, 4]}, "ops", key="old-change")
            old_scan_body = {"day": 14, "packages": [{"package": "lib", "version": "1.0.0"}]}
            old_scan = c.call("/deployments/d1/scans", old_scan_body, "scanner", key="old-scan")
            c.call("/deployments/d1/changes", {"day": 14, "criticality": 2, "windows": list(range(7))}, "ops")
            c.call("/deployments/d1/scans", old_scan_body, "scanner", key="same-body-later-scan")
            c.call("/deployments/d1/changes", {"day": 14, "criticality": 5}, "ops")
            c.call("/tokens", {"day": 14, "team_id": "t1", "token": "team1-new"}, "ops")
            c.call("/tokens", {"day": 14, "team_id": "t1", "token": "team1-newer"}, "ops")
            exported = c.call("/_test/export")
            summary = c.call("/summary", token="ops")
            # Kill without allowing a shutdown handler, then confirm durable successes/refusals.
            process.kill()
            process.wait()
            process = start()
            assert c.call("/summary", token="ops") == summary
            assert c.call("/releases", concurrent_release, "newfeed", key="parallel", status=201) == results[0]
            assert c.call("/deployments/d1/scans", scan, "scanner", key="failed-scan", status=409) == failure
            broken = copy.deepcopy(exported)
            broken["tables"]["meta"][0]["value"] = 999
            c.call("/_test/import", broken, status=422)
            assert c.call("/summary", token="ops") == summary
            c.call("/_test/reset", RESET, status=204)
            assert c.call("/summary", token="ops") == {"day": 0, "open_exposures": 0, "overdue": 0, "exploited_open": 0, "risk": 0}
            c.call("/_test/import", exported, status=204)
            assert c.call("/_test/export") == exported
            assert c.call("/deployments/d1/changes", {"day": 14, "windows": [0, 2, 4]}, "ops", key="old-change") == old_change
            assert c.call("/deployments/d1/scans", old_scan_body, "scanner", key="old-scan") == old_scan
            assert c.call("/summary", token="ops") == summary
            assert c.call("/releases", release, "newfeed", key="release", status=201) == first
            # Days are not limited to SQLite's signed 64-bit integer range.
            huge = 10 ** 30
            c.call("/deployments/d1/scans", {"day": huge, "packages": []}, "scanner")
            c.call("/deployments/d1/scans", {"day": huge + 1, "packages": [{"package": "lib", "version": "1.0.0"}]}, "scanner")
            assert c.call("/exposures", token="ops")["exposures"][0]["fix_by"] == huge + 8
            assert c.call("/summary", token="ops")["day"] == huge + 1
            huge_export = c.call("/_test/export")
            c.call("/_test/import", huge_export, status=204)
            assert c.call("/summary", token="ops")["day"] == huge + 1
            # Summary caches invalidate on time-only changes; huge days retain exact boundaries.
            c.call("/deployments/d1/changes", {"day": huge + 8, "criticality": 5}, "ops")
            on_deadline = c.call("/summary", token="ops")
            assert on_deadline["overdue"] == 0 and on_deadline["risk"] == 4750, on_deadline
            c.call("/deployments/d1/changes", {"day": huge + 9, "criticality": 5}, "ops")
            after_deadline = c.call("/summary", token="ops")
            assert after_deadline["overdue"] == 1 and after_deadline["risk"] == 23750, after_deadline
            # Restoring an older valid snapshot also invalidates a populated summary cache.
            c.call("/_test/import", huge_export, status=204)
            assert c.call("/summary", token="ops")["overdue"] == 0
            # Snapshots remain portable to a different, previously empty state database.
            from service import Store, dumps
            fresh = Store(str(Path(directory) / "fresh.sqlite3"))
            assert fresh.request("POST", "/_test/import", {}, dumps(huge_export).encode())[0] == 204
            assert fresh.request("GET", "/_test/export", {}, b"")[1] == huge_export
            fresh.db.close()
            # An attacker can recompute the checksum: validate semantics, not just bytes.
            def reject_snapshot(change):
                altered = copy.deepcopy(huge_export)
                change(altered["tables"])
                payload = {k: v for k, v in altered.items() if k != "sha256"}
                encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
                altered["sha256"] = hashlib.sha256(encoded.encode()).hexdigest()
                c.call("/_test/import", altered, status=422, code="validation_failed")
                assert c.call("/_test/export") == huge_export

            changes = [
                lambda t: t["meta"][0].update(value=-1),
                lambda t: t["meta"][0].update(value=str(huge + 1)),
                lambda t: t["deployments"][0].update(criticality=999),
                lambda t: t["deployments"][0].update(criticality=True),
                lambda t: t["deployments"][0].update(team_id="missing-team"),
                lambda t: t["deployments"][0].update(windows="[0,0]"),
                lambda t: t["deployments"][0].update(last_scan_day=huge + 5),
                lambda t: t["releases"][0].update(version="01.0.0"),
                lambda t: t["packages"][0].update(version="999.0.0"),
                lambda t: t["advisories"][0].update(severity=101),
                lambda t: t["advisories"][0].update(ranges="not JSON"),
                lambda t: t["exposures"][0].update(fix_by=0),
                lambda t: t["exposures"].clear(),
                lambda t: t["callers"][0].update(token="not-in-used-tokens"),
                lambda t: t["retries"][0].update(response="not JSON"),
                lambda t: t["events"][0].update(body="{}"),
            ]
            def alter_retry(tables, path, change, key=None):
                retry = next(r for r in tables["retries"] if r["path"] == path and (key is None or r["key"] == key))
                response = json.loads(retry["response"])
                change(response)
                retry["response"] = dumps(response)

            changes.extend([
                lambda t: alter_retry(t, "/advisories", lambda r: r["advisory"].update(severity=99)),
                lambda t: alter_retry(t, "/advisories", lambda r: r["advisory"].update(likelihood=1)),
                lambda t: alter_retry(t, "/advisories/A1/exploited", lambda r: r["advisory"].update(severity=99)),
                lambda t: alter_retry(t, "/deployments/d1/scans", lambda r: r["deployment"].update(criticality=4), "old-scan"),
                lambda t: alter_retry(t, "/deployments/d1/changes", lambda r: r["deployment"].update(packages=[]), "old-change"),
                lambda t: alter_retry(t, "/deployments/d1/changes", lambda r: r["deployment"].update(last_scan_day=None), "old-change"),
                lambda t: alter_retry(t, "/tokens", lambda r: r["token"].update(day=12)),
                lambda t: alter_retry(t, "/deployments/d1/scans", lambda r: r["error"].update(code="already_planned", message="already planned"), "failed-scan"),
                lambda t: t["releases"][0].update(day=1),
                lambda t: t["events"].pop(),
                lambda t: t["retries"].pop(),
                lambda t: t["plans"][0].update(body=dumps({**json.loads(t["plans"][0]["body"]), "slots": 999})),
            ])
            for change in changes:
                reject_snapshot(change)
            # Python's True == 1 and 1.0 == 1 must not weaken JSON integer contracts.
            c.call("/_test/reset", RESET, status=204)
            c.call("/releases", {"day": 1, "package": "lib", "version": "1.0.0"}, "feed", status=201)
            c.call("/advisories", {**advisory, "day": 1, "severity": 1}, "feed", status=201)
            c.call("/advisories/A1/exploited", {"day": 1}, "feed")
            c.call("/deployments/d1/scans", {"day": 1, "packages": [{"package": "lib", "version": "1.0.0"}]}, "scanner")
            c.call("/deployments/d1/changes", {"day": 1, "criticality": 1}, "ops")
            c.call("/tokens", {"day": 1, "role": "scanner", "token": "scanner-new"}, "ops")
            c.call("/plans", {"day": 1, "slots": 1}, "ops", status=201)
            huge_export = c.call("/_test/export")
            c.call("/_test/import", huge_export, status=204)
            type_changes = 0
            for path, field, member in [
                    ("/releases", "release", "day"),
                    ("/advisories", "advisory", "published_day"),
                    ("/advisories/A1/exploited", "advisory", "exploited_day"),
                    ("/deployments/d1/scans", "deployment", "last_scan_day"),
                    ("/deployments/d1/changes", "deployment", "criticality"),
                    ("/tokens", "token", "day"),
                    ("/plans", "plan", "day"),
                    ("/plans", "plan", "slots")]:
                for wrong in (True, 1.0):
                    reject_snapshot(lambda t: alter_retry(t, path, lambda r: r[field].update({member: wrong})))
                    type_changes += 1
            history_changes = 0
            c.call("/_test/reset", RESET, status=204)
            for v in ("1.0.0", "1.1.0", "2.0.0"):
                c.call("/releases", {"day": 0, "package": "lib", "version": v}, "feed", status=201)
            c.call("/advisories", {**advisory, "day": 0, "severity": 90}, "feed", status=201)
            scan_body = {"day": 1, "packages": [{"package": "lib", "version": "1.0.0"}]}
            c.call("/deployments/d1/scans", scan_body, "scanner")
            huge_export = c.call("/_test/export")
            reject_snapshot(lambda t: t["exposures"][0].update(opened_day=0, fix_by=7))
            history_changes += 1
            c.call("/deployments/d1/scans", {**scan_body, "day": 2}, "scanner")
            huge_export = c.call("/_test/export")
            reject_snapshot(lambda t: t["exposures"][0].update(opened_day=2, fix_by=9))
            history_changes += 1
            c.call("/plans", {"day": 2, "slots": 1}, "ops", status=201)
            huge_export = c.call("/_test/export")

            def alter_plan(t, change):
                plan = json.loads(t["plans"][0]["body"])
                change(plan)
                t["plans"][0]["body"] = dumps(plan)
                alter_retry(t, "/plans", lambda r: r.update(plan=plan))

            for change in [
                    lambda p: p["upgrades"][0].update(version="1.0.0"),
                    lambda p: p["upgrades"][0].update(version="1.1.0"),
                    lambda p: p["upgrades"][0].update(deployment_id="d2"),
                    lambda p: p.update(upgrades=[])]:
                reject_snapshot(lambda t: alter_plan(t, change))
                history_changes += 1
            # Historical windows and inventory, not today's, govern a saved plan.
            c.call("/deployments/d1/scans", {"day": 2, "packages": []}, "scanner")
            c.call("/deployments/d1/changes", {"day": 2, "windows": [0]}, "ops")
            huge_export = c.call("/_test/export")
            c.call("/_test/import", huge_export, status=204)
            # Reopening after closure starts a genuinely new immutable deadline.
            c.call("/deployments/d1/scans", {**scan_body, "day": 3}, "scanner")
            # d1 is outside its historical window on day3, even though it runs lib.
            c.call("/plans", {"day": 3, "slots": 1}, "ops", status=201)
            huge_export = c.call("/_test/export")

            def forge_outside_window(t):
                plan = json.loads(t["plans"][1]["body"])
                plan["upgrades"] = [{"deployment_id": "d1", "ecosystem": "plain", "package": "lib", "version": "2.0.0"}]
                t["plans"][1]["body"] = dumps(plan)
                retry = next(r for r in t["retries"] if r["path"] == "/plans" and json.loads(r["body"])["day"] == 3)
                retry["response"] = dumps({"plan": plan})

            reject_snapshot(forge_outside_window)
            history_changes += 1
            huge_export = c.call("/_test/export")
            c.call("/_test/import", huge_export, status=204)
            reject_snapshot(lambda t: t["exposures"][0].update(opened_day=1, fix_by=8))
            history_changes += 1
            # Historical eligibility reuse must invalidate on releases, publication
            # and scans, while windows remain checked afresh at every plan.
            unicode_reset = copy.deepcopy(RESET)
            unicode_reset["teams"][0]["token"] = 'é😀\n"\\'
            c.call("/_test/reset", unicode_reset, status=204)
            c.call("/releases", {"day": 0, "package": "lib", "version": "1.0.0"}, "feed", status=201)
            c.call("/deployments/d1/scans", {**scan_body, "day": 0}, "scanner")

            def history_plan(day, count):
                result = c.call("/plans", {"day": day, "slots": 1}, "ops", status=201)
                assert len(result["plan"]["upgrades"]) == count

            history_plan(0, 0)
            c.call("/advisories", {**advisory, "day": 1, "severity": 90}, "feed", status=201)
            history_plan(1, 0)
            c.call("/releases", {"day": 2, "package": "lib", "version": "2.0.0"}, "feed", status=201)
            history_plan(2, 1)
            c.call("/deployments/d1/scans", {"day": 3, "packages": []}, "scanner")
            history_plan(3, 0)
            c.call("/deployments/d1/scans", {**scan_body, "day": 4}, "scanner")
            history_plan(4, 1)
            c.call("/deployments/d1/changes", {"day": 5, "windows": [0]}, "ops")
            history_plan(5, 0)
            c.call("/advisories/A1/exploited", {"day": 6}, "feed")
            c.call("/deployments/d1/changes", {"day": 6, "windows": list(range(7))}, "ops")
            history_plan(6, 1)
            current = c.call("/_test/export")
            assert current["sha256"] == hashlib.sha256(dumps({k: current[k] for k in ("format", "tables")}).encode()).hexdigest()
            c.call("/_test/import", current, status=204)
            assert c.call("/_test/export") == current
            print(f"PASS: {c.count} HTTP assertions; auth/validation, versions, exposures/deadlines, plan semantics, 50 concurrent retries, forced restart, historical retry transfer, arbitrary-precision days, Unicode export/checksum, eligibility reuse invalidation; {len(changes) + type_changes + history_changes} recomputed-checksum invalid imports rejected atomically ({type_changes} bool/float response mutations, {history_changes} chronology/plan mutations)")
        finally:
            if process is not None:
                process.kill()
                process.wait()
            log.seek(0)
            errors = log.read()
            log.close()
            if errors:
                print(errors)


if __name__ == "__main__":
    main()
