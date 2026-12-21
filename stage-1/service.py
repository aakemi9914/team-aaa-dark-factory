#!/usr/bin/env python3
"""Exposure HTTP API. Only the Python standard library is required."""
import bisect
import collections
import functools
import hashlib
import json
import os
import re
import sqlite3
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

ID = re.compile(r"[A-Za-z0-9_.:-]{1,64}\Z", re.ASCII)
PACKAGE = re.compile(r"[a-z0-9][a-z0-9-]{0,63}\Z", re.ASCII)
VERSION = re.compile(r"(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\Z", re.ASCII)
# TEXT affinity prevents SQLite's signed-64-bit numeric limit from rounding days.
# Converters recover Python's arbitrary-precision integers on every read.
sqlite3.register_adapter(int, str)
sqlite3.register_converter("DAYTEXT", lambda value: int(value))
SCHEMA = """
CREATE TABLE meta (key TEXT PRIMARY KEY, value DAYTEXT NOT NULL);
CREATE TABLE callers (caller TEXT PRIMARY KEY, token TEXT UNIQUE NOT NULL);
CREATE TABLE used_tokens (token TEXT PRIMARY KEY);
CREATE TABLE deployments (deployment_id TEXT PRIMARY KEY, team_id TEXT NOT NULL, criticality INTEGER NOT NULL, windows TEXT NOT NULL, last_scan_day DAYTEXT);
CREATE INDEX deployment_team ON deployments(team_id);
CREATE TABLE releases (package TEXT NOT NULL, version TEXT NOT NULL, day DAYTEXT NOT NULL, PRIMARY KEY(package,version));
CREATE TABLE advisories (advisory_id TEXT PRIMARY KEY, package TEXT NOT NULL, ranges TEXT NOT NULL, severity INTEGER NOT NULL, likelihood INTEGER NOT NULL, published_day DAYTEXT NOT NULL, exploited_day DAYTEXT);
CREATE INDEX advisory_package ON advisories(package);
CREATE TABLE packages (deployment_id TEXT NOT NULL, package TEXT NOT NULL, version TEXT NOT NULL, PRIMARY KEY(deployment_id,package));
CREATE INDEX package_deployment ON packages(package,deployment_id);
CREATE TABLE exposures (deployment_id TEXT NOT NULL, advisory_id TEXT NOT NULL, opened_day DAYTEXT NOT NULL, fix_by DAYTEXT NOT NULL, PRIMARY KEY(deployment_id,advisory_id));
CREATE TABLE plans (day DAYTEXT PRIMARY KEY, body TEXT NOT NULL);
CREATE TABLE retries (caller TEXT NOT NULL, key TEXT NOT NULL, path TEXT NOT NULL, body TEXT NOT NULL, status INTEGER NOT NULL, response TEXT NOT NULL, PRIMARY KEY(caller,key));
CREATE TABLE events (sequence INTEGER PRIMARY KEY, path TEXT NOT NULL, body TEXT NOT NULL);
"""


def dumps(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def same_json(left, right):
    # Python equality conflates True, 1 and 1.0, but JSON response types are exact.
    # Canonical serialization ignores object member order, not scalar types or arrays.
    return dumps(left) == dumps(right)


class Error(Exception):
    def __init__(self, status, code, message=None):
        self.status = status
        self.body = {"error": {"code": code, "message": message or code.replace("_", " ")}}


def require(ok):
    if not ok:
        raise Error(422, "validation_failed")


def obj(value, required, optional=()):
    require(type(value) is dict and set(required) <= value.keys() and value.keys() <= set(required) | set(optional))


def integer(value, low=0, high=None):
    require(type(value) is int and value >= low and (high is None or value <= high))


def text(value, pattern=None):
    require(type(value) is str and bool(value) and (pattern is None or pattern.fullmatch(value) is not None))


@functools.lru_cache(maxsize=10000)
def ver(value):
    return tuple(map(int, value.split(".")))


def version(value):
    text(value, VERSION)


def windows(value):
    require(type(value) is list and len(value) > 0)
    for day in value:
        integer(day, 0, 6)
    require(len(set(value)) == len(value))


@functools.lru_cache(maxsize=10000)
def ranges(value):
    return [(ver(r["introduced"]) if r["introduced"] else None,
             ver(r["fixed"]) if r["fixed"] else None) for r in json.loads(value)]


@functools.lru_cache(maxsize=100000)
def affected(v, rs):
    v = ver(v)
    return any((start is None or v >= start) and (end is None or v < end) for start, end in ranges(rs))


def connection(path):
    db = sqlite3.connect(path, isolation_level=None, check_same_thread=False, detect_types=sqlite3.PARSE_DECLTYPES)
    db.row_factory = sqlite3.Row
    return db


class Store:
    def __init__(self, path):
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        self.db = connection(path)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=FULL")
        self.lock = threading.RLock()
        self.summary_cache = None
        if not self.db.execute("SELECT name FROM sqlite_master WHERE name='meta'").fetchone():
            self.db.executescript(SCHEMA)
            self.db.execute("INSERT INTO meta VALUES ('day',0)")

    def one(self, sql, args=()):
        return self.db.execute(sql, args).fetchone()

    def all(self, sql, args=()):
        return self.db.execute(sql, args).fetchall()

    def execute(self, sql, args=()):
        return self.db.execute(sql, args)

    def day(self):
        return self.one("SELECT value FROM meta WHERE key='day'")[0]

    def deployment(self, name):
        d = dict(self.one("SELECT * FROM deployments WHERE deployment_id=?", (name,)))
        d["windows"] = json.loads(d["windows"])
        d["packages"] = [dict(p) for p in self.all("SELECT package,version FROM packages WHERE deployment_id=? ORDER BY package", (name,))]
        return d

    def advisory(self, name):
        a = dict(self.one("SELECT * FROM advisories WHERE advisory_id=?", (name,)))
        a["ranges"] = json.loads(a["ranges"])
        return a

    def reconcile(self, deployment, advisory, day):
        p = self.one("SELECT version FROM packages WHERE deployment_id=? AND package=?", (deployment, advisory["package"]))
        if p and affected(p[0], advisory["ranges"]):
            severity = advisory["severity"]
            delay = 7 if severity >= 90 else 30 if severity >= 70 else 90 if severity >= 40 else 180
            self.execute("INSERT OR IGNORE INTO exposures VALUES (?,?,?,?)", (deployment, advisory["advisory_id"], day, day + delay))
        else:
            self.execute("DELETE FROM exposures WHERE deployment_id=? AND advisory_id=?", (deployment, advisory["advisory_id"]))

    def exposure_rows(self, where="", args=(), limit=None):
        sql = """SELECT e.*,a.package,a.ranges,a.severity,a.exploited_day,d.team_id,d.criticality,d.windows,p.version
        FROM exposures e JOIN advisories a USING(advisory_id) JOIN deployments d USING(deployment_id)
        JOIN packages p ON p.deployment_id=e.deployment_id AND p.package=a.package"""
        if where:
            sql += " WHERE " + where
        sql += " ORDER BY e.deployment_id,e.advisory_id"
        if limit is not None:
            sql += " LIMIT ?"
            args = (*args, limit)
        return self.all(sql, args)

    @staticmethod
    def weight(e, day):
        return e["criticality"] * e["severity"] * (10 if e["exploited_day"] is not None and e["exploited_day"] <= day else 1) * (5 if day > e["fix_by"] else 1)

    def reset(self, b):
        obj(b, ("teams", "deployments", "feed_token", "scanner_token", "ops_token"))
        require(type(b["teams"]) is list and type(b["deployments"]) is list)
        teams, deployments, tokens = set(), set(), set()
        for role in ("feed", "scanner", "ops"):
            token = b[role + "_token"]
            text(token)
            require(token not in tokens)
            tokens.add(token)
        for t in b["teams"]:
            obj(t, ("team_id", "token"))
            text(t["team_id"], ID)
            text(t["token"])
            require(t["team_id"] not in teams and t["token"] not in tokens)
            teams.add(t["team_id"])
            tokens.add(t["token"])
        for d in b["deployments"]:
            obj(d, ("deployment_id", "team_id", "criticality", "windows"))
            text(d["deployment_id"], ID)
            text(d["team_id"], ID)
            require(d["deployment_id"] not in deployments and d["team_id"] in teams)
            deployments.add(d["deployment_id"])
            integer(d["criticality"], 1, 5)
            windows(d["windows"])
        for table in ("meta", "callers", "used_tokens", "deployments", "releases", "advisories", "packages", "exposures", "plans", "retries", "events"):
            self.execute("DELETE FROM " + table)
        self.execute("INSERT INTO meta VALUES ('day',0)")
        for role in ("feed", "scanner", "ops"):
            self.execute("INSERT INTO callers VALUES (?,?)", (role, b[role + "_token"]))
        for t in b["teams"]:
            self.execute("INSERT INTO callers VALUES (?,?)", ("team:" + t["team_id"], t["token"]))
        self.db.executemany("INSERT INTO used_tokens VALUES (?)", [(t,) for t in tokens])
        for d in b["deployments"]:
            self.execute("INSERT INTO deployments VALUES (?,?,?,?,NULL)", (d["deployment_id"], d["team_id"], d["criticality"], dumps(d["windows"])))

    def export(self):
        tables = {}
        for row in self.all("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name"):
            tables[row[0]] = [dict(r) for r in self.all('SELECT * FROM "' + row[0] + '" ORDER BY rowid')]
        payload = {"format": "exposure-stage-1-v1", "tables": tables}
        return {**payload, "sha256": hashlib.sha256(dumps(payload).encode()).hexdigest()}

    def export_bytes(self):
        """Encode the HTTP snapshot once, retaining the exact v1 checksum and rows.

        Exposures dominate a full fleet snapshot. SQLite can encode their ASCII IDs
        and exact decimal day lexemes without allocating/converting 180,000 Python
        rows. Other tables still use the canonical encoder (including Unicode tokens).
        """
        tables = []
        for row in self.all("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name"):
            table = row[0]
            if table == "exposures":
                data = self.one("""SELECT json_group_array(json_object(
                    'advisory_id',advisory_id,'deployment_id',deployment_id,
                    'fix_by',json(fix_by),'opened_day',json(opened_day)))
                    FROM (SELECT * FROM exposures ORDER BY rowid)""")[0].encode("ascii")
            else:
                data = dumps([dict(r) for r in self.all('SELECT * FROM "' + table + '" ORDER BY rowid')]).encode()
            tables.append(dumps(table).encode() + b":" + data)
        encoded_tables = b'"tables":{' + b",".join(tables) + b"}"
        prefix = b'{"format":"exposure-stage-1-v1",'
        checksum = hashlib.sha256(prefix + encoded_tables + b"}").hexdigest().encode()
        return prefix + b'"sha256":"' + checksum + b'",' + encoded_tables + b"}"

    def restore(self, b):
        obj(b, ("format", "tables", "sha256"))
        require(b["format"] == "exposure-stage-1-v1" and type(b["tables"]) is dict)
        payload = {"format": b["format"], "tables": b["tables"]}
        require(b["sha256"] == hashlib.sha256(dumps(payload).encode()).hexdigest())
        expected = {r[0] for r in self.all("SELECT name FROM sqlite_master WHERE type='table'")}
        require(set(b["tables"]) == expected)
        # Validate the whole document against an isolated copy before replacing live state.
        temp = connection(":memory:")
        try:
            temp.executescript(SCHEMA)
            temp.execute("BEGIN")
            for table in sorted(expected):
                columns = [r[1] for r in temp.execute('PRAGMA table_info("' + table + '")')]
                require(type(b["tables"][table]) is list)
                def rows():
                    for row in b["tables"][table]:
                        obj(row, columns)
                        require(all(value is None or type(value) in (str, int) for value in row.values()))
                        yield tuple(row[c] for c in columns)
                temp.executemany('INSERT INTO "' + table + '" VALUES (' + ','.join('?' for _ in columns) + ')', rows())
            self.validate_snapshot(b["tables"])
            # Only validated, isolated state can reach the live database.
            for table in sorted(expected):
                self.execute('DELETE FROM "' + table + '"')
                columns = [r[1] for r in temp.execute('PRAGMA table_info("' + table + '")')]
                self.db.executemany('INSERT INTO "' + table + '" VALUES (' + ','.join('?' for _ in columns) + ')', [tuple(r) for r in temp.execute('SELECT * FROM "' + table + '"')])
        except (sqlite3.Error, TypeError, ValueError, KeyError, IndexError, OverflowError):
            raise Error(422, "validation_failed")
        finally:
            temp.close()

    def snapshot_request(self, path, encoded):
        text(path)
        text(encoded)
        if path in ("/releases", "/advisories", "/tokens", "/plans"):
            route = path[1:]
            name = None
        else:
            match = re.fullmatch(r"/(advisories|deployments)/([^/]+)/(exploited|scans|changes)", path)
            require(match is not None)
            name, route = match[2], match[3]
            text(name, ID)
            require((match[1] == "advisories") == (route == "exploited"))
        body = self.body(encoded.encode())
        self.validate(route, body)
        require(dumps(body) == encoded)
        return route, name, body

    def validate_snapshot(self, t):
        """Validate raw values, not SQLite-coerced values, before restoring any live row."""
        require(len(t["meta"]) == 1 and t["meta"][0]["key"] == "day")
        now = t["meta"][0]["value"]
        integer(now)

        def day(value):
            integer(value, 0, now)

        def decoded(value):
            text(value)
            return self.body(value.encode())

        callers = {}
        for c in t["callers"]:
            text(c["caller"])
            text(c["token"])
            if c["caller"] not in ("feed", "scanner", "ops"):
                require(c["caller"].startswith("team:"))
                text(c["caller"][5:], ID)
            callers[c["caller"]] = c["token"]
        if not callers:
            # Export before the first reset is also legitimate.
            require(now == 0 and all(not rows for table, rows in t.items() if table != "meta"))
            return
        require({"feed", "scanner", "ops"} <= callers.keys())
        used = set()
        for u in t["used_tokens"]:
            text(u["token"])
            used.add(u["token"])
        require(set(callers.values()) <= used)
        deployments = {}
        for d in t["deployments"]:
            text(d["deployment_id"], ID)
            text(d["team_id"], ID)
            require("team:" + d["team_id"] in callers)
            integer(d["criticality"], 1, 5)
            windows(decoded(d["windows"]))
            if d["last_scan_day"] is not None:
                day(d["last_scan_day"])
            deployments[d["deployment_id"]] = d
        releases = {}
        for r in t["releases"]:
            self.validate("releases", r)
            day(r["day"])
            releases[r["package"], r["version"]] = r["day"]
        advisories, by_package = {}, {}
        for a in t["advisories"]:
            self.validate("advisories", {"advisory_id": a["advisory_id"], "package": a["package"], "ranges": decoded(a["ranges"]), "severity": a["severity"], "likelihood": a["likelihood"], "day": a["published_day"]})
            day(a["published_day"])
            if a["exploited_day"] is not None:
                integer(a["exploited_day"], a["published_day"], now)
            advisories[a["advisory_id"]] = a
            by_package.setdefault(a["package"], []).append(a)
        packages = {}
        for p in t["packages"]:
            text(p["deployment_id"], ID)
            text(p["package"], PACKAGE)
            version(p["version"])
            require(p["deployment_id"] in deployments and (p["package"], p["version"]) in releases)
            scan_day = deployments[p["deployment_id"]]["last_scan_day"]
            require(scan_day is not None and releases[p["package"], p["version"]] <= scan_day)
            packages[p["deployment_id"], p["package"]] = p["version"]
        exposures = set()
        for e in t["exposures"]:
            text(e["deployment_id"], ID)
            text(e["advisory_id"], ID)
            require(e["deployment_id"] in deployments and e["advisory_id"] in advisories)
            a = advisories[e["advisory_id"]]
            version_now = packages.get((e["deployment_id"], a["package"]))
            require(version_now is not None and affected(version_now, a["ranges"]))
            integer(e["opened_day"], a["published_day"], now)
            scan_day = deployments[e["deployment_id"]]["last_scan_day"]
            require(scan_day is not None and e["opened_day"] <= max(scan_day, a["published_day"]))
            integer(e["fix_by"])
            severity = a["severity"]
            delay = 7 if severity >= 90 else 30 if severity >= 70 else 90 if severity >= 40 else 180
            require(e["fix_by"] == e["opened_day"] + delay)
            exposures.add((e["deployment_id"], e["advisory_id"]))
        expected = {(deployment, a["advisory_id"]) for (deployment, package), v in packages.items() for a in by_package.get(package, ()) if affected(v, a["ranges"])}
        require(exposures == expected)
        for p in t["plans"]:
            day(p["day"])
            plan = decoded(p["body"])
            obj(plan, ("day", "slots", "upgrades"))
            self.validate("plans", {"day": plan["day"], "slots": plan["slots"]})
            require(plan["day"] == p["day"] and type(plan["upgrades"]) is list and len(plan["upgrades"]) <= plan["slots"])
            seen = set()
            for upgrade in plan["upgrades"]:
                obj(upgrade, ("deployment_id", "package", "version"))
                text(upgrade["deployment_id"], ID)
                text(upgrade["package"], PACKAGE)
                version(upgrade["version"])
                require(upgrade["deployment_id"] in deployments)
                release_day = releases.get((upgrade["package"], upgrade["version"]))
                require(release_day is not None and release_day <= p["day"])
                pair = upgrade["deployment_id"], upgrade["package"]
                require(pair not in seen)
                seen.add(pair)
        last_day, sequence = 0, 0
        for event in t["events"]:
            integer(event["sequence"], sequence + 1)
            sequence = event["sequence"]
            route, name, body = self.snapshot_request(event["path"], event["body"])
            integer(body["day"], last_day, now)
            last_day = body["day"]
            if name is not None:
                require(name in (advisories if route == "exploited" else deployments))
        require(last_day == now)
        for r in t["retries"]:
            require(r["caller"] in callers)
            text(r["key"])
            require(len(r["key"]) <= 200)
            route, name, body = self.snapshot_request(r["path"], r["body"])
            if name is not None:
                require(name in (advisories if route == "exploited" else deployments))
            expected_caller = "feed" if route in ("releases", "advisories", "exploited") else "scanner" if route == "scans" else "ops"
            require(r["caller"] == expected_caller)
            integer(r["status"])
            response = decoded(r["response"])
            if r["status"] in (200, 201):
                field = {"releases": "release", "advisories": "advisory", "exploited": "advisory", "scans": "deployment", "changes": "deployment", "tokens": "token", "plans": "plan"}[route]
                obj(response, (field,))
                value = response[field]
                require(type(value) is dict)
                require(r["status"] == (201 if route in ("releases", "advisories", "plans") else 200))
                if field == "release":
                    self.validate("releases", value)
                    require(same_json(value, body) and (value["package"], value["version"]) in releases)
                elif field == "advisory":
                    obj(value, ("advisory_id", "package", "ranges", "severity", "likelihood", "published_day", "exploited_day"))
                    self.validate("advisories", {**{k: value[k] for k in ("advisory_id", "package", "ranges", "severity", "likelihood")}, "day": value["published_day"]})
                    require(value["advisory_id"] in advisories)
                    day(value["published_day"])
                    if route == "advisories":
                        require(value["exploited_day"] is None and value["published_day"] == body["day"])
                    else:
                        require(value["advisory_id"] == name and same_json(value["exploited_day"], body["day"]))
                elif field == "deployment":
                    obj(value, ("deployment_id", "team_id", "criticality", "windows", "packages", "last_scan_day"))
                    require(value["deployment_id"] == name and value["team_id"] == deployments[name]["team_id"])
                    integer(value["criticality"], 1, 5)
                    windows(value["windows"])
                    self.validate("scans", {"day": body["day"], "packages": value["packages"]})
                    if value["last_scan_day"] is None:
                        require(not value["packages"])
                    else:
                        integer(value["last_scan_day"], 0, body["day"])
                    for package in value["packages"]:
                        require((package["package"], package["version"]) in releases)
                    if route == "scans":
                        require(value["packages"] == sorted(body["packages"], key=lambda p: p["package"]) and value["last_scan_day"] == body["day"])
                    else:
                        require(all(value[k] == body[k] for k in ("criticality", "windows") if k in body))
                elif field == "token":
                    require(same_json(value, {k: v for k, v in body.items() if k != "token"}))
                elif field == "plan":
                    require(same_json(value, next((decoded(p["body"]) for p in t["plans"] if p["day"] == body["day"]), None)))
            else:
                require(r["status"] in (404, 409))
                obj(response, ("error",))
                obj(response["error"], ("code", "message"))
                text(response["error"]["code"])
                text(response["error"]["message"])
        self.validate_retry_history(t, deployments, releases, advisories, callers, used)

    def validate_retry_history(self, t, deployments, releases, advisories, callers, used):
        """Join successful retry records to the accepted event history, in linear time.

        Reset values overwritten before their first observable response are unknowable in
        v1 exports. Infer only those initial fields; never substitute today's deployment
        values for an earlier scan/change response.
        """
        allocated = {json.loads(r["body"])["token"] for r in t["retries"]
                     if r["path"] == "/tokens" and r["status"] == 200}
        used_before = used - allocated
        require(len(used_before) == len(callers))
        states = {name: {"deployment_id": name, "team_id": d["team_id"],
                         "criticality": None, "windows": None, "packages": [], "last_scan_day": None}
                  for name, d in deployments.items()}
        seen_releases, seen_advisories, seen_plans, new_tokens, latest_tokens = {}, {}, set(), set(), {}
        decoded_responses = {r["response"]: json.loads(r["response"]) for r in t["retries"]}
        decoded_requests = {}
        plan_map = {p["day"]: json.loads(p["body"]) for p in t["plans"]}
        events = iter(t["events"])
        last_day = 0
        active = {name: {} for name in states}
        package_members, package_advisories = collections.defaultdict(set), collections.defaultdict(dict)
        package_versions = collections.defaultdict(dict)
        range_keys = {}

        def reconcile(name, advisory_id, advisory, day):
            installed = package_versions[name].get(advisory["package"])
            installed = next((p["version"] for p in states[name]["packages"]
                              if p["package"] == advisory["package"]), None)
            if installed is not None and affected(installed, range_keys[advisory_id]):
                severity = advisory["severity"]
                delay = 7 if severity >= 90 else 30 if severity >= 70 else 90 if severity >= 40 else 180
                active[name].setdefault(advisory_id, (day, day + delay))
            else:
                active[name].pop(advisory_id, None)

        plan_eligibility = None

        def eligible_groups():
            # Eligibility does not depend on plan day, risk or mutable windows.
            # Reuse only until a release, publication or scan changes its inputs.
            nonlocal plan_eligibility
            if plan_eligibility is not None:
                return plan_eligibility
            eligible = collections.defaultdict(set)
            release_versions = collections.defaultdict(list)
            for package, version in seen_releases:
                release_versions[package].append(ver(version))
            for versions in release_versions.values():
                versions.sort()
            eligibility_cache = {}
            for name, state in states.items():
                installed = {p["package"]: p["version"] for p in state["packages"]}
                groups = collections.defaultdict(list)
                for advisory_id in active[name]:
                    groups[seen_advisories[advisory_id]["package"]].append(advisory_id)
                for package, advisory_ids in groups.items():
                    signature = (package, installed[package], tuple(sorted(advisory_ids)))
                    if signature not in eligibility_cache:
                        versions = release_versions[package]
                        first_new = bisect.bisect_right(versions, ver(installed[package]))
                        can_close = False
                        for advisory_id in advisory_ids:
                            intervals = sorted((bisect.bisect_left(versions, start) if start else 0,
                                                bisect.bisect_left(versions, end) if end else len(versions))
                                               for start, end in ranges(range_keys[advisory_id]))
                            cursor = first_new
                            for left, right in intervals:
                                if left > cursor:
                                    break
                                cursor = max(cursor, right)
                            if cursor < len(versions):
                                can_close = True
                                break
                        eligibility_cache[signature] = can_close
                    if eligibility_cache[signature]:
                        eligible[name].add(package)
            plan_eligibility = eligible
            return eligible

        def validate_plan(plan):
            day, slots = plan["day"], plan["slots"]
            # Shape/type validation already enforces an empty upgrade list here.
            # With no capacity there is no eligibility/fill obligation to inspect.
            if slots == 0:
                return
            selected = {(u["deployment_id"], u["package"]): u for u in plan["upgrades"]}
            selected_packages = collections.defaultdict(set)
            for name, package in selected:
                selected_packages[name].add(package)
            eligible = eligible_groups()
            for name, state in states.items():
                values = state["windows"]
                # A deployment with inventory has had a scan response, so its
                # historical windows are known even if reset fields were overwritten.
                allowed = values is not None and day % 7 in values
                require(not selected_packages[name] or allowed)
                require(len(selected) == slots or not allowed or not (eligible[name] - selected_packages[name]))
            for pair, upgrade in selected.items():
                name, package = pair
                require(package in eligible[name] and (package, upgrade["version"]) in seen_releases)
                current = next(p["version"] for p in states[name]["packages"] if p["package"] == package)
                require(ver(upgrade["version"]) > ver(current))
                require(any(seen_advisories[a]["package"] == package and
                            not affected(upgrade["version"], range_keys[a])
                            for a in active[name]))

        for retry in t["retries"]:
            identity = retry["path"], retry["body"]
            if identity not in decoded_requests:
                decoded_requests[identity] = self.snapshot_request(*identity)
            response = decoded_responses[retry["response"]]
            route, name, body = decoded_requests[identity]
            day = body["day"]
            code = None
            if day < last_day:
                code = "stale_time"
            elif route == "releases" and (body["package"], body["version"]) in seen_releases:
                code = "already_released"
            elif route == "advisories" and body["advisory_id"] in seen_advisories:
                code = "already_exists"
            elif route == "exploited":
                require(name in seen_advisories)
                if seen_advisories[name]["exploited_day"] is not None:
                    code = "already_exploited"
            elif route == "scans" and any((p["package"], p["version"]) not in seen_releases for p in body["packages"]):
                code = "unknown_release"
            elif route == "tokens":
                target = body.get("role") or "team:" + body["team_id"]
                if target not in callers:
                    code = "not_found"
                elif body["token"] in used_before:
                    code = "token_taken"
            elif route == "plans" and day in seen_plans:
                code = "already_planned"
            if code is not None:
                error = Error(404 if code == "not_found" else 409, code)
                require(retry["status"] == error.status and same_json(response, error.body))
                continue
            require(retry["status"] in (200, 201))
            event = next(events, None)
            require(event is not None and (event["path"], event["body"]) == identity)
            last_day = day
            if route in ("releases", "advisories", "scans"):
                plan_eligibility = None
            if route == "releases":
                pair = body["package"], body["version"]
                require(pair not in seen_releases)
                seen_releases[pair] = day
                expected = {"release": body}
            elif route in ("advisories", "exploited"):
                if route == "advisories":
                    name = body["advisory_id"]
                    require(name not in seen_advisories)
                    seen_advisories[name] = {k: v for k, v in body.items() if k != "day"}
                    seen_advisories[name].update(published_day=day, exploited_day=None)
                    range_keys[name] = dumps(body["ranges"])
                    package = body["package"]
                    package_advisories[package][name] = seen_advisories[name]
                    for deployment in package_members[package]:
                        reconcile(deployment, name, seen_advisories[name], day)
                else:
                    require(name in seen_advisories and seen_advisories[name]["exploited_day"] is None)
                    seen_advisories[name]["exploited_day"] = day
                expected = {"advisory": seen_advisories[name]}
            elif route in ("scans", "changes"):
                state = states[name]
                if route == "scans":
                    require(all((p["package"], p["version"]) in seen_releases for p in body["packages"]))
                    old_packages = {p["package"] for p in state["packages"]}
                    for package in old_packages:
                        package_members[package].discard(name)
                    state.update(packages=sorted(body["packages"], key=lambda p: p["package"]), last_scan_day=day)
                    package_versions[name] = {p["package"]: p["version"] for p in state["packages"]}
                    new_packages = {p["package"] for p in state["packages"]}
                    for package in new_packages:
                        package_members[package].add(name)
                    for package in old_packages | new_packages:
                        for advisory_id, advisory in package_advisories[package].items():
                            reconcile(name, advisory_id, advisory, day)
                else:
                    state.update({k: body[k] for k in ("criticality", "windows") if k in body})
                for field in ("criticality", "windows"):
                    if state[field] is None:
                        state[field] = response["deployment"][field]
                expected = {"deployment": state}
            elif route == "tokens":
                target = body.get("role") or "team:" + body["team_id"]
                require(target in callers and body["token"] in used and body["token"] not in new_tokens)
                new_tokens.add(body["token"])
                used_before.add(body["token"])
                latest_tokens[target] = body["token"]
                expected = {"token": {k: v for k, v in body.items() if k != "token"}}
            else:
                require(day not in seen_plans and day in plan_map)
                seen_plans.add(day)
                require(all(same_json(plan_map[day][k], body[k]) for k in ("day", "slots")))
                validate_plan(plan_map[day])
                expected = {"plan": plan_map[day]}
            require(same_json(response, expected))
        require(next(events, None) is None)
        expected_exposures = {(name, advisory): dates for name, opened in active.items() for advisory, dates in opened.items()}
        require(expected_exposures == {(e["deployment_id"], e["advisory_id"]): (e["opened_day"], e["fix_by"]) for e in t["exposures"]})
        require(seen_releases == releases and seen_plans == set(plan_map))
        require(set(seen_advisories) == set(advisories))
        for name, a in advisories.items():
            require(same_json(seen_advisories[name], {**a, "ranges": json.loads(a["ranges"])}))
        installed = collections.defaultdict(list)
        for p in t["packages"]:
            installed[p["deployment_id"]].append({"package": p["package"], "version": p["version"]})
        for name, state in states.items():
            current = {**deployments[name], "windows": json.loads(deployments[name]["windows"]),
                       "packages": sorted(installed[name], key=lambda p: p["package"])}
            for field in ("criticality", "windows"):
                if state[field] is None:
                    state[field] = current[field]
            require(same_json(state, current))
        require(all(callers[target] == token for target, token in latest_tokens.items()))
        require(len(used - new_tokens) == len(callers))
        require(all(token not in new_tokens for target, token in callers.items() if target not in latest_tokens))

    def validate(self, route, b):
        if route == "tokens":
            obj(b, ("day", "token"), ("role", "team_id"))
            require(("role" in b) != ("team_id" in b))
            text(b["token"])
            if "role" in b:
                require(type(b["role"]) is str and b["role"] in ("feed", "scanner"))
            else:
                text(b["team_id"], ID)
        elif route == "releases":
            obj(b, ("package", "version", "day"))
            text(b["package"], PACKAGE)
            version(b["version"])
        elif route == "advisories":
            obj(b, ("advisory_id", "package", "ranges", "severity", "likelihood", "day"))
            text(b["advisory_id"], ID)
            text(b["package"], PACKAGE)
            integer(b["severity"], 0, 100)
            integer(b["likelihood"], 0, 1000)
            require(type(b["ranges"]) is list and 1 <= len(b["ranges"]) <= 10)
            for r in b["ranges"]:
                obj(r, ("introduced", "fixed"))
                for v in r.values():
                    if v is not None:
                        version(v)
                require(r["introduced"] is None or r["fixed"] is None or ver(r["introduced"]) < ver(r["fixed"]))
        elif route == "exploited":
            obj(b, ("day",))
        elif route == "scans":
            obj(b, ("day", "packages"))
            require(type(b["packages"]) is list)
            seen = set()
            for p in b["packages"]:
                obj(p, ("package", "version"))
                text(p["package"], PACKAGE)
                version(p["version"])
                require(p["package"] not in seen)
                seen.add(p["package"])
        elif route == "changes":
            obj(b, ("day",), ("criticality", "windows"))
            require("criticality" in b or "windows" in b)
            if "criticality" in b:
                integer(b["criticality"], 1, 5)
            if "windows" in b:
                windows(b["windows"])
        elif route == "plans":
            obj(b, ("day", "slots"))
            integer(b["slots"], 0, 1000)
        integer(b["day"])

    def mutate(self, route, name, b):
        day = b["day"]
        if day < self.day():
            raise Error(409, "stale_time")
        if route == "tokens":
            caller = b.get("role") or "team:" + b["team_id"]
            if not self.one("SELECT 1 FROM callers WHERE caller=?", (caller,)):
                raise Error(404, "not_found")
            if self.one("SELECT 1 FROM used_tokens WHERE token=?", (b["token"],)):
                raise Error(409, "token_taken")
            self.execute("INSERT INTO used_tokens VALUES (?)", (b["token"],))
            self.execute("UPDATE callers SET token=? WHERE caller=?", (b["token"], caller))
            result = {"token": {k: b[k] for k in ("role", "team_id", "day") if k in b}}
        elif route == "releases":
            if self.one("SELECT 1 FROM releases WHERE package=? AND version=?", (b["package"], b["version"])):
                raise Error(409, "already_released")
            self.execute("INSERT INTO releases VALUES (?,?,?)", (b["package"], b["version"], day))
            return 201, {"release": b}
        elif route == "advisories":
            name = b["advisory_id"]
            if self.one("SELECT 1 FROM advisories WHERE advisory_id=?", (name,)):
                raise Error(409, "already_exists")
            self.execute("INSERT INTO advisories VALUES (?,?,?,?,?,?,NULL)", (name, b["package"], dumps(b["ranges"]), b["severity"], b["likelihood"], day))
            a = self.one("SELECT * FROM advisories WHERE advisory_id=?", (name,))
            for d in self.all("SELECT deployment_id FROM packages WHERE package=?", (b["package"],)):
                self.reconcile(d[0], a, day)
            return 201, {"advisory": self.advisory(name)}
        elif route == "exploited":
            if self.one("SELECT exploited_day FROM advisories WHERE advisory_id=?", (name,))[0] is not None:
                raise Error(409, "already_exploited")
            self.execute("UPDATE advisories SET exploited_day=? WHERE advisory_id=?", (day, name))
            result = {"advisory": self.advisory(name)}
        elif route == "scans":
            for p in b["packages"]:
                if not self.one("SELECT 1 FROM releases WHERE package=? AND version=?", (p["package"], p["version"])):
                    raise Error(409, "unknown_release")
            old = {p[0] for p in self.all("SELECT package FROM packages WHERE deployment_id=?", (name,))}
            self.execute("DELETE FROM packages WHERE deployment_id=?", (name,))
            for p in b["packages"]:
                self.execute("INSERT INTO packages VALUES (?,?,?)", (name, p["package"], p["version"]))
                old.add(p["package"])
            self.execute("UPDATE deployments SET last_scan_day=? WHERE deployment_id=?", (day, name))
            for package in old:
                for a in self.all("SELECT * FROM advisories WHERE package=?", (package,)):
                    self.reconcile(name, a, day)
            result = {"deployment": self.deployment(name)}
        elif route == "changes":
            for field in ("criticality", "windows"):
                if field in b:
                    self.execute("UPDATE deployments SET " + field + "=? WHERE deployment_id=?", (dumps(b[field]) if field == "windows" else b[field], name))
            result = {"deployment": self.deployment(name)}
        elif route == "plans":
            if self.one("SELECT 1 FROM plans WHERE day=?", (day,)):
                raise Error(409, "already_planned")
            plan = {"day": day, "slots": b["slots"], "upgrades": self.plan(day, b["slots"])}
            self.execute("INSERT INTO plans VALUES (?,?)", (day, dumps(plan)))
            return 201, {"plan": plan}
        return 200, result

    def plan(self, day, slots):
        if not slots:
            return []
        groups = {}
        advisory_map = {a["advisory_id"]: a for a in self.all("SELECT * FROM advisories")}
        deployment_map = {d["deployment_id"]: d for d in self.all("SELECT deployment_id,criticality,windows FROM deployments") if day % 7 in json.loads(d["windows"])}
        installed = {(p[0], p[1]): p[2] for p in self.all("SELECT deployment_id,package,version FROM packages")}
        # Batch compact exposure tuples per deployment rather than allocating 180k
        # SQLite rows and converting arbitrary-precision dates one by one in Python.
        # Canonical nonnegative day TEXT compares exactly by length, then text.
        exposure_groups = self.all("""SELECT deployment_id,
            json_group_array(json_array(advisory_id,
                length(fix_by) < length(?) OR (length(fix_by) = length(?) AND fix_by < ?)))
            FROM exposures GROUP BY deployment_id""", (str(day),) * 3)
        for deployment, encoded in exposure_groups:
            d = deployment_map.get(deployment)
            if d is None:
                continue
            for advisory_id, overdue in json.loads(encoded):
                a = advisory_map[advisory_id]
                weight = d["criticality"] * a["severity"] * (10 if a["exploited_day"] is not None else 1) * (5 if overdue else 1)
                groups.setdefault((deployment, a["package"]), []).append((advisory_id, weight))
        releases, advisories, candidates, choices = {}, {}, [], {}
        for (deployment, package), es in groups.items():
            current = installed[deployment, package]
            criticality = deployment_map[deployment]["criticality"]
            signature = (package, current, tuple((a, w // criticality) for a, w in es))
            if signature in choices:
                best = choices[signature]
                if best:
                    score = (best[0][0] * criticality, best[0][1] * criticality, best[0][2])
                    candidates.append((score, deployment, package, best[1]))
                continue
            if package not in releases:
                releases[package] = sorted((r[0] for r in self.all("SELECT version FROM releases WHERE package=?", (package,))), key=ver)
                versions = [ver(v) for v in releases[package]]
                advisories[package] = []
                for a in self.all("SELECT * FROM advisories WHERE package=?", (package,)):
                    # Map each advisory's union of ranges to disjoint release-index intervals.
                    intervals = sorted((bisect.bisect_left(versions, start) if start else 0,
                                        bisect.bisect_left(versions, end) if end else len(versions))
                                       for start, end in ranges(a["ranges"]))
                    merged = []
                    for left, right in intervals:
                        if left == right:
                            continue
                        if merged and left <= merged[-1][1]:
                            merged[-1] = (merged[-1][0], max(right, merged[-1][1]))
                        else:
                            merged.append((left, right))
                    advisories[package].append((a, merged))
            best = None
            existing = dict(es)
            size = len(releases[package])
            net_delta, closed_delta, count_delta = [0] * (size + 1), [0] * (size + 1), [0] * (size + 1)
            for a, intervals in advisories[package]:
                weight = existing.get(a["advisory_id"])
                net = weight // criticality if weight is not None else a["severity"] * (10 if a["exploited_day"] is not None else 1)
                for left, right in intervals:
                    net_delta[left] -= net
                    net_delta[right] += net
                    if weight is not None:
                        closed_delta[left] -= weight // criticality
                        closed_delta[right] += weight // criticality
                        count_delta[left] -= 1
                        count_delta[right] += 1
            net = closed = sum(w // criticality for _, w in es)
            count = len(existing)
            for index, v in enumerate(releases[package]):
                net += net_delta[index]
                closed += closed_delta[index]
                count += count_delta[index]
                # Even zero-severity exposures must be closed when capacity remains.
                if ver(v) <= ver(current) or not count:
                    continue
                score = (net, closed, count)
                if best is None or score > best[0]:
                    best = (score, v)
            choices[signature] = best
            if best:
                score = (best[0][0] * criticality, best[0][1] * criticality, best[0][2])
                candidates.append((score, deployment, package, best[1]))
        candidates.sort(key=lambda c: (-c[0][0], -c[0][1], -c[0][2], c[1], c[2]))
        return [{"deployment_id": d, "package": p, "version": v} for _, d, p, v in candidates[:slots]]

    def request(self, method, target, headers, raw, encoded_export=False):
        with self.lock:
            self.execute("BEGIN IMMEDIATE")
            try:
                result = self.dispatch(method, target, headers, raw, encoded_export)
                self.execute("COMMIT")
                return result
            except Error as e:
                self.execute("ROLLBACK")
                return e.status, e.body
            except Exception:
                self.execute("ROLLBACK")
                raise

    @staticmethod
    def body(raw):
        try:
            def pairs(items):
                result = {}
                for k, v in items:
                    require(k not in result)
                    result[k] = v
                return result
            return json.loads(raw, object_pairs_hook=pairs, parse_constant=lambda _: require(False))
        except (ValueError, UnicodeError, RecursionError):
            raise Error(422, "validation_failed")

    def dispatch(self, method, target, headers, raw, encoded_export=False):
        url = urlsplit(target)
        path = unquote(url.path)
        if method == "GET" and path == "/health":
            return 200, {"status": "ok"}
        if path.startswith("/_test/"):
            if method == "POST" and path == "/_test/reset":
                self.reset(self.body(raw))
                return 204, None
            if method == "GET" and path == "/_test/export":
                return 200, self.export_bytes() if encoded_export else self.export()
            if method == "POST" and path == "/_test/import":
                self.restore(self.body(raw))
                return 204, None
            raise Error(404, "not_found")
        authorization = headers.get("Authorization", "")
        caller = self.one("SELECT caller FROM callers WHERE token=?", (authorization[7:] if authorization.startswith("Bearer ") else "",))
        if caller is None:
            raise Error(401, "unauthenticated")
        caller = caller[0]
        role = "team" if caller.startswith("team:") else caller
        route, name, allowed = None, None, ()
        if method == "POST" and path in ("/releases", "/advisories", "/tokens", "/plans"):
            route = path[1:]
            allowed = ("feed",) if route in ("releases", "advisories") else ("ops",)
        elif (m := re.fullmatch(r"/advisories/([^/]+)(/exploited)?", path)):
            name = m[1]
            if method == "POST" and m[2]:
                route, allowed = "exploited", ("feed",)
            elif method == "GET" and not m[2]:
                route, allowed = "advisory", ("ops",)
        elif (m := re.fullmatch(r"/deployments/([^/]+)(/(scans|changes))?", path)):
            name = m[1]
            if method == "GET" and not m[2]:
                route, allowed = "deployment", ("team", "ops")
            elif method == "POST" and m[3] in ("scans", "changes"):
                route = m[3]
                allowed = ("scanner",) if route == "scans" else ("ops",)
        elif method == "GET" and path in ("/exposures", "/summary"):
            route = path[1:]
            allowed = ("team", "ops") if route == "exposures" else ("ops",)
        if route is None:
            raise Error(404, "not_found")
        if role not in allowed:
            raise Error(403, "forbidden")
        if name is not None:
            if route in ("advisory", "exploited"):
                found = self.one("SELECT 1 FROM advisories WHERE advisory_id=?", (name,))
            else:
                found = self.one("SELECT team_id FROM deployments WHERE deployment_id=?", (name,))
                if found and role == "team" and found[0] != caller[5:]:
                    found = None
            if not found:
                raise Error(404, "not_found")
        if method == "POST":
            b = self.body(raw)
            self.validate(route, b)
            key = headers.get("Idempotency-Key")
            require(type(key) is str and 1 <= len(key) <= 200)
            canonical = dumps(b)
            previous = self.one("SELECT * FROM retries WHERE caller=? AND key=?", (caller, key))
            if previous:
                if previous["path"] != path or previous["body"] != canonical:
                    raise Error(409, "idempotency_key_reuse")
                return previous["status"], json.loads(previous["response"])
            self.execute("SAVEPOINT mutation")
            try:
                status, response = self.mutate(route, name, b)
                self.execute("UPDATE meta SET value=? WHERE key='day'", (b["day"],))
                self.execute("INSERT INTO events(path,body) VALUES (?,?)", (path, canonical))
            except Error as e:
                self.execute("ROLLBACK TO mutation")
                status, response = e.status, e.body
            self.execute("RELEASE mutation")
            self.execute("INSERT INTO retries VALUES (?,?,?,?,?,?)", (caller, key, path, canonical, status, dumps(response)))
            return status, response
        if route == "deployment":
            return 200, {"deployment": self.deployment(name)}
        if route == "advisory":
            return 200, {"advisory": self.advisory(name)}
        day = self.day()
        if route == "summary":
            # total_changes also invalidates on reset/import and failed-write rollbacks.
            # Sharing a read-only result prevents concurrent readers repeating a fleet scan.
            generation = self.db.total_changes
            if self.summary_cache is None or self.summary_cache[0] != generation:
                # Canonical nonnegative decimal days compare by length, then text.
                # Aggregate in SQLite to avoid per-row Python/GIL work under read bursts.
                result = self.one("""SELECT COUNT(*), COALESCE(SUM(overdue),0), COALESCE(SUM(exploited),0),
                    COALESCE(SUM(criticality * severity * (1 + 9 * exploited) * (1 + 4 * overdue)),0)
                    FROM (SELECT d.criticality,a.severity,(a.exploited_day IS NOT NULL) AS exploited,
                    (length(e.fix_by) < length(?) OR (length(e.fix_by) = length(?) AND e.fix_by < ?)) AS overdue
                    FROM exposures e JOIN advisories a USING(advisory_id) JOIN deployments d USING(deployment_id))""", (str(day),) * 3)
                response = dict(zip(("open_exposures", "overdue", "exploited_open", "risk"), result))
                response["day"] = day
                self.summary_cache = generation, response
            return 200, self.summary_cache[1]
        if route == "exposures":
            query = parse_qs(url.query, keep_blank_values=True)
            require(query.keys() <= {"deployment_id", "limit", "after"} and all(len(v) == 1 for v in query.values()))
            deployment = query.get("deployment_id", [None])[0]
            if deployment is not None:
                found = self.one("SELECT team_id FROM deployments WHERE deployment_id=?", (deployment,))
                if not found or role == "team" and found[0] != caller[5:]:
                    raise Error(404, "not_found")
            limit = query.get("limit", ["100"])[0]
            require(re.fullmatch(r"[0-9]+", limit, re.ASCII) is not None)
            try:
                limit = int(limit)
            except ValueError:
                raise Error(422, "validation_failed")
            integer(limit, 1, 500)
            after = query.get("after", [None])[0]
            if after is not None:
                after = after.split("/")
                require(len(after) == 2 and all(ID.fullmatch(s) for s in after))
                after = tuple(after)
            filters, args = [], []
            if role == "team":
                filters.append("d.team_id=?")
                args.append(caller[5:])
            if deployment is not None:
                filters.append("e.deployment_id=?")
                args.append(deployment)
            if after:
                filters.append("(e.deployment_id,e.advisory_id)>(?,?)")
                args.extend(after)
            result = []
            for e in self.exposure_rows(" AND ".join(filters), tuple(args), limit + 1):
                result.append({**{k: e[k] for k in ("deployment_id", "advisory_id", "package", "version", "opened_day", "fix_by")},
                               "exploited": e["exploited_day"] is not None, "overdue": day > e["fix_by"]})
                if len(result) > limit:
                    break
            return 200, {"exposures": result[:limit], "has_more": len(result) > limit}
        raise Error(404, "not_found")


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.handle_request()

    def do_POST(self):
        self.handle_request()

    def handle_request(self):
        try:
            length = self.headers.get("Content-Length", "0")
            try:
                length = int(length)
                require(length >= 0)
            except ValueError:
                raise Error(422, "validation_failed")
            raw = self.rfile.read(length)
            status, body = self.server.store.request(self.command, self.path, self.headers, raw, encoded_export=True)
        except Error as e:
            status, body = e.status, e.body
        except Exception:
            import traceback
            traceback.print_exc()
            status, body = 500, {"error": {"code": "internal_error", "message": "internal error"}}
        data = body if type(body) is bytes else dumps(body).encode() if body is not None else b""
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        try:
            self.wfile.write(data)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def log_message(self, fmt, *args):
        pass


class Server(ThreadingHTTPServer):
    request_queue_size = 128
    daemon_threads = True


if __name__ == "__main__":
    store = Store(os.environ.get("STATE_PATH", "/data/exposure.sqlite3"))
    server = Server(("0.0.0.0", int(os.environ.get("PORT", "8080"))), Handler)
    server.store = store
    server.serve_forever()
