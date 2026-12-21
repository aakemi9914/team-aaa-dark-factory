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
ECOSYSTEMS = ("plain", "wren", "heron", "crane")
NUMBER = r"(?:0|[1-9][0-9]{0,8})"
VERSION = re.compile(NUMBER + r"\." + NUMBER + r"\." + NUMBER + r"\Z", re.ASCII)
WREN = re.compile(r"(" + NUMBER + r"\." + NUMBER + r"\." + NUMBER + r")(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?\Z", re.ASCII)
HERON = re.compile(r"(?:(" + NUMBER + r")!)?(" + NUMBER + r"(?:\." + NUMBER + r"){0,4})(?:(a|b|rc)(" + NUMBER + r")|\.(post|dev)(" + NUMBER + r"))?\Z", re.ASCII)
CRANE = re.compile(r"(?:(" + NUMBER + r"):)?([0-9][0-9A-Za-z.+~]*)(?:-([0-9A-Za-z.+~]+))?\Z", re.ASCII)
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
CREATE TABLE releases (ecosystem TEXT NOT NULL, package TEXT NOT NULL, version TEXT NOT NULL, vkey TEXT NOT NULL, day DAYTEXT NOT NULL, PRIMARY KEY(ecosystem,package,version));
CREATE UNIQUE INDEX release_identity ON releases(ecosystem,package,vkey);
CREATE INDEX release_lookup ON releases(ecosystem,package,vkey,day);
CREATE TABLE advisories (advisory_id TEXT PRIMARY KEY, ecosystem TEXT NOT NULL, package TEXT NOT NULL, ranges TEXT NOT NULL, severity INTEGER NOT NULL, likelihood INTEGER NOT NULL, published_day DAYTEXT NOT NULL, exploited_day DAYTEXT);
CREATE INDEX advisory_package ON advisories(ecosystem,package);
CREATE TABLE packages (deployment_id TEXT NOT NULL, ecosystem TEXT NOT NULL, package TEXT NOT NULL, version TEXT NOT NULL, vkey TEXT NOT NULL, PRIMARY KEY(deployment_id,ecosystem,package));
CREATE INDEX package_deployment ON packages(ecosystem,package,deployment_id);
CREATE TABLE exposures (deployment_id TEXT NOT NULL, advisory_id TEXT NOT NULL, opened_day DAYTEXT NOT NULL, fix_by DAYTEXT NOT NULL, PRIMARY KEY(deployment_id,advisory_id));
CREATE TABLE yanks (ecosystem TEXT NOT NULL, package TEXT NOT NULL, vkey TEXT NOT NULL, version TEXT NOT NULL, day DAYTEXT NOT NULL, PRIMARY KEY(ecosystem,package,vkey));
CREATE TABLE freezes (id INTEGER PRIMARY KEY AUTOINCREMENT, deployment_id TEXT NOT NULL, from_day DAYTEXT NOT NULL, until_day DAYTEXT NOT NULL, day DAYTEXT NOT NULL);
CREATE TABLE plans (day DAYTEXT PRIMARY KEY, body TEXT NOT NULL);
CREATE TABLE legacy_requests (path TEXT NOT NULL, body TEXT NOT NULL, stage2_body TEXT NOT NULL, PRIMARY KEY(path,body));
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
def ver(value, ecosystem="plain"):
    """Return a JSON-comparable canonical key implementing the ecosystem order."""
    if ecosystem == "plain":
        return (tuple(map(int, value.split("."))),)
    if ecosystem == "wren":
        m = WREN.fullmatch(value)
        base = tuple(map(int, m[1].split(".")))
        if m[2] is None:
            return (base, 1, ((0, 0, ""),))
        identifiers = tuple((1, int(p), "") if p.isdigit() else (0, 0, p) for p in m[2].split("."))
        return (base, 0, identifiers)
    if ecosystem == "crane":
        m = CRANE.fullmatch(value)
        return CraneKey((int(m[1] or 0), crane_key(m[2]), crane_key(m[3] or "0")))
    if ecosystem == "heron":
        m = HERON.fullmatch(value)
        release = tuple(map(int, m[2].split(".")))
        release += (0,) * (5 - len(release))
        kind = m[3] or m[5]
        rank = {"dev": 0, "a": 1, "b": 2, "rc": 3, None: 4, "post": 5}[kind]
        return (int(m[1] or 0), release, rank, int(m[4] or m[6] or 0))
    # Canonical keys are also JSON serializable for durable identity lookups.
    # Debian-like runs are padded with empty non-digit and digit runs. Text
    # characters sort as '~', end, letters, '.', '+'; digits compare numerically.
    m = CRANE.fullmatch(value)
    return (int(m[1] or 0), crane_key(m[2]), crane_key(m[3] or "0"))


def crane_key(part):
    runs = re.findall(r"\D+|\d+", part)
    if not runs or runs[0][0].isdigit():
        runs.insert(0, "")
    if runs[-1][0].isdigit():
        runs.append("")
    result = []
    for i in range(0, len(runs), 2):
        nondigits = runs[i]
        digits = runs[i + 1] if i + 1 < len(runs) else ""
        result.append((tuple([-1 if c == "~" else 1 if "A" <= c <= "Z" or "a" <= c <= "z" else 2 if c == "." else 3 for c in nondigits] + [0]), tuple(map(ord, nondigits)), int(digits or 0)))
    return tuple(result)


def decode_ver(value, ecosystem):
    value = json.loads(value)
    if ecosystem == "crane":
        return CraneKey((value[0], decode_part(value[1]), decode_part(value[2])))
    def convert(x):
        return tuple(convert(v) for v in x) if type(x) is list else x
    return convert(value)


def decode_part(value):
    return tuple((tuple(run[0]), tuple(run[1]), run[2]) for run in value)


@functools.total_ordering
class CraneKey:
    def __init__(self, value):
        self.value = value

    def __eq__(self, other):
        return self.value == other.value

    def __lt__(self, other):
        for i in range(max(len(self.value), len(other.value))):
            a = self.value[i] if i < len(self.value) else ((), (), 0)
            b = other.value[i] if i < len(other.value) else ((), (), 0)
            if type(a) is tuple:
                if a[0] != b[0]:
                    return a[0] < b[0]
                if a[1] != b[1]:
                    return a[1] < b[1]
            if a != b:
                return a < b
        return False


def version(value, ecosystem="plain"):
    text(value)
    require(len(value) <= 64 and ecosystem in ECOSYSTEMS)
    pattern = VERSION if ecosystem == "plain" else WREN if ecosystem == "wren" else HERON if ecosystem == "heron" else CRANE
    require(pattern.fullmatch(value) is not None)
    if ecosystem == "wren" and WREN.fullmatch(value)[2]:
        for identifier in WREN.fullmatch(value)[2].split("."):
            if identifier.isdigit():
                require(re.fullmatch(NUMBER, identifier) is not None)
    if ecosystem == "crane":
        require(all(len(run) <= 9 for run in re.findall(r"\d+", value)))
    if ecosystem == "crane":
        m = CRANE.fullmatch(value)
        return dumps((int(m[1] or 0), crane_key(m[2]), crane_key(m[3] or "0")))
    return dumps(ver(value, ecosystem))


def ecosystem(b, optional=True):
    if optional and "ecosystem" not in b:
        b["ecosystem"] = "plain"
    require(b.get("ecosystem") in ECOSYSTEMS)
    return b["ecosystem"]


def windows(value):
    require(type(value) is list and len(value) > 0)
    for day in value:
        integer(day, 0, 6)
    require(len(set(value)) == len(value))


@functools.lru_cache(maxsize=10000)
def ranges(value, ecosystem="plain"):
    return [(ver(r["introduced"], ecosystem) if r["introduced"] else None,
             ver(r["fixed"], ecosystem) if r["fixed"] else None) for r in json.loads(value)]


@functools.lru_cache(maxsize=100000)
def affected(v, rs, ecosystem="plain"):
    v = ver(v, ecosystem)
    return any((start is None or v >= start) and (end is None or v < end) for start, end in ranges(rs, ecosystem))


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
        d["packages"] = [dict(p) for p in self.all("SELECT ecosystem,package,version FROM packages WHERE deployment_id=? ORDER BY ecosystem,package", (name,))]
        return d

    def advisory(self, name):
        a = dict(self.one("SELECT * FROM advisories WHERE advisory_id=?", (name,)))
        a["ranges"] = json.loads(a["ranges"])
        return a

    def reconcile(self, deployment, advisory, day):
        p = self.one("SELECT version FROM packages WHERE deployment_id=? AND ecosystem=? AND package=?", (deployment, advisory["ecosystem"], advisory["package"]))
        if p and affected(p[0], advisory["ranges"], advisory["ecosystem"]):
            severity = advisory["severity"]
            delay = 7 if severity >= 90 else 30 if severity >= 70 else 90 if severity >= 40 else 180
            self.execute("INSERT OR IGNORE INTO exposures VALUES (?,?,?,?)", (deployment, advisory["advisory_id"], day, day + delay))
        else:
            self.execute("DELETE FROM exposures WHERE deployment_id=? AND advisory_id=?", (deployment, advisory["advisory_id"]))

    def exposure_rows(self, where="", args=(), limit=None):
        sql = """SELECT e.*,a.ecosystem,a.package,a.ranges,a.severity,a.exploited_day,d.team_id,d.criticality,d.windows,p.version
        FROM exposures e JOIN advisories a USING(advisory_id) JOIN deployments d USING(deployment_id)
        JOIN packages p ON p.deployment_id=e.deployment_id AND p.ecosystem=a.ecosystem AND p.package=a.package"""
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
        for table in ("meta", "callers", "used_tokens", "deployments", "releases", "advisories", "packages", "exposures", "yanks", "freezes", "plans", "retries", "events", "legacy_requests"):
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
        payload = {"format": "exposure-stage-2-v1", "tables": tables}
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
        prefix = b'{"format":"exposure-stage-2-v1",'
        checksum = hashlib.sha256(prefix + encoded_tables + b"}").hexdigest().encode()
        return prefix + b'"sha256":"' + checksum + b'",' + encoded_tables + b"}"

    def restore(self, b):
        obj(b, ("format", "tables", "sha256"))
        legacy = b["format"] == "exposure-stage-1-v1"
        require((legacy or b["format"] == "exposure-stage-2-v1") and type(b["tables"]) is dict)
        if legacy:
            b = self.upgrade_legacy(b)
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
            self.validate_snapshot(b["tables"], legacy)
            # Only validated, isolated state can reach the live database.
            for table in sorted(expected):
                self.execute('DELETE FROM "' + table + '"')
                columns = [r[1] for r in temp.execute('PRAGMA table_info("' + table + '")')]
                self.db.executemany('INSERT INTO "' + table + '" VALUES (' + ','.join('?' for _ in columns) + ')', [tuple(r) for r in temp.execute('SELECT * FROM "' + table + '"')])
        except (sqlite3.Error, TypeError, ValueError, KeyError, IndexError, OverflowError):
            raise Error(422, "validation_failed")
        finally:
            temp.close()

    def upgrade_legacy(self, document):
        """Add identity/index fields while retaining exact pre-export response shapes."""
        tables = document["tables"]
        for table in ("releases", "advisories", "packages"):
            for row in tables.get(table, []):
                row["ecosystem"] = "plain"
        for table in ("releases", "packages"):
            for row in tables.get(table, []):
                row["vkey"] = version(row["version"])
        tables["yanks"], tables["freezes"], tables["sqlite_sequence"] = [], [], []
        requests = {}
        for row in (*tables["retries"], *tables["events"]):
            path, encoded = row["path"], row["body"]
            body = json.loads(encoded)
            converted = dict(body)
            if path in ("/releases", "/advisories"):
                converted["ecosystem"] = "plain"
            elif path.endswith("/scans"):
                converted["packages"] = [{**p, "ecosystem": "plain"} for p in body["packages"]]
            requests[path, encoded] = dumps(converted)
        tables["legacy_requests"] = [{"path": path, "body": body, "stage2_body": converted} for (path, body), converted in requests.items()]
        payload = {"format": "exposure-stage-2-v1", "tables": tables}
        return {**payload, "sha256": hashlib.sha256(dumps(payload).encode()).hexdigest()}

    def snapshot_request(self, path, encoded, legacy_source=False):
        text(path)
        text(encoded)
        if path in ("/releases", "/advisories", "/tokens", "/plans", "/yanks", "/freezes"):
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
        canonical = body
        legacy = legacy_source
        require(not legacy_source or route not in ("yanks", "freezes"))
        if legacy:
            # Genuine stage-1 requests omitted the implicit plain ecosystem.
            canonical = {k: v for k, v in body.items() if k != "ecosystem"}
            if route == "scans":
                canonical["packages"] = [{k: p[k] for k in ("package", "version")} for p in body["packages"]]
        require(dumps(canonical) == encoded)
        return route, name, body, legacy

    def validate_snapshot(self, t, legacy_source=False):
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
        # A post-takeover stage-2 document still carries its legacy request shapes.
        legacy_pairs = set()
        if legacy_source or t["legacy_requests"]:
            expected_aliases = {(r["path"], r["body"]) for r in t["retries"]} | {(e["path"], e["body"]) for e in t["events"]}
            alias_keys = {(row["path"], row["body"]) for row in t["legacy_requests"]}
            require(alias_keys <= expected_aliases)
            if legacy_source:
                require(alias_keys == expected_aliases)
            converted = {}
            for r in (*t["retries"], *t["events"]):
                if not legacy_source and (r["path"], r["body"]) not in alias_keys:
                    continue
                route, name, body, _ = self.snapshot_request(r["path"], r["body"], True)
                converted[r["path"], r["body"]] = dumps(body)
            for row in t["legacy_requests"]:
                text(row["path"])
                text(row["body"])
                text(row["stage2_body"])
                require(converted[row["path"], row["body"]] == row["stage2_body"])
            legacy_pairs = alias_keys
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
            self.validate("releases", {k: r[k] for k in ("ecosystem", "package", "version", "day")})
            require(r["vkey"] == version(r["version"], r["ecosystem"]))
            day(r["day"])
            releases[r["ecosystem"], r["package"], r["vkey"]] = r["day"]
        advisories, by_package = {}, {}
        for a in t["advisories"]:
            self.validate("advisories", {"advisory_id": a["advisory_id"], "ecosystem": a["ecosystem"], "package": a["package"], "ranges": decoded(a["ranges"]), "severity": a["severity"], "likelihood": a["likelihood"], "day": a["published_day"]})
            day(a["published_day"])
            if a["exploited_day"] is not None:
                integer(a["exploited_day"], a["published_day"], now)
            advisories[a["advisory_id"]] = a
            by_package.setdefault((a["ecosystem"], a["package"]), []).append(a)
        packages = {}
        for p in t["packages"]:
            text(p["deployment_id"], ID)
            ecosystem(p, False)
            text(p["package"], PACKAGE)
            require(p["vkey"] == version(p["version"], p["ecosystem"]))
            identity = p["ecosystem"], p["package"], p["vkey"]
            require(p["deployment_id"] in deployments and identity in releases)
            scan_day = deployments[p["deployment_id"]]["last_scan_day"]
            require(scan_day is not None and releases[identity] <= scan_day)
            packages[p["deployment_id"], p["ecosystem"], p["package"]] = p["version"]
        yanks = {}
        for y in t["yanks"]:
            self.validate("yanks", {k: y[k] for k in ("ecosystem", "package", "version", "day")})
            identity = y["ecosystem"], y["package"], y["vkey"]
            require(y["vkey"] == version(y["version"], y["ecosystem"]) and identity in releases and releases[identity] <= y["day"])
            day(y["day"])
            yanks[identity] = y["day"]
        for f in t["freezes"]:
            text(f["deployment_id"], ID)
            require(f["deployment_id"] in deployments)
            integer(f["id"], 1)
            day(f["day"])
            integer(f["from_day"], f["day"])
            integer(f["until_day"], f["from_day"])
        exposures = set()
        for e in t["exposures"]:
            text(e["deployment_id"], ID)
            text(e["advisory_id"], ID)
            require(e["deployment_id"] in deployments and e["advisory_id"] in advisories)
            a = advisories[e["advisory_id"]]
            version_now = packages.get((e["deployment_id"], a["ecosystem"], a["package"]))
            require(version_now is not None and affected(version_now, a["ranges"], a["ecosystem"]))
            integer(e["opened_day"], a["published_day"], now)
            scan_day = deployments[e["deployment_id"]]["last_scan_day"]
            require(scan_day is not None and e["opened_day"] <= max(scan_day, a["published_day"]))
            integer(e["fix_by"])
            severity = a["severity"]
            delay = 7 if severity >= 90 else 30 if severity >= 70 else 90 if severity >= 40 else 180
            require(e["fix_by"] == e["opened_day"] + delay)
            exposures.add((e["deployment_id"], e["advisory_id"]))
        expected = {(deployment, a["advisory_id"]) for (deployment, eco, package), v in packages.items() for a in by_package.get((eco, package), ()) if affected(v, a["ranges"], eco)}
        require(exposures == expected)
        for p in t["plans"]:
            day(p["day"])
            plan = decoded(p["body"])
            obj(plan, ("day", "slots", "upgrades"))
            self.validate("plans", {"day": plan["day"], "slots": plan["slots"]})
            require(plan["day"] == p["day"] and type(plan["upgrades"]) is list)
            # Plans keep no request path; stored legacy upgrades omit ecosystem.
            legacy = any(type(u) is dict and "ecosystem" not in u for u in plan["upgrades"])
            require(not legacy or legacy_source or t["legacy_requests"])
            seen, used_slots = set(), set()
            for upgrade in plan["upgrades"]:
                if legacy:
                    obj(upgrade, ("deployment_id", "package", "version"))
                    upgrade = {**upgrade, "ecosystem": "plain"}
                else:
                    obj(upgrade, ("deployment_id", "ecosystem", "package", "version"))
                text(upgrade["deployment_id"], ID)
                ecosystem(upgrade, False)
                text(upgrade["package"], PACKAGE)
                vkey = version(upgrade["version"], upgrade["ecosystem"])
                require(upgrade["deployment_id"] in deployments)
                release_day = releases.get((upgrade["ecosystem"], upgrade["package"], vkey))
                require(release_day is not None and release_day <= p["day"] and p["day"] < yanks.get((upgrade["ecosystem"], upgrade["package"], vkey), float("inf")))
                pair = upgrade["deployment_id"], upgrade["ecosystem"], upgrade["package"]
                require(pair not in seen)
                seen.add(pair)
                slot = pair + (vkey,) if upgrade["ecosystem"] == "plain" else (upgrade["ecosystem"], upgrade["package"], vkey)
                used_slots.add(slot)
            require(len(used_slots) <= plan["slots"] and (plan["slots"] != 0 or not plan["upgrades"]))
        for r in t["retries"]:
            route, name, body, legacy = self.snapshot_request(r["path"], r["body"], legacy_source or (r["path"], r["body"]) in legacy_pairs)
        last_day, sequence = 0, 0
        for event in sorted(t["events"], key=lambda e: e["sequence"]):
            integer(event["sequence"], sequence + 1)
            sequence = event["sequence"]
            route, name, body, _ = self.snapshot_request(event["path"], event["body"], legacy_source or (event["path"], event["body"]) in legacy_pairs)
            integer(body["day"], last_day, now)
            last_day = body["day"]
            if name is not None:
                require(name in (advisories if route == "exploited" else deployments))
        require(last_day == now)
        for r in t["retries"]:
            require(r["caller"] in callers)
            text(r["key"])
            require(len(r["key"]) <= 200)
            route, name, body, legacy = self.snapshot_request(r["path"], r["body"], legacy_source or (r["path"], r["body"]) in legacy_pairs)
            if name is not None:
                require(name in (advisories if route == "exploited" else deployments))
            expected_caller = "feed" if route in ("releases", "advisories", "exploited", "yanks") else "scanner" if route == "scans" else "ops" if route != "freezes" else None
            require(expected_caller is None or r["caller"] == expected_caller or route == "freezes" and r["caller"] == "team:" + deployments[body["deployment_id"]]["team_id"])
            integer(r["status"])
            response = decoded(r["response"])
            if r["status"] in (200, 201) and legacy:
                continue
            if r["status"] in (200, 201):
                field = {"releases": "release", "advisories": "advisory", "exploited": "advisory", "scans": "deployment", "changes": "deployment", "tokens": "token", "plans": "plan", "yanks": "yank", "freezes": "freeze"}[route]
                obj(response, (field,))
                value = response[field]
                require(type(value) is dict)
                require(r["status"] == (201 if route in ("releases", "advisories", "plans", "freezes") else 200))
                if field == "release":
                    self.validate("releases", value)
                    require(same_json(value, body) and (value["ecosystem"], value["package"], version(value["version"], value["ecosystem"])) in releases)
                elif field == "yank":
                    require(same_json(value, {"ecosystem": body["ecosystem"], "package": body["package"], "version": next(y["version"] for y in t["yanks"] if y["ecosystem"] == body["ecosystem"] and y["package"] == body["package"] and y["vkey"] == version(body["version"], body["ecosystem"])), "day": body["day"]}))
                elif field == "freeze":
                    require(same_json(value, body))
                elif field == "advisory":
                    obj(value, ("advisory_id", "ecosystem", "package", "ranges", "severity", "likelihood", "published_day", "exploited_day"))
                    self.validate("advisories", {**{k: value[k] for k in ("advisory_id", "ecosystem", "package", "ranges", "severity", "likelihood")}, "day": value["published_day"]})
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
                        require((package["ecosystem"], package["package"], version(package["version"], package["ecosystem"])) in releases)
                    if route == "scans":
                        require(value["packages"] == sorted(body["packages"], key=lambda p: (p["ecosystem"], p["package"])) and value["last_scan_day"] == body["day"])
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
        self.validate_retry_history(t, deployments, releases, advisories, callers, used, yanks, legacy_source, legacy_pairs)

    def validate_retry_history(self, t, deployments, releases, advisories, callers, used, yanks, legacy_source, legacy_pairs=()):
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
        seen_yanks, seen_freezes = {}, collections.defaultdict(list)
        decoded_responses = {r["response"]: json.loads(r["response"]) for r in t["retries"]}
        decoded_requests = {}
        plan_map = {p["day"]: json.loads(p["body"]) for p in t["plans"]}
        events = iter(sorted(t["events"], key=lambda e: e["sequence"]))
        last_day = 0
        active = {name: {} for name in states}
        package_members, package_advisories = collections.defaultdict(set), collections.defaultdict(dict)
        package_versions = collections.defaultdict(dict)
        range_keys = {}

        def reconcile(name, advisory_id, advisory, day):
            installed = package_versions[name].get((advisory["ecosystem"], advisory["package"]))
            installed = next((p["version"] for p in states[name]["packages"]
                              if p["ecosystem"] == advisory["ecosystem"] and p["package"] == advisory["package"]), None)
            if installed is not None and affected(installed, range_keys[advisory_id], advisory["ecosystem"]):
                severity = advisory["severity"]
                delay = 7 if severity >= 90 else 30 if severity >= 70 else 90 if severity >= 40 else 180
                active[name].setdefault(advisory_id, (day, day + delay))
            else:
                active[name].pop(advisory_id, None)

        plan_eligibility = None

        def eligible_options():
            """Return every closing target, oldest first, for historical plan replay."""
            nonlocal plan_eligibility
            if plan_eligibility is not None:
                return plan_eligibility
            eligible = collections.defaultdict(dict)
            release_versions = collections.defaultdict(list)
            release_text = {(r["ecosystem"], r["package"], r["vkey"]): r["version"] for r in t["releases"]}
            for (eco, package, vkey), release_day in seen_releases.items():
                if seen_yanks.get((eco, package, vkey), float("inf")) <= last_day:
                    continue
                release_versions[eco, package].append((decode_ver(vkey, eco), vkey))
            for versions in release_versions.values():
                versions.sort()
            eligibility_cache = {}
            for name, state in states.items():
                installed = {(p["ecosystem"], p["package"]): p["version"] for p in state["packages"]}
                groups = collections.defaultdict(list)
                for advisory_id in active[name]:
                    a = seen_advisories[advisory_id]
                    groups[a["ecosystem"], a["package"]].append(advisory_id)
                for (eco, package), advisory_ids in groups.items():
                    signature = (eco, package, installed[eco, package], tuple(sorted(advisory_ids)))
                    if signature not in eligibility_cache:
                        versions = release_versions[eco, package]
                        current = ver(installed[eco, package], eco)
                        options = []
                        for target, vkey in versions:
                            if target <= current:
                                continue
                            text = release_text[eco, package, vkey]
                            if any(not affected(text, range_keys[a], eco) for a in advisory_ids):
                                options.append(text)
                        eligibility_cache[signature] = options
                    if eligibility_cache[signature]:
                        eligible[name][eco, package] = eligibility_cache[signature]
            plan_eligibility = eligible
            return eligible

        def validate_plan(plan):
            day, slots = plan["day"], plan["slots"]
            # Shape/type validation already enforces an empty upgrade list here.
            # With no capacity there is no eligibility/fill obligation to inspect.
            if slots == 0:
                return
            selected = {(u["deployment_id"], u.get("ecosystem", "plain"), u["package"]): u for u in plan["upgrades"]}
            selected_packages = collections.defaultdict(set)
            used_slots = set()
            for name, eco, package in selected:
                selected_packages[name].add((eco, package))
                upgrade = selected[name, eco, package]
                key = version(upgrade["version"], eco)
                used_slots.add((name, eco, package, key) if eco == "plain" else (eco, package, key))
            eligible = eligible_options()
            for name, state in states.items():
                values = state["windows"]
                # A deployment with inventory has had a scan response, so its
                # historical windows are known even if reset fields were overwritten.
                is_frozen = any(start <= day <= end for start, end in seen_freezes[name])
                allowed = values is not None and day % 7 in values and not is_frozen
                require(not selected_packages[name] or allowed)
                if allowed:
                    missing = set(eligible[name]) - selected_packages[name]
                    for eco, package in missing:
                        # A non-plain upgrade may reuse its exact shared target slot.
                        require(not any(eco != "plain" and (eco, package, version(target, eco)) in used_slots
                                        or len(used_slots) < slots
                                        for target in eligible[name][eco, package]))
            for pair, upgrade in selected.items():
                name, eco, package = pair
                vkey = version(upgrade["version"], eco)
                require((eco, package) in eligible[name] and (eco, package, vkey) in seen_releases)
                current = next(p["version"] for p in states[name]["packages"] if p["ecosystem"] == eco and p["package"] == package)
                require(ver(upgrade["version"], eco) > ver(current, eco))
                require(any(seen_advisories[a]["ecosystem"] == eco and seen_advisories[a]["package"] == package and
                            not affected(upgrade["version"], range_keys[a], eco)
                            for a in active[name]))

        for retry in t["retries"]:
            identity = retry["path"], retry["body"]
            if identity not in decoded_requests:
                decoded_requests[identity] = self.snapshot_request(*identity, legacy_source=legacy_source or identity in legacy_pairs)
            response = decoded_responses[retry["response"]]
            route, name, body, legacy = decoded_requests[identity]
            day = body["day"]
            code = None
            if day < last_day:
                code = "stale_time"
            elif route == "releases" and (body["ecosystem"], body["package"], version(body["version"], body["ecosystem"])) in seen_releases:
                code = "already_released"
            elif route == "yanks":
                release_identity = body["ecosystem"], body["package"], version(body["version"], body["ecosystem"])
                if release_identity not in seen_releases:
                    code = "unknown_release"
                elif release_identity in seen_yanks:
                    code = "already_yanked"
            elif route == "advisories" and body["advisory_id"] in seen_advisories:
                code = "already_exists"
            elif route == "exploited":
                require(name in seen_advisories)
                if seen_advisories[name]["exploited_day"] is not None:
                    code = "already_exploited"
            elif route == "scans" and any((p["ecosystem"], p["package"], version(p["version"], p["ecosystem"])) not in seen_releases for p in body["packages"]):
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
            if route in ("releases", "advisories", "scans", "yanks"):
                plan_eligibility = None
            if route == "releases":
                pair = body["ecosystem"], body["package"], version(body["version"], body["ecosystem"])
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
                    package = body["ecosystem"], body["package"]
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
                    require(all((p["ecosystem"], p["package"], version(p["version"], p["ecosystem"])) in seen_releases for p in body["packages"]))
                    old_packages = {(p["ecosystem"], p["package"]) for p in state["packages"]}
                    for package in old_packages:
                        package_members[package].discard(name)
                    state.update(packages=sorted(body["packages"], key=lambda p: (p["ecosystem"], p["package"])), last_scan_day=day)
                    package_versions[name] = {(p["ecosystem"], p["package"]): p["version"] for p in state["packages"]}
                    new_packages = {(p["ecosystem"], p["package"]) for p in state["packages"]}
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
            elif route == "yanks":
                identity = body["ecosystem"], body["package"], version(body["version"], body["ecosystem"])
                require(identity not in seen_yanks)
                seen_yanks[identity] = day
                released_text = next(r["version"] for r in t["releases"] if (r["ecosystem"], r["package"], r["vkey"]) == identity)
                expected = {"yank": {"ecosystem": body["ecosystem"], "package": body["package"], "version": released_text, "day": day}}
            elif route == "freezes":
                seen_freezes[body["deployment_id"]].append((body["from"], body["until"]))
                expected = {"freeze": body}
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
            if legacy:
                def without_ecosystem(value):
                    if type(value) is dict:
                        return {k: without_ecosystem(v) for k, v in value.items() if k != "ecosystem"}
                    if type(value) is list:
                        return [without_ecosystem(v) for v in value]
                    return value
                expected = without_ecosystem(expected)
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
            installed[p["deployment_id"]].append({"ecosystem": p["ecosystem"], "package": p["package"], "version": p["version"]})
        for name, state in states.items():
            current = {**deployments[name], "windows": json.loads(deployments[name]["windows"]),
                       "packages": sorted(installed[name], key=lambda p: (p["ecosystem"], p["package"]))}
            for field in ("criticality", "windows"):
                if state[field] is None:
                    state[field] = current[field]
            require(same_json(state, current))
        require(all(callers[target] == token for target, token in latest_tokens.items()))
        require(seen_yanks == yanks)
        expected_freezes = sorted((f["deployment_id"], f["from_day"], f["until_day"]) for f in t["freezes"])
        require(sorted((name, start, end) for name, intervals in seen_freezes.items() for start, end in intervals) == expected_freezes)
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
            obj(b, ("package", "version", "day"), ("ecosystem",))
            ecosystem(b)
            text(b["package"], PACKAGE)
            version(b["version"], b["ecosystem"])
        elif route == "advisories":
            obj(b, ("advisory_id", "package", "ranges", "severity", "likelihood", "day"), ("ecosystem",))
            ecosystem(b)
            text(b["advisory_id"], ID)
            text(b["package"], PACKAGE)
            integer(b["severity"], 0, 100)
            integer(b["likelihood"], 0, 1000)
            require(type(b["ranges"]) is list and 1 <= len(b["ranges"]) <= 10)
            for r in b["ranges"]:
                obj(r, ("introduced", "fixed"))
                for v in r.values():
                    if v is not None:
                        version(v, b["ecosystem"])
                require(r["introduced"] is None or r["fixed"] is None or ver(r["introduced"], b["ecosystem"]) < ver(r["fixed"], b["ecosystem"]))
        elif route == "exploited":
            obj(b, ("day",))
        elif route == "scans":
            obj(b, ("day", "packages"))
            require(type(b["packages"]) is list)
            seen = set()
            for p in b["packages"]:
                obj(p, ("package", "version"), ("ecosystem",))
                ecosystem(p)
                text(p["package"], PACKAGE)
                version(p["version"], p["ecosystem"])
                pair = p["ecosystem"], p["package"]
                require(pair not in seen)
                seen.add(pair)
        elif route == "yanks":
            obj(b, ("package", "version", "day"), ("ecosystem",))
            ecosystem(b)
            text(b["package"], PACKAGE)
            version(b["version"], b["ecosystem"])
        elif route == "freezes":
            obj(b, ("deployment_id", "from", "until", "day"))
            text(b["deployment_id"], ID)
            integer(b["from"])
            integer(b["until"])
            require(b["from"] >= b["day"] and b["until"] >= b["from"])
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

    def mutate(self, route, name, b, caller=None):
        day = b["day"]
        if day < self.day():
            raise Error(409, "stale_time")
        if route == "freezes":
            found = self.one("SELECT team_id FROM deployments WHERE deployment_id=?", (b["deployment_id"],))
            if not found or caller.startswith("team:") and found[0] != caller[5:]:
                raise Error(404, "not_found")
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
            key = version(b["version"], b["ecosystem"])
            if self.one("SELECT 1 FROM releases WHERE ecosystem=? AND package=? AND vkey=?", (b["ecosystem"], b["package"], key)):
                raise Error(409, "already_released")
            self.execute("INSERT INTO releases VALUES (?,?,?,?,?)", (b["ecosystem"], b["package"], b["version"], key, day))
            return 201, {"release": b}
        elif route == "yanks":
            key = version(b["version"], b["ecosystem"])
            release = self.one("SELECT version FROM releases WHERE ecosystem=? AND package=? AND vkey=? AND day<=?", (b["ecosystem"], b["package"], key, day))
            if not release:
                raise Error(409, "unknown_release")
            if self.one("SELECT 1 FROM yanks WHERE ecosystem=? AND package=? AND vkey=?", (b["ecosystem"], b["package"], key)):
                raise Error(409, "already_yanked")
            result = {"yank": {"ecosystem": b["ecosystem"], "package": b["package"], "version": release[0], "day": day}}
            self.execute("INSERT INTO yanks VALUES (?,?,?,?,?)", (b["ecosystem"], b["package"], key, release[0], day))
        elif route == "freezes":
            self.execute("INSERT INTO freezes(deployment_id,from_day,until_day,day) VALUES (?,?,?,?)", (b["deployment_id"], b["from"], b["until"], day))
            result = {"freeze": b}
            return 201, result
        elif route == "advisories":
            name = b["advisory_id"]
            if self.one("SELECT 1 FROM advisories WHERE advisory_id=?", (name,)):
                raise Error(409, "already_exists")
            self.execute("INSERT INTO advisories VALUES (?,?,?,?,?,?,?,NULL)", (name, b["ecosystem"], b["package"], dumps(b["ranges"]), b["severity"], b["likelihood"], day))
            a = self.one("SELECT * FROM advisories WHERE advisory_id=?", (name,))
            for d in self.all("SELECT deployment_id FROM packages WHERE ecosystem=? AND package=?", (b["ecosystem"], b["package"])):
                self.reconcile(d[0], a, day)
            return 201, {"advisory": self.advisory(name)}
        elif route == "exploited":
            if self.one("SELECT exploited_day FROM advisories WHERE advisory_id=?", (name,))[0] is not None:
                raise Error(409, "already_exploited")
            self.execute("UPDATE advisories SET exploited_day=? WHERE advisory_id=?", (day, name))
            result = {"advisory": self.advisory(name)}
        elif route == "scans":
            for p in b["packages"]:
                if not self.one("SELECT 1 FROM releases WHERE ecosystem=? AND package=? AND vkey=? AND day<=?", (p["ecosystem"], p["package"], version(p["version"], p["ecosystem"]), day)):
                    raise Error(409, "unknown_release")
            old = {(p[0], p[1]) for p in self.all("SELECT ecosystem,package FROM packages WHERE deployment_id=?", (name,))}
            self.execute("DELETE FROM packages WHERE deployment_id=?", (name,))
            for p in b["packages"]:
                self.execute("INSERT INTO packages VALUES (?,?,?,?,?)", (name, p["ecosystem"], p["package"], p["version"], version(p["version"], p["ecosystem"])))
                old.add((p["ecosystem"], p["package"]))
            self.execute("UPDATE deployments SET last_scan_day=? WHERE deployment_id=?", (day, name))
            for eco, package in old:
                for a in self.all("SELECT * FROM advisories WHERE ecosystem=? AND package=?", (eco, package)):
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
        frozen = {f[0] for f in self.all("SELECT deployment_id,from_day,until_day FROM freezes") if f[1] <= day <= f[2]}
        deployment_map = {d["deployment_id"]: d for d in self.all("SELECT deployment_id,criticality,windows FROM deployments")
                          if d["deployment_id"] not in frozen and day % 7 in json.loads(d["windows"])}
        installed = {(p[0], p[1], p[2]): p[3] for p in self.all("SELECT deployment_id,ecosystem,package,version FROM packages")}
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
                exploited = a["exploited_day"] is not None and a["exploited_day"] <= day
                weight = d["criticality"] * a["severity"] * (10 if exploited else 1) * (5 if overdue else 1)
                groups.setdefault((deployment, a["ecosystem"], a["package"]), []).append((advisory_id, weight))
        releases, advisories, candidates, choices = {}, {}, [], {}
        for (deployment, eco, package), es in groups.items():
            current = installed[deployment, eco, package]
            criticality = deployment_map[deployment]["criticality"]
            signature = (eco, package, current, tuple((a, w // criticality) for a, w in es))
            if signature in choices:
                best, options = choices[signature]
                if best:
                    score = (best[0][0] * criticality, best[0][1] * criticality, best[0][2])
                    candidates.append((score, deployment, eco, package, best[1], options))
                continue
            identity = eco, package
            if identity not in releases:
                rows = self.all("""SELECT version FROM releases r WHERE ecosystem=? AND package=? AND day<=?
                    AND NOT EXISTS (SELECT 1 FROM yanks y WHERE y.ecosystem=r.ecosystem AND y.package=r.package
                    AND y.vkey=r.vkey AND y.day<=?)""", (eco, package, day, day))
                releases[identity] = sorted((r[0] for r in rows), key=lambda v: ver(v, eco))
                versions = [ver(v, eco) for v in releases[identity]]
                advisories[identity] = []
                for a in self.all("SELECT * FROM advisories WHERE ecosystem=? AND package=?", identity):
                    intervals = sorted((bisect.bisect_left(versions, start) if start else 0,
                                        bisect.bisect_left(versions, end) if end else len(versions))
                                       for start, end in ranges(a["ranges"], eco))
                    merged = []
                    for left, right in intervals:
                        if left == right:
                            continue
                        if merged and left <= merged[-1][1]:
                            merged[-1] = (merged[-1][0], max(right, merged[-1][1]))
                        else:
                            merged.append((left, right))
                    advisories[identity].append((a, merged))
            best = None
            options = []
            existing = dict(es)
            size = len(releases[identity])
            net_delta, closed_delta, count_delta = [0] * (size + 1), [0] * (size + 1), [0] * (size + 1)
            for a, intervals in advisories[identity]:
                weight = existing.get(a["advisory_id"])
                exploited = a["exploited_day"] is not None and a["exploited_day"] <= day
                net = weight // criticality if weight is not None else a["severity"] * (10 if exploited else 1)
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
            for index, v in enumerate(releases[identity]):
                net += net_delta[index]
                closed += closed_delta[index]
                count += count_delta[index]
                if ver(v, eco) <= ver(current, eco) or not count:
                    continue
                score = (net, closed, count)
                options.append((score, v))
                if best is None or score > best[0]:
                    best = (score, v)
            choices[signature] = best, options
            if best:
                score = (best[0][0] * criticality, best[0][1] * criticality, best[0][2])
                candidates.append((score, deployment, eco, package, best[1], options))
        candidates.sort(key=lambda c: (-c[0][0], -c[0][1], -c[0][2], c[1], c[2], c[3]))
        upgrades, used = [], set()
        candidates.sort(key=lambda c: (-c[0][0], -c[0][1], -c[0][2], c[1], c[2], c[3]))
        for _, deployment, eco, package, target, options in candidates:
            selected_target = None
            for score, candidate in options:
                slot = (deployment, eco, package, candidate) if eco == "plain" else (eco, package, candidate)
                if slot in used or len(used) < slots:
                    selected_target = candidate
                    break
            if selected_target is None:
                continue
            slot = (deployment, eco, package, selected_target) if eco == "plain" else (eco, package, selected_target)
            used.add(slot)
            upgrades.append({"deployment_id": deployment, "ecosystem": eco, "package": package, "version": selected_target})
        return upgrades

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
        if method == "GET" and path == "/dashboard":
            return 200, DASHBOARD.encode()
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
        if method == "POST" and path in ("/releases", "/advisories", "/tokens", "/plans", "/yanks", "/freezes"):
            route = path[1:]
            allowed = ("feed",) if route in ("releases", "advisories", "yanks") else ("team", "ops") if route == "freezes" else ("ops",)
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
            alias = self.one("SELECT body FROM legacy_requests WHERE path=? AND stage2_body=?", (path, canonical))
            lookup_body = alias[0] if alias else canonical
            previous = self.one("SELECT * FROM retries WHERE caller=? AND key=?", (caller, key))
            if previous:
                if previous["path"] != path or previous["body"] != lookup_body:
                    raise Error(409, "idempotency_key_reuse")
                return previous["status"], json.loads(previous["response"])
            self.execute("SAVEPOINT mutation")
            try:
                status, response = self.mutate(route, name, b, caller)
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
            require(query.keys() <= {"deployment_id", "limit", "after", "ecosystem"} and all(len(v) == 1 for v in query.values()))
            eco_filter = query.get("ecosystem", [None])[0]
            if eco_filter is not None:
                require(eco_filter in ECOSYSTEMS)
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
            if eco_filter is not None:
                filters.append("a.ecosystem=?")
                args.append(eco_filter)
            if after:
                filters.append("(e.deployment_id,e.advisory_id)>(?,?)")
                args.extend(after)
            result = []
            for e in self.exposure_rows(" AND ".join(filters), tuple(args), limit + 1):
                result.append({**{k: e[k] for k in ("deployment_id", "advisory_id", "ecosystem", "package", "version", "opened_day", "fix_by")},
                               "exploited": e["exploited_day"] is not None, "overdue": day > e["fix_by"]})
                if len(result) > limit:
                    break
            return 200, {"exposures": result[:limit], "has_more": len(result) > limit}
        raise Error(404, "not_found")


DASHBOARD = r'''<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Exposure operations</title><style>
:root{font:16px/1.5 system-ui,sans-serif;color:#e5edf5;background:#111820}body{max-width:1100px;margin:auto;padding:2rem}input,select,button{font:inherit;padding:.6rem;margin:.25rem}button{cursor:pointer}.row{display:grid;grid-template-columns:2fr 2fr 1fr 1fr;gap:.5rem;border-bottom:1px solid #42505e;padding:.6rem}dl{display:flex;gap:1rem;flex-wrap:wrap}dt{font-weight:bold}#error{color:#ff9b9b} [hidden]{display:none!important}
</style></head><body><h1>Exposure operations</h1>
<label for="token">Operations token</label><input data-testid="dashboard-token" id="token" type="text" autocomplete="off">
<button data-testid="dashboard-open" id="open">Open fleet</button><button data-testid="dashboard-refresh" id="refresh">Refresh</button>
<p data-testid="dashboard-error" id="error" hidden></p>
<main id="fleet" hidden><dl id="summary"></dl><label for="ecosystem">Ecosystem</label><select data-testid="exposures-ecosystem" id="ecosystem"><option value="">All ecosystems</option><option value="plain">plain</option><option value="wren">wren</option><option value="heron">heron</option><option value="crane">crane</option></select><div data-testid="exposures" id="exposures"></div></main>
<script>
'use strict';
const byId=id=>document.getElementById(id);
function element(testid,text,tag='div'){const node=document.createElement(tag);node.dataset.testid=testid;node.textContent=text;return node}
async function load(){const token=byId('token').value;const headers={Authorization:'Bearer '+token};try{const [sr,er]=await Promise.all([fetch('/summary',{headers}),fetch('/exposures?limit=50'+(byId('ecosystem').value?'&ecosystem='+encodeURIComponent(byId('ecosystem').value):''),{headers})]);if(!sr.ok||!er.ok){const data=await(sr.ok?er:sr).json();throw Error(data.error?.message||'Unable to read fleet')}const summary=await sr.json(), exposures=await er.json();const fields={day:'summary-day',open_exposures:'summary-open-exposures',overdue:'summary-overdue',exploited_open:'summary-exploited-open',risk:'summary-risk'};byId('summary').replaceChildren(...Object.entries(fields).map(([key,id])=>element(id,String(summary[key]))));byId('exposures').replaceChildren(...exposures.exposures.map(e=>{const prefix='exposure-'+e.deployment_id+'/'+e.advisory_id;const row=element(prefix,'');row.append(element(prefix+'-package',e.ecosystem+' '+e.package),element(prefix+'-version',e.version),element(prefix+'-due',String(e.fix_by)),element(prefix+'-state',e.exploited?'exploited':e.overdue?'overdue':'open'));row.className='row';return row}));byId('error').hidden=true;byId('error').textContent='';byId('fleet').hidden=false}catch(error){byId('fleet').hidden=true;byId('error').textContent=error.message;byId('error').hidden=false}}
byId('open').addEventListener('click',load);byId('refresh').addEventListener('click',load);byId('ecosystem').addEventListener('change',()=>{if(!byId('fleet').hidden)return load()});
</script></body></html>'''


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.handle_request()

    def do_POST(self):
        self.handle_request()

    def handle_request(self):
        self.content_type = "text/html; charset=utf-8" if self.path.split("?", 1)[0] == "/dashboard" else "application/json"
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
        self.send_header("Content-Type", self.content_type)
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
