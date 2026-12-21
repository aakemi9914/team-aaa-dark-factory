# Exposure — stage 1

Requires Docker (or a compatible Podman CLI). From this directory:

```sh
docker build -t exposure-stage-1 .
docker run -d --name exposure-stage-1 -e PORT=8080 -p 8080:8080 exposure-stage-1
curl --fail http://localhost:8080/health
```

No dependency installation or outbound runtime networking is needed. The image uses
Python 3.12 and its standard library only. Any positive available `PORT` can replace
8080; map that same container port. SQLite state is at `/data/exposure.sqlite3`.
Restarting the **same container**, even after forced termination, keeps committed
state and completed idempotent responses. To preserve state when replacing a container,
add `-v exposure-state:/data` to `docker run`.

The test reset endpoint initializes teams, deployments and tokens. No initial callers
are assumed. `GET /_test/export` and `POST /_test/import` transfer a versioned JSON
snapshot, including historic tokens, accepted mutations and cached refusals. Treat
exports as sensitive because they necessarily contain credentials. Imports check raw
value domains, token/team/release references, exposure membership and deadlines, plan
references and stored request/response shapes in isolated state before replacement.
Accepted events and completed retries are checked in original insertion order, including
refusal codes and exact, JSON-type-aware historical success responses (booleans and
floating-point values never substitute for integers). Exposure openings, continuous
fix-by deadlines and close/reopen transitions are replayed. Saved plans are checked against
historical inventory, windows, released newer targets, exposure closure and required capacity
fill, even if both the saved plan and its cached response were changed together.
Mutable deployment state is replayed, not compared against today's values; v1 reset fields
overwritten before any observable response remain inferred. Existing v1 snapshots retain
their format and row order. Exports serialize once: exposure rows use SQLite JSON
(with exact decimal day lexemes), and the same canonical bytes supply the checksum and
HTTP response. Historical zero-slot plans need no eligibility scan. Nonempty plans reuse
eligibility only until a release, publication or scan changes its inputs; windows and
selection checks still run for every plan. The SHA256 checksum detects accidental
corruption; it is not an authentication signature. All mutation responses are committed
with SQLite FULL synchronous durability before being sent. A request lock serializes
transactions, so concurrent operations, token rotations and retries have a single durable
order.

## Local checks (no packages required)

```sh
python3 check.py
python3 planner_check.py
python3 transfer_check.py
python3 capacity_check.py
python3 capacity_check.py --concentrated
python3 capacity_check.py --concentrated --http
```

`check.py` starts its own subprocess with a temporary state directory and exercises
HTTP behavior, concurrent retries, forced-restart persistence and state transfer,
including legitimate historical responses and recomputed-checksum contradictions.
`planner_check.py` compares the optimized policy to an exhaustive scorer over 480
seeded cases, including overlapping, disjoint and unbounded advisory ranges.
`transfer_check.py` creates a genuine 180-day fixture entirely through HTTP (300
deployments, 3,000 releases, 600 advisories, 180,000 exposures, 4,081 events and 180
plans), then hard-restarts its isolated service before every cold export and checks exact
re-export, import and historical retry behavior. It asserts the 1-second export and
10-second import deadlines. `--all-nonzero` additionally makes every plan use 1,000
slots (300 selected upgrades per day); `--repeat N` changes the default three rounds.
To hard-restart a caller-owned existing container between rounds instead, use
`--port <port> --container-tool <docker-or-podman> --container-name <owned-name>`.
The capacity fixture times public dispatch at maximum volume. `--concentrated` puts
all 3,000 releases and 600 advisories on the exposed package (180,000 exposures),
rather than spreading the releases over 100 packages. `--http` additionally launches
50 barrier-synchronized, direct loopback HTTP summary clients against a cold
summary cache and measures a cold HTTP plan with exact expected upgrade count. These clients use `http.client` so ambient HTTP proxy settings do not
intercept local timing. Summary results are aggregated in SQL and cached until any
SQLite write, including reset/import or a day-only mutation, invalidates them.
For a direct non-container run:

```sh
PORT=8080 STATE_PATH=./state/exposure.sqlite3 python3 service.py
```

## Decisions within the specification

- Token rotation selects exactly one of `"role": "feed"`, `"role": "scanner"`,
  or `"team_id": "..."`, with `token` and `day`. Ops cannot rotate itself.
- JSON object member ordering and whitespace do not change a retry's body identity;
  array order does. Duplicate JSON object members are rejected.
- Retriable refusals after valid authentication/path/body/key checks are persisted;
  failures before the retry-check point do not claim a key.
- The plan policy groups eligible exposures by deployment/package and chooses a newer
  released version maximizing risk closed minus risk newly opened, then risk closed,
  then number closed. It chooses the oldest target on ties. Groups are ranked by these
  scores, then deployment/package string order. Every selected upgrade closes an open
  exposure, and capacity is filled while any eligible group remains (even zero-risk
  or negative-net-risk groups). Plans never change scanner-reported inventory.
  Scoring maps each advisory's merged range union to sorted release-index intervals
  and sweeps score deltas: it does not re-evaluate every exposure for every release.
  Advisory weights are divided by deployment criticality before sweeping, allowing
  equivalent deployment/package exposure groups to share normalized target scores.
  Net and closed-risk scores are multiplied by criticality when candidates are ranked.

`cold_plan_check.py` is the restart-cold nonempty planning regression. Populate an
isolated caller-owned container with `transfer_check.py`, then run it against that
container with its own Docker/Podman CLI. Only `GET /health` precedes the timed plan;
no export/import or other planner request can warm the inputs. It expects the genuine
fixture's 300 valid upgrades in under one second. Use a new day/key per invocation:

```sh
python3 cold_plan_check.py --port 18814 --day 180 --key cold-0 \
  --container-tool docker --container-name exposure-builder-coldplan
```

The supplied port must serve that container, and the ops token must be `ops` as in
`transfer_check.py`. The container must already exist; this check never creates one.
