# Exposure — stage 2

Requires Docker (or a compatible Podman CLI). From this directory:

```sh
docker build -t exposure-stage-2 .
docker run -d --name exposure-stage-2 -e PORT=8080 -p 8080:8080 exposure-stage-2
curl --fail http://localhost:8080/health
```

No dependency installation or outbound runtime networking is needed. The image uses
Python 3.12 and its standard library only. Any positive available `PORT` can replace
8080; map that same container port. SQLite state is at `/data/exposure.sqlite3`.
Restarting the **same container**, even after forced termination, keeps committed
state and completed idempotent responses. To preserve state when replacing a container,
add `-v exposure-state:/data` to `docker run`.

## What stage 2 adds

Packages now carry an **ecosystem**: `plain`, `wren`, `heron` or `crane`. A package is
its ecosystem and name together; the same name in two ecosystems is two packages, each
with its own releases, advisories and version order. Every record that names a package
(a release, advisory, scan entry, exposure row and plan upgrade) carries `ecosystem`
beside it. `ecosystem` is optional on releases, advisories, scan entries and yanks and
defaults to `plain`; any other value is `422 validation_failed`. `GET /exposures`
accepts an optional `ecosystem` query filter. A deployment's `packages` are ordered by
ecosystem name, then package name.

Each ecosystem has its own version grammar and order (§ stage-2 spec). Version text is
retained exactly as the request wrote it; equality and ordering are computed per
ecosystem. Equivalent spellings (for example `2.0`, `2.0.0`, `2.0.0.0.0` in `heron`, or
different `crane` digit padding) identify the same release: a release is keyed by its
canonical version identity, and re-adding an equivalent spelling is `409 already_released`.

In a plan, upgrades of one non-`plain` package to the same target version share a single
slot across any number of deployments; each `plain` upgrade takes its own slot. The
`upgrades` take at most `slots` slots. The version an upgrade moves to is the oldest
released target that closes the exposure and keeps the plan within `slots`.

`POST /yanks` (feed) marks a release as not-for-install from that day; a later plan never
upgrades to it, though a scan may still report it. Yanking an unreleased version is
`409 unknown_release`; an already-yanked release is `409 already_yanked`. `POST /freezes`
(team's own deployment, or ops) records an inclusive `from`..`until` range; a deployment
frozen on the plan's day gets no upgrade that day, whatever its windows. An unknown
deployment or another team's deployment is `404 not_found`. Both take an
`Idempotency-Key` as in stage 1 and their completed responses survive hard restart.

## Stage-1 snapshot takeover

`POST /_test/import` accepts a document exported by the frozen stage-1 service
(`"format":"exposure-stage-1-v1"`). Every package in it becomes `plain`, and the quarter
continues from where that export left off. A response completed before the export is
repeated exactly as it was: stage-1 request bodies that omitted the implicit `plain`
ecosystem, and their historical success bodies, keep their original shape on retry. To
make this exact, importing a stage-1 snapshot records a `legacy_requests` alias table that
maps each original (path, body) pair to its stage-2 canonical body; the idempotency-key
lookup consults it so a genuine old retry reproduces the stored old response. A stage-2
document exported *after* a takeover keeps that table, and such a document re-imports
losslessly: the alias rows are re-validated against the recomputed legacy conversion, and
the matching stored retries/events are validated and replayed in their original legacy
shape. A stage-2 document that never took over a stage-1 snapshot has an empty
`legacy_requests` table.

## Dashboard

`GET /dashboard` serves a self-contained operations page (no token, no other host, no
external assets). Server-side it is static markup; the fleet summary and exposure rows are
rendered client-side only after a successful `GET /summary` and `GET /exposures`. Before
`dashboard-open` succeeds, no `summary-*` or `exposure-*` element is visible; an invalid
token hides the whole fleet and shows only `dashboard-error`. See the required
`data-testid` table in the stage-2 spec.

## Local checks (no third-party packages required)

```sh
python3 check.py
python3 stage2_check.py
python3 version_check.py
python3 planner_check.py
python3 takeover_check.py
python3 transfer_check.py
python3 capacity_check.py
python3 capacity_check.py --concentrated
python3 capacity_check.py --concentrated --http
node --version && python3 dashboard_check.py
```

`check.py` (inherited from stage 1) starts its own subprocess and exercises HTTP behavior,
concurrent retries, forced-restart persistence, arbitrary-precision days, Unicode
export/checksum, historical retry transfer, and 52 recomputed-checksum contradictions
(rejected atomically). Its expected plan/upgrade bodies now carry `"ecosystem":"plain"`.

`version_check.py` tests each ecosystem's grammar and order directly: equivalent spellings,
numeric-vs-alphanumeric `wren` prerelease, zero-padded/short `heron` releases, `crane`
default/zero revisions and `~` ordering, invalid numeric-prerelease leading zeroes,
overlong digit runs, and the 64-character limit.

`stage2_check.py` is the focused stage-2 HTTP regression: four-ecosystem records and
filters, equivalent-release rejection, ecosystem-sorted scan inventory, `plain`/`wren`/
`heron`/`crane` upgrades with shared slots, yank and freeze effects, an invalid filter,
the unauthenticated self-contained dashboard document, own export/import, and exact
`yanks`/`freezes`/`plans` retries after `SIGKILL`.

`planner_check.py` compares the optimized policy to an exhaustive scorer over 480 seeded
cases across all four ecosystems, including overlapping, disjoint and unbounded ranges,
introduced risk, zero severity, windows, yanks/freezes and huge-day overdue scoring.

`takeover_check.py` runs the frozen stage-1 service beside the stage-2 service: it builds a
genuine stage-1 snapshot (release/advisory/scan/plan/empty-plan/token-rotation), hard-kills
stage 1, imports that snapshot into stage 2, and asserts each pre-export response —
including an empty historical plan, which has no request field from which to infer legacy
mode — is repeated exactly, both before and after a second hard restart. It then confirms
new stage-2 ecosystem operations and a stage-2-format re-export, then re-imports that
post-takeover stage-2 document into a third instance and asserts the original legacy-shaped
retries still repeat exactly (including after another hard restart).

`transfer_check.py` creates a genuine 180-day fixture entirely through public HTTP (300
deployments, 3,000 releases, 600 advisories, 180,000 exposures, 4,081 events and 180 plans),
hard-restarts its isolated service before every cold export, and asserts the 1-second export
and 10-second import deadlines, exact re-export, import and historical retry behavior.
`--all-nonzero` makes every plan use 1,000 slots (300 selected upgrades per day); `--repeat N`
changes the default three rounds. To hard-restart a caller-owned existing container between
rounds instead, use `--port <port> --container-tool <docker-or-podman> --container-name <owned-name>`.

The capacity fixture times public dispatch at maximum volume. `--concentrated` puts all
3,000 releases and 600 advisories on the exposed `plain` package (180,000 exposures), rather
than spreading releases over 100 packages. `--http` additionally launches 50
barrier-synchronized loopback HTTP summary clients against a cold summary cache and measures
a cold HTTP plan with the exact expected upgrade count; these clients use `http.client` so
ambient HTTP proxy settings do not intercept local timing. Summary results are aggregated in
SQL and cached until any SQLite write, including reset/import or a day-only mutation,
invalidates them.

`dashboard_check.py` is the only check with a host dependency: it requires `node` and uses
no packages. It starts the service, serves the real `/dashboard` HTML, extracts its inline
script, and runs it against a minimal DOM shim that proxies `fetch` back to the live HTTP
API. It asserts: no fleet element before open; after `dashboard-open` with the ops token the
five `summary-*` fields are plain decimals, exactly the first 50 `GET /exposures` rows appear
in API order with their package/version/due/state testids; `exposures-ecosystem` filtering to
`heron` shows only the `heron` row; `dashboard-refresh` keeps the token and filter; a wrong
token hides the entire fleet and shows only `dashboard-error`; and re-opening recovers. This
is an interaction/ordering test, not a pixel/layout or accessibility-tree test; a real browser
was not available, so visual rendering is not independently exercised (see environment limits).

For a direct non-container run:

```sh
PORT=8080 STATE_PATH=./state/exposure.sqlite3 python3 service.py
```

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

## Decisions within the specification

- Token rotation selects exactly one of `"role": "feed"`, `"role": "scanner"`,
  or `"team_id": "..."`, with `token` and `day`. Ops cannot rotate itself.
- JSON object member ordering and whitespace do not change a retry's body identity;
  array order does. Duplicate JSON object members are rejected.
- Retriable refusals after valid authentication/path/body/key checks are persisted;
  failures before the retry-check point do not claim a key.
- Freeze authorization/existence is checked inside the mutation, after stale-time handling,
  so a completed freeze retry is returned before the (possibly rotated) team token is
  re-checked for ownership; a frozen day's plan yields no upgrade for that deployment.
- Version identity per ecosystem: `plain` is component-wise numbers; `wren` compares
  `MAJOR.MINOR.PATCH`, then release-over-prerelease, then prerelease identifiers left to
  right (numeric identifiers newer than alphanumeric; shorter prefix older), ignoring build
  metadata; `heron` compares epoch, then release padded to equal length, then suffix class
  order `.dev < a < b < rc < none < .post`, then the suffix number; `crane` compares epoch,
  then alternating non-digit/digit runs of upstream and revision, with `~` older than run
  end, end older than letters, letters older than `.`, `.` older than `+`.
- The plan policy groups eligible exposures by deployment/package-in-ecosystem. It chooses
  the oldest released, not-yanked target that closes at least one open exposure and keeps
  total slots within the plan's `slots`; `plain` upgrades consume a per-deployment slot,
  non-`plain` upgrades to an equivalent target share one slot. Groups are ranked by the
  stage-1 risk policy (risk closed minus risk newly opened, then risk closed, then number
  closed, oldest target on ties), then deployment/package string order. A deployment frozen
  on the plan's day is passed over. Plans never change scanner-reported inventory. Scoring
  maps each advisory's merged range union to sorted release-index intervals and sweeps score
  deltas; advisory weights are divided by deployment criticality before sweeping, and net
  and closed-risk scores are multiplied by criticality when candidates are ranked.
- Historical plan replay in import recomputes every closing target option (oldest first) so
  an underfilled saved plan is rejected when any omitted eligible upgrade could still fit a
  free slot or reuse an exact shared target slot. This fill obligation is applied uniformly,
  including to genuine stage-1 snapshots: those plans are plain-only, so the shared-slot rule
  reduces to the per-deployment slot rule they were originally planned under.

## Environment limits

- The container image and every local check require only Python 3.12 standard library, plus
  `node` solely for `dashboard_check.py`. `dashboard_check.py` runs the served script against
  a minimal DOM shim over the live API; a graphical browser was not available, so visual
  layout and the accessibility tree are not independently exercised (the static markup and the
  interaction assertions above are).
- No outbound runtime networking is used or required by the service or any check.
- On this host, per-process CPU/memory cgroup limits and forced network egress denial could not
  be enforced by the available tooling; the resource contract (2 vCPU, 3 GiB, 50 in flight) is
  met by design and timing under the checks, but hard isolation is the platform's responsibility.
- SIGTERM is not specially handled; a container stop that escalates to SIGKILL after its grace
  period is safe because every mutation response is committed with SQLite `synchronous=FULL`
  before it is sent, and a request lock serializes transactions.
