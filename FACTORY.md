# FACTORY.md — Team AAA's three-seat factory

> Final submission version (2026-12-21). Practice-run figures are labelled *(practice)* and kept separate from the submitted run.

## Seats

| Seat | Harness | Model | Owns | Explicitly does not |
|---|---|---|---|---|
| Planner | Codex | `omniai/gpt-6.1-sol` | Reading the dispatched task/spec in full, splitting it into ordered work items with acceptance criteria, dispatching handoffs, tracking status, routing rejections back with evidence, closing a stage only after the Checker passes it | Write implementation code |
| Builder | Claude Code | `omniai/gpt-6.1-sol[1m]` | Implementing one dispatched item at a time, writing its own checks (including spec-implied edge cases), committing along the way, reporting completion with the full committed revision and runnable evidence (exact commands + outcomes, including a clean build/run per the repo's own instructions) | Decide scope; ask a human anything |
| Checker | Antigravity (`agy acp`) | `omniai/gpt-6.1-sol` | Independently re-reading the spec (never trusting the Builder's summary), verifying each acceptance criterion against the committed revision with its own checks — boundaries, invalid input, repeated/out-of-order operations — and passing/failing per criterion with reproducible evidence | Fix implementation code itself |

All three seats run the same underlying model family through a local gateway
(Magpie) that fronts our model provider; the Builder uses the long-context
`[1m]` variant because implementation handoffs carry the full spec plus the
existing codebase. The diversity in this factory is therefore **role diversity,
not model diversity** — see "Design choices and what they cost".

**Model change during the formal run (disclosed).** The formal run was
dispatched 2026-12-18 18:03 Beijing time on the models in the table above.
That provider then returned sustained 503/429 errors and the seats stalled
overnight. On 2026-12-19 the seats (same harnesses, same mandates, same room)
were re-pointed through the same local gateway to: Planner `codearts/kimi-k3.1-pro`,
Builder `trae-global/gpt-5.4` and, after that sign-in expired the same day,
`raccoon/sn-kimi-k3-1-pro[1m]`, Checker `raccoon/sn-glm-5-4`. On
2026-12-21 08:24 Beijing time, at the operator's direction, Builder and
Checker were re-pointed again to Huawei CodeArts
(`codearts/kimi-k3.1-pro[1m]` and `codearts/glm-5.3` respectively; Planner
unchanged) and the raccoon provider was switched off. No mandate text changed; mandate `Model:` headers record the dispatch-time models. Later, on 2026-12-21 evening, Huawei CodeArts quota reached 100% and all three seats were re-pointed to the raccoon provider (Planner `raccoon/sn-kimi-k3-1-pro`, Builder `raccoon/sn-kimi-k3-1-pro[1m]`, Checker `raccoon/sn-glm-5-4`), but its remaining balance (~93 credits, resetting 2026-12-22 00:00 Beijing) was insufficient for the Builder's large-context requests, so stage 3 could not be completed before the deadline.

**Technical resume notes (disclosed).** The host VM restarted repeatedly
during the formal run, killing the gateway/seat daemons/recording; each time
the infrastructure was restored in a fixed order. When seats then stayed
silent for over an hour after recovery, a purely technical note was posted in
the room ("host/provider restored, no new instructions, resume original
dispatch", addressed to one seat) — no design, scope, or judging guidance.
In total this happened 32 times (all Beijing time): 2026-12-18 22:59;
2026-12-19 12:57, 13:11, 14:43, 17:36, 20:07, 21:37, 23:36;
2026-12-20 01:37, 04:06, 06:07, 07:37, 09:36, 11:37, 13:36, 16:07, 17:36,
19:36, 22:11, 23:36; 2026-12-21 02:07, 04:06, 06:06, 07:37, 10:07, 13:56,
13:57, 15:20, 17:36, 19:36, 20:09, 20:11. The room log (`room.json`, to be
added from the Band console download) contains each note verbatim.

The exact instructions are in `mandates/planner.md`, `mandates/builder.md`, and
`mandates/checker.md`. They are generic: they describe how each seat works and
name nothing about this track. The same three files, pointed at a different
problem, are the same factory.

## How work flows

1. A human dispatches one stage: the task plus the complete spec, into the room.
   That dispatch is the only human input for the stage.
2. The Planner splits it into work items and dispatches them to the Builder by
   `@handle`. **Every handoff pastes the complete task and the complete spec
   text** — never a file path, a message id, or "read the room". Long handoffs
   are split into numbered messages.
3. The Builder implements, writes its own checks, commits along the way, and
   reports back with the full committed revision and the evidence it ran.
4. The Planner hands the revision — again with the complete requirements — to
   the Checker, which verifies independently and returns pass/fail per criterion
   with evidence.
5. On rejection, the Planner re-dispatches to the Builder with the Checker's
   evidence attached. On pass, the Planner closes the stage and posts the final
   report. Only then does the next stage's spec enter the room; a completed
   stage folder is never changed afterwards.

Standing rules for every seat: never ask a human for clarification, approval, or
a decision, and never pause waiting for one. Ambiguity is resolved inside the
band (most literal reading, assumption recorded) or, if truly blocked, recorded
as a blocker with the available evidence. If a tool/permission check blocks one
way of verifying, the seat uses an equivalent allowed check, records what was
blocked, and continues — it does not hang.

## Design choices and what they cost

**Separate planner / builder / checker instead of one strong agent.**
Cost: more messages, more tokens, and handoff overhead — every handoff re-pastes
the full spec. Bought: review that actually changes code (see below), a plan a
human can audit, and no single seat grading its own homework. The Checker
re-reading the spec itself, rather than the Builder's summary, is the load-bearing
part.

**Same model in all three seats, different harnesses.**
Cost: correlated blind spots are possible in principle; we get no "second opinion
from a different model". Bought: one provider account, one gateway, predictable
behaviour, and harness diversity where it matters operationally — each harness's
tooling and permission model differs, so a tool-level block in one seat does not
stop the others. In the practice run the Checker still caught two real defects
the Builder had shipped, which is the evidence we care about; role separation,
not model separation, did that work. In the formal run the Checker likewise rejected stage-1 work repeatedly (five rechecks before PASS at `53ad803`, harness 8/8) and accepted stage 2 at `612f4ae`.

**Full-spec handoffs.**
Cost: token spend grows with spec size, and the Builder's long-context variant
exists largely because of this. Bought: no seat ever works from a summary,
a stale file, or a half-remembered room message; handoffs are self-contained and
the room log alone reconstructs who was told what. We learned this the expensive
way in practice (below).

**Evidence-or-it-didn't-happen.**
The Builder must report exact commands and outcomes, including building and
running the result the way its own `RUN.md` describes; the Checker must name the
revision it reviewed and give smallest-reproducible-input evidence for any
rejection. Cost: seats spend time running checks instead of writing code, and
re-review is scoped to the change plus its regression surface to keep that cost
bounded. Bought: claims in the room are checkable, and rejections are actionable
without a human translating.

**No human in the loop, by mandate.**
Cost: a seat that hits an environment problem cannot escalate; it must route
around or record a blocker. Bought: the run is genuinely autonomous, and the
mandates force the routing-around behaviour (equivalent verification, recorded
blockers) instead of silent stalls. This rule is also what exposed our worst
practice-run failure early, while we could still fix the environment rather than
the run.

**Smallest design that satisfies the spec; standard library first.**
The Builder is mandated to prefer the standard library and justify any new
dependency, and to make the result runnable from a clean environment with no
network at run time. Cost: occasionally more hand-written code. Bought: builds
that reproduce anywhere, and no dependency surprises inside the judging
container. The formal-run stages kept this: dependency-free Python 3.12 + SQLite, built on `python:3.12-slim`.

## A bad result the factory caught (practice run, 2026-12-18)

Our rehearsal dispatched only the stage-1 spec to the Planner, in a throwaway
room and repository. The loop worked — and, more importantly, the review bit:

1. The Builder delivered a complete service in about 12 minutes, with its own
   tests. The Checker **rejected** it: imported retry records accepted any
   status in 200–599 and any response body, so a forged `599` record could be
   imported — where the spec requires a `422` and no state change. The Builder's
   own tests had not covered adversarial import data; the Checker's independent
   spec reading had.
2. The Builder fixed it (export format v2, replaying records in chronological
   order for validation) and added regression tests. The Checker re-reviewed,
   confirmed the original hole was structurally closed — and **caught a new
   defect in the fix**: a legitimately rejected record whose payload contained
   `1e309` (which parses to Infinity) exported fine but then failed to import,
   returning `422` where `204` was required.
3. The Planner routed the second fix with the Checker's evidence attached.

Two review rounds, two real defects, zero human involvement — and the second
catch is the one we value most: re-review scoped to "what changed plus the
regression surface" found a bug the fix itself introduced. That is the factory
working as designed, not manufactured conflict: each rejection changed the code.

In the submitted run, stage 1 needed five Checker rechecks before PASS
(final `53ad803`, harness 8/8), including restart-cold planning and
snapshot-import timing/validation fixes visible in the Git history; stage 2
was then implemented, locally gated, and Checker-accepted/frozen at `612f4ae`.
Stage 3 opened 2026-12-21 08:20 Beijing but was not completed (provider quota
exhausted); stage 4 never opened.

## What failed, and how the factory recovers

Failures we actually hit while developing the factory, and the recovery now
baked into the mandates or the environment:

- **Permission classifier blocked verification (practice).** The Builder's
  harness, in its automatic-approval mode, misread a change as "removed a
  permission check" and refused to run the test suite; a relayed human approval
  was also refused, and the seat hung waiting for an answer. Nobody had actually
  run the unit tests, HTTP checks, or container — only a syntax check. Recovery:
  the Builder seat now runs in a non-asking permission mode with its tools
  pre-approved in its settings and the workspace trusted, verified in a fresh
  room by the Builder actually executing the suite (16 tests, OK). The mandate
  also now says: if a permission check blocks one verification path, use an
  equivalent allowed check, record the block, and continue — never hang.
- **Handoffs that pointed instead of pasted (practice).** Early handoffs
  referenced a local brief file and shared tasks; the full spec only entered
  every handoff after a human reminder. Recovery: the Planner mandate now
  requires the complete task and spec in every delegated handoff, split into
  numbered messages when long.
- **Uncommitted output (practice).** The practice result repository had no Git
  HEAD; stage output was never committed, so there was no revision for the
  Checker to pin a verdict to. Recovery: mandates require committing along the
  way, posting the full committed revision in the room, and the Checker naming
  the revision it reviewed.
- **Host interruptions.** Our VM restarted mid-practice-run; the gateway and
  seat daemons had to be brought back in a fixed order. Recovery for the formal run: segmented recording plus a fixed restart order (gateway → forwarder → seat daemon with its preload → desktop/recording → monitor), documented in "Reproducing this factory". The room log is the source of truth either way —
  seats resume from handoffs and committed revisions, not from memory.
- **Container verification gaps (practice).** No Docker on the host; a Podman
  build succeeded and the service answered `/health` over host networking, but
  `--network=none` was blocked by host permissions, so network isolation could
  not be proven locally. The service has no outbound dependencies by design
  (standard-library-only mandate), and the harness check/run in the judging-like
  isolated mode is the arbiter. Formal-run stage 1 passed the harness (8/8); see the submission checklist record for the final `harness check` output.

General recovery shape: a rejection carries evidence → Planner re-dispatches
with that evidence → Builder fixes root cause and re-runs its checks → Checker
re-reviews the change plus regression surface and names the revision. A blocker
that cannot be routed around is recorded with its evidence as the stage outcome
rather than papered over.

## Cost and time

`usage.json` (from `harness usage`) covers the Planner (Codex) and Builder
(Claude Code) seats. **It does not cover the Checker** (Antigravity), whose
usage is reported here qualitatively: the Checker ran through the same gateway
providers listed above; exact per-seat token accounting for Antigravity was not
available, so no figure is invented.

Provider accounting (operator dashboards, Beijing time): Huawei CodeArts total
credits reached 100% (13,500/13,500) on 2026-12-21 evening; the raccoon
provider was left with ~93 daily credits at that point (reset 2026-12-22
00:00); TRAE sign-in expired on 2026-12-19. Wall-clock: dispatched
2026-12-18 18:03; stage 1 PASS 2026-12-20 morning (`53ad803`); stage 2
committed 2026-12-21 02:31 (`612f4ae`) and Checker-accepted; stage 3 opened
2026-12-21 08:20, incomplete at submission; stage 4 not opened. Deadline
2026-12-22 01:00.

## Reproducing this factory

1. Create three seats in Band Desktop — Planner, Builder, Checker — each with
   its own seat identity, and confirm direct `@handle` messages reach each seat
   and each seat can reply. Add every seat to the room before the first handoff.
2. Give each seat the mandate in `mandates/` named after it. Headers state the
   harness and model each seat runs; swap in your own provider/models if you
   like — the mandates do not depend on ours. Our seats reach the model through
   a local gateway (Magpie) fronting our provider; any equivalent routing works.
3. Configure each seat's harness so it never waits for a human: non-asking /
   pre-approved tool permissions for the result checkout, Git, and container
   builds, with the workspace trusted. Verify with a trivial task that each seat
   can actually execute its checks before the real dispatch — a seat that
   cannot run tests will not tell you until review. Keep credentials outside
   the result repository and its history.
4. Prepare a fresh result repository (empty, `main` branch, a `stage-1/`
   folder) and give the band its **absolute** path. Configure a Git name/email
   per seat so commits attribute correctly.
5. Dispatch each stage separately: the task plus the complete spec, and nothing
   else. Do not open a later stage's spec until the previous stage is passed
   and closed, and do not change a completed stage folder afterwards. Send
   nothing between dispatches.
6. When the band reports a stage done, check it the way judges will:
   `python -m harness run --track <track> --repo <result> --stage N --mode isolated`,
   and `python -m harness check <result> --track <track>` before pushing.
7. Download the full room session from the Band console as `room.json`
   (unedited), run `python -m harness usage` for `usage.json`, report any
   non-Claude-Code/Codex seat's usage in this file, and push the history exactly
   as the seats made it.

Environment note: restart order after a host reboot is gateway → forwarder → seat daemon (with its preload) → desktop/recording → monitor; recording is segmented so a reboot only loses the current segment.
