# Team AAA — Dark Factory (Exposure track)

We are **Team AAA**. This repository is the output of a three-seat software factory
running in Band Desktop, pointed at the **exposure** track. A human dispatched each
stage's task and specification; everything after that dispatch — planning,
implementation, independent review, fixes, and commits — was done by the band, in
the room recorded in `room.json`.

The factory completed **stage 2** (`stage-1/`, `stage-2/`; stage 2 accepted/frozen at commit `612f4ae`). Stage 3 was opened and in progress when provider quota ran out; stage 4 was not opened. Only completed stages are included here.

## The factory in one paragraph

Three coding-agent seats with deliberately separate jobs: a **Planner** (Codex)
that splits the spec into work items and routes handoffs but writes no code, a
**Builder** (Claude Code) that implements and must report runnable evidence, and a
**Checker** (Antigravity) that re-reads the spec itself, verifies independently,
and can reject work with reproducible evidence. Every handoff pastes the complete
task and spec; no seat may ask a human anything. See `FACTORY.md` for the design,
what it cost, and the bad results it caught; see `mandates/` for the exact
instructions each seat runs under — they are generic and name nothing about this
track.

## How to read this repository

| Path | What it is |
|---|---|
| `FACTORY.md` | The factory: seats, design choices and their costs, measured time/spend, failure handling, and how to stand the same factory up yourself. Start here. |
| `mandates/planner.md` | Planner seat mandate (harness + model in the header). |
| `mandates/builder.md` | Builder seat mandate. |
| `mandates/checker.md` | Checker seat mandate. |
| `room.json` | Full Band session download for the submitted run, unedited. This is the evidence that the code came out of the room: handoffs, review rejections, fixes, and committed revisions. |
| `usage.json` | Token usage per model, produced by `harness usage` (Claude Code + Codex logs). The Checker's harness is not covered by that tool; its usage is reported in `FACTORY.md`. |
| `stage-1/`, `stage-2/` | One complete, self-contained service per completed stage. Each folder has its own `Dockerfile`, `RUN.md`, and source, and extends the previous stage's folder. |

## Running a stage

Each stage folder is a complete service on its own. Follow that folder's
`RUN.md`; in short:

```sh
cd stage-2
docker build -t exposure-stage-2 .
docker run --rm -e PORT=8080 -p 8080:8080 exposure-stage-2
curl localhost:8080/health
```

The service needs no outbound network at run time. Stack chosen by the band: Python 3.12 standard library only, SQLite state.

## Evidence trail

- Handoffs, rejections, and fix reports: `room.json` (search for the seat
  `@handles`; every stage ends with the Planner's report naming the committed
  revision).
- Code history: this repository's Git log, pushed as the seats made it — no
  amending, rebasing, or squashing.
- Costs: `usage.json` plus the Checker accounting in `FACTORY.md`.
