# Exposure — Dark Factory Hackathon submission

Team: **Sylas Qi** (solo). Track: **Exposure**.

This repository contains a four-stage service, built stage by stage
(1 → 2 → 3 → 4), where each stage folder is a complete, self-contained
service that extends the previous stage. Every stage is Python 3.12
standard library only — no third-party packages, no outbound network
needed at run time.

## Layout

| Path | What it is |
|---|---|
| `stage-1/` … `stage-4/` | One complete service per stage: `app.py`, `Dockerfile`, `RUN.md`. Each folder contains only its own stage. |
| `mandates/` | The generic seat mandates the factory ran under (`planner-agent.md`, `builder-agent.md`, `checker-agent.md`, `driver-agent.md`). |
| `FACTORY.md` | How the factory ran: seats, design choices, measured evidence, costs, failure handling, and an honest disclosure about the Band Desktop gate. |
| `usage.json` | Measured run facts (seats, harness, model, stages, dates, spend). |
| `room.json` | Full, unedited BAND room session download, exported by the coordinator. |

## How to read this repo

Start with `FACTORY.md` for how the work was produced, then read the
stages in order. `app.py` grows by copy-forward extension
(1,755 → 2,554 → 3,849 → 4,875 lines), so each stage literally contains
the previous stage plus its new surface:

- **Stage 1** — core service: journal-backed state that survives restart
  (including a hard kill), marginal-loss planner.
- **Stage 2** — four ecosystems, shared-slot bundle planner with
  free-rider sweep, yank/freeze, inline operations dashboard,
  stage-1 import migration.
- **Stage 3** — release `requires`, exposure `via`, dependency-aware
  planner, `as_of` reads; import also accepts stage-2 and stage-1
  documents.
- **Stage 4** — advisory amendments and withdrawals, exploited `since`,
  late scans (up to 14 days), `known` reads, accepted risk via
  `POST /acceptances`; import also accepts stage-3 and earlier
  documents.

## How to run a stage

Each stage folder builds and runs on its own; see that stage's
`RUN.md` for the exact commands. In short, from inside a stage folder:

```sh
docker build -t exposure-stage<N> .
docker run -e PORT=8080 -p 8080:8080 exposure-stage<N>
```

Then `GET http://localhost:8080/health` returns `200` once the service
is ready (stages 2–4 also serve `GET /dashboard`, which loads nothing
from any other host). State lives in an append-only journal under
`/app/data` in the container; mount a volume there to keep state across
container removal. The service listens on `0.0.0.0:$PORT` (`PORT`
defaults to 8000) and the data directory can be overridden with
`DATA_DIR`.
