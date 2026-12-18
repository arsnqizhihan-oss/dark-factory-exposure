# How this factory ran

Team: **Sylas Qi** (solo). Track: **Exposure**. This file describes how
the four stage services in this repository were produced, what evidence
backs each stage, what it cost, how failures were handled, and — plainly
— where the run fell short of the intended setup.

## Seats

The factory ran as four seats, each under a generic written mandate in
[`mandates/`](mandates/) (the mandates contain no track vocabulary and
could be reused for a different brief unchanged):

- **Planner** ([`mandates/planner-agent.md`](mandates/planner-agent.md)) —
  turns the brief into ordered work items, each with a verifiable
  acceptance check, plus the ambiguities and risks found in the brief.
  Never writes product code.
- **Builder** ([`mandates/builder-agent.md`](mandates/builder-agent.md)) —
  implements one work item at a time, smallest working slice first,
  keeping the result runnable from a clean environment at every handoff.
  Builds to the brief as written, including behaviour no shipped check
  exercises.
- **Checker** ([`mandates/checker-agent.md`](mandates/checker-agent.md)) —
  runs each acceptance check independently from a clean state and
  re-reads the brief for behaviour the checks never exercised. Never
  fixes product code itself; failures go back to the builder with
  evidence.
- **Driver** ([`mandates/driver-agent.md`](mandates/driver-agent.md)) —
  dispatches the brief to the planner unchanged, records each seat's
  handoff, and reports the final outcome with its evidence. Never writes
  product code and never edits a seat's handoff before relaying it.

Every mandate opens with the same harness declaration:

```
Harness: Muse subagent
Model: muse-spark-1.3
Provider: Meta Muse (hosted, no local model)
```

That declaration is accurate: the seats that did the work are BAND SDK
identities (`planner-agent`, `builder-agent`, `checker-agent`,
`driver-agent`) driven by Muse subagents running model
`muse-spark-1.3`. See the Band Desktop disclosure below for what did
*not* run.

## Handoff protocol and stage discipline

Work moved planner → builder → checker, one stage at a time, in order
1 → 2 → 3 → 4. The planner was dispatched on one stage's brief only,
after the previous stage was final, so no seat could implement a later
stage early. Each stage folder was built by copying the previous stage
forward and extending it (`app.py`: 1,755 → 2,554 → 3,849 → 4,875
lines), and each folder contains only its own stage. Every handoff
stated what was done, what was verified and how, and what remained. A
stage was not started until the checker's acceptance of the previous
stage, and the checker wrote its own probes from the brief rather than
re-running the builder's tests.

The submitted repository was assembled on 2026-12-18 by byte-identical
copy of the checker-accepted stage folders and mandates, committed
stage by stage in order (mandates + stage 1, then stage 2, stage 3,
stage 4, then these documents), with a compile + boot + health +
restart smoke run on each stage from the submission tree before its
commit. Assembly made no code edits: any defect found at that point
would have gone back through planner → builder → checker rather than
being quietly patched.

## Design choices

- **Python 3.12 standard library only.** No third-party packages, no
  `pip install` in any Dockerfile (`python:3.12-slim`, copy `app.py`,
  run it). The service needs no outbound network at run time and builds
  from a single file per stage.
- **Append-only journal persistence.** State is journaled under the data
  directory (`/app/data` in the container, `DATA_DIR` to override), so
  it survives container restart including a hard kill; mounting a
  volume there keeps state across container removal.
- **Build to the brief, not to the checks.** The builder mandate
  requires implementing behaviour no shipped check exercises, and the
  checker mandate requires re-reading the brief for exactly that
  behaviour. Ambiguities found by the planner were recorded with a
  recommended resolution before building (stage plans recorded 16, 12,
  and 17 ambiguities for stages 2, 3, and 4 respectively).
- **Backward-compatible import.** Each stage imports earlier-stage
  documents (stage 2 imports stage 1; stage 3 imports stage 2 and 1;
  stage 4 imports stage 3 and earlier), with imported replays verified
  byte-exact by the checker.
- **Self-contained dashboard.** From stage 2 on, `GET /dashboard` serves
  an inline operations dashboard that loads nothing from any other host.
- **Latency budgeted, not hoped for.** Planner latency was measured at
  spec volume each stage and the planner carries a soft deadline that
  was tightened twice after measurement (see failure handling).

## Measured evidence from the development run

Each stage was checker-accepted on its day. Figures below are from the
run logs; test/probe counts are the seats' own self-written suites.

- **Stage 1 (2026-12-15).** Builder tests 275/275. Checker probes
  initially 463/470 — seven failures (a 2.95s concentrated-load planner
  timeout, three 500s, a `format_version` boolean case, a
  percent-encoded idempotency path). After the builder fix round:
  builder 275/275, checker probes 470/470, spec-max concentrated plan
  0.165–0.183s. Planner quality simulation: loss 6,782,105 vs
  7,475,915 for the reference policy (−9.3%).
- **Stage 2 (2026-12-15).** Builder tests 293/293, worst planner
  latency 0.31s at spec volume. Checker ACCEPT with no fix round: own
  probes 404/404, including 6,000 random version pairs per ecosystem
  against a spec-text reference, 250 random planner states brute-force
  rule-validated, a real-Chromium dashboard check, stage-1 regression
  with byte-exact import replay, kill-9 restart, and concurrency.
  Loss simulation: service 128,140 vs starting policy 197,495 (−35%).
- **Stage 3 (2026-12-16).** Builder tests 2,383/2,383. Checker ACCEPT,
  no defects: own probes 3,839/3,839, including the spec example
  verbatim at slot counts 0–4, a brute-force rule validator on 40
  random fleets and all simulation days, `via`/`as_of`/import
  byte-exact replays, kill-9 restart, stage-2 regression, concurrency.
  A perf-margin fix then cut spec-volume plan latency at slots=5 from
  0.806s to 0.656s with identical outputs.
- **Stage 4 (2026-12-17).** Builder tests 2,445/2,445. Checker ACCEPT:
  own probes 3,758/3,759, including a literal `known` oracle on 951
  grid points, brute-force rule validation, stage-3 import, and
  kill-9 restart. The single miss was a max-scale first plan at 1.002s
  under load; a perf fix (soft deadline 0.45s → 0.35s, cheaper
  first-plan caches) brought the max-scale first-plan median to 0.372s
  at 179k open exposures, builder tests still 2,445/2,445, loss
  unchanged.

## Costs

**Zero spend.** No money was spent at any point in the development run
or the assembly: no paid accounts, no card, no paid APIs, no local
model. The seats ran on the hosted Muse harness declared in the
mandates; the only downloads were free tooling (the Band Desktop CLI
package and free-tier agent CLIs investigated for the Desktop gate,
below). `usage.json` records the measured facts; token counts were not
measured and are therefore not reported rather than estimated.

## Failure handling

- **Checker failures go back, never get weakened.** Stage 1's seven
  checker failures produced a builder fix round (planner rewritten with
  per-package precomputation, verified identical to the old planner on
  400 random states; 500s became 422s; strict `format_version`; path
  normalization) and a full re-check at 470/470. No check was loosened
  to pass.
- **Performance misses are fixed by measurement.** Stage 3 and stage 4
  each had a latency-margin fix after checker acceptance, re-verified
  with the full builder suite and unchanged outputs/loss before being
  accepted into the stage folder.
- **Dead ends are declared, not papered over.** Three free OpenCode
  models were tried as a zero-cost Desktop runtime and all hung
  silently on this machine; that leg was judged not viable after three
  attempts and abandoned. Gemini CLI free-tier authorization did not
  persist headless. Both are recorded here instead of being retried
  indefinitely or claimed as working.
- **Tight resources shaped the process.** The build machine had roughly
  0.3–0.5 GiB of available RAM and no Docker, so all verification ran
  serially, one service at a time, with processes killed after each
  check, and container correctness rests on the identical, reviewed
  Dockerfile in every stage plus local boot/health/restart smokes.

## Honest disclosure: Band Desktop seats did not run this

The intended setup was three Band Desktop seats. That did not happen,
and this repository does not claim it did.

What actually happened: the Band Desktop CLI (`band`/`jamd` 0.6.3) was
installed and signed in on 2026-12-17, and one Desktop seat
(`factory-planner`, ACP transport with a Gemini registry model) was
created server-side that day. It never came online: `jamd`'s WebSocket
connection fails through this machine's egress proxy on every
room-feed subscribe (`received corrupt message of type
InvalidContentType`, with backoff), so the seat sits offline /
"Reconnecting". Creation of the other two Desktop seats
(`factory-builder`, `factory-checker`) repeatedly timed out waiting for
the peer to connect, and they do not exist server-side. REST calls from
the same machine work; the WebSocket path does not.

So: **no Band Desktop seat ran any part of this work.** The seats that
did the work are the BAND SDK identities named above, driven by Muse
subagents, under the mandates in `mandates/`. We did not fabricate
Desktop seats, backfill a roster, or edit any session log to suggest
otherwise; `room.json` is the coordinator's unedited export of the
actual room. If the Desktop-seat gate is applied strictly, this
submission will not meet it, and we would rather state that plainly
than misrepresent the run.
