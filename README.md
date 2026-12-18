# Exposure — a three-seat dark factory

Team: Tam Tsz Tsun (individual entrant)
Track: `exposure`
Event: Starfield Buildathon 2026 (Dark Factory)
Final repository HEAD from the band's run: `ea12be6`
("Stage 4 W6: hardening, temporal max-volume performance, delivery docs").

## What this repository is

This repository contains both halves of the entry:

1. **The factory** — three distinct Band Desktop coding-agent seats
   (planner, builder, checker) with generic mandates in `mandates/`,
   described in [FACTORY.md](FACTORY.md), and the room they worked in
   (`room.json`, downloaded unchanged from Band).
2. **The service the factory built** — the Exposure backend, one complete,
   independently buildable folder per stage: `stage-1/` through `stage-4/`.
   Each folder is the previous stage carried forward and extended to the
   next stage's specification; no folder was changed after a later stage's
   specification was opened.

## How to read it

| Path | What it is |
|---|---|
| `FACTORY.md` | Seats, design choices, costs, failure handling, how to stand the factory up |
| `mandates/` | One generic mandate per seat, named after the seat, each naming its harness and model |
| `room.json` | Full Band session download for the submitted run, unchanged |
| `usage.json` | Model usage report (see the note in FACTORY.md: our seats ran on OpenCode, which `harness usage` does not read, so it reports 0 sessions; the OpenCode figures are in FACTORY.md) |
| `stage-1/` … `stage-4/` | Complete service per stage, each with its own `Dockerfile`, `RUN.md` and source |

## Result

All four stages were completed in one room, dispatched one stage at a time.
Each stage was independently verified by the checker seat and explicitly
PASS-certified in the room before the next stage's specification was opened:

| Stage | Certified at | Checker evidence (in-room) |
|---|---|---|
| 1 | `b0602ec` | 67/67 unit tests; max-volume import under the 10s budget; SIGKILL restart byte-exact; 50-concurrent requests, 0 errors |
| 2 | `e17073f` | 139/139 tests; max-volume imports 2.599–2.716s; forged imports rejected atomically; SIGKILL restart byte-exact |
| 3 | `b9754ae` | 191/191 tests; forged/tampered imports rejected atomically; max-volume import under 10s |
| 4 | `ea12be6` | 262/262 tests; 115 random + 7 targeted forged documents rejected atomically; 50 concurrent 0.259s; SIGKILL restart 0.285s byte-exact |

The only human input per stage was the dispatch message carrying that
stage's task and full specification. There was no steering, approval,
debugging hint or rerun between dispatches.

## Running a stage

Follow the `RUN.md` inside any `stage-N/` folder. Each service builds from
its own `Dockerfile` and serves over HTTP with no outbound network
requirement at runtime.
