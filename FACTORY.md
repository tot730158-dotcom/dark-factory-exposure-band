# The factory

## Seats

Three distinct Band Desktop seats, all running the same harness and model,
differentiated only by their generic mandates in `mandates/`:

| Seat | Mandate | Owns |
|---|---|---|
| ds-planner | `mandates/ds-planner.md` | Decomposition into scoped work items, sequencing, handoffs carrying the complete task, stage certification bookkeeping |
| ds-builder | `mandates/ds-builder.md` | Implementation, one work item at a time, committing per work item and posting the full committed revision in the room |
| ds-checker | `mandates/ds-checker.md` | Independent verification against the handed-off requirements, short explicit PASS/FAIL verdicts, veto |

Harness: OpenCode
Model: bailian-tp-sg/deepseek-v4.1-flash-1214 (DeepSeek V4.1 Flash, 1214
snapshot, named exactly as the OpenCode provider names it)
Provider: Alibaba Cloud Model Studio Token Plan (Singapore region),
accessed through an OpenAI-compatible endpoint. This was a paid
subscription the entrant already held and explicitly authorised for this
run; the run was therefore **not zero-cost**. A separate US$10 OpenRouter
credit balance the entrant held was not used for this run (paid usage 0).

The mandates are generic: they describe how each seat works — what it owns,
how it hands off, when it rejects — and name nothing specific to this
track. The track-specific material (each stage's specification) entered
only through the human dispatch message in the room.

## How a stage ran

1. The human dispatched one stage: the complete task plus that stage's full
   specification, the result-repository path, and the required folder
   layout. Later stages' specifications were not opened, named in detail,
   or dispatched until the previous stage was PASS-certified and committed.
2. The planner decomposed the stage into numbered work items and handed
   each to the builder by `@handle`, with the complete requirements in the
   handoff itself.
3. The builder implemented one work item at a time, committed it, and
   posted the full committed revision in the room.
4. The checker independently verified that revision — clean test runs,
   forged/malformed-input probes, concurrency, SIGKILL-restart
   persistence, max-volume imports — and posted an explicit PASS or FAIL
   with the failing evidence.
5. A FAIL looped back to the builder with the smallest failing evidence;
   the fix was re-verified by the checker. The planner certified the stage
   only after the checker's explicit PASS for the stage as a whole.

No human steering, approval, debugging hint or rerun occurred between
dispatches. The four dispatches (2026-12-18, Hong Kong time) were at
12:31 (stage 1), 14:47 (stage 2), 18:09 (stage 3) and 20:40 (stage 4);
the planner certified stage 4 complete at 23:26 HKT the same day.
Measured from the room log, the first seat message was at
2026-12-18T04:30:24Z and the last at 15:26:27Z — a delivery time of
about 10 hours 56 minutes, including idle gaps between stages while
certification was reviewed outside the room before the next dispatch.

## Design choices and what they cost

- **One model, three mandates.** Differentiation came from role, not from
  model shopping. This kept setup simple and made seat behaviour
  comparable, at the cost of correlated blind spots — mitigated by the
  checker verifying with its own probes rather than re-running only the
  builder's tests.
- **Small bounded work items with a commit each.** Every work item landed
  as its own commit and was verified before the next began. This made
  FAILs cheap to localise (see below) at the cost of more handoff
  messages and more checker turns.
- **Checker verdicts are short and explicit.** The checker mandate requires
  a PASS/FAIL verdict with evidence, in small bounded turns. Long
  open-ended verification turns had stalled earlier practice iterations;
  bounded verdicts kept the loop moving.
- **Stage-at-a-time dispatch.** Dispatching each stage separately, only
  after the previous PASS, guaranteed no later specification could
  influence an earlier folder. The cost was human availability at four
  dispatch points; the benefit is a clean requirements-accumulation trail
  in both the room log and the commit history.
- **Verification without Docker on the build host.** The host had no Docker
  daemon, so seats verified by running the service directly and checked
  `Dockerfile`/`RUN.md` statically. Judges build the image themselves;
  each stage folder is self-contained (source, Dockerfile, RUN.md, tests).

## How the factory catches bad work

Rejection was routine and changed the work. Examples from the submitted
run, all visible in `room.json`:

- Stage 1: a plans work item failed checker verification on three counts —
  a forged plan was accepted on import, a Unicode plan key crashed the
  import, and 50-concurrency latency exceeded 1s. The builder fixed all
  three; the item was re-verified and the stage went on to certify at
  `b0602ec` (67/67 tests).
- Stage 2: an export-takeover work item failed checker verification twice
  on legacy-marker validation holes. Each round fixed the named holes;
  the checker probed narrower variants of the same family until the third
  revision passed.
- Stage 2: the final hardening item failed on performance — a max-volume
  import took 10.64–11.01s against the 10s budget. The fix skipped the
  full candidate scan once plan slots filled; stage 2 certified at
  `e17073f` with max-volume imports at 2.599–2.716s (139/139 tests).
- Stage 4: three separate items failed first verification (an amendment
  signature sort crash on export validation, a plan-candidate cache not
  keyed by accepted pairs, a takeover floor missing future-day refusals);
  each was fixed in its own commit and re-verified to PASS. The final
  certification at `ea12be6` ran 262/262 tests, rejected 115 random + 7
  targeted forged documents atomically, and passed SIGKILL-restart
  byte-exactness.

Recovery rule throughout: a FAIL returns the smallest failing evidence to
the builder, the fix is a new commit, and only the checker can clear it.
The planner never overrides a FAIL, and the human never intervenes.

## What we tried that failed (practice iterations, not submitted)

Before the submitted run we iterated on the factory itself, as the guide
allows; those rooms and repositories are not part of this entry. Free-tier
model quotas repeatedly stalled practice bands mid-stage (shared free
usage limits, upstream rate-limiting, a daily free-request cap exhausted
mid-stage). The lessons carried into the submitted factory were the
bounded checker verdicts, per-work-item commits, and choosing a model
channel with enough quota to finish a stage without pausing — which is
why the submitted run used the entrant's existing paid Token Plan
subscription rather than a free tier.

## Cost and usage

- Model channel: Alibaba Cloud Model Studio Token Plan (Singapore), a
  paid subscription the entrant already held and authorised for this run.
  The plan bills as a subscription, not per token: OpenCode recorded a
  metered cost of $0.00 for these sessions, and the provider issued no
  per-run bill. The subscription itself is paid, so this was **not** a
  zero-cost run. No additional purchase was made for the run.
- `harness usage` reads only Claude Code and Codex session logs; our seats
  ran on OpenCode, so `usage.json` reports 0 sessions, as the guide
  anticipates. Per the guide, OpenCode usage is reported here instead,
  measured from OpenCode's own session store on the run host for the 42
  sessions in the result-repository directory:
  - Model: `deepseek-v4.1-flash-1214` via provider `bailian-tp-sg`
  - Input tokens: 5,168,583
  - Output tokens: 1,632,391
  - Reasoning tokens: 1,848,125
  - Cache-read tokens: 812,980,096
  - Sessions: 42 (three seats, one room, 2026-12-18 12:31–23:26 HKT)
- Compute: one small always-free-tier cloud host ran Band Desktop, the
  three seats and the result repository. No other paid infrastructure.
- A separate US$10 OpenRouter balance was not touched by this run.

## Standing it up again

1. Create three Band Desktop seats and set each seat's agent instructions
   to the matching file in `mandates/` (planner, builder, checker),
   updating the `Harness:`/`Model:` lines to whatever you run.
2. Create a fresh result repository; give the band its absolute path.
3. Add all three seats to one room before the first dispatch.
4. Dispatch one stage at a time: complete task + full specification +
   folder layout + "commit and post the full revision; checker verifies
   independently with an explicit PASS/FAIL". Send nothing between
   dispatches.
5. After the final PASS, download the room unchanged as `room.json`, write
   `README.md`/`FACTORY.md`, run `harness check`, then push.
