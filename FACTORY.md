# FACTORY.md: Exposure dark factory

Four Band Desktop seats built all four Exposure stages in one room, `exposure-v3`.
**4/4 stages accepted by Gate, with 0 Gate rejections.** The human sent 2 messages: the launch, and one resume after a model quota reset.

Sources: service results come from `stage-N/docs/CHECK_REPORT.md`. Run events (messages, times, verdicts, final report) come from the room export. Spend: $31.21 is shown by Band Desktop on the room; the Run 1 figure is operator-reported.

## 1. Seats and models

| Seat | Harness | Model | Effort | Owns | Forbidden (summary) |
|---|---|---|---|---|---|
| Architect | Claude Code | `claude-sonnet-5-5` | medium | `CONTRACTS.md`, rulings, order of work | editing code or tests, accepting a stage |
| Builder | Claude Code | `claude-sonnet-5-5` | medium | `Dockerfile`, `RUN.md`, `src/`, `tests/` | editing `verify/`, `docs/`, frozen stages |
| Verifier | Claude Code | `claude-sonnet-5-5` | medium | `verify/`, `CHECK_REPORT.md` | reading the implementation before its blind commit |
| Gate | Claude Code | `claude-haiku-5-5` | low | the accept or reject verdict | writing code or tests |

All seats use Claude models. Independence does not come from mixing model families. It comes from separate ownership, a blind test suite written before the source is read, and a Gate that works from a fresh clone.

```
human ──one dispatch──▶ Architect ──CONTRACTS.md + full spec──▶ Builder
                            │                                     │ commit
                            └────────same spec──▶ Verifier ◀──────┘
                                                     │ CHECK_REPORT.md
                                                     ▼
                          Architect ◀──verdict──── Gate (fresh clone + harness)
                               └─ freeze stage, open the next spec
```

## 2. Stand it up

1. Install Band Desktop, Claude Code, Docker and Python 3.12+ (on Windows, run the event harness inside WSL2 `Ubuntu-24.04`).
2. Create four seats named Architect, Builder, Verifier and Gate with the models and effort above. Give each its file from `mandates/`. Replace the seat handles and local paths written in the mandates with your own.
3. Start with empty shared memory and an empty result repository.
4. Send the lead seat one message: build all four stages, one complete folder per stage, workspace path and spec file paths. Each spec is opened only after the previous folder is frozen.
The seats in this run had the `context-mode` Claude Code plugin enabled, which moves large tool output into searchable sandbox calls.
5. Read the final report. Nothing else is required from you unless the model quota runs out (see section 5).

## 3. How bad work is caught

- **Blind verification.** Verifier commits its suite from the spec before reading any source.
- **Independent oracles.** Verifier writes its own simulator, constraint oracle and alternative planner.
- **Fresh-clone gate.** Gate clones the exact commit, runs the event harness and checks that frozen stages are byte-identical.
- **Frozen folders.** An accepted stage is never committed to again.
- **Bounded loops.** Three rejections force a replan; optimisation-only rounds are capped at 2 per stage.

### Catch 1: the reviewer audited its own tests (Stage 1)
In Verifier's first full run, 5 tests failed. All 5 were defects in Verifier's own suite (wrong expected counts and arithmetic, oracle range indexing, a stale-versus-already-planned ordering assumption, unreleased versions in test data). It corrected the suite, re-ran, and disclosed this. None were service defects.

### Catch 2: a stronger number that broke a hard rule (Stage 2)
Verifier's alternative planner beat the service by leaving slots empty. Builder reproduced that this breaks Rule 4 (a plan may use fewer slots than allowed only when no allowed upgrade would close an open exposure). Architect ruled the alternative invalid as a target. Verifier made its reference compliant and re-ran; the compliant reference does not beat the service.

### Catch 3: the builder's data overrode the contract (Stage 1)
Builder's benchmark showed that the contract's "newest version" tie-break lost to the baseline, so it chose the oldest newer release. Architect accepted this as Decision D13 in the room (message only; `CONTRACTS.md` was not updated to record it).

### Review that changed the code (Stage 3)
Before Stage 3 reached Gate, Verifier reported a rule-4 defect on `27b1ce6`. Builder checked the repro and pushed back because the plan was already full (1 of 1 slot). Verifier confirmed, fixed its oracle and withdrew the defect. Builder still added the missing zero-cost upgrades, Architect ruled they need a net value of 0 or more (REQ-221), and the build moved `27b1ce6` → `26aebcd` → `097e817`. "0 rejections" refers to Gate verdicts, not to an absence of review findings.

## 4. Results

### Tests (final run in each report)

| Stage | Own stage suite | Regressions | Browser dashboard | Rule 3/4 oracle errors |
|---|---|---|---|---|
| 1 | 25/25 | - | - | 0 |
| 2 | 13/13 | Stage 1: 25/25 | 4/4 | 0 |
| 3 | 12/12 | Stage 2: 13/13, Stage 1: 25/25 | 4/4 | 0 |
| 4 | 15/15 | Stage 3: 12/12, Stage 2: 13/13, Stage 1: 25/25 | 4/4 | 0 |

### Planner benchmark (total loss over 12 seeds, lower is better)

| Stage | Baseline | Service | Verifier's alternative | vs baseline (aggregate / mean per seed) | vs alternative | Seeds worse than baseline |
|---|---|---|---|---|---|---|
| 1 | 202,209,095 | 200,128,300 | 200,348,030 | 1.03% / 6.63% lower | 0.11% lower | 1 of 12 |
| 2 | 172,013,730 | 170,770,435 | 176,002,575 | 0.72% / 1.69% lower | 2.97% lower | 1 of 12 |
| 3 | 51,249,325 | 50,955,450 | 51,378,700 | 0.57% / 0.95% lower | 0.82% lower | 1 of 12 |
| 4 | 52,461,340 | 52,250,770 | 52,605,115 | 0.40% / 0.84% lower | 0.67% lower | 2 of 12 |

"vs alternative" is computed as (alternative − service) / alternative. The Stage 2, 3 and 4 reports quote 3.06%, 0.83% and 0.68%, which divide by the service's loss instead.

The margins over the baselines are small. Each stage uses its own simulator, so totals are not comparable across stages.

### Latency (HTTP, all requests in the stage's own suite)

| Stage | Requests | p50 | p99 | max |
|---|---|---|---|---|
| 1 | 7,423 | 14.1 ms | 41.7 ms | 62.0 ms |
| 2 | 2,854 | 2.3 ms | 56.3 ms | 66.5 ms |
| 3 | 7,208 | 3.5 ms | 38.0 ms | 149.9 ms |
| 4 | 9,951 | 2.7 ms | 38.1 ms | 440.8 ms |

## 5. Time, spend and autonomy

| Stage | Wall clock (to Gate accept) |
|---|---|
| 1 | 23 min |
| 2 | 62 min |
| 3 | 147 min, of which about 110 min idle on the model quota |
| 4 | 32 min |
| **Launch to final report** | **about 4 h 25 min** |

- **Total spend:** $31.21 equivalent for this run (shown by Band Desktop), against $32.38 for Run 1 (operator-reported).
- **Human messages: 2.** One launch. One mechanical resume after Builder and Verifier hit the 5-hour usage cap at 12:05 PM IST (reset 1:40 PM IST). The resume gave no design input, approval or debugging hint, but it was a second human message.

## 6. Design choices and their costs

| Choice | What it buys | What it costs |
|---|---|---|
| Full spec pasted into every handoff | no seat depends on room history | longer messages and more tokens |
| Verifier writes tests and a benchmark from scratch | catches assumptions the builder made | Verifier can be wrong too (it disclosed bugs in its own suite in all four stages) |
| One container build or heavy check at a time | stable timing on one machine | less parallelism |
| Small, cheap Gate built around the event harness | low cost, one clear authority | Gate did not rerun Verifier's suites after Stage 1, or any benchmark |

## 7. Known limitations

- **Gate's scope.** On Stage 1, Gate also reran Verifier's blind suite against a fresh-clone container (25/25, p99 36 ms; Verifier's own run in section 4 measured 41.7 ms). On Stages 2 to 4 it ran the event harness, regression, freeze and hygiene checks and relied on Verifier's full-suite numbers. It did not rerun the planner benchmarks on any stage.
- **Changed regression expectation.** For Stage 4, Verifier updated one Stage 1 expectation on purpose (REQ-430): a scan 3 days below the highest day is now accepted, so the test sees `unknown_release` instead of `stale_time`.
- **One Stage 3 flake.** `t3_persistence` failed once ("no health after restart", 60 s) in 1 of 4 full runs. It passed the other 3 full runs and 2 isolated runs. Verifier attributed it to a host hiccup but could not reproduce it.
- **Dense dependency cycles.** The planner's search for closing sets is budgeted, so it is not proven complete on dense cyclic graphs. Verification found 0 oracle errors but did not probe for a graph that exhausts the cap.
- **Restart at maximum volume.** Replay takes about 30 s on 2 CPUs (29.6 s measured, 60 s limit) and about 2 GiB of memory. A slower host would approach the 30 s figure in `CONTRACTS.md`.
- **Cold reads after restart.** p99 387 ms, max 531.6 ms.
- **Late scans.** A 200 to a late scan older than the deployment's latest scan shows the deployment as it is now (REQ-431).

## 8. Evidence map

`room.json` holds 1,719 events: 69 agent and 2 human text messages, 662 tool calls. The commits below show each blind suite landing before the build it tests.

| Stage | Contract | Blind suite (before build) | Final build | Gate-accepted and frozen |
|---|---|---|---|---|
| 1 | `860fe3d` | `93c0413` | `ada6063` | `222c820` |
| 2 | `f30b293` | `f6599bc` | `3620c42` | `74a5dd1` |
| 3 | `d8e6ead` | `521439e` | `097e817` | `08a6526` |
| 4 | `fec75ab` | `7bfc0ff` | `4392c99` | `09867ea` |


| Rubric criterion | Evidence |
|---|---|
| Factory: generic | `mandates/*.md` |
| Factory: effective | `stage-1/` to `stage-4/`, each `docs/CHECK_REPORT.md` |
| Factory: reusable | this file |
| Agent teamwork | `room.json`: handoffs, verdicts, the Stage 2 ruling; commit history |
| App | Stage 4 dashboard at `/dashboard` |
| Exposure score | planner tables above, `stage-N/verify/bench/` |
