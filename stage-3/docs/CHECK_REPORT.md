# Stage 3 CHECK_REPORT (verifier)

Build under test: `097e8178cd3fa43931e4fa1d1f11ed059f82daf0` (supersedes 27b1ce6 and 26aebcd). Blind suite commit: `521439e964ddeb0173bbf644e2fff7fa173aae3a` (written before any `stage-3/` source was read; later verify commits only fix my own suite bugs and add benchmarks). Method: image built from `stage-3/Dockerfile`, started with `-e PORT`, HTTP only; crash tests use `docker kill -s KILL` + `docker start` on the live container. Source was not inspected.

## Results
| Suite | Result |
|---|---|
| `test_blind3.py` (stage 3 HTTP) | 12/12 |
| `regress2.py` (stage 2 suite, requires/via fields normalised) | 13/13 |
| `regress1.py` (stage 1 suite) | 25/25 |
| `test_dashboard.py` (headless Chromium, 1440 and 768 px, no external requests, no console errors) | 4/4 |
| `bench/sim3.py` rule 3/4 oracle on service plans (12 seeds) | 0 errors |

Flake disclosure: in one of four full-suite runs on this build `t3_persistence` failed with "no health after restart" (60 s). It passed in the other three full runs and in two isolated runs; restart to healthy measured 1.9 s each time. I could not reproduce it and attribute it to a host hiccup, not to the service.

## Per-REQ
| REQ | Check | Result |
|---|---|---|
| 301/302 requires validation (<=10, own package, duplicates, ecosystem order, always shown, `[]` default) | t3_requires_validation | PASS |
| 310-312 via (listing edges per D27, cycles, diamonds, unrun requirement ignored, recomputed after rescan, ecosystems separate) | t3_via | PASS |
| 320/321/323 rule 3 and exact rule 4 over small dependency fleets (all sets of one deployment's upgrades, slots and slot sharing) and the api/worker/libz spec example (slots 0-10) | t3_spec_example, t3_plan_oracle | PASS |
| 330-335 as_of on exposures, summary, deployments: equals the live view recorded at the end of that day, gap days, boundaries, invalid matrix, check order, team visibility, export/import round trip | t3_as_of_* | PASS |
| 340 import of stage-1 and stage-2 exports: byte-identical replays (20/20 and 14/14), as_of floor, token_taken, tampered doc 422, quarter continues | t3_import_* | PASS |
| 004 persistence across kill -9 with history, requires and via | t3_persistence | PASS |
| 005 concurrency with requires and as_of reads | t3_concurrency | PASS |
| 323/336 max volume, adversarial graph, as_of reads | t3_scale | PASS |
| Stage 1 and stage 2 REQs, dashboard | regress1, regress2, dashboard | PASS |

## Latency (HTTP, container)
| Scope | n | p50 | p99 | max |
|---|---|---|---|---|
| test_blind3 all requests | 7208 | 3.5 ms | 38.0 ms | 149.9 ms |
| test_blind3 concurrent/heavy (50 in flight) | 3693 | 18.1 ms | 45.8 ms | 149.9 ms |
| stage 1 regression | 7602 | 13.5 ms | 42.0 ms | 74.8 ms |
| stage 2 regression | 2854 | 4.2 ms | 59.5 ms | 70.9 ms |
| sim3 plan requests | - | 3.0 ms | 6.8 ms | 26.9 ms |

Max-volume plan requests (`bench/cycle_latency.py`: 300 deployments, 100 packages, 3000 releases, 600 advisories, 9,906 open exposures):
| Graph | slots=60 | slots=1000 |
|---|---|---|
| typical (no requires) | 250-260 ms | 290-330 ms |
| every package in a 4-cycle of requirements | 423-435 ms | 536-570 ms |
The worst single plan request is 570 ms, under the 900 ms limit set by the architect. The first full run had one non-plan request at 583 ms in the stage 1 regression (p99 was 313 ms there because of a 50-way burst); the re-run on this build has max 74.8 ms.

## Planner benchmark (`bench/sim3.py`, 12 fixed seeds 3000-3011, 40 days, deps 6..120, slots 1..30, includes tight capacity and large scale)
Baseline = the spec starting policy (single upgrades, then a bundle with the fewest upgrades). Alternative = value-ranked bundles followed by the baseline walk as a rule-4 fill (so it is rule-4 compliant). The oracle checks rule 3 and rule 4 only for plans taking fewer than `slots` slots. Rule 4 enumeration is exhaustive for sets of up to 3 upgrades on fleets up to 60 deployments and up to 2 on the 120-deployment fleets; the exhaustive proof of rule 4 over all sets is in `t3_plan_oracle`.

| Policy | Total loss | vs baseline |
|---|---|---|
| spec baseline | 51,249,325 | - |
| my alternative | 51,378,700 | +0.25% (worse) |
| service | 50,955,450 | -0.57% (better); mean per-seed -0.95%; worse than baseline on 1 of 12 seeds |

The service is 0.83% better than my alternative, so there is no optimisation finding. Oracle errors: 0. (Round note: an earlier version of my oracle flagged full plans; that was my bug and is fixed. A free-rider omission found by the builder was fixed in 26aebcd and the net >= 0 rule in 097e817.)

## Known limitation (recorded per architect ruling)
The builder's search for closing sets is budgeted (400 nodes, retry 20,000, plan-wide retry cap); on dense cyclic graphs a seed can be dropped once the cap is spent, counted in `planner.LAST_STATS["incomplete"]`. Evidence from this verification: 0 oracle errors in `t3_plan_oracle`'s exhaustive fleets and in the 12-seed benchmark; I did not probe for a graph that exhausts the cap.
