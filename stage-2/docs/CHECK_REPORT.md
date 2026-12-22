# Stage 2 CHECK_REPORT (Verifier)

Builder build commit: `3620c424d805b7182641c696e6cbd1ee0fed44fb`. Blind commit (suite written from the spec before reading any `stage-2/` source): `f6599bcffaf9a8befa5632c13bbd109bc09f1765`.
Target: image built from `stage-2/Dockerfile`, run as a container with `-e PORT=18090`. Tests use HTTP only, plus a headless Chromium for the dashboard. Crash tests use `docker kill -s KILL` plus `docker start` on the live container. I did not read the stage-2 source.

Result: **13/13 stage-2 HTTP tests, 4/4 dashboard browser tests, 25/25 stage-1 regression tests.** Planner: service 0.72% lower loss than the updated §14 baseline in aggregate, 3.06% lower than my rule-4-compliant reference; 0 rule 3/4 violations.

Suite revisions: in the first runs, 5 failures were bugs in my suite and none were service defects. They were a harness step that rewrote the export document, a dashboard login race, a console-error check that counted my deliberate wrong-token probes, a seed too small to catch number formatting, and a missing Chromium executable path. I fixed those and re-ran everything on build `3620c42`.

## Per-area results
| Area | Test(s) | Result |
|---|---|---|
| Ecosystem shapes: `ecosystem` on every record, default plain, invalid values (null, wrong case, non-string) on release, advisory, scan, yank, `?ecosystem=`; package order by ecosystem then name | t2_ecosystem_shapes | PASS |
| Same package name in two ecosystems is independent (releases, advisories, exposures, filter plus cursor) | t2_ecosystem_independence | PASS |
| Version grammar, all four ecosystems (about 70 valid and 80 invalid vectors), 64-char boundary, range bounds in the advisory's ecosystem, equal bounds under equivalence rejected | t2_version_grammar | PASS |
| Ordering, all four ecosystems: pair matrices (about 150 versions, introduced and fixed bounds) against my independent oracle, including wren numeric > alphanumeric and build ignored, heron epoch/padding/dev<a<b<rc<none<post, crane `~`, letters vs `.`/`+`, empty digit runs, epoch, revision 0 | t2_orderings | PASS |
| Same-version rules: duplicate releases, scans and yanks by equivalent text; text kept as written; rescan updates text without reopening; plan upgrade written as released | t2_equivalence | PASS |
| Shared-slot accounting (heron x3 in one slot, plain one slot each), slots 0 to 20 | t2_plan_shared_slots | PASS |
| Rules 3 and 4, slot-aware, brute force on 45 random fleets with yanks and freezes across all four ecosystems | t2_plan_random_oracle | PASS |
| Yanks: auth, validation, `unknown_release`, `already_yanked`, replay, never a plan target, after-plan yank | t2_yanks | PASS |
| Freezes: boundaries (from=until=day, until=plan day, day outside), team own vs foreign 404, feed/scanner 403, validation, 2^63 bound, replay | t2_freezes | PASS |
| Stage-1 export import: built from the frozen stage-1 image, state equal, all stored responses replay with identical content (15/15 byte-identical), old tokens `token_taken`, stale day continues, tampered documents 422 with state unchanged | t2_import_stage1 | PASS |
| Stage-2 export/import round trip including yanks and freezes | t2_export_roundtrip | PASS |
| Concurrency: 50 in flight, exactly one winner for duplicate yanks, plans and equivalent releases; same-key replies identical | t2_concurrency | PASS |
| Durability: kill -9 and restart; yanks, freezes, shared plans, ecosystems and replays survive | t2_persistence | PASS |
| Dashboard (1440 px and 768 px): nothing visible before open; blank, wrong and team tokens show the error and clear the fleet; five summary integers equal the API (risk above 1,000,000 as a plain integer); first 50 rows in API order; row package, version, due and state (exploited > overdue > open); ecosystem select with five values and filter; refresh keeps token and filter; no horizontal overflow; zero external requests; zero console errors; empty-fleet state | test_dashboard.py (4 tests) | PASS |
| Stage-1 regression (all 25 stage-1 checks, including kill -9 under load) | regress1.py with `NORM=1` | PASS |

## Latency (HTTP, measured per request)
| Run | n | p50 | p99 | max |
|---|---|---|---|---|
| Stage-2 suite, all requests | 2,854 | 2.3 ms | 56.3 ms | 66.5 ms |
| Stage-2 suite, 50-way concurrency | 350 | 28.4 ms | 63.8 ms | 66.5 ms |
| Stage-1 regression, all requests | 7,770 | 12.2 ms | 38.2 ms | 59.2 ms |
| Stage-1 regression, 50-way concurrency | 3,691 | 16.1 ms | 48.4 ms | 59.2 ms |
| Planner benchmark, plan requests | 720 | 3.3 ms | 5.6 ms | 9.6 ms |

All p99 values are well under the 500 ms budget.

## Planner benchmark (REQ-083)
- **Setup:** `bench/sim2.py` is my own quarter simulator: 12 fixed seeds (2000-2011) over 6 sizes (8 to 300 deployments, slots 1-2 up to 20-60), 60 days each, with all four ecosystems, yanks, freezes, exploited flags and plan carry-out by scans. The loss and rule 3/4 oracle are computed locally and share no code with the service. Every plan, from the service and from both policies, is checked for rule 3 and rule 4 with shared-slot accounting.
- **Baseline:** the updated §14 policy, slot-aware, ecosystem-aware, with no frozen deployment and no yanked release.
- **Reference alternative:** a group-value heuristic. The version is chosen to maximise weight closed minus weight newly opened. The (package, version) group with the highest summed net value is picked per slot, re-evaluated after each pick. Free riders are added at non-negative net. Slots are filled as rule 4 requires.
- **Spec-compliance finding on my reference (closed):** my first version of the reference left slots empty when net value was not positive. That breaks rule 4, and the architect ruled it invalid as a target. The numbers below are for the rule-4-compliant reference (0 oracle errors for baseline, reference and service).
- **Loss, summed over 12 seeds:** baseline 172,013,730; reference alternative 176,002,575; service 170,770,435.
- **Service vs baseline:** 0.72% lower in aggregate (mean per-seed 1.69% lower). It is lower on 10 of 12 seeds, equal on seed 2006, and worse on seed 2001, by 0.59%.
- **Service vs reference:** the service is 3.06% lower in aggregate. The compliant reference does not beat it.
- **Oracle errors:** 0, across all service plans.

## Notes
- Slot sharing: the plan fills heron shared slots with all free riders at slots=1 (3 of 3 planned); at slots=3 it plans 5 upgrades for 3 slots.
- The stage-1 export used for the import test came from the frozen stage-1 image (`docker build` of `stage-1/` read-only).
- Logs were written to `logs/` and kept out of the commit. The generated stage-1 export fixture is git-ignored.
