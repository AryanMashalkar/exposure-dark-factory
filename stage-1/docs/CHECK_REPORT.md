# Stage 1 CHECK_REPORT (Verifier)

Builder build commit: `ada6063be88989747fb4dda94205577be38f6a69`. Blind suite commit: `93c04135d14693100e3f92886d25a6cfd507f077` (written from the specification before any `stage-1/` source was read).
Target: image built from `stage-1/Dockerfile`, run as a container with `-e PORT=18080`. The suite talks to it over HTTP only. Crash tests use `docker kill -s KILL` plus `docker start` on the live container.

Result: **25/25 tests pass** (`stage-1/verify/test_blind.py`). Benchmark: 12 seeded quarters, 0 oracle errors.

Test-suite revisions: in the first full run, 5 tests failed because of defects in my own suite (wrong expected counts and arithmetic, range indexing in the oracle, a stale-vs-already_planned ordering assumption, and test data using unreleased versions). I corrected the suite and re-ran. None were service defects.

## Per-REQ results
| Area | REQ | Test(s) | Result |
|---|---|---|---|
| Health, delivery | 001-003 | t_health, container build and run | PASS |
| Durability: kill -9, restart, replay | 004 | t_persistence (two kills), t_persistence_under_load (919/835 acknowledged writes replayed identically after SIGKILL) | PASS |
| Concurrency: 50 in flight, exactly one winner for duplicate releases, plans, exploited flags, and token claims; same-key replies identical | 005 | t_concurrency | PASS |
| Check order 401/403, 404, 422, idempotency, stale_time, state | 010, 013, 014 | t_auth_matrix, t_check_order | PASS |
| Error shape, validation (versions, names, ids, ints vs bool/float, unknown fields) | 011, 012, 015, 016 | t_validation_releases, t_idempotency_header_validation, t_advisories | PASS |
| Reset and invalid reset leave state intact | 020 | t_reset | PASS |
| Export and import equivalence, replay after import, invalid import leaves state intact | 021 | t_export_import | PASS |
| Tokens: rotation, token_taken (current, rotated-out, ops/feed/scanner), role forms | 030, 031 | t_tokens | PASS |
| Releases | 040 | t_release_dup | PASS |
| Advisories and exploited | 050-052 | t_advisories | PASS |
| Scans and deployments | 060, 061 | t_scans | PASS |
| Changes | 062 | t_changes | PASS |
| Exposures: open, close, reopen as a new exposure, publication, exploited flag, range boundaries, 1.10.0 > 1.9.0 | 070 | t_exposure_open_close_reopen, t_exposure_publication_exploited_ranges | PASS |
| fix_by thresholds (7/30/90/180 at 100, 90, 89, 70, 69, 40, 39, 0); fix_by not moved by changes | 071 | t_fixby_thresholds, t_overdue_and_summary | PASS |
| Exposure paging (`limit`, `after`, `has_more`, team scoping, 404 before 422) | 072 | t_exposures_paging | PASS |
| Plans: slots=0, one per day, rule 3, rule 4 (40 random fleets, brute-force oracle), plan changes nothing a deployment runs | 080-082 | t_plan_basics, t_plan_rules_random, t_plan_slot_counts | PASS |
| Planner quality (REQ-083) | 083 | bench/sim.py | PASS (see below) |
| Weight formula, exact arithmetic, overdue boundary (day == fix_by is not overdue), summary | 090, 091 | t_overdue_and_summary | PASS |
| Idempotency: replay of success and of refusals, key reuse on a different body or path, caller scoping, survives token rotation, survives restart and import | §12 | t_idempotency, t_persistence, t_export_import | PASS |
| Data-volume load (300 deployments, 3,000 releases, 600 advisories, 30 packages per deployment) | §2 | t_latency_scale | PASS |

## Latency (HTTP, measured per request)
| Scope | n | p50 | p99 | max |
|---|---|---|---|---|
| All requests in the suite | 7,423 | 14.1 ms | 41.7 ms | 62.0 ms |
| Under 50-way concurrency | 3,691 | 15.9 ms | 50.5 ms | 62.0 ms |
| Plan with slots=1000 at full volume (300 deployments, 3,000 releases, 600 advisories) | 1 | | | 15-21 ms (788 upgrades) |

All p99 values are under the 500 ms budget.

## Planner benchmark (REQ-083)
- **Setup:** `bench/sim.py` is my own quarter simulator. It uses 12 fixed seeds across 6 sizes (8 to 300 deployments, tight slots 1-2 up to 20-60), 60 days each, with periodic releases, advisories, exploited flags, and plan carry-out through scans. The loss and rule 3/4 oracle are computed locally and share no code with the service.
- **Baseline and alternative:** the baseline is the spec §14 policy. The alternative is a stronger net-value heuristic of mine.
- **Loss, summed over 12 seeds:** baseline 202,209,095; alternative 200,348,030; service 200,128,300.
- **Service vs baseline:** 1.03% lower in aggregate (mean per-seed 6.63% lower). It is better on 11 of 12 seeds and worse on 1 (seed 1004: +0.07%).
- **Service vs alternative:** the service is 0.11% lower, so my alternative does not beat it by more than 3%.
- **Oracle errors:** 0 (rule 3 and rule 4 checked on every service plan, and `/summary` risk and open count cross-checked against my own model on sampled days).
- **Plan latency:** p50 2.7 ms, p99 4.5 ms, max 12.8 ms.

## Notes
- The builder's deviation (oldest rather than newest of equal-value versions) is not spec-contradictory. The spec leaves the choice open.
- Logs were written to `logs/` and kept out of the commit.
