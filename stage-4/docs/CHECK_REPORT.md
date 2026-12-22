# Stage 4 CHECK_REPORT (verifier)

Build under test: `4392c99673ead1875360a60e9b0dbb54dacc75e8`. Blind suite commit: `7bfc0fff6610774accfa52e6c6af99288001d07f` (written from the spec and `CONTRACTS.md` only, before any `stage-4/` source was read; later verify commits fix bugs in my own suite and add benchmarks). Method: image built from `stage-4/Dockerfile`, run with `--cpus 2 --memory 3g -e PORT`, HTTP only; crash tests use `docker kill -s KILL` + `docker start` on the live container. Source was not inspected.

## Results
| Suite | Result |
|---|---|
| `test_blind4.py` (stage 4 HTTP, independent timeline/world oracle) | 15/15 |
| `regress3.py` (stage 3 suite, stage-4 fields normalised) | 12/12 |
| `regress2.py` (stage 2 suite) | 13/13 |
| `regress1.py` (stage 1 suite) | 25/25 |
| `test_dashboard.py` (headless Chromium, 1440 and 768 px, no external requests, no console errors) | 4/4 |
| `bench/sim4.py` rule 3/4 oracle on service plans (12 seeds, accepted exposures excluded, failed upgrades modelled) | 0 errors |

Suite corrections (my bugs, not service defects): in the first run 3 of 15 stage-4 tests failed because of my own mistakes (a key-reuse check against an unknown advisory, an `as_of` read taken before the amendment day, advisory days that went backwards during the scale setup); fixed and re-run. One stage-1 regression expectation was updated on purpose: a scan 3 days below the highest day is now accepted into the state step (REQ-430), so that test now sees `unknown_release` instead of `stale_time` for an unreleased version.

## Per-REQ
| REQ | Check | Result |
|---|---|---|
| 401-404 amendments, withdrawals, `withdrawn` 409s, replay and key reuse, validation matrix, roles, check order, advisory fields `amended_day`/`withdrawn_day` | t4_amend_withdraw | PASS |
| 410 exploited `since` (bounds, bool/float/string, equal to day, before publication, 409 order, backdating, known cut) | t4_exploit_since | PASS |
| 420-422, 431, 441 exposure lifecycle, fix_by on read-day severity, retroactive late scans, interval split/merge/reopen, weights, summary, known worlds | t4_timeline_oracle (6 random programs, about 650 accepted requests, 50 late scans, live + as_of + known compared on ~280 reads), t4_known_worlds | PASS |
| 430 late-scan window (highest-14 inclusive, -15 refused, day 0 edge, highest does not move, replay before stale_time, other requests keep strict rule, unknown_release by existence) | t4_late_scans | PASS |
| 440 `known` validation matrix, 404 before 422, team scope, ignored parameters, limit/after/ecosystem ordering | t4_known_validation | PASS |
| 450-452 acceptances (roles, 404/409/422 matrix, check order, replays, overlapping and single-day acceptances, accepted exposures stay listed, weight 0, not overdue, `accepted_until`, not_exposed after closure and withdrawal), plan skips accepted exposures | t4_acceptances, t4_plan_accepted | PASS |
| 460 failed upgrades (same upgrade planned again on the next window until the scan reports it) | t4_failed_upgrades | PASS |
| 470 imports of stage-3, stage-2 and stage-1 exports from the frozen images (byte-identical replays 21/21, 19/19, 14/14; scan and known floors; as_of history for stage-3; tampered documents 422; quarter continues) | t4_import_stage3/2/1 | PASS |
| 470/004 stage-4 export/import round trip and kill -9 keep the whole timeline (live, as_of, known, replays) | t4_roundtrip_persistence | PASS |
| 005 racing late scans, amendments, withdrawals, acceptances at 50 in flight | t4_concurrency | PASS |
| 442 first-touch reads, late-scan insertion at max volume | t4_scale, bench/restart_memory.py | PASS |
| Stage 1-3 REQs and dashboard | regress1/2/3, dashboard | PASS |

## Latency (HTTP, container with 2 CPUs and 3 GiB)
| Scope | n | p50 | p99 | max |
|---|---|---|---|---|
| test_blind4 all requests | 9951 | 2.7 ms | 38.1 ms | 440.8 ms |
| test_blind4 scale phase (writes and first-touch reads, 300 deployments, 3,000 releases, 600 advisories) | 3536 | 3.1 ms | 36.6 ms | 49.8 ms |
| stage 1 / 2 / 3 regression | 7668 / 2854 / 7208 | 13 / 2 / 7 ms | 37 / 45 / 39 ms | 54 / 50 / 122 ms |
| sim4 plan requests | - | 3.2 ms | 15.7 ms | 21.0 ms |

Max volume (`bench/restart_memory.py`: 300 deployments x 30 packages, 54,000 scans over 180 days with 5% late scans, 3,000 releases, 600 advisories, amendments and plans; 9,426 open exposures):
- Writes: p50 3.3 ms, p99 13.7 ms, max 227.6 ms.
- Memory: 1.33 GiB loaded, 1.99 GiB after a SIGKILL restart, 2.01 GiB after first-touch reads (limit 3 GiB; the architect's 2.5 GiB ceiling holds).
- SIGKILL restart to healthy: 29.6 s (limit 60 s; this is close to the 30 s figure in `CONTRACTS.md`, so on a slower host it would approach the contract number). State identical before and after.
- First-touch `as_of`/`known` reads right after that restart (160 requests, cold): p50 10.4 ms, p99 387 ms, max 531.6 ms. The p99 is under 500 ms; the max is above 500 ms but under the 1 s per-request limit. Warm first-touch reads in the other runs: p99 23 ms, max 32 ms.

## Planner benchmark (`bench/sim4.py`, 12 fixed seeds 4000-4011, 40 days, deployments 6..120, slots 1..30; 20% of deployment-days fail all their upgrades; severity amendments, withdrawals, late exploit flags with `since`, acceptances)
Baseline = stage-3 starting policy with accepted exposures left off. Alternative = value-ranked bundles followed by the baseline walk as rule-4 fill (rule-4 compliant). Rule 4 is checked only for plans taking fewer than `slots` slots, over sets of up to 3 upgrades (2 on the 120-deployment fleets); the full exhaustive rule 3/4 proof over small fleets is in the stage-3 regression (`t3_plan_oracle`). The simulator does not model late scans (they are covered by the oracle tests).

| Policy | Total loss | vs baseline |
|---|---|---|
| baseline | 52,461,340 | - |
| my alternative | 52,605,115 | +0.27% (worse) |
| service | 52,250,770 | -0.40% (better); mean per-seed -0.84%; worse than baseline on 2 of 12 seeds |

The service is 0.68% better than my alternative, so there is no optimisation finding. Oracle errors: 0. The `summary.risk` the service reports matched my model's weights (amendments, acceptances, late flags) at every checked day.

## Known limitations
- The stage-3 dense-cycle search budget is unchanged (documented in stage 3).
- Restart replay at full volume takes about 30 s on 2 CPUs, and about 2 GiB of memory.
- A 200 to a late scan that is older than the deployment's latest scan shows the deployment as it is now (architect-confirmed, REQ-431).
