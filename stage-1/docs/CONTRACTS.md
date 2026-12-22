# Stage 1 CONTRACTS — Exposure service

Owner: Architect. Builder and Verifier must not edit this file. Spec = the Stage 1 spec text pasted in the handoff messages ("§" = spec section).
Folder layout: `stage-1/Dockerfile`, `stage-1/RUN.md`, `stage-1/src/`, `stage-1/tests/` (Builder); `stage-1/verify/`, `stage-1/docs/CHECK_REPORT.md` (Verifier).

## Latency budget
Spec hard limit: 1 s per request (10 s for `/_test/reset`, `/_test/import`). Budget = 50%: **p99 < 500 ms per request, 5 s for reset/import**, at 50 in flight, max data volume (20 teams, 300 deployments, 100 packages, 3000 releases, 600 advisories, 30 packages/deployment). `POST /plans` at max volume is the heaviest call and must meet the budget. Start-to-healthy < 30 s (limit 60 s), also after restart with max data.

## Requirements

### Delivery
- REQ-001 Dockerfile builds offline-at-runtime image; `RUN.md` has one build+run command; service listens on `0.0.0.0:$PORT`. (§2 "Deliver an HTTP service, a Dockerfile and a RUN.md…")
- REQ-002 `GET /health` → 200 with no auth once ready (state loaded); never 200 before. (§4)
- REQ-003 No outbound network use at runtime; no network-dependent start. (§2)
- REQ-004 Durability: every state change is persisted (fsync/synchronous=FULL) before its response is sent. After `kill -9` + container restart every previously sent response is still true: state, highest day, tokens, idempotency records. Persisted data lives on a path that survives container restart (declare `VOLUME`/data dir; works also when no volume mounted, using the container's writable layer). (§2 "every response the service has sent stays true after it")
- REQ-005 Concurrency: up to 50 in flight; each state-changing request is atomic and serialised (stale_time, idempotency, slot limits, uniqueness never violated by races); reads see a consistent snapshot. (§1 "concurrent requests and retries")

### Request pipeline (§4)
- REQ-010 Check order, first failure wins: 401/403 → path ids 404 → body/headers 422 → idempotency (replay / reuse 409) → `stale_time` 409 → state checks. Query-parameter ids (`deployment_id` filter) count as path ids (404 before 422 on `limit`/`after`).
- REQ-011 Error body exactly `{"error":{"code","message"}}`. Codes: unauthenticated(401), forbidden(403), not_found(404), validation_failed(422), stale_time, already_released, already_exists, already_exploited, unknown_release, already_planned, token_taken, idempotency_key_reuse (all 409). Unknown route → 404 not_found; wrong method → 404/405 with the error envelope.
- REQ-012 422 validation_failed for: malformed JSON, non-object body, missing field, wrong type (bool is not an integer; floats incl. `1.0` are not integers), out-of-range value, **any unknown field in the body or any nested object**. Unknown path id → 404.
- REQ-013 Auth: missing/malformed/unknown bearer token → 401. Known token not allowed for the call → 403 (role table §5: feed = POST releases/advisories/exploited; scanner = POST scans; team = GET own deployment, GET /exposures; ops = POST plans/changes/tokens, GET deployment/exposures/advisory/summary). Feed and scanner may not read anything (403). A team requesting another team's deployment (GET deployment, `deployment_id` filter) → 404 not 403. Auth precedes everything, even on unknown paths ids.
- REQ-014 Days: every state-changing request has integer `day` ≥ 0 (422 otherwise). `day` < highest accepted day → 409 stale_time, nothing changes. Highest day rises only on 200/201 (never on refusal, never on replay). `day` == highest is accepted. Reset sets highest day 0.
- REQ-015 Versions: regex `^(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})$` with full-match (no trailing newline/space); compare numerically per component. Else 422. Package names `^[a-z0-9][a-z0-9-]{0,63}$`; ids `^[A-Za-z0-9_.:-]{1,64}$`; string ordering = plain code-point/byte order.
- REQ-016 Ranges: object with exactly `introduced` and `fixed` (both required, each version or `null`); if both versions then introduced < fixed else 422. `{null,null}` is legal. Inside test: (introduced null or v ≥ introduced) and (fixed null or v < fixed).

### Reset / state transfer (§4, §13)
- REQ-020 `POST /_test/reset` (no auth) validates the body exactly per §4 (unique non-empty ids and tokens across teams, feed/scanner/ops tokens too; criticality int 1–5; windows non-empty distinct ints 0–6; deployment team exists; no extra fields) → 204, replacing ALL state including releases, advisories, scans, plans, idempotency records, token history. Invalid → 422, state unchanged. Teams/deployments only change via reset/import (deployments' criticality/windows via changes).
- REQ-021 `GET /_test/export` returns one JSON doc; `POST /_test/import` of it → 204 and the service then behaves identically (incl. stale day, replays of idempotent requests, token history, exposures with `opened_day`/`fix_by`, plans). Round-trip export→import→export is identical. Anything not produced by the service (wrong shape/format marker/version, failed integrity checksum, dangling references, duplicates) → 422 and state unchanged (validate fully, then swap atomically). Both survive restart.

### Tokens (§5)
- REQ-030 `POST /tokens` (ops): body = `token` (non-empty string), `day`, and exactly one target: `team_id` | `feed:true` | `scanner:true` (also accept `role` ∈ {`feed`,`scanner`} alone, or `role:"team"` with `team_id`). Any other combination/extra field → 422. Unknown team → 404 (state step, after stale check). Response 200 `{"token":{"team_id":<id>,"day":d}}` for a team; for feed/scanner `{"token":{"role":"feed"|"scanner","day":d}}`; the token value is never echoed.
- REQ-031 A token any caller holds or has ever held since the last reset/import (reset-time, rotated-out, ops/feed/scanner/team) → 409 token_taken. After success the old token of that caller → 401 immediately; new token acts as that caller. Ops cannot rotate its own token.

### Releases (§6)
- REQ-040 `POST /releases` (feed): `{package, version, day}` → 201 `{"release":{package,version,day}}`; duplicate (package, version) → 409 already_released. A package exists once it has a release.

### Advisories (§7)
- REQ-050 `POST /advisories` (feed): fields advisory_id, package, ranges (1–10), severity int 0–100, likelihood int 0–1000, day. Duplicate id → 409 already_exists (state step). 201 with advisory object `{advisory_id, package, ranges, severity, likelihood, published_day=day, exploited_day:null}`. Package need not have releases.
- REQ-051 `POST /advisories/{id}/exploited` (feed): body exactly `{day}`; 200 advisory with `exploited_day=day`; already flagged → 409 already_exploited; unknown id → 404 (path).
- REQ-052 `GET /advisories/{id}` (ops) → `{"advisory":{…}}`; unknown → 404.

### Scans, deployments (§8)
- REQ-060 `POST /deployments/{id}/scans` (scanner): `{day, packages:[{package,version}]}`; empty list = runs nothing; duplicate package → 422; unreleased (package,version) → 409 unknown_release (state step). Replaces entire run-set. Sets `last_scan_day=day`. 200 `{"deployment":{…}}`.
- REQ-061 `GET /deployments/{id}` (team own, ops) → deployment object with `packages` sorted by package name, `last_scan_day` null before first scan. Only scans (and nothing else, not plans) change what runs.
- REQ-062 `POST /deployments/{id}/changes` (ops): `day` plus at least one of `criticality` (1–5) / `windows` (non-empty distinct 0–6); none → 422. Takes effect from request `day` on (records, weights, later plans); does not alter any open exposure's `opened_day`/`fix_by`. 200 deployment.

### Exposures (§1.2, §9)
- REQ-070 Exposure opens exactly when (deployment runs advisory's package at a version in some range) starts to hold: at a scan (`opened_day`=scan day) or at advisory publication (`opened_day`=advisory `day`, for every deployment currently running a vulnerable version). It closes when it stops holding (scan, never otherwise). Continuing exposures across scans keep `opened_day`/`fix_by`; `version` shows current running version. Close then hold again = new exposure with new `opened_day`/`fix_by`.
- REQ-071 `fix_by = opened_day + {7 if sev≥90; 30 if 70–89; 90 if 40–69; 180 if <40}`, fixed forever. `exploited` = advisory has `exploited_day` (turns true for already-open exposures). `overdue` = highest accepted day > fix_by (evaluated at read time).
- REQ-072 `GET /exposures` (team→own deployments only, ops→all): `{"exposures":[…],"has_more":bool}`, sorted by deployment_id then advisory_id (string order); item fields exactly `deployment_id, advisory_id, package, version, opened_day, fix_by, exploited, overdue`. `limit` int 1–500 default 100 (non-integer/out of range → 422); `after` = `<dep>/<adv>` (exactly two valid ids joined by one `/`, else 422) → entries strictly after; `has_more` true iff more entries exist beyond the page. Unknown or foreign (to a team) `deployment_id` → 404. Pagination is stable while paging.

### Plans (§1.3–1.4, §10)
- REQ-080 `POST /plans` (ops): `{day, slots}` slots int 0–1000. One plan per day → 409 already_planned (state step; but stale_time precedes it). 201 `{"plan":{day,slots,upgrades:[{deployment_id,package,version}]}}`. Upgrades sorted by deployment_id then package (Decision D4).
- REQ-081 Rule 3 (hard): every upgrade's deployment has plan day (`day mod 7`) in its current windows; package is currently run by it; version is a released version strictly newer than the running one; ≤ `slots` upgrades; ≤ 1 per (deployment, package). Plan changes nothing about what runs; it does raise highest day.
- REQ-082 Rule 4 (hard): if `len(upgrades) < slots`, then no (deployment, package) without an upgrade, on an eligible deployment, has a released newer version that would close ≥1 open exposure of that pair. I.e. fill the plan whenever any closing upgrade remains. Every chosen upgrade should close ≥1 open exposure.
- REQ-083 Optimisation (see "Optimisation objective").

### Risk (§11)
- REQ-090 weight(d) = criticality(d) × severity × (10 if exploited_day ≤ d else 1) × (5 if d > fix_by else 1), exact integer arithmetic (use arbitrary precision/int64-safe).
- REQ-091 `GET /summary` (ops): `{day, open_exposures, overdue, exploited_open, risk}` evaluated at highest day with current criticalities.

### Retries (§12)
- REQ-100 Listed POST endpoints require `Idempotency-Key` header, 1–200 chars with no control chars; missing/empty/too-long → 422 (at the body step, before replay detection).
- REQ-101 Keys are scoped to the caller identity (feed / scanner / ops), not the token; they survive token rotation. Same key + same method/path + deep-equal parsed body → return the first stored response (status and body byte-equivalent), no effect, no day change, even if now stale, even after restart. Same key with different body or path → 409 idempotency_key_reuse. Refusals reached at/after the key step (stale_time, any 409 state refusal, 404 body-team in /tokens) are stored and replayed; refusals before it (401/403/path 404/422) are not stored. The stored responses are persisted atomically with the state change in the same durable write.

## System invariants
- I1 What a deployment runs = its latest scan only (never altered by plans/changes/advisories).
- I2 Open exposures set = function(current run-sets, advisories) always; no open exposure for non-vulnerable versions; no duplicates per (deployment, advisory).
- I3 `fix_by`, `opened_day` immutable for a given exposure life.
- I4 Highest day monotone non-decreasing between resets; moves only on 200/201.
- I5 ≤1 plan per day; plan upgrades obey rules 3 and 4.
- I6 A token is never reused; a rotated token never authenticates.
- I7 Replays never mutate; response equals first.
- I8 Persistence is crash-consistent: a response is only sent after the durable commit; no partial writes visible after restart.

## State transitions
- scan(d): run-set := list; recompute exposures for that deployment: new holds open (opened_day=d), no-longer-holding close, continuing keep; last_scan_day=d; highest=max.
- advisory(d): add; open exposures for deployments running vulnerable versions (opened_day=d).
- exploited(d): advisory.exploited_day=d; exposures' `exploited`=true.
- change(d): criticality/windows replaced from d; exposures untouched.
- plan(d): record plan; nothing else.
- token: replace credential; add old & new to the "ever held" set.
- reset/import: replace everything atomically.

## Optimisation objective (REQ-083)
Quarter loss (§11) = Σ over days of weights of exposures holding after that day's plan is carried out (scanner then reports the upgrades; newly entered vulnerable versions count). **The §14 starting policy is a floor to beat, never the target.** Builder must:
1. Implement the §14 baseline in `tests/` as a reference planner (not in the service) and a quarter simulator (seeded generator: deployments with varied windows/criticality, releases, advisories published over days, exploit flags, scans after plans; slots both scarce and plentiful; 90–180 days) in `stage-1/tests/sim/`.
2. Benchmark at least: (a) baseline; (b) per-(deployment,package) value greedy where value = total weight (on plan day) of all open exposures on that pair closed by the chosen version, minus weight of exposures the version would newly open; (c) (b) plus look-ahead: weight a pair by days until the deployment's next window (value × days of exposure saved, with known `fix_by` ×5 and exploited ×10 escalations before then), and version choice minimising newly opened exposures then preferring the newest released version; plus any further idea. Per-pair independence makes single-day top-`slots` selection by value optimal for the myopic objective; look-ahead is the added gain.
3. Ship the best strategy whose mean quarter loss is strictly below baseline on aggregate and not above baseline on any single seeded scenario by more than noise (document numbers in `tests/sim/RESULTS.md`; target: clearly lower, e.g. ≥10% mean loss reduction). Rules 3 and 4 may never be sacrificed for loss.
4. Deterministic tie-breaks: higher value, then lower deployment_id, then lower package, then newest version.
Planner runtime at max volume ≤ latency budget.

## Behaviours sample checks do not cover (Verifier must probe)
Crash (`docker kill -s KILL`) + restart mid-load; replay after restart; token rotation then replay with new token; replay of a refused request (e.g. stale_time) after the day advanced; same key different path/body; key scoped across callers (feed and scanner may use the same key string independently); `after` cursor boundaries and `has_more`; exploited flag on already-open exposures; close/reopen = new exposure; changes not moving fix_by but changing weights; scan of unreleased package; 50 concurrent mixed requests incl. duplicate releases/plans (exactly one wins); rule 4 exhaustive check on small random fleets (brute-force that no closing candidate is left when under `slots`); rule 3 on every plan; plan with `slots=0`; export→reset→import equivalence; invalid import leaves state intact; versions `01.0.0`, `1.0`, `1.0.0 `, 10-digit components, `1.10.0 > 1.9.0`; overdue boundary (day == fix_by is not overdue); weight formula arithmetic on large values; plan benchmark vs baseline loss using the simulator.

## Decisions (ambiguities resolved)
- D1 `/tokens` body. Spec: "The body names exactly one of `role`, `feed` or `scanner`, and `team_id`" with example `{"team_id","token","day"}`. Chosen: exactly one target among `team_id` | `feed` | `scanner` (+ lenient `role` forms), plus `token` and `day`; example form is primary.
- D2 Idempotency storage. Spec: "That includes a first response that was a refusal." and "A repeat is recognised before the stale_time check". Chosen: record outcomes from the key step onward (stale_time and state 409/404), not 401/403/path-404/422, as the check order places those before the key.
- D3 Query-param `deployment_id`: "A `deployment_id` that is unknown… is 404" ranks with "the ids in the path" so precedes 422 on `limit`/`after`.
- D4 Plan upgrade order unspecified; chosen sorted by `deployment_id`, then `package` ("Wherever names or ids give an order, they compare as strings").
- D5 Plan upgrades must close ≥1 open exposure: "A plan makes fewer than `slots` upgrades only when no further upgrade allowed by 3 would close an open exposure" implies closing upgrades are the intended content; non-closing upgrades risk opening exposures and add loss.
- D6 Exposure `version` after scan keeps same exposure if the advisory still holds: "closes on the day it stops holding. An exposure that closes and later holds again is a new exposure."
- D7 `day` equal to highest accepted is accepted: "lower than the highest `day`… is refused".
- D8 Feed/scanner reading endpoints → 403: "A token that is known but not allowed to make the call is 403".
- D9 Idempotency-Key valid chars: spec gives only length 1–200; chosen: no control characters.
- D10 Unknown route/method: not specified; 404 (or 405) error envelope.
- D11 Plan day must also pass stale_time; a plan for a day with a window-less deployment simply has no upgrades for it (201 with possibly empty list).
- D12 Replay of `POST /tokens`: stored response is the 200 without token; replay works after rotation because keys are scoped to caller, not token.
