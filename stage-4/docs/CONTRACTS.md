# Stage 4 CONTRACTS — amendments, withdrawals, late exploits, late scans, `known`, acceptances

Owner: Architect. Stages 1–3 are frozen (s1 @ 222c820, s2 @ 74a5dd1, s3 @ 08a6526) and **must not be modified**. Stage 4 is a complete evolved copy of stage 3 in `stage-4/` (`Dockerfile`, `RUN.md`, `src/`, `tests/` by Builder; `verify/`, `docs/CHECK_REPORT.md` by Verifier). All requirements of stages 1–3 (REQ-001..101, 201..264, 301..340, Decisions D1–D35) remain in force unless amended below; regression of stages 1–3 and the dashboard is part of acceptance. "Spec" = stage-4 spec pasted in handoffs; "§n" = stage-1.

## Latency budget
Hard limit 1 s (10 s reset/import) → **p99 < 500 ms per request, 5 s reset/import**, 50 in flight, max volume (300 deployments, 600 advisories, 3000 releases, 180 days, ≥ one scan per deployment per day, plus late scans, amendments, acceptances). Includes first-touch reads with `as_of`/`known` at any day, late-scan insertion, and plans. Start-to-healthy < 30 s incl. restart with full history.

## Core model (read first)
**Timeline.** All accepted (2xx) requests are totally ordered by `(day, acceptance_seq)`. A *moment* is a position in that order. Only scans may be accepted with `day` below the highest accepted day, so only scans get inserted before later-accepted requests. All derived state is a pure function of the timeline:
- run-set of deployment D at moment m = last scan of D at or before m (text as written); none → runs nothing.
- advisory A at moment m: published at its publication moment; `ranges`/`severity` = those of the last amendment at or before m (else as published); covers nothing before publication or from the withdrawal moment on.
- exposure (D,A) holds at m iff A covers some running (ecosystem, package, version) of D at m (stage-2 version order). An exposure is a maximal run of consecutive moments at which it holds; `opened_day` = day of its first moment; it closes at the first moment where it does not hold; hold again later = new exposure with a new `opened_day`. Same-day open+close (never open at an end of day) is never visible in reads.
- `version`/`via` of an open exposure = from the run-set at the read moment (end of day d for `as_of`, now otherwise).
**Read day** `d` = highest accepted day (live) or `as_of`. All "on the day read" values use the end of day `d` of the world being read.
**World.** Live world = all accepted requests. `known=k` world = accepted requests with `acceptance_seq <` the seq of the first accepted request whose `day > k` (all requests when none exists). Worlds with a cut are immutable once cut exists; `as_of=d` inside a world uses timeline moments with `day ≤ d` ("as it is known now", incl. late scans and backdated `since`).

## Requirements

### Amendments and withdrawals
- REQ-401 `POST /advisories/{id}/amendments` (feed): body exactly `day` plus at least one of `ranges` (1–10, validated as §7 in the advisory's ecosystem, strict introduced<fixed) and `severity` (int 0–100); else 422. Idempotency-Key required (422 if missing/invalid). 200 `{"advisory":{…}}` with current values. Unknown id → 404 (path step). Withdrawn advisory → 409 `withdrawn` (state step after stale_time). Highest day rises on 200.
- REQ-402 `POST /advisories/{id}/withdrawal` (feed): body exactly `{day}`; 200 advisory with `withdrawn_day=day`; already withdrawn → 409 `withdrawn`. After the withdrawal moment the advisory exposes nothing: its exposures close then.
- REQ-403 Every advisory record (publish 201, GET, amend, withdraw, exploited) always carries `amended_day` (day of last amendment or null) and `withdrawn_day` (or null) alongside the existing fields; `ranges`/`severity` show current values; `published_day` unchanged. Replays of pre-stage-4 stored responses stay byte-exact (no new fields injected).
- REQ-404 Amending/withdrawing/flagging a withdrawn advisory → 409 `withdrawn`. Order of state-step 409s on `/exploited`: `withdrawn`, then `already_exploited`, then `before_publication` (D37).

### Exploits found late
- REQ-410 `POST /advisories/{id}/exploited` accepts optional `since`: integer 0 ≤ since ≤ flag `day` (bool/float/out of range → 422). `since` < advisory `published_day` → 409 `before_publication`. `exploited_day` := `since` if given else `day`. Response 200 advisory with that `exploited_day`. `exploited` on an exposure read at day d = (`exploited_day` ≠ null and `exploited_day` ≤ d) in that world; weight uses ×10 on days ≥ `exploited_day` including days before the flag request when `since` backdates (now-knowledge reads), but not in a `known` world that predates the flag.

### Exposures over time and fix-by (rule 5 restated)
- REQ-420 Exposure lifecycle per the Core model (timeline-derived, retroactive for late scans and amendments). Stage-3 `via` computed from the run-set at the read moment.
- REQ-421 `fix_by` = `opened_day` + (7 if severity ≥ 90; 30 if 70–89; 90 if 40–69; 180 if < 40) using the advisory's **severity on the day read** in that world (live = after all amendments; `as_of=d` = after amendments with moments ≤ end of d). So `fix_by` is no longer immutable: an amendment moves it (Spec "Rule 5 becomes…"). `overdue` = read day > `fix_by` and not accepted.
- REQ-422 Weight on day d (§11/Stage 3) uses criticality(d), severity(d) as above, ×10 if exploited by d, ×5 if d > fix_by(d), and **0 if the exposure is accepted on d**. Summary `risk` = Σ weights on read day; `open_exposures` counts all open (accepted included); `overdue` excludes accepted; `exploited_open` counts open exposures whose `exploited` is true (accepted included).

### Late scans
- REQ-430 `POST /deployments/{id}/scans` accepts `day` ≥ highest accepted day − 14 (inclusive; lower → 409 `stale_time`, still after the idempotency replay check); every other request keeps §3's stale rule. Highest accepted day rises only if `day` exceeds it (a late scan does not move it). Validation unchanged (unknown_release = no release record exists at acceptance time, regardless of release `day`, D38).
- REQ-431 A late scan is placed in the timeline at `(day, seq)`: it determines what D runs from that moment until D's next scan in timeline order; later scans (higher moment) still override it. Exposures of D (all ecosystems, all advisories) are recomputed from that point: opened_days of intervals may move earlier, new exposures may appear, others may close earlier/later, merge or split. The live run-set (`packages`) equals the last scan in timeline order; `last_scan_day` = highest scan day of the deployment. Stored responses of earlier requests (plans, scans) are never recomputed. Plans use the live run-set at acceptance.
- REQ-432 Ordering ties: same `day` ordered by acceptance seq (D45).

### Reading what was known
- REQ-440 `GET /exposures` and `GET /summary` accept `known` together with `as_of` (REQ-330 canonical decimal integers): `as_of ≤ known ≤ highest accepted day`; otherwise, or `known` without `as_of` → 422, checked after `as_of` (order of query validation: `limit`, `after`, `as_of`, `known`; `ecosystem` as in stage 2). `deployment_id` unknown/foreign → 404 before these 422s. `known` on `GET /deployments/{id}` and unknown query parameters are ignored (D39).
- REQ-441 Semantics per the Core model: day `as_of` as known at the end of day `known` = the world cut at the first accepted request with `day > known`. Examples: a scan accepted at day 20 with `day` 10 is invisible to `known=15`; a flag at day 30 with `since=24` is invisible to `known=29` but visible to `as_of=26` live.
- REQ-442 Performance: `as_of`, `known` reads are within the latency budget at max volume, first touch included (hint: snapshot/persistent structure at each first-`day>k` boundary; prefix worlds are immutable). Full replay per request is not acceptable.

### Accepted risk
- REQ-450 `POST /acceptances` (team own deployments, ops; feed/scanner 403): body exactly `{deployment_id, advisory_id, until, day}` (ids valid; ints; `until ≥ day` else 422); Idempotency-Key required. State step order: unknown deployment or another team's (to a team) → 404; no open exposure (now) of that deployment to that advisory (incl. unknown advisory id) → 409 `not_exposed`. 201 `{"acceptance":{"deployment_id","advisory_id","from":<day>,"until"}}`. Raises highest day. Multiple acceptances allowed; an accepted exposure stays open and listed.
- REQ-451 Accepted on day d iff some acceptance of (deployment, advisory) has `from ≤ d ≤ until` (in that world). Every exposure record carries `accepted_until` = highest `until` among acceptances covering the read day, else `null`; accepted ⇒ not overdue and weight 0 (REQ-422). Acceptances apply to any exposure instance of that pair on covered days.
- REQ-452 Rule 4 does not count an exposure accepted on the plan's day; rule 3 unchanged. Starting policy leaves accepted exposures off the list.

### Failed upgrades
- REQ-460 No API change: plans change nothing about what runs; a team may skip an upgrade; the scanner reports a change only when there is one. The simulator must model failures; the service must not assume upgrades succeed (re-plans the next day from the live state).

### Upgrade import
- REQ-470 `POST /_test/import` additionally accepts the **stage-3 export** (and still the stage-2 and stage-1 docs). Stage-3 doc: advisories `amended_day`/`withdrawn_day` null, no acceptances, quarter continues exactly, stored responses replay byte-for-byte, stored plans not recomputed. After a stage-3/2/1 import with highest day H: a scan with `day` < H → 409 `stale_time`; `known` < H → 422 (as well as the stage-3 `as_of` floor for stage-2/1 docs; stage-3 docs keep full as_of history, D42). Stage-4 export round-trips everything (timeline, acceptance seqs, amendments, acceptances, floors) so `known`/`as_of` work after import. Invalid/tampered docs → 422, state unchanged.

## Optimisation objective
Same quarter loss (§11 with REQ-422 weights). **The stage-3 starting policy (+ accepted exposures off the list) is a floor to beat, never the target.** Rule 3/4 are never traded for loss and a plan must never leave slots free while a feasible bundle closing a non-accepted exposure exists (stage-2 lesson). Builder extends `tests/sim/` with: failed upgrades (e.g. 10–30 % per deployment-day), late scans, amendments (severity cliffs), late exploit flags with `since`, acceptances (weight 0), withdrawals; benchmark (a) baseline, (b) stage-3 planner adapted, (c) improved ideas (e.g. zero-value accepted exposures skipped for value, value uses read-day severity/exploited/cliff, look-ahead with failure-aware retry value); ship the best compliant one; ≥30 seeds, mean loss strictly below baseline; document in `tests/sim/RESULTS.md`.

## Invariants (added)
- I17 Live state = pure function of the accepted requests ordered by (day, seq); inserting a late scan never changes stored responses.
- I18 A `known=k` world never changes once its cut exists; `as_of=highest, known=highest` ≡ live.
- I19 `fix_by` always = `opened_day` + days(severity on the read day); `opened_day` changes only through timeline recomputation (late scans/amendments/withdrawals).
- I20 Accepted ⇒ `overdue=false` ∧ weight 0 ∧ `accepted_until` non-null.
- I21 Highest day moves only by 2xx requests with larger `day`; late scans never move it.
- I22 Withdrawn advisories expose nothing from the withdrawal moment and refuse all feed mutations.

## Behaviours sample checks do not cover (Verifier must probe)
Amend ranges to cover/uncover (exposure closes/opens at amendment day; reopen = new `opened_day`); severity amendments move `fix_by` and `overdue`/weights live, in `as_of`, and in `known` worlds; withdrawal closes everything, then 409 `withdrawn` for amend/withdraw/exploited, GET shows `withdrawn_day`; exploited `since` bounds (−1, > day, float, bool, equal to day, < published → 409), backdated flag visible at `as_of ≥ since`, not at `known < flag-request day`; late scan boundaries (highest−14 ok, −15 → 409, day equal to highest, late scan of the same deployment older than a later scan changes nothing live but changes `as_of` between), late scan opening exposures retroactively (opened_day earlier), closing, splitting an interval; late scan vs already stored plans/replays; `known` matrix (without as_of, < as_of, > highest, equal, as_of=known, order of 422s, 404 first, team scope); first-touch performance; acceptances (404/409/403/422 matrix, replays, covered/uncovered day edges, from=until=day, multiple, accepted exposure stays listed with `accepted_until`, overdue false, summary risk excludes it, rule 4 ignoring accepted, `not_exposed` after closure/withdrawal); failed-upgrade behaviour through repeated plans; imports of stage-3/2/1 docs with floors (stale scan 409, known 422) and byte-exact replays; export/import round trip with late scans and acceptances; restart persistence at every point; concurrency (50 in flight) incl. racing late scans/amendments; stage 1–3 regression and dashboard; exhaustive rule 3/4 oracle (accepted exposures excluded) on small fleets.

## Decisions
- D36 `fix_by` and weights use the advisory's severity on the day read: Spec "plus the days §9 gives for the advisory's `severity` on the day read".
- D37 State-step 409 order for `/exploited`: `withdrawn` > `already_exploited` > `before_publication` (spec lists no order; withdrawn advisories accept nothing, `before_publication` depends on the body).
- D38 `unknown_release` is existence of a release record at acceptance time, not release-day ≤ scan-day (spec: "A package and version that have not been released"; late scans may predate a release day).
- D39 Unknown query parameters are ignored; `known` on `GET /deployments/{id}` is ignored (spec lists `known` only for exposures and summary).
- D40 `exploited` = `exploited_day ≤ read day`: Spec "an exposure's `exploited` is whether the advisory's `exploited_day` is at most `as_of`" (stage 3) applied with now-knowledge.
- D41 Accepted exposures stay in `open_exposures` and `exploited_open`; excluded from `overdue`; weight 0: Spec "On a day it is accepted, an exposure is not `overdue` and its weight is 0."
- D42 Import floors: stage-2/1 docs: `as_of` floor (stage 3), `known` floor, scan stale floor; stage-3 doc: `known` floor + scan stale floor only ("known must also be at least that day").
- D43 `not_exposed` = no open exposure now (live world at the request's moment); an accepted exposure still counts as open.
- D44 `known` cut by first accepted request with `day > known`; "requests it accepted" = 2xx responses.
- D45 Same-day ordering by acceptance seq: Spec "requests with the same `day` by the order the service accepted them."
- D46 Late-scan window: `highest − 14 ≤ day`, highest evaluated at acceptance: Spec "up to 14 lower than the highest accepted `day`".
- D47 `accepted_until` = highest `until` among acceptances with `from ≤ d ≤ until` in that world.
- D48 Acceptance `from` = request `day` (response example `from:12`, `day:12`).
- D49 `since` is an integer 0 ≤ since ≤ day inclusive (Spec "an integer from 0 to the flag's `day`").
- D50 Amendment with identical values is accepted (200); `amended_day` still becomes `day`.
- D51 A same-day open/close pair within one day is never visible in end-of-day reads (reads are "at the end of that day").
