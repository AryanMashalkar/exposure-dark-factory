# Stage 4 planner benchmark

Run: `PYTHONPATH=src python tests/sim/sim.py --seeds 30 --days 45` (60 quarters: 30 seeds x slots 2 and 4;
24 deployments, 6 packages in two ecosystems, requirement graphs).

Environment model (a planner-independent random stream, so every planner sees the same world):
daily releases, advisories and scans; scans that arrive late (1-5 days); severity amendments (cliffs between the
30/60/80/95 bands); exploit flags found late with `since` backdated to any day since publication; withdrawals;
acceptances of an open exposure for 3-20 days (weight 0, not counted by rule 4); and **failed upgrades**: each
deployment's upgrades of a plan are not carried out with probability 0 / 0.1 / 0.2 / 0.3 (by seed), so the
deployment keeps running what it ran and the next day's plan starts from the live state.

Reference (floor): the stage-3 starting policy with every exposure accepted on the plan's day left off the list.
It satisfies rules 3 and 4. A planner that leaves slots empty while a closing bundle fits is not a valid
benchmark (stage-2 lesson); every plan of the shipped planner is checked by an independent oracle (rule 3, and
rule 4 by enumerating every assignment of each deployment's packages, ignoring exposures accepted that day).

| planner | total loss | ratio |
|---|---|---|
| baseline (stage-3 policy, accepted off the list) | 402,457,435 | 1.0000 |
| shipped (stage-3 planner, accepted exposures weight 0, newly-opened test over all open exposures) | 399,630,185 | 0.9930 |

Strictly better in 50 of 60 quarters, worst quarter 1.051 of baseline, mean strictly below baseline.

Ideas tried and kept: value of a bundle uses the severity on the plan day (amendments move `fix_by`), exploited
exposures are weighed x10 inside the horizon, accepted exposures are skipped for value and for rule 4 yet still
count as "open" so a version that keeps them open is not charged as opening them. The planner has no signal about
failed upgrades other than the live state, which is what it re-plans from; a deployment whose plan was not carried
out simply shows up again the next day.

## Exactness of rule 4

Unchanged from stage 3: versions are compressed into classes, packages split into connected components, bundles come
from a complete backtracking search; a seed search gets 400 nodes, then 20,000 with a nogood memo, with a plan-wide
cap of 20,000 retry nodes. A search that still exhausts is counted in `planner.LAST_STATS["incomplete"]` (0 on every
test fleet and in the simulator); it can be non-zero only on contrived dense cyclic requirement graphs.

## Max-volume timing (`tests/perf4.py`)

300 deployments, 100 packages, 3,000 releases, 600 advisories, 180 days, a scan per deployment per day
(54,000 scans, 57,660 events), about 13.9k open exposures, 40 late scans, in-process:

| step | time |
|---|---|
| restart replay of the whole history | about 13 s |
| late scan (re-derives the deployment's intervals) | 2-3 ms |
| first-touch `as_of` / `known` read at any day (summary and 500-row page) | worst 0.05 s |
| plan, 60 slots | about 0.2 s |

Long-lived state is frozen out of the garbage collector after load (`gc.freeze`), which removed a 0.5 s collection
pause that hit the plan call on a 1.2 GB heap.
