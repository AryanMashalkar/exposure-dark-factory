# Stage 2 planner benchmark (REQ-223)

Command: `PYTHONPATH=src python tests/sim/sim.py` (`--quick` = 3 seeds). 60 fixed-seed scenarios =
seeds 0-29 x slots/day in {2, 5}; 120 deployments, 24 packages over the four ecosystems (real orders),
90 days, advisories ~0.8/day, exploit flags proportional to likelihood, yanks (~1.2%/package/day),
freezes (1%/deployment/day, 1-8 days), self-deploys 2%/day. The environment is planner-independent.
Every plan of every planner is checked inside the simulator against rule 3 (slots counted with sharing,
windows, freezes, yanks, newer-than-running, one per deployment+package) and rule 4 (exhaustive scan).
Loss = sum over days of weights of exposures holding after the day's plan is carried out (spec 11).

Baseline = the updated spec 14 policy: ecosystem aware, slot counted, frozen/yanked excluded, oldest closing
version that keeps the plan within `slots`, unclosable exposures passed over.

| planner | mean loss / baseline | worst scenario |
|---|---|---|
| baseline (spec 14) | 1.0000 | 1.0000 |
| myopic (value of one day) | 0.9729 | 1.3794 |
| **gap (shipped)**: horizon = days to next usable (windowed, unfrozen) day | **0.9689** | 1.2777 |
| gap + 7 days | 0.9704 | 1.3155 |
| gap + 14 days | 0.9714 | 1.3167 |
| gap, newest-version tie-break | 0.9691 | 1.2777 |
| gap, 10% tolerance for older version | 0.9688 | 1.2779 |

Shipped: `PlannerConfig(margin=0, use_gap=True, prefer="oldest", tol=0)`: slot-aware lazy greedy over
items (plain pair = 1 slot; non-plain (package, version) = 1 shared slot for all its riders) by marginal
gain, followed by a rule-4 fill and free riders (non-negative net value once slots are full).
Mean loss is 3.1% below the baseline. Three scenarios gain 12-15%; 56 of 60 are within +-2%; one scenario
(seed 17, 2 slots) is 28% worse: late open-ended advisories land on the newer versions the planner moved to
(the baseline's minimal moves happened to avoid them). No tested variant fixes it, so it is luck of the
draw rather than a rule violation; rules 3 and 4 held in every simulated plan.
The gain over stage 1 is smaller because slot sharing already lets the baseline close many pairs per slot.

## Latency
`PYTHONPATH=src python tests/perf.py`: maximum volume (300 deployments, 100 packages in 4 ecosystems,
3000 releases, 600 advisories, 30 packages per deployment, 1000 slots) plans in about 0.1 s.
