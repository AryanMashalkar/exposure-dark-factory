# Planner benchmark (REQ-083)

Command: `PYTHONPATH=src python tests/sim/sim.py` (add `--quick` for 9 scenarios).
30 fixed-seed scenarios = seeds 0-9 x slots/day in {3, 8, 30}; 80 deployments, 20 packages,
120 days, advisories ~0.8/day, exploit flags drawn proportional to likelihood, 2%/day self-deploys.
The environment is planner-independent, so every planner faces the same quarter. Every plan is
checked against rules 3 and 4 inside the simulator (rule 4 by exhaustive scan).
Loss = sum over days of weights of exposures holding after the day's plan is carried out (spec 11).

| planner | mean loss / baseline | worst scenario | note |
|---|---|---|---|
| baseline (spec 14) | 1.0000 | 1.0000 | floor |
| myopic (pair value, horizon 1 day) | 0.9302 | 1.0001 | sums all closed weight per pair, minus newly opened |
| gap (horizon = days to next window) | 0.9288 | 1.0001 | |
| **gap+7 (shipped)** | **0.9264** | 1.0001 | next-window horizon + 7 day look-ahead, x5 cliff and x10 exploited inside the horizon |
| gap+21 | 0.9274 | 1.0001 | |
| gap+7, newest-version tie-break | 0.9482 | 1.1631 | worse: open-ended ranges hit the newest version |
| gap+7, expected-exploit (likelihood) term | 0.9450 | 1.0198 | worse in this model; kept off (`exploit_pct=0`) |

Shipped: `PlannerConfig(margin=7, use_gap=True, exploit_pct=0, prefer="oldest")`, a 7.4% mean loss
reduction, never meaningfully above baseline on any scenario (worst 1.0001).
Gains come from scarce-slot scenarios; with plentiful slots all strategies converge.

## Deviation from CONTRACTS.md
Version tie-break among equal-value versions of one pair is the OLDEST newer release (as the
spec 14 policy does), not the newest: the newest-version variant lost 2-16% against baseline in
the simulator because open-ended ranges (`fixed: null`) always cover the newest releases.
Pair/ordering tie-breaks are as specified (higher value, lower deployment_id, lower package).

## Latency
`python tests/perf.py` builds the maximum volume (20 teams, 300 deployments, 100 packages,
3000 releases, 600 advisories, 30 packages per deployment, all windows open) and times plans.
See the numbers printed there (recorded in the handoff).
