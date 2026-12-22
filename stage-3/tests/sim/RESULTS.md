# Stage 3 planner benchmark

Run: `PYTHONPATH=src python tests/sim/sim.py --seeds 30 --days 45` (60 quarters: 30 seeds x slots 2 and 4;
24 deployments, 6 packages in two ecosystems, requirement graphs, daily releases/advisories/scans).

Reference: the spec starting policy (section 14 with the stage-3 rule-3 additions and the fewest-upgrades
bundle step). It satisfies rules 3 and 4 and is a floor to beat. Every plan of the shipped planner is checked by an
independent oracle (rule 3, and rule 4 by enumerating every assignment of each deployment's packages). A planner
that leaves slots empty while a bundle fits is not a valid benchmark (stage-2 lesson).

| planner | total loss | ratio |
|---|---|---|
| spec baseline | 209,588,905 | 1.0000 |
| shipped (bundle-aware, horizon value per slot, shared-slot re-evaluation, exact rule-4 fill) | 207,798,065 | 0.9915 |

Strictly better in 57 of 60 quarters, worst quarter 1.002 of baseline.

Max-volume latency (`tests/perf.py`: 300 deployments, 100 packages, 3,000 releases, 600 advisories, about 12.5k open
exposures, adversarial chain and cycle graphs): plan 0.2-0.4 s in-process, 0.6 s worst case on the pathological
cycle graph; as_of summary about 1 ms.
