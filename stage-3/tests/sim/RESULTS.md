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
| shipped (bundle-aware, horizon value per slot, shared-slot re-evaluation, free riders, exact rule-4 fill) | 207,870,035 | 0.9918 |

Strictly better in 55 of 60 quarters, worst quarter 1.009 of baseline.

## Exactness of rule 4

Versions are compressed into classes (same advisory membership, same requirement-range membership, same own
`requires`), the deployment's packages are split into connected components, and bundles come from a complete
backtracking search over those classes. A seed search first gets 400 nodes; one that exhausts it is retried with
20,000 nodes and a nogood memo; a plan-wide cap of 20,000 retry nodes bounds latency. A search that still exhausts is
counted (`planner.LAST_STATS["incomplete"]`); it is 0 on every test fleet and on the simulator. It can be non-zero
only on contrived dense cyclic requirement graphs (see below), where the problem is a general constraint search.

## Max-volume latency (`tests/perf.py`)

300 deployments, 100 packages, 3,000 releases, 600 advisories, about 12.5k open exposures. In-process plan time:
0.17-0.25 s without requirements, 0.2-0.4 s on random and chain graphs, 0.43 s on a graph where every package sits in a
4-package requirement cycle (slots <= 60) and 0.66 s on that graph with slots = 1000. as_of summary: about 1 ms.
