import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "sim"))
import sim  # noqa: E402


def test_rules_3_and_4_hold_on_simulated_quarters():
    # sim.run asserts rule 3 on every plan and rule 4 by exhaustive scan
    for seed in range(3):
        for slots in (1, 2, 5, 40):
            loss, ups, _ = sim.run(seed, sim.VARIANTS["gap (shipped)"], ndep=30, days=45, slots=slots)
            assert loss >= 0


def test_service_planner_not_worse_than_baseline_on_aggregate():
    tot_b = tot_p = 0
    for seed in range(3):
        tot_b += sim.run(seed, sim.baseline_plan, ndep=60, days=45, slots=3)[0]
        tot_p += sim.run(seed, sim.VARIANTS["gap (shipped)"], ndep=60, days=45, slots=3)[0]
    assert tot_p <= tot_b
