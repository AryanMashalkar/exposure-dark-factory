"""Exhaustive rule 3 / rule 4 oracle over random dependency fleets."""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "sim"))

import pytest  # noqa: E402

import sim  # noqa: E402
from exposure import planner  # noqa: E402


@pytest.mark.parametrize("seed", range(120))
def test_rules_hold_on_random_fleets(seed):
    f = sim.random_fleet(seed, ndep=3 + seed % 3, npkg=4 + seed % 2, nver=3 + seed % 2)
    st = f.st
    for day in (1, 2, 3):
        for slots in (1, 2, 3, 5):
            plan = planner.plan(st, day, slots)
            sim.check_rule4(st, day, slots, plan)
            assert plan == planner.plan(st, day, slots)       # deterministic
    assert planner.LAST_STATS["incomplete"] == 0       # no search exhausted its budget
