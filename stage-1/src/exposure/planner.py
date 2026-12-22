"""Decision logic: pure, deterministic plan selection.

Hard constraints (spec rules 3 and 4) are structural:
  * candidates only come from deployments whose windows include the day,
    packages they run, and released versions strictly newer than the running one;
  * one upgrade per (deployment, package), at most `slots` of them;
  * a pair is a candidate only if some newer release would close an open
    exposure, and the plan is filled with the best candidates until `slots`
    or until no candidate remains (so it is short only when none would close).

Strategy: per-pair value = horizon-weighted weight of exposures the chosen
version closes minus horizon-weighted weight of exposures it would newly open.
The horizon is the number of days until the deployment's next window plus a
look-ahead margin, and includes the x5 overdue cliff and x10 exploited factor.
Pairs are independent, so the top-`slots` pairs by value maximise the total.
"""
from __future__ import annotations

from bisect import bisect_right
from dataclasses import dataclass
from heapq import nsmallest

from .state import State, sla_days
from .validation import fmt_version


@dataclass(frozen=True)
class PlannerConfig:
    margin: int = 7          # extra look-ahead days beyond the next window
    use_gap: bool = True     # horizon includes days until the next window
    exploit_pct: int = 0     # weight (percent) of expected exploitation of unexploited advisories
    prefer: str = "oldest"   # tie-break between equal-value versions: newest|oldest


DEFAULT_CONFIG = PlannerConfig()


def _span(day: int, horizon: int, fix_by: int) -> int:
    """Sum over days t in [day, day+horizon) of (5 if t > fix_by else 1)."""
    over = day + horizon - 1 - fix_by
    if over <= 0:
        return horizon
    if over > horizon:
        over = horizon
    return horizon + 4 * over


def _mult(adv, cfg) -> int:
    if adv.exploited_day is not None:
        return 10000
    return 1000 + (9 * adv.likelihood * cfg.exploit_pct) // 100


def _open_cost(adv, day, horizon, cfg, cache) -> int:
    key = (adv.advisory_id, horizon)
    v = cache.get(key)
    if v is None:
        v = adv.severity * _mult(adv, cfg) * _span(day, horizon, day + sla_days(adv.severity))
        cache[key] = v
    return v


def next_gap(wset, day: int) -> int:
    best = 7
    for w in wset:
        g = (w - day) % 7
        if g == 0:
            g = 7
        if g < best:
            best = g
    return best


def plan(state: State, day: int, slots: int, cfg: PlannerConfig = DEFAULT_CONFIG):
    """Return a list of upgrade dicts sorted by (deployment_id, package)."""
    if slots <= 0:
        return []
    dow = day % 7
    advs = state.advs
    cands = []  # (-value, dep_id, package, version_str)
    ocache = {}
    for did in state.dep_order:
        dep = state.deps[did]
        if dow not in dep.wset:
            continue
        exps = state.exposures[did]
        if not exps:
            continue
        by_pkg = {}
        for aid in exps:
            by_pkg.setdefault(advs[aid].package, []).append(aid)
        horizon = (next_gap(dep.wset, day) if cfg.use_gap else 1) + cfg.margin
        crit = dep.criticality
        for pkg, open_ids in by_pkg.items():
            running = dep.packages.get(pkg)
            if running is None:
                continue
            idx = state.pkg_index(pkg)
            rel = idx.rel
            i0 = bisect_right(rel, _vt(running))
            if i0 >= len(rel):
                continue
            eset = frozenset(open_ids)
            cw = {}
            for aid in open_ids:
                a = advs[aid]
                cw[aid] = a.severity * _mult(a, cfg) * _span(day, horizon, exps[aid].fix_by)
            s0 = idx.seg_of(rel[i0])
            sset = idx.segsets[s0]
            val = 0
            ncl = 0
            for aid in eset:
                if aid not in sset:
                    val += cw[aid]
                    ncl += 1
            for aid in sset:
                if aid not in eset:
                    val -= _open_cost(advs[aid], day, horizon, cfg, ocache)
            oldest = cfg.prefer == "oldest"
            best_val = None
            best_i = -1
            first = idx.first
            last = idx.last
            trans = idx.trans
            s = s0
            maxseg = idx.maxseg
            while True:
                if ncl > 0 and s in first:
                    if best_val is None or val > best_val or (val == best_val and not oldest):
                        best_val = val
                        best_i = max(first[s], i0) if oldest else last[s]
                if s >= maxseg:
                    break
                s += 1
                entered, left = trans[s]
                for aid in entered:
                    if aid in eset:
                        val -= cw[aid]
                        ncl -= 1
                    else:
                        val -= _open_cost(advs[aid], day, horizon, cfg, ocache)
                for aid in left:
                    if aid in eset:
                        val += cw[aid]
                        ncl += 1
                    else:
                        val += _open_cost(advs[aid], day, horizon, cfg, ocache)
            if best_val is not None:
                cands.append((-best_val * crit, did, pkg, fmt_version(rel[best_i])))
    top = nsmallest(slots, cands)
    out = [{"deployment_id": c[1], "package": c[2], "version": c[3]} for c in top]
    out.sort(key=lambda u: (u["deployment_id"], u["package"]))
    return out


def _vt(s: str):
    a, b, c = s.split(".")
    return (int(a), int(b), int(c))
