"""Decision logic: pure, deterministic, slot-aware plan selection.

Hard constraints (spec rules 3 and 4) are structural:
  * candidates come only from deployments whose windows include the day and
    that are not frozen on it, packages they run, and released, non-yanked
    versions strictly newer (in the ecosystem's order) than the running one;
  * one upgrade per (deployment, ecosystem, package);
  * slots are counted per item: a plain upgrade is one item, and all upgrades of
    a non-plain package to one release are one shared item;
  * only upgrades that close an open exposure are planned, and the plan keeps
    adding items until `slots` are used or no unplanned closing upgrade remains
    (free riders on already-planned shared items cost nothing and are always
    included while slots are not full).

Value of an upgrade = horizon-weighted weight of exposures it closes minus
horizon-weighted weight of exposures it newly opens. The horizon is the days to
the deployment's next usable (windowed, unfrozen) day plus a look-ahead margin,
and counts the x5 overdue cliff and the x10 exploited factor. Items are chosen
by lazy greedy on marginal gain per slot (facility-location style: each
deployment package rides the best chosen version of a shared package).
"""
from __future__ import annotations

import heapq
from bisect import bisect_right
from dataclasses import dataclass

from .state import State, sla_days


@dataclass(frozen=True)
class PlannerConfig:
    margin: int = 0          # extra look-ahead days beyond the next usable day
    use_gap: bool = True     # horizon includes days until the next usable day
    exploit_pct: int = 0     # weight (percent) of expected exploitation of unexploited advisories
    prefer: str = "oldest"   # tie-break between equal-value versions: newest|oldest
    share: bool = True       # use shared slots for non-plain packages
    tol: int = 0             # percent: prefer the oldest version within tol% of the best value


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


def next_gap(state: State, did: str, wset, day: int) -> int:
    """Days until the deployment's next window day that is not frozen (>= 1)."""
    for k in range(1, 61):
        d = day + k
        if d % 7 in wset and not state.frozen(did, d):
            return k
    return 60


def _pair_values(state, adv_map, day, horizon, cfg, ocache, exps, open_ids, idx, running):
    """Sweep candidate segments for one (deployment, package).

    Returns a list of (segment, value_without_criticality, candidate_release_index)
    for every segment whose newest-than-running releases close at least one exposure.
    """
    rel = idx.rel
    i0 = bisect_right(rel, running)
    if i0 >= len(rel):
        return []
    eset = frozenset(open_ids)
    cw = {}
    for aid in open_ids:
        a = adv_map[aid]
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
            val -= _open_cost(adv_map[aid], day, horizon, cfg, ocache)
    out = []
    first = idx.first
    trans = idx.trans
    maxseg = idx.maxseg
    s = s0
    while True:
        if ncl > 0 and s in first:
            out.append((s, val, max(first[s], i0)))
        if s >= maxseg:
            break
        s += 1
        entered, left = trans[s]
        for aid in entered:
            if aid in eset:
                val -= cw[aid]
                ncl -= 1
            else:
                val -= _open_cost(adv_map[aid], day, horizon, cfg, ocache)
        for aid in left:
            if aid in eset:
                val += cw[aid]
                ncl += 1
            else:
                val += _open_cost(adv_map[aid], day, horizon, cfg, ocache)
    return out


def plan(state: State, day: int, slots: int, cfg: PlannerConfig = DEFAULT_CONFIG):
    """Return upgrade dicts sorted by (deployment_id, ecosystem, package)."""
    if slots <= 0:
        return []
    dow = day % 7
    advs = state.advs
    ocache = {}
    pairs = []       # (dep_id, pk, crit)
    pair_idx = {}    # per pair: PkgIndex, for version lookup
    items = {}       # item key -> list of (pair_id, value); item key: ("P", pair_id) or ("G", pk, seg)
    item_ver = {}    # item key -> (pk, release key) the item upgrades to
    for did in state.dep_order:
        dep = state.deps[did]
        if dow not in dep.wset or state.frozen(did, day):
            continue
        exps = state.exposures[did]
        if not exps:
            continue
        by_pk = {}
        for aid in exps:
            by_pk.setdefault(advs[aid].pk, []).append(aid)
        horizon = (next_gap(state, did, dep.wset, day) if cfg.use_gap else 1) + cfg.margin
        crit = dep.criticality
        for pk in sorted(by_pk):
            running = dep.pkeys.get(pk)
            if running is None:
                continue
            idx = state.pkg_index(pk)
            vals = _pair_values(state, advs, day, horizon, cfg, ocache, exps, by_pk[pk], idx, running)
            if not vals:
                continue
            pid = len(pairs)
            pairs.append((did, pk, crit))
            if pk[0] == "plain" or not cfg.share:
                vmax = max(v for _s, v, _c in vals)
                floor = vmax - (abs(vmax) * cfg.tol) // 100
                best = None
                for s, v, ci in vals:  # ascending segments: oldest first
                    if cfg.prefer == "newest":
                        if best is None or v >= best[0]:
                            best = (v, ci)
                    elif v >= floor:
                        best = (v, ci)
                        break
                key = ("P", pid)
                items[key] = [(pid, best[0] * crit)]
                item_ver[key] = (pk, idx.rel[best[1]])
            else:
                for s, v, ci in vals:
                    key = ("G", pk, s)
                    lst = items.get(key)
                    if lst is None:
                        lst = items[key] = []
                        item_ver[key] = (pk, idx.rel[ci])
                    lst.append((pid, v * crit))
    if not pairs:
        return []

    def tkey(key):
        if key[0] == "P":
            did, pk, _ = pairs[key[1]]
            return (did, pk[0], pk[1], 0)
        return ("", key[1][0], key[1][1], key[2])

    assigned = {}  # pair -> (value, item key) for phase 1

    def gain(key):
        g = 0
        for pid, v in items[key]:
            cur = assigned.get(pid)
            if cur is None:
                if v > 0:
                    g += v
            elif v > cur[0]:
                g += v - cur[0]
        return g

    def assign(key):
        for pid, v in items[key]:
            cur = assigned.get(pid)
            if v > 0 and (cur is None or v > cur[0] or (v == cur[0] and key < cur[1] and key[0] == "G")):
                assigned[pid] = (v, key)

    heap = []
    for key in items:
        g = gain(key)
        if g > 0:
            heap.append((-g, tkey(key), key))
    heapq.heapify(heap)
    selected = []
    while heap and len(selected) < slots:
        neg, tk, key = heapq.heappop(heap)
        g = gain(key)
        if g <= 0:
            continue
        if heap and (-g, tk) > (heap[0][0], heap[0][1]):
            heapq.heappush(heap, (-g, tk, key))
            continue
        selected.append(key)
        assign(key)

    def final_assignment(sel):
        cand = {}
        for key in sel:
            for pid, v in items[key]:
                cand.setdefault(pid, []).append((v, key))
        best = {}
        for pid, lst in cand.items():
            vmax = max(v for v, _k in lst)
            floor = vmax - (abs(vmax) * cfg.tol) // 100
            pick = None
            for v, key in lst:
                if v >= floor and (pick is None or item_ver[key][1] < item_ver[pick[1]][1]):
                    pick = (v, key)
            best[pid] = pick
        return best

    chosen = list(selected)
    for _round in range(64):
        best = final_assignment(chosen)
        riders = {}
        for pid, (v, key) in best.items():
            riders[key] = riders.get(key, 0) + 1
        chosen = [k for k in chosen if riders.get(k)]
        if len(chosen) >= slots or len(best) == len(pairs):
            break
        # Rule 4: slots remain and closing upgrades are still unplanned: fill them.
        cset = set(chosen)
        uncovered = {pid for pid in range(len(pairs)) if pid not in best}
        order = []
        for key, lst in items.items():
            if key in cset:
                continue
            s = 0
            hit = False
            for pid, v in lst:
                if pid in uncovered:
                    s += v
                    hit = True
            if hit:
                order.append((-s, tkey(key), key))
        order.sort()
        added = 0
        for _, _, key in order:
            if len(chosen) + added >= slots or not uncovered:
                break
            if any(pid in uncovered for pid, _v in items[key]):
                chosen.append(key)
                added += 1
                for pid, _v in items[key]:
                    uncovered.discard(pid)
        if not added:
            break
    best = final_assignment(chosen)
    full = len(chosen) >= slots
    if full:
        # negative-value free riders are optional once slots are full; keep an item non-empty
        nonneg = {}
        for pid, (v, key) in best.items():
            if v >= 0:
                nonneg[key] = nonneg.get(key, 0) + 1
        best = {pid: (v, key) for pid, (v, key) in best.items() if v >= 0 or nonneg.get(key, 0) == 0}
    out = []
    for pid, (v, key) in best.items():
        did, pk, _ = pairs[pid]
        out.append({"deployment_id": did, "ecosystem": pk[0], "package": pk[1],
                    "version": state.rel_text[(pk, item_ver[key][1])]})
    out.sort(key=lambda u: (u["deployment_id"], u["ecosystem"], u["package"]))
    return out
