"""Daily patch planner (dependency-aware, exact on rules 3 and 4).

Pure and deterministic: the result depends only on the state, the day and the
slot count; ties break on (deployment_id, ecosystem, package, oldest version).

Model
-----
Per deployment, an *assignment* maps a package it runs to a newer released
version. It is valid when (rule 3, REQ-320), after applying all upgrades of the
deployment together: every requirement of an upgraded package's new release
holds (the required package must be run and in range), and every requirement
that a running package's release lists on an upgraded package holds.

Versions of one package are compressed into *classes* that agree on membership
in every advisory range and every requirement range that mentions the package
and on the release's own requirement list, so one representative per class is
enough for both feasibility and value.

A *bundle* is a valid set of new upgrades of one deployment that closes at
least one open exposure; it costs one slot per upgrade whose (package,
version) group is not yet in the plan (plain upgrades always cost one slot).
Candidate bundles come from a complete constraint search seeded with one
upgrade. The plan picks bundles by marginal value per slot, then fills the
remaining slots (rule 4): when nothing is left in the queue, every candidate
that no longer fits is searched again for the cheapest bundle under the slots
left, until a full sweep finds nothing.
"""
from __future__ import annotations

import heapq
from bisect import bisect_left, bisect_right

from .state import sla_days

NODE_BUDGET = 400         # first attempt per seed; an exhausted search is retried with RETRY_BUDGET
RETRY_BUDGET = 20000      # nodes per retried seed (with nogood memo)
RETRY_TOTAL = 20000      # retry nodes per plan; beyond it a seed is counted in ctx.incomplete
INF = 10 ** 9
LAST_STATS = {"incomplete": 0, "retry_nodes": 0}   # searches that exhausted the retry budget in the last plan


# ---------------------------------------------------------------- classes
class Cls:
    __slots__ = ("members", "memberset", "reqs", "rreqs", "advset", "maxkey", "mranks")

    def __init__(self, members, reqs, rreqs, advset, mranks):
        self.mranks = mranks            # ranks of the members (ints, ascending)
        self.members = members          # ascending version keys (non-yanked)
        self.memberset = frozenset(members)
        self.reqs = reqs                # ((pk, lo, hi), ...) as written
        self.rreqs = rreqs              # same with bounds as release ranks
        self.advset = advset            # advisory ids containing these versions
        self.maxkey = members[-1]


class PlanIndex:
    """Per-state cache (rebuilt when releases, advisories or yanks change)."""

    def __init__(self, st):
        self.st = st
        self.rev = st.struct_rev
        self.reqb = {}
        self.pot = {}           # pk -> packages any live release of pk requires
        for (pk, key), reqs in st.req.items():
            if (pk, key) in st.yanked:
                continue
            for (pk2, lo, hi) in reqs:
                b = self.reqb.setdefault(pk2, set())
                if lo is not None:
                    b.add(lo)
                if hi is not None:
                    b.add(hi)
                self.pot.setdefault(pk, set()).add(pk2)
        self._cls = {}
        self._rank = {}
        self._rq = {}

    def rank(self, pk):
        """key -> position among all releases of pk (ranks compare as small ints)."""
        d = self._rank.get(pk)
        if d is None:
            d = {k: i for i, k in enumerate(self.st.releases.get(pk, ()))}
            self._rank[pk] = d
        return d

    def rreqs(self, pk, key):
        c = self._rq.get((pk, key))
        if c is None:
            out = []
            for (pk2, lo, hi) in self.st.req.get((pk, key), ()):
                rl = self.st.releases.get(pk2, ())
                out.append((pk2, None if lo is None else bisect_left(rl, lo),
                            None if hi is None else bisect_left(rl, hi)))
            c = tuple(out)
            self._rq[(pk, key)] = c
        return c

    def classes(self, pk):
        c = self._cls.get(pk)
        if c is not None:
            return c
        st = self.st
        rel = [k for k in st.releases.get(pk, ()) if (pk, k) not in st.yanked]
        bounds = set(self.reqb.get(pk, ()))
        aids = st.adv_by_pkg.get(pk, ())
        for aid in aids:
            for lo, hi in st.advs[aid].ranges:
                if lo is not None:
                    bounds.add(lo)
                if hi is not None:
                    bounds.add(hi)
        bl = sorted(bounds)
        groups = {}
        for k in rel:
            reqs = tuple(sorted(st.req.get((pk, k), ()), key=lambda t: t[0]))
            sig = (bisect_right(bl, k), reqs)
            groups.setdefault(sig, []).append(k)
        out = []
        for sig, members in groups.items():
            m0 = members[0]
            adv = frozenset(a for a in aids if st.advs[a].contains(m0))
            rk = self.rank(pk)
            out.append(Cls(members, sig[1], self.rreqs(pk, m0), adv, [rk[m] for m in members]))
        out.sort(key=lambda c: c.members[0])
        self._cls[pk] = out
        return out


def _index(st) -> PlanIndex:
    c = getattr(st, "_plan_index", None)
    if c is None or c.rev != st.struct_rev:
        c = PlanIndex(st)
        st._plan_index = c
    return c


# ---------------------------------------------------------------- weights
def horizon_weight(crit, sev, fix_by, ex, day, h):
    """Sum over days day..day+h-1 of an exposure's weight (spec section 11)."""
    n_over = max(0, day + h - max(fix_by + 1, day))
    if ex is None:
        return crit * sev * (h - n_over + 5 * n_over)
    n_ex = max(0, day + h - max(ex, day))
    n_both = max(0, day + h - max(day, fix_by + 1, ex))
    base = h - n_over - n_ex + n_both
    return crit * sev * (base + 5 * (n_over - n_both) + 10 * (n_ex - n_both) + 50 * n_both)


def _in(v, lo, hi):
    return (lo is None or v >= lo) and (hi is None or v < hi)


# ---------------------------------------------------------------- context
class Ctx:
    def __init__(self, st, day, slots):
        self.st = st
        self.day = day
        self.slots = slots
        self.ix = _index(st)
        self.used = 0
        self.groups = {}        # pk -> set of vkeys already in the plan (non-plain)
        self.U = {}             # did -> {pk: vkey}
        self.hz = {}
        self.openp = {}         # did -> {pk: [aid]} open exposures not accepted on the plan's day
        self.allp = {}          # did -> {pk: frozenset(aid)} every open exposure
        self.hwc = {}           # did -> {aid: horizon weight of the open exposure}
        self.hnc = {}           # did -> {aid: horizon weight of a newly opened exposure}
        self.comp = {}          # did -> {pk: root}
        self.retry_nodes = 0
        self.incomplete = 0     # searches that exhausted even the retry budget
        self.nw = {}            # (did, pk) -> newer() result (costs may be stale; recomputed when applied)
        self.searches = {}      # did -> Search (valid until the deployment gets an upgrade)

    @property
    def remaining(self):
        return self.slots - self.used

    def horizon(self, did):
        h = self.hz.get(did)
        if h is None:
            st = self.st
            dep = st.deps[did]
            h = 28
            for k in range(1, 29):
                d = self.day + k
                if (d % 7) in dep.wset and not st.frozen(did, d):
                    h = k
                    break
            self.hz[did] = h
        return h

    def open_by_pkg(self, did):
        o = self.openp.get(did)
        if o is None:
            o = {}
            st = self.st
            al = {}
            acc = bool(st.accept)
            for aid in st.exp_keys[did]:
                pk = st.advs[aid].pk
                al.setdefault(pk, []).append(aid)
                if acc and st.acc_until(did, aid, self.day) is not None:
                    continue          # accepted on the plan's day: weight 0, not counted by rule 4
                o.setdefault(pk, []).append(aid)
            self.openp[did] = o
            self.allp[did] = {k: frozenset(v) for k, v in al.items()}
        return o

    def all_by_pkg(self, did):
        self.open_by_pkg(did)
        return self.allp[did]

    def components(self, did):
        """pk -> root over the packages a deployment runs, linked by potential requirements."""
        c = self.comp.get(did)
        if c is None:
            run = self.st.deps[did].pkeys
            par = {p: p for p in run}

            def find(x):
                while par[x] != x:
                    par[x] = par[par[x]]
                    x = par[x]
                return x

            pot = self.ix.pot
            for x in run:
                for y in pot.get(x, ()):
                    if y in run:
                        a, b = find(x), find(y)
                        if a != b:
                            par[max(a, b)] = min(a, b)
            c = {p: find(p) for p in run}
            self.comp[did] = c
        return c

    def newer(self, pk, rk, run):
        """[(rep_key, cls, cost)] of usable classes with a version newer than rk."""
        out = []
        planned = self.groups.get(pk)
        plain = pk[0] == "plain"
        rank = self.ix.rank(pk)
        rr = rank[rk]
        for c in self.ix.classes(pk):
            mr = c.mranks
            if mr[-1] <= rr:
                continue
            ok = True
            for (pk2, _lo, _hi) in c.reqs:
                if pk2 not in run:
                    ok = False
                    break
            if not ok:
                continue
            rep = c.members[bisect_right(mr, rr)]
            cost = 1
            if planned and not plain:
                gs = [g for g in planned if g in c.memberset and rank[g] > rr]
                if gs:
                    rep = min(gs, key=rank.__getitem__)
                    cost = 0
            out.append((rep, c, cost))
        return out

    def cost(self, cand):
        """Slots a candidate would take given the groups already in the plan."""
        R = self.st.deps[cand.did].pkeys
        n = 0
        for pk, (_rep, cls) in cand.S.items():
            if pk[0] != "plain":
                g = self.groups.get(pk)
                if g:
                    rank = self.ix.rank(pk)
                    rr = rank[R[pk]]
                    if any(x in cls.memberset and rank[x] > rr for x in g):
                        continue
            n += 1
        return n


# ---------------------------------------------------------------- search
class Search:
    """Complete search for valid joint upgrades of one deployment."""

    def __init__(self, ctx, did):
        self.ctx = ctx
        self.st = ctx.st
        self.did = did
        dep = self.st.deps[did]
        ix = ctx.ix
        self.ix = ix
        self.R = dep.pkeys
        self.Rr = {pk: ix.rank(pk)[k] for pk, k in self.R.items()}
        self.U0 = ctx.U.get(did, {})
        self.F0 = {pk: (ix.rank(pk)[k], ix.rreqs(pk, k)) for pk, k in self.U0.items()}
        self.nodes = 0
        self.budget = NODE_BUDGET
        self.over = False
        self.solve = self._solve
        self.seen = set()
        self._nc = {}
        reqd = set()
        self.rlist = []
        for x in sorted(self.R):
            rq = ix.rreqs(x, self.R[x])
            if rq:
                self.rlist.append((x, rq))
                for (y, _lo, _hi) in rq:
                    reqd.add(y)
        for x, (k, rq) in self.F0.items():
            for (y, _lo, _hi) in rq:
                reqd.add(y)
        self.reqd = reqd
        rev = {}
        for x, rq in self.rlist:
            for (y, lo, hi) in rq:
                rev.setdefault(y, []).append((x, lo, hi))
        self.rev = rev

    def newer(self, pk):
        r = self._nc.get(pk)
        if r is None:
            r = self.ctx.newer(pk, self.R[pk], self.R)
            self._nc[pk] = r
        return r

    def violation(self, A):
        R = self.Rr
        F = {**self.F0, **A} if self.F0 else A
        order = sorted(F) if len(F) > 1 else list(F)
        for x in order:
            for (y, lo, hi) in F[x][1]:
                fy = R.get(y)
                if fy is None:
                    return (x, y, True)
                if y in F:
                    fy = F[y][0]
                if (lo is not None and fy < lo) or (hi is not None and fy >= hi):
                    return (x, y, False)
        rev = self.rev
        for y in order:
            for (x, lo, hi) in rev.get(y, ()):
                if x not in F:
                    fy = F[y][0]
                    if (lo is not None and fy < lo) or (hi is not None and fy >= hi):
                        return (x, y, False)
        return None

    def solve_memo(self, A, frozen, cost, cap):
        key = (tuple(sorted((x, e[3]) for x, e in A.items())), frozen)
        if key in self.seen:
            return None
        r = self._solve(A, frozen, cost, cap)
        if r is None and not self.over:
            self.seen.add(key)             # nogood: this partial assignment cannot be completed
        return r

    def _solve(self, A, frozen, cost, cap):
        self.nodes += 1
        if self.nodes > self.budget:
            self.over = True
            return None
        v = self.violation(A)
        if v is None:
            return A, cost
        x, y, hard = v
        if hard:
            return None
        fixed = self.F0
        xch = x not in fixed and x not in A and x not in frozen
        ych = y not in fixed and y not in A and y not in frozen
        if xch:
            for rep, c, cc in self.newer(x):
                if cost + cc > cap:
                    continue
                A2 = dict(A)
                A2[x] = (self.ix.rank(x)[rep], c.rreqs, c, rep)
                r = self.solve(A2, frozen, cost + cc, cap)
                if r is not None:
                    return r
        if ych:
            fr = frozen | {x} if (x not in A and x not in fixed) else frozen
            for rep, c, cc in self.newer(y):
                if cost + cc > cap:
                    continue
                A2 = dict(A)
                A2[y] = (self.ix.rank(y)[rep], c.rreqs, c, rep)
                r = self.solve(A2, fr, cost + cc, cap)
                if r is not None:
                    return r
        return None

    def bundle(self, pk, rep, cls, cc, cap):
        """Cheapest-found valid bundle seeded with pk->rep, or None."""
        if cc > cap:
            return None
        seed = (self.ix.rank(pk)[rep], cls.rreqs, cls, rep)
        if not cls.reqs and pk not in self.reqd:
            return {pk: seed}, cc          # nothing links this upgrade to another package
        best = self._run(pk, seed, cc, cap)
        if best is None:
            return None
        cost = best[1]
        for c in range(cc, cost):
            r = self._run(pk, seed, cc, c)
            if r is not None:
                return r
        return best

    def _run(self, pk, seed, cc, cap):
        for budget in (NODE_BUDGET, RETRY_BUDGET):
            self.nodes = 0
            self.budget = budget
            self.over = False
            self.solve = self.solve_memo if budget != NODE_BUDGET else self._solve   # memo only on retry
            self.seen = set()
            if budget != NODE_BUDGET:
                if self.ctx.retry_nodes >= RETRY_TOTAL:
                    break                     # plan-wide cap on retry work (latency guard)
            r = self.solve({pk: seed}, frozenset(), cc, cap)
            if budget != NODE_BUDGET:
                self.ctx.retry_nodes += self.nodes
            if r is not None or not self.over:
                return r
        self.ctx.incomplete += 1
        return None


# ---------------------------------------------------------------- candidates
class Cand:
    __slots__ = ("did", "S", "value", "sig", "seed", "alive", "ver")

    def __init__(self, did, A, value, seed):
        self.did = did
        self.S = {q: (v[3], v[2]) for q, v in A.items()}     # pk -> (rep, cls)
        self.value = value
        self.seed = seed
        self.sig = tuple(sorted((q, v[3]) for q, v in A.items()))
        self.alive = True
        self.ver = 0


def _bundle_value(ctx, did, A):
    """Horizon value of a bundle: weight closed minus weight newly opened."""
    st = ctx.st
    dep = st.deps[did]
    day = ctx.day
    h = ctx.horizon(did)
    crit = dep.criticality
    exps = st.exposures[did]
    openp = ctx.open_by_pkg(did)
    allp = ctx.all_by_pkg(did)
    total = 0
    for q, v in A.items():
        cls = v[2]
        before = openp.get(q, ())
        bset = allp.get(q, ())
        for aid in before:
            if aid not in cls.advset:
                e = exps[aid]
                a = st.advs[aid]
                total += horizon_weight(crit, a.severity, e.fix_by, a.exploited_day, day, h)
        for aid in cls.advset:
            if aid not in bset:
                a = st.advs[aid]
                total -= horizon_weight(crit, a.severity, day + sla_days(a.severity),
                                        a.exploited_day, day, h)
    return total


def _gen(ctx, did, pks, cap, limit, mode="all", total=0):
    """Candidate bundles seeded on the packages `pks` of one deployment."""
    st = ctx.st
    dep = st.deps[did]
    day = ctx.day
    U0 = ctx.U.get(did, {})
    openp = ctx.open_by_pkg(did)
    h = ctx.horizon(did)
    crit = dep.criticality
    advs = st.advs
    exps = st.exposures[did]
    out = []
    seen = set()
    search = None
    for pk in sorted(pks):
        if total and len(out) >= total:
            break
        aids = openp.get(pk)
        if not aids or pk in U0:
            continue
        aset = set(aids)
        allset = ctx.all_by_pkg(did).get(pk, aset)
        rk = dep.pkeys[pk]
        scored = []
        hwc = ctx.hwc.setdefault(did, {})
        hnc = ctx.hnc.setdefault(did, {})
        tot = 0
        for aid in aids:
            w = hwc.get(aid)
            if w is None:
                a = advs[aid]
                w = hwc[aid] = horizon_weight(crit, a.severity, exps[aid].fix_by, a.exploited_day, day, h)
            tot += w
        nw = ctx.nw.get((did, pk)) if cap >= INF else None
        if nw is None:
            nw = ctx.newer(pk, rk, dep.pkeys)
            if cap >= INF:
                ctx.nw[(did, pk)] = nw
        for rep, c, cc in nw:
            if aset <= c.advset:
                continue                      # closes nothing
            val = tot
            for aid in aset & c.advset:          # exposures that stay open
                val -= hwc[aid]
            for aid in c.advset - allset:        # exposures the version would open
                w = hnc.get(aid)
                if w is None:
                    a = advs[aid]
                    w = hnc[aid] = horizon_weight(crit, a.severity, day + sla_days(a.severity),
                                                  a.exploited_day, day, h)
                val -= w
            if mode == "pos" and val <= 0:
                continue
            if mode == "ge0" and val < 0:
                continue
            if mode == "nonpos" and val > 0:
                continue
            scored.append((-val, rep, c, cc))
        if not scored:
            continue
        rkp = ctx.ix.rank(pk)
        scored.sort(key=lambda t: (t[0], rkp[t[1]]))
        found = 0
        for _nv, rep, c, cc in scored:
            if cc > cap:
                continue
            if search is None:
                search = ctx.searches.get(did) if cap >= INF else None
                if search is None:
                    search = Search(ctx, did)
                    if cap >= INF:
                        ctx.searches[did] = search
            r = search.bundle(pk, rep, c, cc, cap)
            if r is None:
                continue
            A = r[0]
            sig = tuple(sorted((q, v[3]) for q, v in A.items()))
            if sig in seen:
                continue
            seen.add(sig)
            out.append(Cand(did, A, _bundle_value(ctx, did, A), pk))
            found += 1
            if found >= limit:
                break
    return out


def _prio(c: Cand, cost: int):
    free = cost == 0
    if c.value > 0:
        return (0, 0 if free else 1, 0 if free else -(c.value / cost), -c.value, c.did, c.sig)
    return (1, 1 if free else 0, 0 if free else -(c.value / cost), -c.value, c.did, c.sig)


# ---------------------------------------------------------------- main plan
def _eligible(st, day):
    out = []
    w = day % 7
    for did in st.dep_order:
        dep = st.deps[did]
        if w in dep.wset and dep.pkeys and st.exp_keys[did] and not st.frozen(did, day):
            out.append(did)
    return out


def plan(st, day: int, slots: int):
    ctx = Ctx(st, day, slots)
    if slots <= 0:
        return []
    elig = _eligible(st, day)
    live = {}               # (did, root) -> [Cand]
    bypk = {}               # pk -> [Cand] (live candidates containing pk)
    heap = []
    seq = [0]

    def push(c):
        cost = ctx.cost(c)
        if cost > ctx.remaining:
            return
        c.ver += 1
        seq[0] += 1
        heapq.heappush(heap, (_prio(c, cost), c.ver, seq[0], c))

    fill = [False]
    stale = set()
    parked = set()

    def build(did, roots=None):
        comp = ctx.components(did)
        by_root = {}
        for pk, r in comp.items():
            if roots is None or r in roots:
                by_root.setdefault(r, []).append(pk)
        for r, pks in sorted(by_root.items()):
            for c in live.pop((did, r), ()):
                c.alive = False
            cs = _gen(ctx, did, pks, INF, 1, "all" if fill[0] else "pos", 2 if fill[0] else 0)
            live[(did, r)] = cs
            for c in cs:
                for q in c.S:
                    bypk.setdefault(q, []).append(c)
                push(c)

    for d in elig:
        build(d)

    while ctx.used < slots:
        cand = None
        while heap:
            pr, ver, _s, c = heapq.heappop(heap)
            if not c.alive or ver != c.ver:
                continue
            cost = ctx.cost(c)
            if cost > ctx.remaining:
                continue
            if _prio(c, cost) != pr:
                push(c)
                continue
            cand = c
            break
        if cand is None and stale:
            # next round: regenerate the components that changed
            todo = sorted(stale)
            stale.clear()
            before = len(heap)
            for did, r in todo:
                build(did, {r})
            continue
        if cand is None:
            # rule 4 sweep: candidates that no longer fit may have a cheaper bundle
            found = 0
            if not fill[0]:
                fill[0] = True              # candidates that do not pay for themselves
                comps = {}
                for d in elig:
                    for pk, r in ctx.components(d).items():
                        comps.setdefault((d, r), []).append(pk)
                for (d, r), pks in sorted(comps.items()):
                    new = _gen(ctx, d, pks, INF, 1, "nonpos", 1)
                    live[(d, r)] = live.get((d, r), []) + new
                    for c in new:
                        for q in c.S:
                            bypk.setdefault(q, []).append(c)
                        push(c)
                        found += 1
                if found:
                    continue
            keys = set(parked)
            for k, cs in live.items():
                if any(c.alive and ctx.cost(c) > ctx.remaining for c in cs):
                    keys.add(k)
            for (did, _r) in sorted(keys):
                for c in live.get((did, _r), ()):
                    c.alive = False
                pks = [pk for pk, r in ctx.components(did).items() if r == _r]
                new = _gen(ctx, did, pks, ctx.remaining, 1)
                live[(did, _r)] = new
                if new:
                    parked.discard((did, _r))
                else:
                    parked.add((did, _r))
                for c in new:
                    for q in c.S:
                        bypk.setdefault(q, []).append(c)
                    push(c)
                    found += 1
            if not found:
                break
            continue
        # apply
        did = cand.did
        U = ctx.U.setdefault(did, {})
        newg = []
        for pk, (rep, cls) in cand.S.items():
            rk = st.deps[did].pkeys[pk]
            if pk[0] != "plain":
                g = ctx.groups.setdefault(pk, set())
                rkm = ctx.ix.rank(pk)
                gs = [x for x in g if x in cls.memberset and rkm[x] > rkm[rk]]
                if gs:
                    rep = min(gs, key=rkm.__getitem__)
                else:
                    g.add(rep)
                    ctx.used += 1
                    newg.append(pk)
            else:
                ctx.used += 1
            U[pk] = rep
        ctx.openp.pop(did, None)
        ctx.allp.pop(did, None)
        ctx.searches.pop(did, None)
        comp = ctx.components(did)
        for r in {comp[pk] for pk in cand.S}:
            for c in live.pop((did, r), ()):
                c.alive = False
            stale.add((did, r))
        for pk in newg:
            for c in bypk.get(pk, ()):
                if c.alive and c.did != did:
                    push(c)
    # free riders: upgrades into groups the plan already pays for cost no slot
    gp = set(ctx.groups)
    if gp:
        for did in elig:
            run = st.deps[did].pkeys
            pks = [pk for pk in run if pk in gp]
            while pks:
                ctx.searches.pop(did, None)
                ctx.openp.pop(did, None)
                ctx.allp.pop(did, None)
                cs = _gen(ctx, did, pks, 0, 1, "ge0")
                if not cs:
                    break
                c = min(cs, key=lambda c: (-c.value, c.sig))
                U = ctx.U.setdefault(did, {})
                for pk, (rep, _cls) in c.S.items():
                    U[pk] = rep
                pks = [pk for pk in pks if pk not in U]
    LAST_STATS["incomplete"] = ctx.incomplete
    LAST_STATS["retry_nodes"] = ctx.retry_nodes
    ups = []
    for did in sorted(ctx.U):
        for pk in sorted(ctx.U[did]):
            ups.append({"deployment_id": did, "ecosystem": pk[0], "package": pk[1],
                        "version": st.rel_text[(pk, ctx.U[did][pk])]})
    return ups
