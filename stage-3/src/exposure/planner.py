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
from bisect import bisect_right

from .state import sla_days

NODE_BUDGET = 400        # constraint-search nodes per seed
INF = 10 ** 9


# ---------------------------------------------------------------- classes
class Cls:
    __slots__ = ("members", "memberset", "reqs", "advset", "maxkey")

    def __init__(self, members, reqs, advset):
        self.members = members          # ascending version keys (non-yanked)
        self.memberset = frozenset(members)
        self.reqs = reqs                # ((pk, lo, hi), ...)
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
            out.append(Cls(members, sig[1], adv))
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
        self.openp = {}         # did -> {pk: [aid]}
        self.comp = {}          # did -> {pk: root}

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
            for aid in st.exp_keys[did]:
                o.setdefault(st.advs[aid].pk, []).append(aid)
            self.openp[did] = o
        return o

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
        for c in self.ix.classes(pk):
            if c.maxkey <= rk:
                continue
            ok = True
            for (pk2, _lo, _hi) in c.reqs:
                if pk2 not in run:
                    ok = False
                    break
            if not ok:
                continue
            rep = c.members[bisect_right(c.members, rk)]
            cost = 1
            if planned and not plain:
                gs = [g for g in planned if g in c.memberset and g > rk]
                if gs:
                    rep = min(gs)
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
                    rk = R[pk]
                    if any(x in cls.memberset and x > rk for x in g):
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
        self.R = dep.pkeys
        self.U0 = ctx.U.get(did, {})
        self.F0 = {pk: (k, self.st.req.get((pk, k), ())) for pk, k in self.U0.items()}
        self.nodes = 0
        self._nc = {}
        reqd = set()
        for x, k in self.R.items():
            for (y, _lo, _hi) in self.st.req.get((x, k), ()):
                reqd.add(y)
        for x, (k, rq) in self.F0.items():
            for (y, _lo, _hi) in rq:
                reqd.add(y)
        self.reqd = reqd
        req = self.st.req
        self.rlist = [(x, rq) for x in sorted(self.R) for rq in (req.get((x, self.R[x]), ()),) if rq]

    def newer(self, pk):
        r = self._nc.get(pk)
        if r is None:
            r = self.ctx.newer(pk, self.R[pk], self.R)
            self._nc[pk] = r
        return r

    def violation(self, A):
        R = self.R
        F = dict(self.F0)
        F.update(A)
        for x in sorted(F):
            for (y, lo, hi) in F[x][1]:
                if y not in R:
                    return (x, y, True)
                fy = F[y][0] if y in F else R[y]
                if not _in(fy, lo, hi):
                    return (x, y, False)
        if F:
            for x, rq in self.rlist:
                if x in F:
                    continue
                for (y, lo, hi) in rq:
                    fy = F.get(y)
                    if fy is not None and not _in(fy[0], lo, hi):
                        return (x, y, False)
        return None

    def solve(self, A, frozen, cost, cap):
        self.nodes += 1
        if self.nodes > NODE_BUDGET:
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
                A2[x] = (rep, c.reqs, c)
                r = self.solve(A2, frozen, cost + cc, cap)
                if r is not None:
                    return r
        if ych:
            fr = frozen | {x} if (x not in A and x not in fixed) else frozen
            for rep, c, cc in self.newer(y):
                if cost + cc > cap:
                    continue
                A2 = dict(A)
                A2[y] = (rep, c.reqs, c)
                r = self.solve(A2, fr, cost + cc, cap)
                if r is not None:
                    return r
        return None

    def bundle(self, pk, rep, cls, cc, cap):
        """Cheapest-found valid bundle seeded with pk->rep, or None."""
        if cc > cap:
            return None
        seed = (rep, cls.reqs, cls)
        if not cls.reqs and pk not in self.reqd:
            return {pk: seed}, cc          # nothing links this upgrade to another package
        self.nodes = 0
        best = self.solve({pk: seed}, frozenset(), cc, cap)
        if best is None:
            return None
        cost = best[1]
        for c in range(cc, cost):
            self.nodes = 0
            r = self.solve({pk: seed}, frozenset(), cc, c)
            if r is not None:
                return r
        return best


# ---------------------------------------------------------------- candidates
class Cand:
    __slots__ = ("did", "S", "value", "sig", "seed", "alive", "ver")

    def __init__(self, did, A, value, seed):
        self.did = did
        self.S = {q: (v[0], v[2]) for q, v in A.items()}     # pk -> (rep, cls)
        self.value = value
        self.seed = seed
        self.sig = tuple(sorted((q, v[0]) for q, v in A.items()))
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
    total = 0
    for q, v in A.items():
        cls = v[2]
        before = openp.get(q, ())
        bset = set(before)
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


def _gen(ctx, did, pks, cap, limit):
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
        aids = openp.get(pk)
        if not aids or pk in U0:
            continue
        aset = set(aids)
        rk = dep.pkeys[pk]
        scored = []
        for rep, c, cc in ctx.newer(pk, rk, dep.pkeys):
            if aset <= c.advset:
                continue                      # closes nothing
            val = 0
            for aid in aids:
                if aid not in c.advset:
                    e = exps[aid]
                    a = advs[aid]
                    val += horizon_weight(crit, a.severity, e.fix_by, a.exploited_day, day, h)
            for aid in c.advset:
                if aid not in aset:
                    a = advs[aid]
                    val -= horizon_weight(crit, a.severity, day + sla_days(a.severity),
                                          a.exploited_day, day, h)
            scored.append((-val, rep, c, cc))
        if not scored:
            continue
        scored.sort(key=lambda t: (t[0], t[1]))
        found = 0
        for _nv, rep, c, cc in scored:
            if cc > cap:
                continue
            if search is None:
                search = Search(ctx, did)
            r = search.bundle(pk, rep, c, cc, cap)
            if r is None:
                continue
            A = r[0]
            sig = tuple(sorted((q, v[0]) for q, v in A.items()))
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

    def build(did, roots=None):
        comp = ctx.components(did)
        by_root = {}
        for pk, r in comp.items():
            if roots is None or r in roots:
                by_root.setdefault(r, []).append(pk)
        for r, pks in sorted(by_root.items()):
            for c in live.pop((did, r), ()):
                c.alive = False
            cs = _gen(ctx, did, pks, INF, 2)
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
        if cand is None:
            # rule 4 sweep: candidates that no longer fit may have a cheaper bundle
            found = 0
            for (did, _r), cs in sorted(live.items()):
                seeds = sorted({c.seed for c in cs if c.alive and ctx.cost(c) > ctx.remaining})
                if not seeds:
                    continue
                for c in cs:
                    if c.seed in seeds:
                        c.alive = False
                new = _gen(ctx, did, seeds, ctx.remaining, 1)
                live[(did, _r)] = [c for c in cs if c.alive] + new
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
                gs = [x for x in g if x in cls.memberset and x > rk]
                if gs:
                    rep = min(gs)
                else:
                    g.add(rep)
                    ctx.used += 1
                    newg.append(pk)
            else:
                ctx.used += 1
            U[pk] = rep
        ctx.openp.pop(did, None)
        comp = ctx.components(did)
        roots = {comp[pk] for pk in cand.S}
        build(did, roots)
        for pk in newg:
            for c in bypk.get(pk, ()):
                if c.alive and c.did != did:
                    push(c)
    ups = []
    for did in sorted(ctx.U):
        for pk in sorted(ctx.U[did]):
            ups.append({"deployment_id": did, "ecosystem": pk[0], "package": pk[1],
                        "version": st.rel_text[(pk, ctx.U[did][pk])]})
    return ups
