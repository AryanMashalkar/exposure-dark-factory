"""Domain state: deterministic, event-sourced, in-memory with indexes.

State is rebuilt by applying an ordered list of events to a reset body.
`apply` is the only mutator. It performs no I/O.

Timeline model (stage 4): every accepted request gets an acceptance sequence
number. Requests are ordered by (day, seq); only scans can be accepted with a
day below the highest accepted day, so only scans land before already accepted
requests. Everything derived (what a deployment runs, what an advisory covers,
exposure intervals) is a pure function of that order. In-order events update
the live state incrementally; a scan that lands inside the timeline makes the
deployment's intervals be re-derived from its scan list.
"""
from __future__ import annotations

import hashlib
import json
from bisect import bisect_left, bisect_right, insort

from .validation import v_reset, ValidationError
from .versions import parse

EXPORT_FORMAT = "exposure-export"
EXPORT_VERSION = 4
ACCEPTED_VERSIONS = (1, 2, 3, 4)
INF = 1 << 62


def sla_days(severity: int) -> int:
    if severity >= 90:
        return 7
    if severity >= 70:
        return 30
    if severity >= 40:
        return 90
    return 180


def canon(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def parse_ranges(eco, raw):
    return tuple(
        (None if r["introduced"] is None else parse(eco, r["introduced"]),
         None if r["fixed"] is None else parse(eco, r["fixed"]))
        for r in raw
    )


def _covers(ranges, vt) -> bool:
    for lo, hi in ranges:
        if (lo is None or vt >= lo) and (hi is None or vt < hi):
            return True
    return False


class ScanRec:
    """One accepted scan: what the deployment ran from its moment on."""
    __slots__ = ("day", "seq", "texts", "keys", "via", "edges")

    def __init__(self, day, seq, texts, keys):
        self.day = day
        self.seq = seq
        self.texts = texts      # pk -> version text as scanned
        self.keys = keys        # pk -> version order key
        self.via = None
        self.edges = None


class Dep:
    __slots__ = ("team_id", "criticality", "windows", "wset", "packages", "pkeys", "last_scan_day",
                 "crit_hist", "win_hist", "scans", "scan_days", "via", "edges")

    def __init__(self, team_id, criticality, windows):
        self.team_id = team_id
        self.criticality = criticality
        self.windows = list(windows)
        self.wset = frozenset(windows)
        self.packages = {}  # (ecosystem, package) -> version text as scanned (live)
        self.pkeys = {}     # (ecosystem, package) -> version order key (live)
        self.last_scan_day = None
        self.crit_hist = [(-1, criticality)]
        self.win_hist = [(-1, list(windows))]
        self.scans = []         # ScanRec sorted by (day, seq)
        self.scan_days = []     # parallel list of days
        self.via = {}           # live: pk -> tuple of top-level package names
        self.edges = {}         # live: pk -> [(pk2, lo, hi)] requirements among running packages


class Adv:
    __slots__ = ("advisory_id", "eco", "package", "pk", "ranges", "raw_ranges", "severity",
                 "likelihood", "published_day", "exploited_day", "exploit_seq", "hist",
                 "amended_day", "withdrawn_day", "wd_seq")

    def __init__(self, advisory_id, eco, package, raw_ranges, severity, likelihood, published_day, seq):
        self.advisory_id = advisory_id
        self.eco = eco
        self.package = package
        self.pk = (eco, package)
        self.raw_ranges = raw_ranges
        self.ranges = parse_ranges(eco, raw_ranges)
        self.severity = severity
        self.likelihood = likelihood
        self.published_day = published_day
        self.exploited_day = None
        self.exploit_seq = None
        self.hist = [(published_day, seq, severity)]   # severity history (publication + amendments)
        self.amended_day = None
        self.withdrawn_day = None
        self.wd_seq = None

    def contains(self, vt) -> bool:
        return _covers(self.ranges, vt)

    def sev_at(self, d, c) -> int:
        """Severity on the end of day d in the world cut at seq c."""
        h = self.hist
        if len(h) == 1:
            return h[0][2]
        for i in range(len(h) - 1, -1, -1):
            if h[i][0] <= d and h[i][1] < c:
                return h[i][2]
        return h[0][2]

    def exploited_at(self, d, c) -> bool:
        return (self.exploited_day is not None and self.exploited_day <= d
                and self.exploit_seq < c)

    def view(self):
        return {
            "advisory_id": self.advisory_id,
            "ecosystem": self.eco,
            "package": self.package,
            "ranges": [dict(r) for r in self.raw_ranges],
            "severity": self.severity,
            "likelihood": self.likelihood,
            "published_day": self.published_day,
            "exploited_day": self.exploited_day,
            "amended_day": self.amended_day,
            "withdrawn_day": self.withdrawn_day,
        }


def hist_at(hist, d):
    """Value of a [(day, value)] history (days non-decreasing) at the end of day d."""
    lo, hi = 0, len(hist)
    while lo < hi:
        mid = (lo + hi) // 2
        if hist[mid][0] <= d:
            lo = mid + 1
        else:
            hi = mid
    return hist[lo - 1][1]


class Exposure:
    """One interval during which a deployment is exposed to an advisory."""
    __slots__ = ("aid", "seq", "opened_day", "oseq", "fix_by", "version", "via", "closed_day", "cseq")

    def __init__(self, aid, seq, opened_day, oseq, fix_by, version, via):
        self.aid = aid
        self.seq = seq
        self.opened_day = opened_day
        self.oseq = oseq
        self.fix_by = fix_by
        self.version = version
        self.via = via
        self.closed_day = None
        self.cseq = None


class PkgIndex:
    """Per-package release/advisory segment index used by the planner."""
    __slots__ = ("rel", "segsets", "first", "last", "trans", "maxseg", "seg_of")


class State:
    def __init__(self, reset: dict):
        self.base = reset
        self.log: list = []
        self.highest = 0
        self.rev = 0
        self.aseq = 0             # acceptance sequence of the last accepted request
        self.iseq = 0             # interval identity counter
        self.tokens = {}          # token -> caller
        self.caller_token = {}    # caller -> token
        self.ever = set()
        self.team_ids = set()
        self.deps = {}
        self.dep_order = []       # sorted deployment ids
        self.releases = {}        # (eco, package) -> sorted list of version keys
        self.rel_text = {}        # ((eco, package), key) -> text as released
        self.yanked = set()       # ((eco, package), key)
        self.freezes = {}         # deployment_id -> [(from, until)]
        self.advs = {}
        self.adv_by_pkg = {}      # (eco, package) -> [advisory ids]
        self.adv_ev = {}          # (eco, package) -> [(day, seq, aid, ranges or None)] coverage events
        self.adv_open = {}        # aid -> set of deployment ids with an open exposure
        self.max_adv_day = 0      # highest day of any coverage event
        self.runners = {}         # (eco, package) -> {dep_id: version key} (live)
        self.exposures = {}       # dep_id -> {adv_id: Exposure} (open now)
        self.exp_keys = {}        # dep_id -> sorted [adv_id] (open now)
        self.ivals = {}           # dep_id -> [Exposure] sorted by (aid, seq), every interval
        self.ival_keys = {}       # dep_id -> [(aid, seq)]
        self.accept = {}          # (dep_id, aid) -> [(from, until, seq)]
        self.raise_days = []      # highest day after each request that raised it
        self.raise_seqs = []      # acceptance seq of that request
        self.late = []            # (seq, day, dep_id) of scans accepted below the highest day
        self.req = {}             # (pk, key) -> tuple of (pk2, lo, hi) requirements
        self.struct_rev = 0       # bumps on release / advisory / yank
        self.floor = 0            # earliest day for which as_of is available
        self.known_floor = 0      # earliest day for which known is available
        self.scan_floor = 0       # scans dated below this are stale
        self.plans = {}           # day -> plan dict
        self.idem = {}            # (caller, key) -> record
        self.pkg_rev = {}
        self._pidx = {}
        self._cache = {}
        self._wcache = {}
        for t in reset["teams"]:
            self.team_ids.add(t["team_id"])
            self._set_token("team:" + t["team_id"], t["token"])
        self._set_token("feed", reset["feed_token"])
        self._set_token("scanner", reset["scanner_token"])
        self._set_token("ops", reset["ops_token"])
        for d in reset["deployments"]:
            did = d["deployment_id"]
            self.deps[did] = Dep(d["team_id"], d["criticality"], d["windows"])
            self.exposures[did] = {}
            self.exp_keys[did] = []
            self.ivals[did] = []
            self.ival_keys[did] = []
        self.dep_order = sorted(self.deps)

    # ---- tokens
    def _set_token(self, caller, token):
        old = self.caller_token.get(caller)
        if old is not None:
            self.tokens.pop(old, None)
        self.tokens[token] = caller
        self.caller_token[caller] = token
        self.ever.add(token)

    # ---- exposure bookkeeping (live)
    def _holds(self, pkg, vt):
        out = []
        for aid in self.adv_by_pkg.get(pkg, ()):
            if self.advs[aid].contains(vt):
                out.append(aid)
        return out

    def _open(self, did, aid, day, seq, version, via):
        adv = self.advs[aid]
        self.iseq += 1
        e = Exposure(aid, self.iseq, day, seq, day + sla_days(adv.severity), version, via)
        self.exposures[did][aid] = e
        insort(self.exp_keys[did], aid)
        k = (aid, self.iseq)
        i = bisect_left(self.ival_keys[did], k)
        self.ival_keys[did].insert(i, k)
        self.ivals[did].insert(i, e)
        self.adv_open.setdefault(aid, set()).add(did)

    def _close(self, did, aid, day, seq):
        e = self.exposures[did].pop(aid)
        e.closed_day = day
        e.cseq = seq
        keys = self.exp_keys[did]
        del keys[bisect_left(keys, aid)]
        s = self.adv_open.get(aid)
        if s is not None:
            s.discard(did)

    # ---- event application
    def apply(self, ev: dict) -> None:
        k = ev["k"]
        day = ev.get("day")
        seq = 0
        if k != "idem":
            self.aseq += 1
            seq = self.aseq
        if k == "release":
            eco = ev.get("ecosystem", "plain")
            pk = (eco, ev["package"])
            key = parse(eco, ev["version"])
            if key is None or (pk, key) in self.rel_text:
                raise ValidationError("bad release event")
            reqs = []
            for r in ev.get("requires", ()):
                rg = r["range"]
                reqs.append(((eco, r["package"]),
                             None if rg["introduced"] is None else parse(eco, rg["introduced"]),
                             None if rg["fixed"] is None else parse(eco, rg["fixed"])))
            self.req[(pk, key)] = tuple(reqs)
            self.rel_text[(pk, key)] = ev["version"]
            insort(self.releases.setdefault(pk, []), key)
            self.pkg_rev[pk] = self.pkg_rev.get(pk, 0) + 1
            self.struct_rev += 1
        elif k == "advisory":
            self._apply_publish(ev, day, seq)
        elif k == "amend":
            self._apply_amend(ev, day, seq)
        elif k == "withdraw":
            self._apply_withdraw(ev, day, seq)
        elif k == "yank":
            eco = ev.get("ecosystem", "plain")
            pk = (eco, ev["package"])
            key = parse(eco, ev["version"])
            if key is None or (pk, key) not in self.rel_text or (pk, key) in self.yanked:
                raise ValidationError("bad yank event")
            self.yanked.add((pk, key))
            self.pkg_rev[pk] = self.pkg_rev.get(pk, 0) + 1
            self.struct_rev += 1
        elif k == "freeze":
            if ev["deployment_id"] not in self.deps:
                raise ValidationError("bad freeze event")
            self.freezes.setdefault(ev["deployment_id"], []).append((ev["from"], ev["until"]))
        elif k == "exploited":
            adv = self.advs[ev["advisory_id"]]
            if adv.exploited_day is not None:
                raise ValidationError("bad exploited event")
            adv.exploited_day = ev.get("since", day)
            adv.exploit_seq = seq
        elif k == "accept":
            if ev["deployment_id"] not in self.deps or ev["advisory_id"] not in self.advs:
                raise ValidationError("bad acceptance event")
            self.accept.setdefault((ev["deployment_id"], ev["advisory_id"]), []).append(
                (ev["from"], ev["until"], seq))
        elif k == "scan":
            self._apply_scan(ev["deployment_id"], day, seq, ev["packages"])
        elif k == "change":
            dep = self.deps[ev["deployment_id"]]
            if "criticality" in ev:
                dep.criticality = ev["criticality"]
                dep.crit_hist.append((day, dep.criticality))
            if "windows" in ev:
                dep.windows = list(ev["windows"])
                dep.wset = frozenset(dep.windows)
                dep.win_hist.append((day, list(dep.windows)))
        elif k == "token":
            if ev["token"] in self.ever:
                raise ValidationError("bad token event")
            self._set_token(ev["caller"], ev["token"])
        elif k == "plan":
            if day in self.plans:
                raise ValidationError("bad plan event")
            self.plans[day] = {"day": day, "slots": ev["slots"],
                               "upgrades": [dict(u) for u in ev["upgrades"]]}
        elif k == "idem":
            pass
        else:
            raise ValidationError("unknown event")
        rec = ev.get("idem")
        if rec is not None:
            self.idem[(rec["caller"], rec["key"])] = rec
        if k != "idem" and day is not None and day > self.highest:
            self.highest = day
            self.raise_days.append(day)
            self.raise_seqs.append(seq)
        self.rev += 1
        self.log.append(ev)

    def _apply_publish(self, ev, day, seq):
        aid = ev["advisory_id"]
        if aid in self.advs:
            raise ValidationError("bad advisory event")
        adv = Adv(aid, ev.get("ecosystem", "plain"), ev["package"], ev["ranges"],
                  ev["severity"], ev["likelihood"], day, seq)
        self.advs[aid] = adv
        self.adv_by_pkg.setdefault(adv.pk, []).append(aid)
        self.adv_ev.setdefault(adv.pk, []).append((day, seq, aid, adv.ranges))
        if day > self.max_adv_day:
            self.max_adv_day = day
        self.pkg_rev[adv.pk] = self.pkg_rev.get(adv.pk, 0) + 1
        self.struct_rev += 1
        for did, vt in self.runners.get(adv.pk, {}).items():
            if adv.contains(vt):
                dep = self.deps[did]
                self._open(did, aid, day, seq, dep.packages[adv.pk], dep.via.get(adv.pk, ()))

    def _apply_amend(self, ev, day, seq):
        adv = self.advs[ev["advisory_id"]]
        if adv.withdrawn_day is not None:
            raise ValidationError("bad amendment event")
        aid = adv.advisory_id
        if "severity" in ev:
            adv.severity = ev["severity"]
        if "ranges" in ev:
            adv.raw_ranges = ev["ranges"]
            adv.ranges = parse_ranges(adv.eco, ev["ranges"])
            self.adv_ev[adv.pk].append((day, seq, aid, adv.ranges))
            if day > self.max_adv_day:
                self.max_adv_day = day
            for did, vt in list(self.runners.get(adv.pk, {}).items()):
                has = aid in self.exposures[did]
                holds = adv.contains(vt)
                if holds and not has:
                    dep = self.deps[did]
                    self._open(did, aid, day, seq, dep.packages[adv.pk], dep.via.get(adv.pk, ()))
                elif has and not holds:
                    self._close(did, aid, day, seq)
        if "severity" in ev:
            fb = sla_days(adv.severity)
            for did in self.adv_open.get(aid, ()):
                e = self.exposures[did][aid]
                e.fix_by = e.opened_day + fb
        adv.hist.append((day, seq, adv.severity))
        adv.amended_day = day
        self.pkg_rev[adv.pk] = self.pkg_rev.get(adv.pk, 0) + 1
        self.struct_rev += 1

    def _apply_withdraw(self, ev, day, seq):
        adv = self.advs[ev["advisory_id"]]
        if adv.withdrawn_day is not None:
            raise ValidationError("bad withdrawal event")
        aid = adv.advisory_id
        for did in sorted(self.adv_open.get(aid, ())):
            self._close(did, aid, day, seq)
        adv.ranges = ()
        adv.withdrawn_day = day
        adv.wd_seq = seq
        self.adv_ev[adv.pk].append((day, seq, aid, None))
        if day > self.max_adv_day:
            self.max_adv_day = day
        self.pkg_rev[adv.pk] = self.pkg_rev.get(adv.pk, 0) + 1
        self.struct_rev += 1

    # ---- scans
    def _apply_scan(self, did, day, seq, packages):
        dep = self.deps[did]
        texts = {}
        keys = {}
        for p in packages:
            eco = p.get("ecosystem", "plain")
            pk = (eco, p["package"])
            vs = p["version"]
            key = parse(eco, vs)
            if key is None or (pk, key) not in self.rel_text or pk in texts:
                raise ValidationError("bad scan event")
            texts[pk] = vs
            keys[pk] = key
        rec = ScanRec(day, seq, texts, keys)
        in_order = (not dep.scans or day >= dep.scan_days[-1]) and day >= self.max_adv_day
        if day < self.highest:
            self.late.append((seq, day, did))
        i = bisect_right(dep.scan_days, day)
        dep.scans.insert(i, rec)
        dep.scan_days.insert(i, day)
        if in_order:
            self._fast_scan(did, dep, rec)
        else:
            self._recompute(did, dep)

    def _fast_scan(self, did, dep, rec):
        """The scan is the last event of the deployment's timeline: update incrementally."""
        for pk in dep.packages:
            r = self.runners.get(pk)
            if r is not None:
                r.pop(did, None)
        exps = self.exposures[did]
        holding = set()
        pending = []
        for pk, key in rec.keys.items():
            self.runners.setdefault(pk, {})[did] = key
            for aid in self._holds(pk, key):
                holding.add(aid)
                pending.append((aid, rec.texts[pk]))
        day, seq = rec.day, rec.seq
        for aid in [a for a in exps if a not in holding]:
            self._close(did, aid, day, seq)
        dep.packages = rec.texts
        dep.pkeys = rec.keys
        dep.last_scan_day = day
        rec.via, rec.edges = self._via_edges(rec.keys)
        dep.via = rec.via
        dep.edges = rec.edges
        for aid, vs in pending:
            pk = self.advs[aid].pk
            via = dep.via.get(pk, ())
            e = exps.get(aid)
            if e is None:
                self._open(did, aid, day, seq, vs, via)
            else:
                e.version = vs
                e.via = via

    def _recompute(self, did, dep):
        """A scan landed inside the timeline: re-derive the deployment's intervals."""
        ivs = self.derive(did, dep.scans, INF)
        for aid in self.exposures[did]:
            s = self.adv_open.get(aid)
            if s is not None:
                s.discard(did)
        for pk in dep.packages:
            r = self.runners.get(pk)
            if r is not None:
                r.pop(did, None)
        live = dep.scans[-1]
        if live.via is None:
            live.via, live.edges = self._via_edges(live.keys)
        dep.packages = live.texts
        dep.pkeys = live.keys
        dep.last_scan_day = live.day
        dep.via = live.via
        dep.edges = live.edges
        for pk, key in live.keys.items():
            self.runners.setdefault(pk, {})[did] = key
        ivs.sort(key=lambda e: (e.aid, e.seq))
        self.ivals[did] = ivs
        self.ival_keys[did] = [(e.aid, e.seq) for e in ivs]
        exps = {}
        for e in ivs:
            if e.closed_day is None:
                adv = self.advs[e.aid]
                e.fix_by = e.opened_day + sla_days(adv.severity)
                e.version = live.texts[adv.pk]
                e.via = live.via.get(adv.pk, ())
                exps[e.aid] = e
                self.adv_open.setdefault(e.aid, set()).add(did)
        self.exposures[did] = exps
        self.exp_keys[did] = sorted(exps)

    def derive(self, did, scans, c=INF):
        """Exposure intervals of one deployment from its scans (sorted by moment) and the
        coverage events of the advisories on packages it runs, restricted to seq < c."""
        abp = self.adv_by_pkg
        advs = self.advs
        universe = set()
        for r in scans:
            universe.update(r.keys)
        evs = []
        for pk in universe:
            for ev in self.adv_ev.get(pk, ()):
                if ev[1] < c:
                    evs.append(ev)
        evs.sort(key=lambda t: (t[0], t[1]))
        cur = {}
        run = {}
        out = []
        open_ = {}
        ns, ne = len(scans), len(evs)
        i = j = 0
        while i < ns or j < ne:
            if j >= ne or (i < ns and (scans[i].day, scans[i].seq) < (evs[j][0], evs[j][1])):
                r = scans[i]
                i += 1
                if r.keys == run:
                    continue            # same run-set: events already kept the open set consistent
                holding = set()
                for pk, key in r.keys.items():
                    for aid in abp.get(pk, ()):
                        rr = cur.get(aid)
                        if rr and _covers(rr, key):
                            holding.add(aid)
                for aid in [a for a in open_ if a not in holding]:
                    e = open_.pop(aid)
                    e.closed_day = r.day
                    e.cseq = r.seq
                for aid in sorted(a for a in holding if a not in open_):
                    self.iseq += 1
                    e = Exposure(aid, self.iseq, r.day, r.seq, 0, None, None)
                    open_[aid] = e
                    out.append(e)
                run = r.keys
            else:
                day, seq, aid, rr = evs[j]
                j += 1
                cur[aid] = rr or ()
                key = run.get(advs[aid].pk)
                holds = key is not None and bool(rr) and _covers(rr, key)
                if holds and aid not in open_:
                    self.iseq += 1
                    e = Exposure(aid, self.iseq, day, seq, 0, None, None)
                    open_[aid] = e
                    out.append(e)
                elif not holds and aid in open_:
                    e = open_.pop(aid)
                    e.closed_day = day
                    e.cseq = seq
        return out

    def _via_edges(self, pkeys):
        """Edges: listing relationships among running packages (D27); via: top-level reach."""
        edges = {}
        incoming = set()
        for pk, key in pkeys.items():
            out = []
            for (pk2, lo, hi) in self.req.get((pk, key), ()):
                if pk2 in pkeys:
                    out.append((pk2, lo, hi))
                    incoming.add(pk2)
            edges[pk] = out
        via = {}
        for top in sorted(p for p in pkeys if p not in incoming):
            seen = {top}
            stack = [top]
            while stack:
                x = stack.pop()
                for (y, _lo, _hi) in edges[x]:
                    if y not in seen:
                        seen.add(y)
                        stack.append(y)
            for y in seen:
                via.setdefault(y, []).append(top[1])
        return {pk: tuple(sorted(v)) for pk, v in via.items()}, edges

    def rec_via(self, rec):
        if rec.via is None:
            rec.via, rec.edges = self._via_edges(rec.keys)
        return rec.via

    def frozen(self, did, day) -> bool:
        for lo, hi in self.freezes.get(did, ()):
            if lo <= day <= hi:
                return True
        return False

    # ---- acceptances
    def acc_until(self, did, aid, d, c=INF):
        lst = self.accept.get((did, aid))
        if not lst:
            return None
        best = None
        for fr, un, sq in lst:
            if fr <= d <= un and sq < c and (best is None or un > best):
                best = un
        return best

    # ---- views (live)
    def dep_view(self, did):
        d = self.deps[did]
        return {
            "deployment_id": did,
            "team_id": d.team_id,
            "criticality": d.criticality,
            "windows": list(d.windows),
            "packages": [{"ecosystem": p[0], "package": p[1], "version": d.packages[p]}
                         for p in sorted(d.packages)],
            "last_scan_day": d.last_scan_day,
        }

    def exposure_view(self, did, aid):
        e = self.exposures[did][aid]
        adv = self.advs[aid]
        acc = self.acc_until(did, aid, self.highest)
        return {
            "deployment_id": did,
            "advisory_id": aid,
            "ecosystem": adv.eco,
            "package": adv.package,
            "version": e.version,
            "opened_day": e.opened_day,
            "fix_by": e.fix_by,
            "exploited": adv.exploited_day is not None,
            "overdue": acc is None and self.highest > e.fix_by,
            "accepted_until": acc,
            "via": list(e.via),
        }

    # ---- worlds (as_of / known)
    def cut_seq(self, k):
        """Acceptance seq of the first request whose day exceeds k (INF when none)."""
        i = bisect_right(self.raise_days, k)
        return self.raise_seqs[i] if i < len(self.raise_days) else INF

    def affected(self, d, c):
        """Deployments whose history in world (d, c) differs from the live intervals:
        those with a late scan accepted at or after the cut and dated at most d."""
        if c >= INF:
            return ()
        out = set()
        for seq, day, did in reversed(self.late):
            if seq < c:
                break
            if day <= d:
                out.add(did)
        return out

    def world(self, did, c):
        """(ivals, ival_keys, scans, scan_days) of a deployment in the world cut at c."""
        key = (did, c)
        w = self._wcache.get(key)
        if w is None:
            dep = self.deps[did]
            scans = [r for r in dep.scans if r.seq < c]
            ivs = self.derive(did, scans, c)
            ivs.sort(key=lambda e: (e.aid, e.seq))
            w = (ivs, [(e.aid, e.seq) for e in ivs], scans, [r.day for r in scans])
            if len(self._wcache) > 256:
                self._wcache.clear()
            self._wcache[key] = w
        return w

    def source(self, did, aff, c):
        if did in aff:
            return self.world(did, c)
        dep = self.deps[did]
        return self.ivals[did], self.ival_keys[did], dep.scans, dep.scan_days

    def dep_view_asof(self, did, d):
        dep = self.deps[did]
        i = bisect_right(dep.scan_days, d) - 1
        rec = dep.scans[i] if i >= 0 else None
        return {
            "deployment_id": did,
            "team_id": dep.team_id,
            "criticality": hist_at(dep.crit_hist, d),
            "windows": list(hist_at(dep.win_hist, d)),
            "packages": ([{"ecosystem": p[0], "package": p[1], "version": rec.texts[p]}
                          for p in sorted(rec.texts)] if rec is not None else []),
            "last_scan_day": rec.day if rec is not None else None,
        }

    def exposure_view_w(self, did, e, d, c, scans, sdays):
        adv = self.advs[e.aid]
        sev = adv.sev_at(d, c)
        i = bisect_right(sdays, d) - 1
        rec = scans[i]
        fix_by = e.opened_day + sla_days(sev)
        acc = self.acc_until(did, e.aid, d, c)
        return {
            "deployment_id": did,
            "advisory_id": e.aid,
            "ecosystem": adv.eco,
            "package": adv.package,
            "version": rec.texts[adv.pk],
            "opened_day": e.opened_day,
            "fix_by": fix_by,
            "exploited": adv.exploited_at(d, c),
            "overdue": acc is None and d > fix_by,
            "accepted_until": acc,
            "via": list(self.rec_via(rec).get(adv.pk, ())),
        }

    def summary_world(self, d, c):
        key = ("sw", d, c)
        hit = self._cache.get(key)
        if hit is not None and (c < INF or hit[0] == self.rev):
            return hit[1]
        aff = self.affected(d, c)
        n = od = ex = risk = 0
        advc = {}
        accept = self.accept
        for did in self.dep_order:
            ivs = self.world(did, c)[0] if did in aff else self.ivals[did]
            if not ivs:
                continue
            crit = hist_at(self.deps[did].crit_hist, d)
            for e in ivs:
                if e.opened_day > d or (e.closed_day is not None and e.closed_day <= d):
                    continue
                aid = e.aid
                a = advc.get(aid)
                if a is None:
                    adv = self.advs[aid]
                    a = advc[aid] = (adv.sev_at(d, c), adv.exploited_at(d, c))
                sev, exploited = a
                n += 1
                if exploited:
                    ex += 1
                if accept and self.acc_until(did, aid, d, c) is not None:
                    continue
                w = crit * sev
                if exploited:
                    w *= 10
                if d > e.opened_day + sla_days(sev):
                    od += 1
                    w *= 5
                risk += w
        res = {"day": d, "open_exposures": n, "overdue": od, "exploited_open": ex, "risk": risk}
        if len(self._cache) > 64:
            self._cache.clear()
        self._cache[key] = (self.rev, res)
        return res

    def summary(self):
        c = self._cache.get("summary")
        if c is not None and c[0] == self.rev:
            return c[1]
        day = self.highest
        n = od = ex = risk = 0
        accept = self.accept
        for did, exps in self.exposures.items():
            if not exps:
                continue
            crit = self.deps[did].criticality
            for aid, e in exps.items():
                adv = self.advs[aid]
                n += 1
                if adv.exploited_day is not None:
                    ex += 1
                if accept and self.acc_until(did, aid, day) is not None:
                    continue
                w = crit * adv.severity
                if adv.exploited_day is not None:
                    w *= 10
                if day > e.fix_by:
                    od += 1
                    w *= 5
                risk += w
        res = {"day": day, "open_exposures": n, "overdue": od, "exploited_open": ex, "risk": risk}
        self._cache["summary"] = (self.rev, res)
        return res

    # ---- planner support
    def pkg_index(self, pkg) -> PkgIndex:
        """Segment index: releases grouped into runs with identical advisory
        membership, plus the membership change at each boundary."""
        rev = self.pkg_rev.get(pkg, 0)
        c = self._pidx.get(pkg)
        if c is not None and c[0] == rev:
            return c[1]
        idx = PkgIndex()
        rel = [k for k in self.releases.get(pkg, ()) if (pkg, k) not in self.yanked]
        idx.rel = rel  # candidate (non-yanked) releases, oldest first
        aids = self.adv_by_pkg.get(pkg, [])
        enter_at = {}   # boundary -> advisory ids whose range starts there
        leave_at = {}   # boundary -> advisory ids whose range ends there
        cnt = {}
        for aid in aids:
            for lo, hi in self.advs[aid].ranges:
                if lo is None:
                    cnt[aid] = cnt.get(aid, 0) + 1
                else:
                    enter_at.setdefault(lo, []).append(aid)
                if hi is not None:
                    leave_at.setdefault(hi, []).append(aid)
        bounds = sorted(set(enter_at) | set(leave_at))
        member = {a for a, n in cnt.items() if n > 0}
        seg_members = [frozenset(member)]
        trans = [((), ())]
        for b in bounds:
            before = set(member)
            touched = set(enter_at.get(b, ())) | set(leave_at.get(b, ()))
            for a in enter_at.get(b, ()):
                cnt[a] = cnt.get(a, 0) + 1
            for a in leave_at.get(b, ()):
                cnt[a] = cnt.get(a, 0) - 1
            for a in touched:
                if cnt.get(a, 0) > 0:
                    member.add(a)
                else:
                    member.discard(a)
            entered = tuple(sorted(a for a in touched if a in member and a not in before))
            left = tuple(sorted(a for a in touched if a not in member and a in before))
            trans.append((entered, left))
            seg_members.append(frozenset(member))
        first = {}
        last = {}
        for i, vt in enumerate(rel):
            sg = bisect_right(bounds, vt)
            last[sg] = i
            first.setdefault(sg, i)
        idx.first = first
        idx.last = last
        idx.trans = trans
        idx.segsets = seg_members
        idx.maxseg = max(last) if last else -1
        idx.seg_of = lambda vt, _b=bounds: bisect_right(_b, vt)
        self._pidx[pkg] = (rev, idx)
        return idx

    # ---- export
    def export(self) -> dict:
        payload = {"reset": self.base, "events": self.log, "floor": self.floor,
                   "known_floor": self.known_floor, "scan_floor": self.scan_floor}
        out = {"format": EXPORT_FORMAT, "version": EXPORT_VERSION}
        out.update(payload)
        out["checksum"] = hashlib.sha256(canon(payload).encode()).hexdigest()
        return out


def _nonneg_int(x):
    return isinstance(x, int) and not isinstance(x, bool) and x >= 0


def build_from_export(doc) -> State:
    """Rebuild a State from an export document; raises on anything invalid."""
    try:
        if not isinstance(doc, dict) or not isinstance(doc.get("version"), int) \
                or isinstance(doc.get("version"), bool):
            raise ValidationError("bad document")
        ver = doc["version"]
        want = {"format", "version", "reset", "events", "checksum"}
        if ver == 3:
            want = want | {"floor"}
        elif ver == 4:
            want = want | {"floor", "known_floor", "scan_floor"}
        if set(doc) != want or doc["format"] != EXPORT_FORMAT or ver not in ACCEPTED_VERSIONS:
            raise ValidationError("bad document")
        events = doc["events"]
        if not isinstance(events, list):
            raise ValidationError("bad document")
        payload = {"reset": doc["reset"], "events": events}
        if ver >= 3:
            if not _nonneg_int(doc["floor"]):
                raise ValidationError("bad floor")
            payload["floor"] = doc["floor"]
        if ver == 4:
            for f in ("known_floor", "scan_floor"):
                if not _nonneg_int(doc[f]):
                    raise ValidationError("bad floor")
                payload[f] = doc[f]
        if hashlib.sha256(canon(payload).encode()).hexdigest() != doc["checksum"]:
            raise ValidationError("bad checksum")
        st = State(v_reset(doc["reset"]))
        for ev in events:
            if not isinstance(ev, dict):
                raise ValidationError("bad event")
            st.apply(ev)
        if ver == 4:
            st.floor = doc["floor"]
            st.known_floor = doc["known_floor"]
            st.scan_floor = doc["scan_floor"]
        else:
            st.floor = doc["floor"] if ver == 3 else st.highest
            st.known_floor = st.highest
            st.scan_floor = st.highest
        return st
    except ValidationError:
        raise
    except Exception as exc:  # any malformed content
        raise ValidationError("bad document: %s" % exc)
