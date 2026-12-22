"""Domain state: deterministic, event-sourced, in-memory with indexes.

State is rebuilt by applying an ordered list of events to a reset body.
`apply` is the only mutator. It performs no I/O.
"""
from __future__ import annotations

import hashlib
import json
from bisect import bisect_left, bisect_right, insort

from .validation import v_reset, ValidationError
from .versions import parse

EXPORT_FORMAT = "exposure-export"
EXPORT_VERSION = 3
ACCEPTED_VERSIONS = (1, 2, 3)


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


class Dep:
    __slots__ = ("team_id", "criticality", "windows", "wset", "packages", "pkeys", "last_scan_day",
                 "crit_hist", "win_hist", "scan_days", "scan_views", "via", "edges")

    def __init__(self, team_id, criticality, windows):
        self.team_id = team_id
        self.criticality = criticality
        self.windows = list(windows)
        self.wset = frozenset(windows)
        self.packages = {}  # (ecosystem, package) -> version text as scanned
        self.pkeys = {}     # (ecosystem, package) -> version order key
        self.last_scan_day = None
        self.crit_hist = [(-1, criticality)]
        self.win_hist = [(-1, list(windows))]
        self.scan_days = []     # days of accepted scans, non-decreasing
        self.scan_views = []    # package views as written by each scan
        self.via = {}           # pk -> tuple of top-level package names
        self.edges = {}         # pk -> [(pk2, lo, hi)] requirements among running packages


class Adv:
    __slots__ = ("advisory_id", "eco", "package", "pk", "ranges", "raw_ranges", "severity",
                 "likelihood", "published_day", "exploited_day")

    def __init__(self, advisory_id, eco, package, raw_ranges, severity, likelihood, published_day):
        self.advisory_id = advisory_id
        self.eco = eco
        self.package = package
        self.pk = (eco, package)
        self.raw_ranges = raw_ranges
        self.ranges = tuple(
            (None if r["introduced"] is None else parse(eco, r["introduced"]),
             None if r["fixed"] is None else parse(eco, r["fixed"]))
            for r in raw_ranges
        )
        self.severity = severity
        self.likelihood = likelihood
        self.published_day = published_day
        self.exploited_day = None

    def contains(self, vt) -> bool:
        for lo, hi in self.ranges:
            if (lo is None or vt >= lo) and (hi is None or vt < hi):
                return True
        return False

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
    __slots__ = ("aid", "seq", "opened_day", "fix_by", "version", "via", "closed_day",
                 "hist_v", "hist_via")

    def __init__(self, aid, seq, opened_day, fix_by, version, via):
        self.aid = aid
        self.seq = seq
        self.opened_day = opened_day
        self.fix_by = fix_by
        self.version = version
        self.via = via
        self.closed_day = None
        self.hist_v = [(opened_day, version)]
        self.hist_via = [(opened_day, via)]


class PkgIndex:
    """Per-package release/advisory segment index used by the planner."""
    __slots__ = ("rel", "segsets", "first", "last", "trans", "maxseg", "seg_of")


class State:
    def __init__(self, reset: dict):
        self.base = reset
        self.log: list = []
        self.highest = 0
        self.rev = 0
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
        self.runners = {}         # (eco, package) -> {dep_id: version key}
        self.exposures = {}       # dep_id -> {adv_id: Exposure} (open now)
        self.exp_keys = {}        # dep_id -> sorted [adv_id] (open now)
        self.ivals = {}           # dep_id -> [Exposure] sorted by (aid, seq), every interval
        self.ival_keys = {}       # dep_id -> [(aid, seq)]
        self.seq = 0
        self.req = {}             # (pk, key) -> tuple of (pk2, lo, hi) requirements
        self.struct_rev = 0       # bumps on release / advisory / yank
        self.floor = 0            # earliest day for which as_of is available
        self.plans = {}           # day -> plan dict
        self.idem = {}            # (caller, key) -> record
        self.pkg_rev = {}
        self._pidx = {}
        self._cache = {}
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

    # ---- exposure bookkeeping
    def _holds(self, pkg, vt):
        out = []
        for aid in self.adv_by_pkg.get(pkg, ()):
            if self.advs[aid].contains(vt):
                out.append(aid)
        return out

    def _open(self, did, aid, day, version, via):
        adv = self.advs[aid]
        self.seq += 1
        e = Exposure(aid, self.seq, day, day + sla_days(adv.severity), version, via)
        self.exposures[did][aid] = e
        insort(self.exp_keys[did], aid)
        k = (aid, self.seq)
        i = bisect_left(self.ival_keys[did], k)
        self.ival_keys[did].insert(i, k)
        self.ivals[did].insert(i, e)

    def _close(self, did, aid, day):
        self.exposures[did].pop(aid).closed_day = day
        keys = self.exp_keys[did]
        del keys[bisect_left(keys, aid)]

    # ---- event application
    def apply(self, ev: dict) -> None:
        k = ev["k"]
        day = ev.get("day")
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
            aid = ev["advisory_id"]
            if aid in self.advs:
                raise ValidationError("bad advisory event")
            adv = Adv(aid, ev.get("ecosystem", "plain"), ev["package"], ev["ranges"],
                      ev["severity"], ev["likelihood"], day)
            self.advs[aid] = adv
            self.adv_by_pkg.setdefault(adv.pk, []).append(aid)
            self.pkg_rev[adv.pk] = self.pkg_rev.get(adv.pk, 0) + 1
            self.struct_rev += 1
            for did, vt in self.runners.get(adv.pk, {}).items():
                if adv.contains(vt):
                    dep = self.deps[did]
                    self._open(did, aid, day, dep.packages[adv.pk], dep.via.get(adv.pk, ()))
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
            adv.exploited_day = day
        elif k == "scan":
            self._apply_scan(ev["deployment_id"], day, ev["packages"])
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
        self.rev += 1
        self.log.append(ev)

    def _apply_scan(self, did, day, packages):
        dep = self.deps[did]
        for pk in dep.packages:
            r = self.runners.get(pk)
            if r is not None:
                r.pop(did, None)
        newpk = {}
        newkeys = {}
        exps = self.exposures[did]
        holding = set()
        pending = []
        for p in packages:
            eco = p.get("ecosystem", "plain")
            pk = (eco, p["package"])
            vs = p["version"]
            key = parse(eco, vs)
            if key is None or (pk, key) not in self.rel_text or pk in newpk:
                raise ValidationError("bad scan event")
            newpk[pk] = vs
            newkeys[pk] = key
            self.runners.setdefault(pk, {})[did] = key
            for aid in self._holds(pk, key):
                holding.add(aid)
                pending.append((aid, vs))
        for aid in [a for a in exps if a not in holding]:
            self._close(did, aid, day)
        dep.packages = newpk
        dep.pkeys = newkeys
        dep.last_scan_day = day
        self._compute_via(dep)
        for aid, vs in pending:
            pk = self.advs[aid].pk
            via = dep.via.get(pk, ())
            e = exps.get(aid)
            if e is None:
                self._open(did, aid, day, vs, via)
            else:
                if e.version != vs:
                    e.version = vs
                    e.hist_v.append((day, vs))
                if e.via != via:
                    e.via = via
                    e.hist_via.append((day, via))
        dep.scan_days.append(day)
        dep.scan_views.append([{"ecosystem": p[0], "package": p[1], "version": newpk[p]}
                               for p in sorted(newpk)])

    def _compute_via(self, dep) -> None:
        """Edges: listing relationships among running packages (D27); via: top-level reach."""
        edges = {}
        incoming = set()
        for pk, key in dep.pkeys.items():
            out = []
            for (pk2, lo, hi) in self.req.get((pk, key), ()):
                if pk2 in dep.pkeys:
                    out.append((pk2, lo, hi))
                    incoming.add(pk2)
            edges[pk] = out
        dep.edges = edges
        via = {}
        for top in sorted(p for p in dep.pkeys if p not in incoming):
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
        dep.via = {pk: tuple(sorted(v)) for pk, v in via.items()}

    def frozen(self, did, day) -> bool:
        for lo, hi in self.freezes.get(did, ()):
            if lo <= day <= hi:
                return True
        return False

    # ---- views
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
        return {
            "deployment_id": did,
            "advisory_id": aid,
            "ecosystem": adv.eco,
            "package": adv.package,
            "version": e.version,
            "opened_day": e.opened_day,
            "fix_by": e.fix_by,
            "exploited": adv.exploited_day is not None,
            "overdue": self.highest > e.fix_by,
            "via": list(e.via),
        }

    # ---- history (as_of)
    def dep_view_asof(self, did, d):
        dep = self.deps[did]
        i = bisect_right(dep.scan_days, d) - 1
        return {
            "deployment_id": did,
            "team_id": dep.team_id,
            "criticality": hist_at(dep.crit_hist, d),
            "windows": list(hist_at(dep.win_hist, d)),
            "packages": [dict(p) for p in dep.scan_views[i]] if i >= 0 else [],
            "last_scan_day": dep.scan_days[i] if i >= 0 else None,
        }

    def exposure_view_asof(self, did, e, d):
        adv = self.advs[e.aid]
        return {
            "deployment_id": did,
            "advisory_id": e.aid,
            "ecosystem": adv.eco,
            "package": adv.package,
            "version": hist_at(e.hist_v, d),
            "opened_day": e.opened_day,
            "fix_by": e.fix_by,
            "exploited": adv.exploited_day is not None and adv.exploited_day <= d,
            "overdue": d > e.fix_by,
            "via": list(hist_at(e.hist_via, d)),
        }

    def summary_asof(self, d):
        key = ("summary_asof", d)
        c = self._cache.get(key)
        if c is not None and c[0] == self.rev:
            return c[1]
        n = od = ex = risk = 0
        for did, ivs in self.ivals.items():
            if not ivs:
                continue
            crit = hist_at(self.deps[did].crit_hist, d)
            for e in ivs:
                if e.opened_day > d or (e.closed_day is not None and e.closed_day <= d):
                    continue
                adv = self.advs[e.aid]
                w = crit * adv.severity
                n += 1
                if adv.exploited_day is not None and adv.exploited_day <= d:
                    ex += 1
                    w *= 10
                if d > e.fix_by:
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
        for did, exps in self.exposures.items():
            if not exps:
                continue
            crit = self.deps[did].criticality
            for aid, e in exps.items():
                adv = self.advs[aid]
                w = crit * adv.severity
                n += 1
                if adv.exploited_day is not None:
                    ex += 1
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
        payload = {"reset": self.base, "events": self.log, "floor": self.floor}
        return {
            "format": EXPORT_FORMAT,
            "version": EXPORT_VERSION,
            "reset": self.base,
            "events": self.log,
            "floor": self.floor,
            "checksum": hashlib.sha256(canon(payload).encode()).hexdigest(),
        }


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
        if set(doc) != want or doc["format"] != EXPORT_FORMAT or ver not in ACCEPTED_VERSIONS:
            raise ValidationError("bad document")
        events = doc["events"]
        if not isinstance(events, list):
            raise ValidationError("bad document")
        payload = {"reset": doc["reset"], "events": events}
        if ver == 3:
            fl = doc["floor"]
            if not isinstance(fl, int) or isinstance(fl, bool) or fl < 0:
                raise ValidationError("bad floor")
            payload["floor"] = fl
        if hashlib.sha256(canon(payload).encode()).hexdigest() != doc["checksum"]:
            raise ValidationError("bad checksum")
        st = State(v_reset(doc["reset"]))
        for ev in events:
            if not isinstance(ev, dict):
                raise ValidationError("bad event")
            st.apply(ev)
        st.floor = doc["floor"] if ver == 3 else st.highest
        return st
    except ValidationError:
        raise
    except Exception as exc:  # any malformed content
        raise ValidationError("bad document: %s" % exc)
