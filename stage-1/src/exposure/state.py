"""Domain state: deterministic, event-sourced, in-memory with indexes.

State is rebuilt by applying an ordered list of events to a reset body.
`apply` is the only mutator. It performs no I/O.
"""
from __future__ import annotations

import hashlib
import json
from bisect import bisect_left, bisect_right, insort

from .validation import fmt_version, parse_version, v_reset, ValidationError

EXPORT_FORMAT = "exposure-export"
EXPORT_VERSION = 1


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
    __slots__ = ("team_id", "criticality", "windows", "wset", "packages", "last_scan_day")

    def __init__(self, team_id, criticality, windows):
        self.team_id = team_id
        self.criticality = criticality
        self.windows = list(windows)
        self.wset = frozenset(windows)
        self.packages = {}  # package -> version string
        self.last_scan_day = None


class Adv:
    __slots__ = ("advisory_id", "package", "ranges", "raw_ranges", "severity",
                 "likelihood", "published_day", "exploited_day")

    def __init__(self, advisory_id, package, raw_ranges, severity, likelihood, published_day):
        self.advisory_id = advisory_id
        self.package = package
        self.raw_ranges = raw_ranges
        self.ranges = tuple(
            (None if r["introduced"] is None else parse_version(r["introduced"]),
             None if r["fixed"] is None else parse_version(r["fixed"]))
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
            "package": self.package,
            "ranges": [dict(r) for r in self.raw_ranges],
            "severity": self.severity,
            "likelihood": self.likelihood,
            "published_day": self.published_day,
            "exploited_day": self.exploited_day,
        }


class Exposure:
    __slots__ = ("opened_day", "fix_by", "version")

    def __init__(self, opened_day, fix_by, version):
        self.opened_day = opened_day
        self.fix_by = fix_by
        self.version = version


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
        self.releases = {}        # package -> sorted list of version tuples
        self.rel_set = set()      # (package, version string)
        self.advs = {}
        self.adv_by_pkg = {}      # package -> [advisory ids]
        self.runners = {}         # package -> {dep_id: version tuple}
        self.exposures = {}       # dep_id -> {adv_id: Exposure}
        self.exp_keys = {}        # dep_id -> sorted [adv_id]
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

    def _open(self, did, aid, day, version):
        adv = self.advs[aid]
        self.exposures[did][aid] = Exposure(day, day + sla_days(adv.severity), version)
        insort(self.exp_keys[did], aid)

    def _close(self, did, aid):
        del self.exposures[did][aid]
        keys = self.exp_keys[did]
        del keys[bisect_left(keys, aid)]

    # ---- event application
    def apply(self, ev: dict) -> None:
        k = ev["k"]
        day = ev.get("day")
        if k == "release":
            pkg, vs = ev["package"], ev["version"]
            vt = parse_version(vs)
            if (pkg, vs) in self.rel_set or vt is None:
                raise ValidationError("bad release event")
            self.rel_set.add((pkg, vs))
            insort(self.releases.setdefault(pkg, []), vt)
            self.pkg_rev[pkg] = self.pkg_rev.get(pkg, 0) + 1
        elif k == "advisory":
            aid = ev["advisory_id"]
            if aid in self.advs:
                raise ValidationError("bad advisory event")
            adv = Adv(aid, ev["package"], ev["ranges"], ev["severity"], ev["likelihood"], day)
            self.advs[aid] = adv
            self.adv_by_pkg.setdefault(adv.package, []).append(aid)
            self.pkg_rev[adv.package] = self.pkg_rev.get(adv.package, 0) + 1
            for did, vt in self.runners.get(adv.package, {}).items():
                if adv.contains(vt):
                    self._open(did, aid, day, fmt_version(vt))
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
            if "windows" in ev:
                dep.windows = list(ev["windows"])
                dep.wset = frozenset(dep.windows)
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
        for pkg in dep.packages:
            r = self.runners.get(pkg)
            if r is not None:
                r.pop(did, None)
        newpk = {}
        exps = self.exposures[did]
        holding = set()
        for p in packages:
            pkg, vs = p["package"], p["version"]
            if (pkg, vs) not in self.rel_set or pkg in newpk:
                raise ValidationError("bad scan event")
            vt = parse_version(vs)
            newpk[pkg] = vs
            self.runners.setdefault(pkg, {})[did] = vt
            for aid in self._holds(pkg, vt):
                holding.add(aid)
                e = exps.get(aid)
                if e is None:
                    self._open(did, aid, day, vs)
                else:
                    e.version = vs
        for aid in [a for a in exps if a not in holding]:
            self._close(did, aid)
        dep.packages = newpk
        dep.last_scan_day = day

    # ---- views
    def dep_view(self, did):
        d = self.deps[did]
        return {
            "deployment_id": did,
            "team_id": d.team_id,
            "criticality": d.criticality,
            "windows": list(d.windows),
            "packages": [{"package": p, "version": d.packages[p]} for p in sorted(d.packages)],
            "last_scan_day": d.last_scan_day,
        }

    def exposure_view(self, did, aid):
        e = self.exposures[did][aid]
        adv = self.advs[aid]
        return {
            "deployment_id": did,
            "advisory_id": aid,
            "package": adv.package,
            "version": e.version,
            "opened_day": e.opened_day,
            "fix_by": e.fix_by,
            "exploited": adv.exploited_day is not None,
            "overdue": self.highest > e.fix_by,
        }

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
        rel = self.releases.get(pkg, [])
        idx.rel = rel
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
        payload = {"reset": self.base, "events": self.log}
        return {
            "format": EXPORT_FORMAT,
            "version": EXPORT_VERSION,
            "reset": self.base,
            "events": self.log,
            "checksum": hashlib.sha256(canon(payload).encode()).hexdigest(),
        }


def build_from_export(doc) -> State:
    """Rebuild a State from an export document; raises on anything invalid."""
    try:
        if not isinstance(doc, dict) or set(doc) != {"format", "version", "reset", "events", "checksum"}:
            raise ValidationError("bad document")
        if doc["format"] != EXPORT_FORMAT or doc["version"] != EXPORT_VERSION:
            raise ValidationError("bad document")
        events = doc["events"]
        if not isinstance(events, list):
            raise ValidationError("bad document")
        payload = {"reset": doc["reset"], "events": events}
        if hashlib.sha256(canon(payload).encode()).hexdigest() != doc["checksum"]:
            raise ValidationError("bad checksum")
        st = State(v_reset(doc["reset"]))
        for ev in events:
            if not isinstance(ev, dict):
                raise ValidationError("bad event")
            st.apply(ev)
        return st
    except ValidationError:
        raise
    except Exception as exc:  # any malformed content
        raise ValidationError("bad document: %s" % exc)
