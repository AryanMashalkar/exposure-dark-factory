"""Use-case layer: ordering of checks, idempotency, persistence and responses.

All methods are synchronous and run on the single event-loop thread without
awaiting, which makes every request atomic with respect to every other.
"""
from __future__ import annotations

import gc
import json
import secrets
from bisect import bisect_right

from . import planner
from .state import INF, State, build_from_export, canon
from .storage import Storage
from .validation import (ID_RE, ValidationError, check_fields, is_int, need,
                         v_criticality, v_day, v_ecosystem, v_id, v_name, v_nonempty_str,
                         v_ranges, v_requires, v_reset, v_version, v_windows)
from .versions import ECOSYSTEMS, parse


class ApiError(Exception):
    def __init__(self, status: int, code: str, message: str = ""):
        super().__init__(message or code)
        self.status = status
        self.code = code
        self.message = message or code


def error_body(code: str, message: str) -> dict:
    return {"error": {"code": code, "message": message}}


def _no_const(_):
    raise ValueError("non-finite number")


def parse_json(raw: bytes):
    try:
        return json.loads(raw.decode("utf-8"), parse_constant=_no_const)
    except (ValueError, RecursionError, UnicodeDecodeError):
        raise ValidationError("malformed JSON body")


def role_of(caller: str) -> str:
    return caller.split(":", 1)[0]


def tune_gc() -> None:
    """Keep the long-lived state out of the collector: full collections of a large heap pause requests."""
    gc.unfreeze()
    gc.collect()
    gc.freeze()
    gc.set_threshold(50000, 50, 200)


class Service:
    def __init__(self, data_dir: str):
        self.storage = Storage(data_dir)
        self.state = self._load()
        tune_gc()

    # ---- boot
    def _blank(self) -> State:
        return State({"teams": [], "deployments": [], "feed_token": secrets.token_hex(16),
                      "scanner_token": secrets.token_hex(16), "ops_token": secrets.token_hex(16)})

    def _load(self) -> State:
        st = None
        for kind, payload in self.storage.rows():
            if kind == "reset":
                st = State(payload)
            elif kind == "import":
                st = build_from_export(payload)
            elif st is not None:
                st.apply(payload)
        return st if st is not None else self._blank()

    # ---- auth
    def authenticate(self, header) -> str:
        if not header:
            raise ApiError(401, "unauthenticated", "missing bearer token")
        parts = header.split(None, 1)
        if len(parts) != 2 or parts[0].lower() != "bearer":
            raise ApiError(401, "unauthenticated", "malformed authorization header")
        caller = self.state.tokens.get(parts[1].strip())
        if caller is None:
            raise ApiError(401, "unauthenticated", "unknown token")
        return caller

    @staticmethod
    def require(caller: str, roles) -> None:
        if role_of(caller) not in roles:
            raise ApiError(403, "forbidden", "not allowed for this caller")

    # ---- generic mutation pipeline
    def _key(self, hdr):
        need(hdr is not None and 1 <= len(hdr) <= 200, "Idempotency-Key must be 1 to 200 characters")
        need(all(32 <= ord(c) != 127 for c in hdr), "invalid Idempotency-Key")
        return hdr

    def _mutation(self, caller, hdr_key, path, raw, validate, check, build, min_day=None):
        st = self.state
        body = parse_json(raw)
        args = validate(body)
        key = self._key(hdr_key)
        canon_body = canon(body)
        rec = st.idem.get((caller, key))
        if rec is not None:
            if rec["method"] == "POST" and rec["path"] == path and rec["body"] == canon_body:
                return rec["status"], rec["resp"]
            raise ApiError(409, "idempotency_key_reuse", "key already used for a different request")
        base = {"caller": caller, "key": key, "method": "POST", "path": path, "body": canon_body}
        try:
            if args["day"] < (st.highest if min_day is None else min_day()):
                raise ApiError(409, "stale_time", "day is older than the highest accepted day")
            check(args)
        except ApiError as exc:
            r = dict(base, status=exc.status, resp=error_body(exc.code, exc.message))
            self._commit({"k": "idem", "idem": r})
            return r["status"], r["resp"]
        ev, status, resp = build(args)
        ev["idem"] = dict(base, status=status, resp=resp)
        self._commit(ev)
        return status, resp

    def _commit(self, ev: dict) -> None:
        self.storage.append("event", ev)
        self.state.apply(ev)

    # ---- releases
    def post_release(self, caller, hdr_key, raw):
        def validate(b):
            check_fields(b, ("package", "version", "day"), ("ecosystem", "requires"))
            eco = v_ecosystem(b)
            name = v_name(b["package"])
            reqs = v_requires(eco, name, b["requires"]) if "requires" in b else []
            return {"ecosystem": eco, "package": name, "version": b["version"],
                    "key": v_version(eco, b["version"]), "day": v_day(b["day"]), "requires": reqs}

        def check(a):
            if ((a["ecosystem"], a["package"]), a["key"]) in self.state.rel_text:
                raise ApiError(409, "already_released", "release already exists")

        def build(a):
            ev = {"k": "release", "day": a["day"], "ecosystem": a["ecosystem"],
                  "package": a["package"], "version": a["version"], "requires": a["requires"]}
            return ev, 201, {"release": {"ecosystem": a["ecosystem"], "package": a["package"],
                                         "version": a["version"], "day": a["day"],
                                         "requires": a["requires"]}}

        return self._mutation(caller, hdr_key, "/releases", raw, validate, check, build)

    def post_yank(self, caller, hdr_key, raw):
        def validate(b):
            check_fields(b, ("package", "version", "day"), ("ecosystem",))
            eco = v_ecosystem(b)
            return {"ecosystem": eco, "package": v_name(b["package"]), "version": b["version"],
                    "key": v_version(eco, b["version"]), "day": v_day(b["day"])}

        def check(a):
            ref = ((a["ecosystem"], a["package"]), a["key"])
            if ref not in self.state.rel_text:
                raise ApiError(409, "unknown_release", "version has not been released")
            if ref in self.state.yanked:
                raise ApiError(409, "already_yanked", "release already yanked")

        def build(a):
            text = self.state.rel_text[((a["ecosystem"], a["package"]), a["key"])]
            ev = {"k": "yank", "day": a["day"], "ecosystem": a["ecosystem"],
                  "package": a["package"], "version": text}
            return ev, 200, {"yank": {"ecosystem": a["ecosystem"], "package": a["package"],
                                      "version": text, "day": a["day"]}}

        return self._mutation(caller, hdr_key, "/yanks", raw, validate, check, build)

    def post_freeze(self, caller, hdr_key, raw):
        def validate(b):
            check_fields(b, ("deployment_id", "from", "until", "day"))
            did = b["deployment_id"]
            need(isinstance(did, str) and 1 <= len(did) <= 64, "invalid deployment_id")
            day = v_day(b["day"])
            lo = v_day(b["from"])
            hi = v_day(b["until"])
            need(lo >= day and hi >= lo, "invalid freeze window")
            return {"deployment_id": did, "from": lo, "until": hi, "day": day}

        def check(a):
            dep = self.state.deps.get(a["deployment_id"])
            if dep is None or (role_of(caller) == "team" and caller != "team:" + dep.team_id):
                raise ApiError(404, "not_found", "unknown deployment")

        def build(a):
            ev = {"k": "freeze", "day": a["day"], "deployment_id": a["deployment_id"],
                  "from": a["from"], "until": a["until"]}
            return ev, 201, {"freeze": {"deployment_id": a["deployment_id"], "from": a["from"],
                                        "until": a["until"], "day": a["day"]}}

        return self._mutation(caller, hdr_key, "/freezes", raw, validate, check, build)

    # ---- advisories
    def post_advisory(self, caller, hdr_key, raw):
        def validate(b):
            check_fields(b, ("advisory_id", "package", "ranges", "severity", "likelihood", "day"),
                         ("ecosystem",))
            eco = v_ecosystem(b)
            need(is_int(b["severity"]) and 0 <= b["severity"] <= 100, "severity out of range")
            need(is_int(b["likelihood"]) and 0 <= b["likelihood"] <= 1000, "likelihood out of range")
            return {"advisory_id": v_id(b["advisory_id"]), "ecosystem": eco, "package": v_name(b["package"]),
                    "ranges": v_ranges(eco, b["ranges"]), "severity": b["severity"],
                    "likelihood": b["likelihood"], "day": v_day(b["day"])}

        def check(a):
            if a["advisory_id"] in self.state.advs:
                raise ApiError(409, "already_exists", "advisory already exists")

        def build(a):
            ev = {"k": "advisory", "day": a["day"], "advisory_id": a["advisory_id"],
                  "ecosystem": a["ecosystem"], "package": a["package"], "ranges": a["ranges"], "severity": a["severity"],
                  "likelihood": a["likelihood"]}
            view = {"advisory_id": a["advisory_id"], "ecosystem": a["ecosystem"], "package": a["package"],
                    "ranges": a["ranges"],
                    "severity": a["severity"], "likelihood": a["likelihood"],
                    "published_day": a["day"], "exploited_day": None,
                    "amended_day": None, "withdrawn_day": None}
            return ev, 201, {"advisory": view}

        return self._mutation(caller, hdr_key, "/advisories", raw, validate, check, build)

    def _adv(self, aid):
        adv = self.state.advs.get(aid)
        if adv is None:
            raise ApiError(404, "not_found", "unknown advisory")
        return adv

    def post_exploited(self, caller, aid, hdr_key, raw):
        self._adv(aid)

        def validate(b):
            check_fields(b, ("day",), ("since",))
            day = v_day(b["day"])
            out = {"day": day}
            if "since" in b:
                need(is_int(b["since"]) and 0 <= b["since"] <= day, "since out of range")
                out["since"] = b["since"]
            return out

        def check(a):
            adv = self.state.advs[aid]
            if adv.withdrawn_day is not None:
                raise ApiError(409, "withdrawn", "advisory is withdrawn")
            if adv.exploited_day is not None:
                raise ApiError(409, "already_exploited", "advisory already flagged")
            if "since" in a and a["since"] < adv.published_day:
                raise ApiError(409, "before_publication", "since is before the advisory was published")

        def build(a):
            view = self.state.advs[aid].view()
            view["exploited_day"] = a.get("since", a["day"])
            ev = {"k": "exploited", "day": a["day"], "advisory_id": aid}
            if "since" in a:
                ev["since"] = a["since"]
            return ev, 200, {"advisory": view}

        return self._mutation(caller, hdr_key, "/advisories/%s/exploited" % aid, raw, validate, check, build)

    def post_amendment(self, caller, aid, hdr_key, raw):
        adv0 = self._adv(aid)

        def validate(b):
            check_fields(b, ("day",), ("ranges", "severity"))
            need("ranges" in b or "severity" in b, "nothing to amend")
            out = {"day": v_day(b["day"])}
            if "ranges" in b:
                out["ranges"] = v_ranges(adv0.eco, b["ranges"])
            if "severity" in b:
                need(is_int(b["severity"]) and 0 <= b["severity"] <= 100, "severity out of range")
                out["severity"] = b["severity"]
            return out

        def check(a):
            if self.state.advs[aid].withdrawn_day is not None:
                raise ApiError(409, "withdrawn", "advisory is withdrawn")

        def build(a):
            ev = {"k": "amend", "day": a["day"], "advisory_id": aid}
            view = self.state.advs[aid].view()
            for f in ("ranges", "severity"):
                if f in a:
                    ev[f] = a[f]
                    view[f] = [dict(r) for r in a[f]] if f == "ranges" else a[f]
            view["amended_day"] = a["day"]
            return ev, 200, {"advisory": view}

        return self._mutation(caller, hdr_key, "/advisories/%s/amendments" % aid, raw, validate, check, build)

    def post_withdrawal(self, caller, aid, hdr_key, raw):
        self._adv(aid)

        def validate(b):
            check_fields(b, ("day",))
            return {"day": v_day(b["day"])}

        def check(a):
            if self.state.advs[aid].withdrawn_day is not None:
                raise ApiError(409, "withdrawn", "advisory is withdrawn")

        def build(a):
            view = self.state.advs[aid].view()
            view["withdrawn_day"] = a["day"]
            return {"k": "withdraw", "day": a["day"], "advisory_id": aid}, 200, {"advisory": view}

        return self._mutation(caller, hdr_key, "/advisories/%s/withdrawal" % aid, raw, validate, check, build)

    def post_acceptance(self, caller, hdr_key, raw):
        def validate(b):
            check_fields(b, ("deployment_id", "advisory_id", "until", "day"))
            day = v_day(b["day"])
            until = v_day(b["until"])
            need(until >= day, "until must be at least day")
            return {"deployment_id": v_id(b["deployment_id"]), "advisory_id": v_id(b["advisory_id"]),
                    "until": until, "day": day}

        def check(a):
            st = self.state
            dep = st.deps.get(a["deployment_id"])
            if dep is None or (role_of(caller) == "team" and caller != "team:" + dep.team_id):
                raise ApiError(404, "not_found", "unknown deployment")
            if a["advisory_id"] not in st.exposures[a["deployment_id"]]:
                raise ApiError(409, "not_exposed", "deployment has no open exposure to that advisory")

        def build(a):
            ev = {"k": "accept", "day": a["day"], "deployment_id": a["deployment_id"],
                  "advisory_id": a["advisory_id"], "from": a["day"], "until": a["until"]}
            return ev, 201, {"acceptance": {"deployment_id": a["deployment_id"],
                                            "advisory_id": a["advisory_id"],
                                            "from": a["day"], "until": a["until"]}}

        return self._mutation(caller, hdr_key, "/acceptances", raw, validate, check, build)

    def get_advisory(self, aid):
        return 200, {"advisory": self._adv(aid).view()}

    # ---- deployments
    def _dep(self, caller, did):
        dep = self.state.deps.get(did)
        if dep is None or (role_of(caller) == "team" and caller != "team:" + dep.team_id):
            raise ApiError(404, "not_found", "unknown deployment")
        return dep

    def _as_of(self, query):
        """Parse the optional as_of day; None when absent."""
        s = query.get("as_of")
        if s is None:
            return None
        need(s.isascii() and s.isdigit() and (s == "0" or s[0] != "0"), "as_of must be a day")
        d = int(s)
        need(self.state.floor <= d <= self.state.highest, "as_of out of range")
        return d

    def get_deployment(self, caller, did, query=None):
        self._dep(caller, did)
        d = self._as_of(query) if query is not None else None
        if d is None or d == self.state.highest:
            return 200, {"deployment": self.state.dep_view(did)}
        return 200, {"deployment": self.state.dep_view_asof(did, d)}

    def post_scan(self, caller, did, hdr_key, raw):
        dep = self._dep(caller, did)

        def validate(b):
            check_fields(b, ("day", "packages"))
            pk = b["packages"]
            need(isinstance(pk, list), "packages must be a list")
            seen = set()
            out = []
            for p in pk:
                check_fields(p, ("package", "version"), ("ecosystem",))
                eco = v_ecosystem(p)
                name = v_name(p["package"])
                key = v_version(eco, p["version"])
                need((eco, name) not in seen, "duplicate package")
                seen.add((eco, name))
                out.append({"ecosystem": eco, "package": name, "version": p["version"], "_key": key})
            return {"day": v_day(b["day"]), "packages": out}

        def check(a):
            for p in a["packages"]:
                if ((p["ecosystem"], p["package"]), p["_key"]) not in self.state.rel_text:
                    raise ApiError(409, "unknown_release", "package version has not been released")

        def build(a):
            view = self.state.dep_view(did)
            pk = [{"ecosystem": p["ecosystem"], "package": p["package"], "version": p["version"]}
                  for p in a["packages"]]
            pk.sort(key=lambda p: (p["ecosystem"], p["package"]))
            last = dep.last_scan_day
            if last is None or a["day"] >= last:       # the scan becomes the latest in timeline order
                view["packages"] = pk
                view["last_scan_day"] = a["day"]
            ev = {"k": "scan", "day": a["day"], "deployment_id": did, "packages": pk}
            return ev, 200, {"deployment": view}

        return self._mutation(caller, hdr_key, "/deployments/%s/scans" % did, raw, validate, check, build,
                              min_day=lambda: max(self.state.highest - 14, self.state.scan_floor))

    def post_change(self, caller, did, hdr_key, raw):
        self._dep(caller, did)

        def validate(b):
            check_fields(b, ("day",), ("criticality", "windows"))
            need("criticality" in b or "windows" in b, "nothing to change")
            out = {"day": v_day(b["day"])}
            if "criticality" in b:
                out["criticality"] = v_criticality(b["criticality"])
            if "windows" in b:
                out["windows"] = v_windows(b["windows"])
            return out

        def build(a):
            view = self.state.dep_view(did)
            ev = {"k": "change", "day": a["day"], "deployment_id": did}
            for f in ("criticality", "windows"):
                if f in a:
                    ev[f] = a[f]
                    view[f] = list(a[f]) if f == "windows" else a[f]
            return ev, 200, {"deployment": view}

        return self._mutation(caller, hdr_key, "/deployments/%s/changes" % did, raw, validate,
                              lambda a: None, build)

    # ---- tokens
    def post_token(self, caller, hdr_key, raw):
        def validate(b):
            need(isinstance(b, dict), "object expected")
            check_fields(b, ("token", "day"), ("team_id", "role", "feed", "scanner"))
            out = {"token": v_nonempty_str(b["token"]), "day": v_day(b["day"])}
            targets = [k for k in ("team_id", "role", "feed", "scanner") if k in b]
            if "feed" in b or "scanner" in b:
                need(len(targets) == 1 and b.get("feed", b.get("scanner")) is True,
                     "exactly one target expected")
                out["target"] = "feed" if "feed" in b else "scanner"
            elif "role" in b:
                role = b["role"]
                if role in ("feed", "scanner"):
                    need(targets == ["role"], "exactly one target expected")
                    out["target"] = role
                else:
                    need(role == "team" and "team_id" in b and len(targets) == 2, "invalid role")
                    out["target"] = "team"
                    out["team_id"] = v_id(b["team_id"])
            else:
                need("team_id" in b, "a target is required")
                out["target"] = "team"
                out["team_id"] = v_id(b["team_id"])
            return out

        def check(a):
            if a["target"] == "team" and a["team_id"] not in self.state.team_ids:
                raise ApiError(404, "not_found", "unknown team")
            if a["token"] in self.state.ever:
                raise ApiError(409, "token_taken", "token already used")

        def build(a):
            if a["target"] == "team":
                c = "team:" + a["team_id"]
                view = {"team_id": a["team_id"], "day": a["day"]}
            else:
                c = a["target"]
                view = {"role": c, "day": a["day"]}
            return {"k": "token", "day": a["day"], "caller": c, "token": a["token"]}, 200, {"token": view}

        return self._mutation(caller, hdr_key, "/tokens", raw, validate, check, build)

    # ---- plans
    def post_plan(self, caller, hdr_key, raw):
        def validate(b):
            check_fields(b, ("day", "slots"))
            need(is_int(b["slots"]) and 0 <= b["slots"] <= 1000, "slots out of range")
            return {"day": v_day(b["day"]), "slots": b["slots"]}

        def check(a):
            if a["day"] in self.state.plans:
                raise ApiError(409, "already_planned", "a plan exists for this day")

        def build(a):
            ups = planner.plan(self.state, a["day"], a["slots"])
            ev = {"k": "plan", "day": a["day"], "slots": a["slots"], "upgrades": ups}
            return ev, 201, {"plan": {"day": a["day"], "slots": a["slots"], "upgrades": ups}}

        return self._mutation(caller, hdr_key, "/plans", raw, validate, check, build)

    # ---- reads
    def get_exposures(self, caller, query):
        st = self.state
        is_team = role_of(caller) == "team"
        did = query.get("deployment_id")
        if did is not None:
            self._dep(caller, did)
        eco = query.get("ecosystem")
        limit_s = query.get("limit")
        after_s = query.get("after")
        limit = 100
        if limit_s is not None:
            need(limit_s.isascii() and limit_s.isdigit(), "limit must be an integer")
            limit = int(limit_s)
            need(1 <= limit <= 500, "limit out of range")
        need(eco is None or eco in ECOSYSTEMS, "invalid ecosystem")
        after = None
        if after_s is not None:
            parts = after_s.split("/")
            need(len(parts) == 2 and all(ID_RE.fullmatch(p) for p in parts), "invalid after")
            after = (parts[0], parts[1])
        d_as, c = self._world(query)
        if did is not None:
            deps = [did]
        elif is_team:
            tid = caller.split(":", 1)[1]
            deps = [d for d in st.dep_order if st.deps[d].team_id == tid]
        else:
            deps = st.dep_order
        out = []
        more = False
        if d_as is not None:
            aff = st.affected(d_as, c)
            for d in deps:
                if after is not None and d < after[0]:
                    continue
                ivs, keys, scans, sdays = st.source(d, aff, c)
                i = 0
                if after is not None and d == after[0]:
                    i = bisect_right(keys, (after[1], float("inf")))
                for e in ivs[i:]:
                    if e.opened_day > d_as or (e.closed_day is not None and e.closed_day <= d_as):
                        continue
                    if eco is not None and st.advs[e.aid].eco != eco:
                        continue
                    if len(out) == limit:
                        more = True
                        break
                    out.append(st.exposure_view_w(d, e, d_as, c, scans, sdays))
                if more:
                    break
            return 200, {"exposures": out, "has_more": more}
        for d in deps:
            if after is not None and d < after[0]:
                continue
            keys = st.exp_keys[d]
            i = bisect_right(keys, after[1]) if (after is not None and d == after[0]) else 0
            for aid in keys[i:]:
                if eco is not None and st.advs[aid].eco != eco:
                    continue
                if len(out) == limit:
                    more = True
                    break
                out.append(st.exposure_view(d, aid))
            if more:
                break
        return 200, {"exposures": out, "has_more": more}

    def _world(self, query):
        """(as_of day, cut seq) for a read; (None, INF) for the live world."""
        st = self.state
        d = self._as_of(query)
        ks = query.get("known")
        if ks is None:
            return (None if d is None or d == st.highest else d), INF
        need(d is not None, "known requires as_of")
        need(ks.isascii() and ks.isdigit() and (ks == "0" or ks[0] != "0"), "known must be a day")
        k = int(ks)
        need(max(d, st.known_floor) <= k <= st.highest, "known out of range")
        c = st.cut_seq(k)
        if c >= INF and d == st.highest:
            return None, INF
        return d, c

    def get_summary(self, query=None):
        d, c = self._world(query if query is not None else {})
        if d is None:
            return 200, self.state.summary()
        return 200, self.state.summary_world(d, c)

    # ---- test endpoints
    def reset(self, raw):
        reset = v_reset(parse_json(raw))
        new = State(reset)
        self.storage.replace_all("reset", reset)
        self.state = new
        tune_gc()

    def export(self):
        return self.state.export()

    def import_(self, raw):
        doc = parse_json(raw)
        new = build_from_export(doc)
        self.storage.replace_all("import", doc)
        self.state = new
        tune_gc()
