"""Pure request/body validation helpers (transport-independent)."""
from __future__ import annotations

import re

from .versions import ECOSYSTEMS, parse as parse_eco_version

NAME_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
ID_RE = re.compile(r"[A-Za-z0-9_.:-]{1,64}")


class ValidationError(Exception):
    pass


def need(cond, msg: str = "invalid") -> None:
    if not cond:
        raise ValidationError(msg)


def is_int(x) -> bool:
    return isinstance(x, int) and not isinstance(x, bool)


def v_ecosystem(obj, key="ecosystem") -> str:
    """Optional ecosystem field; absent means plain."""
    if key not in obj:
        return "plain"
    eco = obj[key]
    need(isinstance(eco, str) and eco in ECOSYSTEMS, "invalid ecosystem")
    return eco


def check_fields(obj, required, optional=()):
    need(isinstance(obj, dict), "object expected")
    for k in obj:
        need(k in required or k in optional, "unknown field %s" % k)
    for k in required:
        need(k in obj, "missing field %s" % k)


MAX_INT = 2 ** 63 - 1


def v_day(x) -> int:
    need(is_int(x) and 0 <= x <= MAX_INT, "day must be an integer >= 0")
    return x


def v_name(x) -> str:
    need(isinstance(x, str) and NAME_RE.fullmatch(x) is not None, "invalid package name")
    return x


def v_id(x) -> str:
    need(isinstance(x, str) and ID_RE.fullmatch(x) is not None, "invalid id")
    return x


def v_version(eco, x):
    k = parse_eco_version(eco, x)
    need(k is not None, "invalid version")
    return k


def v_range(eco, r):
    check_fields(r, ("introduced", "fixed"))
    lo = r["introduced"]
    hi = r["fixed"]
    lok = None if lo is None else v_version(eco, lo)
    hik = None if hi is None else v_version(eco, hi)
    if lok is not None and hik is not None:
        need(lok < hik, "introduced must be older than fixed")
    return {"introduced": lo, "fixed": hi}


def v_ranges(eco, rs):
    need(isinstance(rs, list) and 1 <= len(rs) <= 10, "ranges must hold 1 to 10 ranges")
    return [v_range(eco, r) for r in rs]


def v_requires(eco, own, rs):
    """Optional release `requires`: 0-10 entries of {package, range}."""
    need(isinstance(rs, list) and len(rs) <= 10, "requires must be a list of at most 10 entries")
    seen = set()
    out = []
    for r in rs:
        check_fields(r, ("package", "range"))
        name = v_name(r["package"])
        need(name != own, "a release cannot require its own package")
        need(name not in seen, "duplicate requirement")
        seen.add(name)
        need(isinstance(r["range"], dict), "range must be an object")
        out.append({"package": name, "range": v_range(eco, r["range"])})
    return out


def v_criticality(x) -> int:
    need(is_int(x) and 1 <= x <= 5, "criticality must be 1..5")
    return x


def v_windows(x):
    need(isinstance(x, list) and len(x) >= 1, "windows must be a non-empty list")
    for w in x:
        need(is_int(w) and 0 <= w <= 6, "window out of range")
    need(len(set(x)) == len(x), "windows must be distinct")
    return list(x)


def v_nonempty_str(x) -> str:
    need(isinstance(x, str) and len(x) > 0, "non-empty string expected")
    return x


def v_reset(body):
    """Validate a /_test/reset body; returns a normalised copy."""
    check_fields(body, ("teams", "deployments", "feed_token", "scanner_token", "ops_token"))
    teams = body["teams"]
    deps = body["deployments"]
    need(isinstance(teams, list) and isinstance(deps, list), "lists expected")
    tokens = set()
    team_ids = set()
    out_teams = []
    for t in teams:
        check_fields(t, ("team_id", "token"))
        tid = v_nonempty_str(t["team_id"])
        tok = v_nonempty_str(t["token"])
        need(tid not in team_ids, "duplicate team")
        need(tok not in tokens, "duplicate token")
        team_ids.add(tid)
        tokens.add(tok)
        out_teams.append({"team_id": tid, "token": tok})
    for k in ("feed_token", "scanner_token", "ops_token"):
        tok = v_nonempty_str(body[k])
        need(tok not in tokens, "duplicate token")
        tokens.add(tok)
    dep_ids = set()
    out_deps = []
    for d in deps:
        check_fields(d, ("deployment_id", "team_id", "criticality", "windows"))
        did = v_nonempty_str(d["deployment_id"])
        need(did not in dep_ids, "duplicate deployment")
        dep_ids.add(did)
        tid = v_nonempty_str(d["team_id"])
        need(tid in team_ids, "unknown team")
        out_deps.append(
            {
                "deployment_id": did,
                "team_id": tid,
                "criticality": v_criticality(d["criticality"]),
                "windows": v_windows(d["windows"]),
            }
        )
    return {
        "teams": out_teams,
        "deployments": out_deps,
        "feed_token": body["feed_token"],
        "scanner_token": body["scanner_token"],
        "ops_token": body["ops_token"],
    }
