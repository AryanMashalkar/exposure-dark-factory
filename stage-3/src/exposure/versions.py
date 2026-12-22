"""Per-ecosystem version grammar and ordering.

parse(eco, text) returns an order key or None. Keys of one ecosystem compare
with <, ==: equal keys are "the same version" (neither is older), so keys are
also the identity used for release uniqueness and lookups.
"""
from __future__ import annotations

import re
from functools import total_ordering

ECOSYSTEMS = ("plain", "wren", "heron", "crane")
MAX_LEN = 64

_NUM = r"(?:0|[1-9][0-9]{0,8})"
_PLAIN = re.compile(r"(%s)\.(%s)\.(%s)" % (_NUM, _NUM, _NUM))
_IDENT = r"[0-9A-Za-z-]+"
_WREN = re.compile(r"(%s)\.(%s)\.(%s)(?:-(%s(?:\.%s)*))?(?:\+(%s(?:\.%s)*))?" %
                   (_NUM, _NUM, _NUM, _IDENT, _IDENT, _IDENT, _IDENT))
_NUM_FULL = re.compile(_NUM)
_HERON = re.compile(r"(?:(%s)!)?(%s(?:\.%s){0,4})(?:(a|b|rc)(%s)|\.(post|dev)(%s))?" %
                    (_NUM, _NUM, _NUM, _NUM, _NUM))
_CRANE = re.compile(r"(?:(%s):)?([0-9][0-9A-Za-z.+~]*)(?:-([0-9A-Za-z.+~]+))?" % _NUM)
_LONG_DIGITS = re.compile(r"[0-9]{10,}")
_RUNS = re.compile(r"([^0-9]*)([0-9]*)")


def _plain(s):
    m = _PLAIN.fullmatch(s)
    return tuple(int(x) for x in m.groups()) if m else None


def _wren(s):
    m = _WREN.fullmatch(s)
    if not m:
        return None
    maj, mi, pa, pre, _build = m.groups()
    if pre is None:
        return (int(maj), int(mi), int(pa), (1,))
    ids = []
    for ident in pre.split("."):
        if ident.isdigit():  # only 0-9 characters: numeric identifier
            if _NUM_FULL.fullmatch(ident) is None:
                return None
            ids.append((1, int(ident)))
        else:
            ids.append((0, ident))
    return (int(maj), int(mi), int(pa), (0, tuple(ids)))


_HSUF = {"dev": 0, "a": 1, "b": 2, "rc": 3, "post": 5}


def _heron(s):
    m = _HERON.fullmatch(s)
    if not m:
        return None
    epoch, rel, k1, n1, k2, n2 = m.groups()
    parts = [int(x) for x in rel.split(".")]
    while parts and parts[-1] == 0:
        parts.pop()
    if k1 is not None:
        suf = (_HSUF[k1], int(n1))
    elif k2 is not None:
        suf = (_HSUF[k2], int(n2))
    else:
        suf = (4, 0)
    return (int(epoch) if epoch else 0, tuple(parts), suf)


def _ndw(c):
    if c == "~":
        return 0
    if c == ".":
        return 300
    if c == "+":
        return 400
    return 100 + ord(c)  # letters, ASCII order


_EMPTY_ND = (1,)  # end of run: older than any letter, newer than '~'


def _crane_runs(part):
    runs = []
    pos = 0
    n = len(part)
    while pos < n:
        m = _RUNS.match(part, pos)
        nd, dg = m.group(1), m.group(2)
        runs.append(tuple(_ndw(c) for c in nd) + _EMPTY_ND)
        runs.append(int(dg) if dg else 0)
        pos = m.end()
    while runs and (runs[-1] == 0 or runs[-1] == _EMPTY_ND):
        runs.pop()
    return tuple(runs)


@total_ordering
class _Part:
    """A crane upstream/revision part; missing runs behave as empty/zero."""
    __slots__ = ("runs",)

    def __init__(self, runs):
        self.runs = runs

    def _cmp(self, other):
        a, b = self.runs, other.runs
        for i in range(max(len(a), len(b))):
            if i % 2 == 0:
                x = a[i] if i < len(a) else _EMPTY_ND
                y = b[i] if i < len(b) else _EMPTY_ND
            else:
                x = a[i] if i < len(a) else 0
                y = b[i] if i < len(b) else 0
            if x != y:
                return -1 if x < y else 1
        return 0

    def __eq__(self, other):
        return self.runs == other.runs

    def __lt__(self, other):
        return self._cmp(other) < 0

    def __hash__(self):
        return hash(self.runs)


def _crane(s):
    m = _CRANE.fullmatch(s)
    if not m:
        return None
    epoch, up, rev = m.groups()
    if _LONG_DIGITS.search(up) or (rev is not None and _LONG_DIGITS.search(rev)):
        return None
    return (int(epoch) if epoch else 0, _Part(_crane_runs(up)), _Part(_crane_runs(rev or "0")))


_PARSERS = {"plain": _plain, "wren": _wren, "heron": _heron, "crane": _crane}


def parse(eco: str, text):
    if not isinstance(text, str) or len(text) > MAX_LEN or eco not in _PARSERS:
        return None
    return _PARSERS[eco](text)
