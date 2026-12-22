"""Independent version grammar + ordering oracle for the four ecosystems.
Written only from the stage-2 specification text. No service code."""
import re
from functools import cmp_to_key

NUM = r"(?:0|[1-9][0-9]{0,8})"
ECOS = ["plain", "wren", "heron", "crane"]


def _c(a, b):
    return (a > b) - (a < b)


# ---------------- plain
_plain = re.compile(r"(%s)\.(%s)\.(%s)" % (NUM, NUM, NUM))


def parse_plain(s):
    m = _plain.fullmatch(s)
    return tuple(int(x) for x in m.groups()) if m else None


# ---------------- wren
_wren = re.compile(r"(%s)\.(%s)\.(%s)(?:-([0-9A-Za-z.-]+))?(?:\+([0-9A-Za-z.-]+))?" % (NUM, NUM, NUM))
_ident = re.compile(r"[0-9A-Za-z-]+")
_numre = re.compile(NUM)


def parse_wren(s):
    m = _wren.fullmatch(s)
    if not m:
        return None
    pre, build = m.group(4), m.group(5)
    ids = None
    if pre is not None:
        ids = []
        for i in pre.split("."):
            if not _ident.fullmatch(i):
                return None
            if i.isdigit():
                if not _numre.fullmatch(i):
                    return None
                ids.append((0, int(i)))      # numeric
            else:
                ids.append((1, i))           # alphanumeric
    if build is not None:
        for i in build.split("."):
            if not _ident.fullmatch(i):
                return None
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)), ids)


def cmp_wren(a, b):
    c = _c(a[:3], b[:3])
    if c:
        return c
    pa, pb = a[3], b[3]
    if pa is None and pb is None:
        return 0
    if pa is None:
        return 1
    if pb is None:
        return -1
    for x, y in zip(pa, pb):
        if x == y:
            continue
        if x[0] != y[0]:
            return 1 if x[0] == 0 else -1      # numeric NEWER than alphanumeric
        return _c(x[1], y[1])
    return _c(len(pa), len(pb))


# ---------------- heron
_heron = re.compile(r"(?:(%s)!)?(%s(?:\.%s){0,4})(?:(a|b|rc)(%s)|\.(post|dev)(%s))?" % (NUM, NUM, NUM, NUM, NUM))
_SUF = {"dev": 0, "a": 1, "b": 2, "rc": 3, None: 4, "post": 5}


def parse_heron(s):
    m = _heron.fullmatch(s)
    if not m:
        return None
    ep = int(m.group(1)) if m.group(1) else 0
    rel = [int(x) for x in m.group(2).split(".")]
    if m.group(3):
        suf, n = m.group(3), int(m.group(4))
    elif m.group(5):
        suf, n = m.group(5), int(m.group(6))
    else:
        suf, n = None, 0
    return (ep, rel, _SUF[suf], n)


def cmp_heron(a, b):
    c = _c(a[0], b[0])
    if c:
        return c
    ra, rb = list(a[1]), list(b[1])
    L = max(len(ra), len(rb))
    ra += [0] * (L - len(ra))
    rb += [0] * (L - len(rb))
    c = _c(ra, rb)
    if c:
        return c
    c = _c(a[2], b[2])
    if c:
        return c
    return _c(a[3], b[3])


# ---------------- crane
_cr = re.compile(r"(?:(%s):)?([0-9][0-9A-Za-z.+~]*)(?:-([0-9A-Za-z.+~]+))?" % NUM)


def _runs(s):
    out = []
    i = 0
    n = len(s)
    while i < n:
        j = i
        while j < n and not s[j].isdigit():
            j += 1
        k = j
        while k < n and s[k].isdigit():
            k += 1
        out.append((s[i:j], int(s[j:k]) if k > j else 0))
        i = k
    return out


def parse_crane(s):
    m = _cr.fullmatch(s)
    if not m:
        return None
    up, rev = m.group(2), m.group(3) if m.group(3) is not None else "0"
    for part in (up, rev):
        for d in re.findall(r"[0-9]+", part):
            if len(d) > 9:
                return None
    return (int(m.group(1)) if m.group(1) else 0, _runs(up), _runs(rev))


def _chkey(c):
    if c == "~":
        return (-1, 0)
    if c == ".":
        return (2, 0)
    if c == "+":
        return (3, 0)
    return (1, ord(c))      # letters compare as strings


def _cmp_nd(x, y):
    kx = [_chkey(c) for c in x] + [(0, 0)]
    ky = [_chkey(c) for c in y] + [(0, 0)]
    return _c(kx, ky)


def _cmp_part(a, b):
    L = max(len(a), len(b))
    a = a + [("", 0)] * (L - len(a))
    b = b + [("", 0)] * (L - len(b))
    for (nx, dx), (ny, dy) in zip(a, b):
        c = _cmp_nd(nx, ny)
        if c:
            return c
        c = _c(dx, dy)
        if c:
            return c
    return 0


def cmp_crane(a, b):
    c = _c(a[0], b[0])
    if c:
        return c
    c = _cmp_part(a[1], b[1])
    if c:
        return c
    return _cmp_part(a[2], b[2])


PARSE = {"plain": parse_plain, "wren": parse_wren, "heron": parse_heron, "crane": parse_crane}
CMP = {"plain": _c, "wren": cmp_wren, "heron": cmp_heron, "crane": cmp_crane}


def parse(eco, s):
    if not isinstance(s, str) or len(s) > 64:
        return None
    return PARSE[eco](s)


def valid(eco, s):
    return parse(eco, s) is not None


def cmp(eco, a, b):
    return CMP[eco](parse(eco, a), parse(eco, b))


def sort_key(eco):
    return cmp_to_key(lambda a, b: cmp(eco, a, b))


def same(eco, a, b):
    return cmp(eco, a, b) == 0


# ---------------- vectors (hand-written from the spec text)
VALID = {
    "plain": ["0.0.0", "1.2.3", "999999999.999999999.999999999", "10.0.0"],
    "wren": ["1.4.0", "1.4.0-rc.2", "1.4.0+exp.7", "1.4.0-rc.2+exp.7", "0.0.0-0", "1.0.0-a-b", "1.0.0-0.3.7", "1.0.0-x.7.z.92", "1.0.0+001",
             "1.0.0-alpha+001", "1.0.0-A", "1.0.0--", "1.0.0-1a", "1.0.0-0a", "1.0.0-999999999", "1.0.0+20130313144700"],
    "heron": ["2.0", "1.4.2", "1!0.3", "2.0rc1", "2.0.post3", "3.1.dev0", "1", "0", "1.2.3.4.5", "0!1.0", "1.0a1", "1.0b0", "1.0.dev0", "10.0.post999999999",
              "999999999!1", "1.0.0.0.0"],
    "crane": ["1.2", "1.2-3", "2:0.9~rc1-1", "1.10+dfsg.1", "1", "0.1", "1.0~", "1.0-0", "1.01", "000000001.2", "1.2-003", "1a", "1.0+", "0:1", "9~~"],
}
INVALID = {
    "plain": ["1.0", "1.0.0.0", "01.0.0", "1.0.0 ", " 1.0.0", "1.0.0\n", "v1.0.0", "1.0.0-rc1", "1000000000.0.0", "", "1.a.0", "1..0", "-1.0.0"],
    "wren": ["1.4", "01.4.0", "1.4.0-", "1.4.0+", "1.4.0-rc..2", "1.4.0-rc.2+", "1.4.0-01", "1.4.0-rc.01", "1.4.0-1000000000", "1.4.0 ", "v1.4.0", "1.4.0-rc_1",
             "1.4.0+a b", "1.4.0.1", "1.4.0-rc.2+exp..7", "1.4.0-.", "1.4.0--+", "1.4.0+.a", "1.4.0-rc.", "1.4.0-é"],
    "heron": ["", "1.0.0.0.0.0", "01.0", "1.0a", "1.0.post", "1.0.dev", "1.0-1", "1.0.post1.dev1", "1.0a1b2", "!1.0", "1!", "01!1.0", "v1.0", "1.0.a1", "1.0rc01",
              "1.0 ", "1.0.", ".1", "1..0", "1.0post1", "1.0dev1", "1000000000.0", "1.0c1", "1.0.POST1", "1.0RC1", "1!2!3", "-1.0", "1.0+local"],
    "crane": ["", "a1", "-1", ":1", "1:", "1.2-", "1.2-3-4", "1:2:3", "01:1", "1.2 ", "1.2_3", "1234567890", "1.1234567890", "1-1234567890", "1.0-é", "~1", "1.2:3", "1.0/2", "1.0,1"],
}

# ordered ascending lists (strict or equal clusters) used for pair matrices; every item must be valid
MATRIX = {
    "plain": ["0.0.0", "0.0.1", "0.1.0", "1.0.0", "1.9.0", "1.10.0", "2.0.0", "10.0.0", "999999999.0.0"],
    "wren": ["1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-alpha.beta", "1.0.0-beta", "1.0.0-beta.2", "1.0.0-beta.11", "1.0.0-rc.1", "1.0.0-0", "1.0.0-1", "1.0.0-2", "1.0.0-10",
             "1.0.0-1.alpha", "1.0.0-1.0", "1.0.0-a-b", "1.0.0-Alpha", "1.0.0-alpha.1.1", "1.0.0", "1.0.0+b1", "1.0.0+b2", "1.0.1-0", "1.9.0", "1.10.0", "1.4.0-rc.2+exp.7", "1.4.0-rc.2",
             "1.4.0-rc.10", "1.4.0-rc.9", "0.0.0-0", "1.0.0-alpha-1", "1.0.0-alpha.-"],
    "heron": ["1.0.dev0", "1.0.dev1", "1.0a1", "1.0a2", "1.0a10", "1.0b1", "1.0rc1", "1.0rc2", "1.0", "1.0.0", "1.0.0.0", "1.0.post0", "1.0.post1", "1.0.0.post1", "1.0.1.dev0", "1.0.1",
              "1.10", "1.9", "2.0", "1!0.1", "0!1.0", "1!0.0", "1.2.3.4.5", "1.2.3.4", "1.2.3.4.0", "0", "0.0", "1.0.0a1", "1.0.0b1", "999999999!0"],
    "crane": ["1.0~rc1", "1.0~~", "1.0~", "1.0", "1.0-0", "1.0-1", "1.0-01", "1.0-2", "1.0-10", "1.0a", "1.0b", "1.0+", "1.0.", "1.0.1", "1.0+dfsg", "1.0.0", "1.01", "1.1", "1.10", "1.9",
              "1:0.1", "0:1.0", "2:0.9~rc1-1", "2:0.9~rc1", "2:0.9", "1.0-a", "1.0-~", "1.0-.", "1.0-+", "A1", "1", "1~", "1+", "1.a", "1.A", "1.+", "1.~", "1+1", "1.0aa", "1.0a1", "1.0-1a"],
}
MATRIX["crane"] = [v for v in MATRIX["crane"] if valid("crane", v)]
for _e in MATRIX:
    for _v in MATRIX[_e]:
        assert valid(_e, _v), (_e, _v)


def selftest():
    # spec examples
    assert cmp("plain", "1.10.0", "1.9.0") > 0
    assert cmp("wren", "1.0.0-1", "1.0.0-alpha") > 0          # numeric newer than alphanumeric
    assert cmp("wren", "1.0.0", "1.0.0-rc.1") > 0
    assert cmp("wren", "1.0.0+a", "1.0.0+b") == 0
    assert cmp("wren", "1.0.0-alpha", "1.0.0-alpha.1") < 0     # prefix older
    assert cmp("wren", "1.0.0-2", "1.0.0-10") < 0
    assert cmp("heron", "1.0", "1.0.0") == 0
    assert cmp("heron", "1.0.dev0", "1.0a1") < 0 < cmp("heron", "1.0.post0", "1.0")
    assert cmp("heron", "1!0.1", "2.0") > 0
    assert cmp("crane", "1.0~rc1", "1.0") < 0
    assert cmp("crane", "1.0", "1.0-0") == 0
    assert cmp("crane", "1.0a", "1.0.") < 0 < cmp("crane", "1.0+", "1.0.")
    assert cmp("crane", "1.01", "1.1") == 0
    assert cmp("crane", "1.0", "1.0.0") < 0
    for e, vs in MATRIX.items():
        for a in vs:
            for b in vs:
                assert cmp(e, a, b) == -cmp(e, b, a)
                for c in vs:
                    if cmp(e, a, b) <= 0 and cmp(e, b, c) <= 0:
                        assert cmp(e, a, c) <= 0, (e, a, b, c)
    return True


if __name__ == "__main__":
    print(selftest())
