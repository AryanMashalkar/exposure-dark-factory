"""Table-driven grammar/order/equivalence tests per ecosystem (REQ-217)."""
import pytest

from exposure.versions import parse

VALID = {
    "plain": ["0.0.0", "1.10.0", "999999999.999999999.999999999", "1.2.3", "10.0.1"],
    "wren": ["1.4.0", "1.4.0-rc.2", "1.4.0+exp.7", "1.4.0-rc.2+exp.7", "1.0.0-0", "1.0.0-alpha-1",
             "1.0.0+001", "0.0.0-A", "1.0.0-x.y.0", "1.0.0-rc.1+build.001"],
    "heron": ["2.0", "1.4.2", "1!0.3", "2.0rc1", "2.0.post3", "3.1.dev0", "1", "1.2.3.4.5", "0!1.0",
              "1.0a0", "1.0b12", "123456789!1.0"],
    "crane": ["1.2", "1.2-3", "2:0.9~rc1-1", "1.10+dfsg.1", "1.02", "0:1", "1.2-0", "1.0~rc1", "1a",
              "1.0.000000001", "1-1.2"],
}
INVALID = {
    "plain": ["1.0", "01.0.0", "1.0.0 ", "1.0.0\n", "1.0.0-rc", "1.2.3.4", "", "v1.0.0",
              "1000000000.0.0", "1.0.0+b", "-1.0.0", "1.a.0"],
    "wren": ["1.0.0-", "1.0.0-a..b", "1.0.0-01", "1.0.0-1234567890", "1.0", "1.0.0+", "1.0.0-rc.",
             "01.0.0", "1.0.0_x", "1.0.0-rc+", "1.0.0 ", "1.0.0-a_b", "1.0.0-rc.1.+x"],
    "heron": ["1.2.3.4.5.6", "2.0-rc1", "2.0RC1", "v2.0", "2.0.post", "2.0rc", "2.0.post1.dev1",
              "01.0", "1!", "!1.0", "2.0a1b2", "1.0.0 ", "1.0_1", "2.0.POST1", "1.0.rc1", "01!1.0"],
    "crane": ["a1", "1.2-", "1.2-3-4", "1:", "1.2 ", "1.2_3", "01:1.0", "1.2:3", "1234567890",
              "1.2-1234567890", "1.0.0000000001", "~1", "1.2-a b", ":1.0", "1.2-3:4"],
}
# (a, b, expected sign of compare(a, b)); 0 means the same version
ORDER = {
    "plain": [("1.10.0", "1.9.0", 1), ("1.0.0", "1.0.0", 0), ("0.0.1", "0.0.0", 1), ("2.0.0", "1.99.99", 1),
              ("1.2.3", "1.2.10", -1), ("10.0.0", "9.9.9", 1), ("0.1.0", "0.0.9", 1), ("1.0.9", "1.1.0", -1),
              ("5.5.5", "5.5.5", 0), ("0.0.0", "0.0.1", -1), ("100.0.0", "99.0.0", 1), ("1.0.0", "0.9.9", 1),
              ("3.2.1", "3.2.0", 1), ("3.2.1", "3.10.0", -1), ("2.0.0", "10.0.0", -1)],
    "wren": [("1.0.0-1", "1.0.0-alpha", 1), ("1.0.0", "1.0.0-rc.1", 1), ("1.0.0-rc", "1.0.0-rc.1", -1),
             ("1.0.0+a", "1.0.0+b", 0), ("1.0.0-alpha", "1.0.0-beta", -1), ("1.0.0-rc.2", "1.0.0-rc.10", -1),
             ("1.0.0-2", "1.0.0-10", -1), ("1.0.0-alpha.1", "1.0.0-alpha", 1), ("1.0.0-rc.1+x", "1.0.0-rc.1", 0),
             ("1.0.0-Z", "1.0.0-a", -1), ("1.0.0-a-b", "1.0.0-a", 1), ("1.4.0", "1.10.0", -1),
             ("1.0.0-rc.1", "1.0.0-rc.alpha", 1), ("2.0.0-0", "1.9.9", 1), ("1.0.0-0", "1.0.0-0.0", -1),
             ("1.0.0-alpha.beta", "1.0.0-alpha.1", -1), ("1.0.0-1.a", "1.0.0-1.1", -1)],
    "heron": [("1.0", "1.0.0", 0), ("1.0", "0!1.0", 0), ("1.0.post1", "1.0.1", -1), ("1.0.dev0", "1.0a0", -1),
              ("1.0a0", "1.0b0", -1), ("1.0b0", "1.0rc0", -1), ("1.0rc0", "1.0", -1), ("1.0", "1.0.post0", -1),
              ("1!0.1", "9.9", 1), ("1.0a2", "1.0a10", -1), ("1.0.1", "1.0", 1), ("1.0.0.0.0", "1", 0),
              ("2.0.dev5", "1.9.9", 1), ("1.0.post2", "1.0.post10", -1), ("1.0.dev1", "1.0.dev0", 1),
              ("1.2", "1.10", -1), ("1.0.0.0.1", "1.0", 1), ("1.0rc1", "1.0.dev9", 1)],
    "crane": [("1.0~rc1", "1.0", -1), ("1.0", "1.0a", -1), ("1.0a", "1.0.1", -1), ("1.0.1", "1.0+x", -1),
              ("1.2-0", "1.2", 0), ("1.10", "1.9", 1), ("2:0.1", "1:9", 1), ("1.02", "1.2", 0),
              ("1a", "1a0", 0), ("1.0~rc1", "1.0~rc2", -1), ("1.0~~", "1.0~", -1), ("1.0~", "1.0", -1),
              ("0:1.0", "1.0", 0), ("1.0-1", "1.0-2", -1), ("1.0-10", "1.0-9", 1), ("1.0a", "1.0b", -1),
              ("1.0Z", "1.0a", -1), ("1.0+", "1.0.", 1), ("1.0.", "1.0a", 1), ("1.0-1~a", "1.0-1", -1),
              ("1.0.0", "1.0", 1), ("2", "10", -1)],
}


def sign(x, y):
    return (x > y) - (x < y)


@pytest.mark.parametrize("eco", sorted(VALID))
def test_valid_parse(eco):
    assert len(VALID[eco]) >= 5
    for t in VALID[eco]:
        assert parse(eco, t) is not None, t


@pytest.mark.parametrize("eco", sorted(INVALID))
def test_invalid_parse(eco):
    assert len(INVALID[eco]) >= 10
    for t in INVALID[eco]:
        assert parse(eco, t) is None, repr(t)


@pytest.mark.parametrize("eco", sorted(ORDER))
def test_order_and_equivalence(eco):
    assert len(ORDER[eco]) >= 15
    for a, b, want in ORDER[eco]:
        ka, kb = parse(eco, a), parse(eco, b)
        assert ka is not None and kb is not None, (a, b)
        assert sign(ka, kb) == want, (a, b)
        assert sign(kb, ka) == -want, (b, a)
        assert (ka == kb) == (want == 0)
        if want == 0:
            assert hash(ka) == hash(kb)


def test_length_limit_and_types():
    assert parse("plain", "1.0.0") is not None
    assert parse("crane", "1" + "." * 63) is not None  # exactly 64 characters
    assert parse("crane", "1" + "." * 64) is None      # 65 characters
    assert parse("wren", "1.0.0-" + "a" * 58) is not None  # exactly 64
    assert parse("wren", "1.0.0-" + "a" * 59) is None
    assert parse("plain", 1) is None and parse("plain", None) is None
    assert parse("nope", "1.0.0") is None


def test_total_order_transitive_crane():
    vs = ["1.0~rc1", "1.0", "1.0a", "1.0.1", "1.0+x", "1.0-1", "2:0.1", "1.0~", "1.0~~", "0.9", "1.0.0"]
    ks = sorted(parse("crane", v) for v in vs)
    for i in range(len(ks) - 1):
        assert not (ks[i + 1] < ks[i])
