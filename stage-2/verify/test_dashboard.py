"""Headless-browser dashboard suite (Playwright). Run with the kickoff venv python:
  TARGET=127.0.0.1:18090 python3 test_dashboard.py
Written from the spec (data-testid contract) before reading any implementation."""
import sys, os, re, json, time, traceback, random
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from vlib import *
from playwright.sync_api import sync_playwright

URL = "http://%s:%d/dashboard" % (HOST, PORT)
ORIGIN_HOST = HOST
RESULTS = []
SOFT = []


def check(c, msg="assert"):
    if not c:
        raise AssertionError(msg)


def eq(a, b, msg=""):
    if a != b:
        raise AssertionError("%s expected %r got %r" % (msg, b, a))


def q(tid):
    return '[data-testid="%s"]' % tid


def seed(n_adv=40, final_day=120):
    """8 deployments with odd ids, 4 ecosystems, many exposures in mixed states."""
    ids = ["dep.%d:a_b-c" % i for i in range(1, 9)]
    deps = [{"deployment_id": ids[i], "team_id": "t1" if i % 2 == 0 else "t2", "criticality": 1 + i % 5, "windows": [i % 7, (i + 2) % 7]} for i in range(8)]
    reset(deps)
    ver = {"plain": ["1.0.0", "2.0.0"], "wren": ["1.0.0-rc.1", "2.0.0"], "heron": ["1.0", "2.0"], "crane": ["1.0~rc1", "2.0"]}
    for e in vo_ecos():
        for v in ver[e]:
            assert release("lib", v, 0, e)[0] == 201
    rnd = random.Random(3)
    k = 0
    for e in vo_ecos():
        for i in range(n_adv):
            sev = rnd.choice([10, 45, 75, 95, 100])
            aid = "A:%s.%d-x_y" % (e, i)
            assert advisory(aid, "lib", [rng(None, ver[e][1])], sev, 5, 0, e)[0] == 201
    for i, d in enumerate(ids):
        day = 1 + i * 3
        assert scan(d, [(e, "lib", ver[e][0]) for e in vo_ecos()], day)[0] == 200
    # exploit a few
    for i in range(0, n_adv, 3):
        for e in ("heron", "plain"):
            post("/advisories/A:%s.%d-x_y/exploited" % (e, i), {"day": 30 + i}, FEED)
    assert release("lib", "9.0.0", final_day)[0] == 201      # raise highest day: some overdue
    return ids


def vo_ecos():
    return ["crane", "heron", "plain", "wren"]


def api_rows(eco=""):
    s, j = get("/exposures?limit=50" + ("&ecosystem=" + eco if eco else ""), OPS)
    assert s == 200
    return j["exposures"]


def hidden(page, sel):
    loc = page.locator(sel)
    return loc.count() == 0 or not loc.first.is_visible()


def wait_outcome(page, timeout=8000):
    page.wait_for_selector("%s:visible, %s:visible" % (q("summary-day"), q("dashboard-error")), timeout=timeout)


def login(page, token):
    ok = token == OPS
    page.fill(q("dashboard-token"), token)
    page.click(q("dashboard-open"))
    t0 = time.time()
    while time.time() - t0 < 8:
        sv = page.locator(q("summary-day")).count() > 0 and page.locator(q("summary-day")).first.is_visible()
        ev = page.locator(q("dashboard-error")).count() > 0 and page.locator(q("dashboard-error")).first.is_visible()
        if ok and sv and not ev:
            return
        if not ok and ev and not sv and time.time() - t0 > 0.5:
            return
        time.sleep(0.1)


def row_ids(page):
    return page.eval_on_selector(q("exposures"), "el => Array.from(el.children).map(c => c.getAttribute('data-testid'))")


def wait_rows(page, expected, timeout=6000):
    t0 = time.time()
    last = None
    while time.time() - t0 < timeout / 1000.0:
        last = row_ids(page)
        if last == expected:
            return
        time.sleep(0.15)
    raise AssertionError("rows mismatch: expected %d first=%s got %d first=%s" % (len(expected), expected[:2], len(last or []), (last or [])[:2]))


def expected_ids(rows):
    return ["exposure-%s/%s" % (r["deployment_id"], r["advisory_id"]) for r in rows]


def new_page(browser, width=1440, height=900):
    ctx = browser.new_context(viewport={"width": width, "height": height})
    page = ctx.new_page()
    page.reqs = []
    page.errs = []
    page.on("request", lambda r: page.reqs.append(r.url))
    page.on("console", lambda m: page.errs.append(m.text) if m.type == "error" else None)
    page.on("pageerror", lambda e: page.errs.append("pageerror: %s" % e))
    return ctx, page


def check_clean(page):
    for u in page.reqs:
        if u.startswith("data:") or u.startswith("blob:") or u.startswith("about:"):
            continue
        m = re.match(r"https?://([^/:]+)(?::\d+)?/", u)
        check(m and m.group(1) == ORIGIN_HOST, "external or unexpected request: %s" % u)
    errs = [e for e in page.errs if not re.match(r"Failed to load resource: the server responded with a status of 40[13]", e)]   # deliberate wrong-token probes
    check(not errs, "console errors: %s" % errs[:3])


def no_overflow(page):
    ov = page.evaluate("() => [document.documentElement.scrollWidth, window.innerWidth]")
    check(ov[0] <= ov[1] + 1, "horizontal overflow %s" % ov)


def t_static():
    "dashboard served by the service, no token, no external hosts"
    s, j = call("GET", "/dashboard", None, None, norm=False)
    eq(s, 200)
    ctype = call.last_headers.get("Content-Type", call.last_headers.get("content-type", ""))
    check("text/html" in ctype, ctype)
    html = call.last_raw.decode("utf8", "replace")
    check(len(html) > 200 and "<" in html, "empty page")
    hosts = set(re.findall(r"(?:src|href|action)\s*=\s*[\"']?(https?://[^\"'\s>]+)", html)) | set(re.findall(r"url\(\s*[\"']?(https?://[^)\"']+)", html))
    hosts |= set(re.findall(r"@import\s+[\"']?(https?://[^\"';]+)", html))
    check(not hosts, "external references: %s" % list(hosts)[:3])
    eq(call("GET", "/dashboard", None, "wrong-token", norm=False)[0], 200)


def t_flow(browser, width):
    ids = seed()
    api = api_rows()
    s_api = summary()
    ctx, page = new_page(browser, width)
    page.goto(URL)
    # before open: controls visible, data hidden
    for t in ("dashboard-token", "dashboard-open"):
        check(page.locator(q(t)).count() == 1 and page.locator(q(t)).first.is_visible(), t)
    for t in ("summary-day", "summary-open-exposures", "summary-overdue", "summary-exploited-open", "summary-risk"):
        check(hidden(page, q(t)), "%s visible before open" % t)
    check(hidden(page, '[data-testid^="exposure-"]'), "exposure rows visible before open")
    check(hidden(page, q("dashboard-error")), "error visible before open")
    no_overflow(page)
    # blank token
    page.fill(q("dashboard-token"), "")
    page.click(q("dashboard-open"))
    wait_outcome(page)
    check(page.locator(q("dashboard-error")).first.is_visible() and page.locator(q("dashboard-error")).first.inner_text().strip(), "no error message for blank token")
    check(hidden(page, q("summary-risk")) and hidden(page, '[data-testid^="exposure-"]'), "fleet shown with blank token")
    # wrong token, team token
    for bad in ("nope-token", T1, FEED):
        login(page, bad)
        check(page.locator(q("dashboard-error")).first.is_visible() and page.locator(q("dashboard-error")).first.inner_text().strip(), "no error for %s" % bad)
        check(hidden(page, q("summary-risk")) and hidden(page, q("summary-day")) and hidden(page, '[data-testid^="exposure-"]'), "fleet shown with non-ops token")
    # correct token
    login(page, OPS)
    check(page.locator(q("summary-day")).first.is_visible(), "no data with ops token")
    check(hidden(page, q("dashboard-error")), "error still visible after success")
    vals = {}
    for k, t in [("day", "summary-day"), ("open_exposures", "summary-open-exposures"), ("overdue", "summary-overdue"),
                 ("exploited_open", "summary-exploited-open"), ("risk", "summary-risk")]:
        txt = page.locator(q(t)).first.inner_text().strip()
        check(re.fullmatch(r"[0-9]+", txt), "%s not a plain decimal integer: %r" % (t, txt))
        vals[k] = int(txt)
    eq(vals, s_api)
    check(s_api["risk"] > 1000000, "seed too small to catch number formatting")
    wait_rows(page, expected_ids(api))
    eq(len(row_ids(page)), 50)
    # row fields
    for r in api:
        base = "exposure-%s/%s" % (r["deployment_id"], r["advisory_id"])
        check(page.locator(q(base)).count() == 1, "row " + base)
        eq(page.locator(q(base + "-package")).first.inner_text().strip(), "%s %s" % (r["ecosystem"], r["package"]))
        eq(page.locator(q(base + "-version")).first.inner_text().strip(), r["version"])
        eq(page.locator(q(base + "-due")).first.inner_text().strip(), str(r["fix_by"]))
        want = "exploited" if r["exploited"] else "overdue" if r["overdue"] else "open"
        eq(page.locator(q(base + "-state")).first.inner_text().strip(), want, base)
    states = {("exploited" if r["exploited"] else "overdue" if r["overdue"] else "open") for r in api_rows()}
    check(len(states) >= 2, "seed shows too few states: %s" % states)
    # a row both exploited and overdue must say exploited
    both = [r for r in api if r["exploited"] and r["overdue"]]
    SOFT.append("rows exploited+overdue in first 50: %d (states seen %s)" % (len(both), sorted(states)))
    # select
    opts = page.eval_on_selector(q("exposures-ecosystem"), "el => Array.from(el.options).map(o => o.value)")
    eq(sorted(opts), ["", "crane", "heron", "plain", "wren"])
    eq(len(opts), 5)
    for eco in ("heron", "wren", "crane", "plain", ""):
        page.select_option(q("exposures-ecosystem"), value=eco)
        exp_rows = api_rows(eco)
        wait_rows(page, expected_ids(exp_rows))
        if eco:
            for r in exp_rows[:5]:
                base = "exposure-%s/%s" % (r["deployment_id"], r["advisory_id"])
                check(page.locator(q(base + "-package")).first.inner_text().strip().startswith(eco + " "))
    # refresh keeps token and ecosystem filter and picks up changes
    page.select_option(q("exposures-ecosystem"), value="heron")
    wait_rows(page, expected_ids(api_rows("heron")))
    tok_before = page.input_value(q("dashboard-token"))
    n = summary()["day"]
    eq(release("late", "1.0", n + 1, "heron")[0], 201)
    eq(advisory("A:new.1", "late", [rng(None, None)], 100, 1, n + 1, "heron")[0], 201)
    eq(scan(ids[0], [("heron", "late", "1.0")], n + 2)[0], 200)
    post("/advisories/A:new.1/exploited", {"day": n + 3}, FEED)
    page.click(q("dashboard-refresh"))
    s2 = summary()
    t0 = time.time()
    while time.time() - t0 < 6:
        if page.locator(q("summary-open-exposures")).first.inner_text().strip() == str(s2["open_exposures"]):
            break
        time.sleep(0.15)
    for k, t in [("day", "summary-day"), ("open_exposures", "summary-open-exposures"), ("overdue", "summary-overdue"),
                 ("exploited_open", "summary-exploited-open"), ("risk", "summary-risk")]:
        eq(page.locator(q(t)).first.inner_text().strip(), str(s2[k]), "after refresh " + t)
    eq(page.input_value(q("dashboard-token")), tok_before)
    eq(page.input_value(q("exposures-ecosystem")) if False else page.eval_on_selector(q("exposures-ecosystem"), "el => el.value"), "heron")
    wait_rows(page, expected_ids(api_rows("heron")))
    # failure after success clears the data
    login(page, "wrong-now")
    check(page.locator(q("dashboard-error")).first.is_visible(), "no error after bad token")
    check(hidden(page, q("summary-risk")) and hidden(page, '[data-testid^="exposure-"]'), "stale fleet kept after failed read")
    login(page, OPS)
    check(hidden(page, q("dashboard-error")))
    check(page.locator(q("summary-risk")).first.is_visible())
    no_overflow(page)
    check_clean(page)
    ctx.close()


def t_empty(browser):
    reset()
    ctx, page = new_page(browser)
    page.goto(URL)
    login(page, OPS)
    for t, v in [("summary-day", "0"), ("summary-open-exposures", "0"), ("summary-overdue", "0"), ("summary-exploited-open", "0"), ("summary-risk", "0")]:
        eq(page.locator(q(t)).first.inner_text().strip(), v, t)
    eq(row_ids(page), [])
    page.select_option(q("exposures-ecosystem"), value="crane")
    time.sleep(0.4)
    eq(row_ids(page), [])
    check(hidden(page, q("dashboard-error")))
    check_clean(page)
    ctx.close()


def main():
    names = []
    with sync_playwright() as pw:
        import glob
        exe = os.environ.get("CHROME_BIN") or next(iter(sorted(glob.glob(os.path.expanduser("~/.cache/ms-playwright/chromium_headless_shell-*/chrome-headless-shell-linux64/chrome-headless-shell")))[::-1]), None)
        try:
            browser = pw.chromium.launch(headless=True)
        except Exception:
            browser = pw.chromium.launch(headless=True, executable_path=exe)
        tests = [("t_static", lambda: t_static()), ("t_flow_1440", lambda: t_flow(browser, 1440)), ("t_flow_768", lambda: t_flow(browser, 768)),
                 ("t_empty_state", lambda: t_empty(browser))]
        fails = 0
        for name, fn in tests:
            try:
                fn()
                print("PASS %s [%s]" % (name, (fn.__doc__ or "")))
            except Exception as e:
                fails += 1
                tb = traceback.extract_tb(sys.exc_info()[2])[-1]
                print("FAIL %s line %d: %s" % (name, tb.lineno, str(e)[:400]))
        browser.close()
    for s in SOFT:
        print("   note:", s)
    print("RESULT %d/%d passed" % (len(tests) - fails, len(tests)))
    sys.exit(1 if fails else 0)


if __name__ == "__main__":
    wait_health(60)
    main()
