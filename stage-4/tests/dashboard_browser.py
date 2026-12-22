"""Real-browser dashboard check (Playwright + headless Chromium; dev-only, not in the image).
Usage: python tests/dashboard_browser.py http://127.0.0.1:8080
Seeds its own data through the HTTP API (this resets the service)."""
import json
import sys
import time
import urllib.request

from playwright.sync_api import sync_playwright

BASE = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8080"
_n = [0]


def api(method, path, body=None, tok=None, key=True):
    h = {"Content-Type": "application/json"}
    if tok:
        h["Authorization"] = "Bearer " + tok
    if key and method == "POST" and not path.startswith("/_test"):
        _n[0] += 1
        h["Idempotency-Key"] = "k%d" % _n[0]
    req = urllib.request.Request(BASE + path, method=method, headers=h,
                                 data=None if body is None else json.dumps(body).encode())
    try:
        with urllib.request.urlopen(req) as r:
            t = r.read()
            return r.status, (json.loads(t) if t else None)
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"null")


def until(fn, secs=10):
    end = time.time() + secs
    while time.time() < end:
        try:
            if fn():
                return True
        except Exception:
            pass
        time.sleep(0.05)
    return False


def seed():
    deps = [{"deployment_id": "d.%02d" % i, "team_id": "t1", "criticality": 1 + i % 5, "windows": [i % 7]}
            for i in range(8)]
    assert api("POST", "/_test/reset", {"teams": [{"team_id": "t1", "token": "team-tok"}], "deployments": deps,
                                        "feed_token": "feed", "scanner_token": "scan", "ops_token": "ops"})[0] == 204
    vers = {"plain": "1.0.0", "wren": "1.0.0-rc.1", "heron": "1.0", "crane": "1.0~rc1"}
    for eco, v in vers.items():
        assert api("POST", "/releases", {"ecosystem": eco, "package": "lib", "version": v, "day": 0}, "feed")[0] == 201
    for d in deps:
        api("POST", "/deployments/%s/scans" % d["deployment_id"], {"day": 1, "packages": [
            {"ecosystem": e, "package": "lib", "version": v} for e, v in vers.items()]}, "scan")
    for i in range(20):  # 4 ecosystems x 20 advisories x 8 deployments = 640 exposures
        for eco in vers:
            aid = "A<b>%s%02d" % (eco[0], i)
            aid = "A.%s%02d" % (eco[0], i)
            api("POST", "/advisories", {"advisory_id": aid, "ecosystem": eco, "package": "lib",
                                        "ranges": [{"introduced": None, "fixed": None}], "severity": 10 + i * 4,
                                        "likelihood": 100, "day": 2}, "feed")
    api("POST", "/advisories/A.p00/exploited", {"day": 3}, "feed")
    api("POST", "/plans", {"day": 200, "slots": 0}, "ops")  # moves the day: old exposures become overdue


def main():
    seed()
    summary = api("GET", "/summary", tok="ops")[1]
    requests = []
    ok = True

    def check(cond, msg):
        nonlocal ok
        print(("PASS " if cond else "FAIL ") + msg)
        ok = ok and cond

    with sync_playwright() as p:
        b = p.chromium.launch()
        page = b.new_page(viewport={"width": 1440, "height": 900})
        page.on("request", lambda r: requests.append(r.url))
        page.goto(BASE + "/dashboard")
        T = lambda t: page.locator('[data-testid="%s"]' % t)
        check(not T("summary-day").is_visible() and not T("exposures").is_visible()
              and not T("exposures-ecosystem").is_visible() and not T("dashboard-error").is_visible(),
              "nothing from the fleet or error visible before open")
        T("dashboard-token").fill("nope")
        T("dashboard-open").click()
        T("dashboard-error").wait_for(state="visible")
        check(T("dashboard-error").inner_text().strip() != "" and not T("summary-day").is_visible(),
              "wrong token: error shown, no fleet")
        T("dashboard-token").fill("team-tok")
        T("dashboard-open").click()
        until(lambda: T("dashboard-error").is_visible())
        check(not T("summary-risk").is_visible(), "team token (403): error, no fleet")
        T("dashboard-token").fill("ops")
        T("dashboard-open").click()
        T("summary-day").wait_for(state="visible")
        got = {k: T("summary-" + k.replace("_", "-")).inner_text().strip() for k in summary}
        check(all(got[k] == str(v) for k, v in summary.items()), "summary matches API %s" % got)
        check(not T("dashboard-error").is_visible(), "error hidden after success")
        rows = page.locator('[data-testid="exposures"] > *')
        first = api("GET", "/exposures?limit=50", tok="ops")[1]["exposures"]
        check(rows.count() == 50, "50 rows (got %d)" % rows.count())
        ids = [rows.nth(i).get_attribute("data-testid") for i in range(50)]
        check(ids == ["exposure-%s/%s" % (e["deployment_id"], e["advisory_id"]) for e in first], "rows in API order")
        e0 = first[0]
        pre = "exposure-%s/%s" % (e0["deployment_id"], e0["advisory_id"])
        check(T(pre + "-package").inner_text().strip() == "%s %s" % (e0["ecosystem"], e0["package"]), "package cell")
        check(T(pre + "-version").inner_text().strip() == e0["version"], "version cell")
        check(T(pre + "-due").inner_text().strip() == str(e0["fix_by"]), "due cell")
        check(T(pre + "-state").inner_text().strip() == ("exploited" if e0["exploited"] else "overdue" if e0["overdue"] else "open"), "state cell")
        opts = page.eval_on_selector_all('[data-testid="exposures-ecosystem"] option', "o => o.map(x => x.value)")
        check(opts == ["", "plain", "wren", "heron", "crane"], "ecosystem options %s" % opts)
        T("exposures-ecosystem").select_option("heron")
        until(lambda: page.locator('[data-testid="exposures"] > *').count() == 50 and
              all(page.locator('[data-testid="exposures"] > *').nth(i).locator("td").nth(2).inner_text().startswith("heron ")
                  for i in range(50)))
        want = api("GET", "/exposures?limit=50&ecosystem=heron", tok="ops")[1]["exposures"]
        check(page.locator('[data-testid="exposures"] > *').count() == len(want) == 50, "filter heron: 50 heron rows")
        api("POST", "/advisories", {"advisory_id": "ZZ.new", "ecosystem": "heron", "package": "lib",
                                    "ranges": [{"introduced": None, "fixed": None}], "severity": 5,
                                    "likelihood": 1, "day": 201}, "feed")
        new = api("GET", "/summary", tok="ops")[1]
        T("dashboard-refresh").click()
        until(lambda: T("summary-open-exposures").inner_text().strip() == str(new["open_exposures"]))
        check(T("exposures-ecosystem").input_value() == "heron", "refresh keeps filter")
        page.set_viewport_size({"width": 768, "height": 900})
        check(page.evaluate("() => document.documentElement.scrollWidth <= window.innerWidth"), "no horizontal overflow at 768px")
        T("dashboard-token").fill("bad")
        T("dashboard-open").click()
        until(lambda: T("dashboard-error").is_visible())
        check(page.locator('[data-testid="exposures"] > *').count() == 0 and not T("summary-day").is_visible(),
              "failed open clears fleet data")
        check(all(u.startswith(BASE) for u in requests), "no external requests (%d requests)" % len(requests))
        b.close()
    print("ALL OK" if ok else "SOME FAILED")
    sys.exit(0 if ok else 1)


main()
