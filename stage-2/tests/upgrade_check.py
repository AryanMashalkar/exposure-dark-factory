"""Stage-1 export -> stage-2 import. Usage: python tests/upgrade_check.py STAGE1_URL STAGE2_URL
Needs a running stage-1 service and a stage-2 service (both get reset)."""
import json
import sys
import urllib.error
import urllib.request

S1, S2 = sys.argv[1], sys.argv[2]


def call(base, method, path, body=None, tok=None, key=None, raw=None):
    h = {"Content-Type": "application/json"}
    if tok:
        h["Authorization"] = "Bearer " + tok
    if key:
        h["Idempotency-Key"] = key
    data = raw if raw is not None else (None if body is None else json.dumps(body).encode())
    req = urllib.request.Request(base + path, method=method, headers=h, data=data)
    try:
        with urllib.request.urlopen(req) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()


reset = {"teams": [{"team_id": "t1", "token": "tt1"}],
         "deployments": [{"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 1, 2, 3, 4, 5, 6]}],
         "feed_token": "feed", "scanner_token": "scan", "ops_token": "ops"}
assert call(S1, "POST", "/_test/reset", reset)[0] == 204
first = {}
for key, path, tok, body in [
    ("r1", "/releases", "feed", {"package": "libz", "version": "1.0.0", "day": 0}),
    ("r2", "/releases", "feed", {"package": "libz", "version": "1.2.0", "day": 1}),
    ("a1", "/advisories", "feed", {"advisory_id": "A1", "package": "libz", "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}], "severity": 75, "likelihood": 120, "day": 2}),
    ("s1", "/deployments/d1/scans", "scan", {"day": 3, "packages": [{"package": "libz", "version": "1.0.0"}]}),
    ("t1", "/tokens", "ops", {"team_id": "t1", "token": "newtt", "day": 4}),
    ("p1", "/plans", "ops", {"day": 5, "slots": 2}),
    ("st", "/releases", "feed", {"package": "libz", "version": "0.1.0", "day": 1}),
]:
    first[key] = (path, tok, body) + call(S1, "POST", path, body, tok, key)
doc = call(S1, "GET", "/_test/export")[1]
assert call(S2, "POST", "/_test/import", raw=doc)[0] == 204, "import refused"
ok = True
for key, (path, tok, body, status, resp) in first.items():
    s, r = call(S2, "POST", path, body, tok if tok != "ops" or key != "t1" else "ops", key)
    same = (s, r) == (status, resp)
    ok = ok and same
    print("replay %s: %s" % (key, "identical" if same else "DIFFERENT %r vs %r" % (r, resp)))
print("old token:", call(S2, "GET", "/deployments/d1", tok="tt1")[0], "new token:", call(S2, "GET", "/deployments/d1", tok="newtt")[0])
print("token_taken:", json.loads(call(S2, "POST", "/tokens", {"team_id": "t1", "token": "tt1", "day": 6}, "ops", "n1")[1]))
print("summary:", call(S2, "GET", "/summary", tok="ops")[1])
print("tampered:", call(S2, "POST", "/_test/import", raw=doc.replace(b'"day":5', b'"day":6', 1))[0])
print("ALL OK" if ok else "MISMATCH")
sys.exit(0 if ok else 1)
