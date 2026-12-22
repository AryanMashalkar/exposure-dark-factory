import os
import sys
import tempfile

_tmp = tempfile.mkdtemp(prefix="exposure-test-")
os.environ["DATA_DIR"] = _tmp
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from exposure.app import app  # noqa: E402

RESET = {
    "teams": [{"team_id": "t1", "token": "tt1"}, {"team_id": "t2", "token": "tt2"}],
    "deployments": [
        {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 3]},
        {"deployment_id": "d2", "team_id": "t2", "criticality": 5, "windows": [1]},
    ],
    "feed_token": "feed", "scanner_token": "scan", "ops_token": "ops",
}


class Api:
    def __init__(self, client):
        self.c = client
        self.n = 0

    def call(self, method, path, tok=None, body=None, key=True, **kw):
        h = {}
        if tok:
            h["Authorization"] = "Bearer " + tok
        if key is True and method == "POST":
            self.n += 1
            h["Idempotency-Key"] = "k%d" % self.n
        elif isinstance(key, str):
            h["Idempotency-Key"] = key
        if isinstance(body, (bytes, str)):
            return self.c.request(method, path, headers=h, content=body, **kw)
        return self.c.request(method, path, headers=h, json=body, **kw)

    def reset(self, body=None):
        r = self.c.post("/_test/reset", json=body or RESET)
        assert r.status_code == 204, r.text


@pytest.fixture()
def api():
    with TestClient(app) as c:
        a = Api(c)
        a.reset()
        yield a
