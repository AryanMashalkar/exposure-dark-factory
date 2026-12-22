"""HTTP transport: routing, authentication, error envelope."""
from __future__ import annotations

import json
import logging
import os

from fastapi import FastAPI, Request
from fastapi.responses import Response
from starlette.exceptions import HTTPException as StarletteHTTPException

from .dashboard import HTML as DASHBOARD_HTML
from .service import ApiError, Service, error_body
from .validation import ValidationError

log = logging.getLogger("exposure")
svc = Service(os.environ.get("DATA_DIR", "/data"))

app = FastAPI(title="Exposure", docs_url=None, redoc_url=None, openapi_url=None)


def respond(status: int, obj=None) -> Response:
    if status == 204 or obj is None:
        return Response(status_code=status)
    return Response(content=json.dumps(obj, separators=(",", ":")).encode(),
                    status_code=status, media_type="application/json")


@app.exception_handler(ApiError)
async def _api_error(_req, exc: ApiError):
    return respond(exc.status, error_body(exc.code, exc.message))


@app.exception_handler(ValidationError)
async def _validation(_req, exc: ValidationError):
    return respond(422, error_body("validation_failed", str(exc)))


@app.exception_handler(StarletteHTTPException)
async def _http(_req, exc: StarletteHTTPException):
    return respond(404, error_body("not_found", "no such route"))


@app.exception_handler(Exception)
async def _unhandled(_req, exc: Exception):
    log.exception("unhandled error")
    return respond(500, error_body("internal_error", "internal error"))


def _auth(request: Request, *roles: str) -> str:
    caller = svc.authenticate(request.headers.get("authorization"))
    svc.require(caller, roles)
    return caller


def _key(request: Request):
    return request.headers.get("idempotency-key")


@app.get("/health")
async def health():
    return respond(200, {"status": "ok"})


@app.get("/dashboard")
async def dashboard():
    return Response(content=DASHBOARD_HTML.encode(), media_type="text/html; charset=utf-8",
                    headers={"Content-Security-Policy": "default-src 'self' 'unsafe-inline'",
                             "Cache-Control": "no-store"})


# ---- test endpoints (no auth)
@app.post("/_test/reset")
async def test_reset(request: Request):
    svc.reset(await request.body())
    return respond(204)


@app.get("/_test/export")
async def test_export():
    return respond(200, svc.export())


@app.post("/_test/import")
async def test_import(request: Request):
    svc.import_(await request.body())
    return respond(204)


# ---- feed
@app.post("/releases")
async def post_release(request: Request):
    caller = _auth(request, "feed")
    return respond(*svc.post_release(caller, _key(request), await request.body()))


@app.post("/yanks")
async def post_yank(request: Request):
    caller = _auth(request, "feed")
    return respond(*svc.post_yank(caller, _key(request), await request.body()))


@app.post("/freezes")
async def post_freeze(request: Request):
    caller = _auth(request, "team", "ops")
    return respond(*svc.post_freeze(caller, _key(request), await request.body()))


@app.post("/advisories")
async def post_advisory(request: Request):
    caller = _auth(request, "feed")
    return respond(*svc.post_advisory(caller, _key(request), await request.body()))


@app.post("/advisories/{advisory_id}/exploited")
async def post_exploited(advisory_id: str, request: Request):
    caller = _auth(request, "feed")
    return respond(*svc.post_exploited(caller, advisory_id, _key(request), await request.body()))


@app.post("/advisories/{advisory_id}/amendments")
async def post_amendment(advisory_id: str, request: Request):
    caller = _auth(request, "feed")
    return respond(*svc.post_amendment(caller, advisory_id, _key(request), await request.body()))


@app.post("/advisories/{advisory_id}/withdrawal")
async def post_withdrawal(advisory_id: str, request: Request):
    caller = _auth(request, "feed")
    return respond(*svc.post_withdrawal(caller, advisory_id, _key(request), await request.body()))


@app.post("/acceptances")
async def post_acceptance(request: Request):
    caller = _auth(request, "team", "ops")
    return respond(*svc.post_acceptance(caller, _key(request), await request.body()))


@app.get("/advisories/{advisory_id}")
async def get_advisory(advisory_id: str, request: Request):
    _auth(request, "ops")
    return respond(*svc.get_advisory(advisory_id))


# ---- scanner / deployments
@app.post("/deployments/{deployment_id}/scans")
async def post_scan(deployment_id: str, request: Request):
    caller = _auth(request, "scanner")
    return respond(*svc.post_scan(caller, deployment_id, _key(request), await request.body()))


@app.get("/deployments/{deployment_id}")
async def get_deployment(deployment_id: str, request: Request):
    caller = _auth(request, "team", "ops")
    return respond(*svc.get_deployment(caller, deployment_id, request.query_params))


@app.post("/deployments/{deployment_id}/changes")
async def post_change(deployment_id: str, request: Request):
    caller = _auth(request, "ops")
    return respond(*svc.post_change(caller, deployment_id, _key(request), await request.body()))


# ---- ops
@app.post("/tokens")
async def post_token(request: Request):
    caller = _auth(request, "ops")
    return respond(*svc.post_token(caller, _key(request), await request.body()))


@app.post("/plans")
async def post_plan(request: Request):
    caller = _auth(request, "ops")
    return respond(*svc.post_plan(caller, _key(request), await request.body()))


@app.get("/exposures")
async def get_exposures(request: Request):
    caller = _auth(request, "team", "ops")
    return respond(*svc.get_exposures(caller, request.query_params))


@app.get("/summary")
async def get_summary(request: Request):
    _auth(request, "ops")
    return respond(*svc.get_summary(request.query_params))
