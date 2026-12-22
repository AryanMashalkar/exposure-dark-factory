# Exposure service - stage 4

Build and start (from this folder, `stage-4/`):

    docker build -t exposure-stage4 . && docker run --rm -p 8080:8080 -e PORT=8080 -v exposure-data:/data exposure-stage4

- Listens on `0.0.0.0:$PORT` (default 8080). State lives in `/data/exposure.db` (SQLite, WAL,
  `synchronous=FULL`; every change is fsynced before its response). Without `-v` it uses the
  container's writable layer, which also survives `docker restart` / `docker kill` + `docker start`.
- Readiness: `curl -fs http://localhost:8080/health` returns `200 {"status":"ok"}` once state is loaded.
- Runtime needs no network. Dependencies are pinned in `requirements.txt` and installed at build time.
- Dashboard: `http://localhost:8080/dashboard` (asks for the ops token; served by the service, no external loads).
- Tests: `pip install -r requirements.txt pytest==8.3.3 httpx==0.27.2 && PYTHONPATH=src pytest tests`
- Planner benchmark: `PYTHONPATH=src python tests/sim/sim.py` (results in `tests/sim/RESULTS.md`).
- Load check at 50 in flight: `python3 tests/load_check.py http://127.0.0.1:8080`.
- Real-browser dashboard check (dev only, needs Playwright + Chromium):
  `python tests/dashboard_browser.py http://127.0.0.1:8080` (resets and reseeds the service).
- Crash test: `bash tests/smoke_container.sh exposure-stage4`.
- Max-volume timing of the planner and as_of reads: PYTHONPATH=src python tests/perf.py.
- Stage 4 adds advisory amendments/withdrawals (`POST /advisories/{id}/amendments|withdrawal`), `since` on the exploited flag,
  late scans (up to 14 days below the highest day), `known` with `as_of` on `GET /exposures` and `GET /summary`,
  acceptances (`POST /acceptances`, `accepted_until` on exposures) and stage-3 export import. State is the accepted
  requests ordered by (day, acceptance sequence); every read is derived from that timeline.
- Max-volume check: `PYTHONPATH=src python tests/perf4.py` (restart replay, late-scan recompute, first-touch as_of/known reads, plan time).
