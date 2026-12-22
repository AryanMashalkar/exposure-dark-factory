# Exposure service - stage 1

Build and start (from this folder, `stage-1/`):

    docker build -t exposure-stage1 . && docker run --rm -p 8080:8080 -e PORT=8080 -v exposure-data:/data exposure-stage1

- Listens on `0.0.0.0:$PORT` (default 8080). State lives in `/data/exposure.db` (SQLite, WAL,
  `synchronous=FULL`; every change is fsynced before its response). Without `-v` it uses the
  container's writable layer, which also survives `docker restart` / `docker kill` + `docker start`.
- Readiness: `curl -fs http://localhost:8080/health` returns `200 {"status":"ok"}` once state is loaded.
- Runtime needs no network. Dependencies are pinned in `requirements.txt` and installed at build time.
- Tests: `pip install -r requirements.txt pytest==8.3.3 httpx==0.27.2 && PYTHONPATH=src pytest tests`
- Planner benchmark: `PYTHONPATH=src python tests/sim/sim.py` (results in `tests/sim/RESULTS.md`).
