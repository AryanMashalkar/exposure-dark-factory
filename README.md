# Exposure dark factory

**Team:** AryanMashalkar. **Track:** Exposure.

Four Claude Code seats in one Band Desktop room (`exposure-v3`), Architect, Builder, Verifier and Gate, built all four stages from one launch message. Gate accepted 4 of 4 stages with 0 rejections. A second human message resumed the run after a model usage limit reset.

| Result | Value |
|---|---|
| Stages accepted by Gate | 4 of 4, 0 rejections |
| Human messages | 2 (launch, and a resume after a usage limit) |
| Spend | $31.21 equivalent, as shown by Band Desktop |
| Rule 3/4 oracle errors | 0 in every stage |

## How to read this repository

| Path | What it is |
|---|---|
| `FACTORY.md` | Seats, setup, design choices and costs, how bad work is caught, limitations |
| `mandates/` | One file per seat |
| `room.json` | The full Band room export |
| `usage.json` | Tokens per model for the four seat sessions, from `harness usage` |
| `stage-1/` to `stage-4/` | One complete service per stage, each with `Dockerfile`, `RUN.md` and `docs/CHECK_REPORT.md` |

## Run a stage

From the stage folder (stage 4 shown):

```sh
docker build -t exposure-stage4 . && docker run --rm -p 8080:8080 -e PORT=8080 -v exposure-data:/data exposure-stage4
```

`http://localhost:8080/health` returns `{"status":"ok"}` when ready. From stage 2 on, the dashboard is at `http://localhost:8080/dashboard` and asks for the ops token. See each `RUN.md` for details.
