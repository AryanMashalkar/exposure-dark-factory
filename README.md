<p align="center"><img src="docs/banner.png" alt="Exposure Dark Factory: 4 agents, 4 stages, 1 launch" width="100%"></p>

<p align="center">
<a href="https://youtu.be/GscBoJ00re8"><b>▶ Watch the video</b></a> &nbsp;·&nbsp;
<a href="docs/presentation.pdf"><b>Slides (PDF)</b></a> &nbsp;·&nbsp;
<a href="FACTORY.md"><b>FACTORY.md</b></a> &nbsp;·&nbsp;
<a href="room.json"><b>Room log</b></a>
</p>

**Team:** AryanMashalkar. **Track:** Exposure.

Four Claude Code seats in one Band Desktop room (`exposure-v3`) built a service that tracks which deployments run vulnerable packages and plans what to patch each day. All four stages came from one launch message. A second human message resumed the run after a model usage limit reset.

## At a glance

| Stages accepted | Gate rejections | Human messages | Wall clock | Spend (Band Desktop) | Rule 3/4 oracle errors |
|:---:|:---:|:---:|:---:|:---:|:---:|
| **4 / 4** | **0** | **2** | **about 4 h 25 min** | **$31.21** | **0** |

## The factory

```mermaid
flowchart LR
    H([Human: one dispatch]) --> A[Architect<br/>contracts and rulings]
    A -->|contracts + full spec| B[Builder<br/>code and tests]
    A -->|same spec| V[Verifier<br/>blind suite first]
    B -->|commit| V
    V -->|CHECK_REPORT.md| G{Gate<br/>fresh clone + harness}
    G -->|accept: freeze the stage| A
    G -.->|reject: back with evidence| B
```

| Seat | Model | Effort | Owns |
|---|---|---|---|
| [Architect](mandates/architect.md) | `claude-sonnet-5-5` | medium | contracts, rulings, order of work |
| [Builder](mandates/builder.md) | `claude-sonnet-5-5` | medium | service code and tests |
| [Verifier](mandates/verifier.md) | `claude-sonnet-5-5` | medium | blind suite, oracles, check report |
| [Gate](mandates/gate.md) | `claude-haiku-5-5` | low | the accept or reject verdict |

## In the room

| A spec handoff | The final verdict |
|:---:|:---:|
| <img src="docs/room-handoff.png" alt="Architect hands the stage 1 spec to Verifier" width="100%"> | <img src="docs/room-verdict.png" alt="Verifier reports and Gate accepts stage 4" width="100%"> |

### Catches that changed the work
- **Verifier audited itself (Stage 1):** all 5 failing tests in its first run were defects in its own suite. It fixed them and said so.
- **The builder's data beat the contract (Stage 1):** the contract's "newest version" tie-break lost to the baseline, and Architect accepted the change as Decision D13.
- **A stronger number that broke a rule (Stage 2):** Verifier's alternative planner left slots empty, which Rule 4 forbids. Architect ruled it out.
- **A defect withdrawn, a real gap fixed (Stage 3):** Builder showed the flagged plan was already full. Verifier fixed its oracle, and Builder still added the missing zero-cost upgrades.

## The product

Screenshots of the stage 4 dashboard with sample data.

<img src="docs/dashboard.png" alt="Operations dashboard" width="100%">

<details><summary>Filtered by ecosystem</summary>
<img src="docs/dashboard-filtered.png" alt="Dashboard filtered to one ecosystem" width="100%">
</details>

## Test results

Final run in each stage's check report.

| Stage | Own suite | Regressions | Browser dashboard | Report |
|:---:|:---:|---|:---:|---|
| 1 | 25/25 | - | - | [report](stage-1/docs/CHECK_REPORT.md) |
| 2 | 13/13 | Stage 1: 25/25 | 4/4 | [report](stage-2/docs/CHECK_REPORT.md) |
| 3 | 12/12 | Stage 2: 13/13, Stage 1: 25/25 | 4/4 | [report](stage-3/docs/CHECK_REPORT.md) |
| 4 | 15/15 | Stage 3: 12/12, Stage 2: 13/13, Stage 1: 25/25 | 4/4 | [report](stage-4/docs/CHECK_REPORT.md) |

### Planner benchmark (total loss over 12 seeds, lower is better)

| Stage | Baseline | This service | Lower than baseline |
|:---:|---:|---:|:---:|
| 1 | 202,209,095 | 200,128,300 | 1.03% |
| 2 | 172,013,730 | 170,770,435 | 0.72% |
| 3 | 51,249,325 | 50,955,450 | 0.57% |
| 4 | 52,461,340 | 52,250,770 | 0.40% |

The margins are small, and the service was worse than the baseline on 1 or 2 of the 12 seeds. Each stage uses its own simulator, so totals are not comparable across stages.

### HTTP latency

| Stage | Requests | p50 | p99 | max |
|:---:|---:|---:|---:|---:|
| 1 | 7,423 | 14.1 ms | 41.7 ms | 62.0 ms |
| 2 | 2,854 | 2.3 ms | 56.3 ms | 66.5 ms |
| 3 | 7,208 | 3.5 ms | 38.0 ms | 149.9 ms |
| 4 | 9,951 | 2.7 ms | 38.1 ms | 440.8 ms |

## Related work

Outside work that supports the same design choices. It is not evidence about this run.

| Source | What it reports | Where this factory does it |
|---|---|---|
| [AgentCoder, Huang et al., 2023](https://arxiv.org/abs/2312.13010) | A test-designer agent that writes tests without seeing the code, in a multi-agent setup that outperforms single-agent baselines | Verifier commits its suite before reading the source |
| [Why Do Multi-Agent LLM Systems Fail?, Cemri et al., 2025](https://arxiv.org/abs/2503.13657) | Task verification is one of three main categories of multi-agent failure | Verifier and Gate are separate seats |
| [Harness design for long-running apps, Anthropic](https://www.anthropic.com/engineering/harness-design-long-running-apps) | A separate, sceptical evaluator is easier to tune than self-critique | Builder never accepts its own work |
| [StrongDM's software factory, Simon Willison, 2026](https://simonwillison.net/2026/Feb/7/software-factory/) | Test scenarios kept away from the coding agents, like a holdout set | Builder cannot edit `verify/` |

## Run it

From a stage folder (stage 4 shown):

```sh
docker build -t exposure-stage4 . && docker run --rm -p 8080:8080 -e PORT=8080 -v exposure-data:/data exposure-stage4
```

`http://localhost:8080/health` returns `{"status":"ok"}` when ready. From stage 2 on, the dashboard is at `http://localhost:8080/dashboard` and asks for the ops token. See each `RUN.md`.

## Known limitations

Gate reran Verifier's full suite only on Stage 1. One Stage 3 restart test failed once in 4 full runs. Restart at maximum volume takes about 30 s. The full list is in [FACTORY.md](FACTORY.md#7-known-limitations).

## Repository map

| Path | What it is |
|---|---|
| `FACTORY.md` | Setup, design choices and costs, audit trail, limitations |
| `mandates/` | One file per seat |
| `room.json` | The full Band room export |
| `usage.json` | Tokens per model for the four seat sessions |
| `stage-1/` to `stage-4/` | One complete service per stage |
| `docs/` | Images and slides for this page |
