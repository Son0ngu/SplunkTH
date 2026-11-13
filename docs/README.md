# Documentation index

Start with the current documents. The rest are design records written while
each subsystem was built; they explain why a decision was made and may describe
an earlier state of the code. Where a record and a current document disagree,
the current document and the code are right.

## Current

| Document | Contents |
|---|---|
| [USAGE.md](USAGE.md) | Every feature and how to use it |
| [DESIGN.md](DESIGN.md) | Architecture, hunt loop, verdict and finding, trust boundaries, accounts, data, interface |
| [ROADMAP.md](ROADMAP.md) | Measured state, known limits, next steps |
| [TH8-PLAN.md](TH8-PLAN.md) | The plan and status of the TH8 round: measuring, whitelist, ledger, lessons, console (Vietnamese) |
| [HUONG-PHAT-TRIEN.md](HUONG-PHAT-TRIEN.md) | Long-term platform plan (Vietnamese): threat intelligence, SOC Tier 1/2 monitoring, on-prem AI, access control, ChatOps; architecture and diagrams |
| [spec/README.md](spec/README.md) | Implementation spec: 38 task cards with signatures, REST contract, PostgreSQL schema and test lists; [spec/HUONG-DAN.md](spec/HUONG-DAN.md) is the owner's guide (Vietnamese) |
| [diagrams/](diagrams/) | Rendered architecture diagrams (PNG, SVG, editable HTML) |
| [FRONTEND.md](FRONTEND.md) | Console contract |
| [../eval/scenarios/README.md](../eval/scenarios/README.md) | Evaluation scenarios and how they are scored |
| [MVP.md](MVP.md) | Acceptance criteria |

## Threat hunting records

| Document | Subject |
|---|---|
| [threat-hunting/ARCHITECTURE.md](threat-hunting/ARCHITECTURE.md) | Planes and pipeline |
| [threat-hunting/AUTONOMOUS-HUNTING.md](threat-hunting/AUTONOMOUS-HUNTING.md) | The autonomous loop |
| [threat-hunting/HUNT-CONTROLLER.md](threat-hunting/HUNT-CONTROLLER.md) | Controller state machine |
| [threat-hunting/PLANNER-PROTOCOL.md](threat-hunting/PLANNER-PROTOCOL.md) | The closed action protocol |
| [threat-hunting/MODEL-PLANNER.md](threat-hunting/MODEL-PLANNER.md) | Model planner boundary |
| [threat-hunting/QUERY-PIPELINE.md](threat-hunting/QUERY-PIPELINE.md) | Mapper, optimizer, guard |
| [threat-hunting/EVIDENCE-PLANE.md](threat-hunting/EVIDENCE-PLANE.md) | Live evidence |
| [threat-hunting/KNOWLEDGE-PLANE.md](threat-hunting/KNOWLEDGE-PLANE.md) | Knowledge providers |
| [threat-hunting/RECONCILIATION.md](threat-hunting/RECONCILIATION.md) | Knowledge versus live |
| [threat-hunting/ENVIRONMENT-SNAPSHOT.md](threat-hunting/ENVIRONMENT-SNAPSHOT.md) | Snapshots |
| [threat-hunting/MCP-ADAPTER.md](threat-hunting/MCP-ADAPTER.md) | Splunk MCP adapter |
| [threat-hunting/NOTEBOOKLM-ADAPTER.md](threat-hunting/NOTEBOOKLM-ADAPTER.md) | NotebookLM knowledge adapter |
| [threat-hunting/BASELINE-HUNT.md](threat-hunting/BASELINE-HUNT.md) | Baseline profiling |
| [threat-hunting/HUNT-PROGRAM.md](threat-hunting/HUNT-PROGRAM.md) | Hunting program |
| [threat-hunting/GAP-REGISTER.md](threat-hunting/GAP-REGISTER.md) | Gap register |
| [threat-hunting/SAFETY.md](threat-hunting/SAFETY.md) | Safety properties |
| [threat-hunting/FINAL-REPORT.md](threat-hunting/FINAL-REPORT.md) | Milestone report |

## Detection records

[DETECTION-ARCHITECTURE.md](DETECTION-ARCHITECTURE.md) ·
[DETECTION-COMPILER-DESIGN.md](DETECTION-COMPILER-DESIGN.md) ·
[DETECTION-COMPILER-REVIEW.md](DETECTION-COMPILER-REVIEW.md) ·
[DET-01-IMPLEMENTATION.md](DET-01-IMPLEMENTATION.md) ·
[DET-01-LIMITATIONS.md](DET-01-LIMITATIONS.md)

## Runtime and planning records

[SOC-HUNT-IMPLEMENTATION-PLAN.md](SOC-HUNT-IMPLEMENTATION-PLAN.md) ·
[IMPLEMENTATION.md](IMPLEMENTATION.md) · [STATUS.md](STATUS.md) ·
[BACKLOG.md](BACKLOG.md) · [LIVE-01-PLAN.md](LIVE-01-PLAN.md) ·
[LIVE-01-LIVE-READINESS.md](LIVE-01-LIVE-READINESS.md) ·
[LIVE-01-PROFILE-FEASIBILITY.md](LIVE-01-PROFILE-FEASIBILITY.md) ·
[LIVE-01-RUNTIME-DECISION.md](LIVE-01-RUNTIME-DECISION.md)

## Agent core records

In [`../design/`](../design/): GOALS, ARCHITECTURE, AGENT-LOOP, MESSAGE-MODEL,
PROVIDER, TOOLS, PERMISSIONS.
