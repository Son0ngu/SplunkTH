# Design

How SplunkTH is put together, how a hunt moves through it, and why the agent
can work on an estate it has never seen. Detailed records for each subsystem
are indexed in [README.md](README.md).

## 1. System

```mermaid
flowchart TB
  subgraph Browser
    UI[Static UI<br/>HTML · CSS · ES modules]
  end
  subgraph "SplunkTH process (loopback only)"
    API[REST server<br/>token · CSP · redaction]
    JOBS[Hunt job service<br/>durable runs · checkpoints · approvals]
    CTRL[Hunt controller<br/>deterministic state machine]
    PLAN[Model planner<br/>strict decode]
    PIPE[Query pipeline<br/>mapper → optimizer → guard]
    ANA[Reducer and analyzer]
    DET[Detection builder<br/>validator · backtest]
  end
  MODEL[(Planner model<br/>DeepSeek-compatible API)]
  MCP[(Splunk MCP server)]
  SPLUNK[(Splunk)]
  KNOW[(Knowledge pack<br/>per estate)]
  DISK[(.splunkth/<br/>runs · proposals · reviews)]

  UI <-->|REST + token| API
  API --> JOBS --> CTRL
  CTRL <-->|one action per turn| PLAN <--> MODEL
  CTRL --> PIPE -->|guarded SPL| MCP --> SPLUNK
  MCP --> ANA --> CTRL
  KNOW --> CTRL
  CTRL --> DET
  JOBS <--> DISK
```

Three planes meet in the controller:

| Plane | Source | Authority |
|---|---|---|
| Evidence | Live Splunk through MCP | Decides what exists now |
| Knowledge | The estate's pack | Advisory; may be stale or absent |
| Planner | The model | Chooses the next action; decides nothing about truth |

When knowledge and evidence disagree, evidence is used for the query and the
disagreement is recorded. Neither is overwritten.

## 2. One planner turn

```mermaid
sequenceDiagram
  participant C as Controller
  participant P as Planner (model)
  participant V as Validator
  participant G as Guard
  participant S as SOC analyst
  participant M as Splunk MCP

  C->>C: build state, compute allowed actions
  C->>P: contract + state
  P-->>C: one JSON action
  C->>V: shape, then state checks
  alt refused
    V-->>C: violation
    C->>P: corrective feedback next turn
  else accepted
    C->>G: SPL built from the action's intent
    G-->>C: ALLOW / REWRITE / DENY
    C->>S: approval (plan, scope, raw evidence)
    S-->>C: decision
    C->>M: guarded search
    M-->>C: rows
    C->>C: reduce, analyze, append ledgers
  end
```

The model's output selects a branch and supplies semantic arguments. It cannot
change how a branch works: the controller switches over a closed union of seven
actions and builds every query itself.

## 3. How the agent finds its subject

Hunts differ by telemetry, so nothing in the discovery loop is specific to a
dataset. It is arithmetic over whatever the estate returns.

```mermaid
flowchart TD
  A[Interpret brief → telemetry concepts] --> B[Map concepts to live sourcetypes and fields]
  B --> C[Aggregate: count by one identity dimension<br/>sorted by count]
  C --> D[Reducer computes each entity's standing:<br/>ratio to median · share of total · largest]
  D --> E{An entity stands out?}
  E -- no --> F{More history<br/>than one window?}
  F -- yes --> G[Sweep: same aggregate,<br/>window offset one slice earlier] --> C
  F -- no --> H[Try another dimension or concept]
  H --> C
  E -- yes --> I[Drill down: aggregate narrowed to that entity,<br/>grouped by a second dimension]
  I --> J[Evidence: bounded raw sample for that entity]
  J --> K[Analyzer verdict]
```

| Mechanism | Where | What it gives the planner |
|---|---|---|
| Ordered aggregate | `planning/spl-optimizer.ts` | `stats … | sort - count`, so the head of the distribution survives the row cap |
| Entity standing | `analysis/result-reducer.ts` | `ratioToMedian`, `shareOfTotal`, `distinctValues`, `isLargest` per entity |
| Drill-down | `candidateEntityIds` on an aggregate | One entity profiled by another dimension |
| History sweep | `windowEndOffsetSeconds` | Slices older than the newest 7 days |
| Time profile | `autonomy/hunt-controller.ts`, shape `timeline` | `evidence.activityPeaks`: the days far above the median day, and the offset that reaches each |
| Estate sources | `planning/telemetry-mapper.ts` (`estateSources`) | Every live sourcetype and its populated fields, under their own names |
| Value pivot | `QueryIntent.terms`, `RUN_EVIDENCE_SEARCH.concepts` | An entity's value followed into a source whose fields are named differently |
| Linkage | `analysis/observations.ts`, controller | A value found in a second source is a measured link; stage claims rest on it |
| Finding | `CONCLUDE_HUNT.entityId`, `measurementIds`; `autonomy/hunt-summary.ts` | A conclusion names one entity and cites searches; code reads the numbers; a person decides on a proposal |
| Summary | `autonomy/hunt-summary.ts`, trace line `summary` | Searches, events, sources, period, peaks, measurements, entities, evidence, open questions |
| Source scope | `planning/threat-interpreter.ts`, `analysis/observations.ts` | An address on the wrong side of the brief's "external"/"internal" does not carry the hypothesis |
| Window facts | planner state `environment` | `searchWindowMaxSeconds`, `estateSpanSeconds` |
| Verdict reason | planner state `evidence` | Why the analyzer said what it said |

A high ratio is a lead and never a verdict: the busiest entity is often a backup
server or a NAT gateway. The verdict comes from raw evidence.

Sourcetype selection follows the same rule. A knowledge pack's `coversConcepts`
decides; without one, the mapper matches generic name segments (`process`,
`proxy`, `auth`) against whatever sourcetypes are live.

## 4. Trust boundaries

```mermaid
flowchart LR
  M[Model output<br/>untrusted] --> D[Strict decode<br/>exact keys, no repair]
  D --> V[Validator<br/>allow-list · ids · conclusion]
  V --> B[Budgets<br/>turns · searches]
  B --> G[Query guard<br/>window · index · caps]
  G --> H[Human approval]
  H --> X[Execution]
```

- **Decode** accepts exactly one JSON object with exactly the fields its action
  defines. Prose, code fences and unknown keys are refused, not repaired.
- **Validator** refuses an action outside the allow-list, an invented
  hypothesis or entity, and a conclusion the analyzer's verdict does not carry.
- **Budgets** are fixed at construction. No action can raise one.
- **Guard** refuses unbounded windows, wildcard indexes and oversized
  retrievals, and flags `join`, `map` and `transaction`.
- **Human approval** gates the plan, scope expansion and raw evidence.
- **Nothing ships.** A proposal is a file; review prints a decision.

## 5. Durable runs

```mermaid
stateDiagram-v2
  [*] --> queued
  queued --> planning
  planning --> awaiting_plan_approval
  awaiting_plan_approval --> profiling: approved
  awaiting_plan_approval --> awaiting_soc_context: revision requested
  awaiting_soc_context --> planning
  profiling --> investigating
  investigating --> awaiting_evidence_approval
  investigating --> awaiting_scope_approval
  awaiting_evidence_approval --> investigating
  awaiting_scope_approval --> investigating
  investigating --> concluding
  concluding --> awaiting_proposal_review
  concluding --> completed
  awaiting_proposal_review --> completed
  awaiting_plan_approval --> denied
  investigating --> cancelled
  investigating --> failed
```

A run is written to disk before the server answers. It survives a browser
reload and a server restart, and resumes from its checkpoint. A search whose
outcome is uncertain is never replayed automatically.

## 6. Source layout

| Path | Responsibility |
|---|---|
| `src/core/` | Agent loop, session, transcript, tool runtime |
| `src/permissions/` | Permission engine, profiles, SPL risk analysis |
| `src/providers/` | Model provider adapters |
| `src/tools/` | Built-in tools: read, write, edit, glob, grep, bash |
| `src/threat-hunting/planning/` | Interpreter, hypothesis, mapper, optimizer, guard, windows |
| `src/threat-hunting/autonomy/` | Controller, actions, validator, budgets, planner state, model planner |
| `src/threat-hunting/analysis/` | Result reducer, evidence analyzer, ledgers |
| `src/threat-hunting/knowledge/` | Knowledge providers and packs |
| `src/threat-hunting/splunk/` | Splunk provider and MCP adapter |
| `src/threat-hunting/reconciliation/` | Knowledge-versus-live reconciliation and snapshots |
| `src/threat-hunting/detection/` | Detection IR, compiler, validator, backtest, overlap |
| `src/threat-hunting/program/` | Hunting program, gap register, metrics, report |
| `src/threat-hunting/baseline/` | Estate profiler and exclusive-value outlier ranker |
| `src/threat-hunting/runtime/` | Durable job service, stores, approvals |
| `src/cli/` | CLI entry points and the REST server |
| `frontend/` | Static UI |
| `tests/support/` | Test doubles and the synthetic estate (never shipped paths) |

## 7. Interface design

Style: minimalism, bento grid, dark-first, Aurora.

| Principle | Implementation |
|---|---|
| Aurora | One blurred light layer (mint, blue, violet) drifts slowly behind the page; motion stops under `prefers-reduced-motion` |
| Glass tiles | Translucent surfaces with backdrop blur, a hairline border and a top highlight |
| Bento | 12-column grid; a row of four metric cards, then an 8 + 4 split, then full-width tables |
| Minimal colour | Mint accent, blue secondary; status is always text and shape as well as colour |
| Tokens | All colour, spacing, radius, type and motion values live in `frontend/styles/tokens.css`; the light theme overrides the same names |
| Contrast | Body and muted text meet WCAG AA on every surface in both themes |
| Responsive | 12 columns → two per row below 1120px → one column below 680px; the rail becomes a drawer with a scrim |

Layout of a typical screen:

```text
┌──────────┬──────────────────────────────────────────────────────┐
│  Rail    │  Topbar: title · search (Ctrl/⌘+K) · state · theme   │
│          ├──────────────────────────────────────────────────────┤
│ Overview │  Eyebrow · Page title · one-line purpose   [action]  │
│ Hunts    │  ┌────────┐ ┌────────┐ ┌────────┐ ┌────────┐         │
│ Decisions│  │ metric │ │ metric │ │ metric │ │ metric │         │
│ Proposals│  └────────┘ └────────┘ └────────┘ └────────┘         │
│ Program  │  ┌───────────────────────────────┐ ┌──────────────┐  │
│ Data     │  │ primary content (8)           │ │ side (4)     │  │
│ Baseline │  └───────────────────────────────┘ └──────────────┘  │
│ Status   │  ┌────────────────────────────────────────────────┐  │
│          │  │ full-width table or trace (12)                 │  │
│ [plane]  │  └────────────────────────────────────────────────┘  │
└──────────┴──────────────────────────────────────────────────────┘
```

No screen shows sample numbers. With no artifacts on disk every tile renders an
empty state that says what will appear there and how to produce it.
