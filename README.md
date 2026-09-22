# SplunkTH

**SplunkTH is an experimental AI harness for enterprise threat hunting and detection engineering.**

> ⚠️ **Status: design stage.** The generic harness is currently a **specification**, not an
> implementation. No runtime code exists yet. Everything described below as *planned* is a design
> goal, not a working feature.

---

## What this is

SplunkTH is being built in two layers:

1. **A provider-independent generic agent harness** — the agent loop, tool runtime, context
   assembly, permissions, compaction, and session state. Nothing in this layer is specific to any
   model vendor or to Splunk.
2. **A Splunk-focused threat-hunting specialization** — the domain layer that turns a threat idea
   into validated detections against real enterprise telemetry.

The split is deliberate. The generic layer has to be correct and testable on its own; the
specialization layer then plugs into it as tooling, context providers, and policy rather than as
modifications to the loop.

---

## Planned pipeline

```
Threat idea / PoC / CVE / TI
        ↓
  behavior extraction
        ↓
  enterprise knowledge lookup
        ↓
  telemetry discovery
        ↓
  query planning
        ↓
  SPL optimization
        ↓
  guarded Splunk execution
        ↓
  result reduction
        ↓
  evidence analysis
        ↓
  query refinement
        ↺ (back to query planning)
        ↓
  detection rule generation
        ↓
  validation
```

Each stage is planned work. The refinement loop is the part that distinguishes hunting from
one-shot query generation: a hypothesis is iterated against what the telemetry actually contains.

---

## Planned architecture

### Generic Harness Core

Provider-independent. No Splunk knowledge, no vendor-specific request types outside the provider
adapter.

| Component | Responsibility |
|---|---|
| `AgentLoop` | Turn state machine and transition decisions |
| `Provider` | Model transport; the only vendor-aware component |
| `SessionState` | Durable session identity and lifecycle |
| `Transcript` | Append-only conversation record |
| `ContextAssembler` | Builds the model-visible payload |
| `ToolRegistry` | Tool registration and lazy discovery |
| `ToolRuntime` | Validation, scheduling, execution, result shaping |
| `PermissionEngine` | Deterministic policy evaluation |
| `CompactionEngine` | Context reduction under a token budget |
| `EventBus` | Decouples the loop from any UI |

### Planned SplunkTH specialization

All of the following are **planned work, not implemented.**

| Component | Planned responsibility |
|---|---|
| `ThreatInterpreter` | Parse a threat idea / PoC / CVE / TI report into testable behaviors |
| `HuntPlanner` | Turn behaviors into a hunt plan and hypothesis set |
| `EnterpriseKnowledgeProvider` | Serve curated knowledge about the environment |
| `TelemetryProfiler` | Discover what data actually exists and how it is shaped |
| `QueryPlanner` | Map behaviors onto candidate data sources |
| `SPLOptimizer` | Rewrite SPL for cost and correctness |
| `QueryGuard` | Enforce safety policy on every search before execution |
| `SplunkAdapter` | Execute searches and normalize results |
| `ResultReducer` | Reduce raw results before they reach the model |
| `EvidenceAnalyzer` | Decide whether evidence confirms, refutes, or is inconclusive |
| `DetectionBuilder` | Emit a candidate detection rule |
| `DetectionValidator` | Test the rule against known-good and known-bad data |

### Runtime flow (generic harness)

One turn of the loop — **design only, not implemented**:

```mermaid
flowchart TD
    CLI --> AL[AgentLoop]
    AL --> CA[ContextAssembler]
    CA --> P[Provider]
    P -->|stream events| AL

    AL -->|tool_use| TR[ToolRuntime]
    TR --> PC[PermissionCoordinator]
    PC --> HC[HardConstraints]
    PC --> PE[PermissionEngine]
    PC -->|ALLOW| TE[Tool execute]
    PC -->|DENY| RES[ToolResult]
    TE --> RES

    RES --> TX[Transcript]
    TX --> AL

    AL -->|no tool_use| DONE[Completion]
```

`Provider` is the **only vendor-aware component**. DeepSeek is the first adapter; another
provider plugs in by implementing the same interface, without touching `AgentLoop`.

Three things the shape makes explicit:

- **`Permission` is not a peer of `ToolRuntime`.** `ToolRuntime` invokes
  `PermissionCoordinator`, which consults `HardConstraints` (never overridable) and the
  `PermissionEngine` (pure policy, no I/O).
- **Both `ALLOW` and `DENY` produce a `ToolResult`.** A denied tool still yields a result with
  `isError: true`, so every `tool_use` is answered — the model is never left with a dangling
  call. (A tool that crashes is likewise synthesized into a result.)
- **The return path runs through the `Transcript`**, not straight back into the provider.
  `ContextAssembler` rebuilds the model-visible payload at the top of the next turn, which is
  why the `AgentLoop → ContextAssembler` edge is traversed on every iteration.

Control paths are kept out of the diagram above so it stays the primary path:

```mermaid
flowchart LR
    AL[AgentLoop] -->|normal| P[Provider]
    AL -->|context pressure| CE[CompactionEngine]
    CE --> AL
    AL -->|provider error| RP[Retry / fallback policy]
    RP --> AL
```

These are side paths, not part of the core loop. `CompactionEngine` reduces the transcript when
the context budget is approached; provider errors are classified into retry or abort rather than
ending the turn outright.

---

## Knowledge Plane vs Evidence Plane

A central design separation. These two are **not** the same source of truth, and conflating them
is the failure mode this architecture is built to avoid.

| | **Knowledge Plane** | **Evidence Plane** |
|---|---|---|
| Content | human-curated enterprise knowledge | live Splunk data |
| Examples | environment docs, data onboarding notes, known-good baselines, team conventions | actual field values, actual sourcetypes, actual event shapes |
| Freshness | curated, changes slowly | changes continuously |
| Integration | future NotebookLM / MCP integration | direct search execution |
| Role | tells the agent **where and how** to search | confirms **what actually exists now** |

**Design principle:**

> Knowledge tells the agent **WHERE** and **HOW** to search.
> Live Splunk evidence confirms **WHAT** actually exists **NOW**.

The agent must never assume a field, index, or sourcetype exists because documentation says so.
Documentation narrows the search space; a live query establishes ground truth.

*Not implemented yet.*

---

## Splunk safety principles

Design goals for the future query layer — **not** current implementation claims:

- **No unrestricted `index=*` searches by default.** Broad searches are a deliberate, explicit act.
- **Prefer scoped indexes and sourcetypes.** Narrow first; widen only with justification.
- **Prefer aggregation before raw-event retrieval.** Compute in Splunk, not in the model context.
- **Prefer `tstats` when an appropriate accelerated data model exists.**
- **Avoid `transaction` unless explicitly justified.** It is expensive and rarely necessary.
- **Bound time ranges.** Every search has an explicit, bounded window.
- **Bound returned rows.** No unbounded result sets.
- **Reduce results before sending them to the model.** The model sees a reduction, not a dump.
- **Distinguish hunting SPL from production alert SPL.** They have different cost, precision, and
  lifecycle requirements; a hunt query is not automatically a detection.

---

## Repository layout

```
design/         Independent harness design documents
```

The design documents describe the generic harness layer: goals, architecture, message model,
agent loop, provider contract, tool contract, and the permission subsystem.

---

## Roadmap

| Phase | Scope | Status |
|---|---|---|
| 0 | Generic harness design | in progress |
| 1 | Generic harness implementation | not started |
| 2 | Splunk specialization design | not started |
| 3 | Splunk tooling and query layer | not started |
| 4 | Threat hunting pipeline | not started |

---

## License

MIT — see [LICENSE](LICENSE).
