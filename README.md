# SplunkTH

**SplunkTH is an experimental AI harness for enterprise threat hunting and detection engineering.**

> ⚠️ **Status: the generic harness core is IMPLEMENTED and tested offline.**
> The Splunk threat-hunting specialization below is **still design-stage** — no Splunk domain code
> exists in this repository. See [docs/IMPLEMENTATION.md](docs/IMPLEMENTATION.md) for what actually
> runs, and what is verified versus unverified.
>
> **Runtime-verified:** the agent loop, tool runtime, permission subsystem, fake provider, and a
> deterministic multi-turn lifecycle — 67 offline tests, strict typecheck clean.
> **Not verified:** live DeepSeek connectivity (no credential was available; the adapter is written
> against the documented API contract and covered offline, but has never called the real service).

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

## Quick start

Requires **Node.js ≥ 23.6** (developed on Node 26). **Zero runtime dependencies** — TypeScript is
executed natively by Node's type stripping, so `typescript` and `@types/node` are the only
devDependencies.

```bash
npm install
npm run typecheck      # tsc --noEmit — strict, noUncheckedIndexedAccess
npm test               # 67 offline tests, no network, no credentials
npm start              # the CLI
```

The CLI needs a DeepSeek key for real use:

```bash
cp .env.example .env   # then fill in DEEPSEEK_API_KEY
export DEEPSEEK_API_KEY=...
node src/cli/main.ts --profile ask "explain what src/ does"
```

It also runs fully offline against the scripted provider, which is how the test suite works:

```bash
node src/cli/main.ts --provider fake --prompt "hello"
```

Permission postures (`--profile`): `ask`, `allow-edits`, `plan`, `deny-prompts`, `trusted`. All
five still **deny any write outside the workspace root** — that boundary is a hard constraint and
no profile, approval, or remembered rule can override it.

---

## What is implemented

The generic harness core (milestones M0–M3, plus an unverified M4 adapter):

| Component | Status | Notes |
|---|---|---|
| `AgentLoop` | **working** | turns, retries, six transitions, usage accumulation |
| `Provider` (interface) | **working** | the only vendor-aware seam |
| `FakeProvider` | **working** | first-class, drives the whole offline suite |
| `DeepSeekProvider` | **implemented, not live-verified** | written against the documented API contract |
| `SessionManager` / `SessionState` | **working** | owns the transcript commit point |
| `Transcript` | **working** | append-only, monotonic `seq` |
| `ContextAssembler` | **working, partial** | see gaps in IMPLEMENTATION.md |
| `ToolRegistry` | **working** | refuses to register a tool without a permission adapter |
| `ToolRuntime` | **working** | batching, barriers, one result per call, always |
| `PermissionEngine` | **working** | pure — no `node:fs`, enforced by test |
| `PermissionCoordinator` | **working** | the only I/O in the permission path |
| `CompactionEngine` | **not implemented** | deliberately deferred |
| `EventBus` | **working** | the CLI subscribes; the loop never prints |

Tools: `Read`, `Write`, `Edit`, `Glob`, `Grep`, `Bash`.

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

One turn of the loop — **this is the implemented path**:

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

**Implementation note:** the retry half of that diagram is live — a provider error is classified
into five retry causes with a bounded budget. The `CompactionEngine` half is **not implemented**;
`CONTEXT_TOO_LONG` is recognized as a compaction signal, but no compaction path exists yet.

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
src/
  types/          Shared type definitions (no behaviour beyond small pure helpers)
  core/           AgentLoop, SessionManager, Transcript, ToolRuntime, ContextAssembler
  permissions/    PermissionEngine (pure), coordinator, profiles, constraints, approval
  providers/      Provider adapters — fake, deepseek, and the selection factory
  tools/          Read, Write, Edit, Glob, Grep, Bash
  cli/            The only terminal-facing code
  util/           glob, walk, secret redaction
tests/            Offline test suite (node:test), 67 tests
scripts/          Opt-in live provider smoke test
design/           Independent harness design documents
docs/             IMPLEMENTATION.md — what actually runs
```

`design/` documents describe the generic harness layer: goals, architecture, message model, agent
loop, provider contract, tool contract, and the permission subsystem. `docs/IMPLEMENTATION.md`
records what was built against them, including every place the implementation had to depart from
the design and why.

---

## Roadmap

| Phase | Scope | Status |
|---|---|---|
| 0 | Generic harness design | **complete** |
| 1 | Generic harness implementation | **M0–M3 complete; M4 implemented, not live-verified** |
| 2 | Splunk specialization design | not started |
| 3 | Splunk tooling and query layer | not started |
| 4 | Threat hunting pipeline | not started |

M4 is deliberately **not** marked complete. The DeepSeek adapter is covered by 13 offline tests
that assert the request body, the SSE reassembly of fragmented tool calls, the error mapping, and
key hygiene — but it has never called the live API, because no credential was available. Marking it
complete would claim something that was not verified. To close it:

```bash
DEEPSEEK_API_KEY=... npm run live:deepseek
```

---

## License

MIT — see [LICENSE](LICENSE).
