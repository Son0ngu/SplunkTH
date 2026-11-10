# SplunkTH

**SplunkTH is an experimental AI harness for enterprise threat hunting and detection engineering.**

**Product decision (2026-11-09):** SplunkTH is the product; the generic agent harness is the
infrastructure it runs on, and `design/GOALS.md` is superseded as product goals. See
[docs/STATUS.md](docs/STATUS.md).

**MVP (2026-11-09):** the offline product runs end-to-end — `npm run mvp:demo`
(data collection · baseline · hunt → proposal · program register). The Splunk MCP
wire is **live-verified against BOTSv1** (ping, indexes, sourcetypes, a seven-day
aggregate over 7,171,970 events, the 35,540-event ground-truth hour, and the
seven-day guard). A **live hunt is not yet possible**: four field/discovery gaps
are recorded in [docs/MVP.md](docs/MVP.md), along with the next milestone.

> ⚠️ **Status: the generic harness core AND the Splunk threat-hunting specialization are
> IMPLEMENTED and tested offline.** See [docs/IMPLEMENTATION.md](docs/IMPLEMENTATION.md) for what
> actually runs, and what is verified versus unverified.
>
> **Current milestone:** PEAK-02 DELIVERED — baseline / EDA hunting, PEAK's
> **second hunt type** (profile the estate, rank what is unusual, **no
> hypothesis**), a new engine beside the frozen pipeline.
> PEAK-01 DELIVERED — the hunt program layer
> (backlog · gap register · metrics · report), a layer **above** the frozen
> pipeline. DET-01 DELIVERED — the detection engineering pipeline (inert IR →
> compile → validate → backtest → proposal → human decision), with **no route to
> publishing** a rule. TH7 CLOSED — autonomous model orchestration (TH7A–TH7D).
> TH6C remains CLOSED — knowledge / evidence reconciliation.
> **Checkpoints:** `v0.3.0-threat-hunting-core`, `v0.4.0-det-01`.
> **Next work:** LIVE-01, LIVE-02 — see
> [docs/BACKLOG.md](docs/BACKLOG.md). Both are live verification of adapters
> that already exist and are offline-tested; neither can be closed in an
> environment with no Splunk and no NotebookLM.
> **GUARD-01** — the model-facing tool module built searches marked `ALLOW`
> without consulting `QueryGuard`, and had no tests — was found while repairing
> these docs and has been **fixed**, with the module's first tests (13 of them).
> See [docs/BACKLOG.md](docs/BACKLOG.md) for the record.
> **PERM-01 and TOOLS-01** — the §18 operation → approval mapping
> (`evidence` → ASK) was declared in prose and enforced by no rule, so
> `run_evidence_search` and `run_hunt` were allowed under **all five** profiles,
> `plan` and `deny-prompts` included; and `createThreatHuntingTools` had **no
> caller in `src/`**, which is why that and GUARD-01 stayed latent. Both are
> **fixed**: the mapping is now enforced by `requiresApproval` and pinned by 9
> tests, and the surface is registered behind `--hunt`.
> **Frozen state:** 1149/1149 offline tests across 250 suites, 0 fail, **and `npm run typecheck`
> (`tsc --noEmit`) exits 0.** The strict typecheck was run after PEAK-01 was added
> and found four errors `npm test` could never have caught — `npm test` type-strips
> rather than type-checks. All four are fixed: three unsafe
> `as HuntExecution["detection"]` casts in `tests/threat-hunting/program/gap-register.test.ts`,
> and one invented termination reason (`"budget-exhausted"`, which is not a member of
> `TerminationReason`) in `tests/threat-hunting/program/hunt-program.test.ts`.
> It was run again after PEAK-02 and exits 0 with no diagnostics — the new
> `baseline/` modules and their four test files were written against the frozen
> contracts and type-check without a single cast or widening.
> It exits 0 again after GUARD-01, whose fix touches `src/` for the first time
> since PEAK-02. The count moved 940 → 953: the thirteen tests the model-facing
> tool module had never had.
> It exits 0 after PERM-01/TOOLS-01. The count moved 953 → 969: nine tests for
> the §18 mapping and seven for the wiring, which are the first tests to drive a
> tool through the permission layer at all.
> It exits 0 after DET-01-02. The count moved 969 → 1025: the fifty-six tests
> for the reviewer call site, which are the first tests to reach §10's human edge
> from `src/` at all — before this, `recordDecision` and `buildApproved` had **no
> caller in `src/`**, and the boundary could not be crossed by anyone. The last
> of the fifty-six was added after the command was run for real: it concatenates
> the renderer's writes the way stdout does, and the other fifty-five had been
> joining them with `\n`, which re-supplied the line breaks the renderer was
> failing to emit. See
> [DET-01-02-REVIEWER-CALL-SITE.md §6.1](docs/milestones/DET-01-02-REVIEWER-CALL-SITE.md#61-what-running-it-for-real-found).
> It exits 0 again after the TW-01 time contract and the concurrency ceiling. The
> count moved 1025 → 1100 across 236 suites.
> It exits 0 again after TW-07, whose fix widens a model-facing type: the count
> moved 1100 → 1118 across 241 suites, and the new rule is asserted by holding the
> emptiness fixed and varying only what the run reported, so a regression to
> row-count reasoning fails on the case that differs.
> It exits 0 again after TW-08/D13, which found that rule too broad and the reason
> to be a **unit**: `SearchOutcome` is derived from the transport's `Results: N`
> line, and `N` counts rows, so a completed search whose single `{count: 0}`
> summary row reports zero matched events was being called unreadable. The count
> moved 1118 → 1123 across 243 suites. The rule now takes the run **and the shape**
> — an outcome cannot answer alone — and the offline provider was corrected so the
> case is reachable in test at all, which it had not been.
> **The defect family's sibling, reported alongside it, turned out not to be
> reachable** — `totalEvents > 0` with no rows cannot occur, because the live client
> never sets `totalEvents` and the provider derives it from the same rows the
> reducer sees. Measured, not assumed; recorded in `docs/BACKLOG.md` D13.
> It exits 0 again after D14, which audited that family's **reach** rather than its
> rule and found three sites the earlier passes had not searched — the backtest
> engine certified a zero the run never accounted for (its half of D13, unsplit),
> the validator accepted a `refuted` conclusion from an analyzer that had asked for
> more evidence, and the offline provider derived the raw path's outcome from the
> list *after* its own budget cap — plus the surface a **model** reads, where both
> search tools returned the counts and dropped the sentence. The count moved
> 1123 → 1129 across 245 suites. Two disclosures bound it: that audit's
> completeness-critic pass **failed on an auth error** (19 agents, 18 done), so its
> four findings were never gap-checked; and the pre-cap row count the transport
> parses and then discards is a named seam, deliberately left unbuilt.
>
> **One live environment has been verified — partially.** The Splunk MCP evidence
> adapter has now run against a real **BOTSv1** estate: `discoverIndexes`,
> `discoverSourcetypes`, `runAggregateSearch` and the whole time contract are
> green, and the ground-truth hour reproduces exactly 35,540 events. That is
> **three of the seven wire surfaces**, not the adapter. `profileFields`,
> `estimateSearch`, `runEvidenceSearch`, `lookupDetection` and the transport's
> `ping` have never touched a real server; the NotebookLM knowledge adapter and
> the DeepSeek provider have never called a real service at all; every
> reconciliation this repository has performed was between two **synthetic**
> planes; and the autonomous hunt has only ever been driven by a scripted planner
> or a fake transport. Nothing here is production-ready.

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

## The pipeline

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

Every stage is implemented and offline-tested (TH0–TH6C); the final `validation` step is
DET-01's backtest-and-proposal pipeline, which stops at a human decision. The refinement loop is
the part that distinguishes hunting from one-shot query generation: a hypothesis is iterated
against what the telemetry actually contains.

---

## Quick start

Requires **Node.js ≥ 24.2** (developed on Node 26). **Zero runtime dependencies** — TypeScript is
executed natively by Node's type stripping, so `typescript` and `@types/node` are the only
devDependencies.

```bash
npm install
npm run typecheck      # tsc --noEmit — strict, noUncheckedIndexedAccess
npm test               # 1210 offline tests, no network, no credentials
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

### Reviewing a detection proposal

`--review` is the human edge of the detection pipeline (§10). It shows a proposal, asks a person to
approve, reject or send it back for work, and records the answer — then exits. It needs an
interactive terminal, because a piped stdin is not a person deciding.

```bash
node scripts/review-demo.ts                    # build a real proposal offline → scratch/review-demo/
node src/cli/main.ts --review scratch/review-demo/proposal.json --reviewer analyst-a
```

`review-demo.ts` drives the real chain (hunt → IR → validator → plan → backtest → `buildProposal`)
over the **synthetic** estate and writes the document. It never records a decision — only
`--review` does that, and only from a typed answer. See
[DET-01-02](docs/milestones/DET-01-02-REVIEWER-CALL-SITE.md) and
[L9/L10](docs/DET-01-LIMITATIONS.md) for what the document channel does and does not prove.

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

### SplunkTH specialization

Implemented across TH0–TH6C, TH7, DET-01, PEAK-01 and PEAK-02. **Offline-tested;
the Splunk and NotebookLM integrations are not live-verified.**

| Component | Status | Responsibility |
|---|---|---|
| `ThreatInterpreter` | **working** | Parse a threat idea / PoC / CVE / TI report into testable behaviors |
| `HypothesisBuilder` | **working** | Turn behaviors into a hunt plan and hypothesis set |
| `KnowledgeProvider` | **working** | Serve curated knowledge about the environment (fake + NotebookLM adapter) |
| `TelemetryMapper` | **working** | Discover what data actually exists and how it is shaped |
| `QueryPlanner` | **working** | Map behaviors onto candidate data sources |
| `SplOptimizer` | **working** | Rewrite SPL for cost and correctness |
| `QueryGuard` | **working** | Enforce safety policy before execution — on every search, the pipeline's and the model-facing tools' alike. It was not consulted by the tool module until GUARD-01 was fixed |
| `SplunkProvider` | **working (offline)** | Execute searches and normalize results — MCP adapter not live-verified |
| `ResultReducer` | **working** | Reduce raw results before they reach the model |
| `EvidenceAnalyzer` | **working** | Decide whether evidence confirms, refutes, or is inconclusive |
| `ReconciliationEngine` | **working** | Resolve knowledge vs. live per subject; one authority, no model |
| `DetectionBuilder` | **working** | Emit a candidate detection rule |
| `DetectionValidator` | **working (offline)** | Test the rule against known-good and known-bad data (DET-01) |

Built after TH6C, each with its own document:

| Component | Status | Responsibility |
|---|---|---|
| `HuntController` + planner | **working (offline)** | Drive the pipeline one turn at a time; the model proposes, the validator disposes (TH7) |
| `DetectionCompiler` / `DetectionIR` | **working (offline)** | Compile a candidate into an inert IR — no index, no schedule, no destination |
| `BacktestEngine` + `classifyBacktest` | **working (offline)** | Run a guarded backtest in a proven-disjoint window; **four** answers, not three-plus-exception |
| `ReviewDecision` / `ApprovedDetection` | **working (offline)** | The human edge, now reached by `--review` (DET-01-02). The decision is the typed answer and nothing else; `ApprovedDetection` has no field to publish *to* |
| `HuntProgram` | **working (offline)** | The layer **above** the pipeline: backlog, gap register, metrics, report (PEAK-01) |
| `EstateProfiler` / `rankOutliers` | **working (offline)** | PEAK's second hunt type — profile the estate, rank what is unusual, **no hypothesis** (PEAK-02) |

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
| Integration | NotebookLM adapter (offline-tested) | MCP provider (offline-tested) |
| Role | tells the agent **where and how** to search | confirms **what actually exists now** |

**Design principle:**

> Knowledge tells the agent **WHERE** and **HOW** to search.
> Live Splunk evidence confirms **WHAT** actually exists **NOW**.

The agent must never assume a field, index, or sourcetype exists because documentation says so.
Documentation narrows the search space; a live query establishes ground truth.

**Implemented in TH6B/TH6C.** The two planes are never merged; where they conflict, live wins for
execution and the disagreement is recorded — the knowledge fact is retained, not overwritten. In
neither case may the model be asked which plane to trust; that policy is deterministic code
(`ReconciliationEngine`). See [docs/threat-hunting/RECONCILIATION.md](docs/threat-hunting/RECONCILIATION.md).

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
  threat-hunting/ Planning, analysis, detection, knowledge, splunk, reconciliation,
                  autonomy, program, baseline
tests/            Offline test suite (node:test), 1210 tests
scripts/          Opt-in live provider smoke test; review-demo.ts builds a real
                  proposal document offline (no live Splunk, no decision recorded)
design/           Independent harness design documents
docs/             IMPLEMENTATION.md — what actually runs
docs/milestones/  Frozen milestone checkpoints (TH6C-RECONCILIATION.md)
docs/BACKLOG.md   Not-started work — LIVE-01, LIVE-02 (TH7, DET-01, PEAK-01 and PEAK-02 delivered)
docs/FRONTEND.md  Frontend implementation guide — Minimalism + Bento Grid + Dark Mode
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
| 2 | Splunk specialization design | **complete** |
| 3 | Splunk tooling and query layer | **TH0–TH6C complete, offline-tested** |
| 4 | Threat hunting pipeline | **TH0–TH6C complete, offline-tested** |
| 5 | Autonomous hunt orchestration | **TH7A–TH7D complete, offline-tested** |
| 6 | Detection engineering pipeline | **DET-01 complete, offline-tested** — tag `v0.4.0-det-01` |
| 7 | Hunting program layer (PEAK Prepare/Act) | **PEAK-01 complete, offline-tested** |
| 8 | Baseline / EDA hunting (PEAK's second hunt type) | **PEAK-02 complete, offline-tested** |
| 9 | Live MCP verification | **partly done** — the search path is live-verified against BOTSv1 (extent, discovery, aggregation, the time contract); `profileFields`/`estimateSearch`/`runEvidenceSearch`/`lookupDetection`/`ping` are not, and LIVE-01 S0–S9 have never been executed |

Live verification is deliberately **not** marked complete for anything Splunk- or
NotebookLM-facing. The Splunk **search path** has run against BOTSv1 via
`scripts/live-splunk-smoke.ts`, and the roadmap row above says exactly how far
that reaches; the NotebookLM side has no server binary, SDK or `.mcp.json` in
this environment, so every reconciliation so far has been between two synthetic
planes.
Marking it complete would claim something that was not verified. See
[docs/BACKLOG.md](docs/BACKLOG.md).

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
