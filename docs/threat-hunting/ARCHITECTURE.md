# Threat hunting — architecture

This is the Splunk threat-hunting specialization beside the generic harness
core. The domain pipeline and its closed planner protocol are implemented, and
the project has both deterministic fake providers for tests and live DeepSeek /
Splunk MCP adapters for production runs.

The test suite remains offline and carries no enterprise credentials or data.
Production behavior is live-only: missing Splunk MCP, index allowlist or model
configuration is refused rather than replaced with a fixture.

> **Integration status (2026-11-11).** The web path is now owned by
> `HuntJobService` and durable Run/Event/Approval/Checkpoint stores. Accepted
> controller searches pass through `ThreatHuntActionExecutor → ToolRuntime →
> PermissionCoordinator`; raw evidence and scope expansion pause on an immutable,
> digest-bound SOC decision. See `../SOC-HUNT-IMPLEMENTATION-PLAN.md` for the
> implementation record and remaining hardening work.

**Scope.** This document describes the **hypothesis-driven** hunt — the pipeline
from a threat input to a `DetectionCandidate` — and the layers built around it:
reconciliation (TH6B/TH6C), the autonomous driver (TH7A–TH7D), the hunting
program (PEAK-01) and the baseline engine (PEAK-02). PEAK's second hunt type
does *not* run through the pipeline diagrammed below, and the Layers section
says why.

---

## SOC-supervised runtime

The domain pipeline below remains intact. The change is around it: durable job
state above the controller and a shared permission/tool boundary below every
accepted action.

```mermaid
flowchart LR
    SOC["SOC analyst"] <--> UI["Hunts + Decision queue"]
    UI <--> API["Loopback API"]
    API --> JOB["HuntJobService"]
    JOB <--> STORE["Run / Event / Approval / Checkpoint stores"]
    JOB --> SESSION["SessionKernel"]
    SESSION --> CTRL["HuntController\nclosed actions"]
    CTRL <--> MODEL["DeepSeek planner adapter"]
    CTRL --> EXEC["ThreatHuntActionExecutor"]
    EXEC --> TOOLS["Typed threat-hunting tools"]
    TOOLS --> PERM["ToolRuntime + PermissionCoordinator"]
    PERM --> PIPE["QueryPlanner → Optimizer → QueryGuard"]
    PIPE --> MCP["Splunk MCP"]
```

The model proposes intent. Deterministic code validates and composes. Permission
policy decides whether authority is automatic, refused or requires SOC. The
query guard judges the final SPL. Splunk MCP is the only live evidence transport.

### Run lifecycle

```mermaid
stateDiagram-v2
    [*] --> queued
    queued --> planning
    planning --> awaiting_plan_approval
    awaiting_plan_approval --> profiling: approve
    awaiting_plan_approval --> planning: revise
    awaiting_plan_approval --> denied: reject
    profiling --> investigating
    investigating --> awaiting_evidence_approval: raw evidence
    awaiting_evidence_approval --> investigating: approve / deny and replan
    investigating --> awaiting_scope_approval: index expansion
    awaiting_scope_approval --> investigating: approve / deny and replan
    investigating --> awaiting_soc_context: operational ambiguity
    awaiting_soc_context --> investigating: context supplied
    investigating --> concluding
    concluding --> awaiting_proposal_review: candidate exists
    concluding --> completed: no candidate
    awaiting_proposal_review --> completed: review recorded separately
```

`awaiting_*` states are durable, normal states. Navigation or a disconnected
HTTP response does not cancel a run. Only an explicit cancellation changes it
to `cancelled`.

### Human authority points

| Operation | Default |
|---|---|
| knowledge, metadata and field profile | allow |
| aggregate search within an approved plan scope | allow |
| raw evidence search | ask SOC with exact guarded SPL |
| scope expansion | ask SOC and supersede the old plan approval |
| ambiguous operational assumption | request SOC context |
| proposal accept/reject | separate immutable human review |
| publish, deploy, schedule or enable | deny / capability absent |

The approval is bound to a digest of validated input, derived permission facts,
guarded SPL, scope and budget. A changed query cannot inherit an old approval.

---

## The loop this exists to close

```
threat input (idea | poc | cve | threat-intelligence | existing-rule)
  ↓  ThreatInterpreter                       §5   behaviour, never SPL
ThreatBehavior
  ↓  HypothesisBuilder                       §6
HuntingHypothesis  ──────────────────────────────┐
  ↓  KnowledgeProvider.lookupTelemetry            │  knowledge plane
TelemetryMapping  ←  TelemetryMapper  ←  SplunkProvider  §11  │  (advisory)
  ↓                                        (live profile)     │
QueryIntent                               §12              │
  ↓  SplOptimizer                         §14              │
SPLCandidate                                              │
  ↓  QueryGuard                           §16              │  evidence plane
ALLOW | REWRITE_REQUIRED | DENY                           │  (authoritative)
  ↓  SplunkProvider.runSearch             §8
ReducedEvidence  ←  ResultReducer         §19
  ↓  EvidenceAnalyzer                     §21
HypothesisAssessment  ──→ back to QueryIntent (refine)  ──┘
  ↓  DetectionBuilder                     §23
DetectionCandidate                        §22
```

## Layers, and what each one may not do

```
HuntOrchestrator (hunt-orchestrator.ts)   ← drives the pipeline end to end,
                                            for one hunt
  ↓
planning/    threat-interpreter · hypothesis-builder · telemetry-mapper
             query-planner · spl-optimizer · query-guard
  ↓
analysis/    result-reducer · evidence-ledger · evidence-analyzer
  ↓
detection/   overlap-analyzer · detection-builder
  ↓
knowledge/   KnowledgeProvider + static/unavailable/test adapters
splunk/      SplunkProvider + MCP/test adapters + synthetic environment
tools/       register-threat-hunting-tools   ← typed generic CLI capabilities
runtime/     action-executor · job-service · durable stores
             mandatory authorization and lifecycle surface for SOC Agent Hunt
```

The rule that makes the diagram mean something: **a layer may only call the
layer below it, and only through the contract.** The orchestrator never builds
SPL. The planner never executes a search. The analyzer never produces SPL — it
produces a `QueryIntent` and hands it back to the planner (§21). The detection
builder never reuses the hunt query (§23).

### Beside and above the pipeline

These are not rungs on the ladder above; each one is a peer, and the arrow
between them and the pipeline points one way.

```
reconciliation/   engine · ledger · snapshot · types
                  The knowledge-vs-live verdict for one hunt, resolved by
                  deterministic code and frozen into an immutable snapshot.
                  Never merged with either plane, and the model is never asked
                  which to trust.                    §10  (TH6B / TH6C)
                  → RECONCILIATION.md · ENVIRONMENT-SNAPSHOT.md

autonomy/         actions · action-validator · allowed-actions · budget
                  concept-selection · planner · planner-state
                  planner-ledger · hunt-controller · model/
                  The state machine that drives the pipeline one turn at a
                  time. The model proposes an action; the validator and the
                  allowed-actions matrix decide whether it is admissible.
                  The model never expands its own action set.
                                                          (TH7A–TH7D)

program/          gap-register · hunt-program · hunt-report · metrics · store
                  The layer ABOVE the pipeline, from PEAK's Prepare and Act
                  phases: the backlog, the gap register, derived metrics and
                  the stakeholder report. It reads `HuntResult` and
                  `HuntOutcome` through their contracts and cannot build a
                  query — enforced by source scan, not by convention.
                                                          (PEAK-01)
                  → HUNT-PROGRAM.md

baseline/         types · outlier-ranker · estate-profiler
                  PEAK's SECOND hunt type. It starts from NO threat and NO
                  hypothesis: profile the estate, rank which entities depart
                  from it, and emit LEADS. It is a peer of the pipeline rather
                  than a rung on it, because the ranking needs the per-entity
                  cross-tab that `ResultReducer` flattens away — and because a
                  ranker that read volume would file a finding about the
                  domain controller on every threat.
                                                          (PEAK-02)
                  → BASELINE-HUNT.md
```

The two hunt types meet at exactly one edge:
`BaselineOutlier → HuntProgram.proposeFromOutlier() → HuntBacklogItem`. A
baseline run produces **context**; it becomes evidence only when someone states
a hypothesis that could be refuted — which is the item's `hypothesisToTest`, and
it is deliberately the *expected-explanation* one rather than *"this is bad"*.
PEAK's third hunt type, Model-Assisted Threat Hunts, is implemented as the
SOC-supervised `HuntJobService → HuntController → ThreatHuntActionExecutor`
path documented above; it does not bypass the hypothesis-driven pipeline.

---

## The two planes

The single most important structural decision in this specialization.

| | Knowledge plane (§7) | Evidence plane (§8) |
|---|---|---|
| Answers | WHERE could this be? HOW do others search it? | WHAT exists in this enterprise, right now? |
| Source | runbooks, data dictionaries, saved searches, NotebookLM | live Splunk profile and search results |
| Trust | advisory | authoritative for execution |
| Type | `knowledge` provenance | `live-splunk` provenance |
| Failure | stale, confidently wrong, silent | unavailable, partial, slow |
| If wrong | a query misses or mis-filters | a conclusion is unsupported |

They are **never merged**. §2's constraint — "Never merge the two concepts into
one untyped RAG blob" — is enforced by the type system rather than by discipline:
`Provenance.source` distinguishes `knowledge` from `live-splunk`, and every
artifact that consumes both (`TelemetryMapping`, `TelemetryMappingResult`) carries
a `Disagreement[]` alongside the value it chose.

When they conflict, **live wins for execution and the disagreement is recorded**.
The knowledge fact is not overwritten and not deleted (§10). That is what makes
`our runbook is stale about parent_process_name` a sentence the system can say —
a finding about the enterprise's documentation, not just about one query.

The synthetic environment plants two disagreements on purpose so this path is
testable rather than theoretical:

- `parent_process_name` — documented at confidence 0.9, observed at 12% coverage
  on `acme:process`. The field EXISTS, so an existence check passes and only a
  COVERAGE check catches it. This is the §10 `mismatch` case.
- `signature_status` — documented, does not exist at all. The §10 `absent` case.

---

## Why an intent precedes a query

`QueryIntent` (§12) is required before any SPL is written, and it carries
`concept: string` — the telemetry concept the query observes.

That field is not decoration. It is the fix for a real defect found during this
build: the analyzer was able to claim a hypothesis was *supported* by evidence
drawn from a concept that could not carry the behaviour. A file-creation query
cannot evidence a payload download, but both return rows, and without a concept
binding there was nothing to compare. `concept` is what the analyzer checks
before it attributes a finding.

- The **planner** chooses the cheapest sufficient stage (§13): DISCOVERY →
  AGGREGATION → CANDIDATE → EVIDENCE → VALIDATION, one step at a time, never
  skipping to a raw dump.
- The **optimizer** decides whether `tstats` is admissible, which requires all
  four of: the concept is eligible, the mapping names a data model, the model is
  known to the environment, and the model is accelerated *and* exposes every
  required field. Anything less falls back to a raw search. §14's "do NOT blindly
  rewrite every query to tstats" is enforced by those four gates, not by a
  comment.
- The **budget** (§15) is a hard runtime boundary. The model does not get to
  override it — `QueryBudget` is passed to the orchestrator at construction, not
  supplied per query.

---

## Where the guard sits

`QueryGuard.evaluate` returns `ALLOW | REWRITE_REQUIRED | DENY` (§16). It is a
pure function over a candidate plus the environment, and it **exists outside the
LLM**. The prompt is never trusted to produce efficient SPL.

`GuardedSearch` — the only search input type `SplunkProvider` accepts — carries a
`guardStatus` of `"ALLOW" | "REWRITE_REQUIRED"`, and `"DENY"` is deliberately
unrepresentable, so a refused query cannot be *expressed* as an executable search.
The design intent is that every constructor of one obtained that status from a real
`QueryGuard.evaluate` call.

**This section previously claimed `HuntOrchestrator.execute` was the only such
constructor. That was true at TH6C and is not true now.** There are five call
sites, and they are not equivalent:

| Call site | Where the `guardStatus` comes from |
|---|---|
| `hunt-orchestrator.ts` | `QueryGuard.evaluate` — throws on `DENY` rather than passing it through |
| `autonomy/hunt-controller.ts` | `QueryGuard.evaluate`; a `DENY` ends the action unexecuted |
| `baseline/estate-profiler.ts` | `QueryGuard.evaluate` |
| `splunk/mcp/splunk-mcp-client.ts` | `QueryGuard.evaluate` on the queries the transport composes itself |
| `tools/register-threat-hunting-tools.ts` (3 sites) | `QueryGuard.evaluate`, through `admitSearch` — **fixed by GUARD-01**. Until then this row read "an asserted `"ALLOW"` literal — the guard is never consulted" |

The last row was a **gap, not a design**, and it is now **fixed (GUARD-01)**.
`estimate_search`, `run_aggregate_search` and `run_evidence_search` built SPL from
their typed inputs and handed it to the provider marked `ALLOW` without evaluating
the guard; `SplunkMCPProvider` passes that status through to `boundedQuery`
unchanged, so no guard evaluation happened on that path at all. The module also had
**no test coverage** — nothing in `tests/` imported it — which is how the gap
survived. Its own header asserted the property it lacked, and two comments sat
directly above unguarded calls claiming the opposite
([`register-threat-hunting-tools.ts:273`](../../src/threat-hunting/tools/register-threat-hunting-tools.ts)
"there is no unguarded path even for costing"; `:389` "so the GUARD can see it").

What still holds, and is why this was a defence-in-depth gap rather than an open
door: these tools cannot express arbitrary SPL, so this is not §17's
`splunk_search(spl)` by another name. `deriveFacts` declares the `splunk-search`
resource with the indexes the caller named, so the permission layer was supposed
to be the control that remained on this path. What was missing was the *second*,
independent control: a caller-supplied `index=*` reached the provider without the
guard refusing it.

**That "supposed to" was doing real work, and PERM-01 found out why.** The
sentence above originally read "so policy **was** the control that remained on
this path". It was not. §18 maps `evidence -> ASK`, but no rule could express it:
a `splunk-search` resource is never `isMutating`, so every profile's
`readOnlyOnly` allow-rule (specificity 2) outranked its empty-match ask/deny rule
(specificity 0), and `run_evidence_search` and `run_hunt` were **ALLOWED under all
five profiles** — `plan` and `deny-prompts` included. The mapping was declared in
prose and enforced by nothing, which is GUARD-01's shape in a second control.
Fixed by `requiresApproval` in `src/types/permission.ts`; see
[BACKLOG.md](../BACKLOG.md) PERM-01.

**GUARD-01 closed it.** All three tools now compose their SPL and hand it to
`admitSearch`, which calls `QueryGuard.evaluate` and throws `GuardedQueryRefused`
on `DENY` — before a `GuardedSearch` exists, so a refused query still cannot be
expressed as an executable search. The fix also closed two holes the finding had
not named: an empty `indexes` list composed `search index=`, which the guard's
`all-indexes-not-allowed` check does not catch because the term is present and
merely empty; and `run_evidence_search` silently clamped an over-budget raw
request while a comment claimed the guard would refuse it. The module now has its
first tests — 13 of them, including a source scan that asserts `guardedSearch(`
appears exactly once and only after an `.evaluate(` call. The record is in
[docs/BACKLOG.md](../BACKLOG.md).

The model-facing surface (§17) has **no** `splunk_search(spl)` and **no**
`run_any_spl(...)`. There are **eight** typed tools, none of which accepts a field
in which arbitrary SPL could be passed.

§18's tool permissions are declared per tool — `splunkTool` emits a
`splunk-search` resource whose `operation` is `metadata`, `aggregate` or
`evidence`. The autonomous controller now represents those same operations with
the internal typed authorization tool in `ThreatHuntActionExecutor`; both paths
are enforced by the generic permission engine. `requiresApproval` makes raw
evidence an `ASK`, and the web job service persists that request before resume.

**The surface has a generic CLI caller.** `src/cli/threat-hunting-tools.ts`
composes it and `main.ts` registers it behind `--hunt`. Live web Agent Hunt keeps
the controller's safer closed action union, then crosses the same runtime/policy
boundary through `ThreatHuntActionExecutor`. It never registers Bash, Write or
Edit in the SOC Hunt session.

---

## What the model is allowed to see

§19: "DO NOT SEND LARGE RAW RESULT SETS DIRECTLY TO THE MODEL."

`ResultReducer` is the only path from a search result to the model. It bounds
rows, strides samples rather than taking the first N (`spreadSamples`), and
reports what it dropped in `ReductionStats` so a truncation is visible rather
than silent.

---

## Status

The pipeline itself — TH0–TH6C — is implemented and offline-tested. Live
DeepSeek and Splunk MCP composition exists in `cli/hunt-run.ts`; test doubles
remain isolated to injected test paths. Durable web runs, redacted query trace,
plan/evidence/scope approvals, SOC context revision and crash-gap execution
receipts exist. An uncertain `started`/`failed` receipt blocks automatic replay
of the exact request digest. The complete supervised workflow passed its live
BOTSv1 release gate on 2026-11-11; the redacted artifact is retained under
`.splunkth/live-acceptance/2026-11-11T09-21-44-472Z/acceptance.json`.

The layers around it are built too, and each has its own document:

| Milestone | What it added | Document |
|---|---|---|
| TH6B / TH6C | the knowledge-vs-live verdict, frozen per hunt | [RECONCILIATION.md](RECONCILIATION.md) |
| TH7A–TH7D | the autonomous driver — the model proposes, the validator disposes | [AUTONOMOUS-HUNTING.md](AUTONOMOUS-HUNTING.md) |
| DET-01 | productionising the candidate detection | [DET-01-COMPLETION.md](../milestones/DET-01-COMPLETION.md) |
| PEAK-01 | the program layer *above* the pipeline | [HUNT-PROGRAM.md](HUNT-PROGRAM.md) |
| PEAK-02 | the second hunt type — baseline / EDA, no hypothesis | [BASELINE-HUNT.md](BASELINE-HUNT.md) |

The two planes — knowledge ([KNOWLEDGE-PLANE.md](KNOWLEDGE-PLANE.md)) and
evidence ([EVIDENCE-PLANE.md](EVIDENCE-PLANE.md)) — are held against one another
by a deterministic reconciliation layer ([RECONCILIATION.md](RECONCILIATION.md)).
Each hunt freezes that layer's verdict into an immutable
[environment snapshot](ENVIRONMENT-SNAPSHOT.md) at the moment it resolves.

**The supervised hunt path is live-verified against BOTSv1.** `discoverIndexes`,
`discoverSourcetypes`, `profileFields`, `runAggregateSearch` and
`runEvidenceSearch` have run through the guarded runtime against a real server,
with a real DeepSeek planner and SOC approvals. `estimateSearch`,
`lookupDetection`, transport `ping` and NotebookLM remain outside that live
claim. The run also exercised live knowledge-vs-evidence reconciliation; the
NotebookLM knowledge adapter itself remains unverified.

**The `DetectionCandidate` is a candidate.** §22 is explicit that it is not
production-ready, and its `status` field says so. It is not deployed to anything.

Remaining limitations are listed in the §30 report and at the end of
`docs/IMPLEMENTATION.md`.
