# Threat hunting — architecture

This is the Splunk threat-hunting specialization built on the generic harness
core. It is a **separate vertical slice**, not a modification of the core: the
core's trust boundary, provider abstraction and permission model are used
unchanged, and no core file was edited to accommodate this domain.

Everything here runs **offline**. There is no Splunk, no NotebookLM, no API key
and no enterprise data anywhere in the repository or the test suite.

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
HuntOrchestrator (hunt-orchestrator.ts)   ← the only stateful driver
  ↓
planning/    threat-interpreter · hypothesis-builder · telemetry-mapper
             query-planner · spl-optimizer · query-guard
  ↓
analysis/    result-reducer · evidence-ledger · evidence-analyzer
  ↓
detection/   overlap-analyzer · detection-builder
  ↓
knowledge/   KnowledgeProvider + FakeKnowledgeProvider
splunk/      SplunkProvider    + FakeSplunkProvider + synthetic-environment
tools/       register-threat-hunting-tools   ← the ONLY model-facing surface
```

The rule that makes the diagram mean something: **a layer may only call the
layer below it, and only through the contract.** The orchestrator never builds
SPL. The planner never executes a search. The analyzer never produces SPL — it
produces a `QueryIntent` and hands it back to the planner (§21). The detection
builder never reuses the hunt query (§23).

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

The structural guarantee is stronger than a policy: `HuntOrchestrator.execute` is
the only constructor of a `GuardedSearch`, and it throws on `DENY` rather than
passing the query through. A caller cannot express an unguarded search, so "this
query was allowed" is an attributable fact recorded in the query ledger (§27)
rather than an assumption.

The model-facing surface (§17) has **no** `splunk_search(spl)` and **no**
`run_any_spl(...)`. There are seven typed tools, and every SPL executed
internally has passed the guard. §18's tool permissions are declared per tool and
enforced by the core's permission engine, unchanged.

---

## What the model is allowed to see

§19: "DO NOT SEND LARGE RAW RESULT SETS DIRECTLY TO THE MODEL."

`ResultReducer` is the only path from a search result to the model. It bounds
rows, strides samples rather than taking the first N (`spreadSamples`), and
reports what it dropped in `ReductionStats` so a truncation is visible rather
than silent.

---

## Status

Milestones TH0–TH6C are complete, offline-tested. The full suite is green and the
synthetic end-to-end hunt produces a `DetectionCandidate` rather than a query.

The two planes — knowledge ([KNOWLEDGE-PLANE.md](KNOWLEDGE-PLANE.md)) and
evidence ([EVIDENCE-PLANE.md](EVIDENCE-PLANE.md)) — are held against one another
by a deterministic reconciliation layer ([RECONCILIATION.md](RECONCILIATION.md)).
Each hunt freezes that layer's verdict into an immutable
[environment snapshot](ENVIRONMENT-SNAPSHOT.md) at the moment it resolves.

**Nothing is live-verified.** No Splunk, NotebookLM or MCP server exists in this
environment, so every reconciliation so far has been between synthetic planes.

**The `DetectionCandidate` is a candidate.** §22 is explicit that it is not
production-ready, and its `status` field says so. It is not deployed to anything.

Remaining limitations are listed in the §30 report and at the end of
`docs/IMPLEMENTATION.md`.
