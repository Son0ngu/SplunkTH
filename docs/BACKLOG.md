# Backlog

Work that is **not** started. Every item here is a plan, not a claim.

Two checkpoints exist:

- [TH6C CLOSED](milestones/TH6C-RECONCILIATION.md) —
  `v0.3.0-threat-hunting-core`, no live verification.
- [DET-01 COMPLETE](milestones/DET-01-COMPLETION.md) — offline-tested,
  **uncommitted**, no live verification. Its own backlog
  (DET-01-01 … DET-01-06) is in
  [DET-01-LIMITATIONS.md](DET-01-LIMITATIONS.md) rather than duplicated here.
- [PEAK-01 DELIVERED](threat-hunting/HUNT-PROGRAM.md) — the hunt program layer,
  offline-tested, no live verification. See the entry below.
- [PEAK-02 DELIVERED](threat-hunting/BASELINE-HUNT.md) — the baseline / EDA
  engine, offline-tested, no live verification. See the entry below.

The items below are the cross-cutting ones.

Ordering note: LIVE-01 and LIVE-02 are verification work on adapters that already
exist. TH7-01 and PEAK-01 are architecture that may be developed against fake
adapters before either closes, but real enterprise testing needs them.

---

## LIVE-01 — Live Splunk MCP Verification

**Goal:** validate `SplunkMCPProvider` against a real, supported MCP server.

The adapter is implemented and offline-tested against a fake transport. It has
never spoken to a real server, so its assumptions about the wire are unverified.

### Required verification

- actual MCP tool schemas
- index discovery
- sourcetype discovery
- field profiling
- guarded aggregate search
- execution metadata
- cancellation
- `QueryLedger` correctness
- **no `QueryGuard` bypass**

### Restrictions

- metadata first
- no `index=*`
- no broad raw-event search
- no production changes

### Why it matters

Three unverified assumptions are load-bearing for TH6C's §10 gate. Until a live
probe exists, `dataModelCapabilities` stays empty and the `tstats` gate refuses
every acceleration claim — correctly, but unverified. LIVE-01 is what makes that
gate reachable.

---

## LIVE-02 — Live NotebookLM Verification

**Goal:** validate `NotebookLMKnowledgeProvider` against a real NotebookLM / MCP
backend.

Implemented behind the existing `KnowledgeProvider` interface without widening it,
and offline-tested against a synthetic corpus. The §24 smoke test was **skipped**
— no server binary, SDK or configuration exists in this environment.

### Required verification

- actual MCP tool schema
- telemetry lookup
- field knowledge
- citations
- existing detection lookup
- partial / malformed responses
- caching semantics
- `KnowledgeLedger` correctness

### Restrictions

- read-only
- no source mutation
- **no invented configuration names** — this is why no `.env.example` entry was
  created for NotebookLM in the first place

### The requirement a naive adapter fails

`observedAt` on every fact. A knowledge source that cannot say when it was last
reviewed cannot support the staleness reporting the knowledge plane exists for.

---

## TH7-01 — Autonomous Hunt Orchestration

> **DELIVERED as TH7A–TH7D (offline-tested).** The boundaries below were built
> and closed; see [threat-hunting/AUTONOMOUS-HUNTING.md](threat-hunting/AUTONOMOUS-HUNTING.md).
> One item did **not** land as written: TH7-01 anticipated the model would
> "propose a `DetectionCandidate`", and TH7 chose the stricter rule instead —
> the model may not supply a candidate or its SPL, and `DetectionBuilder` is its
> only producer. That is recorded in the TH7D closure rather than quietly
> applied, because it is a narrowing of the model's role.
> The entry is left below as the original statement of intent.

**Goal:** allow the model to choose the **NEXT bounded investigation step**.

Today `HuntOrchestrator` is deterministic and authoritative; the model has no
planning role. TH7-01 gives it one, inside boundaries that do not move.

### The model MAY

- choose the next hypothesis
- request a knowledge lookup
- request telemetry verification
- request an aggregate search
- request a narrowed evidence search
- refine a `SearchPlan`
- decide that more evidence is needed
- ~~propose a `DetectionCandidate`~~ — **not granted; see the note above**

### The model MUST NOT override

- `QueryGuard`
- `QueryBudget`
- `ReconciliationEngine`
- verification-class precedence
- ledger history
- `PermissionEngine`
- the production publishing boundary

### What TH7 is not

**TH7 does NOT mean arbitrary tool execution.**
**TH7 means model-driven planning over bounded capabilities.**

Concretely, the surface must still not express `splunk_search(spl)` or
`run_any_spl(...)` or `ask_notebook(prompt)`. The bounded semantic operation is
the unit, not the wire primitive — which is the same containment TH6A and TH6B
already use.

---

## PEAK-01 — The hunt program layer

> **DELIVERED (offline-tested).** See
> [threat-hunting/HUNT-PROGRAM.md](threat-hunting/HUNT-PROGRAM.md) for the
> architecture and [threat-hunting/GAP-REGISTER.md](threat-hunting/GAP-REGISTER.md)
> for the register. The entry is left below as the statement of intent.

**Goal:** take PEAK's thinking — Prepare, Execute, Act with Knowledge — into the
project, as a layer **above** the pipeline rather than a change to it.

**The diagnosis, verified by reading source rather than docs.** SplunkTH is a
complete *hunt execution engine*; PEAK is a complete *hunting program*. Every
ledger is constructed inside the runner and dies with it, so **the code can
detect a gap but can never say a gap recurred**. `ReconciliationEngine` already
emits an `EnvironmentDriftReport` with seven named categories,
`TelemetryMappingResult` already carries `unmappedConcepts`,
`ExistingDetectionRelationship` already has a `"gap"` member, and
`ReductionWarning` already reports truncation — all computed per hunt, consumed
by that hunt, and discarded.

So the gap register is an **accumulation problem, not a detection problem**.

**Scope as delivered:**

- `HuntBacklogItem` — PEAK Prepare. A hunt is a test, so the hypothesis is stated
  *before* the hunt and ATT&CK techniques live here rather than on the frozen
  `ThreatBehavior`.
- `GapRecord` + `program/gap-register.ts` — PEAK Act. Derived from what the
  pipeline already computed; the only authored field is a human's disposition.
- `program/metrics.ts` — derived counts, with `insufficient-environment` kept
  apart from `inconclusive`.
- `program/hunt-report.ts` — the stakeholder artifact, with "what we found" and
  "what we could not see" as separate fields that nothing merges.
- `program/hunt-program.ts` — the facade, plus `proposeFromGap`, the arrow that
  closes the loop.
- `program/store.ts` — `InMemory` + `JsonFile`, no new runtime dependency.

**What did NOT change:** the orchestrator, the controller, the action union, the
guard, the budgets, the detection/review-decision path, and the model tool
surface (still eight tools). `tests/threat-hunting/program/program-boundary.test.ts`
enforces that by source-scanning the layer against an import allowlist.

### Honest gaps recorded rather than papered over

- **Neither runner exposes reduction warnings.** `sources.reduction` is `false`
  on both adapter paths, so the register reports `bounding-gap:record-source:reduction`
  instead of defaulting to "not truncated". The gap closes by itself the day a
  runner exposes its warnings.
- **`HuntOrchestrator` has no `insufficient-environment` verdict.**
  `AssessmentVerdict` offers four values and none means "we could not look", so
  the adapter splits a non-committal verdict on a mapping that could not plan.
  That is a judgement, stated in the source so it can be disagreed with.

---

## PEAK-02 — Baseline / EDA hunting

> **DELIVERED (offline-tested).** See
> [threat-hunting/BASELINE-HUNT.md](threat-hunting/BASELINE-HUNT.md). The entry is
> left below as the statement of intent, with the one claim in it that did not
> hold corrected in place — because a backlog that quietly rewrites its own
> predictions is a backlog nobody can check.

**Goal:** PEAK's second hunt type — profile the estate and rank what is unusual,
with **no hypothesis**.

Delivered for the two reasons the entry gave:

1. It needed a **new engine**, not a new report. `HuntOrchestrator.run()` and
   `HuntController.run()` both begin with a `ThreatInput`; a baseline run has no
   threat and no claim to test, so it has its own loop.
2. PEAK's own warning — *"abnormal is not malicious"* — collides with a rule this
   repository already learned the hard way
   ([AUTONOMOUS-HUNTING.md](threat-hunting/AUTONOMOUS-HUNTING.md) §3, "high volume
   is not suspicion"). The ranking is therefore **entity-rarity and diversity
   weighted, not volume weighted**, and that definition got its own milestone.

**The seam held, exactly as predicted.** `HuntSource` already had
`"baseline-outlier"`, and `HuntBacklogItem` already carried `requiredConcepts` +
`hypothesisToTest`, so the engine emits backlog items with **no type change**.

**The reuse claim was wrong, and is corrected here rather than quietly applied.**
This entry said PEAK-02 "reuses `SplOptimizer` + `QueryGuard` + `ResultReducer` +
`SplunkProvider` unchanged." Two of the four hold:

- `QueryGuard`, `SplunkProvider` — **unchanged, yes.**
- `SplOptimizer` — reused, but only through a `TelemetryMapping` the engine
  constructs from live observation, because the optimizer's contract requires a
  mapping and the mapper that would normally supply one is hypothesis-bound.
- `ResultReducer` — **not reused.** It flattens the per-entity cross-tab the
  ranking needs, and lists `process_command_line` among its `NOISY_FIELDS` —
  precisely the column a baseline profile is usually about. PEAK-02 reuses its
  `ReductionWarning` **type** and emits its own bounds warnings.

---

## DET-01 — Detection Productionization

**Goal:** a gated pipeline from a candidate to a shipped detection.

`DetectionCandidate` is explicitly not production-ready; its `status` field says
so and nothing deploys it. This item is what would change that — and only behind
human approval.

### Future pipeline

```
DetectionCandidate
  → DetectionValidator
  → historical backtest
  → false-positive analysis
  → performance / cost validation
  → existing-rule overlap validation
  → DetectionProposal
  → human approval
  → publish
```

### Hard rule

**No autonomous publish.** The model may reach `DetectionProposal`. Only a human
crosses the last edge.

`live-verified` enablement status is currently **unreachable** in the overlap
vocabulary, and a guard test asserts it — documented is not active, and the day
someone makes it reachable they have to mean it.

---

## TH7 entry criteria

TH7-01 may begin only when every box is checked. These are not aspirations; each
one is checkable against the repository.

- [ ] generic core remains green
- [ ] TH6C remains green
- [ ] ledger invariants remain intact
- [ ] `QueryGuard` cannot be bypassed
- [ ] `ReconciliationEngine` remains deterministic
- [ ] future agent toolset is bounded
- [ ] no arbitrary `splunk_search(spl)` capability is exposed
- [ ] no arbitrary `ask_notebook(prompt)` capability is exposed
- [ ] production publishing remains unavailable

**Live MCP verification is strongly preferred before real enterprise TH7
testing, but TH7 architecture may still be developed against fake adapters.**

That distinction is deliberate: LIVE-01/LIVE-02 verify the wire, TH7-01 builds the
planning loop, and the fake adapters are first-class enough that the second does
not have to wait for the first — provided nothing produced along the way is
described as live-verified.
