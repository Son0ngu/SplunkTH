# Backlog

Work that is **not** started. Every item here is a plan, not a claim.

Delivered items are **kept in place** rather than deleted, with a note above them
recording what changed. An entry below carrying no such note is genuinely
unstarted. The notes are the point: a backlog that quietly rewrites its own
predictions is a backlog nobody can check.

Checkpoints:

- [TH6C CLOSED](milestones/TH6C-RECONCILIATION.md) —
  `v0.3.0-threat-hunting-core`, no live verification.
- [DET-01 COMPLETE](milestones/DET-01-COMPLETION.md) — offline-tested,
  **committed and tagged `v0.4.0-det-01`**, no live verification. The completion
  record was written while the work was still untracked and states that; it was
  true at the time, and the record has been **amended rather than rewritten**.
  Its own backlog (DET-01-01 … DET-01-06) is in
  [DET-01-LIMITATIONS.md](DET-01-LIMITATIONS.md) rather than duplicated here —
  **DET-01-01 is now done**, and that file says so.
- [PEAK-01 DELIVERED](threat-hunting/HUNT-PROGRAM.md) — the hunt program layer,
  offline-tested, no live verification. See the entry below.
- [PEAK-02 DELIVERED](threat-hunting/BASELINE-HUNT.md) — the baseline / EDA
  engine, offline-tested, no live verification. See the entry below.

The items below are the cross-cutting ones.

Ordering note: **LIVE-01 and LIVE-02 are the only items left that are genuinely
not started** — both are verification work on adapters that already exist and
are offline-tested. TH7-01 and PEAK-01 were architecture that could be developed
against fake adapters, and were — both are delivered. What neither they nor
anything else here can do without a live environment is the enterprise testing
they were built for.

**GUARD-01 was found after that note was written and is the one exception to it** —
it is code work, not verification, and it was found by reading source while
checking a documentation claim rather than by running anything. It is not a
feature: it is a missing control on a path that already exists.

---

## GUARD-01 — The model-facing tools do not consult `QueryGuard`

**Status: FOUND, NOT FIXED. Recorded the day it was found.**

*(Named `GUARD-01`, not `GAP-01`: [GAP-REGISTER.md](threat-hunting/GAP-REGISTER.md)
already uses "gap" for telemetry and bounding gaps in the hunt program, and this is
not one of those — it is a missing control, not an unobserved subject.)*

`src/threat-hunting/tools/register-threat-hunting-tools.ts` is the module
designated as the model surface (§17/§18) — it exports `createThreatHuntingTools`,
the eight typed tools. Three of them run searches:

| Tool | Line | What it does |
|---|---|---|
| `estimate_search` | 278 | `guardedSearch(spl, budget, "ALLOW")` |
| `run_aggregate_search` | 337 | `guardedSearch(spl, budget, "ALLOW")` |
| `run_evidence_search` | 395 | `guardedSearch(spl, budget, "ALLOW")` |

**`QueryGuard.evaluate` is never called in this file.** The `"ALLOW"` is a literal
argument. `SplunkMCPProvider` then passes `search.guardStatus` into `boundedQuery`
and on to `runBoundedQuery` without re-evaluating, so on that path no guard
evaluation happens anywhere between the tool input and the wire.

The repository's own comments assert the opposite, which is why this is worth an
entry rather than a shrug — each sits directly above the unguarded call:

- `:273` — *"there is no unguarded path even for costing"* (`estimate_search`)
- `:389` — *"so the GUARD can see it and refuse an over-budget request"*
  (`run_evidence_search` — but the guard cannot see it, because it is not called)
- `:18` (file header) — *"every query the hunt runs still passes the guard on the
  way out"*
- `splunk-provider.ts:44` — *"`guardedSearch` below is the sole constructor"*, and
  `hunt-controller.ts:1203` — *"this is its only call site"*. Both were true at
  TH6C. There are now five call sites and the comments were never updated.

### Why it is a real gap and not a total absence of control

- **It is not §17's forbidden tool.** The tools take typed inputs and have no
  field for arbitrary SPL, so this is not `splunk_search(spl)` by another name.
- **The permission layer does see the scope.** `deriveFacts` declares a
  `splunk-search` resource carrying the indexes the caller named, so policy is a
  control that remains on this path — and `indexes.length > 0 ? indexes : ["*"]`
  means an empty request is declared to policy as `*`, which is honest.
- **What is missing is the second, independent control.** `QueryGuard` exists
  precisely so that scope, time bound and cost are enforced by code that is not
  the permission layer and not the model. On this path a caller-supplied
  `index=*` reaches the provider without the guard refusing it.

### Why it survived

**The module has no tests.** `grep -rln "register-threat-hunting-tools" tests/`
returns nothing, and neither does a search for `createThreatHuntingTools`. Every
other guard-derived path in the repository has a test that would fail if the guard
call were removed; this one has none, so the literal `"ALLOW"` and the comment
promising the guard could drift apart unnoticed. It is also **not wired up in
`src/`** — nothing calls `createThreatHuntingTools` yet — so the gap is latent
today and becomes live the moment the tools are registered.

### The fix, when someone takes it

1. Evaluate `QueryGuard` in `splunkTool`'s `execute` (or in each `run`) and pass
   the resulting status into `guardedSearch`, honouring `DENY` as a refusal rather
   than routing around it — the pattern `hunt-controller.ts` already uses.
2. Add the tests the module has never had, at minimum: an `index=*` request is
   refused or rewritten; a `DENY` yields no executed search; the permission facts
   declare the scope the caller actually asked for.
3. Correct the four comments above so they describe the code again.

**Not done here.** This milestone was documentation repair; changing the guard
behaviour of a model-facing path is a code change with a security property
attached, and it should be its own change with its own tests.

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

> **DELIVERED (offline-tested, tagged `v0.4.0-det-01`).** See
> [milestones/DET-01-COMPLETION.md](milestones/DET-01-COMPLETION.md) for the
> record, [DET-01-IMPLEMENTATION.md](DET-01-IMPLEMENTATION.md) for the reader's
> guide, and [DETECTION-ARCHITECTURE.md](DETECTION-ARCHITECTURE.md) for the
> design. The entry is left below as the statement of intent.
>
> **The pipeline below is built up to the human edge — and the last arrow is
> not.** Every stage through `DetectionProposal` exists, **two of them only
> partly** (see the diagram), and a human decision can be recorded against a
> proposal and an `ApprovedDetection` minted. **Publish does not exist**, no route
> to one exists, and that is a property of the design rather than a pending task:
> `ApprovedDetection` has no field to publish *to*, and nothing in `src/` calls
> `recordDecision` or `buildApproved` at all. Read the last arrow as what the
> design *forbids*, not as work outstanding.

**Goal:** a gated pipeline from a candidate to a shipped detection.

`DetectionCandidate` is explicitly not production-ready; its `status` field says
so and nothing deploys it. This item is what would change that — and only behind
human approval.

### The pipeline, as delivered

```
DetectionCandidate
  → DetectionValidator          built — reuses the guard's grammar
  → historical backtest         built — guarded SPL, proven-disjoint window
  → false-positive analysis     PARTIAL — classifyBacktest gives four answers rather
                                than three, but §6's FalsePositiveAnalyzer is NOT
                                built: the proposal's FalsePositiveSummary is
                                populated by the caller, so an empty summary means
                                "never taken", not "clean"
  → performance / cost validation   PARTIAL — readCost checks an estimate for
                                self-consistency, not affordability. No CostEstimator
                                component exists; measuring an estate is what would
                                make an estimate reliable, and there is no estate
  → existing-rule overlap validation   built — TH4, unchanged
  → DetectionProposal           built — §9, the last machine artifact
  → human approval              built — §10, and NOTHING IN src/ CALLS IT
  → publish                     ✗ DOES NOT EXIST, BY DESIGN — see the note above
```

### Hard rule

**No autonomous publish.** The model may reach `DetectionProposal`. Only a human
crosses the last edge.

`live-verified` enablement status is currently **unreachable** in the overlap
vocabulary, and a guard test asserts it — documented is not active, and the day
someone makes it reachable they have to mean it.

---

## TH7 entry criteria

> **TH7 has since been delivered (TH7A–TH7D, offline-tested).** This was the gate
> it had to pass to *begin*, and it is kept as the record of that gate — the boxes
> are left unticked because they were a precondition, not a status.
>
> **One of the nine boxes does not hold today, and it is recorded here rather than
> asserted away.** "`QueryGuard` cannot be bypassed" is **false**: the four
> guard-derived search paths are intact, but `tools/register-threat-hunting-tools.ts`
> constructs a `GuardedSearch` marked `"ALLOW"` at three sites without ever calling
> `QueryGuard.evaluate` — see **GUARD-01** above, and "Where the guard sits" in
> [threat-hunting/ARCHITECTURE.md](threat-hunting/ARCHITECTURE.md) for the five call
> sites side by side. The other eight boxes hold, including the last two: the tool
> surface is bounded and still has no `splunk_search(spl)`, which is exactly why
> GUARD-01 is a missing second control rather than an escape hatch.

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
