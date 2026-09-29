# Backlog

Work that is **not** started. Every item here is a plan, not a claim.

Two checkpoints exist:

- [TH6C CLOSED](milestones/TH6C-RECONCILIATION.md) —
  `v0.3.0-threat-hunting-core`, 530/530 offline tests, no live verification.
- [DET-01 COMPLETE](milestones/DET-01-COMPLETION.md) — offline-tested,
  **uncommitted**, 648/648 tests, no live verification. Its own backlog
  (DET-01-01 … DET-01-06) is in
  [DET-01-LIMITATIONS.md](DET-01-LIMITATIONS.md) rather than duplicated here.

The items below are the cross-cutting ones.

Ordering note: LIVE-01 and LIVE-02 are verification work on adapters that already
exist. TH7-01 is architecture that may be developed against fake adapters before
either closes, but real enterprise testing needs them.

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
