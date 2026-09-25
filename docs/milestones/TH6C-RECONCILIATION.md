# TH6C — Knowledge / Evidence Reconciliation

> The milestone checkpoint. Frozen. This document records what exists at the
> tag, not what is planned.

## Status

**CLOSED**

## Verified

| | |
|---|---|
| Tests | **387 / 387 pass, 0 fail, 0 skipped** |
| TypeScript | `npm run typecheck` → exit 0 (strict, `noUncheckedIndexedAccess`) |
| Branch | `splunkth/threat-hunting-core` |
| Frozen implementation commit | `1619ba81d7d3a04a490ed0db475cbd06fbb3bdf1` |
| Tag | `v0.3.0-threat-hunting-core` |
| Date | 2026-09-25 |
| Working tree at close | clean |

The frozen implementation commit is the code baseline. The tag points at the
milestone **documentation** commit that follows it — see
[Tag target](#tag-target).

### What "closed" means here

TH0–TH5 (offline hunt pipeline), TH6A (Splunk evidence plane), TH6B (enterprise
knowledge plane) and TH6C (deterministic reconciliation) are complete and
offline-tested. The `HuntOrchestrator` remains the only stateful driver and is
authoritative.

**Nothing in this milestone is live-verified.** See
[Live-verification status](#live-verification-status).

---

## Implemented architecture

```
ThreatInput
  → ThreatInterpreter          behaviour, never SPL
  → HuntingHypothesis
  → Knowledge Plane            advisory  — what the org documents
  → Evidence Plane             authoritative — what Splunk demonstrates now
  → ReconciliationEngine       one authority, deterministic, no model
  → EnvironmentSnapshot        immutable, ids only
  → TelemetryMapper
  → QueryPlanner
  → SPLOptimizer
  → QueryGuard                 outside the LLM
  → ResultReducer
  → EvidenceAnalyzer
  → DetectionCandidate         a candidate, never a production detection
```

Layering rule: **a layer may only call the layer below it, and only through the
contract.** The orchestrator never builds SPL. The planner never executes a
search. The analyzer never produces SPL — it produces a `QueryIntent` and hands
it back. The detection builder never reuses the hunt query.

Full detail: [ARCHITECTURE.md](../threat-hunting/ARCHITECTURE.md),
[RECONCILIATION.md](../threat-hunting/RECONCILIATION.md),
[ENVIRONMENT-SNAPSHOT.md](../threat-hunting/ENVIRONMENT-SNAPSHOT.md).

---

## The four core invariants

These four are what the milestone exists to guarantee. Each is enforced
structurally — by a type, a guard test or a missing method — rather than by
convention, because a convention is rewritten at the first convenient moment and
the moment looks reasonable each time.

### 1. Knowledge ≠ Evidence

The knowledge plane answers *where the telemetry could be* and *how others
search it*. The evidence plane answers *what exists in this enterprise, right
now*. They are never merged.

§2's constraint — "Never merge the two concepts into one untyped RAG blob" — is
enforced by the type system: `Provenance.source` distinguishes `knowledge` from
`live-splunk`, and every artifact consuming both carries a `Disagreement[]`
beside the value it chose. Forbidden is the collapsed shape
`{ field, confidence: 0.93 }`; required is the retained shape where
`knowledgeValue` and `liveValue` are held as **text** and never overwritten.

When the planes conflict, **live wins for execution and the disagreement is
recorded.** The knowledge fact is not deleted — which is what makes *"our runbook
is stale about `parent_process_name`"* a sentence the system can say. That is a
finding about the documentation, and it is only reachable while the
documentation's claim is still there to read.

### 2. Failure ≠ Negative Evidence

The list of equivocations a plausible implementation makes by accident:

| failure | is NOT | why it matters |
|---|---|---|
| knowledge failure | a gap | a hunt reports a well-evidenced negative when it asked nobody |
| evidence failure | an absent environment | documentation gets promoted to current-environment truth |
| profile failure | zero coverage | an outage counts as a real zero in any threshold computation |
| timeout | no events | a transient outage becomes a finding of absence |
| `not-found` | provider unavailable | an enterprise that documents nothing is reported as broken |

Every pair is a failure on the left and a FACT on the right. This generalises
§9 — *absence of knowledge is not evidence of absence* — past the knowledge
plane.

Two consequences are load-bearing:

- `not-found` is an **answer**, not a failure. An enterprise documenting nothing
  about a concept is not an enterprise with a broken knowledge plane.
- These distinctions **survive serialization**. A distinction held only in a live
  object disappears the moment a result is written to a file, a queue or an API
  response — and the consumer of that JSON is exactly who needs to know the hunt
  ran blind. Tests assert the degradations survive `JSON.stringify`.

### 3. Documented Capability ≠ Executable Capability

A documented index or field that live observation did not find may well exist —
**and no query may be planned on it.** `selectedValue` is *absent* rather than
empty-string, so building a `QueryIntent` on it is unrepresentable rather than
merely discouraged. An empty string is a value a query could be built on.

The same rule governs `tstats`. `model.accelerated` is a documentation claim, and
a `tstats` rewrite over a model that is genuinely not accelerated **does not
fail** — Splunk falls back to raw search — so the query appears optimized and
costs exactly what it always did. §10 therefore requires live verification rather
than the document's word.

`SplunkEnvironmentProfile.dataModelCapabilities` is where that verification goes.
**Nothing populates it**, and that is the honest state rather than a gap: the
provider exposes no capability probe. Letting the *absence* of a probe stand in
silently as the verdict would make the same statement with none of the
auditability, because a reader could not tell "we verified and it is off" from
"we cannot verify". So today every acceleration claim is unverified and the gate
refuses; the path to enabling it is visible in the type instead of implied by an
absence.

### 4. DetectionCandidate ≠ Production Detection

§22 is explicit that a `DetectionCandidate` is not production-ready, and its
`status` field says so. It is not deployed to anything. **No production
publishing path exists in this repository** — verified by grep, not by assertion.

The overlap vocabulary keeps the same line: `documented` is not `active`.
Collapsing them would report a runbook entry as a running detection. Today only
`documented`, `status-unknown` or `stale-documentation` are reachable;
`live-verified` is **unreachable**, because no provider can inspect saved
searches, and a guard test asserts that so the day someone makes it reachable
they have to mean it.

---

## Authority boundaries

Who decides what. Each authority below is a specific component, not a role
description, and no authority may be delegated upward to a model.

| Authority | Component | Decides |
|---|---|---|
| Planner authority | LLM / future TH7 agent | **what to investigate next** |
| Environment-truth policy | `ReconciliationEngine` | what is true about the environment |
| Execution authority | `QueryGuard` | whether a query may run at all |
| Documentation / retrieval audit | `KnowledgeLedger` | what was retrieved, from where, with what status |
| Search audit | `QueryLedger` | what was searched, and whether it was guarded |
| Observed evidence | `EvidenceLedger` | what was actually observed |
| Plane-resolution audit | `ReconciliationLedger` | how each subject resolved, and why |
| Production publishing | human approval | whether a detection ships |

> **The future autonomous model may decide: "What should I investigate next?"
> It may NOT decide: "What is true about the environment?"**
>
> Current-environment truth comes from live evidence plus deterministic
> reconciliation.

Two structural guarantees make this more than a policy statement:

- **`QueryGuard.evaluate` is a pure function over a candidate plus the
  environment, and it exists outside the LLM.** The prompt is never trusted to
  produce efficient SPL.
- **`HuntOrchestrator.execute` is the only constructor of a `GuardedSearch`, and
  it throws on `DENY` rather than passing the query through.** A caller cannot
  express an unguarded search, so "this query was allowed" is an attributable
  fact recorded in the query ledger rather than an assumption.

The model-facing surface has **no** `splunk_search(spl)` and **no**
`run_any_spl(...)`. There are seven typed tools, and every SPL executed
internally has passed the guard.

§16 is why the reconciliation module contains no model call at all. It would be
possible to ask a model *"knowledge says X, Splunk says Y, which should we
trust?"* and it would often answer well — and it would be non-deterministic,
unauditable and impossible to test. The answer is also not a matter of judgement:
for what **exists in Splunk now**, live observation is authoritative;
documentation is authoritative about what the organisation **intended**. Those
are different questions, so there is no conflict to adjudicate.

---

## Ledger graph

The traceability model. §26 requires that this whole walk need **no transcript
parsing**:

```
DetectionCandidate
        ↓  candidate.hypothesisId
HuntingHypothesis
        ↓  candidate.snapshotId
EnvironmentSnapshot
        ↓  snapshot.reconciliationRecordIds
ReconciliationRecord
     ↙                    ↘
KnowledgeFact          EvidenceFact
        ↑
   QueryRecord            (snapshot.queryRecordIds)
```

Every id must **resolve**. A reference that does not resolve is worse than no
reference: it reads as a complete audit trail while leading nowhere.

### Why the snapshot holds ids and not payloads

§13: *"Do NOT duplicate full fact payloads unnecessarily."* The four ledgers
already hold the facts. Copying them into the snapshot would create a second copy
that could disagree with the first — the exact failure §13 prevents. Every
fact-bearing field on `EnvironmentSnapshot` is an array of **strings**, and a
test asserts that shape rather than trusting this paragraph.

The one apparent exception is `environment`, which holds the `ReconciledEnvironment`
itself — a *reference* to the same immutable object the hunt used, containing no
more than the two original planes the ledgers already hold. It is kept so the
snapshot is self-describing without forcing a reader to replay a reconciliation.

### Immutability (§14)

> *"DetectionCandidate generated on Monday must remain traceable to Monday's
> environment state."*

That is unimplementable if "the environment state" is a mutable thing the system
keeps updating, because Tuesday's retrieval then silently rewrites the answer to
*"what did we know on Monday?"*. So a snapshot is immutable and a new
reconciliation creates a **new** one.

Enforced structurally: `InMemorySnapshotStore` has `record`, `get`,
`forHypothesis`, `all` and `length`. There is **no `update`, no `delete`, no
`set`, no `remove`, no `replace`**, and a test asserts the prototype surface does
not grow one. `all()` returns a copy, because `readonly` is erased at runtime and
handing out the live array would let a caller bypass every invariant above.

A snapshot is **not a cache**: it is never consulted to answer a later hunt's
question. A new hunt reconciles against the *current* planes and writes a *new*
snapshot; the old one is read only to explain a past decision.

---

## Degraded modes

Four modes, all completing without crashing (§20–§22, §25):

| Knowledge | Evidence | Behaviour |
|---|---|---|
| available | available | normal reconciliation |
| unavailable | available | evidence-first degraded hunt may continue; marked `knowledgeDegraded: true` |
| available | unavailable | hypotheses / discovery may continue, but **no current-environment execution claim** |
| unavailable | unavailable | explicit **insufficient-environment / inconclusive** result; **no `DetectionCandidate`** |

Under evidence-blind, every subject is recorded as unverifiable rather than
reconciled against an empty profile. An empty profile is not an environment with
nothing in it, and reconciling against one would silently promote documentation
into a fact about the running system.

Both-unavailable is the mode that used to crash the hunt outright — the knowledge
load ran its lookups through an unguarded `Promise.all`, and a throwing provider
took the whole `run()` down. §22 requires an explicit insufficient-environment
result instead, and that is unreachable if the first plane's failure aborts the
run.

### The five distinctions (§28)

```
knowledge failure != gap
evidence failure  != absence
profile failure   != zero coverage
timeout           != no events
not-found         != provider outage
```

Each left-hand side is a failure; each right-hand side is a **fact**. All five
survive `JSON.stringify`.

Two further degradations the availability flag alone cannot express:

- An empty detection list means "no existing rule covers this" — a **gap** — but
  an *outage* on the same lookup produces the same empty list. Reading an outage
  as a gap turns a knowledge failure into the positive finding "nothing here
  detects this behaviour". So a failed `lookupExistingDetections` yields
  `relationship: "unknown"`, and `gap` is produced **only** when the lookup
  genuinely succeeded and returned nothing.
- **Zero coverage is absence, not sparse coverage.** A zero-coverage row is the
  live plane saying *this name is declared and empty* — a different claim from
  *this name is present on 12% of events*. Treating `coverage < threshold` as
  coverage-drift classified a field live positively does not have as "present but
  populated on 0% of events, usable for filtering", which is false in both halves
  and which shadowed the schema-drift path entirely.

### Availability comes from the ledger, not the provider (§1)

Availability is derived from **this batch's `KnowledgeLedger` records**:

| status | verdict |
|---|---|
| `success`, `partial` | answered |
| `not-found` | **answered nothing — an ANSWER, not a failure** |
| `provider-error`, `timeout`, `invalid` | failed |

`available` requires every required operation answered; a failure on a
**non-required** operation does not degrade the hunt, because folding it in would
make the flag noisy enough that a real degradation went unread.

An earlier revision exposed degradation through properties such as
`lastRetrievalFailed` that are not part of `KnowledgeProvider` at all — a hidden
duck-typed coupling between the orchestrator and one implementation's internals.
It is removed.

---

## Live-verification status

**No enterprise live verification has happened. Read this section as a
correction to anything elsewhere that could be read otherwise.**

| Component | Implemented | Offline-tested | Live-verified |
|---|---|---|---|
| Generic agent harness | yes | yes | n/a (fake provider is first-class) |
| DeepSeek provider | yes | yes | **NO** — no credential available |
| Splunk MCP (`SplunkMCPProvider`) | yes | yes | **NO** |
| NotebookLM adapter (`NotebookLMKnowledgeProvider`) | yes | yes | **NO** |
| TH6C reconciliation | yes | yes | **NO** — synthetic planes only |

- No Splunk server, no NotebookLM server and no MCP server exists in this
  environment. There is no server binary, no SDK in `node_modules`, no
  `.mcp.json`.
- **Every reconciliation this repository has performed was between two synthetic
  planes.** The §31 dual-plane smoke was **skipped honestly** rather than
  approximated.
- Synthetic reconciliation **must never** be presented as live verification.
- §10's `tstats` gate is unverified **by construction**: nothing populates
  `dataModelCapabilities`, so the gate refuses. That is the honest state.

Not attempted, by the brief's own instruction: the autonomous model loop (§29 —
that is TH7), production detection publishing (§30), and any prompt-to-SPL path.

---

## Tag target

The tag points at the milestone **documentation** commit — the one that adds this
file and [docs/BACKLOG.md](../BACKLOG.md) — not at the pre-documentation
implementation commit, per the milestone instructions. The frozen implementation
commit is recorded above and is this commit's parent line.

---

## Next

Four items, documented in full in [docs/BACKLOG.md](../BACKLOG.md):

| id | scope |
|---|---|
| **LIVE-01** | Live Splunk MCP verification |
| **LIVE-02** | Live NotebookLM verification |
| **TH7-01** | Autonomous hunt orchestration over bounded capabilities |
| **DET-01** | Detection productionization (human-approval gated) |

TH7 does not begin until its entry criteria are met. It has not begun.
