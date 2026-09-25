# Knowledge / evidence reconciliation

> The plane where *what the organisation documents* and *what Splunk
> demonstrates now* are compared, and a verdict is recorded about each.
>
> Engine: `src/threat-hunting/reconciliation/engine.ts`
> Ledger: `src/threat-hunting/reconciliation/ledger.ts`
> Snapshot: `src/threat-hunting/reconciliation/snapshot.ts`
> Types: `src/threat-hunting/reconciliation/types.ts`

**Status: implemented, offline-tested, NOT live-verified.** Every reconciliation
this repository has performed was between two synthetic planes. See
[What is not proven](#what-is-not-proven).

---

## The problem it solves

Before TH6C the two planes each worked and never spoke. `TelemetryMapper`
resolved conflicts inline — live-first, per field — with no record of what it
displaced and no way to express the state the brief actually needs: *documented,
but not executable*.

That inline resolution was not wrong so much as incomplete. It could answer *which
value do I use*, and could not answer *what did I decide, and why, and what did
the other plane claim*. The second question is the one an auditor asks, and the
one TH7 will need.

`ReconciliationEngine` is the single authority that answers it. §17 forbids two
implementations of the same policy, so `TelemetryMapper`, `QueryPlanner` and
`SplOptimizer` each accept an optional `reconciled?: ReconciledEnvironment` and
read the verdict rather than re-deriving it.

---

## The two planes are retained whole

`ReconciledEnvironment` **wraps** rather than extends. It holds the original
`EnterpriseKnowledge` and the original `SplunkEnvironmentProfile` untouched,
alongside per-kind resolved views and the `ReconciliationRecord[]` that explain
every resolution.

```ts
interface ReconciledEnvironment {
  knowledge: EnterpriseKnowledge          // the ORIGINAL (§2)
  profile: SplunkEnvironmentProfile       // the ORIGINAL (§2)
  fields: readonly ReconciledField[]
  indexes: readonly ReconciledIndex[]
  sourcetypes: readonly ReconciledSourcetype[]
  dataModels: readonly DataModelReconciliation[]
  retention: readonly RetentionDecision[]
  detections: readonly DetectionReconciliation[]
  records: readonly ReconciliationRecord[]
  planningBoundSeconds?: number
  knowledgeAvailability: KnowledgeAvailability
  evidenceAvailability: EvidenceAvailability
  snapshotId: string
  createdAt: string
}
```

### Why not an extension, and why not a merged blob

§3 forbids the merged blob, and names the shape it means. Forbidden:

```ts
{ field: "process_command_line", confidence: 0.93 }   // provenance collapsed
```

Required:

```ts
{ subject: "process_command_line",
  knowledgeValue: "CommandLine",       // retained as TEXT
  liveValue: "coverage 96%",           // retained as TEXT
  state: "schema-drift",
  selectedValue: "process_command_line",
  resolutionReason: "…",
  knowledgeFactIds: [...], evidenceFactIds: [...] }
```

Once two sources are averaged into one number, neither can be examined again and
no consumer can ask which plane said what. `knowledgeValue` and `liveValue` are
retained as text and are never overwritten — §5 requires it, because "our runbook
is stale about `process_command_line`" is a *finding about the documentation*,
and it is only reachable if the documentation's claim is still there to read.

`SplunkEnvironmentProfile` is a published shape used by twelve-plus test call
sites. Extending it would force every existing fixture to grow reconciliation
fields and would put two sources of truth for one fact in one object — the blob
§3 names.

---

## The states, and the execution gate

| Knowledge | Live | State | `selectedValue` | `executionAllowed` |
|---|---|---|---|---|
| absent | present, verified | `live-only` | live | **true** (§7) |
| present | absent | `knowledge-only` | — | **false** (§6) |
| present | present, agrees | `aligned` | live | true |
| present (A) | present (B), A absent, `renamedTo: B` | `schema-drift` | **B** | true (§8) |
| present | present, coverage < `MIN_GROUPBY_COVERAGE` | `coverage-drift` | live, filter-only | true (§9) |
| present, older than live sample | present | `knowledge-stale` | live | true |
| neither | neither | `unresolved` | — | false |

`MIN_GROUPBY_COVERAGE` is reused from `planning/telemetry-mapper.ts`, not
redefined — a second copy of a threshold is a second policy.

### `live-only` is not an error (§7)

New telemetry, documentation lag, a migration mid-flight, a temporary source.
The record says so in those terms and the subject stays executable, because live
observation is the authority for what exists. Reporting it as a fault would make
the drift report noisy enough that a real problem went unread.

### `knowledge-only` is not executable (§6)

A documented index or field that live observation did not find may well exist —
and no query may be planned on it. `selectedValue` is **absent** rather than
empty-string, so building a `QueryIntent` on it is unrepresentable rather than
merely discouraged. An empty string is a value a query could be built on.

### Zero coverage is absence, not sparse coverage

The distinction that caught a real bug during development. `profileFields`
returns a row for every field the sourcetype *declares*, including ones no event
carries, with `coverage: 0`. Treating `coverage < threshold` as coverage-drift
therefore classified `CommandLine` — a field live positively does not have — as
"present but populated on 0% of events, usable for filtering", which is false in
both halves and which shadowed the rename path entirely.

So the live-first loop skips `coverage <= 0`, and the set that answers *did live
observe this name* is filtered the same way. A zero-coverage row is the live
plane saying *this name is declared and empty*, which is a different claim from
*this name is present on 12% of events*.

---

## §5: no confidence arithmetic

Conflicts are resolved by **verification class**, never by comparing numbers. A
document claiming 0.99 certainty loses to a live observation, and a document
claiming 0.1 loses the same way for the same reason. Numeric confidence rides
along in the records as metadata and is never read to make a decision.

If it were read, a confident document could outrank a verified observation —
which is the failure §5 names. `resolvePreference` (`types/provenance.ts`) is the
one implementation of "live wins, knowledge retained", and the engine is built
on it rather than on a second copy of the rule.

---

## §16: policy in code, never a model

It would be possible to ask a model *"knowledge says X, Splunk says Y, which
should we trust?"* and it would often answer well. It would also be
non-deterministic, unauditable, and impossible to test — and the answer is not
actually a matter of judgement:

> For what **exists in Splunk now**, live observation is authoritative.
> Documentation is authoritative about what the organisation **intended**.

Those are different questions, so there is no conflict to adjudicate. Live wins
the first; knowledge is retained because it answers the second. **No model is
consulted anywhere in the reconciliation module, and none of its outputs is free
text.**

---

## The load-bearing integrations

### §10 — the `tstats` gate

`model.accelerated` is a documentation claim. A `tstats` rewrite over a model
that is genuinely not accelerated **does not fail** — Splunk falls back to raw
search — so the query appears optimized and costs exactly what it always did.
That is why §10 requires live verification rather than the document's word.

`SplunkEnvironmentProfile.dataModelCapabilities` is where live verification goes.
**Nothing populates it**, and that is the honest state rather than a gap:
`SplunkProvider` exposes no data-model capability probe. The alternative — letting
the *absence* of a probe stand in silently as the verdict — would make the same
statement with none of the auditability, because a reader could not tell "we
verified and it is off" from "we cannot verify".

So today every acceleration claim is unverified and the gate refuses. The path to
enabling it is visible in the type instead of implied by an absence, and the day
a probe exists the optimizer's gate needs no change to become reachable.

### §11 — retention

`planningBoundSeconds` is `min(documentation's claim, live window)`. When the
live plane is unobserved it is **`undefined`, not `0`** (§28) — zero would be a
measurement, and a consumer comparing against a threshold would read an outage as
a real bound.

The documentation is never silently rewritten. `RetentionDecision` records the
knowledge claim, the live window and the selected bound as three separate fields,
so "our runbook says 90 days and we can only search 30" is reportable.

### §12 — existing detections

A separate vocabulary, and today only `documented`, `status-unknown` or
`stale-documentation` are reachable. `live-verified` is **unreachable**:
`SplunkProvider.lookupDetection` is a documented stub, so no provider can inspect
saved searches. A guard test asserts it, so the day someone makes it reachable
they have to mean it.

Documented is not active. Collapsing them would report a runbook entry as a
running detection.

---

## Failure is not negative evidence (§28)

The list of equivocations a plausible implementation makes by accident:

| failure | is NOT | why it matters |
|---|---|---|
| knowledge failure | a gap | a hunt reports a well-evidenced negative when it asked nobody |
| evidence failure | an absent environment | documentation gets promoted to current-environment truth |
| profile failure | zero coverage | an outage counts as a real zero in any threshold computation |
| timeout | no events | a transient outage becomes a finding of absence |
| `not-found` | provider unavailable | an enterprise that documents nothing is reported as broken |

Every one of those pairs is a failure on the left and a FACT on the right. This
is §9's rule — *absence of knowledge is not evidence of absence* — generalised
past the knowledge plane.

**These distinctions survive serialization.** A distinction held only in a live
object disappears the moment the result is written to a file, a queue or an API
response — and the consumer of that JSON is exactly who needs to know the hunt
ran blind. Tests assert the degradations survive `JSON.stringify`.

---

## Availability, derived from the ledger (§1)

Availability is derived from **this batch's** knowledge-ledger records, not from
provider-specific properties on the provider object. An earlier revision read
`lastRetrievalFailed` / `lastFailureCategory` off the provider — properties not
on `KnowledgeProvider` — which coupled the orchestrator to one implementation's
internals.

Per required operation:

| status | verdict |
|---|---|
| `success`, `partial` | answered |
| `not-found` | **answered nothing — an ANSWER, not a failure** |
| `provider-error`, `timeout`, `invalid` | failed |

`available` requires every required operation answered. A failure on a
**non-required** operation does not degrade the hunt: a `fields` lookup on a
sourcetype the hypothesis never needs is not a knowledge outage, and folding it
in would make the flag noisy enough that a real degradation went unread.

### The trap this had to avoid

`NotebookLMKnowledgeProvider` never sets `hypothesisId`, so deriving availability
via `forHypothesis(id)` would see **zero** provider failures and report
`available` for a completely dead knowledge plane — reproducing exactly the bug
§1 exists to kill. Hence batch ids captured locally from
`KnowledgeLedger.record`'s return value, with the adoption pass adding the
provider's own record ids to the same list.

---

## Degraded modes (§20–§22, §25)

Four modes, all completing without crashing:

| mode | behaviour |
|---|---|
| both available | normal |
| knowledge unavailable | hunt continues on evidence; marked `knowledgeDegraded: true` |
| evidence unavailable | knowledge is **not** promoted to current-environment truth; every index `executionAllowed: false` |
| both unavailable | explicit **insufficient-environment** result; **no `DetectionCandidate`** |

Both-unavailable is the one that used to crash the hunt outright —
`#loadKnowledge` ran its four lookups through an unguarded `Promise.all`, and a
throwing provider took the whole `run()` down. §22 requires an explicit
insufficient-environment result instead, and it is unreachable if the first
plane's failure aborts the run.

Under evidence-blind, every subject is recorded as unverifiable rather than
reconciled against an empty profile. An empty profile is not an environment with
nothing in it, and reconciling against one would silently promote documentation
into a fact about the running system — the hazard §21 names by hand.

---

## Where it plugs in

`TelemetryMapper`, `QueryPlanner` and `SplOptimizer` each gained an **optional**
`reconciled?: ReconciledEnvironment`. Absent means the pre-TH6C behaviour, so
every existing call site and test kept passing unchanged — including the
efficiency suite's E/F cases, which is why those alone cannot see the §10 gate
and why explicit reconciled-path cases were added beside them.

Present means the mapper reads `executionAllowed` instead of re-deriving
conflicts, the planner refuses any name whose record is not executable and clamps
`timeRangeSeconds` to `planningBoundSeconds`, and the optimizer's `tstats` gate
requires a live-verified capability.

---

## What is not proven

**Implemented:** the state vocabulary, the execution gate, the retention bound,
the drift report, the snapshot and its immutability, the four degraded modes, the
§26 ledger cross-link.

**Offline-tested:** all of the above, 387 tests, against synthetic planes.

**Live-verified: NO.** No Splunk server, no NotebookLM server, no MCP server
exists in this environment. No real enterprise's drift has been reconciled. The
§31 dual-plane smoke was **skipped honestly** rather than approximated — and
synthetic reconciliation must never be presented as live verification.

**Not attempted, by the brief's own instruction:** the autonomous model loop
(§29, that is TH7), production detection publishing (§30), and any prompt-to-SPL
path.
