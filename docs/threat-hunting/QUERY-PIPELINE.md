# Query pipeline and safety

> From a concept to an executed search, with a guard in the middle that is not
> part of the model's world.

Files: `planning/query-planner.ts` · `planning/spl-optimizer.ts` ·
`planning/query-guard.ts` · `analysis/result-reducer.ts` · `types/query.ts`

---

## Intent before SPL (§12)

A `QueryIntent` is produced before any SPL text exists:

```ts
interface QueryIntent {
  id: string
  hypothesisId: string
  purpose: string
  concept: string          // the telemetry concept this query observes
  stage: QueryStage        // DISCOVERY | AGGREGATION | CANDIDATE | EVIDENCE | VALIDATION
  indexes: readonly string[]
  sourcetypes: readonly string[]
  timeRangeSeconds: number
  groupBy: readonly string[]
  requiredFields: readonly string[]
  entities?: readonly EntityConstraint[]
  provenance: Provenance
}
```

`concept` is the load-bearing field. It is what lets the analyzer refuse a
finding drawn from a concept that could not carry the behaviour — a
file-creation query cannot evidence a payload download, but both return rows.

`QueryIntent` also **cannot carry SPL**, structurally. That is how §21's "do not
directly produce arbitrary SPL here" is enforced: the analyzer's `nextIntent`
returns a `QueryIntent`, so it has no way to express a query. It goes back
through planner → optimizer → guard like any other.

---

## Progressive stages (§13)

```
DISCOVERY → AGGREGATION → CANDIDATE → EVIDENCE → VALIDATION
```

`escalate()` moves **one step at a time** and `VALIDATION` is terminal. One step
at a time is the constraint that matters: it is what stops a hunt responding to
an inconclusive count by retrieving every raw event in the index. A count that
came back inconclusive escalates to `CANDIDATE`, not to `EVIDENCE`.

The planner picks the **cheapest sufficient** stage. A mapping certified
`verified` by the live plane needs only `DISCOVERY` or `AGGREGATION`; a hunt only
reaches for raw events when the cheaper stages could not answer.

If nothing mapped, the planner produces **no intents at all** and says so — §11's
"Do not generate SPL until enough telemetry mapping exists."

---

## The optimizer (§14)

`SplOptimizer` decides whether `tstats` is admissible. It is admissible only when
**all four** hold:

1. the concept is eligible for a data model;
2. the mapping **names** a data model;
3. that model is known to the environment;
4. the model is **accelerated** and exposes **every** required field.

Anything less falls back to a raw search. §14's "do NOT blindly rewrite every
query to tstats" is therefore a set of gates rather than a comment, and the
fallback is the default rather than the exception.

Two supporting details:

- **`escapeSplValue()`** escapes backslash and double-quote, so an entity value
  taken from a threat report cannot inject a `|` command into a search string.
  Entity constraints come from untrusted text; they are escaped, not trusted.
- **`rawEventPreview`** is set from the budget's `maxEvidenceSamples`, so the
  `| head` on a raw search is bounded by the same number as the reducer that will
  consume it. They cannot drift apart.

---

## The budget (§15)

```ts
interface QueryBudget {
  maxLookbackSeconds: number
  maxResultRows: number
  maxRawEvents: number
  maxConcurrentSearches: number
  allowAllIndexes: boolean
  allowRawEvidence: boolean
  maxEvidenceSamples: number
}
```

§15: "The model does not get to override the budget." That is structural — the
budget is passed to `HuntOrchestrator` at construction and there is no
model-facing tool that accepts one. A hunt cannot ask for more.

The budget also bounds the hunt's *rounds*, not only its queries:
`maxRounds = 1 + requiredTelemetryConcepts.length * 2`, so a hypothesis that
requires five concepts gets a bounded number of attempts to walk them and then
stops.

---

## The guard (§16)

```ts
evaluate(candidate: SPLCandidate, environment): GuardDecision
// → { status: "ALLOW" | "REWRITE_REQUIRED" | "DENY", reasons: GuardReason[] }
```

A pure function over a candidate plus an environment. **It exists outside the
LLM.** §16: "Do not rely on the prompt saying 'please write efficient SPL'."

What it denies, at minimum:

| Condition | Status | Remedy |
|---|---|---|
| `index=*` or no index | DENY | name an index |
| an index not in the environment | DENY | use a known index |
| unbounded time range | REWRITE_REQUIRED | add an earliest/latest |
| a search exceeding the budget | DENY | narrow it |
| raw evidence when `allowRawEvidence` is false | DENY | use an aggregation |

Every DENY carries a `remedy` string, because a refusal a caller cannot act on
just moves the failure.

### The structural guarantee, and where it stops

`GuardedSearch` carries a `guardStatus`, and `"DENY"` is not a member of it — so a
refused query cannot be *expressed* as an executable search. `HuntOrchestrator.execute`
constructs one from a real `QueryGuard.evaluate` call and **throws** on `DENY`
rather than passing the query through:

```
refusing to execute a DENIED query
```

**This section previously said `HuntOrchestrator.execute` was the only constructor
of a `GuardedSearch`. That was true at TH6C and is not true now.** There are five
call sites, and **all five now take their status from a `QueryGuard.evaluate`
call**:

| Call site | Where the `guardStatus` comes from |
|---|---|
| `hunt-orchestrator.ts` | `QueryGuard.evaluate` — throws on `DENY` |
| `autonomy/hunt-controller.ts` | `QueryGuard.evaluate`; a `DENY` ends the action unexecuted |
| `baseline/estate-profiler.ts` | `QueryGuard.evaluate` |
| `splunk/mcp/splunk-mcp-client.ts` | `QueryGuard.evaluate`, on the queries the transport composes |
| `tools/register-threat-hunting-tools.ts` (3 sites) | `QueryGuard.evaluate`, through `admitSearch` — **fixed by GUARD-01** |

On the four pipeline paths, "this query was allowed" is an attributable fact
recorded in the query ledger (§27), asserted in
`tests/threat-hunting/synthetic-hunt.test.ts`. The fifth row was the exception: the
three search tools in the model-facing module built SPL from typed inputs and
marked it `ALLOW` themselves, and that status was passed through to the transport
unchanged. The module had no tests, which is how it survived. **GUARD-01 fixed it** —
the tools now hand their composed SPL to `admitSearch`, which evaluates the guard
and throws `GuardedQueryRefused` on `DENY` before a `GuardedSearch` exists. Recorded
in [docs/BACKLOG.md](../BACKLOG.md).

---

## Bounding what the model sees (§19)

§19: "DO NOT SEND LARGE RAW RESULT SETS DIRECTLY TO THE MODEL."

`ResultReducer` is the **only** path from a `SearchResult` to anything
model-facing. It:

- bounds rows to `maxResultRows`;
- **strides** samples (`spreadSamples`) rather than taking the first N, so a
  representative sample is representative rather than "whatever sorted first";
- reports what it dropped in `ReductionStats` — `inputRows`, `outputTopValues`,
  `samplesKept`, `samplesDropped`.

That last point is the one that keeps truncation honest. `samplesKept +
samplesDropped === inputRows` is asserted directly: a reduction that silently
drops rows produces a confident finding resting on a subset nobody counted.

---

## The eight typed tools (§17, §18)

The model-facing surface is `register-threat-hunting-tools.ts`. It contains **no**
`splunk_search(spl)` and **no** `run_any_spl(...)` — every tool's input schema
names the thing being asked about, and no field in it accepts SPL. Each declares
its permission requirement, enforced by the core's permission engine unchanged
(§18: existing filesystem permission guarantees are not weakened).

`knowledge_lookup` · `discover_telemetry` · `profile_fields` · `estimate_search` ·
`run_aggregate_search` · `run_evidence_search` · `get_existing_detection` ·
`run_hunt`

`run_hunt` is the eighth, added by TH7. It hands the pipeline to the autonomous
driver, which remains bounded by the same guard, the same budget and the same
allowed-action matrix. The surface grew by one **bounded operation**, not by a
wire primitive: the count changed, the property did not.

Any SPL executed by `run_hunt` — and by every other pipeline path — has passed
`QueryGuard`. **The three search tools were once the exception**, constructing the
`GuardedSearch` themselves marked `ALLOW` without calling the guard. They cannot
express arbitrary SPL, and the permission layer still sees the indexes they name,
but the guard's independent check was absent on that path. **GUARD-01 closed it** —
they now route through `admitSearch`, so the exception no longer exists and every
executed search in this module has passed the guard. See
[docs/BACKLOG.md](../BACKLOG.md) for the record.

---

## What the environment allows, and what the documentation claims (TH6C)

Three of the stages above gained an **optional** `reconciled?: ReconciledEnvironment`
argument. Absent means the pre-TH6C behaviour, so every existing call site is
unchanged; present means the stage reads the reconciliation's verdict instead of
deriving its own, because §17 forbids two implementations of one policy.

| Stage | Reads from the reconciled view |
|---|---|
| `TelemetryMapper` | `executionAllowed` per subject, rather than re-deriving conflicts |
| `QueryPlanner` | refuses any name whose record is not executable; clamps `timeRangeSeconds` to `planningBoundSeconds` |
| `SplOptimizer` | the `tstats` gate requires a live-verified capability, not a documented one |

### §10, the case where a rewrite looks like an optimization and is not

A `tstats` rewrite over a model that is genuinely not accelerated **does not
fail** — Splunk silently falls back to raw search. The query appears optimized
and costs exactly what it always did, which makes the documentation's word the
wrong thing to act on.

`SplOptimizer`'s gate therefore admits `tstats` only when a **live probe verified
the capability** and the model exposes every required field. Today nothing
populates `dataModelCapabilities`, so the optimized path is refused for every
model in this repository — which §24 asserts directly, on the generated SPL
rather than on a rationale line.

The efficiency suite's E/F cases pass no reconciled view, so they exercise the
legacy path and **cannot see this gate**. Cases that drive the real engine were
added beside them; without those, the suite would be green against an optimizer
that ignored verification entirely.

### §11, the bound that is not a measurement

`planningBoundSeconds` is `min(documentation's claim, live window)`. When the
evidence plane could not be read it is `undefined`, **not `0`** (§28) — zero
would be a measurement, and a consumer comparing against a threshold would read
an outage as a real bound. The documented 90-day claim is never silently
rewritten to the observed 30; both are recorded, and the query is planned against
the live-supported one.
