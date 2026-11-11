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
evaluate(candidate: SPLCandidate, intent: QueryIntent, budget: QueryBudget, environment): GuardDecision
// → { status: "ALLOW" | "REWRITE_REQUIRED" | "DENY", reasons: GuardReason[] }
```

A pure function over a candidate plus an environment. **It exists outside the
LLM.** §16: "Do not rely on the prompt saying 'please write efficient SPL'."

The `intent` argument is TW-01's addition. The interval a query runs over used to
be recoverable only from the SPL text, by regex; it now travels as
`QueryIntent.window` and the text is read **only to verify**. See *The time
contract* below.

What it denies, at minimum:

| Condition | Status | Remedy |
|---|---|---|
| `index=*` or no index | DENY | name an index |
| an index not in the environment | DENY | use a known index |
| no time bound, or one that cannot be trusted | DENY | render the window as an absolute epoch pair |
| a window wider than 604 800 s | DENY | ask for at most seven days |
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

## The time contract, and the 7-day ceiling (TW-01)

A search is an interval. Until TW-01 the interval was *implied*: composed queries
carried `earliest=-<n>s latest=now`, the guard regexed that back out, and nothing
carried an absolute window. On an estate whose data is not adjacent to the wall
clock — which is every real one — that is a search pointed at a period with nothing
in it, and its zero rows read as a quiet estate.

### What Splunk actually accepts — measured, not assumed

| Question | Answer | How it was established |
|---|---|---|
| In-SPL ISO 8601 | **NO** | `Invalid value "2016-08-01T00:00:00.000+00:00" for time term 'earliest'` |
| In-SPL bare epoch | **YES** | `earliest=1470009600 latest=1470013200` → 35 540 rows |
| In-SPL `MM/DD/YYYY:HH:MM:SS` | yes, quoted | works, but timezone-naive; not used |
| Job parameters | epoch **only** | `08/01/2016:…` → `Invalid earliest_time` |
| Interval semantics | **`[earliest, latest)`** | `earliest == latest` → 0; `[X, X+1)` → 12 |
| In-SPL term vs job parameter | **the in-SPL term wins** | a deliberate conflict returned the same 35 540 |
| The server's echoed `Time:` line | **not the executed window** | printed `-24h → now` while genuinely scanning 2016 |

The last two rows are why this section exists. The transport's job parameters were
once believed to *override* the SPL, which made "we send no window" look like the
defect. It is not: an in-SPL time term wins, and the `-24h` in the echoed header is
the job parameter being printed back, not a statement about what ran.

### The representation, decided once

| Aspect | Decision |
|---|---|
| In TypeScript and configuration | ISO 8601 UTC. `+0000` (what `list_indexes` emits) is normalised to `+00:00` before parsing |
| In SPL and job parameters | **Unix epoch seconds**, because that is the only form Splunk accepts in both positions |
| Semantics | `[earliest, latest)`, `latest` exclusive |
| The clock | `now` is read in exactly **one** function, `resolveWindow`, and **never written into SPL** |

`search-window.ts` is the only module that converts between the two. `renderWindow`
is the only function that turns a window into SPL text, and it emits an absolute
epoch pair — so "the executed window is the recorded window" is an equality of two
integers rather than a hope that two clocks agree.

### The ceiling

```
0 < latest − earliest <= min(604800, budget.maxLookbackSeconds)
```

604 800 s is seven days. It is **not a budget**: no caller, configuration or budget
may raise it, and a *smaller* `maxLookbackSeconds` still binds beneath it. Missing,
unreadable, unbounded, or resolvable-only-against-a-second-clock time terms are all
**DENY**. Exactly seven days is ALLOW; seven days and one second is DENY.

The ceiling is on **width, not on age**. One hour in August 2016 is ALLOW; eight
days of last week is DENY. Forbidding *old* data is a retention question and a
different field.

### Three mechanisms, deliberately kept apart

These are not the same operation, and conflating them is how a ceiling becomes a
silent truncation.

| Case | Who stated the window | Mechanism | Behaviour |
|---|---|---|---|
| A **request** wider than 604 800 s | the caller, explicitly | **DENY** | refused; never rewritten, truncated or split |
| A **repo default** wider than 604 800 s | the pipeline's own constant | **CLAMP at construction** | `clampLookbackSeconds()` reduces it *before* a `SearchWindow` exists — generation, not rewrite |
| Within the ceiling but over a smaller budget | the caller vs the operator | **REWRITE** | `query-guard.ts` clamps to the budget |

The line between them: `maxLookbackSeconds` is an **operator cost knob** — the
operator has already said what they will pay, so the guard may mechanically satisfy
it. The seven-day ceiling is **policy**, and the guard must never satisfy it by
substitution. *The guard rewrites toward a budget; it denies against a ceiling.* In
the current code the time budget's `rewrite()` branch is unreachable — the reason is
pushed as a DENY and DENY wins — so no over-budget window has ever been narrowed and
executed.

The clamp is why the 30-day constants in `query-planner.ts`, `hunt-controller.ts`,
`planner.ts` and `detection-builder.ts` **did not have to change**. They are the
repo's stated intent about how much history is worth hunting; the clamp applies once,
where a window is built, so the planner never states a window its own guard would
deny. `action-validator.ts`'s `MAX_REQUESTED_TIME_RANGE_SECONDS` is the one constant
that *did* change: at 400 days it was a validation ceiling fifty-seven times the hard
limit, so validation admitted requests the guard would refuse. Validation and
enforcement now agree.

### No automatic multi-window scanning

A request wider than the ceiling is **denied**, not clipped and not split into
several ≤7-day searches. Each individual query would pass the guard while the
cumulative cost is exactly what the ceiling exists to prevent. A multi-window policy
would need cumulative query limits, its own resource budget and explicit
authorisation; it is a named seam, not built.

### Which relative forms are readable

The parser is the one reader of time out of SPL text, and it is **fail-closed**:
what it cannot read it refuses rather than guessing. Its scope is the *outside* of
quotes — a time-looking term inside a quoted value is not a time term.

| SPL time form | Read as | Verdict |
|---|---|---|
| `earliest=-30d`, no `latest` | relative, reach 30 d | allowed if ≤ ceiling — anchored at the estate's present |
| `earliest=-30d latest=now` | relative, reach 30 d | allowed if ≤ ceiling — `now` **is** the anchor, so consistent |
| `earliest=-30d latest=-29d` | **invalid** | **DENY** — a second anchor, and reading it as 30 days is wrong by 29 |
| any relative `latest` other than `now` | **invalid** | **DENY** — a second anchor |
| absolute `earliest` and `latest`, `e < l` | closed absolute | allowed if width ≤ ceiling and inside the estate |
| absolute `earliest` with no `latest` | none | **DENY** |
| `latest` with no `earliest` | none | **DENY** |
| two `earliest`, or relative mixed with absolute | invalid | **DENY** |
| any subsearch `[…]` | invalid | **DENY** — bound propagation cannot be proven, and nothing we generate uses one |

**No generated SPL contains `latest=now` or a relative `earliest`.** The only route
to a relative form is foreign SPL handed in by a caller; it resolves against the
estate anchor, and where the estate has its own present the two clocks disagree and
it is refused.

### Typed data is the source of truth; the text is the check

For system-generated SPL the window arrives as `QueryIntent.window`. The SPL's own
terms are parsed back **only to verify**, and a disagreement between the typed
window, the SPL modifier and the job parameter is a DENY rather than a silent
preference. Because generated SPL is always an absolute pair, that check is
equality — not the re-derivation of a relative form.

This is what closed the `earliest=-30d latest=-29d` hole: the old regex read the
first term, ignored the second, and reported a 30-day window for a query that means
one day twenty-nine days ago. The search ran either way.

### The estate domain is not a search window

```ts
estateWindow?: { earliest: string; latest: string }   // SplunkEnvironmentProfile
```

The time **domain** the estate occupies: weeks, months or years. It is
configuration, it is authoritative, and it is **never handed to an SPL composer and
never sent to Splunk**. A `SearchWindow` is one query's interval, inside that
domain, at most seven days wide. `SplunkProvider.estateWindow` exposes it, and the
profile builders carry it onto the environment; there is deliberately no default,
because a default silently points somewhere.

`list_indexes` reports the **timestamp of the last event**, which is inclusive;
`estateWindowFromExtent` pushes it one second forward, because taking it directly
would exclude the estate's final second. The declared domain is then **validated**
against the observed extent, never substituted by it: non-intersection is a refusal
naming both windows, and a missing extent is the status `extent-unknown` — a
statement about what the metadata did not say, not a zero.

**Partial overlap is not coverage.** An overlap check says the two intervals meet.
It does not say the search saw all the data, and the provider must never report that
it did.

### Six outcomes, and one of them is named for success

`SearchResultMeta.outcome` replaced a hard-coded `status: "success"`, which made a
failed search unrepresentable at that layer.

| Outcome | Meaning |
|---|---|
| **`complete`** | ran over *this* window and returned rows |
| **`no-data`** | ran over *this* window and matched nothing |
| **`partial`** | ran, results truncated or incomplete |
| **`search-failed`** | never completed — never reported as `no-data` |
| **`insufficient-environment`** | ran, but the estate lacks what the query needs |
| **`unknown`** | the transport could not account for the run at all |

`unknown` is the sixth, and it exists because the honest answer to "what happened"
is sometimes "we could not tell" — and that must not be spelled `no-data`. Callers
that catch an error record the outcome rather than letting an empty row set read as
an estate with no events: `BacktestResult.evaluable` is false for the outcomes that
did not search the window, and `estate-profiler` reports `unverified` rather than
`no-data` where the run was not accounted for.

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
