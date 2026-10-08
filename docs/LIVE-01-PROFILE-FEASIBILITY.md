# LIVE-01 Phase C — Field-Profile Feasibility (U4)

> **Status: FEASIBILITY ANALYSIS ONLY. No code, no dependency, no configuration,
> no environment variable and no deployment change is made by this document.**
> No Splunk server was contacted.

Resolves U4 from [LIVE-01-RUNTIME-DECISION.md](LIVE-01-RUNTIME-DECISION.md) §6:

> Whether `profileFields()` can be served at all. There is no dedicated profiling
> tool; it must be synthesized from an aggregation. If it cannot produce a real
> denominator, then `RawFieldProfile.population` is unobtainable and §10's
> coverage guarantee — the one `backtest-outcome.ts` depends on to tell
> `inconclusive` from `no-firing` — is unreachable live.

**Answer: FEASIBLE, but not with the currently selected implementation, and not
by the mechanism U4 assumed.** The denominator is obtainable from Splunk itself
via a bounded aggregate; it is *not* obtainable from `@tocharianou/splunk-mcp`.
Details in §2 and §9.

---

## 1. What was read

| Source | What it established |
|---|---|
| `@tocharianou/splunk-mcp@1.0.1` — `dist/splunk-tools.js`, `dist/src/handlers/{indexes,search}.js` | The complete tool surface and the exact SPL/REST call each tool makes. Unpacked, not installed. |
| `src/threat-hunting/splunk/mcp/transport.ts` | `RawFieldProfile`, `BoundedQuery`, the five-method transport contract |
| `src/threat-hunting/splunk/splunk-mcp-provider.ts` | `profileFieldCoverage`, the coverage derivation |
| `src/threat-hunting/reconciliation/engine.ts`, `types/telemetry.ts` | The §10 gate and its inputs |
| `src/threat-hunting/autonomy/hunt-controller.ts` | The snapshot builder |
| `docs/LIVE-01-PLAN.md`, `docs/threat-hunting/MCP-ADAPTER.md` | S3/S8 assertions, the adapter's own account of itself |

---

## 2. Mechanism-by-mechanism trace

Six possible sources of a denominator. Each is traced to what the implementation
**actually does**, read from its source rather than assumed.

### M1 — A dedicated field-profiling tool

**Does not exist.** The complete registered tool surface is six tools:

| Tool | Emitted call | Returns |
|---|---|---|
| `search_splunk` | REST search job, free SPL | formatted text, `max_results` default 100 |
| `splunk_health_check` | `/services/server/info` + apps | text |
| `list_indexes` | `GET /services/data/indexes?count=200` | text |
| `get_index_info` | `GET /services/data/indexes/<name>` | text |
| `get_indexes_and_sourcetypes` | `tstats` job | text |
| `list_saved_searches` | saved-search REST | text |

There is no `profile_fields`, no `get_field_summary`, nothing field-shaped.

| | Result |
|---|---|
| What it returns | nothing — absent |
| Same population as `presentCount` | n/a |
| Exact / estimated / unavailable | **unavailable** |
| Boundable by `QueryGuard` | n/a |
| Raw-SPL execution outside the boundary | n/a |

### M2 — Index/sourcetype metadata (`list_indexes`, `get_index_info`)

`list_indexes` returns `totalEventCount` per index from the **index metadata
REST endpoint**. `get_index_info` returns the same plus `minTime`/`maxTime`.

| | Result |
|---|---|
| What it returns | a per-index lifetime event count from index metadata |
| Same population as `presentCount` | **NO.** It is not scoped to a sourcetype, not scoped to a time window, and — decisively — **not scoped to the same window the numerator would be measured over.** |
| Exact / estimated / unavailable | exact for what it counts, but it counts the wrong thing |
| Boundable by `QueryGuard` | n/a — it is not a search; the guard never sees it |
| Raw-SPL outside the boundary | no — but it is also not guard-reachable, which is its own problem |

**This mechanism cannot produce a valid denominator.** §4 requires numerator and
denominator to refer to the same estate slice; a lifetime index-wide count is a
different slice from a windowed sourcetype-scoped numerator. Using it would
produce a coverage figure that is arithmetically well-formed and semantically
false — exactly the §10 failure.

### M3 — `get_indexes_and_sourcetypes` (a bounded `tstats` aggregate)

Its emitted SPL, verbatim from `indexes.js`:

```spl
| tstats count WHERE index=* earliest=${timeRange} latest=now BY index sourcetype | sort - count | head ${maxIndexes * 10}
```

This **does** produce a per-sourcetype event count over an explicit time window
(`time_range`, default `-7d`). It is the closest thing to a useful denominator
available from this implementation.

Four problems, two of them disqualifying:

| | Result |
|---|---|
| What it returns | per-`index sourcetype` counts over a window — a real denominator shape |
| Same population as `presentCount` | **potentially yes in shape**, but see below |
| Exact / estimated / unavailable | exact, within the window |
| Boundable by `QueryGuard` | **NO** — and this is disqualifying. See M3a |
| Raw-SPL outside the boundary | **YES** — see M3b |

**M3a — it is not guard-reachable.** The SPL is minted *inside* the server
handler from a `time_range` string argument. It never passes through
`QueryGuard`, never becomes a `BoundedQuery`, and the caller cannot bound it.
It also hardcodes `index=*` — the one pattern `QueryGuard` denies outright.

**M3b — it emits `index=*` unconditionally.** This directly violates LIVE-01's
standing restriction ("no `index=*`") and the guard's first DENY reason. Using
this tool as designed would put an all-index `tstats` on the wire from a path our
guard cannot see.

**M3c — it is a text-rendering tool, not a data API.** The handler builds
`lines.push(...)` strings and returns `lines.join('\n')`. The counts arrive as
formatted text with `toLocaleString()` separators, truncated to 10 sourcetypes
per index. A client would have to parse human-facing prose to recover numbers —
the exact anti-pattern `MCP-ADAPTER.md` §5 and §11 exist to prevent.

**M3d — `sort - count | head ${maxIndexes * 10}` truncates by index count.**
`maxIndexes` defaults to 20, so the head is 200 rows. The denominator for any
given sourcetype is present only if that sourcetype survived the global sort.

### M4 — A bounded aggregate query through `runBoundedQuery`

The transport's own `runBoundedQuery(query: BoundedQuery)` exists precisely for
this, and `BoundedQuery` cannot be constructed without a `GuardDecision`.

The needed SPL is elementary and is the *same* `tstats` shape M3 uses:

```spl
| tstats count WHERE index=<scoped> sourcetype=<scoped> earliest=<w> latest=<w>
```

and for a single field's numerator:

```spl
| tstats count WHERE index=<scoped> sourcetype=<scoped> <field>=* earliest=<w> latest=<w>
```

| | Result |
|---|---|
| What it returns | an exact count over an explicit window, scoped to one index+sourcetype |
| Same population as `presentCount` | **YES** — both measured by the same operator over the same window and scope |
| Exact / estimated / unavailable | **exact** |
| Boundable by `QueryGuard` | **YES** — it becomes a `BoundedQuery`, guard-scoped, index-scoped, window-bounded |
| Raw-SPL outside the boundary | **NO** — it travels the existing guarded path |

**This is the mechanism that works.** It requires no new tool: it is the
existing generic `search_splunk`, reached through our guarded transport exactly
as `runAggregateSearch` already is.

### M5 — Event-count query via `search_splunk` directly

`search_splunk` accepts free SPL and a time window, so a client *could* send the
denominator query through it. But reaching it directly means bypassing
`BoundedQuery` — i.e. executing raw SPL outside the `SplunkMCPProvider`
boundary.

| | Result |
|---|---|
| What it returns | the same count as M4 |
| Same population as `presentCount` | yes |
| Exact / estimated / unavailable | exact |
| Boundable by `QueryGuard` | **only if routed through M4's path** |
| Raw-SPL outside the boundary | **YES, if called directly** |

Same query, different routing. M4 and M5 are the same mechanism; the choice
between them is exactly the boundary `MCP-ADAPTER.md` §3 was built around. **M5
called directly is not permissible.**

### M6 — Any other mechanism

Exhausted. `splunk_health_check` returns server version and app list;
`list_saved_searches` returns detection rules. Neither carries field or event
statistics. The implementation has no field-summary, no data-model, and no
`/services/data/models` call — which is separately relevant to the §10 gate
(§6.4).

---

## 3. Can `profileFields()` build numerator and denominator from one population?

**Yes — but only via M4, and the currently selected implementation gives it no
shortcut.**

The construction that satisfies §4's "same estate slice" requirement:

1. **Denominator.** One guarded `tstats` aggregation over an explicit index and
   sourcetype, bounded by the existing window: `count` with no field predicate.
   This is the number of events the profile is taken over — M4, exact.
2. **Numerator, per field.** The same aggregation with the field predicate
   (`<field>=*`) over the *identical* index, sourcetype, and window. Exact.
3. **`coverage = presentCount / population`** — both measured by the same
   operator over the same slice, in the same window, under the same guard.

This is the shape `RawFieldProfile` already describes (`presentCount`,
`population`), and the shape `splunk-mcp-provider.ts` already consumes:

```ts
const measured = entry.coverage !== undefined ||
  (entry.presentCount !== undefined && entry.population !== undefined)
const coverage = measured ? clamp01(
  entry.coverage ?? (entry.population > 0 ? (entry.presentCount ?? 0) / entry.population : 0)
) : 0
```

**No change to that derivation is needed.** The contract is ready; only the
transport's `profileFields` method lacks a producer (§9).

**One cost worth stating.** M4 measures each field with its own aggregation, so
profiling *N* fields costs *N+1* guarded searches rather than one. The
alternative — a single `<field1>=* <field2>=*`-style multi-count — is not
expressible in one `tstats` without either a `by` on a synthesized field or N
separate counts, and inventing that is beyond this document's scope. The cost is
real and should be bounded by the existing `maxProfiledFields` cap.

---

## 4. Can `coverage = presentCount / population` be proven?

Against the five stated conditions:

| Condition | Status via M4 |
|---|---|
| `population > 0` | **Provable.** The count is returned by the backend; when it is 0 the provider already guards with `population > 0` before dividing, and reports `coverageMeasured: false` rather than a fabricated 0 (§10 compliance already implemented) |
| Measured over an explicit time range | **Provable.** The window is an input to the aggregation, and `overSeconds` is already carried on `FieldCoverageDetail` |
| Numerator and denominator, same estate slice | **Provable.** Identical index, sourcetype, and window; the only difference is the field predicate |
| No fabricated or inferred denominator | **Provable.** The count comes from the backend. Nothing divides an estimate, and nothing reuses a lifetime index count (M2) |
| `coverage = presentCount / population` | **Provable** |

**The statement is provable — via M4. It is not provable via M2 or M3, and both
would produce a plausible-looking number that fails one of these conditions.**

---

## 5. Consequences

### 5.1 `FieldCoverageDetail`

Unchanged. Its fields (`field`, `coverage`, `presentCount?`, `population?`,
`coverageMeasured`, `overSeconds`, `raw`) already express exactly what M4 can
supply. No widening, no new field.

### 5.2 `BacktestOutcome`

**This is where U4's answer actually lands, and the finding is narrower than
feared.** Tracing `backtest-outcome.ts`, the live/fake distinction is:

```ts
const limitingFields = limitingFieldsFor(result.coverage, plan)
for (const reading of plan?.coverage ?? []) {
  if (!readingCouldShow(reading)) limiting.add(reading.subject)
}
function readingCouldShow(reading) {
  if (reading.state !== "aligned") return false
  return reading.assumedCoverage !== undefined && reading.assumedCoverage > 0
}
```

Adequacy is derived from **`DetectionQueryPlan.coverage`** — `PlanCoverageReading`,
which carries `documentedCoverage`/`liveCoverage`/`assumedCoverage`.
`assumedCoverage` is an **assumption recorded before execution**, not a live
measurement. So `classifyBacktest` does **not** read `FieldCoverageDetail` or the
live `population` for its `inconclusive`-vs-`no-firing` decision.

**Therefore U4 does not block `BacktestOutcome`.** The four-way separation is
reachable live without any live field profiling at all. The dependency the
runtime-decision document feared is real but indirect: a live `population` is
what would let the *plan* record an honest `assumedCoverage` rather than an
assumed one — it sharpens the input, it is not the input.

### 5.3 `#coverageInsufficient`

**Unchanged and still protected.** That defect was a falsy-empty-string read, and
its fix is the `evaluable` → `firings` → adequacy ordering plus
`readingCouldShow`'s `!== undefined && > 0`. None of that consults the live
denominator. M4's availability makes the *plan* better-informed; it does not
become load-bearing for the defect's fix.

### 5.4 TH6C §10 `tstats` gate

**U4 does not unblock this, and the reason is not the denominator.** Tracing
`dataModelCapabilities`:

- It is consumed at `reconciliation/engine.ts:548` and
  `hunt-controller.ts:1426`.
- **Nothing in `src/` produces it.** The snapshot builder
  (`hunt-controller.ts:~1808`) constructs `SplunkEnvironmentProfile` with
  `indexes`, `sourcetypes`, `fields`, `dataModels`, `guidelines`,
  `disagreements`, `lastVerifiedAt` — and **omits `dataModelCapabilities`
  entirely**.

The field is optional, so this compiles and the gate reads `?? []`. The gate is
unreachable because **no probe populates the field**, which is an absent
component, not a missing denominator. `@tocharianou/splunk-mcp` has no
data-model tool either (no `/services/data/models` call anywhere in its source),
so even a complete denominator would not reach it.

**U6 in the runtime-decision document should be re-scoped**: it is blocked by a
missing data-model probe, not by U4.

### 5.5 LIVE-01 S3

**Downgraded from "verify" to "verify-and-record", and it needs a new
sub-assertion.** S3 originally asserted that a coverage figure carries its
population. The M4 finding adds a specific hazard S3 must now catch:

> The server's discovery tool (`M3`) returns per-sourcetype counts that look like
> denominators but are window-scoped text, truncated, and produced behind an
> unguarded `index=*`. S3 must assert the denominator came from the **guarded**
> path (M4), not from a parsed text rendering of M3.

Without that assertion, a future implementer could satisfy S3's letter by
scraping the discovery tool's prose — producing coverage numbers that fail §4.

### 5.6 LIVE-01 S8

**Unblocked, and now better understood.** S8 asserts a real `0` classifies as
`inconclusive` rather than `no-firing` unless the estate could have shown the
rule. Per §5.2 that decision reads the *plan's* `assumedCoverage`, not a live
measurement — so S8 can run and is meaningful without resolving U4 at all. S8
should additionally record whether a live denominator was available, so the
difference between "adequacy assumed from the plan" and "adequacy grounded in a
live measurement" is visible in the result rather than inferred.

---

## 6. The exact bounded operation needed

Specified here, and **now implemented as M4** — see §8. What follows is the
specification the implementation was written against, kept in its original form
so the implementation can be read against it rather than against a description of
itself.

**Semantic operation:** measure a field's presence over one explicit population.

**Inputs**

| Input | Meaning |
|---|---|
| `index` | an explicit index, never `*` |
| `sourcetype` | the sourcetype whose population is being measured |
| `overSeconds` | the window; the same value already carried as `FieldCoverageDetail.overSeconds` |
| `field` | the field whose presence is counted |

**Outputs, per field**

| Output | Meaning |
|---|---|
| `presentCount` | events in the population where `field` is present |
| `population` | events in the window for that index+sourcetype — **the denominator** |
| `sampleValues?` | bounded sample values, subject to `maxSampleValues` |

**Constraints the operation must hold**

1. Denominator and numerator must be produced by the **same** window, index and
   sourcetype — one population, two predicates.
2. It must reach the server only through `runBoundedQuery` with a
   `BoundedQuery` built from a `GuardDecision`. **No direct `search_splunk`.**
3. It must not use `get_indexes_and_sourcetypes` (M3) — `index=*` and unguarded.
4. It must not use index metadata (M2) — a lifetime count is a different slice.
5. A zero population must yield `coverageMeasured: false`, never `coverage: 0`
   presented as a finding. The existing derivation already does this.
6. It costs `N+1` guarded searches for `N` fields; the existing
   `maxProfiledFields` cap must bound `N`.

**Note on the closure this exposes:** this operation is a *client-side*
composition. It is built from `runBoundedQuery` calls that the transport already
declares. **No new MCP tool, no new wire field, and no new server capability is
required** — which is why this is FEASIBLE despite §7's blocker.

---

## 7. What is blocked, precisely

`@tocharianou/splunk-mcp` **cannot serve `profileFields` as a transport method**,
and this is the one genuine blocker.

`SplunkMCPProvider.profileFields` calls
`this.#transport.profileFields(index, sourcetype, overSeconds, fields)`. The
transport is injected. **No concrete transport implementation exists in `src/` at
all** — the only two implementations in the repository are test doubles
(`FakeMcpTransport`, `ScriptedSplunk`), and both are in `tests/`.

So the chain `SplunkMCPProvider → SplunkMCPTransport` has no live link, and the
selected server offers no field-profiling tool to build one from naively. **The
blocker is the missing client, not the missing denominator.**

Building it means composing `profileFields` out of `runBoundedQuery` calls (§6)
rather than mapping it to a tool. That is design work for Phase D — this document
does not do it, and per its constraints must not.

**A second, independent blocker:** the same server emits `index=*` in its own
discovery tool (M3), so a client that maps `discoverSourcetypes` onto
`get_indexes_and_sourcetypes` naively would send an all-index query our guard
never sees. Any Phase D client must route discovery through the guarded path too.

---

## 8. What was explicitly not done

- No code written; no source, test, dependency or configuration changed.
- Nothing installed — the package was unpacked to a scratch directory and
  removed.
- No Splunk contacted; no credentials sought.
- No MCP tool, wire field, or environment variable invented. Every tool name,
  SPL string and REST path quoted above is from the implementation's own source.
- No workaround invented for the blocker in §7 — it is stated as a blocker.

---

## 9. Status

# CONDITIONAL

**Evidence for FEASIBLE:**

- `coverage = presentCount / population` **is provable**, satisfying all five
  conditions in the brief — but only via M4, the guarded bounded aggregate.
- M4 needs **no new MCP tool, no new wire field, and no new server capability**.
  It uses `runBoundedQuery`, which the transport contract already declares and
  `SplunkMCPProvider` already exercises for `runAggregateSearch`.
- The consuming code (`profileFieldCoverage`, and `FieldCoverageDetail`'s shape)
  already handles exactly the numerator/denominator M4 supplies, including the
  zero-population case. **No change to the derivation or the types is required.**
- U4's feared consequence does **not** materialise: `BacktestOutcome` derives
  adequacy from the plan's `assumedCoverage`, not from a live denominator, so the
  `inconclusive`-vs-`no-firing` separation is reachable without live profiling.

**Evidence for BLOCKED — and why this is not the verdict:**

- The selected implementation has **no field-profiling tool**, and at the time of
  writing **no concrete transport existed in `src/`** to bridge it.
  `profileFields` therefore could not be served. *(Superseded by §8: the
  transport now exists and serves `profileFields` from guarded bounded queries.
  The implementation's lack of a profiling tool is unchanged and remains
  irrelevant, which was the point.)*
- The implementation's nearest-fitting mechanism (M3) is **disqualified**: it
  hardcodes `index=*`, bypasses `QueryGuard`, and returns prose rather than data.

These block *the selected server* and *the missing client* — not the
availability of the denominator. A blocker on an implementation choice, where the
required operation is expressible with tools the contract already declares and
whose semantics are provable, is a condition rather than a wall.

**The conditions, all three of which must hold:**

1. **A live `SplunkMCPTransport` client must be written** that composes
   `profileFields` from `runBoundedQuery` calls (§6). This is Phase D work.
   **Satisfied — see §8.**
2. **Discovery must route through the guarded path.** Mapping
   `discoverSourcetypes` onto `get_indexes_and_sourcetypes` would emit
   `index=*` outside the guard. **Satisfied — see §8.**
3. **LIVE-01 S3 must gain the sub-assertion in §5.5** — that the denominator came
   from the guarded path, not from parsing the discovery tool's prose.
   **Satisfied offline — see §8. Unverified live.**

If all three hold: **FEASIBLE**. If a client cannot be written that satisfies
§6's constraints — for instance if `tstats` proves unavailable on the target
estate — the verdict degrades to **BLOCKED**, and S3's most important assertion
becomes "confirm the guarantee is unreachable" rather than "verify it".

**U4 is resolved. U6 is not, and should be re-scoped:** the §10 `tstats` gate is
unreachable because nothing populates `dataModelCapabilities`, not because a
denominator is missing.

---

## 8. Status after Phase D

This section exists because §6 and §7 above were written as a specification under
a *condition*, and the condition has since been met in code. The verdict is
unchanged — **FEASIBLE** — but the reason it is still a verdict rather than a
finding is worth stating.

**What is now true.**

| §7 condition | Status |
|---|---|
| 1 — a client composing `profileFields` from `runBoundedQuery` | **Implemented, offline-tested** |
| 2 — discovery routed through the guarded path | **Implemented, offline-tested** |
| 3 — S3's denominator-provenance sub-assertion | **Offline-tested; live assertion still pending** |

The implementation is `src/threat-hunting/splunk/mcp/splunk-mcp-client.ts`
(`HttpSplunkMCPTransport`), over the wire client
`src/threat-hunting/splunk/mcp/http-client.ts`. Its tests are
`tests/threat-hunting/splunk-mcp-http-client.test.ts` — 100 offline tests over an
injected `fetch` that records every observed request.

**How the denominator is obtained, concretely**, because §5.5 and §7's condition 3
both turn on this and it should be checkable without reading the code:

1. `profileFields(index, sourcetype, overSeconds, fields)` composes **one**
   guarded `tstats` aggregate over an explicit index, an explicit sourcetype and
   a bounded window, counting total events. That count is the **population**.
2. It composes **one further** guarded aggregate per field, over the *same*
   index, sourcetype and window, counting events where that field is present.
   That count is each field's **presentCount**.
3. `coverage = presentCount / population`, computed upstream in
   `profileFieldCoverage` from the counts the transport returns — never from a
   parsed prose rendering of a discovery tool.

So the query count is **N+1 for N fields**, and every one of them is a
`BoundedQuery` that has already passed `QueryGuard`. The tests assert this
directly: the composed SPL is checked to name `index=<explicit>` and
`sourcetype=<explicit>` and to never contain `index=*`; the denominator and each
numerator are checked to share index, sourcetype, `earliest` and `latest`; and
the count of requests on the wire is asserted to be N+1.

**Three claims, kept apart for this work — §27 applies here too.**

- **Implemented:** yes. `profileFields` exists and compiles.
- **Offline-tested:** yes. The provenance chain above is asserted against an
  injected `fetch`, including that a refusal by the guard produces **no**
  `tools/call` at all — not merely an error return.
- **Live-verified:** **NO.** No estate has been profiled. In particular,
  **whether `tstats` is available on a given estate, and whether its counts agree
  with an independently obtained ground truth, is untested.** That is §7's
  named degradation path and it remains open. Nothing in this section should be
  read as evidence that the FEASIBLE verdict survives contact with a real
  Splunk installation; it is evidence that the *code* for it now exists.

**One thing that did not change:** the "measured / unknown / assumed"
distinction. A field whose population could not be established is reported as
`coverageMeasured: false` with its denominator **absent**, not as a measured
zero. The tests pin both halves at the same numeric `coverage: 0` — one with
`coverageMeasured: true` (the field is genuinely absent from a real population),
one with `coverageMeasured: false` (we could not tell). Collapsing those two is
the failure mode §5.5 was written to prevent, and it is now prevented by an
assertion rather than by an intention.
