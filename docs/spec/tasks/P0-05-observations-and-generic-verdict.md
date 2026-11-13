# P0-05 · Measured observations and the generic verdict rule

| Depends on | Size | Risk |
|---|---|---|
| P0-03, P0-04 | L | high |

Review by a person before it is merged: this card changes how a verdict is
reached.

## Outcome

A hypothesis about **how much** or **how varied** something is can be supported
by measurement. When the brief claims volume, breadth or both, and one entity is
measured as an outlier on every claimed dimension, and its raw events were
retrieved for a person to read, the analyzer returns `supported` with the
numbers. No list of known-bad names is involved, so the rule works on telemetry
the project has never seen.

Hypotheses that claim no dimension are judged exactly as before.

## Read first

- `src/threat-hunting/types/evidence.ts`: `ObservedEntity`, `EntityOutlierStatistics`, `ReducedEvidence`
- `src/threat-hunting/types/threat.ts`: `ThreatBehavior`
- `src/threat-hunting/planning/threat-interpreter.ts`: `SIGNALS`, `interpret`
- `src/threat-hunting/analysis/evidence-analyzer.ts`: `AnalysisInput`, `analyze`, `#distinguishingIndicators`
- `src/threat-hunting/autonomy/hunt-controller.ts`: `#runSearch` (the aggregate branch and the `analyzer.analyze` call), `#plannerState`
- `tests/threat-hunting/scripted-estate.test.ts`, `tests/threat-hunting/evidence-analyzer.test.ts`

## Files

| Action | File |
|---|---|
| modify | `src/threat-hunting/types/evidence.ts` |
| modify | `src/threat-hunting/types/threat.ts` |
| modify | `src/threat-hunting/planning/threat-interpreter.ts` |
| create | `src/threat-hunting/analysis/observations.ts` |
| modify | `src/threat-hunting/analysis/evidence-analyzer.ts` |
| modify | `src/threat-hunting/autonomy/planner-state.ts` |
| modify | `src/threat-hunting/autonomy/hunt-controller.ts` |
| modify | `src/threat-hunting/autonomy/model/prompt.ts` |
| create | `tests/threat-hunting/observations.test.ts` |

## Contract

```ts
// src/threat-hunting/types/evidence.ts
export type MeasuredDimension = "volume" | "breadth"
export interface MeasuredObservation {
  readonly dimension: MeasuredDimension
  /** The physical group-by field the entity belongs to. */
  readonly field: string
  readonly value: string
  /** The count, or the distinct count, of this entity. */
  readonly measure: number
  readonly ratioToMedian: number
  /** How many entities the aggregate ranked. */
  readonly population: number
  readonly queryId: string
}

// src/threat-hunting/types/threat.ts
// ThreatBehavior gains one optional property:  claimedDimensions?: readonly MeasuredDimension[]

// src/threat-hunting/analysis/observations.ts
export declare const OUTLIER_RATIO: 10
export declare const MIN_POPULATION: 5
export declare function observationsFrom(reduced: ReducedEvidence, intent: QueryIntent): MeasuredObservation[]

// src/threat-hunting/analysis/evidence-analyzer.ts
// AnalysisInput gains one optional property:  observations?: readonly MeasuredObservation[]

// src/threat-hunting/autonomy/planner-state.ts
// PlannerEvidenceSummary gains:
//   observations: readonly { entityId: string; dimension: MeasuredDimension; ratioToMedian: number; population: number }[]
```

## Rules

### Which dimensions a brief claims

1. `ThreatInterpreter.interpret` sets `claimedDimensions` by testing the
   lower-cased title and text against this table, which lives in
   `threat-interpreter.ts`:

   ```ts
   const DIMENSION_SIGNALS: readonly { dimension: MeasuredDimension; pattern: RegExp }[] = [
     {
       dimension: "volume",
       pattern:
         /\b(high[- ]volume|abnormally high|excessive|flood(ing)?|burst|spike|brute[- ]force|large number of|many (requests|attempts|connections|logons|logins))\b/,
     },
     {
       dimension: "breadth",
       pattern:
         /\b(broad|wide range|many different|numerous distinct|enumerat\w*|scan(s|ning|ner)?|spray(ing)?|sweep(ing)?|coverage)\b/,
     },
   ]
   ```

2. The result is sorted alphabetically and has no duplicates. A brief that
   matches neither pattern has `claimedDimensions: []`.
3. The patterns describe the shape of behaviour. They name no product, tool or
   dataset, and none may be added.

### What counts as an observation

4. `observationsFrom` returns `[]` unless all of these hold:
   `intent.stage === "AGGREGATION"`, `intent.groupBy.length === 1`, and
   `intent.entities` is absent or empty. A narrowed aggregate describes one
   entity's own values, which says nothing about how it compares to its peers.
5. The dimension is `breadth` when `intent.aggregate?.kind === "distinct"`,
   otherwise `volume`.
6. An entity of `reduced.entities` yields an observation when its `field`
   equals `intent.groupBy[0]`, it has a `standing`, `standing.distinctValues`
   is at least `MIN_POPULATION`, and `standing.ratioToMedian` is defined and at
   least `OUTLIER_RATIO`.
7. `measure` is the entity's `count`, `population` is
   `standing.distinctValues`, `queryId` is `reduced.queryId`.

### Controller

8. The controller keeps the observations of one run in a per-run list, reset at
   the start of `run`.
9. After every successful aggregate, it adds `observationsFrom(reduced, intent)`.
   For the same dimension, field and value it keeps the observation with the
   higher `ratioToMedian`.
10. It passes the list as `observations` to `analyzer.analyze`.
11. `#plannerState` fills `evidence.observations`. `entityId` is the id the
    planner knows the entity by: its alias in aliases disclosure, its legacy id
    otherwise.

### Analyzer

12. Let `claimed` be `hypothesis.behavior.claimedDimensions ?? []`. The generic
    rule is considered when `claimed` is non-empty, `input.observations` is
    defined, the intent stage is `EVIDENCE` or `VALIDATION`, the intent names
    at least one entity, and `evidence.totalEvents > 0`.
13. For each entity the intent names, `measured` is the set of dimensions with
    an observation for that field and value. The entity **qualifies** when
    every claimed dimension is in `measured`.
14. Each qualifying entity adds one indicator and is counted as an identity the
    indicator was found on. The indicator text is
    `population outlier on <dimensions joined by " and ">: <one clause per dimension>`,
    each clause being
    `<dimension> <ratioToMedian> times the median across <population> entities`.
15. When at least one entity qualifies, the minimum number of identities needed
    for `supported` is 1.
16. The confidence of a `supported` assessment is `0.6` when every indicator
    came from the generic rule, and stays `0.75` otherwise.
17. When the generic rule was considered and no entity qualifies, each
    `needs-more-evidence` reasoning produced by the branch for matching events
    without a distinguishing property ends with one more sentence:
    `The hypothesis claims <claimed>; measured for the inspected entities: <measured or "none">; still to measure: <missing>.`
18. Volume alone still supports nothing: a brief that claims only `volume` needs
    a volume observation **and** retrieved raw events, and a brief that claims
    no dimension never reaches this rule.
19. With `observations` undefined, `analyze` returns exactly what it returns
    today for every input.

### Prompt

20. `prompt.ts` adds one bullet to the distribution guidance:

    > "evidence.observations" lists the entities already measured as outliers
    > and on which dimension. A hypothesis about volume and breadth needs both
    > measured on the same group-by field: one aggregate with the default
    > measure, one with "measure": "distinct". Retrieve raw events for an entity
    > once it appears under every dimension the hypothesis claims.

## As built

Implemented, with the clause of rule 14 worded as above. Two things were added
after a live hunt reached `supported` on the wrong entity, in the wrong week:

- **Source scope.** `ThreatBehavior.claimedSourceScope` is `"external"` or
  `"internal"` when the brief names exactly one side
  (`threat-interpreter.ts`). In the measured rule, a qualifying entity whose
  field is mapped from a role starting with `source` and whose value is an
  address on the other side (`addressScope` in `observations.ts`) adds no
  indicator; the verdict reason names it and the side to look at.
- **Time profile.** With `HuntBudget.maxActivityProfileSearches` above 0 and an
  estate longer than one search window, the controller reads events per day of
  each sourcetype before it is first searched (aggregate shape `timeline`,
  stage `DISCOVERY`). `activityPeaks` in `observations.ts` applies
  `OUTLIER_RATIO` and `MIN_POPULATION` to the days. The planner state carries
  `evidence.activityPeaks`, and `CONCLUDE_HUNT` is refused while a peak is
  uncovered and an aggregate search remains. Tests:
  `tests/threat-hunting/activity-profile.test.ts`.

Five more scenario hunts (password attack, upload then execution, removable
media, file-share modification, rare DNS) then showed that eight named concepts
and marker lists do not generalise. Added, with tests in
`tests/threat-hunting/estate-sources.test.ts`:

- **Estate sources.** `TelemetryMapperOptions.estateSources` (set by the CLI,
  off by default): every live sourcetype is a mapping named after itself and
  every mapping carries the populated fields of its sourcetype under their own
  names (`MAX_SOURCE_FIELDS`, role names win a name collision).
- **Value pivot.** `QueryIntent.terms`; the controller turns an entity whose
  field the target mapping lacks into a term, and `RUN_EVIDENCE_SEARCH` takes
  an optional `concepts`. Raw events default to the source that surfaced the
  entity.
- **Rule 9 changed.** An aggregate narrowed on fields other than its group-by
  field still yields observations; they carry `within` and, for breadth,
  `measuredField`. Only a filter on the ranked field itself yields none.
- **Linkage.** `MeasuredDimension` gains `linkage`: recorded when a followed
  value is found in another source, claimed by briefs that speak of stages.
- **Finding and summary.** `CONCLUDE_HUNT` takes an optional `entityId` with
  `measurementIds` (search ids `s1`, `s2`, … from `evidence.searches`).
  `validateAgainstState` refuses a cited search that did not measure the
  entity. With the entity's raw events read, `supported` is accepted as a
  proposal where no supporting evidence exists (not when the analyzer says
  `refuted`); `#conclude` then settles the status as `inconclusive` and records
  a `HuntFinding` with `carriedByEvidence: false`. `HuntOutcome.summary` is a
  `HuntSummary` (`autonomy/hunt-summary.ts`), written to the trace as `summary`
  lines, the first carrying the object. Tests:
  `tests/threat-hunting/proposed-finding.test.ts`.
- **Hunt plan.** With `HuntControllerOptions.questionPlan` (on for the model
  planner in the CLI), searches are refused until the planner has restated the
  brief as questions through `REFINE_HYPOTHESIS.revisedObservables`; every
  search names the questions it answers in `questionIds` (`q1`, `q2`, …), and a
  conclusion is refused while a question has no completed search and a search
  can still run. Tests: `tests/threat-hunting/hunt-plan.test.ts`.
- **Exclusion.** `RUN_AGGREGATE_SEARCH.excludeEntityIds` renders
  `NOT field="value"` (`QueryIntent.exclude`). An entity holding at least half
  of its ranking raises a hint until some search has ranked without it.
- **More per search.** Aggregate shapes `profile` (count, `dc` of up to four
  fields, first and last seen), `describe` (`fieldsummary` of the narrowed
  events; leading values become candidate entities) and `max-length`
  (dimension `length`). Tests: `tests/threat-hunting/aggregate-shapes.test.ts`.
- **Cost.** `CachedSplunkProvider` shares discovery, field profiles and
  identical searches inside one process for five minutes. An unnarrowed search
  that ran out of time records how many events its window held; a window
  holding 80% of that or more is refused at once. Tests:
  `tests/threat-hunting/search-cost.test.ts`.
- **Many sources.** `planning/field-kinds.ts`: fields are tagged by the kind of
  value their samples hold; the planner is shown in full the six estate
  sources whose names share most words with the brief plus every source it
  opened or searched, and the rest by name with `fieldsHidden`. Sourcetype
  discovery reads eight more windows of history
  (`discoveryHistoryWindows`). Tests:
  `tests/threat-hunting/source-disclosure.test.ts`.
- **Markers are leads.** When the brief claims a dimension and the measured
  rule yields no indicator, concept markers found in the sample do not support;
  the verdict reason lists them as leads.

## Tests

`tests/threat-hunting/observations.test.ts`

| Test | Expect |
|---|---|
| the web scanning brief claims breadth and volume | `interpret(WEB_SCAN_THREAT).claimedDimensions` deep-equals `["breadth", "volume"]` |
| a brief without dimension words claims nothing | a PowerShell download brief → `[]` |
| a count aggregate yields a volume observation for the outlier | reply of the reference test → one observation, `dimension: "volume"`, `value: "203.0.113.7"`, `ratioToMedian: 71.19`, `population: 6` |
| a distinct aggregate yields a breadth observation | same rows with `intent.aggregate = { kind: "distinct", field: "uri_path" }` → `dimension: "breadth"` |
| an ordinary entity yields nothing | no observation has `value: "10.0.0.5"` |
| a small population yields nothing | four rows → `[]` |
| a narrowed aggregate yields nothing | `intent.entities` non-empty → `[]` |
| a two-field group-by yields nothing | `intent.groupBy.length === 2` → `[]` |
| supports a claim of volume and breadth measured on one entity | analyzer input with both observations and neutral raw events (no administrative path, an ordinary user agent) → verdict `supported`, confidence `0.6`, reasoning matches `/population outlier on breadth and volume/` |
| does not support when one claimed dimension is missing | only the volume observation → verdict `needs-more-evidence`, reasoning matches `/still to measure: breadth/` |
| does not support from measurement without raw events | both observations, `totalEvents: 0` → verdict is not `supported` |
| keeps the higher confidence when a concept marker is also present | both observations and raw events with two administrative paths → `supported`, confidence `0.75` |
| is unchanged without observations | the existing analyzer tests pass untouched |
| end to end: two aggregates then evidence | scripted hunt: count by source, distinct by source, evidence for the outlier with neutral events → `finalStatus: "supported"` |
| the planner sees the observations | after the two aggregates, `evidence.observations` has two entries for the outlier's id, one per dimension |

Neutral raw events for these tests:
`{ uri_path: "/catalog/item-<n>", user_agent: "Mozilla/5.0", … }`, so no
concept-specific marker can fire.

## Done when

- Every test in the table exists and passes.
- `npm run typecheck` prints nothing and `npm test` has no failure.
- `tests/threat-hunting/evidence-analyzer.test.ts` is unmodified and passes.
- `grep -rn "acunetix\|nikto\|joomla" src/threat-hunting/analysis/observations.ts`
  prints nothing: the new module names no product.

Later change (TH8), on the owner's instruction to decide and proceed:

- **The median is the population's.** Rules 6 and 7 read `ratioToMedian` and
  `distinctValues` from `reduced.entities`; those now come from the search's own
  population statistics when it counted more groups than the rows that came
  back, and from the local median when every group came back.
- **Entities past the tenth.** A field yields its first ten values as entities
  and every value past them that still stands ten times above the median, up
  to twenty-five, so observations are no longer limited to ten per ranking. The
  investigation ledger keeps every returned row with its standing.
- **A whitelisted entity is not investigated by the hunt.** The measured rule
  is unchanged, but a raw read of a whitelisted entity is refused, so the rule
  cannot support a hypothesis on it without an analyst ordering otherwise.

