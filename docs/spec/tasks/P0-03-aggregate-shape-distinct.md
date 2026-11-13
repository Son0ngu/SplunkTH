# P0-03 · Aggregate shape `distinct`

| Depends on | Size | Risk |
|---|---|---|
| P0-02 | M | medium |

## Outcome

The planner can ask "how many **different** values of field X does each group
carry", in addition to "how many events". This is the measure of breadth: a
source that requests 3,000 different paths stands out from sources that request
20, whatever the event counts are. The result flows through the existing
ranking unchanged, because the measure column keeps the name `count`.

## Read first

- `src/threat-hunting/types/query.ts`: `QueryIntent`
- `src/threat-hunting/planning/spl-optimizer.ts`: `#searchSpl`, `#dataModelDecision`
- `src/threat-hunting/planning/query-guard.ts`: the identifier checks on `intent.groupBy`
- `src/threat-hunting/autonomy/actions.ts`: `RunAggregateSearchAction`, `actionFingerprint`
- `src/threat-hunting/autonomy/action-validator.ts`: the `RUN_AGGREGATE_SEARCH` case
- `src/threat-hunting/autonomy/hunt-controller.ts`: `#runSearch` (how `groupBy` is translated and refused)
- `src/threat-hunting/autonomy/model/decode.ts`, `schema.ts`, `prompt.ts`
- `tests/threat-hunting/scripted-estate.test.ts`

## Files

| Action | File |
|---|---|
| modify | `src/threat-hunting/types/query.ts` |
| modify | `src/threat-hunting/autonomy/actions.ts` |
| modify | `src/threat-hunting/autonomy/model/decode.ts` |
| modify | `src/threat-hunting/autonomy/model/schema.ts` |
| modify | `src/threat-hunting/autonomy/model/prompt.ts` |
| modify | `src/threat-hunting/autonomy/action-validator.ts` |
| modify | `src/threat-hunting/autonomy/hunt-controller.ts` |
| modify | `src/threat-hunting/planning/spl-optimizer.ts` |
| modify | `src/threat-hunting/planning/query-guard.ts` |
| create | `tests/threat-hunting/aggregate-shapes.test.ts` |

## Contract

```ts
// src/threat-hunting/types/query.ts
export type AggregateShape =
  | { readonly kind: "count" }
  | { readonly kind: "distinct"; readonly field: string }
// QueryIntent gains one optional property:  aggregate?: AggregateShape
// An absent `aggregate` means { kind: "count" }.

// src/threat-hunting/autonomy/actions.ts
// RunAggregateSearchAction gains two optional properties:
//   measure?: "count" | "distinct"
//   measureField?: string
```

## Rules

### SPL

1. Shape `count` renders exactly as today:
   `… | stats count by <groupBy> | sort - count` (and `… | stats count | sort - count`
   with no group-by).
2. Shape `distinct` renders
   `… | stats dc(<field>) as count by <groupBy> | sort - count`.
   The measure column is named `count` for every shape.
3. `SplOptimizer.optimize` throws for shape `distinct` when `intent.groupBy` is
   empty (`a distinct aggregate needs at least one group-by field`) or when
   `field` is one of the group-by fields
   (`a distinct aggregate cannot measure a field it groups by`).
4. `#dataModelDecision` returns `useDataModel: false` for any shape other than
   `count`, with the reason
   `the tstats path supports only the count shape; raw search used`.

### Guard

5. `QueryGuard.evaluate` checks `intent.aggregate.field` with
   `isBareFieldIdentifier`. A value that fails yields a `deny` reason with code
   `invalid-identifier` and the message
   `intent measures "<field>", which is not a bare field identifier`.

### Action

6. `decode.ts` adds `measure` and `measureField` to the allowed fields of
   `RUN_AGGREGATE_SEARCH` only.
7. `validateAction`, for `RUN_AGGREGATE_SEARCH`:
   - `measure`, when present, is `"count"` or `"distinct"`; anything else is a
     violation with code `wrong-field-type` on field `measure`.
   - with `measure: "distinct"`, `measureField` is required and must satisfy
     `isBareFieldIdentifier`: `missing-field` when absent or empty,
     `invalid-identifier` when malformed.
   - without `measure: "distinct"`, a present `measureField` is a violation
     with code `wrong-field-type` on field `measureField`.
8. `actionFingerprint` includes `measure ?? "count"` and `measureField ?? ""`
   for `RUN_AGGREGATE_SEARCH`, so the same group-by with a different measure is
   a different action.
9. `schema.ts`: `fieldSchema` knows `measure` (`{ enum: ["count", "distinct"] }`)
   and `measureField` (the same field item `F` used by `groupBy`).

### Controller

10. `#runSearch` builds `intent.aggregate` for an aggregate action:
    `{ kind: "count" }` when `measure` is absent or `"count"`, else
    `{ kind: "distinct", field }`.
11. `field` is `measureField` translated exactly as a `groupBy` entry is: a role
    of the selected mapping resolves to its physical field; a physical field of
    the mapping is used as is. A name that is neither is refused without
    running a search, with the outcome
    `measureField is not exposed by the <concept> mapping: <name>`.
12. The resolved field is added to `intent.requiredFields`.
13. Evidence searches carry no `aggregate`.

### Prompt

14. `prompt.ts` describes the two fields in the action table
    (`measure`: `one of: count, distinct (optional; default count)`;
    `measureField`: `string (a field of the selected mapping; required when measure is distinct)`)
    and adds one bullet under the distribution guidance:

    > To measure breadth, repeat the aggregate with "measure": "distinct" and
    > "measureField" set to the field whose variety matters. The count column
    > then holds the number of different values per group, and "standing" ranks
    > groups by that number.

## Tests

`tests/threat-hunting/aggregate-shapes.test.ts`

| Test | Expect |
|---|---|
| renders the count shape unchanged | optimizer output ends `\| stats count by src_ip \| sort - count` for an intent without `aggregate` and for `{ kind: "count" }` |
| renders the distinct shape | ends `\| stats dc(uri_path) as count by src_ip \| sort - count` |
| refuses a distinct aggregate without a group-by | `optimize` throws, message matches `/at least one group-by field/` |
| refuses measuring a grouped field | `optimize` throws, message matches `/cannot measure a field it groups by/` |
| never uses tstats for a distinct aggregate | with a mapping and environment that would allow tstats for `count`, the candidate has `usesDataModel === false` |
| the guard denies a malformed measure field | `aggregate.field = "uri_path \| delete"` → status `DENY`, a reason with code `invalid-identifier` |
| the decoder accepts the new fields only on aggregates | `decodeAction` accepts them on `RUN_AGGREGATE_SEARCH`; rejects `measure` on `RUN_EVIDENCE_SEARCH` |
| the validator requires measureField for distinct | violation `missing-field` on `measureField` |
| the validator refuses measureField without distinct | violation `wrong-field-type` on `measureField` |
| the validator refuses an unknown measure | `measure: "median"` → violation on `measure` |
| the fingerprint separates measures | fingerprints of the same action with and without `measure: "distinct"` differ |
| the controller builds the distinct query | scripted estate; action `groupBy: ["source"], measure: "distinct", measureField: "request"`; `splunk.seen` contains a string matching `/\| stats dc\(uri_path\) as count by src_ip \| sort - count$/` |
| the distinct result ranks by breadth | reply rows `{ src_ip, count }` with one large value; the next planner state lists that entity first with `standing.isLargest === true` |
| the controller refuses an unknown measure field | `measureField: "nope"` → no new entry in `splunk.seen`; the recorded action outcome matches `/measureField is not exposed/` |

For the tstats test, reuse the mapping and environment fixtures of
`tests/threat-hunting/spl-optimizer.test.ts`.

## Done when

- Every test in the table exists and passes.
- `npm run typecheck` prints nothing and `npm test` has no failure.
- The existing tests of `tests/threat-hunting/spl-optimizer.test.ts` pass
  untouched: the count shape did not change.

## As built

Later change (TH8): a ranking by exactly one field carries the statistics of
its whole population, so the count shape is no longer the three commands of
rule 1. Between `stats` and `sort` the builder adds
`| eventstats count as population_size median(count) as population_median sum(count) as population_total`
for the `count`, `distinct`, `max-length` and `profile` shapes; a ranking by
several fields, and the `rare`, `describe` and `timeline` shapes, are as they
were. The reducer reads those columns by name and keeps them out of the
distributions (`isRankingColumn` in `types/query.ts`).
