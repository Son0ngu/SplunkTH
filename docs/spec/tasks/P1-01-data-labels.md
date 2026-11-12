# P1-01 · Data labels

| Depends on | Size | Risk |
|---|---|---|
| P0-04 | S | low |

## Outcome

Every piece of data that can leave a component carries one of four labels, and
one small module answers "may data with this label go to a destination with
that ceiling". The model router (P1-02), the chat templates (CH-01) and the API
filtering (P2-03) all use it.

## Read first

- `docs/spec/GLOSSARY.md`: label, ceiling
- `docs/HUONG-PHAT-TRIEN.md` section 5.3 (the label table; Vietnamese)
- `src/threat-hunting/autonomy/planner-state.ts`: `PlannerHuntState`, `PlannerCandidateEntity`

## Files

| Action | File |
|---|---|
| create | `src/model/labels.ts` |
| create | `tests/model-labels.test.ts` |

## Contract

```ts
// src/model/labels.ts
export type DataLabel = "C0" | "C1" | "C2" | "C3"

/** All labels, lowest first. */
export declare const LABELS: readonly DataLabel[]
export declare function labelRank(label: DataLabel): number
/** The highest label in the list; "C0" for an empty list. */
export declare function highestLabel(labels: readonly DataLabel[]): DataLabel
/** True when data labelled `label` may go to a destination whose ceiling is `ceiling`. */
export declare function withinCeiling(label: DataLabel, ceiling: DataLabel): boolean
export declare function parseLabel(value: unknown): DataLabel | undefined
/** The label of a planner state, decided by how it was built. */
export declare function labelPlannerState(state: PlannerHuntState): DataLabel
```

## Rules

1. The four labels and what they cover:

   | Label | Covers |
   |---|---|
   | `C0` | Public intelligence: CVE text, advisories, ATT&CK |
   | `C1` | Operational metadata: ids, states, severities, counts |
   | `C2` | Internal structure: index, sourcetype and field names; summaries in which entities appear as aliases |
   | `C3` | Restricted: real identifiers (addresses, hosts, accounts), raw events, leak data, secrets |

2. `labelRank` returns 0, 1, 2, 3 for `C0`..`C3`.
3. `withinCeiling(label, ceiling)` is `labelRank(label) <= labelRank(ceiling)`.
4. `parseLabel` returns the label for the four exact strings and `undefined`
   for anything else, including lower-case forms.
5. `labelPlannerState` returns `C3` when any
   `state.evidence.candidateEntities[]` has a `value`, and `C2` otherwise. The
   label follows from how the state was built (aliases or values disclosure),
   and is not guessed from the text.
6. The module has no dependency on anything outside `src/threat-hunting/autonomy/planner-state.ts`
   (type import only).

## Tests

`tests/model-labels.test.ts`

| Test | Expect |
|---|---|
| orders the labels | `LABELS` deep-equals `["C0", "C1", "C2", "C3"]`; ranks are 0..3 |
| finds the highest label | `highestLabel(["C1", "C3", "C0"])` → `"C3"`; `highestLabel([])` → `"C0"` |
| allows data at or below the ceiling | `withinCeiling("C1", "C2")` and `("C2", "C2")` true; `("C3", "C2")` false |
| parses only exact labels | `"C2"` → `"C2"`; `"c2"`, `"C4"`, `2`, `undefined` → `undefined` |
| labels an aliased state C2 | a state whose candidates have no `value` → `"C2"` |
| labels a state with values C3 | one candidate with a `value` → `"C3"` |
| labels a state without candidates C2 | empty candidate list → `"C2"` |

Build the states for the last three tests with the reference harness in both
disclosures (see card P0-04), or by copying a recorded state and editing the
candidate list.

## Done when

- Every test in the table exists and passes.
- `npm run typecheck` prints nothing and `npm test` has no failure.
