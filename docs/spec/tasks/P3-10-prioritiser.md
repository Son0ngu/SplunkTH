# P3-10 · Prioritising findings

| Depends on | Size | Risk |
|---|---|---|
| P3-09 | S | medium |

## Outcome

Each open finding gets one of four priorities from a small decision tree, with
the answers that led there written out, and a date by which it should be
handled. The tree looks at exploitation and exposure, and a severity score
alone decides nothing.

## Read first

- `docs/HUONG-PHAT-TRIEN.md` sections 4.3.6 and 7.4 (the tree; Vietnamese)
- `src/intel/finding-store.ts`, `src/intel/intel-store.ts`, `src/assets/asset-store.ts`

## Files

| Action | File |
|---|---|
| create | `src/intel/prioritiser.ts` |
| modify | `src/intel/matcher.ts` (call the prioritiser after proposing) |
| modify | `.env.example` |
| create | `tests/intel-prioritiser.test.ts` |

## Contract

```ts
// src/intel/prioritiser.ts
export interface PriorityInputs {
  /** Known exploited (KEV), or a hunt found exploitation here. */
  readonly exploited: boolean
  readonly exploitPublic: boolean
  readonly epss: number | undefined
  readonly internetFacing: boolean
  readonly criticality: "low" | "medium" | "high" | "critical"
  /** False while the finding is `under_investigation`. */
  readonly confirmed: boolean
}

export interface PriorityDecision {
  readonly priority: Priority
  readonly reasons: readonly string[]
  /** Days from now; undefined for `track`. */
  readonly dueInDays: number | undefined
}

export declare const DEFAULT_EPSS_THRESHOLD: 0.1
export declare const DUE_DAYS: Readonly<Record<Priority, number | undefined>>
export declare function parseEpssThreshold(value: string | undefined): number
export declare function prioritise(inputs: PriorityInputs, epssThreshold: number): PriorityDecision
/** Reads the inputs of one finding from the stores and writes its priority. */
export declare function prioritiseFinding(
  findingId: string,
  deps: MatcherDeps & { readonly epssThreshold: number; readonly now?: () => Date },
): Promise<PriorityDecision | undefined>
```

## Rules

1. The tree:

   | Exploited | Exploit public, or EPSS at or above the threshold | Internet-facing | Criticality high or critical | Priority |
   |---|---|---|---|---|
   | yes | any | yes | any | `act-now` |
   | yes | any | no | yes | `act-now` |
   | yes | any | no | no | `prioritise` |
   | no | yes | yes | any | `prioritise` |
   | no | yes | no | any | `plan` |
   | no | no | any | any | `track` |

2. An undefined EPSS is below the threshold.
3. `reasons` holds one sentence per question asked on the way, in order, each
   stating the answer and the value behind it:
   `exploited: listed as known exploited`,
   `exploitation likely: EPSS 0.42 is at or above 0.1`,
   `the asset is Internet-facing`,
   `asset criticality is high`. A question that was not reached is not listed.
4. When `confirmed` is `false`, the priority stays what the tree gives and one
   more reason is added: `not verified: the match is still under investigation`.
   An unconfirmed match is neither promoted nor hidden.
5. `DUE_DAYS` is `{ "act-now": 2, prioritise: 14, plan: 60, track: undefined }`.
6. `parseEpssThreshold` returns `DEFAULT_EPSS_THRESHOLD` for unset or empty,
   and the number for a value from 0 to 1. Anything else throws
   `SPLUNKTH_EPSS_THRESHOLD must be a number from 0 to 1`.
7. `prioritiseFinding` returns `undefined` for an unknown finding and for one
   that is not open. Otherwise it reads the vulnerability (`kev`,
   `exploitPublic`, `epss`), the asset (`internetFacing`, `criticality`) and
   the finding's status, and calls `setPriority` with the reasons and
   `dueAt`: now plus `dueInDays`, kept as it is when the finding already has a
   `dueAt` and its priority did not change.
8. `exploited` is `kev` for now. Card P3-13 adds the second source: a hunt on
   this finding that concluded `supported`.
9. `matchVulnerabilities` and `matchAsset` call `prioritiseFinding` for every
   finding they created or updated. A change of KEV or EPSS on a vulnerability
   reaches its findings through the next `matchVulnerabilities` for that id.
10. The matcher's reasons and the prioritiser's reasons are stored together:
    the match reasons first, then a line `priority:` and the priority reasons.
11. `prioritise` is pure.

## Tests

`tests/intel-prioritiser.test.ts` — the tests of `prioritise`, `DUE_DAYS` and
`parseEpssThreshold` need no store. The last five, from "writes priority,
reasons and due date on a finding", use `withTestStore` in a `describe` with
`{ skip: NEEDS_DATABASE }`.

| Test | Expect |
|---|---|
| walks every row of the tree | one case per row of rule 1 |
| treats an unknown EPSS as below the threshold | not exploited, no public exploit, EPSS undefined → `track` |
| an EPSS exactly at the threshold counts | `0.1` with threshold `0.1` → the "yes" branch |
| lists only the questions it asked | a `track` decision has no sentence about the asset |
| states the values behind each answer | reasons match `/EPSS 0\.42 is at or above 0\.1/` |
| keeps the priority of an unconfirmed match and says so | same priority, reason matches `/not verified/` |
| maps priorities to due days | 2, 14, 60 and undefined |
| parses the threshold | unset → `0.1`; `"0.25"` → `0.25`; `"2"` and `"x"` → throws |
| writes priority, reasons and due date on a finding | a KEV vulnerability on an Internet-facing asset → `act-now`, `dueAt` two days ahead |
| does not move an existing due date when the priority is unchanged | a second call later → the same `dueAt` |
| moves the due date when the priority changes | the asset stops being Internet-facing → new priority and new `dueAt` |
| skips a finding that is not open | status `not_affected` → `undefined`, nothing written |
| the matcher prioritises what it creates | after `matchAsset`, the new finding's priority is not the default when the tree says otherwise |

## Done when

- Every test in the table exists and passes under `npm run test:db`, with no
  test of this card skipped.
- `npm run typecheck` prints nothing and `npm test` has no failure.
- `grep -n "cvss" src/intel/prioritiser.ts` prints nothing: severity alone
  decides nothing.
