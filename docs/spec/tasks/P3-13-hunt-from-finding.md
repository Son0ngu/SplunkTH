# P3-13 · A hunt from a finding

| Depends on | Size | Risk |
|---|---|---|
| P2-04, P3-11 | M | medium |

## Outcome

From a finding, one click asks the question that matters next: has this
vulnerability already been probed or exploited here? The platform writes the
hunt brief from the vulnerability record with code, starts an ordinary hunt
under the user's grant, and links the run to the finding. A hunt that ends
`supported` makes the finding count as exploited, which raises its priority.

## Read first

- `docs/HUONG-PHAT-TRIEN.md` section 4.3.7 (Vietnamese)
- `src/threat-hunting/types/threat.ts`: `ThreatInput`
- `src/threat-hunting/planning/threat-interpreter.ts`: `interpret`, `DIMENSION_SIGNALS`
- `src/threat-hunting/runtime/verdict.ts`: `verdictOf`
- `src/intel/finding-store.ts`, `src/intel/prioritiser.ts`, `src/server/routes/intel.ts`
- `src/cli/frontend-server.ts`: `POST /api/hunts`

## Files

| Action | File |
|---|---|
| create | `src/intel/finding-brief.ts` |
| modify | `src/intel/prioritiser.ts` |
| modify | `src/server/routes/intel.ts` |
| modify | `src/cli/frontend-server.ts` |
| create | `tests/intel-finding-brief.test.ts` |

## Contract

```ts
// src/intel/finding-brief.ts
export declare const MAX_BRIEF_PATHS: 5
export declare const MAX_BRIEF_SUMMARY_CHARS: 600
export declare function briefFromFinding(input: {
  readonly finding: Finding
  readonly vulnerability: VulnerabilityRecord
  readonly affected: readonly AffectedEntry[]
  readonly paths: readonly PathEntry[]
}): ThreatInput
```

`prioritiseFinding`'s dependencies gain
`huntVerdict?: (runId: string) => RunVerdict | undefined`.
`intelRoutes` options gain
`startHunt: (principal: Principal, threat: ThreatInput) => { readonly kind: "started"; readonly runId: string } | { readonly kind: "refused"; readonly reason: string }`.

## Rules

### The brief

1. `id` is `finding-<findingId>`, `kind` is `cve`, `title` is
   `Exploitation attempts related to <vulnId>`, and `references` is
   `["finding:<findingId>", "<vulnId>"]`.
2. `text` is these sentences, in this order, joined by a blank line; a
   sentence whose data is missing is left out:

   | Sentence | Data |
   |---|---|
   | `Check whether <vulnId> has been probed or exploited in this environment.` | always |
   | `Affected software: <names>.` | up to three distinct names from `affected`: `<vendor> <product>` or `<package>` |
   | `Requests to these paths are the known approach: <paths>.` | up to `MAX_BRIEF_PATHS` path patterns, joined by `, ` |
   | `Find the sources that request these paths or reach this software, and retrieve the raw events of each source found.` | always |
   | `Public description, reference text only: "<summary>"` | the summary with control characters and double quotes removed, cut to `MAX_BRIEF_SUMMARY_CHARS` |

3. The summary is public text someone outside the organisation wrote. It is
   placed last, marked as reference text, and has no effect on what the hunt
   may do: the engine's closed action set and the guard apply to this brief as
   to any other.
4. The brief names no asset, site or owner. The paths and the product are
   public knowledge; the hunt finds out which of our systems they concern.
5. The fixed sentences contain none of the words the interpreter reads as a
   claim about volume or breadth. A hunt for exploitation may be decided by a
   single request, so the brief itself claims no dimension: with an empty
   summary, no affected name and no path, `interpret(brief).claimedDimensions`
   is `[]`. A summary or a path that itself speaks of scanning or flooding may
   add a claim; that comes from the record and is accepted.
6. `briefFromFinding` is pure.

### The route

7. `POST /api/findings/:findingId/hunt` requires `hunt.start`. An unknown
   finding is `404`. A finding that is not open is
   `409 { ok: false, error: "the finding is not open" }`. A finding whose
   linked run is not in a terminal state is
   `409 { ok: false, error: "a hunt for this finding is already running", runId }`.
8. It builds the brief, calls `startHunt(principal, brief)`, stores the run id
   with `findings.setHuntRun`, writes the audit record `finding.hunt`
   (detail `{ runId, vulnId }`) and answers `202 { ok: true, data: { runId } }`.
   A refused start is `403` with the reason.
9. The server's `startHunt` is the code path of `POST /api/hunts`: the same
   `huntJobs.submit`, `startedBy` the principal, the principal's granted
   indexes. The run stops at plan approval like any other hunt.

### Priority

10. `prioritiseFinding` sets `exploited` when the vulnerability is in KEV, or
    when the finding has a `huntRunId` and `huntVerdict(huntRunId)` is
    `supported`. The second case adds the reason
    `exploited: a hunt here concluded supported (<runId>)`.
11. A hunt that ends `refuted` or `inconclusive` changes no priority. It is
    one search window, and it does not prove the absence of exploitation.
12. Once a minute the server calls `prioritiseFinding` for each open finding
    whose linked run reached a terminal state since the last pass. This runs
    whether or not the collector schedule is on: it touches the local
    database only.

## Tests

`tests/intel-finding-brief.test.ts` — the ten `briefFromFinding` tests need no
store. The four route tests use `withTestSchema`, and the two priority tests
`withTestStore`, in a `describe` with `{ skip: NEEDS_DATABASE }`.

| Test | Expect |
|---|---|
| builds id, kind and title | `finding-fnd-…`, `cve`, title with the vulnerability id |
| includes product names and paths | the text has the affected sentence and the path sentence |
| limits names and paths | five affected entries and eight paths → three names, five paths |
| leaves out sentences without data | no paths → no path sentence |
| puts the public description last and marks it | the last paragraph starts with `Public description, reference text only:` |
| cleans and cuts the summary | control characters and `"` removed; at most 600 characters |
| names no asset | the text does not contain the asset's name or id |
| claims no dimension by itself | with an empty summary, no affected entry and no path, `interpret(brief).claimedDimensions` is `[]` |
| records where it came from | `references` deep-equals `["finding:<id>", "<vulnId>"]` |
| is deterministic | two calls give deep-equal briefs |
| the route starts a hunt and links it | `202` with `runId`; the finding's `huntRunId` is set; the run's threat id is `finding-<id>` |
| the route refuses a finding that is not open | `409` |
| the route refuses a second hunt while one runs | `409` with the running `runId` |
| a viewer cannot start the hunt | `403` with capability `hunt.start` |
| a supported hunt marks the finding exploited | `huntVerdict` returning `supported` → priority follows the exploited branch; reason matches `/a hunt here concluded supported/` |
| a refuted hunt changes nothing | same priority and reasons as without a hunt |

## Done when

- Every test in the table exists and passes under `npm run test:db`, with no
  test of this card skipped.
- `npm run typecheck` prints nothing and `npm test` has no failure.
- The `Hunt for exploitation` button of card P3-12 starts a run that appears
  under Hunts and waits for plan approval (manual check, reported).
