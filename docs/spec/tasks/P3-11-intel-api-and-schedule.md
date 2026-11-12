# P3-11 · Intelligence API and the collector schedule

| Depends on | Size | Risk |
|---|---|---|
| P2-05, P3-02, P3-03, P3-04, P3-10 | M | medium |

## Outcome

The console and the chat gateway can read sources, vulnerabilities and
findings, and a person can record a decision on a finding. Collectors can run
on a schedule the operator switches on explicitly: the server opens no
connection to the Internet merely because it was started.

## Read first

- `docs/spec/API.md`: Intelligence; Findings, leaks, watchlist
- `docs/spec/CONVENTIONS.md`: REST routes
- `src/intel/intel-store.ts`, `finding-store.ts`, `matcher.ts`, `prioritiser.ts`, `runner.ts`, `registry.ts`
- `src/assets/asset-store.ts`, `src/server/routes/assets.ts`
- `src/chatops/gateway.ts`: `ChatBackend`
- `src/cli/frontend-server.ts`

## Files

| Action | File |
|---|---|
| create | `src/intel/scheduler.ts` |
| create | `src/server/routes/intel.ts` |
| modify | `src/server/routes/assets.ts` (`openFindings`) |
| modify | `src/cli/frontend-server.ts` |
| modify | `.env.example` |
| modify | `docs/USAGE.md` |
| create | `tests/intel-routes.test.ts` |
| create | `tests/intel-scheduler.test.ts` |

## Contract

```ts
// src/intel/scheduler.ts
export declare const SOURCE_INTERVAL_SECONDS: Readonly<Record<string, number>>
export declare const DEFAULT_INTERVAL_SECONDS: 21600
/** The ids of the collectors whose last run is older than their interval, in registry order. */
export declare function dueSources(
  collectorIds: readonly string[],
  states: readonly SourceState[],
  now: Date,
): readonly string[]

export declare class IntelScheduler {
  constructor(options: {
    readonly collectors: readonly Collector[]
    readonly store: IntelStore
    readonly mode: OperatingMode
    readonly enabled: boolean
    /** Called with the ids a run touched; the server passes the matcher. */
    readonly onTouched: (vulnIds: readonly string[]) => Promise<void>
    readonly fetchImpl?: typeof fetch
    readonly now?: () => Date
  })
  /** Runs every due collector once, one after another. Does nothing while a tick is running. */
  tick(signal: AbortSignal): Promise<readonly { readonly sourceId: string; readonly result: CollectorRunResult }[]>
  /** Runs one collector now, whatever the schedule says. */
  runNow(sourceId: string, signal: AbortSignal): Promise<CollectorRunResult | undefined>
}

// src/server/routes/intel.ts
export declare function intelRoutes(options: {
  readonly intel: IntelStore
  readonly assets: AssetStore
  readonly findings: FindingStore
  readonly scheduler: IntelScheduler
  readonly audit: AuditLog
}): RouteModule
```

## Rules

### Schedule

1. `SOURCE_INTERVAL_SECONDS` is `{ cvelist: 3600, kev: 21600, osv: 21600, epss: 86400 }`.
   A source absent from it uses `DEFAULT_INTERVAL_SECONDS`. A collector with
   an empty `hosts` list is never due: it is loaded by import.
2. A source is due when it has never run or its `lastRunAt` is older than its
   interval.
3. `tick` returns `[]` at once when `enabled` is `false`, when the mode is
   `sealed`, or while another tick is running. Otherwise it takes the due
   collectors in order. For each it calls
   `store.claimRun(sourceId, kind, <now minus the source's interval>)` and,
   when the claim is `true`, runs the collector with `runCollector` and after
   an `ok` result awaits `onTouched` with the ids of that run. A claim that is
   `false` means another server on the same database started that source; it
   is left out of the result.
4. `runNow` runs the named collector with `runCollector` (so a sealed
   deployment gets `skipped`), awaits `onTouched` on `ok`, and returns
   `undefined` for an unknown id. It waits for a running tick to end first,
   and it claims nothing: a person asked for this run.
5. `SPLUNKTH_INTEL_SCHEDULE` is `off` (the default, also when unset) or `on`.
   Another value stops the start with
   `SPLUNKTH_INTEL_SCHEDULE must be on or off`.
6. The server calls `scheduler.tick` every 60 seconds from a timer that does
   not keep the process alive (`unref`), and stops the timer in `close()`.
7. `onTouched` is `async (ids) => { await matchVulnerabilities(ids, deps) }`.

### Routes

8. The routes and capabilities of `API.md`:

   | Route | Capability | Returns |
   |---|---|---|
   | `GET /api/intel/sources` | `intel.read` | `IntelSourceResponse[]`, one per registered collector, in registry order |
   | `POST /api/intel/sources/:sourceId/run` | `intel.manage` | `202` with the `CollectorRunResult`; unknown id `404` |
   | `GET /api/intel/vulnerabilities` | `intel.read` | `VulnerabilitySummary[]` |
   | `GET /api/intel/vulnerabilities/:vulnId` | `intel.read` | `VulnerabilityDetail`; unknown id `404` |
   | `GET /api/findings` | `intel.read` | `FindingSummary[]` |
   | `GET /api/findings/:findingId` | `intel.read` | `FindingDetail`; unknown id `404` |
   | `POST /api/findings/:findingId/decision` | `finding.triage` | the updated `FindingDetail` |

9. `POST …/run` awaits the run and then answers; one collector run is bounded
   by its page limit. It writes the audit record `intel.run` with the source
   id and the result kind.
10. `GET /api/intel/vulnerabilities` reads `q`, `kev=1`, `minEpss` (a number
    from 0 to 1, else `400`) and `limit`. `openFindings` of each row comes from
    `findings.openCountFor({ vulnId })`.
11. `GET /api/findings` reads `status`, `priority`, `assetId`, `vulnId` and
    `limit`; a value outside the closed set of `status` or `priority` is a
    `400` naming the parameter.
12. `assetName` in a finding is the asset's name for a principal with
    `data.read`, and the asset id otherwise, as in card P3-05.
13. The decision route validates the body of `API.md`: `status` one of
    `affected`, `not_affected`, `fixed`, `risk_accepted`; a non-empty
    `comment` of at most 2,000 characters; `reviewAt`, an ISO time in the
    future, required for `risk_accepted`; `expectedRevision` a number.
    `StaleFindingError` is answered with `409` and `currentRevision`.
14. A decision writes the audit record `finding.decide` (resource
    `finding:<id>`, detail `{ status, vulnId }`) before the store is changed,
    and afterwards calls `prioritiseFinding`.
15. The asset routes now fill `openFindings` from
    `findings.openCountFor({ assetId })`.
16. The server registers `intelRoutes`. When the chat gateway exists (card
    CH-04), the server also supplies the chat backend's optional methods: `cve(vulnId)` returns
    `findings.openCountsByPriority(vulnId)` renamed to
    `{ actNow, prioritise, plan, track }`, or `undefined` when the
    vulnerability is unknown; `findings()` returns the same counts over all
    findings.
17. `docs/USAGE.md` gains a section on intelligence: the sources, the
    `npm run intel` commands, the schedule switch, and the import commands for
    history.

## Tests

`tests/intel-scheduler.test.ts` — the five `dueSources` tests need no store.
The `IntelScheduler` tests use `withTestStore` in a `describe` with
`{ skip: NEEDS_DATABASE }`.

| Test | Expect |
|---|---|
| a source that never ran is due | listed |
| a source inside its interval is not due | `kev` run two hours ago → absent |
| a source past its interval is due | `cvelist` run two hours ago → listed |
| an import-only source is never due | a collector with `hosts: []` → absent |
| keeps registry order | the due ids follow the collector order |
| does nothing when the schedule is off | `tick` → `[]`, no collector called |
| does nothing in sealed mode | `[]` |
| runs due collectors and reports what they touched | `onTouched` called once per `ok` run with its ids |
| does not start a second tick while one runs | two `tick` calls at once → the collector is called once |
| leaves a source another server claimed | two schedulers over one store, each ticked once → the collector is called once in total |
| runs one source on request even when it is not due | `runNow` → the collector is called |
| returns undefined for an unknown source | `undefined` |

`tests/intel-routes.test.ts` — the server with the store (`withTestSchema`, in
a `describe` with `{ skip: NEEDS_DATABASE }`), a vulnerability, an asset with
a component and the finding the matcher creates.

| Test | Expect |
|---|---|
| lists sources | one row per registered collector |
| a viewer cannot run a source | `403` with capability `intel.manage` |
| running an unknown source is 404 | `404` |
| searches vulnerabilities | `q` finds the id; `kev=1` filters; each row has `openFindings` |
| refuses a bad minEpss | `minEpss=2` → `400` |
| returns a vulnerability with ranges and paths | `affected[0].ranges` and `paths` present |
| lists findings by status and priority | filters apply; a bad `status` is `400` |
| shows the asset name only with data.read | an auditor sees the asset id as `assetName` |
| records a decision | `200`; the finding has the new status, `decidedBy` the principal, revision plus one |
| requires a comment | `400` naming `comment` |
| requires a future review date to accept a risk | `400` naming `reviewAt` |
| answers 409 for a stale revision | body has `currentRevision` |
| a tier 1 analyst cannot decide a finding | `403` with capability `finding.triage` |
| a decision is audited before it is applied | the audit log has `finding.decide` for that finding |
| the asset list carries open finding counts | `openFindings: 1` |

## Done when

- Every test in both tables exists and passes under `npm run test:db`, with
  no test of this card skipped.
- `npm run typecheck` prints nothing and `npm test` has no failure.
- Starting the server with no `SPLUNKTH_INTEL_SCHEDULE` and a stubbed
  `fetchImpl` shows no outbound request after one tick.
