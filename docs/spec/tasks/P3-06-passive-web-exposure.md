# P3-06 · Web paths observed in Splunk

| Depends on | Size | Risk |
|---|---|---|
| P3-05 | M | medium |

## Outcome

The platform learns which sites exist and which paths are requested on them
from the web logs already in Splunk, with one guarded aggregate search and no
scanner. Each site becomes an asset, each frequently requested path an
exposure row. Card P3-09 compares those paths with the paths known
vulnerabilities target.

What is recorded is a **request** for a path. Whether the site serves that
path is not known from a count, and every later use says so.

## Read first

- `docs/HUONG-PHAT-TRIEN.md` sections 4.3.4 and 4.3.5 (strategy 4; Vietnamese)
- `src/threat-hunting/baseline/estate-profiler.ts`: `profile`, `#intent`, `#mapping`, `#foldIn`
- `src/threat-hunting/baseline/types.ts`: `BaselineRequest`
- `src/cli/baseline-run.ts`: `liveEnvironment`, and how `runBaseline` builds the profiler
- `src/assets/asset-store.ts`, `src/server/routes/assets.ts`
- `tests/threat-hunting/baseline/estate-profiler.test.ts`, `tests/support/scripted-splunk-provider.ts`, `tests/support/web-estate.ts`

## Files

| Action | File |
|---|---|
| modify | `src/threat-hunting/baseline/estate-profiler.ts` |
| modify | `src/cli/baseline-run.ts` (add `export` to `liveEnvironment`; nothing else) |
| create | `src/assets/web-discovery.ts` |
| modify | `src/server/routes/assets.ts` |
| modify | `src/cli/frontend-server.ts` |
| modify | `docs/spec/API.md` (`POST /api/assets/discover`) |
| create | `tests/assets-web-discovery.test.ts` |

## Contract

```ts
// src/threat-hunting/baseline/estate-profiler.ts
export interface CrossTabRow {
  readonly entity: string
  readonly value: string
  readonly count: number
}
export type CrossTabResult =
  | { readonly kind: "rows"; readonly rows: readonly CrossTabRow[]; readonly spl: string; readonly truncated: boolean; readonly totalEvents: number }
  | { readonly kind: "refused"; readonly reason: string; readonly spl: string }
  | { readonly kind: "unavailable"; readonly reason: string }
// EstateProfiler gains the public method:
//   crossTab(request: BaselineRequest, budget: QueryBudget, environment: SplunkEnvironmentProfile, options?: ProfileOptions): Promise<CrossTabResult>

// src/assets/web-discovery.ts
export interface WebDiscoveryInput {
  readonly index: string
  readonly sourcetype: string
  readonly siteField: string
  readonly pathField: string
  readonly lookbackSeconds: number
}
export type WebDiscoveryResult =
  | { readonly kind: "discovered"; readonly sites: number; readonly exposures: number; readonly skipped: number; readonly truncated: boolean; readonly spl: string }
  | { readonly kind: "refused"; readonly reason: string }
  | { readonly kind: "unavailable"; readonly reason: string }

export declare const MIN_REQUESTS: 20
export declare const MAX_PATH_SEGMENTS: 3
/** The path prefix recorded for a requested path, or undefined when it is not a usable path. */
export declare function normalizePath(raw: string): string | undefined
export declare function discoverWebExposure(
  input: WebDiscoveryInput,
  deps: {
    readonly crossTab: (request: BaselineRequest) => Promise<CrossTabResult>
    readonly assets: AssetStore
    readonly minRequests?: number
  },
): Promise<WebDiscoveryResult>
```

`assetRoutes` options gain
`discover?: (input: WebDiscoveryInput) => Promise<WebDiscoveryResult>`.

## Rules

### The cross-tab

1. `crossTab` is the search half of `profile`, made public: it checks the
   environment, builds the intent and the mapping, calls
   `this.#optimizer.optimize`, then `this.#guard.evaluate`, then
   `runAggregateSearch(guardedSearch(...))`, exactly as `profile` does today.
2. Results: an environment problem or a provider error is `unavailable` with
   the reason `profile` gives today; a guard `DENY` is `refused` with the
   reasons joined by `; `; otherwise `rows`, one per result row that has both
   fields, with `count` from the row's `count` column.
3. `truncated` is `true` when the provider reports more rows than it returned
   (`preCapRows > returnedRows`, or `returnedRows` greater than the rows
   received).
4. `profile` calls `crossTab` and folds the rows as before. Its return value
   for every input is what it is today: `tests/threat-hunting/baseline/estate-profiler.test.ts`
   passes without modification.

### Normalizing a path

5. `normalizePath`, in this order: trim; for a value that starts with
   `http://` or `https://`, keep what follows the host; cut at the first `?`
   or `#`; a value that does not start with `/` gives `undefined`; collapse
   runs of `/`; lower-case; drop a trailing `/` unless the path is `/`; keep
   the first `MAX_PATH_SEGMENTS` segments; a result longer than 200 characters,
   or with a character outside printable ASCII, gives `undefined`.
6. A segment that is only digits, or is 16 or more hex characters, or is a
   UUID, is replaced by `*`, so `/orders/1234/view` and `/orders/1235/view`
   are one exposure.

### Discovery

7. `discoverWebExposure` calls `crossTab` with concept `http request`, the
   site field as `entityField` and the path field as `valueField`.
8. A `refused` or `unavailable` cross-tab is returned as the same kind with its
   reason, and nothing is written.
9. Rows are grouped by site (trimmed, lower-cased; an empty site is skipped)
   and normalized path; the counts of rows that normalize to the same path are
   added. A row whose path does not normalize is counted in `skipped`.
10. A path whose summed count is below `minRequests` (default `MIN_REQUESTS`)
    is left out.
11. For each site with at least one path left: `upsertAsset({ name: site, kind: "application", source: "splunk-passive" })`,
    then `addExposure` for each path with source `splunk-passive`.
12. The result counts the sites and exposures written and carries the SPL.
13. A comment at the top of the module states the limit in the form
    `shortcut: counts requests, not responses, so a probed path and a served path look alike; upgrade when the telemetry mapper has a response-status role`.

### Route

14. `POST /api/assets/discover` requires `asset.manage` and takes
    `{ index, sourcetype, siteField, pathField, lookbackDays }`.
    `lookbackDays` is an integer from 1 to 7 (default 7). Field names must be
    bare identifiers (`/^[A-Za-z_][A-Za-z0-9_.]*$/`); a failing field is a
    `400` naming it.
15. The server supplies `discover`: it builds the live environment with
    `liveEnvironment(provider, index, sourcetype, now)` and an
    `EstateProfiler` over the evidence provider, as `runBaseline` does.
16. The route answers `200` with `{ ok: true, data: <the discovered result> }`,
    and `409 { ok: false, error: <reason> }` for `refused` or `unavailable`.
    Without a `discover` function it answers
    `503 { ok: false, error: "the evidence plane is not configured" }`.
17. `API.md` is updated: the route is synchronous (`200`), with the body and
    the response written here.
18. The route writes the audit record `asset.discover` with the index, the
    sourcetype and the two counts.

## Tests

`tests/assets-web-discovery.test.ts` — the `normalizePath` and cross-tab
tests need no store. The discovery tests use `withTestStore`, and the two
route tests `withTestSchema`, in a `describe` with `{ skip: NEEDS_DATABASE }`.

| Test | Expect |
|---|---|
| normalizes a plain path | `/Admin/Login.php?x=1` → `/admin/login.php` |
| takes the path of an absolute URL | `https://shop.example.test/cart/add#top` → `/cart/add` |
| keeps three segments | `/a/b/c/d/e` → `/a/b/c` |
| replaces id-like segments | `/orders/1234/view` → `/orders/*/view`; a UUID segment → `*` |
| keeps the root | `/` → `/`; `//` → `/` |
| refuses a value that is not a path | `index.html`, an empty string, a 300-character path, a path with a control character → `undefined` |
| the cross-tab returns the rows of the search | scripted provider answering `count by site, uri_path` → `kind: "rows"` with entity, value and count |
| the cross-tab builds its SPL through the optimizer and the guard | the provider saw one SPL that starts with `search index=web` and contains `stats count by` |
| a denied cross-tab runs nothing | a guard double that denies → `kind: "refused"`; the provider saw no SPL |
| discovery writes one asset per site | rows for two sites → two assets of kind `application`, source `splunk-passive` |
| discovery adds counts of paths that normalize alike | `/orders/1/view` 15 and `/orders/2/view` 10 → one exposure `/orders/*/view` with 25 requests |
| discovery leaves out rarely requested paths | a path with 5 requests is not written |
| discovery counts what it skipped | one row with an unusable path → `skipped: 1` |
| discovery writes nothing when the search is refused | no asset |
| running discovery twice updates in place | the same rows again → the same number of exposure rows |
| the route validates field names | `siteField: "site;delete"` → `400` naming `siteField` |
| the route needs asset.manage | a viewer → `403` |

## Done when

- Every test in the table exists and passes under `npm run test:db`, with no
  test of this card skipped.
- `tests/threat-hunting/baseline/estate-profiler.test.ts` passes without modification.
- `npm run typecheck` prints nothing and `npm test` has no failure.
- `grep -n "stats count" src/assets` prints nothing: the module builds no SPL.
