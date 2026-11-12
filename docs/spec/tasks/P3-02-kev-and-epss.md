# P3-02 · KEV collector and EPSS enrichment

| Depends on | Size | Risk |
|---|---|---|
| P3-01 | M | low |

## Outcome

Two signals that say what to fix first arrive every day: whether a
vulnerability is known to be exploited (CISA KEV), and how likely exploitation
is (EPSS). EPSS is asked only for the vulnerabilities the store already holds,
so the platform never downloads scores for hundreds of thousands of ids it has
no use for.

## Read first

- `src/intel/types.ts`, `src/intel/intel-store.ts`, `src/intel/runner.ts`, `src/intel/registry.ts`
- `docs/HUONG-PHAT-TRIEN.md` sections 4.3.2 and 4.3.6 (Vietnamese)

## Files

| Action | File |
|---|---|
| create | `src/intel/collectors/kev.ts` |
| create | `src/intel/collectors/epss.ts` |
| modify | `src/intel/registry.ts` |
| modify | `.env.example` |
| create | `tests/intel-kev-epss.test.ts` |

## Contract

```ts
// src/intel/collectors/kev.ts
export declare const KEV_FEED_URL: "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
export declare function kevCollector(options?: { readonly url?: string }): Collector

// src/intel/collectors/epss.ts
export declare const EPSS_API_URL: "https://api.first.org/data/v1/epss"
export declare const EPSS_BATCH: 80
export declare function epssCollector(options: {
  /** The ids to ask for next; called once per page. */
  readonly pending: (limit: number) => Promise<readonly string[]>
  readonly url?: string
}): Collector
```

## Rules

### KEV

1. `sourceId` is `kev`, `kind` is `enrichment`, and `hosts` is the host of the
   URL in use.
2. `collect` sends one `GET` to the URL. The document is
   `{ "catalogVersion": "…", "vulnerabilities": [ { "cveID": "CVE-…", "dateAdded": "YYYY-MM-DD", "shortDescription": "…", … } ] }`.
3. When `catalogVersion` equals the cursor, the result has no items. Otherwise
   it has one item per entry, with `itemKey` the `cveID` and `body` the JSON of
   that entry, and the new cursor is `catalogVersion`. `more` is `false`.
4. A status outside 200–299 throws `kev feed answered <status>`. A document
   without a `vulnerabilities` array throws `kev feed has an unexpected shape`.
5. `parse` returns two writes: `{ kind: "kev", vulnId, addedAt }` with
   `dateAdded` as `YYYY-MM-DDT00:00:00.000Z`, and
   `{ kind: "vulnerability", vulnId, summary: shortDescription }`. An entry
   whose `cveID` does not match `/^CVE-\d{4}-\d{4,}$/` gives no writes.
6. The raw store drops entries that did not change, so a new catalog version
   costs only the entries that are new or edited.

### EPSS

7. `sourceId` is `epss`, `kind` is `enrichment`, `hosts` is the host of the URL
   in use.
8. `collect` calls `pending(EPSS_BATCH)`. With no ids the result is empty and
   `more` is `false`. Otherwise it sends
   `GET <url>?cve=<ids joined by ",">` and returns one item:
   `itemKey` is `<YYYY-MM-DD of now>:<first id>`, `body` is
   `{ "asked": [ids], "data": <the "data" array of the response> }` as JSON.
   `more` is `true` when `pending` returned a full batch.
9. The response is
   `{ "data": [ { "cve": "CVE-…", "epss": "0.00043", "percentile": "0.08", "date": "YYYY-MM-DD" } ] }`.
   Scores arrive as strings.
10. `parse` returns one `epss` write per asked id: with the score as a number
    and `at` from `date` when the id is in `data`; with `at` equal to the
    item's date and no score when it is absent. A score outside 0..1 or not a
    number is treated as absent.
11. The cursor is unused and stays `undefined`.
12. The registry builds the EPSS collector with
    `pending: (limit) => store.idsNeedingEpss(<24 hours ago>, limit)`. Because
    every asked id gets an `epss_at`, the next page gets the next ids.
13. `KEV_FEED_URL` and `EPSS_API_URL` in the environment replace the default
    URLs; `.env.example` documents both as optional.
14. `collectors` returns `[kevCollector(...), epssCollector(...)]`, in that
    order, followed by whatever later cards add.

## Tests

`tests/intel-kev-epss.test.ts` — a stubbed `fetchImpl`. The tests that say
"store" or "end to end" use `withTestStore` in a `describe` with
`{ skip: NEEDS_DATABASE }`; the parser and request tests need no store.

| Test | Expect |
|---|---|
| declares its host | `kevCollector().hosts` deep-equals `["www.cisa.gov"]` |
| returns one item per KEV entry | two entries → two items keyed by CVE id; cursor is the catalog version |
| returns nothing for a known catalog version | cursor equal to `catalogVersion` → no items |
| refuses a bad status and a bad shape | 503 → throws; `{}` → throws |
| parses an entry into a KEV mark and a summary | `kev` write with `addedAt` ending `T00:00:00.000Z`; `vulnerability` write with the description |
| ignores an entry without a CVE id | `[]` |
| end to end: the store marks the vulnerability | `runCollector` over the stub → `vulnerability("CVE-…").kev === true` |
| a second run with the same catalog stores nothing | `stored: 0` |
| asks EPSS for the pending ids in one request | the URL has `cve=` with the ids joined by commas |
| asks nothing when nothing is pending | no request; empty result |
| says there is more after a full batch | 80 ids → `more: true`; 3 ids → `more: false` |
| parses scores as numbers | `"0.42"` → `score: 0.42` |
| marks an id the API did not return as asked | an `epss` write without a score |
| ignores a score outside 0..1 | no score in the write |
| end to end: EPSS is set and not asked again today | after a run, `idsNeedingEpss` no longer lists the id |
| honours a URL override | `EPSS_API_URL` → the request goes there and `hosts` is that host |

## Done when

- Every test in the table exists and passes under `npm run test:db`, with no
  test of this card skipped.
- `npm run typecheck` prints nothing and `npm test` has no failure.
- The report says whether `npm run intel -- run kev` was tried against the
  live feed, and what it printed.
