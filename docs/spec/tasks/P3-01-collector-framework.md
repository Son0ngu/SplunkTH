# P3-01 · Collector framework and intelligence store

| Depends on | Size | Risk |
|---|---|---|
| P0-06, P1-02 | L | medium |

## Outcome

There is one way to bring public intelligence in. A collector pulls its source
from a saved cursor and may call only the hosts it declares. Everything it
fetches is kept unchanged in a raw store; a parser turns raw items into
normalized vulnerability rows, and can be re-run over the raw store at any
time. A deployment without Internet imports the same items from a directory.

No source is implemented here. Cards P3-02 to P3-04 and P3-07 add them.

## Read first

- `docs/spec/GLOSSARY.md`: collector, raw store
- `docs/spec/DATA-MODEL.md`: migration `intel_core`
- `docs/HUONG-PHAT-TRIEN.md` section 4.3.3 (how to crawl; Vietnamese)
- `src/storage/database.ts`, `src/model/router.ts` (`OperatingMode`, `parseMode`)
- `docs/spec/CONVENTIONS.md`: PostgreSQL, Stubbing HTTP

## Files

| Action | File |
|---|---|
| modify | `src/storage/migrations.ts` (append migration `intel_core`) |
| create | `src/intel/types.ts` |
| create | `src/intel/intel-store.ts` |
| create | `src/intel/runner.ts` |
| create | `src/intel/registry.ts` |
| create | `scripts/intel.ts` |
| modify | `package.json` (script `intel`) |
| create | `tests/intel-store.test.ts` |
| create | `tests/intel-runner.test.ts` |

## Contract

```ts
// src/intel/types.ts
export interface RawItem {
  /** The item's id at its source, for example a CVE id. */
  readonly itemKey: string
  readonly body: string
}

export interface VersionRange {
  readonly type: "SEMVER" | "ECOSYSTEM" | "CVE"
  readonly introduced?: string
  readonly fixed?: string
  readonly lastAffected?: string
}

export interface AffectedEntry {
  readonly ecosystem?: string
  readonly package?: string
  readonly vendor?: string
  readonly product?: string
  readonly cpe?: string
  readonly versions: readonly string[]
  readonly ranges: readonly VersionRange[]
}

export interface PathEntry {
  readonly method?: string
  readonly pathPattern: string
}

export type IntelWrite =
  | {
      readonly kind: "vulnerability"
      readonly vulnId: string
      readonly aliases?: readonly string[]
      readonly summary?: string
      readonly publishedAt?: string
      readonly modifiedAt?: string
      readonly cvssScore?: number
      readonly cvssVector?: string
      readonly cwe?: string
      readonly exploitPublic?: boolean
      readonly affected?: readonly AffectedEntry[]
      readonly paths?: readonly PathEntry[]
    }
  | { readonly kind: "kev"; readonly vulnId: string; readonly addedAt: string }
  | { readonly kind: "epss"; readonly vulnId: string; readonly at: string; readonly score?: number }
  | { readonly kind: "withdrawn"; readonly vulnId: string }
  | { readonly kind: "checked"; readonly vulnId: string }

export interface CollectContext {
  readonly fetchImpl: typeof fetch
  readonly now: () => Date
  readonly signal: AbortSignal
  readonly cursor: string | undefined
}

export interface CollectResult {
  readonly items: readonly RawItem[]
  readonly cursor: string | undefined
  /** True when another page is waiting. */
  readonly more: boolean
}

export interface Collector {
  readonly sourceId: string
  readonly kind: "vulnerability" | "enrichment" | "paths" | "leak"
  /** The only host names this collector may call. */
  readonly hosts: readonly string[]
  /** The extension `importDirectory` reads for this source. Defaults to ".json". */
  readonly fileExtension?: string
  collect(ctx: CollectContext): Promise<CollectResult>
  /** Pure: the same item always gives the same writes. */
  parse(item: RawItem): readonly IntelWrite[]
}

// src/intel/intel-store.ts
export interface VulnerabilityRecord {
  readonly vulnId: string
  readonly aliases: readonly string[]
  readonly summary: string
  readonly publishedAt?: string
  readonly modifiedAt?: string
  readonly cvssScore?: number
  readonly cvssVector?: string
  readonly cwe?: string
  readonly kev: boolean
  readonly kevAddedAt?: string
  readonly epss?: number
  readonly epssAt?: string
  readonly exploitPublic: boolean
  readonly sources: Readonly<Record<string, { readonly source: string; readonly at: string }>>
  readonly updatedAt: string
}
export interface SourceState {
  readonly sourceId: string
  readonly kind: string
  readonly cursor?: string
  readonly lastRunAt?: string
  readonly lastStatus?: "ok" | "error"
  readonly lastError?: string
  readonly itemsTotal: number
}

export declare const SOURCE_RANK: Readonly<Record<string, number>>

export declare class IntelStore {
  constructor(store: Store, options?: { readonly now?: () => Date })
  putRaw(sourceId: string, item: RawItem): Promise<"stored" | "duplicate">
  rawItems(sourceId: string): Promise<readonly RawItem[]>
  /** Applies the writes in one transaction. Returns the ids that were touched. */
  apply(sourceId: string, writes: readonly IntelWrite[]): Promise<readonly string[]>
  vulnerability(vulnId: string): Promise<VulnerabilityRecord | undefined>
  search(query: { readonly q?: string; readonly kev?: boolean; readonly minEpss?: number; readonly limit: number }): Promise<readonly VulnerabilityRecord[]>
  affected(vulnId: string): Promise<readonly (AffectedEntry & { readonly sourceId: string })[]>
  paths(vulnId: string): Promise<readonly (PathEntry & { readonly sourceId: string })[]>
  sources(): Promise<readonly SourceState[]>
  source(sourceId: string): Promise<SourceState | undefined>
  saveRun(sourceId: string, kind: string, result: { readonly cursor: string | undefined; readonly status: "ok" | "error"; readonly error?: string; readonly itemsAdded: number }): Promise<void>
  /** True when no run of the source started after `startedBefore`; the run is then marked as started now. */
  claimRun(sourceId: string, kind: string, startedBefore: string): Promise<boolean>
  /** CVE ids whose EPSS was never asked or was asked before `olderThan`, newest first. */
  idsNeedingEpss(olderThan: string, limit: number): Promise<readonly string[]>
  /** CVE ids with no column from `sourceId` and no `checked` mark from it after `checkedAfter`. */
  idsMissingSource(sourceId: string, checkedAfter: string, limit: number): Promise<readonly string[]>
}

// src/intel/runner.ts
export type CollectorRunResult =
  | { readonly kind: "ok"; readonly stored: number; readonly duplicates: number; readonly vulnIds: readonly string[] }
  | { readonly kind: "skipped"; readonly reason: string }
  | { readonly kind: "error"; readonly message: string }

export declare const MAX_PAGES_PER_RUN: 20
export declare function allowlistedFetch(fetchImpl: typeof fetch, hosts: readonly string[]): typeof fetch
export declare function runCollector(
  collector: Collector,
  deps: {
    readonly store: IntelStore
    readonly mode: OperatingMode
    readonly fetchImpl?: typeof fetch
    readonly now?: () => Date
    readonly signal?: AbortSignal
  },
): Promise<CollectorRunResult>
/** Loads every file with the collector's extension in one directory as a raw item named after the file. */
export declare function importDirectory(
  collector: Collector,
  directory: string,
  deps: { readonly store: IntelStore },
): Promise<{ readonly stored: number; readonly duplicates: number; readonly vulnIds: readonly string[] }>
/** Re-parses every stored raw item of a source and applies the writes again. */
export declare function reparse(collector: Collector, deps: { readonly store: IntelStore }): Promise<readonly string[]>

// src/intel/registry.ts
export declare function collectors(
  env: Readonly<Record<string, string | undefined>>,
  store: IntelStore,
): readonly Collector[]
```

## Rules

### Raw store

1. `putRaw` computes the hash of `DATA-MODEL.md` (SHA-256 of `sourceId`, a
   newline, `itemKey`, a newline, `body`) and inserts the row with
   `INSERT … ON CONFLICT (hash) DO NOTHING RETURNING hash`. No row back is
   `duplicate`: the hash was already there and nothing was written.
2. Raw rows are never updated or deleted.

### Applying writes

3. `SOURCE_RANK` is `{ cvelist: 3, osv: 2 }`; a source absent from it has rank 1.
4. A `vulnerability` write creates the row when it is missing (with
   `summary: ""`, `aliases: []`). Then, for each scalar it carries (`summary`,
   `publishedAt`, `modifiedAt`, `cvssScore`, `cvssVector`, `cwe`): the column is
   set when it is empty, or when the rank of the writing source is at least the
   rank of the source recorded for that column in `sources`. Setting a column
   records `sources[<column>] = { source, at }`.
5. `aliases` are merged: the union of the stored and the written ids, without
   the row's own id, sorted.
6. `exploitPublic: true` sets the flag. Nothing clears it.
7. `affected`, when present, replaces the rows of `vuln_affected` for that
   vulnerability **and that source**. `paths` does the same for `vuln_paths`.
   Rows from other sources stay.
8. Names are normalized on write: `ecosystem` and `package` lower-case;
   `vendor` and `product` lower-case with each run of spaces replaced by `_`.
9. `kev` creates the row when missing, sets `kev = 1` and `kev_added_at`, and
   records `sources.kev`.
10. `epss` changes only an existing row: it sets `epss_at`, and `epss` when a
    score is given. A write for an unknown id is ignored.
11. `withdrawn` removes that source's rows from `vuln_affected` and
    `vuln_paths` for the id and sets `modified_at`. The vulnerability row and
    any finding stay.
12. `checked` records `sources["checked:<sourceId>"] = { source, at }` and
    creates no row.
13. Every write sets `updated_at`. One call to `apply` is one transaction,
    and it reads each vulnerability row it changes with `SELECT … FOR UPDATE`:
    the merge of rule 4 depends on what the row holds.
13a. `search` matches `q` against `vuln_id` and `summary` without case, as a
    substring (`CONVENTIONS.md`, section PostgreSQL).

### Running a collector

14. `allowlistedFetch` returns a fetch that throws
    `collector may not call <host>` for a URL whose host name is not in
    `hosts` (compared without case), passes `redirect: "manual"`, and throws
    `unexpected redirect from <host>` for a 3xx answer. A redirect could
    otherwise lead to a host that was never allowed.
15. In mode `sealed`, `runCollector` returns
    `skipped: network collectors do not run in sealed mode; import a directory instead`.
16. Otherwise it reads the saved cursor and repeats, at most
    `MAX_PAGES_PER_RUN` times and while the result says `more`:
    `collect` → `putRaw` for each item → `parse` and `apply` for the items
    that were newly stored → `saveRun` with the new cursor.
17. An error at any point stops the run, saves status `error` with the message
    (through `redactSecrets`, cut to 300 characters) and the cursor of the
    last completed page, and returns `error`. It is not thrown.
18. `importDirectory` reads the files of one directory (not its
    subdirectories) whose name ends with the collector's `fileExtension`
    (default `.json`), in name order. The item key is the file name without
    the extension. It works in every mode.
19. `collectors(env, store)` returns `[]` in this card.
19a. `claimRun` is one statement, so two servers on one database start a due
    source once:

    ```sql
    INSERT INTO intel_sources (source_id, kind, last_run_at) VALUES ($1, $2, $3)
    ON CONFLICT (source_id) DO UPDATE SET last_run_at = excluded.last_run_at
     WHERE intel_sources.last_run_at IS NULL OR intel_sources.last_run_at <= $4
    RETURNING source_id
    ```

    `$3` is now and `$4` is `startedBefore`. A row back is `true`. The
    scheduler of card P3-11 calls it; `runCollector` itself does not.

### Command

20. `scripts/intel.ts` opens the store with
    `openStore(<SPLUNKTH_DATABASE_URL>)`, closes it before it exits, and
    without the variable prints
    `set SPLUNKTH_DATABASE_URL to use the intelligence store` and exits 2. It
    accepts:

    | Arguments | Does |
    |---|---|
    | `sources` | prints one line per source: id, last status, last run, items |
    | `run <sourceId>` | runs that collector and prints the result |
    | `run-all` | runs every collector in registry order |
    | `import <sourceId> <directory>` | `importDirectory` |
    | `reparse <sourceId>` | `reparse` |

    An unknown source id prints `unknown source "<id>"` and exits 2. The exit
    code is 1 when a run ended in `error`, else 0.
21. `package.json` gains
    `"intel": "node --env-file-if-exists=.env scripts/intel.ts"`.

## Tests

`tests/intel-store.test.ts` — the store (`withTestStore`) in a `describe` with
`{ skip: NEEDS_DATABASE }`.

| Test | Expect |
|---|---|
| stores a raw item once | `stored`, then `duplicate`; one row |
| a changed body is a new raw item | same key, other body → `stored`; two rows |
| creates a vulnerability from a write | the record has the summary and `sources.summary.source` |
| a higher-ranked source replaces a column | `osv` then `cvelist` → the `cvelist` summary |
| a lower-ranked source does not replace a column | `cvelist` then `osv` → the `cvelist` summary stays |
| a lower-ranked source fills an empty column | `cvelist` without CVSS, then `osv` with a vector → the vector is set |
| merges aliases | two writes with different aliases → sorted union without the id itself |
| replaces affected rows per source | `osv` rows stay when `cvelist` writes its own; a second `cvelist` write replaces only `cvelist` rows |
| normalizes names | `"Apache Software Foundation"` → `apache_software_foundation`; ecosystem `PyPI` → `pypi` |
| marks a known exploited vulnerability | `kev: true` with the date; the row is created when missing |
| sets EPSS only on a known id | unknown id → no row; known id → `epss` and `epssAt` |
| records that EPSS was asked without a score | `epssAt` set, `epss` undefined |
| withdrawing removes only that source's rows | the other source's affected rows stay; the vulnerability row stays |
| lists ids that need EPSS | never asked and asked long ago → listed; asked today → absent |
| lists ids missing a source, honouring the checked mark | an id with no `cvelist` column → listed; after a `checked` write → absent |
| searches by text, KEV and EPSS | `q` matches id and summary without case; `kev: true` and `minEpss` filter |
| treats a percent sign in the search text as text | `q: "100%"` matches a summary containing `100%` and no other |
| claims a run once | two `claimRun` with the same `startedBefore` → `true`, then `false`; with a `startedBefore` after the first claim → `true` |

`tests/intel-runner.test.ts` — collectors are small objects written in the
test. The two `allowlistedFetch` tests need no store; the others use
`withTestStore` in a `describe` with `{ skip: NEEDS_DATABASE }`.

| Test | Expect |
|---|---|
| refuses a host outside the list | the wrapped fetch throws, message matches `/may not call/`; the inner fetch was not called |
| refuses a redirect | a 302 answer → throws, message matches `/unexpected redirect/` |
| runs pages until the collector says there is no more | three pages → three `collect` calls; the saved cursor is the last one |
| stops at the page limit | a collector that always says `more` → `MAX_PAGES_PER_RUN` calls |
| parses only newly stored items | a second run over the same items → `duplicates` counted, `parse` not called |
| records an error and keeps the last good cursor | page two throws → result `error`; the source has status `error` and the cursor of page one |
| redacts a secret in the saved error | an error text with a key-shaped token is stored redacted |
| is skipped in sealed mode | `kind: "skipped"`; `collect` not called |
| imports a directory in every mode | two files → two raw items, writes applied, also in `sealed` |
| reparse applies the parser again | after changing what the test collector's `parse` returns, `reparse` updates the row |

## Done when

- Every test in both tables exists and passes under `npm run test:db`, with
  no test of this card skipped.
- `npm run typecheck` prints nothing and `npm test` has no failure.
- With `SPLUNKTH_DATABASE_URL` set, `npm run intel -- sources` prints nothing
  and exits 0 on a database with no source. Without the variable it exits 2
  with the message of rule 20.
