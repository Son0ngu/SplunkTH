# P3-04 · OSV collector

| Depends on | Size | Risk |
|---|---|---|
| P3-01 | M | medium |

## Outcome

Open-source advisories arrive in the OSV format, which names packages by
ecosystem and gives version ranges precise enough to match a software bill of
materials. The collector downloads the public index and records for the
ecosystems the operator names and matches nothing remotely: asking OSV's query
API about our own components would send the organisation's software inventory
to a service abroad.

## Read first

- `src/intel/types.ts`, `src/intel/runner.ts`, `src/intel/registry.ts`
- `docs/HUONG-PHAT-TRIEN.md` section 4.3.3 (Vietnamese)

## Files

| Action | File |
|---|---|
| create | `src/intel/collectors/osv.ts` |
| modify | `src/intel/registry.ts` |
| modify | `.env.example` |
| create | `tests/intel-osv.test.ts` |

## Contract

```ts
// src/intel/collectors/osv.ts
export declare const OSV_BASE: "https://storage.googleapis.com/osv-vulnerabilities"
export declare const OSV_PAGE_RECORDS: 300

export declare function parseEcosystems(value: string | undefined): readonly string[]
/** The writes for one OSV record. Pure. */
export declare function parseOsvRecord(text: string): readonly IntelWrite[]
export declare function osvCollector(options: {
  readonly ecosystems: readonly string[]
  readonly bootstrapDays?: number
  readonly includeMalware?: boolean
  /** Records per page; defaults to OSV_PAGE_RECORDS. */
  readonly pageRecords?: number
  readonly base?: string
}): Collector
```

## Rules

### Configuration

1. `OSV_ECOSYSTEMS` is a comma-separated list of ecosystem directory names as
   OSV publishes them, case included (`npm`, `PyPI`, `Maven`, `Go`,
   `crates.io`, `NuGet`, `RubyGems`, `Packagist`, `Debian`). `parseEcosystems`
   trims, drops empty entries and duplicates, and throws
   `OSV_ECOSYSTEMS: "<name>" is not a directory name` for a name with `/`, `:`
   or whitespace. Unset gives `[]`.
2. With no ecosystem the collector returns an empty result. The operator names
   only what the organisation runs.
3. `OSV_INCLUDE_MALWARE=1` sets `includeMalware`. `.env.example` documents both
   variables.

### Collecting

4. `sourceId` is `osv`, `kind` is `vulnerability`, `hosts` is
   `["storage.googleapis.com"]`.
5. The cursor is a JSON object `{ "<ecosystem>": "<ISO time>" }`: the modified
   time of the newest record processed for each ecosystem.
6. For one ecosystem, `collect` reads
   `<base>/<ecosystem>/modified_id.csv`. Each line is
   `<ISO modified time>,<id>`, newest first. It keeps the lines later than the
   ecosystem's cursor; without a cursor, the lines of the last `bootstrapDays`
   days (default 30). It stops reading at the first line that is not later.
7. Ids starting with `MAL-` are dropped unless `includeMalware` is set.
8. One page handles one ecosystem: the first, in the configured order, that
   has lines waiting. It takes the **oldest** `pageRecords` of them,
   fetches `<base>/<ecosystem>/<id>.json` for each, and sets that ecosystem's
   cursor to the newest modified time among the lines it took. `more` is
   `true` when lines remain in this or a later ecosystem.
9. The item is `{ itemKey: <id>, body: <response text> }`. A `404` for one
   record is skipped; another status outside 200–299 throws
   `osv answered <status> for <id>`.
10. The index is read with `response.text()`. A comment in the file states the
    limit in the form
    `shortcut: reads the whole index into memory, <the size it is fine for>, <when to stream it>`.

### Parsing a record

11. A text that is not JSON, or has no string `id`, gives `[]`.
12. `vulnId` is the first alias matching `/^CVE-\d{4}-\d{4,}$/`, else the
    record's `id`. The record's own id and its other aliases become `aliases`.
    An advisory and its CVE therefore share one row.
13. A record with a `withdrawn` time gives `[{ kind: "withdrawn", vulnId }]`.
14. Otherwise one `vulnerability` write: `summary` is `summary`, else the first
    300 characters of `details`; `publishedAt` and `modifiedAt` from
    `published` and `modified`; `cvssVector` is the `score` of the first
    `severity` entry whose `type` starts with `CVSS_`. `cvssScore` is not
    computed from the vector and is left out.
15. Each entry of `affected` with a `package` gives one `AffectedEntry`:
    `ecosystem` is `package.ecosystem` (the store lowers it), `package` is
    `package.name`, with PyPI names normalized by lowering them and replacing
    each run of `_`, `.` and `-` by one `-`. `versions` is the entry's
    `versions`, or `[]`.
16. Each element of the entry's `ranges` whose `type` is `SEMVER` or
    `ECOSYSTEM` is walked in order: an `introduced` event opens a range; a
    `fixed` event closes it with `fixed`; a `last_affected` event closes it
    with `lastAffected`; a range still open at the end is kept open. Ranges of
    type `GIT` are skipped.
17. An entry with no versions and no usable range is kept: it says the package
    is affected without saying which versions.

### History

18. The report and `.env.example` explain the one-time load of older records:
    download `<base>/<ecosystem>/all.zip`, extract it, and run
    `npm run intel -- import osv <directory>`.

## Tests

`tests/intel-osv.test.ts` — a stubbed `fetchImpl` serving an index and records
written in the test. The "end to end" test uses `withTestStore` in a
`describe` with `{ skip: NEEDS_DATABASE }`; the others need no store.

| Test | Expect |
|---|---|
| parses the ecosystem list | `" npm, PyPI ,npm"` → `["npm", "PyPI"]` |
| refuses a name with a colon | `"Debian:12"` → throws |
| returns nothing without an ecosystem | no request |
| reads only lines newer than the cursor | index with four lines, cursor at the second → two ids fetched |
| limits the first run to recent lines | a line 40 days old is left out |
| skips malware advisories by default | `MAL-2026-1` is not fetched; with `includeMalware` it is |
| takes the oldest lines first and moves the cursor to the newest taken | `pageRecords: 2` over an index of three new lines → the two oldest are fetched; the cursor is the modified time of the newer of those two; `more: true` |
| moves to the next ecosystem when one is caught up | first ecosystem has nothing new → records of the second are fetched |
| skips a missing record | 404 → no item |
| uses the CVE alias as the id | `GHSA-…` with alias `CVE-2026-0001` → `vulnId` is the CVE, `aliases` contains the GHSA id |
| keeps the OSV id without a CVE alias | `vulnId` is the record id |
| withdraws a withdrawn record | one `withdrawn` write |
| maps an introduced-fixed range | events `introduced: "0"`, `fixed: "4.17.21"` → `{ type: "SEMVER", introduced: "0", fixed: "4.17.21" }` |
| maps two ranges in one event list | `introduced 1.0`, `fixed 1.2`, `introduced 2.0`, `fixed 2.1` → two ranges |
| maps a last-affected bound | `lastAffected` set |
| keeps an open range | `introduced` only → a range without an upper bound |
| skips GIT ranges | not in `ranges` |
| normalizes a PyPI name | `Flask_Cors` → `flask-cors` |
| keeps the listed versions | `versions` copied |
| takes the CVSS vector | `severity: [{ type: "CVSS_V3", score: "CVSS:3.1/…" }]` → `cvssVector` |
| end to end | `runCollector` → the store has the vulnerability with one affected row whose ecosystem is `npm` |

## Done when

- Every test in the table exists and passes under `npm run test:db`, with no
  test of this card skipped.
- `npm run typecheck` prints nothing and `npm test` has no failure.
- `grep -rn "api.osv.dev" src` prints nothing: the query API is not used.
