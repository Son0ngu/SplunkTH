# P3-05 · Asset graph and importers

| Depends on | Size | Risk |
|---|---|---|
| P0-06, P2-05 | M | low |

## Outcome

The platform knows what the organisation runs: assets, the software components
on each with their versions, and who owns them. Components arrive from a
CycloneDX bill of materials or a CSV export. Without this inventory the
question "are we affected by this CVE" has no answer.

## Read first

- `docs/spec/GLOSSARY.md`: asset, component
- `docs/spec/DATA-MODEL.md`: migration `assets`
- `docs/spec/CONVENTIONS.md`: PostgreSQL
- `docs/spec/API.md`: Assets
- `docs/HUONG-PHAT-TRIEN.md` section 4.3.4 (Vietnamese)
- `src/server/route.ts`

## Files

| Action | File |
|---|---|
| modify | `src/storage/migrations.ts` (append migration `assets`) |
| create | `src/assets/purl.ts` |
| create | `src/assets/importers.ts` |
| create | `src/assets/asset-store.ts` |
| create | `src/server/routes/assets.ts` |
| modify | `src/cli/frontend-server.ts` (register `assetRoutes`) |
| create | `tests/assets.test.ts` |

## Contract

```ts
// src/assets/purl.ts
export interface ParsedPurl {
  readonly type: string
  readonly namespace?: string
  readonly name: string
  readonly version?: string
}
export declare function parsePurl(purl: string): ParsedPurl | undefined
/** The OSV ecosystem name (lower-case) and the package name OSV uses, or undefined for a type with no mapping. */
export declare function ecosystemOf(purl: ParsedPurl): { readonly ecosystem: string; readonly name: string } | undefined

// src/assets/importers.ts
export interface ImportedComponent {
  readonly name: string
  readonly version: string
  readonly ecosystem?: string
  readonly purl?: string
  readonly vendor?: string
  readonly product?: string
  readonly cpe?: string
}
export declare function componentsFromCycloneDx(text: string): ImportedComponent[]
export declare function componentsFromCsv(text: string): ImportedComponent[]

// src/assets/asset-store.ts
export type AssetKind = "host" | "application" | "image" | "service" | "other"
export type Criticality = "low" | "medium" | "high" | "critical"
export interface Asset {
  readonly assetId: string
  readonly name: string
  readonly kind: AssetKind
  readonly owner?: string
  readonly criticality: Criticality
  readonly internetFacing: boolean
  readonly source: string
  readonly firstSeenAt: string
  readonly lastSeenAt: string
}
export interface Component extends ImportedComponent {
  readonly componentId: number
  readonly assetId: string
  readonly source: string
  readonly confidence: number
  readonly observedAt: string
}
export declare function assetIdFor(name: string): string
export declare class AssetStore {
  constructor(store: Store, options?: { readonly now?: () => Date })
  /** Creates the asset or refreshes `lastSeenAt`. The name identifies it. */
  upsertAsset(input: { readonly name: string; readonly kind: AssetKind; readonly source: string }): Promise<Asset>
  setAttributes(assetId: string, attributes: { readonly owner?: string; readonly criticality?: Criticality; readonly internetFacing?: boolean }): Promise<Asset | undefined>
  /** Replaces the asset's components from `source` by this list. */
  addComponents(assetId: string, components: readonly ImportedComponent[], source: string, confidence: number): Promise<{ readonly added: number; readonly unchanged: number; readonly removed: number }>
  addExposure(assetId: string, exposure: { readonly site: string; readonly path: string; readonly requests: number }, source: string): Promise<void>
  get(assetId: string): Promise<Asset | undefined>
  list(query: { readonly q?: string; readonly limit: number }): Promise<readonly Asset[]>
  components(assetId: string): Promise<readonly Component[]>
  exposures(assetId: string): Promise<readonly { readonly site: string; readonly path: string; readonly requests: number; readonly observedAt: string }[]>
  /** Components that could be the named package or product, across all assets. */
  componentsMatching(filter: { readonly ecosystem?: string; readonly name?: string; readonly vendor?: string; readonly product?: string }): Promise<readonly Component[]>
  allExposures(): Promise<readonly { readonly assetId: string; readonly site: string; readonly path: string; readonly requests: number }[]>
}

// src/server/routes/assets.ts
export declare function assetRoutes(options: {
  readonly assets: AssetStore
  /** Called after an import with the asset id; card P3-09 passes the matcher. Returns findings created. */
  readonly onImported?: (assetId: string) => Promise<number>
}): RouteModule
```

## Rules

### Package URLs

1. `parsePurl` reads `pkg:<type>/<namespace>/<name>@<version>?<qualifiers>#<subpath>`.
   The namespace may have several segments and may be absent; version,
   qualifiers and subpath are optional. Each namespace segment and the name
   are percent-decoded. The type is lowered. A string that does not start with
   `pkg:` or has no name gives `undefined`.
2. `ecosystemOf`:

   | Type | Ecosystem | Package name |
   |---|---|---|
   | `npm` | `npm` | `<namespace>/<name>` when a namespace exists, else `<name>` |
   | `pypi` | `pypi` | the name, lowered, each run of `_`, `.`, `-` replaced by `-` |
   | `maven` | `maven` | `<namespace>:<name>` |
   | `golang` | `go` | `<namespace>/<name>` |
   | `cargo` | `crates.io` | the name |
   | `nuget` | `nuget` | the name |
   | `gem` | `rubygems` | the name |
   | `composer` | `packagist` | `<namespace>/<name>` |
   | `deb` | the namespace (`debian`, `ubuntu`) | the name |

   Any other type gives `undefined`.

### Importers

3. `componentsFromCycloneDx` parses JSON and throws `not a CycloneDX document`
   unless `bomFormat` is `CycloneDX`. It walks `components` and every nested
   `components` list. For each component with a `name`: `version` is the
   component's version or `""`; `purl` and `cpe` are copied when present; with
   a `purl` that `ecosystemOf` maps, `ecosystem` and `name` come from it;
   otherwise `name` is `<group>/<name>` when a `group` exists, else the name.
4. From a CPE 2.3 string (`cpe:2.3:a:<vendor>:<product>:<version>:…`) the
   importer fills `vendor` and `product` (and `version` when the component had
   none and the CPE's is not `*` or `-`).
5. `componentsFromCsv` reads a header line and comma-separated rows. Columns
   are `name` (required), `version`, `ecosystem`, `vendor`, `product`, in any
   order; unknown columns are ignored; a field may be wrapped in double quotes
   with `""` for a quote. A missing `name` column throws
   `the CSV needs a "name" column`. Rows with an empty name are skipped.
6. Both importers drop exact duplicates and cap the result at 20,000
   components, throwing `more than 20000 components` beyond that.

### Store

7. `assetIdFor(name)` is `asset-` plus the first 16 hex characters of the
   SHA-256 of the trimmed, lowered name. Two imports under the same name reach
   the same asset.
8. `upsertAsset` creates the row with criticality `medium`, not
   Internet-facing, and both seen times now; for an existing asset it updates
   `last_seen_at` only. It is one statement:
   `INSERT … ON CONFLICT (asset_id) DO UPDATE SET last_seen_at = excluded.last_seen_at RETURNING …`.
9. `addComponents` makes the asset's components from that source equal to the
   list, in one transaction. A component of the list that is new is inserted
   with `observed_at` now (`added`). One that already exists for the same
   asset, name, version and source gets its `observed_at` refreshed
   (`unchanged`). A stored component of that source that is absent from the
   list is deleted (`removed`): an upgraded library must stop matching its old
   advisory. Components from other sources are untouched. Names are stored as
   given; `ecosystem`, `vendor` and `product` are lowered.
10. `addExposure` inserts the exposure or, for the same asset, site, path and
    source, updates `requests` and `observed_at`
    (`ON CONFLICT (asset_id, site, path, source) DO UPDATE`).
11. `componentsMatching` compares `ecosystem`, `vendor` and `product`
    lower-case and `name` without case. With `ecosystem` and `name` it matches
    both; with `vendor` and `product` it matches both; a filter with neither
    pair returns `[]`.
12. `list` filters by a substring of the name or the owner, without case
    (`CONVENTIONS.md`, section PostgreSQL), and orders by name.

### Routes

13. The routes of `API.md`, section Assets, with the capabilities written
    there. `GET` routes return `AssetSummary` and `AssetDetail`;
    `openFindings` is `0` until card P3-09 supplies the count.
    An asset's name, owner, sites and paths are inventory data, label `C2`: a
    principal without `data.read` receives the asset id in place of the name,
    no owner, and empty `componentList` and `exposures`.
14. `POST /api/assets/import` validates `assetName` (1 to 200 characters),
    `kind`, `format` and `content` (a string of at most 900,000 characters),
    upserts the asset with source `format`, adds the components with
    confidence `0.9` for `cyclonedx` and `0.7` for `csv`, calls `onImported`
    when given, and answers
    `{ assetId, componentsAdded, componentsUnchanged, componentsRemoved, findingsCreated }`.
    An importer error is a `400` with its message.
15. `POST /api/assets/:assetId` accepts `owner` (at most 200 characters),
    `criticality` and `internetFacing`; an unknown asset is `404`.
16. `POST /api/assets/discover` answers
    `501 { ok: false, error: "passive discovery arrives with card P3-06" }`
    until that card replaces it.
17. Imports and attribute changes write audit records `asset.import` and
    `asset.update` with the asset id and counts in the detail.

## Tests

`tests/assets.test.ts` — the purl and importer tests need no store. The store
tests (from "creates an asset with defaults" to "updates an exposure in
place") use `withTestStore`, and the five route tests `withTestSchema`, in a
`describe` with `{ skip: NEEDS_DATABASE }`.

| Test | Expect |
|---|---|
| parses a scoped npm purl | `pkg:npm/%40angular/core@16.2.0` → type `npm`, namespace `@angular`, name `core`, version `16.2.0` |
| parses a maven purl with qualifiers | namespace `org.apache.logging.log4j`, name `log4j-core`, version `2.14.1`; qualifiers ignored |
| refuses a non-purl | `undefined` |
| maps purl types to ecosystems | one case per row of rule 2 |
| does not map an unknown type | `pkg:generic/x@1` → `undefined` |
| reads CycloneDX components, nested ones included | two top-level and one nested → three components |
| takes ecosystem and name from the purl | a maven component → `ecosystem: "maven"`, name `group:artifact` |
| fills vendor and product from a CPE | `cpe:2.3:a:apache:http_server:2.4.49:*:…` → vendor `apache`, product `http_server` |
| refuses a document that is not CycloneDX | throws |
| reads a CSV with quoted fields and extra columns | the expected components |
| refuses a CSV without a name column | throws |
| derives the same asset id from the same name | `"Shop-Frontend "` and `"shop-frontend"` → equal ids |
| creates an asset with defaults | criticality `medium`, `internetFacing: false` |
| counts added and unchanged components | importing the same list twice → all `added`, then all `unchanged` |
| removes components that left the list | a second import without one component → `removed: 1`, and it is gone |
| keeps components of another source | a `csv` import does not remove `cyclonedx` components |
| sets attributes | owner, criticality and the flag are stored; an unknown asset → `undefined` |
| finds components by package and by product | both filters; a filter with neither pair → `[]` |
| updates an exposure in place | the same site and path twice → one row with the newer count |
| the import route needs asset.manage | a tier 1 analyst → `403` |
| imports through the route | `200` with `componentsAdded`; `GET /api/assets/:id` lists them |
| answers 400 for a bad document | body error names the problem |
| hides inventory names without data.read | an auditor's `GET /api/assets` has `name` equal to `assetId` and no `owner` |
| discovery is not available yet | `501` |

## Done when

- Every test in the table exists and passes under `npm run test:db`, with no
  test of this card skipped.
- `npm run typecheck` prints nothing and `npm test` has no failure.
