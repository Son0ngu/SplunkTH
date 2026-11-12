# P3-09 · Matching vulnerabilities to assets

| Depends on | Size | Risk |
|---|---|---|
| P3-05, P3-06, P3-07, P3-08 | L | high |

Review by a person before it is merged: this card produces the list people
will act on.

## Outcome

When intelligence or inventory changes, the platform works out which assets a
vulnerability touches and keeps one finding per vulnerability, asset and
matching strategy. Each finding says how it was matched, how sure the match
is, and why. A decision a person made on a finding is never overwritten by the
matcher.

## Read first

- `docs/spec/GLOSSARY.md`: strategy, finding, status
- `docs/spec/DATA-MODEL.md`: migration `findings`
- `docs/HUONG-PHAT-TRIEN.md` sections 4.3.5 and 7.5 (strategies and the finding lifecycle; Vietnamese)
- `src/intel/intel-store.ts`, `src/intel/versions.ts`, `src/assets/asset-store.ts`

## Files

| Action | File |
|---|---|
| modify | `src/storage/migrations.ts` (append migration `findings`) |
| create | `src/intel/finding-store.ts` |
| create | `src/intel/matcher.ts` |
| create | `tests/intel-matcher.test.ts` |

## Contract

```ts
// src/intel/finding-store.ts
export type Strategy = "purl" | "os-package" | "cpe" | "path"
export type FindingStatus = "under_investigation" | "affected" | "not_affected" | "fixed" | "risk_accepted"
export type Priority = "act-now" | "prioritise" | "plan" | "track"

export interface Finding {
  readonly findingId: string
  readonly vulnId: string
  readonly assetId: string
  readonly componentId?: number
  readonly strategy: Strategy
  readonly status: FindingStatus
  readonly confidence: number
  readonly priority: Priority
  readonly reasons: readonly string[]
  readonly dueAt?: string
  readonly reviewAt?: string
  readonly huntRunId?: string
  readonly revision: number
  readonly decidedBy?: string
  readonly createdAt: string
  readonly updatedAt: string
}

export interface MatchProposal {
  readonly vulnId: string
  readonly assetId: string
  readonly componentId?: number
  readonly strategy: Strategy
  readonly status: "affected" | "under_investigation" | "not_affected"
  readonly confidence: number
  readonly reasons: readonly string[]
}

export declare function findingIdFor(vulnId: string, assetId: string, strategy: Strategy): string

export declare class FindingStore {
  constructor(store: Store, options?: { readonly now?: () => Date })
  /** Creates or updates the finding for a proposal. Returns what happened. */
  propose(proposal: MatchProposal): Promise<"created" | "updated" | "unchanged" | "kept">
  get(findingId: string): Promise<Finding | undefined>
  list(filter: { readonly status?: FindingStatus; readonly priority?: Priority; readonly assetId?: string; readonly vulnId?: string; readonly limit: number }): Promise<readonly Finding[]>
  /** A person's decision. Throws StaleFindingError when the revision is stale. */
  decide(input: { readonly findingId: string; readonly expectedRevision: number; readonly status: Exclude<FindingStatus, "under_investigation">; readonly decidedBy: string; readonly comment: string; readonly reviewAt?: string }): Promise<Finding>
  setPriority(findingId: string, priority: Priority, reasons: readonly string[], dueAt: string | undefined): Promise<void>
  setHuntRun(findingId: string, runId: string): Promise<void>
  openCountsByPriority(vulnId?: string): Promise<Readonly<Record<Priority, number>>>
  openCountFor(filter: { readonly assetId?: string; readonly vulnId?: string }): Promise<number>
}
export declare class StaleFindingError extends Error {
  readonly actual: number
}

// src/intel/matcher.ts
export declare const OS_ECOSYSTEMS: readonly string[]
export interface MatcherDeps {
  readonly intel: IntelStore
  readonly assets: AssetStore
  readonly findings: FindingStore
}
/** Proposals for one vulnerability against every asset. Reads the three stores and writes nothing. */
export declare function proposalsForVulnerability(vulnId: string, deps: MatcherDeps): Promise<readonly MatchProposal[]>
export declare function matchVulnerabilities(vulnIds: readonly string[], deps: MatcherDeps): Promise<{ readonly created: number; readonly updated: number }>
export declare function matchAsset(assetId: string, deps: MatcherDeps): Promise<{ readonly created: number; readonly updated: number }>
```

## Rules

### Strategies

1. `OS_ECOSYSTEMS` is `["debian", "ubuntu", "alpine", "rocky linux", "almalinux", "red hat", "suse", "opensuse"]`.
   An ecosystem counts as an operating-system ecosystem when it equals one of
   these or starts with one followed by `:`.
2. For each affected entry of a vulnerability, the matcher looks for
   components and proposes:

   | Strategy | An entry matches a component when | Version check | Proposal |
   |---|---|---|---|
   | `purl` | the entry has `ecosystem` and `package`, the ecosystem is not an operating-system one, and both equal the component's | `matchVersion(component.version, entry)` | `affected` → status `affected`, confidence `0.9`; `unknown` → `under_investigation`, `0.5`; `not-affected` → `not_affected`, `0.9` |
   | `os-package` | the same, for an operating-system ecosystem | `matchVersion(…, { opaque: true })` | `affected` → `affected`, `0.9`; `unknown` → `under_investigation`, `0.4`; `not-affected` → `not_affected`, `0.8` |
   | `cpe` | the entry has `vendor` and `product` and both equal the component's | `matchVersion(component.version, entry)` | `affected` → `affected`, `0.6`; `unknown` → `under_investigation`, `0.4`; `not-affected` → `not_affected`, `0.6` |

3. The `path` strategy compares each path of `intel.paths(vulnId)` with every
   exposure: a match is an exposure whose path equals the pattern or starts
   with the pattern followed by `/`, compared without case. It proposes
   `under_investigation` with confidence `0.3` and the reason
   `requests for <path>, which <vulnId> targets, were observed on this asset (<n> requests); the product and its version are not confirmed`.
4. When several components of one asset match one vulnerability under one
   strategy, one proposal is kept: the one with the strongest status
   (`affected`, then `under_investigation`, then `not_affected`) and then the
   highest confidence. Its `componentId` is that component's.
5. A proposal's reasons start with how it matched
   (`<package> <version> matched <ecosystem>/<package> from <source>`) and
   then carry the reason of `matchVersion`.
6. A `not_affected` proposal is made only for an asset and strategy that
   already has a finding. A component that was never affected creates nothing.

### Findings

7. `findingIdFor` is `fnd-` plus the first 16 hex characters of the SHA-256 of
   `<vulnId>|<assetId>|<strategy>`.
8. `propose`:

   | Existing finding | Result |
   |---|---|
   | none | insert with the proposal's status, priority `track`, revision 1 → `created` |
   | one with `decided_by` set | nothing changes → `kept` |
   | one whose status, confidence, reasons and component equal the proposal | nothing changes → `unchanged` |
   | otherwise | update those four, `updated_at`, and add one to `revision` → `updated` |

8a. `propose` is one transaction. It first inserts the finding with
   `INSERT … ON CONFLICT (vuln_id, asset_id, strategy) DO NOTHING RETURNING finding_id`
   (a row back is `created`); otherwise it reads the existing row with
   `SELECT … FOR UPDATE` and applies the table.
9. One exception to `kept`: a finding a person set to `fixed` goes back to the
   proposal's status when the proposal is `affected`, with `decided_by`
   cleared and the reason `the affected version was observed again` added. A
   fix that did not hold is news.
10. A proposal of `not_affected` on a finding that was `affected` or
    `under_investigation` and has no decision sets the status `fixed` when the
    reason is a version outside the range (the component was upgraded), and
    `not_affected` otherwise.
11. `decide` requires a non-empty comment, requires `reviewAt` (a time in the
    future) for `risk_accepted`, sets `decided_by`, and adds one to
    `revision`. The write is
    `UPDATE … WHERE finding_id = $1 AND revision = $2 RETURNING …`: with no
    row back the revision was stale (or the finding unknown), and `decide`
    rejects with `StaleFindingError` carrying the current revision in
    `actual`. Two people deciding at once therefore get one success and one
    `409`.
12. "Open" means status `under_investigation` or `affected`.
13. `list` orders by priority (`act-now` first), then by `updated_at`, newest
    first.

### When matching runs

14. `matchVulnerabilities(ids)` runs `proposalsForVulnerability` for each id
    and proposes the results. `matchAsset(assetId)` does the same for every
    vulnerability that has an affected entry or a path that could match that
    asset's components or exposures.
15. Callers: `scripts/intel.ts` calls `matchVulnerabilities` with the ids a
    collector run touched; the asset import route passes
    `async (assetId) => (await matchAsset(assetId, deps)).created` as
    `onImported`; the
    discovery route calls `matchAsset` for each asset it wrote.
16. Matching reads and writes the local database only. It sends nothing
    anywhere.

## Tests

`tests/intel-matcher.test.ts` — the store (`withTestStore`) in a `describe`
with `{ skip: NEEDS_DATABASE }`; vulnerabilities written with
`IntelStore.apply`, components with `AssetStore.addComponents`. The finding-id
and operating-system-ecosystem tests need no store.

| Test | Expect |
|---|---|
| derives a stable finding id | the same three values → the same id; another strategy → another id |
| matches a package in an affected range | npm `lodash 4.17.20` against `[0, 4.17.21)` → one proposal, strategy `purl`, status `affected`, confidence `0.9` |
| proposes nothing for a version outside the range on a new asset | `4.17.21` → no proposal |
| reports an incomparable version for review | version `4.17.x` → `under_investigation`, `0.5` |
| matches by vendor and product with lower confidence | strategy `cpe`, `0.6` |
| never orders an operating-system version | debian `openssl 1.1.1n-0+deb11u3` against a `fixed` bound → strategy `os-package`, `under_investigation`, `0.4` |
| matches an operating-system version listed exactly | `affected`, `0.9` |
| recognises a release-specific ecosystem | `debian:12` is an operating-system ecosystem |
| matches an observed path | exposure `/cgi-bin/test.cgi/x` against pattern `/cgi-bin/test.cgi` → strategy `path`, `under_investigation`, `0.3`, reason matches `/not confirmed/` |
| does not match a path that merely shares a prefix string | exposure `/cgi-binary` against `/cgi-bin` → no proposal |
| keeps one proposal per asset and strategy | two components of one asset match → one proposal, the `affected` one |
| names how it matched | reasons[0] matches `/matched npm\/lodash from osv/` |
| creates a finding | `propose` → `created`; status and reasons stored; priority `track` |
| leaves an identical finding alone | second `propose` → `unchanged`, same revision |
| updates a finding whose evidence changed | new confidence → `updated`, revision 2 |
| keeps a person's decision | after `decide(not_affected)`, a new `affected` proposal → `kept`, status still `not_affected` |
| reopens a fix that did not hold | after `decide(fixed)`, an `affected` proposal → status `affected`, `decidedBy` undefined, reason matches `/observed again/` |
| marks an upgraded component fixed | finding `affected`, then the component's version leaves the range → status `fixed` |
| requires a review date to accept a risk | `decide(risk_accepted)` without `reviewAt` → throws |
| refuses a stale revision | rejects with `StaleFindingError` carrying `actual` |
| lets one of two simultaneous decisions through | two `decide` calls with the same `expectedRevision` issued together → one resolves, one rejects with `StaleFindingError` |
| counts open findings by priority | the four counts |
| matching after an import creates findings for that asset | `matchAsset` → `created: 1` |
| matching after a collector run creates findings for those ids | `matchVulnerabilities` → `created: 1` |

## Done when

- Every test in the table exists and passes under `npm run test:db`, with no
  test of this card skipped.
- `npm run typecheck` prints nothing and `npm test` has no failure.
- `grep -n "fetch" src/intel/matcher.ts src/intel/finding-store.ts` prints
  nothing.
