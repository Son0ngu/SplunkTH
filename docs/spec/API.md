# REST API contract

The routes added by the spec cards. Routes that exist today are documented in
`docs/USAGE.md` section 5 and keep their behaviour. A card that adds or changes
a route changes this file in the same task.

- [Common rules](#common-rules)
- [Identity and audit](#identity-and-audit) (P2)
- [Model plane](#model-plane) (P1)
- [ChatOps](#chatops) (CH)
- [Exploit intel, lab runs and lab kits](#exploit-intel-lab-runs-and-lab-kits) (implemented)
- [Intelligence](#intelligence) (P3)
- [Assets](#assets) (P3)
- [Findings, leaks, watchlist](#findings-leaks-watchlist) (P3)
- [Cases](#cases) (P4)
- [Response](#response) (P5)

## Common rules

- Every request carries the page token in `X-SplunkTH-Token`. A missing or wrong
  token is `401`.
- With `SPLUNKTH_AUTH=local`, a successful `POST /api/auth/login` sets an
  HttpOnly, SameSite=Strict browser session. Every subsequent state-changing
  request also carries the session's `X-SplunkTH-CSRF` value. Missing or expired
  sessions are `401`; a missing or wrong CSRF value is `403`.
- With `SPLUNKTH_AUTH=proxy` the request also carries the identity headers set
  by the authenticating proxy (card P2-02). No identity is `401`.
- Bodies and responses are JSON. A response is `{ "ok": true, "data": … }` or
  `{ "ok": false, "error": "<message>" }`.
- One existing route answers with a file: `GET /api/hunts/:runId/export`
  (`docs/USAGE.md` section 5). Its errors are JSON as above. The file holds
  entity values and trace lines (label `C3`), so the card that puts a capability
  on every route (P2-03) gives it `data.unmask`.
- Two more existing routes concern a hunt's summary (`docs/USAGE.md`, *The hunt
  summary*):
  - `GET /api/hunts/:runId` carries `summary`, the `HuntSummary` of
    `src/threat-hunting/autonomy/hunt-summary.ts`, once the hunt has written it
    (absent for a run from before summaries existed), and the decision fields
    `findingDecision` (`confirmed` or `rejected`), `findingDecidedBy`,
    `findingDecidedAt` and `findingNote` once an analyst has answered.
  - `POST /api/hunts/:runId/finding` records the analyst's answer to one of
    `summary.findings` (older runs: `summary.finding`). Body:
    `{ expectedRevision, reviewerId, decision, entityId?, note? }` with
    `decision` one of `confirmed`, `rejected`; `entityId` is required when the
    hunt proposed several findings (`409` without it). Answers are kept in the
    run's `findingDecisions`, by entity id. `200` returns the run.
    `400`: blank `reviewerId`, another `decision`, a `note` that is not a
    string. `404`: unknown run. `409`: stale revision (with
    `currentRevision`), a hunt that has not finished, a hunt that proposed no
    finding, or a finding already decided (with `decision`, the recorded
    answer). The answer is recorded once, emits the event `finding.decided`,
    and never changes the run's `status`. The summary holds entity values
    (label `C3`); the decision is a reviewer's act, so P2-03 gives the route
    the capability it gives proposal reviews.

| Status | Meaning | Body |
|---|---|---|
| `200` | Done | `{ ok: true, data }` |
| `202` | Accepted, runs in the background | `{ ok: true, data }` |
| `400` | A field is missing or malformed | `error` names the field |
| `401` | No token or no identity | |
| `403` | The principal lacks the capability | `{ ok: false, error: "forbidden", capability }` |
| `404` | No such resource | |
| `409` | `expectedRevision` is stale | `{ ok: false, error, currentRevision }` |

- List routes accept `limit` (default 50, maximum 200) and return newest first.
- A route that changes a resource with a `revision` requires `expectedRevision`
  in the body and increments the revision.
- What a route returns is filtered by the principal. Without `data.read` a
  principal receives ids, states and counts (label `C1`); with `data.read`,
  structure and inventory names (`C2`); with `data.unmask`, entity values and
  raw events (`C3`). Card P2-01 has the table.

## Identity and audit

| Method and path | Capability | Purpose |
|---|---|---|
| `POST /api/auth/login` | public | Verify a local username and password; create an eight-hour session |
| `GET /api/auth/session` | public | Restore the signed-in identity and rotate its CSRF value |
| `POST /api/auth/logout` | signed in | Revoke the current session |
| `POST /api/auth/password` | signed in | Change the current user's password and revoke their other sessions |

Accounts and roles (local authentication only; otherwise `409`). Refusals are
`400` (bad input), `404` (no such account or role) or `409` (duplicate
username, built-in role, role still held, or a change that would leave no
active account holding `admin.platform`).

| Method and path | Capability | Purpose |
|---|---|---|
| `GET /api/admin/users` | `admin.platform` | `{ users, roles, capabilities }`: accounts, roles with their holder counts, and the capability catalog with an area and a label for each |
| `POST /api/admin/users` | `admin.platform` | Create an account: `{ username, displayName, password, roles }` → `201` |
| `POST /api/admin/users/:userId` | `admin.platform` | Change `displayName`, `roles`, `state` (`active` or `disabled`) or `password`; disabling or setting the password revokes the account's sessions |
| `GET /api/admin/roles` | `admin.platform` | `{ roles, capabilities }` |
| `POST /api/admin/roles` | `admin.platform` | Create or replace an added role: `{ id, label, description?, capabilities }` |
| `POST /api/admin/roles/:roleId/delete` | `admin.platform` | Delete an added role nobody holds |

Known benign (routine behaviour measured on an analyst's order; the check itself is `POST /api/hunts/:runId/routine`, `hunt.start`):

| Method and path | Capability | Purpose |
|---|---|---|
| `GET /api/known-benign` | `hunt.read` | Every entry, expired ones included; `503` without a database |
| `POST /api/known-benign/:id/approve` | `soc.manage` | Keep an entry; optional `note` |
| `POST /api/known-benign/:id/revoke` | `soc.manage` | Hunts no longer set the entity aside while the entry is in force; optional `note` |

Whitelist rules (`whitelist_rules`; a value that belongs to a rule in force is
labelled in hunts like an approved known-benign entry: listed and ranked, not
investigated by the hunt itself):

| Method and path | Capability | Purpose |
|---|---|---|
| `GET /api/whitelist` | `hunt.read` | Every rule, newest first, with `expired` for an approved rule past its review date; `503` without a database |
| `POST /api/whitelist` | `hunt.start` | Propose a rule: `{ name, reason, condition?: "none" \| "isolated", members: [address \| CIDR \| exact value] }` (1 to 50 members); `201`; `400` naming the bad field, a range wider than `/8` (IPv4) or `/32` (IPv6) included; `409` for a name already used |
| `POST /api/whitelist/:id/approve` | `soc.manage` | Put a proposed rule in force for 90 days; optional `note`; `404` unknown, `409` when not proposed |
| `POST /api/whitelist/:id/revoke` | `soc.manage` | Take a proposed or approved rule out of every hunt; optional `note`; `409` when already revoked |

The investigation ledger of a hunt and the investigation an analyst orders
(`autonomy/hunt-ledger.ts`, `runtime/ledger-view.ts`, `runtime/entity-investigator.ts`):

| Method and path | Capability | Purpose |
|---|---|---|
| `GET /api/hunts/:runId/ledger?page=&pageSize=&group=` | `data.unmask` | Every entity the hunt measured or aimed a search at: those measured among all their peers first, then those measured inside a filter (`within`), strongest ratio first in each. `group` is one of `investigated`, `whitelisted`, `outlier`, `measured`; `pageSize` is at most 200. Returns `{ rows, total, page, pageSize, counts, next, omitted }`: `counts` per group, `next` the entity ids to investigate next. `404` unknown run; `409` for a run with no ledger (it ended before ledgers were kept, or has not finished); `400` for an unknown group |
| `POST /api/hunts/:runId/investigate` | `hunt.start` and `data.unmask` | `{ entityId, operatorId? }`: for one entity of a finished hunt, three kinds of aggregate built by code and no raw read (what its 250 latest events carry, its events per hour, its value counted in up to three other sources the hunt searched). Returns the investigation, redacted as it is stored, and appends an `entity.investigated` event. The policy table names `hunt.start`; the handler checks `data.unmask` first, before it says whether the run or the entity exists (`403` with `capability: "data.unmask"`). `404` unknown run or an entity the hunt did not measure; `409` for an unfinished hunt, a run with no ledger, an entity no ranking measured in a source, a value that held a secret (the ledger does not keep it), an investigation of the same hunt already running, or a hunt that holds 200 investigations; `503` without a Splunk evidence plane |

```ts
export interface LedgerRow {
  readonly entityId: string
  readonly field: string
  readonly value: string
  /** The strongest measurement a ranking gave it. */
  readonly count: number
  readonly ratioToMedian?: number
  readonly shareOfTotal?: number
  readonly population?: number
  /** The filter that ranking ran inside (`src_ip="…"`); absent when it is measured among every entity of its field. */
  readonly within?: string
  readonly searchId?: string
  readonly source?: string
  readonly window?: { readonly earliest: string; readonly latest: string }
  readonly outlierOn: readonly string[]
  /** What the hunt aimed at it: only searches that returned something. */
  readonly steps: readonly { readonly searchId: string; readonly step: "narrowed" | "described" | "raw-read" | "followed" }[]
  /** The label it carried in the hunt, and the one in force now (the hunt's own when the rules cannot be read). */
  readonly label?: string
  readonly labelNow?: string
  /** Why a rule that names the value did not label it in this hunt: a search found it outside the rule's condition. */
  readonly labelBroken?: string
  /** The first that applies: investigated (a search answered), whitelisted, outlier, measured. */
  readonly group: "investigated" | "whitelisted" | "outlier" | "measured"
  /** Investigations an analyst ordered after the hunt, including attempts that read nothing. */
  readonly investigations: readonly EntityInvestigation[]
}

export interface EntityInvestigation {
  readonly entityId: string
  readonly field: string
  readonly value: string
  readonly source: string
  readonly window: { readonly earliest: string; readonly latest: string }
  /** Absent when that search did not complete. At most 40: names and addresses before counters and clocks. */
  readonly fields?: readonly { readonly field: string; readonly events: number; readonly distinct: number; readonly top: readonly { readonly value: string; readonly count: number }[] }[]
  /** Absent when the hourly search did not complete, or found no event while the sample shows events of the entity. */
  readonly activity?: { readonly events: number; readonly activeHours: number; readonly firstHour: string; readonly lastHour: string; readonly peakHour: string; readonly peakEvents: number }
  /** A source whose search did not complete has no `events`; zero is a search the server said matched nothing. */
  readonly presence: readonly { readonly source: string; readonly events?: number }[]
  readonly searches: readonly { readonly step: "describe" | "activity" | "presence"; readonly source?: string; readonly spl: string; readonly status: "ok" | "refused" | "failed"; readonly events?: number; readonly reason?: string }[]
  /** Set on a row of the ledger: who ordered it, and when. */
  readonly by?: string
  readonly at?: string
}
```

A change to an account's roles or to a role's capabilities applies on the
account's next request: grants are read with the session, not stored in it.

| Method and path | Capability | Purpose |
|---|---|---|
| `GET /api/me` | none | The acting principal |
| `GET /api/audit?after=<seq>&limit=<n>` | `audit.read` | Audit records, oldest first after `seq` |
| `GET /api/audit/verify` | `audit.read` | Check the hash chain |

```ts
export interface MeResponse {
  readonly id: string
  readonly displayName: string
  readonly roles: readonly string[]
  readonly capabilities: readonly string[]
  readonly authMode: "off" | "local" | "proxy"
  readonly mode: "sealed" | "sovereign" | "lab"
}
export interface AuditRecordResponse {
  readonly seq: number
  readonly at: string
  readonly actor: string
  readonly action: string
  readonly resource: string
  readonly outcome: "allow" | "deny" | "ask" | "ok" | "error"
  readonly detail: unknown
  readonly hash: string
}
export interface AuditVerifyResponse {
  readonly intact: boolean
  readonly count: number
  readonly brokenAtSeq?: number
  /** The newest record: ship these two to another system to detect later tampering. */
  readonly headSeq?: number
  readonly headHash?: string
}
```

## Model plane

| Method and path | Capability | Purpose |
|---|---|---|
| `GET /api/model/status` | none | Mode and configured endpoints, without keys |

```ts
export interface ModelStatusResponse {
  readonly mode: "sealed" | "sovereign" | "lab"
  readonly endpoints: readonly {
    readonly id: string
    readonly location: "local" | "remote"
    readonly model: string
    readonly host: string
    readonly ceiling: "C0" | "C1" | "C2" | "C3"
    readonly tasks: readonly string[]
  }[]
  readonly structuredOutput: "off" | "json_object" | "json_schema"
  readonly plannerDisclosure: "aliases" | "values"
}
```

## ChatOps

| Method and path | Capability | Purpose |
|---|---|---|
| `POST /api/chat/link-codes` | `chat.link` | Create a one-time code for the acting principal |
| `GET /api/chat/links` | `chat.link` | The acting principal's own links |
| `DELETE /api/chat/links/:linkId` | `chat.link` | Revoke one of the principal's links |
| `GET /api/chat/status` | `soc.manage` | Channels configured, outbox depth, last poll time |

`POST /api/chat/link-codes` takes an empty body. The code is returned once and
is valid for ten minutes.

```ts
export interface LinkCodeResponse {
  readonly code: string
  readonly expiresAt: string
  readonly channels: readonly string[]
}
export interface ChatLinkResponse {
  readonly linkId: string
  readonly channel: string
  readonly createdAt: string
  readonly expiresAt: string
}
export interface ChatStatusResponse {
  readonly channels: readonly { readonly channel: string; readonly lastPollAt?: string; readonly lastError?: string }[]
  readonly outbox: { readonly queued: number; readonly failed: number }
}
```

## Exploit intel, lab runs and lab kits

Implemented (`src/cli/frontend-server.ts`). Every route needs the database:
without `SPLUNKTH_DATABASE_URL` it is `503`. Errors from the stores are `404`
(no such set, run or lab) and `409` (a state that does not allow the act); an
id with a malformed percent-escape is `400`.

| Method and path | Capability | Purpose |
|---|---|---|
| `GET /api/observables` | `intel.read` | Every set with its lab runs, newest first; `readingModel`, `labKits`, `labSelfApprove` say what this deployment allows |
| `POST /api/observables` | `intel.manage` | `{ title, sourceKind, text }`: read a source into a proposed set; `201`; `200` with `reused: true` for a source read before; `400` for a text over 40,000 characters; `503` without a reading model; `502` when the model fails |
| `GET /api/observables/:id` | `intel.read` | One set with its masked source and runs |
| `POST /api/observables/:id/approve` | `intel.manage` | `{ kept?, note? }`; `409` when not proposed or nothing kept |
| `POST /api/observables/:id/reject` | `intel.manage` | `{ note? }`; `409` when not proposed |
| `POST /api/observables/:id/hunt` | `hunt.start` | `{ approvalMode? }`: a hunt from the kept values; `202`; `400` for a mode that is not one; `403` for a mode above `SPLUNKTH_MAX_APPROVAL_MODE`; `409` when not approved |
| `POST /api/observables/:id/runs` | `intel.manage` | `{ labId?, note? }`: a lab run with its correlation id; `201`; `409` when the set is not approved or `labId` names a kit that is not `approved`; `404` when `labId` is not a kit of this set |
| `POST /api/observables/:id/runs/:runId` | `intel.manage` | `{ startedAt?, endedAt?, outcome?, proofText?, result?, huntRunId?, note? }`: report a run; `validation` is set by code; `400` for a bad time, an end before the start in one report, a `proofText` over 4,000 characters or an unknown `huntRunId`; `409` for an end before a start reported earlier |
| `POST /api/observables/:id/runs/:runId/check` | `hunt.start` | Lab check over `SPLUNKTH_LAB_INDEX`; `409` before the start is reported, without a lab index, or wider than 7 days; `503` without a Splunk evidence plane |
| `POST /api/observables/:id/labs` | `intel.manage` | `{ cveId, target, sources? }`: begin a kit; `202` with `{ labId, state: "generating", generation }`; `400` bad CVE, a CVE the set does not name, no target, a target without a version, a bad target or sources; `409` set not approved or a generation of that CVE still running; `503` without a reading model |
| `GET /api/observables/:id/labs` | `intel.read` | The set's kits, newest first, with each file's path and sha256 |
| `GET /api/observables/:id/labs/:labId` | `intel.read` | One kit with `research`, `assessment`, `safety` |
| `GET /api/observables/:id/labs/:labId/source` | `intel.manage` | Every file's content and the model's answer, to read before a decision |
| `GET /api/observables/:id/labs/:labId/files/:path` | `intel.manage` | One file as an attachment; `409` unless `approved`; `404` unless `path` is exactly one of the kit's |
| `POST /api/observables/:id/labs/:labId/approve` | `lab.approve` | `{ expectedDigest, note? }`; `400` for a digest that is not 64 hex digits; `403` (`capability: "intel.manage"`) for an approver who cannot read the files; `409` when not `proposed`, the digest differs, or the approver asked for the kit (unless `SPLUNKTH_LAB_SELF_APPROVE=on`) |
| `POST /api/observables/:id/labs/:labId/reject` | `lab.approve` | `{ note? }`: reject a `proposed`, `blocked` or `inconclusive` kit, or withdraw the approval of an `approved` one (its files are no longer downloaded; `note` then keeps who had approved it); `409` for any other state |

Every `/labs` route answers `403` while `SPLUNKTH_POC_LAB` is off. `target` is
`{ strategy: "image", image, digest: "sha256:<64 hex>", port, version }` or
`{ strategy: "external", version }`; an external target's URL is never taken.
A kit is a reproducer, so a target and its version are required.

```ts
export interface PocLab {
  readonly id: string
  readonly setId: string
  readonly cveId: string
  readonly generation: number
  readonly state: "generating" | "failed" | "proposed" | "approved" | "rejected" | "blocked" | "inconclusive"
  readonly mode?: "benign-reproducer" | "insufficient-evidence"
  readonly target?: { readonly strategy: "image" | "external"; readonly image?: string; readonly digest?: string; readonly port?: number; readonly version?: string }
  readonly title: string
  readonly reason: string
  readonly model: string
  readonly artifactDigest?: string
  readonly createdBy: string
  readonly createdAt: string
  readonly decidedBy?: string
  readonly decidedAt?: string
  readonly selfApproved: boolean
  readonly note?: string
  readonly manifest: readonly { readonly path: string; readonly sha256: string }[]
  /** By id only. An `analyst-input` source's text is masked; a fetched record or patch is kept as fetched. */
  readonly research?: {
    readonly cveId: string
    readonly cwe: readonly string[]
    readonly affected: readonly { readonly product?: string; readonly versions: readonly string[]; readonly ranges: readonly { readonly introduced?: string; readonly fixed?: string; readonly lastAffected?: string }[] }[]
    readonly references: readonly { readonly url: string; readonly tags: readonly string[] }[]
    readonly sources: readonly { readonly sourceId: string; readonly sourceType: "analyst-input" | "nvd" | "github-advisory" | "cve-record" | "patch"; readonly url?: string; readonly text: string; readonly truncated: boolean; readonly digest: string }[]
    readonly publicPocFound: boolean
    readonly sourceQuality: "high" | "medium" | "low"
    readonly fetchedAt: string
    readonly failures: readonly { readonly provider: string; readonly reason: string }[]
  }
  /** By id only. `gate` says why code did not grant a reproducer. */
  readonly assessment?: {
    readonly feasibility?: "benign-reproducer" | "insufficient-evidence"
    readonly reason: string
    readonly title: string
    readonly missingRequirements: readonly string[]
    readonly evidence: readonly { readonly kind: "vulnerability-mechanism" | "trigger-condition" | "affected-version" | "expected-telemetry" | "patch-change"; readonly sourceId: string; readonly quote: string }[]
    readonly droppedEvidence: number
    readonly assumptions: readonly string[]
    readonly gate: readonly string[]
  }
  /** By id only. */
  readonly safety?: { readonly passed: boolean; readonly notAProof: true; readonly findings: readonly string[] }
}
```

## Intelligence

| Method and path | Capability | Purpose |
|---|---|---|
| `GET /api/intel/sources` | `intel.read` | Collectors and their last run |
| `POST /api/intel/sources/:sourceId/run` | `intel.manage` | Run one collector now; `202` |
| `GET /api/intel/vulnerabilities?q=&kev=1&minEpss=&limit=` | `intel.read` | Search vulnerabilities |
| `GET /api/intel/vulnerabilities/:vulnId` | `intel.read` | One vulnerability with affected ranges and paths |

```ts
export interface IntelSourceResponse {
  readonly sourceId: string
  readonly kind: string
  readonly lastRunAt?: string
  readonly lastStatus?: "ok" | "error"
  readonly lastError?: string
  readonly itemsTotal: number
}
export interface VulnerabilitySummary {
  readonly vulnId: string
  readonly summary: string
  readonly publishedAt?: string
  readonly cvssScore?: number
  readonly kev: boolean
  readonly epss?: number
  readonly exploitPublic: boolean
  readonly openFindings: number
}
export interface VulnerabilityDetail extends VulnerabilitySummary {
  readonly aliases: readonly string[]
  readonly cvssVector?: string
  readonly cwe?: string
  readonly kevAddedAt?: string
  readonly affected: readonly {
    readonly sourceId: string
    readonly ecosystem?: string
    readonly package?: string
    readonly vendor?: string
    readonly product?: string
    readonly versions: readonly string[]
    readonly ranges: readonly { readonly type: string; readonly introduced?: string; readonly fixed?: string; readonly lastAffected?: string }[]
  }[]
  readonly paths: readonly { readonly method?: string; readonly pathPattern: string; readonly sourceId: string }[]
  readonly sources: Readonly<Record<string, { readonly source: string; readonly at: string }>>
}
```

## Assets

| Method and path | Capability | Purpose |
|---|---|---|
| `GET /api/assets?q=&limit=` | `intel.read` | List assets |
| `GET /api/assets/:assetId` | `intel.read` | One asset with components and exposures |
| `POST /api/assets/import` | `asset.manage` | Import components for one asset |
| `POST /api/assets/:assetId` | `asset.manage` | Set owner, criticality, internet-facing |
| `POST /api/assets/discover` | `asset.manage` | Record sites and requested paths from web logs |

`POST /api/assets/import` body:

```json
{
  "assetName": "shop-frontend",
  "kind": "application",
  "format": "cyclonedx",
  "content": "{ \"bomFormat\": \"CycloneDX\", \"components\": [] }"
}
```

`format` is `cyclonedx` (a CycloneDX JSON document as a string) or `csv` (header
`name,version,ecosystem,vendor,product`). The response is
`{ assetId, componentsAdded, componentsUnchanged, componentsRemoved, findingsCreated }`.
An import replaces the asset's components from that format: a component absent
from the new document is removed.

`POST /api/assets/discover` body:
`{ index, sourcetype, siteField, pathField, lookbackDays }`, with
`lookbackDays` from 1 to 7. It runs one guarded aggregate search and answers
`{ sites, exposures, skipped, truncated, spl }`. A search the guard refuses, or
an evidence plane that does not answer, is `409` with the reason.

```ts
export interface AssetSummary {
  readonly assetId: string
  readonly name: string
  readonly kind: "host" | "application" | "image" | "service" | "other"
  readonly owner?: string
  readonly criticality: "low" | "medium" | "high" | "critical"
  readonly internetFacing: boolean
  readonly components: number
  readonly openFindings: number
  readonly lastSeenAt: string
}
export interface AssetDetail extends AssetSummary {
  readonly componentList: readonly {
    readonly componentId: number
    readonly name: string
    readonly version: string
    readonly ecosystem?: string
    readonly purl?: string
    readonly source: string
    readonly confidence: number
    readonly observedAt: string
  }[]
  readonly exposures: readonly { readonly site: string; readonly path: string; readonly requests: number; readonly observedAt: string }[]
}
```

## Findings, leaks, watchlist

| Method and path | Capability | Purpose |
|---|---|---|
| `GET /api/findings?status=&priority=&assetId=&vulnId=&limit=` | `intel.read` | Exposure findings |
| `GET /api/findings/:findingId` | `intel.read` | One finding with its vulnerability and asset |
| `POST /api/findings/:findingId/decision` | `finding.triage` | Set the status |
| `POST /api/findings/:findingId/hunt` | `hunt.start` | Start the exploitation hunt; `202` with `{ runId }`; `409` when the finding is not open or a hunt for it is running |
| `GET /api/leaks?status=&limit=` | `intel.read` | Leak findings |
| `POST /api/leaks/:findingId/decision` | `finding.triage` | Set the status |
| `GET /api/watchlist` | `intel.read` | Watchlist entries |
| `POST /api/watchlist` | `intel.manage` | Add `{ kind, value }` |
| `DELETE /api/watchlist/:entryId` | `intel.manage` | Remove an entry |

`POST /api/findings/:findingId/decision` body:

```json
{
  "expectedRevision": 1,
  "status": "risk_accepted",
  "comment": "Compensating control: path blocked at the WAF.",
  "reviewAt": "2027-03-01T00:00:00.000Z"
}
```

`status` is one of `affected`, `not_affected`, `fixed`, `risk_accepted`.
`reviewAt` is required for `risk_accepted`. `comment` is required.

```ts
export interface FindingSummary {
  readonly findingId: string
  readonly vulnId: string
  readonly assetId: string
  readonly assetName: string
  readonly strategy: "purl" | "os-package" | "cpe" | "path"
  readonly status: "under_investigation" | "affected" | "not_affected" | "fixed" | "risk_accepted"
  readonly priority: "act-now" | "prioritise" | "plan" | "track"
  readonly confidence: number
  readonly dueAt?: string
  readonly revision: number
  readonly updatedAt: string
}
export interface FindingDetail extends FindingSummary {
  readonly reasons: readonly string[]
  readonly component?: { readonly name: string; readonly version: string }
  readonly vulnerability: VulnerabilitySummary
  readonly huntRunId?: string
  readonly reviewAt?: string
  readonly decidedBy?: string
}
export interface LeakFindingResponse {
  readonly findingId: string
  readonly kind: "credential" | "stealer-log" | "secret" | "leak-site" | "lookalike-domain"
  readonly subjectHint: string
  readonly sourceId: string
  readonly eventName: string
  readonly leakedAt?: string
  readonly status: "open" | "triaged" | "resolved" | "false_positive" | "risk_accepted"
  readonly priority: "act-now" | "prioritise" | "plan" | "track"
  readonly revision: number
}
```

## Cases

| Method and path | Capability | Purpose |
|---|---|---|
| `GET /api/cases?state=&alertClass=&limit=` | `case.read` | The case queue, highest risk first |
| `GET /api/cases/:caseId` | `case.read` | One case with alerts, scorecard and triage trace |
| `POST /api/cases/:caseId/disposition` | `case.dispose` | Record the analyst's decision |
| `POST /api/cases/:caseId/escalate` | `case.escalate` | Move the case to Tier 2 |
| `GET /api/alert-classes` | `case.read` | Agreement numbers and autonomy level per class |
| `POST /api/alert-classes/:alertClass/autonomy` | `soc.manage` | Set the autonomy level |

`POST /api/cases/:caseId/disposition` body:

```json
{
  "expectedRevision": 3,
  "label": "benign-expected",
  "rationale": "Scheduled vulnerability scan from the approved scanner.",
  "remember": true
}
```

`remember: true` writes the case fingerprint to case memory and requires
`soc.manage`.

```ts
export interface CaseSummary {
  readonly caseId: string
  readonly state: string
  readonly alertClass: string
  readonly primaryEntity: string
  readonly riskScore: number
  readonly alerts: number
  readonly proposedDisposition?: string
  readonly autonomyLevel: 0 | 1 | 2
  readonly revision: number
  readonly openedAt: string
}
export interface CaseDetail extends CaseSummary {
  readonly alertList: readonly { readonly alertId: string; readonly ruleName: string; readonly firedAt: string; readonly severity: string }[]
  readonly scorecard?: { readonly score: number; readonly features: readonly { readonly name: string; readonly value: number; readonly weight: number; readonly note: string }[] }
  readonly triageRunId?: string
  readonly dispositions: readonly { readonly label: string; readonly decidedBy: string; readonly decidedAt: string; readonly rationale: string }[]
}
export interface AlertClassResponse {
  readonly alertClass: string
  readonly autonomyLevel: 0 | 1 | 2
  readonly casesTotal: number
  readonly casesAgreed: number
  readonly agreement: number
  readonly missedHigh: number
  readonly eligibleLevel: 0 | 1 | 2
}
```

## Response

| Method and path | Capability | Purpose |
|---|---|---|
| `GET /api/response/actions` | `case.read` | The action catalog |
| `GET /api/response/requests?state=&limit=` | `case.read` | Response requests |
| `POST /api/response/requests` | `response.propose` | Propose an action for a case |
| `POST /api/response/requests/:requestId/approve` | `response.approve` | Approve; executes when enough approvals exist |
| `POST /api/response/requests/:requestId/deny` | `response.approve` | Deny |

`POST /api/response/requests` body: `{ caseId, actionId, params, comment }`.
`POST …/approve` body: `{ expectedRevision, digest, comment }`. The `digest`
must equal the request's digest, so an approval is bound to the exact action
and parameters the approver saw. The requester cannot approve their own
request. A `high` risk action needs two different approvers.

```ts
export interface ResponseActionDefinition {
  readonly actionId: string
  readonly title: string
  readonly risk: "low" | "medium" | "high"
  readonly reversible: boolean
  readonly params: readonly { readonly name: string; readonly kind: "host" | "user" | "address" | "domain" | "hash" | "text"; readonly required: boolean }[]
  readonly approvalsRequired: 1 | 2
}
export interface ResponseRequestResponse {
  readonly requestId: string
  readonly caseId?: string
  readonly actionId: string
  readonly risk: "low" | "medium" | "high"
  readonly state: "proposed" | "approved" | "denied" | "executing" | "done" | "failed"
  readonly digest: string
  readonly requestedBy: string
  readonly approvals: readonly { readonly by: string; readonly at: string; readonly comment: string }[]
  readonly revision: number
}
```
