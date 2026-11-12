# P3-14 · Leak watch

| Depends on | Size | Risk |
|---|---|---|
| P2-05, P3-01, P3-11 | L | high |

Review by a person before it is merged: this card handles other people's leaked
personal data.

## Outcome

The organisation lists its own domains and brand names, and the platform
reports when an account on one of those domains appears in a known breach or
when the organisation is named on a ransomware leak site. A leak becomes a
finding with a status and a priority. The platform keeps the least it can: a
keyed hash of the leaked account name and a masked hint. It never stores a
password and never downloads a breach.

Two sources are built here. The kinds `stealer-log`, `secret` and
`lookalike-domain` exist in the schema for later sources.

## Read first

- `docs/spec/GLOSSARY.md`: watchlist, finding
- `docs/spec/DATA-MODEL.md`: migration `leaks`
- `docs/spec/CONVENTIONS.md`: PostgreSQL
- `docs/spec/API.md`: Findings, leaks, watchlist
- `docs/HUONG-PHAT-TRIEN.md` sections 4.3.8 and 7.6 (Vietnamese)
- `src/intel/runner.ts`: `allowlistedFetch`
- `src/intel/scheduler.ts`, `src/intel/intel-store.ts` (`saveRun`, `source`)
- `src/access/secrets.ts`

## Files

| Action | File |
|---|---|
| modify | `src/storage/migrations.ts` (append migration `leaks`) |
| create | `src/intel/leaks.ts` |
| create | `src/intel/leak-sources/hibp-domain.ts` |
| create | `src/intel/leak-sources/leak-sites.ts` |
| create | `src/server/routes/leaks.ts` |
| modify | `src/intel/scheduler.ts` (intervals for the two sources) |
| modify | `src/cli/frontend-server.ts` |
| modify | `frontend/js/views.js`, `frontend/js/app.js`, `frontend/index.html` (the Leaks screen) |
| modify | `.env.example`, `docs/USAGE.md` |
| create | `tests/intel-leaks.test.ts` |

## Contract

```ts
// src/intel/leaks.ts
export type WatchKind = "domain" | "brand" | "pattern"
export type LeakKind = "credential" | "stealer-log" | "secret" | "leak-site" | "lookalike-domain"
export type LeakStatus = "open" | "triaged" | "resolved" | "false_positive" | "risk_accepted"

export interface WatchEntry {
  readonly entryId: string
  readonly kind: WatchKind
  readonly value: string
  readonly createdBy: string
  readonly createdAt: string
}

export interface LeakObservation {
  readonly kind: LeakKind
  /** The leaked subject in clear: an account name, a brand. Never stored. */
  readonly subject: string
  readonly eventName: string
  readonly leakedAt?: string
  readonly priority: Priority
  /** Stored as is: must hold no subject, no password, no secret. */
  readonly detail: Readonly<Record<string, unknown>>
}

export interface LeakFinding {
  readonly findingId: string
  readonly kind: LeakKind
  readonly subjectHint: string
  readonly sourceId: string
  readonly eventName: string
  readonly leakedAt?: string
  readonly status: LeakStatus
  readonly priority: Priority
  readonly detail: unknown
  readonly revision: number
  readonly createdAt: string
  readonly updatedAt: string
}

export interface LeakSource {
  readonly sourceId: string
  readonly hosts: readonly string[]
  run(ctx: {
    readonly fetchImpl: typeof fetch
    readonly now: () => Date
    readonly signal: AbortSignal
    readonly watchlist: readonly WatchEntry[]
  }): Promise<readonly LeakObservation[]>
}

export declare function maskSubject(subject: string): string
export declare function subjectHmac(subject: string, key: string): string
export declare function validateWatchValue(kind: WatchKind, value: string): string

export declare class LeakStore {
  constructor(store: Store, options: { readonly hmacKey: string; readonly now?: () => Date })
  addWatch(input: { readonly kind: WatchKind; readonly value: string; readonly createdBy: string }): Promise<WatchEntry>
  removeWatch(entryId: string): Promise<boolean>
  watchlist(): Promise<readonly WatchEntry[]>
  record(sourceId: string, observation: LeakObservation): Promise<"created" | "exists">
  list(filter: { readonly status?: LeakStatus; readonly limit: number }): Promise<readonly LeakFinding[]>
  decide(input: { readonly findingId: string; readonly expectedRevision: number; readonly status: Exclude<LeakStatus, "open">; readonly decidedBy: string; readonly comment: string }): Promise<LeakFinding>
  openCounts(): Promise<{ readonly open: number; readonly actNow: number }>
}

export declare function runLeakSource(
  source: LeakSource,
  deps: { readonly leaks: LeakStore; readonly intel: IntelStore; readonly mode: OperatingMode; readonly fetchImpl?: typeof fetch; readonly now?: () => Date; readonly signal?: AbortSignal },
): Promise<{ readonly kind: "ok"; readonly created: number } | { readonly kind: "skipped"; readonly reason: string } | { readonly kind: "error"; readonly message: string }>

// src/intel/leak-sources/hibp-domain.ts
export declare function hibpDomainSource(options: { readonly apiKey: string; readonly baseUrl?: string }): LeakSource
// src/intel/leak-sources/leak-sites.ts
export declare const LEAK_SITE_FEED_URL: "https://api.ransomware.live/v2/recentvictims"
export declare function leakSiteSource(options?: { readonly url?: string }): LeakSource
/** True when a victim entry names a watchlist entry. */
export declare function victimMatches(victim: { readonly name: string; readonly website?: string }, entry: WatchEntry): boolean

// src/server/routes/leaks.ts
export declare function leakRoutes(options: { readonly leaks: LeakStore | undefined; readonly audit: AuditLog }): RouteModule
```

## Rules

### Handling leaked data

1. `subjectHmac` is the HMAC-SHA-256, in hex, of the subject trimmed and
   lower-cased, under the key. `SPLUNKTH_LEAK_HMAC_KEY` must have at least 32
   characters. The same account in the same breach therefore gives the same
   row, and the table cannot be read back into account names without the key.
2. `maskSubject`: for an e-mail address, the first character of the local part,
   `***`, `@` and the domain (`a***@example.test`); for anything else, the
   first character and `***`.
3. `record` stores `subject_hmac`, the hint and the observation's `detail`.
   The clear subject is used for those two values and then dropped. For kind
   `leak-site` the hint is the subject itself: it is the organisation's own
   public name.
4. `record` returns `exists`, and changes nothing, when a row with the same
   kind, HMAC, source and event name is already there. The insert is
   `INSERT … ON CONFLICT (kind, subject_hmac, source_id, event_name) DO NOTHING RETURNING finding_id`;
   a row back is `created`.
5. No function of this card writes a subject, a password or a response body to
   a log, an audit record or an error message.
6. Without `SPLUNKTH_LEAK_HMAC_KEY` the server builds no `LeakStore`, runs no
   leak source, and every leak and watchlist route answers
   `503 { ok: false, error: "set SPLUNKTH_LEAK_HMAC_KEY to enable leak watch" }`.

### Watchlist

7. `validateWatchValue` returns the normalized value or throws with a message
   naming the rule:

   | Kind | Rule | Normalized |
   |---|---|---|
   | `domain` | a host name of 4 to 253 characters with at least one dot, labels of letters, digits and `-` | lower-case |
   | `brand` | 3 to 80 characters, at least 3 of them letters or digits | trimmed |
   | `pattern` | 3 to 200 characters that `new RegExp(value, "i")` accepts | as given |

8. `addWatch` creates `watch-` plus 16 hex characters. The same kind and value
   twice rejects with `this entry is already on the watchlist`
   (`PostgresError` code `23505` from the `UNIQUE` rule).

### The breach source

9. `hibpDomainSource` has `sourceId: "hibp-domain"` and `hosts` equal to the
   host of `baseUrl` (default `https://haveibeenpwned.com`).
10. `run` first loads the breach list once: `GET <baseUrl>/api/v3/breaches`,
    an array of `{ "Name": "…", "BreachDate": "YYYY-MM-DD", "AddedDate": "<ISO time>", "DataClasses": ["Passwords", …] }`.
11. For each watchlist entry of kind `domain` it sends
    `GET <baseUrl>/api/v3/breacheddomain/<domain>` with the headers
    `hibp-api-key: <apiKey>` and `user-agent: splunkth-leak-watch`. The answer
    is an object mapping the local part of an address to the names of the
    breaches it appears in: `{ "alice": ["Adobe", "LinkedIn"] }`.
12. A `404` means no account of that domain is known. `401` and `403` throw
    `hibp refused the request: check the key and that the domain is verified`.
    `429` throws `hibp rate limit: retry after <retry-after> seconds`. Any
    other status outside 200–299 throws `hibp answered <status>`. The key and
    the response body never appear in an error.
13. Each pair of account and breach is one observation: kind `credential`,
    subject `<local part>@<domain>`, event name the breach name, `leakedAt`
    the breach date, detail `{ dataClasses, addedAt }`. The priority is
    `act-now` when the data classes include `Passwords` and the breach was
    added to the service less than 90 days ago, `prioritise` when they include
    `Passwords`, and `plan` otherwise.
14. What leaves the deployment is the organisation's own domain name, which is
    public. What comes back is personal data: it is turned into observations
    in memory and nothing else is kept.

### The leak-site source

15. `leakSiteSource` has `sourceId: "leak-sites"` and `hosts` equal to the host
    of its URL (`LEAK_SITE_FEED_URL`, or `LEAK_SITE_FEED_URL` from the
    environment).
16. `run` sends one `GET` and expects a JSON array of victim entries. The feed
    is public and its field names have changed over time, so each entry is
    read tolerantly: the name is the first non-empty string among `victim`,
    `post_title`, `name`; the group among `group_name`, `group`; the time among
    `discovered`, `published`, `date`; the website among `website`, `domain`,
    `url`. An entry without a name is skipped. A body that is not an array
    throws `leak-site feed has an unexpected shape`.
17. Matching happens here, on our side, so no name of ours is sent anywhere.
    `victimMatches`:

    | Entry kind | Matches when |
    |---|---|
    | `domain` | the victim's website host equals the domain or ends with `.` plus the domain, or the name contains the domain, compared without case |
    | `brand` | the name contains the brand as whole words, compared without case |
    | `pattern` | `new RegExp(value, "i")` matches the name |

18. One observation per matching victim and watchlist entry: kind
    `leak-site`, subject the watchlist value, event name
    `<group or "unknown">: <victim name cut to 80 characters>`, `leakedAt` the
    entry's time when it parses as a date, priority `act-now`, detail
    `{ group, watchKind }`.

### Running

19. `runLeakSource` returns `skipped` in mode `sealed`. Otherwise it wraps the
    fetch with `allowlistedFetch(fetchImpl, source.hosts)`, calls `run` with
    the watchlist, records each observation, and saves the run state with
    `intel.saveRun(sourceId, "leak", …)`. An error is saved, redacted, and
    returned as `error`; it is not thrown.
20. `SOURCE_INTERVAL_SECONDS` gains `"hibp-domain": 86400` and
    `"leak-sites": 21600`. After its collectors, the server's tick runs each
    due leak source, claimed with `intel.claimRun(sourceId, "leak", …)` like a
    collector (card P3-11, rule 3), so two servers do not both spend the
    breach service's rate limit. `hibp-domain` exists only when `HIBP_API_KEY`
    is set.
21. When the chat gateway exists (card CH-04), the server supplies the chat
    backend's `leaks()` from `openCounts()`.

### Routes and screen

22. The five leak and watchlist routes of `API.md` with the capabilities
    written there. `decide` follows the rules of a finding decision (card
    P3-09, rule 11): a non-empty comment, `expectedRevision` checked by the
    `UPDATE … WHERE revision = $2 RETURNING …` itself, `409` with
    `currentRevision` when stale, an audit record `leak.decide` written first.
23. `subjectHint` and watchlist values are shown to a principal with
    `data.read`. Without it the hint is `hidden` and a watchlist value is its
    entry id.
24. The Leaks screen (`#/leaks`, capability `intel.read`): two metric cards
    (open, act now); a table of findings (kind, hint, source, event, leaked,
    priority, status); a decision form with `finding.triage`; and a watchlist
    tile with an add form and remove buttons with `intel.manage`.
    `emptyState`: `No leak finding. Add your domains and brand names to the watchlist.`
25. `.env.example` and `docs/USAGE.md` document `SPLUNKTH_LEAK_HMAC_KEY`,
    `HIBP_API_KEY` and `LEAK_SITE_FEED_URL`, and say what each source sends
    out and what it keeps.

## Tests

`tests/intel-leaks.test.ts` — a stubbed `fetchImpl`. The tests of
`subjectHmac`, `maskSubject`, `validateWatchValue`, the two sources and
`victimMatches` need no store. The `LeakStore` and `runLeakSource` tests use
`withTestStore`, and the four route tests `withTestSchema`, in a `describe`
with `{ skip: NEEDS_DATABASE }`.

| Test | Expect |
|---|---|
| hashes a subject under the key | the same subject and key → the same hex; another key → another hex; case and spaces do not matter |
| masks an e-mail address | `alice@example.test` → `a***@example.test` |
| masks another subject | `AKIA1234` → `A***` |
| validates watchlist values | one accepted and one refused value per kind |
| refuses a duplicate watchlist entry | rejects, message matches `/already on the watchlist/` |
| stores no clear subject | after `record`, no column of `leak_findings` contains the account name |
| records an observation once | `created`, then `exists`; one row |
| lists and decides a finding | status changes, revision plus one; a stale revision rejects |
| counts open findings | `{ open: 2, actNow: 1 }` |
| asks the breach service per watched domain with the key header | one request per domain; header `hibp-api-key` set; a `user-agent` set |
| turns the answer into one observation per account and breach | two accounts with three breaches in total → three observations with full addresses as subjects |
| treats 404 as no account | no observation, no throw |
| explains a refused key without leaking it | 401 → message matches `/check the key/` and lacks the key |
| prioritises a recent password breach | `Passwords`, added 10 days ago → `act-now`; added 400 days ago → `prioritise`; no passwords → `plan` |
| matches a victim by brand as whole words | brand `Acme Corp` matches `ACME CORP data`, and does not match `Acmecorporation` |
| matches a victim by website domain and subdomain | `shop.example.test` matches domain `example.test`; `notexample.test` does not |
| matches a victim by pattern | the regular expression applies to the name |
| reads a feed with other field names | entries using `post_title` and `group` are read |
| refuses a feed that is not a list | throws |
| is skipped in sealed mode | `kind: "skipped"`, no request |
| saves an error redacted and does not throw | the source state has status `error` |
| calls only its declared host | a source that calls another host → `error`, message matches `/may not call/` |
| the routes answer 503 without the key | `503` |
| the watchlist route needs intel.manage to add | a viewer → `403` |
| a principal without data.read sees no hint | `subjectHint: "hidden"` |
| a decision is audited | the audit log has `leak.decide` and no subject |

Manual check, reported: the Leaks screen shows its `emptyState` on an empty
store and the forms respect the capability rule.

## Done when

- Every test in the table exists and passes under `npm run test:db`, with no
  test of this card skipped.
- `npm run typecheck` prints nothing and `npm test` has no failure.
- The report states that both sources were exercised against stubs only, and
  lists the two response shapes (rules 11 and 16) as points to confirm against
  the live services before relying on them.
