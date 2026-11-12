# P2-04 · Run grants

| Depends on | Size | Risk |
|---|---|---|
| P0-06, P1-01, P2-03 | M | high |

Review by a person before it is merged: this card decides which indexes an
agent may search.

## Outcome

Every hunt run carries a grant: who started it, which indexes it may search,
how many raw events one search may return, and when the permission ends. The
agent's searches are checked against the grant of the person who started the
run, so an agent can never reach further than its user. A grant ends when the
run ends or when its time is up.

## Read first

- `docs/spec/GLOSSARY.md`: grant
- `docs/spec/DATA-MODEL.md`: migration `run_grants`
- `docs/spec/CONVENTIONS.md`: PostgreSQL
- `src/storage/database.ts`
- `src/threat-hunting/runtime/action-executor.ts`: `ThreatHuntSearchRequest`, `ThreatHuntActionExecutorOptions`, `authorize`
- `src/threat-hunting/runtime/job-service.ts`: `HuntJobServiceOptions`, `SubmitHuntInput`, `submit`, `#execute`, `#transition`
- `src/threat-hunting/runtime/types.ts`: `HuntRunRecord`, `TERMINAL_HUNT_RUN_STATES`
- `src/threat-hunting/runtime/run-store.ts`: `CreateHuntRunInput`, `create`
- `src/cli/frontend-server.ts`: where `HuntJobService` is built, where the store of the graph index is opened, and `POST /api/hunts`

## Files

| Action | File |
|---|---|
| modify | `src/storage/migrations.ts` (append migration `run_grants`) |
| create | `src/access/grants.ts` |
| modify | `src/threat-hunting/runtime/action-executor.ts` |
| modify | `src/threat-hunting/runtime/types.ts` |
| modify | `src/threat-hunting/runtime/run-store.ts` |
| modify | `src/threat-hunting/runtime/job-service.ts` |
| modify | `src/cli/frontend-server.ts` |
| modify | `.env.example` |
| modify | `tests/server-authorization.test.ts` (rule 15) |
| create | `tests/access-grants.test.ts` |

## Contract

```ts
// src/access/grants.ts
export interface RunGrant {
  readonly grantId: string
  readonly runId: string
  /** The id of the principal who started the run. */
  readonly subject: string
  readonly indexes: readonly string[]
  readonly ceiling: DataLabel
  readonly budgets: {
    readonly maxSearches: number
    readonly maxRawEvents: number
    readonly usedSearches: number
  }
  readonly createdAt: string
  readonly expiresAt: string
  readonly revokedAt?: string
}

export type GrantCheck =
  | { readonly kind: "allow" }
  | { readonly kind: "deny"; readonly reason: string }

export declare const DEFAULT_GRANT_TTL_SECONDS: 28800
export declare const DEFAULT_GRANT_BUDGETS: { readonly maxSearches: 40; readonly maxRawEvents: 200 }

export declare class RunGrantStore {
  constructor(store: Store, options?: { readonly now?: () => Date })
  issue(input: {
    readonly runId: string
    readonly subject: string
    readonly indexes: readonly string[]
    readonly ceiling?: DataLabel
    readonly budgets?: { readonly maxSearches: number; readonly maxRawEvents: number }
    readonly ttlSeconds?: number
  }): Promise<RunGrant>
  forRun(runId: string): Promise<RunGrant | undefined>
  check(runId: string, request: { readonly operation: string; readonly indexes: readonly string[]; readonly maxRawEvents?: number }): Promise<GrantCheck>
  recordSearch(runId: string): Promise<void>
  revoke(runId: string): Promise<void>
}

/** `role=index|index,role=*` → role → index list. */
export declare function parseRoleIndexes(value: string | undefined): Readonly<Record<string, readonly string[]>>
/** The indexes a principal may search, as a subset of the deployment's allowlist. */
export declare function indexesFor(
  principal: Principal,
  planIndexes: readonly string[],
  roleIndexes: Readonly<Record<string, readonly string[]>>,
): readonly string[]
```

`ThreatHuntActionExecutorOptions` gains
`grantCheck?: (request: ThreatHuntSearchRequest) => Promise<GrantCheck>`.
`HuntJobServiceOptions` gains `grants?: RunGrantStore`.
`SubmitHuntInput`, `CreateHuntRunInput` and `HuntRunRecord` each gain
`grantIndexes?: readonly string[]`.

## Rules

### The store

1. `issue` writes one row. `grantId` is `grant-` plus 16 hex characters from
   `randomBytes`. `ceiling` defaults to `C3`, `budgets` to
   `DEFAULT_GRANT_BUDGETS`, `ttlSeconds` to `DEFAULT_GRANT_TTL_SECONDS`.
   `usedSearches` starts at 0. A second `issue` for the same run throws
   `run <runId> already has a grant`.
2. `check` answers, in this order:

   | Condition | Result |
   |---|---|
   | no grant for the run | deny: `run <runId> has no grant` |
   | the grant is revoked | deny: `grant was revoked at <time>` |
   | `now` is at or after `expiresAt` | deny: `grant expired at <time>` |
   | `operation` is `metadata` | allow |
   | an index of the request is `*` or is absent from the grant, compared without case | deny: `grant does not cover index <name>` |
   | `usedSearches >= maxSearches` | deny: `grant allows <n> searches and all are used` |
   | `maxRawEvents` of the request exceeds the grant's | deny: `grant allows at most <n> raw events per search` |
   | otherwise | allow |

3. `recordSearch` adds one to `usedSearches` in one transaction that reads the
   row with `SELECT … FOR UPDATE`, so two servers counting at once lose no
   count. `revoke` is one statement,
   `UPDATE … SET revoked_at = $1 WHERE run_id = $2 AND revoked_at IS NULL`:
   revoking again changes nothing. Both do nothing for an unknown run.
4. `check` reads and never writes. `issue` relies on the `UNIQUE` rule of
   `run_id`: it maps `PostgresError` code `23505` to the message of rule 1.

### Indexes of a principal

5. `parseRoleIndexes` reads `SPLUNKTH_ROLE_INDEXES`, for example
   `analyst-t1=web|proxy,analyst-t2=*`. An unknown role throws
   `SPLUNKTH_ROLE_INDEXES: unknown role "<role>"`. Unset gives `{}`.
6. `indexesFor`: with an empty `roleIndexes`, every principal gets
   `planIndexes`. Otherwise the result is the union, over the principal's
   roles, of that role's list, where `*` stands for all of `planIndexes`, and
   every name is kept only when it is in `planIndexes`. A role absent from a
   non-empty map contributes nothing.

### The executor

7. `authorize` awaits `grantCheck` first, when one is configured. On `deny` it
   calls `onDecision` with `{ request, decision: { kind: "deny", reason } }`
   and returns `{ kind: "denied", reason, decision: { kind: "deny", reason } }`.
   No approval is requested for a search the grant does not cover.
8. Without `grantCheck` the executor behaves exactly as today.

### The job service and the server

9. `submit` stays synchronous. It stores `input.grantIndexes` on the run
   record, so the indexes a person was given survive a restart.
10. With `grants` configured, `#execute` starts by reading the grant of the
    run and, when there is none, issuing it: subject `run.startedBy`, indexes
    `run.grantIndexes ?? planIndexes`. This happens inside the `try` of
    `#execute`: a hunt whose grant cannot be issued ends as
    `failed (job-error)`, and no search runs. A run that is executed again
    (after an approval, after a restart) finds its grant and keeps it.
11. `#execute` builds the executor with `approvedIndexes` equal to the grant's
    indexes and a `grantCheck` that returns `grants.check(runId, request)`.
    When that call rejects, `grantCheck` resolves to
    `{ kind: "deny", reason: "the grant could not be read: <message>" }`: an
    unreadable grant covers nothing.
12. `onExecutionStarted` calls `grants.recordSearch(runId)` without awaiting
    it. The store runs statements in the order they were issued, so the count
    is written before the next `check` reads it. When the call rejects, every
    later `grantCheck` of that run denies with
    `the grant could not be updated: <message>`.
13. When a run enters a state in `TERMINAL_HUNT_RUN_STATES`, `#transition`
    calls `grants.revoke(runId)` without awaiting it and ignores a rejection:
    the run is over, and an unrevoked grant still ends at `expiresAt`.
14. A principal whose `indexesFor` list is empty cannot start a hunt:
    `POST /api/hunts` answers
    `403 { ok: false, error: "no index is granted to your roles" }`.
15. The database, until now optional, becomes part of access control:

    | `SPLUNKTH_DATABASE_URL` | Auth mode | The server |
    |---|---|---|
    | set | any | awaits `openStore(url)` once at start and closes that store in `close()`. The graph index, which until this card opens its own store on first use (`graphStore`), is built on this one, and so is the `RunGrantStore` passed to the job service. A store that cannot be opened stops the start with the error |
    | unset | `off` | starts as before this card, without grants: the one local operator searches the plan indexes |
    | unset | `proxy` | stops at start with `SPLUNKTH_AUTH=proxy needs SPLUNKTH_DATABASE_URL: run grants and the audit log are kept in PostgreSQL` |

    The proxy-mode servers of `tests/server-authorization.test.ts` therefore
    need the store: move those tests into a `describe` with
    `{ skip: NEEDS_DATABASE }` and start each server inside `withTestSchema`,
    passing `SPLUNKTH_DATABASE_URL: url` in `env`. The mode-`off` tests of
    that file stay as they are.
16. `POST /api/hunts` passes
    `indexesFor(ctx.principal, planIndexes, roleIndexes)` as `grantIndexes`.
17. `SPLUNKTH_GRANT_TTL_SECONDS` (an integer of at least 60) replaces the
    default lifetime. `.env.example` documents it and `SPLUNKTH_ROLE_INDEXES`.

## Tests

`tests/access-grants.test.ts` — an injected clock. The store tests and the
service test use `withTestStore` in a `describe` with
`{ skip: NEEDS_DATABASE }`; the tests of `parseRoleIndexes`, `indexesFor` and
the executor (a `grantCheck` written in the test) need no store and stay
outside it.

| Test | Expect |
|---|---|
| issues a grant with defaults | ceiling `C3`, budgets `40` and `200`, `usedSearches: 0`, `expiresAt` eight hours after `createdAt` |
| refuses a second grant for a run | rejects, message matches `/already has a grant/` |
| allows a search inside the grant | `kind: "allow"` |
| compares index names without case | grant `["Web"]`, request `["web"]` → allow |
| denies an index outside the grant | reason matches `/does not cover index secrets/` |
| denies a wildcard index | request `["*"]` → deny |
| allows metadata without looking at indexes | operation `metadata`, index outside the grant → allow |
| denies after expiry | clock moved past `expiresAt` → reason matches `/expired/` |
| denies after revocation | reason matches `/revoked/` |
| denies a run without a grant | reason matches `/has no grant/` |
| counts searches | `maxSearches: 2`, two `recordSearch` → the third check denies |
| caps raw events per search | request `maxRawEvents: 500` against `200` → deny |
| reads the role index map | `"analyst-t1=web\|proxy,hunter=*"` → the two lists |
| gives everyone the plan indexes without a map | `indexesFor` → `planIndexes` |
| unions the lists of several roles within the plan indexes | roles with `web` and `*` → all plan indexes; a name outside `planIndexes` is dropped |
| a role absent from a non-empty map gets nothing | `[]` |
| the executor denies without asking when the grant denies | `authorize` → `kind: "denied"`; `onApprovalRequired` was not called |
| a hunt submitted through the service gets a grant and loses it at the end | after the run completes, `forRun(runId)` has the subject `startedBy` and `revokedAt` set |
| the grant carries the indexes given at submission | `submit` with `grantIndexes: ["web"]` → the grant's indexes are `["web"]`, also when the service is rebuilt over the same directory before the run starts |
| a hunt whose grant cannot be issued does not search | a `RunGrantStore` over a closed store → the run ends `failed`; the runner was not called |
| an unreadable grant denies | a `grants.check` that rejects → `authorize` → `kind: "denied"`, reason matches `/could not be read/` |
| proxy mode needs the database | `startFrontendServer` with `SPLUNKTH_AUTH=proxy` and no `SPLUNKTH_DATABASE_URL` → rejects, message matches `/needs SPLUNKTH_DATABASE_URL/` |

## Done when

- Every test in the table exists and passes under `npm run test:db`, with no
  test of this card skipped.
- The existing runtime and server tests pass, unmodified except for the
  harness change of rule 15.
- `npm run typecheck` prints nothing and `npm test` has no failure.
