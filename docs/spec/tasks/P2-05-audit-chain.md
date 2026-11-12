# P2-05 · Audit log as a hash chain

| Depends on | Size | Risk |
|---|---|---|
| P0-06, P1-03, P2-03, P2-04 | M | medium |

## Outcome

Decisions that matter are written to an append-only log in which every record
carries the hash of the record before it, so a changed or removed record is
detectable. An auditor can read the log and check the chain from the console
without holding any right to see evidence.

## Read first

- `docs/spec/GLOSSARY.md`: audit chain
- `docs/spec/DATA-MODEL.md`: migration `audit_log`
- `docs/spec/CONVENTIONS.md`: PostgreSQL
- `docs/spec/API.md`: Identity and audit
- `src/threat-hunting/runtime/digest.ts`: `digestJson`
- `src/util/redact.ts`: `redactSecrets`
- `src/server/route.ts`: `AccessDecisionRecord`, `createRouteContext`
- `src/model/routed-planner-transport.ts`: `EgressRecord`

## Files

| Action | File |
|---|---|
| modify | `src/storage/migrations.ts` (append migration `audit_log`) |
| create | `src/access/audit.ts` |
| create | `src/server/routes/audit.ts` |
| modify | `src/cli/frontend-server.ts` |
| modify | `src/cli/hunt-run.ts` (accept an `onModelCall` dependency) |
| modify | `docs/spec/API.md` (`AuditVerifyResponse` gains `headSeq` and `headHash`) |
| create | `tests/access-audit.test.ts` |

## Contract

```ts
// src/access/audit.ts
export type AuditOutcome = "allow" | "deny" | "ask" | "ok" | "error"

export interface AuditEntry {
  readonly actor: string
  readonly action: string
  readonly resource: string
  readonly outcome: AuditOutcome
  /** Label C2 at most: ids, counts, reasons. Never entity values or secrets. */
  readonly detail?: Readonly<Record<string, unknown>>
}

export interface AuditRecord {
  readonly seq: number
  readonly at: string
  readonly actor: string
  readonly action: string
  readonly resource: string
  readonly outcome: AuditOutcome
  readonly detail: unknown
  readonly prevHash: string
  readonly hash: string
}

export declare const GENESIS_HASH: string

export declare class AuditLog {
  constructor(store: Store, options?: { readonly now?: () => Date })
  append(entry: AuditEntry): Promise<AuditRecord>
  /** Records with `seq > afterSeq`, oldest first. */
  list(afterSeq: number, limit: number): Promise<readonly AuditRecord[]>
  verify(): Promise<{ readonly intact: boolean; readonly count: number; readonly brokenAtSeq?: number; readonly headSeq?: number; readonly headHash?: string }>
}

/** Decides whether an access decision is worth a record, and suppresses repeats. */
export declare class AccessAuditPolicy {
  constructor(options?: { readonly now?: () => Date; readonly repeatWindowSeconds?: number })
  shouldRecord(record: AccessDecisionRecord): boolean
}

// src/server/routes/audit.ts
export declare function auditRoutes(log: AuditLog): RouteModule
```

`HuntRunDependencies` gains `onModelCall?: (record: EgressRecord) => void`.

## Rules

### The chain

1. `GENESIS_HASH` is 64 zeros.
2. `append` runs in one transaction. Its first statement is
   `SELECT pg_advisory_xact_lock(<a constant of this module>)`, so two servers
   on one database append one after the other and never chain to the same
   head. It then reads `seq` and `hash` of the last record (or 0 and
   `GENESIS_HASH`), builds the record with `seq` one higher, and inserts it.
3. `detail` is stored as JSON text with object keys sorted at every depth. An
   absent `detail` is stored as `{}`. Before storing, every string value passes
   through `redactSecrets`.
4. `hash` is `digestJson({ prevHash, at, actor, action, resource, outcome, detail })`
   where `detail` is the parsed value of the stored text.
5. The table is only ever inserted into. The module has no update and no
   delete statement.
6. `verify` walks the records in `seq` order, 500 per query, and recomputes
   each hash from the stored columns. It reports the first `seq` whose `prev_hash` is not the hash
   of the record before it, or whose `hash` does not match, as `brokenAtSeq`.
   A gap in `seq` is a break at the record after the gap. An empty log is
   intact with `count: 0` and no head.
7. `list` clamps `limit` to 1..200.

### What is recorded

8. `AccessAuditPolicy.shouldRecord` returns `true` for every `deny`, for every
   `allow` whose method is not `GET`, and for an `allow` on capability
   `data.unmask` or `audit.read`. It returns `false` for other allowed reads.
9. A record equal in principal, capability, resource and outcome to one
   accepted less than `repeatWindowSeconds` (default 60) earlier returns
   `false`: a console that polls does not fill the log.
10. The server writes these records:

    | When | `action` | `resource` | `outcome` | `detail` |
    |---|---|---|---|---|
    | `ctx.require`, when the policy says so | `access.<capability>` | the resource | `allow` or `deny` | `{ method, reason }` |
    | a hunt is submitted | `hunt.submit` | `hunt:<runId>` | `ok` | `{ threatId, indexes }`, the indexes given to the run as `grantIndexes` |
    | an approval is decided | `approval.decide` | `approval:<id>` | `ok` | `{ decision, kind }` |
    | a detection review is recorded | `detection.review` | `proposal:<name>` | `ok` | `{ decision }` |
    | a model call is sent | `model.call` | `endpoint:<id>` | `ok` | `{ task, label, location, bytes }` |
    | a model call is refused | `model.refused` | `model` | `deny` | `{ task, label, reason }` |

    The actor is the principal id; for model calls it is the `startedBy` of
    the run.
11. `plannerFor` gains a fifth, optional parameter `onModelCall` and passes it
    to `RoutedPlannerTransport` as `onCall`. `runHunt` passes
    `options.dependencies?.onModelCall`. The server's hunt runner supplies the
    function that appends the two model records.
12. A failure to write an audit record fails the request with `500`: an
    action that cannot be recorded does not happen. The server awaits the
    `append` before it performs the mutation; the access record is appended in
    the `onDecision` the server gives `createRouteContext`, which `require`
    awaits (card P2-03).
12a. The two model records are appended from `onModelCall`, which is not
    awaited by the planner transport. A rejected append there is written to
    the run's trace as `audit         model call not recorded — <message>`
    and the hunt goes on: the call has already happened.
12b. The audit log exists when the server has a store (card P2-04, rule 15).
    Without one, in auth mode `off`, nothing is recorded and the audit routes
    do not exist.

### Routes

13. `GET /api/audit?after=<seq>&limit=<n>` requires `audit.read` and returns
    `AuditRecordResponse[]`. `after` defaults to 0, `limit` to 50.
14. `GET /api/audit/verify` requires `audit.read` and returns the result of
    `verify()`.
15. An auditor ships `headSeq` and `headHash` to a system outside this host on
    a schedule of their choosing; a later `verify` whose chain no longer
    contains that pair proves tampering.

## Tests

`tests/access-audit.test.ts` — the chain and route tests use the store
(`withTestStore`; server tests `withTestSchema`) in a `describe` with
`{ skip: NEEDS_DATABASE }`; the two `AccessAuditPolicy` tests need no store.

| Test | Expect |
|---|---|
| the first record chains to the genesis hash | `prevHash === GENESIS_HASH` |
| each record chains to the one before | `records[1].prevHash === records[0].hash` |
| verifies an intact chain | three records → `intact: true`, `count: 3`, head equals the last record |
| verifies an empty log | `intact: true`, `count: 0`, no `headHash` |
| detects a changed column | `UPDATE audit_log SET resource = 'x' WHERE seq = 2` → `intact: false`, `brokenAtSeq: 2` |
| detects a removed record | `DELETE … WHERE seq = 2` → `brokenAtSeq: 3` |
| numbers records without a gap | three appends issued without awaiting between them → `seq` 1, 2, 3, each chained to the one before |
| detects a rewritten hash | changing `hash` of record 2 to another value → `brokenAtSeq: 2` or `3`, and never `intact` |
| stores detail with sorted keys | `{ b: 1, a: 2 }` → stored text is `{"a":2,"b":1}` |
| redacts secrets in detail | a detail string holding an API-key-shaped value is stored redacted |
| lists after a sequence number | `list(1, 10)` → records 2 and 3 |
| records denies and mutations, skips plain reads | policy: deny → true; `POST` allow → true; `GET` allow on `hunt.read` → false; `GET` allow on `data.unmask` → true |
| suppresses a repeat inside the window | the same record twice within 60 s → true then false; after 61 s → true |
| a forbidden request leaves a deny record | server test: a viewer posts a hunt → one record `access.hunt.start`, outcome `deny` |
| the audit route requires audit.read | a tier 1 analyst → `403`; an auditor → `200` |
| the verify route reports the head | `intact: true` with `headSeq` and `headHash` |
| a model refusal is recorded | a hunt in sovereign mode with only a remote endpoint → one `model.refused` record whose detail has `label` and `reason` |

## Done when

- Every test in the table exists and passes under `npm run test:db`, with no
  test of this card skipped.
- `npm run typecheck` prints nothing and `npm test` has no failure.
- `grep -n "UPDATE audit_log\|DELETE FROM audit_log" src` prints nothing.
