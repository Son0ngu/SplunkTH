# P2-03 · Route modules and authorization on every route

| Depends on | Size | Risk |
|---|---|---|
| P2-01, P2-02 | L | high |

Review by a person before it is merged: this card puts the access check in
front of every route.

## Outcome

Every API request is tied to a principal and every route names the capability
it needs. New routes live in small route modules that receive a context with
the principal and a `require` check. The routes that exist today keep their
paths and their responses for a principal that holds the capability. With
authentication off, the default, the console behaves exactly as before.

## Read first

- `docs/spec/CONVENTIONS.md`: REST routes
- `docs/spec/API.md`: Common rules, Identity and audit
- `src/access/principal.ts`, `src/access/roles.ts`, `src/access/identity.ts`
- `src/cli/frontend-server.ts`: `startFrontendServer`, `handle`, `routeApi`, `readJson`, `sendJson`, `publicRun`, `parseApprovalDecision`, `requiredString`
- `src/threat-hunting/runtime/types.ts`: `HuntRunRecord`, `HuntApprovalKind`
- `tests/frontend-server.test.ts`: how a test starts the server and calls it

## Files

| Action | File |
|---|---|
| create | `src/server/route.ts` |
| create | `src/server/routes/identity.ts` |
| create | `src/threat-hunting/runtime/verdict.ts` |
| modify | `src/cli/frontend-server.ts` |
| modify | `docs/USAGE.md` (section 5: the capability column) |
| create | `tests/server-authorization.test.ts` |

## Contract

```ts
// src/server/route.ts
export interface AccessDecisionRecord {
  readonly principalId: string
  readonly capability: Capability
  readonly resource: string
  readonly outcome: "allow" | "deny"
  readonly reason: string
  readonly method: string
}

export interface RouteContext {
  readonly method: string
  readonly path: string
  readonly url: URL
  readonly principal: Principal
  readonly authMode: AuthMode
  readonly now: () => Date
  /** The JSON body as an object. An empty body is `{}`. */
  body(): Promise<Record<string, unknown>>
  json(status: number, payload: unknown): void
  /** True when the principal holds the capability. Otherwise answers 403 and resolves to false. */
  require(capability: Capability, resource: string): Promise<boolean>
  /** The same check without a response and without a record. */
  can(capability: Capability): boolean
}

export type RouteModule = (ctx: RouteContext) => Promise<boolean>

export declare function createRouteContext(input: {
  readonly method: string
  readonly url: URL
  readonly principal: Principal
  readonly authMode: AuthMode
  readonly now: () => Date
  readonly readBody: () => Promise<Record<string, unknown>>
  readonly send: (status: number, payload: unknown) => void
  readonly onDecision?: (record: AccessDecisionRecord) => void | Promise<void>
}): RouteContext

// src/server/routes/identity.ts
export declare function identityRoutes(options: { readonly mode: () => string }): RouteModule

// src/threat-hunting/runtime/verdict.ts
export type RunVerdict = "supported" | "refuted" | "inconclusive" | "insufficient-environment" | "failed" | "cancelled"
/** The one-word outcome of a run in a terminal state; undefined while it is still running. */
export declare function verdictOf(run: HuntRunRecord): RunVerdict | undefined
```

`FrontendServerOptions` gains `routes?: readonly RouteModule[]`.

## Rules

### The context

1. `require` calls `authorize(principal, capability, resource)`, then calls
   `onDecision` once and awaits it. On `allow` it resolves to `true`. On
   `deny` it sends `403 { ok: false, error: "forbidden", capability }` and
   resolves to `false`. It is asynchronous because card P2-05 writes the audit
   record in `onDecision`, and a request must not go on before its record
   exists. An `onDecision` that rejects makes `require` reject, and the
   request ends with the server's `500`.
2. `can` returns the same boolean and has no side effect.
3. `body()` reads the body once and returns the same object on later calls.

### The server

4. At start the server builds `identityConfigFromEnv(env)`. A configuration
   error stops the start with that error.
5. For a path under `/api/`, after the token check, `handle` calls
   `identify(req.headers, config)`. A rejection is answered with
   `401 { ok: false, error: <reason> }` and nothing else runs.
6. `handle` builds one context per request and offers it to the route modules
   in order: `identityRoutes`, then `options.routes`. The first module that
   returns `true` ends the request. When none does, the request goes to
   `routeApi`, which now also receives the context.
7. `GET /api/me` returns `MeResponse` (see `API.md`): the principal's id,
   display name, roles, `capabilitiesOf(principal)`, the auth mode, and the
   operating mode from `options.mode()`. Until card P1-02 exists the server
   passes `() => "sovereign"`; with it, `() => parseMode(env["SPLUNKTH_MODE"])`.
   It needs no capability.

### Capabilities of the existing routes

8. Each existing route starts with
   `if (!(await ctx.require(<capability>, <resource>))) return`, before it
   reads the body:

   | Route | Capability | Resource |
   |---|---|---|
   | `GET /api/status` | none | |
   | `GET /api/data/all` | `data.read` | `estate` |
   | `GET /api/data/collect` | `data.unmask` | `estate` |
   | `GET /api/program` | `hunt.read` | `program` |
   | `POST /api/program/record` | `program.record` | `program` |
   | `GET /api/proposals` | `hunt.read` | `proposals` |
   | `GET /api/proposal` | `data.unmask` | `proposal:<name>` |
   | `POST /api/reviews` | `detection.review` | `proposal:<name>` |
   | `POST /api/baselines` | `hunt.start` | `baseline` |
   | `POST /api/hunts` | `hunt.start` | `hunt:new` |
   | `GET /api/hunts` | `hunt.read` | `hunts` |
   | `GET /api/hunts/:id` | `hunt.read` | `hunt:<id>` |
   | `GET /api/hunts/:id/events` | `data.unmask` | `hunt:<id>` |
   | `GET /api/hunts/:id/graph` | `data.unmask` | `hunt:<id>` |
   | `GET /api/hunts/:id/graph/related` | `data.unmask` | `hunt:<id>` |
   | `GET /api/graph` | `data.unmask` | `hunts` |
   | `POST /api/hunts/:id/mode` | rule 9a | `hunt:<id>` |
   | `POST /api/hunts/:id/cancel` | `hunt.start` | `hunt:<id>` |
   | `POST /api/hunts/:id/context` and `/replan` | `hunt.start` | `hunt:<id>` |
   | `POST /api/hunts/:id/program` | `program.record` | `hunt:<id>` |
   | `GET /api/approvals` | `data.unmask` | `approvals` |
   | `GET /api/approvals/:id` | `data.unmask` | `approval:<id>` |
   | `POST /api/approvals/:id/decision` | by approval kind, rule 9 | `approval:<id>` |

9. For a decision the route first loads the approval (unknown id: `404`), then
   requires `evidence.approve` for kind `evidence-search` and
   `hunt.approve-plan` for kinds `hunt-plan`, `scope-expansion` and
   `soc-context`.
    9a. An approval mode decides in the name of whoever sets it, so setting
    one needs the capabilities of the decisions it will make: `plan` needs
    `evidence.approve`; `auto` needs `hunt.approve-plan` and
    `evidence.approve`; `manual` needs `hunt.start`. The same applies to
    `approvalMode` in the body of `POST /api/hunts`. In auth mode `proxy` the
    `operatorId` of a mode change is the principal.
10. Stored hunt traces carry entity values, so they are label `C3`. A principal
    without `data.unmask` receives the summary form of a run from
    `GET /api/hunts` and `GET /api/hunts/:id`:
    `{ runId, revision, state, verdict?, startedBy, startedAt, updatedAt, completedAt?, threat: { id, kind, title } }`,
    with no trace lines, no receipts and no pending approval. `verdict` is
    `verdictOf(run)`; the run's `status` text is left out because it ends with
    evidence detail. A principal with `data.unmask` receives what the routes
    return today.
11. `verdictOf`: a run that is not in `TERMINAL_HUNT_RUN_STATES` gives
    `undefined`; state `cancelled` gives `cancelled`; states `failed` and
    `denied` give `failed`; state `completed` gives the first word of
    `run.status` when it is one of `supported`, `refuted`, `inconclusive`,
    `insufficient-environment`, and `inconclusive` otherwise.

### Who the operator is

12. In auth mode `off` the operator fields of the existing routes
    (`operatorId`, `reviewer`) work exactly as today.
13. In auth mode `proxy` the operator is the principal: `startedBy`,
    `operatorId` and `reviewer` are `ctx.principal.id`. A body that carries one
    of those fields with another value is answered with status `400` and this
    error text, the field name in backticks like the other `400` messages of
    the file:

    ```text
    `operatorId` must be the signed-in user
    ```

    The field may be absent.
14. Separation of duties, in auth mode `proxy`: `POST /api/reviews` looks for
    the run whose `proposal` equals the proposal name. When that run's
    `startedBy` is the principal, the answer is
    `403 { ok: false, error: "separation of duties: the person who started a hunt cannot review its detection" }`.

### Documentation

15. `docs/USAGE.md` section 5 gains the capability of each route, and a short
    paragraph on `SPLUNKTH_AUTH`.

## Tests

`tests/server-authorization.test.ts` — start the server as
`tests/frontend-server.test.ts` does. For proxy mode pass
`env: { SPLUNKTH_AUTH: "proxy", SPLUNKTH_PROXY_SECRET: <40 chars>, SPLUNKTH_ROLE_MAP: "t1=analyst-t1,t2=analyst-t2,lead=soc-manager,view=viewer" }`
and send the secret, user and groups headers with each request.

| Test | Expect |
|---|---|
| mode off: /api/me is the local operator | `id: "local-soc"`, every capability, `authMode: "off"` |
| mode off: an existing route answers as before | `GET /api/hunts` → `200` |
| proxy mode: no proxy secret is 401 | `401`, even with a valid page token |
| proxy mode: /api/me reports roles and capabilities | groups `t1` → roles `["analyst-t1"]`, capabilities include `hunt.start` and exclude `evidence.approve` |
| a viewer cannot start a hunt | `POST /api/hunts` → `403`, body `{ ok: false, error: "forbidden", capability: "hunt.start" }` |
| the 403 is sent before the body is validated | the same request with an empty body is still `403`, not `400` |
| an analyst starts a hunt as themselves | `startedBy` of the created run is the principal id |
| a mismatching operatorId is refused | body `operatorId: "someone-else"` → `400` |
| a viewer sees the summary form of a run | `GET /api/hunts/:id` has `state` and `threat.title`, and has no `lines`, no `status`, no `threat.text`, no `pendingApproval` |
| reads the verdict word of a finished run | status `supported (concluded) — …` → `supported`; state `cancelled` → `cancelled`; state `failed` → `failed`; a running run → `undefined`; an unexpected first word → `inconclusive` |
| a viewer cannot read events | `GET /api/hunts/:id/events` → `403` with capability `data.unmask` |
| a tier 1 analyst cannot approve an evidence search | decision on an `evidence-search` approval → `403` with capability `evidence.approve` |
| an unknown approval is 404 before any capability check | `404` |
| the starter cannot review the detection of their own hunt | `403`, error matches `/separation of duties/` |
| another reviewer can | `200` |
| a route module is tried before the legacy routes | `options.routes` with a module answering `GET /api/ping` → `200` from the module |
| a module that returns false falls through | an unknown path still gives the legacy `404` |
| require reports each decision once | a context built with `onDecision` → one record per `require`, none for `can` |
| require waits for the decision to be recorded | an `onDecision` that resolves later → `require` resolves after it; one that rejects → `require` rejects and nothing was sent |

## Done when

- Every test in the table exists and passes.
- `tests/frontend-server.test.ts` passes without modification.
- `npm run typecheck` prints nothing and `npm test` has no failure.
- `grep -c "ctx.require(" src/cli/frontend-server.ts` prints at least 18.
