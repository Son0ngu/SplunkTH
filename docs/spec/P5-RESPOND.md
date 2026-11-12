# P5 · Response through an action broker

A phase specification, at contract level like `P4-MONITOR.md`. Each item of
[the card list](#cards) becomes a task card when the phase starts.

Start this phase when P4 runs at level 1 for at least one alert class. Before
that there is no case to respond to.

- [What the phase delivers](#what-the-phase-delivers)
- [Decisions to make first](#decisions-to-make-first)
- [The action catalog](#the-action-catalog)
- [A response request](#a-response-request)
- [The broker and the SOAR adapter](#the-broker-and-the-soar-adapter)
- [Proposals from triage](#proposals-from-triage)
- [Cards](#cards)

## What the phase delivers

The platform can propose a response action for a case and, after a person
approves it, hand it to the organisation's SOAR to execute. Actions come from
a closed catalog; each maps to one playbook the SOAR already has. The agent
chooses an action and the entity it applies to. It never executes anything,
and no autonomy level changes that.

Background: `docs/HUONG-PHAT-TRIEN.md` sections 4.2.1 and 4.2.7 (Vietnamese).
Table: `DATA-MODEL.md`, migration `respond`. Routes: `API.md`, section Response.

## Decisions to make first

| Decision | Default |
|---|---|
| Which SOAR, and how it is called | A signed webhook the SOAR receives; product-specific adapters come later |
| Which playbook each action maps to | Set per deployment in `SPLUNKTH_RESPONSE_PLAYBOOKS`; an action without a mapping is not offered |
| Who may approve | `response.approve` (the SOC manager role), and two different approvers for a high-risk action |
| Whether low-risk requests may be approved from chat | No, until the owner switches it on per action |

## The action catalog

```ts
// src/respond/catalog.ts
export type ParamKind = "host" | "user" | "address" | "domain" | "hash" | "text"
export interface ActionDefinition {
  readonly actionId: string
  readonly title: string
  readonly risk: "low" | "medium" | "high"
  readonly reversible: boolean
  readonly params: readonly { readonly name: string; readonly kind: ParamKind; readonly required: boolean }[]
  readonly approvalsRequired: 1 | 2
}
export declare const ACTIONS: readonly ActionDefinition[]
export declare function actionById(actionId: string): ActionDefinition | undefined
/** The problems of a parameter object for an action; empty when it is valid. */
export declare function validateParams(action: ActionDefinition, params: Readonly<Record<string, unknown>>): readonly string[]
```

| Action | Parameter | Risk | Reversible | Approvals |
|---|---|---|---|---|
| `notify-owner` | `host` or `user` | low | yes | 1 |
| `block-address` | `address` | medium | yes | 1 |
| `block-domain` | `domain` | medium | yes | 1 |
| `revoke-sessions` | `user` | medium | no | 1 |
| `reset-password` | `user` | medium | no | 1 |
| `disable-account` | `user` | high | yes | 2 |
| `isolate-host` | `host` | high | yes | 2 |

1. The catalog is a closed set owned by code. A new action is a new member,
   added with its validation and its tests.
2. Each parameter kind has a validator: `address` is an IPv4 or IPv6 address;
   `domain` and `host` are host names; `user` is 1 to 256 printable characters
   without whitespace; `hash` is 32, 40 or 64 hex characters; `text` is at
   most 500 characters. No action of the first catalog takes `text`.
3. A parameter that names an internal address, the platform's own host or a
   value on the protected list (`SPLUNKTH_RESPONSE_PROTECTED`, for example
   domain controllers and the SIEM) is refused. Blocking the wrong thing is
   the main way a response action causes an outage.
4. `approvalsRequired` is 2 for risk `high` and 1 otherwise.

## A response request

```ts
// src/respond/request-store.ts
export type RequestState = "proposed" | "approved" | "denied" | "executing" | "done" | "failed"
export interface ResponseRequest {
  readonly requestId: string
  readonly caseId?: string
  readonly actionId: string
  readonly params: Readonly<Record<string, string>>
  readonly risk: "low" | "medium" | "high"
  readonly state: RequestState
  readonly digest: string
  readonly requestedBy: string
  readonly requestedAt: string
  readonly approvals: readonly { readonly by: string; readonly at: string; readonly comment: string }[]
  readonly result?: string
  readonly executedAt?: string
  readonly revision: number
}
export declare function requestDigest(actionId: string, params: Readonly<Record<string, string>>): string
export declare class ResponseRequestStore {
  constructor(store: Store, options?: { readonly now?: () => Date })
  propose(input: { readonly caseId?: string; readonly actionId: string; readonly params: Readonly<Record<string, string>>; readonly requestedBy: string }): Promise<ResponseRequest>
  approve(input: { readonly requestId: string; readonly expectedRevision: number; readonly digest: string; readonly by: string; readonly comment: string }): Promise<ResponseRequest>
  deny(input: { readonly requestId: string; readonly expectedRevision: number; readonly by: string; readonly comment: string }): Promise<ResponseRequest>
  markExecuting(requestId: string): Promise<ResponseRequest>
  markDone(requestId: string, result: string): Promise<ResponseRequest>
  markFailed(requestId: string, error: string): Promise<ResponseRequest>
  get(requestId: string): Promise<ResponseRequest | undefined>
  list(filter: { readonly state?: RequestState; readonly limit: number }): Promise<readonly ResponseRequest[]>
}
```

1. `requestDigest` is the SHA-256 of the action id and the canonical JSON of
   the parameters. An approval names the digest it approves, so it is bound to
   exactly the action and parameters the approver saw.
2. `approve` refuses: a digest that differs from the request's; the requester
   approving their own request; the same person approving twice; a request
   that is not `proposed`. Each refusal is a `409` or `403` at the route with
   the reason.
3. The state becomes `approved` when the number of approvals reaches
   `approvalsRequired`. Until then it stays `proposed` and shows who approved.
4. `deny` by anyone holding `response.approve` ends the request.
5. A request older than 24 hours that is still `proposed` is denied by the
   system with the comment `expired`: an approval given late applies to a
   situation that has moved on.
6. Every transition writes an audit record before it is applied.
7. Every transition is one statement that names the state it leaves, and the
   revision where the call carries `expectedRevision`:
   `UPDATE response_requests SET state = $2, … WHERE request_id = $1 AND state = $3 RETURNING …`.
   No row back means another person or another server moved the request
   first, and the call rejects. `approve` reads the request with
   `SELECT … FOR UPDATE` in the same transaction before it adds to
   `approvals`.

## The broker and the SOAR adapter

```ts
// src/respond/broker.ts
export interface SoarAdapter {
  readonly adapterId: string
  /** Starts the playbook. The idempotency key makes a repeated call harmless. */
  run(input: { readonly playbookId: string; readonly actionId: string; readonly params: Readonly<Record<string, string>>; readonly idempotencyKey: string; readonly signal: AbortSignal }): Promise<{ readonly jobRef: string }>
}
export declare class DryRunSoarAdapter implements SoarAdapter {
  readonly adapterId: "dry-run"
  run(input: Parameters<SoarAdapter["run"]>[0]): Promise<{ readonly jobRef: string }>
}
export declare class WebhookSoarAdapter implements SoarAdapter {
  constructor(options: { readonly url: string; readonly secret: string; readonly fetchImpl?: typeof fetch })
  readonly adapterId: "webhook"
  run(input: Parameters<SoarAdapter["run"]>[0]): Promise<{ readonly jobRef: string }>
}
export declare class ActionBroker {
  constructor(options: { readonly requests: ResponseRequestStore; readonly adapter: SoarAdapter; readonly playbooks: Readonly<Record<string, string>>; readonly audit: AuditLog })
  /** Executes an approved request once. */
  execute(requestId: string, signal: AbortSignal): Promise<ResponseRequest>
}
```

1. `execute` accepts only a request in state `approved`. It marks it
   `executing`, calls the adapter with the request id as idempotency key, and
   marks it `done` with the job reference or `failed` with the error.
   `markExecuting` is the claim: its `UPDATE … WHERE state = 'approved'`
   returns the row to exactly one caller, and only that caller calls the
   adapter. Two servers on one database therefore execute a request once.
2. A request found in `executing` after a restart is not run again by the
   platform. It is shown as "outcome unknown" for a person to check in the
   SOAR: a repeated isolation or password reset is worse than a visible
   question.
3. The default adapter is `dry-run`: it records what it would have run and
   calls nothing. A deployment switches to a real adapter deliberately.
4. `WebhookSoarAdapter` sends
   `POST <url>` with the JSON body `{ playbookId, actionId, params, idempotencyKey }`
   and the header `x-splunkth-signature: sha256=<HMAC-SHA-256 of the body under the secret>`.
   The SOAR verifies the signature and runs its own playbook. Its host is the
   only host the broker may call.
5. The platform holds no credential of the SOAR's targets (the EDR, the
   directory, the firewall). It can only ask the SOAR to run a named playbook.
6. An action without a playbook mapping is absent from
   `GET /api/response/actions` and cannot be proposed.

## Proposals from triage

1. The planner action `PROPOSE_RESPONSE { entityId, actionId }` (introduced in
   P4) records a suggestion on the case. It creates no request.
2. Code resolves the alias to the entity and checks that the entity's kind
   fits the action's parameter kind. A mismatch is an invalid action.
3. An analyst turns a suggestion into a request with one click
   (`response.propose`), sees the real parameter values, and from there the
   request follows the rules above.
4. The model never supplies a parameter value as text.

## Cards

| Card | Outcome | Depends on |
|---|---|---|
| P5-01 | The action catalog and parameter validation, with the protected list | P2-01 |
| P5-02 | Migration `respond`; the request store with digest-bound approvals and expiry | P0-06, P5-01 |
| P5-03 | The broker, the dry-run adapter and the idempotent execution rule | P5-02, P2-05 |
| P5-04 | The signed-webhook adapter | P5-03 |
| P5-05 | Response routes of `API.md` and the approval screen | P5-03, P2-07 |
| P5-06 | `PROPOSE_RESPONSE` resolution and the one-click request from a case | P5-05, P4-06 |
| P5-07 | Chat notification for a request that waits; approval from chat only for actions the owner enabled | P5-05, CH-04 |
