# P1-03 · Planner calls go through the router

| Depends on | Size | Risk |
|---|---|---|
| P0-01, P0-02, P1-02 | M | high |

Review by a person before it is merged: after this card a deployment in the
default mode refuses to send internal data to a hosted model.

## Outcome

Every planner call is routed. Before a request leaves, the router decides from
the deployment's mode and the state's label which model server may receive it,
and a refusal reaches the hunt as an ordinary planner failure with the reason.
Each call that is sent leaves an egress record. The console can show the mode
and the configured endpoints.

## Read first

- `docs/spec/GLOSSARY.md`: mode, endpoint, route
- `src/model/labels.ts`, `src/model/router.ts`
- `src/threat-hunting/autonomy/model/planner-transport.ts`: `PlannerTransport`, `PlannerRequest`
- `src/threat-hunting/autonomy/model/errors.ts`: `PlannerTransportError`
- `src/threat-hunting/autonomy/model/model-hunt-planner.ts`: how a transport error becomes a `provider-error` outcome
- `src/cli/hunt-run.ts`: `plannerFor`
- `src/cli/frontend-server.ts`: `routeApi`, `statusData`
- `tests/support/fake-planner-transport.ts`
- `docs/spec/API.md`, section Model plane

## Files

| Action | File |
|---|---|
| create | `src/model/routed-planner-transport.ts` |
| modify | `src/cli/hunt-run.ts` |
| modify | `src/cli/frontend-server.ts` |
| modify | `docs/USAGE.md` (section 1: the mode and the three variable groups) |
| create | `tests/routed-planner-transport.test.ts` |
| create | `tests/model-status-route.test.ts` |

## Contract

```ts
// src/model/routed-planner-transport.ts
export type EgressRecord =
  | {
      readonly kind: "sent"
      readonly at: string
      readonly endpointId: string
      readonly location: "local" | "remote"
      readonly task: ModelTask
      readonly label: DataLabel
      /** UTF-8 bytes of the contract plus the JSON of the state. */
      readonly bytes: number
    }
  | {
      readonly kind: "refused"
      readonly at: string
      readonly task: ModelTask
      readonly label: DataLabel
      readonly reason: string
    }

export interface RoutedPlannerTransportOptions {
  readonly mode: OperatingMode
  readonly endpoints: readonly ModelEndpoint[]
  /** Builds the transport that talks to one endpoint. */
  readonly transportFor: (endpoint: ModelEndpoint) => PlannerTransport
  readonly onCall?: (record: EgressRecord) => void
  readonly now?: () => Date
}

export declare class RoutedPlannerTransport implements PlannerTransport {
  constructor(options: RoutedPlannerTransportOptions)
  readonly plannerId: string
  planOnce(request: PlannerRequest, signal: AbortSignal): Promise<unknown>
  ping(signal?: AbortSignal): Promise<void>
}
```

## Rules

### The transport

1. `plannerId` is `routed`.
2. `planOnce` computes `label = labelPlannerState(request.state)` and
   `decision = route({ mode, task: "plan", label, endpoints })`.
3. On a refusal it calls `onCall` with a `refused` record and throws
   `new PlannerTransportError("provider-error", { message: "model routing refused: <reason>", recoverable: false })`.
   No transport is built and nothing is sent.
4. On a route it takes the transport for that endpoint, calls `onCall` with a
   `sent` record, and then returns `transport.planOnce(request, signal)`. The
   record is written before the request is sent, so a call that fails on the
   wire is still on record.
5. `transportFor` is called once per endpoint id; the transport is kept and
   reused for later calls.
6. `bytes` is
   `Buffer.byteLength(request.contract) + Buffer.byteLength(JSON.stringify(request.state))`.
7. `at` is `now().toISOString()`; `now` defaults to `() => new Date()`.
8. An error thrown by the endpoint's transport passes through unchanged.
9. `ping` routes a `plan` request with label `C2`. A refusal throws the error
   of rule 3 without calling `onCall`. A route calls that endpoint's
   `ping(signal)`.

### Wiring

10. `plannerFor` keeps its signature and its unknown-id error. For both known
    ids it now builds:

    ```ts
    const mode = parseMode(env["SPLUNKTH_MODE"])
    const endpoints = endpointsFromEnv(env)
    ```

    With an empty `endpoints` it calls `createProvider({ id: providerId, env: { ...env } })`
    so the operator gets the same "not configured" error as before this card.
11. The planner is a `ModelHuntPlanner` over a `RoutedPlannerTransport` with
    that mode and those endpoints. `transportFor` builds, for one endpoint,
    `new DeepSeekPlannerTransport(new DeepSeekProvider({ apiKey, baseUrl, model }), { model })`,
    where `model` is the `model` argument of `plannerFor` when given and the
    endpoint's model otherwise. The structured-output mode of card P0-02 is
    passed on exactly as before.
12. The label is `model (<id>, <mode> mode, endpoints: <ids joined by ", ">)`.
13. `plannerFor` passes no `onCall`. Card P2-05 adds the audit record there.
14. `GET /api/model/status` is added to `routeApi`, next to `/api/status`, and
    returns `ModelStatusResponse` from `docs/spec/API.md`: `mode` from
    `parseMode`, one entry per endpoint of `endpointsFromEnv` with `host` (the
    URL's `host`, no path, no key), `ceiling` from `ceilingOf`, and the values
    of `parseStructuredOutputMode(env["MODEL_STRUCTURED_OUTPUT"])` and
    `parsePlannerDisclosure(env["SPLUNKTH_PLANNER_DISCLOSURE"])`. A
    configuration error is answered with `200` and
    `{ ok: false, error: <message> }`, so the console can show it.
15. In `sealed` mode `ceilingOf` has no value for a remote endpoint; the status
    reports `C0` for it and the UI shows it as unused.
16. `statusData` computes `modelConfigured` as: an injected planner exists, or
    `endpointsFromEnv(env)` is non-empty. A configuration error counts as not
    configured.
17. `docs/USAGE.md` section 1 documents `SPLUNKTH_MODE` and the three variable
    groups, and states the consequence in one paragraph: in the default
    `sovereign` mode a deployment with only a hosted model cannot run a hunt;
    it either configures a local endpoint or, for public lab data, sets
    `SPLUNKTH_MODE=lab`.

## Tests

`tests/routed-planner-transport.test.ts` — endpoints are plain objects, the
transports are `FakePlannerTransport`, and the states come from the reference
harness (`tests/threat-hunting/scripted-estate.test.ts`, `run()` with a
`RecordingPlanner`).

| Test | Expect |
|---|---|
| sends an aliased state to the local endpoint in sovereign mode | local and remote configured; the local fake received one request, the remote none; the result is the local fake's value |
| refuses an aliased state when only a remote endpoint exists in sovereign mode | rejects with `PlannerTransportError`, `failure === "provider-error"`, `recoverable === false`, message matches `/model routing refused/`; the remote fake received nothing |
| sends the same state to the remote endpoint in lab mode | remote fake received one request |
| refuses a state that carries entity values in every mode | a state built in `values` disclosure → refused in `sealed`, `sovereign` and `lab` |
| records a sent call before sending | `onCall` got one `sent` record with the endpoint id, `location`, `label: "C2"` and `bytes > 0`; with a fake that fails, the record still exists |
| records a refusal | `onCall` got one `refused` record whose `reason` equals the router's reason |
| builds one transport per endpoint | three `planOnce` calls → `transportFor` called once |
| passes transport errors through | a fake that fails with `timeout` → the same error object is rejected |
| ping reports an unroutable configuration | sovereign, remote only → `ping()` rejects, message matches `/model routing refused/` |
| a refusal reaches the hunt as a planner failure | `ModelHuntPlanner` over the routed transport, sovereign, remote only → `nextAction` resolves to `status: "provider-error"` whose `detail` matches `/model routing refused/` |

`tests/model-status-route.test.ts` — start the server the way
`tests/frontend-server.test.ts` does, with an `env` object.

| Test | Expect |
|---|---|
| reports mode and endpoints without keys | env with a local and a remote group → `200`, `mode: "sovereign"`, two endpoints with `host`, `location`, `ceiling`; the response text contains neither API key |
| reports the default mode | no `SPLUNKTH_MODE` → `"sovereign"` |
| reports a configuration error as a value | `SPLUNKTH_MODE=open` → `200`, `ok: false`, `error` matches `/SPLUNKTH_MODE/` |
| requires the page token | no `X-SplunkTH-Token` → `401` |

## Done when

- Every test in both tables exists and passes.
- `npm run typecheck` prints nothing and `npm test` has no failure.
- `grep -n "new DeepSeekPlannerTransport" src/cli/hunt-run.ts` shows the
  transport is built only inside `transportFor`.
