# P1-02 · Operating mode and model router

| Depends on | Size | Risk |
|---|---|---|
| P0-01, P1-01 | M | medium |

## Outcome

A pure function decides which model server may serve a request, from three
inputs: the deployment's mode, the task, and the label of the data. It can
refuse. Nothing calls a model in this card; P1-03 wires the planner through it.

## Read first

- `docs/spec/GLOSSARY.md`: mode, endpoint, route, ceiling
- `docs/HUONG-PHAT-TRIEN.md` sections 4.1.1 and 7.7 (the three modes and the routing flow; Vietnamese)
- `src/model/labels.ts`
- `src/providers/deepseek.ts`: `modelOptionsFromEnv`, `DEFAULT_BASE_URL`, `DEFAULT_MODEL`
- `src/threat-hunting/autonomy/entity-aliases.ts`: `addressScope`

## Files

| Action | File |
|---|---|
| create | `src/model/router.ts` |
| modify | `src/providers/deepseek.ts` (add `export` to `DEFAULT_BASE_URL` and `DEFAULT_MODEL`; nothing else) |
| modify | `.env.example` |
| create | `tests/model-router.test.ts` |

## Contract

```ts
// src/model/router.ts
export type OperatingMode = "sealed" | "sovereign" | "lab"
export type ModelTask = "plan" | "extract" | "summarize" | "embed"

export interface ModelEndpoint {
  readonly id: string
  readonly location: "local" | "remote"
  readonly baseUrl: string
  readonly model: string
  readonly apiKey: string
  readonly tasks: readonly ModelTask[]
}

export type RouteDecision =
  | { readonly kind: "route"; readonly endpoint: ModelEndpoint; readonly reason: string }
  | { readonly kind: "refuse"; readonly reason: string }

export declare function parseMode(value: string | undefined): OperatingMode
export declare function locationOf(baseUrl: string): "local" | "remote"
export declare function endpointsFromEnv(env: Readonly<Record<string, string | undefined>>): readonly ModelEndpoint[]
export declare function ceilingOf(endpoint: ModelEndpoint, mode: OperatingMode): DataLabel
export declare function route(input: {
  readonly mode: OperatingMode
  readonly task: ModelTask
  readonly label: DataLabel
  readonly endpoints: readonly ModelEndpoint[]
}): RouteDecision
```

## Rules

### Mode

1. `parseMode(undefined)` and `("")` return `"sovereign"`. The three names
   return themselves. Any other value throws
   `SPLUNKTH_MODE must be sealed, sovereign or lab`.

### Endpoints

2. `locationOf(baseUrl)` is `local` when the URL's host is `localhost`, ends in
   `.local` or `.internal`, or is an IP address for which `addressScope`
   returns `internal`. Otherwise it is `remote`. Take the host from
   `new URL(baseUrl).hostname` and strip the square brackets an IPv6 host
   carries (`[::1]` → `::1`) before calling `addressScope`. A string that is
   not a URL throws `not a URL: <value>`.
3. `endpointsFromEnv` builds endpoints from these variables. A group is present
   when its base URL is set:

   | Endpoint id | Variables | Location | Tasks |
   |---|---|---|---|
   | `local` | `MODEL_LOCAL_BASE_URL`, `MODEL_LOCAL_NAME`, `MODEL_LOCAL_API_KEY` (default `local`) | `local` | `plan`, `extract`, `summarize` |
   | `remote` | `MODEL_REMOTE_BASE_URL`, `MODEL_REMOTE_NAME`, `MODEL_REMOTE_API_KEY` | `remote` | `plan`, `extract`, `summarize` |
   | `embed` | `MODEL_EMBED_BASE_URL`, `MODEL_EMBED_NAME`, `MODEL_EMBED_API_KEY` (default `local`) | `local` | `embed` |

4. A group whose base URL is set and whose model name is missing throws
   `<NAME variable> is required when <BASE_URL variable> is set`. The `remote`
   group also requires its key.
5. A declared location must match the URL: `MODEL_LOCAL_BASE_URL` or
   `MODEL_EMBED_BASE_URL` pointing at a host `locationOf` calls `remote` throws
   `<variable> must point at a local host`.
6. When none of the three groups is present, `endpointsFromEnv` falls back to
   `modelOptionsFromEnv(env)`, so a deployment configured before this card
   keeps working. With an empty `missing` it returns one endpoint: id
   `default`, base URL `options.baseUrl ?? DEFAULT_BASE_URL`, model
   `options.model ?? DEFAULT_MODEL`, key `options.apiKey`, the location
   `locationOf` gives for that base URL, and tasks `plan`, `extract`,
   `summarize`. With a non-empty `missing` it returns `[]`.

### Ceilings

7. `ceilingOf`: a `local` endpoint has ceiling `C2` in every mode. A `remote`
   endpoint has ceiling `C0` in `sovereign`, `C2` in `lab`, and no data at all
   in `sealed` (it is never chosen there).

### Routing

8. Label `C3` is refused in every mode with the reason
   `label C3 never goes to a model: replace identifiers by aliases first`.
9. Candidates are the endpoints whose `tasks` include the task. With none, the
   decision is a refusal: `no endpoint is configured for task "<task>"`.
10. The choice, by mode:

    | Mode | Label `C0` | Label `C1` or `C2` |
    |---|---|---|
    | `sealed` | local | local |
    | `sovereign` | remote when one exists, else local | local |
    | `lab` | remote when one exists, else local | remote when one exists, else local |

11. When the table asks for a local endpoint and none exists, the decision is a
    refusal:
    `label <label> needs a local endpoint in <mode> mode; configure MODEL_LOCAL_BASE_URL, or set SPLUNKTH_MODE=lab for public lab data`.
12. A `route` decision's `reason` is one line naming mode, label and the chosen
    endpoint id, for the audit trail.
13. `route` is pure: same input, same output, no I/O.
14. `.env.example` documents `SPLUNKTH_MODE` and the three variable groups,
    states that the default mode is `sovereign`, and says that a deployment
    using only a hosted model on public lab data sets `SPLUNKTH_MODE=lab`.

## Tests

`tests/model-router.test.ts`

| Test | Expect |
|---|---|
| defaults to sovereign | `parseMode(undefined)` → `"sovereign"` |
| refuses an unknown mode | `parseMode("open")` throws |
| classifies locations | `http://127.0.0.1:8000/v1`, `http://10.2.3.4/v1`, `http://[::1]:8000/v1`, `http://gpu.internal/v1` → `local`; `https://api.example.com/v1`, `http://8.8.8.8/v1` → `remote` |
| refuses a non-URL | `locationOf("nope")` throws |
| builds the three groups | all variables set → three endpoints with the ids, locations and tasks of rule 3 |
| requires a model name | `MODEL_LOCAL_BASE_URL` alone → throws, message names `MODEL_LOCAL_NAME` |
| requires a key for the remote group | throws, message names `MODEL_REMOTE_API_KEY` |
| refuses a local group on a public host | `MODEL_LOCAL_BASE_URL=https://api.example.com/v1` → throws |
| falls back to MODEL_* | only `MODEL_BASE_URL`, `MODEL_NAME`, `MODEL_API_KEY` → one endpoint `default`, location from the URL |
| falls back to a key-only configuration | only `DEEPSEEK_API_KEY` → one endpoint `default`, location `remote`, base URL and model equal to `DEFAULT_BASE_URL` and `DEFAULT_MODEL` |
| returns no endpoint when nothing is set | `[]` |
| never routes C3 | every mode, every endpoint set → refuse, reason matches `/aliases first/` |
| sealed uses local for public data | `C0`, local and remote present → local |
| sealed refuses without a local endpoint | remote only → refuse |
| sovereign sends public data to remote | `C0` → remote |
| sovereign keeps internal data local | `C2`, both present → local |
| sovereign refuses internal data without a local endpoint | `C2`, remote only → refuse, reason mentions `SPLUNKTH_MODE=lab` |
| lab may use remote for internal data | `C2`, remote only → remote |
| refuses a task nobody serves | task `embed` with no embed endpoint → refuse |
| is deterministic | calling `route` twice with the same input gives deep-equal results |

## Done when

- Every test in the table exists and passes.
- `npm run typecheck` prints nothing and `npm test` has no failure.
- `src/model/router.ts` imports nothing that performs I/O.
