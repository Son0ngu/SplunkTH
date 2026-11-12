# P0-02 · Structured output for planner actions

| Depends on | Size | Risk |
|---|---|---|
| P0-01 | M | medium |

## Outcome

On each planner turn the code generates a JSON Schema from the turn's state and
can send it to the model server, so a server that supports constrained decoding
returns exactly one valid action object. The schema lists only the action types
allowed this turn and only the ids that exist, so those rules hold by
construction. The strict decoder and the validator stay in place unchanged.

The feature is off by default; the operator turns it on with
`MODEL_STRUCTURED_OUTPUT`.

## Read first

- `src/threat-hunting/autonomy/model/decode.ts`: `allowedFieldsFor`, `actionTypes`
- `src/threat-hunting/autonomy/action-validator.ts`: `validateAction` (which fields each type requires)
- `src/threat-hunting/autonomy/planner-state.ts`: `PlannerHuntState`
- `src/threat-hunting/autonomy/model/planner-transport.ts`, `model-hunt-planner.ts`, `deepseek-planner-transport.ts`
- `src/providers/deepseek.ts`: `#buildBody`
- `src/types/provider.ts`: `ProviderRequest`

## Files

| Action | File |
|---|---|
| modify | `src/types/provider.ts` |
| modify | `src/providers/deepseek.ts` |
| create | `src/threat-hunting/autonomy/model/schema.ts` |
| modify | `src/threat-hunting/autonomy/model/planner-transport.ts` |
| modify | `src/threat-hunting/autonomy/model/model-hunt-planner.ts` |
| modify | `src/threat-hunting/autonomy/model/deepseek-planner-transport.ts` |
| modify | `src/cli/hunt-run.ts` |
| modify | `.env.example` |
| create | `tests/helpers/mini-schema.ts` |
| create | `tests/threat-hunting/action-schema.test.ts` |

## Contract

```ts
// src/types/provider.ts
export type ResponseFormat =
  | { readonly kind: "json_object" }
  | { readonly kind: "json_schema"; readonly name: string; readonly schema: JsonValue }
// ProviderRequest gains one optional property:  responseFormat?: ResponseFormat

// src/threat-hunting/autonomy/model/planner-transport.ts
// PlannerRequest gains one optional property:   responseSchema?: JsonValue

// src/threat-hunting/autonomy/model/schema.ts
export type StructuredOutputMode = "off" | "json_object" | "json_schema"
export declare function parseStructuredOutputMode(value: string | undefined): StructuredOutputMode
export declare function actionJsonSchema(state: PlannerHuntState): JsonValue
/** The schema of one field of one action type. Throws for a field it does not know. */
export declare function fieldSchema(field: string, actionType: string, state: PlannerHuntState): JsonValue

// src/threat-hunting/autonomy/model/model-hunt-planner.ts
// ModelHuntPlannerOptions gains:  structuredOutput?: StructuredOutputMode   (default "off")

// tests/helpers/mini-schema.ts
export declare function schemaErrors(schema: unknown, value: unknown, path?: string): string[]
```

## Rules

### The schema

1. `actionJsonSchema(state)` returns `{ anyOf: [...] }` with one object schema
   per entry of `state.allowedNextActions`, in that order.
2. Each object schema has `type: "object"`, `additionalProperties: false`,
   `properties` and `required`.
3. `properties` holds one entry for every name in `allowedFieldsFor(type)`,
   produced by `fieldSchema(name, type, state)`. A field name `fieldSchema` does
   not know makes it throw `no schema for action field "<name>"`, so a field
   added to the decoder without a schema fails a test instead of being silently
   unconstrained.
4. The field schemas:

   | Field | Schema |
   |---|---|
   | `type` | `{ const: <the action type> }` |
   | `reason`, `statement`, `objective`, `revisedStatement` | `{ type: "string", minLength: 1 }` |
   | `expectedInformationGain` | `{ type: "string" }` |
   | `uncertainty` | `{ type: "number", minimum: 0, maximum: 1 }` |
   | `hypothesisId` | `{ enum: [ids of state.currentHypotheses] }` |
   | `observables`, `alternativeExplanations`, `subjects` | `{ type: "array", items: { type: "string" }, minItems: 1 }` |
   | `revisedObservables` | `{ type: "array", items: { type: "string" } }` |
   | `knowledgeKinds` | `{ type: "array", items: { enum: ["telemetry", "fields", "guidelines", "detections", "data-models"] }, minItems: 1 }` |
   | `concepts` | `{ type: "array", items: C, minItems: 1 }` |
   | `groupBy` | `{ type: "array", items: F }` |
   | `desiredTimeRangeSeconds` | `{ type: "integer", minimum: 60, maximum: M }` |
   | `windowEndOffsetSeconds` | `{ type: "integer", minimum: 0 }` |
   | `candidateEntityIds` | `{ type: "array", items: { enum: [ids of state.evidence.candidateEntities] }, minItems: 1 }` |
   | `measure` | `{ enum: ["count", "distinct"] }` |
   | `measureField` | `F` |
   | `maxSamplesRequested` | `{ type: "integer", minimum: 1, maximum: 10000 }` |
   | `conclusion` | `{ enum: ["supported", "refuted", "inconclusive", "insufficient-environment"] }` |

   - `C` is `{ enum: [...] }` over the distinct values of every hypothesis's
     `requiredTelemetry` plus every `state.mappings[].concept`, or
     `{ type: "string" }` when that list is empty.
   - `F` is `{ enum: [...] }` over the distinct `usableFields` of the mappings
     whose `executable` is true, or `{ type: "string" }` when that list is empty.
   - `M` is `state.environment.searchWindowMaxSeconds`, or `604800` when it is
     undefined.
   - An `enum` is never empty. When `state.evidence.candidateEntities` is empty,
     the `candidateEntityIds` property is left out of the
     `RUN_AGGREGATE_SEARCH` schema.
5. `required` per type:

   | Type | Required fields |
   |---|---|
   | `FORM_HYPOTHESIS` | `type`, `reason`, `statement`, `observables`, `alternativeExplanations` |
   | `LOOKUP_KNOWLEDGE` | `type`, `reason`, `hypothesisId`, `subjects`, `knowledgeKinds` |
   | `VERIFY_TELEMETRY` | `type`, `reason`, `hypothesisId`, `concepts` |
   | `RUN_AGGREGATE_SEARCH` | `type`, `reason`, `hypothesisId`, `objective`, `concepts`, `desiredTimeRangeSeconds`, `groupBy` |
   | `RUN_EVIDENCE_SEARCH` | `type`, `reason`, `hypothesisId`, `objective`, `candidateEntityIds`, `desiredTimeRangeSeconds`, `maxSamplesRequested` |
   | `REFINE_HYPOTHESIS` | `type`, `reason`, `hypothesisId`, `revisedStatement` |
   | `CONCLUDE_HUNT` | `type`, `reason`, `hypothesisId`, `conclusion` |

### The wiring

6. `parseStructuredOutputMode(undefined)`, `("")` and `("off")` return `"off"`.
   `"json_object"` and `"json_schema"` return themselves. Any other value throws
   `MODEL_STRUCTURED_OUTPUT must be off, json_object or json_schema`.
7. `ModelHuntPlanner.nextAction` builds the request as today. In mode
   `json_schema` it adds `responseSchema: actionJsonSchema(state)`. In mode
   `json_object` it adds `responseSchema: { type: "object" }`.
8. `DeepSeekPlannerTransport` maps the request to the provider: no
   `responseSchema` → no `responseFormat`; `{ type: "object" }` exactly →
   `{ kind: "json_object" }`; anything else →
   `{ kind: "json_schema", name: "hunt_action", schema }`.
9. `#buildBody` adds `response_format` only when `responseFormat` is present:
   `{ type: "json_object" }`, or
   `{ type: "json_schema", json_schema: { name, schema, strict: true } }`.
10. `plannerFor` reads `MODEL_STRUCTURED_OUTPUT` from its `env` through
    `parseStructuredOutputMode` and passes the result to `ModelHuntPlanner`.
11. The schema is derived by code from the state. It carries no instruction
    text, so the rule in `docs/threat-hunting/MODEL-PLANNER.md` that a planner
    request has no free-form field still holds.

### The test helper

12. `schemaErrors(schema, value)` returns `[]` when `value` satisfies `schema`,
    else one message per violation, each starting with the JSON path
    (`$.groupBy[0]: …`). It supports exactly the keywords this card generates:
    `type` (`object`, `array`, `string`, `number`, `integer`), `const`, `enum`,
    `properties`, `required`, `additionalProperties: false`, `items`,
    `minItems`, `minLength`, `minimum`, `maximum`, `anyOf`. An unknown keyword
    throws, so a schema using something the helper cannot check fails loudly.

## Tests

`tests/threat-hunting/action-schema.test.ts`. Build the states with the
reference harness (`tests/threat-hunting/scripted-estate.test.ts`): a
`RecordingPlanner` around a `FakeHuntPlanner` over the web estate. Use physical
field names in the script (`groupBy: ["src_ip"]`), since the schema lists
physical names.

| Test | Expect |
|---|---|
| every scripted action satisfies the schema of its own turn | for each recorded state `i`, `schemaErrors(actionJsonSchema(states[i]), script[i])` is `[]` |
| lists only the allowed action types | the `const` values of `anyOf` equal `state.allowedNextActions` |
| refuses an action type that is not allowed this turn | on turn 1 (before `VERIFY_TELEMETRY`), a `RUN_AGGREGATE_SEARCH` object yields errors |
| refuses an unknown property | a valid action plus `{ extra: 1 }` yields errors |
| refuses a missing reason | a valid action without `reason` yields errors |
| refuses a hypothesis id that does not exist | `hypothesisId: "nope"` yields errors |
| refuses an entity the aggregate did not surface | `candidateEntityIds: ["src_ip:198.51.100.9"]` yields errors |
| caps the time range at the window maximum | `desiredTimeRangeSeconds: 604801` yields errors |
| omits candidateEntityIds from the aggregate schema while no entity exists | on the turn before the first aggregate, the property is absent |
| fails loudly for a field without a schema | `fieldSchema("nope", "CONCLUDE_HUNT", state)` throws, message matches `/no schema for action field "nope"/` |
| has a schema for every field the decoder allows | for every type in `actionTypes()` and every name in `allowedFieldsFor(type)`, `fieldSchema` returns without throwing |
| parses the mode | the six cases of rule 6 |
| sends response_format only when asked | stubbed `fetchImpl`: body has `response_format.type === "json_schema"` with `strict: true` when `responseFormat` is set, and no `response_format` key otherwise |
| the planner attaches a schema only in json_schema mode | a transport stub records the `PlannerRequest`: `responseSchema` is undefined in mode `off` |

## As built

Implemented. One addition to rule 1: an alternative whose required id list
would be empty (`hypothesisId` with no hypothesis, `candidateEntityIds` with no
entity) is left out of `anyOf`, because an empty `enum` matches no reply and a
strict server refuses the schema that contains it. `allowedNextActions` does
not offer such an action in practice; the test `never offers an alternative
whose id list is empty` pins the guard.

Two more things were added after a live run showed that the lab's provider
accepts `response_format` and does not enforce it:

- `describeAction(type, state)` in `schema.ts` renders one action type as a
  line of text from the same field schemas (`*` marks a required field,
  brackets give closed values and bounds).
- `DeepSeekPlannerTransport` ends the user message with those lines for the
  allowed actions, in every mode. The last *Done when* line therefore no longer
  holds: the request body changed for `MODEL_STRUCTURED_OUTPUT` unset too.

Later change: `RUN_EVIDENCE_SEARCH` accepts an optional `concepts` (same field
schema as on the other actions), so its schema lists that property and does not
require it. See card P0-05, *As built*.

Later change: `CONCLUDE_HUNT` accepts optional `entityId` (enum over the ids of
`state.evidence.candidateEntities`) and `measurementIds` (array, `minItems: 1`,
items an enum over the ids of `state.evidence.searches`). Both properties are
left out of the schema while either list is empty. See card P0-05, *As built*.

## Done when

- Every test in the table exists and passes.
- `npm run typecheck` prints nothing and `npm test` has no failure.
- With `MODEL_STRUCTURED_OUTPUT` unset, the request body sent to the provider is
  byte-for-byte what it was before this card (the existing provider tests pass
  untouched).
