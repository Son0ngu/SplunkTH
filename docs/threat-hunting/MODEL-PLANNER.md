# The model planner (TH7C)

`ModelHuntPlanner` is a `HuntPlanner` backed by a language model. This document
covers the boundary it sits behind, what it sends, what it accepts, and how it
fails.

The protocol it implements is in [PLANNER-PROTOCOL.md](PLANNER-PROTOCOL.md), the
controller that calls it in [HUNT-CONTROLLER.md](HUNT-CONTROLLER.md).

## The boundary

`HuntController` does not know that a model exists. It does not know which
provider, what a wire format is, or that streaming responses have deltas. That
is enforced structurally, not by convention:

- The controller imports the `HuntPlanner` **interface**, never a concrete
  planner.
- It imports exactly one module from the model directory — `errors.ts`, for a
  provider-neutral predicate that recognises an abort. A test enumerates which
  modules may be imported from there, so adding another is a deliberate edit
  rather than an accident.
- No wire type escapes the model directory. The transport returns `unknown`, and
  decoding owns the shape.

## Layout

```
src/threat-hunting/autonomy/model/
  planner-transport.ts       the narrow transport
  model-hunt-planner.ts      the HuntPlanner implementation
  prompt.ts                  the system contract and the state renderer
  decode.ts                  strict unknown → HuntAction decoding
  errors.ts                  failure classification

tests/support/fake-planner-transport.ts   offline transport for tests
```

The layout mirrors the NotebookLM adapter (TH6B) and the MCP adapter (TH6A)
because the containment problem is the same one: name the transport after the
**bounded semantic operation**, not the wire tool.

## Transport

```ts
interface PlannerTransport {
  readonly plannerId: string
  planOnce(request: PlannerRequest, signal: AbortSignal): Promise<unknown>
  ping(signal?: AbortSignal): Promise<void>
}
```

One method, named after the bounded operation, returning `unknown`. `ping` exists
so a caller can check reachability without planning.

`PlannerRequest` carries the rendered contract and the serialized state —
**nothing else**. There is no field accepting free-form instruction text, so a
caller cannot smuggle a prompt. This is the same discipline the other two
adapters apply, and it is why the shape of the request type is load-bearing
rather than incidental.

## Input discipline

`ModelHuntPlanner` receives `PlannerHuntState` and nothing else. It has no access
to a ledger, the transcript, raw events, notebook documents or MCP objects — the
type has nowhere to put them.

A test asserts the serialized request state carries no ledger, transcript or
raw-event vocabulary. The scan covers the **state only**, not the whole request,
because the contract text is allowed to name the things it forbids — a system
prompt that says "do not use private thought" necessarily contains the word
"thought".

## Output discipline

Exactly one `HuntAction` from the closed union. `decode.ts`:

- accepts exactly one JSON object;
- rejects anything carrying a forbidden field name anywhere in the payload,
  reusing the validator's existing recursive scan rather than a second
  implementation;
- **rejects unknown properties** — the one place the general validator is
  deliberately more permissive than the decoder;
- never extracts JSON from surrounding prose;
- never repairs malformed JSON;
- never salvages a half-valid action or infers a missing field;
- treats multiple action objects as a failure, not first-wins.

Malformed means invalid. There is no repair path, because every repair rule is a
guess about what the model meant, and a guess is not something a security
boundary can be built on.

## Local validation is authoritative

Decoding produces an action that **still** passes through the controller's
validator. The provider claiming schema compliance changes nothing, and a test
proves it: a transport returning a schema-valid but state-forbidden payload is
still refused.

Provider-side schema enforcement, where available, is a convenience that reduces
malformed responses. It is not the boundary and is never treated as one.

## The contract

The system prompt states, compactly:

- You are a threat-hunting planner.
- Choose exactly one next action.
- You do not execute searches.
- You do not decide what is true in the environment.
- You cannot override budgets, guards or reconciliation.
- Use only the actions in `allowedNextActions`.
- Prefer cheap information-gathering before raw evidence.
- Do not repeat unless the state materially changed.
- Conclude when further bounded actions are unlikely to materially change the
  assessment.
- Return only the structured action.
- Do not include chain-of-thought.

The contract is rendered with the state on every call. It is constant text plus
the current state; there is no per-turn prompt engineering, because a prompt that
changes shape between turns is one more thing that has to be audited.

## No chain-of-thought

The planner is asked for `reason`, `expectedInformationGain` and `uncertainty` as
bounded auditable metadata — what it did and what it expects, in a sentence. It is
never asked for step-by-step internal reasoning, and nothing in the system
depends on the metadata being a faithful account of any such reasoning.

The design consequence is that a planner could return empty strings for all three
and the hunt would work identically. They exist for the operator reading the
audit trail, not for the controller.

## Failure handling

| Transport outcome | Classified as | Effect |
|---|---|---|
| Timeout | `timeout` | Recorded; bounded retry, then `planner-error` |
| Provider error | `provider-error` | Recorded; bounded retry, then `planner-error` |
| Aborted | `cancelled` | Recorded; hunt terminates `cancelled` |
| Empty response | `malformed` | Recorded; corrective feedback |
| Multiple objects | `malformed` | Recorded; corrective feedback |
| Unparseable | `malformed` | Recorded; corrective feedback |
| Schema-valid, forbidden field | `unexpected-executable-content` | Refused; corrective feedback |

Every one of these leaves a ledger record. A hunt whose planner failed must be
auditable, and "the planner said nothing" must be distinguishable from "the
ledger lost a turn".

**Failure never falls back to `FakeHuntPlanner`.** A scripted planner silently
substituted for a broken model would produce a hunt that looks like it worked and
reports findings no model ever made.

## Testing

`FakePlannerTransport` returns canned responses, so the whole path is exercised
offline: transport → `ModelHuntPlanner` → decoded action → validator →
controller.

The adversarial suites drive attacks through this path rather than through the
scripted planner, because it is where an attack would actually arrive: embedded
SPL, embedded query text, unknown properties, prose-wrapped JSON, invented action
types, publish and execute attempts.

A live smoke test exists and **skips honestly**. It reads `DEEPSEEK_API_KEY`; if
the variable is absent it emits a `SKIPPED` diagnostic and returns without
requesting credentials, and if present it runs the real planner against the
**fake** knowledge and Splunk providers over synthetic data, asserting invariants
(finite termination, no invalid execution, guard respected, no SPL path, no
publishing, every turn recorded) rather than an exact action sequence.

**A live DeepSeek call has now been made through the production supervised
workflow.** On 2026-11-11, `npm run live:bots-supervised` completed ten planner
turns against BOTSv1, proposed only closed-protocol actions, crossed the plan
and evidence approval gates, and concluded `inconclusive` after six guarded
Splunk searches. The deterministic validator refused an initially unjustified
conclusion and the planner recovered on its next turn. Standard tests remain
deterministic and make no network calls.

## Discovery fields (current)

Two optional action fields and four state fields let the planner work on an
unfamiliar estate; see [../DESIGN.md](../DESIGN.md) section 3.

- `RUN_AGGREGATE_SEARCH.candidateEntityIds` narrows an aggregate to surfaced
  entities (drill-down). Unknown ids are refused, as for evidence searches.
- `mappings[]` lists the named concepts and, when `estateSources` is on, every
  live sourcetype under its own name with its populated fields.
- `RUN_EVIDENCE_SEARCH.concepts` (optional) names the telemetry to read from.
  An entity whose field that telemetry lacks is searched by value.
- `CONCLUDE_HUNT.entityId` with `measurementIds` (both optional, given
  together) names the one entity a conclusion is about and the searches from
  `evidence.searches` that measured it. A cited search that did not measure
  the entity is refused. The planner writes no number: the finding's
  measurements are read from the cited searches. `supported` proposed this
  way, on an entity whose raw events were read, is accepted where the evidence
  rules have no supporting reading; the hunt's status then stays
  `inconclusive`, the outcome carries the finding with
  `carriedByEvidence: false`, and an analyst confirms or rejects it. Only an
  analyzer verdict of `refuted` still blocks it.
- State: `evidence.searches[]` lists the planner's searches under the ids
  `s1`, `s2`, … with their source, question, window, status and counts.
- `windowEndOffsetSeconds` on both search actions ends the window before the
  estate's newest event (history sweep). The 7-day ceiling still applies.
- State: `evidence.candidateEntities[].standing`, `evidence.lastVerdictReason`,
  `environment.searchWindowMaxSeconds`, `environment.estateSpanSeconds`,
  `evidence.observations[]` (with `measuredField`, `within`, and for linkage
  `linkedTo` and `events`),
  `evidence.activityPeaks` (the periods far above the median period, measured
  by the system; `CONCLUDE_HUNT` is refused while one is uncovered and an
  aggregate search remains).

The transport requests up to 4096 output tokens and the CLI allows the planner
90 seconds per call and four consecutive unusable responses.
