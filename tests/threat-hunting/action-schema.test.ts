/**
 * P0-02: the JSON Schema of the planner's reply is derived from the turn's
 * state, and it is sent to the model server only when the operator asks.
 */

import assert from "node:assert/strict"
import { describe, it } from "node:test"

import { HuntController } from "../../src/threat-hunting/autonomy/hunt-controller.ts"
import type { HuntAction } from "../../src/threat-hunting/autonomy/actions.ts"
import { actionTypes, allowedFieldsFor } from "../../src/threat-hunting/autonomy/model/decode.ts"
import { DeepSeekPlannerTransport } from "../../src/threat-hunting/autonomy/model/deepseek-planner-transport.ts"
import { ModelHuntPlanner } from "../../src/threat-hunting/autonomy/model/model-hunt-planner.ts"
import {
  actionJsonSchema,
  describeAction,
  fieldSchema,
  parseStructuredOutputMode,
  type StructuredOutputMode,
} from "../../src/threat-hunting/autonomy/model/schema.ts"
import type { PlannerHuntState } from "../../src/threat-hunting/autonomy/planner-state.ts"
import { DEFAULT_HUNT_BUDGET } from "../../src/threat-hunting/hunt-orchestrator.ts"
import { DeepSeekProvider } from "../../src/providers/deepseek.ts"
import { schemaErrors } from "../helpers/mini-schema.ts"
import { FakePlannerTransport } from "../support/fake-planner-transport.ts"
import { RecordingPlanner } from "../support/recording-planner.ts"
import { FakeHuntPlanner } from "../support/scripted-planner.ts"
import { ScriptedSplunkProvider, type ScriptedReply } from "../support/scripted-splunk-provider.ts"
import { WEB_NOW, WEB_SCAN_HYPOTHESIS_ID, WEB_SCAN_THREAT, webEstate, webKnowledge } from "../support/web-estate.ts"

const WEEK = 7 * 24 * 60 * 60
const OUTLIER = "203.0.113.7"

const BY_SOURCE: ScriptedReply = {
  match: /\| stats count by src_ip/,
  rows: [
    { src_ip: OUTLIER, count: 21_000 },
    { src_ip: "10.0.0.5", count: 320 },
    { src_ip: "10.0.0.6", count: 300 },
    { src_ip: "10.0.0.7", count: 290 },
    { src_ip: "10.0.0.8", count: 280 },
    { src_ip: "10.0.0.9", count: 270 },
  ],
}

/** The same source asks for far more different paths than its peers. */
const BY_BREADTH: ScriptedReply = {
  match: /\| stats dc\(uri_path\) as count by src_ip/,
  rows: [
    { src_ip: OUTLIER, count: 180 },
    { src_ip: "10.0.0.5", count: 6 },
    { src_ip: "10.0.0.6", count: 5 },
    { src_ip: "10.0.0.7", count: 5 },
    { src_ip: "10.0.0.8", count: 4 },
    { src_ip: "10.0.0.9", count: 4 },
  ],
}

const OUTLIER_EVENTS: ScriptedReply = {
  match: /src_ip="203\.0\.113\.7".*\| head/,
  events: ["/admin/login", "/app/administrator/index.php", "/robots.txt"].map((uri_path) => ({
    src_ip: OUTLIER,
    dest_ip: "10.0.0.40",
    uri_path,
    method: "GET",
    user_agent: "Mozilla/5.0",
    site: "shop.example.test",
  })),
}

const SCRIPT: readonly HuntAction[] = [
  {
    type: "VERIFY_TELEMETRY",
    hypothesisId: WEB_SCAN_HYPOTHESIS_ID,
    concepts: ["http request"],
    reason: "confirm the estate carries HTTP request telemetry",
  },
  {
    type: "RUN_AGGREGATE_SEARCH",
    hypothesisId: WEB_SCAN_HYPOTHESIS_ID,
    objective: "rank request sources by volume",
    concepts: ["http request"],
    desiredTimeRangeSeconds: WEEK,
    groupBy: ["src_ip"],
    reason: "find the source that stands out from its population",
  },
  {
    type: "RUN_AGGREGATE_SEARCH",
    hypothesisId: WEB_SCAN_HYPOTHESIS_ID,
    objective: "rank request sources by how many different paths they ask for",
    concepts: ["http request"],
    desiredTimeRangeSeconds: WEEK,
    groupBy: ["src_ip"],
    measure: "distinct",
    measureField: "uri_path",
    reason: "the brief claims breadth as well as volume",
  },
  {
    type: "RUN_EVIDENCE_SEARCH",
    hypothesisId: WEB_SCAN_HYPOTHESIS_ID,
    objective: "retrieve raw requests from the outlier source",
    candidateEntityIds: [`src_ip:${OUTLIER}`],
    desiredTimeRangeSeconds: WEEK,
    maxSamplesRequested: 10,
    reason: "inspect the outlier",
  },
  {
    type: "CONCLUDE_HUNT",
    hypothesisId: WEB_SCAN_HYPOTHESIS_ID,
    conclusion: "supported",
    reason: "the analyzer found reconnaissance paths in the raw evidence",
  },
]

async function recordedStates(): Promise<PlannerHuntState[]> {
  const planner = new RecordingPlanner(new FakeHuntPlanner(SCRIPT))
  const controller = new HuntController({
    knowledge: webKnowledge(),
    splunk: new ScriptedSplunkProvider(webEstate(), [BY_SOURCE, BY_BREADTH, OUTLIER_EVENTS]),
    planner,
    queryBudget: DEFAULT_HUNT_BUDGET,
    now: WEB_NOW,
  })
  await controller.run(WEB_SCAN_THREAT)
  return planner.states
}

const states = await recordedStates()
const at = (index: number): PlannerHuntState => {
  const state = states[index]
  assert.ok(state, `the script reached turn ${index + 1}`)
  return state
}
const alternatives = (state: PlannerHuntState): Record<string, any>[] =>
  (actionJsonSchema(state) as { anyOf: Record<string, any>[] }).anyOf
const errorsAt = (index: number, value: unknown): string[] => schemaErrors(actionJsonSchema(at(index)), value)

describe("the action schema", () => {
  it("every scripted action satisfies the schema of its own turn", () => {
    assert.equal(states.length, SCRIPT.length)
    SCRIPT.forEach((action, index) => assert.deepEqual(errorsAt(index, action), [], `turn ${index + 1}`))
  })

  it("lists only the allowed action types", () => {
    for (const state of states) {
      assert.deepEqual(
        alternatives(state).map((alternative) => alternative.properties.type.const),
        state.allowedNextActions,
      )
    }
  })

  it("refuses an action type that is not allowed this turn", () => {
    assert.ok(!at(0).allowedNextActions.includes("RUN_AGGREGATE_SEARCH"))
    assert.notDeepEqual(errorsAt(0, SCRIPT[1]), [])
  })

  it("refuses an unknown property", () => {
    assert.notDeepEqual(errorsAt(1, { ...SCRIPT[1], extra: 1 }), [])
  })

  it("refuses a missing reason", () => {
    const { reason: _reason, ...withoutReason } = SCRIPT[1] as HuntAction & { reason: string }
    assert.notDeepEqual(errorsAt(1, withoutReason), [])
  })

  it("refuses a hypothesis id that does not exist", () => {
    assert.notDeepEqual(errorsAt(1, { ...SCRIPT[1], hypothesisId: "nope" }), [])
  })

  it("refuses an entity the aggregate did not surface", () => {
    assert.deepEqual(errorsAt(2, SCRIPT[2]), [])
    assert.notDeepEqual(errorsAt(2, { ...SCRIPT[2], candidateEntityIds: ["src_ip:198.51.100.9"] }), [])
  })

  it("caps the time range at the window maximum", () => {
    const maximum = at(1).environment.searchWindowMaxSeconds ?? 604_800
    assert.notDeepEqual(errorsAt(1, { ...SCRIPT[1], desiredTimeRangeSeconds: maximum + 1 }), [])
  })

  it("omits candidateEntityIds from the aggregate schema while no entity exists", () => {
    const before = alternatives(at(1)).find((alternative) => alternative.properties.type.const === "RUN_AGGREGATE_SEARCH")
    const after = alternatives(at(2)).find((alternative) => alternative.properties.type.const === "RUN_AGGREGATE_SEARCH")
    assert.ok(before && after)
    assert.equal("candidateEntityIds" in before.properties, false)
    assert.equal("candidateEntityIds" in after.properties, true)
  })

  it("never offers an alternative whose id list is empty", () => {
    const empty = { ...at(2), evidence: { ...at(2).evidence, candidateEntities: [] } }
    const types = alternatives({ ...empty, allowedNextActions: ["RUN_EVIDENCE_SEARCH", "CONCLUDE_HUNT"] }).map(
      (alternative) => alternative.properties.type.const,
    )
    assert.deepEqual(types, ["CONCLUDE_HUNT"])
  })

  it("fails loudly for a field without a schema", () => {
    assert.throws(() => fieldSchema("nope", "CONCLUDE_HUNT", at(0)), /no schema for action field "nope"/)
  })

  it("has a schema for every field the decoder allows", () => {
    for (const type of actionTypes()) {
      for (const name of allowedFieldsFor(type)) assert.ok(fieldSchema(name, type, at(2)), `${type}.${name}`)
    }
  })
})

describe("structured output wiring", () => {
  it("parses the mode", () => {
    assert.equal(parseStructuredOutputMode(undefined), "off")
    assert.equal(parseStructuredOutputMode(""), "off")
    assert.equal(parseStructuredOutputMode("off"), "off")
    assert.equal(parseStructuredOutputMode("json_object"), "json_object")
    assert.equal(parseStructuredOutputMode("json_schema"), "json_schema")
    assert.throws(
      () => parseStructuredOutputMode("yes"),
      /MODEL_STRUCTURED_OUTPUT must be off, json_object or json_schema/,
    )
  })

  async function bodyFor(mode: StructuredOutputMode): Promise<Record<string, any>> {
    let body: Record<string, any> = {}
    const provider = new DeepSeekProvider({
      apiKey: "k",
      fetchImpl: (async (_url: string, init: RequestInit) => {
        body = JSON.parse(String(init.body))
        return new Response('data: {"id":"c","choices":[{"index":0,"delta":{"content":"{}"}}]}\n\ndata: [DONE]\n', {
          status: 200,
          headers: { "content-type": "text/event-stream" },
        })
      }) as unknown as typeof fetch,
    })
    const planner = new ModelHuntPlanner({
      transport: new DeepSeekPlannerTransport(provider),
      structuredOutput: mode,
    })
    await planner.nextAction(at(1), new AbortController().signal)
    return body
  }

  it("sends response_format only when asked", async () => {
    assert.equal("response_format" in (await bodyFor("off")), false)

    const strict = (await bodyFor("json_schema")).response_format
    assert.equal(strict.type, "json_schema")
    assert.equal(strict.json_schema.name, "hunt_action")
    assert.equal(strict.json_schema.strict, true)
    assert.deepEqual(strict.json_schema.schema, actionJsonSchema(at(1)))

    assert.deepEqual((await bodyFor("json_object")).response_format, { type: "json_object" })
  })

  it("restates the reply's shape beside the state, from the table the decoder enforces", async () => {
    // A model server that drops the system message must still show the model
    // what an action is: a live A/B went from 4 of 10 usable replies to 10 of 10.
    const body = await bodyFor("off")
    const user = String(body.messages.find((message: { role: string }) => message.role === "user")?.content)
    const state = at(1)
    assert.match(user, /^Current hunt state:/)
    for (const type of state.allowedNextActions) {
      assert.ok(user.includes(`- ${describeAction(type, state)}`), `the fields of ${type} are listed`)
    }
    for (const type of actionTypes().filter((candidate) => !state.allowedNextActions.includes(candidate as never))) {
      assert.ok(!user.includes(`- ${type}:`), `${type} is not allowed this turn and is not offered`)
    }
    assert.match(user, /"type" is one of the action types below/)
  })

  it("passes a provider's failure message into the planner error, redacted and short", async () => {
    const provider = {
      id: "fake",
      capabilities: {},
      async *stream() {
        yield { kind: "provider_error", error: { kind: "AUTH", message: 'HTTP 403: {"error":{"message":"token quota is not enough, remain 6.24, need 8.99"}} key sk-abcdefghijklmnopqrstuvwx', retryable: false } }
      },
    } as unknown as ConstructorParameters<typeof DeepSeekPlannerTransport>[0]
    await assert.rejects(new DeepSeekPlannerTransport(provider).planOnce({ contract: "c", state: at(1) }, new AbortController().signal), (error: Error) => {
      assert.match(error.message, /^the planner provider failed: AUTH \(HTTP 403: .*token quota is not enough/)
      assert.doesNotMatch(error.message, /sk-abcdefghijklmnopqrstuvwx/)
      return true
    })
  })

  it("asks again when a reply holds no text, and fails the turn only when it stays empty", async () => {
    // A reasoning model that answers with thinking only, twice, then with the action.
    const replies = (texts: readonly string[]) => {
      let call = 0
      const provider = {
        id: "thinks",
        capabilities: {},
        async *stream() {
          const text = texts[Math.min(call, texts.length - 1)]!
          call += 1
          yield { kind: "thinking_delta", text: "considering the state" }
          if (text !== "") yield { kind: "text_delta", text }
        },
      } as unknown as ConstructorParameters<typeof DeepSeekPlannerTransport>[0]
      return { provider, calls: () => call }
    }
    const answered = replies(["", "", '{"type":"CONCLUDE_HUNT"}'])
    assert.equal(await new DeepSeekPlannerTransport(answered.provider).planOnce({ contract: "c", state: at(1) }, new AbortController().signal), '{"type":"CONCLUDE_HUNT"}')
    assert.equal(answered.calls(), 3)
    const silent = replies([""])
    await assert.rejects(new DeepSeekPlannerTransport(silent.provider).planOnce({ contract: "c", state: at(1) }, new AbortController().signal), /the planner provider returned no text/)
    assert.equal(silent.calls(), 3, "one call and two more, no further")
  })

  it("waits out a dropped connection and asks again, and gives up on a failure no retry can beat", async () => {
    const failing = (kinds: readonly string[], text = '{"type":"CONCLUDE_HUNT"}') => {
      let call = 0
      const provider = {
        id: "flaky",
        capabilities: {},
        async *stream() {
          const kind = kinds[call]
          call += 1
          if (kind === undefined) yield { kind: "text_delta", text }
          else yield { kind: "provider_error", error: { kind, message: "fetch failed" } }
        },
      } as unknown as ConstructorParameters<typeof DeepSeekPlannerTransport>[0]
      return { provider, calls: () => call }
    }
    const plan = (provider: ConstructorParameters<typeof DeepSeekPlannerTransport>[0], retryDelaysMs: readonly number[] = [0, 0, 0]) =>
      new DeepSeekPlannerTransport(provider, { retryDelaysMs }).planOnce({ contract: "c", state: at(1) }, new AbortController().signal)
    // The connection drops twice, then the gateway answers.
    const blip = failing(["NETWORK", "SERVER_ERROR"])
    assert.equal(await plan(blip.provider), '{"type":"CONCLUDE_HUNT"}')
    assert.equal(blip.calls(), 3)
    // It keeps dropping: one call and one retry per wait, no more.
    const down = failing(["NETWORK", "NETWORK", "NETWORK", "NETWORK", "NETWORK"])
    await assert.rejects(plan(down.provider), /the planner provider failed: NETWORK \(fetch failed\)/)
    assert.equal(down.calls(), 4)
    // A refused key is not a blip: asked once.
    const refused = failing(["AUTH"])
    await assert.rejects(plan(refused.provider), /the planner provider failed: AUTH/)
    assert.equal(refused.calls(), 1)
    // With no wait configured, a dropped connection fails the call at once, as before.
    const single = failing(["NETWORK"])
    await assert.rejects(plan(single.provider, []), /NETWORK/)
    assert.equal(single.calls(), 1)
  })

  it("says how an empty reply ended, so a reply cut while reasoning reads as a limit to raise", async () => {
    const ending = (stopReason: string | undefined, thinking: string) =>
      ({
        id: "thinks",
        capabilities: {},
        async *stream() {
          if (thinking !== "") yield { kind: "thinking_delta", text: thinking }
          if (stopReason !== undefined) yield { kind: "message_complete", message: { stopReason } }
        },
      }) as unknown as ConstructorParameters<typeof DeepSeekPlannerTransport>[0]
    const failure = (provider: ConstructorParameters<typeof DeepSeekPlannerTransport>[0]) =>
      new DeepSeekPlannerTransport(provider).planOnce({ contract: "c", state: at(1) }, new AbortController().signal).then(
        () => "",
        (error: Error) => error.message,
      )
    assert.equal(await failure(ending("MAX_TOKENS", "weighing every candidate")), "the planner provider returned no text: it reached the output limit after 24 character(s) of reasoning")
    assert.equal(await failure(ending("END_TURN", "weighing")), "the planner provider returned no text: it ended after 8 character(s) of reasoning")
    assert.equal(await failure(ending(undefined, "")), "the planner provider returned no text")
  })

  it("reports its own deadline as a timeout to retry, and only the caller's abort as a cancellation", async () => {
    // A provider that answers nothing until the request is aborted, like a gateway thinking too long.
    const silent = {
      id: "slow",
      capabilities: {},
      async *stream(_request: unknown, signal: AbortSignal) {
        await new Promise((resolve) => signal.addEventListener("abort", resolve, { once: true }))
        yield { kind: "provider_error", error: { kind: "ABORTED", message: "request aborted", retryable: false } }
      },
    } as unknown as ConstructorParameters<typeof DeepSeekPlannerTransport>[0]
    const transport = new DeepSeekPlannerTransport(silent, { timeoutMs: 20 })
    await assert.rejects(transport.planOnce({ contract: "c", state: at(1) }, new AbortController().signal), (error: { failure: string; recoverable: boolean }) => {
      assert.deepEqual([error.failure, error.recoverable], ["timeout", true])
      return true
    })
    const caller = new AbortController()
    setTimeout(() => caller.abort(), 5)
    await assert.rejects(new DeepSeekPlannerTransport(silent, { timeoutMs: 10_000 }).planOnce({ contract: "c", state: at(1) }, caller.signal), (error: { failure: string }) => {
      assert.equal(error.failure, "aborted")
      return true
    })
  })

  it("describes an action in one line: required fields, closed values and bounds", () => {
    const conclude = describeAction("CONCLUDE_HUNT", at(3))
    assert.equal(
      conclude,
      `CONCLUDE_HUNT: reason*, expectedInformationGain, uncertainty (0 to 1), hypothesisId* (one of: ${WEB_SCAN_HYPOTHESIS_ID}), ` +
        "conclusion* (one of: supported | refuted | inconclusive | insufficient-environment), " +
        // The entity a conclusion may name, and the searches it may cite: both read from the turn's state.
        `entityId (one of: src_ip:${OUTLIER} | src_ip:10.0.0.5 | src_ip:10.0.0.6 | src_ip:10.0.0.7 | src_ip:10.0.0.8 | src_ip:10.0.0.9), ` +
        "measurementIds (array, each one of: s1 | s2), findings (array, at most 4, each { entityId, measurementIds })",
    )
    const aggregate = describeAction("RUN_AGGREGATE_SEARCH", at(1))
    assert.match(aggregate, /desiredTimeRangeSeconds\* \(60 to 604800\)/)
    assert.match(aggregate, /groupBy\* \(array, each one of: src_ip \| dest_ip \| uri_path \| method \| user_agent \| site\)/)
    assert.match(aggregate, /measure \(one of: count \| distinct \| profile \| max-length \| describe \| rare\)/)
    // Every field the decoder allows is named, and nothing else.
    for (const type of actionTypes()) {
      const named = describeAction(type, at(2)).replace(/\([^)]*\)/g, "").split(": ")[1]!.split(", ").map((name) => name.replace("*", "").trim())
      assert.deepEqual(named, allowedFieldsFor(type).filter((name) => name !== "type"))
    }
  })

  it("the planner attaches a schema only in json_schema mode", async () => {
    const schemaFor = async (mode?: StructuredOutputMode): Promise<unknown> => {
      const transport = new FakePlannerTransport()
      const planner = new ModelHuntPlanner({ transport, ...(mode === undefined ? {} : { structuredOutput: mode }) })
      await planner.nextAction(at(1), new AbortController().signal)
      return transport.requests[0]?.responseSchema
    }
    assert.equal(await schemaFor(), undefined)
    assert.equal(await schemaFor("off"), undefined)
    assert.deepEqual(await schemaFor("json_object"), { type: "object" })
    assert.deepEqual(await schemaFor("json_schema"), actionJsonSchema(at(1)))
  })
})
