/**
 * Lessons: what a hunt measured before an analyst confirmed its finding, kept
 * for later hunts whose brief reads the same way. A lesson says how, never who.
 */

import assert from "node:assert/strict"
import { describe, it, test } from "node:test"

import { lessonLine, lessonSignature, lessonSteps, MAX_LESSON_STEPS, type HuntLesson } from "../src/threat-hunting/analysis/hunt-lessons.ts"
import type { HuntAction } from "../src/threat-hunting/autonomy/actions.ts"
import { HuntController } from "../src/threat-hunting/autonomy/hunt-controller.ts"
import { searchQuestion, searchShape } from "../src/threat-hunting/autonomy/hunt-summary.ts"
import { renderState } from "../src/threat-hunting/autonomy/model/prompt.ts"
import { DEFAULT_HUNT_BUDGET } from "../src/threat-hunting/hunt-orchestrator.ts"
import { PostgresHuntMemory } from "../src/threat-hunting/runtime/hunt-memory-store.ts"
import { RecordingPlanner } from "./support/recording-planner.ts"
import { FakeHuntPlanner } from "./support/scripted-planner.ts"
import { ScriptedSplunkProvider } from "./support/scripted-splunk-provider.ts"
import { NEEDS_DATABASE, withTestStore } from "./support/test-database.ts"
import { WEB_NOW, WEB_SCAN_HYPOTHESIS_ID, WEB_SCAN_THREAT, webEstate, webKnowledge } from "./support/web-estate.ts"

const item = (value: string) => ({ value, quote: value, origin: "table" as const })
const READING = { concepts: [item("http request")], dimensions: [item("volume"), item("breadth")], scope: item("external") }
// A measurement as a finding cites it: the question names the value it was narrowed to, the shape does not.
const measurement = (searchId: string, shape: string) => ({ searchId, source: "web/web:access", question: `${shape} within src_ip="203.0.113.7"`, shape, window: { earliest: "a", latest: "b" }, value: 1 })
const supported = (measurements: readonly ReturnType<typeof measurement>[]) => ({ conclusion: "supported" as const, measurements })
const LESSON: HuntLesson = {
  runId: "run-a",
  title: "Scanning of a public web application",
  entityField: "src_ip",
  steps: [{ source: "web/web:access", question: "count by src_ip" }, { source: "web/web:access", question: "distinct uri_path by src_ip" }],
  decidedBy: "analyst-1",
  at: "2026-11-14T08:00:00.000Z",
}

describe("a lesson", () => {
  it("is keyed by how the brief was read, whatever the order", () => {
    assert.equal(lessonSignature(READING as never), "http request|breadth,volume|external")
    assert.equal(lessonSignature({ ...READING, dimensions: [item("breadth"), item("volume"), item("volume")] } as never), lessonSignature(READING as never))
    // A brief read to nothing has no kind: unrelated hunts would otherwise share its lessons.
    assert.equal(lessonSignature({ concepts: [], dimensions: [] }), undefined)
    assert.equal(lessonSignature({ concepts: [], dimensions: [item("volume")] } as never), "|volume|")
  })

  it("keeps the measurements a finding cites, once each, and none of the entity's values", () => {
    const steps = lessonSteps(supported([measurement("s1", "count by src_ip"), measurement("s3", "count by src_ip"), measurement("s2", "distinct uri_path by src_ip")]))
    assert.deepEqual(steps, LESSON.steps)
    assert.ok(!JSON.stringify(steps).includes("203.0.113.7"), "the value a search was narrowed to is not part of a lesson")
    assert.equal(lessonSteps(supported([])), undefined)
    assert.equal(lessonSteps(supported(Array.from({ length: 12 }, (_, index) => measurement(`s${index}`, `question ${index}`))))?.length, MAX_LESSON_STEPS)
    // A measurement kept before shapes were recorded holds only the question with its values: it teaches nothing.
    assert.equal(lessonSteps({ conclusion: "supported", measurements: [{ searchId: "s1", source: "web/web:access", question: 'count by uri_path within src_ip="203.0.113.7"', window: { earliest: "a", latest: "b" }, value: 1 }] }), undefined)
    // Only a finding proposed as supported teaches how one is reached.
    assert.equal(lessonSteps({ conclusion: "refuted", measurements: [measurement("s1", "count by src_ip")] }), undefined)
    // The planner reads the steps; the hunt's title is a person's free text and is not shown to it.
    assert.equal(lessonLine(LESSON), "an analyst confirmed a finding on a src_ip after: count by src_ip (web/web:access); distinct uri_path by src_ip (web/web:access)")
  })

  it("reads a search's shape from its intent, with the fields it was narrowed on and none of their values", () => {
    const record = (intent: Record<string, unknown>, stage = "AGGREGATION") => ({ stage, intent: { groupBy: [], ...intent } }) as never
    assert.equal(searchShape(record({ groupBy: ["src_ip"] })), "count by src_ip")
    assert.equal(
      searchShape(record({ groupBy: ["uri_path"], aggregate: { kind: "distinct", field: "form_data" }, entities: [{ field: "src_ip", value: "203.0.113.7" }, { field: "src_ip", value: "203.0.113.8" }], exclude: [{ field: "uri_path", value: "/search?q=secret" }] })),
      "distinct form_data by uri_path, narrowed to a value of src_ip, leaving out a leading uri_path",
    )
    assert.equal(searchShape(record({ terms: [{ origin: "query", value: "evil.example" }] }, "EVIDENCE")), "raw events, narrowed to a value of query")
    assert.equal(searchQuestion(record({ groupBy: ["uri_path"], entities: [{ field: "src_ip", value: "203.0.113.7" }] })), 'count by uri_path within src_ip="203.0.113.7"')
  })
})

describe("lessons in PostgreSQL", { skip: NEEDS_DATABASE }, () => {
  test("gives a hunt the two newest lessons of its kind of brief, never its own", async () => {
    await withTestStore(async (store) => {
      const memory = new PostgresHuntMemory(async () => store)
      const signature = lessonSignature(READING as never) ?? ""
      await memory.recordLesson({ signature, ...LESSON })
      await memory.recordLesson({ signature, ...LESSON, runId: "run-b", at: "2026-11-15T08:00:00.000Z" })
      await memory.recordLesson({ signature, ...LESSON, runId: "run-c", at: "2026-11-16T08:00:00.000Z" })
      await memory.recordLesson({ signature: "process creation|volume|", ...LESSON, runId: "run-d" })
      // Written again for the same run and field, it is replaced.
      await memory.recordLesson({ signature, ...LESSON, runId: "run-c", title: "renamed", at: "2026-11-16T09:00:00.000Z" })
      const recalled = await memory.lessons(signature)
      assert.deepEqual(recalled.map((lesson) => [lesson.runId, lesson.title]), [["run-c", "renamed"], ["run-b", LESSON.title]])
      assert.deepEqual(recalled[0]?.steps, LESSON.steps)
      assert.deepEqual((await memory.lessons(signature, "run-c")).map((lesson) => lesson.runId), ["run-b", "run-a"])
      assert.deepEqual(await memory.lessons("no such reading"), [])
    })
  })
})

describe("a hunt shown lessons", () => {
  const SCRIPT: HuntAction[] = [
    { type: "VERIFY_TELEMETRY", hypothesisId: WEB_SCAN_HYPOTHESIS_ID, concepts: ["http request"], reason: "confirm the telemetry" },
    { type: "CONCLUDE_HUNT", hypothesisId: WEB_SCAN_HYPOTHESIS_ID, conclusion: "inconclusive", reason: "done" },
  ]
  const hunt = (lessons?: readonly HuntLesson[]) => {
    const planner = new RecordingPlanner(new FakeHuntPlanner(SCRIPT))
    const controller = new HuntController({ knowledge: webKnowledge(), splunk: new ScriptedSplunkProvider(webEstate(), []), planner, queryBudget: DEFAULT_HUNT_BUDGET, now: WEB_NOW, ...(lessons === undefined ? {} : { lessons }) })
    return { planner, outcome: controller.run(WEB_SCAN_THREAT) }
  }

  it("reads them as hints in the planner's state, and its summary says which it was shown", async () => {
    const { planner, outcome } = hunt([LESSON])
    const result = await outcome
    assert.deepEqual(planner.states[0]?.lessons, [lessonLine(LESSON)])
    assert.ok(renderState(planner.states[0]!).includes("an analyst confirmed a finding on a src_ip"))
    assert.deepEqual(result.summary.traced.lessons, [LESSON])
  })

  it("carries nothing when no earlier hunt taught one", async () => {
    const { planner, outcome } = hunt()
    const result = await outcome
    assert.equal(planner.states[0]?.lessons, undefined)
    assert.equal(result.summary.traced.lessons, undefined)
  })
})
