/**
 * Lessons: what a hunt measured before an analyst confirmed its finding, kept
 * for later hunts whose brief reads the same way. A lesson says how, never who.
 */

import assert from "node:assert/strict"
import { describe, it, test } from "node:test"

import { lessonLine, lessonSignature, lessonSteps, MAX_LESSON_STEPS, type HuntLesson } from "../src/threat-hunting/analysis/hunt-lessons.ts"
import type { HuntAction } from "../src/threat-hunting/autonomy/actions.ts"
import { HuntController } from "../src/threat-hunting/autonomy/hunt-controller.ts"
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
const measurement = (searchId: string, question: string) => ({ searchId, source: "web/web:access", question, window: { earliest: "a", latest: "b" }, value: 1 })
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
    assert.equal(lessonSignature({ concepts: [], dimensions: [] }), "||")
  })

  it("keeps the measurements a finding cites, once each, and none of the entity's values", () => {
    const steps = lessonSteps({ measurements: [measurement("s1", "count by src_ip"), measurement("s3", "count by src_ip"), measurement("s2", "distinct uri_path by src_ip")] })
    assert.deepEqual(steps, LESSON.steps)
    assert.equal(lessonSteps({ measurements: [] }), undefined)
    assert.equal(lessonSteps({ measurements: Array.from({ length: 12 }, (_, index) => measurement(`s${index}`, `question ${index}`)) })?.length, MAX_LESSON_STEPS)
    assert.equal(lessonLine(LESSON), 'an analyst confirmed a finding on a src_ip in "Scanning of a public web application" after: count by src_ip (web/web:access); distinct uri_path by src_ip (web/web:access)')
  })
})

describe("lessons in PostgreSQL", { skip: NEEDS_DATABASE }, () => {
  test("gives a hunt the two newest lessons of its kind of brief, never its own", async () => {
    await withTestStore(async (store) => {
      const memory = new PostgresHuntMemory(async () => store)
      const signature = lessonSignature(READING as never)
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
