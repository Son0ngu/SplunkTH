/**
 * The brief vocabulary in PostgreSQL: proposed phrases applied only once
 * approved, a rejected phrase never proposed again, readings kept by brief,
 * an analyst's edit reused, and unsupported needs counted.
 */

import assert from "node:assert/strict"
import { describe, test } from "node:test"

import { briefDigest, readBrief, type BriefModel } from "../src/threat-hunting/planning/brief-reader.ts"
import type { BriefReading } from "../src/threat-hunting/planning/brief-reading.ts"
import { PostgresBriefVocabulary, VocabularyDecisionError } from "../src/threat-hunting/runtime/brief-vocabulary-store.ts"
import { NEEDS_DATABASE, withTestStore } from "./support/test-database.ts"

const NOW = new Date("2026-11-13T08:00:00.000Z")
const phrase = (text: string) => ({ phrase: text, kind: "dimension" as const, value: "volume", quote: `ip ${text}` })

describe("the brief vocabulary in PostgreSQL", { skip: NEEDS_DATABASE }, () => {
  test("applies a phrase only once approved, never proposes a rejected one again, and counts its use", async () => {
    await withTestStore(async (store) => {
      const vocabulary = new PostgresBriefVocabulary(async () => store, { now: () => NOW })
      await vocabulary.propose([phrase("bruteforce"), phrase("dò mật khẩu")], "model:strong-1", "run-1")
      assert.deepEqual(await vocabulary.approved(), [])
      const [first, second] = await vocabulary.list()
      assert.deepEqual([first?.state, first?.proposedBy, first?.exampleRun, first?.exampleQuote], ["proposed", "model:strong-1", "run-1", "ip bruteforce"])
      await vocabulary.decide(first!.id, { decision: "approved", by: "analyst-1" })
      await vocabulary.decide(second!.id, { decision: "rejected", by: "analyst-1", note: "too vague" })
      // Proposed again by a later brief: each keeps its answer.
      await vocabulary.propose([phrase("bruteforce"), phrase("dò mật khẩu")], "model:strong-1", "run-2")
      assert.deepEqual(await vocabulary.approved(), [{ phrase: "bruteforce", kind: "dimension", value: "volume" }])
      assert.deepEqual((await vocabulary.list()).map((record) => [record.phrase, record.state]), [["bruteforce", "approved"], ["dò mật khẩu", "rejected"]])
      await vocabulary.used([{ phrase: "bruteforce", kind: "dimension", value: "volume" }])
      assert.equal((await vocabulary.list())[0]?.hits, 1)
      await assert.rejects(vocabulary.decide("999", { decision: "approved", by: "a" }), VocabularyDecisionError)
      await assert.rejects(vocabulary.decide("x; drop", { decision: "approved", by: "a" }), VocabularyDecisionError)
    })
  })

  test("keeps readings by brief, reuses an analyst's edit, and counts needs", async () => {
    await withTestStore(async (store) => {
      const vocabulary = new PostgresBriefVocabulary(async () => store, { now: () => NOW })
      const threat = { id: "t", kind: "threat-intelligence" as const, title: "IP bruteforce", text: "rất nhiều lần, kiểm tra cả OOM" }
      let asked = 0
      const model: BriefModel = {
        name: "strong-1",
        async read() {
          asked += 1
          return JSON.stringify({
            concepts: [],
            dimensions: [{ value: "volume", quote: "rất nhiều lần" }],
            scope: null,
            vocabulary: [{ phrase: "rất nhiều lần", kind: "dimension", value: "volume" }],
            unsupported: [{ need: "out of memory", quote: "kiểm tra cả oom" }],
          })
        },
      }
      const reading = await readBrief({ threat, runId: "run-1", memory: vocabulary, model })
      assert.deepEqual(reading.dimensions.map((item) => item.value), ["volume"])
      assert.deepEqual((await vocabulary.list()).map((record) => [record.phrase, record.state]), [["rất nhiều lần", "proposed"]])
      const edited: BriefReading = { ...reading, scope: { value: "external", quote: "", origin: "analyst" } }
      await vocabulary.recordEdit("run-1", briefDigest(threat), edited, "analyst-1")
      // The same brief again: no model call, the analyst's side comes back.
      const again = await readBrief({ threat, runId: "run-2", memory: vocabulary, model })
      assert.equal(asked, 1)
      assert.deepEqual(again.scope, { value: "external", quote: "", origin: "analyst" })
      assert.deepEqual((await vocabulary.needs()).map((need) => [need.need, need.count, need.lastRun]), [["out of memory", 1, "run-1"]])
    })
  })
})
