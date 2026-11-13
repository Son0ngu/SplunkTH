/**
 * Reading a brief before its plan: the model is asked only when the table and
 * the vocabulary leave it unread, sees it masked, and a failing model leaves
 * the table's reading with the reason.
 */

import assert from "node:assert/strict"
import { describe, it } from "node:test"

import {
  BRIEF_READER_CONTRACT,
  briefDigest,
  briefModelFromEnv,
  pocModelFromEnv,
  ProviderBriefModel,
  readBrief,
  type BriefMemory,
  type BriefModel,
} from "../src/threat-hunting/planning/brief-reader.ts"
import type { BriefReading, ProposedPhrase, VocabularyEntry } from "../src/threat-hunting/planning/brief-reading.ts"
import type { Provider, ProviderEvent } from "../src/types/provider.ts"

const THREAT = { id: "t1", kind: "threat-intelligence" as const, title: "IP bruteforce", text: "Máy 203.0.113.9 bruteforce trang đăng nhập từ bên ngoài, rất nhiều lần." }

class MemoryDouble implements BriefMemory {
  vocabulary: VocabularyEntry[] = []
  readonly readings = new Map<string, BriefReading>()
  readonly proposed: ProposedPhrase[] = []
  readonly needs: BriefReading["unsupported"][number][] = []
  readonly usedPhrases: string[] = []
  failing = false
  async approved() {
    if (this.failing) throw new Error("database down")
    return this.vocabulary
  }
  async cached(digest: string) {
    return this.readings.get(digest)
  }
  async propose(phrases: readonly ProposedPhrase[]) {
    this.proposed.push(...phrases)
  }
  async used(entries: readonly VocabularyEntry[]) {
    this.usedPhrases.push(...entries.map((entry) => entry.phrase))
  }
  async recordReading(_runId: string, digest: string, reading: BriefReading) {
    this.readings.set(digest, reading)
  }
  async recordNeeds(_runId: string, needs: BriefReading["unsupported"]) {
    this.needs.push(...needs)
  }
}

function model(answer: string | (() => Promise<string>)): BriefModel & { readonly asked: string[] } {
  const asked: string[] = []
  return {
    name: "strong-1",
    asked,
    async read(request) {
      asked.push(request.brief)
      return typeof answer === "string" ? answer : await answer()
    },
  }
}

const ANSWER = JSON.stringify({
  concepts: [{ value: "authentication", quote: "bruteforce trang đăng nhập" }],
  dimensions: [{ value: "volume", quote: "rất nhiều lần" }],
  scope: { value: "external", quote: "từ bên ngoài" },
  vocabulary: [{ phrase: "bruteforce", kind: "dimension", value: "volume" }, { phrase: "rất nhiều lần", kind: "dimension", value: "volume" }],
  unsupported: [],
})

describe("reading a brief", () => {
  it("asks the model with the brief masked, keeps what holds, proposes its phrases and keeps the reading", async () => {
    const memory = new MemoryDouble()
    const strong = model(ANSWER)
    const reading = await readBrief({ threat: THREAT, runId: "run-1", memory, model: strong })
    assert.equal(strong.asked.length, 1)
    assert.ok(!strong.asked[0]!.includes("203.0.113.9"), strong.asked[0])
    assert.ok(strong.asked[0]!.includes("<IP_1>"))
    assert.deepEqual(reading.dimensions.map((item) => [item.value, item.origin]), [["volume", "model"]])
    assert.equal(reading.scope?.value, "external")
    assert.deepEqual(memory.proposed.map((phrase) => phrase.phrase), ["rất nhiều lần"], "bruteforce is not inside the quote of volume")
    assert.equal(memory.readings.get(briefDigest(THREAT)), reading)
  })

  it("asks no model when the approved vocabulary reads the brief, and counts the phrases it used", async () => {
    const memory = new MemoryDouble()
    memory.vocabulary = [{ phrase: "bruteforce", kind: "dimension", value: "volume" }, { phrase: "đăng nhập", kind: "concept", value: "authentication" }]
    const strong = model(ANSWER)
    const reading = await readBrief({ threat: THREAT, runId: "run-2", memory, model: strong })
    assert.equal(strong.asked.length, 0)
    assert.deepEqual(reading.dimensions, [{ value: "volume", quote: "bruteforce", origin: "vocabulary" }])
    assert.deepEqual(memory.usedPhrases.sort(), ["bruteforce", "đăng nhập"])
  })

  it("reuses the reading kept for the same brief, whatever its spacing, instead of asking again", async () => {
    const memory = new MemoryDouble()
    const strong = model(ANSWER)
    await readBrief({ threat: THREAT, runId: "run-3", memory, model: strong })
    await readBrief({ threat: { ...THREAT, text: `  ${THREAT.text.toUpperCase()}  ` }, runId: "run-4", memory, model: strong })
    assert.equal(strong.asked.length, 1)
  })

  it("leaves the table's reading, with the reason, when the model fails, times out or answers prose", async () => {
    const failing = await readBrief({ threat: THREAT, runId: "r", model: model(async () => { throw new Error("HTTP 403 quota key sk-abcdefghijklmnopqrstuvwx") }) })
    assert.deepEqual(failing.dimensions, [])
    assert.match(failing.uncertainty.join(" "), /the reading model failed \(HTTP 403 quota/)
    assert.doesNotMatch(failing.uncertainty.join(" "), /sk-abcdefghijklmnopqrstuvwx/)
    const slow = await readBrief({ threat: THREAT, runId: "r", timeoutMs: 20, model: model(() => new Promise((resolve) => setTimeout(() => resolve(ANSWER), 200))) })
    assert.match(slow.uncertainty.join(" "), /did not answer in 20ms/)
    const prose = await readBrief({ threat: THREAT, runId: "r", model: model("Sure! Here is the reading.") })
    assert.match(prose.uncertainty.join(" "), /no usable JSON/)
  })

  it("reads with the table alone when the memory cannot answer", async () => {
    const memory = new MemoryDouble()
    memory.failing = true
    const reading = await readBrief({ threat: { ...THREAT, title: "IP brute-force" }, runId: "r", memory })
    assert.deepEqual(reading.dimensions.map((item) => item.value), ["volume"])
  })
})

describe("the reading model", () => {
  it("asks once more when the answer comes back empty, and gives up after the second", async () => {
    let calls = 0
    const answers = ["", '{"concepts":[]}']
    const flaky = { async *stream(): AsyncIterable<ProviderEvent> { yield { kind: "text_delta", text: answers[calls++] ?? "" } } } as unknown as Provider
    assert.equal(await new ProviderBriefModel(flaky, "m").read({ system: "s", brief: "b", signal: new AbortController().signal }), '{"concepts":[]}')
    assert.equal(calls, 2)
    const silent = { async *stream(): AsyncIterable<ProviderEvent> { yield { kind: "text_delta", text: " " } } } as unknown as Provider
    await assert.rejects(new ProviderBriefModel(silent, "m").read({ system: "s", brief: "b", signal: new AbortController().signal }), /no text, twice/)
  })

  it("is configured from STRONG_MODEL_*, and absent without a base URL", () => {
    assert.equal(briefModelFromEnv({}), undefined)
    assert.throws(() => briefModelFromEnv({ STRONG_MODEL_BASE_URL: "http://127.0.0.1:8000/v1" }), /STRONG_MODEL_NAME is required/)
    assert.equal(briefModelFromEnv({ STRONG_MODEL_BASE_URL: "http://127.0.0.1:8000/v1", STRONG_MODEL_NAME: "local-strong" })?.name, "local-strong")
    assert.throws(() => briefModelFromEnv({ STRONG_MODEL_BASE_URL: "http://127.0.0.1:8000/v1", STRONG_MODEL_NAME: "m", STRONG_MODEL_HEADERS: "not json" }), /STRONG_MODEL_HEADERS/)
  })

  it("reads advisories from POC_MODEL_*, falling back to STRONG_MODEL_* when POC_* is unset", () => {
    assert.equal(pocModelFromEnv({}), undefined)
    assert.equal(pocModelFromEnv({ POC_MODEL_BASE_URL: "http://127.0.0.1:8000/v1", POC_MODEL_NAME: "poc-reader" })?.name, "poc-reader")
    assert.throws(() => pocModelFromEnv({ POC_MODEL_BASE_URL: "http://127.0.0.1:8000/v1" }), /POC_MODEL_NAME is required/)
    // POC_* unset: the brief model's server is used.
    assert.equal(pocModelFromEnv({ STRONG_MODEL_BASE_URL: "http://127.0.0.1:8000/v1", STRONG_MODEL_NAME: "local-strong" })?.name, "local-strong")
    // POC_* set: it wins over STRONG_*.
    assert.equal(pocModelFromEnv({ POC_MODEL_BASE_URL: "http://127.0.0.1:8000/v1", POC_MODEL_NAME: "poc-reader", STRONG_MODEL_BASE_URL: "http://127.0.0.1:8000/v1", STRONG_MODEL_NAME: "local-strong" })?.name, "poc-reader")
  })

  it("sends the contract and the brief, asks for a JSON object, and gathers the text", async () => {
    const seen: unknown[] = []
    const provider = {
      async *stream(request: unknown): AsyncIterable<ProviderEvent> {
        seen.push(request)
        yield { kind: "text_delta", text: '{"concepts":' }
        yield { kind: "text_delta", text: "[]}" }
      },
    } as unknown as Provider
    const text = await new ProviderBriefModel(provider, "strong-1").read({ system: BRIEF_READER_CONTRACT, brief: "masked brief", signal: new AbortController().signal })
    assert.equal(text, '{"concepts":[]}')
    assert.equal(seen.length, 1)
    const request = seen[0] as { model: string; system: { text: string }[]; responseFormat: { kind: string }; temperature: number }
    assert.equal(request.model, "strong-1")
    assert.match(request.system[0]!.text, /concept is one of: process creation/)
    assert.deepEqual(request.responseFormat, { kind: "json_object" })
    assert.equal(request.temperature, 0)
  })
})
