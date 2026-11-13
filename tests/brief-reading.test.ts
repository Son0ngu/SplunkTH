/**
 * Reading a brief: the table, the approved vocabulary, a model's answer kept
 * only where it holds, the merge, an analyst's edit, and the interpreter acting
 * on the approved reading.
 */

import assert from "node:assert/strict"
import { describe, it } from "node:test"

import {
  analystReading,
  containsPhrase,
  mergeReadings,
  needsModel,
  phraseOf,
  readDeterministic,
  validateModelReading,
  type BriefReading,
} from "../src/threat-hunting/planning/brief-reading.ts"
import { ThreatInterpreter } from "../src/threat-hunting/planning/threat-interpreter.ts"

const values = (items: readonly { value: string }[]) => items.map((item) => item.value)

describe("the deterministic reading", () => {
  it("reads brute-force with a hyphen as volume, and the one-word spelling as nothing, with the words it matched", () => {
    const hyphen = readDeterministic("IP brute-force", [])
    assert.deepEqual(hyphen.dimensions, [{ value: "volume", quote: "brute-force", origin: "table" }])
    assert.deepEqual(values(hyphen.concepts), ["authentication"])
    assert.deepEqual(readDeterministic("IP bruteforce", []).dimensions, [])
    assert.equal(needsModel(readDeterministic("IP bruteforce", [])), true)
  })

  it("adds an approved phrase as whole words only, and keeps a side only when the readers name one", () => {
    const vocabulary = [
      { phrase: "bruteforce", kind: "dimension" as const, value: "volume" },
      { phrase: "đăng nhập", kind: "concept" as const, value: "authentication" },
      { phrase: "từ bên ngoài", kind: "scope" as const, value: "external" },
    ]
    const reading = readDeterministic("IP bruteforce đăng nhập từ bên ngoài", vocabulary)
    assert.deepEqual(reading.dimensions, [{ value: "volume", quote: "bruteforce", origin: "vocabulary" }])
    assert.deepEqual(reading.concepts, [{ value: "authentication", quote: "đăng nhập", origin: "vocabulary" }])
    assert.deepEqual(reading.scope, { value: "external", quote: "từ bên ngoài", origin: "vocabulary" })
    assert.equal(needsModel(reading), false)
    assert.deepEqual(readDeterministic("IP bruteforcer", vocabulary).dimensions, [], "part of a word is not the phrase")
    // A vocabulary entry off the lists is never applied.
    assert.deepEqual(readDeterministic("IP oom", [{ phrase: "oom", kind: "concept", value: "memory" }]).concepts, [])
  })

  it("assumes no side when the brief names both, whether the table or the vocabulary names the second", () => {
    assert.equal(readDeterministic("An external attacker uses an internal host", []).scope, undefined)
    const mixed = readDeterministic("An external attacker uses máy nội bộ", [{ phrase: "máy nội bộ", kind: "scope", value: "internal" }])
    assert.equal(mixed.scope, undefined)
    assert.match(mixed.uncertainty.join(" "), /both inside and outside/)
  })
})

describe("a phrase", () => {
  it("is 1 to 4 normalised words with a letter, and no placeholder", () => {
    assert.equal(phraseOf("  BruteForce "), "bruteforce")
    assert.equal(phraseOf("one two three four five"), undefined)
    assert.equal(phraseOf("<IP_1> attack"), undefined)
    assert.equal(phraseOf("--"), undefined)
    assert.equal(containsPhrase("an ip bruteforce", "bruteforce"), true)
    assert.equal(containsPhrase("an ip bruteforcer", "bruteforce"), false)
  })
})

describe("a model's reading", () => {
  const BRIEF = "Máy <IP_1> bruteforce trang đăng nhập admin, rất nhiều lần, từ bên ngoài. Kiểm tra cả OOM trên web server."

  it("keeps values on the lists whose quotes are words of the brief, and phrases inside the quote of what they mean", () => {
    const { reading, phrases } = validateModelReading(
      {
        concepts: [
          { value: "authentication", quote: "bruteforce trang đăng nhập admin" },
          { value: "memory", quote: "OOM" },
          { value: "http request", quote: "a request the brief never made" },
        ],
        dimensions: [{ value: "volume", quote: "rất nhiều lần" }, { value: "volume", quote: "bruteforce" }],
        scope: { value: "external", quote: "từ bên ngoài" },
        vocabulary: [
          { phrase: "bruteforce", kind: "concept", value: "authentication" },
          { phrase: "rất nhiều lần", kind: "dimension", value: "volume" },
          { phrase: "từ bên ngoài", kind: "scope", value: "external" },
          { phrase: "đăng nhập", kind: "dimension", value: "volume" },
          { phrase: "<IP_1>", kind: "concept", value: "authentication" },
        ],
        unsupported: [{ need: "Out of memory", quote: "OOM trên web server" }, { need: "invented", quote: "not in the brief" }],
      },
      BRIEF,
      "strong-1",
    )
    assert.deepEqual(values(reading.concepts), ["authentication"])
    assert.deepEqual(reading.dimensions, [{ value: "volume", quote: "rất nhiều lần", origin: "model" }])
    assert.deepEqual(reading.scope, { value: "external", quote: "từ bên ngoài", origin: "model" })
    assert.deepEqual(
      phrases.map((phrase) => [phrase.phrase, phrase.kind, phrase.value]),
      [["bruteforce", "concept", "authentication"], ["rất nhiều lần", "dimension", "volume"], ["từ bên ngoài", "scope", "external"]],
    )
    assert.deepEqual(reading.unsupported, [{ need: "out of memory", quote: "oom trên web server" }])
    assert.equal(reading.model, "strong-1")
  })

  it("drops a side whose value is off the list or whose quote is not in the brief", () => {
    assert.equal(validateModelReading({ scope: { value: "dmz", quote: "từ bên ngoài" } }, BRIEF, "m").reading.scope, undefined)
    assert.equal(validateModelReading({ scope: { value: "external", quote: "from abroad" } }, BRIEF, "m").reading.scope, undefined)
  })
})

describe("merging and editing", () => {
  const table: BriefReading = {
    concepts: [{ value: "authentication", quote: "login", origin: "table" }],
    dimensions: [],
    scope: { value: "external", quote: "external attacker", origin: "table" },
    uncertainty: [],
    unsupported: [],
  }
  const model: BriefReading = {
    concepts: [{ value: "authentication", quote: "đăng nhập", origin: "model" }, { value: "http request", quote: "trang admin", origin: "model" }],
    dimensions: [{ value: "volume", quote: "rất nhiều lần", origin: "model" }],
    scope: { value: "internal", quote: "máy nội bộ", origin: "model" },
    uncertainty: [],
    unsupported: [{ need: "out of memory", quote: "oom" }],
    model: "strong-1",
  }

  it("takes the union of concepts and dimensions, keeps the table's item first, and assumes no side when the readers disagree", () => {
    const merged = mergeReadings(table, model)
    assert.deepEqual(merged.concepts.map((item) => [item.value, item.origin]), [["authentication", "table"], ["http request", "model"]])
    assert.deepEqual(values(merged.dimensions), ["volume"])
    assert.equal(merged.scope, undefined)
    assert.match(merged.uncertainty.join(" "), /table read the acting source as external \("external attacker"\) and the model as internal \("máy nội bộ"\)/)
    assert.equal(merged.model, "strong-1")
    assert.equal(mergeReadings(table, { ...model, scope: undefined }).scope?.value, "external")
  })

  it("lets an analyst choose from the lists only, keeping quotes of items kept", () => {
    const edited = analystReading(mergeReadings(table, model), { concepts: ["http request"], dimensions: ["volume", "breadth"], scope: "internal" })
    assert.deepEqual(edited.concepts, [{ value: "http request", quote: "trang admin", origin: "model" }])
    assert.deepEqual(edited.dimensions.map((item) => [item.value, item.origin]), [["volume", "model"], ["breadth", "analyst"]])
    assert.deepEqual(edited.scope, { value: "internal", quote: "", origin: "analyst" })
    assert.throws(() => analystReading(table, { concepts: ["memory"], dimensions: [] }), /not a concept: memory/)
    assert.throws(() => analystReading(table, { concepts: [], dimensions: [], scope: "dmz" }), /not a scope: dmz/)
  })
})

describe("the interpreter on an approved reading", () => {
  const threat = { id: "t", kind: "threat-intelligence" as const, title: "IP bruteforce", text: "An internal IP bruteforce the login page" }

  it("takes concepts, dimensions and side from the reading, and adds a concept the table missed to its surface", () => {
    const reading: BriefReading = {
      concepts: [{ value: "http request", quote: "login page", origin: "model" }],
      dimensions: [{ value: "volume", quote: "bruteforce", origin: "vocabulary" }],
      scope: { value: "external", quote: "", origin: "analyst" },
      uncertainty: ["a note for the analyst"],
      unsupported: [],
    }
    const behaviour = new ThreatInterpreter().interpret(threat, reading)
    assert.deepEqual(behaviour.requiredTelemetryConcepts, ["http request"], "the analyst's reading removed authentication")
    assert.deepEqual(behaviour.claimedDimensions, ["volume"])
    assert.equal(behaviour.claimedSourceScope, "external")
    assert.equal(behaviour.network.makesNetworkConnection, true)
    assert.ok(behaviour.uncertainty.includes("a note for the analyst"))
  })

  it("reads as before without a reading", () => {
    const behaviour = new ThreatInterpreter().interpret(threat)
    assert.deepEqual(behaviour.claimedDimensions, [])
    assert.equal(behaviour.claimedSourceScope, "internal")
  })
})
