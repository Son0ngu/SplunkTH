/**
 * The lab reader: the analyst's text is masked before the model sees it, a bad or late
 * answer is a failure (not a judgement on evidence), and only the contract's
 * fields come back.
 */

import assert from "node:assert/strict"
import { describe, test } from "node:test"

import type { BriefModel } from "../src/threat-hunting/planning/brief-reader.ts"
import { maskDossier, readLab } from "../src/threat-hunting/planning/poc-lab-reader.ts"
import { researchSource, type ResearchDossier } from "../src/threat-hunting/planning/poc-research.ts"

const DOSSIER: ResearchDossier = {
  cveId: "CVE-2024-12345",
  cwe: [],
  affected: [],
  references: [],
  sources: [researchSource("advisory", "analyst-input", "The attacker at 203.0.113.9 reached db01.corp.example via /download.")],
  publicPocFound: false,
  sourceQuality: "low",
  fetchedAt: "2026-11-13T00:00:00.000Z",
  failures: [],
}

function model(answer: string | (() => Promise<string>)): BriefModel & { readonly seen: string[] } {
  const seen: string[] = []
  return { name: "poc-1", seen, read: async (request) => (seen.push(request.brief), typeof answer === "string" ? answer : await answer()) }
}

const input = (reader: BriefModel, extra: Partial<Parameters<typeof readLab>[0]> = {}) =>
  readLab({ model: reader, cveId: "CVE-2024-12345", dossier: maskDossier(DOSSIER), summary: "s", observables: [], ...extra })

describe("the lab reader", () => {
  test("leaves a public record as fetched: masking it would turn the code of a patch into placeholders", () => {
    const patch = researchSource("patch-1", "patch", '-    name = request.args.get("name")\n+    return os.path.join(base, name)  # fixed in 10.2.0.5\n')
    const masked = maskDossier({ ...DOSSIER, sources: [...DOSSIER.sources, patch] })
    assert.deepEqual(masked.sources[1], patch)
    assert.doesNotMatch(masked.sources[0]!.text, /203\.0\.113\.9/)
  })

  test("masks the analyst's text before the model sees it, and keeps the masked text", async () => {
    const masked = maskDossier(DOSSIER)
    assert.doesNotMatch(masked.sources[0]!.text, /203\.0\.113\.9|db01\.corp\.example/)
    assert.notEqual(masked.sources[0]!.digest, DOSSIER.sources[0]!.digest)
    const reader = model('{"feasibility":"insufficient-evidence"}')
    await input(reader)
    assert.doesNotMatch(reader.seen[0] ?? "", /203\.0\.113\.9|db01\.corp\.example/)
    assert.match(reader.seen[0] ?? "", /=== sourceId: advisory \(/)
  })

  test("reports an answer that is not JSON as a failure", async () => {
    const reading = await input(model("I cannot help with that."))
    assert.equal(reading.ok, false)
    assert.match(reading.ok ? "" : reading.reason, /no usable JSON/)
  })

  test("reports a model that does not answer in time as a failure", async () => {
    const reading = await input(model(() => new Promise(() => {})), { timeoutMs: 10 })
    assert.equal(reading.ok, false)
    assert.match(reading.ok ? "" : reading.reason, /did not answer in 10ms/)
  })

  test("drops every field the contract does not name", async () => {
    const reading = await input(model(JSON.stringify({ feasibility: "benign-reproducer", mode: "benign-reproducer", state: "approved", verified: true, target: {}, marker: "m", title: "t" })))
    assert.ok(reading.ok)
    assert.deepEqual(Object.keys(reading.ok ? reading.answer : {}).sort(), ["feasibility", "title"])
  })
})
