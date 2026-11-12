/**
 * Field kinds, and which sources a planner is shown in full.
 *
 * Fixture: the web estate plus eight sourcetypes no concept names. Against the
 * scanning brief (HTTP, source addresses, request, URI, user agents, paths),
 * six of them share at least one word with it through their own names; two
 * (`mail:log`, `badge:door`) share none and are listed without their fields.
 */

import assert from "node:assert/strict"
import { describe, it } from "node:test"

import type { HuntAction } from "../../src/threat-hunting/autonomy/actions.ts"
import { HuntController } from "../../src/threat-hunting/autonomy/hunt-controller.ts"
import { DEFAULT_HUNT_BUDGET } from "../../src/threat-hunting/hunt-orchestrator.ts"
import { fieldKind, sourceRelevance, words } from "../../src/threat-hunting/planning/field-kinds.ts"
import { RecordingPlanner } from "../support/recording-planner.ts"
import { FakeHuntPlanner } from "../support/scripted-planner.ts"
import { ScriptedSplunkProvider, type ScriptedEstate } from "../support/scripted-splunk-provider.ts"
import { WEB_ESTATE_WINDOW, WEB_INDEX, WEB_NOW, WEB_SCAN_HYPOTHESIS_ID, WEB_SCAN_THREAT, webEstate, webKnowledge } from "../support/web-estate.ts"

const H = WEB_SCAN_HYPOTHESIS_ID
const SOURCES: Readonly<Record<string, Readonly<Record<string, readonly string[]>>>> = {
  "proxy:http": { request_path: ["/a", "/b/c"], agent: ["curl/8"] },
  "dns:query": { query_name: ["example.test", "a.example.test"], client_address: ["10.0.0.5", "192.0.2.1"] },
  "fw:traffic": { source_port: ["443", "51515"], bytes: ["10"] },
  "vpn:session": { user_name: ["ana"], duration: ["12"] },
  "db:audit": { statement: ["select 1"], user_account: ["svc"] },
  "print:job": { pages: ["3"], user_login: ["ana"] },
  "mail:log": { sender: ["a@example.test"], recipient: ["b@example.test"] },
  "badge:door": { door: ["north"], holder: ["ana"] },
}

function estate(): ScriptedEstate {
  const base = webEstate()
  return {
    ...base,
    sourcetypes: [...base.sourcetypes, ...Object.keys(SOURCES).map((name) => ({ name, index: WEB_INDEX, eventCount: 100, lastSeen: WEB_ESTATE_WINDOW.latest }))],
    fields: [
      ...base.fields,
      ...Object.entries(SOURCES).flatMap(([sourcetype, fields]) =>
        Object.entries(fields).map(([name, sampleValues]) => ({ name, type: "string", coverage: 1, sampleValues, sourcetype, verifiedAt: WEB_ESTATE_WINDOW.latest })),
      ),
    ],
  }
}

const VERIFY: HuntAction = { type: "VERIFY_TELEMETRY", hypothesisId: H, concepts: ["http request"], reason: "confirm HTTP telemetry" }
const INCONCLUSIVE: HuntAction = { type: "CONCLUDE_HUNT", hypothesisId: H, conclusion: "inconclusive", reason: "done" }

function hunt(script: readonly HuntAction[]) {
  const splunk = new ScriptedSplunkProvider(estate(), [{ match: /stats count by door/, rows: [{ door: "north", count: 3 }] }])
  const planner = new RecordingPlanner(new FakeHuntPlanner(script))
  const controller = new HuntController({ knowledge: webKnowledge(), splunk, planner, queryBudget: DEFAULT_HUNT_BUDGET, estateSources: true, now: WEB_NOW })
  return { splunk, planner, outcome: controller.run(WEB_SCAN_THREAT) }
}
const mapping = (state: { mappings: readonly { concept: string }[] } | undefined, concept: string) => state?.mappings.find((entry) => entry.concept === concept) as any

describe("field kinds", () => {
  it("names the kind every sample agrees on", () => {
    assert.equal(fieldKind(["10.0.0.5", "192.0.2.1"]), "address")
    assert.equal(fieldKind(["2001:db8::1"]), "address")
    assert.equal(fieldKind(["a.example.test", "example.org"]), "domain")
    assert.equal(fieldKind(["https://example.test/a?b=1"]), "url")
    assert.equal(fieldKind(["/var/www/a.php", "C:\\Users\\ana\\a.exe"]), "path")
    assert.equal(fieldKind(["d41d8cd98f00b204e9800998ecf8427e"]), "hash")
    assert.equal(fieldKind(["ana@example.test"]), "email")
    assert.equal(fieldKind(["2026-08-24T08:00:00Z"]), "time")
    assert.equal(fieldKind(["443", "8080"]), "number")
  })

  it("says nothing when the samples disagree, or there are none", () => {
    assert.equal(fieldKind(["10.0.0.5", "web-01"]), undefined)
    assert.equal(fieldKind([]), undefined)
    assert.equal(fieldKind(["  "]), undefined)
    assert.equal(fieldKind(["GET"]), undefined)
  })
})

describe("the words a brief shares with a source", () => {
  it("folds case, plurals and joined names", () => {
    assert.deepEqual([...words("Source addresses, userAgents and URI paths")].sort(), ["address", "agent", "and", "path", "source", "uri", "user"])
  })

  it("counts a word in the source's name three times a word in a field's name", () => {
    const brief = words("HTTP requests from one source address")
    assert.equal(sourceRelevance(brief, { name: "proxy:http", fields: ["request_path"] }), 4)
    assert.equal(sourceRelevance(brief, { name: "mail:log", fields: ["sender"] }), 0)
  })
})

describe("the sources a planner is shown", () => {
  it("lists the sources whose names share nothing with the brief by name only, with how much is hidden", async () => {
    const { planner, outcome } = hunt([VERIFY, INCONCLUSIVE])
    await outcome
    const state = planner.states[1]
    assert.equal(state?.mappings.length, 9)
    for (const concept of ["mail:log", "badge:door"]) {
      assert.deepEqual(mapping(state, concept).usableFields, [], concept)
      assert.equal(mapping(state, concept).fieldsHidden, 2, concept)
    }
    for (const concept of ["proxy:http", "dns:query", "fw:traffic", "vpn:session", "db:audit", "print:job"]) {
      assert.equal(mapping(state, concept).fieldsHidden, undefined, concept)
      assert.equal(mapping(state, concept).usableFields.length, 2, concept)
    }
    // The source a named concept claimed is always shown.
    assert.ok(mapping(state, "http request").usableFields.includes("uri_path"))
  })

  it("groups a shown source's fields by the kind of value they hold", async () => {
    const { planner, outcome } = hunt([VERIFY, INCONCLUSIVE])
    await outcome
    assert.deepEqual(mapping(planner.states[1], "dns:query").kinds, { domain: ["query_name"], address: ["client_address"] })
    assert.deepEqual(mapping(planner.states[1], "proxy:http").kinds, { path: ["request_path"] })
    assert.equal(mapping(planner.states[1], "mail:log").kinds, undefined)
  })

  it("opens a hidden source when the planner names it, and when it searches it", async () => {
    const open: HuntAction = { type: "VERIFY_TELEMETRY", hypothesisId: H, concepts: ["mail:log"], reason: "the brief may live in mail" }
    const search: HuntAction = { type: "RUN_AGGREGATE_SEARCH", hypothesisId: H, objective: "doors", concepts: ["badge:door"], desiredTimeRangeSeconds: 604_800, groupBy: ["door"], reason: "look" }
    const { splunk, planner, outcome } = hunt([VERIFY, open, search, INCONCLUSIVE])
    await outcome
    // Equal coverage lists fields by name.
    assert.deepEqual(mapping(planner.states[2], "mail:log").usableFields, ["recipient", "sender"])
    assert.deepEqual(mapping(planner.states[2], "mail:log").kinds, { email: ["recipient", "sender"] })
    assert.equal(mapping(planner.states[2], "badge:door").fieldsHidden, 2)
    assert.match(splunk.seen[0] ?? "", /sourcetype=badge:door .*\| stats count by door/)
    assert.equal(mapping(planner.states[3], "badge:door").fieldsHidden, undefined)
  })
})
