/**
 * What a hunt's own searches say about each seed it started from.
 *
 * A seed is observed when a completed search that followed it matched events;
 * it is searched and not observed only when a completed search that could have
 * seen it anywhere in a source matched none; everything else is unknown.
 */

import assert from "node:assert/strict"
import { describe, it } from "node:test"

import { seedCoverageOf } from "../src/threat-hunting/analysis/lab-coverage.ts"
import type { QueryIntent, QueryRecord } from "../src/threat-hunting/types/query.ts"

const ORIGIN = "observable"
const WEEK = ["2026-08-22T00:00:00.000Z", "2026-08-29T00:00:00.000Z"] as const
const IN_WEEK = [{ source: "web/web:access", earliest: WEEK[0], latest: WEEK[1] }]

function record(
  id: string,
  seeds: readonly string[],
  events: number | undefined,
  extra: { status?: QueryRecord["executionStatus"]; intent?: Partial<QueryIntent>; sourcetype?: string; window?: readonly [string, string] } = {},
): QueryRecord {
  return {
    id,
    stage: "AGGREGATION",
    intent: {
      indexes: ["web"],
      sourcetypes: [extra.sourcetype ?? "web:access"],
      terms: seeds.map((value) => ({ origin: ORIGIN, value })),
      ...extra.intent,
    },
    window: { earliest: (extra.window ?? WEEK)[0], latest: (extra.window ?? WEEK)[1], widthSeconds: 604_800 },
    executionStatus: extra.status ?? "ok",
    ...(events === undefined ? {} : { resultSummary: { totalEvents: events, returnedRows: events } }),
  } as unknown as QueryRecord
}

function coverage(records: readonly QueryRecord[], seeds: readonly string[] = ["/cgi-bin/x"]) {
  const ids = new Map(records.map((entry, index) => [entry.id, `s${index + 1}`]))
  return seedCoverageOf({ seeds, origin: ORIGIN, records, ids })
}

describe("seed coverage", () => {
  it("is unknown when no search followed the seed", () => {
    assert.deepEqual(coverage([record("q1", ["other"], 5)]), [{ value: "/cgi-bin/x", state: "unknown", searches: [], sources: [], periods: [] }])
  })

  it("is observed when a completed search of that seed alone matched events", () => {
    assert.deepEqual(coverage([record("q1", ["/cgi-bin/x"], 3)]), [
      { value: "/cgi-bin/x", state: "observed", searches: ["s1"], sources: ["web/web:access"], periods: IN_WEEK },
    ])
  })

  it("stays observed when the search was also narrowed to an entity", () => {
    const [seed] = coverage([record("q1", ["/cgi-bin/x"], 3, { intent: { entities: [{ field: "host", value: "a" }] } })])
    assert.equal(seed?.state, "observed")
  })

  it("is searched and not observed when a completed search matched nothing, naming the source", () => {
    assert.deepEqual(coverage([record("q1", ["/cgi-bin/x"], 0)]), [
      { value: "/cgi-bin/x", state: "searched-not-observed", searches: ["s1"], sources: ["web/web:access"], periods: IN_WEEK },
    ])
  })

  it("reads an empty search of several seeds as none of them observed", () => {
    const result = coverage([record("q1", ["/cgi-bin/x", "evil-agent"], 0)], ["/cgi-bin/x", "evil-agent"])
    assert.deepEqual(result.map((seed) => seed.state), ["searched-not-observed", "searched-not-observed"])
  })

  it("is unknown when several seeds shared a search that matched events", () => {
    const result = coverage([record("q1", ["/cgi-bin/x", "evil-agent"], 4)], ["/cgi-bin/x", "evil-agent"])
    assert.deepEqual(result.map((seed) => seed.state), ["unknown", "unknown"])
    assert.deepEqual(result[0]?.searches, ["s1"])
  })

  it("is unknown when an empty search was narrowed by something else", () => {
    for (const intent of [
      { entities: [{ field: "host", value: "a" }] },
      { exclude: [{ field: "host", value: "a" }] },
      { present: ["uri_path"] },
      { terms: [{ origin: ORIGIN, value: "/cgi-bin/x" }, { origin: "src_ip", value: "10.0.0.1" }] },
    ] satisfies Partial<QueryIntent>[]) {
      const [seed] = coverage([record("q1", ["/cgi-bin/x"], 0, { intent })])
      assert.equal(seed?.state, "unknown", JSON.stringify(intent))
    }
  })

  it("is unknown for a search that did not complete", () => {
    for (const status of ["error", "cancelled", "not-run", "pending"] as const) {
      const [seed] = coverage([record("q1", ["/cgi-bin/x"], undefined, { status })])
      assert.equal(seed?.state, "unknown", status)
    }
  })

  it("lets an observation in one source win over an empty search in another", () => {
    const [seed] = coverage([
      record("q1", ["/cgi-bin/x"], 0, { sourcetype: "proxy" }),
      record("q2", ["/cgi-bin/x"], 2),
    ])
    assert.deepEqual(seed, { value: "/cgi-bin/x", state: "observed", searches: ["s1", "s2"], sources: ["web/web:access"], periods: IN_WEEK })
  })

  it("names the period each source was searched over: adjacent weeks merge, a gap stays a gap", () => {
    const [seed] = coverage([
      record("q1", ["/cgi-bin/x"], 0, { window: ["2026-08-22T00:00:00.000Z", "2026-08-29T00:00:00.000Z"] }),
      record("q2", ["/cgi-bin/x"], 0, { window: ["2026-08-15T00:00:00.000Z", "2026-08-22T00:00:00.000Z"] }),
      record("q3", ["/cgi-bin/x"], 0, { window: ["2026-08-01T00:00:00.000Z", "2026-08-03T00:00:00.000Z"] }),
      record("q4", ["/cgi-bin/x"], 0, { sourcetype: "proxy", window: ["2026-08-22T00:00:00.000Z", "2026-08-29T00:00:00.000Z"] }),
    ])
    // The value may sit in the days no search covered (3 to 15 August): the coverage must not claim them.
    assert.equal(seed?.state, "searched-not-observed")
    assert.deepEqual(seed?.periods, [
      { source: "web/proxy", earliest: "2026-08-22T00:00:00.000Z", latest: "2026-08-29T00:00:00.000Z" },
      { source: "web/web:access", earliest: "2026-08-01T00:00:00.000Z", latest: "2026-08-03T00:00:00.000Z" },
      { source: "web/web:access", earliest: "2026-08-15T00:00:00.000Z", latest: "2026-08-29T00:00:00.000Z" },
    ])
  })

  it("counts a read that has no search id, without citing one", () => {
    const records = [record("q1", ["/cgi-bin/x"], 0)]
    const [seed] = seedCoverageOf({ seeds: ["/cgi-bin/x"], origin: ORIGIN, records, ids: new Map() })
    assert.deepEqual(seed, { value: "/cgi-bin/x", state: "searched-not-observed", searches: [], sources: ["web/web:access"], periods: IN_WEEK })
  })
})
