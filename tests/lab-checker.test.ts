/**
 * The lab check: what the lab index holds of one run, read by searches built
 * from literals. A value counts for the run only in an event that also
 * carries the run's marker; "not matched" is said only when the run's own
 * telemetry was seen and no value was.
 */

import assert from "node:assert/strict"
import { describe, it } from "node:test"

import { labDetectionOf } from "../src/threat-hunting/analysis/lab-coverage.ts"
import { DEFAULT_HUNT_BUDGET } from "../src/threat-hunting/hunt-orchestrator.ts"
import { LabChecker, labCheckWindow } from "../src/threat-hunting/runtime/lab-checker.ts"
import { ScriptedSplunkProvider, type ScriptedReply } from "./support/scripted-splunk-provider.ts"
import { WEB_ESTATE_WINDOW, WEB_NOW, webEstate } from "./support/web-estate.ts"

const MARKER = "splunkth-lab-7f3a"
const END = Date.parse(WEB_ESTATE_WINDOW.latest)
const WINDOW = labCheckWindow(new Date(END - 3_600_000).toISOString(), new Date(END - 1_800_000).toISOString())!
const OBSERVABLES = [
  { position: 0, value: "/cgi-bin/x.php" },
  { position: 2, value: "whoami.exe" },
]
const count = (match: RegExp, events: number): ScriptedReply => ({ match, rows: [{ count: events }], totalEvents: events })

async function check(replies: readonly ScriptedReply[], observables = OBSERVABLES, window = WINDOW) {
  const splunk = new ScriptedSplunkProvider(webEstate(), [...replies])
  const result = await new LabChecker({ provider: splunk, budget: DEFAULT_HUNT_BUDGET, now: WEB_NOW }).check({
    runId: "4", index: "lab", marker: MARKER, window, observables,
  })
  return { splunk, result }
}

describe("the period a lab check reads", () => {
  it("opens a little before the run and closes after events have had time to arrive", () => {
    assert.deepEqual(labCheckWindow("2026-08-31T10:00:00.000Z", "2026-08-31T10:05:00.000Z"), {
      earliest: "2026-08-31T09:55:00.000Z", latest: "2026-08-31T10:20:00.000Z", widthSeconds: 1_500,
    })
  })

  it("is refused when wider than one search may be, or when it ends before it starts", () => {
    assert.equal(labCheckWindow("2026-08-01T00:00:00.000Z", "2026-08-09T00:00:00.000Z"), undefined)
    assert.equal(labCheckWindow("2026-08-09T00:00:00.000Z", "2026-08-01T00:00:00.000Z"), undefined)
  })
})

describe("whether the kept values caught the run", () => {
  it("is matched as soon as one value was seen with the marker", () => {
    assert.equal(labDetectionOf("observed", ["not-seen", "matched"]), "matched")
  })

  it("is not matched only when the run's telemetry arrived and no value was seen at all", () => {
    assert.equal(labDetectionOf("observed", ["not-seen", "not-seen"]), "not-matched")
    assert.equal(labDetectionOf("not-observed", ["not-seen"]), "inconclusive")
    assert.equal(labDetectionOf("inconclusive", ["not-seen"]), "inconclusive")
    assert.equal(labDetectionOf("observed", ["not-seen", "seen-uncorrelated"]), "inconclusive")
    assert.equal(labDetectionOf("observed", ["not-seen", "unknown"]), "inconclusive")
    assert.equal(labDetectionOf("observed", []), "inconclusive")
  })
})

describe("a lab check an analyst orders", () => {
  it("searches the lab index for quoted literals, the value and the marker together", async () => {
    const { splunk, result } = await check([count(/whoami\.exe/, 0), count(/./, 3)])
    assert.equal(splunk.seen.length, 4)
    for (const spl of splunk.seen) assert.match(spl, /^search index=lab /, spl)
    assert.ok(splunk.seen[0]?.includes(`"${MARKER}"`) && !splunk.seen[0].includes("x.php"), splunk.seen[0])
    assert.ok(splunk.seen[1]?.includes('"/cgi-bin/x.php"') && splunk.seen[1].includes(`"${MARKER}"`), splunk.seen[1])
    // Seen with the marker: no second search. Not seen with it: looked for once more on its own.
    assert.ok(splunk.seen[3]?.includes('"whoami.exe"') && !splunk.seen[3].includes(MARKER), splunk.seen[3])
    assert.deepEqual([result.telemetry, result.detection], ["observed", "matched"])
    assert.deepEqual(result.evidence.map((entry) => [entry.position, entry.result]), [[undefined, "observed"], [0, "matched"], [2, "not-seen"]])
    assert.equal((result.evidence[2]?.detail["searches"] as unknown[]).length, 2)
  })

  it("tells a value seen without the marker from one not seen", async () => {
    const tied = new RegExp(`x\\.php.*${MARKER}|${MARKER}.*x\\.php`)
    const { result } = await check([count(tied, 0), count(/x\.php/, 9), count(/whoami/, 0), count(/./, 2)])
    assert.deepEqual(result.evidence.map((entry) => entry.result), ["observed", "seen-uncorrelated", "not-seen"])
    assert.equal(result.detection, "inconclusive")
  })

  it("says not matched when the run's telemetry arrived and no value is in the index", async () => {
    const { result } = await check([count(/x\.php|whoami/, 0), count(/./, 5)])
    assert.deepEqual([result.telemetry, result.detection], ["observed", "not-matched"])
  })

  it("leaves detection open when the run's telemetry never arrived", async () => {
    const { result } = await check([count(/./, 0)])
    assert.deepEqual([result.telemetry, result.detection], ["not-observed", "inconclusive"])
  })

  it("reads the run's own period, even where the hunted estate's data lies years away", async () => {
    // The estate's window is where its data is; a lab's events are when the person ran it.
    const later = labCheckWindow(new Date(END + 400 * 86_400_000).toISOString(), new Date(END + 400 * 86_400_000 + 60_000).toISOString())!
    const { splunk, result } = await check([count(/./, 1)], [], later)
    assert.equal(result.telemetry, "observed")
    assert.match(splunk.seen[0] ?? "", new RegExp(`earliest=${Date.parse(later.earliest) / 1000} latest=${Date.parse(later.latest) / 1000}`))
  })

  it("reports a search that failed as unknown, never as not seen", async () => {
    const { result } = await check([{ match: /./, error: "search head unavailable" }])
    assert.deepEqual([result.telemetry, result.detection], ["inconclusive", "inconclusive"])
    assert.deepEqual(result.evidence.map((entry) => entry.result), ["inconclusive", "unknown", "unknown"])
    assert.match(String(result.evidence[0]?.detail["reason"]), /search head unavailable/)
  })
})
