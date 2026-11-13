/**
 * A neutral web estate for tests: one index, one HTTP sourcetype, six fields.
 *
 * It names no real product or dataset. The field names are ones the telemetry
 * mapper resolves by role (`src_ip` is the request source, `uri_path` the
 * request, and so on), so a hunt about HTTP behaviour maps onto it without any
 * special case.
 *
 * Pair it with `ScriptedSplunkProvider`: this file says what the estate looks
 * like, the test's script says what each search returns.
 */

import { StaticKnowledgeProvider } from "../../src/threat-hunting/knowledge/static-knowledge-provider.ts"
import { knowledge } from "../../src/threat-hunting/types/provenance.ts"
import type { ThreatInput } from "../../src/threat-hunting/types/threat.ts"
import type { ScriptedEstate } from "./scripted-splunk-provider.ts"

export const WEB_INDEX = "web"
export const WEB_SOURCETYPE = "web:access"
export const WEB_FIELDS = ["src_ip", "dest_ip", "uri_path", "method", "user_agent", "site"] as const

/** The estate holds four weeks of data; one search window covers one week. */
export const WEB_ESTATE_WINDOW = {
  earliest: "2026-08-01T00:00:00.000Z",
  latest: "2026-08-29T00:00:00.000Z",
} as const

/** A clock fixed at the estate's newest event, so windows are deterministic. */
export const WEB_NOW = (): Date => new Date(WEB_ESTATE_WINDOW.latest)

/** A brief that claims both volume and breadth, with no dataset name in it. */
export const WEB_SCAN_THREAT: ThreatInput = {
  id: "web-scan",
  kind: "threat-intelligence",
  title: "High-volume vulnerability scanning against public web applications",
  text:
    "Hunt HTTP telemetry for external source addresses generating abnormally high request volume, " +
    "broad URI coverage, scanner-like user agents or repeated requests to administrative paths.",
}

/** The id `HypothesisBuilder` gives the seeded hypothesis for `WEB_SCAN_THREAT`. */
export const WEB_SCAN_HYPOTHESIS_ID = "hypothesis-behavior-web-scan"

export function webEstate(): ScriptedEstate {
  return {
    indexes: [{ name: WEB_INDEX, eventCount: 40_000, overSeconds: 28 * 24 * 60 * 60 }],
    sourcetypes: [
      { name: WEB_SOURCETYPE, index: WEB_INDEX, eventCount: 40_000, lastSeen: WEB_ESTATE_WINDOW.latest },
    ],
    fields: WEB_FIELDS.map((name) => ({
      name,
      type: "string",
      coverage: 1,
      sampleValues: ["observed"],
      sourcetype: WEB_SOURCETYPE,
      verifiedAt: WEB_ESTATE_WINDOW.latest,
    })),
    estateWindow: WEB_ESTATE_WINDOW,
  }
}

/** The web estate, with samples that show which two of its fields hold addresses: an address rule labels only there. */
export function webEstateWithAddresses(): ScriptedEstate {
  const base = webEstate()
  return { ...base, fields: base.fields.map((field) => (field.name === "src_ip" || field.name === "dest_ip" ? { ...field, sampleValues: ["10.0.0.5", "203.0.113.7", "-"] } : field)) }
}

export function webKnowledge(): StaticKnowledgeProvider {
  const provenance = (coordinate: string) =>
    knowledge(`web-estate-pack#${coordinate}`, 0.9, WEB_ESTATE_WINDOW.latest)
  return new StaticKnowledgeProvider({
    sourceId: "web-estate-pack",
    indexes: [{ name: WEB_INDEX, description: "Web access logs.", provenance: provenance("index") }],
    sourcetypes: [
      {
        name: WEB_SOURCETYPE,
        index: WEB_INDEX,
        description: "HTTP request records.",
        coversConcepts: ["http request"],
        provenance: provenance("sourcetype"),
      },
    ],
    fields: WEB_FIELDS.map((name) => ({
      name,
      of: WEB_SOURCETYPE,
      type: "string",
      provenance: provenance(`field.${name}`),
    })),
    existingDetections: [],
    existingDetectionsKnown: true,
  })
}
