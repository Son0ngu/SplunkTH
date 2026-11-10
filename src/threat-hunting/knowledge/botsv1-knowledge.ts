/**
 * The BOTSv1 lab's knowledge pack.
 *
 * WHAT THIS IS
 *
 * A reviewed statement of the layout of `botsv1` — which sourcetypes carry
 * which concepts and what the field dictionary calls them — so the mapper can
 * select `WinEventLog` for process creation instead of guessing from a
 * synthetic candidate list. It is a LAB PACK, not a default: a different estate
 * must supply its own.
 *
 * WHAT IT DELIBERATELY DOES NOT CLAIM
 *
 * `existingDetectionsKnown: false`. The saved searches on the host were not
 * collected, so the overlap is UNKNOWN. Returning an empty list would be the
 * positive finding "nothing detects this", which nobody established.
 *
 * `process creation` is carried by `WinEventLog` (4688 events, with
 * `new_process_name` as the basename) and by `XmlWinEventLog` (Sysmon). The
 * mapper prefers whichever it can resolve; the live profile decides coverage.
 */

import type { StaticKnowledgeConfig } from "./static-knowledge-provider.ts"
import { knowledge } from "../types/provenance.ts"

const SOURCE = "botsv1-lab-pack"
const REVIEWED_AT = "2026-11-09T00:00:00.000Z"
const provenance = (coordinate: string, confidence = 0.8) =>
  knowledge(`${SOURCE}#${coordinate}`, confidence, REVIEWED_AT)

export const BOTSV1_KNOWLEDGE: StaticKnowledgeConfig = {
  sourceId: SOURCE,
  indexes: [
    {
      name: "botsv1",
      description: "BOTSv1 — Boss of the SOC v1, August 2016.",
      provenance: provenance("index.botsv1", 0.95),
    },
  ],
  sourcetypes: [
    {
      name: "WinEventLog",
      index: "botsv1",
      description: "Windows Event Log (Security, System, Application); the channel is in `source`.",
      coversConcepts: ["process creation", "authentication", "account modification", "credential access"],
      provenance: provenance("sourcetype.WinEventLog", 0.9),
    },
    {
      name: "XmlWinEventLog",
      index: "botsv1",
      description: "XML Windows Event Log (Sysmon); the channel is in `source`.",
      coversConcepts: [
        "process creation",
        "credential access",
        "network connection",
      ],
      provenance: provenance("sourcetype.XmlWinEventLog", 0.85),
    },
    {
      name: "stream:tcp",
      index: "botsv1",
      description: "TCP stream records.",
      coversConcepts: ["network connection"],
      provenance: provenance("sourcetype.stream:tcp", 0.9),
    },
    {
      name: "stream:http",
      index: "botsv1",
      description: "HTTP request records.",
      coversConcepts: ["network connection", "payload download"],
      provenance: provenance("sourcetype.stream:http", 0.85),
    },
    {
      name: "stream:dns",
      index: "botsv1",
      description: "DNS query records.",
      coversConcepts: ["network connection"],
      provenance: provenance("sourcetype.stream:dns", 0.85),
    },
    {
      name: "suricata",
      index: "botsv1",
      description: "Suricata IDS events, including extracted file metadata.",
      coversConcepts: ["network connection", "payload download", "file creation"],
      provenance: provenance("sourcetype.suricata", 0.8),
    },
  ],
  fields: [
    // Windows process creation (4688). `new_process_name` is the basename and
    // is the field a rule's actor can match exactly; `New_Process_Name` is the
    // full path. Both are listed because the estate carries both.
    field("WinEventLog", "new_process_name", "string", 0.9),
    field("WinEventLog", "New_Process_Name", "string", 0.85),
    field("WinEventLog", "Process_Command_Line", "string", 0.9),
    field("WinEventLog", "ComputerName", "string", 0.95),
    field("WinEventLog", "Account_Name", "string", 0.9),
    field("WinEventLog", "parent_process_name", "string", 0.8),
    field("WinEventLog", "EventCode", "number", 0.95),
    field("WinEventLog", "Creator_Process_Name", "string", 0.7),

    // Sysmon (XmlWinEventLog).
    field("XmlWinEventLog", "Image", "string", 0.9),
    field("XmlWinEventLog", "CommandLine", "string", 0.9),
    field("XmlWinEventLog", "Computer", "string", 0.9),
    field("XmlWinEventLog", "User", "string", 0.85),
    field("XmlWinEventLog", "EventCode", "number", 0.9),
    field("XmlWinEventLog", "DestinationHostname", "string", 0.8),
    field("XmlWinEventLog", "DestinationIp", "string", 0.85),
    field("XmlWinEventLog", "SourceHostname", "string", 0.8),
    field("XmlWinEventLog", "SourceIp", "string", 0.85),

    // Suricata's extracted-file fields. `filename` is populated in samples even
    // where the coverage count is thin; the analyzer's file surface reads the
    // value, and the mapper records the thin coverage as a mismatch rather than
    // hiding the field.
    field("suricata", "filename", "string", 0.5),
    field("suricata", "fileinfo.filename", "string", 0.4),
    field("suricata", "host", "string", 0.9),
  ],
  dataModels: [],
  guidelines: [
    {
      id: "botsv1-scope-index",
      kind: "scope-index-explicitly",
      statement: "Name `index=botsv1` explicitly; the estate has internal indexes beside it.",
      provenance: provenance("guideline.scope-index", 0.9),
    },
  ],
  existingDetections: [],
  existingDetectionsKnown: false,
}

function field(
  of: string,
  name: string,
  type: string,
  confidence: number,
): StaticKnowledgeConfig["fields"][number] {
  return {
    name,
    of,
    type,
    provenance: provenance(`field.${of}.${name}`, confidence),
  }
}
