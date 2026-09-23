/**
 * Threat-hunting tools — brief §17 and §18.
 *
 * §17 IS A LIST OF TOOLS THAT MUST NOT EXIST
 *
 *   "No `splunk_search(spl)`, no `run_any_spl(...)`."
 *
 * Every tool below is a TYPED question: its input schema names the thing being
 * asked about, and there is no field anywhere in which arbitrary SPL could be
 * passed. That is the difference between a capability and an escape hatch. A
 * `splunk_search(spl)` tool would make the guard, the budget and the
 * intent-before-SPL ordering optional for any agent that used it, because a
 * caller holding it never needs the others.
 *
 * The one apparent exception is the hunt itself: `run_hunt` takes a THREAT
 * INPUT — an idea, a CVE, a write-up — and the pipeline derives the SPL
 * internally. So the agent supplies intent, never syntax, and every query the
 * hunt runs still passes the guard on the way out (§17's "any SPL executed
 * internally must have passed QueryGuard").
 *
 * §18: permissions. Each tool declares a `splunk-search` resource fact — the
 * generic-core extension added for exactly this — and the operation determines
 * the policy:
 *
 *   metadata   -> ALLOW   (reads no events)
 *   aggregate  -> ALLOW   (counts; bounded rows)
 *   evidence   -> ASK     (raw events; a human decides)
 *
 * `run_hunt` declares the MOST expensive operation it will perform, so the
 * permission prompt describes the hunt's authority rather than one query's. A
 * hunt that could escalate to raw evidence without the caller having approved
 * evidence retrieval would be an approval that understates what it authorises.
 */

import type { AnyToolDescriptor, RegisteredTool, ToolContext } from "../../types/tools.ts"
import type { JsonSchema, JsonValue } from "../../types/json.ts"
import type {
  RequestedPermissionFacts,
  RequestedResourceAccess,
  SplunkSearchOperation,
} from "../../types/permission.ts"
import type { QueryBudget } from "../types/query.ts"
import type { ThreatInput, ThreatInputKind } from "../types/threat.ts"
import type { KnowledgeProvider } from "../knowledge/knowledge-provider.ts"
import type { SplunkProvider } from "../splunk/splunk-provider.ts"
import { HuntOrchestrator, DEFAULT_HUNT_BUDGET } from "../hunt-orchestrator.ts"
import { guardedSearch } from "../splunk/splunk-provider.ts"

export interface ThreatHuntingToolDeps {
  knowledge: KnowledgeProvider
  splunk: SplunkProvider
  budget?: QueryBudget
}

/**
 * Register the threat-hunting tools on a registry.
 *
 * Returns `RegisteredTool[]` rather than mutating a registry, so the wiring is
 * visible at the call site and the tools can be tested without a session.
 */
export function createThreatHuntingTools(
  deps: ThreatHuntingToolDeps,
): RegisteredTool[] {
  const budget = deps.budget ?? DEFAULT_HUNT_BUDGET
  return [
    knowledgeLookup(deps),
    discoverTelemetry(deps),
    profileFields(deps),
    estimateSearch(deps),
    runAggregateSearch(deps),
    runEvidenceSearch(deps),
    getExistingDetection(deps),
    runHunt(deps, budget),
  ]
}

// ── knowledge_lookup (§7) ───────────────────────────────────────────────────

function knowledgeLookup(deps: ThreatHuntingToolDeps): RegisteredTool {
  const descriptor: AnyToolDescriptor = {
    name: "knowledge_lookup",
    description:
      "Look up what the enterprise's own documentation says about its telemetry: indexes, sourcetypes, fields, search guidelines and existing detections. ADVISORY ONLY — it reports what the documents claim, not what the environment currently contains. Use discover_telemetry or profile_fields to confirm.",
    isReadOnly: () => true,
    isConcurrencySafe: () => true,
    isEnabled: () => true,
    inputSchema: {
      type: "object",
      properties: {
        subject: {
          type: "string",
          description: "Sourcetype or data model to look up fields for. Omit for a general catalogue.",
        },
        concepts: {
          type: "array",
          items: { type: "string" },
          description: "Behaviour concepts to narrow the lookup, e.g. 'process creation'.",
        },
      },
      additionalProperties: false,
    },
    validateInput: (input) =>
      isJsonObjectish(input)
        ? { ok: true, value: input }
        : { ok: false, message: "knowledge_lookup expects an object" },
    execute: async (input: JsonValue) => {
      const value = asRecord(input)
      const subject = typeof value["subject"] === "string" ? value["subject"] : undefined
      const concepts = Array.isArray(value["concepts"])
        ? (value["concepts"] as unknown[]).filter((item): item is string => typeof item === "string")
        : []

      const [telemetry, guidelines] = await Promise.all([
        deps.knowledge.lookupTelemetry(concepts),
        deps.knowledge.lookupSearchGuidelines(),
      ])
      const fields = subject === undefined ? [] : await deps.knowledge.lookupFields(subject)

      return {
        kind: "text",
        text: JSON.stringify(
          {
            advisory: true,
            note: "knowledge plane: what the documents claim. Contradicts live evidence at your peril — live wins.",
            sourceId: deps.knowledge.sourceId,
            indexes: telemetry.indexes.map((index) => ({
              name: index.name,
              description: index.description,
              confidence: index.provenance.confidence,
            })),
            sourcetypes: telemetry.sourcetypes.map((sourcetype) => ({
              name: sourcetype.name,
              index: sourcetype.index,
              confidence: sourcetype.provenance.confidence,
            })),
            fields: fields.map((field) => ({
              name: field.name,
              of: field.of,
              confidence: field.provenance.confidence,
            })),
            guidelines: guidelines.map((guideline) => ({
              id: guideline.id,
              kind: guideline.kind,
              statement: guideline.statement,
            })),
          },
          null,
          2,
        ),
      }
    },
  }

  return {
    descriptor,
    permission: {
      deriveFacts: async (): Promise<RequestedPermissionFacts> => ({
        toolName: "knowledge_lookup",
        readOnly: true,
        // No Splunk search at all: it reads the knowledge plane, which is
        // documents. Declaring a splunk-search resource here would overstate it.
        resources: [],
      }),
    },
  }
}

// ── discover_telemetry (§8) ─────────────────────────────────────────────────

function discoverTelemetry(deps: ThreatHuntingToolDeps): RegisteredTool {
  return splunkTool(deps, {
    name: "discover_telemetry",
    description:
      "List the indexes and sourcetypes that CURRENTLY exist in Splunk, with event counts. AUTHORITATIVE — this reads the live environment, unlike knowledge_lookup. Reads no events (metadata operation).",
    operation: "metadata",
    indexes: () => ["*"],
    inputSchema: {
      type: "object",
      properties: {
        index: { type: "string", description: "Narrow sourcetypes to one index." },
      },
      additionalProperties: false,
    },
    run: async (input) => {
      const value = asRecord(input)
      const index = typeof value["index"] === "string" ? value["index"] : undefined
      const [indexes, sourcetypes] = await Promise.all([
        deps.splunk.discoverIndexes(),
        deps.splunk.discoverSourcetypes(index),
      ])
      return {
        live: true,
        indexes: indexes.map((entry) => ({
          name: entry.name,
          eventCount: entry.eventCount,
          overSeconds: entry.overSeconds,
        })),
        sourcetypes: sourcetypes.map((entry) => ({
          name: entry.name,
          index: entry.index,
          eventCount: entry.eventCount,
          lastSeen: entry.lastSeen,
        })),
      }
    },
  })
}

// ── profile_fields (§8, §10) ────────────────────────────────────────────────

function profileFields(deps: ThreatHuntingToolDeps): RegisteredTool {
  return splunkTool(deps, {
    name: "profile_fields",
    description:
      "Report the fields ACTUALLY OBSERVED on a sourcetype, with coverage and sample values. This is the method that verifies a knowledge claim (§10) — coverage below roughly half the events makes a field unusable for grouping even when it exists. Reads no events (metadata operation).",
    operation: "metadata",
    indexes: () => ["*"],
    inputSchema: {
      type: "object",
      properties: {
        sourcetype: { type: "string" },
        index: { type: "string" },
      },
      required: ["sourcetype", "index"],
      additionalProperties: false,
    },
    run: async (input) => {
      const value = asRecord(input)
      const sourcetype = String(value["sourcetype"] ?? "")
      const index = String(value["index"] ?? "")
      const profiles = await deps.splunk.profileFields(sourcetype, index)
      return {
        live: true,
        sourcetype,
        index,
        fields: profiles.map((profile) => ({
          name: profile.name,
          type: profile.type,
          coverage: profile.coverage,
          sampleValues: profile.sampleValues,
          verifiedAt: profile.verifiedAt,
        })),
      }
    },
  })
}

// ── estimate_search (§8) ────────────────────────────────────────────────────

function estimateSearch(deps: ThreatHuntingToolDeps): RegisteredTool {
  return splunkTool(deps, {
    name: "estimate_search",
    description:
      "Estimate the cost of a search WITHOUT running it. Takes structured parameters, not SPL. Use before an expensive stage; an estimate the provider cannot produce reliably must be treated as expensive, not as cheap.",
    operation: "metadata",
    indexes: (input) => stringArray(asRecord(input)["indexes"], ["*"]),
    inputSchema: {
      type: "object",
      properties: {
        indexes: { type: "array", items: { type: "string" } },
        sourcetypes: { type: "array", items: { type: "string" } },
        lookbackSeconds: { type: "number" },
      },
      required: ["indexes"],
      additionalProperties: false,
    },
    run: async (input) => {
      const value = asRecord(input)
      const indexes = stringArray(value["indexes"], [])
      const sourcetypes = stringArray(value["sourcetypes"], [])
      const lookbackSeconds = numberOr(value["lookbackSeconds"], 3600)
      // The estimate is asked of the provider through the SAME guarded shape
      // every other search uses — there is no unguarded path even for costing.
      const spl = `search index=${indexes.join(" OR index=")}${
        sourcetypes.length > 0 ? ` sourcetype=${sourcetypes[0]}` : ""
      } earliest=-${lookbackSeconds}s | stats count`
      const estimate = await deps.splunk.estimateSearch(
        guardedSearch(spl, deps.budget ?? DEFAULT_HUNT_BUDGET, "ALLOW"),
      )
      return {
        estimatedRows: estimate.estimatedRows,
        scannedBytes: estimate.scannedBytes,
        reliable: estimate.reliable,
        note: estimate.reliable
          ? "the provider produced a reliable estimate"
          : "the provider could NOT estimate reliably; treat this as expensive rather than cheap",
      }
    },
  })
}

// ── run_aggregate_search (§13) ──────────────────────────────────────────────

function runAggregateSearch(deps: ThreatHuntingToolDeps): RegisteredTool {
  return splunkTool(deps, {
    name: "run_aggregate_search",
    description:
      "Run a bounded AGGREGATION (counts, distributions, top entities) by naming indexes, sourcetypes and group-by fields structurally. Returns counted rows, never raw events. ALLOWED by default: it reads events but returns few rows.",
    operation: "aggregate",
    indexes: (input) => stringArray(asRecord(input)["indexes"], []),
    inputSchema: {
      type: "object",
      properties: {
        indexes: { type: "array", items: { type: "string" } },
        sourcetypes: { type: "array", items: { type: "string" } },
        groupBy: { type: "array", items: { type: "string" } },
        filters: {
          type: "array",
          items: {
            type: "object",
            properties: { field: { type: "string" }, value: { type: "string" } },
            required: ["field", "value"],
          },
        },
        lookbackSeconds: { type: "number" },
      },
      required: ["indexes", "lookbackSeconds"],
      additionalProperties: false,
    },
    run: async (input) => {
      const value = asRecord(input)
      const indexes = stringArray(value["indexes"], [])
      const sourcetypes = stringArray(value["sourcetypes"], [])
      const groupBy = stringArray(value["groupBy"], [])
      const lookbackSeconds = numberOr(value["lookbackSeconds"], 3600)
      const filters = filterList(value["filters"])

      const terms = indexes.map((index) => `index=${index}`)
      if (sourcetypes.length > 0) terms.push(`sourcetype=${sourcetypes[0]}`)
      for (const filter of filters) terms.push(`${filter.field}="${filter.value.replace(/"/g, '\\"')}"`)
      terms.push(`earliest=-${lookbackSeconds}s`)
      const spl = `search ${terms.join(" ")} | stats count${
        groupBy.length > 0 ? ` by ${groupBy.join(", ")}` : ""
      }`

      const result = await deps.splunk.runAggregateSearch(
        guardedSearch(spl, deps.budget ?? DEFAULT_HUNT_BUDGET, "ALLOW"),
      )
      return {
        totalEvents: result.meta.totalEvents,
        returnedRows: result.meta.returnedRows,
        columns: result.columns,
        rows: result.rows,
      }
    },
  })
}

// ── run_evidence_search (§13, §19) ──────────────────────────────────────────

function runEvidenceSearch(deps: ThreatHuntingToolDeps): RegisteredTool {
  return splunkTool(deps, {
    name: "run_evidence_search",
    description:
      "Retrieve a SMALL, bounded number of raw events for human review. Requires approval: raw events are the most sensitive operation. The count is capped by the budget and the provider clamps regardless, so asking for more than the budget allows does not retrieve more.",
    operation: "evidence",
    indexes: (input) => stringArray(asRecord(input)["indexes"], []),
    inputSchema: {
      type: "object",
      properties: {
        indexes: { type: "array", items: { type: "string" } },
        sourcetypes: { type: "array", items: { type: "string" } },
        filters: {
          type: "array",
          items: {
            type: "object",
            properties: { field: { type: "string" }, value: { type: "string" } },
            required: ["field", "value"],
          },
        },
        lookbackSeconds: { type: "number" },
        maxEvents: { type: "number" },
      },
      required: ["indexes", "lookbackSeconds"],
      additionalProperties: false,
    },
    run: async (input) => {
      const value = asRecord(input)
      const indexes = stringArray(value["indexes"], [])
      const sourcetypes = stringArray(value["sourcetypes"], [])
      const lookbackSeconds = numberOr(value["lookbackSeconds"], 3600)
      const maxEvents = numberOr(value["maxEvents"], 10)
      const filters = filterList(value["filters"])

      const terms = indexes.map((index) => `index=${index}`)
      if (sourcetypes.length > 0) terms.push(`sourcetype=${sourcetypes[0]}`)
      for (const filter of filters) terms.push(`${filter.field}="${filter.value.replace(/"/g, '\\"')}"`)
      terms.push(`earliest=-${lookbackSeconds}s`)
      // The requested count is expressed in the query so the GUARD can see it
      // and refuse an over-budget request, rather than the provider quietly
      // clamping and the caller believing it got everything.
      const spl = `search ${terms.join(" ")} | head ${maxEvents}`

      const result = await deps.splunk.runEvidenceSearch(
        guardedSearch(spl, deps.budget ?? DEFAULT_HUNT_BUDGET, "ALLOW"),
      )
      return {
        totalEvents: result.meta.totalEvents,
        returnedEvents: result.events.length,
        events: result.events,
      }
    },
  })
}

// ── get_existing_detection (§24) ────────────────────────────────────────────

function getExistingDetection(deps: ThreatHuntingToolDeps): RegisteredTool {
  const descriptor: AnyToolDescriptor = {
    name: "get_existing_detection",
    description:
      "Retrieve one existing detection by id, so a proposed new rule can be checked for overlap before it is generated. §24: a hunt must not blindly produce a rule the enterprise already has.",
    isReadOnly: () => true,
    isConcurrencySafe: () => true,
    isEnabled: () => true,
    inputSchema: {
      type: "object",
      properties: { id: { type: "string" } },
      required: ["id"],
      additionalProperties: false,
    },
    validateInput: (input) => {
      if (!isJsonObjectish(input)) {
        return { ok: false, message: "get_existing_detection expects an object" }
      }
      const value = asRecord(input)
      if (typeof value["id"] === "string" && value["id"].length > 0) {
        return { ok: true, value: input }
      }
      return { ok: false, message: "get_existing_detection requires a string `id`" }
    },
    execute: async (input: JsonValue) => {
      const id = String(asRecord(input)["id"] ?? "")
      const detection = await deps.splunk.lookupDetection(id)
      if (detection === undefined) {
        return { kind: "text", text: JSON.stringify({ found: false, id }) }
      }
      return {
        kind: "text",
        text: JSON.stringify(
          {
            found: true,
            id: detection.id,
            name: detection.name,
            description: detection.description,
            indexes: detection.indexes,
            coversTelemetryConcepts: detection.coversTelemetryConcepts,
            falsePositiveNotes: detection.falsePositiveNotes ?? null,
            provenance: detection.provenance.source,
          },
          null,
          2,
        ),
      }
    },
  }

  return {
    descriptor,
    permission: {
      deriveFacts: async (): Promise<RequestedPermissionFacts> => ({
        toolName: "get_existing_detection",
        readOnly: true,
        resources: [
          {
            kind: "splunk-search",
            operation: "metadata",
            indexes: ["*"],
          } satisfies RequestedResourceAccess,
        ],
      }),
    },
  }
}

// ── run_hunt (§25) ──────────────────────────────────────────────────────────

function runHunt(deps: ThreatHuntingToolDeps, budget: QueryBudget): RegisteredTool {
  const descriptor: AnyToolDescriptor = {
    name: "run_hunt",
    description:
      "Run a full threat hunt from a threat input (an idea, a PoC description, a CVE write-up or an existing rule) through interpretation, hypotheses, enterprise knowledge, live telemetry mapping, guarded query planning, evidence reduction and analysis, to a detection candidate. Takes THREAT TEXT — it does not accept SPL. Every query the hunt runs is generated internally and passes the query guard.",
    isReadOnly: () => false,
    isConcurrencySafe: () => false,
    isEnabled: () => true,
    inputSchema: {
      type: "object",
      properties: {
        id: { type: "string" },
        kind: {
          type: "string",
          enum: ["idea", "poc", "cve", "threat-intelligence", "existing-rule"],
        },
        title: { type: "string" },
        text: { type: "string" },
        maxRounds: { type: "number" },
      },
      required: ["id", "kind", "title", "text"],
      additionalProperties: false,
    },
    validateInput: (input) => {
      if (!isJsonObjectish(input)) {
        return { ok: false, message: "run_hunt expects an object" }
      }
      const value = asRecord(input)
      if (typeof value["title"] !== "string" || typeof value["text"] !== "string") {
        return { ok: false, message: "run_hunt requires string `title` and `text`" }
      }
      const kind = value["kind"]
      if (
        kind !== "idea" &&
        kind !== "poc" &&
        kind !== "cve" &&
        kind !== "threat-intelligence" &&
        kind !== "existing-rule"
      ) {
        return { ok: false, message: "run_hunt requires a valid `kind`" }
      }
      return { ok: true, value: input }
    },
    execute: async (input: JsonValue, context: ToolContext) => {
      const value = asRecord(input)
      const threat: ThreatInput = {
        id: String(value["id"] ?? "threat-1"),
        kind: value["kind"] as ThreatInputKind,
        title: String(value["title"] ?? ""),
        text: String(value["text"] ?? ""),
      }
      const orchestrator = new HuntOrchestrator({
        knowledge: deps.knowledge,
        splunk: deps.splunk,
        budget,
        defaultLookbackSeconds: budget.maxLookbackSeconds,
      })
      const result = await orchestrator.run(threat, {
        maxRounds: numberOr(value["maxRounds"], 3),
      })
      void context

      return {
        kind: "text",
        text: JSON.stringify(
          {
            hypothesis: {
              id: result.hypothesis.id,
              statement: result.hypothesis.statement,
              status: result.hypothesis.status,
              alternatives: result.hypothesis.alternativeExplanations.length,
              uncertainty: result.hypothesis.behavior.uncertainty,
            },
            mapping: {
              mapped: result.mapping.mappings.length,
              unmapped: result.mapping.unmappedConcepts.map((entry) => ({
                concept: entry.concept,
                reason: entry.reason,
              })),
              disagreements: result.mapping.disagreements,
            },
            assessment: {
              verdict: result.assessment.verdict,
              reasoning: result.assessment.reasoning,
              confidence: result.assessment.confidence,
            },
            detection: result.detection ?? null,
            trace: result.trace,
          },
          null,
          2,
        ),
      }
    },
  }

  return {
    descriptor,
    permission: {
      deriveFacts: async (input): Promise<RequestedPermissionFacts> => {
        const value = asRecord(input)
        // The hunt's authority is the MOST expensive operation it may perform,
        // declared up front: it may reach raw evidence, so the approval covers
        // evidence rather than being granted for an aggregation and then used
        // for raw retrieval.
        const indexes = Array.isArray(value["indexes"])
          ? stringArray(value["indexes"], ["*"])
          : ["*"]
        return {
          toolName: "run_hunt",
          readOnly: false,
          resources: [
            {
              kind: "splunk-search",
              operation: "evidence",
              indexes,
              lookbackSeconds: budget.maxLookbackSeconds,
              maxRawEvents: budget.maxRawEvents,
              maxResultRows: budget.maxResultRows,
            },
          ],
          scope: `hunt:${String(value["kind"] ?? "unknown")}`,
        }
      },
      permissionHint: () => ({
        requiresPermission: true,
        reason:
          "a hunt may retrieve raw evidence; the budget bounds it but the operation still requires approval",
        scope: "threat-hunting:hunt",
      }),
    },
  }
}

// ── shared plumbing ─────────────────────────────────────────────────────────

interface SplunkToolSpec {
  name: string
  description: string
  operation: SplunkSearchOperation
  indexes: (input: JsonValue) => string[]
  inputSchema: JsonSchema
  run: (input: JsonValue) => Promise<unknown>
}

/**
 * A tool whose permission facts are a `splunk-search` resource.
 *
 * The operation is declared by the tool, and `indexes` is read from the TOOL
 * INPUT rather than from a static list — so a query against `*` is declared as
 * `*`, and policy sees what the caller actually asked for.
 */
function splunkTool(deps: ThreatHuntingToolDeps, spec: SplunkToolSpec): RegisteredTool {
  const descriptor: AnyToolDescriptor = {
    name: spec.name,
    description: spec.description,
    isReadOnly: () => spec.operation !== "evidence",
    isConcurrencySafe: () => spec.operation === "metadata",
    isEnabled: () => true,
    inputSchema: spec.inputSchema,
    validateInput: (input) =>
      isJsonObjectish(input)
        ? { ok: true, value: input }
        : { ok: false, message: `${spec.name} expects an object` },
    execute: async (input: JsonValue) => ({
      kind: "text",
      text: JSON.stringify(await spec.run(input), null, 2),
    }),
  }

  return {
    descriptor,
    permission: {
      deriveFacts: async (input): Promise<RequestedPermissionFacts> => {
        const value = asRecord(input)
        const indexes = spec.indexes(input)
        const lookback = numberOr(value["lookbackSeconds"], budgetOr(deps).maxLookbackSeconds)
        return {
          toolName: spec.name,
          readOnly: spec.operation !== "evidence",
          resources: [
            {
              kind: "splunk-search",
              operation: spec.operation,
              indexes: indexes.length > 0 ? indexes : ["*"],
              lookbackSeconds: lookback,
              ...(spec.operation === "evidence"
                ? { maxRawEvents: numberOr(value["maxEvents"], budgetOr(deps).maxRawEvents) }
                : {}),
              ...(typeof value["groupBy"] === "object"
                ? { maxResultRows: budgetOr(deps).maxResultRows }
                : {}),
            } satisfies RequestedResourceAccess,
          ],
        }
      },
    },
  }
}

function budgetOr(deps: ThreatHuntingToolDeps): QueryBudget {
  return deps.budget ?? DEFAULT_HUNT_BUDGET
}

/** Narrowing helper: the descriptor's `validateInput` receives `unknown`. */
function isJsonObjectish(input: unknown): input is { [key: string]: JsonValue } {
  return input !== null && typeof input === "object" && !Array.isArray(input)
}

function asRecord(input: JsonValue): Record<string, JsonValue> {
  if (input !== null && typeof input === "object" && !Array.isArray(input)) {
    return input as Record<string, JsonValue>
  }
  return {}
}

function stringArray(value: JsonValue | undefined, fallback: string[]): string[] {
  if (!Array.isArray(value)) return fallback
  return value.filter((item): item is string => typeof item === "string")
}

function numberOr(value: JsonValue | undefined, fallback: number): number {
  return typeof value === "number" && Number.isFinite(value) ? value : fallback
}

function filterList(value: JsonValue | undefined): { field: string; value: string }[] {
  if (!Array.isArray(value)) return []
  return value.flatMap((item) => {
    const record = asRecord(item)
    const field = record["field"]
    const filterValue = record["value"]
    if (typeof field !== "string" || typeof filterValue !== "string") return []
    return [{ field, value: filterValue }]
  })
}
