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
 * THE SAME RULE APPLIES TO THE THREE SEARCH TOOLS, and it is enforced here
 * rather than assumed. `estimate_search`, `run_aggregate_search` and
 * `run_evidence_search` compose SPL from their typed inputs, and each hands it
 * to `admitSearch()` — which calls `QueryGuard.evaluate` and refuses on `DENY`
 * before a `GuardedSearch` exists. This file previously passed the literal
 * `"ALLOW"` at all three sites without consulting the guard at all, which is
 * what GUARD-01 in docs/BACKLOG.md records; the comments claiming otherwise
 * were the reason it went unnoticed. `admitSearch` is now the only place in
 * this file that calls `guardedSearch`, and a test asserts that.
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
import type {
  GuardDecision,
  QueryBudget,
  QueryIntent,
  SPLCandidate,
  SearchStage,
} from "../types/query.ts"
import type { ThreatInput, ThreatInputKind } from "../types/threat.ts"
import type { SplunkEnvironmentProfile } from "../types/telemetry.ts"
import type { KnowledgeProvider } from "../knowledge/knowledge-provider.ts"
import type { GuardedSearch, SplunkProvider } from "../splunk/splunk-provider.ts"
import { HuntOrchestrator, DEFAULT_HUNT_BUDGET } from "../hunt-orchestrator.ts"
import { guardedSearch } from "../splunk/splunk-provider.ts"
import { QueryGuard } from "../planning/query-guard.ts"
import { isRefusal, renderWindow, windowForIntent } from "../planning/search-window.ts"
import type { SearchWindow } from "../planning/search-window.ts"
import {
  isBareFieldIdentifier,
  isSafeIndexOrSourcetype,
} from "../planning/spl-text.ts"
import { userFact } from "../types/provenance.ts"

export interface ThreatHuntingToolDeps {
  knowledge: KnowledgeProvider
  splunk: SplunkProvider
  budget?: QueryBudget
  /**
   * The environment the guard judges a composed query against.
   *
   * Optional, and its absence is not a claim: `emptyEnvironment()` below is the
   * "nothing is known" profile, which asserts no index exists and no guideline
   * applies. A caller that has profiled the estate should pass the real one.
   */
  environment?: SplunkEnvironmentProfile
  /** Injected for tests. Stateless, so a default instance is safe. */
  guard?: QueryGuard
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
      // `"*"` is the documented "all" value for discovery; the provider filters
      // it through the allowlist rather than interpolating it into SPL, so only
      // a concrete name has to be a bare identifier here.
      if (index !== undefined && index !== "*") {
        requireIndexNames("discover_telemetry", [index])
      }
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
      // This path does NOT go through `admitSearch`, so these checks are the
      // only layer between the input and the transport's `tstats`.
      requireIndexNames("profile_fields", [sourcetype, index])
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
      const indexes = requireIndexes("estimate_search", stringArray(value["indexes"], []))
      const sourcetypes = requireIndexNames(
        "estimate_search",
        stringArray(value["sourcetypes"], []),
      )
      const lookbackSeconds = numberOr(value["lookbackSeconds"], 3600)
      const spl = `search index=${indexes.join(" OR index=")}${
        sourcetypes.length > 0 ? ` sourcetype=${sourcetypes[0]}` : ""
      } | stats count`
      // Costing is not exempt from admission: an estimate is asked of the
      // provider through the same guarded shape every other search uses, and a
      // query the guard refuses is refused here too.
      const estimate = await deps.splunk.estimateSearch(
        admitSearch(deps, {
          tool: "estimate_search",
          operation: "metadata",
          spl,
          indexes,
          sourcetypes,
          lookbackSeconds,
        }),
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
      const indexes = requireIndexes("run_aggregate_search", stringArray(value["indexes"], []))
      const sourcetypes = requireIndexNames(
        "run_aggregate_search",
        stringArray(value["sourcetypes"], []),
      )
      const groupBy = requireFieldIdentifiers(
        "run_aggregate_search",
        stringArray(value["groupBy"], []),
      )
      const lookbackSeconds = numberOr(value["lookbackSeconds"], 3600)
      const filters = filterList(value["filters"])
      requireFilterIdentifiers("run_aggregate_search", filters)

      const terms = indexes.map((index) => `index=${index}`)
      if (sourcetypes.length > 0) terms.push(`sourcetype=${sourcetypes[0]}`)
      for (const filter of filters) terms.push(`${filter.field}="${filter.value.replace(/"/g, '\\"')}"`)
      const spl = `search ${terms.join(" ")} | stats count${
        groupBy.length > 0 ? ` by ${groupBy.join(", ")}` : ""
      }`

      const result = await deps.splunk.runAggregateSearch(
        admitSearch(deps, {
          tool: "run_aggregate_search",
          operation: "aggregate",
          spl,
          indexes,
          sourcetypes,
          lookbackSeconds,
          groupBy,
        }),
      )
      return {
        totalEvents: result.meta.totalEvents,
        returnedRows: result.meta.returnedRows,
        // TW-08: `outcome` is returned, not just counted. Without it a caller —
        // and this tool's caller is a model — reads `totalEvents: 0` and cannot
        // tell a search that FAILED from an estate that was quiet, which is the
        // substitution the six-value vocabulary exists to make impossible. The
        // two counts above are numbers; this is the sentence about the run that
        // says what they are numbers OF.
        outcome: result.meta.outcome,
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
      const indexes = requireIndexes("run_evidence_search", stringArray(value["indexes"], []))
      const sourcetypes = requireIndexNames(
        "run_evidence_search",
        stringArray(value["sourcetypes"], []),
      )
      const lookbackSeconds = numberOr(value["lookbackSeconds"], 3600)
      const maxEvents = numberOr(value["maxEvents"], 10)
      const filters = filterList(value["filters"])
      requireFilterIdentifiers("run_evidence_search", filters)

      const terms = indexes.map((index) => `index=${index}`)
      if (sourcetypes.length > 0) terms.push(`sourcetype=${sourcetypes[0]}`)
      for (const filter of filters) terms.push(`${filter.field}="${filter.value.replace(/"/g, '\\"')}"`)
      // The requested count is expressed in the query so the GUARD can see it
      // and refuse an over-budget request, rather than the provider quietly
      // clamping and the caller believing it got everything. That is true now:
      // `admitSearch` evaluates the guard over exactly this SPL, and a request
      // above `maxRawEvents` is refused while one above `maxEvidenceSamples` is
      // rewritten down to the cap before it runs.
      const spl = `search ${terms.join(" ")} | head ${maxEvents}`

      const result = await deps.splunk.runEvidenceSearch(
        admitSearch(deps, {
          tool: "run_evidence_search",
          operation: "evidence",
          spl,
          indexes,
          sourcetypes,
          lookbackSeconds,
        }),
      )
      return {
        totalEvents: result.meta.totalEvents,
        returnedEvents: result.events.length,
        // See `run_aggregate_search`: the run's own outcome travels with the
        // events. An empty `events` array means "the estate was quiet" only when
        // this reads `no-data`; `search-failed` and `unknown` mean the retrieval
        // did not happen or could not be accounted for, and a model that reads
        // either as an absence is making the §28 substitution.
        outcome: result.meta.outcome,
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

// ── query admission ─────────────────────────────────────────────────────────

/**
 * The guard is stateless, so one instance serves every call. Injectable through
 * `deps.guard` for tests that want to observe the evaluation.
 */
const DEFAULT_GUARD = new QueryGuard()

/**
 * The profile composed queries are judged against when the caller supplies none.
 *
 * It asserts nothing — no index exists, no sourcetype exists, no guideline
 * applies — and that is the honest reading rather than a convenient one. The
 * same choice `HttpSplunkMCPTransport` makes, for the same reason. The guard's
 * checks that matter here (index scope, time bound, expensive commands,
 * raw-event volume) read the QUERY rather than the environment, so an empty
 * profile cannot make a bad query look good; it can only fail to add a
 * guideline-specific message.
 */
function emptyEnvironment(): SplunkEnvironmentProfile {
  return {
    indexes: [],
    sourcetypes: [],
    fields: [],
    dataModels: [],
    guidelines: [],
    disagreements: [],
    // Epoch, not "now": this profile was never verified, and saying so is the
    // point. Nothing in the guard reads it.
    lastVerifiedAt: new Date(0).toISOString(),
  }
}

/** The stage a tool's operation is judged at, so the guard's row and raw checks apply. */
function stageFor(operation: SplunkSearchOperation): SearchStage {
  switch (operation) {
    case "metadata":
      return "DISCOVERY"
    case "aggregate":
      return "AGGREGATION"
    case "evidence":
      return "EVIDENCE"
  }
}

/**
 * A query the guard refused.
 *
 * Thrown rather than returned as a payload: a refusal must not be mistakable for
 * a result with no rows. `ToolRuntime` synthesizes an `isError` result from a
 * thrown tool, which is the signal a refusal deserves — the same shape
 * `HuntOrchestrator.execute` produces when it throws on `DENY`.
 */
export class GuardedQueryRefused extends Error {
  readonly toolName: string
  readonly codes: readonly string[]

  constructor(toolName: string, decision: GuardDecision) {
    const codes = decision.reasons.map((reason) => reason.code)
    super(
      `refusing to run \`${toolName}\`: QueryGuard denied the query ` +
        `(${codes.join(", ") || "no reason given"}). ` +
        decision.reasons.map((reason) => `${reason.code}: ${reason.message}`).join("; "),
    )
    this.name = "GuardedQueryRefused"
    this.toolName = toolName
    this.codes = codes
  }
}

/**
 * An index is required, and an empty list is refused here rather than composed.
 *
 * `stringArray(value["indexes"], [])` turns a missing or empty `indexes` into
 * `[]`, and `[].join(" OR index=")` is `""` — so the query would read
 * `search index= | stats count`, which names no index and therefore searches
 * every readable one. The guard's `all-indexes-not-allowed` check does not catch
 * it: the term is present, merely empty. So it is refused before a query exists.
 */
function requireIndexes(toolName: string, indexes: readonly string[]): readonly string[] {
  if (indexes.length === 0) {
    throw new Error(
      `\`${toolName}\` requires at least one index: a query with no index term searches every ` +
        `readable index, which is the operation this surface exists to prevent`,
    )
  }
  return indexes
}

function requireFieldIdentifiers(tool: string, values: readonly string[]): string[] {
  return values.map((value) => {
    if (!isBareFieldIdentifier(value)) {
      throw new Error(
        `refusing \`${tool}\`: "${value}" is not a bare field identifier. ` +
          `An identifier cannot contain whitespace, "|", "=", quotes or backticks.`,
      )
    }
    return value
  })
}

function requireIndexNames(tool: string, values: readonly string[]): string[] {
  return values.map((value) => {
    if (!isSafeIndexOrSourcetype(value)) {
      throw new Error(
        `refusing \`${tool}\`: "${value}" is not a bare index/sourcetype name. ` +
          `An identifier cannot contain whitespace, "|", "=", quotes or backticks.`,
      )
    }
    return value
  })
}

function requireFilterIdentifiers(
  tool: string,
  filters: readonly { field: string; value: string }[],
): void {
  for (const filter of filters) {
    if (!isBareFieldIdentifier(filter.field)) {
      throw new Error(
        `refusing \`${tool}\`: filter field "${filter.field}" is not a bare field identifier. ` +
          `An identifier cannot contain whitespace, "|", "=", quotes or backticks.`,
      )
    }
  }
}

/**
 * Insert the resolved window into the search clause, before the first pipe that
 * is NOT inside a quoted value.
 *
 * A naive `indexOf("|")` is wrong here: a filter value may contain a pipe
 * (`field="a|b"` is data, not a command), and inserting the window there would
 * split the value and change the query.
 */
function firstPipeOutsideQuotes(spl: string): number {
  let quote: string | undefined
  for (let i = 0; i < spl.length; i += 1) {
    const ch = spl[i]
    if (quote !== undefined) {
      if (ch === "\\") {
        i += 1
        continue
      }
      if (ch === quote) quote = undefined
      continue
    }
    if (ch === "'" || ch === '"') {
      quote = ch
      continue
    }
    if (ch === "|") return i
  }
  return -1
}

function withWindow(spl: string, window: SearchWindow): string {
  const rendered = renderWindow(window)
  const pipe = firstPipeOutsideQuotes(spl)
  if (pipe === -1) return `${spl} ${rendered}`
  const head = spl.slice(0, pipe).trimEnd()
  const tail = spl.slice(pipe)
  return `${head} ${rendered} ${tail}`
}

/**
 * Admit a composed query through the EXISTING guard, then mint the guarded shape.
 *
 * **This is the only place in this file that calls `guardedSearch`**, and a test
 * asserts that by scanning the source. The pattern is the orchestrator's
 * `execute`: evaluate, throw on `DENY`, and run the guard's rewrite when there is
 * one.
 *
 * It is deliberately not a second admission boundary. It is `QueryGuard.evaluate`
 * — the same instance type, the same reasons, the same `DENY` semantics — called
 * by the code that composed the query, so the query is admitted by the
 * repository's rule rather than by this file's good intentions.
 */
function admitSearch(
  deps: ThreatHuntingToolDeps,
  request: {
    tool: string
    operation: SplunkSearchOperation
    spl: string
    indexes: readonly string[]
    sourcetypes: readonly string[]
    lookbackSeconds: number
    groupBy?: readonly string[]
  },
): GuardedSearch {
  const budget = budgetOr(deps)
  const id = `tool-${request.tool}`
  // TW-01: the window is resolved BEFORE the guard sees the candidate, because
  // the guard checks the SPL's own time terms against it. Resolving it here also
  // means the model-facing tool path cannot state a 30-day reach and have the
  // pipeline silently agree — `clampLookbackSeconds` reduces it first, so the
  // request the operator sees and the window that runs are the same window.
  const window = windowForIntent(
    { timeRangeSeconds: request.lookbackSeconds },
    deps.environment ?? emptyEnvironment(),
    budget,
  )
  // Refused as its own error rather than as a `GuardedQueryRefused`: no guard
  // ran here. Manufacturing a `GuardDecision` to reuse that type would put a
  // decision nobody made into an error a reader would take as the guard's.
  if (isRefusal(window)) {
    throw new Error(
      `refusing to run \`${request.tool}\`: its time bound cannot be resolved ` +
        `(${window.refusal}). §16 denies an unbounded search.`,
    )
  }
  const spl = withWindow(request.spl, window)
  const candidate: SPLCandidate = {
    id,
    intentId: id,
    spl,
    window,
    appliedGuidelines: [],
    usesDataModel: false,
    rationale: [],
  }
  // A tool call has neither a hypothesis nor a telemetry concept, and
  // `QueryIntent` requires both. The guard reads `stage` and nothing else, so
  // the placeholders are named rather than dressed up — the same wart the
  // baseline engine records for `hypothesisId`.
  const fields = request.groupBy ?? []
  const intent: QueryIntent = {
    id,
    hypothesisId: `tool:${request.tool}`,
    purpose: `the ${request.tool} tool's ${request.operation} search`,
    concept: `tool:${request.tool}`,
    stage: stageFor(request.operation),
    indexes: request.indexes,
    ...(request.sourcetypes.length > 0 ? { sourcetypes: request.sourcetypes } : {}),
    timeRangeSeconds: request.lookbackSeconds,
    window,
    groupBy: fields,
    // The guard reads neither `groupBy` nor `requiredFields`; they are carried so
    // the intent is not a lie about what the query reads, not because the guard
    // consults them.
    requiredFields: fields,
    provenance: userFact(`tool:${request.tool}`),
  }

  const decision = (deps.guard ?? DEFAULT_GUARD).evaluate(
    candidate,
    intent,
    budget,
    deps.environment ?? emptyEnvironment(),
  )
  if (decision.status === "DENY") throw new GuardedQueryRefused(request.tool, decision)

  return guardedSearch(decision.rewrittenSpl ?? spl, budget, decision, window)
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
