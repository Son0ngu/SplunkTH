/**
 * `SplOptimizer` — brief §14.
 *
 * Consumes a `QueryIntent` and produces the SPL that asks it, shaped by the
 * enterprise's own house rules.
 *
 * §14's headline constraint is a negative one:
 *
 *   "Do NOT blindly rewrite every query to tstats."
 *
 * That is worth unpacking, because "use the accelerated data model" is the
 * advice every Splunk performance guide gives and it is usually right. It is
 * wrong here for three reasons, and the optimizer encodes all three:
 *
 *   1. `tstats` requires a data model that is BOTH known and accelerated.
 *      Accelerating a model is an administrative act with a rebuild cost, and in
 *      most enterprises most models are not accelerated. A rewrite to `tstats`
 *      against an unaccelerated model does not error — it falls back to raw
 *      search while LOOKING like an optimization, so the query gets slower and
 *      the reason becomes invisible.
 *   2. A data model only carries the fields it was designed with. Rewriting a
 *      query that needs `process_command_line` to a model that does not expose
 *      it silently changes the answer.
 *   3. The model may not cover the index the intent selected.
 *
 * So `tstats` is chosen only when the model is known, accelerated, exposes every
 * field the intent needs, and corresponds to the intent's concept — and the
 * rationale records which check admitted it.
 *
 * The second constraint is that the optimizer operates on the INTENT, not on
 * prior SPL. There is no path by which a hint or a previous query's text becomes
 * the new query's text, so §12's ordering cannot be short-circuited.
 */

import type { TelemetryMapping, SplunkEnvironmentProfile, SearchGuideline } from "../types/telemetry.ts"
import { isRankingColumn, POPULATION_MEDIAN, populationMedianColumn, POPULATION_SIZE, POPULATION_TOTAL, type QueryIntent, type SPLCandidate, type SearchWindow } from "../types/query.ts"
import type { ReconciledEnvironment } from "../reconciliation/types.ts"
import {
  MAX_SEARCH_WINDOW_SECONDS,
  isRefusal,
  renderWindow,
  windowForIntent,
  type CostBound,
} from "./search-window.ts"

/**
 * The bound a GENERATED window is clamped to: the ceiling, alone.
 *
 * The optimizer holds no `QueryBudget` — the budget belongs to whoever executes
 * — so it cannot apply the operator's cost limit here. That is deliberate rather
 * than convenient: the ceiling is a POLICY (no window may exceed 7 days, whatever
 * anyone asked) and the budget is a COST instruction, and the guard is where an
 * over-budget window is refused. Clamping to the ceiling here means the pipeline
 * never even states a window the hard limit forbids.
 */
const CEILING_ONLY: CostBound = { maxLookbackSeconds: MAX_SEARCH_WINDOW_SECONDS }

/** §14: concepts for which a `tstats`-capable data model may be considered. */
const TSTATS_ELIGIBLE_CONCEPTS: readonly string[] = [
  "process creation",
  "file creation",
]

export interface SplOptimizerOptions {
  /**
   * Disable the `tstats` path entirely. Exists so a test can prove that the
   * data-model decision is a real branch rather than a coincidence of the
   * synthetic environment (§26 E/F).
   */
  allowDataModels?: boolean
  /**
   * Upper bound on the raw-event preview a raw CANDIDATE/EVIDENCE query asks
   * for. Passed in from the RUNNING BUDGET rather than fixed here, because the
   * optimizer does not own the limit: a hard-coded preview larger than the
   * budget makes every evidence query a guard denial, so the hunt can never
   * reach the evidence stage at all. The default is a preview-only figure for
   * callers with no budget in hand; the guard still enforces the real cap.
   */
  rawEventPreview?: number
}

export class SplOptimizer {
  #allowDataModels: boolean
  #rawEventPreview: number

  constructor(options: SplOptimizerOptions = {}) {
    this.#allowDataModels = options.allowDataModels ?? true
    this.#rawEventPreview = options.rawEventPreview ?? RAW_EVENT_PREVIEW
  }

  /**
   * §14: intent + mapping + guidelines -> candidate SPL.
   *
   * `mapping` is required and is the mapping whose concept matches the intent —
   * the optimizer never invents an index or a field, because both are enterprise
   * facts that only the mapper has verified.
   */
  optimize(
    intent: QueryIntent,
    mapping: TelemetryMapping,
    environment: SplunkEnvironmentProfile,
    reconciled?: ReconciledEnvironment,
  ): SPLCandidate {
    const rationale: string[] = []
    const applied: string[] = []

    const guideline = (kind: SearchGuideline["kind"]): SearchGuideline | undefined =>
      environment.guidelines.find((candidate) => candidate.kind === kind)

    if (mapping.index.length === 0 || mapping.index === "*") {
      throw new Error(
        `refusing to optimize intent ${intent.id}: mapping ${mapping.id} has no concrete index`,
      )
    }

    // ── time bound, RESOLVED TO TWO INSTANTS (TW-01) ────────────────────────
    //
    // This used to read `intent.timeRangeSeconds` and write `earliest=-<n>s`,
    // which is a REACH with no anchor: Splunk resolves a relative term against
    // its own clock, so the interval that ran was [now-n, now) and nothing in
    // the record said which two instants those were. Against BOTSv1 that is the
    // whole failure — `now` is 2026, the estate ends in 2016, and every search
    // returned nothing while reporting success.
    //
    // The window is resolved HERE, once, against the environment, and it is
    // carried on the candidate. Everything downstream — the guard's consistency
    // check, the executed SPL, the recorded metadata, the transport's job
    // parameters — reads that one value, so they cannot disagree.
    //
    // The bound is the CEILING, not a budget: the optimizer holds no budget, and
    // the budget's own limit is the guard's to enforce as a DENY. Clamping here
    // is generation, not rewrite — the repository's 30-day default is its stated
    // intent about how much history is worth hunting, and this is where that
    // intent becomes a window the pipeline can actually run.
    const window = windowForIntent(intent, environment, CEILING_ONLY)
    if (isRefusal(window)) {
      throw new Error(
        `refusing to optimize intent ${intent.id}: its time bound cannot be resolved (${window.refusal}). ` +
          `§16 denies an unbounded search, and the optimizer will not invent a window.`,
      )
    }
    rationale.push(
      `window resolved to [${window.earliest} , ${window.latest}) — ${window.widthSeconds}s, ` +
        `identical on both ends so the executed interval equals the one recorded; ` +
        `the optimizer never widens a range to improve recall`,
    )
    if (guideline("bound-time-range") !== undefined) applied.push(guideline("bound-time-range")!.id)

    // ── scope ───────────────────────────────────────────────────────────────
    if (guideline("scope-index-explicitly") !== undefined) {
      applied.push(guideline("scope-index-explicitly")!.id)
    }
    rationale.push(
      `index ${mapping.index} named explicitly from the mapping rather than left open`,
    )

    // ── data model decision (§14, and the negative constraint) ──────────────
    const dataModelDecision = this.#dataModelDecision(intent, mapping, environment, reconciled)
    rationale.push(dataModelDecision.reason)
    if (dataModelDecision.useDataModel) {
      const guidelineHit = guideline("prefer-data-model")
      if (guidelineHit !== undefined) applied.push(guidelineHit.id)
    }

    const groupBy = [...intent.groupBy]
    const requiredFields = [...intent.requiredFields]
    if (guideline("limit-fields") !== undefined && requiredFields.length > 0) {
      applied.push(guideline("limit-fields")!.id)
      rationale.push(
        `field projection limited to ${requiredFields.join(", ")} per the house convention`,
      )
    }

    const spl =
      intent.aggregate?.kind === "timeline"
        ? timelineSpl(intent, mapping, window, intent.aggregate.spanSeconds)
        : dataModelDecision.useDataModel
          ? this.#tstatsSpl(intent, mapping, dataModelDecision.modelName as string, window)
          : this.#searchSpl(intent, mapping, window, groupBy, requiredFields)

    if (groupBy.length > 0) {
      rationale.push(
        `aggregation performed in-search on ${groupBy.join(", ")} so raw events leave the search head only as counts`,
      )
    }

    const transactionGuideline = guideline("avoid-transaction")
    if (transactionGuideline !== undefined) {
      applied.push(transactionGuideline.id)
      // The optimizer simply does not emit `transaction`. The guard flags it if
      // one ever arrives from elsewhere — two independent defences, because the
      // house rule is a convention and the guard is a boundary.
      rationale.push(
        `transaction not used: ${transactionGuideline.statement}`,
      )
    }

    return {
      id: `spl-${intent.id}`,
      intentId: intent.id,
      spl,
      appliedGuidelines: applied,
      window,
      usesDataModel: dataModelDecision.useDataModel,
      ...(dataModelDecision.useDataModel && dataModelDecision.modelName !== undefined
        ? { dataModel: dataModelDecision.modelName }
        : {}),
      rationale,
    }
  }

  // ── SPL shapes ──────────────────────────────────────────────────────────

  #searchSpl(
    intent: QueryIntent,
    mapping: TelemetryMapping,
    window: SearchWindow,
    groupBy: readonly string[],
    requiredFields: readonly string[],
  ): string {
    const terms: string[] = [`index=${mapping.index}`]
    if (mapping.sourcetype !== undefined) terms.push(`sourcetype=${mapping.sourcetype}`)

    // Entities narrow by FIELD, with the values as ALTERNATIVES. Emitting one
    // ANDed term per entity is the bug this replaces: three hosts named in a
    // refinement became `host_name="host-001" host_name="host-014"
    // host_name="host-022"`, which no single event can satisfy, so the query
    // silently returned nothing and read as a negative finding.
    for (const clause of entityClauses(intent.entities)) terms.push(clause)
    for (const clause of termClauses(intent.terms)) terms.push(clause)
    for (const clause of entityClauses(intent.exclude)) terms.push(`NOT ${clause}`)
    for (const field of intent.present ?? []) {
      if (!FIELD_NAME.test(field)) throw new Error(`not a field name: ${field}`)
      terms.push(`${field}=*`)
    }

    terms.push(renderWindow(window))
    const head = `search ${terms.join(" ")}`

    if (intent.stage === "EVIDENCE" || intent.stage === "VALIDATION") {
      // Raw retrieval: project only what is needed, then bound. `fields` is a
      // PIPE COMMAND; without the pipe the word is a search term and the
      // retrieval returns zero rows while looking well-formed in the ledger.
      // Dedupe because two roles can resolve to the same physical field.
      const projected = [...new Set(requiredFields)]
      const projection = projected.length > 0 ? ` | fields ${projected.join(" ")}` : ""

      // Deduplicate on the request role (when the concept has one) before the
      // sample cap: the newest N events of a flood are N copies of one URI,
      // and breadth is what distinguishes reconnaissance. Verified live: this
      // shape puts admin/injection paths inside a 10-row sample. A signature
      // too rare to sample (0.02% of events) is NOT this query's job — the
      // planner finds it with a drill-down aggregate narrowed to the entity.
      const requestField = mapping.fieldMapping["request"]
      const representative = requestField === undefined ? "" : ` | dedup ${requestField}`
      return `${head}${projection}${representative} | head ${this.#rawEventPreview}`
    }

    const by = groupBy.length > 0 ? ` by ${groupBy.join(", ")}` : ""
    // ORDER BY COUNT, DESCENDING, EXPLICITLY.
    //
    // `stats … by X` emits rows sorted by the GROUP-BY KEY, not by the count.
    // On a real estate that is not a neutral detail: it means the single
    // busiest source in the estate sits wherever its name happens to fall in
    // the alphabet. A live BOTSv1 web-scanning hunt proved what that costs —
    // the scanner was 21,029 requests against a median of 210, it sorted
    // eighth, and every downstream reader (the reducer's top-N cap, the
    // planner reading its candidate list) inherited that arbitrary order.
    //
    // The sort is in-search on purpose. Sorting in the reducer would only
    // reorder rows that already survived the cap, so a busy entity outside the
    // first N would still be invisible. In-SPL, `head` after `sort - count`
    // keeps the real head of the distribution.
    //
    // This is presentation of the ANSWER, not a change to the QUESTION: the
    // same rows, the same counts, in the order that makes the distribution
    // legible. It applies to every concept, because every aggregate wants its
    // heaviest group first.
    //
    // A `distinct` shape counts different values of one field per group. It
    // keeps the column name `count`, so the sort and every reader stay as they
    // are and only the meaning of the number changes.
    const shape = intent.aggregate ?? { kind: "count" }
    if (shape.kind === "describe") {
      if (groupBy.length > 0) throw new Error("a describe aggregate summarises every field and takes no group-by field")
      const sample = shape.sample === undefined ? "" : ` | head ${Math.max(1, Math.floor(shape.sample))} | eval ${INDEXED_SOURCETYPE_FIELD}=_sourcetype`
      return `${head}${sample} | fieldsummary maxvals=${DESCRIBE_TOP_VALUES} | fields field count distinct_count values`
    }
    if (shape.kind === "profile") {
      if (groupBy.length === 0) throw new Error("a profile aggregate needs a group-by field")
      if (shape.fields.some((field) => groupBy.includes(field))) throw new Error("a profile aggregate cannot measure a field it groups by")
      // Plain column names: a field's own name may hold characters an alias cannot.
      const columns = shape.fields.map((_, index) => `dc_${index + 1}`)
      const variety = shape.fields.map((field, index) => `dc(${field}) as ${columns[index]}`).join(" ")
      return `${head} | stats count ${variety} min(_time) as first_seen max(_time) as last_seen${by}${populationStatistics(groupBy, columns)} | sort - count`
    }
    if (shape.kind === "rare") {
      if (groupBy.length !== 1) throw new Error("a rare aggregate needs one group-by field")
      return `${head} | stats count min(_time) as first_seen max(_time) as last_seen${by} | sort count`
    }
    if (shape.kind === "max-length") {
      if (groupBy.length === 0) throw new Error("a max-length aggregate needs a group-by field")
      return `${head} | eval measured_length=len('${shape.field}') | stats max(measured_length) as count${by}${populationStatistics(groupBy)} | sort - count`
    }
    if (shape.kind === "distinct") {
      if (groupBy.length === 0) throw new Error("a distinct aggregate needs at least one group-by field")
      if (groupBy.includes(shape.field)) throw new Error("a distinct aggregate cannot measure a field it groups by")
      return `${head} | stats dc(${shape.field}) as count${by}${populationStatistics(groupBy)} | sort - count`
    }
    return `${head} | stats count${by}${populationStatistics(groupBy)} | sort - count`
  }

  #tstatsSpl(
    intent: QueryIntent,
    mapping: TelemetryMapping,
    model: string,
    window: SearchWindow,
  ): string {
    // `tstats` reads only accelerated fields, so the projection is explicit and
    // every field came from the model's own list (checked before we get here).
    // Same OR-within-field grouping as the search path, so a narrowed tstats
    // and a narrowed search ask the same question.
    const where = entityClauses(intent.entities).join(" ")
    const terms: string[] = [
      `index=${mapping.index}`,
      `nodata=t`,
      `summariesonly=t`,
      renderWindow(window),
    ]
    if (where !== undefined && where.length > 0) terms.push(`(${where})`)
    const head = `| tstats count from datamodel=${model} where ${terms.join(" ")}`
    const by = intent.groupBy.length > 0 ? ` by ${intent.groupBy.join(", ")}` : ""
    return `${head}${by}`
  }

  // ── the data-model decision, spelled out ────────────────────────────────

  /**
   * Admitting `tstats` requires ALL FOUR checks, and each failure has its own
   * reason line so a reviewer can see WHY a cheaper path was not taken.
   */
  #dataModelDecision(
    intent: QueryIntent,
    mapping: TelemetryMapping,
    environment: SplunkEnvironmentProfile,
    reconciled?: ReconciledEnvironment,
  ): { useDataModel: boolean; modelName?: string; reason: string } {
    if (intent.aggregate !== undefined && intent.aggregate.kind !== "count") {
      return {
        useDataModel: false,
        reason: "the tstats path supports only the count shape; raw search used",
      }
    }
    if ((intent.terms ?? []).length > 0) {
      return {
        useDataModel: false,
        reason: "the search follows a literal value, which tstats cannot express; raw search used",
      }
    }
    if (!this.#allowDataModels) {
      return {
        useDataModel: false,
        reason: "data-model rewriting disabled by configuration; raw search used",
      }
    }

    if (!TSTATS_ELIGIBLE_CONCEPTS.includes(mapping.concept)) {
      return {
        useDataModel: false,
        reason: `concept "${mapping.concept}" has no data model that could express it; raw search used`,
      }
    }

    if (mapping.dataModel === undefined) {
      return {
        useDataModel: false,
        reason:
          "no data model is known for this concept, so tstats was NOT invented for it; raw search used",
      }
    }

    const model = environment.dataModels.find(
      (candidate) => candidate.name === mapping.dataModel,
    )
    if (model === undefined) {
      return {
        useDataModel: false,
        reason: `data model ${mapping.dataModel} is named by the mapping but not known to the environment; raw search used`,
      }
    }

    // ── TH6C §10: acceleration must be VERIFIED, not merely documented ──────
    //
    // `model.accelerated` is a documentation claim: `DataModelKnowledge` is
    // knowledge-side and reaches this profile through knowledge. A tstats
    // rewrite over a model that is NOT actually accelerated does not fail — it
    // falls back to raw search inside Splunk, so the query looks optimized and
    // costs what it always did. That is why §10 requires live verification
    // rather than the document's word.
    //
    // When a reconciled view is supplied, the verified capability is the ONLY
    // admissible input and the documentation claim is not read at all. Without
    // one, the pre-TH6C behaviour stands so existing call sites keep working —
    // the reconciled path is the one that must be strict.
    if (reconciled !== undefined) {
      const capability = reconciled.dataModels.find(
        (candidate) => candidate.name === model.name,
      )
      if (capability === undefined) {
        return {
          useDataModel: false,
          reason: `data model ${model.name} is named by the mapping but reconciliation produced no record for it; raw search used`,
        }
      }
      if (!capability.capabilityVerified) {
        return {
          useDataModel: false,
          reason: `data model ${model.name} is documented as accelerated but NO live probe can verify it, so tstats would fall back to raw search while appearing optimized; raw search used deliberately (§10)`,
        }
      }
      if (capability.liveAccelerated !== true) {
        return {
          useDataModel: false,
          reason: `data model ${model.name} was verified against the running system and is NOT accelerated; raw search used deliberately (§10)`,
        }
      }
    } else if (!model.accelerated) {
      return {
        useDataModel: false,
        reason: `data model ${model.name} is NOT accelerated, so tstats would fall back to raw search while appearing optimized; raw search used deliberately`,
      }
    }

    const needed = [...intent.groupBy, ...intent.requiredFields]
    const missing = needed.filter(
      (field) => !(model.fields as readonly string[]).includes(field),
    )
    if (missing.length > 0) {
      return {
        useDataModel: false,
        reason: `data model ${model.name} is accelerated but does not expose ${missing.join(", ")}, so a tstats rewrite would silently change the answer; raw search used`,
      }
    }

    return {
      useDataModel: true,
      modelName: model.name,
      reason: `data model ${model.name} is accelerated and exposes every required field, so tstats is used for this ${intent.stage} stage`,
    }
  }
}

/**
 * Default raw-event preview, used only when the caller supplies no budget. A
 * real hunt passes its budget's `maxEvidenceSamples`, so the candidate it builds
 * is already within the limit rather than being built over it and rewritten.
 */
const RAW_EVENT_PREVIEW = 50

/**
 * Escape a value for embedding in an SPL term.
 *
 * Only quotes and backslashes need it structurally, but the check is done rather
 * than assumed: an entity value originates from threat text or a model, and a
 * bare `|` in one would otherwise inject a command into the query. Escaping here
 * means the guard is not the only thing standing between an entity and the
 * search string.
 */
/**
 * Render intent entities as SPL terms, grouped by field with ORed values.
 *
 * `[{host_name, host-001}, {host_name, host-014}]` becomes
 * `(host_name="host-001" OR host_name="host-014")` — the entities are things
 * observed, and an event matches when it has ANY of them. A single value emits
 * no parens so the common case stays readable.
 */
export function entityClauses(
  entities: readonly { field: string; value: string }[] | undefined,
): string[] {
  if (entities === undefined || entities.length === 0) return []
  const byField = new Map<string, string[]>()
  for (const entity of entities) {
    const values = byField.get(entity.field) ?? []
    // Deduplicated: an entity named twice is one alternative, not two.
    if (!values.includes(entity.value)) values.push(entity.value)
    byField.set(entity.field, values)
  }
  return [...byField].map(([field, values]) => {
    const terms = values.map((value) => `${field}="${exactValue(value, field)}"`)
    return terms.length === 1 ? terms[0]! : `(${terms.join(" OR ")})`
  })
}

/**
 * An observed value as a search can match it exactly. A search reads `*` in a
 * value as a wildcard and has no way to escape it: narrowed to such a value it
 * would count other values too, and left out it would empty the ranking behind
 * it. Neither is the question that was asked, so the search is not built.
 *
 * shortcut: such a value cannot be narrowed to, left out or followed. Upgrade
 * to an exact `where` after the search when hunts need to drill into values
 * that hold `*` (command lines).
 */
function exactValue(value: string, where: string): string {
  if (value.includes("*")) {
    throw new Error(`a value of ${where} holds "*", which a search reads as a wildcard: it cannot be narrowed to, left out or followed exactly. Read it in a ranking by ${where} instead`)
  }
  return escapeSplValue(value)
}

/**
 * The size, median and sum of a one-field ranking's whole population. It comes
 * BEFORE the sort: `sort` keeps 10,000 rows, and the statistics must see every
 * group. A ranking by several fields has no single population and gets none.
 * `variety` names a profile's other columns: each gets its own median, since a
 * group is broad against the variety of every group, not of the busiest few.
 */
function populationStatistics(groupBy: readonly string[], variety: readonly string[] = []): string {
  if (groupBy.length !== 1) return ""
  if (isRankingColumn(groupBy[0]!)) throw new Error(`a ranking cannot group by ${groupBy[0]}: the search writes a column of that name`)
  const medians = variety.map((column) => ` median(${column}) as ${populationMedianColumn(column)}`).join("")
  return ` | eventstats count as ${POPULATION_SIZE} median(count) as ${POPULATION_MEDIAN} sum(count) as ${POPULATION_TOTAL}${medians}`
}

/** The field a sample adds: the sourcetype's name in the index summaries, which a search-time rename hides. */
export const INDEXED_SOURCETYPE_FIELD = "indexed_sourcetype"
/** A field name a presence filter may render bare (`name=*`); anything else would be SPL syntax. */
const FIELD_NAME = /^[A-Za-z_][\w.:-]*$/

/** How many leading values of each field a describe aggregate returns. */
export const DESCRIBE_TOP_VALUES = 5

/** Quoted literals: values of one origin are alternatives, origins narrow together. */
export function termClauses(terms: QueryIntent["terms"]): string[] {
  const byOrigin = new Map<string, string[]>()
  for (const term of terms ?? []) {
    const values = byOrigin.get(term.origin) ?? []
    if (!values.includes(term.value)) values.push(term.value)
    byOrigin.set(term.origin, values)
  }
  return [...byOrigin].map(([origin, values]) => {
    const quoted = values.map((value) => `"${exactValue(value, origin)}"`)
    return quoted.length === 1 ? quoted[0]! : `(${quoted.join(" OR ")})`
  })
}

export function escapeSplValue(value: string): string {
  return value.replace(/\\/g, "\\\\").replace(/"/g, '\\"')
}

/** Re-exported for the guard, which needs the same eligible-concept rule. */
export { TSTATS_ELIGIBLE_CONCEPTS }

/**
 * Events per time bucket of one sourcetype. It reads the index's own summaries
 * (`tstats` over indexed fields, no data model), so its cost does not grow with
 * the number of events. Indexed fields are all it can filter on: an entity is a
 * search-time field, so a timeline narrowed to entities is refused, not guessed.
 */
function timelineSpl(
  intent: QueryIntent,
  mapping: TelemetryMapping,
  window: SearchWindow,
  spanSeconds: number,
): string {
  if (intent.groupBy.length > 0) throw new Error("a timeline aggregate takes no group-by field")
  if (!Number.isInteger(spanSeconds) || spanSeconds <= 0) {
    throw new Error("a timeline aggregate needs a bucket width in whole seconds")
  }
  const entities = intent.entities ?? []
  if (entities.length > 0) {
    // One entity's days. Its field is a search-time field, which the index
    // summaries cannot filter on, so this reads events: the value is also
    // given as a quoted term, which lets the index lexicon skip most of them.
    const head = [`index=${mapping.index}`, ...(mapping.sourcetype === undefined ? [] : [`sourcetype=${mapping.sourcetype}`])]
    const literals = [...new Set(entities.map((entity) => entity.value))].map((value) => `"${exactValue(value, "the entity")}"`)
    return `search ${[...head, ...entityClauses(entities), ...literals, renderWindow(window)].join(" ")} | bin _time span=${spanSeconds}s | stats count by _time`
  }
  const terms = [`index=${mapping.index}`]
  // The summaries know a renamed sourcetype by its indexed name only.
  const indexed = intent.indexedSourcetypes ?? []
  if (indexed.length > 0) terms.push(`(${indexed.map((name) => `sourcetype="${escapeSplValue(name)}"`).join(" OR ")})`)
  else if (mapping.sourcetype !== undefined) terms.push(`sourcetype=${mapping.sourcetype}`)
  terms.push(renderWindow(window))
  return `| tstats count where ${terms.join(" ")} by _time span=${spanSeconds}s`
}
