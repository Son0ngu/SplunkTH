/**
 * `TelemetryMapper` — brief §10 and §11.
 *
 * This is the component where the two planes meet, and it is the only place in
 * the system where a knowledge claim can become a query. That makes it the place
 * where the design either holds or quietly fails.
 *
 * §10 states the rule:
 *
 *   "Knowledge says field=process_name; evidence verifies existence + coverage +
 *    samples; then the mapper may choose it. If they disagree: live evidence wins
 *    for query execution BUT record the disagreement. Do not overwrite or delete
 *    the knowledge fact."
 *
 * Three consequences shape the code below.
 *
 * 1. VERIFICATION IS THREE CHECKS, NOT ONE. §10 names existence, coverage and
 *    samples. Existence alone is a trap, and the synthetic environment is built
 *    to demonstrate it: `parent_process_name` EXISTS on `acme:process` at 12%
 *    coverage. A query that groups by it returns a confident, complete-looking
 *    answer about one eighth of the data. So a field below the coverage floor is
 *    `mismatch`, not `verified`.
 *
 * 2. A DISAGREEMENT IS RECORDED, NOT RESOLVED AWAY. Every conflict produces a
 *    `Disagreement` that survives into the mapping result, the environment
 *    profile and the hunt report. The knowledge fact is never mutated — the
 *    disagreement is itself the finding ("our dictionary is stale about this
 *    field"), and it is a finding about the enterprise that a hunt is well
 *    placed to produce.
 *
 * 3. MAPPING CAN FAIL, AND FAILURE IS A FIRST-CLASS RESULT. A concept with no
 *    usable telemetry lands in `unmappedConcepts`, separate from `mappings`. §11
 *    says "do not generate SPL until enough telemetry mapping exists", so the
 *    mapper also decides `sufficientForQueryPlanning` — and a hunt whose required
 *    telemetry is unmapped must be able to conclude `inconclusive` (§6) rather
 *    than plan a query against nothing.
 */

import type { HuntingHypothesis } from "../types/hypothesis.ts"
import type { ThreatBehavior } from "../types/threat.ts"
import type {
  EnterpriseKnowledge,
  FieldKnowledge,
  FieldProfile,
  IndexKnowledge,
  SourcetypeKnowledge,
  SplunkEnvironmentProfile,
  TelemetryMapping,
  TelemetryMappingResult,
  VerificationStatus,
} from "../types/telemetry.ts"
import type { Disagreement, Provenance } from "../types/provenance.ts"
import { derived, live } from "../types/provenance.ts"
import type { ReconciledEnvironment } from "../reconciliation/types.ts"
import { isBareFieldIdentifier } from "./spl-text.ts"

/**
 * The coverage floor below which a field is not usable for a GROUP BY.
 *
 * 0.5 is chosen to be obviously wrong to argue with rather than tuned: a field
 * present on less than half the events cannot support a claim about the
 * population. Fields below it are still usable for FILTERING — `process_command_line="..."`
 * on a 12%-coverage field still matches the events that have it — which is why
 * the mapper reports the coverage rather than discarding the mapping.
 */
export const MIN_GROUPBY_COVERAGE = 0.5

/** Concept -> the behaviour surface that produced it, so mapping can be keyed. */
const CONCEPT_SURFACES: Readonly<Record<string, "process" | "network" | "authentication" | "file">> = {
  "process creation": "process",
  "network connection": "network",
  "http request": "network",
  "payload download": "network",
  "file creation": "file",
  authentication: "authentication",
  "credential access": "authentication",
  "account modification": "authentication",
}

/**
 * Concept -> the field a mapping wants, expressed as a behaviour-level ROLE.
 *
 * The mapper looks these up in the enterprise's own field dictionary rather than
 * hard-coding `process_name`. That indirection is the point: in an enterprise
 * whose dictionary calls it `proc_nm`, this resolves to `proc_nm`, and the
 * synthetic environment's names are not baked into the domain logic.
 */
const CONCEPT_FIELD_ROLES: Readonly<Record<string, readonly string[]>> = {
  "process creation": [
    "process name",
    "command line",
    "parent process",
    "user",
    "host",
    // The same resolved field, under a bare name an aggregate may group by.
    "process",
  ],
  "network connection": ["destination host", "source host", "host"],
  // Bare role names are intentional: the model may use them in `groupBy`, and
  // the action boundary only admits identifiers, never free-form SPL syntax.
  "http request": ["source", "destination", "request", "method", "user_agent", "site"],
  "payload download": ["destination host", "url", "host"],
  "file creation": ["file name", "file path", "host", "user"],
  authentication: ["user", "action", "source address"],
  "credential access": ["user", "process name", "process", "host"],
  "account modification": ["user", "action"],
}

/**
 * Behaviour-level role -> the names an enterprise might plausibly use for it.
 *
 * A candidate list rather than a single name, because field naming is exactly
 * the thing that differs between enterprises and a mapper that assumed one
 * spelling would work only on the fake. The FIRST name that exists in the
 * enterprise's dictionary wins, and the choice is recorded in `reason`.
 */
const ROLE_NAME_CANDIDATES: Readonly<Record<string, readonly string[]>> = {
  // `new_process_name` / `newprocessname` are how Windows 4688 records the
  // process: `New_Process_Name` (full path) and, in BOTSv1, a lowercase
  // `new_process_name` (basename). The basename is preferred because a rule's
  // actor is a basename; a full-path field would never match it exactly.
  "process name": ["new_process_name", "process_name", "proc_name", "image", "process"],
  // `process` is a BARE role the planner may group by (the action validator
  // refuses a role containing a space). It resolves to the same field as
  // `process name`, and exists so an aggregate can surface process entities.
  process: ["new_process_name", "process_name", "proc_name", "image", "process"],
  "command line": ["process_command_line", "command_line", "commandline", "cmdline", "process"],
  "parent process": ["parent_process_name", "parent_process", "ppid_name"],
  "signature status": ["signature_status", "signature", "signed_status"],
  user: ["user_name", "user", "src_user", "account", "account_name"],
  host: ["host_name", "host", "dest", "computer_name", "computername", "computer"],
  "destination host": [
    "dest_host",
    "dest",
    "destination",
    "destinationhostname",
    "destinationip",
    "url",
  ],
  "source host": ["src_host", "src", "source", "sourcehostname", "sourceip"],
  url: ["url", "uri", "request_url"],
  "file name": ["file_name", "filename", "name"],
  "file path": ["file_path", "filepath", "path"],
  action: ["action", "event_type", "signature"],
  "source address": ["src_ip", "src", "source_address", "sourceip"],
  source: ["c_ip", "src_ip", "src", "source_address", "sourceip"],
  destination: ["dest_ip", "dest", "destination", "destinationip"],
  request: ["request", "uri_path", "uri", "url", "request_url"],
  method: ["http_method", "method"],
  user_agent: ["http_user_agent", "user_agent", "useragent"],
  site: ["site", "dest_headers", "host"],
}

/** Concept -> sourcetype name candidates, same reasoning as the field roles. */
const CONCEPT_SOURCETYPE_CANDIDATES: Readonly<Record<string, readonly string[]>> = {
  "process creation": ["process", "endpoint:process"],
  "network connection": ["proxy", "network"],
  "http request": ["stream:http", "http", "web", "proxy"],
  "payload download": ["proxy"],
  "file creation": ["file", "endpoint:file"],
  authentication: ["auth", "authentication"],
  "credential access": ["process", "auth"],
  "account modification": ["auth"],
}

/** Concept -> data model names, for the `tstats` path (§14). */
const CONCEPT_DATAMODEL_CANDIDATES: Readonly<Record<string, readonly string[]>> = {
  "process creation": ["Endpoint.Processes"],
  "file creation": ["Endpoint.Files"],
}

export interface TelemetryMapperOptions {
  /** Override the coverage floor. Tests use this to pin both directions. */
  minGroupByCoverage?: number
  /**
   * Extra field roles to resolve for a concept, keyed by concept.
   *
   * Roles beyond the default set are how a hunt states what it actually needs:
   * a hunt for unsigned binaries asks `process creation` for a `signature
   * status` field, and a hunt that cares about lineage asks for the parent
   * process. Both are then subject to the same three §10 checks as any other
   * role, which is the point — `signature_status` is documented by the
   * knowledge plane and absent from live telemetry, and it is only through a
   * requested role that the `absent` branch can be reached and tested at all.
   */
  extraRoles?: Readonly<Record<string, readonly string[]>>
  /**
   * Map the estate as it is, beside the named concepts: every live sourcetype
   * becomes a mapping under its own name, and every mapping carries the fields
   * that sourcetype was seen to hold, under their own names. A hunt can then
   * ask about telemetry no concept list anticipated. Off by default.
   */
  estateSources?: boolean
}

/** The most fields one mapping takes from a sourcetype's profile, fullest first. */
export const MAX_SOURCE_FIELDS = 64

/** Fields the platform adds to every event; they describe the event's text, not what happened. */
export const PLATFORM_FIELDS = /^(date_(hour|mday|minute|month|second|wday|year|zone)|linecount|punct|timeendpos|timestartpos|splunk_server(_group)?|index|eventtype|tag|_.*)$/

export class TelemetryMapper {
  #minCoverage: number
  #extraRoles: Readonly<Record<string, readonly string[]>>
  #estateSources: boolean

  constructor(options: TelemetryMapperOptions = {}) {
    this.#minCoverage = options.minGroupByCoverage ?? MIN_GROUPBY_COVERAGE
    this.#extraRoles = options.extraRoles ?? {}
    this.#estateSources = options.estateSources ?? false
  }

  /**
   * §11: behaviour + knowledge + live environment -> mappings.
   *
   * The signature is the §11 definition, and `environment` is REQUIRED — there
   * is no overload that maps from knowledge alone. An unverified mapping is
   * expressible (`verification: "unverified"`), but producing one still requires
   * a live check to have happened and failed to confirm, so "we never looked"
   * and "we looked and it was not there" cannot be confused.
   *
   * ── TH6C §17: `reconciled` IS THE AUTHORITY ──────────────────────────────
   *
   * The optional fourth parameter is the reconciled view. §17 forbids this
   * mapper from independently re-implementing conflict logic, so when it is
   * present the mapper's own resolution is checked against it and any mapping
   * naming a subject the reconciler marked non-executable is DROPPED.
   *
   * It is applied as a final gate rather than by rewriting the resolution
   * above, and that is a deliberate trade. Rewriting ~700 lines of candidate
   * selection would put two things at risk for one benefit: `#resolveIndex`,
   * `#resolveRole` and the three-check field verification embody terms — role
   * synonyms, concept surfaces, the confidence ceiling — that the reconciler
   * deliberately does not model, so the rewrite would have to carry all of them
   * across. The gate instead guarantees the property §17 actually cares about:
   * nothing reaches a `QueryIntent` that the single authority did not permit.
   *
   * The risk of the gate approach is that a mapper mapping survives with a
   * `verification` the reconciler would have disagreed with. That is contained
   * by `QueryPlanner`, which receives the same view and refuses on it
   * independently (§18) — so the two checks are on the same side of the
   * boundary, and a disagreement between them fails closed.
   */
  map(
    hypothesis: HuntingHypothesis,
    knowledge: EnterpriseKnowledge,
    environment: SplunkEnvironmentProfile,
    reconciled?: ReconciledEnvironment,
  ): TelemetryMappingResult {
    const behavior = hypothesis.behavior
    const mappings: TelemetryMapping[] = []
    const unmappedConcepts: TelemetryMappingResult["unmappedConcepts"][number][] = []
    const disagreements: Disagreement[] = []

    for (const concept of behavior.requiredTelemetryConcepts) {
      const outcome = this.#mapConcept(
        hypothesis,
        concept,
        behavior,
        knowledge,
        environment,
      )
      if (outcome.kind === "mapped") {
        mappings.push(outcome.mapping)
      } else {
        unmappedConcepts.push(outcome.unmapped)
      }
      disagreements.push(...outcome.disagreements)
    }

    if (this.#estateSources) this.#addEstateSources(hypothesis, environment, mappings)

    // §11/§17: a mapping that is `absent` or `mismatch` cannot be planned
    // against even though it produced a TelemetryMapping, so sufficiency counts
    // only the mappings a query may actually be built on.
    //
    // §17/§18: and when a reconciled view is supplied, only the ones it permits.
    // A subject the reconciler recorded with `executionAllowed: false` is one no
    // current-environment query may name — §6 for a documented-but-unobserved
    // index, §21 for anything resolved while the evidence plane was blind.
    const usable = mappings.filter(
      (mapping) =>
        (mapping.verification === "verified" || mapping.verification === "unverified") &&
        this.#permittedByReconciliation(mapping, reconciled),
    )

    return {
      hypothesisId: hypothesis.id,
      mappings,
      unmappedConcepts,
      disagreements,
      sufficientForQueryPlanning: usable.length > 0,
    }
  }

  /**
   * The estate's own telemetry, as live observation reported it.
   *
   * A named concept reaches only what its vocabulary anticipated. The estate
   * holds more: every sourcetype that was seen, with the fields its events were
   * seen to carry. Each concept mapping gains the other fields of its
   * sourcetype under their own names, and each sourcetype no concept claimed
   * becomes a mapping named after itself. Nothing here comes from a list of
   * products: the names are whatever discovery returned.
   */
  #addEstateSources(
    hypothesis: HuntingHypothesis,
    environment: SplunkEnvironmentProfile,
    mappings: TelemetryMapping[],
  ): void {
    const fieldsOf = (sourcetype: string): Record<string, string> =>
      Object.fromEntries(
        environment.fields
          .filter(
            (field) =>
              field.sourcetype === sourcetype &&
              field.coverage > 0 &&
              isBareFieldIdentifier(field.name) &&
              !PLATFORM_FIELDS.test(field.name),
          )
          .sort((left, right) => right.coverage - left.coverage || left.name.localeCompare(right.name))
          .slice(0, MAX_SOURCE_FIELDS)
          .map((field) => [field.name, field.name]),
      )

    for (const [position, mapping] of mappings.entries()) {
      if (mapping.sourcetype === undefined || mapping.verification === "absent") continue
      // Roles first, so the fields the concept named lead every projection, and
      // a role keeps its field even where the sourcetype has a field of that name.
      const own = Object.entries(fieldsOf(mapping.sourcetype)).filter(([name]) => !(name in mapping.fieldMapping))
      mappings[position] = { ...mapping, fieldMapping: { ...mapping.fieldMapping, ...Object.fromEntries(own) } }
    }

    const claimed = new Set(mappings.map((mapping) => `${mapping.index}/${mapping.sourcetype ?? ""}`))
    for (const sourcetype of environment.sourcetypes) {
      if (claimed.has(`${sourcetype.index}/${sourcetype.name}`)) continue
      const fieldMapping = fieldsOf(sourcetype.name)
      // A sourcetype whose fields were not read cannot be grouped or filtered.
      if (Object.keys(fieldMapping).length === 0) continue
      claimed.add(`${sourcetype.index}/${sourcetype.name}`)
      mappings.push({
        id: `mapping-${hypothesis.id}-${slug(sourcetype.name)}`,
        hypothesisId: hypothesis.id,
        observable: `events of ${sourcetype.name}`,
        concept: sourcetype.name,
        index: sourcetype.index,
        sourcetype: sourcetype.name,
        fieldMapping,
        confidence: 1,
        provenance: live(`${environment.indexes.length} indexes; ${sourcetype.name}`, 1, environment.lastVerifiedAt),
        verification: "verified",
        reason: `${sourcetype.name} was observed live in ${sourcetype.index} with ${Object.keys(fieldMapping).length} populated field(s)`,
      })
    }
  }

  /**
   * §6/§17: may this mapping's environment subjects be executed against?
   *
   * Two names decide it — the index and the fields the query will filter on —
   * and BOTH must be permitted. Checking only the index would let a query run
   * against a live index using a field the reconciler refused, which is the
   * §18 hole: "knowledge-only unverified fields must not silently enter an
   * executable QueryIntent."
   *
   * Absent a reconciled view this returns true, preserving the pre-TH6C
   * behaviour for callers that pass three arguments.
   */
  #permittedByReconciliation(
    mapping: TelemetryMapping,
    reconciled: ReconciledEnvironment | undefined,
  ): boolean {
    if (reconciled === undefined) return true

    const index = reconciled.indexes.find((candidate) => candidate.name === mapping.index)
    // §6: an index the reconciler does not know about at all is not a licence
    // to proceed. It means the mapping named something neither plane reported,
    // which is a bug in resolution rather than a fact about the environment —
    // so it fails closed.
    if (index === undefined || !index.executionAllowed) return false

    for (const name of Object.values(mapping.fieldMapping)) {
      if (name === undefined) continue
      const field = reconciled.fields.find(
        (candidate) => candidate.subject === mapping.sourcetype && candidate.name === name,
      )
      // A field the reconciler refused (§6 knowledge-only) or never saw fails.
      if (field === undefined || !field.executionAllowed) return false
    }

    return true
  }

  // ── one concept ─────────────────────────────────────────────────────────

  #mapConcept(
    hypothesis: HuntingHypothesis,
    concept: string,
    behavior: ThreatBehavior,
    knowledge: EnterpriseKnowledge,
    environment: SplunkEnvironmentProfile,
  ):
    | { kind: "mapped"; mapping: TelemetryMapping; disagreements: readonly Disagreement[] }
    | {
        kind: "unmapped"
        unmapped: TelemetryMappingResult["unmappedConcepts"][number]
        disagreements: readonly Disagreement[]
      } {
    const index = this.#resolveIndex(concept, knowledge, environment)
    if (index === undefined) {
      return {
        kind: "unmapped",
        unmapped: {
          concept,
          reason:
            "no index in the enterprise knowledge or the live environment is associated with this concept",
          knowledgeClaimsCoverage: false,
        },
        disagreements: [],
      }
    }

    const sourcetype = this.#resolveSourcetype(
      concept,
      index.name,
      knowledge,
      environment,
    )
    const dataModel = this.#resolveDataModel(concept, knowledge)

    if (sourcetype === undefined && dataModel === undefined) {
      return {
        kind: "unmapped",
        unmapped: {
          concept,
          reason: `index ${index.name} has no live sourcetype or known data model for this concept`,
          knowledgeClaimsCoverage: knowledge.sourcetypes.some(
            (candidate) => candidate.index === index.name,
          ),
        },
        disagreements: [],
      }
    }

    const subject = sourcetype ?? dataModel?.name ?? index.name
    const fieldResolution = this.#resolveFields(
      concept,
      subject,
      knowledge,
      environment,
    )

    // A concept whose required fields are all unusable is unmapped — §11's
    // "do not generate SPL until enough telemetry mapping exists" applies at
    // FIELD granularity too, because an aggregation over nothing is not a query.
    if (fieldResolution.fieldMapping.size === 0) {
      return {
        kind: "unmapped",
        unmapped: {
          concept,
          reason: `no required field for this concept is present in live telemetry on ${subject}`,
          knowledgeClaimsCoverage: fieldResolution.consideredKnowledge,
        },
        ...(fieldResolution.disagreements[0] !== undefined
          ? { disagreement: fieldResolution.disagreements[0] }
          : {}),
        ...(fieldResolution.disagreements.length > 1
          ? { disagreements: fieldResolution.disagreements }
          : {}),
        disagreements: fieldResolution.disagreements,
      }
    }

    const primaryIndexProblem = index.disagreement
    const mapping: TelemetryMapping = {
      id: `mapping-${hypothesis.id}-${slug(concept)}`,
      hypothesisId: hypothesis.id,
      observable: observableFor(concept, behavior),
      concept,
      index: index.name,
      ...(sourcetype !== undefined ? { sourcetype } : {}),
      ...(dataModel !== undefined ? { dataModel: dataModel.name } : {}),
      fieldMapping: Object.fromEntries(fieldResolution.fieldMapping),
      confidence: fieldResolution.confidence,
      // Live provenance when anything live was read; knowledge provenance only
      // when the mapping rests entirely on a knowledge claim.
      provenance: this.#mappingProvenance(
        concept,
        sourcetype ?? dataModel?.name ?? index.name,
        index,
        environment,
      ),
      verification: fieldResolution.verification,
      ...(fieldResolution.disagreements[0] !== undefined
        ? { disagreement: fieldResolution.disagreements[0] }
        : {}),
      ...(fieldResolution.disagreements.length > 1
        ? { disagreements: fieldResolution.disagreements }
        : {}),
      reason: this.#reason(concept, index.name, sourcetype, dataModel?.name, fieldResolution),
    }

    // Every disagreement this concept produced, with the index problem first
    // when it exists. Returning one here is what previously dropped the
    // `absent` field behind a coverage mismatch.
    const all = [
      ...(primaryIndexProblem !== undefined ? [primaryIndexProblem] : []),
      ...fieldResolution.disagreements,
    ]
    return { kind: "mapped", mapping, disagreements: all }
  }

  // ── index ───────────────────────────────────────────────────────────────

  #resolveIndex(
    concept: string,
    knowledge: EnterpriseKnowledge,
    environment: SplunkEnvironmentProfile,
  ): { name: string; disagreement?: Disagreement } | undefined {
    const candidates = new Set<string>()

    // Knowledge first: it is where the enterprise records its own layout.
    for (const sourcetype of knowledge.sourcetypes) {
      if (
        CONCEPT_SOURCETYPE_CANDIDATES[concept]?.some(
          (name) => sourcetypeNameMatches(name, sourcetype.name),
        )
      ) {
        candidates.add(sourcetype.index)
      }
      // The enterprise may name a sourcetype this vocabulary never guessed.
      // Its own statement that the sourcetype carries the concept is the
      // authority; the candidate list is only a fallback.
      if (
        sourcetype.coversConcepts?.some(
          (name) => name.toLowerCase() === concept.toLowerCase(),
        )
      ) {
        candidates.add(sourcetype.index)
      }
    }

    // Live second, so an index that exists but was never documented is usable.
    for (const sourcetype of environment.sourcetypes) {
      if (
        CONCEPT_SOURCETYPE_CANDIDATES[concept]?.some(
          (name) => sourcetypeNameMatches(name, sourcetype.name),
        )
      ) {
        candidates.add(sourcetype.index)
      }
    }

    const liveIndexNames = new Set(environment.indexes.map((index) => index.name))
    const liveCandidate = [...candidates].find((name) => liveIndexNames.has(name))
    const knowledgeCandidate = [...candidates].find((name) =>
      knowledge.indexes.some((index) => index.name === name),
    )

    if (liveCandidate !== undefined) {
      const disagreement =
        knowledgeCandidate !== undefined && knowledgeCandidate !== liveCandidate
          ? disagreementFor(
              `index for ${concept}`,
              knowledgeCandidate,
              liveCandidate,
              "the index named by knowledge does not host live telemetry for this concept; the live index does",
            )
          : undefined
      return disagreement === undefined
        ? { name: liveCandidate }
        : { name: liveCandidate, disagreement }
    }

    if (knowledgeCandidate !== undefined) {
      // Knowledge names an index, live does not have it. This is a real
      // enterprise condition (documented but not deployed), so the mapping is
      // still produced — marked `unverified` — rather than dropped.
      return { name: knowledgeCandidate }
    }

    return undefined
  }

  // ── sourcetype and data model ───────────────────────────────────────────

  #resolveSourcetype(
    concept: string,
    index: string,
    knowledge: EnterpriseKnowledge,
    environment: SplunkEnvironmentProfile,
  ): string | undefined {
    const candidates = CONCEPT_SOURCETYPE_CANDIDATES[concept] ?? []
    // Live wins: a sourcetype the environment actually holds is preferred over
    // one knowledge merely lists, and it must be in the resolved index.
    const liveHit = environment.sourcetypes.find(
      (sourcetype) =>
        sourcetype.index === index &&
        candidates.some((name) => sourcetypeNameMatches(name, sourcetype.name)),
    )
    if (liveHit !== undefined) return liveHit.name

    const documented = knowledge.sourcetypes.find(
      (sourcetype) =>
        sourcetype.index === index &&
        candidates.some((name) => sourcetypeNameMatches(name, sourcetype.name)),
    )
    if (documented !== undefined) return documented.name

    // The vocabulary above is a guess about naming. A knowledge source that
    // says "this sourcetype carries that concept" is the enterprise naming its
    // own layout, and it wins over a guess that matched nothing. Prefer the
    // LIVE spelling when the documented name is present, because the live name
    // is the one a query must use.
    const byConcept = knowledge.sourcetypes.filter(
      (sourcetype) =>
        sourcetype.index === index &&
        sourcetype.coversConcepts?.some(
          (name) => name.toLowerCase() === concept.toLowerCase(),
        ),
    )
    for (const entry of byConcept) {
      const live = environment.sourcetypes.find(
        (sourcetype) =>
          sourcetype.index === index &&
          sourcetype.name.toLowerCase() === entry.name.toLowerCase(),
      )
      if (live !== undefined) return live.name
    }
    return byConcept[0]?.name
  }

  #resolveDataModel(
    concept: string,
    knowledge: EnterpriseKnowledge,
  ): { name: string; accelerated: boolean } | undefined {
    const candidates = CONCEPT_DATAMODEL_CANDIDATES[concept] ?? []
    const hit = knowledge.dataModels.find((model) =>
      candidates.some((name) => name.toLowerCase() === model.name.toLowerCase()),
    )
    return hit === undefined
      ? undefined
      : { name: hit.name, accelerated: hit.accelerated }
  }

  // ── fields: the §10 verification, in full ───────────────────────────────

  /**
   * Resolve the behaviour role -> concrete field mapping, verifying each field
   * against live observation.
   *
   * The three §10 checks:
   *   existence — is the field in the live profile at all
   *   coverage  — is it present on enough events to support the intended use
   *   samples   — does it carry values (a 99%-coverage field of empty strings
   *               passes the first two and is useless)
   *
   * The result carries a SINGLE `verification` for the concept, which is the
   * worst case across its fields: a mapping is only as trustworthy as its
   * weakest column.
   */
  #resolveFields(
    concept: string,
    subject: string,
    knowledge: EnterpriseKnowledge,
    environment: SplunkEnvironmentProfile,
  ): {
    fieldMapping: Map<string, string>
    verification: VerificationStatus
    confidence: number
    consideredKnowledge: boolean
    disagreements: readonly Disagreement[]
  } {
    const roles = [
      ...(CONCEPT_FIELD_ROLES[concept] ?? []),
      ...(this.#extraRoles[concept] ?? []),
    ]
    // EVERY live profile for the subject, keyed by name. Passed whole rather than
    // pre-filtered against the documented set: a field the live plane observes
    // is usable even when knowledge never documented it, and filtering here is
    // what previously made an observed-but-undocumented field resolve as
    // `absent` — the inverse of the §10 error the mapper exists to catch.
    const liveProfiles = new Map(
      environment.fields
        .filter((profile) => profile.sourcetype === subject)
        .map((profile) => [profile.name, profile]),
    )
    // Knowledge claims are matched by NAME across the whole subject, not only
    // where the two planes happen to agree on a spelling.
    const documented = new Map(
      knowledge.fields
        .filter((field) => field.of === subject)
        .map((field) => [field.name, field]),
    )

    const fieldMapping = new Map<string, string>()
    // Seeded at the STRONGEST status and degraded by each resolved role, so the
    // result is the worst case across fields. Seeding at `unverified` instead
    // would be a bug rather than a caution: because `worseOf` only ever moves
    // toward worse, a seed of `unverified` makes `verified` unreachable and
    // every concept would report one notch below its own fields. The honesty
    // this seed was reaching for belongs to the per-ROLE decision, which is
    // where it lives: `#resolveRole` returns `unverified` for a field that was
    // observed but never documented, so an unverified field still drags the
    // concept down.
    let worst: VerificationStatus = "verified"
    let lowestConfidence = 1
    let consideredKnowledge = false
    // EVERY disagreement, not the first one. A concept with two bad fields has
    // two separate things wrong with it, and keeping only the first silently
    // loses the second — an `absent` field behind a low-coverage field would
    // never be reported at all, which is how a query ends up naming a column
    // that does not exist.
    const disagreements: Disagreement[] = []

    for (const role of roles) {
      const candidates = ROLE_NAME_CANDIDATES[role] ?? [role]
      const resolved = this.#resolveRole(
        role,
        candidates,
        liveProfiles,
        documented,
      )
      if (resolved === undefined) continue

      consideredKnowledge = true

      if (resolved.verification === "absent") {
        // Documented, not observed. Recorded as a disagreement and DELIBERATELY
        // kept out of `fieldMapping`: a query naming a column that does not
        // exist returns zero rows, which an analyst reads as "this never
        // happened" rather than "this could not be asked". It degrades the
        // concept's status to `mismatch` — not `absent`, which would be a
        // statement about the concept rather than about one of its fields —
        // and it does not set a lowest confidence, because it contributes no
        // usable mapping to be unconfident about.
        disagreements.push(
          resolved.disagreement ?? {
            subject: `field ${role}`,
            knowledgeSays: `${resolved.name} documented`,
            liveSays: `${resolved.name} not present in live telemetry`,
            resolvedBy: "live-splunk",
            reason: "the field is documented but not observed",
          },
        )
        worst = worseOf(worst, "mismatch")
        continue
      }

      fieldMapping.set(role, resolved.name)
      lowestConfidence = Math.min(lowestConfidence, resolved.confidence)
      if (resolved.disagreement !== undefined) {
        disagreements.push(resolved.disagreement)
      }
      worst = worseOf(worst, resolved.verification)
    }

    return {
      fieldMapping,
      verification: fieldMapping.size === 0 ? "absent" : worst,
      confidence: fieldMapping.size === 0 ? 0 : round2(lowestConfidence),
      consideredKnowledge,
      disagreements,
    }
  }

  /**
   * Reconcile the two planes for ONE field role.
   *
   * §10's three checks — existence, coverage, samples — are applied to a field
   * that is chosen from EITHER plane, and the disagreement is recorded whenever
   * the answer the knowledge plane implies differs from the one live telemetry
   * gives. The original version of this method only inspected live profiles
   * whose name happened to appear in `ROLE_NAME_CANDIDATES`, which meant a
   * documented field observed live under a different spelling was reported as
   * `absent` — a query built on it would have been refused as "documented but
   * not observed" while the data sat there. Reconcile by NAME, then judge.
   */
  #resolveRole(
    role: string,
    candidates: readonly string[],
    liveProfiles: ReadonlyMap<string, FieldProfile>,
    documented: ReadonlyMap<string, FieldKnowledge>,
  ):
    | {
        name: string
        verification: VerificationStatus
        confidence: number
        disagreement?: Disagreement
      }
    | undefined {
    // The single name this role resolves to. LIVE IS PREFERRED ACROSS THE WHOLE
    // candidate list: a documented name that is absent must not shadow a later
    // candidate the estate actually observed. Matching is case-insensitive
    // because an enterprise's field dictionary says `image` while the event
    // carries `Image`; the OBSERVED spelling is what a query must use.
    const liveByLower = new Map<string, FieldProfile>()
    for (const [fieldName, profile] of liveProfiles) {
      liveByLower.set(fieldName.toLowerCase(), profile)
    }
    const documentedByLower = new Map<string, FieldKnowledge>()
    for (const [fieldName, claim] of documented) {
      documentedByLower.set(fieldName.toLowerCase(), claim)
    }

    // Among the live fields a role's candidate list names, prefer one that
    // CARRIES VALUES over one that merely exists. `Host_Name` was present at 0%
    // and `Process_Name` at 66% with no samples; either would have beaten the
    // 26%-covered `ComputerName` / `new_process_name` that the estate actually
    // populates. Samples first, then coverage, then the candidate order.
    const liveMatches: { name: string; profile: FieldProfile; rank: number }[] = []
    for (const [rank, candidate] of candidates.entries()) {
      const hit = liveProfiles.get(candidate) ?? liveByLower.get(candidate.toLowerCase())
      if (hit === undefined) continue
      if (liveMatches.some((entry) => entry.profile.name === hit.name)) continue
      liveMatches.push({ name: hit.name, profile: hit, rank })
    }
    let name: string | undefined
    let profile: FieldProfile | undefined
    const best = liveMatches.sort(
      (left, right) =>
        Number(right.profile.sampleValues.length > 0) -
          Number(left.profile.sampleValues.length > 0) ||
        right.profile.coverage - left.profile.coverage ||
        left.rank - right.rank,
    )[0]
    if (best !== undefined) {
      name = best.name
      profile = best.profile
    }

    let claim: FieldKnowledge | undefined
    if (name === undefined) {
      for (const candidate of candidates) {
        const hit = documented.get(candidate) ?? documentedByLower.get(candidate.toLowerCase())
        if (hit !== undefined) {
          name = hit.name
          claim = hit
          break
        }
      }
    }
    if (name === undefined) return undefined

    claim ??= documented.get(name) ?? documentedByLower.get(name.toLowerCase())

    // DOCUMENTED, NOT OBSERVED — §10's `absent` case. A query naming a field
    // that does not exist returns zero rows and reads as a negative finding, so
    // this must never be silently used.
    if (profile === undefined) {
      return {
        name,
        verification: "absent",
        confidence: 0.1,
        disagreement: disagreementFor(
          `field ${role}`,
          `${name} documented (confidence ${claim?.provenance.confidence ?? 0.6})`,
          `${name} not present in live telemetry`,
          "the field is documented but not observed; a query using it would silently return nothing",
        ),
      }
    }

    const claimText =
      claim === undefined
        ? `${name} observed live but never documented`
        : `${name} documented (confidence ${claim.provenance.confidence})`

    // OBSERVED BELOW THE GROUP-BY FLOOR — the interesting §10 `mismatch`: the
    // field exists, so a naive existence check passes, and only a COVERAGE check
    // catches it. Confidence is bounded by coverage because the field remains
    // usable for filtering while a group-by over it drops the missing share.
    if (profile.coverage < this.#minCoverage) {
      return {
        name,
        verification: "mismatch",
        confidence: round2(profile.coverage),
        disagreement: disagreementFor(
          `field ${role}`,
          claim === undefined
            ? `${name} observed live but never documented`
            : claimText,
          `${name} observed at ${(profile.coverage * 100).toFixed(0)}% coverage on ${profile.sourcetype}`,
          `coverage is below the ${(this.#minCoverage * 100).toFixed(0)}% floor needed to group by this field`,
        ),
      }
    }

    // OBSERVED BUT CARRYING NOTHING — 99% coverage of empty strings passes both
    // existence and coverage and is still useless, which is what the sample
    // check is for.
    if (profile.sampleValues.length === 0) {
      return {
        name,
        verification: "mismatch",
        confidence: 0.3,
        disagreement: disagreementFor(
          `field ${role}`,
          claimText,
          `${name} observed with ${(profile.coverage * 100).toFixed(0)}% coverage but no sampled values`,
          "the field is present but carries no values, so a query over it cannot discriminate",
        ),
      }
    }

    if (claim === undefined) {
      // Observed, never documented. Genuinely usable — better than the reverse —
      // but its provenance is live and only live, and it was never verified
      // AGAINST anything, so it stays `unverified` rather than being promoted to
      // `verified` merely for having been seen.
      return {
        name,
        verification: "unverified",
        confidence: round2(Math.min(profile.coverage, 0.9)),
      }
    }

    return {
      name,
      verification: "verified",
      confidence: round2(Math.min(profile.coverage, claim.provenance.confidence)),
    }
  }

  // ── provenance and reasoning ────────────────────────────────────────────

  #mappingProvenance(
    concept: string,
    subject: string,
    index: { name: string },
    environment: SplunkEnvironmentProfile,
  ): Provenance {
    const observedLive = environment.sourcetypes.some(
      (sourcetype) => sourcetype.name === subject,
    )
    return observedLive
      ? live(`${environment.indexes.length} indexes; ${subject}`, 1, environment.lastVerifiedAt)
      : derived(`${concept}@${index.name}`, 0.4)
  }

  #reason(
    concept: string,
    index: string,
    sourcetype: string | undefined,
    dataModel: string | undefined,
    fields: {
      fieldMapping: ReadonlyMap<string, string> | Readonly<Record<string, string>>
      verification: VerificationStatus
    },
  ): string {
    const parts = [`concept "${concept}"`]
    parts.push(`index ${index} chosen because live telemetry for it exists and is not an all-index scope`)
    if (sourcetype !== undefined) parts.push(`sourcetype ${sourcetype} observed live in that index`)
    if (dataModel !== undefined) parts.push(`data model ${dataModel} also known for this concept`)
    const fieldList = Object.entries(fields.fieldMapping)
      .map(([role, name]) => `${role}→${name}`)
      .join(", ")
    parts.push(
      fieldList.length > 0
        ? `fields resolved as ${fieldList}`
        : "no required field resolved, so no query may be built on this mapping",
    )
    parts.push(`verification: ${fields.verification}`)
    return parts.join("; ")
  }
}

// ── helpers ─────────────────────────────────────────────────────────────────

/**
 * Does a generic candidate ("process", "proxy") name this sourcetype?
 *
 * Exact match, or the candidate is one of the name's segments — so an estate's
 * `<vendor>:process` or `corp_proxy` is recognised without this file knowing
 * any vendor prefix. A guess only: a knowledge pack's `coversConcepts` wins.
 */
function sourcetypeNameMatches(candidate: string, sourcetype: string): boolean {
  const wanted = candidate.toLowerCase()
  const actual = sourcetype.toLowerCase()
  return actual === wanted || actual.split(/[:_\-.]/).includes(wanted)
}

function disagreementFor(
  subject: string,
  knowledgeSays: string,
  liveSays: string,
  reason: string,
): Disagreement {
  return { subject, knowledgeSays, liveSays, resolvedBy: "live-splunk", reason }
}

/**
 * Verification severity ordering — a mapping is as trustworthy as its worst
 * column, so `mismatch` and `absent` dominate `verified` and `unverified`.
 */
const SEVERITY: Readonly<Record<VerificationStatus, number>> = {
  verified: 0,
  unverified: 1,
  mismatch: 2,
  absent: 3,
}

function worseOf(a: VerificationStatus, b: VerificationStatus): VerificationStatus {
  return SEVERITY[a] >= SEVERITY[b] ? a : b
}

function round2(value: number): number {
  return Math.round(value * 100) / 100
}

function slug(value: string): string {
  return value.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/(^-|-$)/g, "")
}

/**
 * The observable text, taken from the behaviour rather than invented.
 *
 * A mapping whose `observable` was authored by the mapper would be a mapping to
 * something the hypothesis never asked about. Falling back to the concept keeps
 * the link to the hypothesis intact even when the behaviour is thin.
 */
function observableFor(concept: string, behavior: ThreatBehavior): string {
  const action = behavior.actions.find((candidate) =>
    candidate.requiredTelemetry.includes(concept),
  )
  return action?.description ?? concept
}

/** Re-exported so callers can reason about the floor without importing internals. */
export type { IndexKnowledge, SourcetypeKnowledge }
