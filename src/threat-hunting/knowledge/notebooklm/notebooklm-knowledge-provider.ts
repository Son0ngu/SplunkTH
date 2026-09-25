/**
 * `NotebookLMKnowledgeProvider` — brief TH6B §3, §6, §9, §15, §17.
 *
 * The adapter. It implements the EXISTING `KnowledgeProvider` contract without
 * widening it (§3), so nothing above this file learns that NotebookLM, MCP,
 * notebook ids, session ids, prompts or provider citations exist.
 *
 * WHAT IT DOES, IN ORDER, FOR EVERY CALL
 *
 *   1. Build a `KnowledgeRequest` from the contract method's arguments. The
 *      request is a closed enum plus structured parameters, so a caller cannot
 *      express free-form prompt text (§4) — `askNotebook(anyString)` is not
 *      writable against this type.
 *   2. Check the session cache (§15). A hit is served from memory and recorded
 *      with `cacheHit: true` while PRESERVING the original status (correction 2).
 *   3. On a miss, issue the transport call.
 *   4. Normalize the response through `parseFacts` (§6, §9), which yields typed
 *      facts and a status, never narrative.
 *   5. Record everything in the `KnowledgeLedger` (§16).
 *   6. Return ONLY the valid domain values.
 *
 * THE ONE RULE THAT SHAPES EVERY ERROR PATH (§17)
 *
 * "Knowledge Plane failure MUST NOT become: hypothesis refuted."
 *
 * This class has no throw path. Every failure — transport error, timeout,
 * malformed response, provider outage — is classified, recorded with its
 * category and whether it is recoverable, and resolved to an EMPTY domain
 * result. An empty knowledge plane is a state the pipeline already handles: the
 * mapper is live-first, so a hunt with no documentation still reaches a verdict
 * from evidence. What it must never do is reach that verdict as though the
 * documentation had been consulted and had nothing to say (§9).
 *
 * NO SPL EVER LEAVES THIS FILE (§12, §18). Knowledge text is recorded as
 * guideline statements and detection rules — data. Nothing here executes,
 * validates, or forwards a query, and the type system enforces that: this class
 * has no reference to a Splunk provider, a candidate, or a guard.
 */

import type {
  DataModelKnowledge,
  ExistingDetection,
  FieldKnowledge,
  IndexKnowledge,
  SearchGuideline,
  SourcetypeKnowledge,
} from "../../types/telemetry.ts"
import type {
  KnowledgeProvider,
  KnowledgeTelemetryLookup,
} from "../knowledge-provider.ts"
import type { KnowledgeLedger } from "../knowledge-ledger.ts"
import { InMemoryKnowledgeLedger } from "../knowledge-ledger.ts"
import type { Provenance } from "../../types/provenance.ts"

import {
  KnowledgeCache,
  type KnowledgeCacheOptions,
} from "./cache.ts"
import type {
  KnowledgeRetrievalResult,
  KnowledgeRetrievalStatus,
  KnowledgeFactRecord,
} from "./facts.ts"
import { TRANSIENT_STATUSES } from "./facts.ts"
import { classifyKnowledgeError, statusForCategory } from "./errors.ts"
import { parseFacts } from "./parse.ts"
import {
  buildSourcetype,
  isIndexPayload,
  PAYLOAD_BUILDERS,
  TELEMETRY_INDEX_BUILDER,
  type BuildContext,
} from "./builders.ts"
import type {
  KnowledgeOperation,
  KnowledgeRequest,
  NotebookKnowledgeTransport,
} from "./transport.ts"
import { requestKey } from "./transport.ts"

export interface NotebookLMKnowledgeProviderOptions {
  transport: NotebookKnowledgeTransport
  /**
   * The ledger to record into. Defaults to a private one, so a provider used
   * standalone still produces an audit trail; the orchestrator passes its own
   * so the hunt's knowledge history lands in one place.
   */
  ledger?: KnowledgeLedger
  /**
   * The id reported as `KnowledgeProvider.sourceId`.
   *
   * Defaults to the provider name rather than the transport's `serverId`, and
   * that is deliberate: `sourceId` reaches the domain types and can be
   * serialized into a hunt result, while `serverId` is a wire-level identity
   * (§21 — "wire types must not escape"). A notebook or server id must never
   * appear where a domain `sourceId` is expected.
   */
  sourceId?: string
  /** §15: session-scoped cache, injectable so a test can pin its behaviour. */
  cache?: KnowledgeCache
  cacheOptions?: KnowledgeCacheOptions
  now?: () => Date
}

/** What every lookup produced, so the caller can inspect the last retrieval. */
interface Retrieved<T> {
  value: T
  status: KnowledgeRetrievalStatus
  notes: readonly string[]
}

export class NotebookLMKnowledgeProvider implements KnowledgeProvider {
  readonly sourceId: string
  readonly ledger: KnowledgeLedger
  readonly cache: KnowledgeCache

  #transport: NotebookKnowledgeTransport
  #providerName = "notebooklm"
  #now: () => Date
  /** The most recent retrieval, for a caller that wants to inspect it. */
  #lastStatus: KnowledgeRetrievalStatus = "success"
  /** Correction 1: the most recent failure, so the caller can name the reason. */
  #lastFailure: { category: string; recoverable: boolean; message: string } | undefined

  constructor(options: NotebookLMKnowledgeProviderOptions) {
    this.#transport = options.transport
    this.ledger = options.ledger ?? new InMemoryKnowledgeLedger()
    this.sourceId = options.sourceId ?? this.#providerName
    this.cache = options.cache ?? new KnowledgeCache(options.cacheOptions)
    this.#now = options.now ?? (() => new Date())
  }

  /** §9: the status of the most recent lookup. Never a cache-provenance value. */
  get lastStatus(): KnowledgeRetrievalStatus {
    return this.#lastStatus
  }

  /**
   * §17, correction 1: whether the last lookup was an OUTAGE rather than an answer.
   *
   * This exists because `#retrieve` has NO throw path — by design, since §17
   * requires that a knowledge failure cannot become a refuted hypothesis — and
   * that design decision has a consequence the orchestrator must be told about.
   * A failed lookup and a legitimate `not-found` BOTH surface as an empty
   * domain result, and from the caller's side they are indistinguishable.
   *
   * The distinction matters and cannot be recovered downstream:
   *
   *   not-found  — the enterprise documents nothing here. An ANSWER.
   *   provider-error / timeout / invalid — we could not ask properly. NOT an
   *                answer, and treating it as one is the §9 error.
   *
   * The orchestrator reads this after each call to decide whether the hunt ran
   * degraded. Without it the orchestrator would have to infer degradation from
   * a suspiciously empty result, which is precisely the reasoning §9 forbids.
   */
  get lastRetrievalFailed(): boolean {
    return TRANSIENT_STATUSES.includes(this.#lastStatus)
  }

  /** The failure category of the most recent lookup, when it failed. */
  get lastFailureCategory(): string | undefined {
    return this.#lastFailure?.category
  }

  // ── the five contract methods (§7) ───────────────────────────────────────

  async lookupTelemetry(
    concepts: readonly string[],
  ): Promise<KnowledgeTelemetryLookup> {
    const retrieved = await this.#retrieve<{
      indexes: IndexKnowledge[]
      sourcetypes: SourcetypeKnowledge[]
    }>("telemetry", { operation: "telemetry", concepts }, (facts, context) => {
      // The telemetry operation returns a MIXED envelope: indexes and
      // sourcetypes arrive in one response. `isIndexPayload` is the SAME
      // predicate `PAYLOAD_BUILDERS.telemetry` uses, imported rather than
      // reimplemented — two copies of the rule would eventually disagree, and
      // `parseFacts` would then reject entries this loop would have accepted
      // (or the reverse), which is exactly how the `partial`-for-no-reason bug
      // this replaced came about.
      const indexes: IndexKnowledge[] = []
      const sourcetypes: SourcetypeKnowledge[] = []
      for (const fact of facts) {
        const payload = fact.payload as Record<string, unknown>
        if (isIndexPayload(payload)) {
          const index = TELEMETRY_INDEX_BUILDER(payload, context)
          if (index !== undefined) indexes.push(index)
          continue
        }
        const sourcetype = buildSourcetype(payload, context)
        if (sourcetype !== undefined) sourcetypes.push(sourcetype)
      }
      return { indexes, sourcetypes }
    })

    return { indexes: retrieved.value.indexes, sourcetypes: retrieved.value.sourcetypes }
  }

  async lookupFields(subject: string): Promise<readonly FieldKnowledge[]> {
    const retrieved = await this.#retrieve<FieldKnowledge[]>(
      "fields",
      { operation: "fields", subject },
      (facts, context) => collect(facts, context, PAYLOAD_BUILDERS.fields),
    )
    return retrieved.value
  }

  async lookupSearchGuidelines(
    topic?: string,
  ): Promise<readonly SearchGuideline[]> {
    const retrieved = await this.#retrieve<SearchGuideline[]>(
      "guidelines",
      {
        operation: "guidelines",
        ...(topic !== undefined ? { subject: topic } : {}),
      },
      (facts, context) => collect(facts, context, PAYLOAD_BUILDERS.guidelines),
    )
    return retrieved.value
  }

  async lookupExistingDetections(
    concepts: readonly string[],
  ): Promise<readonly ExistingDetection[]> {
    const retrieved = await this.#retrieve<ExistingDetection[]>(
      "detections",
      { operation: "detections", concepts },
      (facts, context) => collect(facts, context, PAYLOAD_BUILDERS.detections),
    )
    return retrieved.value
  }

  async lookupDataModels(
    subject?: string,
  ): Promise<readonly DataModelKnowledge[]> {
    const retrieved = await this.#retrieve<DataModelKnowledge[]>(
      "data-models",
      {
        operation: "data-models",
        ...(subject !== undefined ? { subject } : {}),
      },
      (facts, context) => collect(facts, context, PAYLOAD_BUILDERS["data-models"]),
    )
    return retrieved.value
  }

  /** §7: whether the provider is reachable. Never throws (§17). */
  async ping(): Promise<boolean> {
    try {
      await this.#transport.ping()
      return true
    } catch {
      return false
    }
  }

  // ── the one retrieval pipeline ───────────────────────────────────────────

  /**
   * Retrieve, cache, record, and normalize — the single path all five methods
   * take.
   *
   * `build` receives the parsed facts and produces the domain values. It runs
   * on a cache MISS only: on a hit the domain values are rebuilt from the cached
   * facts rather than cached as domain objects, because the cache stores the
   * NORMALIZED RESPONSE (§15's "identical facts") while the domain projection is
   * this file's business. That keeps the cache honest about what it holds — a
   * retrieval result — and means a change to a builder cannot serve a stale
   * projection out of the cache.
   */
  async #retrieve<T>(
    operation: KnowledgeOperation,
    request: KnowledgeRequest,
    build: (facts: readonly KnowledgeFactRecord[], context: BuildContext) => T,
  ): Promise<Retrieved<T>> {
    const key = requestKey(request)
    const retrievedAt = this.#now().toISOString()
    // Each retrieval reports its own outcome; a stale failure must not leak into
    // a later success.
    this.#lastFailure = undefined

    // ── 1. cache (§15) ──────────────────────────────────────────────────────
    const cached = this.cache.get(key)
    if (cached !== undefined) {
      const context = this.#context(cached.result.facts, retrievedAt)
      const value = build(cached.result.facts, context)
      this.#lastStatus = cached.result.status
      // Correction 2: the STATUS is the provider's original result. The cache
      // is provenance, and it is recorded in its own fields.
      this.ledger.record({
        operation,
        provider: this.#providerName,
        request,
        requestKey: key,
        status: cached.result.status,
        cacheHit: true,
        sourceRecordId: cached.sourceRecordId,
        // Correction 6: a cached absence says WHEN it was established, so a
        // reader can distinguish it from a fresh one.
        ...(cached.notFoundCachedAt !== undefined
          ? { notFoundCachedAt: cached.notFoundCachedAt }
          : {}),
        factIds: cached.result.facts.map((fact) => fact.knowledgeFactId),
        citations: cached.result.citations,
        factCount: cached.result.facts.length,
      })
      return {
        value,
        status: cached.result.status,
        notes: cached.result.notes ?? [],
      }
    }

    // ── 2. the transport call, guarded (§17) ────────────────────────────────
    let response: unknown
    try {
      response = await this.#callTransport(operation, request)
    } catch (error) {
      const info = classifyKnowledgeError(operation, error)
      const status = statusForCategory(info.category)
      this.#lastStatus = status
      this.#lastFailure = {
        category: info.category,
        recoverable: info.recoverable,
        message: info.message,
      }
      this.ledger.record({
        operation,
        provider: this.#providerName,
        request,
        requestKey: key,
        status,
        cacheHit: false,
        factIds: [],
        citations: [],
        failure: {
          category: info.category,
          recoverable: info.recoverable,
          message: info.message,
        },
        factCount: 0,
      })

      // Correction 6: an outage invalidates every absence we cached earlier.
      // A `not-found` established while the provider was flaky is not an
      // answer, and leaving it in place would freeze "the enterprise has
      // nothing on this" for the rest of the session — §9's error wearing a
      // cache as a disguise.
      if (TRANSIENT_STATUSES.includes(status)) {
        this.cache.evictNotFound()
      }

      // §17: the caller gets EMPTY, not an exception and not a negative
      // finding. The reason is in the ledger.
      return { value: build([], this.#context([], retrievedAt)), status, notes: [info.message] }
    }

    // ── 3. normalize (§6, §9) ───────────────────────────────────────────────
    const subject = request.subject ?? ""
    const result = parseFacts(
      response,
      {
        operation,
        subject,
        provider: this.#providerName,
        // §21: the serverId is deliberately NOT passed on. See `BuildContext`.
        retrievedAt,
      },
      {
        makePayload: (raw) => {
          const builder = PAYLOAD_BUILDERS[operation]
          // A builder returns `undefined` to refuse the entry, which `parseFacts`
          // counts as dropped and turns into `partial` (§9).
          return builder(raw, this.#context([], retrievedAt))
        },
        coordinatesOf: (raw) => coordinatesOf(operation, raw),
      },
    )

    this.#lastStatus = result.status
    // §9: a response we could not normalize is a failure too, and the caller
    // must be able to tell it from a legitimate absence.
    if (result.status === "invalid") {
      this.#lastFailure = {
        category: "malformed",
        recoverable: false,
        message: `the ${operation} response was not in the expected shape`,
      }
    }

    // ── 4. cache the ANSWER, never the outage (correction 6) ────────────────
    //
    // The ledger id is minted first, so the cache can point at the record that
    // produced this result (`sourceRecordId`, correction 2).
    const recordId = this.ledger.record({
      operation,
      provider: this.#providerName,
      request,
      requestKey: key,
      status: result.status,
      cacheHit: false,
      factIds: result.facts.map((fact) => fact.knowledgeFactId),
      citations: result.citations,
      // §9/§17: a response we could not normalize is a FAILURE and the ledger
      // must say why. `status: "invalid"` with no `failure` would leave a reader
      // to guess whether the provider was silent or whether we failed to read
      // it, and those imply different next actions — ask again, or fix the
      // parser. The category is `malformed`, which is exactly what happened.
      ...(result.status === "invalid"
        ? {
            failure: {
              category: "malformed",
              // Retrying the identical question yields the identical garbage,
              // so this is not recoverable by the hunt loop (§17).
              recoverable: false,
              message: `the ${operation} response was not in the expected shape${result.notes !== undefined && result.notes.length > 0 ? `: ${result.notes.join("; ")}` : ""}`,
            },
          }
        : {}),
      factCount: result.facts.length,
    })
    this.cache.put(key, result, recordId, retrievedAt)

    return {
      value: build(result.facts, this.#context(result.facts, retrievedAt)),
      status: result.status,
      notes: result.notes ?? [],
    }
  }

  /**
   * §3: the mapping from a bounded operation to one transport method.
   *
   * Expressed as a lookup rather than as five inline calls so the correspondence
   * between the domain's five operations and the transport's five methods is one
   * visible table. The transport is the ONLY component that knows what a
   * NotebookLM call looks like; everything above it names operations.
   */
  async #callTransport(
    operation: KnowledgeOperation,
    request: KnowledgeRequest,
  ): Promise<unknown> {
    switch (operation) {
      case "telemetry":
        return this.#transport.retrieveTelemetryKnowledge(request)
      case "fields":
        return this.#transport.retrieveFieldKnowledge(request)
      case "guidelines":
        return this.#transport.retrieveSearchGuidelines(request)
      case "detections":
        return this.#transport.retrieveExistingDetections(request)
      case "data-models":
        return this.#transport.retrieveDataModelKnowledge(request)
    }
  }

  #context(
    facts: readonly KnowledgeFactRecord[],
    retrievedAt: string,
  ): BuildContext {
    // §10: the ceiling is already applied per fact by the parser; this takes
    // the strongest confidence present so a builder cannot exceed the response
    // that carried it.
    const confidence =
      facts.length === 0
        ? 0
        : Math.max(...facts.map((fact) => fact.provenance.confidence))
    return {
      provider: this.#providerName,
      retrievedAt,
      confidence,
      cited: facts.some((fact) => fact.citations.length > 0),
    }
  }
}

// ── helpers ────────────────────────────────────────────────────────────────

/** Build every fact's domain value through one builder, dropping refusals. */
function collect<T>(
  facts: readonly KnowledgeFactRecord[],
  context: BuildContext,
  builder: (raw: Record<string, unknown>, context: BuildContext) => T | undefined,
): T[] {
  const out: T[] = []
  for (const fact of facts) {
    const built = builder(fact.payload as Record<string, unknown>, context)
    if (built !== undefined) out.push(built)
  }
  return out
}

/**
 * Whether a telemetry fact is an index rather than a sourcetype.
 *
 * The rule itself lives in `builders.ts` as `isIndexPayload` and is imported,
 * not reimplemented, so the parser and this loop cannot drift apart.
 */

/** The identity coordinates for a raw entry, used to mint its stable fact id. */
function coordinatesOf(
  operation: KnowledgeOperation,
  raw: Record<string, unknown>,
): readonly (string | number | boolean)[] {
  const name =
    typeof raw["name"] === "string"
      ? raw["name"]
      : typeof raw["id"] === "string"
        ? raw["id"]
        : ""
  switch (operation) {
    case "telemetry":
      // Index and sourcetype both identify by name; the index field (when
      // present) is included so the two kinds cannot collide on a shared name.
      return [name, typeof raw["index"] === "string" ? raw["index"] : ""]
    case "fields":
      // The owning sourcetype, under either of the names a response may use.
      // Falling back to `String(raw["sourcetype"])` here would render an absent
      // field as the literal string "[object Object]" when the value is an
      // object, producing two different facts with the same id — a collision
      // that would make citations resolve to the wrong fact.
      return [name, owningSubjectOf(raw)]
    default:
      return [name]
  }
}

/** The sourcetype a raw field entry belongs to, or `""` when it names none. */
function owningSubjectOf(raw: Record<string, unknown>): string {
  const of = raw["of"]
  if (typeof of === "string") return of
  const sourcetype = raw["sourcetype"]
  if (typeof sourcetype === "string") return sourcetype
  return ""
}

/** Re-exported so a caller can name the provenance type without a deep import. */
export type { Provenance }
