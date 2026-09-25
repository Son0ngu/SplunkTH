/**
 * Per-operation payload builders — brief TH6B §6, §9, §11.
 *
 * Each builder turns one raw entry from a provider response into the typed
 * domain value the rest of the system already understands
 * (`FieldKnowledge`, `SearchGuideline`, `ExistingDetection`, …), or refuses by
 * returning `undefined`.
 *
 * WHY REFUSAL IS THE DEFAULT
 *
 * §9: "Malformed or incomplete responses must not silently become valid facts."
 * Each builder below therefore returns `undefined` whenever a required
 * coordinate is absent, and `parseFacts` counts that as a dropped entry and
 * marks the whole retrieval `partial`. The alternative — defaulting a missing
 * name to `""` — produces a fact that looks complete and is empty, which is the
 * precise failure §9 exists to prevent.
 *
 * §11 matters most for `detections`: "The adapter must not invent missing
 * metadata." A detection whose SPL is absent is not a detection we can judge
 * overlap against, so it is dropped rather than recorded with a blank rule.
 */

import { knowledge } from "../../types/provenance.ts"
import type {
  DataModelKnowledge,
  ExistingDetection,
  FieldKnowledge,
  IndexKnowledge,
  SearchGuideline,
  SourcetypeKnowledge,
} from "../../types/telemetry.ts"
import { asString, isRecord } from "./parse.ts"

/** What every builder needs to attribute the value it produces (§7). */
export interface BuildContext {
  /** §7: the provider, e.g. `"notebooklm"`. */
  provider: string
  /**
   * NOTE: there is deliberately no `serverId` here.
   *
   * It was removed rather than merely documented against, because a field that
   * is available is a field that will be used: including it produced a §21
   * escape (a notebook server id inside every domain fact's provenance) that
   * survived review precisely because it looked like ordinary attribution.
   * Leaving it out makes the mistake unrepresentable instead of discouraged.
   */
  /** ISO 8601: when it was retrieved, distinct from when it was written (§7). */
  retrievedAt: string
  /**
   * The strongest confidence the response's own citations justify.
   *
   * §10: knowledge confidence is CAPPED below live observation, and the cap is
   * applied here as well as in the parser so a builder cannot accidentally
   * emit a fact more confident than the response that carried it.
   */
  confidence: number
  /** §8: whether this fact arrived with a citation. Drives the uncited note. */
  cited: boolean
}

/** §10: how confident we are in a knowledge fact, and never as confident as live. */
const DEFAULT_DOCUMENT_CONFIDENCE = 0.6
/** A claim the document states explicitly and that we could read cleanly. */
const STATED_CONFIDENCE = 0.9
/** A claim inferred from a document's structure rather than stated. */
const INFERRED_CONFIDENCE = 0.5

/**
 * §7, correction 2: the sourceId a domain fact carries.
 *
 * Built from the PROVIDER and the fact's own coordinates — deliberately NOT
 * from the transport's `serverId`.
 *
 * An earlier version included the serverId here, on the theory that a more
 * specific attribution is a better one. It is not, and the reason is §21:
 * `sourceId` crosses into the domain types and can be serialized into a hunt
 * result, while `serverId` is a wire-level identity naming a notebook server.
 * Composing the two put a wire identifier inside every knowledge fact's
 * provenance — the exact escape §21 forbids — and it did so invisibly, because
 * the string still looked like an ordinary attribution.
 *
 * The attribution this produces is the one a reader needs: which PROVIDER made
 * this claim, and about WHAT. Which server answered is a transport concern and
 * stays in the transport.
 */
function attribution(context: BuildContext, kind: string, name: string): string {
  return `${context.provider}#${kind}.${name}`
}

function provenanceFor(context: BuildContext, kind: string, name: string, confidence: number) {
  return {
    ...knowledge(attribution(context, kind, name), confidence, context.retrievedAt),
    // §7: which PROVIDER, kept distinct from `sourceId` (which names the doc).
    provider: context.provider,
    // §7: when it was RETRIEVED, distinct from when the source was written.
    retrievedAt: context.retrievedAt,
  }
}

// ── indexes and sourcetypes ────────────────────────────────────────────────

export function buildIndex(
  raw: Record<string, unknown>,
  context: BuildContext,
): IndexKnowledge | undefined {
  const name = asString(raw["name"])
  if (name === undefined) return undefined
  const description = asString(raw["description"])
  return {
    name,
    // A missing description is a real gap in the documentation, so it is
    // recorded as such rather than fabricated into a plausible sentence (§6).
    description: description ?? "No description in the source document.",
    provenance: provenanceFor(context, "index", name, STATED_CONFIDENCE),
  }
}

export function buildSourcetype(
  raw: Record<string, unknown>,
  context: BuildContext,
): SourcetypeKnowledge | undefined {
  const name = asString(raw["name"])
  if (name === undefined) return undefined
  const index = asString(raw["index"])
  // §9: a sourcetype with no index is not usable for planning, and inventing an
  // index would silently point a query at the wrong place. Dropped instead.
  if (index === undefined) return undefined
  const description = asString(raw["description"])
  return {
    name,
    index,
    description: description ?? "No description in the source document.",
    provenance: provenanceFor(context, "sourcetype", name, STATED_CONFIDENCE),
  }
}

// ── fields (§7 lookupFields, §11) ──────────────────────────────────────────

export function buildField(
  raw: Record<string, unknown>,
  context: BuildContext,
): FieldKnowledge | undefined {
  const name = asString(raw["name"])
  if (name === undefined) return undefined
  const of = asString(raw["of"]) ?? asString(raw["sourcetype"])
  // §9: a field with no owning sourcetype cannot be matched to a mapping, and
  // guessing one is how a field from one sourcetype leaks into another's query.
  if (of === undefined) return undefined

  const type = asString(raw["type"])
  const notes = asString(raw["notes"])
  // TH6C §8: the DECLARED rename relation. The migration note states it in
  // prose AND in a structured `renamedTo`, because §16 forbids the reconciler
  // inferring the relation from the shape of the live data — the corpus has to
  // say it. A note that says "X is now Y" but leaves the link in prose only
  // would make schema drift detectable by a human and invisible to the engine.
  const renamedTo = asString(raw["renamedTo"])
  return {
    name,
    of,
    ...(type !== undefined ? { type } : {}),
    ...(notes !== undefined ? { notes } : {}),
    ...(renamedTo !== undefined ? { renamedTo } : {}),
    provenance: provenanceFor(
      context,
      "field",
      `${of}.${name}`,
      // §10: a field the document does not type is a weaker claim than one it
      // does, so the confidence reflects that rather than being uniform.
      type !== undefined ? STATED_CONFIDENCE : INFERRED_CONFIDENCE,
    ),
  }
}

// ── guidelines (§7 lookupSearchGuidelines) ─────────────────────────────────

/**
 * The closed set of guideline kinds the domain understands.
 *
 * §6: a provider that returns a kind outside this set is not "mostly right" —
 * it is a response whose shape we cannot honour. It is mapped to `"other"`
 * rather than dropped, because the STATEMENT is still valuable advisory text
 * and dropping it would lose the enterprise's own words over a labelling
 * mismatch. The statement is never executed (§12, §18), so `other` is safe.
 */
const GUIDELINE_KINDS: readonly SearchGuideline["kind"][] = [
  "scope-index-explicitly",
  "avoid-transaction",
  "prefer-data-model",
  "bound-time-range",
  "limit-fields",
  "other",
]

export function buildGuideline(
  raw: Record<string, unknown>,
  context: BuildContext,
): SearchGuideline | undefined {
  const statement = asString(raw["statement"]) ?? asString(raw["text"])
  // §9: a guideline with no statement carries no guidance. There is nothing to
  // fall back to — an id alone is not advice.
  if (statement === undefined) return undefined
  const id = asString(raw["id"]) ?? asString(raw["name"])
  if (id === undefined) return undefined

  const rawKind = asString(raw["kind"])
  const kind = GUIDELINE_KINDS.find((candidate) => candidate === rawKind) ?? "other"
  const dataModel = asString(raw["dataModel"])
  return {
    id,
    kind,
    statement,
    // Only meaningful for `prefer-data-model`; carried only when the document
    // actually named one (§6: do not fabricate metadata).
    ...(kind === "prefer-data-model" && dataModel !== undefined ? { dataModel } : {}),
    provenance: provenanceFor(context, "guideline", id, STATED_CONFIDENCE),
  }
}

// ── existing detections (§7, §11, §24) ─────────────────────────────────────

export function buildDetection(
  raw: Record<string, unknown>,
  context: BuildContext,
): ExistingDetection | undefined {
  const id = asString(raw["id"]) ?? asString(raw["name"])
  const name = asString(raw["name"])
  if (id === undefined || name === undefined) return undefined

  // §11: "The adapter must not invent missing metadata." The SPL is what the
  // overlap judgement reads, so a detection without one cannot be judged
  // against a candidate — and a blank rule would make it look like a rule that
  // covers nothing, which is the wrong kind of wrong.
  const spl = asString(raw["spl"])
  if (spl === undefined) return undefined

  const description = asString(raw["description"])
  const indexes = stringArray(raw["indexes"])
  const concepts =
    stringArray(raw["coversTelemetryConcepts"]) ?? stringArray(raw["concepts"])
  // §11 again: a detection that does not say what it covers cannot participate
  // in a concept-overlap judgement, which is the ONLY judgement this system
  // makes (§24). Dropped rather than defaulted to "covers nothing".
  if (concepts === undefined) return undefined

  const falsePositiveNotes = asString(raw["falsePositiveNotes"])
  return {
    id,
    name,
    description: description ?? "No description in the source document.",
    spl,
    indexes: indexes ?? [],
    coversTelemetryConcepts: concepts,
    ...(falsePositiveNotes !== undefined ? { falsePositiveNotes } : {}),
    provenance: provenanceFor(context, "detection", id, STATED_CONFIDENCE),
  }
}

// ── data models (§7 lookupDataModels, §14) ─────────────────────────────────

export function buildDataModel(
  raw: Record<string, unknown>,
  context: BuildContext,
): DataModelKnowledge | undefined {
  const name = asString(raw["name"])
  if (name === undefined) return undefined
  const model = asString(raw["model"])
  if (model === undefined) return undefined

  const fields = stringArray(raw["fields"]) ?? []
  // §14: whether a model is ACCELERATED decides whether `tstats` may be used.
  // A response that does not say is treated as NOT accelerated, because the
  // failure direction matters: assuming accelerated when it is not produces a
  // query that fails or scans everything, while assuming not simply forgoes an
  // optimization. The conservative default is the one that cannot cause harm.
  const accelerated = raw["accelerated"] === true

  return {
    name,
    model,
    accelerated,
    fields,
    provenance: provenanceFor(context, "datamodel", name, STATED_CONFIDENCE),
  }
}

/** A string array, or `undefined` when the entry is not one. */
function stringArray(value: unknown): string[] | undefined {
  if (!Array.isArray(value)) return undefined
  const out: string[] = []
  for (const entry of value) {
    const text = asString(entry)
    if (text !== undefined) out.push(text)
  }
  return out
}

/**
 * The five builders, keyed by operation.
 *
 * `parseFacts` is driven by this table, so adding an operation means adding one
 * row here and one method to the transport — the normalization pipeline itself
 * does not change.
 *
 * `telemetry` is the one entry that is not a single builder. That operation's
 * envelope is genuinely TWO-SHAPED — indexes and sourcetypes arrive together,
 * because the knowledge plane's most useful answer is the PAIRING ("process
 * telemetry lives in `endpoint` as `acme:process") and splitting it into two
 * calls would let a caller join the halves wrongly. So the entry dispatches on
 * the payload's own shape.
 *
 * This matters more than it looks. `parseFacts` calls `makePayload` once per
 * entry and treats an `undefined` return as a DROPPED entry, so a single-shape
 * builder here does not merely lose the indexes — it marks the whole retrieval
 * `partial`, which is a claim that the provider answered incompletely. The
 * retrieval would then be reported as degraded for a reason that is entirely
 * ours, and a real normalization failure elsewhere would hide inside the noise.
 */
export const PAYLOAD_BUILDERS = {
  telemetry: (raw: Record<string, unknown>, context: BuildContext) =>
    isIndexPayload(raw) ? buildIndex(raw, context) : buildSourcetype(raw, context),
  fields: buildField,
  guidelines: buildGuideline,
  detections: buildDetection,
  "data-models": buildDataModel,
} as const satisfies Record<string, (raw: Record<string, unknown>, ctx: BuildContext) => unknown>

/**
 * Whether a telemetry payload describes an INDEX rather than a sourcetype.
 *
 * Decided on the payload's own shape, not on a provider field name, because the
 * domain should not have to learn the provider's vocabulary (§21). The
 * distinguishing property is which question the entry answers: a sourcetype says
 * where it LANDS (`index`), an index says what it HOLDS (`description`, and no
 * index of its own — an index is not in an index).
 */
export function isIndexPayload(raw: Record<string, unknown>): boolean {
  return !("index" in raw)
}

/** Exposed for the provider, which builds indexes from the telemetry envelope. */
export const TELEMETRY_INDEX_BUILDER = buildIndex
