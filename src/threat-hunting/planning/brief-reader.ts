/**
 * Reads a brief before its plan is approved: the built-in table, then the
 * approved vocabulary, then (only when those leave it unread) the reading kept
 * for the same brief, then a model.
 *
 * The model is asked once, with the brief masked (`brief-mask.ts`), and may only
 * select from the closed lists, quote the brief, propose phrases for the
 * vocabulary and name needs no concept covers. What it returns is validated in
 * `brief-reading.ts`; a model that fails or answers badly leaves the table's
 * reading with the reason in `uncertainty`, never no hunt.
 */

import { createHash } from "node:crypto"

import { createProvider } from "../../providers/index.ts"
import type { Provider, ProviderRequest } from "../../types/provider.ts"
import type { ThreatInput } from "../types/threat.ts"
import { redactSecrets } from "../../util/redact.ts"
import { decodeSingleObject } from "../autonomy/model/decode.ts"
import { maskBrief } from "./brief-mask.ts"
import {
  BRIEF_CONCEPTS,
  BRIEF_DIMENSIONS,
  BRIEF_SCOPES,
  MAX_PHRASE_WORDS,
  mergeReadings,
  needsModel,
  readDeterministic,
  validateModelReading,
  type BriefReading,
  type ProposedPhrase,
  type VocabularyEntry,
} from "./brief-reading.ts"
import { normaliseBrief } from "./threat-interpreter.ts"

/** How long the reading model may take before the table's reading is used. */
export const BRIEF_MODEL_TIMEOUT_MS = 60_000
const MAX_FAILURE_DETAIL = 200

/** A model that answers one request with text. */
export interface BriefModel {
  readonly name: string
  read(request: { readonly system: string; readonly brief: string; readonly signal: AbortSignal; readonly maxTokens?: number }): Promise<string>
}

/** Where readings and vocabulary are kept (`brief-vocabulary-store.ts`). Every call may fail. */
export interface BriefMemory {
  approved(): Promise<readonly VocabularyEntry[]>
  cached(digest: string): Promise<BriefReading | undefined>
  propose(phrases: readonly ProposedPhrase[], proposedBy: string, runId: string): Promise<void>
  used(entries: readonly VocabularyEntry[]): Promise<void>
  recordReading(runId: string, digest: string, reading: BriefReading): Promise<void>
  recordNeeds(runId: string, needs: BriefReading["unsupported"]): Promise<void>
}

/** The digest a reading is kept under: the brief's words, whatever its spacing or case. */
export function briefDigest(threat: Pick<ThreatInput, "title" | "text">): string {
  return createHash("sha256").update(normaliseBrief(`${threat.title}\n${threat.text}`)).digest("hex")
}

export async function readBrief(input: {
  readonly threat: ThreatInput
  readonly runId: string
  readonly memory?: BriefMemory
  readonly model?: BriefModel
  readonly signal?: AbortSignal
  readonly timeoutMs?: number
}): Promise<BriefReading> {
  const brief = `${input.threat.title}\n${input.threat.text}`
  const digest = briefDigest(input.threat)
  const approved = (await input.memory?.approved().catch(() => undefined)) ?? []
  const first = readDeterministic(brief, approved)
  let reading = first
  if (needsModel(first)) {
    const kept = await input.memory?.cached(digest).catch(() => undefined)
    if (kept !== undefined) reading = mergeReadings(first, kept)
    else if (input.model !== undefined) reading = await askModel(input.model, brief, first, input)
  }
  const used = usedVocabulary(reading, approved)
  if (used.length > 0) await input.memory?.used(used).catch(() => undefined)
  await input.memory?.recordReading(input.runId, digest, reading).catch(() => undefined)
  return reading
}

/** The approved phrases a reading rests on. */
export function usedVocabulary(reading: BriefReading, approved: readonly VocabularyEntry[]): VocabularyEntry[] {
  const items = [...reading.concepts, ...reading.dimensions, ...(reading.scope === undefined ? [] : [reading.scope])]
  return approved.filter((entry) => items.some((item) => item.origin === "vocabulary" && item.quote === entry.phrase && item.value === entry.value))
}

/**
 * Asks a reading model once, under a deadline that holds whether or not the
 * model honours the signal, and parses one JSON object strictly. The answer,
 * or why there is none, in words an analyst can act on (secrets redacted).
 */
export async function askReadingModel(
  model: BriefModel,
  contract: string,
  text: string,
  options: { readonly signal?: AbortSignal; readonly timeoutMs: number; readonly maxTokens?: number },
): Promise<
  | { readonly ok: true; readonly value: Record<string, unknown> }
  | { readonly ok: false; readonly malformed: boolean; readonly reason: string }
> {
  const controller = new AbortController()
  const onAbort = (): void => controller.abort()
  options.signal?.addEventListener("abort", onAbort, { once: true })
  const timer = setTimeout(() => controller.abort(), options.timeoutMs)
  try {
    const deadline = new Promise<never>((_, reject) =>
      controller.signal.addEventListener("abort", () => reject(new Error("aborted")), { once: true }),
    )
    const answer = await Promise.race([
      model.read({ system: contract, brief: text, signal: controller.signal, ...(options.maxTokens === undefined ? {} : { maxTokens: options.maxTokens }) }),
      deadline,
    ])
    const decoded = decodeSingleObject(answer)
    return decoded.ok ? { ok: true, value: decoded.value } : { ok: false, malformed: true, reason: decoded.failure.detail }
  } catch (error) {
    if (options.signal?.aborted === true) throw error
    return {
      ok: false,
      malformed: false,
      reason: controller.signal.aborted
        ? `it did not answer in ${options.timeoutMs}ms`
        : redactSecrets(error instanceof Error ? error.message : String(error)).replace(/\s+/g, " ").slice(0, MAX_FAILURE_DETAIL),
    }
  } finally {
    clearTimeout(timer)
    options.signal?.removeEventListener("abort", onAbort)
  }
}

async function askModel(
  model: BriefModel,
  brief: string,
  first: BriefReading,
  input: { readonly runId: string; readonly memory?: BriefMemory; readonly signal?: AbortSignal; readonly timeoutMs?: number },
): Promise<BriefReading> {
  const masked = maskBrief(brief)
  const answer = await askReadingModel(model, BRIEF_READER_CONTRACT, masked.text, {
    ...(input.signal === undefined ? {} : { signal: input.signal }),
    timeoutMs: input.timeoutMs ?? BRIEF_MODEL_TIMEOUT_MS,
  })
  if (!answer.ok) {
    return withNote(first, answer.malformed
      ? `the reading model answered with no usable JSON: ${answer.reason}`
      : `the reading model failed (${answer.reason}); the brief was read by the table and the vocabulary only`)
  }
  const { reading, phrases } = validateModelReading(answer.value, masked.text, model.name)
  if (phrases.length > 0) await input.memory?.propose(phrases, `model:${model.name}`, input.runId).catch(() => undefined)
  if (reading.unsupported.length > 0) await input.memory?.recordNeeds(input.runId, reading.unsupported).catch(() => undefined)
  return mergeReadings(first, reading)
}

function withNote(reading: BriefReading, note: string): BriefReading {
  return { ...reading, uncertainty: [...reading.uncertainty, note] }
}

/** What the reading model is told. The lists are the code's; the model chooses among them. */
export const BRIEF_READER_CONTRACT = [
  "You read a threat-hunting brief written by a SOC analyst and say what it claims. You do not search, plan or judge.",
  "Placeholders such as <IP_1>, <HOST_1>, <EMAIL_1>, <USER_1> stand for masked values; they carry no meaning of their own.",
  "Answer with exactly one JSON object and nothing else:",
  '{ "concepts": [{ "value": <concept>, "quote": <words of the brief> }],',
  '  "dimensions": [{ "value": <dimension>, "quote": <words of the brief> }],',
  '  "scope": { "value": <scope>, "quote": <words of the brief> } or null,',
  '  "vocabulary": [{ "phrase": <1 to 4 words of the brief>, "kind": "concept" | "dimension" | "scope", "value": <a value of that kind> }],',
  '  "unsupported": [{ "need": <a few words naming what is needed>, "quote": <words of the brief> }] }',
  `concept is one of: ${BRIEF_CONCEPTS.join(", ")}. It names the telemetry the brief needs searched.`,
  `dimension is one of: ${BRIEF_DIMENSIONS.join(", ")}. volume: many events (repeated, brute force, flood). breadth: many different values (scan, spray, enumeration). length: unusually long values. linkage: one stage followed by another, each recorded in its own telemetry (a file arrives, then it runs).`,
  "A relation inside one record is not linkage: a process and its parent, a request and its response, a file and its hash are one event.",
  "A brief about something rare, a one-off, or seen for the first time claims none of these dimensions for that: rare is the opposite of volume, so do not read it as volume. Leave it out.",
  `scope is one of: ${BRIEF_SCOPES.join(", ")}: the side of the estate the ACTOR is on, the one whose activity is hunted (the client that sends, the host that downloads, runs or connects).`,
  "It is never the side of a destination, a remote site or a target: hosts of the estate fetching from outside sites act from inside (internal); an outside client calling a server of the estate acts from outside (external). null when the brief does not say who acts, or says both.",
  "Every quote is copied exactly from the brief. A value with no quote is not claimed: leave it out.",
  `vocabulary: short phrases (at most ${MAX_PHRASE_WORDS} words) inside one of your quotes that mean that value, for wording a keyword list may not know (another language, a spelling such as "bruteforce").`,
  "unsupported: what the brief needs searched that no concept covers (for example running out of memory). Do not force it onto a concept.",
].join("\n")

/** A reading model from `<prefix>_MODEL_*`; undefined when no base URL is set. */
export function readingModelFromEnv(
  env: Readonly<Record<string, string | undefined>>,
  prefix: string,
  fetchImpl?: typeof fetch,
): BriefModel | undefined {
  const baseUrl = env[`${prefix}_MODEL_BASE_URL`]?.trim()
  if (baseUrl === undefined || baseUrl === "") return undefined
  const name = env[`${prefix}_MODEL_NAME`]?.trim()
  if (name === undefined || name === "") throw new Error(`${prefix}_MODEL_NAME is required when ${prefix}_MODEL_BASE_URL is set`)
  let provider: Provider
  try {
    provider = createProvider({
      id: "openai-compatible",
      env: { MODEL_BASE_URL: baseUrl, MODEL_NAME: name, MODEL_API_KEY: env[`${prefix}_MODEL_API_KEY`], MODEL_HEADERS: env[`${prefix}_MODEL_HEADERS`] },
      ...(fetchImpl === undefined ? {} : { fetchImpl }),
    })
  } catch (error) {
    throw new Error((error instanceof Error ? error.message : String(error)).replace(/\bMODEL_/g, `${prefix}_MODEL_`))
  }
  return new ProviderBriefModel(provider, name)
}

/** The model that reads briefs, from `STRONG_MODEL_*`. */
export function briefModelFromEnv(
  env: Readonly<Record<string, string | undefined>>,
  fetchImpl?: typeof fetch,
): BriefModel | undefined {
  return readingModelFromEnv(env, "STRONG", fetchImpl)
}

/** The model that reads advisories and PoCs, from `POC_MODEL_*`, falling back to `STRONG_MODEL_*`. */
export function pocModelFromEnv(
  env: Readonly<Record<string, string | undefined>>,
  fetchImpl?: typeof fetch,
): BriefModel | undefined {
  return (env["POC_MODEL_BASE_URL"]?.trim() ?? "") !== ""
    ? readingModelFromEnv(env, "POC", fetchImpl)
    : readingModelFromEnv(env, "STRONG", fetchImpl)
}

/** A `BriefModel` over any OpenAI-compatible provider. */
export class ProviderBriefModel implements BriefModel {
  readonly name: string
  readonly #provider: Provider

  constructor(provider: Provider, name: string) {
    this.#provider = provider
    this.name = name
  }

  async read(request: { readonly system: string; readonly brief: string; readonly signal: AbortSignal; readonly maxTokens?: number }): Promise<string> {
    const providerRequest: ProviderRequest = {
      model: this.name,
      messages: [
        {
          seq: 1,
          uuid: "brief-reader",
          role: "USER",
          content: [{ type: "text", text: request.brief }],
          timestamp: new Date().toISOString(),
          visibility: "MODEL",
          origin: "SYNTHETIC",
        },
      ],
      system: [{ seq: 0, text: request.system, visibility: "MODEL" }],
      tools: [],
      // A reasoning model spends output tokens before the JSON, as the planner's does.
      maxTokens: request.maxTokens ?? 4_096,
      temperature: 0,
      responseFormat: { kind: "json_object" },
      metadata: { sessionId: "brief-reader", turnIndex: 0, requestIndex: 0, purpose: "conversation" },
    }
    // An empty answer happens now and then on a gateway; one more try, inside the caller's deadline.
    for (let attempt = 1; ; attempt += 1) {
      let text = ""
      for await (const event of this.#provider.stream(providerRequest, request.signal)) {
        if (event.kind === "text_delta") text += event.text
        if (event.kind === "provider_error") throw new Error(`${event.error.kind}: ${event.error.message}`)
      }
      if (text.trim() !== "") return text
      if (attempt >= 2) throw new Error("the reading model returned no text, twice")
    }
  }
}
