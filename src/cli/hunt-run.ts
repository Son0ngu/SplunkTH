/**
 * `--hunt-run <threat.json>` — one command from a threat report to a proposal.
 *
 * WHY THIS MODULE EXISTS SEPARATELY FROM `main.ts`
 *
 * `main.ts` parses flags and owns the terminal; this module owns the RUN. That
 * split is what lets `tests/cli-hunt-run.test.ts` drive the real controller,
 * builder, validator, compiler, backtest and proposal writer without spawning a
 * process or reading `process.argv` — only the providers and the planner are
 * injected, and the production path uses the same functions with none injected.
 *
 * WHAT IT DOES, IN ORDER
 *
 *   threat JSON       validated as `{ id, kind, title, text }`
 *   planner           `--provider deepseek` → `ModelHuntPlanner` over the real
 *                     transport
 *   evidence plane    `SplunkMCPProvider` over the configured live MCP endpoint;
 *                     missing configuration is refused, never replaced by a fixture
 *   hunt              `HuntController.run(threat)`
 *   detection         `outcome.detection`, when the deterministic builder made
 *                     one — never invented here
 *   proposal          IR → validator → compiler → backtest over a proven-disjoint
 *                     window → `buildProposal` → the document on disk
 *
 * WHAT IT DELIBERATELY DOES NOT DO
 *
 * It never records a decision. A proposal is the last MACHINE artifact; the
 * decision belongs to `--review` on an interactive terminal. It never passes the
 * `plan` to `buildProposal` either — `readProposalDocument` refuses a plan it
 * cannot verify, so carrying one would make the document unreviewable. That is
 * the proposal reader cannot verify one; the CLI path therefore omits it.
 *
 * It never synthesises the human's no-exclusions justification. If the rule has
 * no exclusions and the validator says one is required, no proposal is written
 * and the command says so — an invented justification would be a human's
 * judgement written by a machine.
 */

import type { BriefReading } from "../threat-hunting/planning/brief-reading.ts"
import type { HuntSeed } from "../threat-hunting/planning/exploit-observables.ts"
import { readFileSync } from "node:fs"
import { resolve } from "node:path"

import {
  HuntController,
  type HuntOutcome,
} from "../threat-hunting/autonomy/hunt-controller.ts"
import type { ThreatHuntActionBoundary } from "../threat-hunting/runtime/action-executor.ts"
import { analysisTraceData, queryTraceData, resultTraceData } from "../threat-hunting/runtime/trace-facts.ts"
import { summaryLines } from "../threat-hunting/autonomy/hunt-summary.ts"
import { CachedSplunkProvider, ProviderCache, type FieldCatalogue } from "../threat-hunting/splunk/cached-provider.ts"
import type { EntityHistory } from "../threat-hunting/autonomy/entity-history.ts"
import type { JsonValue } from "../types/json.ts"
import type { KnownBenignRegistry } from "../threat-hunting/analysis/recurrence.ts"
import type { WhitelistRegistry } from "../threat-hunting/analysis/whitelist.ts"
import type { HuntLesson } from "../threat-hunting/analysis/hunt-lessons.ts"
import type { HuntTraceData } from "../threat-hunting/runtime/types.ts"
import type { HuntPlanner } from "../threat-hunting/autonomy/planner.ts"
import { DEFAULT_HUNT_BUDGET as DEFAULT_PLANNER_BUDGET } from "../threat-hunting/autonomy/budget.ts"
import { DeepSeekPlannerTransport } from "../threat-hunting/autonomy/model/deepseek-planner-transport.ts"
import { ModelHuntPlanner } from "../threat-hunting/autonomy/model/model-hunt-planner.ts"
import { parseStructuredOutputMode } from "../threat-hunting/autonomy/model/schema.ts"
import { DEFAULT_HUNT_BUDGET as DEFAULT_QUERY_BUDGET } from "../threat-hunting/hunt-orchestrator.ts"
import { HuntOrchestrator } from "../threat-hunting/hunt-orchestrator.ts"
import type { KnowledgeProvider } from "../threat-hunting/knowledge/knowledge-provider.ts"
import { BOTSV1_KNOWLEDGE } from "../threat-hunting/knowledge/botsv1-knowledge.ts"
import { StaticKnowledgeProvider, type StaticKnowledgeConfig } from "../threat-hunting/knowledge/static-knowledge-provider.ts"
import { UnavailableKnowledgeProvider } from "../threat-hunting/knowledge/unavailable-knowledge-provider.ts"
import type { SplunkProvider } from "../threat-hunting/splunk/splunk-provider.ts"
import { SplunkMCPProvider } from "../threat-hunting/splunk/splunk-mcp-provider.ts"
import { HttpSplunkMCPTransport } from "../threat-hunting/splunk/mcp/splunk-mcp-client.ts"
import { parseDetection } from "../threat-hunting/detection/detection-ir.ts"
import { DetectionCompiler } from "../threat-hunting/detection/detection-compiler.ts"
import { DetectionValidator } from "../threat-hunting/detection/detection-validator.ts"
import type {
  DetectionValidationContext,
  ValidationResult,
} from "../threat-hunting/detection/detection-validator.ts"
import { BacktestEngine } from "../threat-hunting/detection/backtest-engine.ts"
import { proposeBacktest } from "../threat-hunting/detection/backtest-window.ts"
import {
  buildProposal,
  type AdmissibleValidation,
  type EvaluableBacktest,
} from "../threat-hunting/detection/detection-proposal.ts"
import type { ReconciledEnvironment } from "../threat-hunting/reconciliation/types.ts"
import type { ThreatInput, ThreatInputKind } from "../threat-hunting/types/threat.ts"
import { createProvider } from "../providers/index.ts"
import { writeProposalDocument } from "./proposal-writer.ts"

// ── options ─────────────────────────────────────────────────────────────────

/**
 * The seams a test may replace.
 *
 * Every one is OPTIONAL and the production path leaves them all unset. That is
 * the distinction from a test-only branch: the CLI always calls the same
 * function, and a test substitutes a component at its boundary rather than
 * reaching into a mode that production never runs.
 */
export interface HuntRunDependencies {
  readonly planner?: HuntPlanner
  readonly splunk?: SplunkProvider
  readonly knowledge?: KnowledgeProvider
  readonly signal?: AbortSignal
  readonly now?: () => Date
  readonly actionExecutor?: ThreatHuntActionBoundary
  /** Where routine behaviour is kept between hunts; without it a hunt keeps what it measures to itself. */
  readonly knownBenign?: KnownBenignRegistry
  /** The whitelist rules analysts wrote; without it a hunt labels nothing by rule. */
  readonly whitelist?: WhitelistRegistry
  /** What earlier hunts know about an entity; shown to the planner as a label. */
  readonly entityHistory?: EntityHistory
  /** The brief as read and approved before the plan; absent, the hunt reads it with the table. */
  readonly briefReading?: BriefReading
  /** Values the hunt starts from (an approved observable set). */
  readonly seeds?: readonly HuntSeed[]
  /** Lessons from earlier confirmed hunts of the same kind of brief. */
  readonly lessons?: readonly HuntLesson[]
  /** Field profiles kept between processes, so a hunt does not profile the estate again. */
  readonly fieldCatalogue?: FieldCatalogue
  readonly onOutcome?: (input: {
    outcome: HuntOutcome
    controller: HuntController
    startedAt: string
    finishedAt: string
  }) => void
}

export interface HuntRunOptions {
  readonly threatPath: string
  readonly providerId: string
  /** Model id for `--provider deepseek`; unset uses the provider default. */
  readonly model?: string
  /**
   * A HUMAN's recorded reason for a rule that carries no exclusions.
   *
   * Never generated here. §3 requires the answer to travel with the rule to the
   * approver; a machine-invented sentence would be a human judgement with no
   * human behind it. Supplying it is how an operator states the case for a rule
   * that needs no exclusions.
   */
  readonly noExclusionsJustification?: string
  /** Where the proposal goes. Defaults to `proposal-<threat id>.json` in cwd. */
  readonly proposalPath?: string
  /** Environment for provider selection; defaults to `process.env`. */
  readonly env?: Readonly<Record<string, string | undefined>>
  /** `data` is the structured form of the fact a line states; see `trace-facts.ts`. */
  readonly write: (line: string, data?: HuntTraceData) => void
  readonly dependencies?: HuntRunDependencies
}

// ── threat JSON ─────────────────────────────────────────────────────────────

const THREAT_KINDS: ReadonlySet<string> = new Set([
  "idea",
  "poc",
  "cve",
  "threat-intelligence",
  "existing-rule",
])

function nonEmptyString(value: unknown, field: string, source: string): string {
  if (typeof value !== "string" || value.trim() === "") {
    throw new Error(`${source}: \`${field}\` must be a non-empty string`)
  }
  return value
}

/**
 * Read a threat JSON.
 *
 * The plan's minimal contract is `{ id, kind, title, text }`, and this refuses
 * rather than defaulting any of them: `id` is the provenance every downstream
 * record cites, and a defaulted id would make two different reports look like
 * the same hunt. `references` is optional because the interpreter already
 * treats it as free text for the audit trail.
 */
export function readThreatInput(text: string, source = "threat file"): ThreatInput {
  let parsed: unknown
  try {
    parsed = JSON.parse(text)
  } catch (error) {
    throw new Error(`${source} is not valid JSON: ${error instanceof Error ? error.message : String(error)}`)
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    throw new Error(`${source}: expected one JSON object with { id, kind, title, text }`)
  }

  const raw = parsed as Record<string, unknown>
  const id = nonEmptyString(raw["id"], "id", source)
  const title = nonEmptyString(raw["title"], "title", source)
  const body = nonEmptyString(raw["text"], "text", source)
  const kind = nonEmptyString(raw["kind"], "kind", source)
  if (!THREAT_KINDS.has(kind)) {
    throw new Error(
      `${source}: \`kind\` is ${JSON.stringify(kind)}; expected one of ${[...THREAT_KINDS].join(", ")}`,
    )
  }

  const references = raw["references"]
  if (
    references !== undefined &&
    (!Array.isArray(references) || references.some((entry) => typeof entry !== "string"))
  ) {
    throw new Error(`${source}: \`references\`, when present, must be an array of strings`)
  }

  return {
    id,
    kind: kind as ThreatInputKind,
    title,
    text: body,
    ...(references === undefined ? {} : { references: references as readonly string[] }),
  }
}

// ── provider selection ──────────────────────────────────────────────────────

/**
 * One hour, not a day.
 *
 * Profiling is anchored at each sourcetype's last event and scans that slice
 * with `fieldsummary`; a 24h slice on a busy index exceeds the MCP tool's
 * 60-second timeout. The count is a SAMPLE, and the profile reports the window
 * it was measured over.
 */
const DEFAULT_DISCOVERY_LOOKBACK_SECONDS = 60 * 60
const PROVIDER_CACHES = new Map<string, ProviderCache>()

export interface EvidencePlane {
  readonly splunk: SplunkProvider
  /** What the summary must say about where the evidence came from. */
  readonly label: string
  /** A metadata-only liveness probe; it runs no search. */
  ping(signal?: AbortSignal): Promise<void>
}

export interface KnowledgePlane {
  readonly knowledge: KnowledgeProvider
  readonly label: string
}

/**
 * `SPLUNK_MCP_INDEXES` is the caller-side allowlist, not an MCP-server name.
 *
 * `SplunkMCPProvider` requires an explicit `discoveryIndexes` because an empty
 * default would read as "this estate has no indexes" — so a live endpoint with
 * no allowlist is a configuration error, and refusing names the variable rather
 * than discovering everything and hoping.
 */
function parseIndexAllowlist(value: string | undefined): readonly string[] {
  return (value ?? "")
    .split(",")
    .map((entry) => entry.trim())
    .filter((entry) => entry.length > 0)
}

/** Optional `earliest,latest` pair (ISO 8601). Half-open: `latest` is exclusive. */
function parseEstateWindow(
  value: string | undefined,
): { earliest: string; latest: string } | undefined {
  if (value === undefined || value.trim() === "") return undefined
  const [earliest, latest, ...rest] = value.split(",").map((entry) => entry.trim())
  if (earliest === undefined || latest === undefined || rest.length > 0) {
    throw new Error(
      "SPLUNK_MCP_ESTATE_WINDOW must be two ISO instants separated by a comma: `earliest,latest`",
    )
  }
  if (!Number.isFinite(Date.parse(earliest)) || !Number.isFinite(Date.parse(latest))) {
    throw new Error(
      `SPLUNK_MCP_ESTATE_WINDOW is not a readable interval: ${JSON.stringify(value)}`,
    )
  }
  return { earliest, latest }
}

export function evidencePlane(env: Readonly<Record<string, string | undefined>>, catalogue?: FieldCatalogue): EvidencePlane {
  const endpoint = env["SPLUNK_MCP_ENDPOINT"]?.trim()
  if (endpoint === undefined || endpoint === "") {
    throw new Error(
      "SPLUNK_MCP_ENDPOINT is not configured. SplunkTH MVP has no synthetic evidence fallback.",
    )
  }

  const discoveryIndexes = parseIndexAllowlist(env["SPLUNK_MCP_INDEXES"])
  if (discoveryIndexes.length === 0) {
    throw new Error(
      `SPLUNK_MCP_ENDPOINT is set but SPLUNK_MCP_INDEXES is empty: the live adapter requires an ` +
        "explicit index allowlist, because an empty one would read as \"this estate has no indexes\"",
    )
  }
  const estateWindow = parseEstateWindow(env["SPLUNK_MCP_ESTATE_WINDOW"])

  const transport = new HttpSplunkMCPTransport({
    endpoint,
    budget: DEFAULT_QUERY_BUDGET,
  })
  const splunk = new SplunkMCPProvider({
    transport,
    discoveryIndexes,
    discoveryLookbackSeconds: DEFAULT_DISCOVERY_LOOKBACK_SECONDS,
    // Eight more windows of history, so a sourcetype that went quiet is still found.
    discoveryHistoryWindows: 8,
    // A Windows estate splits one raw sourcetype into 150+ fields; the default
    // 100-field cap can cut the lowercase `new_process_name` (the basename) and
    // leave only `New_Process_Name` (the full path), which a rule's actor never
    // matches exactly.
    maxProfiledFields: 200,
    ...(estateWindow === undefined ? {} : { estateWindow }),
  })
  // One memory per endpoint for the life of the process: the hunts of a
  // console, or the runs of an evaluation, stop repeating each other's
  // discovery and searches.
  let cache = PROVIDER_CACHES.get(endpoint)
  if (cache === undefined) {
    cache = new ProviderCache()
    PROVIDER_CACHES.set(endpoint, cache)
  }
  return {
    splunk: new CachedSplunkProvider(splunk, cache, catalogue),
    label: "live Splunk MCP",
    ping: (signal?: AbortSignal) => transport.ping(signal),
  }
}

/**
 * Choose only reviewed knowledge that belongs to the configured estate.
 *
 * BOTSv1 is the sole reviewed static pack currently shipped. Every other
 * estate receives an explicit unavailable provider so a missing integration is
 * recorded as unknown instead of silently importing ACME fixture facts.
 */
export function knowledgePlane(
  env: Readonly<Record<string, string | undefined>>,
): KnowledgePlane {
  // An estate's own reviewed pack, as a JSON file. This is how a new estate is
  // onboarded without touching code; it takes precedence over the shipped lab pack.
  const packPath = env["SPLUNKTH_KNOWLEDGE_PACK"]?.trim()
  if (packPath !== undefined && packPath !== "") {
    const pack = JSON.parse(readFileSync(resolve(packPath), "utf8")) as StaticKnowledgeConfig
    for (const key of ["indexes", "sourcetypes", "fields"] as const) {
      if (!Array.isArray(pack[key])) throw new Error(`knowledge pack ${packPath}: \`${key}\` must be an array`)
    }
    if (typeof pack.sourceId !== "string" || pack.sourceId === "") {
      throw new Error(`knowledge pack ${packPath}: \`sourceId\` must be a non-empty string`)
    }
    const knowledge = new StaticKnowledgeProvider(pack)
    return { knowledge, label: `reviewed static pack (${knowledge.sourceId}, from ${packPath})` }
  }
  const indexes = parseIndexAllowlist(env["SPLUNK_MCP_INDEXES"])
  if (indexes.length === 1 && indexes[0] === "botsv1") {
    const knowledge = new StaticKnowledgeProvider(BOTSV1_KNOWLEDGE)
    return { knowledge, label: `reviewed static pack (${knowledge.sourceId})` }
  }
  const knowledge = new UnavailableKnowledgeProvider()
  return { knowledge, label: "unavailable (no reviewed pack configured)" }
}

/** How long one live planner turn may take, for the transport and the controller alike. */
const PLANNER_TIMEOUT_MS = 180_000

export function plannerFor(
  providerId: string,
  _threat: ThreatInput,
  env: Readonly<Record<string, string | undefined>>,
  model: string | undefined,
): { planner: HuntPlanner; label: string } {
  switch (providerId) {
    case "deepseek":
    case "openai-compatible": {
      const provider = createProvider({
        id: providerId,
        env: { ...env },
        ...(model === undefined ? {} : { model }),
      })
      return {
        planner: new ModelHuntPlanner({
          // One deadline: the transport's own must not fire before the controller's.
          transport: new DeepSeekPlannerTransport(provider, { timeoutMs: PLANNER_TIMEOUT_MS, ...(model === undefined ? {} : { model }) }),
          structuredOutput: parseStructuredOutputMode(env["MODEL_STRUCTURED_OUTPUT"]),
        }),
        label: `model (${providerId}${model === undefined ? "" : `, ${model}`})`,
      }
    }
    default:
      throw new Error(
        `unknown provider "${providerId}" for --hunt-run (expected "deepseek" or "openai-compatible")`,
      )
  }
}

// ── the proposal pipeline ───────────────────────────────────────────────────

function shift(iso: string, deltaSeconds: number): string {
  return new Date(new Date(iso).getTime() + deltaSeconds * 1000).toISOString()
}

const WEEK_SECONDS = 7 * 24 * 60 * 60

/**
 * The estate's most recent week, and the week before it — the rule is written
 * from the first and scored on the second. Both come off the ESTATE's clock,
 * never the wall clock: a window anchored to `new Date()` searches a period the
 * estate may demonstrably have no data in.
 */
function holdingOut(domain: { earliest: string; latest: string }): {
  generating: readonly { earliest: string; latest: string }[]
  backtest: { earliest: string; latest: string }
} {
  return {
    generating: [{ earliest: shift(domain.latest, -WEEK_SECONDS), latest: domain.latest }],
    backtest: {
      earliest: shift(domain.latest, -2 * WEEK_SECONDS),
      latest: shift(domain.latest, -WEEK_SECONDS),
    },
  }
}

/**
 * The time domain to anchor windows on.
 *
 * A provider that states one is taken at its word. One that does not (a live
 * adapter configured without `estateWindow`) is asked for its indexes' extents;
 * the +1s correction is `estateWindowFromExtent`'s rule — the extent's `latest`
 * is inclusive where a domain is exclusive. No extent at all means no window
 * can be anchored, and refusing is the honest answer.
 */
async function domainOf(splunk: SplunkProvider): Promise<{ earliest: string; latest: string } | undefined> {
  if (splunk.estateWindow !== undefined) return splunk.estateWindow

  let indexes
  try {
    indexes = await splunk.discoverIndexes()
  } catch {
    return undefined
  }
  const extents = indexes.flatMap((index) => {
    if (index.earliest === undefined || index.latest === undefined) return []
    const earliest = Date.parse(index.earliest)
    const latest = Date.parse(index.latest)
    if (!Number.isFinite(earliest) || !Number.isFinite(latest)) return []
    return [{ earliest, latest }]
  })
  if (extents.length === 0) return undefined
  const earliest = Math.min(...extents.map((extent) => extent.earliest))
  const latest = Math.max(...extents.map((extent) => extent.latest))
  return {
    earliest: new Date(earliest).toISOString(),
    latest: new Date(latest + 1000).toISOString(),
  }
}

/**
 * What the validator may assume, READ OFF the snapshot the hunt reconciled.
 *
 * `certifiedFields` is `undefined` when the evidence plane did not answer — the
 * outage case — and a list (possibly empty) otherwise. Conflating "nothing was
 * certified" with "the checks did not run" is exactly the failure the context
 * type documents.
 */
function validationContext(environment: ReconciledEnvironment): DetectionValidationContext {
  const profile = environment.profile
  return {
    indexNames: profile.indexes.map((index) => index.name),
    fieldCoverage: profile.fields.map((field) => ({
      sourcetype: field.sourcetype,
      field: field.name,
      coverage: field.coverage,
    })),
    ...(environment.evidenceAvailability === "unavailable"
      ? {}
      : {
          certifiedFields: [
            ...new Set(
              profile.fields.filter((field) => field.coverage > 0).map((field) => field.name),
            ),
          ],
        }),
    environment: profile,
  }
}

/**
 * Narrow a validation to the admissible shape `buildProposal` accepts, or say
 * why it cannot be narrowed. Spelled out rather than cast: a cast would assert
 * admissibility instead of having checked it.
 */
function admitted(validation: ValidationResult): AdmissibleValidation | undefined {
  if (validation.admissible !== true || validation.unavailableReason !== undefined) return undefined
  return {
    admissible: true,
    failures: validation.failures,
    ...(validation.noExclusionsJustification === undefined
      ? {}
      : { noExclusionsJustification: validation.noExclusionsJustification }),
  }
}

// ── the command ─────────────────────────────────────────────────────────────

/** The default and the most searches one hunt's planner may order (`SPLUNKTH_HUNT_MAX_SEARCHES`). */
export const DEFAULT_HUNT_SEARCHES = 15
export const MAX_HUNT_SEARCHES = 50
const MIN_HUNT_SEARCHES = 5

/**
 * The planner's search budget, from one number. Two thirds may be rankings and
 * a third raw reads (one per entity a conclusion may name); a search takes
 * about two planner turns (the action, and reading its result); a longer hunt
 * may open a few more sources. A value that is not a number in range stops the
 * hunt: a typo must not mean "unlimited".
 */
export function huntSearchBudget(env: Readonly<Record<string, string | undefined>>): {
  maxTotalQueries: number
  maxAggregateSearches: number
  maxEvidenceSearches: number
  maxPlannerTurns: number
  maxTelemetryVerifications: number
} {
  const raw = (env["SPLUNKTH_HUNT_MAX_SEARCHES"] ?? "").trim()
  const searches = raw === "" ? DEFAULT_HUNT_SEARCHES : Number(raw)
  if (!Number.isInteger(searches) || searches < MIN_HUNT_SEARCHES || searches > MAX_HUNT_SEARCHES) {
    throw new Error(`SPLUNKTH_HUNT_MAX_SEARCHES must be a whole number from ${MIN_HUNT_SEARCHES} to ${MAX_HUNT_SEARCHES}`)
  }
  return {
    maxTotalQueries: searches,
    maxAggregateSearches: Math.ceil((searches * 2) / 3),
    maxEvidenceSearches: Math.max(3, Math.floor(searches / 3)),
    maxPlannerTurns: searches * 2,
    // Opening a source the brief's wording did not point at costs one of these.
    maxTelemetryVerifications: 6 + Math.floor((searches - DEFAULT_HUNT_SEARCHES) / 10 + (searches < DEFAULT_HUNT_SEARCHES ? 1 : 0)),
  }
}

export async function runHunt(options: HuntRunOptions): Promise<number> {
  const env = options.env ?? process.env
  const now = options.dependencies?.now ?? (() => new Date())
  const isoNow = (): string => now().toISOString()

  let threat: ThreatInput
  let source: string
  try {
    source = resolve(options.threatPath)
    threat = readThreatInput(readFileSync(source, "utf8"), source)
  } catch (error) {
    options.write(`cannot run: ${messageOf(error)}`)
    return 2
  }

  const selectedKnowledge =
    options.dependencies?.knowledge === undefined
      ? knowledgePlane(env)
      : {
          knowledge: options.dependencies.knowledge,
          label: `injected (${options.dependencies.knowledge.sourceId})`,
        }
  const knowledge = selectedKnowledge.knowledge
  const knowledgeLabel = selectedKnowledge.label

  let plane: EvidencePlane
  let planner: HuntPlanner
  let plannerLabel: string
  try {
    plane =
      options.dependencies?.splunk === undefined
        ? evidencePlane(env, options.dependencies?.fieldCatalogue)
        : {
            splunk: options.dependencies.splunk,
            label: "injected provider",
            ping: async () => {},
          }
    const selected =
      options.dependencies?.planner === undefined
        ? plannerFor(options.providerId, threat, env, options.model)
        : { planner: options.dependencies.planner, label: "injected (test)" }
    planner = selected.planner
    plannerLabel = selected.label
  } catch (error) {
    options.write(`cannot run: ${messageOf(error)}`)
    return 2
  }

  const controller = new HuntController({
    knowledge,
    splunk: plane.splunk,
    planner,
    queryBudget: DEFAULT_QUERY_BUDGET,
    // Wider than the test-sized default: a real estate holds more history than
    // one search window, so the planner needs room to sweep and drill down.
    // Every search still passes the guard and the SOC approval gate.
    huntBudget: {
      ...DEFAULT_PLANNER_BUDGET,
      // How many searches the planner may order, and what follows from that number.
      ...huntSearchBudget(options.env ?? process.env),
      // Eight windows of history per sourcetype are read for when it was busy.
      maxActivityProfileSearches: 8,
      // A live model sometimes wraps its JSON in prose; the decoder refuses it
      // (by design) and feeds back, so allow a few corrections, not two.
      maxInvalidActions: 4,
      // A model behind a proxy fails in runs; two failures in a row were ending
      // live hunts one step before their conclusion.
      maxPlannerFailures: 4,
    },
    // The estate decides what can be asked: every live sourcetype and field.
    estateSources: true,
    // The brief is restated as questions first, and every search answers one.
    // That is a protocol with the model planner; an injected planner follows
    // whatever script its caller wrote.
    questionPlan: options.dependencies?.planner === undefined,
    // A short read of the latest matching events before each aggregate: no
    // match, or a field none of them carries, is refused before a long search.
    fieldPreflight: options.dependencies?.planner === undefined,
    // A reasoning model reading a whole estate's state can think past 90s.
    plannerTimeoutMs: PLANNER_TIMEOUT_MS,
    now,
    ...(options.dependencies?.actionExecutor === undefined
      ? {}
      : { actionExecutor: options.dependencies.actionExecutor }),
    ...(options.dependencies?.knownBenign === undefined ? {} : { knownBenign: options.dependencies.knownBenign }),
    ...(options.dependencies?.whitelist === undefined ? {} : { whitelist: options.dependencies.whitelist }),
    ...(options.dependencies?.entityHistory === undefined ? {} : { entityHistory: options.dependencies.entityHistory }),
    ...(options.dependencies?.briefReading === undefined ? {} : { briefReading: options.dependencies.briefReading }),
    ...(options.dependencies?.seeds === undefined ? {} : { seeds: options.dependencies.seeds }),
    ...(options.dependencies?.lessons === undefined ? {} : { lessons: options.dependencies.lessons }),
  })

  options.write(`threat        ${threat.id} (${threat.kind}) — ${threat.title}`)
  options.write(`planner       ${plannerLabel}`)
  options.write(`evidence      ${plane.label}`)
  options.write(`knowledge     ${knowledgeLabel}`)
  options.write("phase         environment — loading knowledge and profiling live Splunk fields")

  const signal = options.dependencies?.signal ?? new AbortController().signal
  const startedAt = isoNow()
  let reportedTurns = 0
  let reportedPlannerRecords = 0
  let reportedEvidenceEntries = 0
  const queryStates = new Map<string, string>()
  const reportProgress = (): void => {
    const turns =
      controller.huntBudget.maxPlannerTurns - controller.budgetRemaining.plannerTurnsRemaining
    while (reportedTurns < turns) {
      reportedTurns += 1
      options.write(`progress      turn ${reportedTurns} — planner call started`)
    }

    const plannerRecords = controller.plannerLedger.all()
    for (let index = reportedPlannerRecords; index < plannerRecords.length; index += 1) {
      const record = plannerRecords[index]
      if (record === undefined) continue
      options.write(
        `action        turn ${record.plannerTurn}: ${record.chosenAction?.type ?? "(planner call)"} — ` +
          `${record.validation.accepted ? record.execution.status : "refused"}; ${record.execution.detail}`,
      )
    }
    reportedPlannerRecords = plannerRecords.length

    const evidenceEntries = controller.evidenceLedger.all()
    for (let index = reportedEvidenceEntries; index < evidenceEntries.length; index += 1) {
      const entry = evidenceEntries[index]
      if (entry === undefined) continue
      options.write(
        `analysis      ${entry.id} — ${entry.stance} confidence=${Math.round(entry.confidence * 100)}%; ${entry.finding}`,
        analysisTraceData(entry, controller.queryLedger.all()),
      )
    }
    reportedEvidenceEntries = evidenceEntries.length

    for (const record of controller.queryLedger.all()) {
      const previous = queryStates.get(record.id)
      const executableSpl =
        record.executedSPL ?? record.guardDecision.rewrittenSpl ?? record.generatedSPL
      if (previous === undefined) {
        // The public trace preserves the trust order: final guarded SPL exists
        // before an MCP execution is described as started.
        options.write(`mcp-spl       ${record.id} — ${executableSpl}`)
        options.write(
          `mcp-query     ${record.id} — ${record.stage.toLowerCase()} guard=${record.guardDecision.status} status=${record.executionStatus}`,
          queryTraceData(record),
        )
      }
      if (record.executionStatus !== "pending" && previous !== record.executionStatus) {
        const summary = record.resultSummary
        options.write(
          `mcp-result    ${record.id} — status=${record.executionStatus}` +
            (summary === undefined
              ? record.failure === undefined
                ? ""
                : ` error=${record.failure.category}`
              : ` events=${summary.totalEvents} rows=${summary.returnedRows}` +
                (summary.elapsedMs === undefined ? "" : ` elapsed=${summary.elapsedMs}ms`)),
          resultTraceData(record, controller.surfaced),
        )
      }
      queryStates.set(record.id, record.executionStatus)
    }
  }
  const progressTimer = setInterval(reportProgress, 250)
  progressTimer.unref()
  let outcome
  try {
    outcome = await controller.run(threat, { signal })
  } finally {
    clearInterval(progressTimer)
    reportProgress()
  }
  options.dependencies?.onOutcome?.({
    outcome,
    controller,
    startedAt,
    finishedAt: isoNow(),
  })
  options.write(`phase         complete — autonomous loop stopped: ${outcome.termination}`)

  options.write(
    `verdict       ${outcome.finalStatus} (${outcome.termination}) — ${outcome.terminationDetail}`,
  )
  // The summary travels twice: as lines a person reads in the trace, and as
  // data on the first of them, so a view renders it without parsing prose.
  const [headline, ...rest] = summaryLines(outcome.summary)
  options.write(`summary       ${headline ?? ""}`, { kind: "summary", summary: outcome.summary as unknown as JsonValue })
  for (const line of rest) options.write(`summary       ${line}`)
  options.write(
    `record        ${outcome.plannerTurns} planner turn(s), ${outcome.plannerRecordIds.length} planner record(s), ` +
      `${outcome.reconciliationRecordIds.length} reconciliation record(s), snapshot ${outcome.snapshotId}`,
  )

  // WHY THE REFUSALS ARE PRINTED
  //
  // `verdict` names the termination (`repeated-invalid-actions`) but not the
  // reason, and the reason is the only actionable part. A model planner against a
  // live endpoint fails by returning a payload the protocol does not accept, and
  // without this line the operator sees "the planner was wrong twice" and has no
  // way to learn HOW — which turns a one-line diagnosis into writing a probe.
  //
  // Every refused turn is on the ledger already; this reads it rather than
  // re-deriving anything, so what is printed is what was recorded.
  for (const entry of controller.plannerLedger.forHunt(outcome.huntId)) {
    if (entry.validation.accepted) continue
    const codes =
      entry.validation.violations.map((violation) => violation.code).join(", ") || "no violation recorded"
    options.write(
      `refused       turn ${entry.plannerTurn}: ${entry.chosenAction?.type ?? "(no type)"} — ${codes}`,
    )
    for (const violation of entry.validation.violations) {
      options.write(`              ${violation.message}`)
    }
  }
  for (const entry of controller.plannerLedger.forHunt(outcome.huntId)) {
    if (entry.plannerCall.status === "ok") continue
    options.write(
      `planner-call  turn ${entry.plannerTurn}: ${entry.plannerCall.status} — ${entry.plannerCall.failure ?? "no detail"}`,
    )
  }

  const candidate = outcome.detection
  if (candidate === undefined) {
    options.write(
      "detection     none — the deterministic builder produced no candidate for this hunt, so there is no proposal",
    )
    return 0
  }

  const snapshot = controller.snapshots.get(outcome.snapshotId)
  if (snapshot === undefined) {
    options.write(
      `cannot propose: the hunt names snapshot ${outcome.snapshotId}, but the controller recorded no such snapshot`,
    )
    return 1
  }
  const environment = snapshot.environment

  try {
    const ir = parseDetection(candidate)
    const validation = new DetectionValidator().validate(
      ir,
      validationContext(environment),
      options.noExclusionsJustification === undefined
        ? {}
        : { noExclusionsJustification: options.noExclusionsJustification },
    )
    const admissible = admitted(validation)
    if (admissible === undefined) {
      const why =
        validation.unavailableReason ??
        validation.failures.map((failure) => `${failure.code}: ${failure.detail}`).join("; ")
      options.write(`detection     ${candidate.id} did not validate, so no proposal was written: ${why}`)
      return 1
    }

    const domain = await domainOf(plane.splunk)
    if (domain === undefined) {
      options.write(
        "cannot propose: the evidence plane states no time domain and reports no index extents, so " +
          "a backtest window disjoint from the rule's own period cannot be proven",
      )
      return 1
    }

    const weeks = holdingOut(domain)
    const window = proposeBacktest(candidate, {
      generating: weeks.generating,
      earliest: weeks.backtest.earliest,
      latest: weeks.backtest.latest,
    })

    const plan = new DetectionCompiler().compile({
      ir,
      reconciled: environment,
      window,
      compiledAt: isoNow(),
    })

    // The orchestrator here is not a second hunt: it is the guarded-search entry
    // point `BacktestEngine` requires (§4 — the only route to a search).
    const backtest = await new BacktestEngine({
      hunt: new HuntOrchestrator({
        knowledge,
        splunk: plane.splunk,
        budget: DEFAULT_QUERY_BUDGET,
      }),
      splunk: plane.splunk,
      queryBudget: DEFAULT_QUERY_BUDGET,
      environment: environment.profile,
    }).run(ir, window, plan)

    if (!backtest.evaluable) {
      options.write(
        `cannot propose: the backtest over ${window.earliest} → ${window.latest} did not run, so ` +
          "there is no proposal to review (BacktestResult.evaluable is false)",
      )
      return 1
    }
    const evaluable: EvaluableBacktest = { ...backtest, evaluable: true }

    const proposal = buildProposal({
      candidate,
      ir,
      validation: admissible,
      backtest: evaluable,
      falsePositives: {
        findings: [],
        unattributed: 0,
        predicted: [...candidate.knownFalsePositives],
        observed: [],
      },
      cost: { measured: [], unreliable: true },
      existingDetection: candidate.existingDetection,
      overlapAtProposal: candidate.existingDetection,
      // `plan` is deliberately omitted — see the header.
      openQuestions: [],
      now: isoNow,
    })

    const proposalPath =
      options.proposalPath ?? resolve(`proposal-${threat.id}.json`)
    writeProposalDocument(proposalPath, proposal)

    options.write(
      `backtest      ${window.earliest} → ${window.latest} (disjointness proven), ` +
        `${backtest.firings} firing(s)`,
    )
    options.write(`proposal      ${proposal.id} — ${proposal.outcome.kind}/${proposal.outcome.adequacy}`)
    options.write(`written       ${proposalPath}`)
    return 0
  } catch (error) {
    options.write(`cannot propose: ${messageOf(error)}`)
    return 1
  }
}

function messageOf(error: unknown): string {
  return error instanceof Error ? error.message : String(error)
}
