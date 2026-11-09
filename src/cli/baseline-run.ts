/**
 * `--baseline` — PEAK-02's estate profile, reached from the CLI.
 *
 * WHAT IT DOES
 *
 * One bounded profile of one index, through the real `EstateProfiler`: the
 * provider is asked what it actually has, the profiler's own `candidates()`
 * reports which fields can carry a group-by and why the others cannot, and the
 * run's outliers are printed with the reason the ranker wrote.
 *
 * WHY EVERY FIELD IS READ RATHER THAN ASSUMED
 *
 * `BaselineRequest`'s header is explicit that its fields are enterprise facts
 * only observation establishes. So the index comes from the caller, the
 * sourcetype defaults to the first one the provider reports IN that index, the
 * identity dimension prefers an observed `host_name` and otherwise the first
 * usable field, and the value dimension prefers an observed command-line-like
 * field and otherwise the highest-coverage usable field that is not the
 * identity. The value preference exists because the ranker compares what an
 * entity DOES: an identity-like column (a process id) makes every entity look
 * exclusive for a reason that is not behaviour. Each choice is PRINTED with the
 * field offer beside it, so a reader can see what was profiled and what the
 * coverage floor excluded — the floor is invisible when only the result is
 * shown.
 *
 * The concept cannot be read off a field table without inventing a vocabulary,
 * so it is required. A default here would be a guess wearing a parameter.
 *
 * WHAT IT DOES NOT DO
 *
 * It does not turn an outlier into a finding. An outlier is a lead: the entity
 * carries something no other entity does. The profiler's header says
 * "abnormal is not malicious", and the output repeats the reason rather than
 * promoting it.
 *
 * It also does not handle cancellation. `EstateProfiler.profile` exposes no
 * cancellation seam, so the command installs no SIGINT handler: registering one
 * that only aborts an unused controller would swallow Ctrl-C while the query
 * kept running. Default signal behaviour is the honest one until the profiler
 * can actually stop.
 */

import { EstateProfiler } from "../threat-hunting/baseline/estate-profiler.ts"
import type { BaselineFieldCandidate } from "../threat-hunting/baseline/types.ts"
import { DEFAULT_HUNT_BUDGET as DEFAULT_QUERY_BUDGET } from "../threat-hunting/hunt-orchestrator.ts"
import type { SplunkProvider } from "../threat-hunting/splunk/splunk-provider.ts"
import type { SplunkEnvironmentProfile } from "../threat-hunting/types/telemetry.ts"

import { evidencePlane } from "./hunt-run.ts"

export interface BaselineRunDependencies {
  readonly splunk?: SplunkProvider
  readonly now?: () => Date
}

export interface BaselineRunOptions {
  readonly index: string
  /** Required: a behaviour concept is not derivable from a field table. */
  readonly concept: string
  /** Defaults to the first sourcetype the provider reports in the index. */
  readonly sourcetype?: string
  /** Defaults to the observed `host_name`, else the first usable field. */
  readonly entityField?: string
  /** Defaults to the highest-coverage usable field other than the identity. */
  readonly valueField?: string
  /** Bounded by the guard's seven-day ceiling; defaults to that ceiling. */
  readonly lookbackDays?: number
  readonly env?: Readonly<Record<string, string | undefined>>
  readonly write: (line: string) => void
  readonly dependencies?: BaselineRunDependencies
}

const DAY_SECONDS = 24 * 60 * 60
/** The QueryGuard's ceiling. A request above it is refused, not clamped. */
const MAX_LOOKBACK_DAYS = 7

function pickEntityField(offers: readonly BaselineFieldCandidate[]): string | undefined {
  const usable = offers.filter((offer) => offer.usable)
  return (
    usable.find((offer) => offer.name === "host_name")?.name ??
    usable.find((offer) => /host/i.test(offer.name))?.name ??
    usable[0]?.name
  )
}

/**
 * Fields that describe WHAT an entity does rather than WHO it is.
 *
 * Used only to choose a default `--value-field`. The ranking compares the
 * repertoire of values an entity carries, so an identity-like column (a process
 * id, a host id) makes every entity look exclusive for a reason that is not
 * behaviour. The preference is a default, not a rule: `--value-field` overrides
 * it, and the chosen field is printed either way.
 */
const PREFERRED_VALUE_FIELDS: readonly string[] = [
  "process_command_line",
  "command_line",
  "cmdline",
  "file_path",
  "url",
  "action",
]

function pickValueField(
  offers: readonly BaselineFieldCandidate[],
  entityField: string,
): string | undefined {
  const usable = offers.filter((offer) => offer.usable && offer.name !== entityField)
  for (const preferred of PREFERRED_VALUE_FIELDS) {
    const found = usable.find((offer) => offer.name === preferred)
    if (found !== undefined) return found.name
  }
  return [...usable].sort(
    (left, right) => right.coverage - left.coverage || left.name.localeCompare(right.name),
  )[0]?.name
}

/** The live side of the environment, as this provider reports it. */
async function liveEnvironment(
  provider: SplunkProvider,
  index: string,
  sourcetype: string,
  now: () => Date,
): Promise<SplunkEnvironmentProfile> {
  const indexes = await provider.discoverIndexes()
  const sourcetypes = await provider.discoverSourcetypes(index)
  const fields = await provider.profileFields(sourcetype, index)

  const domain = provider.estateWindow
  const extents = indexes.flatMap((candidate) => {
    if (candidate.earliest === undefined || candidate.latest === undefined) return []
    return [{ earliest: candidate.earliest, latest: candidate.latest }]
  })
  const estateWindow =
    domain ??
    (extents.length === 0
      ? undefined
      : {
          earliest: extents.map((extent) => extent.earliest).sort()[0]!,
          latest: extents.map((extent) => extent.latest).sort().at(-1)!,
        })

  return {
    indexes,
    sourcetypes,
    fields,
    // This profile is the LIVE side only. Models, guidelines and disagreements
    // are knowledge-plane readings, and reconciliation — which is what joins
    // the two planes — is not what a baseline run asks. Empty here says
    // "nothing from the knowledge plane", which is true.
    dataModels: [],
    guidelines: [],
    disagreements: [],
    lastVerifiedAt: now().toISOString(),
    ...(estateWindow === undefined ? {} : { estateWindow }),
  }
}

export async function runBaseline(options: BaselineRunOptions): Promise<number> {
  const env = options.env ?? process.env
  const now = options.dependencies?.now ?? (() => new Date())

  const lookbackDays = options.lookbackDays ?? MAX_LOOKBACK_DAYS
  if (!Number.isInteger(lookbackDays) || lookbackDays < 1 || lookbackDays > MAX_LOOKBACK_DAYS) {
    options.write(
      `cannot profile: --lookback-days must be a whole number from 1 to ${MAX_LOOKBACK_DAYS}. ` +
        "The QueryGuard's ceiling is seven days, and a baseline is a search like any other.",
    )
    return 2
  }

  let provider: SplunkProvider
  try {
    provider =
      options.dependencies?.splunk === undefined
        ? evidencePlane(env).splunk
        : options.dependencies.splunk
  } catch (error) {
    options.write(`cannot profile: ${messageOf(error)}`)
    return 2
  }

  let environment: SplunkEnvironmentProfile
  let sourcetype: string
  try {
    const indexes = await provider.discoverIndexes()
    const index = indexes.find((candidate) => candidate.name === options.index)
    if (index === undefined) {
      options.write(
        `cannot profile: the provider reports no index named \`${options.index}\`; ` +
          `it reports ${indexes.map((candidate) => `\`${candidate.name}\``).join(", ") || "none"}`,
      )
      return 1
    }

    const sourcetypes = await provider.discoverSourcetypes(options.index)
    const chosen =
      options.sourcetype ??
      sourcetypes[0]?.name
    if (chosen === undefined) {
      options.write(
        `cannot profile: the provider reports no sourcetype in index \`${options.index}\`, ` +
          "so there is nothing whose fields could be profiled",
      )
      return 1
    }
    if (!sourcetypes.some((candidate) => candidate.name === chosen)) {
      options.write(
        `cannot profile: index \`${options.index}\` has no sourcetype \`${chosen}\`; ` +
          `it reports ${sourcetypes.map((candidate) => `\`${candidate.name}\``).join(", ") || "none"}`,
      )
      return 1
    }
    sourcetype = chosen
    environment = await liveEnvironment(provider, options.index, sourcetype, now)
  } catch (error) {
    options.write(`cannot profile: ${messageOf(error)}`)
    return 1
  }

  const profiler = new EstateProfiler({ provider })
  const offers = profiler.candidates(environment, sourcetype)

  const entityField = options.entityField ?? pickEntityField(offers)
  if (entityField === undefined) {
    options.write(
      `cannot profile: no field of \`${sourcetype}\` is at or above the coverage floor, so no ` +
        "entity dimension can carry the ranking",
    )
    printOffers(offers, options.write)
    return 1
  }
  const valueField = options.valueField ?? pickValueField(offers, entityField)
  if (valueField === undefined) {
    options.write(
      `cannot profile: no usable field of \`${sourcetype}\` remains to compare across entities ` +
        `once \`${entityField}\` is the identity dimension`,
    )
    printOffers(offers, options.write)
    return 1
  }

  // State the choice and the offer together. A profile whose field choice is
  // invisible cannot be reviewed, and the floor's exclusions are part of the
  // finding's limits.
  options.write(
    `profile       index=${options.index} sourcetype=${sourcetype} concept="${options.concept}" ` +
      `entity=${entityField} value=${valueField} window=${lookbackDays}d`,
  )
  printOffers(offers, options.write)

  const run = await profiler.profile(
    {
      concept: options.concept,
      index: options.index,
      sourcetype,
      entityField,
      valueField,
      lookbackSeconds: lookbackDays * DAY_SECONDS,
    },
    DEFAULT_QUERY_BUDGET,
    environment,
  )

  options.write(`baseline      ${run.status} — ${run.reason}`)
  if (run.guardDecision !== undefined) {
    options.write(`guard         ${run.guardDecision.status}`)
  }
  if (run.spl !== undefined) options.write(`spl           ${run.spl}`)

  if (run.outliers.length === 0) {
    options.write("outliers      none — no entity carries a value that no other entity carries")
  } else {
    for (const outlier of run.outliers) {
      options.write(
        `outlier       ${outlier.entity} — exclusive ${outlier.exclusiveValues.length}/${outlier.distinctValues}` +
          ` (${Math.round(outlier.exclusiveShare * 100)}%), ${outlier.totalEvents} event(s): ${outlier.reason}`,
      )
    }
  }
  if (run.ambiguous.length > 0) {
    options.write(
      `ambiguous     ${run.ambiguous.length} ranking(s) decided by a tie-break: ${run.ambiguous.join(", ")}`,
    )
  }
  for (const warning of run.warnings) {
    options.write(`warning       ${warning.code}: ${warning.message}`)
  }

  return run.status === "profiled" || run.status === "no-data" ? 0 : 1
}

function printOffers(
  offers: readonly BaselineFieldCandidate[],
  write: (line: string) => void,
): void {
  for (const offer of offers) {
    write(
      `offer         ${offer.name} ${Math.round(offer.coverage * 100)}% ` +
        `${offer.usable ? "usable" : "excluded"} — ${offer.reason}`,
    )
  }
}

function messageOf(error: unknown): string {
  return error instanceof Error ? error.message : String(error)
}
