/**
 * `--data-collect` / `--data-all` — what the estate actually has, as one reading.
 *
 * WHAT THESE TWO COMMANDS ANSWER
 *
 *   data-collect <field>   WHICH index and sourcetype expose this field, at what
 *                          coverage, with bounded sample values.
 *   data-all               every index, every sourcetype in it, and every
 *                          ACCELERATED data model the knowledge plane documents.
 *
 * WHY THE ANSWER COMES FROM THE PROVIDER, NOT FROM A NEW PATH
 *
 * `discoverIndexes`, `discoverSourcetypes` and `profileFields` are the same three
 * methods the hunt uses to verify telemetry (§10). A data-collection command with
 * its own query would be a second reader of the estate, and the two would
 * eventually disagree about what exists. The only new thing here is the LOOP:
 * the hunt asks about one concept, this asks about every index and sourcetype.
 *
 * WHAT IT DOES NOT CLAIM
 *
 * `data-all` lists data models from the KNOWLEDGE plane and says so on the line.
 * No live probe for acceleration exists (`SplunkProvider` has no data-model
 * discovery; LIVE-02 is where that would come from), and a documented
 * `accelerated: true` is a claim about a configuration, not an observation of
 * it. Printing it as live would be the §10 error the mapper exists to prevent.
 *
 * A field that no index reports is `not-found`, not zero coverage: the loop asks
 * every sourcetype it knows, and if the calls themselves failed the result is a
 * partial reading with an error, not an absence.
 *
 * THERE IS NO SYNTHETIC FALLBACK
 *
 * Unlike a hunt — which has an offline demo mode — these commands read the
 * ESTATE. A synthetic answer here would be indistinguishable from a real one
 * except for one label line, and the whole point is to know what the running
 * system actually has. With no `SPLUNK_MCP_ENDPOINT` they refuse and say so.
 * Tests inject a provider through `dependencies`; the production path has none
 * to fall back to.
 */

import type { KnowledgeProvider } from "../threat-hunting/knowledge/knowledge-provider.ts"
import type { SplunkProvider } from "../threat-hunting/splunk/splunk-provider.ts"
import type { FieldProfile } from "../threat-hunting/types/telemetry.ts"

import { evidencePlane } from "./hunt-run.ts"

export interface DataCollectDependencies {
  readonly splunk?: SplunkProvider
  readonly knowledge?: KnowledgeProvider
}

export interface DataCollectOptions {
  /** The field to locate, matched case-insensitively. */
  readonly field: string
  /** Optional index to narrow the scan to. */
  readonly index?: string
  readonly env?: Readonly<Record<string, string | undefined>>
  readonly write: (line: string) => void
  readonly dependencies?: DataCollectDependencies
}

export interface DataAllOptions {
  readonly env?: Readonly<Record<string, string | undefined>>
  readonly write: (line: string) => void
  readonly dependencies?: DataCollectDependencies
}

interface Plane {
  readonly splunk: SplunkProvider
  readonly label: string
  readonly source: "live" | "injected"
}

function planeOf(
  env: Readonly<Record<string, string | undefined>>,
  injected: SplunkProvider | undefined,
): Plane {
  if (injected !== undefined) {
    return {
      splunk: injected,
      label: "injected (test)",
      source: "injected",
    }
  }
  const endpoint = env["SPLUNK_MCP_ENDPOINT"]?.trim()
  if (endpoint === undefined || endpoint === "") {
    throw new Error(
      "no live search endpoint is configured (SPLUNK_MCP_ENDPOINT). These commands read the " +
        "estate, and there is no synthetic fallback: a fake answer would look like a real one.",
    )
  }
  const plane = evidencePlane(env)
  return {
    splunk: plane.splunk,
    label: plane.label,
    source: "live",
  }
}

function messageOf(error: unknown): string {
  return error instanceof Error ? error.message : String(error)
}

function byName<T extends { name: string }>(left: T, right: T): number {
  return left.name.localeCompare(right.name)
}

function percent(value: number): string {
  return `${Math.round(value * 100)}%`
}

/** One field profile as a single line a terminal can diff. */
function matchLine(index: string, sourcetype: string, profile: FieldProfile): string {
  const samples =
    profile.sampleValues.length === 0
      ? "none"
      : profile.sampleValues.slice(0, 3).join(" | ")
  return (
    `match         index=${index} sourcetype=${sourcetype} ` +
    `field=${profile.name} type=${profile.type} coverage=${percent(profile.coverage)} ` +
    `samples=${samples}`
  )
}

export async function runDataCollect(options: DataCollectOptions): Promise<number> {
  const env = options.env ?? process.env
  let plane: Plane
  try {
    plane = planeOf(env, options.dependencies?.splunk)
  } catch (error) {
    options.write(`cannot collect: ${messageOf(error)}`)
    return 2
  }
  options.write(`evidence      ${plane.label}`)

  let indexes
  try {
    indexes = await plane.splunk.discoverIndexes()
  } catch (error) {
    options.write(`cannot collect: ${messageOf(error)}`)
    return 1
  }

  const selected = [...indexes].sort(byName)
  if (options.index !== undefined) {
    const found = selected.find((candidate) => candidate.name === options.index)
    if (found === undefined) {
      options.write(
        `cannot collect: the provider reports no index named \`${options.index}\`; ` +
          `it reports ${selected.map((candidate) => `\`${candidate.name}\``).join(", ") || "none"}`,
      )
      return 1
    }
  }

  options.write(`field         ${options.field}`)

  let matches = 0
  let searches = 0
  let errors = 0
  for (const index of selected) {
    if (options.index !== undefined && index.name !== options.index) continue
    let sourcetypes
    try {
      sourcetypes = await plane.splunk.discoverSourcetypes(index.name)
    } catch (error) {
      options.write(`error         index=${index.name}: ${messageOf(error)}`)
      errors += 1
      continue
    }

    for (const sourcetype of [...sourcetypes].sort(byName)) {
      searches += 1
      let profiles
      try {
        profiles = await plane.splunk.profileFields(sourcetype.name, index.name)
      } catch (error) {
        options.write(
          `error         index=${index.name} sourcetype=${sourcetype.name}: ${messageOf(error)}`,
        )
        errors += 1
        continue
      }
      for (const profile of profiles) {
        if (profile.name.toLowerCase() !== options.field.toLowerCase()) continue
        options.write(matchLine(index.name, sourcetype.name, profile))
        matches += 1
      }
    }
  }

  if (matches === 0) {
    options.write(
      errors === 0
        ? `not-found     no index/sourcetype reports \`${options.field}\` ` +
          `(asked ${searches} sourcetype(s) across ${options.index ?? selected.length} index(es))`
        : `not-found     no match, and ${errors} lookup(s) failed, so this is a PARTIAL reading ` +
          `(asked ${searches} sourcetype(s) across ${options.index ?? selected.length} index(es))`,
    )
  } else {
    options.write(
      `summary       ${matches} match(es) across ${searches} sourcetype(s)` +
        (errors === 0 ? "" : `; ${errors} lookup(s) failed`),
    )
  }
  return errors === 0 && matches > 0 ? 0 : 1
}

export async function runDataAll(options: DataAllOptions): Promise<number> {
  const env = options.env ?? process.env
  let plane: Plane
  try {
    plane = planeOf(env, options.dependencies?.splunk)
  } catch (error) {
    options.write(`cannot list: ${messageOf(error)}`)
    return 2
  }
  options.write(`evidence      ${plane.label}`)

  let indexes
  try {
    indexes = await plane.splunk.discoverIndexes()
  } catch (error) {
    options.write(`cannot list: ${messageOf(error)}`)
    return 1
  }

  let errors = 0
  let sourcetypeCount = 0
  for (const index of [...indexes].sort(byName)) {
    const extent =
      index.earliest === undefined || index.latest === undefined
        ? "extent-unknown"
        : `${index.earliest}..${index.latest}`
    options.write(
      `index         ${index.name} events=${index.eventCount} over=${index.overSeconds}s extent=${extent}`,
    )

    let sourcetypes
    try {
      sourcetypes = await plane.splunk.discoverSourcetypes(index.name)
    } catch (error) {
      options.write(`error         index=${index.name}: ${messageOf(error)}`)
      errors += 1
      continue
    }
    for (const sourcetype of [...sourcetypes].sort(byName)) {
      sourcetypeCount += 1
      options.write(
        `sourcetype    ${sourcetype.name} index=${sourcetype.index} ` +
          `events=${sourcetype.eventCount} lastSeen=${sourcetype.lastSeen}`,
      )
    }
  }

  // The knowledge plane is the only source of a data-model list. Said on the
  // line, because "accelerated" here is a documented claim and not an
  // observation; no live probe exists to confirm it.
  //
  // There is no knowledge fallback either: the synthetic ACME corpus describes a
  // different enterprise, and printing its models as this estate's would be the
  // two-plane confusion the mapper exists to prevent. Unknown is stated.
  let accelerated = 0
  const knowledge: KnowledgeProvider | undefined = options.dependencies?.knowledge
  if (knowledge === undefined) {
    options.write(
      "warning       datamodel knowledge unavailable: no knowledge provider is configured " +
        "(LIVE-02), so the accelerated list is UNKNOWN, not empty",
    )
    errors += 1
  } else {
    try {
      const models = (await knowledge.lookupDataModels()).filter((model) => model.accelerated)
      if (models.length === 0) {
        options.write("datamodel     none — the knowledge plane documents no accelerated data model")
      }
      for (const model of [...models].sort(byName)) {
        accelerated += 1
        options.write(
          `datamodel     ${model.name} model=${model.model} accelerated=yes ` +
            `fields=${model.fields.join(", ") || "none"}`,
        )
      }
      options.write(
        "datamodel-src knowledge (documented claim, not a live acceleration probe — LIVE-02)",
      )
    } catch (error) {
      options.write(`warning       datamodel knowledge unavailable: ${messageOf(error)}`)
      errors += 1
    }
  }

  options.write(
    `summary       ${indexes.length} index(es), ${sourcetypeCount} sourcetype(s), ` +
      `${accelerated} accelerated data model(s)` +
      (errors === 0 ? "" : `; ${errors} lookup(s) failed`),
  )
  return errors === 0 ? 0 : 1
}
