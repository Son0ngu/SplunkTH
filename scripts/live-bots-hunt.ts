/**
 * `scripts/live-bots-hunt.ts` — one real hunt against BOTSv1.
 *
 * WHAT THIS IS
 *
 * The live path the MVP did not have: raw sourcetype discovery, raw field
 * discovery and coverage, a knowledge pack that names the estate's own layout,
 * case-insensitive role resolution, and a planner that uses the aggregate's real
 * entities instead of the synthetic script's hard-coded hosts.
 *
 * WHAT IT NEEDS
 *
 *   SPLUNK_MCP_ENDPOINT   required; the MCP server, e.g. via an SSH tunnel
 *   SPLUNK_MCP_INDEXES    defaults to `botsv1`
 *   SPLUNK_MCP_ESTATE_WINDOW defaults to BOTSv1's domain (August 2016)
 *
 * It does not contact the model provider: the planner is a deterministic live
 * script. It does not publish anything: the proposal is a file awaiting a human.
 */

import { mkdtempSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join, resolve } from "node:path"

import { evidencePlane, runHunt } from "../src/cli/hunt-run.ts"
import { BOTSV1_KNOWLEDGE } from "../src/threat-hunting/knowledge/botsv1-knowledge.ts"
import { StaticKnowledgeProvider } from "../src/threat-hunting/knowledge/static-knowledge-provider.ts"
import type { HuntAction, HuntConclusion } from "../src/threat-hunting/autonomy/actions.ts"
import type { HuntPlanner, PlannerOutcome } from "../src/threat-hunting/autonomy/planner.ts"
import type { PlannerHuntState } from "../src/threat-hunting/autonomy/planner-state.ts"
import type { ThreatInput } from "../src/threat-hunting/types/threat.ts"
import { redactSecrets } from "../src/util/redact.ts"

const WINDOW_SECONDS = 60 * 60
const ESTATE = "2016-08-01T00:00:00Z,2016-08-29T05:58:59Z"
const ACTOR = "lsass.exe"

const THREAT: ThreatInput = {
  id: "botsv1-live-credential",
  kind: "threat-intelligence",
  title: "Credential material access on a Windows host",
  text: `${ACTOR} accesses credential material in memory on a host.`,
}

/**
 * A deterministic planner for the live lab.
 *
 * It differs from the canonical synthetic script in the one way a live estate
 * requires: the evidence search names entities the AGGREGATE actually surfaced.
 * The canonical script names `host-014` and `host-022`, which exist only in the
 * synthetic fixture.
 */
class BotsLivePlanner implements HuntPlanner {
  readonly plannerId = "botsv1-live-script"
  readonly #actor: string
  #aggregated = false
  #evidence = false

  constructor(actor: string) {
    this.#actor = actor
  }

  async nextAction(
    state: PlannerHuntState,
    signal: AbortSignal,
  ): Promise<PlannerOutcome> {
    if (signal.aborted) return { status: "cancelled", elapsedMs: 0 }
    const hypothesisId = state.currentHypotheses[0]?.id
    if (hypothesisId === undefined) {
      return { status: "provider-error", detail: "no open hypothesis to act on", elapsedMs: 0 }
    }
    const allowed = new Set(state.allowedNextActions)
    const done = new Set(state.recentActions.map((action) => action.type))
    const ok = (action: HuntAction): PlannerOutcome => ({ status: "ok", action, elapsedMs: 0 })

    if (allowed.has("VERIFY_TELEMETRY") && !done.has("VERIFY_TELEMETRY")) {
      return ok({
        type: "VERIFY_TELEMETRY",
        hypothesisId,
        concepts: ["credential access"],
        reason: "confirm the estate actually carries credential access before querying it",
        expectedInformationGain: "which index, sourcetype and fields carry credential access",
      })
    }

    if (allowed.has("RUN_AGGREGATE_SEARCH") && !this.#aggregated) {
      this.#aggregated = true
      return ok({
        type: "RUN_AGGREGATE_SEARCH",
        hypothesisId,
        objective: "surface the hosts and processes carrying credential-access telemetry",
        concepts: ["credential access"],
        desiredTimeRangeSeconds: WINDOW_SECONDS,
        // Host and process together: the aggregate surfaces both the endpoints
        // and the process names, so the evidence search can narrow to the
        // actor across every host that ran it.
        groupBy: ["host", "process"],
        reason: "prevalence before raw evidence: which hosts and processes dominate",
        expectedInformationGain: "the hosts and process names worth retrieving raw events for",
      })
    }

    if (allowed.has("RUN_EVIDENCE_SEARCH") && !this.#evidence) {
      // The ACTOR entity, not a host: narrowing by host would pin the evidence
      // to one machine, and the analyzer needs the indicator distributed
      // across hosts. Narrowing by the process lets the evidence span them.
      const candidates = [...state.evidence.candidateEntities]
      const actorMatches = candidates.filter(
        (entity) => entity.value.toLowerCase() === this.#actor.toLowerCase(),
      )
      const chosen = (actorMatches.length > 0 ? actorMatches : candidates).slice(0, 1)
      if (chosen.length > 0) {
        this.#evidence = true
        return ok({
          type: "RUN_EVIDENCE_SEARCH",
          hypothesisId,
          objective: "retrieve the raw events behind the aggregate's candidate entities",
          candidateEntityIds: chosen.map((entity) => entity.id),
          desiredTimeRangeSeconds: WINDOW_SECONDS,
          maxSamplesRequested: 4,
          reason: `the aggregate surfaced ${chosen.length} entity(s); retrieve their events`,
          expectedInformationGain: "the command lines and users behind the process activity",
        })
      }
    }

    if (allowed.has("CONCLUDE_HUNT")) {
      const verdict = state.evidence.lastVerdict
      const conclusion: HuntConclusion =
        verdict === "refuted"
          ? "refuted"
          : verdict === "supported"
            ? "supported"
            : state.evidence.supporting > 0
              ? "supported"
              : "inconclusive"
      return ok({
        type: "CONCLUDE_HUNT",
        hypothesisId,
        conclusion,
        reason: `evidence verdict: ${verdict ?? "none"}; supporting ${state.evidence.supporting}, refuting ${state.evidence.refuting}`,
      })
    }

    return {
      status: "malformed",
      detail: `no scripted action for the allowed set: ${[...allowed].join(", ")}`,
      elapsedMs: 0,
    }
  }
}

const endpoint = process.env["SPLUNK_MCP_ENDPOINT"]?.trim()
if (endpoint === undefined || endpoint === "") {
  process.stderr.write(
    "SKIPPED: SPLUNK_MCP_ENDPOINT is not set. This script runs a real hunt; there is no fake path.\n",
  )
  process.exit(2)
}

const env: Record<string, string | undefined> = {
  ...process.env,
  SPLUNK_MCP_INDEXES: process.env["SPLUNK_MCP_INDEXES"]?.trim() || "botsv1",
  SPLUNK_MCP_ESTATE_WINDOW:
    process.env["SPLUNK_MCP_ESTATE_WINDOW"]?.trim() || ESTATE,
}

const directory = mkdtempSync(join(tmpdir(), "splunkth-bots-hunt-"))
const threatPath = join(directory, "threat.json")
writeFileSync(threatPath, JSON.stringify(THREAT), "utf8")
const proposalPath = resolve(process.argv[2] ?? "botsv1-proposal.json")

const write = (text: string): void => {
  process.stdout.write(`${redactSecrets(text)}\n`)
}

let plane
try {
  plane = evidencePlane(env)
} catch (error) {
  process.stderr.write(`cannot run: ${error instanceof Error ? error.message : String(error)}\n`)
  process.exit(2)
}

write(`evidence      ${plane.label}`)
write(`knowledge     ${BOTSV1_KNOWLEDGE.sourceId} (static lab pack; detections UNKNOWN)`)

const code = await runHunt({
  threatPath,
  proposalPath,
  providerId: "deepseek",
  env,
  // The determinant this estate maps has no benign-producer inventory in the
  // pack, so an in-query exclusion cannot be named. A human supplies the reason,
  // as in production; it is not generated.
  noExclusionsJustification:
    "The BOTSv1 lab pack records no benign-producer inventory for this credential surface, " +
    "so an in-query exclusion cannot be named; the reviewer must judge every firing.",
  write,
  dependencies: {
    splunk: plane.splunk,
    knowledge: new StaticKnowledgeProvider(BOTSV1_KNOWLEDGE),
    planner: new BotsLivePlanner(ACTOR),
    // The estate's present, so timestamps are deterministic and inside the data.
    now: () => new Date("2016-08-29T05:58:59.000Z"),
  },
})

write(`proposal      ${proposalPath}`)
process.exitCode = code
