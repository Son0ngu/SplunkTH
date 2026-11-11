/**
 * Hypothesis construction — brief §6.
 *
 * The interpreter answers "what does this threat DO?". This answers "what would
 * we have to SEE if it happened here?" — which is a different question, asked
 * before looking, and the difference between a hunt and a search.
 *
 * WHY THE ALTERNATIVES LIST IS THE INTERESTING PART
 *
 * §6 requires `alternativeExplanations`. In the §25 scenario the hunt's target
 * behaviour — PowerShell with a hidden window running a download primitive — has
 * at least four benign producers in the synthetic environment alone:
 * administrative inventory scripts, patch reporting, software deployment, and
 * ordinary interactive PowerShell. A hypothesis constructed without naming those
 * cannot be honestly assessed later, because every one of them will show up in
 * the evidence and look like a support for the hypothesis.
 *
 * So alternatives are generated from the BEHAVIOUR's own surfaces rather than
 * from free text. A behaviour that spawns processes gets process-lineage
 * alternatives; one that downloads gets proxy/DNS alternatives.
 */

import type { HuntingHypothesis } from "../types/hypothesis.ts"
import type {
  NetworkBehavior,
  ProcessBehavior,
  ThreatBehavior,
  ThreatInput,
} from "../types/threat.ts"
import { derived } from "../types/provenance.ts"

/**
 * Benign explanations, keyed by the behaviour surface that produces them.
 *
 * Each entry names a SPECIFIC benign activity rather than a category like
 * "legitimate administration", because specificity is what makes it testable:
 * "administrative scripts" can be narrowed to a path prefix, while "legitimate
 * administration" cannot be excluded by any query.
 */
const ALTERNATIVES_BY_SURFACE = {
  process: [
    "Administrative scripts run on a schedule by management tooling, which execute PowerShell with script-file arguments.",
    "Software deployment agents that install or update software using PowerShell.",
    "Interactive troubleshooting by an administrator running ad-hoc commands.",
  ],
  network: [
    "A software update or package download performed by sanctioned management tooling.",
    "User-initiated web browsing that appears as a download to the proxy.",
    "Automated telemetry upload by an agent, which presents as an outbound connection.",
  ],
  authentication: [
    "A service account authenticating on a schedule, or with stale cached credentials.",
    "A user mistyping a password, or using an outdated saved credential.",
    "A legitimate remote session (VPN, RDP) from an expected source address.",
  ],
  file: [
    "A management agent writing its configuration or log files.",
    "A user saving a document or an application writing a cache file.",
    "A software update writing an installer to a temporary directory.",
  ],
} as const

/** The four behaviour surfaces a hypothesis can be built over. */
export type BehaviorSurface = "process" | "network" | "authentication" | "file"

export interface HypothesisBuilderOptions {
  /**
   * Override the statement. Present so a caller (or a test) can supply a
   * domain-specific falsifiable statement rather than the generated one, which
   * is necessarily generic.
   */
  statement?: string
  /** Bounded window the hypothesis is about, in seconds. Drives the intent. */
  lookbackSeconds?: number
}

export class HypothesisBuilder {
  /**
   * §6: build a hypothesis from interpreted behaviour.
   *
   * `input` is accepted so the statement can cite the source rather than
   * floating free — a hypothesis whose provenance is not traceable to a threat
   * input cannot be retired when the threat is retracted.
   */
  build(
    input: ThreatInput,
    behavior: ThreatBehavior,
    options: HypothesisBuilderOptions = {},
  ): HuntingHypothesis {
    const surfaces = this.#surfaces(behavior)

    return {
      id: `hypothesis-${behavior.id}`,
      behaviorId: behavior.id,
      statement: options.statement ?? this.#statement(behavior),
      behavior,
      requiredTelemetry: behavior.requiredTelemetryConcepts,
      expectedObservables: this.#expectedObservables(behavior, surfaces),
      alternativeExplanations: this.#alternatives(behavior, surfaces),
      status: "open",
      // `derived`: the hypothesis is computed from the threat interpretation, so
      // its confidence is bounded by the interpreter's. Claiming `user`
      // provenance here would promote a keyword match to an assertion.
      provenance: derived(`threat-input:${input.id}`, 0.6),
    }
  }

  // ── internals ───────────────────────────────────────────────────────────

  #surfaces(behavior: ThreatBehavior): BehaviorSurface[] {
    const surfaces: BehaviorSurface[] = []
    if (behavior.process.createsProcess) surfaces.push("process")
    if (behavior.network.makesNetworkConnection) surfaces.push("network")
    if (
      behavior.authentication.involvesLogon ||
      behavior.authentication.touchesCredentials ||
      behavior.authentication.modifiesAccounts
    ) {
      surfaces.push("authentication")
    }
    if (behavior.file.createsFile || behavior.file.modifiesFile) surfaces.push("file")
    return surfaces
  }

  /**
   * The statement, written so evidence could REFUTE it.
   *
   * Note what it does not say: it does not name an index, a field, a host or a
   * user. All of those are enterprise facts the hypothesis does not yet have
   * (§11 has not run), and a statement containing a guess about them would
   * silently convert an assumption into the thing being tested.
   */
  #statement(behavior: ThreatBehavior): string {
    const clauses: string[] = []
    const { process: proc, network, file } = behavior
    const httpRequests = behavior.requiredTelemetryConcepts.includes("http request")

    if (proc.createsProcess) {
      clauses.push(
        proc.commandLineRelevant
          ? "a process is executed whose command line matches the described pattern"
          : "a process matching the described indicator is executed",
      )
    }
    if (httpRequests) {
      clauses.push("HTTP requests matching the described reconnaissance pattern are received by the web application")
    } else if (network.downloadsPayload) {
      clauses.push("a payload is retrieved over the network by that process")
    } else if (network.makesNetworkConnection) {
      clauses.push("an outbound network connection is made by that process")
    }
    if (file.createsFile) {
      clauses.push("the retrieved content is written to disk")
      if (file.writesThenExecutes) {
        clauses.push("the written file is subsequently executed")
      }
    }
    if (behavior.authentication.touchesCredentials) {
      clauses.push("credential material is accessed")
    }

    if (clauses.length === 0) {
      return (
        `The behaviour described by "${behavior.summary}" produces no observable ` +
        `telemetry surface in this enterprise, so no falsifiable statement can be made.`
      )
    }

    return `The described activity occurred in this enterprise: ${clauses.join("; ")}. A single occurrence is sufficient to support this hypothesis; no occurrences over the searched window refute it.`
  }

  /**
   * What we expect to see, stated before looking.
   *
   * These become the dimensions the aggregations group by. Stating them here
   * rather than in the query planner is what keeps the planner from choosing
   * group-by fields by convenience.
   */
  #expectedObservables(
    behavior: ThreatBehavior,
    surfaces: readonly BehaviorSurface[],
  ): readonly string[] {
    const observables: string[] = []
    if (surfaces.includes("process")) {
      observables.push("Process execution events for the actor process, with command lines.")
      observables.push(
        behavior.process.parentChildRelevant
          ? "Parent/child process pairs for the actor process."
          : "The executing identity (user or service account) and host for each execution.",
      )
    }
    if (surfaces.includes("network")) {
      if (behavior.requiredTelemetryConcepts.includes("http request")) {
        observables.push(
          "HTTP request records naming the client source, target service, request path, method and user agent.",
        )
        observables.push(
          "The request-volume and request-target distribution by client source, followed by bounded raw HTTP evidence for suspicious outliers.",
        )
      } else {
        observables.push("Outbound connection or proxy records naming the destination.")
      }
      if (behavior.network.downloadsPayload) {
        observables.push("A response carrying content of a size consistent with a script or binary.")
      }
    }
    if (surfaces.includes("file")) {
      observables.push("File creation events on the executing host, with path and name.")
    }
    if (surfaces.includes("authentication")) {
      observables.push("Authentication events for the involved account.")
    }

    observables.push(
      "The distribution of the above across hosts — a single host is as likely to be administrative activity as an incident.",
    )
    return observables
  }

  #alternatives(
    behavior: ThreatBehavior,
    surfaces: readonly BehaviorSurface[],
  ): readonly string[] {
    const alternatives: string[] = []
    for (const surface of surfaces) {
      for (const alternative of ALTERNATIVES_BY_SURFACE[surface]) {
        if (!alternatives.includes(alternative)) alternatives.push(alternative)
      }
    }

    // Behaviour-specific additions, only where the behaviour actually asserts it.
    if (behavior.network.downloadsPayload && behavior.file.writesThenExecutes) {
      alternatives.push(
        "A legitimate software installer that downloads a payload and then runs it — the same observable sequence as the behaviour described.",
      )
    }
    if (behavior.requiredTelemetryConcepts.includes("http request")) {
      alternatives.push(
        "A sanctioned vulnerability scanner, search-engine crawler, uptime monitor or load test generating many legitimate HTTP requests.",
      )
    }
    const proc: ProcessBehavior = behavior.process
    if (proc.createsProcess && !proc.parentChildRelevant) {
      alternatives.push(
        "Any process that shares the actor's name but a different parent, which this behaviour cannot distinguish because lineage was not described.",
      )
    }

    if (alternatives.length === 0) {
      alternatives.push(
        "The behaviour surface is too weakly described to name a benign explanation; treat any evidence as unattributed until it is.",
      )
    }
    return alternatives
  }
}

/** Unused-import guard: `NetworkBehavior` is part of the public behaviour shape. */
export type { NetworkBehavior }
