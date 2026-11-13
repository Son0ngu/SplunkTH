/**
 * `EvidenceAnalyzer` — brief §21.
 *
 * Takes the evidence for a hypothesis and returns a verdict, plus — when the
 * verdict is `needs-more-evidence` — the NEXT question as a `QueryIntent`.
 *
 * THE CONSTRAINT THAT SHAPES EVERYTHING HERE
 *
 * §21: "Do not directly produce arbitrary SPL here."
 *
 * The reason is not stylistic. If the analyzer could emit a query, the analyzer
 * would be the one component that reaches the provider without passing the
 * optimizer and the guard — and the guard's whole justification (§16) is that it
 * sits outside anything that can be argued with. So `nextIntent` is an INTENT,
 * and it re-enters at the planner: optimized, then budgeted, then guarded, like
 * every other query. There is no code path from this file to `GuardedSearch`.
 *
 * HOW IT DECIDES, AND WHY IT IS NOT A MODEL
 *
 * The rules below are deterministic and deliberately conservative, because a
 * hunt's verdict is the input to a detection (§22) and an over-eager "supported"
 * produces a rule that fires on administrative scripts. Two principles:
 *
 *   1. VOLUME IS NOT EVIDENCE. The §25 scenario has 412 ordinary PowerShell
 *      invocations and 7 hidden-window downloads on the same hosts. A count
 *      threshold alone would call the first one the finding. So the analyzer
 *      looks for the behaviour's DISTINGUISHING property — here, the download —
 *      rather than the raw count.
 *
 *   2. A NEGATIVE RESULT IS ONLY A REFUTATION IF THE TELEMETRY WAS THERE. If
 *      nothing matched because the field has 12% coverage, "no occurrences" is
 *      not a refutation of the hypothesis; it is a statement about the data. That
 *      distinction is `inconclusive` vs `refuted`, and getting it wrong is how
 *      hunts produce false confidence.
 */

import type {
  AssessmentVerdict,
  EvidenceLedgerEntry,
  HypothesisAssessment,
  MeasuredObservation,
  ReducedEvidence,
} from "../types/evidence.ts"
import type { HuntingHypothesis } from "../types/hypothesis.ts"
import type { QueryIntent } from "../types/query.ts"
import type { TelemetryMappingResult } from "../types/telemetry.ts"
import { derived } from "../types/provenance.ts"
import { addressScope } from "./observations.ts"

/** The distinguishing surface words a hypothesis may carry. */
const DOWNLOAD_MARKERS = ["download", "payload", "retrieve"] as const

/**
 * Credential-access indicators, looked for in the evidence corpus.
 *
 * `lsass` is deliberately included: accessing LSASS memory is the defining
 * surface of credential dumping, and the process name appears in the command
 * line of both the accessor and the target on Windows 4688/Sysmon telemetry.
 * Like every marker here it is a LEAD, not a verdict; the proposal still stops
 * at a human.
 */
const CREDENTIAL_MARKERS = ["lsass", "mimikatz", "sekurlsa", "credential", "password"] as const
const HIDDEN_MARKERS = ["hidden", "-windowstyle hidden", "encodedcommand", "iex", "invoke-expression"] as const
const HTTP_SCANNER_MARKERS = [
  "acunetix",
  "nikto",
  "sqlmap",
  "nmap scripting engine",
  "nessus",
  "openvas",
  "wpscan",
  "zgrab",
  "masscan",
] as const
const HTTP_RECON_PATH_MARKERS = [
  "/admin",
  "/administrator",
  "/wp-admin",
  "/wp-login",
  "/xmlrpc.php",
  "/phpmyadmin",
  "/manager/html",
  "/.git",
  "/.env",
  "/cgi-bin",
  "/windows/win.ini",
  "/boot.ini",
  "/xmlrpc",
  "/soap",
  "/author-login",
  "/register.php",
] as const

export interface AnalysisInput {
  hypothesis: HuntingHypothesis
  /** The intent whose result this is. */
  intent: QueryIntent
  evidence: ReducedEvidence
  mapping: TelemetryMappingResult
  /** What aggregates of this hunt measured. Absent: the measured rule is not considered. */
  observations?: readonly MeasuredObservation[]
}

export interface EvidenceAnalyzerOptions {
  /**
   * Named benign patterns the hunt must exclude before it may call something a
   * finding. Defaults are supplied; a real deployment would source these from
   * the enterprise's own false-positive notes.
   */
  benignCommandLinePatterns?: readonly string[]
  /**
   * Minimum distinct hosts for a pattern to be considered a finding rather than
   * an isolated event. One host running a download is as likely to be a user
   * installing software as an incident.
   */
  minDistinctHostsForSupport?: number
  /**
   * Below this many matching events, a refinement is not requested: there is no
   * unexplained remainder large enough for a narrower query to be worth a round.
   * The hunt then moves to the next observable in the behaviour chain instead of
   * re-asking the same question.
   */
  minEventsWorthNarrowing?: number
}

export class EvidenceAnalyzer {
  #benign: readonly string[]
  #minHosts: number
  #minEventsWorthNarrowing: number

  constructor(options: EvidenceAnalyzerOptions = {}) {
    // No built-in patterns: benign producers are a fact about one estate, so
    // they come from that estate's own false-positive notes or not at all.
    this.#benign = options.benignCommandLinePatterns ?? []
    this.#minHosts = options.minDistinctHostsForSupport ?? 2
    this.#minEventsWorthNarrowing = options.minEventsWorthNarrowing ?? 10
  }

  /**
   * §21: hypothesis + evidence -> assessment.
   *
   * `ledger` is consulted for prior entries so a second round of evidence can
   * CORROBORATE rather than restart: the verdict is about the hypothesis, not
   * about the most recent query.
   */
  analyze(
    input: AnalysisInput,
    ledger: readonly EvidenceLedgerEntry[] = [],
  ): HypothesisAssessment {
    const { hypothesis, evidence, mapping } = input

    // ── was the telemetry even capable of answering? ────────────────────────
    const coverageInsufficient = this.#coverageInsufficient(mapping)
    const noRows = evidence.warnings.some((warning) => warning.code === "no-rows")

    // TW-07 (§28): a result that came back empty for a reason about the RUN is
    // not evidence about the enterprise, in either direction. Checked BEFORE
    // `noRows` rather than inside it, because the branch that must not run is
    // the `refuted` one below — and, just as importantly, the sentence a reader
    // gets must not begin "No events matched", which is the assertion the
    // warning beside it exists to withhold. The verdict is `inconclusive`, the
    // same terminal reading a blind run gets everywhere else in this pipeline:
    // "we could not look" is not "we looked and saw nothing".
    const unestablished = evidence.warnings.find(
      (warning) => warning.code === "negative-unestablished",
    )
    if (unestablished !== undefined) {
      return this.#assessment(
        hypothesis,
        "inconclusive",
        `The ${input.intent.stage} search came back empty, but the run did not establish a negative: ${unestablished.message} The absence is therefore a statement about the search rather than about the enterprise, and no conclusion follows from it in either direction.`,
        ledger,
        0.2,
      )
    }

    if (noRows) {
      // §21's most important branch. A null result on data that could not have
      // shown the behaviour is NOT a refutation.
      if (coverageInsufficient) {
        return this.#assessment(
          hypothesis,
          "inconclusive",
          `The search returned no rows, but the telemetry required for this hypothesis is not usable: ${coverageInsufficient}. A null result here describes the data, not the absence of the behaviour.`,
          ledger,
          0.3,
        )
      }
      return this.#assessment(
        hypothesis,
        "refuted",
        `The required telemetry is present and usable, and the bounded search returned no matching events. No occurrences over the searched window refutes the hypothesis.`,
        ledger,
        0.7,
      )
    }

    // ── find the distinguishing property, not the volume ────────────────────
    const { indicators: distinguishing, hosts: indicatorHosts } =
      this.#distinguishingIndicators(hypothesis, input)

    // Volume alone never supports. Reported so the assessment can cite it.
    const totalEvents = evidence.totalEvents
    const benignMatches = this.#benignMatches(evidence)

    // ── the measured rule ───────────────────────────────────────────────────
    // A hypothesis about how much or how varied something is can be carried by
    // measurement: an entity that is an outlier on EVERY dimension the brief
    // claims, whose raw events were retrieved for a person to read. It needs
    // no marker list, so it holds on telemetry nobody described in advance.
    const measured = this.#measured(input)
    // A brief that claims how much or how varied is carried by measuring it. A
    // marker seen in a sample is then a lead: it does not stand in for the
    // measurement, on this telemetry or any other.
    const claimsMeasure = (hypothesis.behavior.claimedDimensions ?? []).length > 0
    const leads = claimsMeasure && measured.indicators.length === 0 ? distinguishing.splice(0) : []
    const leadNote = leads.length === 0 ? "" : ` Noted in the sample, as a lead and not as support: ${leads.join("; ")}.`
    const conceptIndicators = distinguishing.length
    distinguishing.push(...measured.indicators)

    // The hosts that showed the INDICATOR, not the hosts the query returned.
    const shown = [...new Set([...indicatorHosts, ...measured.identities])]
    const distinctHosts =
      shown.length > 0 ? shown : this.#distinctHosts(evidence, this.#hostField(input))

    if (distinguishing.length > 0) {
      // Endpoint activity needs corroboration across hosts because one host is
      // commonly an administrator. An HTTP scan has a different identity
      // model: one external client can scan one public application, and the
      // corroboration comes from independent request features (scanner UA,
      // reconnaissance paths), not from requiring a second attacking source.
      const minimumIdentities =
        input.intent.concept === "http request" || measured.indicators.length > 0 ? 1 : this.#minHosts
      const identityNoun = input.intent.concept === "http request" ? "source(s)" : "host(s)"
      if (distinctHosts.length < minimumIdentities) {
        return this.#assessment(
          hypothesis,
          "needs-more-evidence",
          `A distinguishing indicator was found (${distinguishing.join("; ")}) but only on ${distinctHosts.length} ${identityNoun}: ${distinctHosts.join(", ") || "none identified"}. The evidence does not yet identify the actor dimension, so the next stage must narrow to an observed identity deliberately.`,
          ledger,
          0.4,
          this.#nextIntent(hypothesis, input, "distinguishing indicator observed but not yet distributed across hosts"),
        )
      }

      // The stage the evidence came from is named, because the counts mean
      // different things. An AGGREGATION count is a 30-day total over the whole
      // index; an EVIDENCE count is a bounded raw preview. Quoting the former
      // beside an indicator found in the latter invites the reader to treat the
      // volume as the finding, which is exactly what this branch exists to
      // avoid.
      const fromRaw = input.intent.stage === "EVIDENCE" || input.intent.stage === "VALIDATION"
      const volumeNote = fromRaw
        ? `This conclusion rests on ${totalEvents} raw event(s) retrieved for inspection, of which ${benignMatches} matched a named benign pattern — the counts describe the retrieval, not the strength of the finding.`
        : `A broader aggregation over this concept returned ${totalEvents} events of which ${benignMatches} matched the named benign patterns; that volume is context, and the finding rests on the indicator rather than the count.`
      return this.#assessment(
        hypothesis,
        "supported",
        `The distinguishing property of the described behaviour was observed on ${distinctHosts.length} ${identityNoun} (${distinctHosts.join(", ")}) at the ${input.intent.stage} stage on ${input.intent.concept}: ${distinguishing.join("; ")}. ${volumeNote}`,
        ledger,
        // Measurement alone is a weaker footing than a property seen in the
        // events themselves.
        conceptIndicators === 0 ? 0.6 : 0.75,
      )
    }

    // ── no distinguishing property, but matching volume ─────────────────────
    if (totalEvents > 0 && benignMatches < totalEvents) {
      // Narrowing is only worth asking for while it can still change the answer.
      // Once the result is already this narrow, asking again spends the round
      // budget on the same concept and never lets the hunt reach the next link
      // of the behaviour chain — so the refinement is withheld and the caller
      // advances instead. The round budget is a budget; spending it on a
      // question that cannot move is the failure this guards against.
      // An evidence search returns a capped SAMPLE: its count is the cap, never
      // the size of the activity. Saying "only N events matched" about a sample
      // is false, and it told a live hunt that a source with hundreds of events
      // was "exhausted". The size of the activity is what the aggregates state.
      const sampled = input.intent.stage === "EVIDENCE"
      const narrow = !sampled && totalEvents > this.#minEventsWorthNarrowing
      return this.#assessment(
        hypothesis,
        "needs-more-evidence",
        sampled
          ? `The ${totalEvents} raw event(s) retrieved are a capped sample, and none of them shows a property that distinguishes the described behaviour. A sample cannot show how much or how varied the activity is; the aggregates measure that.${measured.missing}${leadNote}`
          : narrow
          ? `${totalEvents} events matched the behaviour's broad shape and ${benignMatches} of them match named benign patterns, leaving ${totalEvents - benignMatches} unexplained. The broad shape is not sufficient to support the hypothesis and not clean enough to refute it, so the next stage must narrow to the unexplained remainder.`
          : `Only ${totalEvents} event(s) matched the behaviour's broad shape on this concept, which is too few to narrow further — there is no unexplained remainder worth a second query. The concept is exhausted; the hypothesis's other observables carry the question now.${measured.missing}`,
        ledger,
        0.35,
        narrow
          ? this.#nextIntent(
              hypothesis,
              input,
              "narrow to the events that do not match the named benign patterns",
            )
          : undefined,
      )
    }

    // Everything matched a benign pattern.
    if (totalEvents > 0 && benignMatches >= totalEvents) {
      return this.#assessment(
        hypothesis,
        "refuted",
        `All ${totalEvents} matching events are accounted for by the named benign patterns (administrative scripts, deployment tooling). The observations the hypothesis predicts are fully explained without it.`,
        ledger,
        0.65,
      )
    }

    return this.#assessment(
      hypothesis,
      "inconclusive",
      `No events matched and ${coverageInsufficient ?? "the telemetry coverage for this concept is insufficient to distinguish a true negative"}.`,
      ledger,
      0.3,
    )
  }

  // ── internals ───────────────────────────────────────────────────────────

  /**
   * The behaviour's distinguishing indicators, looked for in the evidence.
   *
   * Derived from the BEHAVIOUR, not from a fixed keyword list: a hypothesis about
   * a download looks for download evidence; one about credential access looks
   * for credential evidence. This is what keeps the analyzer from reporting
   * ordinary PowerShell volume as a finding just because the hypothesis mentions
   * PowerShell at all.
   */
  /**
   * The indicators the evidence for THIS intent can actually show.
   *
   * §21's discipline is that a finding rests on a property of the behaviour, not
   * on a count. That only holds if the property is one the searched telemetry
   * could have exhibited: a file-creation query returns file events, and no file
   * event can evidence a payload having been retrieved over the network. The
   * earlier version tested the corpus for marker substrings without ever asking
   * which concept produced it, so a `stats count by host_name` over
   * `acme:file` — rows of host names and counts, no command lines at all —
   * was read as support for a download hypothesis because the word "download"
   * appeared somewhere in the reduced text.
   *
   * So each indicator is gated on the intent's concept, and a concept that
   * cannot observe an indicator never contributes it.
   */
  #distinguishingIndicators(
    hypothesis: HuntingHypothesis,
    input: AnalysisInput,
  ): { indicators: string[]; hosts: string[] } {
    const indicators: string[] = []
    // The hosts the indicator was actually found ON, which is not the same as
    // the hosts the query returned. Reporting every returned host as though it
    // carried the indicator is the volume-as-evidence error in its subtlest
    // form: the number is real, and it is a number about the SEARCH.
    const indicatorHosts = new Set<string>()
    const concept = input.intent.concept
    const evidence = input.evidence

    // Per-event text, so an indicator can be traced to the host that showed it.
    const hostField = this.#hostField(input)
    const perHost = evidence.representativeSamples.map((sample) => ({
      host:
        sample.fields[hostField] ??
        sample.fields["host_name"] ??
        sample.fields["host"] ??
        "",
      text: Object.entries(sample.fields)
        .map(([key, value]) => `${key}=${value}`)
        .join(" ")
        .toLowerCase(),
    }))

    // The observable surfaces this concept's telemetry can exhibit. Anything
    // outside this set is not evidence for the concept, however it reads.
    const observable: Readonly<Record<string, readonly string[]>> = {
      "process creation": ["process", "command_line", "concealment"],
      "payload download": ["network", "command_line", "url"],
      "network connection": ["network", "url"],
      "http request": ["http", "url", "user_agent"],
      "file creation": ["file", "path"],
      authentication: ["auth"],
      "credential access": ["credential"],
      "account modification": ["account"],
    }
    const surfaces = observable[concept] ?? []

    if (
      concept === "http request" &&
      hypothesis.behavior.requiredTelemetryConcepts.includes("http request")
    ) {
      const mapping = input.mapping.mappings.find((entry) => entry.concept === concept)
      const sourceField = mapping?.fieldMapping["source"] ?? "c_ip"
      const requestField = mapping?.fieldMapping["request"] ?? "request"
      const userAgentField = mapping?.fieldMapping["user_agent"] ?? "http_user_agent"
      const scannerFamilies = new Set<string>()
      const reconPaths = new Set<string>()
      const distinctRequests = new Set<string>()

      for (const sample of evidence.representativeSamples) {
        const source = sample.fields[sourceField] ?? ""
        const request = (sample.fields[requestField] ?? "").toLowerCase()
        const userAgent = (sample.fields[userAgentField] ?? "").toLowerCase()
        if (request.length > 0) distinctRequests.add(request)

        for (const marker of HTTP_SCANNER_MARKERS) {
          if (!userAgent.includes(marker)) continue
          scannerFamilies.add(marker)
          if (source.length > 0) indicatorHosts.add(source)
        }
        for (const marker of HTTP_RECON_PATH_MARKERS) {
          if (!request.includes(marker)) continue
          reconPaths.add(marker)
          if (source.length > 0) indicatorHosts.add(source)
        }
      }

      if (scannerFamilies.size > 0) {
        indicators.push(
          `scanner user-agent signature(s) observed: ${[...scannerFamilies].sort().join(", ")}`,
        )
      }
      if (reconPaths.size >= 2) {
        indicators.push(
          `multiple reconnaissance/admin paths observed: ${[...reconPaths].sort().join(", ")}`,
        )
      }
      // Breadth by itself remains a lead, not a finding. It is only reported as
      // distinguishing when a scanner signature or reconnaissance paths also
      // corroborate it; this preserves the hunt brief's rule that volume alone
      // must not label a source malicious.
      if ((scannerFamilies.size > 0 || reconPaths.size >= 2) && distinctRequests.size >= 5) {
        indicators.push(
          `${distinctRequests.size} distinct HTTP requests appear in the bounded evidence sample`,
        )
      }
    }

    const corpus = [
      ...evidence.entities.map((entity) => `${entity.field}=${entity.value}`),
      ...evidence.representativeSamples.flatMap((sample) =>
        Object.entries(sample.fields).map(([key, value]) => `${key}=${value}`),
      ),
    ]
      .join(" ")
      .toLowerCase()

    // A download indicator requires a surface that can carry a command line or
    // a network destination. A pure file-event result carries neither.
    if (
      hypothesis.behavior.network.downloadsPayload &&
      surfaces.some((surface) => surface === "network" || surface === "command_line")
    ) {
      const hit = DOWNLOAD_MARKERS.find((marker) => corpus.includes(marker))
      if (hit !== undefined) {
        indicators.push(`payload retrieval indicator "${hit}" present in the evidence`)
        for (const entry of perHost) {
          if (DOWNLOAD_MARKERS.some((marker) => entry.text.includes(marker))) {
            indicatorHosts.add(entry.host)
          }
        }
      }
    }

    // Concealment is a property of how a process was started, so it is only
    // observable from process telemetry with a command line.
    if (
      hypothesis.behavior.process.commandLineRelevant &&
      surfaces.includes("concealment")
    ) {
      const hiddenHit = HIDDEN_MARKERS.find((marker) => corpus.includes(marker))
      if (hiddenHit !== undefined) {
        indicators.push(`concealment indicator "${hiddenHit.trim()}" present in the evidence`)
        for (const entry of perHost) {
          if (HIDDEN_MARKERS.some((marker) => entry.text.includes(marker))) {
            indicatorHosts.add(entry.host)
          }
        }
      }
    }

    // Credential material access: the defining surfaces are LSASS memory
    // access and the known dumping tools. The marker is evidence of the
    // SURFACE, not proof of the behaviour; the assessment cites it as such.
    if (
      hypothesis.behavior.authentication.touchesCredentials &&
      surfaces.includes("credential")
    ) {
      const hit = CREDENTIAL_MARKERS.find((marker) => corpus.includes(marker))
      if (hit !== undefined) {
        indicators.push(`credential-access indicator "${hit}" present in the evidence`)
        for (const entry of perHost) {
          if (CREDENTIAL_MARKERS.some((marker) => entry.text.includes(marker))) {
            indicatorHosts.add(entry.host)
          }
        }
      }
    }

    // A file write is only evidence of a file write. The previous check tested
    // whether the literal string "file_path" occurred in the corpus, which it
    // always does when the FIELD is named file_path — a question about the
    // schema answered as though it were a question about the behaviour.
    if (hypothesis.behavior.file.createsFile && surfaces.includes("file")) {
      const fileValues = evidence.representativeSamples.flatMap((sample) =>
        Object.entries(sample.fields)
          .filter(([key]) => key.toLowerCase().includes("file"))
          .map(([, value]) => value.toLowerCase()),
      )
      if (fileValues.some((value) => value.trim().length > 0)) {
        indicators.push("file-write surface is present with populated file values")
        for (const entry of perHost) {
          if (entry.host.length > 0) indicatorHosts.add(entry.host)
        }
      }
    }

    return { indicators, hosts: [...indicatorHosts].filter((host) => host.length > 0).sort() }
  }

  /** How many returned events match a named benign pattern. */
  /**
   * The measured rule. For each entity the search was narrowed to: on which of
   * the claimed dimensions was it measured as an outlier? An entity measured on
   * all of them yields an indicator. When none is, `missing` says what is still
   * to measure, so the planner's next aggregate has a reason.
   */
  #measured(input: AnalysisInput): { indicators: string[]; identities: string[]; missing: string } {
    const claimed = [...(input.hypothesis.behavior.claimedDimensions ?? [])].sort()
    // The entities this search was about: narrowed to by field, or followed
    // here by value from the source that first showed them.
    const entities = [
      ...(input.intent.entities ?? []),
      ...(input.intent.terms ?? []).map((term) => ({ field: term.origin, value: term.value })),
    ]
    const stage = input.intent.stage
    if (
      claimed.length === 0 ||
      input.observations === undefined ||
      (stage !== "EVIDENCE" && stage !== "VALIDATION") ||
      entities.length === 0 ||
      input.evidence.totalEvents <= 0
    ) {
      return { indicators: [], identities: [], missing: "" }
    }
    const indicators: string[] = []
    const identities: string[] = []
    const seen = new Set<string>()
    // The brief may place the acting source inside or outside the estate. An
    // address in the source role on the other side is somebody else's activity.
    const scope = input.hypothesis.behavior.claimedSourceScope
    // The fields that hold the acting source, in whichever telemetry showed the entity: read in a later
    // stage's source, an entity is still the actor it was in the first.
    const sourceFields = input.mapping.mappings.flatMap((entry) =>
      Object.entries(entry.fieldMapping)
        .filter(([role]) => role.startsWith("source"))
        .map(([, field]) => field),
    )
    const misplaced: string[] = []
    // Acting sources whose only link to a later stage is their own address found there.
    const actors: { value: string; linkedTo: string[] }[] = []
    // Entities whose value was counted in a later stage's source, with those sources: counted there, not read there.
    const unread: { value: string; linkedTo: string[] }[] = []
    for (const entity of entities) {
      const own = input.observations.filter(
        (observation) => observation.field === entity.field && observation.value === entity.value,
      )
      for (const observation of own) seen.add(observation.dimension)
      if (!claimed.every((dimension) => own.some((observation) => observation.dimension === dimension))) continue
      const placed = sourceFields.includes(entity.field) ? addressScope(entity.value) : undefined
      if (scope !== undefined && placed !== undefined && placed !== scope) {
        misplaced.push(entity.value)
        continue
      }
      // A link says a later stage happened. A count of the value in that stage's source shows the value is
      // there; what it did there is in its events. The hypothesis is carried by a read of THOSE events, so
      // a read in the source that first showed the entity does not carry a claim about the next one.
      const links = own.filter((observation) => observation.dimension === "linkage")
      // The actor's address is in every record of what the actor did. Finding it in a second source is the
      // same actor seen twice: it says nothing about one stage following another. A link is something the
      // actor touched (a file, a name, a destination) found in the next stage's source.
      if (claimed.includes("linkage") && placed !== undefined) {
        actors.push({ value: entity.value, linkedTo: [...new Set(links.map((link) => link.linkedTo ?? ""))].filter((concept) => concept !== "").sort() })
        continue
      }
      if (claimed.includes("linkage") && !links.some((link) => link.linkedTo === input.intent.concept)) {
        unread.push({ value: entity.value, linkedTo: [...new Set(links.map((link) => link.linkedTo ?? ""))].filter((concept) => concept !== "").sort() })
        continue
      }
      const clauses = claimed.map((dimension) => {
        const best = own
          .filter((observation) => observation.dimension === dimension)
          .sort((left, right) => right.ratioToMedian - left.ratioToMedian)[0]
        if (dimension === "linkage") {
          const links = own.filter((observation) => observation.dimension === "linkage")
          return `linkage: the value is also present in ${links.map((link) => `${link.linkedTo} (${link.measure} event(s))`).join(", ")}`
        }
        const of = best?.measuredField === undefined ? "" : ` (${dimension === "length" ? "longest" : "distinct"} ${best.measuredField})`
        const within = best?.within === undefined ? "" : ` within ${best.within}`
        return `${dimension}${of} ${best?.ratioToMedian} times the median across ${best?.population} entities${within}`
      })
      indicators.push(`${claimed.includes("linkage") ? "measured" : "population outlier"} on ${claimed.join(" and ")}: ${clauses.join(", ")}`)
      identities.push(entity.value)
    }
    if (indicators.length > 0) {
      // The same measures may single out more than one entity. They are named,
      // so a reader does not take the one that was read for the only one.
      const ranked = claimed.filter((dimension) => dimension !== "linkage")
      const peers = new Set<string>()
      for (const entity of ranked.length === 0 ? [] : entities) {
        for (const other of input.observations) {
          if (other.field !== entity.field || identities.includes(other.value)) continue
          const all = ranked.every((dimension) =>
            input.observations!.some(
              (observation) =>
                observation.field === other.field && observation.value === other.value && observation.dimension === dimension,
            ),
          )
          if (all) peers.add(other.value)
        }
      }
      if (peers.size > 0) {
        indicators.push(
          `${peers.size} other value(s) of the same field stand out on ${ranked.join(" and ")} and were not read here: ${[...peers].sort().join(", ")}`,
        )
      }
      return { indicators, identities, missing: "" }
    }
    if (actors.length > 0) {
      const first = actors[0]!
      return {
        indicators,
        identities,
        missing:
          ` ${actors.map((entry) => entry.value).join(", ")} is the acting source, and its address was found in ${first.linkedTo.join(", ") || "another source"}: that is the same actor seen twice, not a later stage. ` +
          `Follow what it touched (a file, a name, a destination) into that source, and conclude on that.`,
      }
    }
    if (unread.length > 0) {
      const first = unread[0]!
      return {
        indicators,
        identities,
        missing:
          ` ${unread.map((entry) => entry.value).join(", ")} is measured on ${claimed.join(" and ")}: its value was counted in ${first.linkedTo.join(", ")}, and its events there were not read. ` +
          `Read them in that source (RUN_EVIDENCE_SEARCH with "concepts": ${JSON.stringify(first.linkedTo.slice(0, 1))}): the later stage is carried by what its events show, not by a count.`,
      }
    }
    if (misplaced.length > 0) {
      return {
        indicators,
        identities,
        missing: ` ${misplaced.join(", ")} stands out on ${claimed.join(" and ")}, but it is an ${scope === "external" ? "internal" : "external"} address and the hypothesis describes an ${scope} source; inspect an ${scope} source that stands out instead.`,
      }
    }
    const have = claimed.filter((dimension) => seen.has(dimension))
    const lack = claimed.filter((dimension) => !seen.has(dimension))
    return {
      indicators,
      identities,
      missing: ` The hypothesis claims ${claimed.join(" and ")}; measured for the inspected entities: ${have.join(" and ") || "none"}; still to measure: ${lack.join(" and ") || "all of them on one entity"}.`,
    }
  }

  #benignMatches(evidence: ReducedEvidence): number {
    const corpus = evidence.representativeSamples
      .map((sample) => Object.values(sample.fields).join(" ").toLowerCase())
      .join(" ")
    void corpus
    // The reducer bounds samples, so a per-sample count would understate. The
    // honest measure available at this layer is the share of DISTINCT VALUES
    // that look benign, which is what the distributions carry.
    const commandLines = evidence.distributions.find(
      (distribution) => distribution.field.includes("command_line"),
    )
    if (commandLines === undefined) {
      // Raw-evidence stage: count samples directly, which IS the full payload.
      return evidence.representativeSamples.filter((sample) =>
        this.#isBenign(Object.values(sample.fields).join(" ")),
      ).length
    }
    return commandLines.topValues
      .filter((entry) => this.#isBenign(entry.value))
      .reduce((sum, entry) => sum + entry.count, 0)
  }

  #isBenign(text: string): boolean {
    const lowered = text.toLowerCase()
    return this.#benign.some((pattern) => lowered.includes(pattern.toLowerCase()))
  }

  /**
   * The field the current concept's mapping resolved for host identity.
   *
   * Falls back to `host_name` only when the mapping genuinely named no host
   * field — in which case the entity list is empty anyway, because the reducer
   * derives hosts from the field the mapping used.
   */
  #hostField(input: AnalysisInput): string {
    const mapping = input.mapping.mappings.find(
      (entry) => entry.concept === input.intent.concept,
    )
    if (input.intent.concept === "http request") {
      return mapping?.fieldMapping["source"] ?? "c_ip"
    }
    return mapping?.fieldMapping["host"] ?? "host_name"
  }

  #distinctHosts(evidence: ReducedEvidence, hostField = "host_name"): string[] {
    return [
      ...new Set(
        evidence.entities
          .filter((entity) => entity.field === hostField)
          .map((entity) => entity.value),
      ),
    ].sort()
  }

  /**
   * A §10-derived reason the telemetry cannot answer, or `undefined`.
   *
   * Reported as a sentence rather than a boolean because it ends up in the
   * assessment's reasoning, where a reader needs to know WHICH field was
   * unusable — "the telemetry is insufficient" is not actionable.
   */
  #coverageInsufficient(mapping: TelemetryMappingResult): string | undefined {
    const mismatches = mapping.mappings.filter(
      (candidate) => candidate.verification === "mismatch" || candidate.verification === "absent",
    )
    if (mismatches.length === 0 && mapping.sufficientForQueryPlanning) return undefined
    const named = mismatches
      .map(
        (candidate) =>
          `${candidate.concept} rests on ${candidate.disagreement?.subject ?? "a field"} (${candidate.disagreement?.liveSays ?? candidate.verification})`,
      )
      .join("; ")
    // Never return `""`. The caller tests this with a truthiness check, so an
    // empty string reads as "coverage was fine" — and `join` on an empty array
    // produces exactly that, with the comparison above already having decided
    // the coverage was NOT fine. The two cases that reach here with nothing to
    // name are the ones where the mapper certified no concept at all, or where
    // coverage was refused for a reason that did not attach to a mapping. Both
    // are real reasons, so they get a sentence rather than an empty string.
    return named.length > 0
      ? named
      : "no telemetry concept for this hypothesis was mapped to usable live telemetry"
  }

  #nextIntent(
    hypothesis: HuntingHypothesis,
    input: AnalysisInput,
    reason: string,
  ): QueryIntent {
    const stage: QueryIntent["stage"] = "EVIDENCE"
    const hosts = this.#distinctHosts(input.evidence, this.#hostField(input))
    return {
      id: `${input.intent.id}-next`,
      hypothesisId: hypothesis.id,
      // The reason is carried into the intent so the query's purpose is the
      // analyzer's actual reasoning rather than a restatement of the stage name.
      purpose: reason,
      stage,
      concept: input.intent.concept,
      indexes: input.intent.indexes,
      ...(input.intent.sourcetypes !== undefined
        ? { sourcetypes: input.intent.sourcetypes }
        : {}),
      timeRangeSeconds: input.intent.timeRangeSeconds,
      groupBy: [],
      // The fields the NEXT query needs are the intent's own, plus identity
      // columns, plus a command line ONLY when this concept's telemetry actually
      // carries one. Naming `process_command_line` unconditionally is how a
      // proxy or file query ends up requesting a column its sourcetype does not
      // have: the query still runs, returns rows with the field empty, and the
      // evidence looks like a negative finding rather than a malformed one.
      requiredFields: [
        ...new Set([
          ...input.intent.requiredFields,
          ...identityFieldsFor(input.mapping, input.intent.concept),
          ...(conceptCarriesCommandLine(input.intent.concept) ? ["process_command_line"] : []),
        ]),
      ],
      // The host field the MAPPING resolved, not the name we would have chosen.
      // An enterprise that calls it `computer_name` must be narrowed on
      // `computer_name`, or the entity filter matches nothing.
      entities: hosts.map((host) => ({ field: this.#hostField(input), value: host })),
      provenance: derived(`assessment:${hypothesis.id}`, 0.6),
    }
  }

  #assessment(
    hypothesis: HuntingHypothesis,
    verdict: AssessmentVerdict,
    reasoning: string,
    ledger: readonly EvidenceLedgerEntry[],
    confidence: number,
    nextIntent?: QueryIntent,
  ): HypothesisAssessment {
    return {
      id: `assessment-${hypothesis.id}-${verdict}-${ledger.length}`,
      hypothesisId: hypothesis.id,
      verdict,
      reasoning,
      evidenceIds: ledger.map((entry) => entry.id),
      confidence,
      ...(nextIntent !== undefined ? { nextIntent } : {}),
      timestamp: new Date().toISOString(),
    }
  }
}

// ── helpers ─────────────────────────────────────────────────────────────────

/**
 * Identity columns for a concept, taken from its MAPPING rather than assumed.
 * Only fields the mapper actually resolved are returned, so a query cannot name
 * a column the enterprise does not have.
 */
function identityFieldsFor(
  mapping: TelemetryMappingResult,
  concept: string,
): string[] {
  const resolved = mapping.mappings.find((entry) => entry.concept === concept)
  if (resolved === undefined) return []
  const roles = concept === "http request"
    ? ["source", "destination", "site"]
    : ["host", "user"]
  return roles
    .map((role) => resolved.fieldMapping[role])
    .filter((name): name is string => name !== undefined)
}

/**
 * Whether this concept's telemetry can carry a command line at all.
 *
 * Only process telemetry can. Requesting the column from a proxy or file
 * sourcetype produces a query that runs, returns rows, and leaves the field
 * empty — evidence that reads as a negative rather than as a mistake.
 */
function conceptCarriesCommandLine(concept: string): boolean {
  return concept === "process creation" || concept === "credential access"
}
