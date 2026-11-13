/**
 * `ThreatInterpreter` — brief §5.
 *
 * Turns a threat INPUT into BEHAVIOUR, and stops there.
 *
 * §5's constraint is the one that shapes this whole file: "Must NOT design PoC
 * text → SPL directly." The failure that prevents is specific and common. A
 * write-up says "PowerShell downloads a payload from a C2", the vendor helpfully
 * includes their SPL, and the analyst runs it. It returns nothing, because the
 * vendor's index names, field names and sourcetypes are the vendor's. The result
 * looks like a negative finding — "no evidence of this activity" — when in truth
 * no question about THIS enterprise was ever asked.
 *
 * So the interpreter emits observable behaviour in vendor-neutral terms, and it
 * explicitly REFUSES to emit SPL. Every index, sourcetype and field name is left
 * to the telemetry mapper (§11), which is the only component that knows what
 * this enterprise actually has.
 *
 * HOW IT DECIDES
 *
 * A deterministic keyword-driven classifier, not a model. That is a deliberate
 * MVP trade (§4: "MVP all text"), and it has one honest consequence that is
 * recorded in `uncertainty` rather than hidden: a rule-based interpreter knows
 * what it was written to recognise and is blind to the rest. `uncertainty` is
 * therefore a required, often-populated field, and a threat whose text matches
 * nothing produces an empty behaviour plus a loud uncertainty list — which is
 * the correct output, not a silent failure.
 */

import type {
  AuthenticationBehavior,
  BehaviorAction,
  BehaviorEntity,
  FileBehavior,
  NetworkBehavior,
  ProcessBehavior,
  ThreatBehavior,
  ThreatInput,
} from "../types/threat.ts"
import { userFact } from "../types/provenance.ts"
import type { BriefReading } from "./brief-reading.ts"

/** Concepts the mapper and the fake environment's vocabulary agree on. */
export const CONCEPT = {
  processCreation: "process creation",
  networkConnection: "network connection",
  httpRequest: "http request",
  payloadDownload: "payload download",
  fileCreation: "file creation",
  authentication: "authentication",
  credentialAccess: "credential access",
  accountModification: "account modification",
} as const

interface Signal {
  /** Regex over the lowercased text. */
  pattern: RegExp
  /** Concept this signal implies. */
  concept: string
  /** Which surface it feeds. */
  surface: "process" | "network" | "auth" | "file"
  /** Human-readable evidence for the audit trail. */
  evidence: string
}

/**
 * The signal table. Ordered; all matches fire, because a threat usually shows
 * more than one surface.
 *
 * Deliberately small and legible. A large table would look more capable and be
 * less honest: the interpreter's coverage is exactly this list, and a reviewer
 * can read it in one screen and know what the system can and cannot interpret.
 */
/**
 * Words by which a brief claims a measurable dimension. They describe the shape
 * of behaviour (how much, how varied) and name no product, tool or dataset.
 */
const DIMENSION_SIGNALS: readonly { dimension: "volume" | "breadth" | "linkage" | "length"; pattern: RegExp }[] = [
  {
    dimension: "volume",
    pattern:
      /\b(high[- ]volume|abnormally high|excessive|flood(ing)?|burst|spike|brute[- ]force|large numbers? of|many (requests|attempts|connections|logons|logins)|repeated|rapid(ly)?|(request|high) rate|mass)\b/,
  },
  {
    dimension: "breadth",
    pattern:
      /\b(broad|wide range|many different|numerous distinct|enumerat\w*|scan(s|ning|ner)?|spray(ing)?|sweep(ing)?|coverage|diversity|distinct[- ]\w+ count|variety of)\b/,
  },
  {
    dimension: "length",
    pattern: /\b(unusually|abnormally|very|excessively) long\b|\blong (command|query|request|string|name)s?\b|\blength\b/,
  },
  {
    // One stage and then another: the claim is that the two are the same story.
    dimension: "linkage",
    pattern: /\b(followed by|subsequently|correlat\w*|transitions?|chain)\b/,
  },
]

/** Where the brief places the acting source. Words about position, no product or dataset. */
const SOURCE_SCOPE_SIGNALS: readonly { scope: "external" | "internal"; pattern: RegExp }[] = [
  {
    scope: "external",
    pattern:
      /\b(external|outside|internet|remote|foreign) (actor|attacker|adversary|source|address|client|host|ip|scanner)/,
  },
  {
    scope: "internal",
    pattern: /\b(internal|insider|inside|compromised internal) (actor|attacker|source|address|client|host|ip|user)/,
  },
]

const SIGNALS: readonly Signal[] = [
  // ── process ──────────────────────────────────────────────────────────────
  { pattern: /\bpowershell\b|\bpwsh\b/, concept: CONCEPT.processCreation, surface: "process", evidence: "names PowerShell" },
  { pattern: /\bcmd\.exe\b|\bcommand shell\b/, concept: CONCEPT.processCreation, surface: "process", evidence: "names a command shell" },
  { pattern: /\bwmic\b|\bcertutil\b|\bmshta\b|\brundll32\b|\bregsvr32\b/, concept: CONCEPT.processCreation, surface: "process", evidence: "names a living-off-the-land binary" },
  { pattern: /\bprocess (creation|execution|start)\b|\bspawns?\b|\bexecutes? (a |the )?process\b/, concept: CONCEPT.processCreation, surface: "process", evidence: "describes process execution" },
  { pattern: /\bcommand[- ]line\b/, concept: CONCEPT.processCreation, surface: "process", evidence: "refers to command lines" },
  { pattern: /\bparent process\b|\bparent[- ]child\b|\bchild process\b/, concept: CONCEPT.processCreation, surface: "process", evidence: "refers to process lineage" },

  // ── network ──────────────────────────────────────────────────────────────
  { pattern: /\bdownload(s|ed|ing)?\b/, concept: CONCEPT.payloadDownload, surface: "network", evidence: "describes a download" },
  { pattern: /\bc2\b|\bcommand[- ]and[- ]control\b|\bcommand[- ]and[- ]control server\b/, concept: CONCEPT.networkConnection, surface: "network", evidence: "names a C2 channel" },
  // HTTP request telemetry is not interchangeable with a generic network
  // connection.  Keeping this as its own concept prevents an inbound web hunt
  // from being mapped to endpoint/Sysmon connection events merely because both
  // contain an IP address.
  {
    pattern: /\bhttp(s)?\b|\burls?\b|\bweb (?:requests?|applications?|traffic|telemetry|servers?|sites?)\b|\buris?\b|\buser[- ]agents?\b/,
    concept: CONCEPT.httpRequest,
    surface: "network",
    evidence: "describes HTTP request activity",
  },
  { pattern: /\bexfiltrat(e|ion|es)\b/, concept: CONCEPT.networkConnection, surface: "network", evidence: "describes exfiltration" },
  { pattern: /\bbeacon(s|ing)?\b/, concept: CONCEPT.networkConnection, surface: "network", evidence: "describes beaconing" },
  { pattern: /\bdns\b|\bdomain\b/, concept: CONCEPT.networkConnection, surface: "network", evidence: "refers to name resolution" },
  { pattern: /\bconnect(s|ed|ion)?\b|\bcallback\b/, concept: CONCEPT.networkConnection, surface: "network", evidence: "describes a connection" },

  // ── authentication ───────────────────────────────────────────────────────
  { pattern: /\blogon\b|\blogin\b|\blog on\b|\bsign[- ]in\b/, concept: CONCEPT.authentication, surface: "auth", evidence: "describes a logon" },
  { pattern: /\bbrute[- ]force\b|\bpassword spray\b|\bfailed (logon|login|authentication)s?\b/, concept: CONCEPT.authentication, surface: "auth", evidence: "describes authentication attack" },
  { pattern: /\bcredential(s)?\b|\bpassword(s)?\b|\bntlm\b|\bkerberos\b|\blsass\b|\bmimikatz\b/, concept: CONCEPT.credentialAccess, surface: "auth", evidence: "refers to credential material" },
  { pattern: /\baccount (creation|created|modification|modified)\b|\bnew user\b|\badd(s|ed)? to (a )?group\b/, concept: CONCEPT.accountModification, surface: "auth", evidence: "describes account change" },
  { pattern: /\bprivilege escalation\b|\bescalat(e|ion)\b/, concept: CONCEPT.accountModification, surface: "auth", evidence: "describes privilege escalation" },

  // ── file ─────────────────────────────────────────────────────────────────
  { pattern: /\bwrit(e|es|ing|ten) (a )?file\b|\bcreates? (a )?file\b|\bdrops?\b/, concept: CONCEPT.fileCreation, surface: "file", evidence: "describes file creation" },
  { pattern: /\bpersistence\b|\bscheduled task\b|\brun key\b|\bregistry\b/, concept: CONCEPT.fileCreation, surface: "file", evidence: "describes a persistence mechanism" },
  { pattern: /\bscript (file|block)\b|\.ps1\b|\bpayload\b/, concept: CONCEPT.fileCreation, surface: "file", evidence: "refers to a script or payload artefact" },
]

/** CVE ids and tool names worth surfacing as entities. */
const ENTITY_PATTERNS: readonly { pattern: RegExp; type: string; role: BehaviorEntity["role"] }[] = [
  { pattern: /\bCVE-\d{4}-\d{4,7}\b/i, type: "vulnerability", role: "indicator" },
  { pattern: /\bpowershell(\.exe)?\b/i, type: "process", role: "actor" },
  { pattern: /\bcmd\.exe\b/i, type: "process", role: "actor" },
  { pattern: /\bcertutil(\.exe)?\b/i, type: "process", role: "actor" },
  { pattern: /\bwmic(\.exe)?\b/i, type: "process", role: "actor" },
  { pattern: /\brundll32(\.exe)?\b/i, type: "process", role: "actor" },
  { pattern: /\bmshta(\.exe)?\b/i, type: "process", role: "actor" },
  { pattern: /\bmimikatz\b/i, type: "tool", role: "actor" },
  { pattern: /\blsass(\.exe)?\b/i, type: "process", role: "target" },
  { pattern: /\brun key\b/i, type: "registry", role: "target" },
  { pattern: /\bscheduled task\b/i, type: "scheduled-task", role: "target" },
]

/** A brief in the form every reader matches against: lowercase, NFC, one space between words. */
export function normaliseBrief(text: string): string {
  return text.normalize("NFC").toLowerCase().replace(/\s+/g, " ").trim()
}

/**
 * What the built-in table reads, each item with the words that matched. The
 * same matches `interpret` uses, so the reading shown to an analyst is the one
 * the hunt acts on.
 */
export function tableReading(normalised: string): {
  readonly concepts: readonly { readonly value: string; readonly quote: string }[]
  readonly dimensions: readonly { readonly value: "volume" | "breadth" | "linkage" | "length"; readonly quote: string }[]
  readonly scope?: { readonly value: "external" | "internal"; readonly quote: string }
} {
  const first = <T extends { pattern: RegExp }>(signals: readonly T[]) =>
    signals.flatMap((signal) => {
      const match = signal.pattern.exec(normalised)
      return match === null ? [] : [{ signal, quote: match[0] }]
    })
  const concepts = new Map<string, string>()
  for (const { signal, quote } of first(SIGNALS)) if (!concepts.has(signal.concept)) concepts.set(signal.concept, quote)
  const scopes = first(SOURCE_SCOPE_SIGNALS)
  return {
    concepts: [...concepts].map(([value, quote]) => ({ value, quote })),
    dimensions: first(DIMENSION_SIGNALS).map(({ signal, quote }) => ({ value: signal.dimension, quote })),
    // A brief naming both sides has placed the source nowhere.
    ...(scopes.length === 1 ? { scope: { value: scopes[0]!.signal.scope, quote: scopes[0]!.quote } } : {}),
  }
}

/** The surface a concept belongs to, for a concept a reader found that no table signal did. */
const SURFACE_OF: Readonly<Record<string, Signal["surface"]>> = {
  [CONCEPT.processCreation]: "process",
  [CONCEPT.networkConnection]: "network",
  [CONCEPT.httpRequest]: "network",
  [CONCEPT.payloadDownload]: "network",
  [CONCEPT.fileCreation]: "file",
  [CONCEPT.authentication]: "auth",
  [CONCEPT.credentialAccess]: "auth",
  [CONCEPT.accountModification]: "auth",
}

/** Imperative action descriptions, in the order they are reported. */
const SENTENCE_SPLIT = /(?<=[.;!?])\s+|\n+/

export class ThreatInterpreter {
  /**
   * §5: interpret an input into behaviour.
   *
   * There is no SPL in the return type, and no parameter by which SPL could be
   * supplied. That is the §5 constraint expressed as a type rather than as a
   * rule someone has to remember.
   */
  interpret(input: ThreatInput, reading?: BriefReading): ThreatBehavior {
    const text = `${input.title}\n${input.text}`
    // One space between words: a brief wraps its lines wherever it likes.
    const haystack = text.toLowerCase().replace(/\s+/g, " ")

    const tableMatched = SIGNALS.filter((signal) => signal.pattern.test(haystack))
    // An approved reading decides the concepts: one the table missed joins its surface,
    // one the analyst removed leaves it.
    const matched =
      reading === undefined
        ? tableMatched
        : [
            ...tableMatched.filter((signal) => reading.concepts.some((concept) => concept.value === signal.concept)),
            ...reading.concepts
              .filter((concept) => !tableMatched.some((signal) => signal.concept === concept.value) && SURFACE_OF[concept.value] !== undefined)
              .map((concept): Signal => ({
                pattern: /$^/,
                concept: concept.value,
                surface: SURFACE_OF[concept.value]!,
                evidence: `read by ${concept.origin}: "${concept.quote}"`,
              })),
          ]

    const process = this.#processBehavior(matched)
    const network = this.#networkBehavior(matched)
    const authentication = this.#authBehavior(matched)
    const file = this.#fileBehavior(matched)

    const entities = this.#entities(text)
    const actions = this.#actions(matched, entities)
    const requiredTelemetryConcepts = [
      ...new Set(matched.map((signal) => signal.concept)),
    ].sort()

    return {
      id: `behavior-${input.id}`,
      inputId: input.id,
      summary: this.#summary(input, matched),
      actions,
      entities,
      process,
      network,
      authentication,
      file,
      requiredTelemetryConcepts,
      claimedDimensions:
        reading === undefined
          ? DIMENSION_SIGNALS.filter((signal) => signal.pattern.test(haystack))
              .map((signal) => signal.dimension)
              .sort()
          : [...new Set(reading.dimensions.map((dimension) => dimension.value))].sort(),
      ...(reading === undefined ? claimedSourceScope(haystack) : reading.scope === undefined ? {} : { claimedSourceScope: reading.scope.value }),
      uncertainty: [...this.#uncertainty(input, matched, entities), ...(reading?.uncertainty ?? [])],
      provenance: userFact(`threat-input:${input.id}`),
    }
  }

  // ── surfaces ────────────────────────────────────────────────────────────

  #processBehavior(matched: readonly Signal[]): ProcessBehavior {
    const creat = matched.some(
      (signal) => signal.surface === "process" && signal.concept === CONCEPT.processCreation,
    )
    const commandLine = matched.some((signal) => /command[- ]line/i.test(signal.evidence))
    const lineage = matched.some((signal) => /parent|lineage/i.test(signal.evidence))
    const notes: string[] = []
    if (creat && !lineage) {
      notes.push(
        "Process execution is described but process lineage is not; parent/child pairs may be needed to separate this from administrative activity.",
      )
    }
    return {
      createsProcess: creat,
      commandLineRelevant: commandLine || creat,
      parentChildRelevant: lineage,
      notes,
    }
  }

  #networkBehavior(matched: readonly Signal[]): NetworkBehavior {
    const connects = matched.some(
      (signal) => signal.surface === "network" && signal.concept === CONCEPT.networkConnection,
    )
    const requests = matched.some(
      (signal) => signal.surface === "network" && signal.concept === CONCEPT.httpRequest,
    )
    const downloads = matched.some(
      (signal) => signal.surface === "network" && signal.concept === CONCEPT.payloadDownload,
    )
    const notes: string[] = []
    if (downloads && !matched.some((signal) => /\burl\b|dest|domain/i.test(signal.evidence))) {
      notes.push(
        "A download is described without naming a destination form; the destination field is unknown until the telemetry mapper resolves it.",
      )
    }
    return {
      makesNetworkConnection: connects || requests || downloads,
      contactsExternalEndpoint: connects || requests || downloads,
      downloadsPayload: downloads,
      notes,
    }
  }

  #authBehavior(matched: readonly Signal[]): AuthenticationBehavior {
    const logon = matched.some(
      (signal) => signal.surface === "auth" && signal.concept === CONCEPT.authentication,
    )
    const credentials = matched.some(
      (signal) => signal.surface === "auth" && signal.concept === CONCEPT.credentialAccess,
    )
    const accounts = matched.some(
      (signal) => signal.surface === "auth" && signal.concept === CONCEPT.accountModification,
    )
    return {
      involvesLogon: logon,
      touchesCredentials: credentials,
      modifiesAccounts: accounts,
      notes: credentials
        ? ["Credential access is described; this usually requires a telemetry source the process log does not provide."]
        : [],
    }
  }

  #fileBehavior(matched: readonly Signal[]): FileBehavior {
    const creates = matched.some(
      (signal) => signal.surface === "file" && signal.concept === CONCEPT.fileCreation,
    )
    const processCreates = matched.some(
      (signal) => signal.surface === "process" && signal.concept === CONCEPT.processCreation,
    )
    return {
      createsFile: creates,
      modifiesFile: creates,
      // A write followed by execution is the classic dropper pattern and is
      // inferred when BOTH surfaces fire. It is an INFERENCE, so it is only
      // asserted when both are present rather than as a default.
      writesThenExecutes: creates && processCreates,
      notes: creates
        ? ["File creation is described; the file path field is enterprise-specific."]
        : [],
    }
  }

  // ── entities and actions ────────────────────────────────────────────────

  #entities(text: string): readonly BehaviorEntity[] {
    const seen = new Set<string>()
    const entities: BehaviorEntity[] = []
    for (const { pattern, type, role } of ENTITY_PATTERNS) {
      const match = pattern.exec(text)
      if (match === null) continue
      const value = match[0].toLowerCase()
      const key = `${type}:${value}`
      if (seen.has(key)) continue
      seen.add(key)
      entities.push({ type, value, role })
    }
    return entities
  }

  #actions(
    matched: readonly Signal[],
    entities: readonly BehaviorEntity[],
  ): readonly BehaviorAction[] {
    // Group signals by the sentence they came from, so an action is a coherent
    // step rather than a bag of keywords. Falls back to the summary line.
    const byConcept = new Map<string, Signal[]>()
    for (const signal of matched) {
      const list = byConcept.get(signal.concept) ?? []
      list.push(signal)
      byConcept.set(signal.concept, list)
    }
    const descriptions: Record<string, string> = {
      [CONCEPT.processCreation]: "Execute a process",
      [CONCEPT.networkConnection]: "Establish a network connection",
      [CONCEPT.httpRequest]: "Send requests to a web application",
      [CONCEPT.payloadDownload]: "Retrieve a payload over the network",
      [CONCEPT.fileCreation]: "Create or modify a file",
      [CONCEPT.authentication]: "Authenticate or attempt authentication",
      [CONCEPT.credentialAccess]: "Access credential material",
      [CONCEPT.accountModification]: "Modify an account or its privileges",
    }
    return [...byConcept.entries()]
      .sort(([a], [b]) => a.localeCompare(b))
      .map(([concept, signals]) => ({
        description: descriptions[concept] ?? concept,
        requiredTelemetry: [concept],
        entities: entities.filter((entity) =>
          this.#entityFitsSurface(entity, signals[0]?.surface),
        ),
      }))
  }

  #entityFitsSurface(
    entity: BehaviorEntity,
    surface: Signal["surface"] | undefined,
  ): boolean {
    if (surface === undefined) return false
    if (surface === "process") return entity.type === "process" || entity.type === "tool"
    if (surface === "network") return entity.type === "domain" || entity.type === "url" || entity.type === "ip"
    if (surface === "file") return entity.type === "scheduled-task" || entity.type === "registry"
    return entity.type === "host" || entity.type === "user"
  }

  // ── narrative ───────────────────────────────────────────────────────────

  #summary(input: ThreatInput, matched: readonly Signal[]): string {
    if (matched.length === 0) {
      return `No recognised behaviour signals in "${input.title}". The input was not interpreted; see uncertainty.`
    }
    const surfaces = [...new Set(matched.map((signal) => signal.surface))]
    const evidence = matched.slice(0, 4).map((signal) => signal.evidence).join("; ")
    return `${input.title} — behaviour observed across ${surfaces.join(", ")}: ${evidence}. Mapped to observable actions only; no enterprise telemetry names were assumed.`
  }

  /**
   * §5's uncertainty field, populated honestly.
   *
   * Three sources, and the third is the one that matters: the interpreter's own
   * coverage. A rule-based interpreter that reports only "the input was vague"
   * is overstating itself; it must also say "and I only recognise the constructs
   * in my table", which is why the unrecognised-sentence count is reported.
   */
  #uncertainty(
    input: ThreatInput,
    matched: readonly Signal[],
    entities: readonly BehaviorEntity[],
  ): readonly string[] {
    const uncertainty: string[] = []

    const sentences = input.text
      .split(SENTENCE_SPLIT)
      .map((sentence) => sentence.trim())
      .filter((sentence) => sentence.length > 0)
    const unrecognised = sentences.filter(
      (sentence) => !SIGNALS.some((signal) => signal.pattern.test(sentence.toLowerCase())),
    )
    if (unrecognised.length > 0) {
      uncertainty.push(
        `${unrecognised.length} of ${sentences.length} sentence(s) matched no known behaviour signal and did not contribute to the interpretation.`,
      )
    }

    if (matched.length === 0) {
      uncertainty.push(
        "No behaviour signals matched at all. This input cannot be interpreted by the current signal table and the resulting behaviour is empty by construction, not because no behaviour exists.",
      )
    }

    if (entities.length === 0) {
      uncertainty.push(
        "No named entities (process, tool, vulnerability) were extracted, so no entity-level narrowing is available for the hunt.",
      )
    }

    if (input.kind === "idea") {
      uncertainty.push(
        "Input kind is `idea`: author intent and target environment are unknown, so the behaviour may describe activity this enterprise cannot observe.",
      )
    }

    const { network, authentication } = {
      network: matched.some((signal) => signal.surface === "network"),
      authentication: matched.some((signal) => signal.surface === "auth"),
    }
    if (network && !authentication) {
      uncertainty.push(
        "Network behaviour is described without an authentication context; attribution to a user or host is unresolved.",
      )
    }

    if (uncertainty.length === 0) {
      uncertainty.push(
        "The interpretation is keyword-derived. A construct not present in the signal table would not have been recognised, so absence of a behaviour surface is not evidence of absence.",
      )
    }

    return uncertainty
  }
}

/** One scope when the brief names exactly one; a brief naming both has placed the source nowhere. */
function claimedSourceScope(haystack: string): { claimedSourceScope?: "external" | "internal" } {
  const scopes = SOURCE_SCOPE_SIGNALS.filter((signal) => signal.pattern.test(haystack)).map((signal) => signal.scope)
  return scopes.length === 1 ? { claimedSourceScope: scopes[0]! } : {}
}
