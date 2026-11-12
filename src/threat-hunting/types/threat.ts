/**
 * Threat input and interpreted behaviour — brief §4 and §5.
 *
 * THE POINT OF THE SPLIT
 *
 * A threat report describes how an adversary behaves. A Splunk query describes
 * how to find traces of that behaviour in ONE enterprise's telemetry. The gap
 * between them is where hunting succeeds or fails, so the interpretation stage
 * produces BEHAVIOUR and stops — it may not emit SPL, and it explicitly may not
 * copy the vendor's own query. A vendor's SPL is written against the vendor's
 * lab schema; running it here would find nothing and, worse, would look like it
 * had been reasoned about.
 *
 * So `ThreatBehavior` is deliberately free of index names, sourcetype names,
 * field names and search syntax. Every one of those is a QUESTION about this
 * enterprise, answered later by the telemetry plane (§11) — not an assumption
 * the interpreter gets to smuggle in.
 */

/** §4: the kinds of input the MVP accepts. All of them are TEXT. */
export type ThreatInputKind =
  | "idea"
  | "poc"
  | "cve"
  | "threat-intelligence"
  | "existing-rule"

/**
 * §4: "MVP all text. No GitHub fetching, no web scraping."
 *
 * `text` is the only payload field, and there is no `url` on purpose — a URL
 * field would invite a fetch implementation, and fetching capability belongs
 * behind the knowledge plane (§7) where it can be governed, not inside the
 * thing that parses a threat.
 */
export interface ThreatInput {
  id: string
  kind: ThreatInputKind
  title: string
  text: string
  /** Where it came from, for the audit trail. Free text, not a fetched source. */
  references?: readonly string[]
}

/** §5: an entity the behaviour acts on or through. */
export interface BehaviorEntity {
  /** e.g. "process", "host", "user", "url", "domain", "file". */
  type: string
  /** e.g. "powershell.exe". A NAME the behaviour mentions, not a field value. */
  value: string
  role: "actor" | "target" | "indicator"
}

/** A single observable action. Each carries telemetry it would require. */
export interface BehaviorAction {
  /** Imperative, vendor-neutral: "execute a process", "download a file". */
  description: string
  /**
   * Telemetry CONCEPTS this action needs — "process creation", "network
   * connection", "file write". Concepts, never index or sourcetype names: those
   * are enterprise facts, resolved by the telemetry mapper (§11).
   */
  requiredTelemetry: readonly string[]
  /** Entities this specific action involves. */
  entities: readonly BehaviorEntity[]
}

/**
 * Categorical behaviour surfaces.
 *
 * These are separate FIELDS rather than one `actions` list because a hunt
 * routinely needs to ask "does this behaviour touch authentication at all?" —
 * which drives whether an evidence query is even worth planning.
 */
export interface ProcessBehavior {
  /** A process is created or executed. */
  createsProcess: boolean
  /** Command lines are relevant to detection, not just process names. */
  commandLineRelevant: boolean
  /** Parent/child relationships matter (a classic suspicious-spawn signal). */
  parentChildRelevant: boolean
  notes: readonly string[]
}

export interface NetworkBehavior {
  makesNetworkConnection: boolean
  /** A domain or URL is contacted whose reputation is the signal. */
  contactsExternalEndpoint: boolean
  /** Payload retrieval — a download, not merely a callback. */
  downloadsPayload: boolean
  notes: readonly string[]
}

export interface AuthenticationBehavior {
  /** A logon is involved (interactive, network, service, or explicit). */
  involvesLogon: boolean
  /** Credential material is accessed or created. */
  touchesCredentials: boolean
  /** An account is created, modified, or added to a group. */
  modifiesAccounts: boolean
  notes: readonly string[]
}

export interface FileBehavior {
  createsFile: boolean
  modifiesFile: boolean
  /** Executes something it wrote — a strong malicious indicator. */
  writesThenExecutes: boolean
  notes: readonly string[]
}

export interface ThreatBehavior {
  id: string
  /** Derived from `ThreatInput.id`. The link back to what was interpreted. */
  inputId: string
  /** One paragraph. What the adversary DOES, in this enterprise's terms. */
  summary: string
  actions: readonly BehaviorAction[]
  entities: readonly BehaviorEntity[]
  process: ProcessBehavior
  network: NetworkBehavior
  authentication: AuthenticationBehavior
  file: FileBehavior
  /**
   * Telemetry concepts the behaviour REQUIRES, unioned across actions and
   * deduplicated. This is the input to telemetry mapping, so it is the one
   * place a "we cannot see this at all" gap becomes visible early.
   */
  requiredTelemetryConcepts: readonly string[]
  /**
   * The measurable dimensions the brief claims (how much, how varied). A
   * hypothesis that claims a dimension can be supported by measuring it.
   */
  claimedDimensions?: readonly import("./evidence.ts").MeasuredDimension[]
  /**
   * Where the brief places the acting source, when it says. An entity in the
   * source role whose address lies on the other side cannot carry the
   * hypothesis, however far it stands out.
   */
  claimedSourceScope?: "external" | "internal"
  /**
   * §5: "uncertainty". What the interpreter could NOT establish from the input.
   *
   * Required, and required to be non-empty when the input is thin. An
   * interpreter that reports no uncertainty about a one-paragraph threat idea is
   * not being careful, it is being uncritical — and the hunt that follows will
   * inherit that false confidence.
   */
  uncertainty: readonly string[]
  provenance: import("./provenance.ts").Provenance
}
