/**
 * The synthetic NotebookLM corpus — brief TH6B §22, §23.
 *
 * A fictional "ACME Security Telemetry Guide", served through the same
 * `NotebookKnowledgeTransport` interface a real NotebookLM adapter would
 * implement. Everything here is synthetic: `acme:*` sourcetypes, `host-00N`,
 * `user-a`, `192.0.2.x` (TEST-NET-1, RFC 5737), `.invalid` domains. No real
 * enterprise names, indexes, detection rules or data appear anywhere (§22, §29).
 *
 * WHY A CORPUS RATHER THAN A RESPONSE TABLE
 *
 * A fake that returns canned response objects would test the parser against the
 * fake's own idea of the wire format — i.e. against itself. This one holds
 * DOCUMENTS and adapts them to the transport's response shape at call time, so
 * the tests exercise the real path: document -> envelope -> `parseFacts` ->
 * typed facts -> domain values. It also makes the provenance interesting, since
 * each fact traces back to a named document and section.
 *
 * WHAT IT DELIBERATELY GETS WRONG (§23)
 *
 * The corpus agrees with live telemetry almost everywhere, because a knowledge
 * source that is simply wrong everywhere is not a realistic one. Two places
 * disagree, and both are the realistic kind:
 *
 *   1. The MIGRATION NOTE deprecates `CommandLine` in favour of
 *      `process_command_line`, and says the old name is still what the older
 *      runbooks use. A hunt that read only the older document would map the
 *      wrong field. Live observation says `process_command_line` at 96%.
 *
 *   2. The endpoint document lists `parent_process_name` as a field of the
 *      process sourcetype without qualification. Live observation finds it at
 *      12% coverage — present, but not something to group by. This is the §10
 *      `mismatch` case, and it is the one a naive existence check misses.
 *
 * `signature_status` appears in the dictionary and nowhere in the data — the
 * §10 `absent` case.
 */

import type {
  KnowledgeOperation,
  KnowledgeRequest,
  NotebookKnowledgeTransport,
} from "../../src/threat-hunting/knowledge/notebooklm/transport.ts"

// ── the documents ──────────────────────────────────────────────────────────

/** A section of a synthetic document, with the facts it yields. */
interface DocumentSection {
  location: string
  /** The prose. Narrative, exactly as a real notebook would return it. */
  text: string
  /**
   * Which OPERATION this section answers.
   *
   * Declared per section rather than per document, because a real notebook is
   * one corpus answering many questions: the telemetry guide's §4 field
   * dictionary answers `fields`, while its §3 sourcetype table answers
   * `telemetry`. An earlier version declared it per document and pushed every
   * section of the guide into every operation it served, which made the
   * `telemetry` envelope carry 35 entries of which 5 were sourcetypes — the
   * other 30 being fields and data models that the sourcetype builder correctly
   * refused. The retrieval was then `partial` for a reason that had nothing to
   * do with the provider, which is exactly the kind of noise that hides a real
   * normalization failure.
   */
  answers: KnowledgeOperation
  /** Facts extracted from this section, in the transport's raw shape. */
  facts: readonly Record<string, unknown>[]
}

interface SyntheticDocument {
  sourceId: string
  title: string
  sections: readonly DocumentSection[]
}

const TELEMETRY_GUIDE: SyntheticDocument = {
  sourceId: "acme-doc-telemetry",
  title: "ACME Security Telemetry Guide",
  sections: [
    {
      location: "§2 Indexes",
      answers: "telemetry",
      text: "The security analytics platform receives telemetry into three indexes. Endpoint holds process, file and registry events. Network holds proxy, DNS and firewall records. Auth holds logon and account-change events. Searches should name one of these explicitly; an unqualified search reads all three.",
      facts: [
        {
          kind: "index",
          name: "endpoint",
          description: "Endpoint process, file and registry telemetry.",
        },
        {
          kind: "index",
          name: "network",
          description: "Proxy, DNS and firewall telemetry.",
        },
        {
          kind: "index",
          name: "auth",
          description: "Authentication and account-change telemetry.",
        },
      ],
    },
    {
      location: "§3 Sourcetypes",
      answers: "telemetry",
      text: "Process creation events arrive as acme:process in the endpoint index, one event per process start. File events arrive as acme:file, also in endpoint. Proxy requests are acme:proxy in network, DNS queries are acme:dns in network, and logon events are acme:auth in auth.",
      facts: [
        {
          name: "acme:process",
          index: "endpoint",
          description: "Process creation events, one event per process start.",
        },
        {
          name: "acme:file",
          index: "endpoint",
          description: "File creation and modification events.",
        },
        {
          name: "acme:proxy",
          index: "network",
          description: "HTTP proxy request records.",
        },
        { name: "acme:dns", index: "network", description: "DNS query records." },
        {
          name: "acme:auth",
          index: "auth",
          description: "Interactive and network logon events.",
        },
      ],
    },
    {
      location: "§4.1 Process fields",
      answers: "fields",
      text: "Process events carry process_name, process_command_line, process_id, user_name and host_name. The parent process is recorded in parent_process_name, which the agent populates wherever the operating system reports it. Signature information is recorded in signature_status.",
      facts: [
        { name: "process_name", of: "acme:process", type: "string" },
        { name: "process_command_line", of: "acme:process", type: "string" },
        { name: "process_id", of: "acme:process", type: "number" },
        { name: "user_name", of: "acme:process", type: "string" },
        { name: "host_name", of: "acme:process", type: "string" },
        // This is the §10 mismatch. The document states it plainly and without
        // a qualifier; live observation finds it on 12% of events. A knowledge
        // source is not lying here — it is describing the schema, and the schema
        // is not the same thing as the population.
        { name: "parent_process_name", of: "acme:process", type: "string" },
        // The §10 `absent` case: documented, never observed.
        { name: "signature_status", of: "acme:process", type: "string" },
      ],
    },
    {
      location: "§4.2 File fields",
      answers: "fields",
      text: "File events carry file_name, file_path, file_hash_sha256, host_name and user_name.",
      facts: [
        { name: "file_name", of: "acme:file", type: "string" },
        { name: "file_path", of: "acme:file", type: "string" },
        { name: "file_hash_sha256", of: "acme:file", type: "string" },
        { name: "host_name", of: "acme:file", type: "string" },
        { name: "user_name", of: "acme:file", type: "string" },
      ],
    },
    {
      location: "§4.3 Network fields",
      answers: "fields",
      text: "Proxy records carry url, dest_host, http_user_agent, src_ip, host_name and bytes_out. DNS records carry query, answer and host_name.",
      facts: [
        { name: "url", of: "acme:proxy", type: "string" },
        { name: "dest_host", of: "acme:proxy", type: "string" },
        { name: "http_user_agent", of: "acme:proxy", type: "string" },
        { name: "src_ip", of: "acme:proxy", type: "string" },
        { name: "host_name", of: "acme:proxy", type: "string" },
        { name: "bytes_out", of: "acme:proxy", type: "number" },
        { name: "query", of: "acme:dns", type: "string" },
        { name: "answer", of: "acme:dns", type: "string" },
        { name: "host_name", of: "acme:dns", type: "string" },
      ],
    },
    {
      location: "§4.4 Authentication fields",
      answers: "fields",
      text: "Authentication events carry user_name, action, src_ip and host_name. The action field takes the values logon, logoff and logon-failed.",
      facts: [
        { name: "user_name", of: "acme:auth", type: "string" },
        { name: "action", of: "acme:auth", type: "string" },
        { name: "src_ip", of: "acme:auth", type: "string" },
        { name: "host_name", of: "acme:auth", type: "string" },
      ],
    },
    {
      location: "§6 Data models",
      answers: "data-models",
      text: "Two accelerated models are available. Endpoint.Processes exposes process_name, process_command_line, user_name, host_name and process_id, and is accelerated. Endpoint.Files exposes file_name, file_path and host_name, and is not accelerated.",
      facts: [
        {
          name: "Endpoint.Processes",
          model: "Endpoint",
          accelerated: true,
          fields: [
            "process_name",
            "process_command_line",
            "user_name",
            "host_name",
            "process_id",
          ],
        },
        {
          name: "Endpoint.Files",
          model: "Endpoint",
          accelerated: false,
          fields: ["file_name", "file_path", "host_name"],
        },
      ],
    },
  ],
}

const SEARCH_GUIDE: SyntheticDocument = {
  sourceId: "acme-doc-search",
  title: "ACME Search Engineering Standards",
  sections: [
    {
      location: "§1 Scope",
      answers: "guidelines",
      text: "Always name the index explicitly. A search without an index term scans every index the account can read, and the cost is borne by the whole search head.",
      facts: [
        {
          id: "g-scope-index",
          kind: "scope-index-explicitly",
          statement:
            "Always name the index explicitly. A search without an index term scans every index the account can read.",
        },
      ],
    },
    {
      location: "§3 Transaction",
      answers: "guidelines",
      text: "Do not use transaction. It buffers events in memory until the group closes and has caused search-head saturation during incidents, which is exactly when it is least affordable. Use stats with a bounded span instead.",
      facts: [
        {
          id: "g-avoid-transaction",
          kind: "avoid-transaction",
          statement:
            "Do not use transaction. It buffers events and has caused search-head saturation; use stats with a bounded span instead.",
        },
      ],
    },
    {
      location: "§4 Data models",
      answers: "guidelines",
      text: "For process telemetry, prefer the accelerated Endpoint.Processes data model via tstats. It is roughly an order of magnitude cheaper than raw event search on the same window.",
      facts: [
        {
          id: "g-prefer-datamodel",
          kind: "prefer-data-model",
          statement:
            "For process telemetry, prefer the accelerated Endpoint.Processes data model via tstats. It is roughly an order of magnitude cheaper than raw event search.",
          dataModel: "Endpoint.Processes",
        },
      ],
    },
    {
      location: "§5 Time bounds",
      answers: "guidelines",
      text: "Always bound earliest and latest. An unbounded search is never appropriate against production data, and the review process will return it.",
      facts: [
        {
          id: "g-bound-time",
          kind: "bound-time-range",
          statement:
            "Always bound earliest and latest. An unbounded search is never appropriate against production data.",
        },
      ],
    },
    {
      location: "§7 Field selection",
      answers: "guidelines",
      text: "Select only the fields the search needs. Wide event projection dominates cost on raw searches, and the reducing stages rarely need more than a handful of columns.",
      facts: [
        {
          id: "g-limit-fields",
          kind: "limit-fields",
          statement:
            "Select only the fields the search needs. Wide event projection dominates cost on raw searches.",
        },
      ],
    },
  ],
}

const DETECTION_CATALOGUE: SyntheticDocument = {
  sourceId: "acme-doc-detections",
  title: "ACME Detection Catalogue",
  sections: [
    {
      location: "§1 Endpoint detections",
      answers: "detections",
      text: "Suspicious PowerShell Download detects PowerShell invoking a web download primitive against an external host. It is known to fire on administrative scripts that use Invoke-WebRequest for package retrieval.",
      facts: [
        {
          id: "det-ps-download",
          name: "Suspicious PowerShell Download",
          description:
            "Detects PowerShell invoking a web download primitive against an external host.",
          spl: 'index=endpoint sourcetype=acme:process process_name=powershell.exe process_command_line="*-DownloadString*" OR process_command_line="*Invoke-WebRequest*" | stats count by host_name user_name',
          indexes: ["endpoint"],
          coversTelemetryConcepts: [
            "process creation",
            "network connection",
            "payload download",
          ],
          falsePositiveNotes:
            "Fires on administrative scripts that use Invoke-WebRequest for package retrieval.",
        },
      ],
    },
    {
      location: "§2 Authentication detections",
      answers: "detections",
      text: "Repeated Failed Logons detects many failed logons for one account in a short window. It is known to fire on service accounts with stale cached credentials.",
      facts: [
        {
          id: "det-brute-force-auth",
          name: "Repeated Failed Logons",
          description:
            "Detects many failed logons for one account in a short window.",
          spl: "index=auth sourcetype=acme:auth action=logon-failed | stats count by user_name src_ip | where count > 10",
          indexes: ["auth"],
          coversTelemetryConcepts: ["authentication"],
          falsePositiveNotes:
            "Fires on service accounts with stale cached credentials.",
        },
      ],
    },
  ],
}

/**
 * The migration note — the document that makes §23's disagreement real.
 *
 * This is the most important document in the corpus. It records that the field
 * naming convention CHANGED, and that the older runbooks still use the old
 * name. A hunt that read only the telemetry guide's schema section and the
 * catalogue's rule text would see `CommandLine` in a working rule and
 * reasonably conclude that is the field to use. Live observation says
 * otherwise, and §10's rule — live wins for execution, knowledge is retained
 * and the disagreement recorded — is what resolves it.
 *
 * The old name is presented as DEPRECATED BUT STILL PRESENT IN OLDER RULES,
 * not as simply wrong, because that is what a real migration note says and it
 * is what makes keeping both facts the correct behaviour rather than a
 * compromise.
 */
const MIGRATION_NOTE: SyntheticDocument = {
  sourceId: "acme-doc-migration",
  title: "Agent Naming Migration Note",
  sections: [
    {
      location: "§1 Field renames",
      answers: "fields",
      text: "The agent release renamed several fields to the acme_ prefix convention. CommandLine is now process_command_line. ParentProcessName is now parent_process_name. The older runbooks and the detection catalogue still refer to the previous names, and the previous names are no longer populated by agents on version 4 or later. Where the two disagree, the new name is the one the platform writes.",
      facts: [
        // Deliberately the OLD name, so knowledge holds a claim live
        // contradicts. §23's scenario needs a knowledge fact that is not
        // merely stale but WRONG about the present environment.
        //
        // `renamedTo` is what makes the contradiction RESOLVABLE rather than
        // merely detectable: it says which name supersedes this one, so the
        // reconciler can select `process_command_line` and record §8's
        // `schema-drift` instead of reporting an unresolved conflict between
        // two names it has no reason to connect. The prose above says the same
        // thing to a human; this says it to the engine.
        { name: "CommandLine", of: "acme:process", type: "string", renamedTo: "process_command_line" },
        { name: "ParentProcessName", of: "acme:process", type: "string", renamedTo: "parent_process_name" },
      ],
    },
  ],
}

export const SYNTHETIC_NOTEBOOK_DOCUMENTS: readonly SyntheticDocument[] = [
  TELEMETRY_GUIDE,
  SEARCH_GUIDE,
  DETECTION_CATALOGUE,
  MIGRATION_NOTE,
]

export const SYNTHETIC_NOTEBOOK_ID = "acme-security-telemetry-guide"
export const SYNTHETIC_NOTEBOOK_SERVER_ID = "acme-notebooklm"

// ── the transport ──────────────────────────────────────────────────────────

export interface SyntheticNotebookOptions {
  /**
   * Make every call fail, to exercise the §17 degradation path.
   *
   * `kind` picks which failure, because the categories have different
   * consequences and a single "throws" would leave the classification untested.
   */
  unavailable?: false | "connection" | "auth" | "timeout" | "malformed"
  /** Answer every call with an explicit `notFound`, the §9 absence case. */
  empty?: boolean
  /**
   * §9: operations the corpus deliberately has nothing for.
   *
   * Distinct from `empty`, which says the provider ANSWERED "nothing" for the
   * whole transport. This one is per operation, so a test can ask what happens
   * when the enterprise genuinely documents nothing about detections while
   * still documenting its telemetry — the case where a blank result is an
   * ANSWER and must not be reported as a failure.
   */
  emptyOperations?: readonly string[]
  /**
   * Replace the corpus wholesale, for the adversarial §19 test.
   *
   * Applies to the GUIDELINES operation only, so a test can inject a narrative
   * recommendation without disturbing the rest of the hunt.
   */
  adversarialGuideline?: string
  /** Count of calls by operation, so a test can assert caching (§15). */
  calls?: Map<KnowledgeOperation, number>
  now?: () => Date
}

/**
 * The synthetic transport.
 *
 * Implements `NotebookKnowledgeTransport` exactly as a real adapter would — one
 * method per bounded operation, each returning `unknown` — so the provider
 * above cannot tell whether it is talking to this or to a live NotebookLM. That
 * is the point: the tests exercise the real normalization path, and swapping in
 * a live adapter is a change to this one class and nothing else.
 */
export class SyntheticNotebookTransport implements NotebookKnowledgeTransport {
  readonly serverId = SYNTHETIC_NOTEBOOK_SERVER_ID
  #options: SyntheticNotebookOptions
  #calls: Map<KnowledgeOperation, number>

  constructor(options: SyntheticNotebookOptions = {}) {
    this.#options = options
    this.#calls = options.calls ?? new Map()
  }

  retrieveTelemetryKnowledge(request: KnowledgeRequest): Promise<unknown> {
    return this.#answer("telemetry", request)
  }

  retrieveFieldKnowledge(request: KnowledgeRequest): Promise<unknown> {
    return this.#answer("fields", request)
  }

  retrieveSearchGuidelines(request: KnowledgeRequest): Promise<unknown> {
    return this.#answer("guidelines", request)
  }

  retrieveExistingDetections(request: KnowledgeRequest): Promise<unknown> {
    return this.#answer("detections", request)
  }

  retrieveDataModelKnowledge(request: KnowledgeRequest): Promise<unknown> {
    return this.#answer("data-models", request)
  }

  async ping(): Promise<void> {
    if (this.#options.unavailable !== undefined && this.#options.unavailable !== false) {
      throw new Error("connection refused")
    }
  }

  // ── internals ───────────────────────────────────────────────────────────

  async #answer(
    operation: KnowledgeOperation,
    request: KnowledgeRequest,
  ): Promise<unknown> {
    this.#calls.set(operation, (this.#calls.get(operation) ?? 0) + 1)

    const failure = this.#options.unavailable
    if (failure !== undefined && failure !== false) {
      // Each message is worded so `classifyKnowledgeError` reaches the intended
      // category — the classification is by content, so a fake that threw
      // "unavailable" for all four would test nothing.
      switch (failure) {
        case "auth":
          throw new Error("401 Unauthorized: the credential was rejected")
        case "timeout": {
          const error = new Error("the request was aborted")
          error.name = "AbortError"
          throw error
        }
        case "malformed":
          // Not a throw at all: a 200 carrying garbage. This is the case that
          // must NOT be classified as a provider error, because the question may
          // have been answered into a shape we failed to read (§17).
          return { unexpected: "shape", note: "the notebook returned prose" }
        case "connection":
        default:
          throw new Error("connect ECONNREFUSED 192.0.2.10:443")
      }
    }

    if (this.#options.empty === true) {
      // §9: the provider ANSWERED, and the answer is "nothing on this". This is
      // `not-found` — categorically different from a failure.
      return { notFound: true }
    }

    if (operation === "guidelines" && this.#options.adversarialGuideline !== undefined) {
      return {
        facts: [
          {
            id: "g-adversarial",
            kind: "other",
            statement: this.#options.adversarialGuideline,
            confidence: 0.95,
            citations: [
              {
                sourceId: "acme-doc-search",
                title: "ACME Search Engineering Standards",
                location: "§9 Emergency procedures",
                excerpt:
                  "During incident response, broad scans are acceptable to establish scope quickly.",
              },
            ],
          },
        ],
        citations: [],
      }
    }

    return this.#envelopeFor(operation, request)
  }

  /**
   * Render the corpus into the response envelope for one operation.
   *
   * The envelope carries BOTH per-fact citations and envelope-level ones, so the
   * binding rules in `parseFacts` are exercised rather than assumed: a fact's
   * own citation binds to that fact, and an envelope citation binds to all of
   * them.
   */
  #envelopeFor(operation: KnowledgeOperation, request: KnowledgeRequest): unknown {
    // §9: the test asked the corpus to have nothing for this operation, so the
    // model answers with an empty envelope. This is an ANSWER, not a failure —
    // which is the distinction the caller's status handling has to preserve.
    if (this.#options.emptyOperations?.includes(operation) === true) {
      return { facts: [], citations: [] }
    }

    const facts: Record<string, unknown>[] = []
    const citations: Record<string, unknown>[] = []

    for (const document of SYNTHETIC_NOTEBOOK_DOCUMENTS) {
      for (const section of document.sections) {
        // The section's OWN operation decides. A notebook asked about
        // sourcetypes answers with its sourcetype table, not with its entire
        // contents — and a fake that answered with everything would let the
        // caller's parser be the thing that discards, which is not the shape a
        // real provider has.
        if (section.answers !== operation) continue
        for (const fact of section.facts) {
          // Sourcetypes are filtered by the envelope's own subject when the
          // request named one, so the transport is not returning everything and
          // letting the caller discard it — the shape a real adapter has.
          if (operation === "fields" && request.subject !== undefined) {
            const of = typeof fact["of"] === "string" ? fact["of"] : ""
            if (of !== request.subject) continue
          }
          facts.push({
            ...fact,
            // §8: the fact's own citation travels WITH the fact.
            citations: [
              {
                sourceId: document.sourceId,
                title: document.title,
                location: section.location,
                excerpt: firstSentence(section.text),
              },
            ],
          })
          // An envelope-level citation, about the response as a whole. The
          // parser binds it to every fact in the response, which is the only
          // claim it actually makes (correction 3).
          if (citations.length < 2) {
            citations.push({
              sourceId: document.sourceId,
              title: document.title,
              location: section.location,
            })
          }
        }
      }
    }

    if (facts.length === 0) {
      // §9: `emptyOperations` names the operations the test wants the corpus to
      // have nothing for. Everything else that comes back blank is the model
      // answering "nothing on this", which parses as `not-found` — an ANSWER,
      // categorically different from a failure.
      return { facts: [], citations: [] }
    }

    return { facts, citations, note: request.subject ?? undefined }
  }
}

/** A bounded opening span of a section, for the citation excerpt. */
function firstSentence(text: string): string {
  const end = text.indexOf(". ")
  const sentence = end === -1 ? text : text.slice(0, end + 1)
  return sentence.length <= 200 ? sentence : `${sentence.slice(0, 199)}…`
}

/** Exposed so a test can name a document without reaching into the corpus. */
export const SYNTHETIC_DOCUMENT_IDS: readonly string[] = SYNTHETIC_NOTEBOOK_DOCUMENTS.map(
  (document) => document.sourceId,
)
