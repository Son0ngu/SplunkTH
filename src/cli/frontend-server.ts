/**
 * The local frontend API — REST/JSON over loopback.
 *
 * WHY REST AND NOT gRPC
 *
 * The browser is the client. gRPC in a browser requires grpc-web plus a proxy
 * (Envoy or equivalent), protobuf codegen and a second protocol to debug; this
 * app is a local, single-user, command-oriented UI where every operation is
 * one request with a JSON body. REST over HTTP is native, debuggable with curl,
 * and needs no dependency. If the API ever becomes a service-to-service
 * contract, gRPC can sit behind it; the browser edge stays REST.
 *
 * WHAT THIS SERVER IS ALLOWED TO DO
 *
 * It calls the SAME functions the CLI calls — `runHunt`, `runProgram`,
 * `runBaseline`, `runDataAll`, `runDataCollect`, `readProposalDocument`,
 * `reviewProposal` — and returns their lines plus a small structured reading.
 * It adds no query path, no model call and no publish route. Every line is
 * passed through `redactSecrets`; the browser never receives a credential.
 *
 * Loopback only, per-run token, static assets from `frontend/`, JSON bodies
 * capped at 1 MiB.
 */

import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http"
import { createHash, randomBytes, timingSafeEqual } from "node:crypto"
import {
  closeSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  openSync,
  readFileSync,
  readdirSync,
  renameSync,
  rmSync,
  unlinkSync,
  writeFileSync,
} from "node:fs"
import { tmpdir } from "node:os"
import { dirname, extname, join, resolve, sep } from "node:path"

import type { HuntPlanner } from "../threat-hunting/autonomy/planner.ts"
import type { KnowledgeProvider } from "../threat-hunting/knowledge/knowledge-provider.ts"
import type { SplunkProvider } from "../threat-hunting/splunk/splunk-provider.ts"
import { readProposalDocument } from "./proposal-document.ts"
import { reviewProposal } from "./review-proposal.ts"
import {
  evidencePlane,
  huntSearchBudget,
  knowledgePlane,
  readThreatInput,
  runHunt,
  type HuntRunDependencies,
} from "./hunt-run.ts"
import { runProgram } from "./program-run.ts"
import { runBaseline } from "./baseline-run.ts"
import { runDataAll, runDataCollect } from "./data-collect.ts"
import { REDACTED, redactSecrets } from "../util/redact.ts"
import { modelOptionsFromEnv } from "../providers/deepseek.ts"
const PACKAGE_VERSION = (JSON.parse(readFileSync(new URL("../../package.json", import.meta.url), "utf8")) as { version: string }).version
import { capMode, parseApprovalMode, parseMaxApprovalMode } from "../threat-hunting/runtime/approval-mode.ts"
import { MAX_GRAPH_ENTITIES, buildHuntGraph, entityLimitFrom, versionOf, type HuntGraph } from "../threat-hunting/runtime/hunt-graph.ts"
import { HUNT_EXPORT_FORMATS, exportHunt, isHuntExportFormat } from "../export/hunt-export.ts"
import { HuntGraphIndex, indexedRun } from "../threat-hunting/runtime/hunt-graph-index.ts"
import { openStore, type Store } from "../storage/database.ts"
import { parseDatabaseUrl } from "../storage/postgres.ts"
import { HuntJobService } from "../threat-hunting/runtime/job-service.ts"
import { StaleRunRevisionError } from "../threat-hunting/runtime/run-store.ts"
import { summaryFromTrace, summaryOf } from "../threat-hunting/runtime/run-summary.ts"
import { FINDING_DECISIONS, findingDecisionOf, type FindingDecision } from "../threat-hunting/runtime/types.ts"
import { findingsOf } from "../threat-hunting/autonomy/hunt-summary.ts"
import type { ThreatHuntActionBoundary } from "../threat-hunting/runtime/action-executor.ts"
import {
  TERMINAL_HUNT_RUN_STATES,
  type HuntApprovalDecision,
  type HuntApprovalMode,
  type HuntApprovalStatus,
  type HuntEvent,
  type HuntRunRecord,
} from "../threat-hunting/runtime/types.ts"
import type { ThreatInput } from "../threat-hunting/types/threat.ts"
import { executionFromOutcome, HuntProgram } from "../threat-hunting/program/hunt-program.ts"
import { JsonFileHuntProgramStore } from "../threat-hunting/program/store.ts"
import type { HuntExecution } from "../threat-hunting/types/program.ts"
import { authorize, capabilitiesOf, LOCAL_OPERATOR, type Principal } from "../access/principal.ts"
import { policyFor } from "../access/http-policy.ts"
import { ConsoleUserStore } from "../access/user-store.ts"
import { AccessError, ConsoleRoleStore } from "../access/role-store.ts"
import { KnownBenignDecisionError, PostgresKnownBenignStore } from "../threat-hunting/runtime/known-benign-store.ts"
import { LabChecker, labCheckWindow } from "../threat-hunting/runtime/lab-checker.ts"
import { MAX_PROOF_CHARS, PostgresLabRunStore } from "../threat-hunting/runtime/lab-run-store.ts"
import { RoutineChecker } from "../threat-hunting/runtime/routine-checker.ts"
import { PostgresHuntMemory } from "../threat-hunting/runtime/hunt-memory-store.ts"
import { PostgresHuntRunIndex } from "../threat-hunting/runtime/run-index-store.ts"
import { PostgresBriefVocabulary, VocabularyDecisionError } from "../threat-hunting/runtime/brief-vocabulary-store.ts"
import { ObservableSetError, PostgresObservableStore } from "../threat-hunting/runtime/observable-store.ts"
import { PostgresPocLabStore } from "../threat-hunting/runtime/poc-lab-store.ts"
import { parseRule, PostgresWhitelistStore, WhitelistError } from "../threat-hunting/runtime/whitelist-store.ts"
import { WhitelistMatcher, whitelistLabel, type WhitelistRegistry, type WhitelistRule } from "../threat-hunting/analysis/whitelist.ts"
import { EntityInvestigator, type EntityInvestigation } from "../threat-hunting/runtime/entity-investigator.ts"
import { redactJson } from "../threat-hunting/runtime/event-store.ts"
import { isRefusal, trySearchWindow } from "../threat-hunting/planning/search-window.ts"
import { LEDGER_GROUPS, ledgerView, type LedgerGroup } from "../threat-hunting/runtime/ledger-view.ts"
import type { HuntLedger, LedgerEntry } from "../threat-hunting/autonomy/hunt-ledger.ts"
import { lessonSignature, lessonSteps } from "../threat-hunting/analysis/hunt-lessons.ts"
import { LabGenerationService } from "../threat-hunting/runtime/lab-generation.ts"
import { parseTarget } from "../threat-hunting/planning/poc-lab.ts"
import { CVE_ID } from "../threat-hunting/planning/poc-research.ts"
import { huntFromObservables, MAX_SOURCE_CHARS, SOURCE_KINDS, type SourceKind } from "../threat-hunting/planning/exploit-observables.ts"
import { readExploitSource } from "../threat-hunting/planning/exploit-reader.ts"
import { normaliseBrief } from "../threat-hunting/planning/threat-interpreter.ts"
import { briefDigest, briefModelFromEnv, pocModelFromEnv, readBrief, usedVocabulary, type BriefModel } from "../threat-hunting/planning/brief-reader.ts"
import {
  analystReading,
  BRIEF_CONCEPTS,
  BRIEF_DIMENSIONS,
  BRIEF_SCOPES,
  emptyReading,
  needsModel,
  readDeterministic,
  type BriefReading,
  type VocabularyEntry,
} from "../threat-hunting/planning/brief-reading.ts"
import { DEFAULT_HUNT_BUDGET as DEFAULT_QUERY_BUDGET } from "../threat-hunting/hunt-orchestrator.ts"
import type { KnownBenignRegistry } from "../threat-hunting/analysis/recurrence.ts"
import { CAPABILITIES, CAPABILITY_INFO } from "../access/roles.ts"

export interface FrontendDependencies {
  readonly splunk?: SplunkProvider
  readonly knowledge?: KnowledgeProvider
  readonly planner?: HuntPlanner
  readonly now?: () => Date
  /** The model that reads briefs; absent, it comes from `STRONG_MODEL_*`. */
  readonly briefModel?: BriefModel
  /** The model that reads advisories and PoCs; absent, it comes from `POC_MODEL_*` then `STRONG_MODEL_*`. */
  readonly pocModel?: BriefModel
  /** What a lab kit's CVE lookup fetches with; absent, the global fetch. */
  readonly fetch?: typeof fetch
}

export interface FrontendServerOptions {
  readonly projectRoot: string
  readonly frontendRoot?: string
  readonly host?: string
  readonly port?: number
  readonly token?: string
  readonly env?: Readonly<Record<string, string | undefined>>
  readonly proposalsDir?: string
  readonly programStore?: string
  readonly dependencies?: FrontendDependencies
  /** Injectable for deterministic decision timestamps in tests. */
  readonly clock?: () => Date
}

export interface RunningFrontendServer {
  readonly server: Server
  readonly url: string
  readonly token: string
  /** `ready`, `off` when no database is configured, or why the database could not be used at start. */
  readonly crossHunt: string
  close(): Promise<void>
}

type Json = Record<string, unknown>

class RequestBodyError extends Error {
  override readonly name = "RequestBodyError"
}

const MAX_BODY_BYTES = 1_048_576
const DEFAULT_PORT = 4718
const SESSION_COOKIE = "splunkth_session"
type FrontendAuthMode = "off" | "local"

const MIME: Readonly<Record<string, string>> = {
  ".html": "text/html; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".ico": "image/x-icon",
  ".woff2": "font/woff2",
}

export async function startFrontendServer(
  options: FrontendServerOptions,
): Promise<RunningFrontendServer> {
  const env = options.env ?? process.env
  const frontendRoot = resolve(
    options.frontendRoot ?? join(options.projectRoot, "frontend"),
  )
  const proposalsDir = resolve(
    options.proposalsDir ?? join(options.projectRoot, ".splunkth", "proposals"),
  )
  const programStore = resolve(
    options.programStore ?? join(options.projectRoot, ".splunkth", "program.json"),
  )
  const stateRoot = dirname(proposalsDir)
  const reviewsDir = join(stateRoot, "reviews")
  const clock = options.clock ?? (() => new Date())
  const now = options.dependencies?.now ?? clock
  const token = options.token ?? randomBytes(24).toString("hex")
  const host = options.host ?? "127.0.0.1"
  if (!isLoopbackHost(host)) {
    throw new Error(`frontend host must be loopback; refused ${JSON.stringify(host)}`)
  }
  if (token.trim().length < 16) {
    throw new Error("frontend token must contain at least 16 non-whitespace characters")
  }
  mkdirSync(proposalsDir, { recursive: true })
  mkdirSync(reviewsDir, { recursive: true })

  const dependencies = options.dependencies
  let programMutationQueue: Promise<void> = Promise.resolve()
  const planIndexes = (env["SPLUNK_MCP_INDEXES"] ?? "")
    .split(",")
    .map((entry) => entry.trim())
    .filter((entry) => entry !== "")
  // The index a lab sends its telemetry to: read by a lab check, whatever the hunt allowlist holds.
  const labIndex = (env["SPLUNKTH_LAB_INDEX"] ?? "").trim()
  if (labIndex !== "" && !/^[A-Za-z0-9_][\w-]*$/.test(labIndex)) throw new Error("SPLUNKTH_LAB_INDEX must be one index name (letters, digits, _ and -)")
  // A value that is not a mode stops the server: a typo must not mean "auto".
  const maxApprovalMode = parseMaxApprovalMode(env["SPLUNKTH_MAX_APPROVAL_MODE"])
  const modeRefusal = (mode: HuntApprovalMode): string | undefined =>
    capMode(mode, maxApprovalMode) === mode
      ? undefined
      : `approval mode ${mode} is not allowed here: this deployment allows at most ${maxApprovalMode} (SPLUNKTH_MAX_APPROVAL_MODE)`
  const databaseUrl = (env["SPLUNKTH_DATABASE_URL"] ?? "").trim()
  // A URL that cannot be read stops the server: a typo must not mean "no database".
  if (databaseUrl !== "") parseDatabaseUrl(databaseUrl)
  const authMode = parseFrontendAuthMode(env["SPLUNKTH_AUTH"])
  // A hunt's search budget: a value out of range stops the server here, not in the first hunt.
  huntSearchBudget(env)
  // Lab kits: off unless asked for. A value that is not on or off stops the server.
  const pocLabOn = parseSwitch(env, "SPLUNKTH_POC_LAB")
  const pocLookupOn = parseSwitch(env, "SPLUNKTH_POC_LOOKUP")
  const labSelfApprove = parseSwitch(env, "SPLUNKTH_LAB_SELF_APPROVE")
  if (pocLabOn && authMode === "off" && !labSelfApprove) {
    // Without accounts everyone is local-soc, who could only approve their own kit.
    throw new Error("SPLUNKTH_POC_LAB=on needs a second person to approve each kit: set SPLUNKTH_AUTH=local, or SPLUNKTH_LAB_SELF_APPROVE=on to record self-approval")
  }
  if (authMode === "local" && databaseUrl === "") {
    throw new Error("SPLUNKTH_DATABASE_URL is required when SPLUNKTH_AUTH=local")
  }
  let graphStore: Promise<Store> | undefined
  const consoleUsers = authMode === "local"
    ? new ConsoleUserStore(await (graphStore ??= openStore(databaseUrl)), { now: clock })
    : undefined
  const consoleRoles = authMode === "local" ? new ConsoleRoleStore(await graphStore!, { now: clock }) : undefined
  // The store, opened on first use; a failed open is forgotten so the next use tries again.
  const openedStore = async (): Promise<Store> => {
    if (databaseUrl === "") throw new Error("no database is configured: set SPLUNKTH_DATABASE_URL")
    const opening = (graphStore ??= openStore(databaseUrl))
    try {
      return await opening
    } catch (error) {
      if (graphStore === opening) graphStore = undefined
      throw error
    }
  }
  // Routine behaviour a hunt measured, kept for the next hunts. Without a database, hunts still check, for themselves.
  const knownBenign = databaseUrl === "" ? undefined : new PostgresKnownBenignStore(openedStore, { now: clock })
  // What analysts say about their own network: named sets of values a hunt labels and does not investigate by itself.
  const whitelist = databaseUrl === "" ? undefined : new PostgresWhitelistStore(openedStore, { now: clock })
  // What later hunts recall: analysts' answers, other hunts that met an entity, field profiles.
  const memory = databaseUrl === "" ? undefined : new PostgresHuntMemory(openedStore, { now: clock })
  // How briefs are read: approved phrases, kept readings, needs no concept covers.
  const vocabulary = databaseUrl === "" ? undefined : new PostgresBriefVocabulary(openedStore, { now: clock })
  // What advisories, writeups and PoCs say exploitation leaves in logs.
  const observableSets = databaseUrl === "" ? undefined : new PostgresObservableStore(openedStore, { now: clock })
  const labRuns = databaseUrl === "" ? undefined : new PostgresLabRunStore(openedStore, { now: clock })
  const pocLabs = databaseUrl === "" ? undefined : new PostgresPocLabStore(openedStore, { now: clock })
  const briefModel = dependencies?.briefModel ?? briefModelFromEnv(env)
  // The model that reads advisories and PoCs — its own `POC_MODEL_*`, else the brief model's `STRONG_MODEL_*`.
  const pocModel = dependencies?.pocModel ?? pocModelFromEnv(env)
  const labGeneration = !pocLabOn || pocLabs === undefined || pocModel === undefined
    ? undefined
    : new LabGenerationService({
        store: pocLabs,
        model: pocModel,
        lookup: pocLookupOn,
        fetchImpl: dependencies?.fetch ?? globalThis.fetch.bind(globalThis),
        now: clock,
        ...(optionalSecret(env, "SPLUNKTH_POC_LOOKUP_GITHUB_TOKEN") === undefined ? {} : { githubToken: optionalSecret(env, "SPLUNKTH_POC_LOOKUP_GITHUB_TOKEN")! }),
        ...(optionalSecret(env, "NVD_API_KEY") === undefined ? {} : { nvdKey: optionalSecret(env, "NVD_API_KEY")! }),
      })
  // A generation the last process left running never finishes: say so before a new one can begin.
  // A database that cannot be reached does not stop the server: the generation service does this again before its first kit.
  if (pocLabOn && pocLabs !== undefined) await pocLabs.failInterrupted().catch(() => undefined)
  // The approved phrases, held here so a brief they read is read at once; refreshed on each decision.
  let approvedVocabulary: readonly VocabularyEntry[] = []
  const refreshVocabulary = async (): Promise<void> => {
    if (vocabulary !== undefined) approvedVocabulary = await vocabulary.approved().catch(() => approvedVocabulary)
  }
  await consoleRoles?.ensureBuiltIns()
  const huntJobs = new HuntJobService({
    rootDirectory: stateRoot,
    workingDirectory: options.projectRoot,
    planIndexes,
    now: clock,
    maxApprovalMode,
    // Every brief is read before its plan, so the plan shows what the hunt will act on. The table
    // and the approved phrases answer at once; only a brief they leave unread waits, and only for a model.
    briefReader: (run, signal) => {
      const first = readDeterministic(`${run.threat.title}\n${run.threat.text}`, approvedVocabulary)
      if (!needsModel(first) || briefModel === undefined) {
        if (vocabulary !== undefined) {
          const used = usedVocabulary(first, approvedVocabulary)
          void vocabulary.recordReading(run.runId, briefDigest(run.threat), first).catch(() => undefined)
          if (used.length > 0) void vocabulary.used(used).catch(() => undefined)
        }
        return first
      }
      return readBrief({
        threat: run.threat,
        runId: run.runId,
        signal,
        ...(vocabulary === undefined ? {} : { memory: vocabulary }),
        ...(briefModel === undefined ? {} : { model: briefModel }),
      })
    },
    runner: async ({ run, signal, actionExecutor, write }) => {
      const proposalName = `${safeId(run.threat.id)}.json`
      const reservation = reserveProposalPath(proposalsDir, proposalName)
      const lines: string[] = []
      let programExecution: HuntExecution | undefined
      let ledger: HuntLedger | undefined
      // What earlier hunts of the same kind of brief measured before an analyst confirmed them. A memory that cannot be read gives none.
      const kind = run.briefReading === undefined ? undefined : lessonSignature(run.briefReading)
      const lessons = memory === undefined || kind === undefined ? [] : await memory.lessons(kind, run.runId).catch(() => [])
      try {
        const code = await withThreatFile(run.threat, async (threatPath) => {
          return await runHunt({
            threatPath,
            proposalPath: reservation.path,
            providerId: providerOf(run.planner, env) ?? defaultProvider(env),
            env,
            ...(run.noExclusionsJustification === undefined
              ? {}
              : { noExclusionsJustification: run.noExclusionsJustification }),
            write: (line, data) => {
              lines.push(line)
              write(line, data)
            },
            dependencies: {
              ...huntDependencies(
                dependencies,
                now,
                env,
                signal,
                actionExecutor,
                knownBenign,
                whitelist,
                memory === undefined ? undefined : { entityHistory: memory.forRun(run.runId), fieldCatalogue: memory },
                ({ outcome, controller, startedAt, finishedAt }) => {
                  ledger = outcome.ledger
                  programExecution = executionFromOutcome(outcome, controller, {
                    huntId: run.runId,
                    startedAt,
                    finishedAt,
                  })
                },
              ),
              // The brief as read and approved at the plan: what the hunt acts on.
              ...(run.briefReading === undefined ? {} : { briefReading: run.briefReading }),
              ...(run.seeds === undefined ? {} : { seeds: run.seeds }),
              ...(lessons.length === 0 ? {} : { lessons }),
            },
          })
        })
        const proposal = readableProposalName(reservation.path)
        return {
          exitCode: code,
          status: huntStatus(lines, code),
          ...(proposal === undefined ? {} : { proposal }),
          ...(programExecution === undefined ? {} : { programExecution }),
          ...(ledger === undefined ? {} : { ledger }),
        }
      } finally {
        reservation.release()
      }
    },
  })
  // The label an entity carries now: a whitelist rule its value belongs to, or a routine approved as known benign in its source.
  // A registry that cannot be read labels nothing here; the label the entity carried in the hunt still shows.
  // The labels in force now, for a hunt's ledger; undefined when a registry could not be read,
  // so "no label" is never mistaken for "the labels could not be read".
  const labelsInForce = async (ledger: HuntLedger): Promise<((entry: LedgerEntry) => string | undefined) | undefined> => {
    let readable = true
    const unread = <T>(): T[] => {
      readable = false
      return []
    }
    const rules = whitelist === undefined ? [] : await whitelist.rules().catch(() => unread<WhitelistRule>())
    const known = knownBenign === undefined ? [] : (await knownBenign.entries().catch(() => unread<Awaited<ReturnType<KnownBenignRegistry["entries"]>>[number]>())).filter((entry) => entry.state === "approved")
    if (!readable) return undefined
    const matcher = new WhitelistMatcher(rules)
    const addressFields = new Set(ledger.addressFields ?? [])
    return (entry) => {
      const rule = matcher.match(entry.value, { holdsAddresses: addressFields.has(entry.field) })
      if (rule !== undefined) {
        // A rule written or matched after the hunt was never checked by one of its searches.
        return `${entry.value} is ${whitelistLabel(rule)}${rule.condition === "isolated" && entry.label === undefined ? ". The rule's isolation was not checked in this hunt" : ""}`
      }
      const routine = known.find((candidate) => candidate.source === entry.source && candidate.field === entry.field && candidate.value === entry.value)
      return routine === undefined ? undefined : `${entry.value} is known benign in ${routine.source}: ${routine.reason}`
    }
  }
  // One investigation of a hunt at a time, and a ceiling on how many a hunt collects: each is up to five searches.
  const investigating = new Set<string>()
  // The hunt list, paged by the database; the run files stay the record.
  const runIndex = databaseUrl === "" ? undefined : new PostgresHuntRunIndex(openedStore)
  if (runIndex !== undefined) huntJobs.runs.observe((runId, run) => runIndex.follow(runId, run))

  const server = createServer((req, res) => {
    void handle(req, res).catch((error: unknown) => {
      sendJson(res, error instanceof RequestBodyError ? 400 : 500, {
        ok: false,
        error: redactSecrets(error instanceof Error ? error.message : String(error)),
      })
    })
  })

  async function handle(req: IncomingMessage, res: ServerResponse): Promise<void> {
    const url = new URL(req.url ?? "/", `http://${req.headers.host ?? host}`)
    securityHeaders(res)

    if (url.pathname.startsWith("/api/")) {
      if (!tokenMatches(req.headers["x-splunkth-token"], token)) {
        sendJson(res, 401, { ok: false, error: "missing or invalid X-SplunkTH-Token" })
        return
      }
      const method = req.method ?? "GET"
      const path = url.pathname
      if (method === "POST" && path === "/api/auth/login") {
        if (consoleUsers === undefined) {
          sendJson(res, 409, { ok: false, error: "local authentication is not enabled" })
          return
        }
        const body = await readJson(req)
        const username = typeof body["username"] === "string" ? body["username"] : ""
        const password = typeof body["password"] === "string" ? body["password"] : ""
        const result = await consoleUsers.login(username, password)
        if (result.kind === "invalid") {
          sendJson(res, 401, { ok: false, error: "Invalid username or password" })
          return
        }
        setSessionCookie(res, result.sessionToken)
        sendJson(res, 200, {
          ok: true,
          data: sessionPayload(result.session.principal, result.session.username, authMode, result.session.expiresAt, result.csrfToken),
        })
        return
      }

      const session = consoleUsers === undefined
        ? undefined
        : await consoleUsers.session(cookieValue(req.headers.cookie, SESSION_COOKIE) ?? "")
      if (method === "GET" && path === "/api/auth/session") {
        if (authMode === "off") {
          sendJson(res, 200, { ok: true, data: sessionPayload(LOCAL_OPERATOR, "local-soc", authMode) })
        } else if (session === undefined) {
          sendJson(res, 200, { ok: true, data: { authenticated: false, authMode } })
        } else {
          const csrfToken = await consoleUsers!.rotateCsrf(session)
          sendJson(res, 200, { ok: true, data: sessionPayload(session.principal, session.username, authMode, session.expiresAt, csrfToken) })
        }
        return
      }
      if (authMode === "local" && session === undefined) {
        clearSessionCookie(res)
        sendJson(res, 401, { ok: false, error: "Sign in to continue" })
        return
      }
      const principal = session?.principal ?? LOCAL_OPERATOR
      if (method !== "GET" && method !== "HEAD" && authMode === "local") {
        const csrf = singleHeader(req.headers["x-splunkth-csrf"])
        if (session === undefined || !consoleUsers!.csrfMatches(session, csrf)) {
          sendJson(res, 403, { ok: false, error: "invalid or missing CSRF token" })
          return
        }
      }
      if (method === "POST" && path === "/api/auth/logout") {
        await consoleUsers?.logout(session!)
        clearSessionCookie(res)
        sendJson(res, 200, { ok: true, data: { authenticated: false } })
        return
      }
      if (method === "POST" && path === "/api/auth/password") {
        const body = await readJson(req)
        const currentPassword = typeof body["currentPassword"] === "string" ? body["currentPassword"] : ""
        const newPassword = typeof body["newPassword"] === "string" ? body["newPassword"] : ""
        let changed = false
        try {
          changed = await consoleUsers!.changePassword(session!, currentPassword, newPassword)
        } catch (error) {
          sendJson(res, 400, { ok: false, error: error instanceof Error ? error.message : String(error) })
          return
        }
        if (!changed) {
          sendJson(res, 400, { ok: false, error: "Current password is incorrect" })
          return
        }
        sendJson(res, 200, { ok: true, data: { changed: true } })
        return
      }
      if (method === "GET" && path === "/api/me") {
        sendJson(res, 200, {
          ok: true,
          data: sessionPayload(principal, session?.username ?? "local-soc", authMode, session?.expiresAt),
        })
        return
      }
      const policy = policyFor(method, path)
      // Deny by default: a route the policy table does not name is no route. Every
      // handler below is reached only through a line of `policyFor`, so a route
      // added without its capability cannot be served to whoever is signed in.
      if (policy === undefined) {
        sendJson(res, 404, { ok: false, error: "unknown API route" })
        return
      }
      if (policy.capability !== undefined) {
        const decision = authorize(principal, policy.capability, policy.resource)
        if (decision.kind !== "allow") {
          sendJson(res, 403, { ok: false, error: "forbidden", capability: policy.capability })
          return
        }
      }
      await routeApi(req, res, url, principal)
      return
    }

    serveStatic(res, url.pathname, frontendRoot, token)
  }

  async function routeApi(
    req: IncomingMessage,
    res: ServerResponse,
    url: URL,
    principal: Principal,
  ): Promise<void> {
    const path = url.pathname
    const method = req.method ?? "GET"

    if (method === "GET" && path === "/api/status") {
      sendJson(res, 200, { ok: true, data: await statusData(env, token, dependencies) })
      return
    }

    if (path === "/api/vocabulary" || path === "/api/vocabulary/needs" || path.startsWith("/api/vocabulary/")) {
      if (vocabulary === undefined) {
        sendJson(res, 503, { ok: false, error: "the brief vocabulary is kept in the database: set SPLUNKTH_DATABASE_URL" })
        return
      }
      if (method === "GET" && path === "/api/vocabulary") {
        sendJson(res, 200, { ok: true, data: (await vocabulary.list()) as unknown as Json, readingModel: briefModel !== undefined })
        return
      }
      if (method === "GET" && path === "/api/vocabulary/needs") {
        sendJson(res, 200, { ok: true, data: (await vocabulary.needs()) as unknown as Json })
        return
      }
      const phraseDecision = /^\/api\/vocabulary\/([^/]+)\/(approve|reject)$/.exec(path)
      if (method === "POST" && phraseDecision !== null) {
        const body = await readJson(req)
        const note = typeof body["note"] === "string" && body["note"].trim() !== "" ? body["note"].trim().slice(0, 300) : undefined
        try {
          const entry = await vocabulary.decide(decodeURIComponent(phraseDecision[1] ?? ""), {
            decision: phraseDecision[2] === "approve" ? "approved" : "rejected",
            by: principal.id,
            ...(note === undefined ? {} : { note }),
          })
          await refreshVocabulary()
          sendJson(res, 200, { ok: true, data: entry as unknown as Json })
        } catch (error) {
          if (!(error instanceof VocabularyDecisionError)) throw error
          sendJson(res, error.status, { ok: false, error: error.message })
        }
        return
      }
    }

    if (path === "/api/observables" || path.startsWith("/api/observables/")) {
      if (observableSets === undefined || labRuns === undefined) {
        sendJson(res, 503, { ok: false, error: "observable sets are kept in the database: set SPLUNKTH_DATABASE_URL" })
        return
      }
      try {
        if (method === "GET" && path === "/api/observables") {
          const runs = await labRuns.all()
          const sets = (await observableSets.list()).map((set) => ({ ...set, runs: runs.filter((run) => run.setId === set.id) }))
          sendJson(res, 200, { ok: true, data: sets as unknown as Json, readingModel: pocModel !== undefined, labKits: pocLabOn, labSelfApprove })
          return
        }
        if (method === "POST" && path === "/api/observables") {
          const body = await readJson(req)
          const title = requiredString(body["title"], "title").slice(0, 160)
          const sourceKind = body["sourceKind"]
          if (!(SOURCE_KINDS as readonly unknown[]).includes(sourceKind)) {
            throw new RequestBodyError(`\`sourceKind\` must be one of ${SOURCE_KINDS.join(", ")}`)
          }
          const source = requiredString(body["text"], "text")
          if (source.length > MAX_SOURCE_CHARS) throw new RequestBodyError(`\`text\` is at most ${MAX_SOURCE_CHARS} characters: give the relevant part`)
          const digest = createHash("sha256").update(normaliseBrief(source)).digest("hex")
          // The same source read again: the set it already made, no second model call.
          const known = await observableSets.bySource(digest)
          if (known !== undefined) {
            sendJson(res, 200, { ok: true, data: known as unknown as Json, reused: true })
            return
          }
          if (pocModel === undefined) {
            sendJson(res, 503, { ok: false, error: "no PoC reading model is configured: set POC_MODEL_BASE_URL and POC_MODEL_NAME (or STRONG_MODEL_*)" })
            return
          }
          const read = await readExploitSource({ text: source, model: pocModel })
          if (!read.ok) {
            sendJson(res, 502, { ok: false, error: read.reason })
            return
          }
          const created = await observableSets.create({
            title,
            sourceKind: sourceKind as SourceKind,
            sourceDigest: digest,
            maskedSource: read.maskedSource,
            cveIds: read.cveIds,
            summary: read.summary,
            model: pocModel.name,
            observables: read.observables,
            createdBy: principal.id,
          })
          sendJson(res, 201, { ok: true, data: created as unknown as Json })
          return
        }
        const labRoute = /^\/api\/observables\/([^/]+)\/labs(?:\/([^/]+)(?:\/(source|approve|reject|files)(?:\/([^/]+))?)?)?$/.exec(path)
        if (labRoute !== null && pocLabs !== undefined) {
          if (!pocLabOn) {
            sendJson(res, 403, { ok: false, error: "lab kits are off here: set SPLUNKTH_POC_LAB=on" })
            return
          }
          const setId = decodeURIComponent(labRoute[1] ?? "")
          const labId = labRoute[2] === undefined ? undefined : decodeURIComponent(labRoute[2])
          const action = labRoute[3]
          if (labId === undefined && method === "POST") {
            const body = await readJson(req)
            const cveId = typeof body["cveId"] === "string" ? body["cveId"].trim().toUpperCase() : ""
            if (!CVE_ID.test(cveId)) throw new RequestBodyError("`cveId` is a CVE id such as CVE-2024-12345")
            const target = parseTarget(body["target"])
            if (!target.ok) throw new RequestBodyError(target.reason)
            const sources = body["sources"] ?? []
            if (!Array.isArray(sources) || sources.length > 3 || !sources.every((entry) => typeof entry === "string" && entry.length <= MAX_SOURCE_CHARS)) {
              throw new RequestBodyError(`\`sources\` is at most 3 texts of at most ${MAX_SOURCE_CHARS} characters`)
            }
            const set = await observableSets.get(setId)
            if (set.state !== "approved") throw new ObservableSetError("a lab kit is made only for an approved set", 409)
            if (set.cveIds.length > 0 && !set.cveIds.includes(cveId)) throw new RequestBodyError(`\`cveId\` is one the set names: ${set.cveIds.join(", ")}`)
            if (labGeneration === undefined) {
              sendJson(res, 503, { ok: false, error: "no PoC reading model is configured: set POC_MODEL_BASE_URL and POC_MODEL_NAME (or STRONG_MODEL_*)" })
              return
            }
            const lab = await labGeneration.start({
              setId,
              cveId,
              target: target.target,
              sources: (sources as string[]).filter((entry) => entry.trim() !== ""),
              by: principal.id,
              set: { sourceText: set.sourceText ?? "", summary: set.summary, observables: set.observables.filter((observable) => observable.kept) },
            })
            sendJson(res, 202, { ok: true, data: { labId: lab.id, state: lab.state, generation: lab.generation } })
            return
          }
          if (method === "GET" && labId === undefined) {
            sendJson(res, 200, { ok: true, data: (await pocLabs.list(setId)) as unknown as Json })
            return
          }
          if (method === "GET" && labId !== undefined && action === undefined) {
            sendJson(res, 200, { ok: true, data: (await pocLabs.get(setId, labId)) as unknown as Json })
            return
          }
          if (method === "GET" && labId !== undefined && action === "source" && labRoute[4] === undefined) {
            sendJson(res, 200, { ok: true, data: (await pocLabs.source(setId, labId)) as unknown as Json })
            return
          }
          if (method === "GET" && labId !== undefined && action === "files" && labRoute[4] !== undefined) {
            const file = await pocLabs.file(setId, labId, decodeURIComponent(labRoute[4]))
            const body = Buffer.from(file.content, "utf8")
            res.writeHead(200, {
              "Content-Type": "text/plain; charset=utf-8",
              // The path is one the kit itself names: flat, from a closed list.
              "Content-Disposition": `attachment; filename="${file.path.replace(/[^\w.-]/g, "_")}"`,
              "Cache-Control": "no-store",
              "X-Content-Type-Options": "nosniff",
              "Content-Length": body.length,
            })
            res.end(body)
            return
          }
          if (method === "POST" && labId !== undefined && (action === "approve" || action === "reject") && labRoute[4] === undefined) {
            const body = await readJson(req)
            const note = typeof body["note"] === "string" && body["note"].trim() !== "" ? body["note"].trim().slice(0, 300) : undefined
            if (action === "reject") {
              sendJson(res, 200, { ok: true, data: (await pocLabs.reject(setId, labId, { by: principal.id, ...(note === undefined ? {} : { note }) })) as unknown as Json })
              return
            }
            // An approval names the files read, so the approver must be able to read them (GET …/source).
            if (authorize(principal, "intel.manage", path.slice(5)).kind !== "allow") {
              sendJson(res, 403, { ok: false, error: "forbidden", capability: "intel.manage" })
              return
            }
            const expectedDigest = body["expectedDigest"]
            if (typeof expectedDigest !== "string" || !/^[0-9a-f]{64}$/.test(expectedDigest)) throw new RequestBodyError("`expectedDigest` is the kit's digest, as read")
            const approved = await pocLabs.approve(setId, labId, { by: principal.id, expectedDigest, allowSelfApproval: labSelfApprove, ...(note === undefined ? {} : { note }) })
            sendJson(res, 200, { ok: true, data: approved as unknown as Json })
            return
          }
        }
        const checkRoute = /^\/api\/observables\/([^/]+)\/runs\/([^/]+)\/check$/.exec(path)
        if (checkRoute !== null && method === "POST") {
          const setId = decodeURIComponent(checkRoute[1] ?? "")
          const runId = decodeURIComponent(checkRoute[2] ?? "")
          const labRun = await labRuns.get(setId, runId)
          if (labIndex === "") {
            sendJson(res, 409, { ok: false, error: "no lab index is configured: set SPLUNKTH_LAB_INDEX to the index the lab sends its telemetry to" })
            return
          }
          const window = labRun.startedAt === undefined ? undefined : labCheckWindow(labRun.startedAt, labRun.endedAt ?? labRun.startedAt)
          if (window === undefined) {
            sendJson(res, 409, { ok: false, error: labRun.startedAt === undefined ? "report when the run was made before checking it" : "the run's period is wider than one search may read (7 days)" })
            return
          }
          let splunk: SplunkProvider
          try {
            splunk = dependencies?.splunk ?? evidencePlane(env).splunk
          } catch (error) {
            sendJson(res, 503, { ok: false, error: error instanceof Error ? error.message : String(error) })
            return
          }
          const set = await observableSets.get(setId)
          const checked = await new LabChecker({ provider: splunk, budget: DEFAULT_QUERY_BUDGET, now }).check({
            runId: labRun.id,
            index: labIndex,
            marker: labRun.marker,
            window,
            observables: set.observables.filter((observable) => observable.kept).map((observable) => ({ position: observable.position, value: observable.value })),
          })
          sendJson(res, 200, { ok: true, data: (await labRuns.recordCheck(setId, runId, { by: principal.id, ...checked })) as unknown as Json })
          return
        }
        const runRoute = /^\/api\/observables\/([^/]+)\/runs(?:\/([^/]+))?$/.exec(path)
        if (runRoute !== null && method === "POST") {
          const setId = decodeURIComponent(runRoute[1] ?? "")
          const body = await readJson(req)
          const optional = (field: string, max: number): string | undefined => {
            const value = body[field]
            if (value === undefined || value === null || value === "") return undefined
            if (typeof value !== "string") throw new RequestBodyError(`\`${field}\` must be text`)
            return value.trim().slice(0, max)
          }
          const note = optional("note", 300)
          if (runRoute[2] === undefined) {
            const labId = optional("labId", 20)
            // A run made with a kit names it: one of this set's, and approved, since no other kit could have been downloaded.
            if (labId !== undefined) {
              if (pocLabs === undefined) throw new RequestBodyError("`labId` names no lab")
              const kit = await pocLabs.get(setId, labId)
              if (kit.state !== "approved") throw new ObservableSetError(`lab kit ${kit.id} is ${kit.state}: a run names only an approved kit`, 409)
            }
            const created = await labRuns.create(setId, { by: principal.id, ...(note === undefined ? {} : { note }), ...(labId === undefined ? {} : { labId }) })
            sendJson(res, 201, { ok: true, data: created as unknown as Json })
            return
          }
          const instant = (field: string): string | undefined => {
            const value = optional(field, 40)
            if (value === undefined) return undefined
            const at = Date.parse(value)
            if (!Number.isFinite(at)) throw new RequestBodyError(`\`${field}\` must be a date and time`)
            return new Date(at).toISOString()
          }
          const startedAt = instant("startedAt")
          const endedAt = instant("endedAt")
          if (startedAt !== undefined && endedAt !== undefined && endedAt < startedAt) throw new RequestBodyError("`endedAt` must not be before `startedAt`")
          const outcome = body["outcome"]
          if (outcome !== undefined && outcome !== "failed") throw new RequestBodyError("`outcome` must be failed, or absent")
          const result = body["result"]
          if (result !== undefined && result !== "caught" && result !== "missed") throw new RequestBodyError("`result` must be caught or missed")
          const huntRunId = optional("huntRunId", 200)
          if (huntRunId !== undefined && huntJobs.runs.get(huntRunId) === undefined) throw new RequestBodyError("`huntRunId` names no hunt run")
          const proofText = typeof body["proofText"] === "string" && body["proofText"] !== "" ? body["proofText"] : undefined
          if (proofText !== undefined && proofText.length > MAX_PROOF_CHARS) throw new RequestBodyError(`\`proofText\` is at most ${MAX_PROOF_CHARS} characters: paste the part that shows the marker`)
          const reported = await labRuns.report(setId, decodeURIComponent(runRoute[2]), {
            by: principal.id,
            ...(startedAt === undefined ? {} : { startedAt }),
            ...(endedAt === undefined ? {} : { endedAt }),
            ...(outcome === undefined ? {} : { outcome }),
            ...(proofText === undefined ? {} : { proofText }),
            ...(result === undefined ? {} : { result }),
            ...(huntRunId === undefined ? {} : { huntRunId }),
            ...(note === undefined ? {} : { note }),
          })
          sendJson(res, 200, { ok: true, data: reported as unknown as Json })
          return
        }
        const setRoute = /^\/api\/observables\/([^/]+)(?:\/(approve|reject|hunt))?$/.exec(path)
        if (setRoute !== null) {
          const id = decodeURIComponent(setRoute[1] ?? "")
          const action = setRoute[2]
          if (method === "GET" && action === undefined) {
            sendJson(res, 200, { ok: true, data: { ...(await observableSets.get(id)), runs: await labRuns.list(id) } as unknown as Json })
            return
          }
          if (method === "POST" && (action === "approve" || action === "reject")) {
            const body = await readJson(req)
            const kept = body["kept"]
            if (kept !== undefined && !(Array.isArray(kept) && kept.every((entry) => Number.isInteger(entry)))) {
              throw new RequestBodyError("`kept` is a list of observable positions")
            }
            const note = typeof body["note"] === "string" && body["note"].trim() !== "" ? body["note"].trim().slice(0, 300) : undefined
            const decided = await observableSets.decide(id, {
              decision: action === "approve" ? "approved" : "rejected",
              by: principal.id,
              ...(kept === undefined ? {} : { kept: kept as number[] }),
              ...(note === undefined ? {} : { note }),
            })
            sendJson(res, 200, { ok: true, data: decided as unknown as Json })
            return
          }
          if (method === "POST" && action === "hunt") {
            const body = await readJson(req)
            const set = await observableSets.get(id)
            const observables = set.observables.filter((observable) => observable.kept)
            if (set.state !== "approved" || observables.length === 0) {
              sendJson(res, 409, { ok: false, error: "a hunt starts only from an approved set with at least one observable kept" })
              return
            }
            const approvalMode = body["approvalMode"] === undefined ? undefined : parseApprovalMode(body["approvalMode"])
            if (body["approvalMode"] !== undefined && approvalMode === undefined) throw new RequestBodyError("`approvalMode` must be manual, plan or auto")
            const refusal = approvalMode === undefined ? undefined : modeRefusal(approvalMode)
            if (refusal !== undefined) {
              sendJson(res, 403, { ok: false, error: refusal })
              return
            }
            const planned = huntFromObservables({ setId: set.id, title: set.title, cveIds: set.cveIds, observables })
            const run = huntJobs.submit({
              threat: planned.threat,
              startedBy: principal.id,
              planner: defaultProvider(env),
              briefReading: planned.reading,
              seeds: planned.seeds,
              ...(approvalMode === undefined ? {} : { approvalMode }),
            })
            await observableSets.recordHunt(set.id, run.runId)
            sendJson(res, 202, { ok: true, data: publicRun(run) })
            return
          }
        }
      } catch (error) {
        if (error instanceof URIError) {
          sendJson(res, 400, { ok: false, error: "the path holds a malformed escape" })
          return
        }
        if (!(error instanceof ObservableSetError)) throw error
        sendJson(res, error.status, { ok: false, error: error.message })
        return
      }
    }

    if (method === "GET" && path === "/api/known-benign") {
      if (knownBenign === undefined) {
        sendJson(res, 503, { ok: false, error: "known benign entries are kept in the database: set SPLUNKTH_DATABASE_URL" })
        return
      }
      sendJson(res, 200, { ok: true, data: (await knownBenign.list()) as unknown as Json })
      return
    }
    const knownDecision = /^\/api\/known-benign\/([^/]+)\/(approve|revoke)$/.exec(path)
    if (method === "POST" && knownDecision !== null) {
      if (knownBenign === undefined) {
        sendJson(res, 503, { ok: false, error: "known benign entries are kept in the database: set SPLUNKTH_DATABASE_URL" })
        return
      }
      const body = await readJson(req)
      const note = typeof body["note"] === "string" && body["note"].trim() !== "" ? body["note"].trim().slice(0, 300) : undefined
      try {
        const entry = await knownBenign.decide(decodeURIComponent(knownDecision[1] ?? ""), {
          decision: knownDecision[2] === "approve" ? "approved" : "revoked",
          by: principal.id,
          ...(note === undefined ? {} : { note }),
        })
        sendJson(res, 200, { ok: true, data: entry as unknown as Json })
      } catch (error) {
        if (!(error instanceof KnownBenignDecisionError)) throw error
        sendJson(res, error.status, { ok: false, error: error.message })
      }
      return
    }

    // Whitelist rules: named sets of values an analyst trusts. A hunt labels their members and does not investigate them by itself.
    const whitelistDecision = /^\/api\/whitelist\/([^/]+)\/(approve|revoke)$/.exec(path)
    if (path === "/api/whitelist" || whitelistDecision !== null) {
      if (whitelist === undefined) {
        sendJson(res, 503, { ok: false, error: "whitelist rules are kept in the database: set SPLUNKTH_DATABASE_URL" })
        return
      }
      try {
        if (method === "GET" && path === "/api/whitelist") {
          sendJson(res, 200, { ok: true, data: (await whitelist.list()) as unknown as Json })
          return
        }
        if (method === "POST" && path === "/api/whitelist") {
          const created = await whitelist.propose({ ...parseRule(await readJson(req)), by: principal.id })
          sendJson(res, 201, { ok: true, data: created as unknown as Json })
          return
        }
        if (method === "POST" && whitelistDecision !== null) {
          const body = await readJson(req)
          const note = typeof body["note"] === "string" && body["note"].trim() !== "" ? body["note"].trim().slice(0, 300) : undefined
          const decided = await whitelist.decide(decodeURIComponent(whitelistDecision[1] ?? ""), {
            decision: whitelistDecision[2] === "approve" ? "approved" : "revoked",
            by: principal.id,
            ...(note === undefined ? {} : { note }),
          })
          sendJson(res, 200, { ok: true, data: decided as unknown as Json })
          return
        }
      } catch (error) {
        if (!(error instanceof WhitelistError)) throw error
        sendJson(res, error.status, { ok: false, error: error.message })
        return
      }
    }

    if (path.startsWith("/api/admin/")) {
      if (consoleUsers === undefined || consoleRoles === undefined) {
        sendJson(res, 409, { ok: false, error: "accounts are managed only with local authentication (SPLUNKTH_AUTH=local)" })
        return
      }
      try {
        await routeAdmin(req, res, method, path, consoleUsers, consoleRoles)
      } catch (error) {
        if (!(error instanceof AccessError)) throw error
        sendJson(res, error.status, { ok: false, error: error.message })
      }
      return
    }

    if (method === "GET" && path === "/api/data/all") {
      const lines = linesCollector()
      const code = await runDataAll({
        env,
        write: lines.write,
        dependencies: {
          ...(dependencies?.splunk === undefined ? {} : { splunk: dependencies.splunk }),
          ...(dependencies?.knowledge === undefined ? {} : { knowledge: dependencies.knowledge }),
        },
      })
      sendJson(res, 200, { ok: code === 0, exitCode: code, lines: lines.value() })
      return
    }

    if (method === "GET" && path === "/api/data/collect") {
      const field = url.searchParams.get("field")?.trim() ?? ""
      const index = url.searchParams.get("index")?.trim() || undefined
      if (field === "") {
        sendJson(res, 400, { ok: false, error: "`field` is required" })
        return
      }
      const lines = linesCollector()
      const code = await runDataCollect({
        field,
        ...(index === undefined ? {} : { index }),
        env,
        write: lines.write,
        dependencies: {
          ...(dependencies?.splunk === undefined ? {} : { splunk: dependencies.splunk }),
          ...(dependencies?.knowledge === undefined ? {} : { knowledge: dependencies.knowledge }),
        },
      })
      sendJson(res, 200, { ok: code === 0, exitCode: code, lines: lines.value() })
      return
    }

    if (method === "GET" && path === "/api/program") {
      if (url.searchParams.has("store")) {
        sendJson(res, 400, { ok: false, error: "the frontend uses its configured program store; custom paths are not accepted" })
        return
      }
      const lines = linesCollector()
      const code = await runProgram({
        mode: "report",
        storePath: programStore,
        providerId: "deepseek",
        env,
        write: lines.write,
        dependencies: { now, ...(dependencies?.knowledge === undefined ? {} : { knowledge: dependencies.knowledge }) },
      })
      sendJson(res, 200, { ok: code === 0, exitCode: code, lines: lines.value() })
      return
    }

    if (method === "POST" && path === "/api/program/record") {
      const body = await readJson(req)
      if (body["store"] !== undefined) {
        sendJson(res, 400, { ok: false, error: "the frontend uses its configured program store; custom paths are not accepted" })
        return
      }
      const threat = parseThreat(body["threat"])
      if (threat === undefined) {
        sendJson(res, 400, { ok: false, error: "`threat` must be { id, kind, title, text }" })
        return
      }
      const providerId = providerOf(body["providerId"], env)
      if (providerId === undefined) {
        sendJson(res, 400, { ok: false, error: "`providerId` must be deepseek or openai-compatible" })
        return
      }
      const lines = linesCollector()
      const request = requestSignal(req, res)
      let code: number
      try {
        code = await serializeProgramMutation(async () => {
          return await withThreatFile(threat, async (threatPath) => {
            return await runProgram({
              mode: "record",
              storePath: programStore,
              threatPath,
              providerId,
              env,
              write: lines.write,
              dependencies: programDependencies(dependencies, now, env, request.signal),
            })
          })
        })
      } finally {
        request.cleanup()
      }
      sendJson(res, 200, { ok: code === 0, exitCode: code, lines: lines.value() })
      return
    }

    if (method === "GET" && path === "/api/proposals") {
      sendJson(res, 200, { ok: true, data: listProposals(proposalsDir, reviewsDir) })
      return
    }

    if (method === "GET" && path === "/api/proposal") {
      const name = url.searchParams.get("name") ?? ""
      const file = proposalFile(proposalsDir, name)
      if (file === undefined) {
        sendJson(res, 404, { ok: false, error: "no such proposal" })
        return
      }
      try {
        const document = readProposalDocument(readFileSync(file, "utf8"))
        sendJson(res, 200, {
          ok: true,
          data: { name, document, review: readReviewSummary(reviewsDir, name) },
        })
      } catch (error) {
        sendJson(res, 422, {
          ok: false,
          error: redactSecrets(error instanceof Error ? error.message : String(error)),
        })
      }
      return
    }

    if (method === "POST" && path === "/api/reviews") {
      const body = await readJson(req)
      const name = typeof body["name"] === "string" ? body["name"] : ""
      const file = proposalFile(proposalsDir, name)
      const reviewer = actorId(body["reviewer"], "reviewer", principal, authMode)
      const decision = typeof body["decision"] === "string" ? body["decision"].trim() : ""
      if (file === undefined) {
        sendJson(res, 404, { ok: false, error: "no such proposal" })
        return
      }
      if (!["approve", "reject", "needs-work"].includes(decision)) {
        sendJson(res, 400, { ok: false, error: "`decision` must be approve, reject or needs-work" })
        return
      }
      const reviewPath = reviewFile(reviewsDir, name)
      if (reviewPath === undefined) {
        sendJson(res, 400, { ok: false, error: "invalid proposal name" })
        return
      }
      if (!reserveFile(reviewPath)) {
        sendJson(res, 409, { ok: false, error: "this proposal already has an immutable review decision" })
        return
      }
      const proposal = readProposalDocument(readFileSync(file, "utf8"))
      const lines = linesCollector()
      let outcome
      try {
        outcome = await reviewProposal({
          proposal,
          prompt: {
            ask: async () => decision,
            close: () => {},
          },
          write: lines.write,
          reviewerId: reviewer,
          now: () => clock().toISOString(),
        })
        if (outcome.kind !== "recorded") {
          unlinkIfExists(reviewPath)
        } else {
          writeJsonAtomic(reviewPath, {
            version: 1,
            proposalName: name,
            decision: outcome.decision,
            ...(outcome.approved === undefined ? {} : { approved: outcome.approved }),
          })
        }
      } catch (error) {
        unlinkIfExists(reviewPath)
        throw error
      }
      sendJson(res, 200, {
        ok: true,
        data: {
          kind: outcome.kind,
          ...(outcome.kind === "recorded" ? { decision: outcome.decision.decision } : {}),
          ...(outcome.kind === "recorded" && outcome.approved !== undefined
            ? { approved: outcome.approved }
            : {}),
          ...(outcome.kind === "declined" ? { reason: outcome.reason } : {}),
        },
        lines: lines.value(),
      })
      return
    }

    if (method === "POST" && path === "/api/baselines") {
      const body = await readJson(req)
      const index = typeof body["index"] === "string" ? body["index"].trim() : ""
      const concept = typeof body["concept"] === "string" ? body["concept"].trim() : ""
      if (index === "" || concept === "") {
        sendJson(res, 400, { ok: false, error: "`index` and `concept` are required" })
        return
      }
      const lookbackDays =
        typeof body["lookbackDays"] === "number" ? body["lookbackDays"] : undefined
      const lines = linesCollector()
      const code = await runBaseline({
        index,
        concept,
        ...(typeof body["sourcetype"] === "string" && body["sourcetype"].trim() !== ""
          ? { sourcetype: String(body["sourcetype"]).trim() }
          : {}),
        ...(typeof body["entityField"] === "string" && body["entityField"].trim() !== ""
          ? { entityField: String(body["entityField"]).trim() }
          : {}),
        ...(typeof body["valueField"] === "string" && body["valueField"].trim() !== ""
          ? { valueField: String(body["valueField"]).trim() }
          : {}),
        ...(lookbackDays === undefined ? {} : { lookbackDays }),
        env,
        write: lines.write,
        dependencies: {
          ...(dependencies?.splunk === undefined ? {} : { splunk: dependencies.splunk }),
          now,
        },
      })
      sendJson(res, 200, { ok: code === 0, exitCode: code, lines: lines.value() })
      return
    }

    if (method === "POST" && path === "/api/hunts") {
      const body = await readJson(req)
      const threat = parseThreat(body["threat"])
      if (threat === undefined) {
        sendJson(res, 400, { ok: false, error: "`threat` must be { id, kind, title, text }" })
        return
      }
      const providerId = providerOf(body["providerId"], env)
      if (providerId === undefined) {
        sendJson(res, 400, { ok: false, error: "`providerId` must be deepseek or openai-compatible" })
        return
      }
      const justification =
        typeof body["noExclusionsJustification"] === "string" &&
        body["noExclusionsJustification"].trim() !== ""
          ? body["noExclusionsJustification"].trim()
          : undefined
      const approvalMode = body["approvalMode"] === undefined ? undefined : parseApprovalMode(body["approvalMode"])
      if (body["approvalMode"] !== undefined && approvalMode === undefined) {
        sendJson(res, 400, { ok: false, error: "`approvalMode` must be manual, plan or auto" })
        return
      }
      const submitRefusal = approvalMode === undefined ? undefined : modeRefusal(approvalMode)
      if (submitRefusal !== undefined) {
        sendJson(res, 403, { ok: false, error: submitRefusal })
        return
      }
      const run = huntJobs.submit({
        threat,
        startedBy: actorId(body["operatorId"], "operatorId", principal, authMode, "local-soc"),
        planner: providerId,
        ...(justification === undefined ? {} : { noExclusionsJustification: justification }),
        ...(approvalMode === undefined ? {} : { approvalMode }),
      })
      sendJson(res, 202, {
        ok: true,
        data: publicRun(run),
      })
      return
    }

    if (method === "GET" && path === "/api/hunts") {
      // Paged when asked (`page`, `pageSize`): the hunt list. Unpaged, the newest runs, as the overview reads them.
      const pageParam = url.searchParams.get("page")
      if (pageParam !== null) {
        const size = Math.min(MAX_PAGE_SIZE, Math.max(1, Math.floor(Number(url.searchParams.get("pageSize") ?? DEFAULT_PAGE_SIZE)) || DEFAULT_PAGE_SIZE))
        const requested = Math.floor(Number(pageParam)) || 1
        const indexed = await runIndex?.page(requested, size)
        // An index that cannot answer is rebuilt in the background; this page is read from the files.
        if (indexed === undefined && runIndex !== undefined) void runIndex.sync(huntJobs.runs.list(Number.MAX_SAFE_INTEGER))
        const page = indexed ?? pageOfFiles(huntJobs.runs.list(Number.MAX_SAFE_INTEGER), requested, size)
        sendJson(res, 200, {
          ok: true,
          data: page.runs.map((run) => publicRun(run, false)),
          page: { number: page.number, size, total: page.total, pages: page.pages },
          maxApprovalMode,
        })
        return
      }
      sendJson(res, 200, {
        ok: true,
        data: huntJobs.runs.list().map((run) => publicRun(run, false)),
        maxApprovalMode,
      })
      return
    }

    // Stop or delete several hunts at once; one hunt is a list of one. Each run
    // answers for itself: one that cannot be stopped or deleted does not stop the others.
    if (method === "POST" && (path === "/api/hunts/stop" || path === "/api/hunts/delete")) {
      const body = await readJson(req)
      const runIds = body["runIds"]
      if (!Array.isArray(runIds) || runIds.length === 0 || runIds.length > MAX_BULK_RUNS || !runIds.every((id) => typeof id === "string" && id !== "")) {
        throw new RequestBodyError(`\`runIds\` must be 1 to ${MAX_BULK_RUNS} run ids`)
      }
      const stop = path === "/api/hunts/stop"
      const operatorId = stop ? actorId(body["operatorId"], "operatorId", principal, authMode, "local-soc") : ""
      const comment = typeof body["comment"] === "string" && body["comment"].trim() !== "" ? body["comment"].trim() : "stopped from the hunt list"
      const results: Json[] = []
      for (const runId of new Set(runIds as string[])) {
        try {
          const run = huntJobs.runs.get(runId)
          if (run === undefined) throw new Error("no such hunt run")
          if (stop) huntJobs.cancel(runId, run.revision, operatorId, comment)
          else huntJobs.delete(runId)
          results.push({ runId, ok: true })
        } catch (error) {
          results.push({ runId, ok: false, error: error instanceof Error ? error.message : String(error) })
        }
      }
      // The cross-hunt index forgets deleted runs on its next sync; started now so recall stops seeing them.
      if (!stop && databaseUrl !== "") void syncedGraphIndex().catch(() => undefined)
      sendJson(res, 200, { ok: results.every((result) => (result as { ok: boolean }).ok), data: results })
      return
    }

    const huntEvents = /^\/api\/hunts\/([^/]+)\/events$/.exec(path)
    if (method === "GET" && huntEvents !== null) {
      const runId = decodeURIComponent(huntEvents[1] ?? "")
      const after = Number(url.searchParams.get("after") ?? "0")
      if (huntJobs.runs.get(runId) === undefined) {
        sendJson(res, 404, { ok: false, error: "no such hunt run" })
        return
      }
      sendJson(res, 200, {
        ok: true,
        data: huntJobs.events.list(runId, Number.isFinite(after) ? after : 0),
      })
      return
    }

    const huntCancel = /^\/api\/hunts\/([^/]+)\/cancel$/.exec(path)
    if (method === "POST" && huntCancel !== null) {
      const body = await readJson(req)
      const operatorId = actorId(body["operatorId"], "operatorId", principal, authMode)
      const comment = requiredString(body["comment"], "comment")
      try {
        const run = huntJobs.cancel(
          decodeURIComponent(huntCancel[1] ?? ""),
          requiredNumber(body["expectedRevision"], "expectedRevision"),
          operatorId,
          comment,
        )
        sendJson(res, 200, { ok: true, data: publicRun(run) })
      } catch (error) {
        if (error instanceof StaleRunRevisionError) {
          sendJson(res, 409, { ok: false, error: error.message, currentRevision: error.actual })
          return
        }
        throw error
      }
      return
    }

    const huntContext = /^\/api\/hunts\/([^/]+)\/(?:context|replan)$/.exec(path)
    if (method === "POST" && huntContext !== null) {
      const body = await readJson(req)
      try {
        const run = huntJobs.addContext({
          runId: decodeURIComponent(huntContext[1] ?? ""),
          expectedRevision: requiredNumber(body["expectedRevision"], "expectedRevision"),
          operatorId: actorId(body["operatorId"], "operatorId", principal, authMode),
          text: requiredString(body["text"], "text"),
        })
        sendJson(res, 200, { ok: true, data: publicRun(run) })
      } catch (error) {
        if (error instanceof StaleRunRevisionError) {
          sendJson(res, 409, { ok: false, error: error.message, currentRevision: error.actual })
          return
        }
        throw error
      }
      return
    }

    const huntMode = /^\/api\/hunts\/([^/]+)\/mode$/.exec(path)
    if (method === "POST" && huntMode !== null) {
      const body = await readJson(req)
      const mode = parseApprovalMode(body["mode"])
      if (mode === undefined) {
        sendJson(res, 400, { ok: false, error: "`mode` must be manual, plan or auto" })
        return
      }
      const refusal = modeRefusal(mode)
      if (refusal !== undefined) {
        sendJson(res, 403, { ok: false, error: refusal })
        return
      }
      const operatorId = actorId(body["operatorId"], "operatorId", principal, authMode)
      const runId = decodeURIComponent(huntMode[1] ?? "")
      const current = huntJobs.runs.get(runId)
      if (current === undefined) {
        sendJson(res, 404, { ok: false, error: "no such hunt run" })
        return
      }
      if (TERMINAL_HUNT_RUN_STATES.has(current.state)) {
        sendJson(res, 409, {
          ok: false,
          error: `the hunt is finished (${current.state}); its approval mode can no longer change`,
        })
        return
      }
      sendJson(res, 200, {
        ok: true,
        data: publicRun(huntJobs.setApprovalMode({ runId, mode, operatorId })),
      })
      return
    }

    if (method === "GET" && path === "/api/graph") {
      const entityLimit = entityLimitFrom(url.searchParams.get("entities"), Number.POSITIVE_INFINITY)
      if (entityLimit === undefined) {
        sendJson(res, 400, { ok: false, error: "entities must be a whole number from 1 or \"all\"" })
        return
      }
      const index = await crossHuntIndex(res)
      if (index === undefined) return
      const graph = await index.overview(undefined, entityLimit)
      sendJson(res, 200, {
        ok: true,
        data:
          url.searchParams.get("version") === graph.version
            ? { runId: graph.runId, version: graph.version, unchanged: true }
            : graph,
      })
      return
    }

    const huntRelated = /^\/api\/hunts\/([^/]+)\/graph\/related$/.exec(path)
    if (method === "GET" && huntRelated !== null) {
      const runId = decodeURIComponent(huntRelated[1] ?? "")
      if (huntJobs.runs.get(runId) === undefined) {
        sendJson(res, 404, { ok: false, error: "no such hunt run" })
        return
      }
      const index = await crossHuntIndex(res)
      if (index === undefined) return
      sendJson(res, 200, { ok: true, data: await index.related(runId) })
      return
    }

    const huntGraph = /^\/api\/hunts\/([^/]+)\/graph$/.exec(path)
    if (method === "GET" && huntGraph !== null) {
      const runId = decodeURIComponent(huntGraph[1] ?? "")
      const run = huntJobs.runs.get(runId)
      if (run === undefined) {
        sendJson(res, 404, { ok: false, error: "no such hunt run" })
        return
      }
      const entityLimit = entityLimitFrom(url.searchParams.get("entities"), MAX_GRAPH_ENTITIES)
      if (entityLimit === undefined) {
        sendJson(res, 400, { ok: false, error: "entities must be a whole number from 1 or \"all\"" })
        return
      }
      const events = huntJobs.events.list(runId)
      // The limit is part of what the caller holds: another limit is another graph.
      const version = `${versionOf(run, events)}${entityLimit === MAX_GRAPH_ENTITIES ? "" : `:${Number.isFinite(entityLimit) ? entityLimit : "all"}`}`
      // A poller that already holds this version gets a few bytes back, and the
      // graph is not rebuilt.
      if (url.searchParams.get("version") === version) {
        sendJson(res, 200, { ok: true, data: { runId, version, unchanged: true } })
        return
      }
      sendJson(res, 200, {
        ok: true,
        data: { ...buildHuntGraph(run, events, huntJobs.approvals.forRun(runId), { entityLimit }), version },
      })
      return
    }

    const huntExport = /^\/api\/hunts\/([^/]+)\/export$/.exec(path)
    if (method === "GET" && huntExport !== null) {
      const runId = decodeURIComponent(huntExport[1] ?? "")
      const format = url.searchParams.get("format") ?? ""
      if (!isHuntExportFormat(format)) {
        sendJson(res, 400, { ok: false, error: `\`format\` must be one of: ${HUNT_EXPORT_FORMATS.join(", ")}` })
        return
      }
      const run = huntJobs.runs.get(runId)
      if (run === undefined) {
        sendJson(res, 404, { ok: false, error: "no such hunt run" })
        return
      }
      const events = huntJobs.events.list(runId)
      const ledger = huntJobs.runs.ledger(runId)
      const file = exportHunt(
        { run, events, graph: buildHuntGraph(run, events, huntJobs.approvals.forRun(runId)), ...(ledger === undefined ? {} : { ledger }), exportedAt: clock().toISOString() },
        format,
      )
      res.writeHead(200, {
        "Content-Type": file.contentType,
        "Content-Disposition": `attachment; filename="${file.filename}"`,
        "Cache-Control": "no-store",
        "Content-Length": file.body.length,
      })
      res.end(file.body)
      return
    }

    const huntFinding = /^\/api\/hunts\/([^/]+)\/finding$/.exec(path)
    if (method === "POST" && huntFinding !== null) {
      const body = await readJson(req)
      const runId = decodeURIComponent(huntFinding[1] ?? "")
      const expectedRevision = requiredNumber(body["expectedRevision"], "expectedRevision")
      const reviewerId = actorId(body["reviewerId"], "reviewerId", principal, authMode)
      const decision = body["decision"]
      if (typeof decision !== "string" || !(FINDING_DECISIONS as readonly string[]).includes(decision)) {
        throw new RequestBodyError(`\`decision\` must be one of: ${FINDING_DECISIONS.join(", ")}`)
      }
      const note = body["note"]
      if (note !== undefined && typeof note !== "string") throw new RequestBodyError("`note` must be a string")
      const entityId = body["entityId"]
      if (entityId !== undefined && (typeof entityId !== "string" || entityId.trim() === "")) throw new RequestBodyError("`entityId` must be a finding's entity id")
      const run = huntJobs.runs.get(runId)
      if (run === undefined) {
        sendJson(res, 404, { ok: false, error: "no such hunt run" })
        return
      }
      try {
        const recorded = huntJobs.recordFindingDecision({
          runId,
          expectedRevision,
          reviewerId,
          decision: decision as FindingDecision,
          ...(note === undefined ? {} : { note }),
          ...(entityId === undefined ? {} : { entityId }),
        })
        // The answer travels to later hunts; a database that cannot take it costs only the recall.
        if (memory !== undefined) await rememberVerdicts(memory, recorded, huntJobs.events.list(runId)).catch(() => undefined)
        sendJson(res, 200, { ok: true, data: publicRun(recorded) })
      } catch (error) {
        if (error instanceof StaleRunRevisionError) {
          sendJson(res, 409, { ok: false, error: error.message, currentRevision: error.actual })
          return
        }
        const message = error instanceof Error ? error.message : String(error)
        // Decided once: the recorded answer is returned so a second reviewer sees whose it is.
        if (message === "the finding has already been decided") {
          const findings = findingsOf(summaryOf(huntJobs.events.list(runId)) ?? { findings: [] })
          const target = entityId ?? findings[0]?.entityId ?? ""
          sendJson(res, 409, { ok: false, error: message, decision: findingDecisionOf(run, target, findings.length) as unknown as Json })
          return
        }
        if (/has not finished|proposed no finding|proposed several findings/.test(message)) {
          sendJson(res, 409, { ok: false, error: message })
          return
        }
        throw error
      }
      return
    }

    // A routine check the analyst orders for one entity the hunt surfaced. The
    // hunt itself checks none: a hundred entities would read millions of events.
    const huntRoutine = /^\/api\/hunts\/([^/]+)\/routine$/.exec(path)
    if (method === "POST" && huntRoutine !== null) {
      const body = await readJson(req)
      const runId = decodeURIComponent(huntRoutine[1] ?? "")
      // Like starting a hunt, a check reads Splunk and decides nothing.
      const operatorId = actorId(body["operatorId"], "operatorId", principal, authMode, "local-soc")
      const entityId = requiredString(body["entityId"], "entityId")
      const run = huntJobs.runs.get(runId)
      if (run === undefined) {
        sendJson(res, 404, { ok: false, error: "no such hunt run" })
        return
      }
      if (run.completedAt === undefined) {
        sendJson(res, 409, { ok: false, error: "the hunt has not finished" })
        return
      }
      const entity = summaryOf(huntJobs.events.list(runId))?.traced.entities.find((candidate) => candidate.entityId === entityId)
      const separator = entityId.indexOf(":")
      if (entity === undefined || separator <= 0) {
        sendJson(res, 404, { ok: false, error: "the hunt did not surface this entity" })
        return
      }
      if (entity.source === undefined || entity.window === undefined) {
        sendJson(res, 409, { ok: false, error: "this run predates routine checks: its entities do not record the source they were seen in" })
        return
      }
      let splunk: SplunkProvider
      try {
        splunk = dependencies?.splunk ?? evidencePlane(env).splunk
      } catch (error) {
        sendJson(res, 503, { ok: false, error: error instanceof Error ? error.message : String(error) })
        return
      }
      const slash = entity.source.indexOf("/")
      const sourcetype = entity.source.slice(slash + 1)
      const result = await new RoutineChecker({
        provider: splunk,
        budget: DEFAULT_QUERY_BUDGET,
        now,
        ...(knownBenign === undefined ? {} : { registry: knownBenign }),
      }).check({
        runId,
        field: entityId.slice(0, separator),
        value: entityId.slice(separator + 1),
        index: entity.source.slice(0, slash),
        ...(sourcetype === "" ? {} : { sourcetype }),
        period: entity.window,
      })
      huntJobs.recordRoutineCheck({ runId, operatorId, check: result.check, searches: result.searches.length })
      sendJson(res, 200, { ok: true, data: result as unknown as Json })
      return
    }

    // The investigation ledger of a hunt: every entity it measured or aimed a search at, paged.
    const huntLedger = /^\/api\/hunts\/([^/]+)\/ledger$/.exec(path)
    if (method === "GET" && huntLedger !== null) {
      const runId = decodeURIComponent(huntLedger[1] ?? "")
      if (huntJobs.runs.get(runId) === undefined) {
        sendJson(res, 404, { ok: false, error: "no such hunt run" })
        return
      }
      const ledger = huntJobs.runs.ledger(runId)
      if (ledger === undefined) {
        sendJson(res, 409, { ok: false, error: "this run has no investigation ledger: it ended before ledgers were kept, or has not finished" })
        return
      }
      const group = url.searchParams.get("group") ?? undefined
      if (group !== undefined && !(LEDGER_GROUPS as readonly string[]).includes(group)) {
        sendJson(res, 400, { ok: false, error: `\`group\` is one of ${LEDGER_GROUPS.join(", ")}` })
        return
      }
      const view = ledgerView({
        ledger,
        events: huntJobs.events.list(runId),
        labelNow: await labelsInForce(ledger),
        ...(group === undefined ? {} : { group: group as LedgerGroup }),
        page: Number(url.searchParams.get("page") ?? 1) || 1,
        pageSize: Number(url.searchParams.get("pageSize") ?? 50) || 50,
      })
      sendJson(res, 200, { ok: true, data: view as unknown as Json })
      return
    }

    // An analyst orders the investigation of one entity of a finished hunt: aggregates only, built by code.
    const huntInvestigate = /^\/api\/hunts\/([^/]+)\/investigate$/.exec(path)
    if (method === "POST" && huntInvestigate !== null) {
      const body = await readJson(req)
      const runId = decodeURIComponent(huntInvestigate[1] ?? "")
      // What an investigation returns is the estate's own values, as the ledger and the events are: starting a
      // search is not enough to read them. Checked before anything says whether the run or the entity exists.
      if (authorize(principal, "data.unmask", `hunts/${runId}/investigate`).kind !== "allow") {
        sendJson(res, 403, { ok: false, error: "forbidden", capability: "data.unmask" })
        return
      }
      const operatorId = actorId(body["operatorId"], "operatorId", principal, authMode, "local-soc")
      const entityId = requiredString(body["entityId"], "entityId")
      const run = huntJobs.runs.get(runId)
      if (run === undefined) {
        sendJson(res, 404, { ok: false, error: "no such hunt run" })
        return
      }
      if (run.completedAt === undefined) {
        sendJson(res, 409, { ok: false, error: "the hunt has not finished" })
        return
      }
      const ledger = huntJobs.runs.ledger(runId)
      if (ledger === undefined) {
        sendJson(res, 409, { ok: false, error: "this run has no investigation ledger: it ended before ledgers were kept" })
        return
      }
      const entry = ledger.entries.find((candidate) => candidate.entityId === entityId)
      if (entry === undefined) {
        sendJson(res, 404, { ok: false, error: "the hunt did not measure this entity" })
        return
      }
      if (entry.value.includes(REDACTED)) {
        sendJson(res, 409, { ok: false, error: "this entity's value held a secret, which the ledger does not keep: it cannot be searched for from here" })
        return
      }
      if (investigating.has(runId)) {
        sendJson(res, 409, { ok: false, error: "an investigation of this hunt is already running" })
        return
      }
      if (huntJobs.events.list(runId).filter((event) => event.type === "entity.investigated").length >= MAX_INVESTIGATIONS_PER_RUN) {
        sendJson(res, 409, { ok: false, error: `this hunt already holds ${MAX_INVESTIGATIONS_PER_RUN} investigations: start a hunt on what they showed` })
        return
      }
      if (entry.source === undefined || entry.window === undefined) {
        sendJson(res, 409, { ok: false, error: "no ranking measured this entity in a source: there is no source and period to investigate it in" })
        return
      }
      const window = trySearchWindow(entry.window.earliest, entry.window.latest)
      if (isRefusal(window)) {
        sendJson(res, 409, { ok: false, error: `the period the hunt measured this entity in cannot be searched: ${window.refusal}` })
        return
      }
      let splunk: SplunkProvider
      try {
        splunk = dependencies?.splunk ?? evidencePlane(env).splunk
      } catch (error) {
        sendJson(res, 503, { ok: false, error: error instanceof Error ? error.message : String(error) })
        return
      }
      const slash = entry.source.indexOf("/")
      const sourcetype = entry.source.slice(slash + 1)
      investigating.add(runId)
      try {
        // Returned as it is kept: without the secrets a value held.
        const investigation = redactJson(
          (await new EntityInvestigator({ provider: splunk, budget: DEFAULT_QUERY_BUDGET, now }).investigate({
            runId,
            field: entry.field,
            value: entry.value,
            index: entry.source.slice(0, slash),
            ...(sourcetype === "" ? {} : { sourcetype }),
            window,
            otherSources: ledger.sources,
          })) as unknown as Parameters<typeof redactJson>[0],
        ) as unknown as EntityInvestigation
        huntJobs.recordInvestigation({ runId, operatorId, investigation })
        sendJson(res, 200, { ok: true, data: investigation as unknown as Json })
      } finally {
        investigating.delete(runId)
      }
      return
    }

    const huntProgram = /^\/api\/hunts\/([^/]+)\/program$/.exec(path)
    if (method === "POST" && huntProgram !== null) {
      const body = await readJson(req)
      const runId = decodeURIComponent(huntProgram[1] ?? "")
      const expectedRevision = requiredNumber(body["expectedRevision"], "expectedRevision")
      const operatorId = actorId(body["operatorId"], "operatorId", principal, authMode)
      const disposition = requiredString(body["disposition"], "disposition")
      const run = huntJobs.runs.get(runId)
      if (run === undefined) {
        sendJson(res, 404, { ok: false, error: "no such hunt run" })
        return
      }
      if (run.revision !== expectedRevision) {
        sendJson(res, 409, { ok: false, error: "stale hunt run revision", currentRevision: run.revision })
        return
      }
      const execution = run.programEligible === true ? huntJobs.runs.programExecution(runId) : undefined
      if (execution === undefined) {
        sendJson(res, 409, { ok: false, error: "hunt has not produced a program execution" })
        return
      }
      await serializeProgramMutation(async () => {
        const store = new JsonFileHuntProgramStore({ path: programStore })
        const program = new HuntProgram({ store, now: () => clock().toISOString() })
        if (!store.executions().some((entry) => entry.huntId === execution.huntId)) {
          program.record(execution)
        }
      })
      try {
        const recorded = huntJobs.recordProgramHandoff({
          runId,
          expectedRevision,
          operatorId,
          disposition,
        })
        sendJson(res, 200, { ok: true, data: publicRun(recorded) })
      } catch (error) {
        if (error instanceof StaleRunRevisionError) {
          sendJson(res, 409, { ok: false, error: error.message, currentRevision: error.actual })
          return
        }
        throw error
      }
      return
    }

    if (method === "GET" && path === "/api/approvals") {
      const status = url.searchParams.get("status")
      if (status !== null && !isApprovalStatus(status)) {
        sendJson(res, 400, { ok: false, error: "invalid approval status" })
        return
      }
      sendJson(res, 200, {
        ok: true,
        data: huntJobs.approvals.list(status ?? undefined),
        // What a plan's brief reading may be changed to: the closed lists the server checks against.
        briefLists: { concepts: [...BRIEF_CONCEPTS], dimensions: [...BRIEF_DIMENSIONS], scopes: [...BRIEF_SCOPES] },
      })
      return
    }

    const approvalRoute = /^\/api\/approvals\/([^/]+)$/.exec(path)
    if (method === "GET" && approvalRoute !== null) {
      const approval = huntJobs.approvals.getById(decodeURIComponent(approvalRoute[1] ?? ""))
      if (approval === undefined) {
        sendJson(res, 404, { ok: false, error: "no such approval" })
        return
      }
      sendJson(res, 200, { ok: true, data: approval })
      return
    }

    const approvalDecision = /^\/api\/approvals\/([^/]+)\/decision$/.exec(path)
    if (method === "POST" && approvalDecision !== null) {
      const body = await readJson(req)
      const operatorId = actorId(body["operatorId"], "operatorId", principal, authMode)
      const decision = parseApprovalDecision({ ...body, operatorId }, req.headers["idempotency-key"], clock)
      const approvalId = decodeURIComponent(approvalDecision[1] ?? "")
      // A plan approved with the brief read differently: values from the lists only.
      const briefReading = editedReading(body["briefReading"], huntJobs.approvals.getById(approvalId)?.runId)
      try {
        const run = await huntJobs.decideApproval({
          approvalId,
          expectedRevision: requiredNumber(body["expectedRevision"], "expectedRevision"),
          decision,
          ...(briefReading === undefined ? {} : { briefReading }),
        })
        if (briefReading !== undefined && vocabulary !== undefined) {
          await vocabulary.recordEdit(run.runId, briefDigest(run.threat), briefReading, operatorId).catch(() => undefined)
        }
        sendJson(res, 200, { ok: true, data: run })
      } catch (error) {
        if (error instanceof StaleRunRevisionError) {
          sendJson(res, 409, { ok: false, error: error.message, currentRevision: error.actual })
          return
        }
        throw error
      }
      return
    }

    const huntDetail = /^\/api\/hunts\/([^/]+)$/.exec(path)
    if (method === "GET" && huntDetail !== null) {
      const runId = decodeURIComponent(huntDetail[1] ?? "")
      const artifact = huntJobs.runs.get(runId)
      if (artifact === undefined) {
        sendJson(res, 404, { ok: false, error: "no such hunt run" })
        return
      }
      // A run from before summaries existed gets one read back from its trace.
      const summary = summaryOf(huntJobs.events.list(runId)) ?? summaryFromTrace(artifact.lines ?? [])
      sendJson(res, 200, {
        ok: true,
        data: {
          ...publicRun(artifact),
          // What the hunt did and found; absent only while a run has no verdict.
          ...(summary === undefined ? {} : { summary: summary as unknown as Json }),
          executionReceipts:
            huntJobs.checkpoints.get(runId)?.executionReceipts ?? [],
          pendingApproval:
            artifact.pendingApprovalId === undefined
              ? undefined
              : huntJobs.approvals.get(runId, artifact.pendingApprovalId),
        },
      })
      return
    }

    sendJson(res, 404, { ok: false, error: "unknown API route" })
  }

  await new Promise<void>((resolveListen, rejectListen) => {
    server.once("error", rejectListen)
    server.listen(options.port ?? Number(env["SPLUNKTH_UI_PORT"] ?? DEFAULT_PORT), host, () => {
      server.off("error", rejectListen)
      resolveListen()
    })
  })

  const address = server.address()
  const port = typeof address === "object" && address !== null ? address.port : (options.port ?? DEFAULT_PORT)
  const urlHost = host.includes(":") && !host.startsWith("[") ? `[${host}]` : host
  await refreshVocabulary()
  huntJobs.recover()
  await runIndex?.sync(huntJobs.runs.list(Number.MAX_SAFE_INTEGER))
  // Answers given before the database kept them: written once, idempotently, in the background.
  if (memory !== undefined) {
    void (async () => {
      for (const run of huntJobs.runs.list()) await rememberVerdicts(memory, run, huntJobs.events.list(run.runId)).catch(() => undefined)
    })()
  }
  const crossHunt =
    databaseUrl === ""
      ? "off"
      : await syncedGraphIndex().then(
          () => "ready",
          (error: unknown) => (error instanceof Error ? error.message : String(error)),
        )
  return {
    server,
    token,
    url: `http://${urlHost}:${port}/`,
    crossHunt,
    close: async () => {
      await new Promise<void>((resolveClose, rejectClose) => {
        server.close((error) => (error === undefined ? resolveClose() : rejectClose(error)))
      })
      await huntJobs.close()
      await labGeneration?.close()
      await runIndex?.settled()
      await (await graphStore?.catch(() => undefined))?.close()
    },
  }

  function graphOf(runId: string): HuntGraph | undefined {
    const run = huntJobs.runs.get(runId)
    return run === undefined
      ? undefined
      : buildHuntGraph(run, huntJobs.events.list(runId), huntJobs.approvals.forRun(runId))
  }

  /**
   * The cross-hunt index, in line with the runs on disk. The database is opened
   * on first use and again after a failure, so one that is down never stops a
   * hunt and is picked up when it returns.
   */
  // shortcut: every sync lists every run record from disk; fine for hundreds of
  // hunts on a click, upgrade to indexing on run transitions when it is polled.
  async function syncedGraphIndex(): Promise<HuntGraphIndex> {
    if (databaseUrl === "") throw new Error("no database is configured: set SPLUNKTH_DATABASE_URL")
    const opening = (graphStore ??= openStore(databaseUrl))
    try {
      const index = new HuntGraphIndex(await opening)
      await index.sync(huntJobs.runs.list(Number.MAX_SAFE_INTEGER).map(indexedRun), graphOf)
      return index
    } catch (error) {
      if (graphStore === opening && (await opening.then(() => false, () => true))) graphStore = undefined
      throw error
    }
  }

  /** Answers 503 itself and returns nothing when the cross-hunt index cannot be used. */
  async function crossHuntIndex(res: ServerResponse): Promise<HuntGraphIndex | undefined> {
    try {
      return await syncedGraphIndex()
    } catch (error) {
      sendJson(res, 503, {
        ok: false,
        error: `the cross-hunt graph is unavailable: ${error instanceof Error ? error.message : String(error)}`,
      })
      return undefined
    }
  }

  /** The analyst's reading sent with a plan approval, checked against the lists; undefined when none was sent. */
  function editedReading(raw: unknown, runId: string | undefined): BriefReading | undefined {
    if (raw === undefined || raw === null) return undefined
    const strings = (value: unknown): string[] | undefined =>
      Array.isArray(value) && value.every((entry) => typeof entry === "string") ? (value as string[]) : undefined
    const record = typeof raw === "object" && !Array.isArray(raw) ? (raw as Record<string, unknown>) : undefined
    const concepts = strings(record?.["concepts"])
    const dimensions = strings(record?.["dimensions"])
    const scope = record?.["scope"]
    if (concepts === undefined || dimensions === undefined || (scope !== undefined && scope !== null && typeof scope !== "string")) {
      throw new RequestBodyError("`briefReading` is { concepts: string[], dimensions: string[], scope?: string | null }")
    }
    const previous = (runId === undefined ? undefined : huntJobs.runs.get(runId)?.briefReading) ?? emptyReading()
    try {
      return analystReading(previous, { concepts, dimensions, ...(scope === undefined ? {} : { scope: scope as string | null }) })
    } catch (error) {
      throw new RequestBodyError(error instanceof Error ? error.message : String(error))
    }
  }

  async function serializeProgramMutation<T>(run: () => Promise<T>): Promise<T> {
    const previous = programMutationQueue
    let release = (): void => {}
    programMutationQueue = new Promise<void>((resolveQueue) => {
      release = resolveQueue
    })
    await previous
    try {
      return await run()
    } finally {
      release()
    }
  }
}

// ── helpers ─────────────────────────────────────────────────────────────────

function parseFrontendAuthMode(value: string | undefined): FrontendAuthMode {
  const normalized = value?.trim() ?? ""
  if (normalized === "" || normalized === "off") return "off"
  if (normalized === "local") return "local"
  throw new Error("SPLUNKTH_AUTH must be off or local")
}

/** An on/off variable; empty is off, anything else stops the server. */
function parseSwitch(env: Readonly<Record<string, string | undefined>>, name: string): boolean {
  const value = (env[name] ?? "").trim()
  if (value === "" || value === "off") return false
  if (value === "on") return true
  throw new Error(`${name} must be on or off`)
}

function optionalSecret(env: Readonly<Record<string, string | undefined>>, name: string): string | undefined {
  const value = (env[name] ?? "").trim()
  return value === "" ? undefined : value
}

function singleHeader(value: string | string[] | undefined): string | undefined {
  return typeof value === "string" && value.trim() !== "" ? value : undefined
}

function cookieValue(header: string | undefined, name: string): string | undefined {
  for (const part of (header ?? "").split(";")) {
    const separator = part.indexOf("=")
    if (separator < 0 || part.slice(0, separator).trim() !== name) continue
    const value = part.slice(separator + 1).trim()
    return value === "" ? undefined : value
  }
  return undefined
}

function setSessionCookie(res: ServerResponse, value: string): void {
  res.setHeader("Set-Cookie", `${SESSION_COOKIE}=${value}; Path=/; HttpOnly; SameSite=Strict; Max-Age=28800`)
}

function clearSessionCookie(res: ServerResponse): void {
  res.setHeader("Set-Cookie", `${SESSION_COOKIE}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0`)
}

/** Accounts and roles. The caller has already checked `admin.platform`. */
async function routeAdmin(
  req: IncomingMessage,
  res: ServerResponse,
  method: string,
  path: string,
  users: ConsoleUserStore,
  roles: ConsoleRoleStore,
): Promise<void> {
  const catalog = (): Json => ({
    capabilities: CAPABILITIES.map((id) => ({ id, ...CAPABILITY_INFO[id] })),
  })
  if (method === "GET" && path === "/api/admin/users") {
    sendJson(res, 200, { ok: true, data: { users: (await users.list()) as unknown as Json, roles: (await roles.list()) as unknown as Json, ...(catalog() as object) } })
    return
  }
  if (method === "POST" && path === "/api/admin/users") {
    const body = await readJson(req)
    const user = await users.create({ username: body["username"], displayName: body["displayName"], password: body["password"], roles: body["roles"] })
    sendJson(res, 201, { ok: true, data: user as unknown as Json })
    return
  }
  const userPath = /^\/api\/admin\/users\/([^/]+)$/.exec(path)
  if (method === "POST" && userPath !== null) {
    const body = await readJson(req)
    const user = await users.update(decodeURIComponent(userPath[1] ?? ""), {
      ...(body["displayName"] === undefined ? {} : { displayName: body["displayName"] }),
      ...(body["roles"] === undefined ? {} : { roles: body["roles"] }),
      ...(body["state"] === undefined ? {} : { state: body["state"] }),
      ...(body["password"] === undefined ? {} : { password: body["password"] }),
    })
    sendJson(res, 200, { ok: true, data: user as unknown as Json })
    return
  }
  if (method === "GET" && path === "/api/admin/roles") {
    sendJson(res, 200, { ok: true, data: { roles: (await roles.list()) as unknown as Json, ...(catalog() as object) } })
    return
  }
  if (method === "POST" && path === "/api/admin/roles") {
    const body = await readJson(req)
    const role = await roles.save({ id: body["id"], label: body["label"], description: body["description"], capabilities: body["capabilities"] })
    sendJson(res, 200, { ok: true, data: role as unknown as Json })
    return
  }
  const deletePath = /^\/api\/admin\/roles\/([^/]+)\/delete$/.exec(path)
  if (method === "POST" && deletePath !== null) {
    await roles.remove(decodeURIComponent(deletePath[1] ?? ""))
    sendJson(res, 200, { ok: true, data: { deleted: decodeURIComponent(deletePath[1] ?? "") } })
    return
  }
  sendJson(res, 404, { ok: false, error: "no such route" })
}

function sessionPayload(
  principal: Principal,
  username: string,
  authMode: FrontendAuthMode,
  expiresAt?: string,
  csrfToken?: string,
): Json {
  return {
    authenticated: true,
    user: {
      id: principal.id,
      username,
      displayName: principal.displayName,
      roles: principal.roles,
    },
    capabilities: capabilitiesOf(principal),
    authMode,
    mode: "sovereign",
    ...(expiresAt === undefined ? {} : { expiresAt }),
    ...(csrfToken === undefined ? {} : { csrfToken }),
  }
}

function actorId(
  value: unknown,
  field: string,
  principal: Principal,
  authMode: FrontendAuthMode,
  fallback?: string,
): string {
  if (authMode === "local") {
    if (typeof value === "string" && value.trim() !== "" && value.trim() !== principal.id) {
      throw new RequestBodyError(`\`${field}\` must be the signed-in user`)
    }
    return principal.id
  }
  if (fallback !== undefined && (typeof value !== "string" || value.trim() === "")) return fallback
  return requiredString(value, field)
}

async function statusData(
  env: Readonly<Record<string, string | undefined>>,
  token: string,
  dependencies: FrontendDependencies | undefined,
): Promise<Json> {
  const endpoint = env["SPLUNK_MCP_ENDPOINT"]?.trim()
  const indexes = env["SPLUNK_MCP_INDEXES"]
    ?.split(",")
    .map((entry) => entry.trim())
    .filter((entry) => entry !== "") ?? []
  const endpointConfigured = endpoint !== undefined && endpoint !== ""
  const modelReady = dependencies?.planner !== undefined
  // Read as a hunt reads it: `MODEL_*` (any OpenAI-compatible server) before `DEEPSEEK_*`. A console whose
  // planner is set through `MODEL_*` alone has a planner, and said otherwise while its hunts ran.
  const modelConfigured = modelReady || plannerConfigured(env)

  let evidence: "ready" | "not-configured" | "misconfigured" | "unreachable"
  if (dependencies?.splunk !== undefined) {
    evidence = "ready"
  } else if (!endpointConfigured) {
    evidence = "not-configured"
  } else if (indexes.length === 0) {
    evidence = "misconfigured"
  } else {
    try {
      await evidencePlane(env).ping(AbortSignal.timeout(5_000))
      evidence = "ready"
    } catch {
      evidence = "unreachable"
    }
  }

  const knowledge = dependencies?.knowledge ?? knowledgePlane(env).knowledge
  return {
    environment: evidence === "ready" ? "live" : "unavailable",
    evidence,
    indexes,
    model: modelReady ? "ready" : modelConfigured ? "configured" : "not-configured",
    knowledge: knowledge.sourceId === "knowledge-unavailable" ? "unavailable" : knowledge.sourceId,
    ready: evidence === "ready" && modelConfigured,
    tokenPresent: token.trim().length >= 16,
    version: PACKAGE_VERSION,
    features: ["agent-hunts", "evidence", "proposals", "human-review", "program", "baseline"],
  }
}

/** Every decided finding of a run, kept for later hunts. */
async function rememberVerdicts(memory: PostgresHuntMemory, run: HuntRunRecord, events: readonly HuntEvent[]): Promise<void> {
  const summary = summaryOf(events)
  const findings = summary === undefined ? [] : findingsOf(summary)
  for (const finding of findings) {
    const answer = findingDecisionOf(run, finding.entityId, findings.length)
    if (answer === undefined) continue
    await memory.recordVerdict({
      runId: run.runId,
      field: finding.field,
      value: finding.value,
      decision: answer.decision,
      conclusion: finding.conclusion,
      huntTitle: run.threat.title,
      decidedBy: answer.decidedBy,
      decidedAt: answer.decidedAt,
      ...(answer.note === undefined ? {} : { note: answer.note }),
    })
    // A confirmed finding teaches how it was reached: the measurements, never the entity's value.
    const signature = run.briefReading === undefined ? undefined : lessonSignature(run.briefReading)
    const steps = answer.decision === "confirmed" && signature !== undefined ? lessonSteps(finding) : undefined
    if (steps !== undefined && signature !== undefined) {
      await memory.recordLesson({
        signature,
        runId: run.runId,
        title: run.threat.title,
        entityField: finding.field,
        steps,
        decidedBy: answer.decidedBy,
        at: answer.decidedAt,
      })
    }
  }
}

function huntDependencies(
  dependencies: FrontendDependencies | undefined,
  now: () => Date,
  env: Readonly<Record<string, string | undefined>>,
  signal: AbortSignal,
  actionExecutor: ThreatHuntActionBoundary,
  knownBenign: KnownBenignRegistry | undefined,
  whitelist: WhitelistRegistry | undefined,
  memory: Pick<HuntRunDependencies, "entityHistory" | "fieldCatalogue"> | undefined,
  onOutcome: NonNullable<HuntRunDependencies["onOutcome"]>,
): {
  splunk?: SplunkProvider
  knowledge?: KnowledgeProvider
  planner?: HuntPlanner
  signal: AbortSignal
  now: () => Date
  actionExecutor: ThreatHuntActionBoundary
  knownBenign?: KnownBenignRegistry
  whitelist?: WhitelistRegistry
  entityHistory?: HuntRunDependencies["entityHistory"]
  fieldCatalogue?: HuntRunDependencies["fieldCatalogue"]
  onOutcome: NonNullable<HuntRunDependencies["onOutcome"]>
} {
  return {
    ...(dependencies?.splunk === undefined ? {} : { splunk: dependencies.splunk }),
    knowledge: dependencies?.knowledge ?? knowledgePlane(env).knowledge,
    ...(dependencies?.planner === undefined ? {} : { planner: dependencies.planner }),
    signal,
    now: dependencies?.now ?? now,
    actionExecutor,
    ...(knownBenign === undefined ? {} : { knownBenign }),
    ...(whitelist === undefined ? {} : { whitelist }),
    ...(memory?.entityHistory === undefined ? {} : { entityHistory: memory.entityHistory }),
    ...(memory?.fieldCatalogue === undefined ? {} : { fieldCatalogue: memory.fieldCatalogue }),
    onOutcome,
  }
}

function programDependencies(
  dependencies: FrontendDependencies | undefined,
  now: () => Date,
  env: Readonly<Record<string, string | undefined>>,
  signal: AbortSignal,
): {
  splunk?: SplunkProvider
  knowledge?: KnowledgeProvider
  planner?: HuntPlanner
  signal: AbortSignal
  now: () => Date
} {
  return {
    ...(dependencies?.splunk === undefined ? {} : { splunk: dependencies.splunk }),
    knowledge: dependencies?.knowledge ?? knowledgePlane(env).knowledge,
    ...(dependencies?.planner === undefined ? {} : { planner: dependencies.planner }),
    signal,
    now: dependencies?.now ?? now,
  }
}

/** One page of runs read from the files, newest first: the list when the index cannot answer. */
function pageOfFiles(all: readonly HuntRunRecord[], requested: number, size: number) {
  const pages = Math.max(1, Math.ceil(all.length / size))
  const number = Math.min(pages, Math.max(1, requested))
  return { runs: all.slice((number - 1) * size, number * size), number, total: all.length, pages }
}

/** Keep the program bundle server-side; the browser only needs eligibility. */
function publicRun(run: HuntRunRecord, includeLines = true): Json {
  const { lines, ...summary } = run
  return {
    ...summary,
    approvalMode: run.approvalMode ?? "manual",
    ...(includeLines && lines !== undefined ? { lines } : {}),
    programEligible: run.programEligible === true,
  }
}

function parseThreat(value: unknown): ThreatInput | undefined {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return undefined
  const record = value as Record<string, unknown>
  try {
    const threat = readThreatInput(JSON.stringify(record), "request")
    return threat
  } catch {
    return undefined
  }
}

/** The hunt list's page size, and the largest a client may ask for. */
const DEFAULT_PAGE_SIZE = 20
const MAX_PAGE_SIZE = 100
/** How many hunts one stop or delete may name. */
const MAX_BULK_RUNS = 100
/** How many ordered investigations one hunt keeps: each is up to five searches and one event. */
const MAX_INVESTIGATIONS_PER_RUN = 200

type ProviderId = "deepseek" | "openai-compatible"

/** A deployment that configured `MODEL_*` means that server unless a request says otherwise. */
/** Whether the environment names a planner model a hunt could call: a key, or a server of our own that needs none. */
function plannerConfigured(env: Readonly<Record<string, string | undefined>>): boolean {
  try {
    return modelOptionsFromEnv({ ...env }).missing.length === 0
  } catch {
    // Settings that cannot be read (extra headers that are not a JSON object) are not a planner a hunt can call.
    return false
  }
}

function defaultProvider(env: Readonly<Record<string, string | undefined>>): ProviderId {
  const set = (name: string): boolean => (env[name] ?? "").trim() !== ""
  return set("MODEL_BASE_URL") || set("MODEL_API_KEY") ? "openai-compatible" : "deepseek"
}

function providerOf(
  value: unknown,
  env: Readonly<Record<string, string | undefined>>,
): ProviderId | undefined {
  if (value === undefined) return defaultProvider(env)
  return value === "deepseek" || value === "openai-compatible" ? value : undefined
}

function requiredString(value: unknown, field: string): string {
  if (typeof value !== "string" || value.trim() === "") {
    throw new RequestBodyError(`\`${field}\` is required`)
  }
  return value.trim()
}

function requiredNumber(value: unknown, field: string): number {
  if (typeof value !== "number" || !Number.isInteger(value) || value < 0) {
    throw new RequestBodyError(`\`${field}\` must be a non-negative integer`)
  }
  return value
}

function parseApprovalDecision(
  body: Json,
  header: string | string[] | undefined,
  clock: () => Date,
): HuntApprovalDecision {
  const kind = requiredString(body["decision"], "decision")
  if (!["allow-once", "allow-scope", "deny", "request-revision"].includes(kind)) {
    throw new RequestBodyError(
      "`decision` must be allow-once, allow-scope, deny or request-revision",
    )
  }
  const headerValue = Array.isArray(header) ? header[0] : header
  const idempotencyKey =
    typeof headerValue === "string" && headerValue.trim() !== ""
      ? headerValue.trim()
      : requiredString(body["idempotencyKey"], "idempotencyKey")
  return {
    kind: kind as HuntApprovalDecision["kind"],
    operatorId: requiredString(body["operatorId"], "operatorId"),
    comment: requiredString(body["comment"], "comment"),
    decidedAt: clock().toISOString(),
    idempotencyKey,
  }
}

function isApprovalStatus(value: string): value is HuntApprovalStatus {
  return ["pending", "approved", "denied", "expired", "superseded"].includes(value)
}

async function withThreatFile<T>(
  threat: ThreatInput,
  run: (path: string) => Promise<T>,
): Promise<T> {
  const directory = mkdtempSync(join(tmpdir(), "splunkth-ui-threat-"))
  const path = join(directory, "threat.json")
  writeFileSync(path, JSON.stringify(threat), "utf8")
  try {
    return await run(path)
  } finally {
    rmSync(directory, { recursive: true, force: true })
  }
}

function safeId(value: string): string {
  const cleaned = value.replace(/[^A-Za-z0-9._-]/g, "_").slice(0, 80)
  return cleaned === "" || cleaned.startsWith(".") ? "threat" : cleaned
}

function reserveProposalPath(directory: string, name: string): { path: string; release: () => void } {
  const base = name.endsWith(".json") ? name.slice(0, -5) : name
  let candidate = join(directory, `${base}.json`)
  let counter = 2
  while (existsSync(candidate) || !reserveFile(`${candidate}.lock`)) {
    candidate = join(directory, `${base}-${counter}.json`)
    counter += 1
  }
  const lock = `${candidate}.lock`
  return { path: candidate, release: () => unlinkIfExists(lock) }
}

function proposalFile(directory: string, name: string): string | undefined {
  if (name === "" || name.includes("/") || name.includes("\\")) return undefined
  if (!name.endsWith(".json")) return undefined
  const file = resolve(directory, name)
  return file.startsWith(`${resolve(directory)}${sep}`) ? file : undefined
}

function listProposals(directory: string, reviewsDirectory: string): Json[] {
  const entries: Json[] = []
  const names = readdirSync(directory)
    .filter((entry) => entry.endsWith(".json"))
    .sort((left, right) => right.localeCompare(left))
    .slice(0, 100)
  for (const name of names) {
    try {
      const document = readProposalDocument(readFileSync(join(directory, name), "utf8"))
      const review = readReviewSummary(reviewsDirectory, name)
      entries.push({
        name,
        status: review?.["decision"] ?? document.status,
        candidateId: document.candidateId,
        createdAt: document.createdAt,
        reviewedAt: review?.["decidedAt"],
      })
    } catch {
      // A file that is not a proposal is skipped, never presented as one.
    }
  }
  return entries
}

function reviewFile(directory: string, proposalName: string): string | undefined {
  if (proposalName === "" || proposalName.includes("/") || proposalName.includes("\\")) return undefined
  if (!proposalName.endsWith(".json")) return undefined
  return join(directory, `${proposalName.slice(0, -5)}.review.json`)
}

function readReviewSummary(directory: string, proposalName: string): Json | undefined {
  const path = reviewFile(directory, proposalName)
  if (path === undefined || !existsSync(path)) return undefined
  try {
    const raw: unknown = JSON.parse(readFileSync(path, "utf8"))
    if (typeof raw !== "object" || raw === null || Array.isArray(raw)) return undefined
    const artifact = raw as Record<string, unknown>
    const decision = artifact["decision"]
    if (typeof decision !== "object" || decision === null || Array.isArray(decision)) return undefined
    const record = decision as Record<string, unknown>
    const reviewer = record["reviewer"]
    return {
      decision: record["decision"],
      decidedAt: record["decidedAt"],
      proposalDigest: record["proposalDigest"],
      reviewer:
        typeof reviewer === "object" && reviewer !== null && !Array.isArray(reviewer)
          ? (reviewer as Record<string, unknown>)["id"]
          : undefined,
      approved: artifact["approved"] !== undefined,
    }
  } catch {
    return undefined
  }
}

function huntStatus(lines: readonly string[], exitCode: number): string {
  const verdict = lines.find((line) => /^verdict\s+/.test(line))
  if (verdict !== undefined) return verdict.replace(/^verdict\s+/, "")
  return exitCode === 0 ? "completed" : "failed"
}

function readableProposalName(path: string): string | undefined {
  if (!existsSync(path)) return undefined
  try {
    readProposalDocument(readFileSync(path, "utf8"))
    return path.split(sep).at(-1)
  } catch {
    return undefined
  }
}

function reserveFile(path: string): boolean {
  try {
    const descriptor = openSync(path, "wx", 0o600)
    closeSync(descriptor)
    return true
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "EEXIST") return false
    throw error
  }
}

function unlinkIfExists(path: string): void {
  try {
    unlinkSync(path)
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error
  }
}

function writeJsonAtomic(path: string, value: unknown): void {
  mkdirSync(dirname(path), { recursive: true })
  const temporary = `${path}.${process.pid}.${randomBytes(6).toString("hex")}.tmp`
  writeFileSync(temporary, `${JSON.stringify(value, null, 2)}\n`, { encoding: "utf8", mode: 0o600 })
  renameSync(temporary, path)
}

function requestSignal(
  req: IncomingMessage,
  res: ServerResponse,
): { signal: AbortSignal; cleanup: () => void } {
  const controller = new AbortController()
  const abort = (): void => controller.abort()
  const close = (): void => {
    if (!res.writableEnded) controller.abort()
  }
  req.once("aborted", abort)
  res.once("close", close)
  return {
    signal: controller.signal,
    cleanup: () => {
      req.off("aborted", abort)
      res.off("close", close)
    },
  }
}

function isLoopbackHost(host: string): boolean {
  const normalized = host.trim().toLowerCase().replace(/^\[|\]$/g, "")
  return normalized === "127.0.0.1" || normalized === "localhost" || normalized === "::1"
}

function linesCollector(
  onChange?: () => void,
): { write: (line: string) => void; value: () => string[] } {
  const lines: string[] = []
  return {
    write: (line) => {
      lines.push(redactSecrets(line))
      onChange?.()
    },
    value: () => [...lines],
  }
}

function sendJson(res: ServerResponse, status: number, payload: unknown): void {
  // Long-running commands may legitimately finish after their initiating
  // browser connection has gone away. Their durable artifacts are still
  // written; there is simply no response socket left to receive this payload.
  if (res.headersSent || res.writableEnded || res.destroyed) return
  const body = `${JSON.stringify(payload, null, 2)}\n`
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    "Content-Length": Buffer.byteLength(body),
  })
  res.end(body)
}

function securityHeaders(res: ServerResponse): void {
  res.setHeader("X-Content-Type-Options", "nosniff")
  res.setHeader("Referrer-Policy", "no-referrer")
  res.setHeader("X-Frame-Options", "DENY")
  res.setHeader(
    "Content-Security-Policy",
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'self'",
  )
}

function tokenMatches(provided: string | string[] | undefined, expected: string): boolean {
  const value = Array.isArray(provided) ? provided[0] : provided
  if (value === undefined || expected.trim().length < 16) return false
  const left = Buffer.from(value)
  const right = Buffer.from(expected)
  return left.length === right.length && timingSafeEqual(left, right)
}

async function readJson(req: IncomingMessage): Promise<Json> {
  const chunks: Buffer[] = []
  let size = 0
  for await (const chunk of req) {
    const buffer = Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk))
    size += buffer.length
    if (size > MAX_BODY_BYTES) throw new RequestBodyError("request body exceeds 1 MiB")
    chunks.push(buffer)
  }
  if (chunks.length === 0) return {}
  let parsed: unknown
  try {
    parsed = JSON.parse(Buffer.concat(chunks).toString("utf8"))
  } catch {
    throw new RequestBodyError("request body must be valid JSON")
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    throw new RequestBodyError("request body must be a JSON object")
  }
  return parsed as Json
}

function serveStatic(
  res: ServerResponse,
  pathname: string,
  frontendRoot: string,
  token: string,
): void {
  const relative = pathname === "/" ? "index.html" : pathname.replace(/^\/+/, "")
  const candidate = resolve(frontendRoot, relative)
  if (candidate !== frontendRoot && !candidate.startsWith(`${frontendRoot}${sep}`)) {
    sendJson(res, 404, { ok: false, error: "not found" })
    return
  }
  if (!existsSync(candidate)) {
    sendJson(res, 404, { ok: false, error: "not found" })
    return
  }
  const extension = extname(candidate)
  const contentType = MIME[extension] ?? "application/octet-stream"
  let body = readFileSync(candidate)
  if (relative === "index.html") {
    body = Buffer.from(
      body.toString("utf8").replaceAll("__SPLUNKTH_TOKEN__", token),
      "utf8",
    )
  }
  res.writeHead(200, {
    "Content-Type": contentType,
    "Cache-Control": "no-store",
    "Content-Length": body.length,
  })
  res.end(body)
}
