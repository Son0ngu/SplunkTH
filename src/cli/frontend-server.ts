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
import { randomBytes, timingSafeEqual } from "node:crypto"
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { extname, join, resolve, sep } from "node:path"

import type { HuntPlanner } from "../threat-hunting/autonomy/planner.ts"
import type { KnowledgeProvider } from "../threat-hunting/knowledge/knowledge-provider.ts"
import type { SplunkProvider } from "../threat-hunting/splunk/splunk-provider.ts"
import { FakeKnowledgeProvider } from "../threat-hunting/knowledge/fake-knowledge-provider.ts"
import { readProposalDocument } from "./proposal-document.ts"
import { reviewProposal } from "./review-proposal.ts"
import { readThreatInput, runHunt } from "./hunt-run.ts"
import { BOTSV1_KNOWLEDGE } from "../threat-hunting/knowledge/botsv1-knowledge.ts"
import { StaticKnowledgeProvider } from "../threat-hunting/knowledge/static-knowledge-provider.ts"
import { AdaptiveScriptedPlanner } from "../threat-hunting/autonomy/adaptive-planner.ts"
import { runProgram } from "./program-run.ts"
import { runBaseline } from "./baseline-run.ts"
import { runDataAll, runDataCollect } from "./data-collect.ts"
import { redactSecrets } from "../util/redact.ts"

export interface FrontendDependencies {
  readonly splunk?: SplunkProvider
  readonly knowledge?: KnowledgeProvider
  readonly planner?: HuntPlanner
  readonly now?: () => Date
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
  close(): Promise<void>
}

type Json = Record<string, unknown>

const MAX_BODY_BYTES = 1_048_576
const DEFAULT_PORT = 4718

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
  const clock = options.clock ?? (() => new Date())
  const now = options.dependencies?.now ?? clock
  const token = options.token ?? randomBytes(24).toString("hex")
  const host = options.host ?? "127.0.0.1"
  mkdirSync(proposalsDir, { recursive: true })

  const dependencies = options.dependencies

  const server = createServer((req, res) => {
    void handle(req, res).catch((error: unknown) => {
      sendJson(res, 500, {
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
      await routeApi(req, res, url)
      return
    }

    serveStatic(res, url.pathname, frontendRoot, token)
  }

  async function routeApi(
    req: IncomingMessage,
    res: ServerResponse,
    url: URL,
  ): Promise<void> {
    const path = url.pathname
    const method = req.method ?? "GET"

    if (method === "GET" && path === "/api/status") {
      sendJson(res, 200, { ok: true, data: statusData(env, token) })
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
      const storePath = safeStorePath(url.searchParams.get("store"), programStore, options.projectRoot)
      if (storePath === undefined) {
        sendJson(res, 400, { ok: false, error: "store path must be inside the workspace" })
        return
      }
      const lines = linesCollector()
      const code = await runProgram({
        mode: "report",
        storePath,
        providerId: "fake",
        env,
        write: lines.write,
        dependencies: { now, ...(dependencies?.knowledge === undefined ? {} : { knowledge: dependencies.knowledge }) },
      })
      sendJson(res, 200, { ok: code === 0, exitCode: code, lines: lines.value() })
      return
    }

    if (method === "POST" && path === "/api/program/record") {
      const body = await readJson(req)
      const storePath = safeStorePath(body["store"], programStore, options.projectRoot)
      if (storePath === undefined) {
        sendJson(res, 400, { ok: false, error: "store path must be inside the workspace" })
        return
      }
      const threat = parseThreat(body["threat"])
      if (threat === undefined) {
        sendJson(res, 400, { ok: false, error: "`threat` must be { id, kind, title, text }" })
        return
      }
      const providerId = providerOf(body["providerId"])
      if (providerId === undefined) {
        sendJson(res, 400, { ok: false, error: "`providerId` must be fake or deepseek" })
        return
      }
      const lines = linesCollector()
      const code = await withThreatFile(threat, async (threatPath) => {
        return await runProgram({
          mode: "record",
          storePath,
          threatPath,
          providerId,
          env,
          write: lines.write,
          dependencies: programDependencies(dependencies, now, env, providerId),
        })
      })
      sendJson(res, 200, { ok: code === 0, exitCode: code, lines: lines.value() })
      return
    }

    if (method === "GET" && path === "/api/proposals") {
      sendJson(res, 200, { ok: true, data: listProposals(proposalsDir) })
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
        sendJson(res, 200, { ok: true, data: { name, document } })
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
      const reviewer = typeof body["reviewer"] === "string" ? body["reviewer"].trim() : ""
      const decision = typeof body["decision"] === "string" ? body["decision"].trim() : ""
      if (file === undefined) {
        sendJson(res, 404, { ok: false, error: "no such proposal" })
        return
      }
      if (reviewer === "") {
        sendJson(res, 400, { ok: false, error: "`reviewer` is required; never inferred" })
        return
      }
      if (!["approve", "reject", "needs-work"].includes(decision)) {
        sendJson(res, 400, { ok: false, error: "`decision` must be approve, reject or needs-work" })
        return
      }
      const proposal = readProposalDocument(readFileSync(file, "utf8"))
      const lines = linesCollector()
      const outcome = await reviewProposal({
        proposal,
        prompt: {
          ask: async () => decision,
          close: () => {},
        },
        write: lines.write,
        reviewerId: reviewer,
        now: () => clock().toISOString(),
      })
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
      const providerId = providerOf(body["providerId"])
      if (providerId === undefined) {
        sendJson(res, 400, { ok: false, error: "`providerId` must be fake or deepseek" })
        return
      }
      const justification =
        typeof body["noExclusionsJustification"] === "string" &&
        body["noExclusionsJustification"].trim() !== ""
          ? body["noExclusionsJustification"].trim()
          : undefined

      const lines = linesCollector()
      const proposalName = `${safeId(threat.id)}.json`
      const proposalPath = uniqueProposalPath(proposalsDir, proposalName)
      const code = await withThreatFile(threat, async (threatPath) => {
        return await runHunt({
          threatPath,
          proposalPath,
          providerId,
          env,
          ...(justification === undefined
            ? {}
            : { noExclusionsJustification: justification }),
          write: lines.write,
          dependencies: huntDependencies(dependencies, now, env, providerId),
        })
      })
      sendJson(res, 200, {
        ok: code === 0,
        exitCode: code,
        lines: lines.value(),
        data: {
          proposal: existsSync(proposalPath) ? proposalPath.split(sep).at(-1) : undefined,
          proposalPath: existsSync(proposalPath) ? proposalPath : undefined,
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
  return {
    server,
    token,
    url: `http://${host}:${port}/`,
    close: async () => {
      await new Promise<void>((resolveClose, rejectClose) => {
        server.close((error) => (error === undefined ? resolveClose() : rejectClose(error)))
      })
    },
  }
}

// ── helpers ─────────────────────────────────────────────────────────────────

function statusData(
  env: Readonly<Record<string, string | undefined>>,
  token: string,
): Json {
  const endpoint = env["SPLUNK_MCP_ENDPOINT"]?.trim()
  return {
    environment: endpoint === undefined || endpoint === "" ? "synthetic" : "live",
    evidence: endpoint === undefined || endpoint === "" ? "SYNTHETIC (no live endpoint configured)" : "live MCP",
    indexes: env["SPLUNK_MCP_INDEXES"]?.split(",").map((entry) => entry.trim()).filter((entry) => entry !== "") ?? [],
    tokenPresent: token.length > 0,
    version: "0.6.0",
    features: ["hunts", "proposals", "program", "baseline", "data"],
  }
}

function isLive(env: Readonly<Record<string, string | undefined>>): boolean {
  const endpoint = env["SPLUNK_MCP_ENDPOINT"]?.trim()
  return endpoint !== undefined && endpoint !== ""
}

/**
 * The knowledge plane for the estate this server is pointed at.
 *
 * The BOTSv1 pack is a LAB pack, selected only when the live allowlist names
 * `botsv1`. Any other live estate has no reviewed pack, so the synthetic fixture
 * is used and its label says so; inventing a layout would be worse.
 */
function knowledgeFor(env: Readonly<Record<string, string | undefined>>): KnowledgeProvider {
  const indexes = (env["SPLUNK_MCP_INDEXES"] ?? "")
    .split(",")
    .map((entry) => entry.trim())
    .filter((entry) => entry !== "")
  if (isLive(env) && indexes.includes("botsv1")) {
    return new StaticKnowledgeProvider(BOTSV1_KNOWLEDGE)
  }
  return new FakeKnowledgeProvider()
}

function huntDependencies(
  dependencies: FrontendDependencies | undefined,
  now: () => Date,
  env: Readonly<Record<string, string | undefined>>,
  providerId: "fake" | "deepseek",
): {
  splunk?: SplunkProvider
  knowledge?: KnowledgeProvider
  planner?: HuntPlanner
  now: () => Date
} {
  return {
    ...(dependencies?.splunk === undefined ? {} : { splunk: dependencies.splunk }),
    knowledge: dependencies?.knowledge ?? knowledgeFor(env),
    ...(dependencies?.planner === undefined
      ? isLive(env) && providerId === "fake"
        ? { planner: new AdaptiveScriptedPlanner() }
        : {}
      : { planner: dependencies.planner }),
    now: dependencies?.now ?? now,
  }
}

function programDependencies(
  dependencies: FrontendDependencies | undefined,
  now: () => Date,
  env: Readonly<Record<string, string | undefined>>,
  providerId: "fake" | "deepseek",
): {
  splunk?: SplunkProvider
  knowledge?: KnowledgeProvider
  planner?: HuntPlanner
  now: () => Date
} {
  return {
    ...(dependencies?.splunk === undefined ? {} : { splunk: dependencies.splunk }),
    knowledge: dependencies?.knowledge ?? knowledgeFor(env),
    ...(dependencies?.planner === undefined
      ? isLive(env) && providerId === "fake"
        ? { planner: new AdaptiveScriptedPlanner() }
        : {}
      : { planner: dependencies.planner }),
    now: dependencies?.now ?? now,
  }
}

function parseThreat(value: unknown): { id: string; kind: string; title: string; text: string } | undefined {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return undefined
  const record = value as Record<string, unknown>
  try {
    const threat = readThreatInput(JSON.stringify(record), "request")
    return { id: threat.id, kind: threat.kind, title: threat.title, text: threat.text }
  } catch {
    return undefined
  }
}

function providerOf(value: unknown): "fake" | "deepseek" | undefined {
  if (value === undefined) return "fake"
  return value === "fake" || value === "deepseek" ? value : undefined
}

async function withThreatFile<T>(
  threat: { id: string; kind: string; title: string; text: string },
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

function uniqueProposalPath(directory: string, name: string): string {
  const base = name.endsWith(".json") ? name.slice(0, -5) : name
  let candidate = join(directory, `${base}.json`)
  let counter = 2
  while (existsSync(candidate)) {
    candidate = join(directory, `${base}-${counter}.json`)
    counter += 1
  }
  return candidate
}

function safeStorePath(
  requested: unknown,
  fallback: string,
  projectRoot: string,
): string | undefined {
  if (requested === undefined || requested === null || requested === "") return fallback
  if (typeof requested !== "string") return undefined
  const resolved = resolve(projectRoot, requested)
  const root = resolve(projectRoot)
  return resolved === root || resolved.startsWith(`${root}${sep}`) ? resolved : undefined
}

function proposalFile(directory: string, name: string): string | undefined {
  if (name === "" || name.includes("/") || name.includes("\\")) return undefined
  if (!name.endsWith(".json")) return undefined
  const file = resolve(directory, name)
  return file.startsWith(`${resolve(directory)}${sep}`) ? file : undefined
}

function listProposals(directory: string): Json[] {
  const entries: Json[] = []
  for (const name of readdirSync(directory).filter((entry) => entry.endsWith(".json")).slice(0, 100)) {
    try {
      const document = readProposalDocument(readFileSync(join(directory, name), "utf8"))
      entries.push({
        name,
        status: document.status,
        candidateId: document.candidateId,
        createdAt: document.createdAt,
      })
    } catch {
      // A file that is not a proposal is skipped, never presented as one.
    }
  }
  return entries
}

function linesCollector(): { write: (line: string) => void; value: () => string[] } {
  const lines: string[] = []
  return {
    write: (line) => {
      lines.push(redactSecrets(line))
    },
    value: () => [...lines],
  }
}

function sendJson(res: ServerResponse, status: number, payload: unknown): void {
  if (res.headersSent) return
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
  if (value === undefined) return false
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
    if (size > MAX_BODY_BYTES) throw new Error("request body exceeds 1 MiB")
    chunks.push(buffer)
  }
  if (chunks.length === 0) return {}
  const parsed: unknown = JSON.parse(Buffer.concat(chunks).toString("utf8"))
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    throw new Error("request body must be a JSON object")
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
