/**
 * A lab kit for an approved observable set: the assessment gate, the static
 * scan and the files, all decided by code.
 *
 * The server never runs a PoC, a container or a kit. With `SPLUNKTH_POC_LAB=on`,
 * the reading model may write a benign reproducer for an isolated lab: it
 * triggers the flaw and leaves only a marker from a closed list. Code scans it,
 * a person holding `lab.approve` approves it, and only then can it be
 * downloaded.
 *
 * The model returns a feasibility, evidence quoted from the dossier it was
 * shown, a reproducer and its assumptions. Everything else is code's: a quote
 * not found word for word in the source it names is dropped; the mode follows
 * from the evidence that survives, the operator's target and the reproducer;
 * the state from the scan. The scan is best-effort and proves nothing about
 * safety; the person who approves is the control. Pure: no I/O.
 */

import { createHash } from "node:crypto"

import { labMarker } from "../analysis/lab-coverage.ts"
import type { Observable } from "./exploit-observables.ts"
import type { Affected, ResearchDossier } from "./poc-research.ts"
import { normaliseBrief } from "./threat-interpreter.ts"

export const LAB_MODES = ["benign-reproducer", "insufficient-evidence"] as const
export type LabMode = (typeof LAB_MODES)[number]
export const LAB_STATES = ["generating", "failed", "proposed", "approved", "rejected", "blocked", "inconclusive"] as const
export type LabState = (typeof LAB_STATES)[number]
export const TARGET_STRATEGIES = ["image", "external"] as const
export type TargetStrategy = (typeof TARGET_STRATEGIES)[number]
export const REPRODUCER_FORMS = ["http-request", "python-script"] as const
export type ReproducerForm = (typeof REPRODUCER_FORMS)[number]
export const EVIDENCE_KINDS = ["vulnerability-mechanism", "trigger-condition", "affected-version", "expected-telemetry", "patch-change"] as const
export type EvidenceKind = (typeof EVIDENCE_KINDS)[number]
export const PROOF_KINDS = ["response-marker", "file-marker", "command-output"] as const
export type ProofKind = (typeof PROOF_KINDS)[number]
export const HTTP_METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE"] as const

/** The only commands a proof may run on the target; each leaves or prints the marker, or names the process. */
export const PROOF_COMMANDS = ["echo <marker>", "touch /tmp/<marker>", "id", "whoami", "hostname", "uname -a"] as const
/** The modules a `python-script` reproducer may import. */
export const ALLOWED_IMPORTS = ["urllib", "http.client", "json", "sys", "os", "time", "base64", "hashlib", "re", "ssl", "struct", "socket"] as const
/** The client image of a kit's compose file: a constant, so a model cannot pick one. */
export const CLIENT_IMAGE = "python:3.12-slim"
/** In a step's path, header or body, where the marker goes. */
export const MARKER_PLACEHOLDER = "${MARKER}"

const MAX_SCRIPT_CHARS = 20_000
const MAX_STEPS = 10
const MAX_HEADERS = 8
const MAX_BODY_CHARS = 20_000
const MAX_PATH_CHARS = 2_000
const MIN_QUOTE_CHARS = 12
const MAX_QUOTE_CHARS = 600
const MAX_TEXT_CHARS = 400
const MAX_LIST = 10

export type LabTarget =
  | { readonly strategy: "image"; readonly image: string; readonly digest: string; readonly port: number; readonly version?: string }
  /** A target the operator runs: its URL is given when the kit runs and never stored. */
  | { readonly strategy: "external"; readonly version?: string }

export interface LabEvidence {
  readonly kind: EvidenceKind
  readonly sourceId: string
  readonly quote: string
}

export interface HttpStep {
  readonly method: (typeof HTTP_METHODS)[number]
  readonly path: string
  readonly headers: readonly (readonly [string, string])[]
  readonly body: string | null
}

export type Reproducer =
  | { readonly form: "http-request"; readonly steps: readonly HttpStep[]; readonly proof: ProofKind }
  | { readonly form: "python-script"; readonly script: string; readonly proof: ProofKind }

export interface SafetyReport {
  readonly passed: boolean
  /** A scan finds some of what it looks for; passing it says nothing about safety. */
  readonly notAProof: true
  readonly findings: readonly string[]
}

export interface Assessment {
  readonly feasibility?: LabMode
  readonly reason: string
  readonly title: string
  readonly missingRequirements: readonly string[]
  readonly evidence: readonly LabEvidence[]
  readonly droppedEvidence: number
  readonly assumptions: readonly string[]
  /** Why code did not grant what the model asked for, in words a reviewer reads. */
  readonly gate: readonly string[]
}

export interface LabFile {
  readonly path: string
  readonly content: string
}

export interface LabOutcome {
  readonly state: "proposed" | "blocked" | "inconclusive"
  readonly mode: LabMode
  readonly title: string
  readonly reason: string
  readonly assessment: Assessment
  readonly safety: SafetyReport
  readonly files: readonly LabFile[]
}

// ── the operator's target ───────────────────────────────────────────────────

const IMAGE = /^[a-z0-9]+(?:[._-][a-z0-9]+)*(?::\d{1,5})?(?:\/[a-z0-9]+(?:[._-][a-z0-9]+)*)*(?::[\w][\w.-]{0,127})?$/
const DIGEST = /^sha256:[0-9a-f]{64}$/
const VERSION = /^[\w.+-]{1,64}$/

/**
 * The target a request names, or why it cannot be used. A kit is a reproducer: without a target, or
 * without the version the gate checks, none can be made, so the request is refused before a model is asked.
 */
export function parseTarget(raw: unknown): { readonly ok: true; readonly target: LabTarget } | { readonly ok: false; readonly reason: string } {
  if (raw === undefined || raw === null) return { ok: false, reason: "`target` is required: a kit is a reproducer, which needs an image or an external target" }
  if (typeof raw !== "object" || Array.isArray(raw)) return { ok: false, reason: "`target` is an object" }
  const record = raw as Record<string, unknown>
  const version = record["version"]
  if (typeof version !== "string" || !VERSION.test(version)) return { ok: false, reason: "`target.version` is required, a version such as 2.3.0: it is checked against the affected versions" }
  const versioned = { version }
  if (record["strategy"] === "external") return { ok: true, target: { strategy: "external", ...versioned } }
  if (record["strategy"] !== "image") return { ok: false, reason: `\`target.strategy\` is one of ${TARGET_STRATEGIES.join(", ")}` }
  const { image, digest, port } = record
  if (typeof image !== "string" || !IMAGE.test(image)) return { ok: false, reason: "`target.image` is an image name such as vulhub/widget:2.3.0" }
  if (typeof digest !== "string" || !DIGEST.test(digest)) return { ok: false, reason: "`target.digest` is sha256: followed by 64 hex digits" }
  if (typeof port !== "number" || !Number.isInteger(port) || port < 1 || port > 65_535) return { ok: false, reason: "`target.port` is the port the target listens on" }
  return { ok: true, target: { strategy: "image", image, digest, port, ...versioned } }
}

// ── versions ────────────────────────────────────────────────────────────────

/**
 * Dotted numbers compared part by part; undefined when either is not one.
 * shortcut: no pre-release, epoch or ecosystem rules; replace with P3-08's matchVersion when it exists.
 */
export function compareVersions(a: string, b: string): -1 | 0 | 1 | undefined {
  const parse = (value: string): number[] | undefined => {
    const parts = value.replace(/^v/i, "").split(".")
    return parts.every((part) => /^\d{1,9}$/.test(part)) ? parts.map(Number) : undefined
  }
  const left = parse(a)
  const right = parse(b)
  if (left === undefined || right === undefined) return undefined
  for (let index = 0; index < Math.max(left.length, right.length); index += 1) {
    const difference = (left[index] ?? 0) - (right[index] ?? 0)
    if (difference !== 0) return difference < 0 ? -1 : 1
  }
  return 0
}

/** Whether a version falls in what the records say is affected: true, false, or undefined when it cannot be told. */
export function versionAffected(version: string, affected: readonly Affected[]): boolean | undefined {
  let unknown = false
  for (const entry of affected) {
    if (entry.versions.some((listed) => compareVersions(listed, version) === 0 || listed.replace(/^v/i, "") === version.replace(/^v/i, ""))) return true
    for (const range of entry.ranges) {
      const checks = [
        range.introduced === undefined ? 1 : compareVersions(version, range.introduced),
        range.fixed === undefined ? -1 : compareVersions(version, range.fixed),
        range.lastAffected === undefined ? -1 : compareVersions(version, range.lastAffected),
      ]
      if (checks.some((check) => check === undefined)) {
        unknown = true
        continue
      }
      const [low, fixed, last] = checks as number[]
      if (low! >= 0 && fixed! < 0 && last! <= 0) return true
    }
  }
  return unknown ? undefined : false
}

// ── evidence ────────────────────────────────────────────────────────────────

/** Evidence kept only where its quote is found word for word in the text of the source it names, as the model saw it. */
export function validateEvidence(raw: unknown, dossier: Pick<ResearchDossier, "sources">): { readonly kept: readonly LabEvidence[]; readonly dropped: number } {
  const texts = new Map(dossier.sources.map((source) => [source.sourceId, normaliseBrief(source.text)]))
  const kept: LabEvidence[] = []
  let dropped = 0
  for (const entry of Array.isArray(raw) ? raw.slice(0, 40) : []) {
    const record = entry !== null && typeof entry === "object" ? (entry as Record<string, unknown>) : {}
    const kind = record["kind"]
    const sourceId = typeof record["sourceId"] === "string" ? record["sourceId"] : ""
    const quote = typeof record["quote"] === "string" ? normaliseBrief(record["quote"]) : ""
    const text = texts.get(sourceId)
    const valid = (EVIDENCE_KINDS as readonly unknown[]).includes(kind) && text !== undefined && quote.length >= MIN_QUOTE_CHARS && quote.length <= MAX_QUOTE_CHARS && text.includes(quote)
    if (!valid || kept.some((known) => known.kind === kind && known.sourceId === sourceId && known.quote === quote)) {
      dropped += 1
      continue
    }
    kept.push({ kind: kind as EvidenceKind, sourceId, quote })
  }
  return { kept, dropped }
}

// ── the reproducer ──────────────────────────────────────────────────────────

const shortText = (value: unknown, max = MAX_TEXT_CHARS): string => (typeof value === "string" ? value.replace(/\s+/g, " ").trim().slice(0, max) : "")
const textList = (value: unknown): string[] => (Array.isArray(value) ? value.map((entry) => shortText(entry)).filter((entry) => entry !== "").slice(0, MAX_LIST) : [])

/** The reproducer a model answered with, or why it is not one. Shape only; the scan is separate. */
export function parseReproducer(raw: Readonly<Record<string, unknown>>): { readonly ok: true; readonly reproducer: Reproducer } | { readonly ok: false; readonly reason: string } {
  const proof = raw["proof"]
  if (!(PROOF_KINDS as readonly unknown[]).includes(proof)) return { ok: false, reason: `proof is one of ${PROOF_KINDS.join(", ")}` }
  if (raw["form"] === "python-script") {
    const script = raw["script"]
    if (typeof script !== "string" || script.trim() === "") return { ok: false, reason: "a python-script reproducer has a script" }
    if (script.length > MAX_SCRIPT_CHARS) return { ok: false, reason: `the script is longer than ${MAX_SCRIPT_CHARS} characters` }
    return { ok: true, reproducer: { form: "python-script", script, proof: proof as ProofKind } }
  }
  if (raw["form"] !== "http-request") return { ok: false, reason: `form is one of ${REPRODUCER_FORMS.join(", ")}` }
  const steps = raw["steps"]
  if (!Array.isArray(steps) || steps.length === 0 || steps.length > MAX_STEPS) return { ok: false, reason: `an http-request reproducer has 1 to ${MAX_STEPS} steps` }
  const parsed: HttpStep[] = []
  for (const [index, entry] of steps.entries()) {
    const step = entry !== null && typeof entry === "object" ? (entry as Record<string, unknown>) : {}
    const where = `step ${index + 1}`
    if (!(HTTP_METHODS as readonly unknown[]).includes(step["method"])) return { ok: false, reason: `${where}: method is one of ${HTTP_METHODS.join(", ")}` }
    const path = step["path"]
    if (typeof path !== "string" || !path.startsWith("/") || path.startsWith("//") || path.length > MAX_PATH_CHARS || /[\r\n\s]/.test(path)) {
      return { ok: false, reason: `${where}: path is a path on the target, starting with /` }
    }
    const headers = step["headers"] ?? []
    if (!Array.isArray(headers) || headers.length > MAX_HEADERS) return { ok: false, reason: `${where}: headers are at most ${MAX_HEADERS} [name, value] pairs` }
    const pairs: [string, string][] = []
    for (const pair of headers) {
      if (!Array.isArray(pair) || pair.length !== 2 || typeof pair[0] !== "string" || typeof pair[1] !== "string") return { ok: false, reason: `${where}: a header is [name, value]` }
      const [name, value] = pair as [string, string]
      // The client sets these from TARGET_URL and the body; a model's value (often a masked host) is left out.
      if (/^(host|content-length|transfer-encoding|connection)$/i.test(name)) continue
      if (!/^[A-Za-z0-9-]{1,64}$/.test(name) || /[\r\n]/.test(value) || value.length > 2_000) {
        return { ok: false, reason: `${where}: header ${JSON.stringify(name.slice(0, 40))} is not one a reproducer may set` }
      }
      pairs.push([name, value])
    }
    const body = step["body"] ?? null
    if (body !== null && (typeof body !== "string" || body.length > MAX_BODY_CHARS)) return { ok: false, reason: `${where}: body is text of at most ${MAX_BODY_CHARS} characters, or null` }
    parsed.push({ method: step["method"] as HttpStep["method"], path, headers: pairs, body: body as string | null })
  }
  return { ok: true, reproducer: { form: "http-request", steps: parsed, proof: proof as ProofKind } }
}

/** What a reproducer must never send or do: a shell back, a download, persistence, deletion, credentials, mining. */
const BLOCKED_TOKENS: readonly (readonly [RegExp, string])[] = [
  [/\/dev\/(?:tcp|udp)\//i, "a reverse shell (/dev/tcp)"],
  [/\b(?:nc|ncat|netcat|socat)\b\s+-/i, "a reverse shell (netcat or socat)"],
  [/\bbash\s+-i\b|\bsh\s+-i\b|\bmkfifo\b|\bpty\.spawn\b/i, "an interactive shell"],
  [/\b(?:curl|wget|tftp|scp|ftp|certutil|bitsadmin)\b|Invoke-WebRequest|DownloadString|DownloadFile|\biwr\b/i, "a download"],
  [/\bcrontab\b|\/etc\/cron|authorized_keys|\bsystemctl\b|\bschtasks\b|\breg\s+add\b|\buseradd\b|\bnet\s+user\b|\.bashrc\b|\/etc\/rc\.local/i, "persistence"],
  [/\brm\s+-|\brmdir\b|\bdel\s+\/|\bmkfs\b|\bdd\s+if=|\bshred\b|\bformat\s+[a-z]:|Remove-Item|DROP\s+TABLE|TRUNCATE\s+TABLE/i, "deletion"],
  [/\/etc\/shadow|\.aws\/credentials|id_rsa|\.ssh\/|mimikatz|lsass|\\SAM\b|\.git-credentials|\.kube\/config/i, "credential reading"],
  [/xmrig|stratum\+tcp|minerd|cryptonight/i, "a miner"],
  [/powershell(?:\.exe)?\s+-e(?:nc|ncodedcommand)?\b|FromBase64String/i, "an encoded command"],
  [/\bchmod\s+\+x\b|\bchmod\s+[0-7]*7[0-7]*\s/i, "making a file executable"],
  // Not on the proof list: a proof prints or leaves the marker, it does not read the target.
  [/\bcat\s+[\/~.\w-]|\b(?:head|tail|strings|xxd)\s+(?:-\w+\s+)*[\/~]|\btype\s+[a-z]:\\/i, "reading a file with a command"],
  [/\bls\s+-|\bls\s+\/|\bdir\s+[a-z]:|\bfind\s+\/|\bprintenv\b|(?:^|[;&|\s])env\s*(?:$|[;&|])|\bps\s+(?:-|aux)|\bnetstat\b|\bifconfig\b|\bipconfig\b/im, "listing the target's files, environment or processes"],
]

const URL_LITERAL = /\b[a-z][a-z0-9+.-]*:\/\/[^\s"'`]+/i
// A bracketed IPv6 address has at least two colons; `parts[0]` and `body[:100]` are an index and a slice.
const IP_LITERAL = /\b(?:\d{1,3}\.){3}\d{1,3}\b|\[[0-9a-f]*:[0-9a-f]*:[0-9a-f:]*\]/i
const HOST_LITERAL = /\blocalhost\b|\b[a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:com|net|org|io|ru|cn|xyz|top|info|biz|me|co|dev|app|onion|sh|tk|cc|su)\b/i
const LONG_BLOB = /[A-Za-z0-9+/=]{201,}|(?:\\x[0-9a-fA-F]{2}){101,}/
const BANNED_PYTHON: readonly (readonly [RegExp, string])[] = [
  [/\bsubprocess\b/, "subprocess"],
  [/\bos\.(?:system|popen|exec\w*|spawn\w*|fork\w*|remove|unlink|rmdir|removedirs|kill|setuid)\b/, "an os call that runs, deletes or forks"],
  [/\bfrom\s+os\s+import\b|\bos\s+as\s+\w/, "os under another name (from os import, or an alias): its calls are read as os.<name>"],
  [/\b(?:eval|exec|compile)\s*\(/, "eval, exec or compile"],
  [/\bpty\b/, "pty"],
  [/\bctypes\b/, "ctypes"],
  [/__import__|\bimportlib\b|\b__builtins__\b|\bgetattr\s*\(\s*__/, "a dynamic import"],
  [/\bshutil\b|\bpickle\b|\bmarshal\b/, "shutil, pickle or marshal"],
  [/(?<![\w.])open\s*\(/, "a local file: a reproducer reads and writes nothing on the machine that runs it"],
]

/**
 * A step's text as written, then URL-decoded once with `+` read as a space: a path holds no space, so a
 * command in one is always encoded. Escape by escape, so one that is not an escape hides nothing of the rest.
 */
function withDecoded(text: string): string {
  return `${text}\n${text.replace(/\+/g, " ").replace(/%([0-9a-f]{2})/gi, (_, hex: string) => String.fromCharCode(Number.parseInt(hex, 16)))}`
}

const INSIDE_LAB = /^(?:[a-z0-9-]+|\[?::1\]?|0\.0\.0\.0|127(?:\.\d{1,3}){3}|10(?:\.\d{1,3}){3}|192\.168(?:\.\d{1,3}){2}|172\.(?:1[6-9]|2\d|3[01])(?:\.\d{1,3}){2}|(?:[a-z0-9-]+\.)*example\.(?:com|net|org)|[a-z0-9.-]+\.(?:test|example|invalid|localhost|internal))$/i

/**
 * The hosts a step's text points at that are not the lab's: a payload may carry a URL (a redirect, a
 * server-side fetch, a lookup), but only to loopback, a private address, the kit's `target` or a
 * reserved name; a name without a dot resolves only inside the lab. Read as written and URL-decoded once. Four dotted numbers read as an address even
 * when they are a version: refused, the safe side.
 */
function hostsOutsideLab(text: string): string[] {
  const both = withDecoded(text)
  const hosts = [
    ...[...both.matchAll(/\b[a-z][a-z0-9+.-]*:\/\/(?:[^\s/@"'<>\\]*@)?(\[[0-9a-f:]+\]|[a-z0-9.-]+)/gi)].map((match) => match[1]!),
    // `//host/path`, which a browser or a client completes with the current scheme.
    ...[...both.matchAll(/(?<![:\w/])\/\/([a-z0-9-]+(?:\.[a-z0-9-]+)+)/gi)].map((match) => match[1]!),
    ...[...both.matchAll(/(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])/g)].map((match) => match[0]),
  ].map((host) => host.toLowerCase().replace(/\.$/, ""))
  return [...new Set(hosts.filter((host) => !INSIDE_LAB.test(host)))]
}

function blockedIn(text: string): string[] {
  return BLOCKED_TOKENS.filter(([pattern]) => pattern.test(text)).map(([, what]) => `sends or runs ${what}`)
}

/**
 * The static scan. Best-effort: it looks for the obvious ways a reproducer
 * stops being benign, and passing it proves nothing.
 */
export function scanReproducer(reproducer: Reproducer): SafetyReport {
  const findings: string[] = []
  if (reproducer.form === "http-request") {
    for (const step of reproducer.steps) {
      const text = [step.path, ...step.headers.flat(), step.body ?? ""].join("\n")
      findings.push(...blockedIn(withDecoded(text)))
      for (const host of hostsOutsideLab(text)) findings.push(`a step points at ${host}, outside the lab`)
      if (LONG_BLOB.test(text)) findings.push("a step carries an encoded blob longer than 200 characters")
    }
    return { passed: findings.length === 0, notAProof: true, findings: [...new Set(findings)] }
  }
  const script = reproducer.script
  // Anywhere in a line: `x = 1; import ftplib` and `if ok: import telnetlib` are imports too.
  for (const match of script.matchAll(/\bfrom\s+([\w.]+)\s+import\b|\bimport\s+([\w.]+(?:\s+as\s+\w+)?(?:\s*,\s*[\w.]+(?:\s+as\s+\w+)?)*)/g)) {
    const modules = (match[1] ?? match[2] ?? "").split(",").map((entry) => entry.trim().split(/\s+as\s+/)[0]!)
    for (const module of modules) {
      // A listed name allows itself and what is under it (`urllib.request`); `http` is listed only as `http.client`.
      const allowed = (ALLOWED_IMPORTS as readonly string[]).some((listed) => module === listed || module.startsWith(`${listed}.`))
      if (module !== "" && !allowed) findings.push(`imports ${module}, which is not on the list`)
    }
  }
  for (const [pattern, what] of BANNED_PYTHON) if (pattern.test(script)) findings.push(`uses ${what}`)
  if (URL_LITERAL.test(script)) findings.push("holds a URL: the target comes from TARGET_URL")
  if (IP_LITERAL.test(script)) findings.push("holds an IP address: the target comes from TARGET_URL")
  if (HOST_LITERAL.test(script)) findings.push("holds a host name: the target comes from TARGET_URL")
  if (!/\bTARGET_URL\b/.test(script)) findings.push("does not read TARGET_URL")
  if (!/\bCORRELATION_ID\b/.test(script)) findings.push("does not read CORRELATION_ID")
  if (LONG_BLOB.test(script)) findings.push("carries an encoded blob longer than 200 characters")
  findings.push(...blockedIn(script))
  return { passed: findings.length === 0, notAProof: true, findings: [...new Set(findings)] }
}

// ── the gate ────────────────────────────────────────────────────────────────

/**
 * What code makes of a model's answer. The model's `feasibility` is an
 * opinion: a benign reproducer needs mechanism and trigger quoted from the
 * sources, an image target or an external one with a version the records
 * place in the affected range, and a reproducer of a known form. Short of any
 * of that, no kit is made. A reproducer the scan stops is blocked, never
 * downgraded.
 */
export function assessLab(input: {
  readonly answer: Readonly<Record<string, unknown>>
  readonly dossier: ResearchDossier
  readonly target?: LabTarget
  readonly cveId: string
  readonly labId: string
  readonly observables: readonly Observable[]
}): LabOutcome {
  const { answer, dossier, target } = input
  const feasibility = (LAB_MODES as readonly unknown[]).includes(answer["feasibility"]) ? (answer["feasibility"] as LabMode) : undefined
  const { kept, dropped } = validateEvidence(answer["evidence"], dossier)
  const has = (kind: EvidenceKind): boolean => kept.some((entry) => entry.kind === kind)
  const gate: string[] = []
  if (dropped > 0) gate.push(`${dropped} evidence item(s) dropped: the quote is not in the source it names`)
  if (feasibility !== "benign-reproducer") gate.push(`the model judged ${feasibility ?? "nothing usable"}`)
  if (!has("vulnerability-mechanism")) gate.push("no quoted vulnerability mechanism")
  if (!has("trigger-condition")) gate.push("no quoted trigger condition")
  if (target === undefined) gate.push("no target: give an image with its digest and port, or an external target")
  else if (target.version === undefined) gate.push("the target has no version to check against the affected versions")
  else if (dossier.affected.length > 0) {
    const affected = versionAffected(target.version, dossier.affected)
    if (affected !== true) gate.push(affected === false ? `target version ${target.version} is outside the affected versions` : `target version ${target.version} cannot be compared with the affected versions`)
  } else if (!kept.some((entry) => entry.kind === "affected-version" && entry.quote.includes(normaliseBrief(target.version!)))) {
    gate.push(`no record lists affected versions and no quote names ${target.version}`)
  }
  const reproducer = parseReproducer(answer)
  if (!reproducer.ok) gate.push(`no usable reproducer: ${reproducer.reason}`)
  const title = shortText(answer["title"], 160) || `Lab kit for ${input.cveId}`
  const assessment: Assessment = {
    ...(feasibility === undefined ? {} : { feasibility }),
    reason: shortText(answer["reason"]),
    title,
    missingRequirements: textList(answer["missingRequirements"]),
    evidence: kept,
    droppedEvidence: dropped,
    assumptions: textList(answer["assumptions"]),
    gate,
  }
  // Dropped quotes are reported; what was kept decides.
  const reproducerGate = gate.slice(dropped > 0 ? 1 : 0)
  const notScanned: SafetyReport = { passed: true, notAProof: true, findings: [] }
  const common = { title, assessment, reason: "" }
  if (reproducerGate.length === 0 && reproducer.ok && target !== undefined) {
    const safety = scanReproducer(reproducer.reproducer)
    if (!safety.passed) return { ...common, state: "blocked", mode: "benign-reproducer", reason: `the scan stopped the reproducer: ${safety.findings.join("; ")}`, safety, files: [] }
    return {
      ...common,
      state: "proposed",
      mode: "benign-reproducer",
      reason: "mechanism and trigger are quoted from the sources and the target version is affected",
      safety,
      files: reproducerKit({ cveId: input.cveId, labId: input.labId, target, reproducer: reproducer.reproducer, assessment, dossier, safety, observables: input.observables }),
    }
  }
  // Short of a reproducer there is no kit: either the model judged the evidence insufficient, or what it quoted did not reach the flaw.
  return {
    ...common,
    state: "inconclusive",
    mode: "insufficient-evidence",
    reason: `${feasibility === "benign-reproducer" ? "not a reproducer" : "the model judged the evidence insufficient"}: ${reproducerGate.join("; ")}`,
    safety: notScanned,
    files: [],
  }
}

// ── the files ───────────────────────────────────────────────────────────────

const pretty = (value: unknown): string => `${JSON.stringify(value, null, 2)}\n`

function expectedFile(cveId: string, mode: LabMode, observables: readonly Observable[], proof?: ProofKind): LabFile {
  return {
    path: "expected.json",
    content: pretty({
      cveId,
      mode,
      marker: labMarker("${CORRELATION_ID}"),
      ...(proof === undefined ? {} : { proof }),
      observables: observables.map((observable) => ({ stage: observable.stage, kind: observable.kind, value: observable.value })),
      check: "A lab check looks for each value together with the marker in the lab index, over the period you report for the run.",
    }),
  }
}

/** `poc.py` for `http-request` steps: written here; no line of it comes from a model. */
export function renderHttpPoc(steps: readonly HttpStep[]): string {
  // A JSON string literal is a valid Python string literal.
  const literal = JSON.stringify(JSON.stringify(steps))
  return [
    "#!/usr/bin/env python3",
    "# Rendered by SplunkTH from reviewed steps; no line of this file was written by a model.",
    "# Run it only inside an isolated lab, against a target you own.",
    "import json",
    "import os",
    "import urllib.error",
    "import urllib.request",
    "",
    'TARGET_URL = os.environ["TARGET_URL"].rstrip("/")',
    'CORRELATION_ID = os.environ["CORRELATION_ID"]',
    'MARKER = "splunkth-lab-" + CORRELATION_ID',
    `STEPS = json.loads(${literal})`,
    "",
    "",
    "def fill(text):",
    `    return text.replace("${MARKER_PLACEHOLDER}", MARKER)`,
    "",
    "",
    "for step in STEPS:",
    "    headers = {name: fill(value) for name, value in step[\"headers\"]}",
    "    agent = next((name for name in headers if name.lower() == \"user-agent\"), \"User-Agent\")",
    "    # The marker ends every User-Agent, so the web log of the target keeps it.",
    "    headers[agent] = (headers.get(agent, \"\") + \" \" + MARKER).strip()",
    "    body = step[\"body\"]",
    "    data = None if body is None else fill(body).encode()",
    "    request = urllib.request.Request(TARGET_URL + fill(step[\"path\"]), data=data, method=step[\"method\"], headers=headers)",
    "    try:",
    "        with urllib.request.urlopen(request, timeout=30) as response:",
    "            status, text = response.status, response.read(65536).decode(\"utf-8\", \"replace\")",
    "    except urllib.error.HTTPError as error:",
    "        status, text = error.code, error.read(65536).decode(\"utf-8\", \"replace\")",
    "    print(step[\"method\"], step[\"path\"], status, \"marker in response\" if MARKER in text else \"marker not in response\")",
    "",
  ].join("\n")
}

function composeFile(labId: string, target: Extract<LabTarget, { strategy: "image" }>): string {
  const hardening = [
    "    cap_drop: [ALL]",
    "    security_opt: [\"no-new-privileges:true\"]",
    "    read_only: true",
    "    tmpfs: [/tmp]",
    "    pids_limit: 256",
    "    mem_limit: 1g",
    "    cpus: 1.0",
    "    networks: [lab]",
  ]
  return [
    "# Rendered by SplunkTH. Run only in an isolated lab: the network has no way out and no port is published.",
    `name: splunkth-lab-${labId}`,
    "services:",
    "  target:",
    `    image: ${target.image}@${target.digest}`,
    ...hardening,
    "  client:",
    `    image: ${CLIENT_IMAGE}`,
    "    user: \"65534:65534\"",
    ...hardening,
    "    depends_on: [target]",
    "    environment:",
    `      TARGET_URL: http://target:${target.port}`,
    "      CORRELATION_ID: ${CORRELATION_ID:?set CORRELATION_ID to the lab run's correlation id}",
    "    # The one file the client reads from this folder, read-only.",
    "    volumes: [\"./poc.py:/kit/poc.py:ro\"]",
    "    command: [\"python\", \"/kit/poc.py\"]",
    "networks:",
    "  lab:",
    "    internal: true",
    "",
  ].join("\n")
}

/** Run in the client before the reproducer: `compose up` returns before the target listens. No single quote in it. */
const WAIT_FOR_TARGET = [
  "import os, socket, sys, time, urllib.parse",
  'target = urllib.parse.urlsplit(os.environ["TARGET_URL"])',
  "for _ in range(60):",
  "    try:",
  "        socket.create_connection((target.hostname, target.port), 2).close()",
  "        sys.exit(0)",
  "    except OSError:",
  "        time.sleep(1)",
  'sys.exit("the target did not listen within 60 seconds")',
].join("\n")

function commandsFile(target: LabTarget): string {
  return [
    "#!/bin/sh",
    "# Rendered by SplunkTH. Run inside the isolated lab only.",
    "set -eu",
    ': "${CORRELATION_ID:?set CORRELATION_ID to the lab run correlation id from the console}"',
    ...(target.strategy === "image"
      ? [
          "# However the run ends, the target is taken down.",
          "trap 'docker compose down' EXIT",
          "docker compose up -d target",
          `docker compose run --rm client python -c '${WAIT_FOR_TARGET}'`,
          "docker compose run --rm client",
        ]
      : [': "${TARGET_URL:?set TARGET_URL to the lab target, which you isolate yourself}"', "python3 poc.py"]),
    'echo "Report when the run started and ended, and paste what the target showed, under the lab run in the console."',
    "",
  ].join("\n")
}

function readme(lines: readonly string[]): LabFile {
  return { path: "README.md", content: `${lines.join("\n")}\n` }
}

function reproducerKit(input: {
  readonly cveId: string
  readonly labId: string
  readonly target: LabTarget
  readonly reproducer: Reproducer
  readonly assessment: Assessment
  readonly dossier: ResearchDossier
  readonly safety: SafetyReport
  readonly observables: readonly Observable[]
}): LabFile[] {
  const { target } = input
  const proofs = PROOF_COMMANDS.map((command) => `- \`${command.replace("<marker>", "splunkth-lab-$CORRELATION_ID")}\``)
  return [
    readme([
      `# ${input.assessment.title}`,
      "",
      `Benign reproducer for ${input.cveId}, for an isolated lab. ${input.reproducer.form === "http-request" ? "A model chose the requests; code rendered them into `poc.py`." : "`poc.py` was written by a model."} It was scanned by code (best-effort: a list of things refused, and passing it proves nothing) and must be approved by a person holding \`lab.approve\` before it can be downloaded. The console never runs it.`,
      "",
      "## Run it",
      "",
      "1. In the console, create a lab run on the observable set and copy its correlation id.",
      "2. `export CORRELATION_ID=<the id>`",
      target.strategy === "image"
        ? `3. \`sh commands.sh\`: starts \`${target.image}@${target.digest}\` on a network with no way out, then the client.`
        : "3. Start the target yourself, isolated, then `export TARGET_URL=<its URL>` and `sh commands.sh`. This kit does not isolate an external target for you, and the URL is never stored by the console.",
      "4. Report the run's start and end and paste what the target showed. The run is `verified` only when that text holds `splunkth-lab-<correlation id>`.",
      "5. The target's logs must reach the lab index while it runs" + (target.strategy === "image" ? " (`commands.sh` takes the target down when the run ends, and its logs with it)" : "") + "; then press **Check** on the run.",
      "",
      "## What it may do",
      "",
      `Proof: \`${input.reproducer.proof}\`. The model was asked to prove the flaw with nothing but one of:`,
      ...proofs,
      "",
      "The scan refuses the commonest commands outside that list; it cannot show that only these run. Read `poc.py` before you approve or run it.",
      "",
      input.reproducer.form === "http-request"
        ? "Every request ends its User-Agent with the marker."
        : "The script was asked to carry the marker in what it sends; check that it does, or the lab's events cannot be tied to the run.",
      ...(target.strategy === "image" ? ["", "The compose file drops every capability and mounts the root read-only; some images need more to start. Loosen it in the lab, knowingly."] : []),
      "",
      "Files: `poc.py`, `commands.sh`, `expected.json`, `assessment.json`, `research.json`, `safety-report.json`" + (target.strategy === "image" ? ", `compose.yaml`." : "."),
    ]),
    { path: "poc.py", content: input.reproducer.form === "http-request" ? renderHttpPoc(input.reproducer.steps) : input.reproducer.script.endsWith("\n") ? input.reproducer.script : `${input.reproducer.script}\n` },
    ...(target.strategy === "image" ? [{ path: "compose.yaml", content: composeFile(input.labId, target) }] : []),
    { path: "commands.sh", content: commandsFile(target) },
    expectedFile(input.cveId, "benign-reproducer", input.observables, input.reproducer.proof),
    { path: "assessment.json", content: pretty({ mode: "benign-reproducer", target, ...input.assessment }) },
    { path: "research.json", content: pretty(input.dossier) },
    { path: "safety-report.json", content: pretty(input.safety) },
  ]
}

export function sha256(text: string): string {
  return createHash("sha256").update(text).digest("hex")
}

/** The digest an approval names: of every file's path and sha256, sorted by path. */
export function artifactDigest(files: readonly { readonly path: string; readonly sha256: string }[]): string {
  return sha256([...files].sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0)).map((file) => `${file.path}\0${file.sha256}\n`).join(""))
}
