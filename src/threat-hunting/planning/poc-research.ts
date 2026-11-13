/**
 * What public records say about one CVE, gathered for a lab kit's assessment.
 *
 * Off unless the deployment sets `SPLUNKTH_POC_LOOKUP=on`: then it reads NVD,
 * the GitHub advisory database, the CVE Program record (CVEProject/cvelistV5)
 * and at most three patches a public reference points at. Only the CVE id and
 * an `owner/repo/commit` taken from a public reference leave the system; the
 * hosts are fixed, every URL is built here (a reference's own URL is never
 * fetched), a redirect is a failure, and each answer is capped. A provider that
 * fails is listed in `failures`; nothing here throws for one. Fetched text is
 * untrusted: it is quoted, never followed.
 *
 * shortcut: a collector outside the P3-01 framework, which is not built yet;
 * when P3-01/P3-03 land, read their `IntelStore` here and keep `ResearchDossier`
 * as the seam.
 */

import { createHash } from "node:crypto"

export const SOURCE_TYPES = ["analyst-input", "nvd", "github-advisory", "cve-record", "patch"] as const
export type SourceType = (typeof SOURCE_TYPES)[number]

export interface ResearchSource {
  /** What the assessment cites: `advisory`, `analyst-<n>`, `nvd`, `ghsa`, `cve-record`, `patch-<n>`. */
  readonly sourceId: string
  readonly sourceType: SourceType
  readonly url?: string
  readonly text: string
  readonly truncated: boolean
  readonly digest: string
}

export interface AffectedRange {
  readonly introduced?: string
  readonly fixed?: string
  readonly lastAffected?: string
}

export interface Affected {
  readonly product?: string
  readonly versions: readonly string[]
  readonly ranges: readonly AffectedRange[]
}

export interface ResearchDossier {
  readonly cveId: string
  readonly cwe: readonly string[]
  readonly affected: readonly Affected[]
  readonly references: readonly { readonly url: string; readonly tags: readonly string[] }[]
  readonly sources: readonly ResearchSource[]
  /** A public reference is tagged as an exploit. Nothing fetches or runs it. */
  readonly publicPocFound: boolean
  readonly sourceQuality: "high" | "medium" | "low"
  readonly fetchedAt: string
  readonly failures: readonly { readonly provider: string; readonly reason: string }[]
}

export const CVE_ID = /^CVE-\d{4}-\d{4,7}$/
export const LOOKUP_HOSTS = ["services.nvd.nist.gov", "api.github.com", "raw.githubusercontent.com"] as const
const TIMEOUT_MS = 15_000
const MAX_RESPONSE_BYTES = 1_048_576
/** A record's text the assessment sees; a longer one is cut and marked so. */
const MAX_SOURCE_CHARS = 20_000
/** The analyst's own text is read whole: as long as a set's source or an added text may be. */
const MAX_ANALYST_CHARS = 40_000
const MAX_PATCHES = 3
const MAX_PATCH_CHARS = 40_000
const PATCH_REFERENCE = /^https:\/\/github\.com\/(?!\.{1,2}\/)([A-Za-z0-9_.-]+)\/(?!\.{1,2}\/)([A-Za-z0-9_.-]+)\/(commit|pull)\/([0-9a-f]{7,40}|\d{1,9})(?:[/?#].*)?$/

const digestOf = (text: string): string => createHash("sha256").update(text).digest("hex")

export function researchSource(sourceId: string, sourceType: SourceType, text: string, options: { readonly url?: string; readonly maxChars?: number } = {}): ResearchSource {
  const max = options.maxChars ?? MAX_SOURCE_CHARS
  const kept = text.length > max ? text.slice(0, max) : text
  return { sourceId, sourceType, ...(options.url === undefined ? {} : { url: options.url }), text: kept, truncated: kept.length < text.length, digest: digestOf(kept) }
}

type Fetched = { readonly ok: true; readonly text: string } | { readonly ok: false; readonly reason: string }

/** One GET to a fixed host: no redirect followed, 15 seconds, 1 MiB. */
export async function fetchText(fetchImpl: typeof fetch, url: string, headers: Readonly<Record<string, string>>, signal: AbortSignal | undefined): Promise<Fetched> {
  const host = new URL(url).hostname
  if (url.slice(0, 8) !== "https://" || !(LOOKUP_HOSTS as readonly string[]).includes(host)) return { ok: false, reason: `${host} is not a lookup host` }
  const deadline = AbortSignal.timeout(TIMEOUT_MS)
  try {
    const response = await fetchImpl(url, { method: "GET", redirect: "manual", headers, signal: signal === undefined ? deadline : AbortSignal.any([signal, deadline]) })
    if (response.status >= 300 && response.status < 400) return { ok: false, reason: `${host} answered a redirect (${response.status}), which is not followed` }
    if (response.status === 404) return { ok: false, reason: `${host} has no record (404)` }
    if (!response.ok) return { ok: false, reason: `${host} answered ${response.status}` }
    if (response.body === null) return { ok: true, text: "" }
    const reader = response.body.getReader()
    const chunks: Uint8Array[] = []
    let bytes = 0
    for (;;) {
      const { done, value } = await reader.read()
      if (done) break
      bytes += value.byteLength
      if (bytes > MAX_RESPONSE_BYTES) {
        await reader.cancel()
        return { ok: false, reason: `${host} answered more than 1 MiB` }
      }
      chunks.push(value)
    }
    return { ok: true, text: Buffer.concat(chunks).toString("utf8") }
  } catch (error) {
    if (signal?.aborted === true) throw error
    return { ok: false, reason: deadline.aborted ? `${host} did not answer in ${TIMEOUT_MS / 1000}s` : `${host}: ${error instanceof Error ? error.message : String(error)}`.slice(0, 200) }
  }
}

function json(text: string): unknown {
  try {
    return JSON.parse(text) as unknown
  } catch {
    return undefined
  }
}

const record = (value: unknown): Record<string, unknown> => (value !== null && typeof value === "object" && !Array.isArray(value) ? (value as Record<string, unknown>) : {})
const list = (value: unknown): unknown[] => (Array.isArray(value) ? value : [])
const str = (value: unknown): string | undefined => (typeof value === "string" && value.trim() !== "" ? value.trim() : undefined)
/** A version a record gives that bounds nothing. */
const bound = (value: unknown): string | undefined => {
  const text = str(value)
  return text === undefined || ["0", "*", "-", "n/a", "unspecified"].includes(text.toLowerCase()) ? undefined : text
}

interface Parsed {
  readonly text: string
  readonly cwe: readonly string[]
  readonly affected: readonly Affected[]
  readonly references: readonly { readonly url: string; readonly tags: readonly string[] }[]
}

export function parseNvd(body: unknown): Parsed | undefined {
  const cve = record(record(list(record(body)["vulnerabilities"])[0])["cve"])
  if (str(cve["id"]) === undefined) return undefined
  const text = list(cve["descriptions"]).map(record).filter((entry) => entry["lang"] === "en").map((entry) => str(entry["value"]) ?? "").join("\n").trim()
  const cwe = list(cve["weaknesses"]).flatMap((weakness) => list(record(weakness)["description"]).map((entry) => str(record(entry)["value"]) ?? "")).filter((value) => /^CWE-\d+$/.test(value))
  const affected: Affected[] = []
  for (const configuration of list(cve["configurations"])) {
    for (const node of list(record(configuration)["nodes"])) {
      for (const match of list(record(node)["cpeMatch"]).map(record)) {
        if (match["vulnerable"] !== true) continue
        const parts = (str(match["criteria"]) ?? "").split(":")
        // Only applications: an operating system or a device listed here packages or runs the flawed software,
        // and its version ("39") says nothing about the target's. Versions are compared without their product.
        if (parts[2] !== "a") continue
        // A lower bound that excludes its version cannot be written as a range here; leave it out rather than widen it.
        if (match["versionStartExcluding"] !== undefined) continue
        const range: AffectedRange = {
          ...(bound(match["versionStartIncluding"]) === undefined ? {} : { introduced: bound(match["versionStartIncluding"])! }),
          ...(bound(match["versionEndExcluding"]) === undefined ? {} : { fixed: bound(match["versionEndExcluding"])! }),
          ...(bound(match["versionEndIncluding"]) === undefined ? {} : { lastAffected: bound(match["versionEndIncluding"])! }),
        }
        const exact = bound(parts[5])
        const product = parts[3] !== undefined && parts[4] !== undefined ? `${parts[3]} ${parts[4]}` : undefined
        if (range.fixed !== undefined || range.lastAffected !== undefined) affected.push({ ...(product === undefined ? {} : { product }), versions: [], ranges: [range] })
        else if (exact !== undefined) affected.push({ ...(product === undefined ? {} : { product }), versions: [exact], ranges: [] })
      }
    }
  }
  const references = list(cve["references"]).map(record).flatMap((entry) => {
    const url = str(entry["url"])
    return url === undefined ? [] : [{ url, tags: list(entry["tags"]).flatMap((tag) => (typeof tag === "string" ? [tag.toLowerCase()] : [])) }]
  })
  return { text, cwe, affected, references }
}

/** `>= 2.0.0, < 2.3.1` as GitHub writes a vulnerable range. */
function ghsaRange(text: string, firstPatched: string | undefined): { readonly versions: string[]; readonly range?: AffectedRange } {
  const range: { introduced?: string; fixed?: string; lastAffected?: string } = {}
  const versions: string[] = []
  for (const part of text.split(",").map((entry) => entry.trim())) {
    const match = /^(>=|<=|<|=|>)\s*(\S+)$/.exec(part)
    if (match === null) continue
    const [, op, version] = match as unknown as [string, string, string]
    // A lower bound that excludes its version cannot be written here: nothing, rather than a wider range.
    if (op === ">") return { versions: [] }
    if (op === ">=") range.introduced = version
    else if (op === "<") range.fixed = version
    else if (op === "<=") range.lastAffected = version
    else versions.push(version)
  }
  if (range.fixed === undefined && range.lastAffected === undefined && firstPatched !== undefined && versions.length === 0) range.fixed = firstPatched
  return range.fixed === undefined && range.lastAffected === undefined ? { versions } : { versions, range }
}

export function parseGhsa(body: unknown): Parsed | undefined {
  const advisories = list(body).map(record).filter((advisory) => str(advisory["ghsa_id"]) !== undefined)
  if (advisories.length === 0) return undefined
  const text = advisories.map((advisory) => [str(advisory["summary"]), str(advisory["description"])].filter(Boolean).join("\n\n")).join("\n\n").trim()
  const cwe = advisories.flatMap((advisory) => list(advisory["cwes"]).map((entry) => str(record(entry)["cwe_id"]) ?? "")).filter((value) => /^CWE-\d+$/.test(value))
  const affected: Affected[] = []
  for (const advisory of advisories) {
    for (const vulnerability of list(advisory["vulnerabilities"]).map(record)) {
      const pkg = record(vulnerability["package"])
      const product = [str(pkg["ecosystem"]), str(pkg["name"])].filter(Boolean).join("/") || undefined
      const patched = record(vulnerability["first_patched_version"])
      const { versions, range } = ghsaRange(str(vulnerability["vulnerable_version_range"]) ?? "", str(vulnerability["first_patched_version"]) ?? str(patched["identifier"]))
      if (versions.length === 0 && range === undefined) continue
      affected.push({ ...(product === undefined ? {} : { product }), versions, ranges: range === undefined ? [] : [range] })
    }
  }
  const references = advisories.flatMap((advisory) => list(advisory["references"]).flatMap((entry) => {
    const url = str(entry) ?? str(record(entry)["url"])
    return url === undefined ? [] : [{ url, tags: [] }]
  }))
  return { text, cwe, affected, references }
}

export function parseCveRecord(body: unknown): Parsed | undefined {
  const containers = record(record(body)["containers"])
  const cna = record(containers["cna"])
  if (Object.keys(cna).length === 0) return undefined
  const all = [cna, ...list(containers["adp"]).map(record)]
  const text = list(cna["descriptions"]).map(record).filter((entry) => String(entry["lang"] ?? "").startsWith("en")).map((entry) => str(entry["value"]) ?? "").join("\n").trim()
  const cwe = all.flatMap((container) => list(container["problemTypes"]).flatMap((type) => list(record(type)["descriptions"]).map((entry) => str(record(entry)["cweId"]) ?? ""))).filter((value) => /^CWE-\d+$/.test(value))
  const affected: Affected[] = []
  for (const container of all) {
    for (const entry of list(container["affected"]).map(record)) {
      const product = [str(entry["vendor"]), str(entry["product"]) ?? str(entry["packageName"])].filter((value) => value !== undefined && value.toLowerCase() !== "n/a").join(" ") || undefined
      const versions: string[] = []
      const ranges: AffectedRange[] = []
      for (const version of list(entry["versions"]).map(record)) {
        if (version["status"] !== "affected") continue
        const introduced = bound(version["version"])
        const fixed = bound(version["lessThan"])
        const lastAffected = bound(version["lessThanOrEqual"])
        // "From here up, without end" (`lessThan: "*"`) is no range written here, and it is not one exact version either: left out.
        if ((version["lessThan"] !== undefined && fixed === undefined) || (version["lessThanOrEqual"] !== undefined && lastAffected === undefined)) continue
        // Some CNAs write the bound into the version itself: "< 3.9.2".
        if (introduced !== undefined && /^[<>=]/.test(introduced) && fixed === undefined && lastAffected === undefined) {
          const written = ghsaRange(introduced, undefined)
          versions.push(...written.versions)
          if (written.range !== undefined) ranges.push(written.range)
          continue
        }
        if (fixed !== undefined || lastAffected !== undefined) {
          ranges.push({ ...(introduced === undefined ? {} : { introduced }), ...(fixed === undefined ? {} : { fixed }), ...(lastAffected === undefined ? {} : { lastAffected }) })
        } else if (introduced !== undefined) versions.push(introduced)
      }
      if (versions.length > 0 || ranges.length > 0) affected.push({ ...(product === undefined ? {} : { product }), versions, ranges })
    }
  }
  const references = all.flatMap((container) => list(container["references"]).map(record).flatMap((entry) => {
    const url = str(entry["url"])
    return url === undefined ? [] : [{ url, tags: list(entry["tags"]).flatMap((tag) => (typeof tag === "string" ? [tag.toLowerCase()] : [])) }]
  }))
  return { text, cwe, affected, references }
}

const NOT_CODE = /(?:^|\/)(?:tests?|__tests__|testdata|fixtures|specs?|docs?|examples?|\.github)\/|(?:^|\/)(?:test_[^/]*|[^/]*[._-]test\.[^/]*|[^/]*_test\.[^/]*|[^/]*\.spec\.[^/]*|CHANGE(?:S|LOG)[^/]*|[^/]*\.(?:md|rst|txt|lock|snap|sum)|package-lock\.json)$/i

/**
 * A diff without its tests, docs, changelogs and lock files: what the fix
 * changed in the code is what an assessment reads, and the rest only spends
 * the model's time. A diff that is nothing else, or is not split by file, is kept whole.
 */
export function codeChanges(diff: string): string {
  const files = diff.split(/^(?=diff --git )/m)
  const kept = files.filter((file) => {
    const path = /^diff --git a\/(\S+) b\//.exec(file)?.[1]
    return path === undefined || !NOT_CODE.test(path)
  })
  return kept.some((file) => file.startsWith("diff --git ")) ? kept.join("") : diff
}

/** Where the CVE Program keeps a record: `cves/<year>/<thousands>xxx/<id>.json`. */
export function cveRecordUrl(cveId: string): string {
  const [, year, number] = cveId.split("-") as [string, string, string]
  return `https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/${year}/${Math.floor(Number(number) / 1000)}xxx/${cveId}.json`
}

/** The API URL of a patch a public reference names, built here; the reference's own URL is never fetched. */
export function patchApiUrl(reference: string): string | undefined {
  const match = PATCH_REFERENCE.exec(reference)
  if (match === null) return undefined
  const [, owner, repo, kind, id] = match as unknown as [string, string, string, string, string]
  if (kind === "pull" && !/^\d+$/.test(id)) return undefined
  return `https://api.github.com/repos/${owner}/${repo}/${kind === "commit" ? "commits" : "pulls"}/${id}`
}

export async function researchCve(input: {
  readonly cveId: string
  /** `SPLUNKTH_POC_LOOKUP`: off, nothing is fetched and the dossier holds only what the analyst gave. */
  readonly lookup: boolean
  /** The analyst's own text: the set's masked source and anything added for this lab. */
  readonly analystSources: readonly { readonly sourceId: string; readonly text: string }[]
  readonly fetchImpl: typeof fetch
  readonly now: () => Date
  readonly signal?: AbortSignal
  readonly githubToken?: string
  readonly nvdKey?: string
}): Promise<ResearchDossier> {
  if (!CVE_ID.test(input.cveId)) throw new Error(`not a CVE id: ${JSON.stringify(input.cveId)}`)
  const sources: ResearchSource[] = input.analystSources.map((source) => researchSource(source.sourceId, "analyst-input", source.text, { maxChars: MAX_ANALYST_CHARS }))
  const failures: { provider: string; reason: string }[] = []
  const parsed: Parsed[] = []
  if (input.lookup) {
    const github: Record<string, string> = {
      Accept: "application/vnd.github+json",
      "X-GitHub-Api-Version": "2022-11-28",
      ...(input.githubToken === undefined ? {} : { Authorization: `Bearer ${input.githubToken}` }),
    }
    const providers: readonly { readonly provider: string; readonly sourceId: string; readonly sourceType: SourceType; readonly url: string; readonly headers: Record<string, string>; readonly parse: (body: unknown) => Parsed | undefined }[] = [
      { provider: "nvd", sourceId: "nvd", sourceType: "nvd", url: `https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=${input.cveId}`, headers: input.nvdKey === undefined ? {} : { apiKey: input.nvdKey }, parse: parseNvd },
      { provider: "github-advisory", sourceId: "ghsa", sourceType: "github-advisory", url: `https://api.github.com/advisories?cve_id=${input.cveId}`, headers: github, parse: parseGhsa },
      { provider: "cve-record", sourceId: "cve-record", sourceType: "cve-record", url: cveRecordUrl(input.cveId), headers: {}, parse: parseCveRecord },
    ]
    const answers = await Promise.all(providers.map((provider) => fetchText(input.fetchImpl, provider.url, provider.headers, input.signal)))
    for (const [index, provider] of providers.entries()) {
      const answer = answers[index]!
      if (!answer.ok) {
        failures.push({ provider: provider.provider, reason: answer.reason })
        continue
      }
      const result = provider.parse(json(answer.text))
      if (result === undefined) {
        failures.push({ provider: provider.provider, reason: `no record of ${input.cveId}` })
        continue
      }
      parsed.push(result)
      if (result.text !== "") sources.push(researchSource(provider.sourceId, provider.sourceType, result.text, { url: provider.url }))
    }
    // A reference any record tags as an exploit is shown to the reviewer and never fetched, however another record spells it:
    // told apart by the URL that would be fetched, so `…/commit/<id>?diff=split` is the same commit.
    const exploits = new Set(parsed.flatMap((result) => result.references.filter((reference) => reference.tags.includes("exploit")).flatMap((reference) => patchApiUrl(reference.url) ?? [])))
    const patches = [...new Set(parsed.flatMap((result) => result.references.map((reference) => reference.url)))]
      .flatMap((url) => {
        const api = patchApiUrl(url)
        return api === undefined || exploits.has(api) ? [] : [{ url, api }]
      })
      .filter((patch, index, all) => all.findIndex((other) => other.api === patch.api) === index)
      .slice(0, MAX_PATCHES)
    const diffs = await Promise.all(patches.map((patch) => fetchText(input.fetchImpl, patch.api, { ...github, Accept: "application/vnd.github.diff" }, input.signal)))
    let room = MAX_PATCH_CHARS
    for (const [index, patch] of patches.entries()) {
      const answer = diffs[index]!
      if (!answer.ok) {
        failures.push({ provider: "patch", reason: answer.reason })
        continue
      }
      if (room <= 0) {
        failures.push({ provider: "patch", reason: `${patch.url} left out: the patches already hold ${MAX_PATCH_CHARS} characters` })
        continue
      }
      const source = researchSource(`patch-${index + 1}`, "patch", codeChanges(answer.text), { url: patch.url, maxChars: room })
      // A commit and the pull request that carried it are one change: read it once.
      if (sources.some((known) => known.digest === source.digest)) continue
      room -= source.text.length
      sources.push(source)
    }
  }
  const references = new Map<string, Set<string>>()
  for (const reference of parsed.flatMap((result) => result.references)) {
    const tags = references.get(reference.url) ?? new Set<string>()
    for (const tag of reference.tags) tags.add(tag)
    references.set(reference.url, tags)
  }
  const affected = parsed.flatMap((result) => result.affected)
  const hasPatch = sources.some((source) => source.sourceType === "patch")
  const hasRecord = sources.some((source) => source.sourceType === "nvd" || source.sourceType === "github-advisory" || source.sourceType === "cve-record")
  return {
    cveId: input.cveId,
    cwe: [...new Set(parsed.flatMap((result) => result.cwe))].sort(),
    affected,
    references: [...references].map(([url, tags]) => ({ url, tags: [...tags].sort() })),
    sources,
    publicPocFound: [...references.values()].some((tags) => tags.has("exploit")),
    sourceQuality: hasPatch && affected.length > 0 ? "high" : hasRecord ? "medium" : "low",
    fetchedAt: input.now().toISOString(),
    failures,
  }
}
