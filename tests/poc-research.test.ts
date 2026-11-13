/**
 * CVE research for a lab kit: nothing is fetched when lookup is off; when on,
 * only fixed hosts, URLs built by code, no redirect, capped patches.
 */

import assert from "node:assert/strict"
import { describe, test } from "node:test"

import { codeChanges, cveRecordUrl, fetchText, patchApiUrl, researchCve } from "../src/threat-hunting/planning/poc-research.ts"

const CVE = "CVE-2024-12345"
const NOW = () => new Date("2026-11-13T00:00:00.000Z")

const NVD = {
  vulnerabilities: [{
    cve: {
      id: CVE,
      descriptions: [{ lang: "en", value: "Path traversal in Acme Widget before 2.3.1 lets a remote attacker read files via the file parameter." }, { lang: "es", value: "otro" }],
      weaknesses: [{ description: [{ lang: "en", value: "CWE-22" }] }],
      configurations: [{ nodes: [{ cpeMatch: [
        { vulnerable: true, criteria: "cpe:2.3:a:acme:widget:*:*:*:*:*:*:*:*", versionStartIncluding: "2.0.0", versionEndExcluding: "2.3.1" },
        { vulnerable: true, criteria: "cpe:2.3:a:acme:widget:*:*:*:*:*:*:*:*", versionStartExcluding: "1.0", versionEndIncluding: "1.9" },
        { vulnerable: false, criteria: "cpe:2.3:o:linux:linux:-:*:*:*:*:*:*:*" },
        // A distribution that packages the flawed software: its release number is not the software's version.
        { vulnerable: true, criteria: "cpe:2.3:o:fedoraproject:fedora:39:*:*:*:*:*:*:*" },
      ] }] }],
      references: [
        { url: "https://github.com/acme/widget/commit/0123456789abcdef0123456789abcdef01234567", tags: ["Patch"] },
        { url: "https://evil.example/exploit.py", tags: ["Exploit", "Third Party Advisory"] },
      ],
    },
  }],
}
const GHSA = [{
  ghsa_id: "GHSA-aaaa-bbbb-cccc",
  summary: "Widget path traversal",
  description: "The file parameter is joined to the web root without normalisation.",
  cwes: [{ cwe_id: "CWE-22" }],
  vulnerabilities: [{ package: { ecosystem: "npm", name: "acme-widget" }, vulnerable_version_range: ">= 2.0.0, < 2.3.1", first_patched_version: "2.3.1" }],
  references: ["https://github.com/acme/widget/pull/77", "https://github.com/acme/widget/commit/0123456789abcdef0123456789abcdef01234567"],
}]
const RECORD = {
  containers: {
    cna: {
      descriptions: [{ lang: "en", value: "Acme Widget 2.0.0 through 2.3.0 allows path traversal." }],
      problemTypes: [{ descriptions: [{ cweId: "CWE-22" }] }],
      affected: [{ vendor: "acme", product: "widget", versions: [{ version: "2.0.0", lessThan: "2.3.1", status: "affected" }, { version: "1.5", status: "unaffected" }] }, { vendor: "acme", product: "agent", versions: [{ version: "< 1.4", status: "affected" }] }],
      references: [{ url: "https://github.com/acme/widget/commit/fedcba9" }],
    },
  },
}

function stub(answers: Record<string, () => Response>) {
  const calls: { url: string; init: RequestInit | undefined }[] = []
  const fetchImpl: typeof fetch = async (input, init) => {
    const url = String(input)
    calls.push({ url, init })
    const answer = answers[url]
    return answer === undefined ? new Response("not found", { status: 404 }) : answer()
  }
  return { calls, fetchImpl }
}

const ok = (body: unknown) => () => new Response(typeof body === "string" ? body : JSON.stringify(body), { status: 200 })
const NVD_URL = `https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=${CVE}`
const GHSA_URL = `https://api.github.com/advisories?cve_id=${CVE}`
const RECORD_URL = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/2024/12xxx/CVE-2024-12345.json"
const COMMIT_URL = "https://api.github.com/repos/acme/widget/commits/0123456789abcdef0123456789abcdef01234567"
const PULL_URL = "https://api.github.com/repos/acme/widget/pulls/77"
const SHORT_URL = "https://api.github.com/repos/acme/widget/commits/fedcba9"

describe("CVE research", () => {
  test("fetches nothing when lookup is off and keeps only the analyst's text", async () => {
    const { calls, fetchImpl } = stub({})
    const dossier = await researchCve({ cveId: CVE, lookup: false, analystSources: [{ sourceId: "advisory", text: "the advisory" }], fetchImpl, now: NOW })
    assert.equal(calls.length, 0)
    assert.deepEqual(dossier.sources.map((source) => [source.sourceId, source.sourceType]), [["advisory", "analyst-input"]])
    assert.equal(dossier.sourceQuality, "low")
    assert.deepEqual(dossier.affected, [])
    assert.equal(dossier.publicPocFound, false)
  })

  test("refuses an id that is not a CVE id", async () => {
    await assert.rejects(researchCve({ cveId: "CVE-24-1; rm", lookup: true, analystSources: [], fetchImpl: stub({}).fetchImpl, now: NOW }), /not a CVE id/)
  })

  test("calls exactly the built URLs: three records, then the patches the references name", async () => {
    const { calls, fetchImpl } = stub({ [NVD_URL]: ok(NVD), [GHSA_URL]: ok(GHSA), [RECORD_URL]: ok(RECORD), [COMMIT_URL]: ok("diff --git a/x b/x"), [PULL_URL]: ok("diff pull"), [SHORT_URL]: ok("diff short") })
    const dossier = await researchCve({ cveId: CVE, lookup: true, analystSources: [{ sourceId: "advisory", text: "a" }], fetchImpl, now: NOW })
    assert.deepEqual(calls.map((call) => call.url), [NVD_URL, GHSA_URL, RECORD_URL, COMMIT_URL, PULL_URL, SHORT_URL])
    for (const call of calls) assert.equal(call.init?.redirect, "manual")
    // The exploit reference is a tag on a public record: never fetched.
    assert.ok(!calls.some((call) => call.url.includes("evil.example")))
    assert.equal(calls[3]?.init?.headers !== undefined && (calls[3].init.headers as Record<string, string>)["Accept"], "application/vnd.github.diff")
    assert.deepEqual(dossier.sources.map((source) => source.sourceId), ["advisory", "nvd", "ghsa", "cve-record", "patch-1", "patch-2", "patch-3"])
    assert.equal(dossier.sources.find((source) => source.sourceId === "patch-1")?.url, "https://github.com/acme/widget/commit/0123456789abcdef0123456789abcdef01234567")
    assert.deepEqual(dossier.cwe, ["CWE-22"])
    assert.equal(dossier.publicPocFound, true)
    assert.equal(dossier.sourceQuality, "high")
    assert.deepEqual(dossier.failures, [])
    assert.match(dossier.sources.find((source) => source.sourceId === "nvd")?.text ?? "", /^Path traversal/)
  })

  test("reads affected versions from NVD, GHSA and the CVE record, leaving out what it cannot express", async () => {
    const { fetchImpl } = stub({ [NVD_URL]: ok(NVD), [GHSA_URL]: ok(GHSA), [RECORD_URL]: ok(RECORD) })
    const dossier = await researchCve({ cveId: CVE, lookup: true, analystSources: [], fetchImpl, now: NOW })
    assert.deepEqual(dossier.affected, [
      { product: "acme widget", versions: [], ranges: [{ introduced: "2.0.0", fixed: "2.3.1" }] },
      { product: "npm/acme-widget", versions: [], ranges: [{ introduced: "2.0.0", fixed: "2.3.1" }] },
      { product: "acme widget", versions: [], ranges: [{ introduced: "2.0.0", fixed: "2.3.1" }] },
      { product: "acme agent", versions: [], ranges: [{ fixed: "1.4" }] },
    ])
  })

  test("records a failing provider and carries on; a redirect is a failure", async () => {
    const { calls, fetchImpl } = stub({
      [NVD_URL]: () => new Response("", { status: 302, headers: { location: "https://elsewhere.example/" } }),
      [GHSA_URL]: () => new Response("rate limited", { status: 403 }),
      [RECORD_URL]: ok(RECORD),
      [SHORT_URL]: () => { throw new Error("socket hang up") },
    })
    const dossier = await researchCve({ cveId: CVE, lookup: true, analystSources: [], fetchImpl, now: NOW })
    assert.equal(calls.length, 4)
    assert.deepEqual(dossier.failures.map((failure) => failure.provider), ["nvd", "github-advisory", "patch"])
    assert.match(dossier.failures[0]?.reason ?? "", /redirect \(302\)/)
    assert.equal(dossier.sourceQuality, "medium")
    assert.equal(dossier.publicPocFound, false)
  })

  test("caps the patches at 40,000 characters together", async () => {
    const { fetchImpl } = stub({ [NVD_URL]: ok(NVD), [GHSA_URL]: ok(GHSA), [COMMIT_URL]: ok("a".repeat(30_000)), [PULL_URL]: ok("b".repeat(30_000)) })
    const dossier = await researchCve({ cveId: CVE, lookup: true, analystSources: [], fetchImpl, now: NOW })
    const patches = dossier.sources.filter((source) => source.sourceType === "patch")
    assert.deepEqual(patches.map((patch) => [patch.text.length, patch.truncated]), [[30_000, false], [10_000, true]])
  })

  test("keeps the code a patch changed and leaves out its tests, docs and lock files", () => {
    const file = (path: string) => `diff --git a/${path} b/${path}\n--- a/${path}\n+++ b/${path}\n@@ -1 +1 @@\n-old ${path}\n+new ${path}\n`
    const diff = ["src/web/static.py", "tests/test_static.py", "CHANGES/8079.bugfix.rst", "docs/web.md", "package-lock.json", "pkg/handler_test.go", "lib/util.js"].map(file).join("")
    const kept = codeChanges(diff)
    assert.deepEqual([...kept.matchAll(/^diff --git a\/(\S+)/gm)].map((match) => match[1]), ["src/web/static.py", "lib/util.js"])
    // Nothing but tests, or not split by file: kept as it is.
    assert.equal(codeChanges(file("tests/test_only.py")), file("tests/test_only.py"))
    assert.equal(codeChanges("not a diff"), "not a diff")
  })

  test("reads a change once when a commit and its pull request are both referenced", async () => {
    const { fetchImpl } = stub({ [NVD_URL]: ok(NVD), [GHSA_URL]: ok(GHSA), [COMMIT_URL]: ok("diff --git a/x.py b/x.py\n+fix"), [PULL_URL]: ok("diff --git a/x.py b/x.py\n+fix") })
    const dossier = await researchCve({ cveId: CVE, lookup: true, analystSources: [], fetchImpl, now: NOW })
    assert.deepEqual(dossier.sources.filter((source) => source.sourceType === "patch").map((source) => source.sourceId), ["patch-1"])
  })

  test("never fetches a reference tagged as an exploit, even when it is a GitHub commit", async () => {
    const tagged = { vulnerabilities: [{ cve: { ...NVD.vulnerabilities[0]!.cve, references: [{ url: "https://github.com/someone/poc-repo/commit/abcdef1234", tags: ["Exploit"] }] } }] }
    const { calls, fetchImpl } = stub({ [NVD_URL]: ok(tagged) })
    const dossier = await researchCve({ cveId: CVE, lookup: true, analystSources: [], fetchImpl, now: NOW })
    assert.ok(!calls.some((call) => call.url.includes("poc-repo")), calls.map((call) => call.url).join("\n"))
    assert.equal(dossier.publicPocFound, true)
    assert.deepEqual(dossier.sources.filter((source) => source.sourceType === "patch"), [])
  })

  test("never fetches an exploit-tagged commit that another record references in another spelling", async () => {
    const commit = "https://github.com/someone/poc-repo/commit/abcdef1234"
    const tagged = { vulnerabilities: [{ cve: { ...NVD.vulnerabilities[0]!.cve, references: [{ url: commit, tags: ["Exploit"] }] } }] }
    const untagged = [{ ...GHSA[0]!, references: [`${commit}?diff=split`, `${commit}#diff-1`] }]
    const { calls, fetchImpl } = stub({ [NVD_URL]: ok(tagged), [GHSA_URL]: ok(untagged) })
    await researchCve({ cveId: CVE, lookup: true, analystSources: [], fetchImpl, now: NOW })
    assert.ok(!calls.some((call) => call.url.includes("poc-repo")), calls.map((call) => call.url).join("\n"))
  })

  test("does not read an open-ended CVE record range as one exact version", async () => {
    const open = { containers: { cna: { descriptions: [{ lang: "en", value: "Acme Widget from 2.0 allows path traversal." }], affected: [{ vendor: "acme", product: "widget", versions: [{ version: "2.0", lessThan: "*", status: "affected" }, { version: "3.0", lessThanOrEqual: "*", status: "affected" }] }] } } }
    const { fetchImpl } = stub({ [RECORD_URL]: ok(open) })
    assert.deepEqual((await researchCve({ cveId: CVE, lookup: true, analystSources: [], fetchImpl, now: NOW })).affected, [])
  })

  test("leaves out a GitHub range whose lower bound excludes its version, rather than widen it", async () => {
    const open = [{ ...GHSA[0]!, vulnerabilities: [{ package: { ecosystem: "npm", name: "acme-widget" }, vulnerable_version_range: "> 1.0.0, < 2.0.0", first_patched_version: "2.0.0" }], references: [] }]
    const { fetchImpl } = stub({ [GHSA_URL]: ok(open) })
    assert.deepEqual((await researchCve({ cveId: CVE, lookup: true, analystSources: [], fetchImpl, now: NOW })).affected, [])
  })

  test("reads the analyst's text whole, up to what a set's source may hold", async () => {
    const text = `${"a".repeat(39_990)} the end`
    const dossier = await researchCve({ cveId: CVE, lookup: false, analystSources: [{ sourceId: "advisory", text }], fetchImpl: stub({}).fetchImpl, now: NOW })
    assert.deepEqual([dossier.sources[0]?.text.endsWith("the end"), dossier.sources[0]?.truncated], [true, false])
  })

  test("sends a GitHub token only when one is given", async () => {
    const without = stub({})
    await researchCve({ cveId: CVE, lookup: true, analystSources: [], fetchImpl: without.fetchImpl, now: NOW })
    assert.equal((without.calls[1]?.init?.headers as Record<string, string>)["Authorization"], undefined)
    const withToken = stub({})
    await researchCve({ cveId: CVE, lookup: true, analystSources: [], fetchImpl: withToken.fetchImpl, now: NOW, githubToken: "ghp_x" })
    assert.equal((withToken.calls[1]?.init?.headers as Record<string, string>)["Authorization"], "Bearer ghp_x")
  })

  test("refuses a host off the list and an answer over 1 MiB", async () => {
    const { calls, fetchImpl } = stub({ "https://api.github.com/big": ok("x".repeat(1_048_577)) })
    assert.deepEqual(await fetchText(fetchImpl, "https://evil.example/a", {}, undefined), { ok: false, reason: "evil.example is not a lookup host" })
    assert.equal((await fetchText(fetchImpl, "http://api.github.com/a", {}, undefined)).ok, false)
    assert.equal(calls.length, 0)
    assert.deepEqual(await fetchText(fetchImpl, "https://api.github.com/big", {}, undefined), { ok: false, reason: "api.github.com answered more than 1 MiB" })
  })

  test("builds patch and record URLs only from the shapes it knows", () => {
    assert.equal(patchApiUrl("https://github.com/a/b/commit/abcdef1"), "https://api.github.com/repos/a/b/commits/abcdef1")
    assert.equal(patchApiUrl("https://github.com/a/b/pull/12/files"), "https://api.github.com/repos/a/b/pulls/12")
    assert.equal(patchApiUrl("https://github.com/a/b/blob/main/x.py"), undefined)
    assert.equal(patchApiUrl("https://gitlab.com/a/b/commit/abcdef1"), undefined)
    assert.equal(patchApiUrl("https://github.com/a/b/commit/../../x"), undefined)
    assert.equal(patchApiUrl("https://github.com/../../commit/abcdef1"), undefined)
    assert.equal(cveRecordUrl("CVE-2015-0042"), "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/2015/0xxx/CVE-2015-0042.json")
  })
})
