/**
 * `--data-collect` and `--data-all` — the two data-plane readings.
 *
 * WHAT IS UNDER TEST
 *
 *   data-collect  a field is found by asking every index/sourcetype, and a field
 *                 nobody reports is `not-found` rather than an empty profile.
 *                 A failing lookup is an ERROR, never an absence.
 *   data-all      indexes and sourcetypes come from live discovery; accelerated
 *                 data models come from the knowledge plane and the output SAYS
 *                 so, because no live acceleration probe exists (LIVE-02).
 *
 * The fixture is the synthetic estate, so the expected names and coverage are
 * the fixture's own — the same values the hunt's mapper sees.
 */

import { test, describe } from "node:test"
import assert from "node:assert/strict"

import { runDataAll, runDataCollect } from "../src/cli/data-collect.ts"
import { FakeKnowledgeProvider } from "../src/threat-hunting/knowledge/fake-knowledge-provider.ts"
import { FakeSplunkProvider } from "../src/threat-hunting/splunk/fake-splunk-provider.ts"

function collect(
  field: string,
  extra: { index?: string; splunk?: FakeSplunkProvider; knowledge?: FakeKnowledgeProvider } = {},
): Promise<{ code: number; lines: string[] }> {
  const lines: string[] = []
  return runDataCollect({
    field,
    ...(extra.index === undefined ? {} : { index: extra.index }),
    write: (line) => lines.push(line),
    dependencies: {
      splunk: extra.splunk ?? new FakeSplunkProvider(),
      knowledge: extra.knowledge ?? new FakeKnowledgeProvider(),
    },
  }).then((code) => ({ code, lines }))
}

function all(
  extra: { splunk?: FakeSplunkProvider; knowledge?: FakeKnowledgeProvider } = {},
): Promise<{ code: number; lines: string[] }> {
  const lines: string[] = []
  return runDataAll({
    write: (line) => lines.push(line),
    dependencies: {
      splunk: extra.splunk ?? new FakeSplunkProvider(),
      knowledge: extra.knowledge ?? new FakeKnowledgeProvider(),
    },
  }).then((code) => ({ code, lines }))
}

describe("data-collect — which index reports a field", () => {
  test("finds the field in every sourcetype that reports it", async () => {
    const { code, lines } = await collect("process_command_line")
    assert.equal(code, 0, lines.join("\n"))
    assert.ok(
      lines.some(
        (line) =>
          line ===
          "match         index=endpoint sourcetype=acme:process field=process_command_line " +
            "type=string coverage=96% samples=" +
            "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe -NoProfile -Command Get-Process | " +
            "C:\\Windows\\System32\\cmd.exe /c whoami | " +
            "C:\\Program Files\\Acme\\Agent\\agent.exe --run",
      ),
      `expected the process field with its coverage and samples, got:\n${lines.join("\n")}`,
    )
    assert.ok(lines.some((line) => /^summary\s+1 match\(es\)/.test(line)))
  })

  test("reports a field nobody carries as not-found, not as an empty result", async () => {
    const { code, lines } = await collect("signature_status")
    assert.equal(code, 1)
    assert.ok(
      lines.some((line) => /^not-found\s+no index\/sourcetype reports `signature_status`/.test(line)),
      `expected an explicit not-found, got:\n${lines.join("\n")}`,
    )
  })

  test("narrows to one index, and reports the narrowing", async () => {
    const { code, lines } = await collect("process_command_line", { index: "auth" })
    assert.equal(code, 1)
    assert.ok(lines.some((line) => /^not-found\s+.*across auth index\(es\)/.test(line)))
    assert.ok(!lines.some((line) => line.includes("sourcetype=acme:process")))
  })

  test("refuses an index the provider does not report", async () => {
    const { code, lines } = await collect("process_command_line", { index: "nowhere" })
    assert.equal(code, 1)
    assert.ok(
      lines.some((line) => /no index named `nowhere`/.test(line) && /`endpoint`/.test(line)),
      `expected the refusal to list the reported indexes, got:\n${lines.join("\n")}`,
    )
  })

  test("a provider that cannot be asked is an error, not an absence", async () => {
    const { code, lines } = await collect("process_command_line", {
      splunk: new FakeSplunkProvider({ unavailable: true }),
    })
    assert.equal(code, 1)
    assert.ok(
      lines.some((line) => /^cannot collect:/.test(line)),
      `expected the provider failure to be named, got:\n${lines.join("\n")}`,
    )
  })
})

describe("data-all — indexes, sourcetypes and accelerated data models", () => {
  test("lists every index and sourcetype, and the accelerated model", async () => {
    const { code, lines } = await all()
    assert.equal(code, 0, lines.join("\n"))

    assert.ok(lines.some((line) => /^index\s+endpoint events=1450000\b/.test(line)))
    assert.ok(lines.some((line) => /^index\s+network events=820000\b/.test(line)))
    assert.ok(lines.some((line) => /^index\s+auth events=310000\b/.test(line)))
    assert.ok(
      lines.some((line) =>
        /^sourcetype\s+acme:process index=endpoint events=1200000\b/.test(line),
      ),
      `expected the process sourcetype, got:\n${lines.join("\n")}`,
    )

    assert.ok(
      lines.some((line) => /^datamodel\s+Endpoint\.Processes model=Endpoint accelerated=yes/.test(line)),
      `expected the accelerated model, got:\n${lines.join("\n")}`,
    )
    assert.ok(
      !lines.some((line) => /^datamodel\s+Endpoint\.Files/.test(line)),
      "a model the knowledge plane documents as NOT accelerated must not be listed as one",
    )
    // The claim's provenance is on the output: documented, not observed.
    assert.ok(lines.some((line) => /^datamodel-src\s+knowledge/.test(line)))
    assert.ok(lines.some((line) => /^summary\s+3 index\(es\), 5 sourcetype\(s\), 1 accelerated/.test(line)))
  })

  test("an unavailable knowledge plane is a warning, and the live half still prints", async () => {
    const { code, lines } = await all({
      knowledge: new FakeKnowledgeProvider({ unavailable: true }),
    })
    assert.equal(code, 1)
    assert.ok(lines.some((line) => /^index\s+endpoint\b/.test(line)))
    assert.ok(
      lines.some((line) => /^warning\s+datamodel knowledge unavailable:/.test(line)),
      `expected the missing data-model source to be stated, got:\n${lines.join("\n")}`,
    )
  })

  test("a provider that cannot be asked is an error, not an empty estate", async () => {
    const { code, lines } = await all({ splunk: new FakeSplunkProvider({ unavailable: true }) })
    assert.equal(code, 1)
    assert.ok(lines.some((line) => /^cannot list:/.test(line)))
  })

  test("does not print another enterprise's models beside this estate", async () => {
    // One enterprise's documentation is not another's configuration. When no
    // knowledge provider was supplied, the models are UNKNOWN — not ACME's.
    const lines: string[] = []
    const code = await runDataAll({
      write: (line) => lines.push(line),
      dependencies: { splunk: new FakeSplunkProvider() },
    })
    assert.equal(code, 1)
    assert.ok(lines.some((line) => /^index\s+endpoint\b/.test(line)))
    assert.ok(
      lines.some((line) =>
        /^warning\s+datamodel knowledge unavailable: no knowledge provider is configured/.test(line),
      ),
      `expected the knowledge gap to be stated, got:\n${lines.join("\n")}`,
    )
    assert.ok(
      !lines.some((line) => /^datamodel\s+Endpoint\./.test(line)),
      "the synthetic corpus's models must not be presented as this estate's",
    )
  })
})

describe("there is no synthetic fallback for a data-plane reading", () => {
  test("data-collect refuses with no live endpoint, instead of answering from a fake", async () => {
    const lines: string[] = []
    const code = await runDataCollect({
      field: "process_command_line",
      env: {},
      write: (line) => lines.push(line),
    })
    assert.equal(code, 2)
    assert.ok(
      lines.some((line) => /^cannot collect: .*no live search endpoint is configured/.test(line)),
      `expected the refusal, got:\n${lines.join("\n")}`,
    )
    assert.ok(
      !lines.some((line) => line.startsWith("field ") || line.startsWith("match ")),
      "a refused command must not produce a reading",
    )
  })

  test("data-all refuses with no live endpoint, instead of answering from a fake", async () => {
    const lines: string[] = []
    const code = await runDataAll({ env: {}, write: (line) => lines.push(line) })
    assert.equal(code, 2)
    assert.ok(
      lines.some((line) => /^cannot list: .*no live search endpoint is configured/.test(line)),
      `expected the refusal, got:\n${lines.join("\n")}`,
    )
    assert.ok(!lines.some((line) => line.startsWith("index ")))
  })
})
