/**
 * TASK 1.8 — PEAK-02's estate profile, reached from the CLI.
 *
 * WHAT THIS PROVES
 *
 * `--baseline` is a READING of the live plane, not a hunt: it asks the provider
 * what it actually has, lets `EstateProfiler.candidates()` decide which fields
 * can carry a group-by, and prints the outliers the ranker produced. The test
 * drives the same `runBaseline` the CLI calls, with the fake provider at the
 * provider seam.
 *
 * WHY THE FIELD CHOICE IS ASSERTED
 *
 * The defaults are the load-bearing part of a command that takes no dimensions.
 * The identity dimension and the value dimension are chosen from OBSERVED fields,
 * and the value dimension prefers a command-line-like column over raw coverage:
 * a process id is 100% covered and would make every host look exclusive for a
 * reason that is not behaviour. The first test pins both defaults, so a future
 * change to the preference order fails here rather than silently changing what
 * the profile is about.
 */

import { test, describe } from "node:test"
import assert from "node:assert/strict"

import { runBaseline } from "../src/cli/baseline-run.ts"
import { FakeSplunkProvider } from "../src/threat-hunting/splunk/fake-splunk-provider.ts"
import { SYNTHETIC_NOW } from "../src/threat-hunting/splunk/synthetic-environment.ts"

const NOW = (): Date => new Date(SYNTHETIC_NOW)

function provider(): FakeSplunkProvider {
  return new FakeSplunkProvider()
}

async function run(
  options: Partial<Parameters<typeof runBaseline>[0]> = {},
): Promise<{ code: number; lines: string[] }> {
  const lines: string[] = []
  const code = await runBaseline({
    index: "endpoint",
    concept: "process creation",
    write: (line) => lines.push(line),
    dependencies: { splunk: provider(), now: NOW },
    ...options,
  })
  return { code, lines }
}

describe("--baseline — PEAK-02 reached from the CLI", () => {
  test("profiles the synthetic estate and prints the outliers it ranked", async () => {
    const { code, lines } = await run()
    assert.equal(code, 0, `the profile failed; it said:\n${lines.join("\n")}`)

    // The defaults, stated together with the run they describe. `process_id` is
    // 100% covered and deliberately NOT chosen: it is an identity, not behaviour.
    assert.ok(
      lines.some(
        (line) =>
          line ===
          'profile       index=endpoint sourcetype=acme:process concept="process creation" ' +
            "entity=host_name value=process_command_line window=7d",
      ),
      `expected the chosen dimensions to be printed, got:\n${lines.join("\n")}`,
    )

    // The coverage floor is visible, not implicit: an offer below it says why it
    // was excluded, so a reviewer can see what the ranking could not consider.
    assert.ok(
      lines.some((line) => /^offer\s+process_id 100% usable/.test(line)),
      "every observed field should have its offer printed",
    )
    assert.ok(
      lines.some((line) => /^offer\s+parent_process_name 12% excluded/.test(line)),
      `expected the floor's exclusion to be stated, got:\n${lines.join("\n")}`,
    )

    assert.ok(
      lines.some((line) => /^baseline\s+profiled\b/.test(line)),
      `expected a profiled baseline, got:\n${lines.join("\n")}`,
    )
    assert.ok(
      lines.some((line) => /^guard\s+ALLOW$/.test(line)),
      "the run must report the guard's decision for its own query",
    )
    assert.ok(
      lines.some((line) => /^outlier\s+host-022\b/.test(line)),
      `expected the bring-your-own-device host to be ranked, got:\n${lines.join("\n")}`,
    )
  })

  test("honours explicit dimensions rather than the defaults", async () => {
    const { code, lines } = await run({
      entityField: "user_name",
      valueField: "process_name",
    })
    assert.equal(code, 0, `the profile failed; it said:\n${lines.join("\n")}`)
    assert.ok(
      lines.some((line) => /entity=user_name value=process_name/.test(line)),
      `expected the caller's dimensions, got:\n${lines.join("\n")}`,
    )
  })

  test("refuses an index the provider does not report, and names what it has", async () => {
    const { code, lines } = await run({ index: "nowhere" })
    assert.equal(code, 1)
    assert.ok(
      lines.some((line) => /no index named `nowhere`/.test(line) && /`endpoint`/.test(line)),
      `expected the refusal to list the reported indexes, got:\n${lines.join("\n")}`,
    )
  })

  test("refuses a sourcetype outside the chosen index", async () => {
    const { code, lines } = await run({ sourcetype: "acme:firewall" })
    assert.equal(code, 1)
    assert.ok(
      lines.some((line) => /no sourcetype `acme:firewall`/.test(line)),
      `expected the sourcetype refusal, got:\n${lines.join("\n")}`,
    )
  })

  test("refuses a lookback above the guard's ceiling instead of clamping it", async () => {
    const { code, lines } = await run({ lookbackDays: 8 })
    assert.equal(code, 2)
    assert.ok(
      lines.some((line) => /--lookback-days must be a whole number from 1 to 7/.test(line)),
      `expected the seven-day ceiling to be stated, got:\n${lines.join("\n")}`,
    )
    // The refusal happens before the provider is touched: no run was attempted,
    // so nothing can be mistaken for a profile of a wider window.
    assert.ok(!lines.some((line) => line.startsWith("profile ")))
  })
})
