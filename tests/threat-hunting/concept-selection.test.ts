/**
 * TH7C §1/§29: telemetry-concept selection is deterministic and signal-driven.
 *
 * WHAT THIS FILE IS DEFENDING AGAINST
 *
 * The TH7B end-to-end hunt produced a hunt that was green in every ledger and
 * reported the wrong answer. The evidence search ran against `file creation`
 * — a concept that structurally cannot carry a command line — so the analyzer
 * truthfully reported `neutral` about a host that had downloaded a payload.
 * Nothing failed; the search simply asked the wrong question.
 *
 * Two plausible selection rules caused it, and both are tested here as NEGATIVE
 * cases, because the way they fail is invisible in a passing hunt:
 *
 *   - **declaration order** — pick `mappings.at(0)`, i.e. whichever concept the
 *     mapper emitted first;
 *   - **`requiredTelemetry` order** — pick the first required concept, which for
 *     this behaviour is `file creation` because the list reads
 *     `["file creation", "process creation"]`.
 *
 * So the permutation tests below are not stylistic. "Reordering the input does
 * not change the answer" is the exact property that separates the working rule
 * from the two broken ones, and it is the only form of the assertion under
 * which the broken rules actually fail.
 *
 * Every test asserts on the SELECTED CONCEPT and not on the reason string: a
 * policy that produced the right concept for the wrong reason would pass a
 * reason-based assertion and still be an accident waiting to happen.
 */

import assert from "node:assert/strict"
import { describe, it } from "node:test"

import { selectConcept } from "../../src/threat-hunting/autonomy/concept-selection.ts"
import { derived } from "../../src/threat-hunting/types/provenance.ts"
import type { TelemetryMapping } from "../../src/threat-hunting/types/telemetry.ts"
import type { ThreatBehavior } from "../../src/threat-hunting/types/threat.ts"

// ── fixtures ────────────────────────────────────────────────────────────────

/**
 * The canonical behaviour: a PowerShell process downloads a payload and runs it
 * with a hidden window. This is §24's objective and the one that broke.
 */
function behaviour(overrides: Partial<ThreatBehavior> = {}): ThreatBehavior {
  return {
    id: "behavior-h",
    inputId: "input-h",
    summary: "a PowerShell process retrieves a remote payload and executes it",
    actions: [],
    entities: [{ type: "process", value: "powershell.exe", role: "actor" }],
    process: {
      createsProcess: true,
      commandLineRelevant: true,
      parentChildRelevant: false,
      notes: [],
    },
    network: {
      makesNetworkConnection: true,
      contactsExternalEndpoint: true,
      downloadsPayload: true,
      notes: [],
    },
    authentication: {
      involvesLogon: false,
      touchesCredentials: false,
      modifiesAccounts: false,
      notes: [],
    },
    file: {
      createsFile: true,
      modifiesFile: false,
      writesThenExecutes: true,
      notes: [],
    },
    requiredTelemetryConcepts: ["file creation", "process creation"],
    uncertainty: [],
    provenance: derived("input-h", 0.5),
    ...overrides,
  }
}

/**
 * A mapping with the given concept. `fields` defaults to the entity fields that
 * appear in EVERY concept — which is precisely why entity-field membership is
 * useless as a discriminator.
 */
function mapping(
  concept: string,
  overrides: Partial<TelemetryMapping> = {},
): TelemetryMapping {
  return {
    id: `mapping-${concept.replace(/\s+/g, "-")}`,
    hypothesisId: "hypothesis-h",
    observable: "process execution",
    concept,
    index: "endpoint",
    sourcetype: `acme:${concept.replace(/\s+/g, "-")}`,
    fieldMapping: { host: "host_name", user: "user_name" },
    confidence: 0.9,
    provenance: derived("test", 0.9),
    verification: "verified",
    reason: `test fixture for ${concept}`,
    ...overrides,
  }
}

/** The concept a selection picked, or a loud failure if there was none. */
function selectedConcept(
  behaviour_: ThreatBehavior,
  mappings: readonly TelemetryMapping[],
  requested: readonly string[] = [],
): string {
  const selection = selectConcept(behaviour_, mappings, requested)
  assert.ok(selection !== undefined, "the policy returned no selection")
  return selection.selected.concept
}

// ── §29: the selection survives reordering of every input list ──────────────

describe("§29 — reordering the inputs does not change the selected concept", () => {
  it("reordering `mappings` does not change the selection", () => {
    // The trapped rule is `mappings.at(0)`. Under it, this test fails on the
    // second permutation, because the file concept is emitted first.
    const file = mapping("file creation", {
      fieldMapping: { host: "host_name", file: "file_name", path: "file_path" },
    })
    const process = mapping("process creation", {
      fieldMapping: {
        host: "host_name",
        "process name": "process_name",
        "command line": "process_command_line",
      },
    })

    const forward = selectedConcept(behaviour(), [file, process])
    const reverse = selectedConcept(behaviour(), [process, file])

    assert.equal(forward, "process creation")
    assert.equal(reverse, forward, "array order decided the concept")
  })

  it("reordering `requiredTelemetry` does not change the selection", () => {
    // The trapped rule is "first required concept matched". `requiredTelemetry`
    // is not read by the policy at all, and this is the assertion that pins it:
    // both orderings must agree.
    const mappings = [
      mapping("file creation", { fieldMapping: { host: "host_name", file: "file_name" } }),
      mapping("process creation", {
        fieldMapping: { host: "host_name", "command line": "process_command_line" },
      }),
    ]

    const fileFirst = selectedConcept(
      behaviour({ requiredTelemetryConcepts: ["file creation", "process creation"] }),
      mappings,
    )
    const processFirst = selectedConcept(
      behaviour({ requiredTelemetryConcepts: ["process creation", "file creation"] }),
      mappings,
    )

    assert.equal(fileFirst, "process creation")
    assert.equal(processFirst, fileFirst, "`requiredTelemetry` order decided the concept")
  })

  it("an entity field present in every concept does not decide the winner", () => {
    // `host`→`host_name` appears in BOTH concepts. A rule that selects by
    // entity-field membership has no way to choose here and falls through to
    // array order; the policy chooses on the behaviour signal instead.
    const mappings = [
      mapping("file creation"),
      mapping("process creation"),
      mapping("network connection"),
    ]

    // Every concept carries the identical field set, so only the behaviour can
    // distinguish them — and reversing the array must not matter.
    const forward = selectedConcept(behaviour(), mappings)
    const reverse = selectedConcept(behaviour(), [...mappings].reverse())

    assert.equal(forward, "process creation")
    assert.equal(reverse, forward)

    // And the selection is not an artefact of one concept happening to carry
    // more fields: they all carry the same two.
    for (const m of mappings) assert.equal(Object.keys(m.fieldMapping).length, 2)
  })
})

// ── §29: the behaviour signal is what decides ──────────────────────────────

describe("§29 — the behaviour's signal selects the concept", () => {
  it("selects request telemetry over a generic network event for web reconnaissance", () => {
    const webRecon = behaviour({
      process: { createsProcess: false, commandLineRelevant: false, parentChildRelevant: false, notes: [] },
      network: { makesNetworkConnection: true, contactsExternalEndpoint: true, downloadsPayload: false, notes: [] },
      file: { createsFile: false, modifiesFile: false, writesThenExecutes: false, notes: [] },
      requiredTelemetryConcepts: ["http request", "network connection"],
    })

    assert.equal(
      selectedConcept(webRecon, [
        mapping("network connection", { sourcetype: "XmlWinEventLog" }),
        mapping("http request", {
          sourcetype: "stream:http",
          fieldMapping: { source: "c_ip", request: "request", user_agent: "http_user_agent" },
        }),
      ]),
      "http request",
    )
  })

  it("`commandLineRelevant` picks the process concept over a file concept that sorts first", () => {
    const selection = selectConcept(behaviour(), [
      mapping("file creation", { fieldMapping: { file: "file_name" } }),
      mapping("process creation", { fieldMapping: { "command line": "process_command_line" } }),
    ])

    assert.ok(selection !== undefined)
    assert.equal(selection.selected.concept, "process creation")
    // The winner won on SIGNAL, so the tie-break did not decide and the result
    // is not ambiguous.
    assert.deepEqual([...selection.ambiguous], [])
    assert.match(selection.reason, /behaviour signal/i)
  })

  it("`downloadsPayload` alone is enough to prefer the command-line concept", () => {
    // The command line is not explicitly relevant, but a download still shows
    // up in process telemetry — and NOT in a file-event query.
    const downloadOnly = behaviour({
      process: { createsProcess: false, commandLineRelevant: false, parentChildRelevant: false, notes: [] },
      file: { createsFile: false, modifiesFile: false, writesThenExecutes: false, notes: [] },
    })

    assert.equal(
      selectedConcept(downloadOnly, [
        mapping("file creation", { fieldMapping: { file: "file_name" } }),
        mapping("process creation", { fieldMapping: { "command line": "process_command_line" } }),
      ]),
      "process creation",
    )
  })

  it("an authentication behaviour selects the logon concept", () => {
    const logon = behaviour({
      process: { createsProcess: false, commandLineRelevant: false, parentChildRelevant: false, notes: [] },
      network: { makesNetworkConnection: false, contactsExternalEndpoint: false, downloadsPayload: false, notes: [] },
      file: { createsFile: false, modifiesFile: false, writesThenExecutes: false, notes: [] },
      authentication: { involvesLogon: true, touchesCredentials: false, modifiesAccounts: false, notes: [] },
    })

    assert.equal(
      selectedConcept(logon, [
        mapping("process creation", { fieldMapping: { "command line": "process_command_line" } }),
        mapping("authentication", { fieldMapping: { user: "user_name", src: "src_ip" } }),
      ]),
      "authentication",
    )
  })

  it("a pure file behaviour selects the file concept", () => {
    const fileOnly = behaviour({
      process: { createsProcess: false, commandLineRelevant: false, parentChildRelevant: false, notes: [] },
      network: { makesNetworkConnection: false, contactsExternalEndpoint: false, downloadsPayload: false, notes: [] },
      file: { createsFile: true, modifiesFile: true, writesThenExecutes: false, notes: [] },
    })

    assert.equal(
      selectedConcept(fileOnly, [
        mapping("process creation", { fieldMapping: { "command line": "process_command_line" } }),
        mapping("file creation", { fieldMapping: { file: "file_name" } }),
      ]),
      "file creation",
    )
  })
})

// ── §1: an ambiguous tie is RECORDED, never hidden ─────────────────────────

describe("§1 — an equally-ranked tie is explicit, not silent", () => {
  it("populates `ambiguous` and picks a stable winner across permutations", () => {
    // Two concepts the behaviour says nothing about, so both rank last and the
    // tie-break decides. This is the case §1 forbids hiding.
    const unranked = behaviour({
      process: { createsProcess: false, commandLineRelevant: false, parentChildRelevant: false, notes: [] },
      network: { makesNetworkConnection: false, contactsExternalEndpoint: false, downloadsPayload: false, notes: [] },
      file: { createsFile: false, modifiesFile: false, writesThenExecutes: false, notes: [] },
    })
    const mappings = [
      mapping("registry modification", { fieldMapping: { key: "registry_key" } }),
      mapping("dns query", { fieldMapping: { query: "dns_query" } }),
    ]

    const forward = selectConcept(unranked, mappings)
    const reverse = selectConcept(unranked, [...mappings].reverse())

    assert.ok(forward !== undefined && reverse !== undefined)
    // The decision is EXPLICIT: both concepts are named as tied.
    assert.equal(forward.ambiguous.length, 2)
    assert.deepEqual([...forward.ambiguous].sort(), ["dns query", "registry modification"])
    // And the tie-break is STABLE — it does not depend on input order.
    assert.equal(forward.selected.concept, reverse.selected.concept)
    assert.match(forward.reason, /tie-break/i)
  })

  it("records the ambiguity when two concepts the signal cannot separate tie", () => {
    // A behaviour with NO strong signal, so every candidate is unranked and the
    // tie-break alone decides — the case §1's prohibition is actually about.
    // Both concepts are named as tied rather than one being silently preferred.
    const unranked = behaviour({
      process: { createsProcess: false, commandLineRelevant: false, parentChildRelevant: false, notes: [] },
      network: { makesNetworkConnection: false, contactsExternalEndpoint: false, downloadsPayload: false, notes: [] },
      file: { createsFile: false, modifiesFile: false, writesThenExecutes: false, notes: [] },
    })

    const selection = selectConcept(unranked, [
      mapping("process creation", { fieldMapping: { "command line": "process_command_line" } }),
      mapping("network connection", { fieldMapping: { dest: "dest_host" } }),
    ])

    assert.ok(selection !== undefined)
    assert.equal(selection.ambiguous.length, 2)
    assert.ok(selection.ambiguous.includes("process creation"))
    assert.ok(selection.ambiguous.includes("network connection"))
    assert.match(selection.reason, /no concept matched/i)
  })

  it("separates two concepts by signal RANK even when both carry the signal", () => {
    // The command line is the indicator, so `process creation` outranks the
    // network concept even though a download is visible from both sides. This
    // is why the list is ordered rather than a set: preference among
    // signal-bearing concepts is itself part of the decision.
    const selection = selectConcept(behaviour(), [
      mapping("network connection", { fieldMapping: { dest: "dest_host" } }),
      mapping("process creation", { fieldMapping: { "command line": "process_command_line" } }),
    ])

    assert.ok(selection !== undefined)
    assert.equal(selection.selected.concept, "process creation")
    assert.deepEqual([...selection.ambiguous], [], "a ranked win is not a tie")
  })

  it("keeps `ambiguous` empty when the signal decided outright", () => {
    const selection = selectConcept(
      behaviour({
        authentication: { involvesLogon: false, touchesCredentials: false, modifiesAccounts: false, notes: [] },
      }),
      [
        mapping("process creation", { fieldMapping: { "command line": "process_command_line" } }),
        mapping("registry modification", { fieldMapping: { key: "registry_key" } }),
      ],
    )

    assert.ok(selection !== undefined)
    assert.equal(selection.selected.concept, "process creation")
    assert.deepEqual([...selection.ambiguous], [], "a signal-driven win is not ambiguous")
  })
})

// ── §1: the policy is total and never selects an unusable concept ──────────

describe("§1 — only executable concepts are candidates", () => {
  it("never selects a concept the environment reports as absent", () => {
    // `absent` means live observation says the concept is not there. Selecting
    // it would produce a query the validator refuses — for a reason the planner
    // could not have anticipated, which §1 forbids.
    const selection = selectConcept(behaviour(), [
      mapping("process creation", { verification: "absent" }),
      mapping("file creation", { fieldMapping: { file: "file_name" } }),
    ])

    assert.ok(selection !== undefined)
    assert.equal(selection.selected.concept, "file creation")
    assert.ok(
      !selection.considered.includes("process creation"),
      "an absent concept must not appear among those considered",
    )
  })

  it("returns `undefined` when no concept is executable", () => {
    // Not an exception and not a fallback: the caller must be able to tell
    // "nothing may be queried" apart from "this concept was chosen".
    const selection = selectConcept(behaviour(), [
      mapping("process creation", { verification: "absent" }),
      mapping("file creation", { verification: "absent" }),
    ])

    assert.equal(selection, undefined)
  })

  it("returns `undefined` for an empty mapping list", () => {
    assert.equal(selectConcept(behaviour(), []), undefined)
  })
})

// ── §1: an explicit request is honoured, exactly ───────────────────────────

describe("§1 — an explicit request selects by exact name", () => {
  it("honours a requested concept that is executable", () => {
    // The planner named it deliberately on an aggregate; second-guessing that
    // would make the policy unaccountable for its own decisions.
    assert.equal(
      selectedConcept(
        behaviour(),
        [
          mapping("process creation", { fieldMapping: { "command line": "process_command_line" } }),
          mapping("file creation", { fieldMapping: { file: "file_name" } }),
        ],
        ["file creation"],
      ),
      "file creation",
    )
  })

  it("ignores a requested concept that is absent, rather than failing", () => {
    assert.equal(
      selectedConcept(
        behaviour(),
        [
          mapping("process creation", { fieldMapping: { "command line": "process_command_line" } }),
          mapping("file creation", { verification: "absent" }),
        ],
        ["file creation"],
      ),
      "process creation",
    )
  })

  it("matches a requested concept by EXACT name, never by substring", () => {
    // Substring matching would let `"process"` silently match
    // `"process creation"`, which is the guessing this policy exists to remove.
    // The fallback here is the signal-driven winner, NOT the concept the
    // partial name resembles — which is the assertion that pins exactness.
    const mappings = [
      mapping("process creation", { fieldMapping: { "command line": "process_command_line" } }),
      mapping("network connection", { fieldMapping: { dest: "dest_host" } }),
    ]

    // `"process"` is a prefix of `process creation` and must still not match.
    const selection = selectConcept(behaviour(), mappings, ["process"])
    assert.ok(selection !== undefined)
    assert.equal(selection.selected.concept, "process creation")
    assert.match(
      selection.reason,
      /behaviour signal/i,
      "a partial name must not be treated as a request",
    )

    // Proof it is not a coincidence: the signal-driven fallback would pick
    // `network connection` for a behaviour whose ONLY signal is the network.
    // Note `downloadsPayload` must be off — a payload download is precisely the
    // signal that promotes the process concept, so leaving it on would make the
    // fallback `process creation` and prove nothing about the partial name.
    const networkOnly = behaviour({
      process: { createsProcess: false, commandLineRelevant: false, parentChildRelevant: false, notes: [] },
      network: { makesNetworkConnection: true, contactsExternalEndpoint: true, downloadsPayload: false, notes: [] },
      file: { createsFile: false, modifiesFile: false, writesThenExecutes: false, notes: [] },
    })
    const fallback = selectConcept(networkOnly, mappings, ["process"])
    assert.ok(fallback !== undefined)
    assert.equal(
      fallback.selected.concept,
      "network connection",
      "the requested prefix did not select anything — the fallback did",
    )
  })
})

// ── §1: the decision is auditable ──────────────────────────────────────────

describe("§1 — the decision records what it considered", () => {
  it("lists every executable candidate, and explains itself", () => {
    const selection = selectConcept(behaviour(), [
      mapping("file creation", { fieldMapping: { file: "file_name" } }),
      mapping("process creation", { fieldMapping: { "command line": "process_command_line" } }),
      mapping("registry modification", { verification: "absent" }),
    ])

    assert.ok(selection !== undefined)
    assert.deepEqual(
      [...selection.considered].sort(),
      ["file creation", "process creation"],
      "the audited alternatives are the candidates, not the whole input",
    )
    assert.ok(selection.reason.length > 0, "a decision without a reason is not auditable")
  })
})
