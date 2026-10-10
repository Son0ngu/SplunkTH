/**
 * §18's operation -> approval mapping, enforced.
 *
 * WHAT THIS FILE IS DEFENDING AGAINST
 *
 * §18 maps the three search operations onto approval:
 *
 *     metadata  -> ALLOW      schema/coverage discovery, reads no events
 *     aggregate -> ALLOW      counts and distributions, returns few rows
 *     evidence  -> ASK        bounded RAW EVENT retrieval, for human review
 *
 * Until this file existed, that mapping was **declared in prose and enforced by
 * nothing**. The chain that made it inert:
 *
 *   1. `splunkTool` declares a `splunk-search` resource, which
 *      `canonicalizeResources` passes through with
 *      `rawEventRequest: operation === "evidence"`.
 *   2. `isMutating` returns true only for a filesystem non-read resource
 *      (`src/types/permission.ts`), so a search is never a mutation.
 *      `tests/splunk-resource-kind.test.ts` case C PINS that — correctly, since
 *      a search cannot change the enterprise.
 *   3. `isReadOnlyFactSet` was therefore true for every search.
 *   4. So every profile's `readOnlyOnly` allow-rule (specificity 2) matched and
 *      outranked its empty-match ask/deny rule (specificity 0).
 *
 * Measured on the five profiles as shipped, before `requiresApproval` existed:
 * `run_evidence_search` AND `run_hunt` were **ALLOWED under all five**, `plan`
 * and `deny-prompts` included — profiles whose entire catch-all is DENY.
 * `run_hunt`'s `permissionHint({requiresPermission: true})` did not help: the
 * engine short-circuits only on `requiresPermission === false`.
 *
 * THE SHAPE OF THE FIX, AND WHY IT IS TESTED THIS WAY
 *
 * The fix is a second predicate beside `isMutating`, not a widening of it — so
 * `isMutating` keeps its meaning and case C keeps passing. This file drives the
 * REAL tool adapters through the REAL coordinator against the REAL compiled
 * profiles, because the defect was precisely a disagreement between three
 * modules that each looked right alone.
 *
 * The assertion that matters most is the P11 one: the decision must come from
 * `resources`, never from the `readOnly` hint. A test that only checked "an
 * evidence tool asks" would still pass if someone "fixed" this by reading
 * `facts.readOnly`, which would put a self-declared flag back in charge of
 * security.
 */

import assert from "node:assert/strict"
import { describe, it } from "node:test"

import { createPermissionEngine } from "../src/permissions/engine.ts"
import { createPermissionCoordinator } from "../src/permissions/coordinator.ts"
import { defaultHardConstraints } from "../src/permissions/constraints.ts"
import { compileProfile, getProfile, PROFILE_NAMES } from "../src/permissions/profiles.ts"
import { requiresApproval } from "../src/types/permission.ts"
import { createThreatHuntingTools } from "../src/threat-hunting/tools/register-threat-hunting-tools.ts"
import { FakeKnowledgeProvider } from "../src/threat-hunting/knowledge/fake-knowledge-provider.ts"
import { FakeSplunkProvider } from "../src/threat-hunting/splunk/fake-splunk-provider.ts"
import type {
  PermissionDecision,
  PermissionPreparationContext,
  ProfileName,
  ResourceAccess,
} from "../src/types/permission.ts"
import type { JsonValue } from "../src/types/json.ts"

const WORKSPACE = "/tmp/splunk-operation-approval-ws"

const coordinator = createPermissionCoordinator(createPermissionEngine())

const tools = createThreatHuntingTools({
  knowledge: new FakeKnowledgeProvider(),
  splunk: new FakeSplunkProvider(),
})

function toolNamed(name: string) {
  const found = tools.find((candidate) => candidate.descriptor.name === name)
  assert.ok(found !== undefined, `tool \`${name}\` is not registered`)
  return found
}

function contextFor(profile: ProfileName): PermissionPreparationContext {
  return {
    workingDirectory: WORKSPACE,
    workspaceRootRealPath: WORKSPACE,
    sessionId: "s-splunk-operation-approval",
    toolOrigin: "harness",
    signal: new AbortController().signal,
    rules: compileProfile(getProfile(profile), [], { workspaceRootRealPath: WORKSPACE }),
    hardConstraints: defaultHardConstraints(),
  }
}

/** Drive one tool through the real coordinator under one real profile. */
async function decide(
  toolName: string,
  input: JsonValue,
  profile: ProfileName,
): Promise<PermissionDecision> {
  const outcome = await coordinator.evaluate(toolNamed(toolName), input, contextFor(profile))
  return outcome.decision
}

/**
 * The engine's verdict on a hand-built fact set, for the cases where the point
 * is the RESOURCE rather than the tool — chiefly the P11 assertions, which have
 * to be able to lie in the `readOnly` hint on purpose.
 */
function decideFacts(
  resources: readonly ResourceAccess[],
  readOnly: boolean,
  profile: ProfileName,
): PermissionDecision {
  return createPermissionEngine().evaluate({
    facts: { toolName: "hand_built", readOnly, resources },
    rules: compileProfile(getProfile(profile), [], { workspaceRootRealPath: WORKSPACE }),
  })
}

function evidenceResource(): ResourceAccess {
  return {
    kind: "splunk-search",
    operation: "evidence",
    indexes: ["endpoint"],
    usesTransaction: false,
    usesJoin: false,
    usesMap: false,
    usesAllIndexes: false,
    rawEventRequest: true,
  }
}

function aggregateResource(): ResourceAccess {
  return {
    kind: "splunk-search",
    operation: "aggregate",
    indexes: ["endpoint"],
    usesTransaction: false,
    usesJoin: false,
    usesMap: false,
    usesAllIndexes: false,
    rawEventRequest: false,
  }
}

describe("§18 — the operation to approval mapping, on the real profiles", () => {
  it("metadata discovery is ALLOWED without a prompt", async () => {
    // `discover_telemetry` and `profile_fields` read no events; `estimate_search`
    // costs a query without running it. All three declare `metadata`.
    for (const name of ["discover_telemetry", "profile_fields"]) {
      const decision = await decide(name, {}, "ask")
      assert.equal(decision.kind, "allow", `${name} should not prompt`)
    }
    const estimate = await decide(
      "estimate_search",
      { indexes: ["endpoint"], lookbackSeconds: 3600 },
      "ask",
    )
    assert.equal(estimate.kind, "allow", "estimate_search should not prompt")
  })

  it("an aggregate search is ALLOWED without a prompt", async () => {
    const decision = await decide(
      "run_aggregate_search",
      { indexes: ["endpoint"], lookbackSeconds: 3600 },
      "ask",
    )
    assert.equal(decision.kind, "allow")
  })

  it("an EVIDENCE search ASKS — the mapping §18 states and nothing enforced", async () => {
    const decision = await decide(
      "run_evidence_search",
      { indexes: ["endpoint"], lookbackSeconds: 3600, maxEvents: 5 },
      "ask",
    )
    assert.equal(
      decision.kind,
      "ask",
      `§18 says evidence requires approval; got ${decision.kind}`,
    )
  })

  it("run_hunt ASKS, and not because of its own hint", async () => {
    // `run_hunt` declares `permissionHint({requiresPermission: true})`. That hint
    // is inert — the engine short-circuits only on `false` — so this asserts the
    // DECISION, which must hold whether or not anyone keeps that hint.
    const decision = await decide(
      "run_hunt",
      {
        id: "threat-1",
        kind: "poc",
        title: "PowerShell download cradle",
        text: "A PoC that runs IEX (New-Object Net.WebClient).DownloadString(...).",
      },
      "ask",
    )
    assert.equal(decision.kind, "ask")
  })

  it("the whole mapping holds across every profile", async () => {
    // One table, so a future profile cannot quietly opt out. `trusted` allows
    // evidence because that is what `trusted` MEANS — a profile the user chose,
    // not an accident of rule specificity. `plan` and `deny-prompts` deny it,
    // which is the behaviour that was silently missing.
    const expected: Record<ProfileName, "allow" | "ask" | "deny"> = {
      ask: "ask",
      "allow-edits": "ask",
      plan: "deny",
      "deny-prompts": "deny",
      trusted: "allow",
    }
    for (const profile of PROFILE_NAMES) {
      const decision = await decide(
        "run_evidence_search",
        { indexes: ["endpoint"], lookbackSeconds: 3600, maxEvents: 5 },
        profile,
      )
      assert.equal(
        decision.kind,
        expected[profile],
        `profile \`${profile}\`: evidence should be ${expected[profile]}, got ${decision.kind}`,
      )
    }
  })

  it("metadata and aggregate stay ALLOWED under every profile that allows reads", async () => {
    // The over-correction guard. "Deny all Splunk searches" would also have made
    // the evidence test pass, and would have been wrong: `plan` and
    // `deny-prompts` allow read-only work by design, and a search that returns
    // counts is read-only work.
    for (const profile of ["ask", "allow-edits", "plan", "deny-prompts", "trusted"] as const) {
      const aggregate = await decide(
        "run_aggregate_search",
        { indexes: ["endpoint"], lookbackSeconds: 3600 },
        profile,
      )
      assert.equal(aggregate.kind, "allow", `profile \`${profile}\` denied an aggregate search`)
    }
  })
})

describe("§18 — the decision comes from `resources`, never from the `readOnly` hint", () => {
  /**
   * Invariant P11. These two cases are the reason the fix could not be "read
   * `facts.readOnly`": a tool that declares its own approval requirement is a
   * tool that can decline to, and `splunkTool` literally sets
   * `readOnly: spec.operation !== "evidence"` — a hint derived from the same
   * field the security decision must be derived from independently.
   */

  it("a resource set that LIES `readOnly: true` over evidence still ASKS", () => {
    const decision = decideFacts([evidenceResource()], true, "ask")
    assert.equal(decision.kind, "ask", "the readOnly hint authorized a raw-evidence read")
  })

  it("a resource set that lies `readOnly: false` over an aggregate still ALLOWS", () => {
    // The mirror image: a false hint must not be able to force a prompt either,
    // because that would make the hint a control in the other direction.
    const decision = decideFacts([aggregateResource()], false, "ask")
    assert.equal(decision.kind, "allow")
  })

  it("`requiresApproval` is the predicate, and it is filesystem-blind", () => {
    assert.equal(requiresApproval(evidenceResource()), true)
    assert.equal(requiresApproval(aggregateResource()), false)
    assert.equal(
      requiresApproval({
        kind: "filesystem",
        operation: "write",
        requestedPath: "a.txt",
        resolvedPath: `${WORKSPACE}/a.txt`,
      }),
      false,
      "requiresApproval is about the §18 operation, not about mutation",
    )
  })
})
