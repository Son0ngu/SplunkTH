import assert from "node:assert/strict"
import { describe, test } from "node:test"

import { policyFor } from "../src/access/http-policy.ts"

describe("frontend HTTP policy", () => {
  test("keeps health and identity public to signed-in sessions", () => {
    assert.equal(policyFor("GET", "/api/status")?.capability, undefined)
    assert.equal(policyFor("GET", "/api/me")?.capability, undefined)
  })

  test("protects data, hunt and human-decision routes", () => {
    assert.equal(policyFor("GET", "/api/data/all")?.capability, "data.read")
    assert.equal(policyFor("POST", "/api/hunts")?.capability, "hunt.start")
    assert.equal(policyFor("GET", "/api/hunts/run-1/events")?.capability, "data.unmask")
    assert.equal(policyFor("POST", "/api/hunts/run-1/finding")?.capability, "detection.review")
    assert.equal(policyFor("POST", "/api/hunts/run-1/routine")?.capability, "hunt.start")
    // An investigation reads Splunk as a routine check does; the ledger shows entity values, like the trace.
    assert.equal(policyFor("POST", "/api/hunts/run-1/investigate")?.capability, "hunt.start")
    assert.equal(policyFor("GET", "/api/hunts/run-1/ledger")?.capability, "data.unmask")
    assert.equal(policyFor("POST", "/api/hunts/stop")?.capability, "hunt.start")
    assert.equal(policyFor("POST", "/api/hunts/delete")?.capability, "soc.manage")
    assert.equal(policyFor("POST", "/api/approvals/a-1/decision")?.capability, "evidence.approve")
  })
})
