import assert from "node:assert/strict"
import { describe, test } from "node:test"

import { authorize, capabilitiesOf, LOCAL_OPERATOR } from "../src/access/principal.ts"
import { CAPABILITIES, parseRole, ROLE_CAPABILITIES, ROLES } from "../src/access/roles.ts"

describe("console roles and capabilities", () => {
  test("lists every closed-set member once", () => {
    assert.equal(CAPABILITIES.length, 22)
    assert.equal(new Set(CAPABILITIES).size, CAPABILITIES.length)
    assert.equal(new Set(ROLES).size, ROLES.length)
  })

  test("keeps platform administration separate from SOC data", () => {
    assert.deepEqual(ROLE_CAPABILITIES.admin, ["admin.platform"])
    assert.equal(ROLES.filter((role) => ROLE_CAPABILITIES[role].includes("detection.review")).length, 1)
    assert.equal(ROLES.filter((role) => ROLE_CAPABILITIES[role].includes("response.approve")).length, 1)
    assert.equal(ROLES.filter((role) => ROLE_CAPABILITIES[role].includes("lab.approve")).length, 1)
  })

  test("gives the unauthenticated legacy operator every capability", () => {
    assert.deepEqual(capabilitiesOf(LOCAL_OPERATOR), CAPABILITIES)
  })

  test("unions roles and explains allow and deny decisions", () => {
    const principal = { id: "u-17", kind: "user" as const, displayName: "Analyst", roles: ["viewer", "intel-analyst"] as const }
    assert.ok(capabilitiesOf(principal).includes("case.read"))
    assert.ok(capabilitiesOf(principal).includes("intel.manage"))
    assert.match(authorize({ ...principal, roles: ["analyst-t1"] }, "hunt.start", "hunt:new").reason, /role analyst-t1/)
    assert.match(authorize(principal, "evidence.approve", "hunt:1").reason, /lacks evidence\.approve/)
  })

  test("parses role names exactly", () => {
    assert.equal(parseRole("hunter"), "hunter")
    assert.equal(parseRole("Hunter"), undefined)
    assert.equal(parseRole("root"), undefined)
  })
})
