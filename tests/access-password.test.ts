import assert from "node:assert/strict"
import { describe, test } from "node:test"

import { hashPassword, verifyPassword } from "../src/access/password.ts"

describe("local console passwords", () => {
  test("stores a salted scrypt digest and verifies only the original password", async () => {
    const first = await hashPassword("Long-enough-password-1!")
    const second = await hashPassword("Long-enough-password-1!")
    assert.notEqual(first, second)
    assert.equal(first.includes("Long-enough-password-1!"), false)
    assert.equal(await verifyPassword("Long-enough-password-1!", first), true)
    assert.equal(await verifyPassword("wrong-password", first), false)
  })

  test("refuses short passwords and malformed digests", async () => {
    await assert.rejects(() => hashPassword("short"), /10 to 128/)
    assert.equal(await verifyPassword("anything-long", "not-a-digest"), false)
  })
})
