/**
 * Redaction tests.
 *
 * This module is the only thing standing between a live credential and a
 * terminal scrollback, a CI log, or a pasted bug report. It is deliberately
 * over-eager, so these tests check both directions: that real secret shapes go,
 * and that ordinary text survives intact.
 */

import { test } from "node:test"
import assert from "node:assert/strict"

import { containsSecret, redactSecrets, redactValue, REDACTED } from "../src/util/redact.ts"

test("an Authorization header is redacted but keeps its label", () => {
  const out = redactSecrets("Authorization: Bearer sk-ant-abc123def456ghi789")
  assert.ok(!out.includes("sk-ant-abc123def456ghi789"), "the key must be gone")
  assert.match(out, /authorization/i, "the label survives, so the log is still useful")
  assert.ok(out.includes(REDACTED))
})

test("a bare bearer token is redacted", () => {
  const out = redactSecrets("sending with Bearer eyJhbGciOiJIUzI1NiJ9.payload.signature")
  assert.ok(!out.includes("eyJhbGciOiJIUzI1NiJ9"))
})

test("key=value assignments are redacted for the names that matter", () => {
  const cases = [
    "api_key=abcdef123456",
    "API-KEY: abcdef123456",
    "access_token=abcdef123456",
    "client_secret=abcdef123456",
    "password=hunter2hunter2",
    "DEEPSEEK_API_KEY=sk-abcdef1234567890",
  ]
  for (const input of cases) {
    const out = redactSecrets(input)
    assert.ok(
      !/abcdef123456|hunter2hunter2/.test(out),
      `"${input}" leaked: ${out}`,
    )
  }
})

test("provider key shapes are redacted even without a label", () => {
  assert.ok(!redactSecrets("here it is sk-ant-api03-XyZ_1234567890").includes("XyZ_1234567890"))
  assert.ok(!redactSecrets("here it is sk-proj-AbCdEf1234567890xyz").includes("AbCdEf1234567890xyz"))
})

test("private key blocks are removed whole", () => {
  const pem = [
    "-----BEGIN RSA PRIVATE KEY-----",
    "MIIEowIBAAKCAQEA1234567890abcdef",
    "-----END RSA PRIVATE KEY-----",
  ].join("\n")
  const out = redactSecrets(`key material:\n${pem}\ndone`)
  assert.ok(!out.includes("MIIEowIBAAKCAQEA"))
  assert.ok(out.includes("key material:"), "surrounding text is preserved")
  assert.ok(out.includes("done"))
})

test("cookie headers are redacted", () => {
  const out = redactSecrets("Cookie: session=abcdef123456; token=xyz789")
  assert.ok(!out.includes("abcdef123456"))
  assert.ok(!out.includes("xyz789"))
})

test("redaction is idempotent", () => {
  const once = redactSecrets("Authorization: Bearer sk-ant-abc123def456")
  const twice = redactSecrets(once)
  assert.equal(once, twice, "running the redactor again must not nest markers")
})

test("ordinary text is left alone", () => {
  const cases = [
    "Read target.c and report the function signature",
    "wrote 42 bytes to /home/sbx/Work/SplunkTH/src/main.ts",
    "the file returns 42",
    "error: ENOENT: no such file or directory, open 'missing.c'",
    "  tool: Bash\n  command: ls -la src",
    "permission: DENY — path is outside workspace",
  ]
  for (const input of cases) {
    assert.equal(redactSecrets(input), input, `over-redacted: "${input}"`)
  }
})

test("containsSecret reports both directions", () => {
  assert.equal(containsSecret("Authorization: Bearer sk-ant-abc123def456ghi"), true)
  assert.equal(containsSecret("just some normal output"), false)
})

test("redactValue handles an Error and includes a redacted stack", () => {
  const error = new Error("failed calling https://api.test/v1?api_key=sk-abcdef1234567890")
  const out = redactValue(error)
  assert.ok(!out.includes("sk-abcdef1234567890"))
  assert.match(out, /failed calling/)
})

test("a non-Error value is stringified and redacted", () => {
  assert.ok(!redactValue({ token: "sk-abcdef1234567890" }).includes("sk-abcdef1234567890"))
  assert.ok(!redactValue("Bearer sk-ant-abcdef1234567890").includes("sk-ant-abcdef1234567890"))
  // A circular structure must not throw.
  const circular: Record<string, unknown> = {}
  circular.self = circular
  assert.doesNotThrow(() => redactValue(circular))
})

test("a URL carrying a key in the query is redacted", () => {
  const out = redactSecrets("GET https://api.example.com/v1/models?api_key=abcdef123456")
  assert.ok(!out.includes("abcdef123456"))
  assert.match(out, /api\.example\.com/, "the URL itself is still visible")
})
