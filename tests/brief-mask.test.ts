/**
 * The brief a model outside the estate sees: the estate's names replaced by
 * stable placeholders, the words that say what the brief means left alone.
 */

import assert from "node:assert/strict"
import { describe, it } from "node:test"

import { maskBrief } from "../src/threat-hunting/planning/brief-mask.ts"

describe("masking a brief", () => {
  const brief =
    "External IP 23.22.63.114 brute-forces https://portal.corp.example/admin/index.php at 10:20:30. " +
    "Host web01.corp.local, fe80::1 and ::ffff:10.0.0.5, user CORP\\bob.smith, mail bob@corp.vn, " +
    "path C:\\Users\\bob.smith\\AppData\\osk.exe; then cmd.exe ran powershell.exe. Again 23.22.63.114. Version v1.2.3, e.g. 3.5 times."
  const { text, replaced } = maskBrief(brief)

  it("replaces addresses, hosts, emails and accounts, the same value always by the same placeholder", () => {
    for (const value of ["23.22.63.114", "portal.corp.example", "web01.corp.local", "fe80::1", "10.0.0.5", "CORP\\bob.smith", "bob@corp.vn", "\\bob.smith\\"]) {
      assert.ok(!text.includes(value), `${value} is still in: ${text}`)
    }
    assert.equal(text.match(/<IP_\d+>/g)?.length, 4, text)
    assert.equal(new Set(text.match(/<IP_\d+>/g)).size, 3, "23.22.63.114 twice is one placeholder")
    assert.deepEqual(replaced, { IP: 3, EMAIL: 1, HOST: 2, USER: 2 })
  })

  it("keeps file names, times, versions and the words that carry the meaning", () => {
    for (const kept of ["brute-forces", "/admin/index.php", "10:20:30", "osk.exe", "cmd.exe", "powershell.exe", "v1.2.3", "e.g.", "3.5 times", "External IP"]) {
      assert.ok(text.includes(kept), `${kept} was masked: ${text}`)
    }
  })

  it("keeps a dotted path segment, whatever its extension, and still masks the host before it", () => {
    const { text: path } = maskBrief("curl https://vpn.corp.example/global-protect/login.esp and C:\\Program Files\\app\\agent.cfgx")
    assert.match(path, /^curl https:\/\/<HOST_1>\/global-protect\/login\.esp /, path)
    assert.ok(path.includes("agent.cfgx"), path)
  })
})
