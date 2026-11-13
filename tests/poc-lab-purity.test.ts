/**
 * The server never runs a PoC, a container or a kit: the lab modules import
 * nothing that could start a process, touch the disk or open a socket, and the
 * console server has no child process at all.
 */

import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import { describe, test } from "node:test"

const LAB_MODULES = [
  "src/threat-hunting/planning/poc-lab.ts",
  "src/threat-hunting/planning/poc-lab-reader.ts",
  "src/threat-hunting/planning/poc-research.ts",
  "src/threat-hunting/runtime/poc-lab-store.ts",
  "src/threat-hunting/runtime/lab-generation.ts",
]

describe("lab kit purity", () => {
  test("lab modules import no process, file system or socket module", () => {
    for (const path of LAB_MODULES) {
      const source = readFileSync(path, "utf8")
      for (const module of ["child_process", "fs", "fs/promises", "net", "http", "https", "dgram", "worker_threads", "vm"]) {
        assert.doesNotMatch(source, new RegExp(`from "(node:)?${module}"`), `${path} imports ${module}`)
      }
    }
  })

  test("the console server starts no child process", () => {
    assert.doesNotMatch(readFileSync("src/cli/frontend-server.ts", "utf8"), /child_process/)
  })
})
