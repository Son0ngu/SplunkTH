/**
 * Lab kits in the store: numbered generations under a lock, files written once
 * with their digest, an approval bound to that digest and to a second person,
 * and generations a restart interrupted marked failed.
 */

import assert from "node:assert/strict"
import { describe, it } from "node:test"

import { artifactDigest, sha256 } from "../src/threat-hunting/planning/poc-lab.ts"
import { ObservableSetError, PostgresObservableStore } from "../src/threat-hunting/runtime/observable-store.ts"
import { INTERRUPTED_REASON, PostgresPocLabStore, type LabFinish } from "../src/threat-hunting/runtime/poc-lab-store.ts"
import { NEEDS_DATABASE, withTestStore } from "./support/test-database.ts"

const NOW = () => new Date("2026-11-13T00:00:00.000Z")
const CVE = "CVE-2024-12345"
const FINISH: LabFinish = {
  state: "proposed",
  mode: "benign-reproducer",
  title: "t",
  reason: "r",
  research: { cveId: CVE },
  assessment: {},
  safety: {},
  pocSource: "{}",
  files: [{ path: "README.md", content: "# kit\n" }, { path: "poc.py", content: "print(0)\n" }],
}
const conflict = (error: unknown) => error instanceof ObservableSetError && error.status === 409

describe("lab kits in the store", { skip: NEEDS_DATABASE }, () => {
  async function approvedSet(sets: PostgresObservableStore, digest = "d"): Promise<string> {
    const set = await sets.create({
      title: "t", sourceKind: "advisory", sourceDigest: digest, maskedSource: "s", cveIds: [CVE], summary: "", model: "m", createdBy: "ana",
      observables: [{ stage: "attack", kind: "uri-path", value: "/x.php", quote: "to /x.php" }],
    })
    await sets.decide(set.id, { decision: "approved", by: "ana" })
    return set.id
  }

  it("numbers generations per set and CVE and refuses a second while one is generating", () =>
    withTestStore(async (store) => {
      const sets = new PostgresObservableStore(async () => store, { now: NOW })
      const labs = new PostgresPocLabStore(async () => store, { now: NOW })
      const proposed = await sets.create({ title: "p", sourceKind: "poc", sourceDigest: "p", maskedSource: "s", cveIds: [], summary: "", model: "m", createdBy: "ana", observables: [] })
      await assert.rejects(labs.begin(proposed.id, { cveId: CVE, model: "m", by: "ana" }), conflict)
      const setId = await approvedSet(sets)
      // Two at once: the lock makes one wait and then see the other.
      const results = await Promise.allSettled([labs.begin(setId, { cveId: CVE, model: "m", by: "ana" }), labs.begin(setId, { cveId: CVE, model: "m", by: "ana" })])
      assert.deepEqual(results.map((result) => result.status).sort(), ["fulfilled", "rejected"])
      const first = (results.find((result) => result.status === "fulfilled") as PromiseFulfilledResult<Awaited<ReturnType<typeof labs.begin>>>).value
      assert.equal(first.generation, 1)
      assert.equal(first.state, "generating")
      await labs.fail(setId, first.id, "the reading model failed")
      const second = await labs.begin(setId, { cveId: CVE, model: "m", by: "ana", target: { strategy: "external", version: "2.3.0" } })
      assert.equal(second.generation, 2)
      assert.deepEqual(second.target, { strategy: "external", version: "2.3.0" })
      assert.equal((await labs.begin(setId, { cveId: "CVE-2024-99999", model: "m", by: "ana" })).generation, 1)
      assert.equal((await labs.get(setId, first.id)).state, "failed")
    }))

  it("writes the files once with their digest and finishes only a generation still running", () =>
    withTestStore(async (store) => {
      const sets = new PostgresObservableStore(async () => store, { now: NOW })
      const labs = new PostgresPocLabStore(async () => store, { now: NOW })
      const setId = await approvedSet(sets)
      const lab = await labs.begin(setId, { cveId: CVE, model: "m", by: "ana" })
      const done = await labs.finish(setId, lab.id, FINISH)
      assert.equal(done.state, "proposed")
      assert.deepEqual(done.manifest, [{ path: "README.md", sha256: sha256("# kit\n") }, { path: "poc.py", sha256: sha256("print(0)\n") }])
      assert.equal(done.artifactDigest, artifactDigest(done.manifest))
      await assert.rejects(labs.finish(setId, lab.id, FINISH), conflict)
      assert.equal((await labs.source(setId, lab.id)).files[0]?.content, "# kit\n")
      // Not downloadable before approval.
      await assert.rejects(labs.file(setId, lab.id, "README.md"), conflict)
      const listed = await labs.list(setId)
      assert.equal(listed[0]?.research, undefined)
    }))

  it("approves only the digest that was read, and only by a second person unless allowed", () =>
    withTestStore(async (store) => {
      const sets = new PostgresObservableStore(async () => store, { now: NOW })
      const labs = new PostgresPocLabStore(async () => store, { now: NOW })
      const setId = await approvedSet(sets)
      const lab = await labs.finish(setId, (await labs.begin(setId, { cveId: CVE, model: "m", by: "ana" })).id, FINISH)
      const digest = lab.artifactDigest!
      await assert.rejects(labs.approve(setId, lab.id, { by: "ana", expectedDigest: digest, allowSelfApproval: false }), (error: unknown) => conflict(error) && /someone other/.test(String((error as Error).message)))
      await assert.rejects(labs.approve(setId, lab.id, { by: "bao", expectedDigest: "0".repeat(64), allowSelfApproval: false }), conflict)
      const approved = await labs.approve(setId, lab.id, { by: "bao", expectedDigest: digest, allowSelfApproval: false, note: "read it" })
      assert.equal(approved.state, "approved")
      assert.equal(approved.decidedBy, "bao")
      assert.equal(approved.selfApproved, false)
      assert.equal((await labs.file(setId, lab.id, "README.md")).content, "# kit\n")
      await assert.rejects(labs.file(setId, lab.id, "../README.md"), (error: unknown) => error instanceof ObservableSetError && error.status === 404)
      await assert.rejects(labs.approve(setId, lab.id, { by: "chi", expectedDigest: digest, allowSelfApproval: false }), conflict)
      // An approval can be withdrawn: the kit is rejected, its files are no longer downloaded, and who approved it stays on the row.
      const withdrawn = await labs.reject(setId, lab.id, { by: "chi", note: "wrong target" })
      assert.equal(withdrawn.state, "rejected")
      assert.equal(withdrawn.decidedBy, "chi")
      assert.match(withdrawn.note ?? "", /approved by bao .* withdrawn: wrong target/)
      await assert.rejects(labs.file(setId, lab.id, "README.md"), conflict)
      await assert.rejects(labs.reject(setId, lab.id, { by: "chi" }), conflict)

      const own = await labs.finish(setId, (await labs.begin(setId, { cveId: CVE, model: "m", by: "ana" })).id, FINISH)
      const self = await labs.approve(setId, own.id, { by: "ana", expectedDigest: own.artifactDigest!, allowSelfApproval: true })
      assert.equal(self.selfApproved, true)
    }))

  it("never approves a blocked or inconclusive kit", () =>
    withTestStore(async (store) => {
      const sets = new PostgresObservableStore(async () => store, { now: NOW })
      const labs = new PostgresPocLabStore(async () => store, { now: NOW })
      const setId = await approvedSet(sets)
      const blocked = await labs.finish(setId, (await labs.begin(setId, { cveId: CVE, model: "m", by: "ana" })).id, { ...FINISH, state: "blocked", mode: "benign-reproducer", files: [] })
      assert.equal(blocked.artifactDigest, undefined)
      await assert.rejects(labs.approve(setId, blocked.id, { by: "bao", expectedDigest: "0".repeat(64), allowSelfApproval: false }), conflict)
      assert.equal((await labs.reject(setId, blocked.id, { by: "bao" })).state, "rejected")
    }))

  it("marks a generation a restart interrupted as failed", () =>
    withTestStore(async (store) => {
      const sets = new PostgresObservableStore(async () => store, { now: NOW })
      const labs = new PostgresPocLabStore(async () => store, { now: NOW })
      const setId = await approvedSet(sets)
      const lab = await labs.begin(setId, { cveId: CVE, model: "m", by: "ana" })
      assert.equal(await labs.failInterrupted(), 1)
      const failed = await labs.get(setId, lab.id)
      assert.equal(failed.state, "failed")
      assert.equal(failed.reason, INTERRUPTED_REASON)
      assert.equal(await labs.failInterrupted(), 0)
    }))
})
