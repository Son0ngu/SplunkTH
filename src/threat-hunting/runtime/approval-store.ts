import { existsSync, readdirSync } from "node:fs"
import { join } from "node:path"

import type {
  HuntApprovalDecision,
  HuntApprovalRequest,
  HuntApprovalStatus,
} from "./types.ts"
import { assertArtifactId, childPath, isRecord, readJsonFile, writeJsonAtomic } from "./storage.ts"

export class HuntApprovalStore {
  readonly #runsDirectory: string

  constructor(rootDirectory: string) {
    this.#runsDirectory = join(rootDirectory, "runs")
  }

  #directory(runId: string): string {
    assertArtifactId(runId, "runId")
    return childPath(childPath(this.#runsDirectory, runId), "approvals")
  }

  #path(runId: string, approvalId: string): string {
    assertArtifactId(approvalId, "approvalId")
    return childPath(this.#directory(runId), `${approvalId}.json`)
  }

  create(request: HuntApprovalRequest): HuntApprovalRequest {
    if (request.status !== "pending" || request.decision !== undefined) {
      throw new Error("a new approval request must be pending and undecided")
    }
    const path = this.#path(request.runId, request.approvalId)
    if (existsSync(path)) throw new Error(`approval ${request.approvalId} already exists`)
    writeJsonAtomic(path, request)
    return request
  }

  get(runId: string, approvalId: string): HuntApprovalRequest | undefined {
    const path = this.#path(runId, approvalId)
    if (!existsSync(path)) return undefined
    return parseApproval(readJsonFile(path))
  }

  getById(approvalId: string): HuntApprovalRequest | undefined {
    assertArtifactId(approvalId, "approvalId")
    return this.list().find((approval) => approval.approvalId === approvalId)
  }

  forRun(runId: string): HuntApprovalRequest[] {
    assertArtifactId(runId, "runId")
    return this.list().filter((approval) => approval.runId === runId)
  }

  decide(
    runId: string,
    approvalId: string,
    expectedRunRevision: number,
    decision: HuntApprovalDecision,
  ): HuntApprovalRequest {
    const current = this.get(runId, approvalId)
    if (current === undefined) throw new Error(`no such approval: ${approvalId}`)
    if (current.decision !== undefined) {
      if (current.decision.idempotencyKey === decision.idempotencyKey) return current
      throw new Error(`approval ${approvalId} already has an immutable decision`)
    }
    if (current.status !== "pending") throw new Error(`approval ${approvalId} is ${current.status}`)
    if (current.runRevision !== expectedRunRevision) {
      throw new Error(
        `stale approval revision: expected run revision ${expectedRunRevision}, request is for ${current.runRevision}`,
      )
    }
    if (decision.operatorId.trim() === "" || decision.comment.trim() === "") {
      throw new Error("approval decisions require operatorId and comment")
    }
    const status: HuntApprovalStatus =
      decision.kind === "allow-once" || decision.kind === "allow-scope" ? "approved" : "denied"
    const next: HuntApprovalRequest = { ...current, status, decision }
    writeJsonAtomic(this.#path(runId, approvalId), next)
    return next
  }

  supersede(runId: string, approvalId: string): HuntApprovalRequest {
    const current = this.get(runId, approvalId)
    if (current === undefined) throw new Error(`no such approval: ${approvalId}`)
    if (current.status !== "pending") return current
    const next: HuntApprovalRequest = { ...current, status: "superseded" }
    writeJsonAtomic(this.#path(runId, approvalId), next)
    return next
  }

  list(status?: HuntApprovalStatus): HuntApprovalRequest[] {
    if (!existsSync(this.#runsDirectory)) return []
    const out: HuntApprovalRequest[] = []
    for (const run of readdirSync(this.#runsDirectory, { withFileTypes: true })) {
      if (!run.isDirectory()) continue
      const directory = this.#directory(run.name)
      if (!existsSync(directory)) continue
      for (const file of readdirSync(directory)) {
        if (!file.endsWith(".json")) continue
        try {
          const approval = parseApproval(readJsonFile(join(directory, file)))
          if (status === undefined || approval.status === status) out.push(approval)
        } catch {
          // A corrupt approval is not returned as a usable decision.
        }
      }
    }
    return out.sort((left, right) => right.createdAt.localeCompare(left.createdAt))
  }
}

function parseApproval(value: unknown): HuntApprovalRequest {
  if (
    !isRecord(value) ||
    value["version"] !== 1 ||
    typeof value["approvalId"] !== "string" ||
    typeof value["runId"] !== "string" ||
    typeof value["runRevision"] !== "number" ||
    typeof value["requestDigest"] !== "string" ||
    typeof value["status"] !== "string"
  ) {
    throw new Error("invalid hunt approval artifact")
  }
  return value as unknown as HuntApprovalRequest
}
