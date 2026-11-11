/**
 * PEAK-01: where a hunting program keeps its state between hunts.
 *
 * ── WHAT IS STORED, AND WHAT IS DELIBERATELY NOT ──────────────────────────
 *
 * The store holds RAW MATERIAL — backlog items, executions, proposal summaries —
 * and a set of gap DISPOSITIONS. It does not hold the gap register.
 *
 * That is the design decision this file turns on. The register is a pure
 * function of the executions plus the dispositions, so storing it would be
 * storing a cache: a second copy of a derived value that can disagree with the
 * thing it was derived from. Every ledger in this repository is append-only
 * precisely so that a derived reading can never overwrite the record it came
 * from (`reconciliation/ledger.ts`, `knowledge-ledger.ts`), and a register that
 * was persisted would be the one place that rule broke.
 *
 * So: executions are facts, the register is a reading of them, and the only
 * hand-authored state is the disposition — whether a human considers a gap open
 * or closed. That is a DECISION, not a finding, which is exactly why it cannot
 * be derived and must be stored.
 *
 * ── WHY THE EXECUTIONS ARE APPEND-ONLY AND THE BACKLOG IS NOT ─────────────
 *
 * An execution is a record of something that happened. It is never edited,
 * because editing it would change what the register derives and therefore
 * rewrite history — the same reason `ReconciliationLedger` has no update method.
 *
 * A backlog item is a plan, and plans change status. `proposed → approved →
 * completed` is the item's whole lifecycle, and refusing to store it would mean
 * the backlog could only ever say what was once intended. The status is the one
 * mutable field, and it is mutable because it describes intent rather than
 * history.
 */

import {
  closeSync,
  mkdirSync,
  openSync,
  readFileSync,
  renameSync,
  statSync,
  unlinkSync,
  writeFileSync,
} from "node:fs"
import { dirname } from "node:path"

import type {
  HuntBacklogItem,
  HuntBacklogStatus,
  HuntExecution,
  HuntProposalSummary,
} from "../types/program.ts"

let temporaryCounter = 0

/** The persisted shape. Versioned so a format change is detectable, not silent. */
export interface HuntProgramState {
  version: 1
  backlog: readonly HuntBacklogItem[]
  executions: readonly HuntExecution[]
  proposals: readonly HuntProposalSummary[]
  /** Hand-authored: a human's decision about a gap, keyed by `gapId`. */
  gapDispositions: Readonly<Record<string, "open" | "closed">>
}

/** An empty program. The state a store starts from, and what `reset` restores. */
export function emptyProgramState(): HuntProgramState {
  return { version: 1, backlog: [], executions: [], proposals: [], gapDispositions: {} }
}

export interface HuntProgramStore {
  /** Append a plan. The id is the caller's — see `HuntProgram`'s minting note. */
  appendBacklogItem(item: HuntBacklogItem): void
  /**
   * Move a backlog item along its lifecycle.
   *
   * Refuses an unknown id rather than silently doing nothing: a status update
   * against an item that does not exist is a caller bug, and a store that
   * swallowed it would leave a program that looks like it tracked something.
   */
  updateBacklogStatus(id: string, status: HuntBacklogStatus): void
  backlog(): readonly HuntBacklogItem[]

  /** Append the record of a hunt that ran. Never edited afterwards. */
  appendExecution(execution: HuntExecution): void
  executions(): readonly HuntExecution[]

  appendProposal(proposal: HuntProposalSummary): void
  proposals(): readonly HuntProposalSummary[]

  /** Record a human's decision about a gap. The only authored state here. */
  setGapDisposition(gapId: string, status: "open" | "closed"): void
  gapDispositions(): Readonly<Record<string, "open" | "closed">>

  /** Everything, as one value — what a file store writes and a test asserts on. */
  snapshot(): HuntProgramState
}

/**
 * The in-memory store.
 *
 * The default, and the one the tests use. Mirrors the `InMemory*` ledgers: it
 * mints nothing, owns no policy, and hands out copies so a caller holding a
 * returned array cannot push into the store's own and bypass the append rule.
 */
export class InMemoryHuntProgramStore implements HuntProgramStore {
  #backlog: HuntBacklogItem[] = []
  #executions: HuntExecution[] = []
  #proposals: HuntProposalSummary[] = []
  #gapDispositions: Record<string, "open" | "closed"> = {}

  appendBacklogItem(item: HuntBacklogItem): void {
    this.#backlog.push(item)
  }

  updateBacklogStatus(id: string, status: HuntBacklogStatus): void {
    const index = this.#backlog.findIndex((item) => item.id === id)
    if (index === -1) {
      throw new Error(
        `no backlog item \`${id}\` to update — a status change against an item that does not exist ` +
          "is a caller bug, and ignoring it would leave a program that looks like it tracked something",
      )
    }
    const current = this.#backlog[index]
    if (current === undefined) return // unreachable: findIndex returned a valid index
    this.#backlog[index] = { ...current, status }
  }

  backlog(): readonly HuntBacklogItem[] {
    return [...this.#backlog]
  }

  appendExecution(execution: HuntExecution): void {
    this.#executions.push(execution)
  }

  executions(): readonly HuntExecution[] {
    return [...this.#executions]
  }

  appendProposal(proposal: HuntProposalSummary): void {
    this.#proposals.push(proposal)
  }

  proposals(): readonly HuntProposalSummary[] {
    return [...this.#proposals]
  }

  setGapDisposition(gapId: string, status: "open" | "closed"): void {
    this.#gapDispositions[gapId] = status
  }

  gapDispositions(): Readonly<Record<string, "open" | "closed">> {
    return { ...this.#gapDispositions }
  }

  snapshot(): HuntProgramState {
    return {
      version: 1,
      backlog: this.backlog(),
      executions: this.executions(),
      proposals: this.proposals(),
      gapDispositions: this.gapDispositions(),
    }
  }
}

export interface JsonFileHuntProgramStoreOptions {
  path: string
}

/**
 * A store that survives the process.
 *
 * ── WHY A JSON FILE AND NOT A DATABASE ────────────────────────────────────
 *
 * The repository has zero runtime dependencies and a hunting program's state is
 * small — a few hundred hunts is a few megabytes. Reaching for a database driver
 * would be the first dependency in the project, acquired for a problem that does
 * not exist yet, and it would put the program's state behind a server that a
 * test cannot start.
 *
 * ── WHY IT REWRITES RATHER THAN APPENDS ───────────────────────────────────
 *
 * `updateBacklogStatus` mutates, so a genuinely append-only file is not
 * available. What is available is atomicity: the write goes to a temporary file
 * and is renamed over the target, which on POSIX is atomic. A crash mid-write
 * therefore leaves the previous state intact rather than a half-written file
 * that cannot be parsed — the failure mode that matters for the one artifact a
 * program cannot regenerate.
 *
 * The APPEND-ONLY rule that does hold is at the value level, not the byte level:
 * an execution, once written, is never modified. `snapshot()` is the only writer
 * and it only ever adds to the executions array.
 *
 * ── WHAT IS NOT WRITTEN ───────────────────────────────────────────────────
 *
 * No credentials, no configuration, no prompts. The bundle types carry ids,
 * derived prose and detection candidates — see `HuntExecution` — and a
 * `DetectionCandidate` holds a rule, which is not a secret. Nothing here reads
 * an environment variable or a provider.
 */
export class JsonFileHuntProgramStore implements HuntProgramStore {
  readonly #path: string
  #state: HuntProgramState

  constructor(options: JsonFileHuntProgramStoreOptions) {
    this.#path = options.path
    this.#state = this.#load()
  }

  #load(): HuntProgramState {
    let raw: string
    try {
      raw = readFileSync(this.#path, "utf8")
    } catch (error) {
      // Only a genuinely absent file is the ordinary first-run case. Anything
      // else — EISDIR, EACCES, a broken symlink — means the path exists and
      // cannot be read, and starting empty would either discard a history the
      // store never got to see or defer the failure to the first write, after
      // the hunt has already run.
      if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error
      return emptyProgramState()
    }
    const parsed: unknown = JSON.parse(raw)
    if (!isProgramState(parsed)) {
      // A file that is not a program state is REFUSED rather than coerced.
      // Starting from empty would silently discard whatever the file held, and
      // a store that quietly forgets a program's history is worse than one that
      // will not start.
      throw new Error(
        `the file at ${this.#path} is not a hunt program state — refusing to start rather than ` +
          "discarding its contents, because a store that silently forgets a program's history " +
          "cannot be distinguished from one that never had any",
      )
    }
    return parsed
  }

  #write(): void {
    const directory = dirname(this.#path)
    mkdirSync(directory, { recursive: true })
    temporaryCounter += 1
    const temporary = `${this.#path}.${process.pid}.${Date.now()}.${temporaryCounter}.tmp`
    writeFileSync(temporary, `${JSON.stringify(this.#state, null, 2)}\n`, "utf8")
    renameSync(temporary, this.#path)
  }

  /**
   * Refresh under an inter-process lock before every mutation.
   *
   * A store instance can live across a long hunt. Without this refresh, two
   * instances both load version N, then each append and rename version N+1; the
   * second rename loses the first execution. The lock makes load → mutate →
   * rename one critical section, and the refresh makes the current file—not a
   * constructor-time snapshot—the mutation base.
   */
  #mutate(update: (current: HuntProgramState) => HuntProgramState): void {
    const release = this.#acquireLock()
    try {
      this.#state = this.#load()
      this.#state = update(this.#state)
      this.#write()
    } finally {
      release()
    }
  }

  #refresh(): void {
    this.#state = this.#load()
  }

  #acquireLock(): () => void {
    const lockPath = `${this.#path}.lock`
    mkdirSync(dirname(lockPath), { recursive: true })
    const waitCell = new Int32Array(new SharedArrayBuffer(4))

    for (let attempt = 0; attempt < 500; attempt += 1) {
      try {
        const descriptor = openSync(lockPath, "wx", 0o600)
        return () => {
          closeSync(descriptor)
          try {
            unlinkSync(lockPath)
          } catch (error) {
            if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error
          }
        }
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code !== "EEXIST") throw error
        try {
          if (Date.now() - statSync(lockPath).mtimeMs > 30_000) unlinkSync(lockPath)
        } catch (statError) {
          if ((statError as NodeJS.ErrnoException).code !== "ENOENT") throw statError
        }
        Atomics.wait(waitCell, 0, 0, 10)
      }
    }
    throw new Error(`timed out waiting for the hunt program lock at ${lockPath}`)
  }

  appendBacklogItem(item: HuntBacklogItem): void {
    this.#mutate((current) => {
      if (current.backlog.some((entry) => entry.id === item.id)) {
        throw new Error(`backlog item \`${item.id}\` already exists`)
      }
      return { ...current, backlog: [...current.backlog, item] }
    })
  }

  updateBacklogStatus(id: string, status: HuntBacklogStatus): void {
    this.#mutate((current) => {
      const index = current.backlog.findIndex((item) => item.id === id)
      if (index === -1) {
        throw new Error(
          `no backlog item \`${id}\` to update — a status change against an item that does not exist ` +
            "is a caller bug, and ignoring it would leave a program that looks like it tracked something",
        )
      }
      const backlog = current.backlog.map((item, position) =>
        position === index ? { ...item, status } : item,
      )
      return { ...current, backlog }
    })
  }

  backlog(): readonly HuntBacklogItem[] {
    this.#refresh()
    return [...this.#state.backlog]
  }

  appendExecution(execution: HuntExecution): void {
    this.#mutate((current) => {
      if (current.executions.some((entry) => entry.huntId === execution.huntId)) {
        throw new Error(`hunt execution \`${execution.huntId}\` already exists`)
      }
      return { ...current, executions: [...current.executions, execution] }
    })
  }

  executions(): readonly HuntExecution[] {
    this.#refresh()
    return [...this.#state.executions]
  }

  appendProposal(proposal: HuntProposalSummary): void {
    this.#mutate((current) => {
      if (current.proposals.some((entry) => entry.proposalId === proposal.proposalId)) {
        throw new Error(`hunt proposal \`${proposal.proposalId}\` already exists`)
      }
      return { ...current, proposals: [...current.proposals, proposal] }
    })
  }

  proposals(): readonly HuntProposalSummary[] {
    this.#refresh()
    return [...this.#state.proposals]
  }

  setGapDisposition(gapId: string, status: "open" | "closed"): void {
    this.#mutate((current) => ({
      ...current,
      gapDispositions: { ...current.gapDispositions, [gapId]: status },
    }))
  }

  gapDispositions(): Readonly<Record<string, "open" | "closed">> {
    this.#refresh()
    return { ...this.#state.gapDispositions }
  }

  snapshot(): HuntProgramState {
    this.#refresh()
    return {
      version: 1,
      backlog: this.backlog(),
      executions: this.executions(),
      proposals: this.proposals(),
      gapDispositions: this.gapDispositions(),
    }
  }
}

/**
 * A structural check, not a schema.
 *
 * It verifies the four fields exist with the right broad shape and stops. A
 * deeper check would have to know the shape of every `HuntExecution` a future
 * version might write, which is the versioning problem the `version` field is
 * for — and a parser that rejected a file for containing a field it did not
 * recognise would make every future addition a breaking change.
 */
function isProgramState(value: unknown): value is HuntProgramState {
  if (typeof value !== "object" || value === null) return false
  const candidate = value as Partial<Record<keyof HuntProgramState, unknown>>
  return (
    candidate.version === 1 &&
    Array.isArray(candidate.backlog) &&
    Array.isArray(candidate.executions) &&
    Array.isArray(candidate.proposals) &&
    typeof candidate.gapDispositions === "object" &&
    candidate.gapDispositions !== null
  )
}
