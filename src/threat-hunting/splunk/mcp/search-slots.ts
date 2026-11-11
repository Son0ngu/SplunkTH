/**
 * A FIFO ceiling on how many searches one transport may have in flight at once.
 *
 * WHY THIS LIVES IN THE TRANSPORT AND NOT IN THE GUARD
 *
 * `QueryBudget.maxConcurrentSearches` has been part of the budget since the budget
 * existed, and until now NOTHING READ IT. Its only consumer was the guard's sanity
 * check — `budget.maxConcurrentSearches < 1` (`planning/query-guard.ts:358`) — which
 * refuses an incoherent budget and never counts anything. So the field stated a
 * limit no code enforced, and it was set to `1` at every call site.
 *
 * The guard cannot enforce it, and that is structural rather than an oversight.
 * `QueryGuard.evaluate(candidate, intent, budget, environment)` is shown ONE query
 * and has no view of what else is in flight, so the most it can ever decide is
 * whether a single query is admissible. A ceiling on concurrency has to be enforced
 * where concurrency is observable — the transport, the only component that issues
 * searches — and that is what this class is.
 *
 * IT IS NOT DECORATIVE. Two fan-outs in this repository issue searches in parallel
 * through `Promise.all`:
 *
 *   - `SplunkMCPProvider.discoverSourcetypes()` with no index named → one
 *     `listSourcetypes` search PER MEMBER of the index allowlist, concurrently.
 *   - `HuntOrchestrator`'s profiling pass → one `profileFields` call PER DISCOVERED
 *     SOURCETYPE, concurrently — and each of those is itself `1 + N` SEQUENTIAL
 *     searches (a denominator, then one numerator per profiled field).
 *
 * On BOTSv1, which reports fifteen sourcetypes, the second is fifteen jobs at once
 * against a box with 4 vCPU and 8.7 GB of buckets. That is the shape the lab notes
 * warn about, and nothing bounded it.
 *
 * THE SLOT IS TRANSFERRED, NOT RE-TAKEN. When a search finishes and a waiter is
 * waiting, the slot is handed straight over and the active count does NOT move:
 * the department that used to belong to the finisher now belongs to the waiter.
 * Decrementing and re-incrementing would leave a window in which a third caller
 * sees a free slot that is in fact already promised, which is how a cap of two
 * quietly becomes a cap of three.
 *
 * THE TIMEOUT STARTS WHEN THE SLOT IS GRANTED, NOT WHEN THE CALL IS QUEUED — and
 * that property is why `run` takes a THUNK rather than a promise. The clock that
 * bounds a search is owned by `HttpMcpClient.callTool` (`http-client.ts:454`), so
 * the thunk is not invoked until the slot is free and the timer therefore cannot
 * start while the search is still queued. Passing an already-started promise would
 * make every queued call burn its own timeout waiting in line and then fail with a
 * timeout that never happened — turning a working fan-out into a set of spurious
 * failures the moment anyone set the cap below the fan-out width.
 *
 * AN ABORT WHILE QUEUED IS NOT A FAILURE (§17). It surfaces as `McpAbortError`, the
 * same carrier `HttpMcpClient` raises for a caller-aborted call, so
 * `classifyMcpError` files it as a caller abort rather than as a transport fault.
 * The waiter removes itself from the queue and rejects; it never holds a slot,
 * because it never had one — a queued search that is cancelled must not consume
 * capacity that was never allocated to it.
 */

import { McpAbortError } from "./http-client.ts"

interface Waiter {
  /** Set the moment a waiter is settled, so a stale queue entry is recognisable. */
  done: boolean
  /** The slot is yours. Resolving here does NOT increment the active count. */
  grant: () => void
  fail: (error: unknown) => void
}

export class SearchSlots {
  readonly #cap: number
  #active = 0
  #waiting: Waiter[] = []

  /**
   * A cap below 1 is refused HERE, at construction, and not left to the guard.
   *
   * A limiter with a cap of zero never grants anything, so every search would wait
   * forever and the queue would grow without bound — a hang that presents as a
   * slow estate. Throwing is the fail-closed answer, and it is safe to throw
   * because no budget in this repository states a cap below 1; the guard's own
   * `concurrency-exceeds-budget` refusal remains as the per-query statement of the
   * same rule, checked before any query reaches this class.
   */
  constructor(cap: number) {
    if (!Number.isFinite(cap) || Math.floor(cap) < 1) {
      throw new Error(
        `maxConcurrentSearches must be a whole number of at least 1, got ${String(cap)}; ` +
          `a transport with no search slots would queue forever rather than refuse`,
      )
    }
    this.#cap = Math.floor(cap)
  }

  /** The ceiling, as configured. */
  get cap(): number {
    return this.#cap
  }

  /** How many searches hold a slot right now. Never above `cap`. */
  get active(): number {
    return this.#active
  }

  /** How many searches are queued behind the ceiling. */
  get waiting(): number {
    return this.#waiting.length
  }

  /**
   * Run `task` once a slot is free, releasing it on EVERY path — return, throw or
   * abort — so one failed search cannot permanently shrink the ceiling.
   */
  async run<T>(task: () => Promise<T>, signal?: AbortSignal): Promise<T> {
    if (signal?.aborted === true) {
      throw new McpAbortError("the search was cancelled before it could be queued")
    }
    await this.#acquire(signal)
    try {
      return await task()
    } finally {
      this.#release()
    }
  }

  #acquire(signal?: AbortSignal): Promise<void> {
    if (this.#active < this.#cap) {
      this.#active += 1
      return Promise.resolve()
    }
    return new Promise<void>((resolve, reject) => {
      let detach = (): void => {}

      // Settling twice is impossible and detaching is unconditional, so a granted
      // waiter cannot leave an `abort` listener behind on a long-lived signal.
      const settle = (action: () => void): void => {
        if (waiter.done) return
        waiter.done = true
        detach()
        action()
      }
      const waiter: Waiter = {
        done: false,
        grant: () => settle(resolve),
        fail: (error: unknown) => settle(() => reject(error)),
      }

      this.#waiting.push(waiter)

      if (signal !== undefined) {
        const onAbort = (): void => {
          const at = this.#waiting.indexOf(waiter)
          if (at >= 0) this.#waiting.splice(at, 1)
          waiter.fail(new McpAbortError("the search was cancelled while waiting for a free slot"))
        }
        signal.addEventListener("abort", onAbort, { once: true })
        detach = () => signal.removeEventListener("abort", onAbort)
      }
    })
  }

  #release(): void {
    while (this.#waiting.length > 0) {
      const next = this.#waiting.shift()
      // A waiter cancelled in the same tick it was reached is already settled; the
      // slot passes to the next live one rather than being dropped on the floor.
      if (next === undefined || next.done) continue
      next.grant()
      return
    }
    this.#active -= 1
  }
}
