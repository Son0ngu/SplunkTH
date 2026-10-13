/**
 * `SearchSlots` — the ceiling on searches in flight.
 *
 * WHY THIS FILE EXISTS AT ALL
 *
 * `QueryBudget.maxConcurrentSearches` stated a limit for the entire life of the
 * budget and NOTHING READ IT. Its sole consumer was the guard's sanity check
 * (`query-guard.ts:358`), which refuses an incoherent budget and never counts
 * anything — so the field was set to `1` everywhere and enforced nowhere, and a
 * fan-out issuing fifteen searches simultaneously was admitted exactly as readily
 * as a sequential one.
 *
 * These are unit tests of the limiter alone: no socket, no JSON-RPC, no fixture.
 * The wiring — that a real fan-out through the transport honours the number — is
 * tested in `splunk-mcp-http-client.test.ts`, where the request log can be read.
 *
 * WHAT EACH GROUP PROTECTS
 *
 *   1. the cap is a CEILING, not a target — the peak observed concurrent count is
 *      the number asserted, not the number of tasks submitted;
 *   2. a slot is TRANSFERRED to the next waiter rather than freed and re-taken, so
 *      a cap of two cannot briefly show a free slot that is already promised;
 *   3. FIFO — an early waiter cannot be starved by later arrivals;
 *   4. the slot is released on EVERY path, including a throwing task, so one
 *      failure cannot permanently shrink the ceiling;
 *   5. a queued search that is cancelled neither runs nor consumes capacity, and
 *      it surfaces as an abort rather than as a transport failure (§17);
 *   6. a cap below 1 is refused at construction — a limiter that never grants
 *      anything would queue forever, and a hang presents as a slow estate.
 */

import assert from "node:assert/strict"
import { describe, it } from "node:test"

import { SearchSlots } from "../../src/threat-hunting/splunk/mcp/search-slots.ts"
import { DEFAULT_HUNT_BUDGET } from "../../src/threat-hunting/hunt-orchestrator.ts"

/**
 * Let every microtask and macrotask queued so far run.
 *
 * Timer turns rather than `await Promise.resolve()` because starting a queued task
 * crosses a real promise chain (`run` → `#acquire` → the caller's thunk), and a
 * handful of microtask ticks is not reliably enough to see it land.
 */
async function drain(turns = 10): Promise<void> {
  for (let turn = 0; turn < turns; turn += 1) {
    await new Promise((resolve) => setTimeout(resolve, 0))
  }
}

/** A promise plus the handle that settles it. */
function gate(): { readonly opened: Promise<void>; open: () => void } {
  let open = (): void => {}
  const opened = new Promise<void>((resolve) => {
    open = resolve
  })
  return { opened, open }
}

/** Records the peak number of tasks the limiter ever had running at once. */
function tally(): { enter: () => void; leave: () => void; peak: number; runs: number } {
  let active = 0
  const state = {
    peak: 0,
    runs: 0,
    enter: (): void => {
      active += 1
      state.runs += 1
      state.peak = Math.max(state.peak, active)
    },
    leave: (): void => {
      active -= 1
    },
  }
  return state
}

describe("SearchSlots — the ceiling", () => {
  it("runs at most `cap` searches at once, and queues the rest", async () => {
    const slots = new SearchSlots(2)
    const counted = tally()
    const gates = [gate(), gate(), gate(), gate()]

    const running = gates.map((held) =>
      slots.run(async () => {
        counted.enter()
        try {
          await held.opened
        } finally {
          counted.leave()
        }
      }),
    )

    await drain()
    assert.equal(slots.active, 2, "two searches hold slots")
    assert.equal(slots.waiting, 2, "the other two are queued behind the ceiling")
    assert.equal(counted.runs, 2, "and only two ever started")

    // Release one at a time; the peak must never exceed the configured cap.
    for (const held of gates) {
      held.open()
      await drain()
      assert.equal(counted.peak, 2, "the cap is a ceiling on the PEAK, not a batch size")
    }

    await Promise.all(running)
    assert.equal(counted.runs, 4, "every search ran, two at a time")
    assert.equal(slots.active, 0, "and every slot came back")
    assert.equal(slots.waiting, 0)
  })

  it("transfers the slot to the next waiter instead of freeing it", async () => {
    // THE INTERESTING CASE. If `#release` decremented the active count and the
    // waiter re-incremented it, there would be a window in which a THIRD caller
    // sees a free slot that is already promised to the second — and a cap of two
    // silently becomes a cap of three. The third caller below is that observer:
    // it must stay queued across the handover.
    const slots = new SearchSlots(2)
    const counted = tally()
    const [first, second, third, observer] = [gate(), gate(), gate(), gate()]

    const running = [first, second, third, observer].map((held, at) =>
      slots.run(async () => {
        counted.enter()
        try {
          await held.opened
        } finally {
          counted.leave()
        }
        return at
      }),
    )
    await drain()
    assert.equal(slots.active, 2)
    assert.equal(slots.waiting, 2)

    // First finishes. Third — the head of the queue — takes the slot in the same
    // step, and the observer must NOT see a free slot.
    first.open()
    await drain()
    assert.equal(slots.active, 2, "the slot was handed over, never briefly free")
    assert.equal(slots.waiting, 1, "one waiter left, not two")
    assert.equal(counted.peak, 2, "and nothing ran a third at a time")

    second.open()
    third.open()
    observer.open()
    await Promise.all(running)
    assert.equal(counted.peak, 2)
  })

  it("never exceeds the cap under a burst wider than it", async () => {
    const slots = new SearchSlots(3)
    const counted = tally()
    const gates = Array.from({ length: 12 }, () => gate())

    const running = gates.map((held) =>
      slots.run(async () => {
        counted.enter()
        try {
          await held.opened
        } finally {
          counted.leave()
        }
      }),
    )

    await drain()
    assert.equal(counted.peak, 3)
    assert.equal(slots.waiting, 9)

    for (const held of gates) {
      held.open()
      await drain()
    }
    await Promise.all(running)
    assert.equal(counted.runs, 12)
    assert.equal(counted.peak, 3, "twelve searches, never more than three at once")
  })

  it("serves waiters in the order they arrived", async () => {
    const slots = new SearchSlots(1)
    const started: number[] = []
    const gates = Array.from({ length: 4 }, () => gate())

    const running = gates.map((held, at) =>
      slots.run(async () => {
        started.push(at)
        await held.opened
      }),
    )

    for (const held of gates) {
      held.open()
      await drain()
    }
    await Promise.all(running)
    assert.deepEqual(started, [0, 1, 2, 3], "FIFO — a later arrival cannot jump the queue")
  })
})

describe("SearchSlots — release on every path", () => {
  it("releases the slot when a search throws", async () => {
    const slots = new SearchSlots(1)

    await assert.rejects(
      slots.run(async () => {
        throw new Error("the search failed")
      }),
      /the search failed/,
    )

    assert.equal(slots.active, 0, "a failed search must not strand its slot")

    // The ceiling is intact: a later search still runs.
    const after = await slots.run(async () => "ran")
    assert.equal(after, "ran")
    assert.equal(slots.active, 0)
  })

  it("keeps the ceiling intact after a failure inside a queue", async () => {
    const slots = new SearchSlots(1)
    const held = gate()

    const blocker = slots.run(async () => {
      await held.opened
    })
    const failing = slots.run(async () => {
      throw new Error("boom")
    })
    const follower = slots.run(async () => "after")

    await drain()
    assert.equal(slots.waiting, 2)

    held.open()
    await blocker
    await assert.rejects(failing, /boom/)
    assert.equal(await follower, "after", "one failure does not shrink the ceiling")
  })
})

describe("SearchSlots — cancellation", () => {
  it("does not run, or consume a slot, for a search cancelled while queued", async () => {
    const slots = new SearchSlots(1)
    const held = gate()
    const counted = tally()

    const blocker = slots.run(async () => {
      await held.opened
    })

    const controller = new AbortController()
    const cancelled = slots.run(async () => {
      counted.enter()
      counted.leave()
    }, controller.signal)
    const follower = slots.run(async () => "after")

    await drain()
    assert.equal(slots.waiting, 2)

    controller.abort()
    await assert.rejects(cancelled, { name: "AbortError" })
    assert.equal(slots.waiting, 1, "the cancelled waiter left the queue")

    held.open()
    await blocker
    assert.equal(await follower, "after")
    assert.equal(counted.runs, 0, "the cancelled search never started")
    assert.equal(slots.active, 0)
  })

  it("passes the slot over a waiter cancelled as it was reached", async () => {
    // The cancelled waiter is removed by the abort listener, which may run in the
    // same turn the slot frees. `#release` must skip it and grant the next live
    // waiter rather than dropping the slot on the floor and stalling the queue.
    const slots = new SearchSlots(1)
    const held = gate()

    const blocker = slots.run(async () => {
      await held.opened
    })

    const controller = new AbortController()
    const doomed = slots.run(async () => "never", controller.signal)
    const survivor = slots.run(async () => "survived")

    await drain()
    controller.abort()
    held.open()

    await blocker
    await assert.rejects(doomed, { name: "AbortError" })
    assert.equal(await survivor, "survived", "the slot reached the next live waiter")
    assert.equal(slots.active, 0)
  })

  it("refuses a search whose signal was already aborted, without taking a slot", async () => {
    const slots = new SearchSlots(1)
    const controller = new AbortController()
    controller.abort()

    await assert.rejects(
      slots.run(async () => "never", controller.signal),
      { name: "AbortError" },
    )
    assert.equal(slots.active, 0, "nothing was leased, so nothing is held")
    assert.equal(slots.waiting, 0, "and nothing was queued")
  })

  it("runs a search whose signal is not aborted and never fires", async () => {
    const slots = new SearchSlots(1)
    const controller = new AbortController()
    assert.equal(await slots.run(async () => "ran", controller.signal), "ran")
    assert.equal(slots.active, 0)
  })
})

describe("SearchSlots — construction", () => {
  it("refuses a cap that could never grant a slot", () => {
    // A limiter with no slots queues forever, and a hang reads as a slow estate
    // rather than as a misconfiguration. Fail closed, at construction.
    for (const cap of [0, -1, 0.5, Number.NaN, Number.POSITIVE_INFINITY]) {
      assert.throws(
        () => new SearchSlots(cap),
        /maxConcurrentSearches must be a whole number of at least 1/,
        `a cap of ${String(cap)} must be refused`,
      )
    }
  })

  it("floors a fractional cap rather than rounding up past the operator's statement", () => {
    assert.equal(new SearchSlots(2.7).cap, 2, "2.7 means two, never three")
    assert.equal(new SearchSlots(1).cap, 1)
  })

  it("starts idle", () => {
    const slots = new SearchSlots(2)
    assert.equal(slots.active, 0)
    assert.equal(slots.waiting, 0)
  })
})

describe("the stated ceiling and the enforced ceiling are one number", () => {
  /**
   * The defect this pins is not a wrong value — it is a field that no code read.
   * `DEFAULT_HUNT_BUDGET.maxConcurrentSearches` was `1` for the whole life of the
   * budget and meant nothing, because the only thing that ever looked at it was
   * the guard's `< 1` sanity check. Asserting the operator's stated number and the
   * limiter it produces TOGETHER is what makes a future regression visible: change
   * one without the other and this fails.
   */
  it("reads the default hunt budget's ceiling into a limiter", () => {
    assert.equal(DEFAULT_HUNT_BUDGET.maxConcurrentSearches, 2, "the operator's stated ceiling")
    assert.equal(
      new SearchSlots(DEFAULT_HUNT_BUDGET.maxConcurrentSearches).cap,
      2,
      "and the ceiling the transport will actually impose",
    )
  })
})
