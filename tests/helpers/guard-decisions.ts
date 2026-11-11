/**
 * Guard decisions, for tests that are not testing the guard.
 *
 * TW-01 changed `guardedSearch` and `boundedQuery` to take the `GuardDecision`
 * itself rather than a status string, which closed a real hole: a caller could
 * previously assert `"ALLOW"` with nothing behind it. Tests that merely need an
 * authorised search to exist still have to supply a decision, and constructing
 * one inline at every call site would bury the thing under test in boilerplate.
 *
 * THESE PROVE NOTHING. A decision from this module says only "some caller
 * asserted this". It is deliberately not a way to obtain a decision that LOOKS
 * evaluated — the guard's own tests build their decisions by calling
 * `QueryGuard.evaluate`, and a test that cares whether the guard ran must do the
 * same. These exist so a test about the reducer, or the transport's clamping, or
 * the prose parser, does not have to set up an intent to get a search.
 */

import type { GuardDecision, GuardReason } from "../../src/threat-hunting/types/query.ts"

/** An authorised decision. */
export function allow(): GuardDecision {
  return { status: "ALLOW", reasons: [] }
}

/** A decision the guard narrowed. `rewrittenSpl` is what executes. */
export function rewrite(rewrittenSpl?: string): GuardDecision {
  return {
    status: "REWRITE_REQUIRED",
    reasons: [],
    ...(rewrittenSpl !== undefined ? { rewrittenSpl } : {}),
  }
}

/** A refusal, with at least one reason — a DENY with no reason is not a state. */
export function deny(reason: GuardReason): GuardDecision {
  return { status: "DENY", reasons: [reason] }
}
