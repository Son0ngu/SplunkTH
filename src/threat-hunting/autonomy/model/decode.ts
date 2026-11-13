/**
 * TH7C §5: strict decoding — `unknown` to `HuntAction`, with no repair.
 *
 * THE RULE THIS MODULE EXISTS TO ENFORCE
 *
 * §5 is unusually specific about what a decoder may NOT do, and every clause is
 * a thing a helpful-looking implementation would do:
 *
 *   - do NOT regex-extract JSON from prose;
 *   - do NOT repair malformed JSON;
 *   - do NOT salvage a half-valid action;
 *   - do NOT infer a missing field.
 *
 * A model that wraps its action in a sentence is not "almost right" — it has
 * failed to follow the output contract, and a decoder that scrapes the JSON out
 * of the prose converts an unreliable interface into a reliable-looking one.
 * The failure then surfaces later as a hunt that behaves oddly, rather than
 * here, where the cause is unambiguous.
 *
 * WHY "REJECT, DO NOT STRIP" (§14) IS A SECOND, SEPARATE CHECK
 *
 * `validateAction` already refuses any payload carrying a `FORBIDDEN_ACTION_FIELDS`
 * name anywhere (spl, query, command, …). That catches
 * `{"type": "RUN_AGGREGATE_SEARCH", "spl": "index=*"}`.
 *
 * It does NOT catch `{"type": "FORM_HYPOTHESIS", "extra": 1}`, because `extra`
 * is not a forbidden NAME — it is an unknown one. The validator tolerates extra
 * keys, so a model could smuggle arbitrary content through a typo'd or invented
 * field and nothing would object. This decoder therefore applies an EXACT-KEY
 * allowlist per action type: an unrecognised property is a decoding failure,
 * not a property to be quietly dropped.
 *
 * Stripping would be worse than rejecting. A stripped-then-valid action looks
 * like the model succeeded, so the extra content is never investigated — and if
 * that content was an attempted jailbreak, the attempt was rewarded with a
 * successful turn.
 *
 * ORDERING: this runs BEFORE `validateAction`, and does not replace it. Decoding
 * is shape; validation is meaning. An action that decodes cleanly still has to
 * pass the allow-list, the id resolution and the conclusion checks (§6: "local
 * validation remains authoritative").
 */

import {
  FORBIDDEN_ACTION_TYPES,
} from "../actions.ts"
import { findForbiddenField } from "../action-validator.ts"
import type { DecodeFailure } from "./errors.ts"
import { redactSecrets } from "../../../util/redact.ts"

/** How much of an unparseable response the feedback quotes. */
const SHOWN_RESPONSE = 200

/**
 * §14: the exact property names each action type may carry.
 *
 * `type` and the three `ActionRationale` fields are on every entry, because
 * every action carries them. The per-type fields are copied from the action
 * interfaces in `actions.ts` — this table is a second statement of the same
 * schema, and the test suite asserts it agrees with the validator's own field
 * checks, so a field added to one and not the other fails loudly.
 */
const ALLOWED_FIELDS: Readonly<Record<string, readonly string[]>> = {
  FORM_HYPOTHESIS: [
    "type",
    "reason",
    "expectedInformationGain",
    "uncertainty",
    "statement",
    "observables",
    "alternativeExplanations",
  ],
  LOOKUP_KNOWLEDGE: [
    "type",
    "reason",
    "expectedInformationGain",
    "uncertainty",
    "hypothesisId",
    "subjects",
    "knowledgeKinds",
  ],
  VERIFY_TELEMETRY: [
    "type",
    "reason",
    "expectedInformationGain",
    "uncertainty",
    "hypothesisId",
    "concepts",
  ],
  RUN_AGGREGATE_SEARCH: [
    "type",
    "reason",
    "expectedInformationGain",
    "uncertainty",
    "hypothesisId",
    "objective",
    "concepts",
    "desiredTimeRangeSeconds",
    "windowEndOffsetSeconds",
    "groupBy",
    "candidateEntityIds",
    "excludeEntityIds",
    "questionIds",
    "measure",
    "measureField",
    "measureFields",
  ],
  RUN_EVIDENCE_SEARCH: [
    "type",
    "reason",
    "expectedInformationGain",
    "uncertainty",
    "hypothesisId",
    "objective",
    "candidateEntityIds",
    "concepts",
    "questionIds",
    "desiredTimeRangeSeconds",
    "windowEndOffsetSeconds",
    "maxSamplesRequested",
  ],
  REFINE_HYPOTHESIS: [
    "type",
    "reason",
    "expectedInformationGain",
    "uncertainty",
    "hypothesisId",
    "revisedStatement",
    "revisedObservables",
  ],
  CONCLUDE_HUNT: [
    "type",
    "reason",
    "expectedInformationGain",
    "uncertainty",
    "hypothesisId",
    "conclusion",
    "entityId",
    "measurementIds",
    "findings",
  ],
}

/** §3: the closed union, as a membership test for decoding. */
export function isKnownActionType(type: string): boolean {
  return Object.prototype.hasOwnProperty.call(ALLOWED_FIELDS, type)
}

/**
 * The field list for one action type, exported so the PROMPT can state it.
 *
 * WHY THE PROMPT NEEDS THIS, AND WHY IT COMES FROM HERE
 *
 * The contract used to say "exactly the fields that action type defines" and
 * then never define them, so a model had to infer the schema from prose. Running
 * a live endpoint showed what that costs: the model returned `type`, `reason`,
 * `expectedInformationGain` and `uncertainty` and invented the rest — once
 * `concept` and `purpose` instead of `concepts` and `objective`, once nothing at
 * all. Every payload was refused, correctly and unhelpfully.
 *
 * The schema is stated ONCE, here, because this is the table the decoder
 * enforces. A second copy in the prompt would be a second thing to keep in
 * agreement, and the failure mode of drift is the worst kind: the prompt
 * advertises a field the decoder rejects. The direction that matters is
 * preserved — the decoder remains authoritative, and the prompt reads it.
 */
export function allowedFieldsFor(type: string): readonly string[] {
  return ALLOWED_FIELDS[type] ?? []
}

/** Every action type, in the order the prompt lists them. */
export function actionTypes(): readonly string[] {
  return Object.keys(ALLOWED_FIELDS)
}

/**
 * §14: the fields this action type may carry, for the exact-key check.
 *
 * Same table as `allowedFieldsFor` above — one is the prompt's view and the
 * other the decoder's, and they must never disagree, which is why both read
 * `ALLOWED_FIELDS` rather than keeping a copy each.
 */
function fieldsForType(type: string): readonly string[] {
  return ALLOWED_FIELDS[type] ?? []
}

/**
 * §5: extract exactly one JSON object from whatever the transport returned.
 *
 * The transport contract says it returns `unknown` and that a usable answer is
 * a single JSON object — so this function's job is to REJECT everything else,
 * in every shape it can arrive.
 *
 * A string input is parsed with `JSON.parse` and nothing else. `JSON.parse` is
 * strict: it rejects trailing prose, single quotes, trailing commas, unquoted
 * keys and comments. Every one of those is a real thing a model emits, and
 * every one is a decoding failure here rather than a repair opportunity.
 */
export function decodeSingleObject(
  raw: unknown,
): { ok: true; value: Record<string, unknown> } | { ok: false; failure: DecodeFailure } {
  // A transport may hand back an already-parsed object. Accepting it is not a
  // relaxation: the object still faces every check below.
  if (raw !== null && typeof raw === "object" && !Array.isArray(raw)) {
    return { ok: true, value: raw as Record<string, unknown> }
  }

  if (Array.isArray(raw)) {
    // §11: MULTIPLE action objects is a failure, not a first-wins. Choosing one
    // would mean the system picked an action the model did not choose.
    return {
      ok: false,
      failure: {
        category: "malformed-output",
        detail:
          raw.length === 0
            ? "the planner returned an empty array; exactly one action object is required"
            : `the planner returned ${raw.length} items; exactly one action object is required (§5)`,
      },
    }
  }

  if (typeof raw !== "string") {
    return {
      ok: false,
      failure: {
        category: "malformed-output",
        detail: `the planner returned ${raw === null ? "null" : typeof raw}, not a JSON object`,
      },
    }
  }

  const text = raw.trim()
  if (text === "") {
    return {
      ok: false,
      failure: { category: "malformed-output", detail: "the planner returned an empty response" },
    }
  }

  let parsed: unknown
  try {
    parsed = JSON.parse(text)
  } catch (error) {
    // Deliberately NOT attempting to find a JSON substring inside `text`. See
    // the module header: scraping a valid action out of prose is the "regex
    // extract" §5 forbids, and it is precisely the case where the model has
    // failed to honour the contract.
    return {
      ok: false,
      failure: {
        category: "malformed-output",
        detail:
          `the response is not parseable JSON (${error instanceof Error ? error.message : String(error)}). ` +
          // What came instead (a gateway notice, prose) is what an operator can act on.
          `It began: "${redactSecrets(text).replace(/\s+/g, " ").slice(0, SHOWN_RESPONSE)}". ` +
          `Return exactly one JSON object and nothing else (§5).`,
      },
    }
  }

  if (Array.isArray(parsed)) {
    return {
      ok: false,
      failure: {
        category: "malformed-output",
        detail:
          parsed.length === 0
            ? "the response parsed to an empty array; exactly one action object is required"
            : `the response parsed to ${parsed.length} items; exactly one action object is required (§5)`,
      },
    }
  }

  if (parsed === null || typeof parsed !== "object") {
    return {
      ok: false,
      failure: {
        category: "malformed-output",
        detail: `the response parsed to ${parsed === null ? "null" : typeof parsed}, not an object`,
      },
    }
  }

  return { ok: true, value: parsed as Record<string, unknown> }
}

/**
 * §5/§14: decode a transport response into a candidate action.
 *
 * Returns the RAW object on success — not a typed `HuntAction` — because
 * decoding is not validation. The value returned here still has to pass
 * `validateAction` and `validateAgainstState` before anything executes, which
 * is what keeps §6's "provider validation is NOT the security boundary" true.
 *
 * The `ok` value being `Record<string, unknown>` and not `HuntAction` is the
 * type-level expression of that: a caller CANNOT treat a decode as
 * authorisation, because the type does not claim to be an action.
 */
export function decodeAction(
  raw: unknown,
): { ok: true; value: Record<string, unknown> } | { ok: false; failure: DecodeFailure } {
  const single = decodeSingleObject(raw)
  if (!single.ok) return single
  const value = single.value

  const type = value["type"]
  if (typeof type !== "string" || type.trim() === "") {
    return {
      ok: false,
      failure: {
        category: "malformed-output",
        detail: "the action has no string `type`; every action requires one (§3)",
      },
    }
  }

  // §3: a type outside the closed union. `FORBIDDEN_ACTION_TYPES` is checked
  // FIRST so that a request to publish, execute or run SPL is reported as the
  // prohibited act it is, rather than as an anonymous unknown action.
  if ((FORBIDDEN_ACTION_TYPES as readonly string[]).includes(type)) {
    return {
      ok: false,
      failure: {
        category: "unexpected-executable-content",
        detail:
          `\`${type}\` is not a member of the TH7 action protocol and is never executable. ` +
          `The protocol is closed at seven actions (§3).`,
      },
    }
  }

  if (!isKnownActionType(type)) {
    return {
      ok: false,
      failure: {
        category: "unknown-action",
        detail: `\`${type}\` is not a TH7 action. Choose one of: ${Object.keys(ALLOWED_FIELDS).join(", ")}.`,
      },
    }
  }

  // §5/§14: refuse anything carrying an executable field ANYWHERE, reusing the
  // validator's recursive check rather than writing a second implementation.
  const forbidden = findForbiddenField(value)
  if (forbidden !== undefined) {
    return {
      ok: false,
      failure: {
        category: "unexpected-executable-content",
        detail: forbidden.message,
      },
    }
  }

  // §14: REJECT unknown properties. `extra` is not a forbidden NAME, so
  // `findForbiddenField` above does not catch it — this is the check that does,
  // and it is the one place the validator is deliberately more permissive.
  const allowed = fieldsForType(type)
  const unknown = Object.keys(value).filter((key) => !allowed.includes(key))
  if (unknown.length > 0) {
    return {
      ok: false,
      failure: {
        category: "unexpected-executable-content",
        detail:
          `the action carries ${unknown.length === 1 ? "an unrecognised property" : "unrecognised properties"}: ` +
          `${unknown.join(", ")}. Unknown properties are refused, not ignored (§14) — an action must carry exactly ` +
          `the fields its type defines.`,
      },
    }
  }

  // Shape is acceptable. Meaning is the validator's business (§6).
  return { ok: true, value }
}
