/**
 * `PermissionCoordinator` — the ONLY layer here with I/O (PERMISSIONS.md §12).
 *
 * It is separated from the engine so that the engine can be tested without
 * mocking a filesystem. Everything that can fail lives here, which is why the
 * engine has no error branch at all.
 *
 * This layer also owns canonicalization. Adapters declare only what they want to
 * touch; the real paths are computed here, from the real filesystem.
 */

import { createHash } from "node:crypto"

import { canonicalJson, deepFreeze } from "../types/json.ts"
import type { JsonValue } from "../types/json.ts"
import type {
  PermissionCoordinator,
  PermissionEngine,
  PermissionEvaluationRequest,
  PermissionFacts,
  PermissionOutcome,
  PermissionPreparationContext,
  PreparedEvaluation,
  RequestedPermissionFacts,
} from "../types/permission.ts"
import type { RegisteredTool } from "../types/tools.ts"
import { createPermissionEngine } from "./engine.ts"
import { canonicalizeResources } from "./path-safety.ts"

/**
 * Facts for a tool with no trustworthy adapter: assume it runs an arbitrary
 * process (§6.3, §12.3).
 *
 * `exactText` is a HASH of the input rather than the input itself, so a
 * previously saved `exact` rule can never accidentally match. Every call to
 * such a tool therefore fails to match any exact rule and falls through to
 * ASK/DENY. That ungeneralizability is the point.
 */
function cautiousFacts(toolName: string, frozenInput: JsonValue): RequestedPermissionFacts {
  const digest = createHash("sha256").update(canonicalJson(frozenInput)).digest("hex")
  return {
    toolName, // display only
    readOnly: false, // the descriptor is NOT trusted
    resources: [{ kind: "process", operation: "execute" }],
    command: {
      exactText: `untrusted:${digest}`,
      shellSyntaxDetected: true,
    },
  }
}

/** Attach canonical paths to declared resources. */
function toFacts(
  requested: RequestedPermissionFacts,
  workingDirectory: string,
): PermissionFacts {
  const facts: PermissionFacts = {
    toolName: requested.toolName,
    readOnly: requested.readOnly,
    resources: canonicalizeResources(requested.resources, workingDirectory),
  }
  if (requested.command !== undefined) facts.command = requested.command
  if (requested.scope !== undefined) facts.scope = requested.scope
  return facts
}

export function createPermissionCoordinator(
  engine: PermissionEngine = createPermissionEngine(),
): PermissionCoordinator {
  async function prepare(
    tool: RegisteredTool,
    rawInput: JsonValue,
    context: PermissionPreparationContext,
  ): Promise<PreparedEvaluation> {
    const cautious = (): PermissionFacts =>
      toFacts(cautiousFacts(tool.descriptor.name, rawInput), context.workingDirectory)

    // ── 1. VALIDATE ─────────────────────────────────────────────────────────
    let validated: JsonValue
    try {
      const result = tool.descriptor.validateInput(rawInput)
      if (!result.ok) {
        const where = result.path !== undefined ? ` at ${result.path}` : ""
        return {
          validatedInput: rawInput,
          facts: cautious(),
          preparationError: { reason: `invalid input${where}: ${result.message}` },
        }
      }
      validated = result.value
    } catch (error) {
      return {
        validatedInput: rawInput,
        facts: cautious(),
        preparationError: { reason: `validateInput threw: ${errorMessage(error)}` },
      }
    }

    // The validated value is FROZEN and is the only object used from here on,
    // so what gets authorized is provably what gets executed (invariant T9).
    const frozen = deepFreeze(validated)

    // ── 2. TRUSTED FACT EXTRACTION ──────────────────────────────────────────
    const adapter = tool.permission as RegisteredTool["permission"] | undefined | null
    let requested: RequestedPermissionFacts

    if (adapter === undefined || adapter === null) {
      // Only reachable if invariant T12 is bypassed at runtime.
      requested = cautiousFacts(tool.descriptor.name, frozen)
    } else {
      try {
        requested = await adapter.deriveFacts(frozen, context)
      } catch (error) {
        return {
          validatedInput: frozen,
          facts: toFacts(cautiousFacts(tool.descriptor.name, frozen), context.workingDirectory),
          preparationError: {
            reason: `could not derive permission facts: ${errorMessage(error)}`,
          },
        }
      }
    }

    // ── 3. CANONICALIZE PATHS ───────────────────────────────────────────────
    let facts: PermissionFacts
    try {
      facts = toFacts(requested, context.workingDirectory)
    } catch (error) {
      return {
        validatedInput: frozen,
        facts: toFacts(cautiousFacts(tool.descriptor.name, frozen), context.workingDirectory),
        preparationError: {
          reason: `path canonicalization failed: ${errorMessage(error)}`,
        },
      }
    }

    // ── 4. HARD CONSTRAINTS — BEFORE EVERYTHING ELSE ─────────────────────────
    for (const constraint of context.hardConstraints) {
      let result
      try {
        result = constraint.evaluate(facts, context)
      } catch (error) {
        return {
          validatedInput: frozen,
          facts,
          preparationError: {
            reason: `hard constraint "${constraint.name}" threw: ${errorMessage(error)}`,
            deniedBy: constraint.name,
          },
        }
      }
      if (result.kind === "deny") {
        return {
          validatedInput: frozen,
          facts,
          preparationError: { reason: result.reason, deniedBy: constraint.name },
        }
      }
    }

    // ── 5. TRUSTED HINT ─────────────────────────────────────────────────────
    //
    // Trust follows the ADAPTER, not the descriptor. `RegisteredTool.permission`
    // is supplied by the harness (invariant T12), so its presence is what makes
    // a hint trustworthy — matching the §6.3 table, which trusts the hint for
    // both `harness` and harness-written-`external` adapters.
    let hint: PreparedEvaluation["hint"]
    if (adapter !== undefined && adapter !== null && adapter.permissionHint !== undefined) {
      try {
        hint = adapter.permissionHint(frozen, facts)
      } catch (error) {
        return {
          validatedInput: frozen,
          facts,
          preparationError: { reason: `permissionHint threw: ${errorMessage(error)}` },
        }
      }
    }

    return { validatedInput: frozen, facts, hint }
  }

  async function evaluate(
    tool: RegisteredTool,
    rawInput: JsonValue,
    context: PermissionPreparationContext,
  ): Promise<PermissionOutcome> {
    const prepared = await prepare(tool, rawInput, context)

    // Fail-closed lives HERE, not in the engine (§12.2).
    if (prepared.preparationError !== undefined) {
      return {
        kind: "deny",
        decision: { kind: "deny", reason: prepared.preparationError.reason },
        prepared,
      }
    }

    const request: PermissionEvaluationRequest = {
      facts: prepared.facts,
      rules: context.rules,
      hint: prepared.hint,
    }

    const decision = engine.evaluate(request)
    return { kind: decision.kind, decision, prepared }
  }

  return { prepare, evaluate }
}

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error)
}
