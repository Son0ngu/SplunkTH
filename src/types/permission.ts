/**
 * Permission types — design/PERMISSIONS.md and design/permission-types.ts.
 *
 * Trust boundary:
 *
 *   ToolRuntime ──► PermissionCoordinator ──► PermissionEngine
 *                        │                          │
 *                 HAS I/O, MAY THROW          ABSOLUTELY PURE
 *
 * The engine only ever receives a PREPARED request. It does not realpath, touch
 * the filesystem, prompt the user, persist rules, parse tool input, or know the
 * name of a profile or a specific tool.
 */

import type { JsonValue } from "./json.ts"
// Type-only and therefore fully erased: no runtime cycle between these modules.
import type { RegisteredTool } from "./tools.ts"

// ── §4 decisions ────────────────────────────────────────────────────────────

/** The POLICY verdict. Produced by PermissionEngine. */
export type PermissionDecision =
  | { kind: "allow"; reason: string; matchedRule?: PermissionRule }
  | { kind: "deny"; reason: string; matchedRule?: PermissionRule }
  | { kind: "ask"; reason: string; suggestedRule?: PermissionRule }

/** The USER's behaviour. Produced by ApprovalResolver. Distinct from a decision. */
export type ApprovalResolution =
  | { kind: "allow-once" }
  | { kind: "allow-and-save"; rule: PermissionRule }
  | { kind: "deny" }

// No `updatedInput` anywhere (invariant P9).

// ── §5 resource access ──────────────────────────────────────────────────────

export type FileOperation = "read" | "write" | "create" | "delete"

export interface FileResourceAccess {
  kind: "filesystem"
  /** THE single source of truth for mutation (invariant P11). */
  operation: FileOperation
  /** As requested by the tool; may be relative, not yet canonicalized. */
  requestedPath: string
  /**
   * Absolute, `..`-normalized target path. Symlinks in EXISTING ancestors are
   * resolved; the non-existent tail is appended verbatim.
   *
   * Used for `pathPattern` glob matching and for the workspace containment
   * test. Not a substitute for `canonicalPath` when the target exists.
   */
  resolvedPath: string
  /** Realpath'd. Present only when the target EXISTS. */
  canonicalPath?: string
  /** Realpath'd. Present whenever canonicalization succeeded. */
  canonicalParentPath?: string
}

export interface ProcessResourceAccess {
  kind: "process"
  operation: "execute"
}

export type ResourceAccess = FileResourceAccess | ProcessResourceAccess

/**
 * A resource as DECLARED by a tool adapter, before canonicalization.
 *
 * Deliberately has no `resolvedPath` / `canonicalPath` / `canonicalParentPath`.
 * Those are computed by the coordinator from the real filesystem. If an adapter
 * could supply them, a careless (or malicious) adapter could simply assert that
 * its target lives inside the workspace — the exact trust hole this boundary
 * exists to close. An adapter may only say WHAT it wants to touch.
 */
export interface RequestedFileAccess {
  kind: "filesystem"
  operation: FileOperation
  requestedPath: string
}

export type RequestedResourceAccess = RequestedFileAccess | ProcessResourceAccess

/**
 * ⭐ The EXISTENCE of a path does NOT imply mutation.
 * `Read` has a target too. If anyone "optimizes" by inferring writer from
 * `requestedPath != null`, `Read` gets the write boundary applied.
 */
export function isMutating(access: ResourceAccess): boolean {
  return access.kind === "filesystem" && access.operation !== "read"
}

export interface CommandFacts {
  /** Minimally normalized verbatim text. The rule-matching key. */
  exactText: string
  /** Token 0 — DISPLAY ONLY. Never a security boundary. */
  executable?: string
  /** DEFERRED — not used for authorization at v0.1. */
  argv?: string[]
  /** Does NOT block authorization at MVP; informational only. */
  shellSyntaxDetected: boolean
}

export interface PermissionFacts {
  /** DISPLAY ONLY. Never used for security logic. */
  toolName: string
  /** A HINT only. Never used for security logic (invariant P11). */
  readOnly: boolean
  /** THE single source of truth for all security logic. */
  resources: readonly ResourceAccess[]
  command?: CommandFacts
  /** Key under which an approval may be remembered. */
  scope?: string
}

/** What an adapter returns: declared resources, not yet canonicalized. */
export interface RequestedPermissionFacts {
  toolName: string
  readOnly: boolean
  resources: readonly RequestedResourceAccess[]
  command?: CommandFacts
  scope?: string
}

// ── §6 trusted extraction boundary ──────────────────────────────────────────

export type ToolOrigin = "harness" | "external"

export interface PermissionPreparationContext {
  workingDirectory: string
  /** Realpath'd ONCE at session start (PERMISSIONS.md §14.1). */
  workspaceRootRealPath: string
  sessionId: string
  /** What to assume when no trusted adapter exists. */
  toolOrigin: ToolOrigin
  signal: AbortSignal

  /** Compiled rules — read by the coordinator, handed to the engine. */
  rules: readonly PermissionRule[]
  /** Run BEFORE everything else; nothing overrides them (§7). */
  hardConstraints: readonly HardConstraint[]
}

export interface TrustedToolPermissionAdapter {
  /** MAY derive truth. MUST NOT rewrite the input (invariant P9). */
  deriveFacts(
    validatedInput: JsonValue,
    context: PermissionPreparationContext,
  ): Promise<RequestedPermissionFacts>

  /**
   * A PURE hint. Trusted only when `toolOrigin === "harness"`.
   * Never bypasses hard constraints — those have already run.
   */
  permissionHint?(
    validatedInput: JsonValue,
    facts: PermissionFacts,
  ): TrustedPermissionHint
}

export interface TrustedPermissionHint {
  /** false => skip rule matching. Only effective for harness-registered tools. */
  requiresPermission: boolean
  reason: string
  scope?: string
}

// ── §7 hard constraints ─────────────────────────────────────────────────────

export interface HardConstraint {
  readonly name: string
  evaluate(
    facts: PermissionFacts,
    context: PermissionPreparationContext,
  ): HardConstraintResult
}

export type HardConstraintResult = { kind: "pass" } | { kind: "deny"; reason: string }

// A HardConstraint never receives a ToolDescriptor — otherwise it would have a
// way to hard-code a tool name (invariant P8).

// ── §8 rules ────────────────────────────────────────────────────────────────

/** Declaration order IS the source precedence order (§9.1). */
export type RuleSource = "CLI" | "SESSION" | "PERSISTED" | "PROFILE" | "BUILTIN"

export type CommandMatcher =
  /** The ONLY form supported at v0.1. Matches `exactText` verbatim. */
  | { kind: "exact"; text: string }
  /** DEFERRED — not used at v0.1. */
  | { kind: "argv-prefix"; executable: string; argv: string[] }

export interface RuleMatch {
  /**
   * ⚠️ NOT SUPPORTED at MVP, and rejected by rule validation rather than
   * silently ignored.
   *
   * PERMISSIONS.md §8.5 recommends dropping tool-name matching because matching
   * on RESOURCES is strictly stronger, and because §5.3 / invariant P11 forbid
   * using `facts.toolName` for security logic. The two sections conflict, since
   * a `tool` matcher *is* toolName-based security logic. The field is kept so
   * the shape stays faithful to §8.2, but a rule that sets it is refused at
   * compile time (see permissions/rules.ts `validateRule`). OD-6 stays open.
   */
  tool?: string | string[]
  /** Glob. Matches ONLY tools with a FileResourceAccess. Never Bash. */
  pathPattern?: string
  command?: CommandMatcher
  readOnlyOnly?: boolean
  scope?: string
}

export interface PermissionRule {
  id: string
  decision: "allow" | "ask" | "deny"
  match: RuleMatch
  source: RuleSource
  /** Tier 2 of selectWinner: higher wins. */
  priority: number
  reason: string
}

// No `inputPredicate` (invariant P13). No `updatedInput` (§8.4).

// ── §9/§10 profiles ─────────────────────────────────────────────────────────

export interface PermissionProfile {
  name: string
  /** Source is ALWAYS "PROFILE". */
  rules: PermissionRule[]
}

export type ProfileName = "ask" | "allow-edits" | "plan" | "deny-prompts" | "trusted"

/** Read-only session permission state, exposed to tools via ToolContext. */
export interface PermissionState {
  profile: ProfileName
  rules: readonly PermissionRule[]
}

// ── §11 engine ──────────────────────────────────────────────────────────────

/** THE only input to the engine. All I/O has already happened. */
export interface PermissionEvaluationRequest {
  facts: PermissionFacts
  rules: readonly PermissionRule[]
  /** Present ONLY when `toolOrigin === "harness"`. */
  hint?: TrustedPermissionHint
}

export interface PermissionEngine {
  /** A PURE FUNCTION. No I/O, never throws, never interacts. */
  evaluate(request: PermissionEvaluationRequest): PermissionDecision
}

// ── §12 coordination ────────────────────────────────────────────────────────

/** Frozen. Used for BOTH evaluation and execution (invariant P9). */
export interface PreparedEvaluation {
  /** THE EXACT OBJECT `execute()` will receive. */
  validatedInput: JsonValue
  facts: PermissionFacts
  hint?: TrustedPermissionHint
  /** Present when preparation failed => deny, engine is not consulted. */
  preparationError?: { reason: string; deniedBy?: string }
}

export type PermissionOutcome =
  | { kind: "allow"; decision: PermissionDecision; prepared: PreparedEvaluation }
  | { kind: "deny"; decision: PermissionDecision; prepared: PreparedEvaluation }
  | { kind: "ask"; decision: PermissionDecision; prepared: PreparedEvaluation }

export interface PermissionCoordinator {
  prepare(
    tool: RegisteredTool,
    rawInput: JsonValue,
    context: PermissionPreparationContext,
  ): Promise<PreparedEvaluation>

  evaluate(
    tool: RegisteredTool,
    rawInput: JsonValue,
    context: PermissionPreparationContext,
  ): Promise<PermissionOutcome>
}

// ── §13 approval ────────────────────────────────────────────────────────────

export interface PermissionRequest {
  facts: PermissionFacts
  /** The winning rule, if any — the basis for a `suggestedRule`. */
  winner: PermissionRule | null
}

export type AskDecision = Extract<PermissionDecision, { kind: "ask" }>

export interface ApprovalResolver {
  resolve(
    ask: AskDecision,
    request: PermissionRequest,
    context: PermissionPreparationContext,
  ): Promise<ApprovalResolution>
}

// ── §16 storage ─────────────────────────────────────────────────────────────

export interface RuleStore {
  /** Only `ApprovalResolution.allow-and-save` may call this. */
  add(rule: PermissionRule): void
  remove(id: string): void
  all(): readonly PermissionRule[]
}
