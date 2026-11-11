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

export type ResourceAccess = FileResourceAccess | ProcessResourceAccess | SplunkResourceAccess

// ── §5.1 splunk-domain resource access ──────────────────────────────────────

/**
 * A SPLUNK SEARCH as a permission resource.
 *
 * Added for the threat-hunting specialisation (§18 of its brief): a hunt
 * operation is not a file and not a process, and forcing it into either would
 * have made the filesystem boundary a lie. This is a NEW KIND rather than a
 * widening of `FileResourceAccess`, so no existing constraint, rule or test
 * changes meaning — the workspace write boundary simply does not apply to it,
 * and a search can never be mistaken for one.
 *
 * The `requested*` half of the split is preserved exactly as for files: an
 * adapter declares WHAT it wants to search, and the coordinator fills in the
 * resolved facts. A tool cannot nominate its own cost, row count or index set.
 */
export interface SplunkResourceAccess {
  kind: "splunk-search"
  /** The KIND of search authority being requested (§16 of the brief). */
  operation: SplunkSearchOperation
  /**
   * Indexes the search will touch. `["*"]` is a distinct, explicit value —
   * it is not "unset", and it is not equivalent to any real index.
   */
  indexes: readonly string[]
  /** Sourcetypes the search will touch, when the planner narrowed them. */
  sourcetypes?: readonly string[]
  /** Bounded lookback in seconds. `undefined` means UNBOUNDED, not "default". */
  lookbackSeconds?: number
  /**
   * COORDINATOR-OWNED. Computed from the candidate SPL, never taken from the
   * adapter — see `RequestedSplunkAccess`. These are what policy is judged on.
   */
  usesTransaction: boolean
  usesJoin: boolean
  usesMap: boolean
  usesAllIndexes: boolean
  rawEventRequest: boolean
  /** Requested raw-event samples; only meaningful when `rawEventRequest`. */
  maxRawEvents?: number
  /** Requested result rows. */
  maxResultRows?: number
}

/**
 * `metadata`  — schema/coverage discovery. Reads no events.
 * `aggregate` — counts, distributions, top entities. Reads events, returns few rows.
 * `evidence`  — bounded raw-event retrieval for human review.
 */
export type SplunkSearchOperation = "metadata" | "aggregate" | "evidence"

export interface RequestedSplunkAccess {
  kind: "splunk-search"
  operation: SplunkSearchOperation
  indexes: readonly string[]
  sourcetypes?: readonly string[]
  lookbackSeconds?: number
  /**
   * The SPL the planner intends to run. The coordinator PARSES this to derive
   * `usesTransaction` / `usesAllIndexes` / the rest — those flags are evidence
   * about the query, not claims by the planner, so the planner cannot assert
   * `usesAllIndexes: false` over a query that contains `index=*`.
   *
   * Present only for the `aggregate` and `evidence` operations; a `metadata`
   * request runs fixed commands and carries none.
   */
  spl?: string
  maxRawEvents?: number
  maxResultRows?: number
}

export type ResourceAccessAll =
  | ResourceAccess
  | SplunkResourceAccess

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

export type RequestedResourceAccess =
  | RequestedFileAccess
  | ProcessResourceAccess
  | RequestedSplunkAccess

/** What an adapter returns: declared resources, not yet canonicalized. */
export interface RequestedPermissionFacts {
  toolName: string
  readOnly: boolean
  resources: readonly RequestedResourceAccess[]
  command?: CommandFacts
  scope?: string
}

/**
 * ⭐ The EXISTENCE of a path does NOT imply mutation.
 * `Read` has a target too. If anyone "optimizes" by inferring writer from
 * `requestedPath != null`, `Read` gets the write boundary applied.
 */
export function isMutating(access: ResourceAccess): boolean {
  return access.kind === "filesystem" && access.operation !== "read"
}

/**
 * ⭐ §18 of the threat-hunting brief: an EVIDENCE retrieval is read-only and
 * still requires a human.
 *
 * `isMutating` above answers "can this change the enterprise?". An evidence
 * search cannot, and `tests/splunk-resource-kind.test.ts` case C pins that
 * answer — widening `isMutating` to cover it would sweep searches into the
 * writer category and make the workspace write boundary deny a search for
 * being "outside the workspace", which is a category error.
 *
 * So this is a SEPARATE predicate answering a DIFFERENT question — the one a
 * profile's blanket read-only allow-rule is actually asking: "may this run
 * without anyone looking?". §18 maps `metadata` -> ALLOW, `aggregate` -> ALLOW,
 * `evidence` -> ASK, and this is where "evidence" becomes expressible at all.
 *
 * WHY IT IS NEEDED. A `splunk-search` resource is never `isMutating`, so
 * `isReadOnlyFactSet` was true for it, so every profile's `readOnlyOnly`
 * allow-rule (specificity 2) outranked its empty-match ask/deny rule
 * (specificity 0). Measured on the five profiles as shipped, before this
 * existed: `run_evidence_search` and `run_hunt` were ALLOWED under **all** of
 * them — `plan` and `deny-prompts` included, whose catch-all is DENY. The
 * mapping in §18 was declared in prose and enforced by nothing.
 *
 * It lives here, beside `isMutating`, and NOT in the tool module, for the same
 * reason `QueryGuard` lives outside the tool module: a tool that declares its
 * own approval requirement is a tool that can decline to.
 */
export function requiresApproval(access: ResourceAccess): boolean {
  return access.kind === "splunk-search" && access.operation === "evidence"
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

export type ProfileName =
  | "ask"
  | "allow-edits"
  | "plan"
  | "deny-prompts"
  | "trusted"
  | "soc-hunt"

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
