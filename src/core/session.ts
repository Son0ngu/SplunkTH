/**
 * `SessionManager` — design/ARCHITECTURE.md §2.2.
 *
 * Owns the generic `SessionState` compatibility wrapper over `SessionKernel`
 * and is the only writer of the `Transcript` (invariant I2).
 * `AgentLoop` emits events; this class commits them. The commit boundary is here
 * because a turn that ends in ERROR must not leave half-written state behind.
 */

import { realpathSync } from "node:fs"

import { FileState } from "./file-state.ts"
import { DefaultToolRegistry } from "./tool-registry.ts"
import { Transcript } from "./transcript.ts"
import { AgentLoop } from "./agent-loop.ts"
import type { AgentLoopConfig, TurnResult } from "./agent-loop.ts"
import { ToolRuntime } from "./tool-runtime.ts"
import { createPermissionCoordinator } from "../permissions/coordinator.ts"
import { compileProfile, getProfile } from "../permissions/profiles.ts"
import { defaultHardConstraints } from "../permissions/constraints.ts"
import { DenyAllApprovalResolver, InMemoryRuleStore } from "../permissions/approval.ts"
import type { ApprovalResolution, ApprovalResolver } from "../types/permission.ts"
import type {
  PermissionPreparationContext,
  PermissionRule,
  ProfileName,
  RuleStore,
} from "../types/permission.ts"
import type { AgentEvent } from "../types/events.ts"
import type { InternalMessage, SystemInstruction } from "../types/message.ts"
import type { Provider } from "../types/provider.ts"
import type { RegisteredTool, ToolContext } from "../types/tools.ts"

export interface SessionConfig {
  sessionId: string
  model: string
  workingDirectory: string
  profile: ProfileName
  systemBlocks: readonly SystemInstruction[]
  tools: readonly RegisteredTool[]
  maxTurns?: number
  maxTokens?: number
  maxRetries?: number
  /** Overrides are merged after the profile's own rules (PERMISSIONS.md §10.2). */
  ruleOverrides?: readonly PermissionRule[]
  approvalResolver?: ApprovalResolver
  ruleStore?: RuleStore
}

/**
 * Provider-independent session primitives shared by the generic AgentLoop and
 * domain runtimes such as SOC Hunt. It owns no provider call and starts no
 * loop; callers choose the orchestration while reusing one registry, transcript
 * and permission state.
 */
export class SessionKernel {
  readonly sessionId: string
  readonly model: string
  readonly workingDirectory: string
  readonly workspaceRootRealPath: string
  readonly transcript = new Transcript()
  readonly fileState = new FileState()
  readonly registry = new DefaultToolRegistry()
  readonly ruleStore: RuleStore
  readonly profile: ProfileName
  readonly systemBlocks: readonly SystemInstruction[]
  readonly rules: readonly PermissionRule[]
  readonly preparationContext: PermissionPreparationContext
  readonly permissionStateValue: import("../types/permission.ts").PermissionState

  constructor(config: SessionConfig, signal: AbortSignal) {
    this.sessionId = config.sessionId
    this.model = config.model
    this.workingDirectory = config.workingDirectory
    // Realpath'd ONCE, at session start. A failure here fails startup rather
    // than running with an undefined boundary (PERMISSIONS.md §14.1).
    this.workspaceRootRealPath = realpathSync(config.workingDirectory)
    this.profile = config.profile
    this.systemBlocks = config.systemBlocks

    const compiled = compileProfile(
      getProfile(config.profile),
      config.ruleOverrides ?? [],
      { workspaceRootRealPath: this.workspaceRootRealPath },
    )
    this.rules = compiled
    this.ruleStore = config.ruleStore ?? new InMemoryRuleStore()

    this.permissionStateValue = { profile: config.profile, rules: compiled }

    this.preparationContext = {
      workingDirectory: config.workingDirectory,
      workspaceRootRealPath: this.workspaceRootRealPath,
      sessionId: config.sessionId,
      toolOrigin: "harness",
      signal,
      // Recomputed on each evaluate so a rule saved mid-session takes effect
      // immediately — but it is a plain data read, not I/O.
      rules: [...compiled, ...this.ruleStore.all()],
      hardConstraints: defaultHardConstraints(),
    }

    for (const tool of config.tools) this.registry.register(tool)
  }

  toolContext(): ToolContext {
    return {
      sessionId: this.sessionId,
      workingDirectory: this.workingDirectory,
      signal: this.preparationContext.signal,
      permissionState: this.permissionStateValue,
      emit: () => {},
      fileState: this.fileState,
    }
  }
}

/** Backwards-compatible generic-session state name. */
export class SessionState extends SessionKernel {}

export interface RunSessionOptions {
  signal: AbortSignal
  onEvent?: (event: AgentEvent) => void
  sleep?: (ms: number, signal: AbortSignal) => Promise<void>
}

export class SessionManager {
  readonly state: SessionState
  readonly approvalResolver: ApprovalResolver
  #provider: Provider
  #limits: { maxTurns?: number; maxTokens?: number; maxRetries?: number }

  constructor(config: SessionConfig, provider: Provider, signal: AbortSignal) {
    this.#provider = provider
    this.state = new SessionState(config, signal)
    // Default is REFUSE. There is no persistent rule store yet and nothing
    // auto-approves.
    this.approvalResolver = config.approvalResolver ?? new DenyAllApprovalResolver()

    this.#limits = {}
    if (config.maxTurns !== undefined) this.#limits.maxTurns = config.maxTurns
    if (config.maxTokens !== undefined) this.#limits.maxTokens = config.maxTokens
    if (config.maxRetries !== undefined) this.#limits.maxRetries = config.maxRetries
  }

  async run(
    initialMessages: readonly InternalMessage[],
    options: RunSessionOptions,
  ): Promise<TurnResult> {
    const toolContext = this.state.toolContext()

    // The permission context must observe the live rule store, so rules saved
    // during this run apply to subsequent calls.
    const preparationContext: PermissionPreparationContext = {
      ...this.state.preparationContext,
      rules: [...this.state.rules, ...this.state.ruleStore.all()],
    }

    const loop = new AgentLoop(
      {
        sessionId: this.state.sessionId,
        model: this.state.model,
        systemBlocks: this.state.systemBlocks,
        ...(this.#limits.maxTurns !== undefined ? { maxTurns: this.#limits.maxTurns } : {}),
        ...(this.#limits.maxTokens !== undefined ? { maxTokens: this.#limits.maxTokens } : {}),
        ...(this.#limits.maxRetries !== undefined
          ? { maxRetries: this.#limits.maxRetries }
          : {}),
      },
      {
        provider: this.#provider,
        toolRuntime: new ToolRuntime({
          coordinator: createPermissionCoordinator(),
          approvalResolver: this.approvalResolver,
          preparationContext,
          onProgress: (toolUseId, message) => {
            options.onEvent?.({ kind: "tool_progress", toolUseId, message })
          },
          onDecision: (toolUseId, toolName, decision, resolution) => {
            options.onEvent?.({
              kind: "permission_decided",
              toolUseId,
              toolName,
              decision,
              ...(resolution !== undefined ? { resolution: resolution as ApprovalResolution } : {}),
            })
          },
        }),
        toolsFor: (context) => this.state.registry.schemas(context),
        lookupTool: (name) => this.state.registry.get(name),
        toolContext,
      },
    )

    // The transcript is the conversation. A caller supplies the NEW messages for
    // this run; the prior turns are already committed and must be replayed to the
    // provider, or the CLI is stateless between prompts.
    const prior = this.state.transcript.modelVisible()
    const loopInput = [...prior, ...initialMessages]

    // L4: the loop does not write the transcript. This is the commit point.
    const result = await loop.run(loopInput, options)

    // Committed from the loop's CAUSAL stream, not from the event stream and not
    // as a batch appended after the run. Committing here, in the order the loop
    // produced the messages, is what makes the transcript causally ordered:
    // `assistant(tool_use)` is stored before the `tool_result` message, which is
    // stored before the assistant turn generated from that result.
    //
    // A turn that ends in ERROR still commits what it genuinely produced: those
    // assistant turns were sent to the provider and would be replayed on resume,
    // so they belong in the transcript. Nothing partial is committed — the loop
    // only ever hands back messages it completed.
    //
    // The caller's own prompt is committed FIRST, in the same pass. It was sent
    // to the provider as part of this run's history, so it belongs in the
    // transcript that describes what the model was shown. The transcript assigns
    // the `seq` when it commits, so the placeholder `seq` on these messages is
    // discarded — the committed entries carry real sequence numbers and the
    // conversation stays gapless across turns.
    const promptMessages = initialMessages.filter(
      (message) => message.visibility === "MODEL",
    )
    this.state.transcript.appendAll([...promptMessages, ...result.committedMessages].map(stripSeq))

    return result
  }
}

function stripSeq(message: InternalMessage): Omit<InternalMessage, "seq"> {
  const { seq: _seq, ...rest } = message
  return rest
}
