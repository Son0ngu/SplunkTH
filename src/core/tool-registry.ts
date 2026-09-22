/**
 * `ToolRegistry` — design/TOOLS.md §5.
 *
 * `register` takes a `RegisteredTool`, never a bare descriptor: there is no code
 * path that registers a tool without a permission adapter (invariant T12).
 *
 * `registerLazy` ships in the MVP even though nothing uses it yet, because it
 * shapes `ContextAssembler` (tool schemas can arrive late). Adding it later
 * would be a breaking change. A factory that throws HIDES the tool; it never
 * takes the registry down.
 */

import type { RegisteredTool, ToolContext, ToolRegistry, ToolSchema } from "../types/tools.ts"

export class DefaultToolRegistry implements ToolRegistry {
  #tools = new Map<string, RegisteredTool>()
  #lazy = new Map<string, () => Promise<RegisteredTool>>()
  #hidden = new Set<string>()

  register(tool: RegisteredTool): void {
    const permission = tool.permission as RegisteredTool["permission"] | undefined
    if (permission === undefined || permission === null) {
      throw new Error(
        `tool "${tool.descriptor.name}" was registered without a permission adapter ` +
          `(invariant T12). Permission truth must come from the harness.`,
      )
    }
    this.#tools.set(tool.descriptor.name, tool)
  }

  registerLazy(name: string, factory: () => Promise<RegisteredTool>): void {
    this.#lazy.set(name, factory)
  }

  /**
   * Materialize pending lazy factories. Called once at session start so that
   * `get`/`enabled`/`schemas` can stay synchronous.
   */
  async resolveLazy(): Promise<void> {
    for (const [name, factory] of this.#lazy) {
      try {
        const tool = await factory()
        this.register(tool)
      } catch {
        // A broken factory hides its tool and leaves the registry intact.
        this.#hidden.add(name)
      }
    }
    this.#lazy.clear()
  }

  get(name: string): RegisteredTool | undefined {
    if (this.#hidden.has(name)) return undefined
    return this.#tools.get(name)
  }

  enabled(context: ToolContext): RegisteredTool[] {
    const out: RegisteredTool[] = []
    for (const [name, tool] of this.#tools) {
      if (this.#hidden.has(name)) continue
      let ok: boolean
      try {
        ok = tool.descriptor.isEnabled(context)
      } catch {
        // An enabled-check that throws hides the tool rather than crashing.
        ok = false
      }
      if (ok) out.push(tool)
    }
    // Deterministic order: sorted by name.
    out.sort((a, b) => (a.descriptor.name < b.descriptor.name ? -1 : 1))
    return out
  }

  schemas(context: ToolContext): ToolSchema[] {
    return this.enabled(context).map((tool) => ({
      name: tool.descriptor.name,
      description: tool.descriptor.description,
      inputSchema: tool.descriptor.inputSchema,
    }))
  }

  get hidden(): readonly string[] {
    return [...this.#hidden].sort()
  }
}
