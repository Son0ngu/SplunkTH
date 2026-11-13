/**
 * Provider selection — the one place a provider id becomes a `Provider`.
 *
 * The CLI calls this and nothing else; `AgentLoop` and the tools never see a
 * wire format (invariant I1). Adding a provider means adding a case here, not
 * changing the loop.
 *
 * Configuration is environment-only. Nothing here logs a key, and a missing key
 * produces a message that names the VARIABLE rather than the value.
 */

import { DeepSeekProvider, deepSeekOptionsFromEnv, modelOptionsFromEnv } from "./deepseek.ts"
import type { Provider } from "../types/provider.ts"

export interface CreateProviderOptions {
  id: string
  model?: string
  baseUrl?: string
  /** Injected for tests. */
  fetchImpl?: typeof fetch
  env?: Record<string, string | undefined>
}

export function createProvider(options: CreateProviderOptions): Provider {
  switch (options.id) {
    case "deepseek":
    case "openai-compatible": {
      const env = options.env ?? process.env
      const { options: dsOptions, missing } =
        options.id === "deepseek" ? deepSeekOptionsFromEnv(env) : modelOptionsFromEnv(env)
      if (missing.length > 0) {
        throw new Error(
          `provider "${options.id}" is not configured: ${missing.join(", ")} is not set. ` +
            `Copy .env.example to .env and fill it in, or export the variable.`,
        )
      }
      const merged: ConstructorParameters<typeof DeepSeekProvider>[0] = {
        apiKey: dsOptions.apiKey,
      }
      const model = options.model ?? dsOptions.model
      if (model !== undefined) merged.model = model
      const baseUrl = options.baseUrl ?? dsOptions.baseUrl
      if (baseUrl !== undefined) merged.baseUrl = baseUrl
      if (options.fetchImpl !== undefined) merged.fetchImpl = options.fetchImpl
      if (dsOptions.headers !== undefined) merged.headers = dsOptions.headers
      return new DeepSeekProvider(merged)
    }

    default:
      throw new Error(`unknown provider "${options.id}" (expected "deepseek" or "openai-compatible")`)
  }
}

export { DeepSeekProvider } from "./deepseek.ts"
