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

import { FakeProvider } from "./fake.ts"
import { DeepSeekProvider, deepSeekOptionsFromEnv } from "./deepseek.ts"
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
    case "deepseek": {
      const env = options.env ?? process.env
      const { options: dsOptions, missing } = deepSeekOptionsFromEnv(env)
      if (missing.length > 0) {
        throw new Error(
          `provider "deepseek" is not configured: ${missing.join(", ")} is not set. ` +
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
      return new DeepSeekProvider(merged)
    }

    case "fake": {
      // Exposed so `--provider fake` works for a smoke test with no network.
      // The script echoes, which is enough to prove the loop is wired up.
      return new FakeProvider({
        script: [{ kind: "text", text: "fake provider: no script was supplied" }],
      })
    }

    default:
      throw new Error(`unknown provider "${options.id}" (expected "deepseek" or "fake")`)
  }
}

export { DeepSeekProvider } from "./deepseek.ts"
export { FakeProvider } from "./fake.ts"
