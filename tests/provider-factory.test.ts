/** P0-01: any OpenAI-compatible server can be the model. */

import assert from "node:assert/strict"
import { describe, it } from "node:test"

import { DeepSeekProvider, modelOptionsFromEnv } from "../src/providers/deepseek.ts"
import { createProvider } from "../src/providers/index.ts"
import type { ProviderRequest } from "../src/types/provider.ts"

describe("modelOptionsFromEnv", () => {
  it("reads MODEL_* before DEEPSEEK_*", () => {
    const { options, missing } = modelOptionsFromEnv({
      MODEL_API_KEY: "m-key",
      MODEL_BASE_URL: "http://model.test/v1",
      MODEL_NAME: "m-name",
      DEEPSEEK_API_KEY: "d-key",
      DEEPSEEK_BASE_URL: "http://deepseek.test",
      DEEPSEEK_MODEL: "d-name",
    })
    assert.deepEqual(options, { apiKey: "m-key", model: "m-name", baseUrl: "http://model.test/v1" })
    assert.deepEqual(missing, [])
  })

  it("falls back per variable", () => {
    const { options } = modelOptionsFromEnv({
      MODEL_NAME: "m-name",
      DEEPSEEK_API_KEY: "d-key",
      DEEPSEEK_BASE_URL: "http://deepseek.test",
    })
    assert.deepEqual(options, { apiKey: "d-key", model: "m-name", baseUrl: "http://deepseek.test" })
  })

  it("treats whitespace as unset", () => {
    assert.equal(modelOptionsFromEnv({ MODEL_API_KEY: "  ", DEEPSEEK_API_KEY: " k " }).options.apiKey, "k")
  })

  it("uses the key `local` for a keyless base URL", () => {
    const { options, missing } = modelOptionsFromEnv({ MODEL_BASE_URL: "http://127.0.0.1:8000/v1" })
    assert.equal(options.apiKey, "local")
    assert.deepEqual(missing, [])
  })

  it("reports MODEL_API_KEY when nothing is set", () => {
    const { options, missing } = modelOptionsFromEnv({})
    assert.equal(options.apiKey, "")
    assert.deepEqual(missing, ["MODEL_API_KEY"])
  })
})

describe("createProvider", () => {
  it("builds the provider for the new id", () => {
    const provider = createProvider({
      id: "openai-compatible",
      env: { MODEL_BASE_URL: "http://127.0.0.1:8000/v1", MODEL_NAME: "local-model" },
    })
    assert.ok(provider instanceof DeepSeekProvider)
    assert.equal(provider.model, "local-model")
  })

  it("sends the extra headers MODEL_HEADERS names, and never lets them replace the key", async () => {
    const seen: Headers[] = []
    const provider = createProvider({
      id: "openai-compatible",
      env: { MODEL_BASE_URL: "http://127.0.0.1:8000/v1", MODEL_API_KEY: "k", MODEL_HEADERS: '{"x-gateway-session":"splunkth","User-Agent":"splunkth/1.0"}' },
      fetchImpl: (async (_url: string, init: RequestInit) => {
        seen.push(new Headers(init.headers))
        return new Response("data: [DONE]\n", { status: 200, headers: { "content-type": "text/event-stream" } })
      }) as unknown as typeof fetch,
    })
    const request = { model: "", messages: [], system: [], tools: [], maxTokens: 16, metadata: { purpose: "conversation", sessionId: "s", turnIndex: 0, requestIndex: 0 } } as ProviderRequest
    for await (const _event of provider.stream(request, new AbortController().signal)) void _event
    assert.equal(seen[0]?.get("x-gateway-session"), "splunkth")
    assert.equal(seen[0]?.get("user-agent"), "splunkth/1.0")
    assert.equal(seen[0]?.get("authorization"), "Bearer k")
    assert.throws(() => createProvider({ id: "openai-compatible", env: { MODEL_BASE_URL: "http://x/v1", MODEL_HEADERS: "not json" } }), /MODEL_HEADERS must be a JSON object/)
    assert.throws(() => createProvider({ id: "openai-compatible", env: { MODEL_BASE_URL: "http://x/v1", MODEL_HEADERS: '{"Authorization":"Bearer other"}' } }), /cannot set Authorization/)
  })

  it("sends the request to the configured base URL", async () => {
    const seen: { url: string; authorization: string | null }[] = []
    const provider = createProvider({
      id: "openai-compatible",
      env: { MODEL_BASE_URL: "http://127.0.0.1:8000/v1/" },
      fetchImpl: (async (url: string, init: RequestInit) => {
        seen.push({ url, authorization: new Headers(init.headers).get("authorization") })
        return new Response("data: [DONE]\n", { status: 200, headers: { "content-type": "text/event-stream" } })
      }) as unknown as typeof fetch,
    })
    const request = {
      model: "",
      messages: [],
      system: [],
      tools: [],
      maxTokens: 16,
      metadata: { purpose: "conversation", sessionId: "s", turnIndex: 0, requestIndex: 0 },
    } as ProviderRequest
    for await (const _event of provider.stream(request, new AbortController().signal)) void _event
    assert.deepEqual(seen, [{ url: "http://127.0.0.1:8000/v1/chat/completions", authorization: "Bearer local" }])
  })

  it("refuses the new id when nothing is configured", () => {
    assert.throws(
      () => createProvider({ id: "openai-compatible", env: {} }),
      /provider "openai-compatible" is not configured: MODEL_API_KEY is not set/,
    )
  })

  it("names both ids for an unknown provider", () => {
    assert.throws(() => createProvider({ id: "nope", env: {} }), /expected "deepseek" or "openai-compatible"/)
  })

  it("keeps the deepseek id unchanged", () => {
    assert.throws(() => createProvider({ id: "deepseek", env: {} }), /DEEPSEEK_API_KEY is not set/)
  })
})
