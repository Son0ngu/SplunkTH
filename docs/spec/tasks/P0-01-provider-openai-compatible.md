# P0-01 · Provider id `openai-compatible`

| Depends on | Size | Risk |
|---|---|---|
| nothing | S | low |

## Outcome

A model served by any OpenAI-compatible server (vLLM, llama.cpp, Ollama, a
hosted API) can be selected with provider id `openai-compatible` and configured
with `MODEL_*` variables. The existing id `deepseek` keeps working unchanged.

## Read first

- `src/providers/index.ts` (whole file)
- `src/providers/deepseek.ts`: `DeepSeekOptions`, the constructor, `deepSeekOptionsFromEnv`
- `src/cli/hunt-run.ts`: `plannerFor`
- `src/cli/frontend-server.ts`: `providerOf` and its two call sites
- `tests/deepseek-provider.test.ts`: how a streaming `fetchImpl` is stubbed

## Files

| Action | File |
|---|---|
| modify | `src/providers/deepseek.ts` |
| modify | `src/providers/index.ts` |
| modify | `src/cli/hunt-run.ts` |
| modify | `src/cli/frontend-server.ts` |
| modify | `.env.example` |
| create | `tests/provider-factory.test.ts` |

## Contract

```ts
// src/providers/deepseek.ts
export declare function modelOptionsFromEnv(
  env?: Record<string, string | undefined>,
): { options: DeepSeekOptions; missing: string[] }
```

## Rules

1. `modelOptionsFromEnv` reads `MODEL_API_KEY`, `MODEL_BASE_URL` and
   `MODEL_NAME`. Each falls back, variable by variable, to `DEEPSEEK_API_KEY`,
   `DEEPSEEK_BASE_URL` and `DEEPSEEK_MODEL`. A value that is empty or only
   whitespace counts as unset. Values are trimmed.
2. When a base URL is set and no key is set, the key is the literal string
   `local` and `missing` is empty. Local servers accept any key.
3. When neither a key nor a base URL is set, `options.apiKey` is `""` and
   `missing` is `["MODEL_API_KEY"]`.
4. `createProvider({ id: "openai-compatible", … })` builds a `DeepSeekProvider`
   from `modelOptionsFromEnv(env)`. The `model`, `baseUrl` and `fetchImpl`
   options override the environment exactly as they do for `deepseek`. With a
   non-empty `missing` it throws
   `provider "openai-compatible" is not configured: MODEL_API_KEY is not set. Copy .env.example to .env and fill it in, or export the variable.`
5. `createProvider({ id: "deepseek", … })` behaves exactly as it does today.
6. An unknown id throws
   `unknown provider "<id>" (expected "deepseek" or "openai-compatible")`.
7. `plannerFor` accepts both ids. Its label is `model (<id>)`, or
   `model (<id>, <model>)` when a model is given. Its unknown-id message ends
   `(expected "deepseek" or "openai-compatible")`.
8. `providerOf` in the server accepts both ids and returns the id it was given.
   The two `400` messages become
   `` `providerId` must be deepseek or openai-compatible ``.
9. `.env.example` gains a commented block for `MODEL_API_KEY`, `MODEL_BASE_URL`
   and `MODEL_NAME`, stating that they take precedence over `DEEPSEEK_*` and
   showing a local example (`MODEL_BASE_URL=http://127.0.0.1:8000/v1`).

## Tests

`tests/provider-factory.test.ts`

| Test | Input | Expect |
|---|---|---|
| reads MODEL_* before DEEPSEEK_* | both sets given, different values | options carry the `MODEL_*` values |
| falls back per variable | `MODEL_NAME` only, plus `DEEPSEEK_API_KEY` and `DEEPSEEK_BASE_URL` | key and URL from `DEEPSEEK_*`, model from `MODEL_NAME` |
| treats whitespace as unset | `MODEL_API_KEY: "  "`, `DEEPSEEK_API_KEY: "k"` | `apiKey === "k"` |
| uses the key `local` for a keyless base URL | `MODEL_BASE_URL` only | `apiKey === "local"`, `missing` empty |
| reports MODEL_API_KEY when nothing is set | `{}` | `missing` deep-equals `["MODEL_API_KEY"]` |
| builds the provider for the new id | `createProvider({ id: "openai-compatible", env })` | instance of `DeepSeekProvider`, `.model` equals `MODEL_NAME` |
| sends the request to the configured base URL | stubbed `fetchImpl`, one `stream()` call | URL is `<MODEL_BASE_URL>/chat/completions`; header `authorization` is `Bearer local` |
| names both ids for an unknown provider | `createProvider({ id: "nope", env: {} })` | throws, message matches `/expected "deepseek" or "openai-compatible"/` |
| keeps the deepseek id unchanged | `createProvider({ id: "deepseek", env: {} })` | throws, message matches `/DEEPSEEK_API_KEY is not set/` |

## As built

Implemented. One addition to rule 8: when a request names no `providerId`, the
server uses `openai-compatible` if `MODEL_BASE_URL` or `MODEL_API_KEY` is set,
and `deepseek` otherwise, and the hunt runner uses the provider recorded on the
run. A deployment that configured a local model therefore uses it without a
change in the console.

## Done when

- Every test in the table exists and passes.
- `npm run typecheck` prints nothing and `npm test` has no failure.
- `grep -n "openai-compatible" src/cli/hunt-run.ts src/cli/frontend-server.ts`
  shows both files accept the new id.
