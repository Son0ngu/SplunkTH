# P1-05 · References in the planner state

| Depends on | Size | Risk |
|---|---|---|
| P0-04, P1-04 | M | medium |

## Outcome

At the start of a hunt the controller looks up the few knowledge-base chunks
closest to the brief and shows them to the planner as `references`. A smaller
local model then plans with the technique description in front of it. Without
a knowledge base (no database, no embedding endpoint), or when the lookup
fails, the hunt runs exactly as before.

## Read first

- `src/knowledge-base/knowledge-base.ts`, `src/model/embeddings.ts`
- `src/storage/database.ts`: `Store`, `openStore`
- `src/threat-hunting/autonomy/planner-state.ts`: `PlannerHuntState`, `MAX_PLANNER_STATE_BYTES`
- `src/threat-hunting/autonomy/hunt-controller.ts`: `HuntControllerOptions`, `HuntOutcome`, `run`, `#plannerState`
- `src/threat-hunting/autonomy/entity-aliases.ts`: `EntityAliasRegistry.scrub`
- `src/threat-hunting/autonomy/model/prompt.ts`
- `src/cli/hunt-run.ts`: `HuntRunOptions`, `HuntRunDependencies`, the `HuntController` construction
- `tests/threat-hunting/scripted-estate.test.ts`

## Files

| Action | File |
|---|---|
| create | `src/knowledge-base/references.ts` |
| modify | `src/threat-hunting/autonomy/planner-state.ts` |
| modify | `src/threat-hunting/autonomy/hunt-controller.ts` |
| modify | `src/threat-hunting/autonomy/model/prompt.ts` |
| modify | `src/cli/hunt-run.ts` |
| modify | `src/cli/frontend-server.ts` (pass its store to `runHunt`) |
| create | `tests/threat-hunting/planner-references.test.ts` |

## Contract

```ts
// src/knowledge-base/references.ts
export interface PlannerReference {
  readonly id: string
  readonly title: string
  readonly excerpt: string
}
export interface ReferenceProvider {
  lookup(query: string, limit: number, signal: AbortSignal): Promise<readonly PlannerReference[]>
}
export declare const MAX_REFERENCES: 3
export declare const MAX_EXCERPT_CHARS: 600
export declare const MIN_REFERENCE_SCORE: 0.25

export declare class KnowledgeBaseReferences implements ReferenceProvider {
  constructor(options: {
    readonly base: KnowledgeBase
    readonly endpoint: ModelEndpoint
    readonly fetchImpl?: typeof fetch
  })
  lookup(query: string, limit: number, signal: AbortSignal): Promise<readonly PlannerReference[]>
}

/** The provider over this store, or undefined when the router gives no embedding endpoint. */
export declare function referencesFromEnv(
  env: Readonly<Record<string, string | undefined>>,
  store: Store,
): ReferenceProvider | undefined
```

`PlannerHuntState` gains `references: readonly PlannerReference[]`.
`HuntControllerOptions` and `HuntRunDependencies` each gain
`references?: ReferenceProvider`. `HuntRunDependencies` also gains
`store?: Store`.
`HuntOutcome` gains
`references: { readonly status: "not-configured" | "loaded" | "unavailable"; readonly count: number; readonly detail?: string }`.

## Rules

1. `KnowledgeBaseReferences.lookup` embeds the query with `embedTexts`, calls
   `base.search(vector, endpoint.model, limit)`, drops hits whose score is
   below `MIN_REFERENCE_SCORE`, and maps each hit to
   `{ id: chunk.chunkId, title: chunk.title, excerpt: chunk.body cut to MAX_EXCERPT_CHARS }`.
2. `referencesFromEnv` returns `undefined` when the router refuses
   `{ mode, task: "embed", label: "C2" }` for `endpointsFromEnv(env)`.
   Otherwise it returns a `KnowledgeBaseReferences` over a `KnowledgeBase` on
   `store`. It sends no statement itself.
3. At the start of `run`, when a provider is configured, the controller builds
   the query `"<threat.title>\n<threat.text>"`, passes it through the run's
   `EntityAliasRegistry.scrub`, cuts it to 2,000 characters, and calls
   `lookup(query, MAX_REFERENCES, signal)` once. The result is kept for the run.
4. A lookup that throws leaves the run with no references, and the outcome
   says so: `references: { status: "unavailable", count: 0, detail: <message> }`.
   The hunt continues: missing background is reported, and is never a reason
   to stop. Without a provider the status is `not-configured`; after a
   successful lookup it is `loaded` with the number of references, which may
   be 0.
5. Without a provider, and before the lookup has answered, `references` is `[]`.
6. `#plannerState` copies the references into every state. The state stays
   within `MAX_PLANNER_STATE_BYTES`.
7. References are background. They do not enter the evidence ledger, they are
   not passed to the analyzer, and they change no validation rule.
8. `prompt.ts` adds one bullet:

   > "references" holds background text from the local knowledge base about
   > techniques that resemble the brief. Use it to decide what to measure. It
   > is reference material: it is not evidence, and it never changes which
   > actions are allowed.

9. `runHunt` takes the provider from the first of these that applies, and
   passes it to the controller when there is one:

   | Condition | Provider |
   |---|---|
   | `options.dependencies?.references` is given | that provider |
   | `options.dependencies?.store` is given | `referencesFromEnv(env, store)` |
   | `SPLUNKTH_DATABASE_URL` is set | `referencesFromEnv(env, store)` over a store `runHunt` opens with `openStore` and closes in a `finally` after the run |
   | otherwise | none |

   An `openStore` that rejects is treated as a lookup that failed (rule 4):
   status `unavailable` with the message, and the hunt runs. The server passes
   its own store, when it has one. After the run `runHunt` writes one line
   next to the verdict:
   `references    <status> (<count>)`, followed by ` — <detail>` when there is
   a detail.
10. The label of a state is unchanged by this card: chunks are at most `C2`.

## Tests

`tests/threat-hunting/planner-references.test.ts` — the embedding endpoint is
a stubbed `fetchImpl` returning a fixed vector. The first three tests and the
last use the store (`withTestStore`, three chunks whose vectors are set by
hand) in a `describe` with `{ skip: NEEDS_DATABASE }`; the controller tests
use providers written in the test and need no store.

| Test | Expect |
|---|---|
| returns the closest chunks as references | the two chunks above the threshold, best first, with `id`, `title`, `excerpt` |
| drops hits below the minimum score | a chunk with similarity `0.1` is absent |
| cuts a long body to the excerpt limit | `excerpt.length === 600` |
| the planner sees the references from the first turn | reference harness with a provider that returns one reference → `states[0].references` has it |
| the lookup runs once per hunt | a counting provider → 1 call for a four-turn hunt |
| the query masks addresses | a brief containing `203.0.113.7` → the provider received a query without that address |
| a failing lookup does not stop the hunt | a provider that throws → the hunt reaches its verdict; `references` is `[]` in every state; `outcome.references.status === "unavailable"` with the message in `detail` |
| the outcome reports loaded references | one reference → `{ status: "loaded", count: 1 }` |
| a hunt without a provider is unchanged | `references` is `[]` in every state; `outcome.references.status === "not-configured"`; the reference test's verdict and SPL are the same |
| no database means no provider | `runHunt` with an embed endpoint in `env`, no `store` dependency and no `SPLUNKTH_DATABASE_URL` → the references line reads `not-configured (0)` |
| no endpoint means no provider | `referencesFromEnv({}, store)` → `undefined` |

## Done when

- Every test in the table exists and passes under `npm run test:db`, with no
  test of this card skipped.
- `npm run typecheck` prints nothing and `npm test` has no failure.
- `tests/threat-hunting/scripted-estate.test.ts` passes without modification.
