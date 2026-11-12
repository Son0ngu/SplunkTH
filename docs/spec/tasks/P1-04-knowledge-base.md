# P1-04 · Local knowledge base

| Depends on | Size | Risk |
|---|---|---|
| P0-06, P1-02 | M | low |

## Outcome

Reference text (ATT&CK technique descriptions, the team's own runbooks) is
stored in the database, embedded by the local embedding endpoint, and
searchable by meaning. Everything stays inside the deployment. Card P1-05 shows the closest
chunks to the planner.

## Read first

- `docs/spec/DATA-MODEL.md`: migration `kb_chunks`
- `docs/spec/CONVENTIONS.md`: PostgreSQL, Stubbing HTTP
- `src/storage/database.ts`, `src/storage/migrations.ts`
- `src/model/router.ts`: `ModelEndpoint`, `route`, `endpointsFromEnv`

## Files

| Action | File |
|---|---|
| modify | `src/storage/migrations.ts` (append migration `kb_chunks`) |
| create | `src/model/embeddings.ts` |
| create | `src/knowledge-base/knowledge-base.ts` |
| create | `src/knowledge-base/loaders.ts` |
| create | `scripts/kb-load.ts` |
| modify | `package.json` (script `kb:load`) |
| create | `tests/knowledge-base.test.ts` |

## Contract

```ts
// src/model/embeddings.ts
export interface EmbedOptions {
  readonly fetchImpl?: typeof fetch
  readonly signal?: AbortSignal
}
/** One vector per text, in the order of `texts`. */
export declare function embedTexts(
  endpoint: ModelEndpoint,
  texts: readonly string[],
  options?: EmbedOptions,
): Promise<Float32Array[]>
export declare function cosine(a: Float32Array, b: Float32Array): number

// src/knowledge-base/knowledge-base.ts
export interface KnowledgeChunk {
  readonly chunkId: string
  readonly source: string
  readonly title: string
  readonly body: string
  readonly label: "C0" | "C1" | "C2"
}
export interface KnowledgeHit {
  readonly chunk: KnowledgeChunk
  readonly score: number
}
export declare class KnowledgeBase {
  constructor(store: Store, options?: { readonly now?: () => Date })
  upsert(chunk: KnowledgeChunk): Promise<"added" | "updated" | "unchanged">
  /** Chunks with no embedding, or with one made by another model. Oldest first. */
  pending(model: string, limit: number): Promise<readonly KnowledgeChunk[]>
  setEmbedding(chunkId: string, vector: Float32Array, model: string): Promise<void>
  /** The closest chunks among those embedded with `model`, best first. */
  search(vector: Float32Array, model: string, limit: number): Promise<readonly KnowledgeHit[]>
  count(): Promise<{ readonly chunks: number; readonly embedded: number }>
}

// src/knowledge-base/loaders.ts
export declare const MAX_CHUNK_CHARS: 2000
export declare function chunksFromMarkdown(source: string, text: string, label: "C0" | "C1" | "C2"): KnowledgeChunk[]
export declare function chunksFromAttackStix(bundle: unknown): KnowledgeChunk[]
```

## Rules

### Embeddings

1. `embedTexts` sends `POST <baseUrl without trailing slashes>/embeddings` with
   headers `content-type: application/json` and
   `authorization: Bearer <apiKey>`, and body `{ "model": <model>, "input": [<texts>] }`.
2. The response is `{ "data": [{ "index": 0, "embedding": [numbers] }, …] }`.
   Vectors are returned ordered by `index`.
3. Texts are sent in batches of at most 32 per request, in order.
4. A status outside 200–299 throws `embedding endpoint answered <status>`. A
   response whose vector count differs from the batch size throws
   `embedding endpoint returned <n> vectors for <m> texts`.
5. An empty `texts` returns `[]` without a request.
6. `cosine` returns the cosine similarity, `0` when either vector has zero
   length (norm), and throws `vector lengths differ` for different lengths.

### Store

7. `upsert` inserts a new chunk (`added`). For an existing `chunkId` with the
   same title, body, source and label it does nothing (`unchanged`). Otherwise
   it updates the row and clears `embedding` and `embedded_with` (`updated`).
8. `setEmbedding` stores the vector as the bytes of the `Float32Array`
   (`Buffer.from(vector.buffer, vector.byteOffset, vector.byteLength)`, sent
   as `\x<hex>`), the model name, and `updated_at`. Reading builds a
   `Float32Array` over a copy of the stored bytes.
9. `search` computes `cosine` in code against every chunk whose
   `embedded_with` equals `model`, and returns the `limit` highest, ties
   broken by `chunkId` ascending. Chunks whose vector length differs from the
   query are skipped.
9a. The vectors of a model are read from the database once and kept in the
   `KnowledgeBase` object. Each `search` first reads `COUNT(*)` and
   `MAX(updated_at)` of the chunks embedded with `model`, and reads the
   vectors again only when either differs from what it holds. Reading every
   vector for every search would move the whole table over the connection
   each time. This holds for tens of thousands of chunks; beyond what fits in
   memory the upgrade is the `pgvector` extension, which is outside this card.
10. A body longer than `MAX_CHUNK_CHARS` is refused by `upsert` with
    `chunk <chunkId> is longer than 2000 characters`; loaders cut text first.

### Loaders

11. `chunksFromMarkdown` splits the text at lines that start with `## `. Each
    section becomes one chunk: id `<source>#<n>` with `n` counting from 1,
    title the heading text, body the lines under it, trimmed. Text before the
    first `## ` becomes a chunk titled with the `# ` heading, or with `source`
    when there is none. Sections with an empty body are skipped. A body is cut
    to `MAX_CHUNK_CHARS`.
12. `chunksFromAttackStix` accepts an object with an `objects` array and throws
    `not a STIX bundle` otherwise. It keeps objects with
    `type === "attack-pattern"` whose `revoked` and `x_mitre_deprecated` are not
    `true`. The technique id is the `external_id` of the entry of
    `external_references` whose `source_name` is `mitre-attack`; objects
    without one are skipped. The chunk is: id `attack:<technique id>`, source
    `mitre-attack`, title `<technique id> <name>`, body `description` cut to
    `MAX_CHUNK_CHARS`, label `C0`.

### Command

13. `scripts/kb-load.ts <file> [--source NAME] [--label C0|C1|C2]` opens the
    store with `openStore(<SPLUNKTH_DATABASE_URL>)` and closes it before it
    exits. Without the variable it prints
    `set SPLUNKTH_DATABASE_URL to load the knowledge base` and exits 2. It
    loads a `.json` file as a STIX
    bundle and a `.md` file as Markdown (`--source` defaults to the file name
    without extension; `--label` defaults to `C2` for Markdown), and upserts
    the chunks. Another extension prints `unsupported file type` and exits 2.
14. It then takes the endpoint the router gives for
    `{ mode, task: "embed", label: "C2" }`. On a refusal it prints
    `no embedding endpoint: chunks are stored without embeddings` and exits 0.
    Otherwise it embeds `pending(model, 256)` repeatedly until none is left,
    sending `"<title>\n<body>"` for each chunk.
15. It prints one line:
    `<added> added, <updated> updated, <unchanged> unchanged, <embedded> embedded`.
16. `package.json` gains
    `"kb:load": "node --env-file-if-exists=.env scripts/kb-load.ts"`.

## Tests

`tests/knowledge-base.test.ts` — HTTP: a stubbed `fetchImpl`. The six tests
from "adds, leaves and updates a chunk" to "refuses an oversized body", and
the reload test, use the store (`withTestStore`) in a `describe` with
`{ skip: NEEDS_DATABASE }`; the embedding, cosine and loader tests need no
store and stay outside it.

| Test | Expect |
|---|---|
| posts texts to the embeddings path | one call to `<baseUrl>/embeddings`; body has `model` and `input`; header `authorization` is `Bearer <key>` |
| returns vectors in input order | response entries given out of order by `index` → result order follows `index` |
| batches 70 texts into three requests | 32, 32 and 6 inputs |
| throws on a non-2xx status | status 500 → message matches `/answered 500/` |
| throws on a vector count mismatch | message matches `/returned 1 vectors for 2 texts/` |
| computes cosine | identical vectors → `1`; orthogonal → `0`; a zero vector → `0`; different lengths → throws |
| adds, leaves and updates a chunk | first upsert `added`; same again `unchanged`; changed body `updated` and the chunk is pending again |
| lists pending chunks per model | embedded with model `a` → not pending for `a`, pending for `b` |
| round-trips a vector | `setEmbedding` then `search` with the same vector → score within `1e-6` of `1` |
| ranks by similarity and breaks ties by id | three chunks with known vectors → expected order |
| skips vectors of another length | a chunk with a 2-dimension vector is absent from a 3-dimension search |
| reads the vectors again only after a change | two searches in a row → the second sends no statement that selects `embedding`; after `setEmbedding` on another chunk the next search finds it |
| refuses an oversized body | throws, message matches `/longer than 2000/` |
| splits Markdown at second-level headings | two sections plus an introduction → three chunks with ids `doc#1`..`doc#3` and the right titles |
| skips empty Markdown sections | a heading with no text under it yields no chunk |
| loads ATT&CK techniques | a bundle with one technique, one revoked technique and one `malware` object → one chunk `attack:T1059`, label `C0` |
| refuses a non-bundle | `chunksFromAttackStix({})` throws |

## Done when

- Every test in the table exists and passes under `npm run test:db`, with no
  test of this card skipped.
- `npm run typecheck` prints nothing and `npm test` has no failure.
- With `SPLUNKTH_DATABASE_URL` set and no embedding endpoint,
  `npm run kb:load -- README.md` prints a line ending `0 embedded` after the
  notice about the missing endpoint. Without the variable it exits 2 with the
  message of rule 13.
