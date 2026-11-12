# Conventions

How code is written in this repository. Read the section that matches what you
are about to write.

- [Contract blocks in cards](#contract-blocks-in-cards)
- [A module](#a-module)
- [Errors and results](#errors-and-results)
- [Tests](#tests)
- [PostgreSQL](#postgresql)
- [REST routes](#rest-routes)
- [Frontend views](#frontend-views)
- [Configuration](#configuration)

## Contract blocks in cards

A card states the exported surface of a module in declaration style:

```ts
export interface Migration {
  readonly id: number
  readonly name: string
  readonly sql: string
}
export declare function openStore(url: string, migrations?: readonly Migration[]): Promise<Store>
```

`declare` marks a signature the card fixes. In the source file write an ordinary
`export function` (or `export class`) with the same name, parameters and return
type. Names, parameter order and return types in a contract block are exact;
everything a card leaves unstated (private helpers, local names) is yours.

Three notations recur in cards:

- A comment such as `// HuntRunOptions gains: stateRoot?: string` inside a
  contract block means: add that member to the existing type and change
  nothing else in it.
- `export declare const NAME: 600` gives the constant's value as well as its
  type.
- Inside a Markdown table a vertical bar is written `\|`. Read it as a plain
  `|`.

## A module

```ts
/**
 * One paragraph: what this module is for and the one decision a reader must
 * know before changing it.
 */

import type { DataLabel } from "../model/labels.ts"
import { labelRank } from "../model/labels.ts"

/** Why this constant has this value, when the value is a choice. */
const MAX_ITEMS = 50

export interface Thing {
  readonly id: string
  readonly label: DataLabel
}

export function highest(things: readonly Thing[]): Thing | undefined {
  let best: Thing | undefined
  for (const thing of things) {
    if (best === undefined || labelRank(thing.label) > labelRank(best.label)) best = thing
  }
  return best
}
```

- Two-space indent, double quotes, no semicolons, trailing commas in multi-line
  lists.
- `readonly` on every field of a data type. Arrays are `readonly T[]` in
  signatures.
- A value with variants is a union discriminated by `kind`:
  `{ kind: "route"; … } | { kind: "refuse"; reason: string }`.
- A class keeps state in `#private` fields and declares them explicitly.
- A comment says why, in one or two lines. The code says what.
- Exhaustive `switch` over a union has no `default` branch, so adding a member
  is a compile error at every switch.

## Errors and results

- An outcome the caller is expected to handle is a value: return a
  discriminated union (`{ kind: "ok", … } | { kind: "refused", reason }`).
- `throw` is for a broken invariant or a configuration error the operator must
  fix. The message names the offending field or variable.
- Text that reaches a log, an API response or a model passes through
  `redactSecrets` from `src/util/redact.ts`.
- A caught error is recorded or rethrown. The message of the original error is
  kept.

## Tests

Files are `tests/**/<name>.test.ts`, run by `node --test`. Use `node:test` and
`node:assert/strict`.

```ts
import assert from "node:assert/strict"
import { describe, it } from "node:test"

describe("highest", () => {
  it("returns undefined for an empty list", () => {
    assert.equal(highest([]), undefined)
  })
})
```

- A test name states the behaviour, in the present tense.
- One behaviour per test. Assert on values, and on message text only with a
  regular expression over the stable part.
- No network, no real clock, no shared state between tests. Temporary files go
  under `mkdtempSync(join(tmpdir(), "splunkth-<area>-"))`. The one exception
  is the database: see [Tests that need the store](#tests-that-need-the-store).

### Test doubles already in `tests/support/`

| File | Gives you |
|---|---|
| `scripted-splunk-provider.ts` | `ScriptedSplunkProvider`: answers each search from a list of `{ match: RegExp, rows \| events }`; records every SPL string in `.seen` |
| `web-estate.ts` | A neutral HTTP estate: `webEstate()`, `webKnowledge()`, `WEB_SCAN_THREAT`, `WEB_SCAN_HYPOTHESIS_ID`, `WEB_NOW` |
| `recording-planner.ts` | `RecordingPlanner`: wraps a planner and keeps every state it was shown in `.states` |
| `scripted-planner.ts` | `FakeHuntPlanner`: plays a fixed list of actions |
| `fake-splunk-provider.ts` | The full synthetic estate (endpoint, proxy, auth telemetry); understands only `stats count by` |
| `fake-planner-transport.ts` | A model transport that returns canned text |
| `test-database.ts` | `NEEDS_DATABASE`, `withTestStore`, `withTestSchema`: a real PostgreSQL store in a schema of its own |
| `fake-postgres.ts` | `startFakePostgres`: a scripted PostgreSQL server for the tests of the wire client itself |

`tests/threat-hunting/scripted-estate.test.ts` is the reference for a
controller-level test: it builds a controller over the web estate, plays a
script, and asserts on the verdict, on the SPL built, and on the state the
planner saw. Copy its `run()` helper.

### Stubbing HTTP

A module that calls the network takes `fetchImpl: typeof fetch`. A test passes a
function that records the request and returns a `Response`:

```ts
const calls: { url: string; init: RequestInit | undefined }[] = []
const fetchImpl: typeof fetch = async (input, init) => {
  calls.push({ url: String(input), init })
  return new Response(JSON.stringify({ ok: true, result: [] }), {
    status: 200,
    headers: { "content-type": "application/json" },
  })
}
```

`tests/deepseek-provider.test.ts` shows the same idea for a streaming response.

## PostgreSQL

Storage is one PostgreSQL database, reached through `openStore(url)` from
`src/storage/database.ts`. The client is in the repository
(`src/storage/postgres.ts`), so storage adds no package. The URL is
`SPLUNKTH_DATABASE_URL`.

```ts
import type { Sql, SqlRow, Store } from "../storage/database.ts"
import { textArray } from "../storage/postgres.ts"

export class ThingStore {
  readonly #store: Store

  constructor(store: Store) {
    this.#store = store
  }

  async get(id: string): Promise<Thing | undefined> {
    const [row] = await this.#store.query("SELECT id, label, tags FROM things WHERE id = $1", [id])
    return row === undefined ? undefined : rowToThing(row)
  }

  async replaceTags(id: string, tags: readonly string[]): Promise<void> {
    await this.#store.transaction(async (tx) => {
      await tx.query("DELETE FROM thing_tags WHERE thing_id = $1", [id])
      await tx.query("INSERT INTO thing_tags (thing_id, tag) SELECT $1::text, * FROM unnest($2::text[])", [id, textArray(tags)])
    })
  }
}
```

- Every method that reads or writes the store is `async`, and every caller
  awaits it. A contract block gives the `Promise` type; a rule that says
  "calls `store.get(id)`" means the awaited value.
- `query(text, params)` runs one statement; parameters are `$1`, `$2`, … and
  are strings, numbers, booleans or `null`. A list is one parameter:
  `= ANY($1::text[])` with `textArray(values)`. A parameter is sent as text,
  so where PostgreSQL cannot tell its type from the statement, cast it
  (`$1::text`, `$2::int`).
- What comes back: integer and float columns as numbers, `BOOLEAN` as a
  boolean, `NULL` as `null`, everything else as text. A U+0000 in a parameter
  is stored as U+FFFD, because PostgreSQL text cannot hold it. Rows are mapped to typed
  objects in one function per table (`rowToFinding`), so a column rename is a
  one-place edit.
- Writes that must happen together run inside
  `store.transaction(async (tx) => { … })`, and every statement inside goes
  through `tx`. A statement sent through `store` from inside the callback
  waits for the transaction to end, which never comes.
- The store runs one statement at a time, in the order they were issued. Two
  servers may share one database, so a read followed by a write that depends
  on it is one atomic statement (`UPDATE … WHERE … RETURNING`,
  `INSERT … ON CONFLICT`) or one transaction that locks what it read
  (`SELECT … FOR UPDATE`, `pg_advisory_xact_lock`). The card names which.
- Column types follow `DATA-MODEL.md`: timestamps are ISO-8601 text written
  with `toISOString()`, so they compare and sort as text; structured values
  are JSON text; booleans are `INTEGER` 0 or 1. An id the database assigns is
  read with `INSERT … RETURNING id`. A `BYTEA` value is written as the text
  `\x<hex>` and read back in the same form:
  `Buffer.from(text.slice(2), "hex")`.
- Text is compared with case in PostgreSQL. Where a rule says "without case",
  write `lower(column) = lower($1)`; for a substring,
  `strpos(lower(column), lower($1)) > 0`, which needs no escaping of `%`.
- Schema changes are migrations. Append one entry to `MIGRATIONS` in
  `src/storage/migrations.ts` with the next id; the DDL comes from
  `DATA-MODEL.md` verbatim. A migration that has shipped is never edited.
- A failed statement throws `PostgresError`; its `code` is the SQLSTATE
  (`23505` for a broken unique rule).

### Tests that need the store

A database test runs against a real PostgreSQL, in a schema created for that
test and dropped after it:

```ts
import { NEEDS_DATABASE, withTestStore } from "./support/test-database.ts"

describe("the thing store", { skip: NEEDS_DATABASE }, () => {
  it("returns undefined for an unknown id", () =>
    withTestStore(async (store) => {
      assert.equal(await new ThingStore(store).get("nope"), undefined)
    }))
})
```

- `NEEDS_DATABASE` is `false` when `SPLUNKTH_TEST_DATABASE_URL` is set, and
  the reason to skip otherwise. `npm test` therefore stays offline and reports
  these tests as skipped; `npm run test:db` loads `.env` and runs them. A card
  whose tests use the store is done when they pass under `npm run test:db`.
- Tests of pure functions stay in a `describe` without `skip`, so they run in
  both.
- A server test that needs the store wraps the server in
  `withTestSchema(async (url) => { … })` and passes
  `env: { SPLUNKTH_DATABASE_URL: url }`.
- Where a card's Tests section says "store", it means `withTestStore`.

## REST routes

New routes live in route modules, one file per area under
`src/server/routes/`. A route module is a function that either handles the
request and returns `true`, or returns `false`:

```ts
import type { RouteModule } from "../route.ts"

export const intelRoutes: RouteModule = async (ctx) => {
  if (ctx.method === "GET" && ctx.path === "/api/intel/sources") {
    if (!(await ctx.require("intel.read", "intel:sources"))) return true
    ctx.json(200, { ok: true, data: [] })
    return true
  }
  return false
}
```

- Every response is `{ ok: true, data }` or `{ ok: false, error }`.
- `await ctx.require(capability, resource)` is the first line of a handler. It
  sends the `403` itself and writes the audit record before it answers.
- A mutation reads `expectedRevision` when the resource has revisions, and
  answers `409` when it is stale.
- Request fields are validated one by one; the `400` message names the field.
- `API.md` is the contract. Change `API.md` in the same task that changes a
  route.

A module that needs a store or a service is a factory that returns the
module, and the server calls it once at start:

```ts
export function auditRoutes(log: AuditLog): RouteModule {
  return async (ctx) => {
    if (ctx.method === "GET" && ctx.path === "/api/audit/verify") {
      if (!(await ctx.require("audit.read", "audit"))) return true
      ctx.json(200, { ok: true, data: await log.verify() })
      return true
    }
    return false
  }
}
```

A module whose service needs the store is registered only when the server has
one (`SPLUNKTH_DATABASE_URL` is set). Without a database its routes do not
exist and answer the server's ordinary `404`.

`RouteModule` and `ctx` are introduced by card P2-03. Before that card lands,
routes are added to `routeApi` in `src/cli/frontend-server.ts` in the style of
the routes already there.

## Frontend views

The UI is static HTML, CSS and ES modules in `frontend/`.

- A screen is an exported async function in `frontend/js/views.js` that returns
  DOM nodes built with `h()` from `ui.js`, registered in `ROUTES` in `app.js`
  and linked from the rail in `index.html`.
- Use the existing builders from `ui.js`: `pageIntro`, `tile`, `table`, `pill`,
  `emptyState`, `errorState`, `loadingState`, `codeBlock`, `traceBlock`, `toast`.
  `metricCard` is a local function of `views.js`; new views in that file call
  it directly.
- Layout is the 12-column bento: a row of four metric cards, then an 8 + 4
  split, then full-width tables.
- Text enters the page through `textContent` (which is what `h()` does). Colours
  and spacing come from `frontend/styles/tokens.css`.
- With nothing to show, a tile renders `emptyState` saying what will appear and
  how to produce it. No sample numbers.
- `docs/FRONTEND.md` is the contract for behaviour.

## Configuration

- A new environment variable is read in one place, documented in
  `.env.example` with a comment, and listed in `docs/USAGE.md` section 1.
- A configuration value that cannot be parsed stops the process at start with a
  message naming the variable and the accepted values.
- Secrets are read through `resolveSecret` (card P2-06) once that card lands.
