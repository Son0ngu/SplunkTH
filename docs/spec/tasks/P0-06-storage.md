# P0-06 · Storage layer on PostgreSQL

| Depends on | Size | Risk |
|---|---|---|
| nothing | M | medium |

## Outcome

One small layer connects to a PostgreSQL database, applies migrations in
order, and runs statements and transactions. Later cards put their tables in
it. The client speaks the PostgreSQL protocol with Node built-ins, so the
project keeps zero runtime dependencies. Nothing that exists today moves: hunt
runs, proposals and reviews stay in their JSON files.

## Read first

- `docs/spec/CONVENTIONS.md`, section PostgreSQL
- `docs/spec/DATA-MODEL.md`, the introduction (migrations are identified by name)

## Files

| Action | File |
|---|---|
| create | `src/storage/postgres.ts` |
| create | `src/storage/database.ts` |
| create | `src/storage/migrations.ts` |
| create | `tests/support/fake-postgres.ts` |
| create | `tests/support/test-database.ts` |
| create | `tests/postgres-client.test.ts` |
| create | `tests/storage.test.ts` |
| modify | `package.json` (script `test:db`) |
| modify | `.env.example` |

## Contract

```ts
// src/storage/postgres.ts
export type SqlValue = string | number | boolean | null
export type SqlRow = Record<string, unknown>
export interface Sql {
  query(text: string, params?: readonly SqlValue[]): Promise<SqlRow[]>
}
export interface PostgresOptions {
  readonly host: string
  readonly port: number
  readonly user: string
  readonly password: string
  readonly database: string
  readonly tls: boolean
  readonly ca?: string
  readonly schema?: string
}
export declare class PostgresError extends Error {
  /** The SQLSTATE; `08006` for a lost connection. */
  readonly code: string
}
export declare function parseDatabaseUrl(text: string): PostgresOptions
export declare function textArray(values: readonly string[]): string
export declare class PostgresClient implements Sql {
  constructor(options: PostgresOptions, dependencies?: { readonly connectTimeoutMs?: number; readonly nonce?: () => string })
  query(text: string, params?: readonly SqlValue[]): Promise<SqlRow[]>
  transaction<T>(run: (tx: Sql) => Promise<T>): Promise<T>
  close(): Promise<void>
}

// src/storage/database.ts
export interface Migration {
  readonly id: number
  readonly name: string
  readonly sql: string
}
export interface Store extends Sql {
  transaction<T>(run: (tx: Sql) => Promise<T>): Promise<T>
  close(): Promise<void>
}
export declare function openStore(url: string, migrations?: readonly Migration[], now?: () => Date): Promise<Store>

// src/storage/migrations.ts
export declare const MIGRATIONS: readonly Migration[]

// tests/support/test-database.ts
/** `false` when SPLUNKTH_TEST_DATABASE_URL is set; otherwise the reason to skip. */
export declare const NEEDS_DATABASE: string | false
/** Runs `body` with the URL of a schema made for it, dropped afterwards. */
export declare function withTestSchema<T>(body: (url: string) => Promise<T>): Promise<T>
/** The same, with the store already open on that schema and closed afterwards. */
export declare function withTestStore<T>(body: (store: Store) => Promise<T>, migrations?: readonly Migration[]): Promise<T>
```

## Rules

### The URL

1. `parseDatabaseUrl` reads
   `postgres://user:password@host:port/database?sslmode=&sslrootcert=&schema=`
   (`postgresql://` is the same). The port defaults to 5432 and the database
   to the user name. User, password and database are percent-decoded.
2. A host of `127.0.0.1`, `localhost` or `::1` is loopback. Loopback defaults
   to no TLS; any other host uses verified TLS. `sslmode` accepts `disable`
   and `verify-full` only, and `disable` for a host that is not loopback
   throws `a database that is not on loopback needs sslmode=verify-full`.
   `sslrootcert` is the path of a PEM file for a private certificate
   authority.
3. `schema` (lower-case letters, digits, `_`) is the schema the connection
   works in.
4. No error of this module contains the URL or the password.

### The client

5. Sign-in is SCRAM-SHA-256. The client checks the server's final signature;
   a server that asks for another method is refused with a message that names
   `scram-sha-256`.
6. `query(text, params)` runs one statement with the parameters bound as text.
   `query(text)` without `params` may hold several statements and returns the
   rows of the last one that returned rows. PostgreSQL text cannot hold
   U+0000, so the client sends that character as U+FFFD.
7. Result values: `int2`, `int4`, `int8`, `oid`, `float4`, `float8` as numbers;
   `bool` as a boolean; `json` and `jsonb` parsed; `NULL` as `null`; every
   other type as text.
8. Statements run one at a time, in the order they were issued, on one
   connection. A statement the server refuses rejects with `PostgresError`
   and leaves the connection usable.
9. `transaction` sends `BEGIN`, calls `run` with a `tx` bound to the
   connection, then `COMMIT`. When `run` rejects it sends `ROLLBACK` and
   rejects with the same error. Statements issued through the client while a
   transaction is open wait until it ends.
10. A dropped connection rejects the statement in flight with code `08006`;
    the next statement connects again.
11. `close()` waits for what was issued and ends the connection. Calling it
    twice is harmless; a statement issued afterwards rejects.
12. Every connection sets `statement_timeout` to 30 seconds.

### Migrations

13. `openStore(url)` uses `MIGRATIONS` when the second argument is omitted.
14. Before connecting, the migration list is checked: ids are positive
    integers, strictly increasing, and names are unique. A list that fails
    throws `migrations must have unique names and strictly increasing ids`.
15. The store keeps a table
    `schema_migrations (id INTEGER PRIMARY KEY, name TEXT NOT NULL, applied_at TEXT NOT NULL)`,
    created when missing.
16. Everything pending is applied in id order inside one transaction that
    first takes `pg_advisory_xact_lock`, so two servers starting together
    apply each migration once. A failing migration leaves the database as it
    was before the call, and `openStore` rejects.
17. A recorded id whose recorded name differs from the list throws
    `migration <id> is recorded as "<recorded>" but the code names it "<name>"`.
    A shipped migration is never edited or renumbered.
18. A recorded id that is missing from the list throws
    `the database has migration <id> ("<name>"), which this version of the code does not know`.

### Tests and configuration

19. `withTestSchema` creates the schema `test_<32 hex characters>` in the
    database of `SPLUNKTH_TEST_DATABASE_URL`, calls `body` with that URL plus
    `schema=<name>`, and drops the schema afterwards, also when `body`
    rejects.
20. `package.json` gains
    `"test:db": "node --env-file-if-exists=.env --test \"tests/**/*.test.ts\""`.
    `.env.example` documents `SPLUNKTH_DATABASE_URL` and
    `SPLUNKTH_TEST_DATABASE_URL`.

## Tests

`tests/postgres-client.test.ts` runs offline against `startFakePostgres` from
`tests/support/fake-postgres.ts`, a scripted server on a loopback port.

| Test | Expect |
|---|---|
| reads every part and fills the defaults | port 5432, the database named after the user, percent-decoding, `schema` |
| turns verified TLS on for a host that is not loopback | `tls: true` |
| refuses plaintext to a host that is not loopback | `sslmode=disable` on a remote host throws |
| refuses TLS without verification | `sslmode=require` throws |
| refuses a schema that is not a plain name | throws |
| never repeats the URL, which holds the password | the message of a malformed URL lacks the password |
| writes a list as a text[] literal | quotes and backslashes escaped |
| reproduces the RFC 7677 example | the published client-final message and server signature |
| refuses a server reply that does not continue the client's nonce | throws |
| signs in when the server proves it knows the password | the scripted server completes SCRAM; a statement runs |
| refuses a server that cannot prove it knows the password | a wrong server signature → rejects with code `28000` |
| binds parameters as text and decodes rows by column type | numbers, a boolean, JSON and `null` come back typed |
| sends U+0000, which PostgreSQL text cannot hold, as U+FFFD | the server receives the replacement character |
| runs a script without parameters and returns its last rows | two statements → the rows of the second |
| reports a refused statement with its SQLSTATE and stays usable | `PostgresError` with its code; the next statement succeeds |
| runs statements one at a time, in the order they were asked | three statements issued together arrive in order |
| commits a transaction, and makes other statements wait for it | a statement issued during a transaction arrives after `COMMIT` |
| rolls a transaction back when its body throws | `ROLLBACK`, and the same error |
| reconnects after the server drops the connection | the statement in flight rejects with `08006`; the next one succeeds |
| names the user, the database, the schema and a statement timeout at sign-in | the startup message carries them |
| refuses a sign-in method other than SCRAM-SHA-256 | a server asking for a clear-text password → message matches `/does not speak \(code 3\)/` |
| fails with a lost-connection error when nothing listens | code `08006` |
| refuses statements after close, and closes twice without harm | a second `close()` resolves; `query` rejects |

`tests/storage.test.ts` — the three tests of the migration list need no
database. The others sit in a `describe` with `{ skip: NEEDS_DATABASE }`, each
inside `withTestSchema` or `withTestStore`.

| Test | Expect |
|---|---|
| refuses ids that do not increase | list ids `[2, 1]` → rejects before connecting |
| refuses duplicate names | rejects before connecting |
| fails without the URL when the database cannot be reached | code `08006`; the message lacks the password |
| applies migrations in order and records them | tables `a` and `b` exist; `schema_migrations` has two rows |
| records when a migration was applied, from the injected clock | `applied_at` is the clock's time |
| applies only what is pending on reopen | open with one migration, close, reopen with two; the first is not run again |
| rolls a failing migration back completely, with the ones before it in the same start | `openStore` rejects with code `42601`; no table of that start exists and nothing is recorded |
| refuses a renamed migration | message matches `/recorded as "first"/` |
| refuses an unknown recorded migration | message matches `/does not know/` |
| applies each migration once when two servers start together | two `openStore` calls at once both resolve; `schema_migrations` has ids 1 and 2 once |
| commits a transaction | two inserts inside `transaction` are both visible afterwards |
| rolls a transaction back on error | the row is absent; the same error object is rethrown |
| rolls a transaction back when a statement in it is refused, and stays usable | the earlier insert is absent; the next statement succeeds |
| enforces foreign keys | a child row with a missing parent rejects with code `23503` |
| keeps a store inside its schema | `current_schema()` is the schema of the URL |
| applies the shipped migrations to an empty database | `schema_migrations` has `MIGRATIONS.length` rows |

## As built

Implemented, with the files of this card as listed. `MIGRATIONS` ships
migration 1, `hunt_graph`, used by the cross-hunt graph index
(`src/threat-hunting/runtime/hunt-graph-index.ts`, tested in
`tests/threat-hunting/hunt-graph-index.test.ts`). In the console the database
is optional until card P2-04: without `SPLUNKTH_DATABASE_URL` the two
cross-hunt routes answer `503` and hunts run as before.

## Done when

- Every test in both tables exists; `npm test` has no failure and reports the
  database tests of `tests/storage.test.ts` as skipped; `npm run test:db` has
  no failure and no skipped test.
- `npm run typecheck` prints nothing.
- `package.json` still has no `dependencies` entry.
