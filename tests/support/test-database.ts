/**
 * A real PostgreSQL for the tests that need one. `SPLUNKTH_TEST_DATABASE_URL`
 * names it; every test gets a schema of its own, dropped afterwards, so tests
 * neither see each other nor leave anything behind.
 */

import { randomUUID } from "node:crypto"

import { openStore, type Migration, type Store } from "../../src/storage/database.ts"
import { parseDatabaseUrl, PostgresClient } from "../../src/storage/postgres.ts"

const BASE = (process.env["SPLUNKTH_TEST_DATABASE_URL"] ?? "").trim()

/** Pass as `{ skip: NEEDS_DATABASE }`: the reason when no database is configured, else `false`. */
export const NEEDS_DATABASE: string | false =
  BASE === "" ? "needs PostgreSQL: set SPLUNKTH_TEST_DATABASE_URL or run `npm run test:db`" : false

/** Runs `body` with the URL of a fresh, empty schema. */
export async function withTestSchema<T>(body: (url: string) => Promise<T>): Promise<T> {
  const schema = `test_${randomUUID().replaceAll("-", "")}`
  const admin = new PostgresClient(parseDatabaseUrl(BASE))
  try {
    await admin.query(`CREATE SCHEMA ${schema}`)
    return await body(`${BASE}${BASE.includes("?") ? "&" : "?"}schema=${schema}`)
  } finally {
    await admin.query(`DROP SCHEMA IF EXISTS ${schema} CASCADE`).catch(() => undefined)
    await admin.close()
  }
}

/** Runs `body` on a store in a fresh schema, with `migrations` (the shipped ones by default) applied. */
export function withTestStore<T>(body: (store: Store) => Promise<T>, migrations?: readonly Migration[]): Promise<T> {
  return withTestSchema(async (url) => {
    const store = await openStore(url, migrations)
    try {
      return await body(store)
    } finally {
      await store.close()
    }
  })
}
