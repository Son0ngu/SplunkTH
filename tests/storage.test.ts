/** P0-06: the PostgreSQL store, its migrations and its transactions, on a real server. */

import assert from "node:assert/strict"
import { describe, it } from "node:test"

import { openStore, type Migration, type Store } from "../src/storage/database.ts"
import { MIGRATIONS } from "../src/storage/migrations.ts"
import { PostgresError } from "../src/storage/postgres.ts"
import { NEEDS_DATABASE, withTestSchema, withTestStore } from "./support/test-database.ts"

const FIRST: Migration = { id: 1, name: "first", sql: "CREATE TABLE a (id INTEGER PRIMARY KEY)" }
const SECOND: Migration = {
  id: 2,
  name: "second",
  sql: "CREATE TABLE b (id INTEGER PRIMARY KEY, a_id INTEGER NOT NULL REFERENCES a(id)); CREATE INDEX b_by_a ON b(a_id)",
}

async function tables(store: Store): Promise<string[]> {
  const rows = await store.query(
    "SELECT table_name FROM information_schema.tables WHERE table_schema = current_schema() ORDER BY table_name",
  )
  return rows.map((row) => String(row["table_name"]))
}

async function reopened<T>(url: string, migrations: readonly Migration[], body: (store: Store) => Promise<T>): Promise<T> {
  const store = await openStore(url, migrations)
  try {
    return await body(store)
  } finally {
    await store.close()
  }
}

describe("the migration list", () => {
  // Checked before anything connects, so these need no database.
  it("refuses ids that do not increase", async () => {
    await assert.rejects(
      openStore("postgres://nobody@127.0.0.1:1/none", [SECOND, FIRST]),
      /migrations must have unique names and strictly increasing ids/,
    )
  })

  it("refuses duplicate names", async () => {
    await assert.rejects(openStore("postgres://nobody@127.0.0.1:1/none", [FIRST, { ...SECOND, name: "first" }]), /unique names/)
  })

  it("fails without the URL when the database cannot be reached", async () => {
    await assert.rejects(
      openStore("postgres://nobody:s3cret-pw@127.0.0.1:1/none", [FIRST]),
      (error: PostgresError) => error.code === "08006" && !error.message.includes("s3cret-pw"),
    )
  })
})

describe("the PostgreSQL store", { skip: NEEDS_DATABASE }, () => {
  it("applies migrations in order and records them", () =>
    withTestStore(async (store) => {
      assert.deepEqual(await tables(store), ["a", "b", "schema_migrations"])
      assert.deepEqual(await store.query("SELECT id, name FROM schema_migrations ORDER BY id"), [
        { id: 1, name: "first" },
        { id: 2, name: "second" },
      ])
    }, [FIRST, SECOND]))

  it("records when a migration was applied, from the injected clock", () =>
    withTestSchema(async (url) => {
      const store = await openStore(url, [FIRST], () => new Date("2026-11-12T03:04:05.000Z"))
      assert.deepEqual(await store.query("SELECT applied_at FROM schema_migrations"), [{ applied_at: "2026-11-12T03:04:05.000Z" }])
      await store.close()
    }))

  it("applies only what is pending on reopen", () =>
    withTestSchema(async (url) => {
      await reopened(url, [FIRST], async () => undefined)
      await reopened(url, [FIRST, SECOND], async (store) => {
        assert.deepEqual(await tables(store), ["a", "b", "schema_migrations"])
      })
    }))

  it("rolls a failing migration back completely, with the ones before it in the same start", () =>
    withTestSchema(async (url) => {
      const broken: Migration = { id: 2, name: "broken", sql: "CREATE TABLE c (id INTEGER); CREATE TABLE (" }
      await assert.rejects(openStore(url, [FIRST, broken]), (error: PostgresError) => error.code === "42601")
      await reopened(url, [], async (store) => {
        assert.deepEqual(await tables(store), ["schema_migrations"])
        assert.deepEqual(await store.query("SELECT COUNT(*) AS n FROM schema_migrations"), [{ n: 0 }])
      })
    }))

  it("refuses a renamed migration", () =>
    withTestSchema(async (url) => {
      await reopened(url, [FIRST], async () => undefined)
      await assert.rejects(openStore(url, [{ ...FIRST, name: "renamed" }]), /recorded as "first"/)
    }))

  it("refuses an unknown recorded migration", () =>
    withTestSchema(async (url) => {
      await reopened(url, [FIRST, SECOND], async () => undefined)
      await assert.rejects(openStore(url, [FIRST]), /does not know/)
    }))

  it("applies each migration once when two servers start together", () =>
    withTestSchema(async (url) => {
      const stores = await Promise.all([openStore(url, [FIRST, SECOND]), openStore(url, [FIRST, SECOND])])
      assert.deepEqual(await stores[0].query("SELECT id FROM schema_migrations ORDER BY id"), [{ id: 1 }, { id: 2 }])
      await Promise.all(stores.map((store) => store.close()))
    }))

  it("commits a transaction", () =>
    withTestStore(async (store) => {
      await store.transaction(async (tx) => {
        await tx.query("INSERT INTO a (id) VALUES ($1)", [1])
        await tx.query("INSERT INTO a (id) VALUES ($1)", [2])
      })
      assert.deepEqual(await store.query("SELECT COUNT(*) AS n FROM a"), [{ n: 2 }])
    }, [FIRST]))

  it("rolls a transaction back on error", () =>
    withTestStore(async (store) => {
      const failure = new Error("stop")
      await assert.rejects(
        store.transaction(async (tx) => {
          await tx.query("INSERT INTO a (id) VALUES (1)")
          throw failure
        }),
        (error) => error === failure,
      )
      assert.deepEqual(await store.query("SELECT COUNT(*) AS n FROM a"), [{ n: 0 }])
    }, [FIRST]))

  it("rolls a transaction back when a statement in it is refused, and stays usable", () =>
    withTestStore(async (store) => {
      await assert.rejects(
        store.transaction(async (tx) => {
          await tx.query("INSERT INTO a (id) VALUES (1)")
          await tx.query("INSERT INTO a (id) VALUES (1)")
        }),
        (error: PostgresError) => error.code === "23505",
      )
      assert.deepEqual(await store.query("SELECT COUNT(*) AS n FROM a"), [{ n: 0 }])
    }, [FIRST]))

  it("enforces foreign keys", () =>
    withTestStore(async (store) => {
      await assert.rejects(
        store.query("INSERT INTO b (id, a_id) VALUES (1, 99)"),
        (error: PostgresError) => error.code === "23503",
      )
    }, [FIRST, SECOND]))

  it("keeps a store inside its schema", () =>
    withTestSchema(async (url) => {
      await reopened(url, [FIRST], async (store) => {
        const [row] = await store.query("SELECT current_schema() AS name")
        assert.ok(url.endsWith(`schema=${String(row?.["name"])}`))
      })
    }))

  it("applies the shipped migrations to an empty database", () =>
    withTestStore(async (store) => {
      assert.deepEqual(await store.query("SELECT COUNT(*) AS n FROM schema_migrations"), [{ n: MIGRATIONS.length }])
    }))
})
