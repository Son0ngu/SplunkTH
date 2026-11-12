/**
 * The store: one PostgreSQL database, migrations applied in order, and
 * transactions. The client is `./postgres.ts`, on Node built-ins, so this adds
 * no dependency.
 */

import { MIGRATIONS } from "./migrations.ts"
import { parseDatabaseUrl, PostgresClient, type Sql } from "./postgres.ts"

export type { Sql, SqlRow, SqlValue } from "./postgres.ts"

export interface Migration {
  readonly id: number
  readonly name: string
  /** One or more statements. They run inside the migration's transaction. */
  readonly sql: string
}

export interface Store extends Sql {
  /** Runs `run` in one transaction. Inside, every statement goes through `tx`. */
  transaction<T>(run: (tx: Sql) => Promise<T>): Promise<T>
  close(): Promise<void>
}

/** Two servers starting at once must not both apply a migration. Any constant works; this one spells "splunkth". */
const MIGRATION_LOCK = "8318267763372815464"

function checkList(migrations: readonly Migration[]): void {
  const names = new Set(migrations.map((migration) => migration.name))
  const increasing = migrations.every(
    (migration, index) =>
      Number.isInteger(migration.id) &&
      migration.id > 0 &&
      (index === 0 || migration.id > (migrations[index - 1]?.id ?? 0)),
  )
  if (!increasing || names.size !== migrations.length) {
    throw new Error("migrations must have unique names and strictly increasing ids")
  }
}

/** Everything pending is applied in one transaction: a failing migration leaves the database as it was. */
async function migrate(store: Store, migrations: readonly Migration[], now: () => Date): Promise<void> {
  await store.transaction(async (tx) => {
    await tx.query("SELECT pg_advisory_xact_lock($1)", [MIGRATION_LOCK])
    await tx.query(
      "CREATE TABLE IF NOT EXISTS schema_migrations (id INTEGER PRIMARY KEY, name TEXT NOT NULL, applied_at TEXT NOT NULL)",
    )
    const recorded = new Map(
      (await tx.query("SELECT id, name FROM schema_migrations ORDER BY id")).map(
        (row) => [Number(row["id"]), String(row["name"])] as const,
      ),
    )
    const known = new Map(migrations.map((migration) => [migration.id, migration.name] as const))
    for (const [id, name] of recorded) {
      const current = known.get(id)
      if (current === undefined) {
        throw new Error(`the database has migration ${id} ("${name}"), which this version of the code does not know`)
      }
      if (current !== name) {
        throw new Error(`migration ${id} is recorded as "${name}" but the code names it "${current}"`)
      }
    }
    for (const migration of migrations) {
      if (recorded.has(migration.id)) continue
      await tx.query(migration.sql)
      await tx.query("INSERT INTO schema_migrations (id, name, applied_at) VALUES ($1, $2, $3)", [
        migration.id,
        migration.name,
        now().toISOString(),
      ])
    }
  })
}

/**
 * Connects to the database of a `postgres://` URL and applies what is pending.
 * A failure closes the connection and carries no part of the URL.
 */
export async function openStore(
  url: string,
  migrations: readonly Migration[] = MIGRATIONS,
  now: () => Date = () => new Date(),
): Promise<Store> {
  checkList(migrations)
  const store = new PostgresClient(parseDatabaseUrl(url))
  try {
    await migrate(store, migrations, now)
  } catch (error) {
    await store.close()
    throw error
  }
  return store
}
