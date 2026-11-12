/**
 * The PostgreSQL client, offline: URL rules, the SCRAM arithmetic against the
 * RFC 7677 example, and the wire protocol against a scripted server.
 */

import assert from "node:assert/strict"
import { describe, it } from "node:test"

import {
  parseDatabaseUrl,
  PostgresClient,
  PostgresError,
  scramClientFinal,
  scramClientFirst,
  textArray,
} from "../src/storage/postgres.ts"
import { startFakePostgres, type FakePostgresOptions, type FakeReply } from "./support/fake-postgres.ts"

const NONE: FakeReply = { columns: [], rows: [] }

async function withClient<T>(
  answer: (text: string) => FakeReply | readonly FakeReply[],
  body: (client: PostgresClient, server: Awaited<ReturnType<typeof startFakePostgres>>) => Promise<T>,
  options: FakePostgresOptions & { nonce?: () => string; schema?: string } = {},
): Promise<T> {
  const server = await startFakePostgres(answer, options)
  const client = new PostgresClient(
    parseDatabaseUrl(`${server.url}${options.schema === undefined ? "" : `?schema=${options.schema}`}`),
    options.nonce === undefined ? {} : { nonce: options.nonce },
  )
  try {
    return await body(client, server)
  } finally {
    await client.close()
    await server.close()
  }
}

describe("the database URL", () => {
  it("reads every part and fills the defaults", () => {
    assert.deepEqual(parseDatabaseUrl("postgres://soc%40x:p%2Fw@localhost/hunts"), {
      host: "localhost",
      port: 5432,
      user: "soc@x",
      password: "p/w",
      database: "hunts",
      tls: false,
    })
    assert.deepEqual(parseDatabaseUrl("postgresql://soc@[::1]:6543?schema=lab_1"), {
      host: "::1",
      port: 6543,
      user: "soc",
      password: "",
      database: "soc",
      tls: false,
      schema: "lab_1",
    })
  })

  it("turns verified TLS on for a host that is not loopback", () => {
    assert.equal(parseDatabaseUrl("postgres://soc:pw@db.internal/hunts").tls, true)
    assert.equal(parseDatabaseUrl("postgres://soc:pw@127.0.0.1/hunts?sslmode=verify-full").tls, true)
  })

  it("refuses plaintext to a host that is not loopback", () => {
    assert.throws(() => parseDatabaseUrl("postgres://soc:pw@db.internal/hunts?sslmode=disable"), /needs sslmode=verify-full/)
  })

  it("refuses TLS without verification", () => {
    assert.throws(() => parseDatabaseUrl("postgres://soc:pw@db.internal/hunts?sslmode=require"), /sslmode must be disable or verify-full/)
  })

  it("refuses a schema that is not a plain name", () => {
    assert.throws(() => parseDatabaseUrl('postgres://soc:pw@localhost/hunts?schema=a";drop'), /schema must be/)
  })

  it("never repeats the URL, which holds the password", () => {
    for (const url of ["mysql://soc:s3cret-pw@localhost/x", "postgres://:s3cret-pw@localhost/x", "s3cret-pw", "postgres://soc:s3cret-pw@db.internal/x?sslmode=allow"]) {
      assert.throws(
        () => parseDatabaseUrl(url),
        (error: Error) => !error.message.includes("s3cret-pw"),
      )
    }
  })

  it("writes a list as a text[] literal", () => {
    assert.equal(textArray(["a", 'b"c', "d\\e", ""]), '{"a","b\\"c","d\\\\e",""}')
  })
})

describe("SCRAM-SHA-256", () => {
  // The example exchange of RFC 7677, section 3.
  const FIRST = "r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096"

  it("reproduces the RFC 7677 example", () => {
    const clientFirst = scramClientFirst("rOprNGfwEbeRWgbNEkqO", "user")
    assert.equal(clientFirst, "n=user,r=rOprNGfwEbeRWgbNEkqO")
    assert.deepEqual(scramClientFinal("pencil", clientFirst, FIRST), {
      message: "c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,p=dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ=",
      serverSignature: "6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4=",
    })
  })

  it("refuses a server reply that does not continue the client's nonce", () => {
    assert.throws(() => scramClientFinal("pencil", scramClientFirst("another-nonce"), FIRST), PostgresError)
    assert.throws(() => scramClientFinal("pencil", scramClientFirst("rOprNGfwEbeRWgbNEkqO"), "r=rOprNGfwEbeRWgbNEkqO,s=AAAA,i=4096"), PostgresError)
  })

  it("signs in when the server proves it knows the password", () => {
    const nonce = "rOprNGfwEbeRWgbNEkqO"
    const final = `v=${scramClientFinal("pencil", scramClientFirst(nonce), FIRST).serverSignature}`
    return withClient(
      () => ({ columns: [["ok", 23]], rows: [["1"]] }),
      async (client) => assert.deepEqual(await client.query("SELECT 1 AS ok"), [{ ok: 1 }]),
      { scram: { first: FIRST, final }, nonce: () => nonce },
    )
  })

  it("refuses a server that cannot prove it knows the password", () =>
    withClient(
      () => NONE,
      async (client) => {
        await assert.rejects(client.query("SELECT 1"), (error: PostgresError) => error.code === "28000")
      },
      // The RFC's signature covers `n=user`; this client sends an empty name, so it does not match.
      { scram: { first: FIRST, final: "v=6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4=" }, nonce: () => "rOprNGfwEbeRWgbNEkqO" },
    ))
})

describe("the PostgreSQL client", () => {
  it("binds parameters as text and decodes rows by column type", () =>
    withClient(
      () => ({
        columns: [["n", 20], ["flag", 16], ["doc", 3802], ["name", 25], ["gone", 25]],
        rows: [["42", "t", '{"a":[1]}', "héllo", null]],
      }),
      async (client, server) => {
        assert.deepEqual(await client.query("SELECT $1, $2, $3, $4", ["x", 7, false, null]), [
          { n: 42, flag: true, doc: { a: [1] }, name: "héllo", gone: null },
        ])
        assert.deepEqual(server.statements, [{ text: "SELECT $1, $2, $3, $4", params: ["x", "7", "false", null] }])
      },
    ))

  it("sends U+0000, which PostgreSQL text cannot hold, as U+FFFD", () =>
    withClient(
      () => NONE,
      async (client, server) => {
        await client.query("INSERT INTO t VALUES ($1, $2::text[])", ["a\0b", textArray(["c\0d"])])
        assert.deepEqual(server.statements[0]?.params, ["a\uFFFDb", '{"c\uFFFDd"}'])
      },
    ))

  it("runs a script without parameters and returns its last rows", () =>
    withClient(
      () => [
        { columns: [["a", 23]], rows: [["1"]] },
        { columns: [["b", 23]], rows: [["2"], ["3"]] },
      ],
      async (client, server) => {
        assert.deepEqual(await client.query("SELECT 1 AS a; SELECT 2 AS b"), [{ b: 2 }, { b: 3 }])
        assert.deepEqual(server.statements, [{ text: "SELECT 1 AS a; SELECT 2 AS b" }])
      },
    ))

  it("reports a refused statement with its SQLSTATE and stays usable", () =>
    withClient(
      (text) => (text.includes("nope") ? { error: ["42703", 'column "nope" does not exist'] } : { columns: [["ok", 23]], rows: [["1"]] }),
      async (client) => {
        await assert.rejects(
          client.query("SELECT nope", []),
          (error: PostgresError) => error.code === "42703" && /column "nope" does not exist/.test(error.message),
        )
        assert.deepEqual(await client.query("SELECT 1 AS ok", []), [{ ok: 1 }])
      },
    ))

  it("runs statements one at a time, in the order they were asked", () =>
    withClient(
      () => NONE,
      async (client, server) => {
        await Promise.all(["a", "b", "c", "d"].map((text) => client.query(text)))
        assert.deepEqual(server.statements.map((statement) => statement.text), ["a", "b", "c", "d"])
        assert.equal(server.startups.length, 1)
      },
    ))

  it("commits a transaction, and makes other statements wait for it", () =>
    withClient(
      () => NONE,
      async (client, server) => {
        const transaction = client.transaction(async (tx) => {
          await tx.query("first")
          await new Promise((resolve) => setImmediate(resolve))
          await tx.query("second")
          return "done"
        })
        const outside = client.query("outside")
        assert.equal(await transaction, "done")
        await outside
        assert.deepEqual(server.statements.map((statement) => statement.text), ["BEGIN", "first", "second", "COMMIT", "outside"])
      },
    ))

  it("rolls a transaction back when its body throws", () =>
    withClient(
      () => NONE,
      async (client, server) => {
        const failure = new Error("stop")
        await assert.rejects(
          client.transaction(async (tx) => {
            await tx.query("first")
            throw failure
          }),
          (error) => error === failure,
        )
        assert.deepEqual(server.statements.map((statement) => statement.text), ["BEGIN", "first", "ROLLBACK"])
      },
    ))

  it("reconnects after the server drops the connection", () =>
    withClient(
      (text) => (text === "drop me" ? "drop" : { columns: [["ok", 23]], rows: [["1"]] }),
      async (client, server) => {
        await assert.rejects(client.query("drop me"), (error: PostgresError) => error.code === "08006")
        assert.deepEqual(await client.query("SELECT 1 AS ok"), [{ ok: 1 }])
        assert.equal(server.startups.length, 2)
      },
    ))

  it("names the user, the database, the schema and a statement timeout at sign-in", () =>
    withClient(
      () => NONE,
      async (client, server) => {
        await client.query("SELECT 1")
        assert.deepEqual(server.startups, [
          { user: "tester", database: "testdb", client_encoding: "UTF8", options: "-c statement_timeout=30000 -c search_path=lab" },
        ])
      },
      { schema: "lab" },
    ))

  it("refuses a sign-in method other than SCRAM-SHA-256", () =>
    withClient(
      () => NONE,
      async (client) => {
        await assert.rejects(client.query("SELECT 1"), /does not speak \(code 3\)/)
      },
      { demand: 3 },
    ))

  it("fails with a lost-connection error when nothing listens", async () => {
    const server = await startFakePostgres(() => NONE)
    await server.close()
    const client = new PostgresClient(parseDatabaseUrl(server.url))
    await assert.rejects(client.query("SELECT 1"), (error: PostgresError) => error.code === "08006")
    await client.close()
  })

  it("refuses statements after close, and closes twice without harm", async () => {
    const server = await startFakePostgres(() => NONE)
    const client = new PostgresClient(parseDatabaseUrl(server.url))
    await client.query("SELECT 1")
    await client.close()
    await client.close()
    await assert.rejects(client.query("SELECT 1"), /the store is closed/)
    await server.close()
  })
})
