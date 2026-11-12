/**
 * A PostgreSQL client on Node built-ins, speaking protocol version 3.
 *
 * It covers what the store needs: SCRAM-SHA-256 sign-in, verified TLS, one
 * statement with text parameters, a script of statements without parameters,
 * and transactions. Statements run one at a time on one connection, which is
 * reopened when the server drops it.
 */

import { createHash, createHmac, pbkdf2Sync, randomBytes, timingSafeEqual } from "node:crypto"
import { readFileSync } from "node:fs"
import { connect as connectTcp, isIP, type Socket } from "node:net"
import { connect as connectTls } from "node:tls"

export type SqlValue = string | number | boolean | null
export type SqlRow = Record<string, unknown>

/** What a statement runs on: the client itself, or one transaction of it. */
export interface Sql {
  /**
   * Runs one statement with `params` bound to `$1`, `$2`, …. Without `params`
   * the text may hold several statements; the rows of the last one that
   * returned rows come back.
   */
  query(text: string, params?: readonly SqlValue[]): Promise<SqlRow[]>
}

export interface PostgresOptions {
  readonly host: string
  readonly port: number
  readonly user: string
  readonly password: string
  readonly database: string
  /** Verified TLS. Always true for a host that is not loopback. */
  readonly tls: boolean
  /** PEM text of the certificate authority, for a private one. */
  readonly ca?: string
  /** The schema the connection works in. */
  readonly schema?: string
}

export interface PostgresDependencies {
  readonly connectTimeoutMs?: number
  /** The client nonce of a SCRAM exchange. */
  readonly nonce?: () => string
}

export class PostgresError extends Error {
  /** The five-character SQLSTATE, `08006` for a lost connection. */
  readonly code: string

  constructor(message: string, code: string) {
    super(message)
    this.name = "PostgresError"
    this.code = code
  }
}

const STATEMENT_TIMEOUT_MS = 30_000
const LOOPBACK: ReadonlySet<string> = new Set(["127.0.0.1", "localhost", "::1"])

/**
 * Reads `postgres://user:password@host:port/database?sslmode=&sslrootcert=&schema=`.
 * No message of this function repeats the URL: it holds the password.
 */
export function parseDatabaseUrl(text: string): PostgresOptions {
  let url: URL
  try {
    url = new URL(text)
  } catch {
    throw new Error("the database URL is not a URL")
  }
  if (url.protocol !== "postgres:" && url.protocol !== "postgresql:") {
    throw new Error("the database URL must start with postgres://")
  }
  const host = url.hostname.replace(/^\[|\]$/g, "")
  const user = decodeURIComponent(url.username)
  if (host === "" || user === "") throw new Error("the database URL needs a host and a user")
  const loopback = LOOPBACK.has(host.toLowerCase())
  const sslmode = url.searchParams.get("sslmode") ?? (loopback ? "disable" : "verify-full")
  if (sslmode !== "disable" && sslmode !== "verify-full") {
    throw new Error("sslmode must be disable or verify-full")
  }
  if (sslmode === "disable" && !loopback) {
    throw new Error("a database that is not on loopback needs sslmode=verify-full")
  }
  const schema = url.searchParams.get("schema") ?? undefined
  if (schema !== undefined && !/^[a-z_][a-z0-9_]*$/.test(schema)) {
    throw new Error("schema must be lower-case letters, digits and underscores")
  }
  const rootCertificate = url.searchParams.get("sslrootcert") ?? undefined
  const database = decodeURIComponent(url.pathname.slice(1))
  return {
    host,
    port: url.port === "" ? 5432 : Number(url.port),
    user,
    password: decodeURIComponent(url.password),
    database: database === "" ? user : database,
    tls: sslmode === "verify-full",
    ...(rootCertificate === undefined ? {} : { ca: readFileSync(rootCertificate, "utf8") }),
    ...(schema === undefined ? {} : { schema }),
  }
}

/**
 * PostgreSQL text cannot hold U+0000, and one such character would fail the
 * whole statement. Values come from telemetry, so it is sent as U+FFFD instead.
 */
const storable = (text: string): string => text.replaceAll("\0", "\uFFFD")

/** A list as the text of a `text[]` parameter: `WHERE id = ANY($1::text[])`. */
export function textArray(values: readonly string[]): string {
  return `{${values.map((value) => `"${storable(value).replace(/[\\"]/g, "\\$&")}"`).join(",")}}`
}

// ── SCRAM-SHA-256 (RFC 5802, RFC 7677) ──────────────────────────────────────

const hmac = (key: Buffer, text: string): Buffer => createHmac("sha256", key).update(text).digest()

/** The client-first message without its `n,,` header. The server takes the user from the startup message. */
export function scramClientFirst(nonce: string, user: string = ""): string {
  return `n=${user},r=${nonce}`
}

/**
 * The client-final message for the server's first reply, and the signature the
 * server's last message must carry to prove it knows the password too.
 */
export function scramClientFinal(
  password: string,
  clientFirst: string,
  serverFirst: string,
): { readonly message: string; readonly serverSignature: string } {
  const fields = new Map(serverFirst.split(",").map((part) => [part.slice(0, 1), part.slice(2)] as const))
  const nonce = fields.get("r") ?? ""
  const salt = fields.get("s") ?? ""
  const iterations = Number(fields.get("i"))
  const clientNonce = clientFirst.slice(clientFirst.indexOf(",r=") + 3)
  if (nonce.length <= clientNonce.length || !nonce.startsWith(clientNonce) || salt === "" || !(iterations > 0)) {
    throw new PostgresError("the server's SCRAM reply does not continue this sign-in", "08P01")
  }
  const salted = pbkdf2Sync(password.normalize("NFKC"), Buffer.from(salt, "base64"), iterations, 32, "sha256")
  const clientKey = hmac(salted, "Client Key")
  const withoutProof = `c=biws,r=${nonce}`
  const authMessage = `${clientFirst},${serverFirst},${withoutProof}`
  const signature = hmac(createHash("sha256").update(clientKey).digest(), authMessage)
  const proof = Buffer.from(clientKey.map((byte, index) => byte ^ (signature[index] ?? 0)))
  return {
    message: `${withoutProof},p=${proof.toString("base64")}`,
    serverSignature: hmac(hmac(salted, "Server Key"), authMessage).toString("base64"),
  }
}

// ── The wire ────────────────────────────────────────────────────────────────

const int16 = (value: number): Buffer => {
  const buffer = Buffer.alloc(2)
  buffer.writeInt16BE(value)
  return buffer
}
const int32 = (value: number): Buffer => {
  const buffer = Buffer.alloc(4)
  buffer.writeInt32BE(value)
  return buffer
}
const cstring = (text: string): Buffer => Buffer.from(`${text}\0`, "utf8")

/** A message: its type byte (none for the startup message), its length, its body. */
function frame(type: string, ...parts: readonly Buffer[]): Buffer {
  const body = Buffer.concat(parts)
  return Buffer.concat([Buffer.from(type, "latin1"), int32(body.length + 4), body])
}

function readCString(body: Buffer, at: number): { text: string; next: number } {
  const end = body.indexOf(0, at)
  return { text: body.toString("utf8", at, end), next: end + 1 }
}

function errorOf(body: Buffer): PostgresError {
  const fields = new Map<string, string>()
  let at = 0
  while (at < body.length && body[at] !== 0) {
    const { text, next } = readCString(body, at + 1)
    fields.set(String.fromCharCode(body[at] ?? 0), text)
    at = next
  }
  const detail = fields.get("D")
  return new PostgresError(
    `${fields.get("M") ?? "the database refused the statement"}${detail === undefined ? "" : ` (${detail})`}`,
    fields.get("C") ?? "XX000",
  )
}

/** Type OIDs whose text is not what the caller wants: bool, the integer and float types, json and jsonb. */
function decode(oid: number, text: string): unknown {
  if (oid === 16) return text === "t"
  if (oid === 20 || oid === 21 || oid === 23 || oid === 26 || oid === 700 || oid === 701) return Number(text)
  if (oid === 114 || oid === 3802) return JSON.parse(text) as unknown
  return text
}

interface Message {
  readonly type: string
  readonly body: Buffer
}

function lost(reason: string): PostgresError {
  return new PostgresError(`the database connection was lost: ${reason}`, "08006")
}

class Connection {
  readonly #socket: Socket
  #buffered: Buffer = Buffer.alloc(0)
  readonly #messages: Message[] = []
  #waiter: { resolve: (message: Message) => void; reject: (error: Error) => void } | undefined
  #failure: Error | undefined

  private constructor(socket: Socket) {
    this.#socket = socket
  }

  get dead(): boolean {
    return this.#failure !== undefined
  }

  static async open(options: PostgresOptions, dependencies: PostgresDependencies): Promise<Connection> {
    const timeoutMs = dependencies.connectTimeoutMs ?? 5_000
    let socket = connectTcp({ host: options.host, port: options.port })
    const timer = setTimeout(() => socket.destroy(new Error(`no answer within ${timeoutMs} ms`)), timeoutMs)
    try {
      await new Promise<void>((resolve, reject) => {
        socket.once("connect", resolve)
        socket.once("error", (error) => reject(lost(error.message)))
      })
      if (options.tls) {
        const plain = socket
        plain.write(Buffer.concat([int32(8), int32(80877103)]))
        const answer = await new Promise<Buffer>((resolve, reject) => {
          plain.once("data", resolve)
          plain.once("error", (error) => reject(lost(error.message)))
          plain.once("close", () => reject(lost("closed before TLS started")))
        })
        // Exactly one byte: anything after it arrived before encryption and is not to be trusted.
        if (answer.length !== 1 || answer[0] !== 0x53) {
          plain.destroy()
          throw new PostgresError("the database server does not offer TLS", "08001")
        }
        socket = await new Promise<Socket>((resolve, reject) => {
          const secure = connectTls({
            socket: plain,
            // The name the certificate must carry. Without it Node checks against "localhost".
            host: options.host,
            ...(isIP(options.host) === 0 ? { servername: options.host } : {}),
            ...(options.ca === undefined ? {} : { ca: options.ca }),
          })
          secure.once("secureConnect", () => resolve(secure))
          secure.once("error", (error) => reject(lost(error.message)))
        })
      }
      // A database behind a firewall can vanish without a FIN; probes turn that into an error.
      socket.setKeepAlive(true, 30_000)
      const connection = new Connection(socket)
      connection.#listen()
      await connection.#signIn(options, dependencies)
      return connection
    } catch (error) {
      socket.destroy()
      throw error
    } finally {
      clearTimeout(timer)
    }
  }

  #listen(): void {
    this.#socket.on("data", (chunk: Buffer) => {
      this.#buffered = Buffer.concat([this.#buffered, chunk])
      while (this.#buffered.length >= 5) {
        const length = this.#buffered.readInt32BE(1)
        if (this.#buffered.length < 1 + length) break
        const message = {
          type: String.fromCharCode(this.#buffered[0] ?? 0),
          body: this.#buffered.subarray(5, 1 + length),
        }
        this.#buffered = this.#buffered.subarray(1 + length)
        const waiter = this.#waiter
        this.#waiter = undefined
        if (waiter === undefined) this.#messages.push(message)
        else waiter.resolve(message)
      }
    })
    const fail = (reason: string): void => {
      if (this.#failure !== undefined) return
      this.#failure = lost(reason)
      this.#waiter?.reject(this.#failure)
      this.#waiter = undefined
    }
    this.#socket.on("error", (error) => fail(error.message))
    this.#socket.on("close", () => fail("the server closed it"))
  }

  #read(): Promise<Message> {
    const message = this.#messages.shift()
    if (message !== undefined) return Promise.resolve(message)
    if (this.#failure !== undefined) return Promise.reject(this.#failure)
    return new Promise((resolve, reject) => {
      this.#waiter = { resolve, reject }
    })
  }

  async #signIn(options: PostgresOptions, dependencies: PostgresDependencies): Promise<void> {
    const settings = `-c statement_timeout=${STATEMENT_TIMEOUT_MS}${options.schema === undefined ? "" : ` -c search_path=${options.schema}`}`
    const startup = Buffer.concat([
      int32(196608),
      ...["user", options.user, "database", options.database, "client_encoding", "UTF8", "options", settings].map(cstring),
      Buffer.from([0]),
    ])
    this.#socket.write(Buffer.concat([int32(startup.length + 4), startup]))

    const clientFirst = scramClientFirst((dependencies.nonce ?? (() => randomBytes(18).toString("base64")))())
    let expected: string | undefined
    let proven = false
    for (;;) {
      const { type, body } = await this.#read()
      if (type === "E") throw errorOf(body)
      if (type === "Z") return
      if (type !== "R") continue
      const code = body.readInt32BE(0)
      if (code === 0) {
        // A server that started SCRAM must finish it: its last message proves it knows the password.
        if (expected !== undefined && !proven) throw new PostgresError("the server skipped the end of the SCRAM sign-in", "08P01")
      } else if (code === 10) {
        if (!body.subarray(4).toString("utf8").split("\0").includes("SCRAM-SHA-256")) {
          throw new PostgresError("the database server does not offer SCRAM-SHA-256 sign-in", "08P01")
        }
        const first = Buffer.from(`n,,${clientFirst}`, "utf8")
        this.#socket.write(frame("p", cstring("SCRAM-SHA-256"), int32(first.length), first))
      } else if (code === 11) {
        const final = scramClientFinal(options.password, clientFirst, body.subarray(4).toString("utf8"))
        expected = final.serverSignature
        this.#socket.write(frame("p", Buffer.from(final.message, "utf8")))
      } else if (code === 12) {
        const signature = Buffer.from(/(?:^|,)v=([^,]+)/.exec(body.subarray(4).toString("utf8"))?.[1] ?? "", "utf8")
        const wanted = Buffer.from(expected ?? "", "utf8")
        if (expected === undefined || signature.length !== wanted.length || !timingSafeEqual(signature, wanted)) {
          throw new PostgresError("the database server did not prove it knows the password", "28000")
        }
        proven = true
      } else {
        throw new PostgresError(
          `the database server asks for a sign-in method this client does not speak (code ${code}); set it to scram-sha-256`,
          "08P01",
        )
      }
    }
  }

  async query(text: string, params?: readonly SqlValue[]): Promise<SqlRow[]> {
    if (this.#failure !== undefined) throw this.#failure
    if (params === undefined) {
      this.#socket.write(frame("Q", cstring(text)))
    } else {
      const values = params.flatMap((value) => {
        if (value === null) return [int32(-1)]
        const bytes = Buffer.from(storable(String(value)), "utf8")
        return [int32(bytes.length), bytes]
      })
      this.#socket.write(
        Buffer.concat([
          frame("P", cstring(""), cstring(text), int16(0)),
          frame("B", cstring(""), cstring(""), int16(0), int16(params.length), ...values, int16(0)),
          frame("D", Buffer.from("P", "latin1"), cstring("")),
          frame("E", cstring(""), int32(0)),
          frame("S"),
        ]),
      )
    }
    let fields: { name: string; oid: number }[] = []
    let rows: SqlRow[] = []
    let failure: PostgresError | undefined
    for (;;) {
      const { type, body } = await this.#read()
      if (type === "Z") {
        if (failure !== undefined) throw failure
        return rows
      }
      if (type === "E") failure ??= errorOf(body)
      else if (type === "T") {
        fields = []
        rows = []
        let at = 2
        for (let index = body.readInt16BE(0); index > 0; index -= 1) {
          const { text: name, next } = readCString(body, at)
          fields.push({ name, oid: body.readInt32BE(next + 6) })
          at = next + 18
        }
      } else if (type === "D") {
        const row: SqlRow = {}
        let at = 2
        for (const field of fields) {
          const length = body.readInt32BE(at)
          at += 4
          row[field.name] = length < 0 ? null : decode(field.oid, body.toString("utf8", at, at + length))
          if (length > 0) at += length
        }
        rows.push(row)
      }
    }
  }

  end(): void {
    if (this.#failure === undefined) this.#socket.end(frame("X"))
    this.#failure ??= lost("the client closed it")
  }
}

export class PostgresClient implements Sql {
  readonly #options: PostgresOptions
  readonly #dependencies: PostgresDependencies
  #connection: Promise<Connection> | undefined
  #tail: Promise<unknown> = Promise.resolve()
  #closed = false

  constructor(options: PostgresOptions, dependencies: PostgresDependencies = {}) {
    this.#options = options
    this.#dependencies = dependencies
  }

  async #connected(): Promise<Connection> {
    const current = await this.#connection?.catch(() => undefined)
    if (current !== undefined && !current.dead) return current
    this.#connection = Connection.open(this.#options, this.#dependencies)
    return this.#connection
  }

  /** One caller at a time: a transaction's statements must not interleave with anyone else's. */
  #exclusive<T>(run: (connection: Connection) => Promise<T>): Promise<T> {
    if (this.#closed) return Promise.reject(new PostgresError("the store is closed", "08003"))
    const result = this.#tail.then(async () => run(await this.#connected()))
    this.#tail = result.catch(() => undefined)
    return result
  }

  query(text: string, params?: readonly SqlValue[]): Promise<SqlRow[]> {
    return this.#exclusive((connection) => connection.query(text, params))
  }

  /**
   * Runs `run` between BEGIN and COMMIT, or ROLLBACK when it throws. Inside,
   * use the `tx` handed in: a statement sent through the client itself waits
   * for the transaction to end.
   */
  transaction<T>(run: (tx: Sql) => Promise<T>): Promise<T> {
    return this.#exclusive(async (connection) => {
      await connection.query("BEGIN")
      try {
        const result = await run({ query: (text, params) => connection.query(text, params) })
        await connection.query("COMMIT")
        return result
      } catch (error) {
        await connection.query("ROLLBACK").catch(() => undefined)
        throw error
      }
    })
  }

  async close(): Promise<void> {
    if (this.#closed) return
    this.#closed = true
    await this.#tail
    const connection = await this.#connection?.catch(() => undefined)
    connection?.end()
  }
}
