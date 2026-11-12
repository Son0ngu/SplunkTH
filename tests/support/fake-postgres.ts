/**
 * A scripted PostgreSQL server for the client's protocol tests. It speaks just
 * enough of protocol version 3 to sign a client in and to answer each
 * statement from a function, and it records what it was sent.
 */

import { createServer, type Socket } from "node:net"

export type FakeReply =
  | { readonly columns: readonly (readonly [name: string, oid: number])[]; readonly rows: readonly (readonly (string | null)[])[] }
  | { readonly error: readonly [code: string, message: string] }
  | "drop"

export interface FakePostgresOptions {
  /** Ask for this authentication code and say nothing more (3 is a clear-text password). */
  readonly demand?: number
  /** Run a SCRAM exchange with these two server messages. */
  readonly scram?: { readonly first: string; readonly final: string }
}

export interface FakePostgres {
  readonly url: string
  readonly statements: { text: string; params?: (string | null)[] }[]
  /** The startup parameters of every connection, in order. */
  readonly startups: Record<string, string>[]
  close(): Promise<void>
}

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
function frame(type: string, ...parts: readonly Buffer[]): Buffer {
  const body = Buffer.concat(parts)
  return Buffer.concat([Buffer.from(type, "latin1"), int32(body.length + 4), body])
}
const READY = frame("Z", Buffer.from("I"))
const authentication = (code: number, text: string = ""): Buffer => frame("R", int32(code), Buffer.from(text, "utf8"))

function result(reply: Exclude<FakeReply, "drop">): Buffer {
  if ("error" in reply) {
    return frame("E", Buffer.from("S"), cstring("ERROR"), Buffer.from("C"), cstring(reply.error[0]), Buffer.from("M"), cstring(reply.error[1]), Buffer.from([0]))
  }
  return Buffer.concat([
    frame(
      "T",
      int16(reply.columns.length),
      ...reply.columns.flatMap(([name, oid]) => [cstring(name), int32(0), int16(0), int32(oid), int16(-1), int32(-1), int16(0)]),
    ),
    ...reply.rows.map((row) =>
      frame(
        "D",
        int16(row.length),
        ...row.flatMap((value) => (value === null ? [int32(-1)] : [int32(Buffer.byteLength(value)), Buffer.from(value, "utf8")])),
      ),
    ),
    frame("C", cstring(`SELECT ${reply.rows.length}`)),
  ])
}

export async function startFakePostgres(
  answer: (text: string) => FakeReply | readonly FakeReply[],
  options: FakePostgresOptions = {},
): Promise<FakePostgres> {
  const statements: FakePostgres["statements"] = []
  const startups: Record<string, string>[] = []
  const sockets = new Set<Socket>()

  const server = createServer((socket) => {
    sockets.add(socket)
    socket.on("close", () => sockets.delete(socket))
    socket.on("error", () => undefined)
    let buffered = Buffer.alloc(0)
    let started = false
    let scramStep = 0
    let parsed = ""
    let bound: (string | null)[] = []

    const respond = (text: string, extended: boolean): void => {
      const replies = [answer(text)].flat() as FakeReply[]
      const parts: Buffer[] = extended ? [frame("1"), frame("2")] : []
      for (const reply of replies) {
        if (reply === "drop") {
          socket.destroy()
          return
        }
        parts.push(result(reply))
        if ("error" in reply) break
      }
      socket.write(Buffer.concat([...parts, READY]))
    }

    socket.on("data", (chunk: Buffer) => {
      buffered = Buffer.concat([buffered, chunk])
      if (!started) {
        if (buffered.length < 4 || buffered.length < buffered.readInt32BE(0)) return
        const fields = buffered.subarray(8, buffered.readInt32BE(0) - 1).toString("utf8").split("\0")
        buffered = buffered.subarray(buffered.readInt32BE(0))
        started = true
        const startup: Record<string, string> = {}
        for (let index = 0; index + 1 < fields.length; index += 2) startup[fields[index] ?? ""] = fields[index + 1] ?? ""
        startups.push(startup)
        if (options.demand !== undefined) socket.write(authentication(options.demand))
        else if (options.scram !== undefined) socket.write(authentication(10, "SCRAM-SHA-256\0\0"))
        else socket.write(Buffer.concat([authentication(0), READY]))
      }
      while (buffered.length >= 5 && buffered.length >= 1 + buffered.readInt32BE(1)) {
        const type = String.fromCharCode(buffered[0] ?? 0)
        const body = buffered.subarray(5, 1 + buffered.readInt32BE(1))
        buffered = buffered.subarray(1 + buffered.readInt32BE(1))
        if (type === "p" && options.scram !== undefined) {
          scramStep += 1
          if (scramStep === 1) socket.write(authentication(11, options.scram.first))
          else socket.write(Buffer.concat([authentication(12, options.scram.final), authentication(0), READY]))
        } else if (type === "Q") {
          const text = body.toString("utf8", 0, body.length - 1)
          statements.push({ text })
          respond(text, false)
        } else if (type === "P") {
          const from = body.indexOf(0) + 1
          parsed = body.toString("utf8", from, body.indexOf(0, from))
        } else if (type === "B") {
          let at = body.indexOf(0, body.indexOf(0) + 1) + 1
          at += 2 + 2 * body.readInt16BE(at)
          bound = []
          const count = body.readInt16BE(at)
          at += 2
          for (let index = 0; index < count; index += 1) {
            const length = body.readInt32BE(at)
            at += 4
            bound.push(length < 0 ? null : body.toString("utf8", at, at + length))
            if (length > 0) at += length
          }
        } else if (type === "S") {
          statements.push({ text: parsed, params: bound })
          respond(parsed, true)
        } else if (type === "X") {
          socket.end()
        }
      }
    })
  })

  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve))
  const address = server.address()
  const port = typeof address === "object" && address !== null ? address.port : 0
  return {
    url: `postgres://tester:pencil@127.0.0.1:${port}/testdb`,
    statements,
    startups,
    close: () =>
      new Promise((resolve) => {
        for (const socket of sockets) socket.destroy()
        server.close(() => resolve())
      }),
  }
}
