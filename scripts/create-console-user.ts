/** Creates or resets one local console account without putting its password in argv. */

import { createInterface } from "node:readline/promises"
import { stdin, stdout } from "node:process"

import { ConsoleRoleStore } from "../src/access/role-store.ts"
import { ConsoleUserStore } from "../src/access/user-store.ts"
import { openStore } from "../src/storage/database.ts"

const [username, displayName, rolesText] = process.argv.slice(2)
const databaseUrl = (process.env["SPLUNKTH_DATABASE_URL"] ?? "").trim()
if (databaseUrl === "") throw new Error("SPLUNKTH_DATABASE_URL is required")
if (username === undefined || displayName === undefined || rolesText === undefined) {
  throw new Error("usage: create-console-user <username> <display-name> <comma-separated-roles>")
}
const roles = rolesText.split(",").map((entry) => entry.trim()).filter((entry) => entry !== "")
const password = await readSecret("Password: ")
const store = await openStore(databaseUrl)
try {
  // The roles must exist before an account can hold them.
  await new ConsoleRoleStore(store).ensureBuiltIns()
  const user = await new ConsoleUserStore(store).upsertUser({ username, displayName, password, roles })
  process.stdout.write(`Console user ${user.username} is active with roles ${user.roles.join(", ")}\n`)
} finally {
  await store.close()
}

async function readSecret(label: string): Promise<string> {
  if (!stdin.isTTY || typeof stdin.setRawMode !== "function") {
    const prompt = createInterface({ input: stdin, output: stdout })
    try {
      return await prompt.question(label)
    } finally {
      prompt.close()
    }
  }

  stdout.write(label)
  stdin.setRawMode(true)
  stdin.resume()
  stdin.setEncoding("utf8")
  return await new Promise<string>((resolve, reject) => {
    let secret = ""
    const finish = (result: { readonly value: string } | { readonly error: Error }): void => {
      stdin.off("data", onData)
      stdin.setRawMode(false)
      stdout.write("\n")
      if ("error" in result) reject(result.error)
      else resolve(result.value)
    }
    const onData = (chunk: string): void => {
      for (const character of chunk) {
        if (character === "\u0003") {
          finish({ error: new Error("password entry cancelled") })
          return
        }
        if (character === "\r" || character === "\n") {
          finish({ value: secret })
          return
        }
        if (character === "\u007f" || character === "\b") secret = secret.slice(0, -1)
        else if (character >= " ") secret += character
      }
    }
    stdin.on("data", onData)
  })
}
