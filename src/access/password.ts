/** Password hashing with Node's built-in scrypt; plaintext never reaches storage. */

import { randomBytes, scrypt, timingSafeEqual } from "node:crypto"

const SCHEME = "scrypt-v1"
const COST = 16_384
const BLOCK_SIZE = 8
const PARALLELISM = 1
const KEY_LENGTH = 32
export const MIN_PASSWORD_LENGTH = 10
export const MAX_PASSWORD_LENGTH = 128

function derive(password: string, salt: Buffer): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    scrypt(password, salt, KEY_LENGTH, { N: COST, r: BLOCK_SIZE, p: PARALLELISM, maxmem: 64 * 1024 * 1024 }, (error, key) => {
      if (error === null) resolve(key)
      else reject(error)
    })
  })
}

export function validatePassword(password: string): void {
  if (password.length < MIN_PASSWORD_LENGTH || password.length > MAX_PASSWORD_LENGTH) {
    throw new Error(`password must contain ${MIN_PASSWORD_LENGTH} to ${MAX_PASSWORD_LENGTH} characters`)
  }
}

export async function hashPassword(password: string): Promise<string> {
  validatePassword(password)
  const salt = randomBytes(16)
  const hash = await derive(password, salt)
  return [SCHEME, COST, BLOCK_SIZE, PARALLELISM, salt.toString("base64url"), hash.toString("base64url")].join("$")
}

export async function verifyPassword(password: string, digest: string): Promise<boolean> {
  const [scheme, cost, blockSize, parallelism, saltText, hashText, extra] = digest.split("$")
  if (
    scheme !== SCHEME ||
    cost !== String(COST) ||
    blockSize !== String(BLOCK_SIZE) ||
    parallelism !== String(PARALLELISM) ||
    saltText === undefined ||
    hashText === undefined ||
    extra !== undefined
  ) return false
  let salt: Buffer
  let expected: Buffer
  try {
    salt = Buffer.from(saltText, "base64url")
    expected = Buffer.from(hashText, "base64url")
  } catch {
    return false
  }
  if (salt.length !== 16 || expected.length !== KEY_LENGTH) return false
  const actual = await derive(password, salt)
  return timingSafeEqual(actual, expected)
}
