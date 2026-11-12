/**
 * Reads a ZIP archive the way a spreadsheet program does: the end record, the
 * central directory, then each entry it names. Enough for archives this
 * repository writes (deflate, no ZIP64, no comment); a test helper only.
 */

import { crc32, inflateRawSync } from "node:zlib"

export function unzip(archive: Buffer): Map<string, string> {
  const end = archive.length - 22
  if (end < 0 || archive.readUInt32LE(end) !== 0x06054b50) throw new Error("no end-of-central-directory record")
  const count = archive.readUInt16LE(end + 10)
  const files = new Map<string, string>()
  let at = archive.readUInt32LE(end + 16)
  for (let entry = 0; entry < count; entry += 1) {
    if (archive.readUInt32LE(at) !== 0x02014b50) throw new Error(`entry ${entry}: no central header`)
    const packedSize = archive.readUInt32LE(at + 20)
    const size = archive.readUInt32LE(at + 24)
    const nameLength = archive.readUInt16LE(at + 28)
    const local = archive.readUInt32LE(at + 42)
    const name = archive.toString("ascii", at + 46, at + 46 + nameLength)
    if (archive.readUInt32LE(local) !== 0x04034b50) throw new Error(`${name}: no local header`)
    const start = local + 30 + archive.readUInt16LE(local + 26) + archive.readUInt16LE(local + 28)
    const content = inflateRawSync(archive.subarray(start, start + packedSize))
    if (content.length !== size || crc32(content) !== archive.readUInt32LE(at + 16)) throw new Error(`${name}: size or checksum mismatch`)
    files.set(name, content.toString("utf8"))
    at += 46 + nameLength + archive.readUInt16LE(at + 30) + archive.readUInt16LE(at + 32)
  }
  return files
}
