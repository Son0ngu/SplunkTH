/**
 * A brief with the estate's own names replaced, for a model outside the estate.
 *
 * What a brief claims (which telemetry, which dimension, which side) does not
 * depend on which address or host it names, so those are replaced by stable
 * placeholders before the text leaves: the same value is always the same
 * placeholder, and nothing is mapped back. Replaced: IPv4 and IPv6 addresses,
 * email addresses, host and domain names with a dot (`web01.corp.local`),
 * `DOMAIN\user` accounts and the user segment of `\Users\<name>` paths.
 *
 * shortcut: a bare internal host name without a dot (`web01`) is not
 * recognised; upgrade to a list of the estate's host names when the asset
 * graph (P3-05) exists.
 */

import { isIP } from "node:net"

/** File types whose names look like host names (`cmd.exe`) and say what a brief means. */
const FILE_TYPES = new Set([
  "exe", "dll", "sys", "bat", "cmd", "ps1", "psm1", "vbs", "js", "jse", "hta", "lnk", "msi", "scr",
  "sh", "py", "pl", "rb", "php", "asp", "aspx", "jsp", "war", "jar", "class", "html", "htm", "xml",
  "json", "yml", "yaml", "conf", "cfg", "ini", "log", "txt", "csv", "doc", "docx", "xls", "xlsx",
  "ppt", "pptx", "pdf", "zip", "rar", "7z", "gz", "tar", "iso", "img", "bin", "dat", "tmp", "bak",
])

type Kind = "IP" | "EMAIL" | "HOST" | "USER"

export interface MaskedBrief {
  readonly text: string
  /** How many distinct values of each kind were replaced. */
  readonly replaced: Readonly<Record<Kind, number>>
}

export function maskBrief(text: string): MaskedBrief {
  const seen = new Map<string, string>()
  const counts: Record<Kind, number> = { IP: 0, EMAIL: 0, HOST: 0, USER: 0 }
  const placeholder = (kind: Kind, value: string): string => {
    const key = `${kind}:${value.toLowerCase()}`
    let known = seen.get(key)
    if (known === undefined) {
      counts[kind] += 1
      known = `<${kind}_${counts[kind]}>`
      seen.set(key, known)
    }
    return known
  }

  let masked = text
    .replace(/[\w.+-]+@[\w-]+(?:\.[\w-]+)+/g, (value) => placeholder("EMAIL", value))
    .replace(/(\\users\\)([^\\\s"']+)/gi, (_, prefix: string, user: string) => `${prefix}${placeholder("USER", user)}`)
    .replace(/(?<![\\:\w])[A-Za-z][\w-]{0,14}\\[\w.$-]{1,64}/g, (value) => placeholder("USER", value))
    // IPv6 first: an IPv4-mapped address contains dotted digits.
    .replace(/(?<![\w:.])[0-9a-f]*:[0-9a-f:.]*:[0-9a-f.]*(?![\w:])/gi, (value) => (isIP(value) === 6 ? placeholder("IP", value) : value))
    .replace(/(?<![\w.])\d{1,3}(?:\.\d{1,3}){3}(?!\w|\.\d)/g, (value) => (isIP(value) === 4 ? placeholder("IP", value) : value))
  masked = masked.replace(/(?<![\w.@<-])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,23}(?![\w-])/gi, (value, offset: number, whole: string) => {
    const last = value.slice(value.lastIndexOf(".") + 1).toLowerCase()
    // After a single slash or a backslash it is a path segment (`/global-protect/login.esp`), not a host.
    const before = whole[offset - 1]
    const pathSegment = before === "\\" || (before === "/" && whole[offset - 2] !== "/")
    return FILE_TYPES.has(last) || pathSegment ? value : placeholder("HOST", value)
  })
  return { text: masked, replaced: counts }
}
