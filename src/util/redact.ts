/**
 * Secret redaction for anything the harness writes to a terminal or a log.
 *
 * The spec's constraint is blunt: never print an API key, and never dump an
 * Authorization header. This module is the single chokepoint for that, and the
 * CLI funnels every line it writes through `redactSecrets`.
 *
 * It is deliberately over-eager. A false positive costs a user a second look at
 * an odd-looking log line; a false negative leaks a live credential into a
 * scrollback buffer, a CI log, or a pasted bug report. The asymmetry is the
 * whole design.
 */

/**
 * Patterns are checked in order. Each `replace` must preserve the surrounding
 * text so a redacted error message is still readable and still diagnostic.
 */
const PATTERNS: readonly { readonly name: string; readonly re: RegExp }[] = [
  // Authorization headers, any scheme. This is the one the spec names outright.
  {
    name: "authorization-header",
    re: /\b(authorization|proxy-authorization)\s*:\s*[^\s,;]+(?:\s+[^\s,;]+)?/gi,
  },
  // Bare bearer tokens.
  { name: "bearer", re: /\bBearer\s+[A-Za-z0-9._~+/-]{8,}=*/gi },
  // Well-known provider key shapes. Kept broad on purpose: an unknown key is
  // better redacted than printed.
  { name: "anthropic-key", re: /\bsk-ant-[A-Za-z0-9_-]{8,}/g },
  { name: "openai-key", re: /\bsk-[A-Za-z0-9_-]{16,}/g },
  // DeepSeek keys look like `sk-...` too (covered above), but the vendor also
  // issues bare 32-hex tokens, so cover the `key=`/`api_key=` assignment form.
  {
    name: "key-assignment",
    re: /\b(api[_-]?key|apikey|access[_-]?token|auth[_-]?token|client[_-]?secret|password|passwd|secret)\b\s*[=:]\s*["']?([^\s"'&,;]{6,})["']?/gi,
  },
  // Splunk credentials — the specialization is out of scope, but a stray env
  // var in a shell command must still not be echoed.
  { name: "splunk-token", re: /\bSplunk\s+[A-Za-z0-9+/=_-]{8,}/gi },
  // Private key blocks, in whole.
  {
    name: "private-key",
    re: /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g,
  },
  // PEM-ish single-line key material.
  { name: "pem-body", re: /-----BEGIN [A-Z ]+-----[\s\S]*?-----END [A-Z ]+-----/g },
  // Cookies and session tokens, in header form.
  { name: "cookie", re: /\b(cookie|set-cookie)\s*:\s*[^\n\r]+/gi },
]

export const REDACTED = "[redacted]"

/**
 * Redact every recognized secret shape in `text`. Idempotent: a string that has
 * already been redacted is returned unchanged, so a line can be passed through
 * more than once without nesting markers.
 */
export function redactSecrets(text: string): string {
  let out = text
  for (const { name, re } of PATTERNS) {
    out = out.replace(re, (match, ...groups) => {
      // Header/assignment forms keep their label, so the line still says WHAT
      // was redacted — which is what makes a log useful without being leaky.
      if (name === "authorization-header") {
        const scheme = /^authorization|^proxy-authorization/i.exec(match.trim())?.[0]
        return `${scheme ?? "authorization"}: ${REDACTED}`
      }
      if (name === "key-assignment") {
        const label = groups[0]
        const separator = match.includes("=") ? "=" : ":"
        return `${String(label)}${separator}${REDACTED}`
      }
      if (name === "cookie") {
        const label = /^[a-z-]+/i.exec(match.trim())?.[0] ?? "cookie"
        return `${label}: ${REDACTED}`
      }
      if (name === "bearer") {
        const scheme = /^\S+/.exec(match.trim())?.[0] ?? "Bearer"
        return `${scheme} ${REDACTED}`
      }
      return REDACTED
    })
  }
  return out
}

/** True when `text` contains something the redactor would remove. */
export function containsSecret(text: string): boolean {
  return redactSecrets(text) !== text
}

/**
 * Redact a value without assuming it is a string. Used for error objects, where
 * `message` and `stack` both routinely carry a URL with a key in the query.
 */
export function redactValue(value: unknown): string {
  return redactSecrets(describeUnknown(value))
}

function describeUnknown(value: unknown): string {
  if (value instanceof Error) {
    return value.stack !== undefined && value.stack !== ""
      ? `${value.message}\n${value.stack}`
      : value.message
  }
  if (typeof value === "string") return value
  try {
    return JSON.stringify(value) ?? String(value)
  } catch {
    return String(value)
  }
}
