/**
 * Minimal glob support.
 *
 * Used by two callers with different needs:
 *  - `RuleMatch.pathPattern` (permission rules) — matching absolute paths.
 *  - the `Glob` tool — matching paths relative to the working directory.
 *
 * Kept dependency-free on purpose; the pattern language is deliberately small
 * so a permission rule stays explainable to a human.
 */

const REGEX_SPECIALS = /[.*+?^${}()|[\]\\]/g

const cache = new Map<string, RegExp>()

export function globToRegExp(pattern: string): RegExp {
  const cached = cache.get(pattern)
  if (cached) return cached

  let out = ""
  let i = 0
  while (i < pattern.length) {
    const c = pattern[i]
    if (c === undefined) break

    if (c === "*") {
      if (pattern[i + 1] === "*") {
        // `**/` matches zero or more directories, so `a/**/b` also matches `a/b`.
        if (pattern[i + 2] === "/") {
          out += "(?:.*/)?"
          i += 3
          continue
        }
        out += ".*"
        i += 2
        continue
      }
      out += "[^/]*"
      i += 1
      continue
    }

    if (c === "?") {
      out += "[^/]"
      i += 1
      continue
    }

    if (c === "[") {
      const close = pattern.indexOf("]", i + 1)
      if (close === -1) {
        out += "\\["
        i += 1
        continue
      }
      const body = pattern.slice(i + 1, close)
      out += body.startsWith("!") ? `[^${body.slice(1)}]` : `[${body}]`
      i = close + 1
      continue
    }

    out += c.replace(REGEX_SPECIALS, "\\$&")
    i += 1
  }

  const re = new RegExp(`^${out}$`)
  cache.set(pattern, re)
  return re
}

export function globMatch(path: string, pattern: string): boolean {
  if (globToRegExp(pattern).test(path)) return true
  // A trailing `/**` should also match the directory itself, so `<ws>/**`
  // matches `<ws>` — otherwise a write to a file directly in the workspace
  // root could not be described by a path rule.
  if (pattern.endsWith("/**")) {
    return path === pattern.slice(0, -3)
  }
  return false
}

/** A pattern with no wildcards. Used to score rule specificity (PERMISSIONS.md §9.3). */
export function isLiteralPattern(pattern: string): boolean {
  return !/[*?[\]{}]/.test(pattern)
}
