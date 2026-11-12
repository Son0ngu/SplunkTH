# P3-08 · Version matching

| Depends on | Size | Risk |
|---|---|---|
| P3-01 | M | high |

Review by a person before it is merged: a wrong comparison here is a missed
vulnerability or a false alarm on every asset.

## Outcome

One pure module answers "is this version inside what the advisory calls
affected" with three possible answers: `affected`, `not-affected`, or
`unknown` with the reason. It compares semantic versions and plain dotted
numbers. Where it cannot compare two versions with certainty it says
`unknown`; it never guesses.

## Read first

- `src/intel/types.ts`: `VersionRange`, `AffectedEntry`
- `docs/HUONG-PHAT-TRIEN.md` section 4.3.5 (Vietnamese)

## Files

| Action | File |
|---|---|
| create | `src/intel/versions.ts` |
| create | `tests/intel-versions.test.ts` |

## Contract

```ts
// src/intel/versions.ts
export type MatchVerdict = "affected" | "not-affected" | "unknown"

/** Negative, zero or positive like a sort comparator; undefined when either side is not a semantic version. */
export declare function compareSemver(a: string, b: string): number | undefined
/** The same for versions made only of dot-separated numbers. */
export declare function compareNumeric(a: string, b: string): number | undefined
export declare function compareVersions(a: string, b: string, type: VersionRange["type"]): number | undefined
/** True or false when the bounds can be compared; undefined when one cannot. */
export declare function inRange(version: string, range: VersionRange): boolean | undefined
export declare function matchVersion(
  version: string,
  affected: { readonly versions: readonly string[]; readonly ranges: readonly VersionRange[] },
  /** `opaque`: the version follows an ordering this module does not parse; only the exact list is used. */
  options?: { readonly opaque?: boolean },
): { readonly verdict: MatchVerdict; readonly reason: string }
```

## Rules

### Comparing

1. Before any comparison a version is trimmed and one leading `v` or `V`
   followed by a digit is removed.
2. `compareSemver` accepts `MAJOR`, `MAJOR.MINOR` or `MAJOR.MINOR.PATCH`, each
   a non-negative integer, optionally followed by `-<prerelease>` and by
   `+<build>`. A missing minor or patch is `0`. Anything else, including four
   numeric parts, gives `undefined`.
3. Semantic precedence: compare major, minor, patch as numbers. With those
   equal, a version without a prerelease is higher than one with a prerelease.
   Two prereleases are compared identifier by identifier, split on `.`:
   numeric identifiers as numbers, others as ASCII text, a numeric identifier
   lower than a text one, and the shorter list lower when all shared
   identifiers are equal. Build metadata is ignored.
4. `compareNumeric` accepts versions matching `/^\d+(\.\d+)*$/` and compares
   part by part as numbers, a missing part counting as `0` (`1.2` equals
   `1.2.0`). Anything else gives `undefined`.
5. `compareVersions`: for type `SEMVER`, `compareSemver`. For `ECOSYSTEM` and
   `CVE`: `compareSemver`; when that is `undefined`, `compareNumeric`; when
   that is `undefined` too, `0` for two equal strings and `undefined`
   otherwise.

### A range

6. `inRange` reads the bounds with `compareVersions` and the range's type. The
   lower bound holds when `introduced` is absent or `0`, or when the version
   is at or above it. The upper bound holds when the version is below `fixed`,
   or at or below `lastAffected`; a range with neither has no upper bound.
7. When a needed comparison is `undefined`, the result is `undefined`, except
   that a lower bound that fails makes the result `false` whatever the upper
   bound is, and the same the other way round: one bound that certainly fails
   is enough to be outside the range.

### The verdict

8. `matchVersion`, in this order:

   | Condition | Verdict | Reason |
   |---|---|---|
   | the version is empty | `unknown` | `the component's version is not known` |
   | the version equals an entry of `versions`, compared after rule 1 and without case | `affected` | `version <v> is listed as affected` |
   | `options.opaque` is set and there is at least one range | `unknown` | `version <v> follows an operating-system ordering that is not compared` |
   | some range gives `true` | `affected` | `version <v> is in the range <range>` |
   | no range gives `true` and some range gives `undefined` | `unknown` | `version <v> could not be compared with <bound>` |
   | there is at least one range and every range gives `false` | `not-affected` | `version <v> is outside every affected range` |
   | there is no range and `versions` is not empty | `not-affected` | `version <v> is not among the listed affected versions` |
   | there is no range and no version | `unknown` | `the advisory names no versions` |

9. `<range>` is written `[<introduced or 0>, <fixed>)` for a range with
   `fixed`, `[<introduced or 0>, <lastAffected>]` for one with `lastAffected`,
   and `[<introduced or 0>, ∞)` for an open range.
10. Operating-system package versions (Debian, RPM, Alpine) have their own
    ordering with epochs and revisions, and many of them **look** like
    semantic versions: `2.4.49-1` is a Debian revision that sorts after
    `2.4.49`, while as a semantic version it would be a prerelease that sorts
    before it. The caller therefore says when a version is of that kind
    (`opaque`), and then no range is evaluated. A comment at the top of the
    module says so in the form
    `shortcut: no dpkg or rpm ordering, <the consequence>, <when to add it>`.
11. The module is pure and imports only types.

## Tests

`tests/intel-versions.test.ts`

| Test | Expect |
|---|---|
| orders semantic versions | `1.2.3 < 1.2.10`, `1.10.0 > 1.9.9`, `2.0.0 > 1.99.99` |
| treats missing parts as zero | `1.2` equals `1.2.0`; `1` equals `1.0.0` |
| ranks a prerelease below its release | `1.0.0-rc.1 < 1.0.0` |
| orders prerelease identifiers | `1.0.0-alpha < 1.0.0-alpha.1 < 1.0.0-alpha.beta < 1.0.0-beta < 1.0.0-beta.2 < 1.0.0-beta.11 < 1.0.0-rc.1` |
| ignores build metadata | `1.0.0+a` equals `1.0.0+b` |
| strips a leading v | `v1.2.3` equals `1.2.3` |
| refuses what is not a semantic version | `1.2.3.4`, `1.x`, `2024a`, an empty string → `undefined` |
| orders dotted numbers of any length | `1.2.3.4 < 1.2.3.10`; `10.0.19041.1 > 10.0.19041` |
| refuses non-numeric parts in the numeric comparison | `1.2b` → `undefined` |
| falls back from semver to numeric for an ecosystem range | `compareVersions("1.2.3.4", "1.2.3.5", "ECOSYSTEM")` is negative |
| compares equal opaque strings as equal | `compareVersions("2.4.49-ubuntu1", "2.4.49-ubuntu1", "CVE") === 0` |
| cannot order different opaque strings | `compareVersions("1:2.4-3", "1:2.4-4", "ECOSYSTEM")` → `undefined` |
| a version inside an introduced-fixed range | `4.17.20` in `[0, 4.17.21)` → `true` |
| the fixed version is outside | `4.17.21` → `false` |
| the last affected version is inside | `2.14.1` in `[2.0, 2.14.1]` → `true`; `2.14.2` → `false` |
| below the introduced version is outside | `1.9` in `[2.0, 2.15)` → `false` |
| an open range has no upper bound | `99.0.0` in `[2.0, ∞)` → `true` |
| a certainly failing bound decides, even when the other is unknown | version `1.0`, `introduced: "2.0"`, `fixed: "weird"` → `false` |
| an incomparable bound is unknown | version `1.5`, `fixed: "weird"` → `undefined` |
| listed exactly is affected | verdict `affected`, reason matches `/is listed as affected/` |
| in a range is affected and names the range | reason matches `/\[0, 4\.17\.21\)/` |
| outside every range is not affected | `not-affected` |
| not among listed versions is not affected | no range, a version list without it → `not-affected` |
| an unknown component version is unknown | empty version → `unknown` |
| an advisory without versions is unknown | `unknown`, reason matches `/names no versions/` |
| a version with an epoch cannot be ordered | `1:1.1.1n-0+deb11u3` against `fixed: "1:1.1.1n-0+deb11u5"` → `unknown` |
| an opaque version is never ordered, even when it parses | `opaque: true`, version `2.4.49-1`, range `fixed: "2.4.49-2"` → `unknown`, reason matches `/operating-system ordering/` |
| an opaque version listed exactly is affected | `opaque: true`, version in `versions` → `affected` |
| an opaque version with a version list and no range follows the list | `opaque: true`, no range, a list without it → `not-affected` |
| an affected range wins over an unknown one | one range `true`, one `undefined` → `affected` |

## Done when

- Every test in the table exists and passes.
- `npm run typecheck` prints nothing and `npm test` has no failure.
- `src/intel/versions.ts` contains no `import` other than `import type`.
