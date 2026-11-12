# P0-04 · Entity aliases in the planner state

| Depends on | Size | Risk |
|---|---|---|
| P0-02 | L | high |

## Outcome

Nothing a model reads contains the value of an entity. The planner sees
`e1`, `e2` with a kind, a scope, a count and a standing; code maps an alias back
to the real field and value when it builds a query. Addresses, host names and
account names stay inside the deployment, and a value planted in a log by an
attacker never reaches the model as text.

The product path uses aliases. A second mode, `values`, keeps the old state
shape for scripted planners and lab work.

## Read first

- `src/threat-hunting/autonomy/planner-state.ts`: `PlannerCandidateEntity`, `PlannerEvidenceSummary`
- `src/threat-hunting/autonomy/hunt-controller.ts`: `HuntControllerOptions`, `run` (the `candidateEntities` map and the validation context), `#runSearch` (how candidate ids become `entities`), `#plannerState`
- `src/threat-hunting/planning/telemetry-mapper.ts`: the role names in `CONCEPT_FIELD_ROLES`
- `src/cli/hunt-run.ts`: `HuntRunOptions`, where `HuntController` is constructed
- `scripts/live-bots-hunt.ts`: the planner that reads `entity.value`
- `tests/threat-hunting/scripted-estate.test.ts`

## Files

| Action | File |
|---|---|
| create | `src/threat-hunting/autonomy/entity-aliases.ts` |
| modify | `src/threat-hunting/autonomy/planner-state.ts` |
| modify | `src/threat-hunting/autonomy/hunt-controller.ts` |
| modify | `src/threat-hunting/autonomy/model/prompt.ts` |
| modify | `src/cli/hunt-run.ts` |
| modify | `scripts/live-bots-hunt.ts` |
| modify | `.env.example` |
| create | `tests/threat-hunting/entity-aliases.test.ts` |

## Contract

```ts
// src/threat-hunting/autonomy/entity-aliases.ts
export type EntityKind = "address" | "host" | "user" | "process" | "resource" | "other"
export type PlannerDisclosure = "aliases" | "values"

/** The kind of entity a mapper role names. Unknown roles are "other". */
export declare function entityKindForRole(role: string): EntityKind

/** "internal" for private, loopback and link-local addresses; "external" for any other IP address; undefined when the value is not an IP address. */
export declare function addressScope(value: string): "internal" | "external" | undefined

export declare function parsePlannerDisclosure(value: string | undefined): PlannerDisclosure

export declare class EntityAliasRegistry {
  /** The alias of (field, value). The same pair always gets the same alias: "e1", "e2", … in order of first use. */
  aliasFor(field: string, value: string): string
  /** The pair behind an alias, or behind a legacy id "<field>:<value>" that was registered. Undefined otherwise. */
  resolve(id: string): { readonly field: string; readonly value: string } | undefined
  /** Replaces every registered value of four characters or more by its alias, then masks IPv4 addresses, IPv6 addresses and e-mail addresses that remain. */
  scrub(text: string): string
  readonly size: number
}
```

```ts
// src/threat-hunting/autonomy/planner-state.ts
export interface PlannerCandidateEntity {
  /** An alias in "aliases" disclosure; "<field>:<value>" in "values" disclosure. */
  id: string
  field: string
  /** Present only in "values" disclosure. */
  value?: string
  kind: EntityKind
  /** Addresses only. */
  scope?: "internal" | "external"
  /** True when the threat brief names this value as an entity. */
  namedInBrief: boolean
  count: number
  standing?: {
    ratioToMedian?: number
    shareOfTotal: number
    distinctValues: number
    isLargest: boolean
  }
}
```

`HuntControllerOptions` and `HuntRunOptions` each gain
`plannerDisclosure?: PlannerDisclosure`.

## Rules

### Kinds and scope

1. `entityKindForRole`: `source`, `source address`, `source host`,
   `destination`, `destination host` → `address`; `host` → `host`; `user` →
   `user`; `process`, `process name`, `parent process` → `process`; `request`,
   `url`, `site`, `file name`, `file path` → `resource`; anything else →
   `other`.
2. The role of a physical field is the first key of the selected mapping's
   `fieldMapping` whose value equals the field. A field with no role has kind
   `other`.
3. `addressScope`: IPv4 `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`,
   `127.0.0.0/8`, `169.254.0.0/16` and IPv6 `::1`, `fc00::/7`, `fe80::/10` are
   `internal`. Any other syntactically valid IPv4 or IPv6 address is
   `external`. Everything else is `undefined`.

### Registry

4. One registry lives for one `run`. `run` creates it at the start, with the
   other per-run state.
5. Every entity an aggregate surfaces is registered with `aliasFor` when it is
   added to the candidate map.
6. `resolve` accepts an alias and also the legacy id `<field>:<value>` of a
   registered pair. Scripted planners keep working with legacy ids.
7. `scrub` replaces longer values before shorter ones, so a value that contains
   another is replaced whole. The masks are the literal texts `[address]` and
   `[email]`.

### Planner state

8. The default of `HuntControllerOptions.plannerDisclosure` is `"values"`: the
   state is what it is today, plus `kind`, `scope` and `namedInBrief` on each
   candidate.
9. In `"aliases"` disclosure, for every candidate: `id` is the alias and
   `value` is absent.
10. In `"aliases"` disclosure these planner-visible strings pass through
    `scrub`: `evidence.lastVerdictReason`, every `recentActions[].outcome`,
    every `unresolvedQuestions[]`, every `rejectedConclusions[].reason`, every
    `evidence.lastReductionWarnings[]`.
11. `namedInBrief` is true when some `behavior.entities[].value` of the first
    hypothesis equals the candidate value, compared case-insensitively.
12. The validation context lists both the aliases and the legacy ids of the
    candidates, so either form validates.
13. `#runSearch` turns each id in `candidateEntityIds` into `{ field, value }`
    through `registry.resolve`. An id that does not resolve is dropped, as an
    unknown id is today.
14. The state must still fit `MAX_PLANNER_STATE_BYTES`.

### Wiring

15. `runHunt` passes `options.plannerDisclosure`, or
    `parsePlannerDisclosure(env["SPLUNKTH_PLANNER_DISCLOSURE"])`, to the
    controller. `parsePlannerDisclosure(undefined)` and `("")` return
    `"aliases"`; `"aliases"` and `"values"` return themselves; any other value
    throws `SPLUNKTH_PLANNER_DISCLOSURE must be aliases or values`.
16. `scripts/live-bots-hunt.ts` passes `plannerDisclosure: "values"`, because
    its scripted planner chooses an entity by its value.
17. `prompt.ts` replaces the sentence about naming entities with:

    > Entities appear as aliases such as "e3". An alias carries "kind", "scope",
    > "namedInBrief", "count" and "standing"; choose by those. Cite an alias
    > exactly as shown in "candidateEntityIds".

18. `.env.example` documents `SPLUNKTH_PLANNER_DISCLOSURE` (default `aliases`;
    `values` only for public lab data).

## Tests

`tests/threat-hunting/entity-aliases.test.ts`. Controller tests use the
reference harness with `plannerDisclosure: "aliases"` and a `RecordingPlanner`.

| Test | Expect |
|---|---|
| maps roles to kinds | the table of rule 1, plus an unknown role → `other` |
| classifies address scope | `10.1.2.3`, `192.168.1.1`, `fe80::1` → `internal`; `203.0.113.7`, `2001:db8::1` → `external`; `host-01`, `999.1.1.1` → `undefined` |
| gives one pair one alias | `aliasFor("src_ip", "203.0.113.7")` twice → `e1` both times; a second pair → `e2` |
| resolves aliases and legacy ids | `resolve("e1")` and `resolve("src_ip:203.0.113.7")` both return the pair; `resolve("e9")` and an unregistered legacy id → `undefined` |
| scrubs registered values | text containing the value → contains the alias and not the value |
| scrubs the longer value first | values `10.0.0.5` and `10.0.0.55` registered; `"from 10.0.0.55"` → `"from e2"` |
| masks unregistered addresses and e-mails | `"seen 198.51.100.9 and a@b.test"` → `"seen [address] and [email]"` |
| no planner state contains an entity value | run the scripted hunt in aliases disclosure; `JSON.stringify` of every recorded state contains none of the six `src_ip` values of the reply |
| candidates carry kind, scope and standing | the outlier candidate has `kind: "address"`, `scope: "external"`, `standing.isLargest: true`, and no `value` property |
| an alias narrows the evidence search to the real value | script cites the alias of the outlier in `candidateEntityIds`; `splunk.seen` has a search containing `src_ip="203.0.113.7"` |
| a legacy id still works | the unchanged reference script (legacy id) reaches `supported` in aliases disclosure |
| the verdict reason is scrubbed | after the evidence search, `evidence.lastVerdictReason` in the next state does not contain `203.0.113.7` |
| values disclosure keeps values | default disclosure: the candidate has `value` and id `src_ip:203.0.113.7` |
| parses the disclosure setting | the cases of rule 15 |

To cite an alias in a scripted action, read it from the recorded state: play the
script up to the aggregate with one controller, or use a small planner that
returns the first candidate's `id` on the evidence turn.

## Done when

- Every test in the table exists and passes.
- `npm run typecheck` prints nothing and `npm test` has no failure; the tests
  that pass legacy ids are untouched.
- `scripts/live-bots-hunt.ts` type-checks with `plannerDisclosure: "values"`.
