# P4 · Monitoring: alerts, cases and triage

A phase specification. It fixes the modules, types, rules and order of work for
SOC Tier 1 and Tier 2 monitoring. It is written at contract level: each item of
[the card list](#cards) becomes a task card in `tasks/` when the phase starts,
in the format of the existing cards.

Start this phase when P0, P1 and P2 are done and the evaluation harness (card
P0-07) shows the local model producing valid actions on the project's own
scenarios. Triage runs many short investigations; an engine that is not yet
reliable on single hunts is not ready to run them unattended.

- [What the phase delivers](#what-the-phase-delivers)
- [Decisions to make first](#decisions-to-make-first)
- [Alert intake](#alert-intake)
- [Cases](#cases)
- [The investigation questions](#the-investigation-questions)
- [The scorecard](#the-scorecard)
- [Autonomy levels](#autonomy-levels)
- [Case memory](#case-memory)
- [Tier 2](#tier-2)
- [Cards](#cards)

## What the phase delivers

An alert from the SIEM is treated as a hypothesis and investigated by the
engine that already runs hunts, with a small fixed budget. Alerts about the
same entity are investigated once, as a case. The outcome of a case is decided
by a transparent scorecard over measured features; the model chooses which
question to ask next and writes the summary, and never states the verdict. A
new class of alert starts in shadow, and earns more autonomy only through
measured agreement with analysts.

Background and reasoning: `docs/HUONG-PHAT-TRIEN.md` section 4.2 (Vietnamese).
Tables: `DATA-MODEL.md`, migration `monitor`. Routes: `API.md`, section Cases.

## Decisions to make first

The phase cannot start before the owner answers these. Each has a default the
cards assume when the answer is "use the default".

| Decision | Default |
|---|---|
| Where fired alerts are read from | One Splunk index named in `SPLUNKTH_ALERT_INDEX`, read through the existing evidence plane |
| Which fields of an alert name its rule, time and severity | `search_name`, `_time`, `severity`; overridable per deployment |
| The risk score at which a case is triaged | 40 of 100 |
| Agreement needed for level 1 | 85% over at least 50 cases of the class |
| Agreement needed for level 2 | 95% over at least 200 cases, with no missed high-severity case, and approval by a SOC manager |
| Share of auto-closed cases sampled for review | 10% |

## Alert intake

```ts
// src/monitor/types.ts
export interface CaseEntity {
  readonly kind: EntityKind
  /** The alert's own field name. */
  readonly field: string
  readonly value: string
}
export interface NormalizedAlert {
  readonly alertId: string
  readonly source: string
  readonly ruleName: string
  readonly firedAt: string
  readonly severity: "info" | "low" | "medium" | "high" | "critical"
  readonly entities: readonly CaseEntity[]
  /** Where the raw alert can be read again; never the raw alert itself. */
  readonly rawRef: string
  readonly fingerprint: string
}
/** How the fields of one rule's alerts map to entities. Confirmed by a person once per rule. */
export interface AlertSchema {
  readonly ruleName: string
  readonly entityFields: readonly { readonly field: string; readonly kind: EntityKind; readonly primary: boolean }[]
  readonly confirmedBy?: string
}

// src/monitor/alert-intake.ts
export declare function normalizeAlert(raw: Readonly<Record<string, unknown>>, schema: AlertSchema, source: string): NormalizedAlert | undefined
export declare function alertFingerprint(ruleName: string, entities: readonly CaseEntity[]): string
/** A schema proposed from field names alone, for a person to confirm. */
export declare function proposeSchema(ruleName: string, sample: Readonly<Record<string, unknown>>): AlertSchema
export declare class AlertIntake {
  constructor(options: { readonly splunk: SplunkProvider; readonly cases: CaseStore; readonly alertIndex: string; readonly now?: () => Date })
  /** Pulls alerts fired after the saved cursor, one page per call. */
  poll(signal: AbortSignal): Promise<{ readonly ingested: number; readonly unmapped: number }>
}
```

1. Alerts are read with an evidence search built by `SplOptimizer` from a
   `QueryIntent` over the alert index and a time window from the saved cursor.
   It passes `QueryGuard` like every other search.
2. `alertId` is the SHA-256 of the source, the rule name, the fired time and
   the canonical JSON of the entity list. The same alert pulled twice is one
   row.
3. `proposeSchema` maps field names to entity kinds with
   `entityKindForRole` and the mapper's role candidates. A rule without a
   confirmed schema is ingested with the proposed one and its cases stay at
   level 0 until a person confirms it. One confirmation per rule, not per
   alert.
4. `fingerprint` is the SHA-256 of the rule name and the sorted
   `<kind>:<value>` of the primary entities. It identifies "the same thing
   again" for grouping and for memory.
5. Entities are label `C3`. A model sees them as aliases.

## Cases

```ts
// src/monitor/case-store.ts
export type CaseState =
  | "new" | "triaging" | "awaiting-analyst" | "escalated" | "closed-auto" | "closed"
export interface Case {
  readonly caseId: string
  readonly state: CaseState
  readonly alertClass: string
  readonly primaryEntity: string
  readonly riskScore: number
  readonly autonomyLevel: 0 | 1 | 2
  readonly triageRunId?: string
  readonly scorecard?: Scorecard
  readonly proposedDisposition?: Disposition
  readonly assignee?: string
  readonly revision: number
  readonly openedAt: string
  readonly updatedAt: string
}
export type Disposition = "malicious" | "benign-expected" | "false-positive" | "unclear" | "insufficient-telemetry"
export declare class CaseStore {
  constructor(store: Store, options?: { readonly now?: () => Date })
  /** Stores the alert once; returns false for an alert that is already there. */
  addAlert(alert: NormalizedAlert, caseId: string): Promise<boolean>
  openCase(input: { readonly alertClass: string; readonly primaryEntity: string }): Promise<Case>
  openCases(): Promise<readonly Case[]>
  get(caseId: string): Promise<Case | undefined>
  /** Moves the case along the transition table. Throws for a move the table does not allow, and for a stale revision. */
  transition(caseId: string, expectedRevision: number, to: CaseState, patch?: { readonly riskScore?: number; readonly triageRunId?: string; readonly scorecard?: Scorecard; readonly proposedDisposition?: Disposition; readonly assignee?: string }): Promise<Case>
  recordDisposition(input: { readonly caseId: string; readonly expectedRevision: number; readonly label: Disposition; readonly decidedBy: string; readonly rationale: string }): Promise<Case>
  /** The intake cursor: the fired time of the newest alert stored. */
  cursor(): Promise<string | undefined>
}

// src/monitor/grouping.ts
export declare const GROUP_WINDOW_SECONDS: 14400
export declare const SEVERITY_POINTS: Readonly<Record<NormalizedAlert["severity"], number>>
/** The open case this alert belongs to, or undefined when it starts a new one. */
export declare function caseFor(alert: NormalizedAlert, openCases: readonly Case[], now: Date): Case | undefined
export declare function riskScore(alerts: readonly NormalizedAlert[]): number
```

1. An alert joins an open case when it has the same primary entity and fired
   within `GROUP_WINDOW_SECONDS` of the case's latest alert. Otherwise it opens
   a case. The alert class of a case is the rule name of its first alert.
2. `riskScore` is the sum of `SEVERITY_POINTS` (`info` 2, `low` 5, `medium` 15,
   `high` 30, `critical` 50) over the case's alerts, plus 10 for each distinct
   rule beyond the first, capped at 100.
3. A case is triaged when its score reaches the threshold. Below it, the case
   waits; a later alert can lift it over.
4. Transitions:

   | From | To | When |
   |---|---|---|
   | `new` | `triaging` | the score reaches the threshold |
   | `new` | `closed-auto` | case memory has an approved benign label for the fingerprint, at level 2 |
   | `triaging` | `awaiting-analyst` | triage ended; level 0 or 1 |
   | `triaging` | `closed-auto` | level 2 and the scorecard proposes a benign class the manager approved for auto-closing |
   | `triaging` | `escalated` | the scorecard proposes `malicious` or `unclear` |
   | `awaiting-analyst`, `escalated` | `closed` | an analyst records a disposition |
   | `closed-auto` | `awaiting-analyst` | the case is drawn in the review sample |

5. Every transition increments `revision` and writes an audit record.
6. `CaseStore` follows `CONVENTIONS.md`, section PostgreSQL, and two servers
   may share the database. `addAlert` is
   `INSERT … ON CONFLICT (alert_id) DO NOTHING RETURNING alert_id`.
   `transition` and `recordDisposition` check the revision in the write itself
   (`UPDATE … WHERE case_id = $1 AND revision = $2 RETURNING …`); no row back
   is the stale revision. Joining an alert to an open case or opening a new
   one (rule 1) is one transaction that takes
   `pg_advisory_xact_lock(hashtext(<primary entity>))` first, so one entity
   never gets two open cases.

## The investigation questions

Triage asks general questions about an entity. None is written for one type of
alert, so a new rule needs no new code.

| # | Question | Answered by |
|---|---|---|
| 1 | What is this entity? | the asset graph, open exposure findings; no search |
| 2 | What did it do around the alert? | counts per time bucket and per event kind |
| 3 | Is this new for the entity itself? | the first time each value was seen for it in N days |
| 4 | Do its peers do this? | how many distinct entities carry the same value |
| 5 | Who else is involved? | the same indicator on other entities |
| 6 | What came before and after? | other alerts and behaviours of the entity |
| 7 | What does intelligence say? | the local intelligence store |
| 8 | What did we conclude before? | case memory by fingerprint |

The engine gains three aggregate shapes and three actions. Each is a new member
of an existing closed set and follows card P0-03 as its pattern.

```ts
// src/threat-hunting/types/query.ts — AggregateShape gains:
//   | { kind: "first-seen"; field: string }      → | stats earliest(_time) as first_seen, count by <g>, <field>
//   | { kind: "time-buckets"; spanSeconds: number } → | bin _time span=<n>s | stats count by _time, <g>
//   | { kind: "ratio"; field: string; value: string } → | stats count(eval(<field>="<value>")) as matched, count by <g>

// src/threat-hunting/autonomy/actions.ts — HuntAction gains:
//   ENRICH_ENTITY    { entityId }                       answers question 1, 7 and 8 from local stores; runs no search
//   PROPOSE_RESPONSE { entityId, actionId }             records a proposal for P5; executes nothing
//   DISPOSE_CASE     { }                                ends triage; the scorecard, not the planner, supplies the class
```

1. Every shape is built by `SplOptimizer`, has its identifiers checked by the
   guard, and names its measure columns with fixed names.
2. The value of a `ratio` shape is escaped with `escapeSplValue`; it comes from
   code that resolved an alias, never from model text.
3. The triage budget is fixed: 8 planner turns, 6 searches, a 24-hour window
   around the alert, 50 raw events.
4. Triage starts from a brief written by code from the alert:
   `Alert "<rule name>" fired for <alias>. Establish what the entity did around that time, whether it is new for the entity, whether its peers do the same, and who else is involved.`

## The scorecard

```ts
// src/monitor/scorecard.ts
export interface ScoreFeature {
  readonly name:
    | "rare-for-entity" | "rare-among-peers" | "common-among-peers" | "intel-match"
    | "asset-criticality" | "tactic-spread" | "control-blocked" | "known-benign"
  /** 0..1. */
  readonly value: number
  readonly weight: number
  readonly note: string
}
export interface Scorecard {
  readonly score: number
  readonly features: readonly ScoreFeature[]
  /** Questions that could not be answered, with the reason. */
  readonly unanswered: readonly string[]
}
/** What triage measured, one member per question. An absent member is a question that was not answered. */
export interface TriageFacts {
  /** Question 1. */
  readonly asset?: { readonly criticality: "low" | "medium" | "high" | "critical"; readonly internetFacing: boolean; readonly openFindings: number }
  /** Question 2: did a control stop the activity. */
  readonly controlBlocked?: boolean
  /** Question 3: days since the value was first seen for this entity; 0 means first seen now. */
  readonly firstSeenDaysAgo?: number
  /** Question 4: how many of the peers carry the same value. */
  readonly peers?: { readonly withValue: number; readonly total: number }
  /** Question 6: distinct ATT&CK tactics among the entity's alerts in the window. */
  readonly tactics?: number
  /** Question 7. */
  readonly intelMatch?: boolean
  /** Question 8. */
  readonly knownBenign?: boolean
  readonly unanswered: readonly string[]
}
export declare const FEATURE_WEIGHTS: Readonly<Record<ScoreFeature["name"], number>>
export declare function scorecardFrom(input: TriageFacts): Scorecard
export declare function dispositionFor(card: Scorecard): Disposition
```

1. Each feature comes from one question, has a value from 0 to 1 computed by
   code from measured numbers, and a note that states those numbers.
2. Initial weights, to be tuned from analyst dispositions:
   `rare-for-entity` +20, `rare-among-peers` +20, `common-among-peers` −25,
   `intel-match` +40, `asset-criticality` +10, `tactic-spread` +30,
   `control-blocked` −15, `known-benign` −40.
3. `score` is 50 plus the sum of `value × weight`, clamped to 0..100.
4. `dispositionFor`: when three or more of the search questions are
   unanswered, `insufficient-telemetry`; else score at or above 75,
   `malicious`; from 55 to 74, `unclear`; from 30 to 54, `false-positive` when
   no feature other than `known-benign` and `common-among-peers` is above
   zero, otherwise `unclear`; below 30, `benign-expected`.
5. A question that could not be answered contributes nothing and is listed in
   `unanswered`. An unanswered question is not evidence of innocence.
6. The planner's `DISPOSE_CASE` carries no class. A summary the model writes is
   shown beside the scorecard and never changes it.

## Autonomy levels

```ts
// src/monitor/autonomy.ts
export interface ClassStats {
  readonly alertClass: string
  readonly casesTotal: number
  readonly casesAgreed: number
  readonly missedHigh: number
  readonly autonomyLevel: 0 | 1 | 2
}
export interface AutonomyThresholds {
  readonly level1: { readonly agreement: number; readonly cases: number }
  readonly level2: { readonly agreement: number; readonly cases: number }
}
export declare const DEFAULT_AUTONOMY_THRESHOLDS: AutonomyThresholds
export declare function agreement(stats: ClassStats): number
export declare function eligibleLevel(stats: ClassStats, thresholds: AutonomyThresholds): 0 | 1 | 2
/** The level the class must drop to now, or undefined when it may stay. */
export declare function demotion(stats: ClassStats, thresholds: AutonomyThresholds): 0 | 1 | undefined
```

| Level | The agent | A person |
|---|---|---|
| 0, shadow | triages in the background; its proposal is hidden from the analyst | decides as before; the two are compared |
| 1, assistant | hands over the case with the investigation, the scorecard and a proposal | decides every case |
| 2, auto-close with sampling | closes cases of benign classes approved for it | reviews a random sample, and every case that is not benign |

1. A class starts at level 0. A level is raised only by a SOC manager
   (`soc.manage`) and only up to `eligibleLevel`.
2. Agreement is `casesAgreed / casesTotal` over cases with an analyst's
   disposition, where "agreed" means the scorecard's class equals the
   analyst's.
3. `missedHigh` counts cases the scorecard called benign and an analyst called
   malicious. One such case at level 2 demotes the class to level 1 at once.
4. A class whose agreement falls below its level's threshold is demoted by the
   system, with an audit record. Promotion is never automatic.
5. No level executes a response action. That is P5, and always behind a
   person's approval.

## Case memory

1. After an analyst closes a case as `benign-expected` or `false-positive`
   with `remember: true` (which needs `soc.manage`), the fingerprint and the
   label are stored.
2. A new case with a remembered fingerprint gets the feature `known-benign`.
   At level 2 it may close at once; at levels 0 and 1 it is shown with the
   earlier decision.
3. A remembered label expires after 90 days without a hit and is removed when
   a case with that fingerprint is later judged malicious.

## Tier 2

For an escalated case the engine does four things, each with an existing
mechanism:

| Task | Mechanism |
|---|---|
| Scope: who else is involved | question 5 repeated under a larger budget, producing an entity graph |
| Timeline | the case's alerts and observed behaviours ordered in time, tagged with ATT&CK tactics from the knowledge base |
| Test a hypothesis | an ordinary hunt started from the case (`POST /api/cases/:id/hunt`) |
| Incident report | a draft assembled by code from the case record, with one model-written summary paragraph marked as such; a person edits and signs it |

## Cards

| Card | Outcome | Depends on |
|---|---|---|
| P4-01 | Migration `monitor`; `CaseStore` with cases, alerts, dispositions | P0-06 |
| P4-02 | Alert normalization, schema proposal and confirmation, fingerprint | P4-01, P0-04 |
| P4-03 | Alert intake from the alert index through the guard, with a cursor | P4-02 |
| P4-04 | Grouping, risk score and case transitions | P4-01 |
| P4-05 | Aggregate shapes `first-seen`, `time-buckets`, `ratio` | P0-03 |
| P4-06 | Actions `ENRICH_ENTITY` and `DISPOSE_CASE`; the triage runner and its budget | P4-04, P4-05, P3-09 |
| P4-07 | Scorecard, features and disposition classes | P4-06 |
| P4-08 | Autonomy levels, agreement counters, promotion and demotion | P4-07 |
| P4-09 | Case memory | P4-07 |
| P4-10 | Case routes of `API.md` and the case queue screen | P4-08, P2-07 |
| P4-11 | Tier 2: scope graph, timeline, report draft | P4-10 |
| P4-12 | Chat commands `/cases` and `/case <id>` and their two templates | P4-10, CH-04 |

Measures of success for the phase are in `docs/HUONG-PHAT-TRIEN.md` section 11.
