# P0-07 · Evaluation harness

| Depends on | Size | Risk |
|---|---|---|
| P0-01 | M | low |

## Outcome

One command runs a set of hunt scenarios with known answers against the
configured model and Splunk, several times each, and prints how often the
planner produced valid actions and reached the right verdict. This is how a
model is chosen and how a prompt change is judged: by numbers on the project's
own tasks.

The scoring is pure and unit-tested. The runner needs live services and skips
when they are not configured.

## Read first

- `src/cli/hunt-run.ts`: `evidencePlane`, `knowledgePlane`, `plannerFor`, and the `HuntController` construction inside `runHunt`
- `src/threat-hunting/autonomy/hunt-controller.ts`: `HuntOutcome`, the public ledgers (`queryLedger`, `plannerLedger`)
- `src/threat-hunting/autonomy/planner-ledger.ts`: `PlannerLedgerEntry`
- `scripts/live-bots-hunt.ts`: how a script builds the environment and skips when it is not configured

## Files

| Action | File |
|---|---|
| create | `src/model/eval/scenario.ts` |
| create | `src/model/eval/score.ts` |
| create | `scripts/eval-hunt.ts` |
| create | `eval/scenarios/README.md` |
| modify | `src/cli/hunt-run.ts` |
| modify | `package.json` |
| create | `tests/eval-score.test.ts` |

## Contract

```ts
// src/model/eval/scenario.ts
export interface EvalScenario {
  readonly id: string
  readonly threat: ThreatInput
  readonly expect: {
    readonly verdict: "supported" | "refuted" | "inconclusive" | "insufficient-environment"
    /** An entity the hunt must have retrieved raw evidence for. */
    readonly entity?: { readonly field?: string; readonly value: string }
    readonly maxPlannerTurns?: number
  }
}
/** Throws an Error naming the offending field when `value` is not a scenario. */
export declare function parseScenario(value: unknown): EvalScenario

// src/model/eval/score.ts
export interface EvalFacts {
  readonly finalStatus: string
  readonly termination: string
  readonly plannerTurns: number
  /** Planner turns that did not produce an accepted action. */
  readonly invalidTurns: number
  readonly searches: number
  /** Entities named by the EVIDENCE searches that ran. */
  readonly evidenceEntities: readonly { readonly field: string; readonly value: string }[]
  readonly elapsedMs: number
}
export interface EvalCheck {
  readonly name: "verdict" | "entity" | "turns" | "terminated"
  readonly ok: boolean
  readonly detail: string
}
export interface EvalScore {
  readonly scenarioId: string
  readonly passed: boolean
  readonly checks: readonly EvalCheck[]
  readonly facts: EvalFacts
}
export interface EvalSummary {
  readonly runs: number
  readonly passed: number
  readonly passRate: number
  readonly validTurnRate: number
  readonly medianTurns: number
  readonly medianElapsedMs: number
}
export declare function scoreRun(scenario: EvalScenario, facts: EvalFacts): EvalScore
export declare function summarize(scores: readonly EvalScore[]): EvalSummary

// src/cli/hunt-run.ts
export declare const LIVE_HUNT_BUDGET: HuntBudget
```

## Rules

### Scenario files

1. A scenario is one JSON file. `parseScenario` requires `id` (non-empty
   string), `threat` (`id`, `kind`, `title`, `text`, validated like
   `readThreatInput`), and `expect.verdict` (one of the four values). The
   optional fields are checked when present. The error message names the field:
   `scenario.expect.verdict must be one of …`.
2. `eval/scenarios/README.md` explains the format with one complete example and
   states that scenario files are specific to a dataset by nature, which is why
   they live outside `src/`. The directory ships with the README only; scenario
   files are added by the operator for their own lab data.

### Scoring

3. `scoreRun` produces these checks, in this order:

   | Check | `ok` when |
   |---|---|
   | `terminated` | `facts.termination === "concluded"` |
   | `verdict` | `facts.finalStatus === scenario.expect.verdict` |
   | `entity` | `expect.entity` is absent, or some `facts.evidenceEntities` entry has the same `value` and, when `expect.entity.field` is given, the same `field` |
   | `turns` | `expect.maxPlannerTurns` is absent, or `facts.plannerTurns <= expect.maxPlannerTurns` |

4. `passed` is true when every check is `ok`. `detail` states the expected and
   the actual value.
5. `summarize`: `passRate` is `passed / runs`; `validTurnRate` is
   `1 - sum(invalidTurns) / sum(plannerTurns)`; the medians are the median of
   the facts. For an empty list every number is `0`.
6. Rates are rounded to three decimals.

### Runner

7. `LIVE_HUNT_BUDGET` is the planner budget `runHunt` uses today, moved into an
   exported constant. `runHunt` uses the constant; its behaviour is unchanged.
8. `scripts/eval-hunt.ts <scenario-dir> [--repeat N] [--provider ID] [--model NAME]`
   loads every `*.json` in the directory with `parseScenario`. `--repeat`
   defaults to 3; `--provider` defaults to `openai-compatible`.
9. When `SPLUNK_MCP_ENDPOINT` or the model configuration is missing, it prints
   `SKIPPED: <what is missing>` and exits with code 2. It never falls back to a
   test double.
10. Each run builds a fresh `HuntController` from `evidencePlane(env)`,
    `knowledgePlane(env)`, `plannerFor(...)`, the query budget `runHunt` uses,
    and `LIVE_HUNT_BUDGET`, then calls `run(scenario.threat)`.
11. `EvalFacts` come from the outcome and the ledgers: `finalStatus`,
    `termination` and `plannerTurns` from `HuntOutcome`; `invalidTurns` is the
    number of planner-ledger entries whose `plannerCall.status` is not `"ok"` or
    whose `validation.accepted` is false; `searches` is the number of query
    records whose `executionStatus` is `ok` or `rewritten`; `evidenceEntities`
    is the union of `intent.entities` over those records with stage `EVIDENCE`.
12. It prints one line per run
    (`<scenario> run <n>: PASS|FAIL verdict=<…> turns=<…> invalid=<…> <ms>ms`),
    then the summary, and writes the full scores as JSON to
    `.splunkth/eval/<ISO timestamp with ":" replaced by "-">.json`.
13. The exit code is 0 when every run passed, 1 otherwise.
14. `package.json` gains the script
    `"eval": "node --env-file-if-exists=.env scripts/eval-hunt.ts"`.

## Tests

`tests/eval-score.test.ts`

| Test | Expect |
|---|---|
| parses a complete scenario | the object round-trips |
| names the missing field | no `expect.verdict` → throws, message matches `/scenario\.expect\.verdict/` |
| refuses an unknown verdict | `verdict: "maybe"` → throws |
| passes when everything matches | all four checks `ok`, `passed: true` |
| fails on the wrong verdict and says both values | check `verdict` not ok; `detail` contains the expected and the actual status |
| fails when the hunt did not conclude | `termination: "planner-error"` → check `terminated` not ok |
| matches the expected entity by value | entity present under any field → ok when `expect.entity.field` is absent |
| requires the field when one is expected | same value under another field → not ok |
| fails when the turn limit is exceeded | `plannerTurns: 9`, `maxPlannerTurns: 8` → check `turns` not ok |
| summarizes rates and medians | three scores (two passed; turns 6, 8, 10; invalid 0, 1, 2) → `passRate: 0.667`, `validTurnRate: 0.875`, `medianTurns: 8` |
| summarizes an empty list as zeros | every number is `0` |
| the live budget constant is what runHunt uses | `LIVE_HUNT_BUDGET.maxPlannerTurns === 24` and `maxTotalQueries === 12` |

## As built

Implemented with three differences:

- The runner calls `runHunt` and reads the outcome through its `onOutcome`
  dependency, so a run goes through the same wiring as a console hunt. Rules 7
  and 10 (`LIVE_HUNT_BUDGET`, a controller built in the script) were therefore
  not needed and the constant was not added; its test row is absent.
- `expect.findingAnyOf` (optional) and the check `finding`: the hunt's finding
  must name an entity containing one of the listed values, compared without
  case. `EvalFacts.finding` and `EvalSummary.findingRate` carry it.
- `--only ID,ID` runs a subset. The provider defaults to `deepseek` when
  `DEEPSEEK_API_KEY` is set, else `openai-compatible`.

`eval/scenarios/botsv1/` holds the owner's six lab scenarios.

## Done when

- Every test in the table exists and passes.
- `npm run typecheck` prints nothing and `npm test` has no failure.
- `npm run eval -- eval/scenarios` with no `.env` prints a `SKIPPED:` line and
  exits with code 2.
