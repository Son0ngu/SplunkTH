/**
 * DET-01 Phase B — the detection IR, its validator, and the backtest contract.
 *
 * WHAT THIS FILE IS
 *
 * Phase B implements five things and no more: `DetectionIR` (a parser producing
 * inert data), `DetectionValidator`, the `BacktestWindow` disjointness
 * invariant, the `BacktestEngine` contract, and `DetectionProposal`. The
 * false-positive analyzer, the cost estimator and publishing are Phase C or
 * later; they are not tested here because they do not exist.
 *
 * WHY THE NEGATIVE TESTS ARE THE POINT
 *
 * Every boundary this phase exists to hold is an absence: no model emits SPL, no
 * component executes a search it built itself, no second copy of the guard's
 * grammar exists, no failed validation reaches a proposal, no backtest window
 * overlaps the evidence that generated the candidate. An absence is not
 * assertable by exercising the happy path, so each block below drives the
 * failure it forbids and asserts the refusal.
 *
 * The suite is offline and drives the synthetic hunt to obtain a real
 * `DetectionCandidate` — the fixture `synthetic-hunt.test.ts` uses — rather than
 * hand-building one. A hand-built candidate would let the parser pass on a shape
 * nothing in the repository produces.
 */

import assert from "node:assert/strict"
import { describe, it } from "node:test"
import { readFileSync, readdirSync } from "node:fs"
import { dirname, join } from "node:path"
import {
  HuntOrchestrator,
} from "../../src/threat-hunting/hunt-orchestrator.ts"
import { DEFAULT_HUNT_BUDGET as DEFAULT_QUERY_BUDGET } from "../../src/threat-hunting/hunt-orchestrator.ts"
import { FakeKnowledgeProvider } from "../../src/threat-hunting/knowledge/fake-knowledge-provider.ts"
import { FakeSplunkProvider } from "../../src/threat-hunting/splunk/fake-splunk-provider.ts"
import type {
  AggregateSearchResult,
  GuardedSearch,
  SearchOutcome,
} from "../../src/threat-hunting/splunk/splunk-provider.ts"
import { classifyBacktest } from "../../src/threat-hunting/detection/backtest-outcome.ts"
import { QueryGuard } from "../../src/threat-hunting/planning/query-guard.ts"
import { parseDetection } from "../../src/threat-hunting/detection/detection-ir.ts"
import { DetectionCompiler } from "../../src/threat-hunting/detection/detection-compiler.ts"
import { backtestQueryAdapter as rawBacktestQueryAdapter } from "../../src/threat-hunting/detection/backtest-query-adapter.ts"
import type { DetectionQueryPlan } from "../../src/threat-hunting/detection/detection-query-plan.ts"
import {
  DetectionValidator,
  type DetectionValidationContext,
  type ValidationResult,
} from "../../src/threat-hunting/detection/detection-validator.ts"
import {
  backtestWindow,
  proposeBacktest,
  BacktestWindowError,
  type BacktestWindow,
} from "../../src/threat-hunting/detection/backtest-window.ts"
import { BacktestEngine } from "../../src/threat-hunting/detection/backtest-engine.ts"
import { buildProposal, ProposalRefusedError, type AdmissibleValidation } from "../../src/threat-hunting/detection/detection-proposal.ts"
import { MIN_GROUPBY_COVERAGE } from "../../src/threat-hunting/planning/telemetry-mapper.ts"
import { renderWindow, searchWindow } from "../../src/threat-hunting/planning/search-window.ts"
import { ReconciliationEngine } from "../../src/threat-hunting/reconciliation/engine.ts"
import { knowledge } from "../../src/threat-hunting/types/provenance.ts"
import type { DetectionCandidate } from "../../src/threat-hunting/types/detection.ts"
import type { ThreatInput } from "../../src/threat-hunting/types/threat.ts"
import type { FieldKnowledge, FieldProfile, SplunkEnvironmentProfile } from "../../src/threat-hunting/types/telemetry.ts"

// ── §29: synthetic only ─────────────────────────────────────────────────────

const SCENARIO: ThreatInput = {
  id: "threat-det-01",
  kind: "threat-intelligence",
  title: "Detect suspicious PowerShell download activity",
  text: [
    "Reported activity: a PowerShell process retrieves a remote payload and executes it.",
    "The command line uses DownloadString or IEX against an external host.",
    "The window is hidden to avoid user interaction.",
  ].join(" "),
}

/**
 * A backtest window for the execution fixtures, and its resolved `SearchWindow`.
 *
 * SEVEN DAYS, not fourteen. TW-01 makes the seven-day interval a HARD CEILING
 * enforced by `QueryGuard` as a DENY, and the backtest adapter now carries the
 * resolved window onto both the candidate AND the intent, so the guard sees it.
 * The fixtures used to name fourteen-day windows (`2025-01-01..2025-01-15`);
 * under the ceiling those are refused outright, which would make every
 * "the backtest executed its search" assertion vacuous. The window is anchored
 * to fixed literals so the fixture is deterministic, and `latest` is exactly
 * `earliest + 7d` so the interval is legal rather than merely small.
 */
const BACKTEST_WINDOW = backtestWindow("2025-01-01T00:00:00.000Z", "2025-01-08T00:00:00.000Z", true)

/**
 * A window for the hand-built `SPLCandidate` fixtures in the guard comparisons.
 *
 * `SPLCandidate.window` is REQUIRED since TW-01. These fixtures feed
 * `intentFor`, which states no `window`, so the guard reads the SPL's own bound
 * (the foreign-SPL path) and this value is never consulted — it exists because
 * the type will not let a candidate be built without one.
 */
const GUARD_WINDOW = searchWindow("2025-01-01T00:00:00.000Z", "2025-01-08T00:00:00.000Z")

function orchestrator(): HuntOrchestrator {
  return new HuntOrchestrator({
    knowledge: new FakeKnowledgeProvider(),
    splunk: new FakeSplunkProvider(),
    budget: DEFAULT_QUERY_BUDGET,
  })
}

/** Drive the real hunt so the candidate under test is one the builder emits. */
async function realHunt(): Promise<{ hunt: HuntOrchestrator; candidate: DetectionCandidate }> {  const hunt = orchestrator()
  const result = await hunt.run(SCENARIO)
  assert.ok(result.detection !== undefined, "the fixture hunt must produce a candidate")
  return { hunt, candidate: result.detection }
}

/** The §29 estate, as the guard sees it. */
const ENVIRONMENT: SplunkEnvironmentProfile = {
  indexes: [{ name: "endpoint", eventCount: 12_000, overSeconds: 30 * 24 * 60 * 60 }],
  sourcetypes: [
    { name: "acme:process", index: "endpoint", eventCount: 12_000, lastSeen: "2026-09-20T00:00:00.000Z" },
  ],
  fields: [],
  dataModels: [],
  guidelines: [],
  disagreements: [],
  lastVerifiedAt: "2026-09-20T00:00:00.000Z",
}

/** What the validator may assume about the estate's fields and indexes. */
function context(overrides: Partial<DetectionValidationContext> = {}): DetectionValidationContext {
  return {
    indexNames: ["endpoint"],
    fieldCoverage: [
      { sourcetype: "acme:process", field: "process_name", coverage: 0.98 },
      { sourcetype: "acme:process", field: "process_command_line", coverage: 0.96 },
      { sourcetype: "acme:process", field: "host_name", coverage: 0.99 },
      { sourcetype: "acme:process", field: "user_name", coverage: 0.81 },
    ],
    certifiedFields: ["process_name", "process_command_line", "host_name", "user_name"],
    environment: ENVIRONMENT,
    ...overrides,
  }
}

/**
 * The recorded answer to "why does this rule have no exclusions".
 *
 * The fixture rule genuinely has none — it narrows to one process name and four
 * literal command-line fragments. The justification is not a workaround for a
 * defect; it is the field the design requires a human to fill in, and supplying
 * it here is what makes the fixture admissible rather than merely tolerated.
 */
const JUSTIFIED = {
  noExclusionsJustification:
    "The rule narrows to one process name and four literal command-line fragments, and the partially overlapping existing detection already names the benign administrative scripts.",
} as const

/**
 * Narrow a validation result to an admissible one, as `buildProposal` requires.
 *
 * The type system will not let a bare `ValidationResult` reach the proposal, and
 * that is the invariant under test rather than an inconvenience — so the tests
 * that DO expect a proposal must state the narrowing explicitly, at the point
 * where they have just asserted it holds.
 */
function admitted(validation: ValidationResult): AdmissibleValidation {
  assert.equal(validation.admissible, true, "the fixture validation was expected to pass")
  assert.equal(validation.unavailableReason, undefined)
  // Rebuilt rather than spread, so the narrowing is a real check on the value
  // instead of a cast that would survive a validation which quietly failed.
  return {
    admissible: true,
    failures: validation.failures,
    ...(validation.noExclusionsJustification === undefined
      ? {}
      : { noExclusionsJustification: validation.noExclusionsJustification }),
  }
}

const failureCodes = (result: { failures: readonly { code: string }[] }) =>
  result.failures.map((failure) => failure.code)

// ── 1. DetectionIR ──────────────────────────────────────────────────────────

describe("DET-01 §2 — the parser produces inert, faithful data", () => {
  it("describes a real builder-emitted candidate without leaving anything unparsed", async () => {
    const { candidate } = await realHunt()
    const ir = parseDetection(candidate)

    // The strongest statement this phase can make about the grammar: the
    // builder's own output is fully describable. If this fails, the grammar is
    // behind the builder, which is a parser defect rather than a rule defect.
    assert.deepEqual(
      ir.unparsed,
      [],
      `the parser could not describe: ${ir.unparsed.map((clause) => clause.text).join(" | ")}`,
    )
    assert.equal(ir.candidateId, candidate.id)
    assert.equal(ir.sourceSpl, candidate.spl)
  })

  it("reads the index, the predicates and the fields rather than echoing the string", async () => {
    const { candidate } = await realHunt()
    const ir = parseDetection(candidate)

    assert.deepEqual(ir.search.indexes, ["endpoint"])
    assert.deepEqual(ir.search.sourcetypes, ["acme:process"])
    assert.equal(ir.search.unscopedIndex, false)
    // The rule's discriminating condition is a parsed predicate, not a substring
    // of its own SPL.
    assert.ok(ir.predicates.length > 0, "a rule with no parsed predicate is a rule the parser did not read")
    assert.ok(
      ir.predicates.some((predicate) => /process_command_line|process_name/.test(predicate.field)),
      `the parsed predicates must name the behaviour fields, got: ${ir.predicates.map((p) => p.field).join(", ")}`,
    )
  })

  it("records the rule's exclusions as structured data", async () => {
    const { candidate } = await realHunt()
    const ir = parseDetection(candidate)

    // Anything the rule EXCLUDES is the difference between it and its hunt, so
    // the parser must surface it rather than leave it inside a substring.
    for (const exclusion of ir.exclusions) {
      assert.ok(exclusion.field.length > 0)
      assert.ok(exclusion.literal.length > 0)
    }
  })

  it("reports the time semantics rather than reparsing them at each gate", async () => {
    const { candidate } = await realHunt()
    const ir = parseDetection(candidate)

    // The builder's rule carries NO time bound, and that is the correct reading:
    // a rule that inherited the hunt's `earliest=-2592000s` would silently stop
    // looking past its build date. Which of the two it is belongs in one field so
    // every consumer reads that field instead of re-deriving it from the text and
    // disagreeing about the answer.
    assert.equal(ir.timeSemantics, "open")
    assert.equal(ir.declaredLookbackSeconds, undefined)

    // And a bounded rule reports its bound, so the validator has something to
    // compare against the declared retention rather than against nothing.
    const bounded = parseDetection(
      syntheticCandidate('search index=endpoint earliest=-30d process_command_line="*IEX*" | fields host_name'),
    )
    assert.equal(bounded.timeSemantics, "bounded")
    assert.equal(bounded.declaredLookbackSeconds, 30 * 24 * 60 * 60)
  })

  it("separates streaming commands from aggregating ones, and flags the legacy ones", async () => {
    const { candidate } = await realHunt()
    const ir = parseDetection(candidate)
    for (const command of ir.commands) {
      assert.ok(["streaming", "aggregating", "legacy"].includes(command.classification))
    }
    // `stats` is fine in a rule; `transaction` is not. That distinction is
    // exactly the one QueryGuard's expensive-command table draws, so the IR must
    // carry it rather than a second table existing downstream.
    const classified = parseDetection(syntheticCandidate("search index=endpoint earliest=-7d | transaction host_name"))
    assert.ok(
      classified.commands.some((command) => command.name === "transaction" && command.classification === "legacy"),
      "the IR must classify transaction as legacy, because it is the command most often banned",
    )
  })

  it("agrees with the guard about which commands are legacy, on the guard's own answer", () => {
    // The duplication this prevents is specific: the IR calling `transaction`
    // advisory while the guard DENIES it would let a rule be described as
    // acceptable by one component and refused by the other — and the two would
    // disagree only on the SPL nobody tested.
    const guard = new QueryGuard()
    const { candidate } = { candidate: syntheticCandidate("search index=endpoint earliest=-7d | stats count by host_name") }
    const ir = parseDetection(candidate)

    for (const command of [
      { name: "stats", expected: "aggregating" },
      { name: "transaction", expected: "legacy" },
      { name: "join", expected: "legacy" },
      { name: "map", expected: "legacy" },
      { name: "eval", expected: null },
    ]) {
      const spl = `search index=endpoint earliest=-7d | ${command.name} host_name`
      const decision = guard.evaluate(
        { id: "c", intentId: "i", spl, window: GUARD_WINDOW, appliedGuidelines: [], usesDataModel: false, rationale: [] },
        intentFor(spl),
        DEFAULT_QUERY_BUDGET,
        ENVIRONMENT,
      )
      const guardFlagsIt = decision.reasons.some((reason) => reason.code === "expensive-command")
      assert.equal(
        irCommandClassification(parseDetection(syntheticCandidate(spl)), command.name) === "legacy",
        guardFlagsIt,
        `the IR and the guard disagree about \`${command.name}\``,
      )
    }
  })

  it("is inert: a DetectionIR carries no way to execute anything", async () => {
    const { candidate } = await realHunt()
    const ir = parseDetection(candidate)

    // The whole reason the IR lives in its own module, apart from the
    // backtester. A parsed rule that could run would BE the QueryGuard bypass,
    // and it would be reached by accident, because a backtester legitimately
    // executes queries.
    for (const value of Object.values(ir as unknown as Record<string, unknown>)) {
      assert.notEqual(typeof value, "function", "the IR must be data, not behaviour")
    }
    assert.equal(Object.getPrototypeOf(ir), Object.prototype)

    // A structural scan, because a method added later would not appear on an
    // instance of the current shape.
    const source = readFileSync("src/threat-hunting/detection/detection-ir.ts", "utf8")
    assert.ok(
      !/from\s+"[^"]*splunk-provider/.test(source),
      "detection-ir.ts must not import the evidence-plane provider — an IR that can reach a provider can execute",
    )
    assert.ok(!/\bnew\s+QueryGuard\b/.test(source), "the IR module must not guard or execute; the guard is not a parser")
    assert.ok(!/\bguardedSearch\s*\(/.test(source), "only the orchestrator mints a GuardedSearch")
  })

  it("is deterministic, and changing one value changes only the fields it affects", async () => {
    const { candidate } = await realHunt()
    assert.deepEqual(parseDetection(candidate), parseDetection(candidate))

    // An IR that reshuffles unrelated fields cannot be diffed, and an
    // undiffable IR cannot be reviewed.
    const original = parseDetection(candidate)
    const moved = parseDetection({
      ...candidate,
      spl: candidate.spl.replace("index=endpoint", "index=endpoint_other"),
    })
    assert.deepEqual(moved.predicates, original.predicates)
    assert.deepEqual(moved.fieldsRead, original.fieldsRead)
    assert.notDeepEqual(moved.search.indexes, original.search.indexes)
  })

  it("retains an unparseable clause instead of silently dropping it", () => {
    // The failure this prevents: a parser that drops what it does not
    // understand produces an IR describing a DIFFERENT rule than the candidate
    // carries, and every downstream gate then reasons about the wrong rule while
    // reporting on the right one.
    const ir = parseDetection(syntheticCandidate("search index=endpoint | someinventedcommand foo=bar"))
    assert.ok(ir.unparsed.length > 0, "a clause the grammar does not know must be retained, not dropped")
    assert.match(ir.unparsed[0]!.text, /someinventedcommand/)
  })
})

// ── 2. DetectionValidator ───────────────────────────────────────────────────

describe("base-search NOT — an exclusion the rule states, not a condition it requires", () => {
  /**
   * The exact shape `DetectionBuilder` emits: the exclusions sit in the BASE
   * search, before the first pipe. The parser used to read `NOT` as unparsed
   * and each excluded literal as a POSITIVE predicate, which describes the rule
   * as requiring the values it exists to reject.
   */
  const BUILDER_SPL =
    'search index=endpoint sourcetype=acme:process process_name="powershell.exe" ' +
    'process_command_line="*IEX*" NOT (process_command_line="C:\\\\Tools\\\\*" OR ' +
    'process_command_line="C:\\\\Admin\\\\*") | fields host_name user_name process_name ' +
    "process_command_line"

  it("records the NOT group as exclusions and leaves nothing unparsed", () => {
    const ir = parseDetection(syntheticCandidate(BUILDER_SPL))

    assert.deepEqual(
      ir.unparsed,
      [],
      `the parser could not describe: ${ir.unparsed.map((clause) => clause.text).join(" | ")}`,
    )
    assert.deepEqual(
      ir.exclusions.map((exclusion) => `${exclusion.field}=${exclusion.literal}`),
      ["process_command_line=C:\\\\Tools\\\\*", "process_command_line=C:\\\\Admin\\\\*"],
    )

    // The direction that matters: an excluded value must NEVER appear as a
    // predicate, because that would make the rule require the benign behaviour.
    const excluded = new Set(ir.exclusions.map((exclusion) => exclusion.literal))
    for (const predicate of ir.predicates) {
      assert.ok(
        !excluded.has(predicate.value),
        `\`${predicate.value}\` is excluded by the rule but was recorded as a positive predicate`,
      )
    }
    assert.ok(
      ir.predicates.some((predicate) => predicate.value === "*IEX*"),
      "the rule's actual condition must survive the exclusion group",
    )
  })

  it("reads a bare `NOT field=value` as an exclusion too", () => {
    const ir = parseDetection(
      syntheticCandidate('search index=endpoint process_name="powershell.exe" NOT user_name="SYSTEM"'),
    )
    assert.deepEqual(ir.unparsed, [])
    assert.deepEqual(
      ir.exclusions.map((exclusion) => `${exclusion.field}=${exclusion.literal}`),
      ["user_name=SYSTEM"],
    )
    assert.ok(!ir.predicates.some((predicate) => predicate.field === "user_name"))
  })

  it("still reads a plain parenthesised OR group as conditions, not exclusions", () => {
    const ir = parseDetection(
      syntheticCandidate(
        'search index=endpoint (process_command_line="*A*" OR process_command_line="*B*") | fields host_name',
      ),
    )
    assert.deepEqual(ir.exclusions, [])
    assert.deepEqual(
      ir.predicates.map((predicate) => predicate.value),
      ["*A*", "*B*"],
    )
  })

  it("keeps a NOT it cannot describe as unparsed instead of inventing one", () => {
    const ir = parseDetection(syntheticCandidate("search index=endpoint NOT | fields host_name"))
    assert.deepEqual(ir.exclusions, [])
    assert.deepEqual(
      ir.unparsed.map((clause) => clause.text),
      ["NOT"],
    )
  })

  it("lets the validator and the compiler see the exclusions the rule actually states", () => {
    const ir = parseDetection(syntheticCandidate(BUILDER_SPL))

    // No human justification is needed: the rule HAS exclusions, and the parser
    // now says so. Before the fix this read `exclusion-absent`.
    const validation = new DetectionValidator().validate(ir, context())
    assert.deepEqual(validation.failures, [])
    assert.equal(validation.admissible, true)

    const plan = new DetectionCompiler().compile({ ir, compiledAt: "2026-09-01T00:00:00.000Z" })
    assert.deepEqual(
      plan.exclusions.map((filter) => `${filter.field}=${filter.value}`),
      ["process_command_line=C:\\\\Tools\\\\*", "process_command_line=C:\\\\Admin\\\\*"],
    )
    // The plan's CONDITIONS are the rule's conditions, not its exclusions.
    assert.ok(
      !plan.filters.some((filter) => filter.value.includes("Tools") || filter.value.includes("Admin")),
      "an excluded value reached the plan as a condition",
    )
  })
})

describe("DET-01 §3 — the validator refuses what cannot be analysed", () => {
  const validator = new DetectionValidator()

  it("admits the real candidate against the environment it was built from", async () => {
    const { candidate } = await realHunt()
    const ir = parseDetection(candidate)

    // The builder's rule carries no exclusions — verified by the parser rather
    // than assumed here, so this test cannot quietly stop testing what it says.
    assert.deepEqual(ir.exclusions, [], "the fixture candidate is expected to have no exclusions")

    const result = validator.validate(ir, context(), {
      noExclusionsJustification:
        "The rule narrows to one process name and four literal command-line fragments, and the partially overlapping existing detection already names the benign administrative scripts.",
    })
    assert.deepEqual(
      failureCodes(result),
      [],
      "the fixture candidate should be admissible against a faithful environment",
    )
    assert.equal(result.admissible, true)
  })

  it("refuses that same candidate when the exclusion gap is left unexplained", async () => {
    // The one thing standing between the fixture rule and admissibility is the
    // recorded justification. Asserted as its own case so "the fixture is
    // admissible" cannot be read as "the fixture needs no justification".
    const { candidate } = await realHunt()
    assert.ok(failureCodes(validator.validate(parseDetection(candidate), context())).includes("exclusion-absent"))
  })

  it("refuses an unparseable clause before it considers anything else", () => {
    const result = validator.validate(
      parseDetection(syntheticCandidate("search index=endpoint | someinventedcommand foo=bar")),
      context(),
    )
    assert.equal(result.admissible, false)
    assert.ok(failureCodes(result).includes("unparseable-clause"))
  })

  it("refuses an unscoped index", () => {
    const result = validator.validate(
      parseDetection(syntheticCandidate("search index=* earliest=-7d | stats count by host_name")),
      context(),
    )
    assert.equal(result.admissible, false)
    assert.ok(failureCodes(result).includes("unscoped-index"))
  })

  it("refuses an index the environment does not have", () => {
    const result = validator.validate(
      parseDetection(syntheticCandidate("search index=not_here earliest=-7d | stats count by host_name")),
      context(),
    )
    assert.equal(result.admissible, false)
    assert.ok(failureCodes(result).includes("unknown-index"))
  })

  it("refuses a bounded rule unless the bound IS the declared retention contract", () => {
    // The hunt's SPL carries `earliest=-30d`. A rule carrying it is a hunt
    // artifact: it silently stops looking past its build date, and nobody is
    // told. 30 days is INSIDE the 90-day retention, so it is not over-budget —
    // it is under-reaching, which the guard has no opinion about and the
    // validator must.
    const bounded = parseDetection(
      syntheticCandidate('search index=endpoint earliest=-30d process_command_line="*IEX*" | fields host_name'),
    )
    assert.equal(validator.validate(bounded, context()).admissible, false)
    assert.ok(failureCodes(validator.validate(bounded, context())).includes("unbounded-time"))

    const declared = validator.validate(
      bounded,
      context({ declaredRetentionSeconds: 30 * 24 * 60 * 60 }),
    )
    assert.ok(
      !failureCodes(declared).includes("unbounded-time"),
      "a bound that IS the declared retention contract is admissible",
    )
  })

  it("refuses an unbounded rule too — neither extreme is a production rule", () => {
    const unbounded = parseDetection(
      syntheticCandidate('search index=endpoint process_command_line="*IEX*" | fields host_name'),
    )
    const result = validator.validate(unbounded, context({ declaredRetentionSeconds: 90 * 24 * 60 * 60 }))
    assert.equal(result.admissible, false)
    assert.ok(failureCodes(result).includes("unbounded-time"))
  })

  it("refuses a rule naming a field the mapping never certified", () => {
    const result = validator.validate(
      parseDetection(
        syntheticCandidate('search index=endpoint earliest=-7d invented_field="x" | stats count by host_name'),
      ),
      context(),
    )
    assert.equal(result.admissible, false)
    assert.ok(failureCodes(result).includes("field-not-in-mapping"))
  })

  it("refuses a field below the mapper's coverage floor for grouping", () => {
    const result = validator.validate(
      parseDetection(
        syntheticCandidate(
          'search index=endpoint earliest=-7d process_command_line="*IEX*" | stats count by parent_process_name',
        ),
      ),
      context({
        fieldCoverage: [
          ...context().fieldCoverage,
          { sourcetype: "acme:process", field: "parent_process_name", coverage: 0.12 },
        ],
        certifiedFields: [...(context().certifiedFields ?? []), "parent_process_name"],
      }),
    )
    assert.equal(result.admissible, false)
    assert.ok(failureCodes(result).includes("field-below-coverage-floor"))
  })

  it("allows a sparse field for FILTERING — the mapper's distinction, not a flattened one", () => {
    // Sparse presence is a legitimate signal to filter on and an illegitimate
    // one to group by. A validator that collapsed the two would refuse rules the
    // mapper considers well-formed.
    const sparse = context({
      fieldCoverage: [
        ...context().fieldCoverage,
        { sourcetype: "acme:process", field: "parent_process_name", coverage: 0.12 },
      ],
      certifiedFields: [...(context().certifiedFields ?? []), "parent_process_name"],
      declaredRetentionSeconds: 30 * 24 * 60 * 60,
    })
    const filtered = validator.validate(
      parseDetection(
        syntheticCandidate('search index=endpoint earliest=-30d parent_process_name="cmd.exe" | stats count by host_name'),
      ),
      sparse,
    )
    assert.ok(
      !failureCodes(filtered).includes("field-below-coverage-floor"),
      "a sparse field is usable for filtering",
    )
  })

  it("treats a field exactly at the floor as usable — the floor is inclusive", () => {
    // Pinned against the mapper's exported constant, because a validator with
    // its own floor would pass the 0.12 case at 0.2 and then disagree with the
    // mapper about every coverage in between.
    assert.equal(MIN_GROUPBY_COVERAGE, 0.5)
    const result = validator.validate(
      parseDetection(
        syntheticCandidate(
          'search index=endpoint earliest=-1d process_command_line="*IEX*" | stats count by parent_process_name',
        ),
      ),
      context({
        fieldCoverage: [
          ...context().fieldCoverage,
          { sourcetype: "acme:process", field: "parent_process_name", coverage: MIN_GROUPBY_COVERAGE },
        ],
        certifiedFields: [...(context().certifiedFields ?? []), "parent_process_name"],
        declaredRetentionSeconds: 24 * 60 * 60,
      }),
    )
    assert.ok(
      !failureCodes(result).includes("field-below-coverage-floor"),
      "a field exactly at the floor is usable — the floor is inclusive",
    )
  })

  it("refuses a rule with no exclusions unless the absence is explained", async () => {
    const { candidate } = await realHunt()
    const ir = parseDetection({
      ...candidate,
      spl: 'search index=endpoint process_name="powershell.exe" | fields host_name',
    })
    assert.ok(failureCodes(validator.validate(ir, context())).includes("exclusion-absent"))

    // The override is a RECORDED reason, not a flag. "Why does this rule have no
    // exclusions" is a question a human approver is entitled to an answer to, so
    // the answer travels with the rule rather than living in someone's memory.
    const explained = validator.validate(ir, context(), {
      noExclusionsJustification:
        "The rule narrows to a single literal process name with a full path, which nothing benign on this estate runs.",
    })
    assert.ok(!failureCodes(explained).includes("exclusion-absent"), "a recorded justification admits the rule")
    assert.equal(typeof explained.noExclusionsJustification, "string")
  })

  it("refuses a whitespace justification — an explanation must say something", async () => {
    const { candidate } = await realHunt()
    const ir = parseDetection({
      ...candidate,
      spl: 'search index=endpoint process_name="pwsh.exe" | fields host_name',
    })
    assert.ok(
      failureCodes(validator.validate(ir, context(), { noExclusionsJustification: "   " })).includes(
        "exclusion-absent",
      ),
      "whitespace is not an explanation",
    )
  })

  it("reports UNAVAILABLE, not invalid, when the mapping cannot be read", () => {
    // "We could not check" and "we checked and it failed" are different
    // statements, and only one of them justifies discarding a candidate. This is
    // the same distinction SAFETY.md §3 draws for an unreadable evidence plane.
    const ir = parseDetection(
      syntheticCandidate("search index=endpoint earliest=-7d | stats count by host_name"),
    )
    const result = validator.validate(ir, context({ certifiedFields: undefined }))

    assert.equal(result.admissible, false)
    assert.notEqual(result.unavailableReason, undefined, "an unreadable corpus is unavailable, not a verdict")
    assert.deepEqual(failureCodes(result), [], "an unavailable check must not be reported as a failed check")
  })

  it("refuses a rule with no fields mapped at all", () => {
    const result = validator.validate(
      parseDetection(syntheticCandidate("search index=endpoint earliest=-7d | stats count")),
      context(),
    )
    assert.equal(result.admissible, false)
    assert.ok(failureCodes(result).includes("no-fields-mapped"))
  })

  it("judges its SUBJECT, not the candidate's text — an inconsistent IR is refused", async () => {
    // The validator's input is the IR. A validator that quietly read
    // `candidate.spl` instead would be immune to every parser defect, and the
    // IR would become decoration. Passing an IR that disagrees with its own
    // source is how that is checked: if this admits, it is reading the wrong
    // source of truth.
    const { candidate } = await realHunt()
    const ir = parseDetection(candidate)
    const inconsistent = { ...ir, search: { ...ir.search, indexes: ["an_index_the_environment_lacks"] } }
    assert.equal(validator.validate(inconsistent, context()).admissible, false)
  })

  it("reaches the guard's verdict on every case the guard can judge", () => {
    // DET-01 §3's reuse claim as an assertion rather than a comment. The
    // validator must not hold a second copy of the guard's grammar, and the way
    // to show that is to drive the SAME string through both and compare.
    //
    // Only guard-DECIDABLE properties are compared. SPL cannot express "these
    // fields are certified" or "this bound is the retention contract", so those
    // are validator-only by construction; including them would be asserting that
    // two different questions share an answer.
    const guard = new QueryGuard()

    const cases = [
      // Every case is inside the estate's declared retention, so the only codes
      // in play are the ones the guard can also decide. A case outside it would
      // make the validator refuse on `unbounded-time` alone — a real refusal, and
      // one the guard's vocabulary has no way to express.
      'search index=endpoint earliest=-7d process_command_line="*IEX*" | stats count by host_name',
      'search index=* earliest=-7d process_command_line="*IEX*" | stats count by host_name',
      'search index=endpoint process_command_line="*IEX*" | stats count by host_name',
      'search index=endpoint earliest=-7d process_command_line="*IEX*" | transaction host_name',
    ]

    for (const spl of cases) {
      const decision = guard.evaluate(
        { id: "c", intentId: "i", spl, window: GUARD_WINDOW, appliedGuidelines: [], usesDataModel: false, rationale: [] },
        intentFor(spl),
        DEFAULT_QUERY_BUDGET,
        ENVIRONMENT,
      )
      const result = validator.validate(
        parseDetection(syntheticCandidate(spl)),
        context({ declaredRetentionSeconds: 30 * 24 * 60 * 60 }),
        { noExclusionsJustification: "grammar comparison" },
      )

      const guardDenied = decision.status === "DENY"
      const guardWouldRewrite = decision.status === "REWRITE_REQUIRED"
      const codes = failureCodes(result)
      const validatorRefused = codes.some((code) =>
        ["unscoped-index", "unknown-index", "unbounded-time", "forbidden-command"].includes(code),
      )

      if (validatorRefused && !guardDenied && !guardWouldRewrite) {
        // A refusal for a reason the guard's vocabulary cannot express. `earliest=-7d`
        // under a 30-day retention is the example: the guard asks whether a query
        // stays INSIDE the budget, the validator asks whether the bound IS the
        // retention contract, and passing one while failing the other is the whole
        // reason the validator exists.
        assert.ok(
          codes.every((code) =>
            ["unbounded-time", "field-not-in-mapping", "field-below-coverage-floor", "exclusion-absent"].includes(
              code,
            ),
          ),
          `the validator refused \`${spl}\` — which the guard allows — for a reason that is NOT validator-only: ${codes.join(", ")}`,
        )
        continue
      }

      if (guardWouldRewrite) {
        // REWRITE is a narrower outcome than DENY: the guard is saying "ask this
        // differently", and a rule cannot be rewritten on the fly the way a hunt
        // query can. So the validator refusing is the correct divergence, and the
        // only thing to assert is that it is refusing for the command the guard
        // flagged.
        assert.ok(
          codes.includes("forbidden-command"),
          `the guard asked for a rewrite of \`${spl}\` but the validator refused for ${codes.join(", ") || "no reason"}`,
        )
        continue
      }

      assert.equal(
        validatorRefused,
        guardDenied,
        `grammar drift on \`${spl}\`: the guard said ${decision.status} (${decision.reasons
          .map((reason) => reason.code)
          .join(", ")}) but the validator ${validatorRefused ? "refused" : "admitted"} it`,
      )
    }
  })
})

// ── 3. BacktestWindow ───────────────────────────────────────────────────────

describe("DET-01 §4 — a backtest may not score the rule on its own answer sheet", () => {
  it("builds a window disjoint from the generating evidence", async () => {
    const { candidate } = await realHunt()
    const window = proposeBacktest(candidate, {
      generating: generatingIntervals(candidate),
      earliest: "2025-01-01T00:00:00.000Z",
      latest: "2025-02-01T00:00:00.000Z",
    })
    assert.equal(window.disjointnessProven, true)
    assert.ok(new Date(window.earliest) < new Date(window.latest))
  })

  it("REFUSES a window that overlaps the evidence that generated the candidate", async () => {
    const { candidate } = await realHunt()
    const generating = generatingIntervals(candidate)
    const overlapping = generating[0]!
    assert.throws(
      () =>
        proposeBacktest(candidate, {
          generating,
          earliest: shift(overlapping.latest, -60 * 60),
          latest: shift(overlapping.latest, 24 * 60 * 60),
        }),
      BacktestWindowError,
      "a window overlapping the generating evidence is not a backtest",
    )
  })

  it("REFUSES when the generating interval cannot be established at all", async () => {
    const { candidate } = await realHunt()
    // No usable interval anywhere. "We cannot prove this is disjoint" is not
    // "this is disjoint", and the safe default is to refuse rather than to
    // accept the caller's assurance.
    assert.throws(
      () =>
        proposeBacktest(candidate, {
          generating: [],
          earliest: "2025-01-01T00:00:00.000Z",
          latest: "2025-02-01T00:00:00.000Z",
        }),
      BacktestWindowError,
    )
  })

  it("REFUSES a malformed generating window rather than skipping it", async () => {
    const { candidate } = await realHunt()
    // A malformed interval that is SKIPPED turns the disjointness proof into a
    // proof over the intervals that happened to parse, which is not a proof.
    assert.throws(
      () =>
        proposeBacktest(candidate, {
          generating: [{ earliest: "not-a-date", latest: "2025-02-01T00:00:00.000Z" }],
          earliest: "2025-01-01T00:00:00.000Z",
          latest: "2025-01-15T00:00:00.000Z",
        }),
      BacktestWindowError,
    )
  })

  it("accepts a window ending exactly where the generating window begins", async () => {
    const { candidate } = await realHunt()
    const generating = generatingIntervals(candidate)
    const first = generating.reduce((a, b) => (a.earliest < b.earliest ? a : b))
    const window = proposeBacktest(candidate, {
      generating,
      earliest: shift(first.earliest, -30 * 24 * 60 * 60),
      latest: first.earliest,
    })
    // Touching is not overlapping: an event exactly at the boundary belongs to
    // one window or the other, and refusing the exact boundary would only push
    // callers to subtract a second for no stated reason.
    assert.equal(window.disjointnessProven, true)
  })

  it("REFUSES a window that cuts through the middle of the generating interval", async () => {
    const { candidate } = await realHunt()
    // The whole interior is contaminated, so a window inside it fails even
    // though it overlaps neither endpoint. Disjointness is set disjointness, not
    // "does not enclose the exact generating range".
    assert.throws(
      () =>
        proposeBacktest(candidate, {
          generating: [{ earliest: "2025-01-01T00:00:00.000Z", latest: "2025-06-01T00:00:00.000Z" }],
          earliest: "2025-02-01T00:00:00.000Z",
          latest: "2025-03-01T00:00:00.000Z",
        }),
      BacktestWindowError,
    )
  })

  it("cannot be minted without the proof", () => {
    const window = BACKTEST_WINDOW
    assert.deepEqual(Object.keys(window).sort(), ["disjointnessProven", "earliest", "latest"])
    // The literal is the proof: a value carrying `false` is not a
    // `BacktestWindow`, so an unproven window cannot be passed onward and the
    // type itself is the guarantee.
    assert.throws(
      () => backtestWindow("2025-01-01T00:00:00.000Z", "2025-02-01T00:00:00.000Z", false as unknown as true),
      BacktestWindowError,
    )
  })

  it("refuses an inverted, empty or unparseable window", () => {
    assert.throws(
      () => backtestWindow("2025-02-01T00:00:00.000Z", "2025-01-01T00:00:00.000Z", true),
      BacktestWindowError,
    )
    assert.throws(
      () => backtestWindow("2025-01-01T00:00:00.000Z", "2025-01-01T00:00:00.000Z", true),
      BacktestWindowError,
    )
    assert.throws(() => backtestWindow("nonsense", "2025-01-01T00:00:00.000Z", true), BacktestWindowError)
  })
})

/**
 * The plan a backtest is compiled for.
 *
 * Compiled rather than hand-built, for the same reason the candidate comes from
 * a real hunt: a hand-built plan would let the adapter pass on a shape nothing
 * in the repository produces.
 *
 * The estate is RECONCILED, not asserted. Without it every reading is
 * `unverified`, `datasource.expressible` is `false`, and the adapter refuses —
 * which is the correct behaviour and is asserted separately below. A backtest
 * that is supposed to RUN needs the reconciler to have said the estate has the
 * subjects, because "we never checked" must not authorize a query.
 */
function planFor(ir: ReturnType<typeof parseDetection>, window?: BacktestWindow): DetectionQueryPlan {
  return new DetectionCompiler().compile({
    ir,
    reconciled: RECONCILED_ESTATE,
    ...(window === undefined ? {} : { window }),
    compiledAt: "2026-09-29T00:00:00.000Z",
  })
}

/**
 * The §29 estate, reconciled: both planes answer and agree.
 *
 * Built through the real `ReconciliationEngine` rather than hand-constructed, so
 * the plan consumes the same `ReconciledEnvironment` shape the orchestrator
 * produces. A hand-built one would let the compiler pass on a shape nothing in
 * the repository emits.
 */
const AT = "2026-09-20T00:00:00.000Z"

function knowledgeField(name: string, of: string): FieldKnowledge {
  return { name, of, type: "string", provenance: knowledge(`SPLUNK-DOCS#field.${of}.${name}`, 0.9, AT) }
}

function liveField(name: string, sourcetype: string, coverage: number): FieldProfile {
  return { name, sourcetype, type: "string", coverage, sampleValues: [], verifiedAt: AT }
}

const RECONCILED_ESTATE = new ReconciliationEngine().reconcile({
  knowledge: {
    indexes: [{ name: "endpoint", description: "endpoint index", provenance: knowledge("SPLUNK-DOCS#index.endpoint", 0.9, AT) }],
    sourcetypes: [{ name: "acme:process", index: "endpoint", description: "acme:process", provenance: knowledge("SPLUNK-DOCS#sourcetype.acme:process", 0.9, AT) }],
    fields: [
      knowledgeField("process_name", "acme:process"),
      knowledgeField("process_command_line", "acme:process"),
      knowledgeField("host_name", "acme:process"),
      knowledgeField("user_name", "acme:process"),
    ],
    guidelines: [],
    existingDetections: [],
    dataModels: [],
    sourceId: "SPLUNK-DOCS",
    retrievedAt: AT,
    availability: "available",
  },
  profile: {
    indexes: [{ name: "endpoint", eventCount: 12_000, overSeconds: 30 * 24 * 60 * 60 }],
    sourcetypes: [{ name: "acme:process", index: "endpoint", eventCount: 12_000, lastSeen: AT }],
    fields: [
      liveField("process_name", "acme:process", 0.98),
      liveField("process_command_line", "acme:process", 0.91),
      liveField("host_name", "acme:process", 0.99),
      liveField("user_name", "acme:process", 0.84),
    ],
    guidelines: [],
    disagreements: [],
    dataModels: [],
    lastVerifiedAt: AT,
  },
  knowledgeAvailability: "available",
  evidenceAvailability: "available",
  snapshotId: "snap-det-01",
}).environment

// ── 4. BacktestEngine contract ──────────────────────────────────────────────

/**
 * An aggregate run whose SHAPE and OUTCOME are both chosen by the test.
 *
 * TW-08: `firings` is computed from the rows, so the two questions the engine
 * must keep apart are "what did the run report?" and "did anything reach us?".
 * This fixture lets a test hold either one fixed and vary the other — which is
 * the only way to assert that a zero is a reading of the rule rather than of
 * the transport.
 */
class AggregateRun extends FakeSplunkProvider {
  readonly #outcome: SearchOutcome
  readonly #rows: AggregateSearchResult["rows"]
  constructor(outcome: SearchOutcome, rows: AggregateSearchResult["rows"] = []) {
    super()
    this.#outcome = outcome
    this.#rows = rows
  }

  override async runAggregateSearch(search: GuardedSearch): Promise<AggregateSearchResult> {
    await super.runAggregateSearch(search)
    return {
      meta: {
        totalEvents: this.#rows.reduce((sum, row) => sum + Number(row["count"] ?? 0), 0),
        returnedRows: this.#rows.length,
        executedSpl: search.spl,
        window: search.window,
        outcome: this.#outcome,
      },
      columns: this.#rows.length > 0 ? ["count"] : [],
      rows: this.#rows,
    }
  }
}

describe("DET-01 §5 — the backtest executes only searches the orchestrator guarded", () => {
  const window = BACKTEST_WINDOW

  it("routes its search through HuntOrchestrator.execute and records the guard status", async () => {
    const { hunt, candidate } = await realHunt()
    const splunk = new FakeSplunkProvider()
    const engine = new BacktestEngine({ hunt, splunk, queryBudget: DEFAULT_QUERY_BUDGET, environment: ENVIRONMENT })
    const ir = parseDetection(candidate)

    await engine.run(ir, window, planFor(ir, window))

    assert.ok(splunk.executedSearches.length > 0, "the backtest must have executed its search")
    for (const search of splunk.executedSearches) {
      // §16: `guardedSearch` is the only constructor of the type the provider
      // accepts, and the orchestrator re-checks the decision status rather than
      // trusting that a caller consulted the guard.
      assert.ok(
        search.guardStatus === "ALLOW" || search.guardStatus === "REWRITE_REQUIRED",
        `a backtest search reached the provider with guard status ${search.guardStatus}`,
      )
      assert.match(search.spl, /earliest=|latest=/, "a backtest query must be time-bounded")
      assert.ok(!/\bindex=\*/.test(search.spl), "a backtest query must not read every index")
    }
  })

  it("re-binds the rule to the proven window rather than executing it verbatim", async () => {
    const { hunt, candidate } = await realHunt()
    const splunk = new FakeSplunkProvider()
    const engine = new BacktestEngine({ hunt, splunk, queryBudget: DEFAULT_QUERY_BUDGET, environment: ENVIRONMENT })
    // A 7-day window — the hard ceiling, and the proven interval this backtest
    // runs over. It is re-rendered as an ABSOLUTE EPOCH PAIR (see the assertion
    // below), which is what TW-01 makes every executed query carry.
    const distinct = backtestWindow("2024-03-01T00:00:00.000Z", "2024-03-08T00:00:00.000Z", true)
    const ir = parseDetection(candidate)

    const result = await engine.run(ir, distinct, planFor(ir, distinct))

    assert.ok(splunk.executedSearches.length > 0)
    // The executed search names the proven window as the absolute epoch pair the
    // adapter renders. It used to assert `earliest=-<width>s` — a relative form
    // the guard no longer accepts, because `-<width>s` with no `latest` resolves
    // to `[now-width, now)`, an interval that drifts with the clock and is NOT
    // the window the disjointness proof covered (D7). Asserting the absolute
    // pair asserts the interval that actually ran.
    const provenPair = renderWindow(searchWindow(distinct.earliest, distinct.latest))
    for (const search of splunk.executedSearches) {
      assert.ok(
        search.spl.includes(provenPair),
        `the executed search must carry the proven window as an absolute epoch pair (${provenPair}): ${search.spl}`,
      )
      assert.ok(
        !search.spl.includes(candidate.spl),
        "the backtest must not execute the candidate's rule text verbatim",
      )
      // The rule's own condition survives the rebinding. If the OR-group were
      // mangled, the backtest would score a different rule than the one proposed.
      assert.ok(
        search.spl.includes('process_command_line="*DownloadString*"'),
        `the rule's condition must survive rebinding intact: ${search.spl}`,
      )
    }
    assert.equal(result.window.earliest, distinct.earliest)
    assert.equal(result.candidateId, candidate.id)
  })

  it("reports coverage alongside the count, so zero is not mistaken for quiet", async () => {
    const { hunt, candidate } = await realHunt()
    const engine = new BacktestEngine({ hunt, splunk: new FakeSplunkProvider(), queryBudget: DEFAULT_QUERY_BUDGET, environment: ENVIRONMENT })
    const ir = parseDetection(candidate)
    const result = await engine.run(ir, window, planFor(ir, window))

    // A zero count with unusable coverage is "we could not look", not "we looked
    // and it was not there" — the distinction SAFETY.md §3 calls the most
    // important in the codebase.
    assert.ok(result.coverage.length > 0, "the backtest must state what it could cover")
    assert.equal(typeof result.firings, "number")
    assert.ok(result.warnings.length >= 0)
  })

  it("reports UNEVALUABLE, and executes nothing, when the search is refused", async () => {
    const splunk = new FakeSplunkProvider()
    // A controller-level refusal: `execute` throws rather than passing the query
    // through. The engine must not turn that into a firing count of zero, which
    // an operator would read as "the rule is quiet".
    const denying = {
      execute: () => {
        throw new Error("refusing to execute a DENIED query (c)")
      },
    } as unknown as HuntOrchestrator
    const engine = new BacktestEngine({ hunt: denying, splunk, queryBudget: DEFAULT_QUERY_BUDGET, environment: ENVIRONMENT })

    const refusedIr = parseDetection(syntheticCandidate("search index=* earliest=-7d | stats count by host_name"))

    const result = await engine.run(refusedIr, window, planFor(refusedIr, window))

    assert.equal(result.evaluable, false)
    assert.equal(splunk.executedSearches.length, 0, "a refused query must not reach the provider")
    assert.ok(result.warnings.length > 0, "a refusal must be recorded, not silently reported as zero firings")
    // TW-07 (§28): and the warning must not use the code that means the opposite.
    // `no-rows` is "the rule was tested over the window and stayed quiet", which
    // is a finding about the rule; this is a failure to test it. A reader who
    // trusted the code rather than `evaluable` was told the wrong one.
    assert.deepEqual(
      result.warnings.map((warning) => warning.code),
      ["negative-unestablished"],
    )
  })

  it("refuses to certify a ZERO the run did not account for (TW-08)", async () => {
    // The third case, and the one that used to slip through both guards. "Cannot
    // be run" is `refused`; "ran and accounted for an empty result" is a genuine
    // negative. This is neither: the search ran, zero rows reached the engine,
    // and nothing in the result said the zero was the estate's answer.
    //
    // `firings` is computed from the rows, so it is 0 in both of the first two
    // cases as well — the count cannot tell them apart, and `evaluable` is what
    // does. Which is why this asserts BOTH the flag and the classification: a
    // `not-run` result can never be a `no-firing`, and `refutes()` returns true
    // only for `no-firing`.
    const cases: {
      what: string
      outcome: SearchOutcome
      rows: AggregateSearchResult["rows"]
      evaluable: boolean
      firings: number
      codes: string[]
      /** These two cases model a `| stats` result; a raw result has no `count`. */
      aggregating?: boolean
    }[] = [
      {
        what: "`complete` with no row in hand — the transport and the reduction disagree",
        outcome: "complete",
        rows: [],
        evaluable: false,
        firings: 0,
        codes: ["negative-unestablished"],
      },
      {
        what: "`partial` with no row in hand — a clipped set read as a quiet rule",
        outcome: "partial",
        rows: [],
        evaluable: false,
        firings: 0,
        codes: ["rows-truncated", "negative-unestablished"],
      },
      {
        what: "`no-data` — the estate was searched and had nothing",
        outcome: "no-data",
        rows: [],
        evaluable: true,
        firings: 0,
        codes: [],
      },
      {
        what: "`complete` with the `{count: 0}` row a bare `| stats count` returns",
        outcome: "complete",
        rows: [{ count: 0 }],
        aggregating: true,
        evaluable: true,
        firings: 0,
        codes: [],
      },
      {
        what: "`partial` with a row that DID report firings — a positive reading stands",
        outcome: "partial",
        rows: [{ count: 3 }],
        aggregating: true,
        evaluable: true,
        firings: 3,
        codes: ["rows-truncated"],
      },
    ]

    const { hunt, candidate } = await realHunt()
    const ir = parseDetection(candidate)
    // The real hunt's rule is RAW (the builder drops the aggregation), so a
    // `count`-bearing row can only come from an aggregating rule. The two cases
    // that supply one run the matching fixture rather than a shape the rule
    // under test could never produce.
    const aggregateIr = parseDetection(
      syntheticCandidate("search index=endpoint sourcetype=acme:process | stats count by host_name"),
    )
    const aggregatePlan = planFor(aggregateIr, window)

    for (const testCase of cases) {
      const caseIr = testCase.aggregating === true ? aggregateIr : ir
      const casePlan = testCase.aggregating === true ? aggregatePlan : planFor(ir, window)
      const splunk = new AggregateRun(testCase.outcome, testCase.rows)
      const engine = new BacktestEngine({ hunt, splunk, queryBudget: DEFAULT_QUERY_BUDGET, environment: ENVIRONMENT })
      const result = await engine.run(caseIr, window, casePlan)
      const outcome = classifyBacktest(result, casePlan)

      assert.equal(result.evaluable, testCase.evaluable, `evaluable for ${testCase.what}`)
      assert.equal(result.firings, testCase.firings, `firings for ${testCase.what}`)
      assert.deepEqual(
        result.warnings.map((warning) => warning.code),
        testCase.codes,
        `warnings for ${testCase.what}`,
      )
      // The consequence, asserted rather than assumed: the refused zeros are
      // `not-run` and the accounted-for ones are not, which is what keeps
      // `refutes()` — true only for `no-firing` — away from them.
      assert.equal(
        outcome.kind === "not-run",
        !testCase.evaluable,
        `classification for ${testCase.what}`,
      )
      assert.equal(outcome.firings, testCase.firings)
    }
  })

  it("counts a RAW result's rows as firings when the plan's stage is EVIDENCE", async () => {
    // A rule with no `stats` has one row per matching event, so its firing count
    // is the number of rows. The engine used to sum `count` on every result,
    // which is zero for a raw row: an EVIDENCE-stage rule that matched was
    // recorded as `no-firing`, the most reassuring sentence in the pipeline,
    // about a rule that had just fired three times.
    const { hunt } = await realHunt()
    const ir = parseDetection(
      syntheticCandidate(
        'search index=endpoint sourcetype=acme:process process_name=powershell.exe process_command_line="*DownloadString*" | fields process_name host_name user_name',
      ),
    )
    const plan = planFor(ir, window)
    assert.equal(plan.evidence.stage, "EVIDENCE", "the fixture must exercise the raw-stage path")

    const rawRows: AggregateSearchResult["rows"] = [
      { process_name: "powershell.exe", host_name: "h1", user_name: "u1" },
      { process_name: "powershell.exe", host_name: "h2", user_name: "u2" },
      { process_name: "powershell.exe", host_name: "h3", user_name: "u3" },
    ]
    const splunk = new AggregateRun("complete", rawRows)
    const engine = new BacktestEngine({
      hunt,
      splunk,
      queryBudget: DEFAULT_QUERY_BUDGET,
      environment: ENVIRONMENT,
    })

    const result = await engine.run(ir, window, plan)

    assert.equal(splunk.executedSearches.length, 1, "the backtest must have run")
    assert.equal(result.evaluable, true)
    assert.equal(result.firings, 3, "three raw rows are three firings, not a sum of absent counts")
    assert.equal(classifyBacktest(result, plan).kind, "matched")
  })

  it("never mints its own search — the guard is upstream, not inside it", () => {
    const source = readFileSync("src/threat-hunting/detection/backtest-engine.ts", "utf8")
    // The engine must obtain its GuardedSearch from the orchestrator's execute,
    // which re-checks the decision. Minting one here would bypass that re-check,
    // and `decision.status` would become a claim rather than a fact.
    assert.ok(
      !/\bguardedSearch\s*\(/.test(source),
      "the backtest must not mint a GuardedSearch; only HuntOrchestrator.execute may",
    )
    // It MAY hold the guard — `execute` requires a decision from somewhere — but
    // it must never widen one. A softener here would be a second, quieter policy.
    assert.ok(
      !/status\s*[:=]\s*["'](?:ALLOW|REWRITE_REQUIRED)["']/.test(source),
      "the backtest must not decide a guard status of its own; it passes through what the guard returned",
    )
    assert.ok(
      !/runAggregateSearch\s*\(\s*ir\b|runEvidenceSearch\s*\(\s*ir\b/.test(source),
      "the IR must never be the thing executed",
    )
  })
})

// ── 5. DetectionProposal ────────────────────────────────────────────────────

describe("DET-01 §9 — a proposal is the last thing the machine produces", () => {
  it("requires a successful validation and refuses to exist without one", async () => {
    const { candidate } = await realHunt()
    const failed = new DetectionValidator().validate(
      parseDetection(syntheticCandidate("search index=* earliest=-7d | stats count by host_name")),
      context(),
    )
    assert.equal(failed.admissible, false)

    // The invariant is STRUCTURAL: a failed ValidationResult is not assignable
    // to the proposal's field, so a refused candidate cannot be carried into a
    // publishable-looking proposal by any flag or override. The cast is what a
    // caller would need in order to try, and it still throws.
    assert.throws(
      () =>
        buildProposal({
          candidate,
          ir: parseDetection(candidate),
          validation: failed as never,
          backtest: SAMPLE_BACKTEST,
          falsePositives: SAMPLE_FP,
          cost: SAMPLE_COST,
          existingDetection: candidate.existingDetection,
          overlapAtProposal: candidate.existingDetection,
          openQuestions: [],
        }),
      ProposalRefusedError,
      "validation success is required before proposal creation",
    )
  })

  it("refuses a validation whose checks could not be performed", async () => {
    const { candidate } = await realHunt()
    const ir = parseDetection(candidate)
    const unavailable = new DetectionValidator().validate(ir, context({ certifiedFields: undefined }))
    assert.equal(unavailable.admissible, false)
    assert.throws(
      () =>
        buildProposal({
          candidate,
          ir,
          validation: unavailable as never,
          backtest: SAMPLE_BACKTEST,
          falsePositives: SAMPLE_FP,
          cost: SAMPLE_COST,
          existingDetection: candidate.existingDetection,
          overlapAtProposal: candidate.existingDetection,
          openQuestions: [],
        }),
      ProposalRefusedError,
      "an unperformed check is not a passed check",
    )
  })

  it("refuses an UNEVALUABLE backtest — a rule nobody could test is not a proposal", async () => {
    const { candidate } = await realHunt()
    const ir = parseDetection(candidate)
    const validation = admitted(new DetectionValidator().validate(ir, context(), JUSTIFIED))
    assert.equal(validation.admissible, true)

    assert.throws(
      () =>
        buildProposal({
          candidate,
          ir,
          validation,
          backtest: { ...SAMPLE_BACKTEST, evaluable: false as unknown as true },
          falsePositives: SAMPLE_FP,
          cost: SAMPLE_COST,
          existingDetection: candidate.existingDetection,
          overlapAtProposal: candidate.existingDetection,
          openQuestions: [],
        }),
      ProposalRefusedError,
    )
  })

  it("carries status awaiting-human and the candidate's identity", async () => {
    const { candidate } = await realHunt()
    const proposal = await realProposal()
    assert.equal(proposal.status, "awaiting-human")
    assert.equal(proposal.candidateId, candidate.id)
    assert.equal(proposal.ir.sourceSpl, candidate.spl)
  })

  it("carries NO publish target, approver, schedule, or risk score", async () => {
    const proposal = await realProposal()
    const keys = Object.keys(proposal)

    // The absence IS the safety property. A proposal naming a destination is one
    // step from shipping, and that step would be taken by whichever component
    // happened to hold the destination.
    for (const forbidden of [
      "index",
      "savedSearchName",
      "app",
      "owner",
      "schedule",
      "alertAction",
      "cronSchedule",
      "severity",
      "riskScore",
      "approvedBy",
      "approvedAt",
      "publishTo",
      "target",
      "throttle",
      "suppress",
    ]) {
      assert.ok(!keys.includes(forbidden), `a proposal must not carry \`${forbidden}\``)
    }
  })

  it("is plain data with no method that could publish, deploy, save or schedule", async () => {
    const proposal = await realProposal()
    const prototype = Object.getPrototypeOf(proposal) as object
    const surface = [...Object.getOwnPropertyNames(proposal), ...Object.getOwnPropertyNames(prototype)]
    for (const forbidden of ["publish", "deploy", "schedule", "enable", "apply", "save", "execute"]) {
      assert.ok(
        !surface.some((name) => name.toLowerCase().includes(forbidden)),
        `a proposal must not expose \`${forbidden}\` — the pipeline has no publishing capability by design`,
      )
    }
    assert.equal(prototype, Object.prototype)
  })

  it("records BOTH overlap readings, so a disagreement becomes an open question", async () => {
    const { candidate } = await realHunt()
    const ir = parseDetection(candidate)
    const validation = admitted(new DetectionValidator().validate(ir, context(), JUSTIFIED))

    const proposal = buildProposal({
      candidate,
      ir,
      validation,
      backtest: { ...SAMPLE_BACKTEST, candidateId: candidate.id },
      falsePositives: SAMPLE_FP,
      cost: SAMPLE_COST,
      existingDetection: candidate.existingDetection,
      // Someone wrote the covering rule in the meantime. This is the failure the
      // second reading exists to make visible rather than silent.
      overlapAtProposal: { ...candidate.existingDetection, relationship: "covered" },
      openQuestions: [],
    })

    assert.notEqual(proposal.existingDetection.relationship, proposal.overlapAtProposal.relationship)
    assert.ok(
      proposal.openQuestions.some((question) => /overlap|coverage|existing/i.test(question)),
      "a disagreement between the two readings must be raised as an open question, not buried",
    )
  })

  it("requires openQuestions to be stated even when empty", async () => {
    // Required and may be empty: "we did not think of anything else" is a
    // statement someone made, rather than a silence that reads the same as never
    // having looked.
    const proposal = await realProposal()
    assert.ok(Array.isArray(proposal.openQuestions))
  })
})

// ── the closed boundary ─────────────────────────────────────────────────────

describe("DET-01 §10 — the pipeline has no publishing capability anywhere", () => {
  it("no detection module defines a publishing or execution entry point", () => {
    const dir = "src/threat-hunting/detection"
    const forbidden =
      /^\s{0,2}(?:export\s+)?(?:async\s+)?(publish|deploy|schedule|enable|saveAlert|createSavedSearch|writeTo|push|register)\w*\s*[(:<]/m
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      if (!entry.isFile() || !entry.name.endsWith(".ts")) continue
      const source = readFileSync(join(dir, entry.name), "utf8")
      const match = forbidden.exec(source)
      assert.equal(match, null, `${entry.name} defines \`${match?.[1]}\` — DET-01 designs no publishing capability`)
    }
  })

  it("the detection modules add no action to the planner's closed union", () => {
    const sources = detectionSources()
    assert.ok(
      !/\bHuntAction\b/.test(sources),
      "the detection pipeline must not extend or reference the planner's action union",
    )
    assert.ok(
      !/\ballowedNextActions\b/.test(sources),
      "the detection pipeline is downstream of the controller and does not participate in its allow-list",
    )
  })

  it("cannot reach the model layer — so no model output can enter this pipeline", () => {
    const sources = detectionSources()
    // "No SPL emitted by model" is enforceable structurally rather than by
    // prompt: if no detection module can reach a planner or a transport, there
    // is no route by which model output could arrive.
    assert.ok(!/autonomy\/model/.test(sources), "the detection pipeline must not import the model planner layer")
    assert.ok(!/\bPlannerTransport\b/.test(sources), "the detection pipeline must not hold a transport")
  })
})

// ── 5. Phase C — the compiler boundary ──────────────────────────────────────
//
// The three findings of `DETECTION-COMPILER-REVIEW.md`, asserted. Each is a
// property of the SHAPE rather than of a run, because each is a thing a later
// author could reintroduce by adding one field.

describe("DET-01 Phase C — the compiler holds no budget and mints no SPL", () => {
  it("no compiler-shaped module takes or names a QueryBudget", () => {
    // Finding 1. The compiler, the plan and the adapter are one boundary: if a
    // query budget appears in any of them, a plan can be pre-fitted to the
    // guard and the refusal path becomes unreachable from compiler-produced
    // plans — which is the opposite of what a compiler is for.
    const modules = [
      "src/threat-hunting/detection/detection-compiler.ts",
      "src/threat-hunting/detection/detection-query-plan.ts",
      "src/threat-hunting/detection/backtest-query-adapter.ts",
    ]
    for (const module of modules) {
      const source = readFileSync(module, "utf8")
      const code = source.replace(/\/\*\*[\s\S]*?\*\//g, "").replace(/^\s*\/\/.*$/gm, "")
      assert.ok(
        !/\bQueryBudget\b/.test(code),
        `${module} names QueryBudget — a budget is a ceiling QueryGuard adjudicates, never a planning input`,
      )
      assert.ok(
        !/\bmaxLookbackSeconds\b|\bmaxRawEvents\b|\bmaxResultRows\b/.test(code),
        `${module} references a budget field, so it could pre-satisfy the guard instead of being refused by it`,
      )
    }
  })

  it("the plan has nowhere to put a query, a provider or a credential", () => {
    const source = readFileSync("src/threat-hunting/detection/detection-query-plan.ts", "utf8")
    const code = source.replace(/\/\*\*[\s\S]*?\*\//g, "").replace(/^\s*\/\/.*$/gm, "")
    // The absence is the guarantee. A `spl?: string` added here "for convenience"
    // is the whole design undone, so the scan names the words rather than
    // trusting a reviewer to notice.
    for (const word of ["spl", "query", "search", "pipeline", "transport", "credential", "apiKey"]) {
      assert.ok(
        !new RegExp(`\\b${word}\\s*[?:]`, "i").test(code),
        `the plan declares a \`${word}\` field — the plan must be inert by construction, not by convention`,
      )
    }
  })

  it("the compiler imports no provider, transport or execution module", () => {
    // Walks the TRANSITIVE import graph from the compiler, not just its own
    // import lines. A direct-scan would pass a compiler that imported one
    // innocuous-looking helper which itself reached the orchestrator — and the
    // reachability, not the spelling, is what the invariant is about.
    const seen = new Set<string>()
    const queue = ["src/threat-hunting/detection/detection-compiler.ts"]
    const forbidden = /(splunk\/(mcp|splunk-provider)|hunt-orchestrator|autonomy\/|query-guard|types\/query\.ts)/

    while (queue.length > 0) {
      const module = queue.pop()
      if (module === undefined || seen.has(module)) continue
      seen.add(module)
      assert.ok(
        !forbidden.test(module),
        `the compiler can reach \`${module}\` — compilation must be a pure function of its arguments`,
      )
      const source = readFileSync(module, "utf8")
      for (const match of source.matchAll(/^import[^\n]*from\s+"([^"]+)"/gm)) {
        const specifier = match[1] ?? ""
        if (!specifier.startsWith(".")) continue
        queue.push(join(dirname(module), specifier))
      }
    }
    // The walk actually ran: a compiler with no imports would pass vacuously.
    assert.ok(seen.size > 2, `the import walk visited ${seen.size} module(s), which is too few to be meaningful`)
  })

  it("no compiler module names QueryGuard, SplunkProvider or the MCP transport at all", () => {
    // The reachability scan above proves the compiler cannot CALL them. This
    // proves it does not even NAME them, which is the stronger statement: a type
    // reference is how one would arrive next.
    for (const module of COMPILER_MODULES) {
      const code = stripComments(readFileSync(module, "utf8"))
      for (const name of ["QueryGuard", "SplunkProvider", "SplunkMCP", "BoundedQuery", "GuardDecision", "HuntOrchestrator", "SplOptimizer"]) {
        assert.ok(
          !new RegExp(`\\b${name}\\b`).test(code),
          `${module} names \`${name}\` — the compiler boundary forbids it`,
        )
      }
    }
  })

  it("has no method that could execute, fetch or connect", () => {
    // Requirement 2, checked as a property of the module rather than of a run.
    // The compiler is synchronous — an `async` here would mean it could await a
    // provider, and there is no other reason to be async at this stage.
    const code = stripComments(readFileSync("src/threat-hunting/detection/detection-compiler.ts", "utf8"))
    for (const word of ["async", "await", "fetch", "XMLHttpRequest", "http.request"]) {
      assert.ok(!new RegExp(`\\b${word}\\b`).test(code), `the compiler mentions \`${word}\`, so it could reach execution`)
    }
    // Every method the CLASS declares. The scan is scoped to the class body so
    // it reads methods rather than every control-flow keyword indented the same
    // way inside the module's helper functions.
    const classBody = /^export class DetectionCompiler \{([\s\S]*?)^\}/m.exec(code)?.[1] ?? ""
    const methods = [...classBody.matchAll(/^\s{2}(?!#)(\w+)\s*\(/gm)].map((match) => match[1])
    assert.deepEqual(methods, ["compile"], `the compiler grew a method: ${methods.join(", ")}`)
  })

  it("a compiler-produced plan is still REFUSED by the guard — the boundary is live", () => {
    // This is the assertion Finding 1 exists for. A compiler that could
    // pre-satisfy the guard would make this test impossible to write: every plan
    // it produced would pass. The estate's policy here is tighter than the plan's
    // own estimate, and the guard says so.
    const ir = parseDetection(syntheticCandidate("search index=endpoint | fields host_name"))
    const plan = planFor(ir)
    const window = BACKTEST_WINDOW
    const bounded = planFor(ir, window)
    const adapted = backtestQueryAdapter(bounded, ir, window)
    assert.ok(adapted !== undefined, "a plan against a reconciled estate must adapt")

    const tight = { ...DEFAULT_QUERY_BUDGET, maxEvidenceSamples: 1, maxRawEvents: 1 }
    const decision = new QueryGuard().evaluate(adapted.candidate, adapted.intent, tight, ENVIRONMENT)

    assert.notEqual(
      decision.status,
      "ALLOW",
      "a plan compiled without the budget must still be refusable by the guard that holds it",
    )
    // And the plan's own bound is what the guard is refusing — not the absence of
    // one. An unbounded query would be refused for the wrong reason.
    assert.match(adapted.candidate.spl, /\|\s*head\s+\d+/, "an evidence stage must offer the guard a bounded request")
  })

  it("an unreconciled estate produces an unexpressible plan rather than a guess", () => {
    // "We never checked" must not authorize a query. A compiler handed no
    // reconciliation cannot know the index exists, and `executionAllowed: false`
    // is how that becomes structural rather than a matter of care.
    const ir = parseDetection(syntheticCandidate("search index=endpoint | fields host_name"))
    const plan = new DetectionCompiler().compile({ ir, compiledAt: "2026-09-29T00:00:00.000Z" })

    assert.equal(plan.datasource.expressible, false)
    assert.ok(
      plan.datasource.readings.every((reading) => !reading.executionAllowed),
      "no subject may be executable without a reconciliation saying so",
    )
    assert.ok(
      plan.telemetry.every((requirement) => requirement.state === "unverified"),
      "an unchecked field is `unverified` — a fact about the RUN — and never `missing`, which is a fact about the ESTATE",
    )
    assert.equal(plan.evidence.zeroRowsMeans, "inconclusive")
  })

  it("a missing field and an unreachable plane stay distinguishable in the plan", () => {
    // SAFETY.md §3, in the compiler. Both cases arrive as "not in the list I was
    // handed", and this asserts the plan does not report them the same way.
    const ir = parseDetection(syntheticCandidate("search index=endpoint | fields host_name | fields never_seen"))
    const plan = new DetectionCompiler().compile({
      ir,
      reconciled: RECONCILED_ESTATE,
      compiledAt: "2026-09-29T00:00:00.000Z",
    })

    const host = plan.telemetry.find((requirement) => requirement.requested === "host_name")
    const absent = plan.telemetry.find((requirement) => requirement.requested === "never_seen")

    assert.equal(host?.state, "available")
    assert.equal(absent?.state, "missing", "both planes answered and neither has it — a finding about the estate")
    assert.equal(plan.evidence.zeroRowsMeans, "inconclusive")
    assert.match(plan.evidence.zeroRowsReason, /never_seen/)
  })
})

describe("DET-01 Phase C — the adapter is a substitution seam, not a second SPL generator", () => {
  it("keeps the rule's own text and changes only the time bound and the names", () => {
    const ir = parseDetection(syntheticCandidate("search index=endpoint process_name=\"pwsh\" | fields host_name"))
    const window = BACKTEST_WINDOW
    const plan = planFor(ir, window)
    const adapted = backtestQueryAdapter(plan, ir, window)

    assert.ok(adapted !== undefined)
    // The rule's condition survives verbatim. If it did not, the backtest would
    // score a different rule than the one proposed.
    assert.ok(
      adapted.candidate.spl.includes('process_name="pwsh"'),
      `the rule's condition must survive adaptation intact: ${adapted.candidate.spl}`,
    )
    // The rule text is CARRIED, not regenerated: every clause the rule had is
    // still there. What changed is the time bound and, at most, some names.
    for (const clause of ir.sourceSpl.replace(/^\s*search\s+/, "").split("|")) {
      const trimmed = clause.trim()
      if (trimmed.length === 0) continue
      assert.ok(
        adapted.candidate.spl.includes(trimmed),
        `the clause \`${trimmed}\` was not carried through: ${adapted.candidate.spl}`,
      )
    }
    assert.ok(adapted.substitutions.length === 0, "no field was renamed on this estate, so nothing should be rewritten")
  })

  it("substitutes the estate's physical name for a renamed field, outside quoted literals", () => {
    // The group-by translation trap, one layer up: the estate calls it
    // `process_command_line_v2`, the rule was written against the documentation's
    // name, and the query must use the estate's.
    // §8: the declared rename needs a destination live observation FOUND — a
    // rename to a name the live plane also cannot see is not schema drift. So
    // both planes are adjusted: the documentation claims the successor, and the
    // estate has it under the new name.
    const knowledgePlane = {
      ...RECONCILED_ESTATE.knowledge,
      fields: RECONCILED_ESTATE.knowledge.fields.map((field) =>
        field.name === "process_command_line" ? { ...field, renamedTo: "process_command_line_v2" } : field,
      ),
    }
    const profile = {
      ...RECONCILED_ESTATE.profile,
      fields: [
        ...RECONCILED_ESTATE.profile.fields.filter((field) => field.name !== "process_command_line"),
        liveField("process_command_line_v2", "acme:process", 0.88),
      ],
    }
    const renamed = new ReconciliationEngine().reconcile({
      knowledge: knowledgePlane,
      profile,
      knowledgeAvailability: "available",
      evidenceAvailability: "available",
      snapshotId: "snap-renamed",
    }).environment

    const ir = parseDetection(
      syntheticCandidate('search index=endpoint process_name="pwsh" process_command_line="*IEX*" | fields host_name'),
    )
    const window = BACKTEST_WINDOW
    const plan = new DetectionCompiler().compile({
      ir,
      reconciled: renamed,
      window,
      compiledAt: "2026-09-29T00:00:00.000Z",
    })

    const requirement = plan.telemetry.find((entry) => entry.requested === "process_command_line")
    assert.equal(requirement?.resolvedName, "process_command_line_v2", "the plan must carry the estate's name")

    const adapted = backtestQueryAdapter(plan, ir, window)
    assert.ok(adapted !== undefined)
    assert.ok(
      adapted.candidate.spl.includes("process_command_line_v2="),
      `the query must use the estate's name: ${adapted.candidate.spl}`,
    )
    assert.ok(
      adapted.substitutions.some((substitution) => substitution.from === "process_command_line"),
      "the substitution must be recorded, so a reviewer can see what the query was asked about",
    )
  })

  it("refuses rather than guessing when the plan cannot be expressed", () => {
    const ir = parseDetection(syntheticCandidate("search index=nowhere | fields host_name"))
    const window = BACKTEST_WINDOW
    const plan = planFor(ir, window)

    assert.equal(plan.datasource.expressible, false)
    // An index the estate does not have is not a reason to pick a different one.
    assert.equal(backtestQueryAdapter(plan, ir, window), undefined)
  })

  it("never rewrites a name that appears only inside a quoted literal", () => {
    // The rule's quoted values are the rule's DATA. `process_name="CommandLine"`
    // matches an executable literally called that — it is not a reference to a
    // field, and rewriting it would change what the rule detects while leaving
    // the rule looking intact. That is the worst available outcome: a rule that
    // runs, fires, and means something else.
    const knowledgePlane = {
      ...RECONCILED_ESTATE.knowledge,
      fields: RECONCILED_ESTATE.knowledge.fields.map((field) =>
        field.name === "process_command_line" ? { ...field, renamedTo: "process_command_line_v2" } : field,
      ),
    }
    const profile = {
      ...RECONCILED_ESTATE.profile,
      fields: [
        ...RECONCILED_ESTATE.profile.fields.filter((field) => field.name !== "process_command_line"),
        liveField("process_command_line_v2", "acme:process", 0.88),
      ],
    }
    const renamed = new ReconciliationEngine().reconcile({
      knowledge: knowledgePlane,
      profile,
      knowledgeAvailability: "available",
      evidenceAvailability: "available",
      snapshotId: "snap-quoted",
    }).environment

    // The SAME identifier appears twice: once as a field reference, once as a
    // quoted value. Only the first may change.
    const ir = parseDetection(
      syntheticCandidate(
        'search index=endpoint process_command_line="*IEX*" | fields process_command_line | search process_name="process_command_line"',
      ),
    )
    const window = BACKTEST_WINDOW
    const plan = new DetectionCompiler().compile({
      ir,
      reconciled: renamed,
      window,
      compiledAt: "2026-09-29T00:00:00.000Z",
    })
    const adapted = backtestQueryAdapter(plan, ir, window)
    assert.ok(adapted !== undefined)

    const spl = adapted.candidate.spl
    // The field REFERENCE was rewritten...
    assert.ok(spl.includes("process_command_line_v2="), `the field reference must use the estate's name: ${spl}`)
    // ...and the quoted literal was not. `process_name="process_command_line"`
    // named an executable, not a field, and it is byte-identical afterwards.
    assert.ok(
      spl.includes('process_name="process_command_line"'),
      `a quoted literal must survive substitution untouched: ${spl}`,
    )
    assert.ok(
      !spl.includes('process_name="process_command_line_v2"'),
      `the substitution escaped into a quoted literal: ${spl}`,
    )
  })

  it("reports coverage drift as drift, never as absence", () => {
    // The estate is sparser than the documentation claims. This is the case a
    // naive existence check misses, and reporting it as `missing` would be wrong
    // in the other direction: the field IS there and a filter on it works.
    //
    // It also changes what a zero-row result MEANS. A rule that fires zero times
    // on a field present on 12% of events has not been refuted, because the
    // estate could not have shown it.
    const profile = {
      ...RECONCILED_ESTATE.profile,
      fields: RECONCILED_ESTATE.profile.fields.map((field) =>
        field.name === "process_command_line" ? liveField("process_command_line", "acme:process", 0.12) : field,
      ),
    }
    const sparse = new ReconciliationEngine().reconcile({
      knowledge: RECONCILED_ESTATE.knowledge,
      profile,
      knowledgeAvailability: "available",
      evidenceAvailability: "available",
      snapshotId: "snap-sparse",
    }).environment

    const ir = parseDetection(
      syntheticCandidate('search index=endpoint process_command_line="*IEX*" | fields host_name'),
    )
    const plan = new DetectionCompiler().compile({
      ir,
      reconciled: sparse,
      compiledAt: "2026-09-29T00:00:00.000Z",
    })

    const reading = plan.coverage.find((entry) => entry.subject === "process_command_line")
    assert.equal(reading?.state, "coverage-drift", "0.12 against a documented 0.9 is drift, not absence")

    const requirement = plan.telemetry.find((entry) => entry.requested === "process_command_line")
    // Present, and usable for FILTERING — the field is there. Only a GROUP BY
    // would be refused, because that is where the floor applies.
    assert.equal(requirement?.state, "available")
    assert.notEqual(requirement?.state, "missing")
    assert.equal(requirement?.coverage, 0.12, "the ESTATE's coverage is carried, not the documentation's")

    // And the drift reaches the null-result branch: an empty result is not a
    // finding about the rule.
    assert.equal(plan.evidence.zeroRowsMeans, "inconclusive")

    // The three numbers stay APART. A single collapsed reading cannot be
    // examined afterwards and no consumer can ask which plane said what.
    assert.equal(reading?.liveCoverage, 0.12)
    assert.equal(reading?.assumedCoverage, 0.12)
  })

  it("keeps documented and live coverage distinguishable, and undefined is not zero", () => {
    // The `RetentionDecision` pattern, applied to coverage: the documentation
    // said one thing, observation measured another, and planning assumes the
    // lower of the two that exist — never a collapsed number.
    const ir = parseDetection(syntheticCandidate("search index=endpoint | fields host_name"))
    const plan = planFor(ir)

    const host = plan.coverage.find((entry) => entry.subject === "host_name")
    assert.equal(host?.liveCoverage, 0.99)

    // A field nothing measured has NO assumed coverage — not zero. A planner
    // handed `0` would treat the field as absent and silently plan nothing.
    const unmeasured = plan.coverage.find((entry) => entry.subject === "never_measured")
    assert.equal(unmeasured, undefined, "a field the rule does not name is not a coverage reading at all")

    const environment = plan.coverage.find((entry) => entry.subject === "environment")
    assert.notEqual(environment?.assumedCoverage, 0, "absence of a measurement is not a measurement of zero")
  })

  it("does not mint a GuardedSearch, choose a provider, or execute anything", () => {
    const source = readFileSync("src/threat-hunting/detection/backtest-query-adapter.ts", "utf8")
    const code = source.replace(/\/\*\*[\s\S]*?\*\//g, "").replace(/^\s*\/\/.*$/gm, "")
    assert.ok(
      !/\bguardedSearch\s*\(/.test(code),
      "only HuntOrchestrator.execute may mint a GuardedSearch",
    )
    assert.ok(
      !/\b(runAggregateSearch|runEvidenceSearch|discoverIndexes|discoverSourcetypes)\b/.test(code),
      "the adapter must not reach a provider",
    )
    assert.ok(
      !/\bSplunkProvider\b|\bSplunkMCP\b/.test(code),
      "the adapter must not hold a provider or a transport",
    )
  })
})

// ── fixtures ────────────────────────────────────────────────────────────────

/** The three modules that make up the Phase C boundary. */
const COMPILER_MODULES = [
  "src/threat-hunting/detection/detection-compiler.ts",
  "src/threat-hunting/detection/detection-query-plan.ts",
  "src/threat-hunting/detection/backtest-query-adapter.ts",
] as const

/**
 * Strip block and line comments.
 *
 * Necessary because these modules DOCUMENT what they refuse — the compiler's
 * header names every forbidden dependency, on purpose. A scan that could not
 * tell prose from code would fail on the explanation of why the rule exists.
 */
function stripComments(source: string): string {
  return source.replace(/\/\*[\s\S]*?\*\//g, "").replace(/^\s*\/\/.*$/gm, "")
}

/**
 * Adapt a plan, or `undefined` when the adapter refused.
 *
 * The refusal is a value, not a throw: a plan that cannot be expressed is an
 * ordinary outcome a test should be able to assert with one line. Flattening it
 * here means a test that expects success fails on `undefined` rather than
 * catching an exception, which reads as what it is.
 */
function backtestQueryAdapter(
  plan: DetectionQueryPlan,
  ir: ReturnType<typeof parseDetection>,
  window: BacktestWindow,
) {
  const adapted = rawBacktestQueryAdapter.apply(ir, plan, window)
  return "candidate" in adapted ? adapted : undefined
}

function detectionSources(): string {
  return readdirSync("src/threat-hunting/detection", { withFileTypes: true })
    .filter((entry) => entry.isFile() && entry.name.endsWith(".ts"))
    .map((entry) => readFileSync(join("src/threat-hunting/detection", entry.name), "utf8"))
    .join("\n")
}

function irCommandClassification(
  ir: { commands: readonly { name: string; classification: string }[] },
  name: string,
): string | undefined {
  return ir.commands.find((command) => command.name === name)?.classification
}

async function realProposal() {
  const { candidate } = await realHunt()
  const ir = parseDetection(candidate)
  const validation = admitted(new DetectionValidator().validate(ir, context(), JUSTIFIED))
  return buildProposal({
    candidate,
    ir,
    validation,
    // Rebounded to THIS candidate. `SAMPLE_BACKTEST` names a synthetic candidate
    // because the other tests in this file drive it directly; a proposal must
    // carry a backtest about the rule it proposes, and Phase D made that a
    // checked property rather than an assumption.
    backtest: { ...SAMPLE_BACKTEST, candidateId: candidate.id },
    falsePositives: SAMPLE_FP,
    cost: SAMPLE_COST,
    existingDetection: candidate.existingDetection,
    overlapAtProposal: candidate.existingDetection,
    openQuestions: [],
  })
}

/**
 * The generating intervals, derived from the candidate's own build timestamp.
 *
 * The window constructor is what derives these in production — this fixture
 * exists so the tests can express an overlap deliberately. The invariant under
 * test is that the window is checked against them, not that a caller is trusted
 * to describe them honestly.
 */
function generatingIntervals(
  candidate: DetectionCandidate,
): readonly { earliest: string; latest: string }[] {
  return [{ earliest: shift(candidate.timestamp, -7 * 24 * 60 * 60), latest: candidate.timestamp }]
}

function shift(iso: string, deltaSeconds: number): string {
  return new Date(new Date(iso).getTime() + deltaSeconds * 1000).toISOString()
}

/** The intent a guard evaluation needs, derived from the string under test. */
function intentFor(spl: string) {
  const index = /index=([^\s|]+)/.exec(spl)?.[1] ?? "endpoint"
  const lookback = /earliest=-(\d+)([smhd])/.exec(spl)
  const unit = { s: 1, m: 60, h: 3600, d: 86400 } as const
  return {
    id: "intent-det-01",
    hypothesisId: "hypothesis-h",
    purpose: "det-01 grammar comparison",
    concept: "process creation",
    stage: "AGGREGATION" as const,
    indexes: [index],
    sourcetypes: ["acme:process"],
    timeRangeSeconds: lookback ? Number(lookback[1]) * unit[lookback[2] as "s" | "m" | "h" | "d"] : 604800,
    groupBy: ["host_name"],
    requiredFields: ["host_name"],
    provenance: { source: "derived" as const, sourceId: "test", confidence: 0.7 },
  }
}

/** A candidate carrying an arbitrary rule body, for grammar cases. */
function syntheticCandidate(spl: string): DetectionCandidate {
  return {
    id: "detection-synthetic",
    hypothesisId: "hypothesis-h",
    name: "synthetic",
    description: "synthetic",
    behaviorCovered: ["process execution"],
    spl,
    huntVersusDetection: {
      huntSpl: "search index=endpoint | stats count by host_name",
      whyNotIdentical: "the rule evaluates per event rather than aggregating for a human to read",
      additionsForProduction: ["per-event evaluation"],
    },
    requiredTelemetry: ["process creation"],
    knownFalsePositives: ["administrative scripts"],
    assumptions: ["fields are present"],
    validationPlan: {
      steps: ["run it"],
      successCriteria: ["every firing is attributable"],
      proposedLookbackSeconds: 604800,
    },
    evidenceReferences: ["ev-1"],
    existingDetection: {
      relationship: "gap",
      considered: [],
      recommendation: "No existing detection covers this behaviour.",
    },
    snapshotId: "snap-1",
    status: "candidate",
    provenance: { source: "derived", sourceId: "test", confidence: 0.7 },
    timestamp: "2026-09-01T00:00:00.000Z",
  }
}

const SAMPLE_BACKTEST = {
  candidateId: "detection-synthetic",
  window: {
    earliest: "2025-01-01T00:00:00.000Z",
    latest: "2025-02-01T00:00:00.000Z",
    disjointnessProven: true as const,
  },
  firings: 12,
  samples: [],
  entityFirings: [],
  coverage: [{ field: "process_command_line", available: true, detail: "96% coverage" }],
  warnings: [],
  evaluable: true as const,
}

const SAMPLE_FP = { findings: [], unattributed: 0, predicted: ["administrative scripts"], observed: [] }

/**
 * A cost estimate for an estate that could not be measured.
 *
 * `unreliable: true` with no figures is the HONEST shape for that: the provider
 * never answered, so the cost is unknown. It used to read `unreliable: false`,
 * which claimed a reliable cost that was never obtained — the fixture itself was
 * the "unknown cost read as zero cost" mistake Phase D exists to refuse.
 */
const SAMPLE_COST = { measured: [], unreliable: true }
