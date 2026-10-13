/**
 * review-demo — produce a REAL `DetectionProposal` document, offline.
 *
 * WHY THIS EXISTS
 *
 * DET-01-02 gave §10's human edge a caller (`splunkth --review`), and
 * `readProposalDocument` the channel it reads from. Nothing in the repository
 * produced a document for that channel: every proposal in `tests/` is
 * hand-built or assembled in-process, and a hand-built one proves the reader
 * accepts a shape, not that the pipeline emits one. This script closes that gap
 * the way `tests/` closes its own — by driving the real components and writing
 * down what they actually produced.
 *
 * WHAT IT DRIVES, AND NOTHING ELSE
 *
 *   HuntOrchestrator.run()        the real hunt over the SYNTHETIC estate
 *     -> DetectionCandidate       what the builder emitted, not a fixture
 *   parseDetection()              the IR
 *   DetectionValidator.validate() admissibility, against a stated estate
 *   DetectionCompiler.compile()   the plan the backtest runs under
 *   BacktestEngine.run()          a REAL backtest over a proven-disjoint window
 *   buildProposal()               the artifact a human is shown
 *
 * WHAT IT DOES NOT DO
 *
 * It never calls `recordDecision` or `buildApproved`. A proposal is the last
 * MACHINE artifact; the decision is a person's, and the only route to one is
 * `--review` on an interactive terminal. A script that could record a decision
 * would be the boundary undone by a `npm run` — which is the whole thing
 * DET-01-02 exists to prevent.
 *
 * It also does not pass `plan` to `buildProposal`. See `PLAN IS DELIBERATELY
 * OMITTED` below — that is a decision with a consequence, not an oversight.
 *
 *   node scripts/review-demo.ts [outDir]      # default: scratch/review-demo
 */

import { mkdirSync, writeFileSync } from "node:fs"
import { resolve } from "node:path"

import { HuntOrchestrator, DEFAULT_HUNT_BUDGET } from "../src/threat-hunting/hunt-orchestrator.ts"
import { FakeKnowledgeProvider } from "../src/threat-hunting/knowledge/fake-knowledge-provider.ts"
import { FakeSplunkProvider } from "../src/threat-hunting/splunk/fake-splunk-provider.ts"
import { parseDetection } from "../src/threat-hunting/detection/detection-ir.ts"
import { DetectionCompiler } from "../src/threat-hunting/detection/detection-compiler.ts"
import type { DetectionQueryPlan } from "../src/threat-hunting/detection/detection-query-plan.ts"
import {
  DetectionValidator,
  type DetectionValidationContext,
  type ValidationResult,
} from "../src/threat-hunting/detection/detection-validator.ts"
import { proposeBacktest, type BacktestWindow } from "../src/threat-hunting/detection/backtest-window.ts"
import { BacktestEngine } from "../src/threat-hunting/detection/backtest-engine.ts"
import {
  buildProposal,
  type AdmissibleValidation,
  type EvaluableBacktest,
} from "../src/threat-hunting/detection/detection-proposal.ts"
import { ReconciliationEngine } from "../src/threat-hunting/reconciliation/engine.ts"
import { knowledge } from "../src/threat-hunting/types/provenance.ts"
import type { ThreatInput } from "../src/threat-hunting/types/threat.ts"
import type {
  FieldKnowledge,
  FieldProfile,
  SplunkEnvironmentProfile,
} from "../src/threat-hunting/types/telemetry.ts"

// ── §29: synthetic only. No live Splunk is wired into this path. ────────────

const SCENARIO: ThreatInput = {
  id: "threat-demo-01",
  kind: "threat-intelligence",
  title: "Detect suspicious PowerShell download activity",
  text: [
    "Reported activity: a PowerShell process retrieves a remote payload and executes it.",
    "The command line uses DownloadString or IEX against an external host.",
    "The window is hidden to avoid user interaction.",
  ].join(" "),
}

/** The estate as the guard sees it. */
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

function context(): DetectionValidationContext {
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
  }
}

/**
 * Why this rule has no exclusions — the field the design requires a HUMAN to
 * fill in. Supplying it is what makes the fixture admissible rather than merely
 * tolerated; leaving it out is the `exclusion-absent` failure.
 */
const JUSTIFIED = {
  noExclusionsJustification:
    "The rule narrows to one process name and four literal command-line fragments, and the partially " +
    "overlapping existing detection already names the benign administrative scripts.",
} as const

function admitted(validation: ValidationResult): AdmissibleValidation {
  if (validation.admissible !== true || validation.unavailableReason !== undefined) {
    throw new Error(
      `the demo rule was expected to validate; it did not: ` +
        `${validation.failures.map((failure) => failure.code).join(", ") || validation.unavailableReason}`,
    )
  }
  return {
    admissible: true,
    failures: validation.failures,
    ...(validation.noExclusionsJustification === undefined
      ? {}
      : { noExclusionsJustification: validation.noExclusionsJustification }),
  }
}

// ── the §29 estate, RECONCILED rather than asserted ─────────────────────────

const AT = "2026-09-20T00:00:00.000Z"

function knowledgeField(name: string, of: string): FieldKnowledge {
  return { name, of, type: "string", provenance: knowledge(`SPLUNK-DOCS#field.${of}.${name}`, 0.9, AT) }
}

function liveField(name: string, sourcetype: string, coverage: number): FieldProfile {
  return { name, sourcetype, type: "string", coverage, sampleValues: [], verifiedAt: AT }
}

/**
 * Built through the real `ReconciliationEngine`. A hand-built one would let the
 * compiler pass on a shape nothing in the repository emits.
 */
const RECONCILED_ESTATE = new ReconciliationEngine().reconcile({
  knowledge: {
    indexes: [
      { name: "endpoint", description: "endpoint index", provenance: knowledge("SPLUNK-DOCS#index.endpoint", 0.9, AT) },
    ],
    sourcetypes: [
      {
        name: "acme:process",
        index: "endpoint",
        description: "acme:process",
        provenance: knowledge("SPLUNK-DOCS#sourcetype.acme:process", 0.9, AT),
      },
    ],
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
  snapshotId: "snap-demo-01",
}).environment

// ── the run ─────────────────────────────────────────────────────────────────

function shift(iso: string, deltaSeconds: number): string {
  return new Date(new Date(iso).getTime() + deltaSeconds * 1000).toISOString()
}

/** One week, in seconds. Both windows below are exactly this wide. */
const WEEK_SECONDS = 7 * 24 * 60 * 60

/**
 * The estate's two most recent weeks — the one the rule was written from, and
 * the one immediately before it that it is scored on.
 *
 * TW-01: BOTH come off the ESTATE's clock (`SplunkProvider.estateWindow`), never
 * the wall clock. The synthetic estate's events stop at 2026-09-01 while the
 * machine's clock runs on, so a window anchored to `new Date()` searches a period
 * the estate demonstrably has no data in — the live BOTSv1 defect (2016 data, a
 * 2026 clock) reproduced one level down, and it would report `no-data` for a
 * reason that has nothing to do with the rule.
 *
 * It also has to fit the ceiling. The fixture this replaces asked for 30 days
 * (2026-08-13 → 2026-09-12), which `QueryGuard` now DENIES outright — that is
 * what made this script stop producing a proposal at all. Seven days is exactly
 * the ceiling, and the two windows touch without overlapping, which
 * `proposeBacktest` permits on its half-open `[from, to)` reading.
 */
function holdingOut(domain: { earliest: string; latest: string }): {
  generating: readonly { earliest: string; latest: string }[]
  backtest: { earliest: string; latest: string }
} {
  return {
    generating: [{ earliest: shift(domain.latest, -WEEK_SECONDS), latest: domain.latest }],
    backtest: {
      earliest: shift(domain.latest, -2 * WEEK_SECONDS),
      latest: shift(domain.latest, -WEEK_SECONDS),
    },
  }
}

function planFor(ir: ReturnType<typeof parseDetection>, window: BacktestWindow): DetectionQueryPlan {
  return new DetectionCompiler().compile({
    ir,
    reconciled: RECONCILED_ESTATE,
    window,
    compiledAt: "2026-09-29T00:00:00.000Z",
  })
}

async function main(): Promise<number> {
  const outDir = resolve(process.argv[2] ?? "scratch/review-demo")
  mkdirSync(outDir, { recursive: true })

  // 1. The hunt. A real candidate, from the real builder.
  const splunk = new FakeSplunkProvider()
  const hunt = new HuntOrchestrator({
    knowledge: new FakeKnowledgeProvider(),
    splunk,
    budget: DEFAULT_HUNT_BUDGET,
  })
  const huntResult = await hunt.run(SCENARIO)
  const candidate = huntResult.detection
  if (candidate === undefined) throw new Error("the hunt produced no candidate; nothing to propose")

  // 2. The IR, and its admissibility.
  const ir = parseDetection(candidate)
  const validation = admitted(new DetectionValidator().validate(ir, context(), JUSTIFIED))

  // 3. The window. Disjointness is PROVEN by the constructor, not asserted here:
  //    it throws if the window overlaps the evidence the rule was written from.
  //    The domain it is anchored to comes from the provider, so a fake estate
  //    that moves moves these with it.
  const domain = splunk.estateWindow
  if (domain === undefined) {
    throw new Error(
      "the synthetic estate declares no time domain, so no window can be anchored to it " +
        "(`SplunkProvider.estateWindow` is optional and deliberately has no default)",
    )
  }
  const weeks = holdingOut(domain)
  const window = proposeBacktest(candidate, {
    generating: weeks.generating,
    earliest: weeks.backtest.earliest,
    latest: weeks.backtest.latest,
  })

  // 4. The plan the backtest runs under — and the real backtest.
  const plan = planFor(ir, window)
  const backtest = await new BacktestEngine({
    hunt,
    splunk,
    queryBudget: DEFAULT_HUNT_BUDGET,
    environment: ENVIRONMENT,
  }).run(ir, window, plan)

  // ...and the check that makes it a PROPOSAL input rather than a bare result.
  // `BacktestResult.evaluable` is a plain boolean; `buildProposal` takes the
  // narrowed `EvaluableBacktest`, so this is where the obligation is discharged —
  // and it is discharged with the WINDOW named, because "the run found nothing"
  // and "the run was pointed at a period the estate has no data in" are the two
  // readings a reader has to tell apart, and only the window tells them apart.
  // Before TW-01 this script could not even reach the second case: its backtest
  // window was a thirty-day reach off the wall clock, which the guard now denies.
  if (!backtest.evaluable) {
    throw new Error(
      `the backtest over ${window.earliest} → ${window.latest} did not run, so there is no ` +
        `proposal to review — a rule nobody could test is not a proposal ` +
        `(BacktestResult.evaluable is false)`,
    )
  }
  // TypeScript narrows the PROPERTY `backtest.evaluable` from the guard above but
  // not the OBJECT, so the narrowed value is constructed with the literal the
  // guard just established. Spelled out rather than cast, because a cast here
  // would assert evaluability instead of having checked it.
  const evaluable: EvaluableBacktest = { ...backtest, evaluable: true }

  // 5. The proposal. `plan` is deliberately NOT passed — see the header and
  //    `docs/DET-01-02-REVIEWER-CALL-SITE.md` §5. Carrying it would make the
  //    document un-reviewable, because `readProposalDocument` refuses a plan it
  //    cannot verify. Omitting it costs one thing and buys one thing:
  //
  //      costs   `adequacy` reads `unknown`, so a zero-firing backtest
  //              classifies as `inconclusive` rather than `no-firing` — the
  //              conservative direction, and the only one available without a
  //              verified plan.
  //      buys    the document is reviewable today, through the channel that
  //              exists.
  const proposal = buildProposal({
    candidate,
    ir,
    validation,
    backtest: evaluable,
    // The false-positive analyzer is Phase C; it does not exist. What is stated
    // here is what the candidate itself already names, and `observed` is empty
    // because nothing has observed anything — not because nothing was found.
    falsePositives: {
      findings: [],
      unattributed: 0,
      predicted: [...candidate.knownFalsePositives],
      observed: [],
    },
    // The cost estimator is Phase C too. No measurement was taken, and this is
    // the honest shape for that: `unreliable: true` with no figures, rather than
    // a reliable-looking zero.
    cost: { measured: [], unreliable: true },
    existingDetection: candidate.existingDetection,
    overlapAtProposal: candidate.existingDetection,
    openQuestions: [],
    now: () => "2026-10-11T00:00:00.000Z",
  })

  const documentPath = resolve(outDir, "proposal.json")
  writeFileSync(documentPath, `${JSON.stringify(proposal, null, 2)}\n`, "utf8")

  // 6. A summary an operator can read without opening the JSON.
  const lines = [
    `hunt          verdict ${huntResult.assessment.verdict} — ${splunk.executedSearches.length} guarded search(es) executed`,
    `candidate     ${candidate.id}`,
    `rule          ${ir.sourceSpl}`,
    `window        ${window.earliest} → ${window.latest} (disjointness proven: ${window.disjointnessProven})`,
    `backtest      ${backtest.firings} firing(s), evaluable=${backtest.evaluable}, coverage ${backtest.coverage.length} field(s)`,
    `outcome       ${proposal.outcome.kind} / ${proposal.outcome.adequacy} (${proposal.outcome.reason})`,
    `proposal      ${proposal.id} — status ${proposal.status}`,
    `open questions ${proposal.openQuestions.length}`,
    `written       ${documentPath}`,
  ]
  process.stdout.write(`${lines.join("\n")}\n`)
  return 0
}

process.exitCode = await main()
