/**
 * The threat-hunting tool surface, composed for the CLI.
 *
 * WHY THIS FILE EXISTS
 *
 * Until now `createThreatHuntingTools` was called **only from tests**. The eight
 * tools were dead code in `src/`, and everything they were supposed to enforce
 * was therefore latent — which is exactly the condition that let two separate
 * defects sit in the tree looking correct:
 *
 *   - GUARD-01: three tools built a `GuardedSearch` with the literal `"ALLOW"`
 *     without ever calling `QueryGuard.evaluate`, while the file's own comments
 *     asserted the opposite.
 *   - The §18 permission mapping: `evidence -> ASK` was declared in prose and
 *     enforced by no rule, so `run_evidence_search` and `run_hunt` were ALLOWED
 *     under all five profiles — `plan` and `deny-prompts` included. Fixed in
 *     `src/types/permission.ts` (`requiresApproval`) and pinned by
 *     `tests/splunk-operation-approval.test.ts`.
 *
 * Both were latent *because* nothing registered the tools. Registering them is
 * what turns "latent" into "live", so this file is the point at which both fixes
 * start doing work.
 *
 * WHAT IT COMPOSES, AND WHY THE FAKES
 *
 * The providers are `FakeKnowledgeProvider` and `FakeSplunkProvider` — the same
 * synthetic estate the test suite uses. That is the honest state rather than a
 * placeholder: the live Splunk path is LIVE-01/LIVE-02, which has never run and
 * is deliberately out of scope here. A CLI that reached a real Splunk would be
 * claiming an integration this repository has not built, so it does not.
 *
 * `QueryGuard` is the REAL one, not a stub, and it is not passed in — the tool
 * module constructs its own default when `deps.guard` is absent. The guard is
 * the control that must hold on this path, and a fake here would make the
 * wiring prove nothing.
 */

import type { RegisteredTool } from "../types/tools.ts"
import type { KnowledgeProvider } from "../threat-hunting/knowledge/knowledge-provider.ts"
import type { SplunkProvider } from "../threat-hunting/splunk/splunk-provider.ts"
import { estateWindowField } from "../threat-hunting/planning/search-window.ts"
import type {
  FieldProfile,
  SplunkEnvironmentProfile,
} from "../threat-hunting/types/telemetry.ts"
import { FakeKnowledgeProvider } from "../threat-hunting/knowledge/fake-knowledge-provider.ts"
import { FakeSplunkProvider } from "../threat-hunting/splunk/fake-splunk-provider.ts"
import { SYNTHETIC_NOW } from "../threat-hunting/splunk/synthetic-environment.ts"
import { createThreatHuntingTools } from "../threat-hunting/tools/register-threat-hunting-tools.ts"

export interface HuntToolSurface {
  tools: RegisteredTool[]
  knowledge: KnowledgeProvider
  splunk: SplunkProvider
  environment: SplunkEnvironmentProfile
}

/**
 * Build the surface over the synthetic estate.
 *
 * `async` because the environment profile is built by ASKING the providers, not
 * by reading a fixture. A profile assembled from `synthetic-environment.ts`
 * directly would agree with the fakes by construction and would stop testing
 * anything the moment a provider changed; going through `discoverIndexes` /
 * `discoverSourcetypes` / `profileFields` is the same path a real caller takes.
 */
export async function createHuntToolSurface(): Promise<HuntToolSurface> {
  const knowledge = new FakeKnowledgeProvider()
  const splunk = new FakeSplunkProvider()

  const environment = await profileEnvironment(knowledge, splunk)

  return {
    tools: createThreatHuntingTools({ knowledge, splunk, environment }),
    knowledge,
    splunk,
    environment,
  }
}

/**
 * Profile the estate, as `HuntController` does before it plans anything.
 *
 * DELIBERATELY NOT SHARED with `HuntController.#profileEnvironment`. That one
 * carries availability accounting and cancellation semantics this caller has no
 * use for, and its `partial`/`unavailable` verdicts exist to drive a hunt's
 * `insufficient-environment` status — a caller composing a tool surface has
 * nowhere to put them. Extracting a common core would mean either widening this
 * caller with fields it ignores or narrowing that one, and the second is how a
 * hunt silently loses its blindness signal. Three call sites of ~20 lines is
 * the cheaper side of that trade; if a fourth appears, extract then.
 *
 * A failure here is NOT swallowed. The fakes throw only when constructed with
 * `unavailable: true`, so an error at this point is a real wiring fault and
 * should stop the CLI rather than produce a surface that quietly knows nothing.
 */
async function profileEnvironment(
  knowledge: KnowledgeProvider,
  splunk: SplunkProvider,
): Promise<SplunkEnvironmentProfile> {
  const indexes = await splunk.discoverIndexes()
  const sourcetypes = await splunk.discoverSourcetypes()

  const fields: FieldProfile[] = []
  for (const sourcetype of sourcetypes) {
    fields.push(...(await splunk.profileFields(sourcetype.name, sourcetype.index)))
  }

  // Asked through the provider's own lookups rather than read off the fake, so
  // the same code works unchanged against a real knowledge source.
  const dataModels = await knowledge.lookupDataModels()
  const guidelines = await knowledge.lookupSearchGuidelines()

  return {
    indexes,
    sourcetypes,
    fields,
    dataModels,
    // TW-01: the provider's declared domain, so a tool-invoked search resolves
    // its window against this estate's present rather than the wall clock. The
    // offline provider declares the synthetic estate's domain; a provider that
    // declares none leaves the field ABSENT, which means "the present is the
    // wall clock" — a different statement from an empty domain.
    ...estateWindowField(splunk),
    guidelines,
    // Reconciliation is a hunt-time record (§10) and a tool surface has no hunt
    // to attach it to. Empty is the honest value; it is not "no conflicts found".
    disagreements: [],
    lastVerifiedAt: SYNTHETIC_NOW,
  }
}
