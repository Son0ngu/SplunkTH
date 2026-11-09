/**
 * Writing a `DetectionProposal` to disk — the ONE place the artifact is written.
 *
 * `buildProposal` is the only constructor of a proposal; this is the only writer,
 * so `scripts/review-demo.ts` and `--hunt-run` emit the same document shape by
 * construction rather than by two `JSON.stringify` calls that happen to agree
 * today. The directory is created if needed, because a caller naming
 * `out/proposal.json` has stated where the document belongs and a missing
 * directory is an implementation detail, not a refusal.
 *
 * WHAT IT DOES NOT DO
 *
 * It does not decide WHAT to write: the value is a `DetectionProposal` the
 * builder already produced, so this function cannot assemble one from parts. It
 * also does not record a decision — a proposal is the last MACHINE artifact, and
 * the only route to an approval is `--review` on an interactive terminal.
 */

import { mkdirSync, writeFileSync } from "node:fs"
import { dirname } from "node:path"

import type { DetectionProposal } from "../threat-hunting/detection/detection-proposal.ts"

/** Write the proposal as pretty-printed JSON, creating its directory. */
export function writeProposalDocument(path: string, proposal: DetectionProposal): void {
  mkdirSync(dirname(path), { recursive: true })
  writeFileSync(path, `${JSON.stringify(proposal, null, 2)}\n`, "utf8")
}
