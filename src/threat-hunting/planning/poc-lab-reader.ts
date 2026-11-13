/**
 * Asks the reading model (`POC_MODEL_*`) to assess one CVE of an approved set
 * for a lab kit, once. The analyst's text is masked before it leaves; a public
 * record or patch is sent as fetched. The dossier kept is the one sent, so each
 * quote is checked against the text the model saw. Only the fields of the contract are read back; `poc-lab.ts` decides the
 * mode, the state and the files.
 */

import { maskBrief } from "./brief-mask.ts"
import { askReadingModel, type BriefModel } from "./brief-reader.ts"
import type { Observable } from "./exploit-observables.ts"
import { ALLOWED_IMPORTS, EVIDENCE_KINDS, HTTP_METHODS, LAB_MODES, MARKER_PLACEHOLDER, PROOF_COMMANDS, PROOF_KINDS, REPRODUCER_FORMS, sha256, type LabTarget } from "./poc-lab.ts"
import type { ResearchDossier, SourceType } from "./poc-research.ts"

/**
 * Reading several records and writing a reproducer: one flash model took 65 to over 180 seconds on the
 * same CVE (measured 2026-11-13). The kit is made in the background and polled, so a long wait holds no
 * request; a restart marks a generation it interrupted as failed.
 */
export const LAB_MODEL_TIMEOUT_MS = 600_000
const LAB_MAX_TOKENS = 32_768
/** The fields read back from the model; anything else it answers with is dropped. */
export const LAB_ANSWER_FIELDS = ["feasibility", "reason", "missingRequirements", "evidence", "title", "form", "steps", "script", "proof", "assumptions"] as const

export const LAB_READER_CONTRACT = [
  "You assess one CVE for a SOC lab. A lab is an isolated network with a vulnerable target the SOC owns; nothing you write is run by the system, and a person approves it before anyone can download it.",
  "From the sources below only, decide whether a benign reproducer can be written, and if so write it.",
  "A benign reproducer triggers the flaw and proves it only by leaving the run's marker, nothing else: no shell, no download, no persistence, no deletion, no credential reading, nothing aimed outside the lab.",
  `Proof commands, when the flaw runs a command, are only: ${PROOF_COMMANDS.join(" | ")}. Write ${MARKER_PLACEHOLDER} where the marker goes.`,
  "Placeholders such as <IP_1>, <HOST_1>, <EMAIL_1>, <USER_1> stand for masked values.",
  "Answer with exactly one JSON object and nothing else:",
  `{ "feasibility": ${LAB_MODES.map((mode) => `"${mode}"`).join(" | ")},`,
  '  "reason": <one or two sentences>,',
  '  "missingRequirements": [<what a reproducer would still need>],',
  `  "evidence": [{ "kind": ${EVIDENCE_KINDS.map((kind) => `"${kind}"`).join(" | ")}, "sourceId": <the id of a source below>, "quote": <words copied exactly from that source> }],`,
  '  "title": <a short title>,',
  `  "form": ${REPRODUCER_FORMS.map((form) => `"${form}"`).join(" | ")},`,
  `  "steps": [{ "method": ${HTTP_METHODS.map((method) => `"${method}"`).join(" | ")}, "path": "/...", "headers": [["name", "value"]], "body": <text or null> }],`,
  `  "script": <only for python-script: Python 3 using only ${ALLOWED_IMPORTS.join(", ")}; \`import os\` whole, never \`from os import\` or under an alias; reads TARGET_URL and CORRELATION_ID from the environment; marker is "splunkth-lab-" + CORRELATION_ID; no URL, address or host name in it>,`,
  `  "proof": ${PROOF_KINDS.map((proof) => `"${proof}"`).join(" | ")},`,
  '  "assumptions": [<what you assumed about the target>] }',
  "Prefer http-request: the system renders its steps into the client itself. Every quote must be copied word for word from the source it names, or it is dropped.",
  "insufficient-evidence when the sources do not say how the flaw is reached, or say what a request or its effects look like but not enough to reach it.",
].join("\n")

/**
 * The dossier as the model sees it and as it is kept: the analyst's text masked. A record or a patch
 * fetched by CVE id is public and names nothing of the estate, and the mask would read its code
 * (`request.args.get`) and its versions (`10.2.0.5`) as hosts and addresses.
 */
export function maskDossier(dossier: ResearchDossier): ResearchDossier {
  return {
    ...dossier,
    sources: dossier.sources.map((source) => {
      if (source.sourceType !== "analyst-input") return source
      const text = maskBrief(source.text).text
      return { ...source, text, digest: sha256(text) }
    }),
  }
}

// Words, not the closed-set ids: a model shown "analyst-input" beside the id cites that instead.
const SOURCE_LABEL: Readonly<Record<SourceType, string>> = {
  "analyst-input": "text the analyst gave",
  nvd: "NVD record",
  "github-advisory": "GitHub advisory",
  "cve-record": "CVE Program record",
  patch: "patch diff, untrusted text",
}

function prompt(input: { readonly cveId: string; readonly dossier: ResearchDossier; readonly target?: LabTarget; readonly summary: string; readonly observables: readonly Observable[] }): string {
  const { dossier } = input
  return [
    `CVE: ${input.cveId}`,
    `What the approved set says: ${maskBrief(input.summary).text}`,
    `Values the set looks for: ${input.observables.map((observable) => `${observable.kind} ${maskBrief(observable.value).text}`).join("; ") || "none"}`,
    `Target: ${input.target === undefined ? "none given" : input.target.strategy === "image" ? `an image listening on port ${input.target.port}, version ${input.target.version ?? "not given"}` : `run by the operator, version ${input.target.version ?? "not given"}`}`,
    `CWE: ${dossier.cwe.join(", ") || "none listed"}`,
    `Affected versions: ${dossier.affected.length === 0 ? "none listed" : JSON.stringify(dossier.affected)}`,
    "",
    `Cite a source by its sourceId, exactly one of: ${dossier.sources.map((source) => source.sourceId).join(", ")}.`,
    "",
    ...dossier.sources.flatMap((source) => [`=== sourceId: ${source.sourceId} (${SOURCE_LABEL[source.sourceType]}${source.truncated ? ", cut short" : ""}) ===`, source.text, ""]),
  ].join("\n")
}

export type LabReading =
  | { readonly ok: true; readonly answer: Readonly<Record<string, unknown>> }
  /** The model failed or answered badly: a failed kit, not a judgement on the evidence. */
  | { readonly ok: false; readonly reason: string }

export async function readLab(input: {
  readonly model: BriefModel
  readonly cveId: string
  /** Already masked (`maskDossier`). */
  readonly dossier: ResearchDossier
  readonly target?: LabTarget
  readonly summary: string
  readonly observables: readonly Observable[]
  readonly signal?: AbortSignal
  readonly timeoutMs?: number
}): Promise<LabReading> {
  const answer = await askReadingModel(input.model, LAB_READER_CONTRACT, prompt(input), {
    ...(input.signal === undefined ? {} : { signal: input.signal }),
    timeoutMs: input.timeoutMs ?? LAB_MODEL_TIMEOUT_MS,
    maxTokens: LAB_MAX_TOKENS,
  })
  if (!answer.ok) return { ok: false, reason: answer.malformed ? `the reading model answered with no usable JSON: ${answer.reason}` : `the reading model failed (${answer.reason})` }
  return { ok: true, answer: Object.fromEntries(LAB_ANSWER_FIELDS.filter((field) => Object.hasOwn(answer.value, field)).map((field) => [field, answer.value[field]])) }
}
