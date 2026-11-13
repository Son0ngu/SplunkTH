/**
 * Makes a lab kit in the background: research, the model's assessment, the
 * gate, then the stored outcome. The request that asks for a kit gets the
 * `generating` row at once and polls it. Nothing here runs a PoC, a container
 * or a kit, or spawns a process: it fetches records (when lookup is on), asks
 * a model, and writes rows.
 */

import type { BriefModel } from "../planning/brief-reader.ts"
import { maskBrief } from "../planning/brief-mask.ts"
import type { Observable } from "../planning/exploit-observables.ts"
import { assessLab, type LabTarget } from "../planning/poc-lab.ts"
import { maskDossier, readLab } from "../planning/poc-lab-reader.ts"
import { researchCve } from "../planning/poc-research.ts"
import { redactSecrets } from "../../util/redact.ts"
import type { PocLab, PostgresPocLabStore } from "./poc-lab-store.ts"

export interface LabGenerationOptions {
  readonly store: PostgresPocLabStore
  readonly model: BriefModel
  readonly lookup: boolean
  readonly fetchImpl: typeof fetch
  readonly now: () => Date
  readonly githubToken?: string
  readonly nvdKey?: string
}

export interface LabRequest {
  readonly setId: string
  readonly cveId: string
  readonly target?: LabTarget
  /** Text the analyst adds for this kit, beside the set's own source. */
  readonly sources: readonly string[]
  readonly by: string
  /** What the approved set holds: its masked source, summary and kept values. */
  readonly set: { readonly sourceText: string; readonly summary: string; readonly observables: readonly Observable[] }
}

export class LabGenerationService {
  readonly #options: LabGenerationOptions
  readonly #running = new Map<string, { readonly controller: AbortController; readonly promise: Promise<void> }>()
  /** Requests between their check and their `generating` row, so a second one does not take the first for a leftover. */
  #starting = 0

  constructor(options: LabGenerationOptions) {
    this.#options = options
  }

  /** Begins a generation and returns its `generating` row; the rest happens after the answer. */
  async start(request: LabRequest): Promise<PocLab> {
    // One process makes kits: with nothing running here, a row still `generating` was left by a process that
    // ended (or by a start while the database was down) and would block its CVE for ever.
    const idle = this.#running.size === 0 && this.#starting === 0
    this.#starting += 1
    let lab: PocLab
    try {
      if (idle) await this.#options.store.failInterrupted()
      lab = await this.#options.store.begin(request.setId, {
        cveId: request.cveId,
        ...(request.target === undefined ? {} : { target: request.target }),
        model: this.#options.model.name,
        by: request.by,
      })
    } finally {
      this.#starting -= 1
    }
    const controller = new AbortController()
    const promise = this.#generate(lab, request, controller.signal)
      .catch(async (error: unknown) => {
        if (controller.signal.aborted) return
        await this.#options.store.fail(request.setId, lab.id, `generation failed: ${redactSecrets(error instanceof Error ? error.message : String(error)).slice(0, 300)}`).catch(() => undefined)
      })
      .finally(() => this.#running.delete(lab.id))
    this.#running.set(lab.id, { controller, promise })
    return lab
  }

  async #generate(lab: PocLab, request: LabRequest, signal: AbortSignal): Promise<void> {
    const options = this.#options
    const dossier = maskDossier(
      await researchCve({
        cveId: request.cveId,
        lookup: options.lookup,
        analystSources: [
          { sourceId: "advisory", text: request.set.sourceText },
          ...request.sources.map((text, index) => ({ sourceId: `analyst-${index + 1}`, text: maskBrief(text).text })),
        ],
        fetchImpl: options.fetchImpl,
        now: options.now,
        signal,
        ...(options.githubToken === undefined ? {} : { githubToken: options.githubToken }),
        ...(options.nvdKey === undefined ? {} : { nvdKey: options.nvdKey }),
      }),
    )
    const reading = await readLab({
      model: options.model,
      cveId: request.cveId,
      dossier,
      ...(request.target === undefined ? {} : { target: request.target }),
      summary: request.set.summary,
      observables: request.set.observables,
      signal,
    })
    if (!reading.ok) {
      await options.store.fail(request.setId, lab.id, reading.reason, dossier)
      return
    }
    const outcome = assessLab({
      answer: reading.answer,
      dossier,
      ...(request.target === undefined ? {} : { target: request.target }),
      cveId: request.cveId,
      labId: lab.id,
      observables: request.set.observables,
    })
    await options.store.finish(request.setId, lab.id, {
      state: outcome.state,
      mode: outcome.mode,
      title: outcome.title,
      reason: outcome.reason,
      research: dossier,
      assessment: outcome.assessment,
      safety: outcome.safety,
      pocSource: JSON.stringify(reading.answer, null, 2),
      files: outcome.files,
    })
  }

  /** Resolves once every generation started has ended. */
  async settled(): Promise<void> {
    await Promise.allSettled([...this.#running.values()].map((entry) => entry.promise))
  }

  /** Stops every generation; their rows stay `generating` until the next start marks them failed. */
  async close(): Promise<void> {
    for (const entry of this.#running.values()) entry.controller.abort()
    await this.settled()
  }
}
