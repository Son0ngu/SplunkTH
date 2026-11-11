/**
 * A real (if small) ledger of what this session has read and written.
 *
 * Tools receive it as the read-only `FileStateView` on `ToolContext`. It is used
 * for the session summary and for tests; it is NOT a permission input.
 */

import type { FileStateView } from "../types/tools.ts"

export class FileState implements FileStateView {
  #read = new Set<string>()
  #written = new Set<string>()

  markRead(path: string): void {
    this.#read.add(path)
  }

  markWritten(path: string): void {
    this.#written.add(path)
  }

  hasRead(path: string): boolean {
    return this.#read.has(path)
  }

  hasWritten(path: string): boolean {
    return this.#written.has(path)
  }

  get readPaths(): readonly string[] {
    return [...this.#read].sort()
  }

  get writtenPaths(): readonly string[] {
    return [...this.#written].sort()
  }
}
