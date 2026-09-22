/**
 * The built-in tool set (design/TOOLS.md §7).
 *
 * Six tools at MVP. `GitStatus` / `GitDiff` are listed as optional in the design
 * and are NOT implemented here — a shell-out to git already covers them, and
 * adding unused descriptors would be placeholder architecture.
 */

import type { RegisteredTool } from "../types/tools.ts"
import { bashRegisteredTool } from "./bash.ts"
import { editRegisteredTool } from "./edit.ts"
import { globRegisteredTool } from "./glob.ts"
import { grepRegisteredTool } from "./grep.ts"
import { readRegisteredTool } from "./read.ts"
import { writeRegisteredTool } from "./write.ts"

export function builtinTools(): RegisteredTool[] {
  return [
    readRegisteredTool,
    writeRegisteredTool,
    editRegisteredTool,
    globRegisteredTool,
    grepRegisteredTool,
    bashRegisteredTool,
  ]
}

export {
  bashRegisteredTool,
  editRegisteredTool,
  globRegisteredTool,
  grepRegisteredTool,
  readRegisteredTool,
  writeRegisteredTool,
}
