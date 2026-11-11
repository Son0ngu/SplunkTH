/**
 * `scripts/data-collect.ts <field> [--index <index>]` — see src/cli/data-collect.ts.
 *
 * A thin entry point so the slash command can run one deterministic command.
 * The provider is chosen by `evidencePlane` exactly as the hunts choose it, and
 * there is no synthetic fallback: with no `SPLUNK_MCP_ENDPOINT` the command
 * refuses, because a data-plane reading is a claim about the running estate.
 */

import { redactSecrets } from "../src/util/redact.ts"
import { runDataCollect } from "../src/cli/data-collect.ts"

const USAGE = "usage: node scripts/data-collect.ts <field> [--index <index>]"

const argv = process.argv.slice(2)
let index: string | undefined
const positional: string[] = []

for (let cursor = 0; cursor < argv.length; cursor += 1) {
  const argument = argv[cursor]!
  if (argument === "--index") {
    index = argv[cursor + 1]
    cursor += 1
    if (index === undefined || index.startsWith("-")) {
      process.stderr.write(`${USAGE}\n--index needs an index name.\n`)
      process.exit(2)
    }
  } else if (argument === "--help" || argument === "-h") {
    process.stdout.write(`${USAGE}\n`)
    process.exit(0)
  } else {
    positional.push(argument)
  }
}

const field = positional[0]
if (field === undefined || positional.length > 1) {
  process.stderr.write(`${USAGE}\n`)
  process.exit(2)
}

const code = await runDataCollect({
  field,
  ...(index === undefined ? {} : { index }),
  write: (line) => process.stdout.write(`${redactSecrets(line)}\n`),
})
process.exitCode = code
