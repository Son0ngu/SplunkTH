/**
 * `scripts/data-all.ts` — see src/cli/data-collect.ts.
 *
 * Lists every index, every sourcetype in it, and the accelerated data models the
 * knowledge plane documents. Data-model acceleration is a DOCUMENTED claim here,
 * not a live observation, and the output says so — no live probe exists yet
 * (LIVE-02).
 */

import { redactSecrets } from "../src/util/redact.ts"
import { runDataAll } from "../src/cli/data-collect.ts"

const argv = process.argv.slice(2)
if (argv.includes("--help") || argv.includes("-h")) {
  process.stdout.write("usage: node scripts/data-all.ts\n")
  process.exit(0)
}
if (argv.length > 0) {
  process.stderr.write("usage: node scripts/data-all.ts\n")
  process.exit(2)
}

const code = await runDataAll({
  write: (line) => process.stdout.write(`${redactSecrets(line)}\n`),
})
process.exitCode = code
