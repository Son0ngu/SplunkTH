/**
 * `npm run frontend` — start the local REST API and static UI.
 *
 * Loopback only. The page receives a per-run token through its meta tag; the
 * API refuses every request without it. No credential is exposed to the
 * browser, and there is no publish/deploy route.
 */

import { resolve } from "node:path"

import { startFrontendServer } from "../src/cli/frontend-server.ts"

const projectRoot = resolve(process.cwd())
const running = await startFrontendServer({
  projectRoot,
  env: process.env,
  ...(process.env["SPLUNKTH_UI_TOKEN"] === undefined
    ? {}
    : { token: process.env["SPLUNKTH_UI_TOKEN"] }),
  ...(process.env["SPLUNKTH_UI_PORT"] === undefined
    ? {}
    : { port: Number(process.env["SPLUNKTH_UI_PORT"]) }),
})

process.stdout.write(`SplunkTH UI: ${running.url}\n`)
process.stdout.write(
  `evidence: ${process.env["SPLUNK_MCP_ENDPOINT"]?.trim() ? "live MCP configured (health is checked in the UI)" : "unavailable — set SPLUNK_MCP_ENDPOINT"}\n`,
)
process.stdout.write(
  `cross-hunt graph: ${running.crossHunt === "off" ? "off — set SPLUNKTH_DATABASE_URL" : running.crossHunt === "ready" ? "ready (PostgreSQL)" : `unavailable — ${running.crossHunt}; retried when the graph is opened`}\n`,
)
process.stdout.write(
  process.env["SPLUNKTH_AUTH"]?.trim() === "local"
    ? "console auth: local users, revocable sessions and role policy enabled.\n"
    : "console auth: single-operator development mode; set SPLUNKTH_AUTH=local for sign-in.\n",
)
process.stdout.write("The page also carries a per-run request token; the API refuses requests without it.\n")

const shutdown = async (): Promise<void> => {
  await running.close()
  process.exit(0)
}
process.on("SIGINT", () => void shutdown())
process.on("SIGTERM", () => void shutdown())
