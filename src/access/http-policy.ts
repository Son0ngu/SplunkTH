/** The capability required by every existing browser API route. */

import type { Capability } from "./roles.ts"

export interface HttpPolicy {
  readonly capability?: Capability
  readonly resource: string
}

export function policyFor(method: string, path: string): HttpPolicy | undefined {
  if (method === "GET" && (path === "/api/status" || path === "/api/me" || path === "/api/auth/session")) return { resource: "runtime" }
  if (method === "POST" && (path === "/api/auth/login" || path === "/api/auth/logout" || path === "/api/auth/password")) return { resource: "session" }
  // Accounts and roles: who may do what.
  if (/^\/api\/admin\/(?:users|roles)(?:\/[^/]+(?:\/delete)?)?$/.test(path)) return { capability: "admin.platform", resource: "access" }
  if (method === "GET" && (path === "/api/observables" || /^\/api\/observables\/[^/]+$/.test(path))) return { capability: "intel.read", resource: "observables" }
  // A lab kit: its list and metadata are for readers; its files only for those who manage intel, and a download only once approved.
  if (method === "GET" && /^\/api\/observables\/[^/]+\/labs(?:\/[^/]+)?$/.test(path)) return { capability: "intel.read", resource: path.slice(5) }
  if (method === "GET" && /^\/api\/observables\/[^/]+\/labs\/[^/]+\/(?:source|files\/[^/]+)$/.test(path)) return { capability: "intel.manage", resource: path.slice(5) }
  if (method === "POST" && /^\/api\/observables\/[^/]+\/labs$/.test(path)) return { capability: "intel.manage", resource: path.slice(5) }
  if (method === "POST" && /^\/api\/observables\/[^/]+\/labs\/[^/]+\/(?:approve|reject)$/.test(path)) return { capability: "lab.approve", resource: path.slice(5) }
  if (method === "POST" && /^\/api\/observables\/[^/]+\/hunt$/.test(path)) return { capability: "hunt.start", resource: path.slice(5) }
  // A lab check runs searches, as a routine check does.
  if (method === "POST" && /^\/api\/observables\/[^/]+\/runs\/[^/]+\/check$/.test(path)) return { capability: "hunt.start", resource: path.slice(5) }
  // A lab run is a person's replay of a set: created before it is made, reported after.
  if (method === "POST" && (path === "/api/observables" || /^\/api\/observables\/[^/]+\/(?:approve|reject|runs|runs\/[^/]+)$/.test(path))) return { capability: "intel.manage", resource: path.slice(5) }
  if (method === "GET" && (path === "/api/vocabulary" || path === "/api/vocabulary/needs")) return { capability: "hunt.read", resource: "vocabulary" }
  if (method === "POST" && /^\/api\/vocabulary\/[^/]+\/(?:approve|reject)$/.test(path)) return { capability: "soc.manage", resource: path.slice(5) }
  if (method === "GET" && path === "/api/known-benign") return { capability: "hunt.read", resource: "known-benign" }
  if (method === "POST" && /^\/api\/known-benign\/[^/]+\/(?:approve|revoke)$/.test(path)) return { capability: "soc.manage", resource: path.slice(5) }
  // Whitelist rules: anyone who hunts may propose one; only a SOC manager puts it in force or takes it out.
  if (method === "GET" && path === "/api/whitelist") return { capability: "hunt.read", resource: "whitelist" }
  if (method === "POST" && path === "/api/whitelist") return { capability: "hunt.start", resource: "whitelist" }
  if (method === "POST" && /^\/api\/whitelist\/[^/]+\/(?:approve|revoke)$/.test(path)) return { capability: "soc.manage", resource: path.slice(5) }
  if (method === "GET" && path === "/api/data/all") return { capability: "data.read", resource: "estate" }
  if (method === "GET" && path === "/api/data/collect") return { capability: "data.unmask", resource: "estate" }
  if (method === "GET" && path === "/api/program") return { capability: "hunt.read", resource: "program" }
  if (method === "POST" && path === "/api/program/record") return { capability: "program.record", resource: "program" }
  if (method === "GET" && path === "/api/proposals") return { capability: "hunt.read", resource: "proposals" }
  if (method === "GET" && path === "/api/proposal") return { capability: "data.unmask", resource: "proposal" }
  if (method === "POST" && path === "/api/reviews") return { capability: "detection.review", resource: "proposal" }
  if (method === "POST" && path === "/api/baselines") return { capability: "hunt.start", resource: "baseline" }
  if (method === "POST" && path === "/api/hunts") return { capability: "hunt.start", resource: "hunt:new" }
  if (method === "POST" && path === "/api/hunts/stop") return { capability: "hunt.start", resource: "hunts" }
  // Deleting a hunt destroys its record: a manager's decision.
  if (method === "POST" && path === "/api/hunts/delete") return { capability: "soc.manage", resource: "hunts" }
  if (method === "GET" && path === "/api/hunts") return { capability: "hunt.read", resource: "hunts" }
  if (method === "GET" && path === "/api/graph") return { capability: "data.unmask", resource: "hunts" }
  if (method === "GET" && path === "/api/approvals") return { capability: "data.unmask", resource: "approvals" }
  if (/^\/api\/approvals\/[^/]+\/decision$/.test(path) && method === "POST") return { capability: "evidence.approve", resource: path.slice(5) }
  if (/^\/api\/approvals\/[^/]+$/.test(path) && method === "GET") return { capability: "data.unmask", resource: path.slice(5) }
  if (/^\/api\/hunts\/[^/]+\/(?:events|graph|graph\/related|export|ledger)$/.test(path) && method === "GET") return { capability: "data.unmask", resource: path.slice(5) }
  if (/^\/api\/hunts\/[^/]+\/finding$/.test(path) && method === "POST") return { capability: "detection.review", resource: path.slice(5) }
  if (/^\/api\/hunts\/[^/]+\/program$/.test(path) && method === "POST") return { capability: "program.record", resource: path.slice(5) }
  if (/^\/api\/hunts\/[^/]+\/mode$/.test(path) && method === "POST") return { capability: "evidence.approve", resource: path.slice(5) }
  if (/^\/api\/hunts\/[^/]+\/(?:cancel|context|replan|routine|investigate)$/.test(path) && method === "POST") return { capability: "hunt.start", resource: path.slice(5) }
  if (/^\/api\/hunts\/[^/]+$/.test(path) && method === "GET") return { capability: "hunt.read", resource: path.slice(5) }
  return undefined
}
