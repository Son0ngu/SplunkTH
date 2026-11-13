/**
 * The capability vocabulary, and the built-in roles.
 *
 * Capabilities are a closed set owned by code: each one is checked by a route.
 * Roles are data: the built-in ones below are written to the database at start,
 * and an administrator can add roles that bundle any capabilities.
 */

export type Capability =
  | "hunt.read"
  | "hunt.start"
  | "hunt.approve-plan"
  | "evidence.approve"
  | "detection.review"
  | "program.record"
  | "data.read"
  | "data.unmask"
  | "case.read"
  | "case.dispose"
  | "case.escalate"
  | "response.propose"
  | "response.approve"
  | "intel.read"
  | "intel.manage"
  | "lab.approve"
  | "asset.manage"
  | "finding.triage"
  | "soc.manage"
  | "admin.platform"
  | "audit.read"
  | "chat.link"

export type Role =
  | "viewer"
  | "analyst-t1"
  | "analyst-t2"
  | "hunter"
  | "intel-analyst"
  | "soc-manager"
  | "admin"
  | "auditor"

export const CAPABILITIES: readonly Capability[] = [
  "hunt.read",
  "hunt.start",
  "hunt.approve-plan",
  "evidence.approve",
  "detection.review",
  "program.record",
  "data.read",
  "data.unmask",
  "case.read",
  "case.dispose",
  "case.escalate",
  "response.propose",
  "response.approve",
  "intel.read",
  "intel.manage",
  "lab.approve",
  "asset.manage",
  "finding.triage",
  "soc.manage",
  "admin.platform",
  "audit.read",
  "chat.link",
]

export const ROLES: readonly Role[] = [
  "viewer",
  "analyst-t1",
  "analyst-t2",
  "hunter",
  "intel-analyst",
  "soc-manager",
  "admin",
  "auditor",
]

export const ROLE_CAPABILITIES: Readonly<Record<Role, readonly Capability[]>> = {
  viewer: ["hunt.read", "data.read", "case.read", "intel.read"],
  "analyst-t1": ["hunt.read", "hunt.start", "data.read", "data.unmask", "case.read", "case.dispose", "case.escalate", "intel.read", "chat.link"],
  "analyst-t2": ["hunt.read", "hunt.start", "hunt.approve-plan", "evidence.approve", "program.record", "data.read", "data.unmask", "case.read", "case.dispose", "case.escalate", "response.propose", "intel.read", "finding.triage", "chat.link"],
  hunter: ["hunt.read", "hunt.start", "hunt.approve-plan", "evidence.approve", "program.record", "data.read", "data.unmask", "case.read", "intel.read", "chat.link"],
  "intel-analyst": ["hunt.read", "hunt.start", "data.read", "intel.read", "intel.manage", "asset.manage", "finding.triage", "chat.link"],
  "soc-manager": ["hunt.read", "hunt.start", "hunt.approve-plan", "evidence.approve", "detection.review", "program.record", "data.read", "data.unmask", "case.read", "case.dispose", "case.escalate", "response.propose", "response.approve", "intel.read", "intel.manage", "lab.approve", "asset.manage", "finding.triage", "soc.manage", "audit.read", "chat.link"],
  admin: ["admin.platform"],
  auditor: ["hunt.read", "case.read", "intel.read", "audit.read"],
}

export function parseRole(value: string): Role | undefined {
  return ROLES.find((role) => role === value)
}

export function parseCapability(value: string): Capability | undefined {
  return CAPABILITIES.find((capability) => capability === value)
}

/** What each capability lets a person do, grouped as the console's areas are. */
export const CAPABILITY_INFO: Readonly<Record<Capability, { readonly area: string; readonly label: string }>> = {
  "hunt.read": { area: "Hunting", label: "See hunts, their traces and the program" },
  "hunt.start": { area: "Hunting", label: "Start hunts and baselines, add context, cancel" },
  "hunt.approve-plan": { area: "Hunting", label: "Approve a hunt plan" },
  "evidence.approve": { area: "Hunting", label: "Approve raw-evidence searches and approval modes" },
  "detection.review": { area: "Hunting", label: "Review detection proposals and findings" },
  "program.record": { area: "Hunting", label: "Record hunts in the program" },
  "data.read": { area: "Data", label: "See the estate: indexes and sourcetypes" },
  "data.unmask": { area: "Data", label: "See real values: entities, raw events, exports" },
  "case.read": { area: "Monitoring", label: "See alerts and cases" },
  "case.dispose": { area: "Monitoring", label: "Close or dispose of a case" },
  "case.escalate": { area: "Monitoring", label: "Escalate a case" },
  "response.propose": { area: "Response", label: "Propose a response action" },
  "response.approve": { area: "Response", label: "Approve a response action" },
  "intel.read": { area: "Intelligence", label: "See vulnerabilities, findings and sources" },
  "intel.manage": { area: "Intelligence", label: "Manage intelligence sources and schedules" },
  "lab.approve": { area: "Intelligence", label: "Approve a lab kit for download" },
  "asset.manage": { area: "Intelligence", label: "Manage the asset inventory" },
  "finding.triage": { area: "Intelligence", label: "Triage exposure findings" },
  "soc.manage": { area: "Administration", label: "Manage SOC settings" },
  "admin.platform": { area: "Administration", label: "Manage accounts, roles and permissions" },
  "audit.read": { area: "Administration", label: "Read the audit log" },
  "chat.link": { area: "Administration", label: "Link a chat account" },
}

export const BUILT_IN_ROLE_LABELS: Readonly<Record<Role, string>> = {
  viewer: "Viewer",
  "analyst-t1": "Analyst tier 1",
  "analyst-t2": "Analyst tier 2",
  hunter: "Threat hunter",
  "intel-analyst": "Intelligence analyst",
  "soc-manager": "SOC manager",
  admin: "Platform administrator",
  auditor: "Auditor",
}
