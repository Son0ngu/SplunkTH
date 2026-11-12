/** The closed role and capability vocabulary used by browser and API policy. */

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
  "soc-manager": ["hunt.read", "hunt.start", "hunt.approve-plan", "evidence.approve", "detection.review", "program.record", "data.read", "data.unmask", "case.read", "case.dispose", "case.escalate", "response.propose", "response.approve", "intel.read", "intel.manage", "asset.manage", "finding.triage", "soc.manage", "audit.read", "chat.link"],
  admin: ["admin.platform"],
  auditor: ["hunt.read", "case.read", "intel.read", "audit.read"],
}

export function parseRole(value: string): Role | undefined {
  return ROLES.find((role) => role === value)
}

export function parseCapability(value: string): Capability | undefined {
  return CAPABILITIES.find((capability) => capability === value)
}
