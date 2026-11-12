/** Identity and pure RBAC decisions. Authentication itself lives at the HTTP edge. */

import type { PermissionDecision } from "../types/permission.ts"
import { CAPABILITIES, ROLE_CAPABILITIES, ROLES, type Capability } from "./roles.ts"

export interface Principal {
  readonly id: string
  readonly kind: "user" | "service" | "agent"
  readonly displayName: string
  readonly roles: readonly string[]
  /**
   * What each of the principal's roles grants, read from the role store.
   * Absent for a principal built in code: its roles are then read as the
   * built-in roles of the same name.
   */
  readonly grants?: Readonly<Record<string, readonly Capability[]>>
  readonly onBehalfOf?: string
}

export const LOCAL_OPERATOR: Principal = {
  id: "local-soc",
  kind: "user",
  displayName: "Local operator",
  roles: ROLES,
}

function grantsOf(principal: Principal, role: string): readonly Capability[] {
  return principal.grants?.[role] ?? (ROLE_CAPABILITIES as Readonly<Record<string, readonly Capability[]>>)[role] ?? []
}

export function capabilitiesOf(principal: Principal): readonly Capability[] {
  const held = new Set(principal.roles.flatMap((role) => grantsOf(principal, role)))
  return CAPABILITIES.filter((capability) => held.has(capability))
}

export function authorize(principal: Principal, capability: Capability, resource: string): PermissionDecision {
  const grantingRole = principal.roles.find((role) => grantsOf(principal, role).includes(capability))
  return grantingRole === undefined
    ? { kind: "deny", reason: `${principal.id} lacks ${capability} for ${resource}` }
    : { kind: "allow", reason: `${principal.id} may ${capability} on ${resource} (role ${grantingRole})` }
}
