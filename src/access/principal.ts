/** Identity and pure RBAC decisions. Authentication itself lives at the HTTP edge. */

import type { PermissionDecision } from "../types/permission.ts"
import { CAPABILITIES, ROLE_CAPABILITIES, ROLES, type Capability, type Role } from "./roles.ts"

export interface Principal {
  readonly id: string
  readonly kind: "user" | "service" | "agent"
  readonly displayName: string
  readonly roles: readonly Role[]
  readonly onBehalfOf?: string
}

export const LOCAL_OPERATOR: Principal = {
  id: "local-soc",
  kind: "user",
  displayName: "Local operator",
  roles: ROLES,
}

export function capabilitiesOf(principal: Principal): readonly Capability[] {
  const held = new Set(principal.roles.flatMap((role) => ROLE_CAPABILITIES[role]))
  return CAPABILITIES.filter((capability) => held.has(capability))
}

export function authorize(principal: Principal, capability: Capability, resource: string): PermissionDecision {
  const grantingRole = ROLES.find(
    (role) => principal.roles.includes(role) && ROLE_CAPABILITIES[role].includes(capability),
  )
  return grantingRole === undefined
    ? { kind: "deny", reason: `${principal.id} lacks ${capability} for ${resource}` }
    : { kind: "allow", reason: `${principal.id} may ${capability} on ${resource} (role ${grantingRole})` }
}
