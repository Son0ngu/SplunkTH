# P2-01 · Principals, roles and capabilities

| Depends on | Size | Risk |
|---|---|---|
| nothing | S | low |

## Outcome

The platform can say who is acting and what that principal may do. Roles are
lists of capabilities; one pure function answers "may this principal use this
capability". Nothing is enforced yet: card P2-03 puts the check in front of
every route.

## Read first

- `docs/spec/GLOSSARY.md`: principal, capability
- `docs/HUONG-PHAT-TRIEN.md` section 4.4.2 (the role table; Vietnamese)
- `src/types/permission.ts`: `PermissionDecision`

## Files

| Action | File |
|---|---|
| create | `src/access/principal.ts` |
| create | `src/access/roles.ts` |
| create | `tests/access-roles.test.ts` |

## Contract

```ts
// src/access/roles.ts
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

export declare const CAPABILITIES: readonly Capability[]
export declare const ROLES: readonly Role[]
export declare const ROLE_CAPABILITIES: Readonly<Record<Role, readonly Capability[]>>
export declare function parseRole(value: string): Role | undefined
export declare function parseCapability(value: string): Capability | undefined

// src/access/principal.ts
export interface Principal {
  readonly id: string
  readonly kind: "user" | "service" | "agent"
  readonly displayName: string
  readonly roles: readonly Role[]
  /** For an agent: the id of the user it acts for. */
  readonly onBehalfOf?: string
}
/** The single operator of a deployment without authentication. Holds every role. */
export declare const LOCAL_OPERATOR: Principal
export declare function capabilitiesOf(principal: Principal): readonly Capability[]
export declare function authorize(principal: Principal, capability: Capability, resource: string): PermissionDecision
```

## Rules

1. `CAPABILITIES` and `ROLES` list every member of their type, in the order of
   the type above.
2. The role table. A role holds exactly the capabilities marked for it:

   | Capability | viewer | analyst-t1 | analyst-t2 | hunter | intel-analyst | soc-manager | admin | auditor |
   |---|---|---|---|---|---|---|---|---|
   | `hunt.read` | x | x | x | x | x | x | | x |
   | `hunt.start` | | x | x | x | x | x | | |
   | `hunt.approve-plan` | | | x | x | | x | | |
   | `evidence.approve` | | | x | x | | x | | |
   | `detection.review` | | | | | | x | | |
   | `program.record` | | | x | x | | x | | |
   | `data.read` | x | x | x | x | x | x | | |
   | `data.unmask` | | x | x | x | | x | | |
   | `case.read` | x | x | x | x | | x | | x |
   | `case.dispose` | | x | x | | | x | | |
   | `case.escalate` | | x | x | | | x | | |
   | `response.propose` | | | x | | | x | | |
   | `response.approve` | | | | | | x | | |
   | `intel.read` | x | x | x | x | x | x | | x |
   | `intel.manage` | | | | | x | x | | |
   | `lab.approve` | | | | | | x | | |
   | `asset.manage` | | | | | x | x | | |
   | `finding.triage` | | | x | | x | x | | |
   | `soc.manage` | | | | | | x | | |
   | `admin.platform` | | | | | | | x | |
   | `audit.read` | | | | | | x | | x |
   | `chat.link` | | x | x | x | x | x | | |

3. `admin` administers the platform and sees no data: it holds
   `admin.platform` and nothing else.
4. What the three data levels mean, for every card that filters output:

   | Principal holds | May receive |
   |---|---|
   | neither `data.read` nor `data.unmask` | label `C1`: ids, states, counts |
   | `data.read` | label `C2`: structure and summaries with aliases |
   | `data.unmask` | label `C3`: entity values and raw events |

5. `LOCAL_OPERATOR` is `{ id: "local-soc", kind: "user", displayName: "Local operator", roles: ROLES }`.
6. `capabilitiesOf` returns the union of the capabilities of the principal's
   roles, without duplicates, in `CAPABILITIES` order.
7. `authorize` returns `{ kind: "allow", reason }` when the capability is in
   `capabilitiesOf(principal)`, else `{ kind: "deny", reason }`. It never
   returns `ask`. The reason names the principal id, the capability and the
   resource: `local-soc may hunt.start on hunt:new (role analyst-t1)` or
   `u-17 lacks hunt.start for hunt:new`. The role named in an allow reason is
   the first role in `ROLES` order that grants the capability.
8. An agent acts within the rights of its user: for a principal of kind
   `agent`, the caller passes the user's roles in `roles`. `authorize` treats
   every kind alike.
9. `parseRole` and `parseCapability` return the member for an exact,
   case-sensitive match and `undefined` otherwise.
10. Both modules are pure: no I/O, no clock.

## Tests

`tests/access-roles.test.ts`

| Test | Expect |
|---|---|
| lists every capability once | `CAPABILITIES.length === 22`, no duplicates |
| every role maps only to known capabilities | each entry of `ROLE_CAPABILITIES` is a subset of `CAPABILITIES` |
| matches the role table | for each role, the sorted capability list deep-equals the list written out in the test from the table |
| the admin role sees no data | `ROLE_CAPABILITIES.admin` deep-equals `["admin.platform"]` |
| only the SOC manager reviews detections and approves responses | exactly one role holds `detection.review`; exactly one holds `response.approve` |
| the local operator holds every capability | `capabilitiesOf(LOCAL_OPERATOR)` deep-equals `CAPABILITIES` |
| unions the capabilities of several roles | roles `viewer` and `intel-analyst` → contains `case.read` and `intel.manage`, no duplicates |
| allows with a reason that names the role | `kind: "allow"`, reason matches `/role analyst-t1/` |
| denies with a reason that names the capability | `kind: "deny"`, reason matches `/lacks evidence\.approve/` |
| a principal without roles is denied everything | every capability → `deny` |
| parses exact names only | `parseRole("hunter")` → `"hunter"`; `"Hunter"` and `"root"` → `undefined` |

## Done when

- Every test in the table exists and passes.
- `npm run typecheck` prints nothing and `npm test` has no failure.

Later change: `lab.approve` (22nd capability, SOC manager only) approves a
lab kit for download (`POST /api/observables/:id/labs/:labId/approve`). The
person who asked for a kit cannot approve it unless
`SPLUNKTH_LAB_SELF_APPROVE=on`. `ensureBuiltIns` writes it into an existing
database's built-in role at start.
