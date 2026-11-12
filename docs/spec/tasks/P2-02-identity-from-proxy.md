# P2-02 · Identity from a trusted proxy

| Depends on | Size | Risk |
|---|---|---|
| P2-01 | M | high |

Review by a person before it is merged: this card decides who a request is.

## Outcome

The server learns who is calling without implementing a login. An
authenticating reverse proxy on the same host signs users in against the
organisation's directory and forwards the user name and groups in headers; this
module turns those headers into a `Principal`. With authentication off, which
is the default, every request is the local operator, as today.

## Read first

- `src/access/principal.ts`, `src/access/roles.ts`
- `src/cli/frontend-server.ts`: `handle`, `tokenMatches` (constant-time comparison)
- `docs/HUONG-PHAT-TRIEN.md` section 4.4.2, last paragraph (why a proxy; Vietnamese)

## Files

| Action | File |
|---|---|
| create | `src/access/identity.ts` |
| modify | `.env.example` |
| create | `tests/access-identity.test.ts` |

## Contract

```ts
// src/access/identity.ts
export type AuthMode = "off" | "proxy"

export interface IdentityConfig {
  readonly mode: AuthMode
  /** Empty in mode "off". */
  readonly proxySecret: string
  readonly userHeader: string
  readonly nameHeader: string
  readonly groupsHeader: string
  /** Directory group → role. */
  readonly roleMap: Readonly<Record<string, Role>>
}

export type IdentityResult =
  | { readonly kind: "principal"; readonly principal: Principal }
  | { readonly kind: "rejected"; readonly reason: string }

export declare const PROXY_SECRET_HEADER: "x-splunkth-proxy-secret"
export declare function identityConfigFromEnv(env: Readonly<Record<string, string | undefined>>): IdentityConfig
export declare function identify(
  headers: Readonly<Record<string, string | string[] | undefined>>,
  config: IdentityConfig,
): IdentityResult
```

## Rules

### Configuration

1. `SPLUNKTH_AUTH` is `off` (also when unset or empty) or `proxy`. Any other
   value throws `SPLUNKTH_AUTH must be off or proxy`.
2. In mode `proxy`, `SPLUNKTH_PROXY_SECRET` is required and has at least 32
   characters; otherwise `identityConfigFromEnv` throws
   `SPLUNKTH_PROXY_SECRET must be set to at least 32 characters when SPLUNKTH_AUTH=proxy`.
3. Header names come from `SPLUNKTH_AUTH_USER_HEADER` (default
   `x-forwarded-user`), `SPLUNKTH_AUTH_NAME_HEADER` (default
   `x-forwarded-preferred-username`) and `SPLUNKTH_AUTH_GROUPS_HEADER` (default
   `x-forwarded-groups`). They are stored lower-case.
4. `SPLUNKTH_ROLE_MAP` is a comma-separated list of `group=role` pairs, for
   example `soc-t1=analyst-t1,soc-t2=analyst-t2,soc-leads=soc-manager`. Spaces
   around names are trimmed. A role that `parseRole` does not know throws
   `SPLUNKTH_ROLE_MAP: unknown role "<role>"`. A pair without `=` throws
   `SPLUNKTH_ROLE_MAP: expected group=role, got "<pair>"`. Unset means an empty
   map.
5. `.env.example` documents the six variables and states the deployment rule:
   the server binds to loopback only, so the proxy runs on the same host, and
   the proxy must **remove** these headers from incoming requests before it
   sets them.

### Identifying a request

6. In mode `off`, `identify` returns `LOCAL_OPERATOR` for every request and
   reads no header.
7. In mode `proxy`, the header `x-splunkth-proxy-secret` must equal the
   configured secret, compared in constant time
   (`timingSafeEqual` over equal-length buffers; a different length is a
   mismatch). A missing or wrong secret is rejected with
   `the request did not come through the authenticating proxy`.
8. The user header must hold one non-empty value of at most 256 characters with
   no control characters. Otherwise the request is rejected with
   `the proxy sent no user identity`.
9. A header given more than once (an array) is rejected with
   `the proxy sent header "<name>" more than once`: a duplicated identity
   header is the mark of a request that bypassed header stripping.
10. The principal is: `id` the user header value, `kind: "user"`,
    `displayName` the name header value when present and non-empty, else the
    id. Roles are the distinct roles the role map gives for the groups in the
    groups header (split on `,`, trimmed), in `ROLES` order. Groups absent from
    the map are ignored.
11. A user whose groups map to no role is still a principal, with `roles: []`.
    They can open the console and see who they are; every capability check
    denies them.
12. `identify` is pure: no I/O, no clock, no logging. The secret never appears
    in a result.

## Tests

`tests/access-identity.test.ts`

| Test | Expect |
|---|---|
| defaults to mode off | `identityConfigFromEnv({}).mode === "off"` |
| refuses an unknown mode | `SPLUNKTH_AUTH=basic` → throws |
| requires a long secret in proxy mode | missing, and 10 characters → throws, message names `SPLUNKTH_PROXY_SECRET` |
| reads the role map | `"a=viewer, b = hunter"` → `{ a: "viewer", b: "hunter" }` |
| refuses an unknown role in the map | throws, message matches `/unknown role "root"/` |
| refuses a malformed pair | `"a"` → throws |
| mode off is the local operator | `identify({}, config)` → `LOCAL_OPERATOR` |
| accepts a request with the secret and a user | principal with the id, the display name and the mapped roles |
| orders and deduplicates roles | groups mapping twice to `viewer` and once to `hunter` → `["viewer", "hunter"]` |
| rejects a missing secret | `kind: "rejected"` |
| rejects a wrong secret of the same length | `kind: "rejected"` |
| rejects a secret of another length | `kind: "rejected"`, no exception |
| rejects a missing user | reason matches `/no user identity/` |
| rejects a duplicated user header | header value is an array → reason matches `/more than once/` |
| rejects a user with a control character | `"a\nb"` → rejected |
| a user without mapped groups has no roles | `roles` is `[]` |
| falls back to the id as display name | no name header → `displayName === id` |
| honours custom header names | `SPLUNKTH_AUTH_USER_HEADER=X-Remote-User` → the principal id comes from `x-remote-user` |
| never returns the secret | `JSON.stringify(result)` does not contain it |

## Done when

- Every test in the table exists and passes.
- `npm run typecheck` prints nothing and `npm test` has no failure.
- `src/access/identity.ts` imports only `node:crypto` and the two access
  modules.
