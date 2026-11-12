# CH-02 · Linking a chat account to a principal

| Depends on | Size | Risk |
|---|---|---|
| P0-06, P2-03, P2-05, CH-01 | M | high |

Review by a person before it is merged: this card decides which chat account
speaks for which user.

## Outcome

A user proves who they are in the console, receives a one-time code, and sends
it to the bot from a private chat. From then on that chat account acts as that
principal, with the roles the principal held when the code was made, for thirty
days. Display names and user names of the chat platform are never trusted. The
store also issues the single-use confirmation codes the gateway needs.

## Read first

- `docs/spec/DATA-MODEL.md`: migration `chat`
- `docs/spec/CONVENTIONS.md`: PostgreSQL
- `docs/spec/API.md`: ChatOps
- `docs/HUONG-PHAT-TRIEN.md` sections 4.5.2 and 4.5.3 (Vietnamese)
- `src/access/principal.ts`, `src/access/audit.ts`
- `src/server/route.ts`

## Files

| Action | File |
|---|---|
| modify | `src/storage/migrations.ts` (append migration `chat`) |
| create | `src/chatops/links.ts` |
| create | `src/server/routes/chat.ts` |
| modify | `src/cli/frontend-server.ts` (register `chatRoutes`) |
| create | `tests/chatops-links.test.ts` |

## Contract

```ts
// src/chatops/links.ts
export interface ChatLink {
  readonly linkId: string
  readonly channel: string
  readonly externalUserId: string
  readonly chatId: string
  readonly principalId: string
  readonly displayName: string
  readonly roles: readonly Role[]
  readonly createdAt: string
  readonly expiresAt: string
  readonly mutedUntil?: string
}

export type RedeemResult =
  | { readonly kind: "linked"; readonly link: ChatLink }
  | { readonly kind: "refused"; readonly reason: "unknown-code" | "expired" | "used" }
  | { readonly kind: "locked"; readonly minutes: number }

export type NonceResult =
  | { readonly kind: "ok"; readonly action: string; readonly payload: unknown }
  | { readonly kind: "refused"; readonly reason: "unknown" | "expired" | "used" | "other-link" }

export declare const LINK_CODE_TTL_SECONDS: 600
export declare const LINK_TTL_DAYS: 30
export declare const NONCE_TTL_SECONDS: 300
export declare const MAX_REDEEM_ATTEMPTS: 5

export declare class ChatLinkStore {
  constructor(store: Store, options?: { readonly now?: () => Date; readonly randomBytes?: (size: number) => Buffer })
  createCode(principal: Principal): Promise<{ readonly code: string; readonly expiresAt: string }>
  redeem(input: { readonly code: string; readonly channel: string; readonly externalUserId: string; readonly chatId: string }): Promise<RedeemResult>
  /** The active link of a chat account: not revoked, not expired. */
  linkFor(channel: string, externalUserId: string): Promise<ChatLink | undefined>
  activeLinksOf(principalId: string): Promise<readonly ChatLink[]>
  /** True when a link of that principal was revoked. */
  revoke(linkId: string, principalId: string): Promise<boolean>
  mute(linkId: string, minutes: number): Promise<void>
  createNonce(linkId: string, action: string, payload: unknown): Promise<{ readonly nonce: string; readonly expiresAt: string }>
  useNonce(nonce: string, linkId: string): Promise<NonceResult>
}

/** The principal a link speaks for. */
export declare function principalOf(link: ChatLink): Principal

// src/server/routes/chat.ts
export declare function chatRoutes(options: {
  readonly links: ChatLinkStore
  readonly audit: AuditLog
  readonly channels: () => readonly string[]
}): RouteModule
```

## Rules

### Codes

1. A code is 8 characters drawn with `randomBytes` from the alphabet
   `0123456789ABCDEFGHJKMNPQRSTVWXYZ` (no `I`, `L`, `O`, `U`), returned as
   `XXXX-XXXX`. Draw each character from one random byte with `byte % 32`.
2. Only `sha256(<the 8 characters, no dash>)` is stored, with the principal's
   id, display name and roles, and `expires_at` ten minutes ahead.
3. `createCode` removes that principal's earlier unused codes: one live code
   per principal.
4. `redeem` normalises the code as card CH-01 does (dash and spaces removed,
   upper case), hashes it and looks it up:

   | Condition | Result |
   |---|---|
   | the chat account has failed `MAX_REDEEM_ATTEMPTS` times in the last ten minutes | `locked` with the minutes left, without looking the code up |
   | no such hash | `refused: unknown-code`, and the failure is counted |
   | `used_at` is set | `refused: used`, counted |
   | expired | `refused: expired`, counted |
   | otherwise | the code is marked used and the link is created, in one transaction |

   The transaction claims the code with one statement,
   `UPDATE chat_link_codes SET used_at = $1 WHERE code_hash = $2 AND used_at IS NULL AND expires_at > $1 RETURNING …`.
   A row back means this call owns the code. No row back means it is unknown,
   used or expired, and a second read of the row says which. Two redeems of
   one code at the same moment therefore link once.

5. Failed attempts are counted in memory per `channel` and `externalUserId`.
   The map holds at most 1,000 accounts; the oldest entry is dropped first.

### Links

6. A link is `link-` plus 16 hex characters, expires `LINK_TTL_DAYS` after its
   creation, and carries the roles stored with the code.
7. One chat account has one link. Redeeming a new code from an account that
   already has a link deletes, in the same transaction, the old link's nonces
   and the old link, then inserts the new link.
8. `linkFor` and `activeLinksOf` return only links that are neither revoked nor
   expired. `mutedUntil` is present only while it lies in the future.
9. `revoke` sets `revoked_at` on a link that belongs to that principal and
   returns `true`; for another principal's link it changes nothing and returns
   `false`.
10. `principalOf` returns
    `{ id: link.principalId, kind: "user", displayName: link.displayName, roles: link.roles }`.
    The roles are a snapshot, which is why a link expires: a user whose roles
    changed links again.

### Nonces

11. A nonce is 12 hex characters, valid for `NONCE_TTL_SECONDS`, bound to one
    link, and usable once. `payload` is stored as JSON.
12. `useNonce` marks the nonce used and returns its action and payload, or
    refuses: `unknown`, `expired`, `used`, or `other-link` when the nonce
    belongs to another link. A refused nonce stays as it was. Like a code, the
    nonce is claimed by one
    `UPDATE … WHERE nonce = $1 AND link_id = $2 AND used_at IS NULL AND expires_at > $3 RETURNING action, payload`;
    with no row back, a read of the nonce gives the reason.

### Routes

13. `POST /api/chat/link-codes` requires `chat.link`, creates a code for the
    acting principal, writes the audit record `chat.link-code` (resource
    `principal:<id>`, outcome `ok`, no code in the detail) and returns
    `LinkCodeResponse` with the channel list from `options.channels()`.
14. `GET /api/chat/links` requires `chat.link` and returns the acting
    principal's active links as `ChatLinkResponse[]`.
15. `DELETE /api/chat/links/:linkId` requires `chat.link`, revokes the link when
    it is the principal's own (`404` otherwise) and writes the audit record
    `chat.unlink`.
16. A code and its hash never appear in a log, an audit record or an error.

## Tests

`tests/chatops-links.test.ts` — the store (`withTestStore`; the three route
tests `withTestSchema`) in a `describe` with `{ skip: NEEDS_DATABASE }`, an
injected clock, and a `randomBytes` stub for the tests that need a known code.

| Test | Expect |
|---|---|
| makes a code in the right shape | matches `/^[0-9A-HJKMNP-TV-Z]{4}-[0-9A-HJKMNP-TV-Z]{4}$/` |
| stores only a hash | no row of `chat_link_codes` contains the code text |
| keeps one live code per principal | a second `createCode` makes the first one `unknown-code` |
| links a chat account with a valid code | `kind: "linked"`; the link has the principal's id and roles and expires in 30 days |
| accepts the code in lower case with spaces | linked |
| refuses a code twice | second redeem → `refused: used` |
| links once when one code is redeemed twice at the same moment | two `redeem` calls issued together → one `linked`, one `refused: used` |
| refuses an expired code | clock + 11 minutes → `refused: expired` |
| locks an account after five failures | the sixth attempt → `locked`, even with a valid code |
| unlocks after ten minutes | clock + 10 minutes → a valid code links |
| replaces the link of an account that links again | one row for that account, with the new principal |
| does not return an expired link | clock + 31 days → `linkFor` is `undefined` |
| revokes only the owner's link | another principal → `false` and the link still works |
| mutes and unmutes by time | `mutedUntil` present for 60 minutes, then absent |
| a nonce works once | first `useNonce` → `ok` with the payload; second → `refused: used` |
| a nonce is bound to its link | another link id → `refused: other-link`, and the nonce is still usable by its owner |
| a nonce expires | clock + 6 minutes → `refused: expired` |
| the link-code route needs chat.link | a viewer → `403`; an analyst → `200` with a code and `expiresAt` |
| the audit record of a new code does not contain it | the record's detail text lacks the code |
| deleting another user's link is 404 | `404`, and the link is still active |

## Done when

- Every test in the table exists and passes under `npm run test:db`, with no
  test of this card skipped.
- `npm run typecheck` prints nothing and `npm test` has no failure.
