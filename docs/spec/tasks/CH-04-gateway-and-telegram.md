# CH-04 · The chat gateway and the Telegram adapter

| Depends on | Size | Risk |
|---|---|---|
| CH-01, CH-02, CH-03, P1-02, P2-04 | L | high |

Review by a person before it is merged: this card lets a chat message start
work on the platform.

## Outcome

A linked user can ask the bot for status, list what waits for approval, start
a hunt after confirming it, and deny a request. The platform tells the user
when a hunt of theirs needs approval or has finished. The gateway only makes
outbound connections (long polling), accepts private chats only, answers only
from templates, and runs every command through the same capability check as
the console. Approving stays in the console, where the request can be read.

## Read first

- `docs/HUONG-PHAT-TRIEN.md` sections 4.5.2 and 4.5.3 (Vietnamese)
- `src/chatops/commands.ts`, `templates.ts`, `links.ts`, `outbox.ts`
- `src/access/principal.ts`: `authorize`
- `src/threat-hunting/runtime/verdict.ts`: `verdictOf`
- `src/cli/frontend-server.ts`: `statusData`, the `HuntJobService` instance, `close`
- `src/threat-hunting/runtime/job-service.ts`: `submit`, `decideApproval`, `runs`, `approvals`
- `docs/spec/CONVENTIONS.md`: Stubbing HTTP

## Files

| Action | File |
|---|---|
| create | `src/chatops/adapter.ts` |
| create | `src/chatops/telegram.ts` |
| create | `src/chatops/gateway.ts` |
| modify | `src/cli/frontend-server.ts` |
| modify | `src/server/routes/chat.ts` (`GET /api/chat/status`) |
| modify | `.env.example` |
| modify | `docs/USAGE.md` |
| create | `tests/chatops-telegram.test.ts` |
| create | `tests/chatops-gateway.test.ts` |

## Contract

```ts
// src/chatops/adapter.ts
export interface InboundMessage {
  readonly channel: string
  /** Unique per channel; used to answer one message once. */
  readonly messageKey: string
  readonly externalUserId: string
  readonly chatId: string
  readonly isPrivate: boolean
  readonly text: string
}

export interface ChannelAdapter {
  readonly channel: string
  readonly maxTextLength: number
  /** Waits for new messages (long polling) and returns them, oldest first. */
  poll(signal: AbortSignal): Promise<readonly InboundMessage[]>
  send(chatId: string, text: string, signal: AbortSignal): Promise<void>
}

// src/chatops/telegram.ts
export declare class TelegramAdapter implements ChannelAdapter {
  constructor(options: {
    readonly token: string
    readonly fetchImpl?: typeof fetch
    readonly baseUrl?: string
    readonly pollSeconds?: number
  })
  readonly channel: "telegram"
  readonly maxTextLength: 4096
  poll(signal: AbortSignal): Promise<readonly InboundMessage[]>
  send(chatId: string, text: string, signal: AbortSignal): Promise<void>
}

// src/chatops/gateway.ts
/** What the gateway needs from the platform. The server implements it. */
export interface ChatBackend {
  status(): Promise<{ readonly evidence: string; readonly model: string; readonly mode: string }>
  huntCounts(): { readonly running: number; readonly waiting: number; readonly done: number }
  startHunt(principal: Principal, text: string): { readonly kind: "started"; readonly runId: string } | { readonly kind: "refused"; readonly reason: string }
  /** The kind of a pending approval, or undefined. */
  pendingApprovalKind(approvalId: string): string | undefined
  denyApproval(principal: Principal, approvalId: string): Promise<"denied" | "not-pending">
  /** Runs that changed lately, for notifications. */
  recentRuns(sinceIso: string): readonly { readonly runId: string; readonly startedBy: string; readonly state: string; readonly pendingApprovalId?: string; readonly pendingApprovalKind?: string; readonly verdict?: string }[]
  cve?(vulnId: string): Promise<{ readonly actNow: number; readonly prioritise: number; readonly plan: number; readonly track: number } | undefined>
  findings?(): Promise<{ readonly actNow: number; readonly prioritise: number; readonly plan: number; readonly track: number }>
  leaks?(): Promise<{ readonly open: number; readonly actNow: number }>
}

export interface ChatGatewayOptions {
  readonly adapters: readonly ChannelAdapter[]
  readonly links: ChatLinkStore
  readonly outbox: ChatOutbox
  readonly backend: ChatBackend
  readonly audit: AuditLog
  readonly consoleUrl: string
  readonly locale: Locale
  readonly now?: () => Date
}

export declare class ChatGateway {
  constructor(options: ChatGatewayOptions)
  /** Handles one inbound message: queues at most one reply. */
  handle(message: InboundMessage): Promise<void>
  /** Queues notifications for runs that need approval or have finished. */
  notify(): Promise<void>
  /** Sends what is due in the outbox. Returns how many were sent. */
  flush(signal: AbortSignal): Promise<number>
  /** Polls every adapter and flushes until the signal aborts. */
  run(signal: AbortSignal): Promise<void>
  status(): { readonly channels: readonly { readonly channel: string; readonly lastPollAt?: string; readonly lastError?: string }[] }
}

export declare function chatConfigFromEnv(env: Readonly<Record<string, string | undefined>>): {
  readonly telegramToken?: string
  readonly zaloToken?: string
  readonly consoleUrl?: string
  readonly locale: Locale
}
```

## Rules

### Telegram adapter

1. `baseUrl` defaults to `https://api.telegram.org`. Every call is
   `POST <baseUrl>/bot<token>/<method>` with a JSON body and
   `content-type: application/json`.
2. `poll` calls `getUpdates` with
   `{ "offset": <next offset>, "timeout": <pollSeconds, default 25>, "allowed_updates": ["message"] }`.
   The first call sends no `offset`.
3. The response is `{ "ok": true, "result": [ { "update_id": n, "message": { "message_id": n, "from": { "id": n }, "chat": { "id": n, "type": "private" }, "text": "…" } } ] }`.
   After a response the next offset is the highest `update_id` plus one, also
   for updates the adapter does not return.
4. An update becomes an `InboundMessage` when it has `message.text`,
   `message.from.id` and `message.chat.id`: `messageKey` is the `update_id`,
   `externalUserId` and `chatId` are those ids as strings, `isPrivate` is
   `chat.type === "private"`. Other updates are skipped.
5. `send` calls `sendMessage` with
   `{ "chat_id": <chatId>, "text": <text>, "link_preview_options": { "is_disabled": true } }`.
   Text longer than `maxTextLength` throws before any request.
6. A response with `"ok": false`, or a status outside 200–299, throws an error
   whose message is `telegram <method> failed: <error_code> <description>`. The
   token never appears in an error: the URL is not part of the message.
7. The request is aborted by the signal, and by a timeout of `pollSeconds + 10`
   seconds for `getUpdates` and 15 seconds for `sendMessage`.

### Handling a message

8. A message from a chat that is not private is ignored: no reply, no record.
9. `parseCommand` decides what it is. For a sender without an active link,
   only `link` and `help` are answered; anything else gets `not-linked`, at
   most once per hour per sender (an in-memory map of at most 1,000 senders).
10. `link`: `links.redeem(...)`. `linked` → template `linked` with
    `days: LINK_TTL_DAYS`; `refused` → `link-failed`; `locked` → `link-locked`.
11. For a linked sender the principal is `principalOf(link)`. A command whose
    `COMMAND_CAPABILITY` is not `null` is checked with
    `authorize(principal, capability, "chat:<kind>")`; a denial answers
    `forbidden` with the capability.
12. The commands:

    | Command | Action | Reply |
    |---|---|---|
    | `help` | none | `help` |
    | `status` | `backend.status()`, `huntCounts()`, `outbox.depth()` | `status` |
    | `hunts` | `huntCounts()` | `hunts`, link `hunts` |
    | `hunt` | `links.createNonce(linkId, "hunt", { text })` | `hunt-confirm` with the nonce and 5 minutes |
    | `confirm` | `links.useNonce`; for action `hunt`, `backend.startHunt(principal, text)` | `hunt-started` with link `hunts/<runId>`; a refused nonce → `nonce-failed`; a refused start → `error` |
    | `approvals` | count the pending approvals of `recentRuns` | `approvals`, link `decisions` |
    | `approve` | none | `approve-in-console`, link `decisions` |
    | `deny` | rule 13 | `denied`, or `invalid` when the id is not a pending approval |
    | `cve`, `findings`, `leaks` | the optional backend method | its template, or `unavailable` when the method is absent or returns `undefined` |
    | `mute` | `links.mute(linkId, minutes)` | `muted` |
    | `unlink` | `links.revoke(linkId, principalId)` | `unlinked` |

    Links are built with `consoleLink` from the console's hash routes in
    `frontend/js/app.js` (`hunts`, `hunts/<runId>`, `decisions`).
    `invalid: identifiers` answers `hunt-identifiers`; any other invalid
    command, and ordinary text from a linked sender, answers `invalid`.
13. `deny` first reads `backend.pendingApprovalKind(id)`, then requires
    `evidence.approve` for kind `evidence-search` and `hunt.approve-plan` for
    the other kinds, then calls `backend.denyApproval`.
14. A reply is queued in the outbox with the key
    `reply:<channel>:<messageKey>`, so a message that is delivered twice is
    answered once.
15. Every handled command writes the audit record `chat.command`: actor the
    principal id (or `chat:<channel>` for an unlinked sender), resource
    `chat:<kind>`, outcome `ok`, `deny` or `error`, detail
    `{ channel, command: <kind> }`. The message text is never recorded.
16. An exception while handling a message is caught, recorded as outcome
    `error`, and answered with template `error`. One bad message never stops
    the gateway.

### Notifications

17. `notify` reads `backend.recentRuns(<now minus 15 minutes>)`. For each run
    and each active, unmuted link of `startedBy`:
    a pending approval queues `approval-needed` with the key
    `approval:<approvalId>:<linkId>`; a terminal state queues `hunt-finished`
    with the key `finished:<runId>:<linkId>`.
18. The 15-minute window and the keys together mean a restart neither replays
    old notifications nor sends one twice.

### Sending and the loop

19. `flush` takes `outbox.due(20)`, renders each message with `render`, and
    calls the adapter of its channel. Success → `markSent`. A send error, a
    `TemplateError`, or a channel without an adapter → `markFailed` with the
    message.
20. `run` starts one polling loop per adapter and one loop that awaits
    `notify()` and then `flush()` every 2 seconds. A rejection of either is
    kept as the `lastError` of the channels and the loop goes on. A failed poll is recorded as
    that channel's `lastError`, and the loop waits 5 seconds before polling
    again. `run` resolves when the signal aborts.

### Wiring

21. `chatConfigFromEnv` reads `TELEGRAM_BOT_TOKEN`, `ZALO_BOT_TOKEN`,
    `SPLUNKTH_CONSOLE_URL` and `SPLUNKTH_CHAT_LOCALE`.
22. The server starts a gateway when at least one token is set. Then
    `SPLUNKTH_CONSOLE_URL` is required and must be an `http://` or `https://`
    URL, else the server stops with
    `SPLUNKTH_CONSOLE_URL is required when a chat channel is configured`.
23. In operating mode `sealed` the server starts no gateway and logs
    `chat channels are disabled in sealed mode`.
24. The server implements `ChatBackend` over what it already has:
    `statusData`, the job service and, for `startHunt`,
    `huntJobs.submit` with a threat
    `{ id: "chat-<12 hex>", kind: "idea", title: <first 80 characters>, text }`,
    `startedBy` the principal id and the principal's granted indexes
    (card P2-04). A principal with no granted index is `refused`.
25. `recentRuns` fills `verdict` with `verdictOf(run)` from
    `src/threat-hunting/runtime/verdict.ts` (card P2-03). The rest of
    `run.status` is evidence text and never leaves through the gateway.
26. `close()` aborts the gateway's signal and waits for `run` to resolve.
27. `GET /api/chat/status` requires `soc.manage` and returns
    `ChatStatusResponse`.
28. `.env.example` and `docs/USAGE.md` document the four variables and repeat
    the channel's rule: status, counts and links only; no addresses, host
    names, user names, queries or events.

## Tests

`tests/chatops-telegram.test.ts` — a stubbed `fetchImpl`.

| Test | Expect |
|---|---|
| polls without an offset first | the first body has no `offset`, has `timeout` and `allowed_updates` |
| advances the offset past the highest update | updates 7 and 9 → the next body has `offset: 10` |
| maps a private text message | one `InboundMessage` with string ids, `isPrivate: true` and the text |
| marks a group message as not private | `isPrivate: false` |
| skips an update without text but still advances | no message returned; offset moved |
| sends a message with previews off | body has `chat_id`, `text`, `link_preview_options.is_disabled === true` |
| refuses an over-long text before calling | throws; no request made |
| reports an API error without the token | `{ ok: false, error_code: 403, description: "Forbidden" }` → message matches `/403 Forbidden/` and lacks the token |
| reports a transport status | status 502 → throws |

`tests/chatops-gateway.test.ts` — the store (`withTestStore`) in a `describe`
with `{ skip: NEEDS_DATABASE }`, a scripted adapter (a list of messages to
return, a list of sent texts), and a fake `ChatBackend`.

| Test | Expect |
|---|---|
| ignores a group chat | nothing queued, nothing recorded |
| tells an unlinked sender how to link, once an hour | first message → `not-linked`; a second within the hour → nothing queued |
| links with a valid code | `linked` queued; the account now has a link |
| reports status | `status` queued with the backend's values and the outbox depth |
| refuses a command the role lacks | a viewer sends `/hunt …` → `forbidden` with `hunt.start`; `startHunt` not called |
| asks for confirmation before a hunt | `/hunt …` → `hunt-confirm` with a nonce; `startHunt` not called |
| starts the hunt on confirmation | `/confirm <nonce>` → `startHunt` called once with the principal and the text; `hunt-started` queued |
| a nonce cannot be confirmed twice | second `/confirm` → `nonce-failed`; `startHunt` still called once |
| a nonce cannot be confirmed from another account | `nonce-failed` |
| answers /approve with a console link | `approve-in-console`; no approval decided |
| denies a pending approval the role may decide | `denyApproval` called; `denied` queued |
| refuses to deny without the capability | a tier 1 analyst denies an `evidence-search` approval → `forbidden` with `evidence.approve` |
| answers a duplicate delivery once | the same `messageKey` twice → one queued reply |
| answers unavailable for a backend method that is absent | `/cve CVE-2026-12345` with no `cve` method → `unavailable` |
| records a command without its text | the audit record has `command: "hunt"` and no part of the hunt text |
| survives a failing backend | `status()` throws → `error` queued, the next message is handled |
| notifies the starter about a pending approval once | `notify()` twice → one `approval-needed` for the starter's link |
| does not notify a muted link | nothing queued |
| does not notify about an old run | a run outside the window → nothing queued |
| flushes through the adapter and marks sent | the adapter received the rendered text; the message is `sent` |
| a failed send is retried later | adapter throws → the message is still queued with one attempt |
| every sent text comes from a template | each text the adapter received equals `render(...)` of its outbox row |

## Done when

- Every test in both tables exists and passes under `npm run test:db`, with
  no test of this card skipped.
- `npm run typecheck` prints nothing and `npm test` has no failure.
- `grep -n "getUpdates\|sendMessage" src --include=*.ts -l` lists only adapter
  files under `src/chatops/`.
