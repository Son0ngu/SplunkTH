# CH-05 · The Zalo adapter

| Depends on | Size | Risk |
|---|---|---|
| CH-04 | S | medium |

## Outcome

The same gateway serves a Zalo bot. Zalo's servers are in Vietnam, which makes
it the channel to prefer when messages must stay in the country. The adapter
implements `ChannelAdapter` and nothing else changes.

The API shape below was read from Zalo's public documentation in November
2026. Where the documentation leaves a point open, the rule says how the
adapter stays correct either way.

## Read first

- `src/chatops/adapter.ts`, `src/chatops/telegram.ts`
- `tests/chatops-telegram.test.ts`

## Files

| Action | File |
|---|---|
| create | `src/chatops/zalo.ts` |
| modify | `src/cli/frontend-server.ts` (build the adapter when `ZALO_BOT_TOKEN` is set) |
| create | `tests/chatops-zalo.test.ts` |

## Contract

```ts
// src/chatops/zalo.ts
export declare class ZaloAdapter implements ChannelAdapter {
  constructor(options: {
    readonly token: string
    readonly fetchImpl?: typeof fetch
    readonly baseUrl?: string
    readonly pollSeconds?: number
  })
  readonly channel: "zalo"
  readonly maxTextLength: 2000
  poll(signal: AbortSignal): Promise<readonly InboundMessage[]>
  send(chatId: string, text: string, signal: AbortSignal): Promise<void>
}
```

## Rules

1. `baseUrl` defaults to `https://bot-api.zaloplatforms.com`. Every call is
   `POST <baseUrl>/bot<token>/<method>` with a JSON body and
   `content-type: application/json`.
2. `poll` calls `getUpdates` with `{ "timeout": "<pollSeconds>" }`. The value
   is a **string** of seconds; `pollSeconds` defaults to 25.
3. The response is `{ "ok": true, "result": … }`. `result` is normalised to a
   list: an array stays an array, a single object becomes a one-element list,
   anything else is an empty list.
4. An event becomes an `InboundMessage` when its `event_name` is
   `message.text.received` and it has `message.text`, `message.from.id` and
   `message.chat.id`:

   | Field | From |
   |---|---|
   | `messageKey` | `message.message_id`, as a string |
   | `externalUserId` | `message.from.id`, as a string |
   | `chatId` | `message.chat.id`, as a string |
   | `isPrivate` | `message.chat.chat_type === "PRIVATE"` |
   | `text` | `message.text` |

   Other events, and messages whose `message.from.is_bot` is `true`, are
   skipped.
5. The documented `getUpdates` has no offset parameter, so the adapter drops
   repeats itself: it remembers the last 500 `message_id` values and returns a
   message only the first time. The gateway's reply key is the second guard.
6. `send` calls `sendMessage` with `{ "chat_id": <chatId>, "text": <text> }`.
   Text longer than `maxTextLength`, or empty, throws before any request.
7. A response with `"ok": false`, or a status outside 200–299, throws
   `zalo <method> failed: <error_code or status> <description>`. The token
   never appears in an error.
8. The request is aborted by the signal, and by a timeout of `pollSeconds + 10`
   seconds for `getUpdates` and 15 seconds for `sendMessage`.
9. Zalo documents long polling as a development mode and recommends a webhook
   in production, and the two are exclusive for one bot. This platform keeps
   to long polling because it needs no inbound port. A comment at the top of
   the file states that choice and its limit in the form
   `shortcut: long polling, <the limit>, <when to move to a webhook>`.

## Tests

`tests/chatops-zalo.test.ts` — a stubbed `fetchImpl`.

| Test | Expect |
|---|---|
| polls with the timeout as a string | the body is `{ "timeout": "25" }`; the URL ends `/bot<token>/getUpdates` |
| maps a text message | one `InboundMessage` with string ids, `isPrivate: true`, the text |
| accepts a result that is one object | the same event given as an object → one message |
| accepts a result that is a list | two events → two messages |
| treats a missing result as no messages | `{ ok: true }` → `[]` |
| skips events of another name | `event_name: "message.image.received"` → `[]` |
| skips messages from a bot | `from.is_bot: true` → `[]` |
| marks a non-private chat | `chat_type: "GROUP"` → `isPrivate: false` |
| returns a repeated message once | the same `message_id` in two polls → returned by the first only |
| sends chat id and text | the body is `{ "chat_id": …, "text": … }` |
| refuses a text over 2,000 characters before calling | throws; no request |
| reports an API error without the token | `{ ok: false, error_code: 401, description: "Unauthorized" }` → message matches `/401 Unauthorized/` and lacks the token |
| the gateway works over the Zalo adapter | the gateway test `links with a valid code`, run with a `ZaloAdapter` over a stub, queues `linked` |

## Done when

- Every test in the table exists and passes.
- `npm run typecheck` prints nothing and `npm test` has no failure.
- The report states that the adapter was exercised against stubs only, and
  lists rule 3 and rule 5 as the points to confirm against the live API.
