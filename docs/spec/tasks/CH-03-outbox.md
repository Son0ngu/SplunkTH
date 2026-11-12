# CH-03 · The durable outbox

| Depends on | Size | Risk |
|---|---|---|
| P0-06, CH-01 | S | low |

## Outcome

A chat message is recorded before it is sent. The outbox stores the template
id and its parameters, never a finished text, keeps one message per
deduplication key, and retries a failed send with growing delays. "Queued" and
"sent" are different states, and the console can show how many are waiting.
A message handed to one sender is held back from every other for two minutes,
so two servers on one database send it once.

## Read first

- `docs/spec/DATA-MODEL.md`: migration `chat`, table `chat_outbox`
- `docs/spec/CONVENTIONS.md`: PostgreSQL
- `src/chatops/templates.ts`: `TemplateId`, `render`

## Files

| Action | File |
|---|---|
| create | `src/chatops/outbox.ts` |
| create | `tests/chatops-outbox.test.ts` |

The migration `chat` is appended by card CH-02. When this card is implemented
first, append it here in the same way.

## Contract

```ts
// src/chatops/outbox.ts
export interface OutboxMessage {
  readonly msgId: string
  readonly channel: string
  readonly chatId: string
  readonly template: TemplateId
  readonly params: Readonly<Record<string, string | number>>
  readonly dedupKey: string
  readonly state: "queued" | "sent" | "failed"
  readonly attempts: number
  readonly nextAttemptAt: string
}

export declare const MAX_SEND_ATTEMPTS: 5
/** How long a message handed out by `due` is held back from the next `due`. */
export declare const CLAIM_SECONDS: 120
/** Seconds to wait before attempt number `attempts + 1`. */
export declare function backoffSeconds(attempts: number): number

export declare class ChatOutbox {
  constructor(store: Store, options?: { readonly now?: () => Date })
  enqueue(input: {
    readonly channel: string
    readonly chatId: string
    readonly template: TemplateId
    readonly params: Readonly<Record<string, string | number>>
    readonly dedupKey: string
  }): Promise<{ readonly kind: "queued" | "duplicate"; readonly msgId: string }>
  /** Claims the queued messages whose next attempt is due and returns them, oldest first. */
  due(limit: number): Promise<readonly OutboxMessage[]>
  markSent(msgId: string): Promise<void>
  markFailed(msgId: string, error: string): Promise<void>
  depth(): Promise<{ readonly queued: number; readonly failed: number }>
}
```

## Rules

1. `enqueue` inserts a row in state `queued` with `attempts: 0` and
   `next_attempt_at` equal to now. `msgId` is `msg-` plus 16 hex characters.
2. A `dedupKey` that already exists inserts nothing and returns `duplicate`
   with the existing `msgId`, whatever the state of that message. The insert
   is `INSERT … ON CONFLICT (dedup_key) DO NOTHING RETURNING msg_id`; no row
   back means a duplicate, and its `msgId` is then read.
3. `params` is stored as JSON. The text is rendered when the message is sent,
   so a stored message is label `C1` and a change of locale applies to what is
   still queued.
4. `due` takes messages in state `queued` whose `next_attempt_at` is at or
   before now, the oldest `created_at` first, at most `limit`, and in the same
   statement moves their `next_attempt_at` to now plus `CLAIM_SECONDS`:

   ```sql
   UPDATE chat_outbox SET next_attempt_at = $2
    WHERE msg_id IN (SELECT msg_id FROM chat_outbox
                      WHERE state = 'queued' AND next_attempt_at <= $1
                      ORDER BY created_at, msg_id LIMIT $3
                      FOR UPDATE SKIP LOCKED)
   RETURNING *
   ```

   `RETURNING` gives the rows in no order, so the result is sorted by
   `created_at` in code. A message whose sender died before `markSent` or
   `markFailed` is due again when the claim runs out.
5. `markSent` sets state `sent` and `sent_at`.
6. `markFailed` adds one to `attempts` and stores the error text, cut to 300
   characters and passed through `redactSecrets`. When `attempts` reaches
   `MAX_SEND_ATTEMPTS` the state becomes `failed`; otherwise
   `next_attempt_at` is now plus `backoffSeconds(attempts)`. It reads the row
   with `SELECT … FOR UPDATE` and writes it in one transaction.
7. `backoffSeconds` returns 30, 120, 600, 3600 and 21600 for 1, 2, 3, 4 and 5
   and more.
8. `markSent` and `markFailed` on an unknown `msgId`, or on a message that is
   no longer `queued`, change nothing.
9. `depth` counts the rows in state `queued` and in state `failed`.

## Tests

`tests/chatops-outbox.test.ts` — the store (`withTestStore`) in a `describe`
with `{ skip: NEEDS_DATABASE }`, and an injected clock. The `backoffSeconds`
test needs no store.

| Test | Expect |
|---|---|
| queues a message | `kind: "queued"`; `due(10)` returns it with its template and parameters |
| stores no rendered text | the row holds the template id and the JSON parameters only |
| refuses a duplicate key | second `enqueue` → `duplicate` with the first id; one row |
| a sent message's key still deduplicates | `markSent`, then the same key → `duplicate` |
| returns due messages oldest first, up to the limit | three messages, `due(2)` → the two oldest |
| a sent message is no longer due | absent from `due` |
| hands a message to one caller at a time | `due(10)` twice in a row → the second is empty; `CLAIM_SECONDS` later it is due again |
| a failed attempt is retried after the backoff | after `due` and `markFailed`, absent now; present 30 seconds later |
| grows the backoff | the delays after attempts 1 to 4 are 30, 120, 600, 3600 |
| gives up after five attempts | state `failed`; absent from `due` at any later time |
| redacts and cuts the stored error | a 500-character error with a key-shaped token → at most 300 characters, token redacted |
| ignores an unknown id | no throw, no change |
| reports depth | two queued and one failed → `{ queued: 2, failed: 1 }` |

## Done when

- Every test in the table exists and passes under `npm run test:db`, with no
  test of this card skipped.
- `npm run typecheck` prints nothing and `npm test` has no failure.
