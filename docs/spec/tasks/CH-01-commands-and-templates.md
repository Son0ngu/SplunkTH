# CH-01 · Chat commands and message templates

| Depends on | Size | Risk |
|---|---|---|
| P0-04, P2-01 | M | medium |

## Outcome

Two closed sets exist for the chat channel. Incoming text is parsed into one of
a fixed list of commands or refused. Outgoing text is rendered from a fixed
list of templates whose slots accept only ids, counts, words from a list and
console links, so a chat message is label `C1` by construction: there is no
slot an address, a host name, a query or a model's sentence could travel in.

Nothing is sent or received in this card.

## Read first

- `docs/spec/GLOSSARY.md`: template, adapter, link
- `docs/HUONG-PHAT-TRIEN.md` section 4.5.2 (the design and the command table; Vietnamese)
- `src/access/roles.ts`: `Capability`, `CAPABILITIES`
- `src/threat-hunting/autonomy/entity-aliases.ts`: `addressScope`, `EntityAliasRegistry.scrub`

## Files

| Action | File |
|---|---|
| create | `src/chatops/commands.ts` |
| create | `src/chatops/templates.ts` |
| create | `tests/chatops-commands.test.ts` |
| create | `tests/chatops-templates.test.ts` |

## Contract

```ts
// src/chatops/commands.ts
export type ChatCommand =
  | { readonly kind: "link"; readonly code: string }
  | { readonly kind: "help" }
  | { readonly kind: "status" }
  | { readonly kind: "hunts" }
  | { readonly kind: "hunt"; readonly text: string }
  | { readonly kind: "confirm"; readonly nonce: string }
  | { readonly kind: "approvals" }
  | { readonly kind: "approve"; readonly approvalId: string }
  | { readonly kind: "deny"; readonly approvalId: string }
  | { readonly kind: "cve"; readonly vulnId: string }
  | { readonly kind: "findings" }
  | { readonly kind: "leaks" }
  | { readonly kind: "mute"; readonly minutes: number }
  | { readonly kind: "unlink" }

export type CommandKind = ChatCommand["kind"]

export type ParseResult =
  | { readonly kind: "command"; readonly command: ChatCommand }
  | { readonly kind: "invalid"; readonly reason: "unknown-command" | "bad-argument" | "identifiers" | "too-long" }
  | { readonly kind: "not-a-command" }

export declare const MAX_COMMAND_CHARS: 600
export declare function parseCommand(text: string): ParseResult
/** The capability a command needs. `null`: any linked principal, or nobody yet linked for "link". */
export declare const COMMAND_CAPABILITY: Readonly<Record<CommandKind, Capability | null>>

// src/chatops/templates.ts
export type Locale = "vi" | "en"
export type SlotKind =
  | { readonly kind: "id" }
  | { readonly kind: "count" }
  | { readonly kind: "minutes" }
  | { readonly kind: "url" }
  | { readonly kind: "word"; readonly words: readonly string[] }

export type TemplateId =
  | "help" | "not-linked" | "linked" | "link-failed" | "link-locked" | "unlinked"
  | "forbidden" | "invalid" | "unavailable" | "error"
  | "status" | "hunts" | "hunt-confirm" | "hunt-identifiers" | "hunt-started" | "nonce-failed"
  | "approvals" | "approve-in-console" | "denied"
  | "approval-needed" | "hunt-finished"
  | "cve" | "findings" | "leaks" | "muted"

export interface TemplateDefinition {
  readonly text: Readonly<Record<Locale, string>>
  readonly slots: Readonly<Record<string, SlotKind>>
}

export declare const TEMPLATES: Readonly<Record<TemplateId, TemplateDefinition>>
export declare class TemplateError extends Error {}
export declare function parseLocale(value: string | undefined): Locale
export declare function render(
  template: TemplateId,
  params: Readonly<Record<string, string | number>>,
  options: { readonly locale: Locale; readonly consoleUrl: string },
): string
/** `<consoleUrl>/#/<path>` after checking the path. */
export declare function consoleLink(consoleUrl: string, path: string): string
```

## Rules

### Parsing

1. The text is trimmed. Text longer than `MAX_COMMAND_CHARS` is
   `invalid: too-long`. Text that does not start with `/` is `not-a-command`.
2. The command name is the text after `/` up to the first whitespace, lowered,
   with a trailing `@<name>` removed (`/status@SocBot` is `status`). The rest,
   trimmed, is the argument.
3. The commands:

   | Text | Command | Argument rule |
   |---|---|---|
   | `/start <code>`, `/link <code>` | `link` | the code with `-` and spaces removed, upper-cased, must match `/^[0-9A-HJKMNP-TV-Z]{8}$/` |
   | `/start` (no argument), `/help` | `help` | none |
   | `/status` | `status` | none |
   | `/hunts` | `hunts` | none |
   | `/hunt <text>` | `hunt` | 20 to 500 characters |
   | `/confirm <nonce>` | `confirm` | `/^[a-f0-9]{12}$/` |
   | `/approvals` | `approvals` | none |
   | `/approve <id>`, `/deny <id>` | `approve`, `deny` | `/^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$/` |
   | `/cve <id>` | `cve` | upper-cased, must match `/^CVE-\d{4}-\d{4,7}$/` |
   | `/findings` | `findings` | none |
   | `/leaks` | `leaks` | none |
   | `/mute <minutes>` | `mute` | an integer from 1 to 1440; no argument means 60 |
   | `/unlink` | `unlink` | none |

4. A known command with a missing or malformed argument is
   `invalid: bad-argument`. A command that takes no argument ignores extra
   text. Any other name is `invalid: unknown-command`.
5. A `hunt` text in which `new EntityAliasRegistry().scrub(text)` changes
   anything is `invalid: identifiers`: the channel does not accept addresses
   or e-mail addresses.
6. `COMMAND_CAPABILITY`: `hunts` → `hunt.read`; `hunt` and `confirm` →
   `hunt.start`; `approvals`, `approve`, `deny` → `hunt.read` (the gateway
   checks the approval's own capability when it acts); `cve`, `findings`,
   `leaks` → `intel.read`; every other command → `null`.

### Templates

7. The templates. `{name}` marks a slot.

   | Id | Slots | Vietnamese | English |
   |---|---|---|---|
   | `help` | | `Lệnh: /status /hunts /hunt <mô tả> /approvals /deny <mã> /cve <mã> /findings /leaks /mute <phút> /unlink. Không gửi IP, tên máy hay tên người dùng qua kênh này.` | `Commands: /status /hunts /hunt <description> /approvals /deny <id> /cve <id> /findings /leaks /mute <minutes> /unlink. Do not send IP addresses, host names or user names on this channel.` |
   | `not-linked` | | `Tài khoản chat này chưa liên kết. Mở console, tạo mã liên kết rồi gửi: /link <mã>` | `This chat account is not linked. Open the console, create a link code and send: /link <code>` |
   | `linked` | `days`: count | `Đã liên kết với console. Liên kết hết hạn sau {days} ngày.` | `Linked to the console. The link expires in {days} days.` |
   | `link-failed` | | `Mã không hợp lệ hoặc đã hết hạn. Tạo mã mới trong console.` | `The code is not valid or has expired. Create a new one in the console.` |
   | `link-locked` | `minutes`: minutes | `Quá nhiều lần thử. Thử lại sau {minutes} phút.` | `Too many attempts. Try again in {minutes} minutes.` |
   | `unlinked` | | `Đã hủy liên kết.` | `The link was removed.` |
   | `forbidden` | `capability`: word (`CAPABILITIES`) | `Vai trò của bạn thiếu quyền {capability}.` | `Your role lacks the capability {capability}.` |
   | `invalid` | | `Không hiểu lệnh. Gửi /help để xem danh sách.` | `Command not understood. Send /help for the list.` |
   | `unavailable` | | `Lệnh này chưa bật trên hệ thống.` | `This command is not enabled on this deployment.` |
   | `error` | | `Có lỗi khi xử lý lệnh. Thử lại hoặc dùng console.` | `The command failed. Try again or use the console.` |
   | `status` | `evidence`: word (`ready`, `not-configured`, `misconfigured`, `unreachable`); `model`: word (`ready`, `configured`, `not-configured`); `mode`: word (`sealed`, `sovereign`, `lab`); `running`, `waiting`, `queued`: count | `Evidence: {evidence}. Model: {model}. Chế độ: {mode}. Hunt đang chạy: {running}, chờ duyệt: {waiting}. Tin chờ gửi: {queued}.` | `Evidence: {evidence}. Model: {model}. Mode: {mode}. Hunts running: {running}, waiting for approval: {waiting}. Messages queued: {queued}.` |
   | `hunts` | `running`, `waiting`, `done`: count; `url`: url | `Hunt: {running} đang chạy, {waiting} chờ duyệt, {done} xong trong 24 giờ. {url}` | `Hunts: {running} running, {waiting} waiting for approval, {done} finished in 24 hours. {url}` |
   | `hunt-confirm` | `nonce`: id; `minutes`: minutes | `Tạo hunt từ mô tả vừa gửi? Trả lời /confirm {nonce} trong {minutes} phút. Hunt sẽ dừng ở bước duyệt kế hoạch trên console.` | `Start a hunt from the description you sent? Reply /confirm {nonce} within {minutes} minutes. The hunt will stop at plan approval in the console.` |
   | `hunt-identifiers` | | `Mô tả có địa chỉ IP hoặc email. Kênh này không nhận định danh; hãy tạo hunt trong console.` | `The description contains an IP or e-mail address. This channel does not accept identifiers; start the hunt in the console.` |
   | `hunt-started` | `runId`: id; `url`: url | `Đã tạo hunt {runId}. Duyệt kế hoạch tại: {url}` | `Hunt {runId} created. Approve the plan at: {url}` |
   | `nonce-failed` | | `Mã xác nhận không đúng hoặc đã hết hạn.` | `The confirmation code is wrong or has expired.` |
   | `approvals` | `waiting`: count; `url`: url | `{waiting} yêu cầu chờ duyệt. {url}` | `{waiting} requests are waiting for approval. {url}` |
   | `approve-in-console` | `url`: url | `Yêu cầu này cần xem nội dung trước khi duyệt. Mở: {url}` | `This request must be read before it is approved. Open: {url}` |
   | `denied` | `approvalId`: id | `Đã từ chối yêu cầu {approvalId}.` | `Request {approvalId} was denied.` |
   | `approval-needed` | `runId`: id; `kind`: word (`hunt-plan`, `evidence-search`, `scope-expansion`, `soc-context`); `url`: url | `Hunt {runId} chờ duyệt ({kind}). Xem và duyệt tại: {url}` | `Hunt {runId} is waiting for approval ({kind}). Review it at: {url}` |
   | `hunt-finished` | `runId`: id; `verdict`: word (`supported`, `refuted`, `inconclusive`, `insufficient-environment`, `failed`, `cancelled`); `url`: url | `Hunt {runId} kết thúc: {verdict}. {url}` | `Hunt {runId} finished: {verdict}. {url}` |
   | `cve` | `vulnId`: id; `actNow`, `prioritise`, `plan`, `track`: count; `url`: url | `{vulnId}: {actNow} xử lý ngay, {prioritise} ưu tiên, {plan} lên kế hoạch, {track} theo dõi. {url}` | `{vulnId}: {actNow} act now, {prioritise} prioritise, {plan} plan, {track} track. {url}` |
   | `findings` | `actNow`, `prioritise`, `plan`, `track`: count; `url`: url | `Finding đang mở: {actNow} xử lý ngay, {prioritise} ưu tiên, {plan} lên kế hoạch, {track} theo dõi. {url}` | `Open findings: {actNow} act now, {prioritise} prioritise, {plan} plan, {track} track. {url}` |
   | `leaks` | `open`, `actNow`: count; `url`: url | `Rò rỉ đang mở: {open}, cần xử lý ngay: {actNow}. {url}` | `Open leak findings: {open}, act now: {actNow}. {url}` |
   | `muted` | `minutes`: minutes | `Tạm tắt thông báo {minutes} phút.` | `Notifications are muted for {minutes} minutes.` |

8. What each slot kind accepts:

   | Kind | Accepts |
   |---|---|
   | `id` | a string matching `/^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$/` for which `addressScope` returns `undefined` |
   | `count` | an integer from 0 to 1,000,000,000 |
   | `minutes` | an integer from 1 to 1440 |
   | `word` | a string that is a member of the slot's `words` |
   | `url` | a string that `consoleLink(consoleUrl, <path>)` would produce: it starts with `consoleUrl + "/#/"` and the rest matches `/^[a-z]+(\/[A-Za-z0-9._:-]{1,64})?$/` |

9. `render` throws `TemplateError` when a slot has no parameter, when a
   parameter has no slot, and when a value fails its slot's check. The message
   names the template and the slot and never repeats the value.
10. `consoleLink` removes trailing slashes from `consoleUrl`, checks the path
    against the pattern of rule 8, and throws `TemplateError` for another path.
11. There is no slot kind for free text, and none is added. A message that
    cannot be written with these kinds belongs in the console.
12. `parseLocale` returns `vi` for unset, empty and `vi`, `en` for `en`, and
    throws `SPLUNKTH_CHAT_LOCALE must be vi or en` otherwise.
13. Every rendered text is at most 600 characters for the longest allowed
    values, which fits every channel.

## Tests

`tests/chatops-commands.test.ts`

| Test | Expect |
|---|---|
| parses every command of the table | one case per row, including `/start` with and without a code |
| strips a bot suffix | `/status@SocBot` → `status` |
| normalises a link code | `/link ab12-cd34` → code `AB12CD34` |
| refuses a malformed link code | `/link 123` → `invalid: bad-argument` |
| treats ordinary text as not a command | `hello` → `not-a-command` |
| refuses an unknown command | `/reboot` → `invalid: unknown-command` |
| refuses a hunt text that is too short or too long | 5 and 501 characters → `bad-argument` |
| refuses a hunt text with an IPv4 address | `invalid: identifiers` |
| refuses a hunt text with an e-mail address | `invalid: identifiers` |
| accepts a plain hunt text | `kind: "hunt"` with the text |
| upper-cases and checks a CVE id | `/cve cve-2026-12345` → `CVE-2026-12345`; `/cve 2026-1` → `bad-argument` |
| defaults mute to 60 minutes and bounds it | `/mute` → 60; `/mute 0` and `/mute 2000` → `bad-argument` |
| refuses an over-long message | 601 characters → `invalid: too-long` |
| every command has a capability entry | the keys of `COMMAND_CAPABILITY` equal the command kinds |

`tests/chatops-templates.test.ts`

| Test | Expect |
|---|---|
| every template has both locales | no empty text |
| the slots of a template match its placeholders | for each template and locale, the set of `{name}` in the text equals the keys of `slots` |
| every slot kind is one of the five | no other kind exists in `TEMPLATES` |
| renders a template | `hunt-started` with a run id and a link → the expected sentence in both locales |
| refuses a missing parameter | throws `TemplateError` |
| refuses an extra parameter | throws `TemplateError` |
| refuses an address in an id slot | `runId: "203.0.113.7"` → throws |
| refuses a word outside the list | `verdict: "pwned"` → throws |
| refuses a link to another origin | `url: "https://evil.example/#/hunts"` → throws |
| refuses a link with a query string | `…/#/hunts?x=1` → throws |
| builds a console link | `consoleLink("https://soc.example.test/", "hunts/run-1")` → `https://soc.example.test/#/hunts/run-1` |
| an error message never repeats the value | the message for a refused value does not contain it |
| stays within 600 characters | each template rendered with the longest allowed values |

## Done when

- Every test in both tables exists and passes.
- `npm run typecheck` prints nothing and `npm test` has no failure.
- `grep -n "kind: \"text\"\|free" src/chatops/templates.ts` prints nothing.
