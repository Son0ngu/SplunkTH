# P2-06 · Secrets from files

| Depends on | Size | Risk |
|---|---|---|
| nothing | S | medium |

## Outcome

A secret can be given as a path to a file that only the service account can
read, in place of a value in `.env`. One function resolves every secret at
process start, so the rest of the code keeps reading its environment object
and never opens a secret file itself.

## Read first

- `docs/HUONG-PHAT-TRIEN.md` section 4.4.4 (Vietnamese)
- `scripts/frontend-server.ts`, `src/cli/main.ts`: the two entry points
- `src/util/redact.ts`

## Files

| Action | File |
|---|---|
| create | `src/access/secrets.ts` |
| modify | `scripts/frontend-server.ts` |
| modify | `src/cli/main.ts` |
| modify | `.env.example` |
| create | `tests/access-secrets.test.ts` |

## Contract

```ts
// src/access/secrets.ts
/** The environment variables that hold a secret. */
export declare const SECRET_NAMES: readonly string[]

export interface SecretFileAccess {
  readonly read: (path: string) => string
  /** The permission bits of the file, as `statSync(path).mode & 0o777`. */
  readonly mode: (path: string) => number
}

/** A copy of `env` in which every `<NAME>_FILE` has been read into `<NAME>`. */
export declare function resolveSecrets(
  env: Readonly<Record<string, string | undefined>>,
  access?: SecretFileAccess,
): Record<string, string | undefined>
```

## Rules

1. `SECRET_NAMES` is exactly: `DEEPSEEK_API_KEY`, `MODEL_API_KEY`,
   `MODEL_LOCAL_API_KEY`, `MODEL_REMOTE_API_KEY`, `MODEL_EMBED_API_KEY`,
   `SPLUNKTH_PROXY_SECRET`, `SPLUNKTH_UI_TOKEN`, `SPLUNKTH_LEAK_HMAC_KEY`,
   `TELEGRAM_BOT_TOKEN`, `ZALO_BOT_TOKEN`, `HIBP_API_KEY`. A card that adds a
   secret adds its name here.
2. For each name, when `<NAME>_FILE` is set and non-empty: the file is read,
   one trailing newline (`\n` or `\r\n`) is removed, and the result becomes
   `<NAME>` in the returned object.
3. When both `<NAME>` and `<NAME>_FILE` are set and non-empty, it throws
   `set either <NAME> or <NAME>_FILE, not both`.
4. A secret file whose mode has any group or other bit (`mode & 0o077 !== 0`)
   is refused: `<path> must be readable by its owner only (chmod 600)`.
5. A file that cannot be read throws `cannot read <NAME>_FILE: <path>`. An
   empty file throws `<NAME>_FILE is empty: <path>`.
6. Error messages name the variable and the path. They never contain the
   content of a file.
7. Variables outside `SECRET_NAMES` are copied unchanged, including any
   `*_FILE` variable that is not a secret's.
8. The default `access` uses `readFileSync(path, "utf8")` and `statSync`.
9. Each entry point calls `resolveSecrets(process.env)` once, before anything
   else reads the environment, and copies the result into `process.env` with
   `Object.assign`. A thrown error is printed as `configuration error: <message>`
   and the process exits with code 2.
10. `.env.example` explains the `_FILE` form in one comment block with one
    example (`MODEL_LOCAL_API_KEY_FILE=/run/secrets/model-key`).

## Tests

`tests/access-secrets.test.ts` — pass a fake `SecretFileAccess`; one test uses a
real temporary file.

| Test | Expect |
|---|---|
| copies an environment without secret files unchanged | deep-equal copy, and a different object |
| reads a secret from its file | `MODEL_API_KEY_FILE` → `MODEL_API_KEY` holds the content |
| strips one trailing newline | `"abc\n"` → `"abc"`; `"abc\n\n"` → `"abc\n"` |
| refuses a value and a file together | throws, message matches `/either MODEL_API_KEY or MODEL_API_KEY_FILE/` |
| refuses a file readable by others | mode `0o644` → throws, message matches `/chmod 600/` |
| accepts an owner-only file | mode `0o600` and `0o400` → ok |
| reports an unreadable file by name and path | throws, message contains the variable and the path |
| refuses an empty file | throws, message matches `/is empty/` |
| never puts file content in an error | every thrown message in this file lacks the secret text |
| leaves other _FILE variables alone | `SSL_CERT_FILE` is copied and no `SSL_CERT` appears |
| treats an empty _FILE variable as unset | `MODEL_API_KEY_FILE=""` → no read |
| works with a real file | a temp file written with mode `0o600` → resolved |

## Done when

- Every test in the table exists and passes.
- `npm run typecheck` prints nothing and `npm test` has no failure.
- `grep -rn "_FILE" src --include=*.ts -l` lists only `src/access/secrets.ts`.
