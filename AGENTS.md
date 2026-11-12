# SplunkTH agent guide

SplunkTH is an on-prem AI SOC engine for Splunk. A model picks one action from a
**closed set**; deterministic code validates it, builds the query, passes it
through the **guard**, runs it, and a person approves anything with
consequences.

## Commands

| Command | Use |
|---|---|
| `npm test` | Whole suite. Deterministic, offline, a few seconds. Tests that need PostgreSQL are reported as skipped. |
| `npm run test:db` | The same suite with `.env` loaded, so the database tests run too. Needs `SPLUNKTH_TEST_DATABASE_URL`. |
| `npm run typecheck` | Prints nothing when clean. |
| `node --test tests/path/file.test.ts` | One test file. |

## Rules that hold in every task

1. **Stay in the card.** Change the files the card lists. When another file has
   to change, stop and report it.
2. **Closed sets.** Model output selects from a list that code owns: action
   types, aggregate shapes, chat commands, message templates. New behaviour is a
   new member of a closed set, validated like the existing members.
3. **One query builder.** SPL text is produced only by
   `src/threat-hunting/planning/spl-optimizer.ts`, from a `QueryIntent`, and
   every search passes `QueryGuard.evaluate` before it runs.
4. **Generic.** Logic is written against roles, shapes and distributions. Names
   of indexes, sourcetypes, products and indicators belong in configuration,
   knowledge packs and tests.
5. **Unknown stays unknown.** A failed, empty or partial result is reported as
   exactly that. A negative finding needs a search that could have seen the
   thing.
6. **Real code in `src/`.** Test doubles and sample estates live in
   `tests/support/`.
7. **Node built-ins only.** The project has zero runtime dependencies; even
   the PostgreSQL client is in the tree (`src/storage/postgres.ts`). When a
   task seems to need a package, stop and report.
8. **Leave git alone.** Finish with the changes in the working tree; the owner
   reviews and commits.

## Gotchas no config file will tell you

- Node runs the `.ts` files directly by stripping types, so use erasable syntax:
  `type` and `interface`, unions of string literals where another language
  would use an enum, explicit fields where TypeScript allows constructor
  parameter properties.
- Relative imports end in `.ts`. Type-only imports use `import type`.
- `noUncheckedIndexedAccess` is on: `list[0]` has type `T | undefined`.
- An optional property is either present with a value or absent. Add it with a
  conditional spread: `...(x === undefined ? {} : { x })`.
- Time, randomness and network are injected (`now: () => Date`, `fetchImpl`),
  which is what keeps the suite deterministic.
- Every call on the store returns a Promise. A test that uses the store sits
  in a `describe` with `{ skip: NEEDS_DATABASE }`, so a skipped test in your
  card under `npm run test:db` means the database is not reachable: report
  that, since a skipped test proves nothing.

## The task loop

1. Read the card, then every file under its **Read first**.
2. Run `npm test` and note the pass count.
3. Write the card's tests and run them. They fail because the code is missing.
4. Implement until those tests pass.
5. Run `npm run typecheck`, `npm test` and, when the card uses the store,
   `npm run test:db`. The task is done when typecheck prints nothing, nothing
   fails, the pass count is the old count plus your new tests, and every line
   of the card's **Done when** is true.
6. Report: files changed, pass count before and after, and anything in the card
   you did not do, with the reason.

## Where things are

| When you are | Read |
|---|---|
| implementing a task | its card in `docs/spec/tasks/`; the list is `docs/spec/README.md` |
| writing a module, a test or an error path | `docs/spec/CONVENTIONS.md` |
| meeting a term you do not know (alias, label, grant, shape, standing) | `docs/spec/GLOSSARY.md` |
| creating or changing a table | `docs/spec/DATA-MODEL.md` |
| adding or changing a REST route | `docs/spec/API.md` |
| asking why the system is shaped this way | `docs/DESIGN.md`, `docs/HUONG-PHAT-TRIEN.md` (Vietnamese) |
