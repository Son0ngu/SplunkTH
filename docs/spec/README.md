# Implementation spec

The work that grows SplunkTH from a hunt engine into an on-prem SOC platform,
cut into task cards. One card is one session of work. `AGENTS.md` at the
repository root has the rules and the task loop; this file says which card
comes when.

## How to read a card

| Section | What it gives you |
|---|---|
| Header table | The cards that must be done first, the size (S, M, L) and the risk |
| **Outcome** | What is true when the card is done, in words a user would use |
| **Read first** | The files to read before writing anything |
| **Files** | The only files the card creates or changes |
| **Contract** | Exported names and signatures, exact. Notation: `CONVENTIONS.md` |
| **Rules** | Numbered behaviour. Each rule is testable and each has a test |
| **Tests** | The tests to write first, one row per test |
| **Done when** | The checks that end the card |

A card marked *Review by a person* changes who may do what or how a verdict is
reached. Finish it as any other card and say so in the report; the owner reads
it before merging.

## Order

Cards are done in the order of this table. Every card's dependencies come
before it, so the table can be followed top to bottom.

### P0 · Make the engine ready for a local model

| Card | Outcome | Needs |
|---|---|---|
| [P0-01](tasks/P0-01-provider-openai-compatible.md) | Any OpenAI-compatible server can be the model | |
| [P0-02](tasks/P0-02-structured-output.md) | The planner's reply is constrained by a JSON schema | P0-01 |
| [P0-03](tasks/P0-03-aggregate-shape-distinct.md) | Aggregates can count distinct values | P0-02 |
| [P0-04](tasks/P0-04-entity-aliases.md) | The model sees aliases in place of entity values | P0-02 |
| [P0-05](tasks/P0-05-observations-and-generic-verdict.md) | A verdict can rest on measured outliers | P0-03, P0-04 |
| [P0-06](tasks/P0-06-storage.md) | PostgreSQL store with migrations | |
| [P0-07](tasks/P0-07-eval-harness.md) | One command scores a model on known scenarios | P0-01 |

**Already implemented: P0-01, P0-02, P0-03, P0-05, P0-06 and P0-07.** Skip
these cards; the next one to hand out is P0-04. Their tests are
`tests/provider-factory.test.ts`, `tests/threat-hunting/action-schema.test.ts`,
`tests/threat-hunting/measured-verdict.test.ts`,
`tests/postgres-client.test.ts` and `tests/storage.test.ts`.
Where the code differs from a card, the card's **As built** section says how.
Three things later cards must know:

- `MIGRATIONS` already holds migrations 1 to 11, `hunt_graph` to `poc_labs`
  (`DATA-MODEL.md` lists each). The next migration takes id 12.
- Tests that use the store need a PostgreSQL database and run under
  `npm run test:db`; `npm test` skips them (`CONVENTIONS.md`, Tests that need
  the store). The console needs no database until card P2-04, which makes it
  required in auth mode `proxy`.
- `evidence.observations[].entityId` and the schema's `candidateEntityIds` enum
  are the legacy `<field>:<value>` ids until P0-04 replaces them by aliases.

### P1 · Model plane and data labels

| Card | Outcome | Needs |
|---|---|---|
| [P1-01](tasks/P1-01-data-labels.md) | Four data labels and the ceiling check | P0-04 |
| [P1-02](tasks/P1-02-mode-and-router.md) | A pure router decides which model server may receive what | P0-01, P1-01 |
| [P1-03](tasks/P1-03-routed-planner.md) | Every planner call is routed; a refusal is a normal failure | P0-02, P1-02 |
| [P1-04](tasks/P1-04-knowledge-base.md) | Local knowledge base with embeddings | P0-06, P1-02 |
| [P1-05](tasks/P1-05-planner-references.md) | The planner sees the closest reference text | P0-04, P1-04 |

### P2 · Access: who may do what

| Card | Outcome | Needs |
|---|---|---|
| [P2-01](tasks/P2-01-principals-and-roles.md) | Principals, roles, capabilities | |
| [P2-02](tasks/P2-02-identity-from-proxy.md) | Identity from an authenticating proxy | P2-01 |
| [P2-03](tasks/P2-03-routes-and-authorization.md) | Route modules; a capability on every route | P2-02 |
| [P2-04](tasks/P2-04-run-grants.md) | A run searches only what its user was granted | P0-06, P1-01, P2-03 |
| [P2-05](tasks/P2-05-audit-chain.md) | Tamper-evident audit log | P1-03, P2-04 |
| [P2-06](tasks/P2-06-secrets.md) | Secrets from owner-only files | |
| [P2-07](tasks/P2-07-console-identity.md) | The console shows identity and hides what is not allowed | P1-03, P2-05 |

### CH · ChatOps

| Card | Outcome | Needs |
|---|---|---|
| [CH-01](tasks/CH-01-commands-and-templates.md) | Closed command set and C1 message templates | P0-04, P2-01 |
| [CH-02](tasks/CH-02-chat-links.md) | A chat account is linked to a principal by a one-time code | P2-05, CH-01 |
| [CH-03](tasks/CH-03-outbox.md) | Durable outbox with retry | P0-06, CH-01 |
| [CH-04](tasks/CH-04-gateway-and-telegram.md) | The gateway and the Telegram adapter | CH-02, CH-03, P1-02, P2-04 |
| [CH-05](tasks/CH-05-zalo-adapter.md) | The Zalo adapter | CH-04 |

### P3 · Intelligence and exposure

| Card | Outcome | Needs |
|---|---|---|
| [P3-01](tasks/P3-01-collector-framework.md) | Collectors, raw store, normalized vulnerabilities | P0-06, P1-02 |
| [P3-02](tasks/P3-02-kev-and-epss.md) | Known-exploited marks and EPSS scores | P3-01 |
| [P3-03](tasks/P3-03-cve-list.md) | CVE records from the CVE program's repository | P3-01 |
| [P3-04](tasks/P3-04-osv.md) | Open-source advisories from OSV | P3-01 |
| [P3-05](tasks/P3-05-asset-graph.md) | Assets and components from CycloneDX or CSV | P0-06, P2-05 |
| [P3-06](tasks/P3-06-passive-web-exposure.md) | Sites and requested paths from web logs | P3-05 |
| [P3-07](tasks/P3-07-path-templates.md) | Request paths that vulnerabilities target | P3-01 |
| [P3-08](tasks/P3-08-version-matching.md) | Affected, not affected or unknown for a version | P3-01 |
| [P3-09](tasks/P3-09-matcher-and-findings.md) | Findings per vulnerability, asset and strategy | P3-05 to P3-08 |
| [P3-10](tasks/P3-10-prioritiser.md) | Four priorities from a decision tree | P3-09 |
| [P3-11](tasks/P3-11-intel-api-and-schedule.md) | Intelligence routes and the opt-in schedule | P2-05, P3-02 to P3-04, P3-10 |
| [P3-12](tasks/P3-12-exposure-console.md) | Exposure, Assets and Sources screens | P2-07, P3-11 |
| [P3-13](tasks/P3-13-hunt-from-finding.md) | A hunt for exploitation, started from a finding | P2-04, P3-11 |
| [P3-14](tasks/P3-14-leak-watch.md) | Breached accounts and leak-site mentions as findings | P2-05, P3-11 |

### P4 and P5

[`P4-MONITOR.md`](P4-MONITOR.md) (alerts, cases, triage, autonomy levels) and
[`P5-RESPOND.md`](P5-RESPOND.md) (response through a SOAR) are phase
specifications. Each ends with its card list; the cards are written when the
phase starts, because they depend on decisions listed at the top of each file.

## Shared references

| File | Holds |
|---|---|
| [`CONVENTIONS.md`](CONVENTIONS.md) | How a module, a test, a route and a view are written here |
| [`GLOSSARY.md`](GLOSSARY.md) | One meaning per term |
| [`DATA-MODEL.md`](DATA-MODEL.md) | The PostgreSQL schema, one migration per section |
| [`API.md`](API.md) | The REST contract of the new routes |

## What the cards build first, and what comes later

The target architecture in `docs/HUONG-PHAT-TRIEN.md` section 5 places the
collectors and the chat gateway in a separate network zone. The cards build
both inside the application process, behind the interfaces `Collector`,
`ChannelAdapter` and `ChatBackend`, so moving them out later changes where
they run and not how they are called. Three more things are deliberately left
for later and named where they are cut: operating-system package version
ordering (card P3-08), response status in web discovery (card P3-06), and
chat buttons (card CH-04 uses typed confirmations, which work on every
channel).
