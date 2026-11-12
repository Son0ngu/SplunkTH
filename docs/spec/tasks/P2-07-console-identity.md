# P2-07 · The console shows who you are and what you may do

| Depends on | Size | Risk |
|---|---|---|
| P1-03, P2-03, P2-05 | M | low |

## Outcome

The console shows the signed-in principal, their roles and the deployment's
operating mode. Screens and buttons a principal cannot use are absent, a `403`
is explained in words, and an auditor has an Audit screen. The server stays the
only thing that enforces access; the console only stops offering what would be
refused.

## Read first

- `docs/spec/CONVENTIONS.md`: Frontend views
- `docs/FRONTEND.md`
- `docs/spec/API.md`: `MeResponse`, `ModelStatusResponse`, `AuditRecordResponse`, `AuditVerifyResponse`
- `frontend/js/api.js`, `frontend/js/app.js` (`ROUTES`, the boot sequence), `frontend/js/ui.js`, `frontend/js/views.js`
- `frontend/index.html`, `frontend/styles/tokens.css`, `frontend/styles/app.css`

## Files

| Action | File |
|---|---|
| modify | `frontend/js/api.js` |
| modify | `frontend/js/app.js` |
| modify | `frontend/js/views.js` |
| modify | `frontend/index.html` |
| modify | `frontend/styles/app.css` |
| modify | `docs/FRONTEND.md` |
| modify | `tests/frontend-server.test.ts` (one test: the new static markers are served) |

## Contract

```text
// frontend/js/api.js
/** Loads GET /api/me once and caches it for the page. */
export async function me()
/** True when the cached principal holds the capability. False before `me()` resolved. */
export function can(capability)

// frontend/js/views.js
export async function audit()
```

Each entry of `ROUTES` in `app.js` gains an optional `capability`.

## Rules

1. On boot `app.js` awaits `me()` before it renders the first screen. When the
   call fails, the page shows `errorState` with the message and renders no
   screen.
2. The rail shows an identity block: display name, the roles joined by `, `
   (`no role` when the list is empty), and two pills: the operating mode
   (`sealed`, `sovereign`, `lab`) and, in auth mode `off`, a warning pill
   `single operator`.
3. A rail link whose route has a `capability` the principal lacks is not
   rendered. Opening its hash directly renders `emptyState` titled
   `Not available for your role` with the capability named in the text.
4. Route capabilities, by the `route` names of `ROUTES`: `hunts` `hunt.read`;
   `decisions` `data.unmask`; `proposals` `hunt.read`; `program` `hunt.read`;
   `data` and `baseline` `data.read`; the new `audit` `audit.read`. `overview`
   and `status` need none.
5. Action buttons follow the same rule: `New hunt` needs `hunt.start`; an
   approval's decision buttons need the capability of rule 9 in card P2-03;
   `Record review` needs `detection.review`; `Record to program` needs
   `program.record`. A button the principal may not use is not rendered.
6. `api.js` turns a `403` whose body has `capability` into an `ApiError` with
   the message `Your role lacks the capability <capability>.` Views show it
   through the existing `toast`.
7. In auth mode `proxy` the forms no longer ask for an operator or reviewer
   name and send none. In auth mode `off` the forms are unchanged.
8. A principal without `data.unmask` sees the summary form of a hunt: state,
   verdict, title and times, and an `emptyState` in place of the trace that
   says the evidence view needs `data.unmask`.
9. The Audit screen: a metric row (records, chain status from
   `GET /api/audit/verify`, head sequence), then a table of the newest 50
   records (time, actor, action, resource, outcome as a pill) with a
   `Load older` button. A broken chain is shown with `errorState` naming
   `brokenAtSeq`.
10. The overview's model tile shows the endpoints of `GET /api/model/status`:
    id, location, model, ceiling. Keys are never part of that response and
    never appear on the page.
11. All text enters the page through `h()`; no `innerHTML` is introduced.
12. `docs/FRONTEND.md` documents the identity block, the capability rule for
    navigation and buttons, and the Audit screen.

## Tests

The console has no browser test harness. This card adds one server test and a
manual check list.

`tests/frontend-server.test.ts`

| Test | Expect |
|---|---|
| serves the identity markers | `GET /` contains the element id `identity`; `GET /js/api.js` contains `export async function me` and `export function can` |

Manual checks, to be listed as done or not done in the report:

| Check | Expect |
|---|---|
| auth off | the rail shows `Local operator`, every link, and the pill `single operator` |
| a viewer through the proxy | no `New hunt` button, no Approvals link, no Audit link; a hunt page shows the summary and the note about `data.unmask` |
| opening `#/audit` as a viewer | the `Not available for your role` state |
| an auditor | the Audit screen lists records and reports the chain as intact |
| narrow window (below 720 px) | the identity block stays readable and the rail does not overflow |

## Done when

- The server test exists and passes; every manual check is reported.
- `npm run typecheck` prints nothing and `npm test` has no failure.
- `grep -n "innerHTML" frontend/js` prints nothing new compared to before the
  card.
