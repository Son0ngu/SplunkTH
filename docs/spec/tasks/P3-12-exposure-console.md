# P3-12 · Console screens for exposure, assets and intelligence

| Depends on | Size | Risk |
|---|---|---|
| P2-07, P3-11 | M | low |

## Outcome

Three screens make the intelligence work usable: **Exposure** lists the
findings by priority and lets an analyst decide one, **Assets** shows the
inventory and takes an import, and **Intelligence** shows the sources and
searches vulnerabilities. A screen with nothing to show says what will appear
and how to produce it; no sample numbers are drawn.

## Read first

- `docs/spec/CONVENTIONS.md`: Frontend views
- `docs/FRONTEND.md`
- `docs/spec/API.md`: Intelligence; Assets; Findings, leaks, watchlist
- `frontend/js/views.js` (an existing list screen and an existing detail screen), `frontend/js/ui.js`, `frontend/js/app.js`, `frontend/js/api.js`
- `frontend/index.html`, `frontend/styles/app.css`, `frontend/styles/tokens.css`

## Files

| Action | File |
|---|---|
| modify | `frontend/js/views.js` |
| modify | `frontend/js/app.js` |
| modify | `frontend/index.html` |
| modify | `frontend/styles/app.css` |
| modify | `docs/FRONTEND.md` |
| modify | `tests/frontend-server.test.ts` (one test: the new static markers are served) |

## Contract

```text
// frontend/js/views.js
export async function exposure()          // #/exposure
export async function findingDetail(id)   // #/exposure/<findingId>
export async function assets()            // #/assets
export async function assetDetail(id)     // #/assets/<assetId>
export async function intelligence()      // #/intel
```

## Rules

### Navigation

1. The rail gains a group **Intelligence** with three links: Exposure
   (`intel.read`), Assets (`intel.read`), Sources (`intel.read`). The
   capability rule of card P2-07 applies to links and buttons.

### Exposure

2. Layout, top to bottom: `pageIntro`; a row of four `metricCard`s with the
   open findings per priority (`act-now`, `prioritise`, `plan`, `track`); a
   filter row (status, priority) kept in the URL hash query; the findings
   table.
3. Table columns: priority (a `pill`), vulnerability id, asset, strategy,
   status (a `pill`), confidence as a percentage, due date. A row links to the
   finding. Rows arrive already ordered by the API.
4. Pill kinds: `act-now` danger, `prioritise` warning, `plan` info, `track`
   neutral; status `affected` danger, `under_investigation` warning,
   `not_affected` and `fixed` success, `risk_accepted` neutral. Colours come
   from the tokens.
5. With no finding the table is replaced by `emptyState`:
   `No finding yet. Import an inventory under Assets and run a source under Sources.`
6. A past due date on an open finding is shown with the danger colour and the
   word `overdue`.

### One finding

7. An 8 + 4 split. Left: the vulnerability (id, summary, CVSS, a KEV pill when
   set, EPSS as a percentage with its date, exploit-public flag); the reasons
   as an ordered list, exactly as stored; the affected ranges and paths of the
   vulnerability in a table.
8. Right: the asset tile (name, owner, criticality, Internet-facing), the
   component and its version, the linked hunt when there is one, and the
   decision form.
9. The decision form is rendered only with `finding.triage`: a status select
   (`affected`, `not_affected`, `fixed`, `risk_accepted`), a required comment,
   and a review date that appears and is required only for `risk_accepted`.
   It sends `expectedRevision`. A `409` reloads the finding and tells the user
   it changed.
10. A button `Hunt for exploitation` is rendered only with `hunt.start`. Until
    card P3-13 its route answers `404`; the button shows the server's message.

### Assets

11. The list: a table of name, kind, owner, criticality (a pill),
    Internet-facing, components, open findings, last seen; a search box.
    `emptyState` when empty:
    `No asset yet. Import a CycloneDX file or a CSV, or run discovery from web logs.`
12. With `asset.manage`, two forms in tiles beside the list: **Import** (asset
    name, kind, format, a text area or a file input read with `FileReader`)
    and **Discover from web logs** (index, sourcetype, site field, path field,
    lookback days). Each shows its result counts in a `toast` and reloads the
    list.
13. One asset: attributes with an edit form (`asset.manage`), a components
    table (name, version, ecosystem, source, confidence, observed), an
    exposures table (site, path, requests, observed), and its open findings.

### Intelligence

14. A table of sources: id, kind, last run, status (a pill), items, last
    error. With `intel.manage` each row has a `Run now` button that shows the
    result kind and reloads.
15. Below it a search: text box, a `known exploited` checkbox, minimum EPSS.
    The results table: id, summary cut to 140 characters, CVSS, KEV, EPSS,
    open findings. A row opens the vulnerability inline with its ranges and
    paths.
16. `emptyState` for an empty store:
    `No vulnerability stored yet. Run a source, or import a directory with npm run intel.`

### General

17. All text enters the page through `h()`. Summaries and reasons come from
    public sources and from the matcher; they are shown as text and are never
    turned into markup or links.
18. Every screen works at a width of 720 px: the bento collapses to one column
    and tables scroll inside their tile.
19. `docs/FRONTEND.md` documents the three screens.

## Tests

`tests/frontend-server.test.ts`

| Test | Expect |
|---|---|
| serves the intelligence screens | `GET /js/views.js` contains `export async function exposure`, `export async function assets` and `export async function intelligence`; `GET /` contains the three rail links |

Manual checks, to be listed as done or not done in the report:

| Check | Expect |
|---|---|
| empty store | each of the three screens shows its `emptyState`, with no number drawn |
| after an import and a source run | Exposure shows the finding with its priority pill; the four metric cards add up to the table |
| deciding a finding | the form saves, the status pill changes, the revision moved |
| accepting a risk without a review date | the form refuses and names the field |
| a viewer | no decision form, no import form, no `Run now` button |
| a stale tab | a decision from a second tab makes the first tab's save report the change |
| 720 px width | one column, no horizontal page scroll |

## Done when

- The server test exists and passes; every manual check is reported.
- `npm run typecheck` prints nothing and `npm test` has no failure.
- `grep -n "innerHTML" frontend/js` prints nothing new compared to before the
  card.
