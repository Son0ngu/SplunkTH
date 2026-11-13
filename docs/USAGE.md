# Usage — every feature and how to use it

This document lists everything SplunkTH does and the exact way to use it from
the web UI, the command line and the REST API.

- [1. Configuration](#1-configuration)
- [2. Web UI](#2-web-ui)
- [3. Running a hunt](#3-running-a-hunt)
- [4. Command line](#4-command-line)
- [5. REST API](#5-rest-api)
- [6. Knowledge packs](#6-knowledge-packs)
- [7. Artifacts on disk](#7-artifacts-on-disk)
- [8. npm scripts](#8-npm-scripts)
- [9. Troubleshooting](#9-troubleshooting)

## 1. Configuration

Copy `.env.example` to `.env`. `.env` is git-ignored.

| Variable | Required | Meaning |
|---|---|---|
| `DEEPSEEK_API_KEY` | one model is required | Key for a DeepSeek planner |
| `DEEPSEEK_MODEL` | no | Model id; adapter default otherwise |
| `DEEPSEEK_BASE_URL` | no | OpenAI-compatible base URL |
| `MODEL_BASE_URL`, `MODEL_NAME`, `MODEL_API_KEY` | no | Any OpenAI-compatible server (vLLM, llama.cpp, Ollama, a hosted API). Each takes precedence over its `DEEPSEEK_*` counterpart; a base URL without a key is a local server. Setting the URL or the key makes the console use provider `openai-compatible` |
| `MODEL_HEADERS` | no | Extra request headers some gateways require (a session or client id), as a JSON object of strings, for example `{"x-opencode-session":"splunkth-planner"}`. `Authorization` is refused: the key goes in `MODEL_API_KEY` |
| `STRONG_MODEL_BASE_URL`, `STRONG_MODEL_NAME`, `STRONG_MODEL_API_KEY`, `STRONG_MODEL_HEADERS` | no | The model that reads a brief the keyword table and the approved phrases leave unread ([How a brief is read](#how-a-brief-is-read)). Any OpenAI-compatible server; `STRONG_MODEL_NAME` is required with the URL. Unset, briefs are read without a model |
| `POC_MODEL_BASE_URL`, `POC_MODEL_NAME`, `POC_MODEL_API_KEY`, `POC_MODEL_HEADERS` | no | The model that reads advisories and PoCs into observables ([Exploit intel](#exploit-intel)). Its own OpenAI-compatible server, so it can differ from the brief reader; unset, it falls back to `STRONG_MODEL_*` |
| `MODEL_STRUCTURED_OUTPUT` | no | `off` (default), `json_object` or `json_schema`: constrain the planner's reply on a server that supports it ([Limits of one hunt](#limits-of-one-hunt)) |
| `SPLUNKTH_MAX_APPROVAL_MODE` | no | Highest approval mode allowed: `manual`, `plan` or `auto` (default `auto`). A value that is not a mode stops the server |
| `SPLUNKTH_HUNT_MAX_SEARCHES` | no | How many searches one hunt's planner may order: a whole number from `5` to `50` (default `15`). Two thirds may be rankings and a third raw reads, and the planner gets two turns per search; the system's own looks (time profile, samples) are counted apart. A value out of range stops the console at start |
| `SPLUNK_MCP_ENDPOINT` | yes | Splunk MCP URL. `http://` only for loopback; remote must be `https://` |
| `SPLUNK_MCP_INDEXES` | yes | Comma-separated index allowlist. Wildcards are refused |
| `SPLUNKTH_LAB_INDEX` | no | The one index a lab sends its telemetry to, read by a lab check ([Exploit intel](#exploit-intel)). SplunkTH does not require it in `SPLUNK_MCP_INDEXES` (keep it out where hunts must not read lab data), but the MCP server's Splunk account must be able to search it: a refusal there makes the check `inconclusive` with the provider's reason. Unset: a lab check answers `409` |
| `SPLUNKTH_POC_LAB` | no | `on`/`off` (default `off`): lab kits ([Lab kits](#lab-kits)). Off, every `/labs` route answers `403`. On with `SPLUNKTH_AUTH=off` and self-approval off, the server refuses to start: one identity cannot have a second person approve |
| `SPLUNKTH_LAB_SELF_APPROVE` | no | `on`/`off` (default `off`): the person who asked for a kit may approve it; each such approval is recorded as self-approved |
| `SPLUNKTH_POC_LOOKUP` | no | `on`/`off` (default `off`): a kit's research reads NVD, the GitHub advisory database, the CVE Program record and up to three patches a public reference names. Only the CVE id and a public `owner/repo/commit` leave, but each lookup tells those services which CVE you are looking at. Off, the kit sees only the set's source and text you add |
| `SPLUNKTH_POC_LOOKUP_GITHUB_TOKEN`, `NVD_API_KEY` | no | Raise the GitHub and NVD rate limits for the lookup; unset, it runs unauthenticated |
| `SPLUNK_MCP_ESTATE_WINDOW` | no | `earliest,latest` ISO instants for data whose "now" is not the wall clock |
| `SPLUNKTH_KNOWLEDGE_PACK` | no | Path to your estate's knowledge pack ([section 6](#6-knowledge-packs)) |
| `SPLUNKTH_AUTH` | no | `local` enables database users, revocable sessions, CSRF and RBAC; `off` is single-operator development mode |
| `SPLUNKTH_DATABASE_URL` | with local auth | PostgreSQL for console users/sessions and the cross-hunt graph ([The database](#the-database)). Unset with auth off: hunts run, cross-hunt views answer "unavailable" |
| `SPLUNKTH_TEST_DATABASE_URL` | no | The database `npm run test:db` uses, in throwaway schemas |
| `SPLUNKTH_UI_PORT` | no | UI port, default `4718` |
| `SPLUNKTH_UI_TOKEN` | no | Fixed UI token (16+ characters); random per run otherwise |

The Splunk credential belongs to the MCP server. SplunkTH is only told an
endpoint. If that server listens on the Splunk host's loopback, forward it:

```bash
ssh -N -L 127.0.0.1:3008:127.0.0.1:3008 user@splunk-host
```

## 2. Web UI

Start it with `npm run frontend` and open `http://127.0.0.1:4718/`.
`Ctrl/⌘+K` opens the navigation palette; the button at the top right switches
between the dark and light themes.

With `SPLUNKTH_AUTH=local`, sign in first. The account control at the bottom of
the rail opens Profile, Appearance, System status and Sign out. The
profile screen shows the effective roles/capabilities and changes the password;
changing it revokes every other session belonging to that user.

An account holding `admin.platform` (the built-in role `admin`) sees **Access**
under Administration. There it creates accounts, gives them roles, disables
them or sets a new password, and defines roles: a role is a label and a set of
capabilities chosen from the catalog, grouped by area (hunting, data,
monitoring, response, intelligence, administration). The permissions matrix
shows what every role grants. Built-in roles are read-only; an added role can
be changed, and deleted once nobody holds it. A change that would leave no
active account able to manage access is refused.

Create or reset a local user from a terminal. The password prompt does not put
the password in the process arguments, shell history or database in plaintext:

```bash
npm run user:create -- analyst "SOC Analyst" "analyst-t2"
```

| Screen | Use it to |
|---|---|
| **Overview** | See readiness, run counts, the review queue, seven-day activity and recent runs; click a run to open its summary in place |
| **Agent hunts** | Submit a threat brief, watch the live trace and graph, cancel a run, decide a proposed finding, hand a run to the program, export a run as `.txt`, `.json` or `.xlsx`; click a past run to open its summary in place |
| **Decision queue** | Approve, scope-approve, send back or deny a plan or an exact guarded query |
| **Proposals** | Read a detection proposal's rule, validation and backtest; record a review |
| **Program** | Read executions, candidates, the gap register and the report; record a program hunt |
| **Data plane** | Discover live indexes and sourcetypes; find which sourcetypes carry a field |
| **Baseline** | Run one bounded behavioural profile and read its outliers |
| **System status** | Check evidence, model and knowledge readiness and the active limits |
| **Whitelist** | Whitelist rules analysts write (a named set of addresses, ranges or exact values, with the reason they are trusted): propose one, and approve or revoke (`soc.manage`). Below them, the routines proposed by checks an analyst ordered: approve (a label in hunts for 30 days) or revoke an entry (`soc.manage`) |
| **Access** | Accounts, roles and the permissions matrix (needs `admin.platform`) |
| **Profile** | Your identity, roles, capabilities and password |

The hunt graph has three views: **This hunt**, **Selected** (several hunts
compared) and **All hunts**. In the last two, **Entities** sets how many
entities are drawn (All, or Top 40 to Top 1000, remembered in the browser);
the most important are kept: drilled into, then outliers, then the most
active. A run's execution receipts are folded; the fold's title says how many
need SOC review.

### The hunt summary

A finished run shows a **Hunt summary** above its trace. The hunt writes it
itself from its own records, so every number can be checked against a search
in the table below it:

| Part | Shows |
|---|---|
| Statistics | Searches run (aggregate, raw-event, time-profile, failed), events counted, raw events read, sources searched and the period they covered, planner turns with the refused and unanswered ones |
| Verdict | The status, why the run stopped, and the analyzer's reason |
| Proposed finding | One block per entity the planner named (up to five): the entity, the conclusion it proposes, the planner's sentence, and a table of measurements (search, source, question, window, value, ratio to median, population) |
| Measured suspects | Every entity the rules measured as an outlier on a dimension the brief claims, and every rarity lead, marked *named* or *not named* by the planner, and *whitelisted* when an analyst's label is on it: code's list, never a verdict |
| Lessons | Only when earlier hunts taught one: what hunts of the same kind of brief measured before an analyst confirmed their finding (the source and the search's shape: its measure, its grouping and the fields it was narrowed on, with every value left out). Hints the planner was shown; they name no entity, and the planner is not shown the earlier hunt's title |
| Investigation ledger | Every entity the hunt measured or aimed a search at, paged, in four groups: *investigated*, *whitelisted*, *stands out* and *measured*. See [The investigation ledger](#the-investigation-ledger) |
| Searches, Measured, Entities that stood out, Evidence read, Activity peaks | What was traced |
| Seed coverage | Only for a hunt started from an observable set: per value, `observed` (a completed search of that value alone matched events), `searched, not observed` (a completed search of that value, alone or beside other values of the set and narrowed by nothing else, matched none) or `unknown`, with the sources and the period each state was read from. *Not observed* holds only for those sources over that period: a hunt that read the last two weeks says nothing about the week before, and other sources were not searched. Counts per state, never a percentage |
| Not established | What the hunt left open |

A **proposed finding** is the planner's conclusion about one entity; a
conclusion may name up to five (`entityId` and `findings`), because a hunt
often surfaces more than one actor. For each, the planner supplies the entity,
the searches that measured it and one sentence;
the numbers in the table are read by code from those searches' results. The
finding is labelled either *carried by the evidence rules* or *the planner's
judgement of the measurements*. An analyst answers it with **Confirm finding**
or **Reject finding**, giving a name and an optional note, finding by finding.
Each answer is recorded once, beside its proposal, with who gave it and when. It does not
change the hunt's verdict: a finding the rules did not carry stays a proposal a
person confirmed, and the verdict stays what the evidence carried.

Runs from before summaries existed show the page as before, without the
section.

### Exporting a hunt

The **Export** buttons on a run save it as a file, at any point of the run:

| Format | Holds |
|---|---|
| `.txt` | A report to read or attach: summary, findings, every query with its SPL, entities, the trace |
| `.json` | The same content as a structured record (`format: "splunkth-hunt-export"`, `version: 1`) |
| `.xlsx` | A workbook with one sheet each for Summary, Trace, Queries, Findings and Entities, and `Ledger` for a hunt that kept one |

Each format carries the hunt summary's statistics and what it left open. When
the hunt proposed a finding, the report and the workbook gain `Finding` (the
entity, the proposed conclusion, its kind, the planner's sentence and the
analyst's decision) and `Measurements`; the record carries the whole `summary`
and a `findingDecision`. A hunt that kept an investigation ledger exports it
whole in the workbook (`Ledger`: one row per entity, with the investigations
ordered since) and the record (`ledger`); the report lists its 50 strongest
entities and says how many more the other two formats hold.

The content is read from the stored run, its events and the hunt graph; nothing
is searched again. The export uses the hunt's graph at its default size (120
entities, most important first) and says how many it left out. Every text cell of the workbook is stored as text, so a
value that came from telemetry and starts with `=`, `+`, `-` or `@` opens as
text and is never evaluated as a formula. The export holds entity values and
trace lines, so treat the file like the data it came from.

### Agent hunts

1. Fill in **Threat ID**, **Source type**, **Investigation title** and **Threat
   context**. Describe behaviour and the question; do not write SPL.
2. Choose an **Approval mode** (below) and, for Plan or Auto accept, give your
   **Operator ID**: the mode decides in your name.
3. Press **Start agent hunt**. The run is durable from that moment: closing the
   tab does not stop it.
4. In Manual and Plan mode the run pauses at `awaiting-plan-approval`. Follow
   **Review SOC decision**, or switch the mode in the run panel.
5. Watch the trace. The chips filter it into Planner, Permission, Query and
   Analysis events. Each query line shows the exact guard-approved SPL. The
   trace keeps your place while it grows: it follows new lines only while you
   are at its end, and otherwise shows a **↓ n new** button.
6. Watch the **Hunt graph** (below the run panel).
7. When the run ends, the result shows the verdict. An inconclusive run shows
   what was checked, the evidence and its limits, why it was not proven, and
   the next SOC action.

#### Approval mode

| Mode | A person decides | Accepted without asking |
|---|---|---|
| **Manual** (default) | The plan and every raw-evidence search | Nothing |
| **Plan** | The plan | Evidence searches inside the approved plan |
| **Auto accept** | Nothing in the ordinary course | The plan and evidence searches inside the index allowlist |

In every mode these still wait for a person: an index outside the plan (scope
expansion), a query that uses `join`, `transaction`, `map` or a wildcard index,
a request for SOC context, and the review of a detection proposal.

A mode never widens what a hunt may do. The query guard, the index allowlist
and the budgets apply to every search in every mode; the mode only removes the
click for requests that are ordinary. Each automatic decision is stored as a
real approval, with the exact SPL, under the operator `auto:<who set the mode>`.

The mode can be changed while a hunt runs, from the run panel. A hunt that is
waiting continues at once when the new mode covers what it waits for.

A deployment can set a ceiling with `SPLUNKTH_MAX_APPROVAL_MODE`. A mode above
it is greyed out in the console and refused by the server with `403`, and a
hunt recorded in a higher mode acts in the allowed one.

#### Hunt graph

A 3D graph of the selected run, built by the server from the run's durable
events and updated while the run is live.

| Node | Shape | Meaning |
|---|---|---|
| Hunt | circle with a state ring | The run and its verdict |
| Hypothesis | diamond | What the queries test |
| Query | rounded square, ring = state | One guarded search: its SPL, numbers, approval |
| Telemetry | hexagon | An index and sourcetype some query searched |
| Entity | circle | A value an aggregate surfaced; amber = outlier of its field, orange = an evidence search drilled into it |
| Finding | triangle | An analyzer assessment and the query it rests on |

Drag to rotate, shift-drag (or right-drag) to pan, click the graph and then
scroll to zoom, double-click a node to centre it. Click a node to see what it
is, its numbers, and everything it is connected to; each connected node is a
button. The **Jump to node** menu lists every node for keyboard use. The chips
hide and show node kinds. Arrow keys rotate, `+` and `-` zoom, `F` fits.

The graph draws only when something changed, stops once its layout has
settled, and does not draw while it is scrolled out of view. It shows at most
120 entities, largest first; an entity that was drilled into is always kept.

**Across hunts.** A node's panel lists the **other hunts that met it** (the
same entity, telemetry or hypothesis) and how: drilled into, an outlier, seen,
searched. The overview lists **related hunts**: those that share a node with
this one, and those one step further, reached through an entity of a hunt in
between. Each is a link that opens that hunt.

The **All hunts** switch draws every hunt in one graph. A node between two
hunts is something both met. Entities appear when two hunts met them or one
drilled into them or found them an outlier; the newest 40 hunts are drawn.

Hunts recorded before the event log existed are drawn from their trace lines,
so they take part in both views. Their queries, telemetry and drilled entities
are recovered; the entities an old aggregate surfaced were never stored and
stay unknown.

Both cross-hunt views read an index kept in PostgreSQL
([The database](#the-database)). Without a database, or while it is down, they
say `unavailable` with the reason and every hunt keeps running; they return by
themselves when the database does.

### Decision queue

Each card shows the reason, indexes, lookback, remaining budget, risk flags, the
exact guarded SPL and a request digest. Enter an operator id and a comment, then
choose:

A plan card also shows **Brief read as**: the telemetry concepts, the
dimensions that must stand out and the side of the acting source, each pressed
when it was read, with who read it (keyword table, approved phrase, reading
model) and the words of the brief it came from. Press differently before
**Approve plan** to change what the hunt searches and what a supported verdict
must measure; only values on the lists are accepted. A need no concept covers
(running out of memory, say) is shown as *Not searchable yet*.

| Button | Effect |
|---|---|
| Approve plan / Allow exact query once | Authorises this one request |
| Allow matching scope | Authorises later requests with the same scope in this run |
| Request revision | Returns a plan; add SOC context to get a new one |
| Deny | Refuses the request; the run records the denial |

A decision made against an out-of-date run revision is refused and the queue
reloads.

### Exploit intel

From what you already have about a vulnerability to a hunt for it. Paste an
advisory, writeup, report, patch or public PoC, give it a title and a source
kind, and press **Read observables**. The text is masked (addresses, emails,
host names, accounts) and read by the reading model as text. The server never runs a PoC, a container or a kit. With `SPLUNKTH_POC_LAB=on`, the reading model may write a benign reproducer for an isolated lab: it triggers the flaw and leaves only a marker from a closed list. Code scans it, a person holding `lab.approve` approves it, and only then can it be downloaded. It lists what exploitation leaves in logs:

| Stage | Kinds |
|---|---|
| attack | `uri-path`, `query-parameter`, `http-method`, `user-agent`, `request-marker` |
| post-exploitation | `process-name`, `parent-process`, `command-line-marker`, `file-path`, `registry-key`, `network-destination` |

Every value is copied from the source and checked against it; the quote beside
it shows where. The same source pasted again opens the set it made. Untick the
values too generic to search (a bare `/index.php`, a common header), then
**Approve kept**. **Start hunt** creates a hunt (it waits for plan approval as
any other) whose brief names the kept values, whose reading searches the
telemetry of their kinds, and which starts from each value as an entity
`observable:<value>`: narrowing to one searches the value as a literal in
every source.

Replay the PoC only in a lab that sends its logs to Splunk. On an approved set,
**New lab run** makes a run and shows its marker (`splunkth-lab-<correlation id>`): put it
into what you send, for example at the end of the User-Agent, so the lab's
events can be told from anything else. Afterwards report the run under
**Report run**: when it started and ended, and what the target showed (a
response, a file listing, a command's output). The reproduction reads
`verified` only when that text holds the marker, `inconclusive` when text was
pasted without it, `failed` when you report the flaw was not reached,
`attempted` when it ran and nothing was shown, and `not-tested` until then (a
proof is at most 4,000 characters: paste the part that shows the marker).
Telemetry reads `not-checked` and detection `not-tested` until a check.
**Check** then searches the lab index (`SPLUNKTH_LAB_INDEX`)
over the run's period:

| Column | Reads | Meaning |
|---|---|---|
| Telemetry | `observed`, `not-observed`, `inconclusive` | Whether any event in the lab index carries the run's marker |
| Detection | `matched` | A kept value was found in an event that also carries the marker |
| | `not-matched` | The run's telemetry arrived and no kept value is in the index for that period |
| | `inconclusive` | Anything else: the telemetry did not arrive, a value was seen without the marker, or a search did not complete |

"What the check saw" lists each search and its count. A value *seen, not tied
to this run* is common for what success leaves on the target (a process, a
file): those events rarely carry what the request carried. Hunt the lab's index
as well, and record under **A hunt of this run** whether that hunt caught it.

### Lab kits

With `SPLUNKTH_POC_LAB=on`, an approved set shows **Lab kits**. Choose one of
the set's CVEs, say what target you will run (an image with its `sha256:`
digest, port and version, or a target you run yourself with its version),
optionally add text, and press **Make lab kit**. A target and its version are
required: a kit is a reproducer, and without them none can be made. The kit is made in the
background and the list refreshes until it is done.

The reading model is shown the set's masked source, your added text (masked
too) and, with `SPLUNKTH_POC_LOOKUP=on`, the CVE's public records and patches as
fetched: they name nothing of your estate, and the mask would read the code of
a patch as host names. It
quotes evidence and may write a reproducer; code decides the rest:

| Result | When |
|---|---|
| `benign reproducer`, `proposed` | Mechanism and trigger are quoted word for word from a source, a target is given, its version is in the affected versions (or quoted when no record lists them), and the reproducer has a known form and passes the scan |
| `insufficient evidence`, `inconclusive` | Short of a reproducer — nothing that reaches the flaw is quoted, or the model itself judged the evidence insufficient (code never grants more than the model judged); no files |
| `blocked` | The scan stopped the reproducer (a shell, a download, persistence, deletion, credentials, a URL or address in a script, a request step that points at a host outside the lab, a long encoded blob, an import off the list, `os` under another name); no files, never downgraded |
| `failed` | The model did not answer or answered badly; not a judgement on the evidence. Make a new generation |

| Kit | Files |
|---|---|
| benign reproducer | `README.md`, `poc.py`, `commands.sh`, `expected.json`, `assessment.json`, `research.json`, `safety-report.json`, and `compose.yaml` for an image target |

No file holds a search. An `http-request` reproducer is rendered into `poc.py` by code; a
`python-script` one is the model's text. The scan is best-effort and proves
nothing: **Read files** shows every file, and the approver is the control.
**Approve these files** is under the files, so it is pressed with them open; it
needs `lab.approve` and, because an approval is of files read,
`intel.manage` as well; it approves exactly those files (their digest)
and is refused to the person who asked for the kit unless
`SPLUNKTH_LAB_SELF_APPROVE=on`. Only then does **Download** save the files.
**Withdraw** on an approved kit takes the approval back: the kit reads
`rejected`, its files are no longer downloaded, and its note keeps who had
approved it. Copies already downloaded are not recalled.
Run them only in an isolated lab: an image kit's `compose.yaml` puts target and
client on a network with no way out and publishes no port; an external target
is yours to isolate, and its URL is never stored. Create a lab run (it may
name the kit: **New run with kit** on an approved kit does) before running the
kit, and set `CORRELATION_ID` to the run's correlation id, the part of its
marker after `splunkth-lab-`. An image kit's `commands.sh` waits up to a minute
for the target to listen before it runs the client, and takes the target down
however the run ends.

What a kit does not do, and what the controls are worth:

- A benign reproducer is still a PoC written by a model. The scan is
  best-effort; the person who approves is the control. The list of proof
  commands (`echo <marker>`, `touch /tmp/<marker>`, `id`, `whoami`,
  `hostname`, `uname -a`) is what the model is asked to keep to: the scan
  refuses the commonest commands outside it, it cannot show that only those
  run.
- What the scan reads, and what it is known to miss. A request step is read as
  written and URL-decoded once (`%20`, `+`), so `rm%20-rf` in a path is seen;
  a command encoded twice (`%2520`) or spaced with `${IFS}` is not. In a
  script, `from os import …` and `import os as …` are refused, since calls are
  read as `os.<name>`; `o = os` and `getattr(os, …)` are not seen. It also
  refuses some harmless code: a slice with a step (`x[::2]`) reads as an IPv6
  address, and a comment that says "import the payload" reads as an import.
  Rewrite and make a new generation.
- A blocked kit has no files, but the model's answer is kept and anyone with
  `intel.manage` can read it (**Read answer**), to see what was refused.
- The CVE lookup is a collector of its own, ahead of the intelligence
  collectors that are not built yet (cards P3-01, P3-03); it will be folded
  into them.
- Anyone with `intel.manage` can read a kit's files before it is approved, and
  a downloaded kit can leave the lab. The approval is a process control, not a
  barrier.
- The reading model may refuse to write a reproducer; the kit then reads
  `failed` with its reason, or `insufficient evidence` when the quotes do not
  reach the flaw. Answers differ between runs of the same input.
- Neither the kit nor the console sends the target's logs to Splunk: the lab
  needs its own forwarder into `SPLUNKTH_LAB_INDEX`, running while the kit
  runs. An image kit's `commands.sh` takes the target down when the run ends,
  and its container's logs go with it. Without a forwarder, a check reads
  `not-observed`.
- The set's source and each text you add are masked separately, so `<IP_1>` in
  one and `<IP_1>` in another may stand for different addresses. Public
  records and patches are not masked: they are sent to the reading model as
  fetched.
- A `matched` value needs an event that carries both the value and the marker.
  What success leaves on the target (a process, a file) rarely carries the
  request's marker, so it often reads `seen, not tied to this run` and the
  detection `inconclusive`. `not-matched` holds only for the lab index and the
  run's period.
- The version check compares dotted numbers only; a version it cannot compare
  (`2.3.0-rc1`) does not make a reproducer. Nor does it tell products apart:
  NVD's operating-system and hardware entries are left out (a distribution's
  release number is not the software's version), but two applications listed
  for one CVE are not told from each other. Each kit row records who asked and
  who decided; there is no general audit log yet (card P2-05).
- The reading model may take minutes (ten at most) to answer; the kit is made
  in the background and reads `generating` meanwhile.

### Brief vocabulary

Phrases briefs are read with, each meaning one concept, dimension or side. The
reading model proposes the words it relied on; an analyst with `soc.manage`
approves or rejects each. An approved phrase reads every later brief at once,
without the model; a rejected one is never applied and never proposed again.
Below the phrases, the needs briefs asked for that no concept covers, most
asked first: what to build next.

### Proposals

Open a proposal to see the rule, its validation result, the backtest over a
window disjoint from the hunt's own, and the existing-detection reading. Record
`approve`, `reject` or `needs-work` with a reviewer id. A review is immutable for
that proposal digest. Nothing is deployed.

## 3. Running a hunt

A threat document is JSON:

```json
{
  "id": "intel-2026-014",
  "kind": "threat-intelligence",
  "title": "High-volume vulnerability scanning against public web applications",
  "text": "Hunt HTTP telemetry for external sources with abnormally high request volume, broad URI coverage or repeated requests to administrative paths."
}
```

`kind` is one of `threat-intelligence`, `cve`, `poc`, `idea`, `existing-rule`.

### How a brief is read

Before its plan, a brief is read for three things: the telemetry concepts it
needs, the dimensions it says stand out (`volume`, `breadth`, `length`,
`linkage`) and the side of the acting source (`external`, `internal`).

1. The keyword table, as built in.
2. The approved phrases of the brief vocabulary (whole words, any language).
3. When those leave no concept or no dimension and a reading model is
   configured: the reading kept for the same brief, or else the model, asked
   once with the brief masked. The hunt then waits in `queued` ("reading the
   brief") for up to 60 seconds.

The model only chooses from the lists and must quote the brief for each choice;
anything else is dropped. The side is where the **actor** is (the client that
sends, the host that downloads or runs), never where a destination or a remote
site is: workstations fetching from outside sites act from inside. A brief
about something rare or a one-off claims no dimension for that (rare is the
opposite of volume); see the roadmap's limits. Where the table and the model
disagree on the side, no side is assumed. A model that fails leaves the table's reading, with the
reason shown on the plan. The analyst may change the reading when approving
the plan, and the hunt acts on the approved one.

Masking replaces IPv4 and IPv6 addresses, emails, names with a dot
(`web01.corp.local`), `DOMAIN\user` and the user in `\Users\<name>`. A host
name without a dot (`web01`) is not recognised: keep such names out of a brief
sent to a remote model.

### What the agent may do

The planner chooses one action per turn from a closed set:

| Action | Purpose |
|---|---|
| `FORM_HYPOTHESIS` | State the falsifiable claim, its observables and benign alternatives |
| `REFINE_HYPOTHESIS` | Revise the claim; the earlier wording is kept |
| `LOOKUP_KNOWLEDGE` | Ask the knowledge plane about telemetry, fields, detections |
| `VERIFY_TELEMETRY` | Profile live sourcetypes and fields for the needed concepts |
| `RUN_AGGREGATE_SEARCH` | Count by a dimension; results arrive ranked with outlier statistics |
| `RUN_EVIDENCE_SEARCH` | Retrieve a bounded raw sample for entities an aggregate surfaced |
| `CONCLUDE_HUNT` | Propose a conclusion; refused unless the analyzer's verdict carries it. A finding on an address that sits on the other side of the estate than the brief places the actor (an internal address when the brief describes an external source, or the reverse) is refused: it is somebody else's activity |

Three optional arguments make discovery possible on an unfamiliar estate:

- `measure: "distinct"` with `measureField` makes an aggregate count the
  different values of a field per group (`stats dc(<field>) as count by …`):
  the breadth of each entity, ranked against its peers.
- `candidateEntityIds` on an aggregate narrows it to an entity already
  surfaced, so the agent can group that entity by a second dimension.
- `windowEndOffsetSeconds` ends the window that many seconds before the
  estate's newest event, so the agent can sweep earlier slices.

**The estate decides what can be asked.** Beside the named concepts, every live
sourcetype is a telemetry source under its own name, and every field its events
were seen to carry (up to 64 per sourcetype, fullest first, without the
platform's own `date_*`, `punct` and similar) can be grouped, measured and
narrowed on. A hunt about DNS, file shares or the registry therefore needs no
change to the code: the agent reads the field names and chooses.

- There is no free-text filter. The agent filters by surfacing a value with an
  aggregate and passing its id in `candidateEntityIds`. A ranking inside such a
  filter is still a ranking, and the observation records the filter. Ids of
  different fields narrow together; ids of one field, and the values a hunt
  was started from, are alternatives. The filter is worded the way the search
  is built: `(uri_path="/a" or uri_path="/b") and method="POST"`, or
  `("x" or "y")` for two starting values, where an event with either matches. An
  entity first measured inside a filter carries that filter (`within`) beside
  its numbers, and takes the whole-population measurement as soon as one
  exists. In the planner's list and in the summary's *Entities that stood
  out*, entities measured among all their peers come first and those measured
  inside a filter after them; each kind keeps room of its own (25 and 15 of
  the planner's 40, 8 and 4 of the summary's 12), so a drill-down's entities
  and the estate's outliers do not crowd each other out.
- A value that holds `*` is not narrowed to, left out or followed: a search
  reads `*` as a wildcard and has no way to escape it, so the search would
  count other values too. The action is refused with that reason. A value that
  holds a quote or a backslash is searched as written.
- An action the code refuses is shown to the planner on its next turn: what it
  sent and why it did not run. A planner that is not told sends it again, and
  a few refusals in a row end the hunt.
- An entity passed to a search on a *different* source is followed there by
  its value: where that source has no field of the entity's name, the value is
  searched as a quoted literal. `RUN_EVIDENCE_SEARCH` takes an optional
  `concepts` to name that source; without it, raw events come from the source
  that surfaced the entity.
- A value followed into another source and found there is recorded as a
  `linkage` observation, shown in the summary (`… also present in …`). Several
  values followed in one search are alternatives: events that come back show
  that one of them is there and not which, so no link is recorded for any of
  them, and the search does not count as a measurement of one of them in a
  finding (an empty result still shows that none is there). A brief
  that speaks of stages ("followed by", "subsequently", "correlate", "chain")
  claims linkage. **The evidence rules do not carry such a claim**: a value in
  two sources shows it in two places, not that one stage followed the other or
  on which host, and an address or a host is in every record of what it did.
  The planner may conclude with the entity and the searches that measured it;
  that is a proposed finding, the verdict stays `inconclusive`, and a person
  decides. (Until TH8 a link plus a read of the linked events gave `supported`;
  in a round of fifteen hunts that rule carried four verdicts, and three of
  them were on the wrong entity.) Measuring the order of two stages on one host is on the roadmap.

**Routine behaviour.** The hunt does not check routine by itself: a hunt that
surfaces a hundred entities would read millions of events. The analyst orders
the check for the entity worth it, with **Check** in the summary's *Entities
that stood out* table. The check reads that entity's events per day in the
source where it stood out: three days back first, then a week, then up to a
month, stopping at the first day it was absent (a day the whole source was
silent does not count against it). Each step is at most a week, guarded like
any search. Present on every day of at least a week (a month when the history
holds one), and the hunted period no more than ten times its usual day: the
check then reads once more what the entity's events carry in the hunted
period. An address outside the estate among them (`daily, talks outside`) is
how a persistent implant beacons, and such an entity is never proposed. A clean
daily routine is **proposed** as known benign; nothing changes until an analyst
approves it. An address outside the estate is never judged or proposed: it is
not fixed to one party. The result appears in the summary's **Routine
behaviour** table and in the export; the verdict is not changed.

With a database, proposals wait on the **Whitelist** page. An approved entry
is in force for 30 days. A revoked entry is marked as revoked in later hunts.

### Whitelist

A whitelist is what you know about your own network that a hunt cannot: a
privileged-access gateway every administrator goes through, a lab range, a
partner's addresses, a backup account. Two things put an entity on it, and
both need a person:

| Origin | How | In force |
|---|---|---|
| A whitelist rule | On the **Whitelist** page: a name, the reason these values are trusted, and 1 to 50 members (an address, a CIDR range of at least `/8`, or an exact value such as an account or a host name). Anyone who may start a hunt proposes; `soc.manage` approves | 90 days from approval, then listed and no longer applied |
| A routine known benign | A routine check an analyst ordered measured a clean daily routine; `soc.manage` approves the proposal | 30 days |

An address matches a rule when it lies in one of its addresses or ranges of
the same family, **in a field the estate's profile shows holding addresses**:
the same text in a field a client writes freely (a user agent, a name) is not
that address and gets no label. Any other member matches by its exact text,
whatever the case, in whatever field the value appears; a rule for an account
or a host therefore also labels the same text met in another field. An IPv6
member that reaches the IPv4 addresses as IPv6 writes them (`::ffff:0:0/96`) is
refused: name the IPv4 address or range itself.

A whitelisted entity **stays in every ranking and list, with its numbers and
the label**: nothing is hidden. What changes is that the hunt does not
investigate it by itself: a search narrowed to it, or a read of its raw events,
is refused when it would run, and the planner is told to rank again without it
(`NOT field="value"`) and look at who stands out behind it. The summary's *Not
established* names the whitelisted entities that stood out and were not
investigated, and an analyst can order the investigation of any of them from
the ledger. A value an analyst told the hunt to follow (a seed from an
observable set) is followed, whitelisted or not.

A rule has a `condition`: what a search can check about its reason. `none`
states nothing checkable. `isolated` says the members talk only to each other
(a lab range), and a hunt that meets a member checks it once per rule and
source, with two searches of its own, in a source whose events carry the two
ends of a connection. The two ends are the fields the source's mapping gives
its source and destination roles, when the profile shows both holding IP
addresses; a source whose mapping names no such pair is still checked when
exactly two of its fields hold only IP addresses (a hardware address is not
one, and a second name for the same end, such as the client's address under two
names, is left out). Members in one field beside an address outside the rule in
the other, then the reverse. A member either search returns **loses the label
in that hunt**, in whatever field an earlier ranking labelled it, and is
investigated like any other entity; the summary names it and the ledger shows
why. The check reads the window of the ranking that first met a member, and
its two searches are on the hunt's trace as discovery searches, authorised
like any other.

The label is applied and said to be *unverified*, each case by name in *Not
established*, when the source has no address pair, when the rule has no
address among its members, when a search does not complete (one direction
unread leaves the members it did not return unverified), when the member is a
name and not an address (the check compares addresses), and past the two
rule-and-source pairs a hunt checks by search. A rule's members are fixed: to
change them, revoke the rule and propose another. When the rules or the
known-benign entries cannot be read, the hunt applies no label from them and
its summary says so.

A routine known benign was approved in one source: its label stops a search of
that source and no other. A whitelist rule covers its values wherever a hunt
meets them.

Hunts started from the command line (`npm run hunt`, `npm run eval`) read no
whitelist: they apply no label.

### The investigation ledger

A hunt ranks many entities and looks closely at a few. The summary shows the
dozen that stood out most; the **Investigation ledger** block of a finished
hunt keeps the rest, so you can see who ranked behind them. Entities measured
among all their peers come first, strongest ratio first; then those measured
only inside a filter (a row then says `inside src_ip="…"`: its numbers compare
it with that filter's values, not with every entity of its field):

| Group | Holds |
|---|---|
| Investigated | An entity a search of the hunt was aimed at and returned something for (narrowed to it, described it, read its raw events, followed its value), or that an analyst investigated since with at least one search that completed. An attempt that read nothing leaves the entity in its group, and the row still lists the attempt |
| Whitelisted | An entity under a whitelist rule or a known-benign entry in force **now**: listed with its numbers, not investigated by the hunt. A rule revoked or expired since the hunt no longer counts, so its members are open again; when the rules cannot be read, the label the hunt applied stands |
| Stands out | Ten times the median of at least five peers, and not looked at yet. Every such entity is here, however many there are |
| Measured | Ranked among its peers, and no more |

**Investigate** on a row, or **Investigate next 3** (the next entities that
stand out and are neither investigated nor whitelisted), asks three things of
one entity, with aggregates only and no raw read: what its 250 latest events
carry (each field, how many values, which lead), its events per hour over the
period the hunt measured it in, and how often its value appears in up to three
other sources the hunt searched. That last count is how one stage of an
intrusion is tied to the next. The fields come names, paths and addresses
first, then counters and clocks, at most 40, without the entity's own field
and the platform's bookkeeping fields. A step that is refused or fails is shown
as that, and a count of zero means the server said the search matched nothing.
The hourly count also asks for the value as text, which lets the index skip
most events; when it finds none while the sample shows events of the entity
(a value the events carry only as a search-time field), the hours are reported
as not read, never as zero.

An investigation runs searches and returns the estate's own values, so it
needs both `hunt.start` and `data.unmask`. One runs at a time per hunt, and a
hunt keeps at most 200. The ledger is kept on disk as the hunt's events are:
without the secrets a ranked value held (`/reset?password=[redacted]`). Such a
row is listed with its numbers and cannot be investigated or whitelisted from
the console, since the value to search for was not kept.

When the entities at the top are all whitelisted, this is how you look at the
ones behind them. **Whitelist** on a row proposes a rule for that value.

A run that ended before ledgers were kept has none.

**A look before each search.** Before a planner aggregate runs, the system
reads the 100 latest events its filters match, in the same window
(`| head 100 | fieldsummary`, recorded in the trace and counted as a *sample*
in the summary). If none match, the aggregate is refused before it runs and its
search is given back: the window holds no such event. If they match but none
carries a field the aggregate groups by or measures, older events may still
carry it, so one more read looks for a single event of the window that does
(`<field>=* | head 1`, also a sample). Found, the aggregate runs; not found, it
is refused, its search is given back, and the planner is told which fields the
latest events do carry. A sample or a check that fails stops nothing.

**Rare values.** `measure: "rare"` ranks the values of one field fewest first,
inside a population the planner narrowed (`candidateEntityIds`: the
destinations of one host, the files one server fetched). The system then reads
the window just before, of the same width, for the values in the lower half: a
value with few events and none there is a *rarity* observation, shown as *N
times rarer than the median* and listed among the suspects. Rarity never
carries `supported` alone. Without a window before (the start of the history)
or when that search fails, nothing is called rare.

**What later hunts recall.** With a database, a hunt looks up each entity its
aggregates surface: the answers analysts gave to findings on it in earlier
hunts (confirmed or rejected, by whom, with the note), and the other hunts that
met it (from the cross-hunt graph, with their verdicts). The planner sees this
as `history` beside the entity, and the summary shows it under the entity as
*Earlier: …*. It is context, never a verdict: a hunt concludes only on what it
measured. Field profiles of each sourcetype are kept for a day
(`telemetry_catalogue`), so a later hunt skips profiling the estate again.

**One raw read per entity.** The raw events of an entity already read are not
read again in another window: the request is refused and its search given
back, so the budget goes to the next entity. A read that came back empty may
be tried elsewhere.

**Renamed sourcetypes.** Splunk can rename a sourcetype at search time while
its index summaries keep the old name (`WinEventLog` at search time,
`WinEventLog:Security` in the summaries). A time profile that reads nothing for
a source is therefore not taken as a quiet source: the system reads a sample of
its events, learns the indexed name from `_sourcetype`, and profiles again under
it. The routine check counts a source the same way.

**The hunt plan.** Before the first search the agent restates the brief as
questions, one per thing the brief asks to find, measure or determine. Every
search names the question it answers, the summary shows which searches
answered which question, and no conclusion is accepted while a question has no
search and one can still be run.

**More per search.** `measure: "profile"` returns the event count, the variety
of up to four fields and the first and last time seen per group in one search;
`measure: "describe"` returns every field of an entity's events with its
leading values, which become entities the agent can narrow to;
`measure: "max-length"` ranks groups by the longest value of a field;
`excludeEntityIds` ranks again without an actor that dominates.

**Many sources.** The agent is shown in full the sources a named concept
claimed, those it opened, and the six whose names share most words with the
brief. Other sources are listed by name; naming one in `VERIFY_TELEMETRY`
lists its fields. Fields are grouped by the kind of value they hold, which is
where a value can be followed from one source into another.

`npm run eval -- eval/scenarios/<dir> [--repeat N] [--only ID,ID]` runs
scenarios with known answers and prints how often the hunt was right
(`eval/scenarios/README.md`).

One search sees at most seven days, and an estate usually holds more. So when
the history is longer than one window, the system first reads **when** each
sourcetype it is about to search was active: one index-summary search per
window of history (`| tstats count where index=… sourcetype=… by _time
span=86400s`), newest first, at most eight windows per sourcetype. A day that
is at least ten times the median day is an activity peak. The planner sees the
peaks in `evidence.activityPeaks`, each with the `windowEndOffsetSeconds` that
reaches it, and no conclusion is accepted while a peak has not been covered by
an aggregate over the whole population and an aggregate search is still
available. Each peak carries one window to copy (`desiredTimeRangeSeconds` and
`windowEndOffsetSeconds`): the search window that holds it, or that day alone
when the window holds more than 500,000 events. These searches appear in the trace as `discovery` and are counted
by their own budget, apart from the agent's searches. A window that fails or
returns nothing stays unknown and raises no lead.

Telemetry concepts the interpreter recognises: process creation, network
connection, http request, payload download, file creation, authentication,
credential access, account modification.

### Limits of one hunt

| Limit | Value |
|---|---|
| Search window | 7 days per search (hard ceiling) |
| Planner turns | 24 |
| Aggregate searches | 10 |
| Evidence searches | 4 |
| Total searches | 12 |
| Aggregate rows | 250 |
| Raw events per evidence search | 10 |
| Planner call timeout | 90 seconds |

What the engine does not do twice in one hunt: a field profile is reused for
fifteen minutes, so a telemetry verification right after the opening profile
costs two metadata calls and not one per sourcetype; and a search identical to
one that already ran (same SPL, same window) is answered from the record
without touching Splunk or the budget. Field profiles are read side by side,
as many at once as the query budget's `maxConcurrentSearches` (2).

An evidence search that names no window of its own reads the window of the
aggregate that surfaced its entity, so raw events are fetched where the entity
was counted. A `windowEndOffsetSeconds` on the evidence search overrides that.

**The reply's shape travels with the state.** Every planner request ends with
one line per action allowed this turn: its fields, which are required, and the
values a closed field may take. The lines are generated from the same schemas
as below. A model server that drops or shortens the system message therefore
still shows the model what an action is; on the lab's provider this took
usable replies from 4 of 10 to 10 of 10 in a side-by-side test.

**Structured output.** With `MODEL_STRUCTURED_OUTPUT=json_object` the model
server is asked for a JSON object, which removes replies wrapped in prose or
code fences. With `json_schema` the request carries a schema generated from
the turn's state: only the action types allowed this turn, only hypothesis and
entity ids that exist, only fields the mappings expose, and the window ceiling.
A server with strict structured output can then return nothing else. The
decoder and the validator check every reply in every mode.

A brief that speaks of volume (high-volume, excessive, brute force, …) or of
breadth (scanning, enumeration, wide range, …) claims those dimensions. The
analyzer supports such a hypothesis when one entity is an outlier on every
claimed dimension (at least ten times the median of at least five peers) and
its raw events were retrieved. Volume is measured by a plain aggregate, breadth
by a `distinct` one. Until a whole-population aggregate has measured a claimed
dimension, the planner's state lists it under `unresolvedQuestions`.

A known name seen in a raw sample (a scanner signature, an administrative
path) is a lead. When the brief claims a dimension, such a marker does not
support the hypothesis on its own: the claim has to be measured.

A brief may also say where the acting source is ("external actor", "internal
host"). An entity in the source role whose address lies on the other side
(private address space against public) does not carry the hypothesis, however
far it stands out; the verdict reason says so and names the side to look at.
A value that is not an address is never excluded by this rule.

### Verdicts

| Verdict | Meaning |
|---|---|
| `supported` | A distinguishing property of the behaviour was observed in raw evidence, or an entity was measured as an outlier on every dimension the brief claims and its raw events were retrieved |
| `refuted` | Usable telemetry was searched and showed nothing, or everything was benign |
| `inconclusive` | Evidence was ambiguous, or the planner stopped without a finding |
| `insufficient-environment` | The estate lacks the telemetry needed to answer |

## 4. Command line

`npm start -- <options>` runs `src/cli/main.ts` with `.env` loaded.

### Autonomous hunt

```bash
npm start -- --hunt-run threat.json --proposal-out .splunkth/proposals/out.json
npm start -- --hunt-run threat.json \
  --no-exclusions-justification "Reviewed: no benign producer is known"
```

### Review a proposal

```bash
npm start -- --review .splunkth/proposals/out.json --reviewer alice
```

Needs an interactive terminal. It prints the approved detection and stores
nothing else.

### Hunting program

```bash
npm start -- --program report --store .splunkth/program.json
npm start -- --program record --store .splunkth/program.json --threat threat.json
```

### Baseline profile

```bash
npm start -- --baseline --index your_index --concept "process creation"
npm start -- --baseline --index your_index --concept "process creation" \
  --sourcetype WinEventLog --entity-field ComputerName \
  --value-field new_process_name --lookback-days 7
```

### Data discovery

```bash
node --env-file-if-exists=.env scripts/data-all.ts            # indexes and sourcetypes
node --env-file-if-exists=.env scripts/data-collect.ts c_ip   # where a field appears
```

### Interactive agent

```bash
npm start                                   # interactive session
npm start -- --prompt "summarise src/core"  # one turn, then exit
npm start -- --hunt --profile soc-hunt      # adds the eight hunt tools
```

| Option | Meaning |
|---|---|
| `--profile <name>` | `ask`, `allow-edits`, `plan`, `deny-prompts`, `trusted`, `soc-hunt` |
| `--model <id>` / `--provider <id>` | Model and provider (default provider `deepseek`) |
| `--cwd <dir>` | Workspace root |
| `--max-turns <n>` | Cap for scripted runs |
| `--hunt` | Register `knowledge_lookup`, `discover_telemetry`, `profile_fields`, `estimate_search`, `run_aggregate_search`, `run_evidence_search`, `get_existing_detection`, `run_hunt` |

Built-in tools: `read`, `write`, `edit`, `glob`, `grep`, `bash`, each subject to
the permission engine.

## 5. REST API

All routes are on loopback and require the page token in the
`x-splunkth-token` header (the UI reads it from its own meta tag). Bodies are
JSON, capped at 1 MiB.

| Method and path | Purpose |
|---|---|
| `GET /api/status` | Evidence, model, knowledge readiness; version |
| `GET /api/hunts` | Run history, and `maxApprovalMode` |
| `GET /api/hunts?page=n&pageSize=m` | One page of the history, newest first (`pageSize` default 20, at most 100), with `page: { number, size, total, pages }`. A page past the end returns the last page |
| `POST /api/hunts/stop` | Stop several hunts: `{ runIds, operatorId?, comment? }` (1 to 100 ids). One result per run, `{ runId, ok, error? }`; a run that cannot be stopped fails in its own result and the others still stop. Top-level `ok` is true only when every run succeeded |
| `POST /api/hunts/delete` | Delete several ended hunts with everything kept beside them: `{ runIds }` (1 to 100 ids), results as for stop. A run that has not ended (or still awaits anything but a proposal review) is refused in its own result: stop it first |
| `POST /api/hunts` | Start a hunt; returns `202` and a `runId`. Optional `approvalMode`: `manual`, `plan` or `auto` |
| `POST /api/hunts/:runId/mode` | Change the approval mode: `{ mode, operatorId }` |
| `GET /api/hunts/:runId/graph?version=v&entities=N\|all` | The run as a graph; `{ unchanged: true }` when the caller holds this version. `entities` caps the entities drawn, most important first (drilled into, then how far they stand out, then activity); default 120 |
| `GET /api/hunts/:runId/graph/related` | Other hunts that met this hunt's nodes (`nodes`), and the related hunts with their distance (`runs`). `503` with the reason when the database cannot be used |
| `GET /api/graph?version=v&entities=N\|all` | All hunts as one graph, same shape and same `unchanged` answer. `entities` caps the entities drawn, most important first (strongest reading, then hunts that met it, then searches); default all. `503` like the route above |
| `GET /api/hunts/:runId` | One run's state, with `summary` once the hunt has written it and the `finding*` decision fields once an analyst has answered |
| `GET /api/hunts/:runId/ledger?page=&pageSize=&group=` | The investigation ledger, paged: every entity the hunt measured or aimed a search at, with `counts` per group and `next`, the entities to investigate next (`data.unmask`). `409` for a run with no ledger |
| `POST /api/hunts/:runId/investigate` | Investigate one entity of a finished hunt: `{ entityId }`. Aggregates only: what its latest events carry, its events per hour, its value in other sources the hunt searched. Appends an `entity.investigated` event (`hunt.start` and `data.unmask`). `409` while another investigation of the hunt runs, past 200 investigations, or for a value that held a secret |
| `POST /api/hunts/:runId/routine` | Check one entity of a finished hunt for a daily routine: `{ entityId }` (the signed-in user, or `operatorId`, default `local-soc`). Returns `{ check, searches }` and puts the check on the run's summary; `404` for an entity the hunt did not surface, `409` for an unfinished hunt or a run whose entities predate the check |
| `POST /api/hunts/:runId/finding` | Record the analyst's answer to one proposed finding: `{ expectedRevision, reviewerId, decision: "confirmed" \| "rejected", entityId?, note? }`; `entityId` is required when the hunt proposed several. Answers are kept in `findingDecisions`, by entity. Once only; `409` for a stale revision, an unfinished hunt, no finding, or a finding already decided. The verdict is not changed |
| `GET /api/hunts/:runId/events?after=n` | Sequenced event stream; with `after`, only the events after sequence `n` |
| `GET /api/hunts/:runId/export?format=txt\|json\|xlsx` | The run as a file (`Content-Disposition: attachment`): a readable report, a structured record, or a workbook with the sheets Summary, Trace, Queries, Findings and Entities. `400` for another format, `404` for an unknown run |
| `POST /api/hunts/:runId/cancel` | Cancel a run |
| `POST /api/hunts/:runId/context` | Add SOC context and replan |
| `POST /api/hunts/:runId/replan` | Same as context, for a returned plan |
| `POST /api/hunts/:runId/program` | Record a finished run into the program |
| `GET /api/approvals?status=pending` | Decision queue |
| `GET /api/approvals/:id` | One approval request |
| `POST /api/approvals/:id/decision` | `allow-once`, `allow-scope`, `request-revision`, `deny` |
| `GET /api/proposals` | Proposal list |
| `GET /api/proposal?name=…` | One proposal document |
| `POST /api/reviews` | Record a proposal review |
| `GET /api/program` | Program report |
| `POST /api/program/record` | Hunt a threat and record it in the program |
| `POST /api/baselines` | Run a baseline profile |
| `GET /api/data/all` | Indexes and sourcetypes |
| `GET /api/data/collect?field=…` | Where a field appears |

| `POST /api/auth/login`, `GET /api/auth/session`, `POST /api/auth/logout`, `POST /api/auth/password` | Sign in, restore the session (and its CSRF value), sign out, change your password |
| `GET /api/me` | The acting account, its roles and capabilities |
| `GET`, `POST /api/admin/users`; `POST /api/admin/users/:id` | List, create and change accounts (`admin.platform`) |
| `GET`, `POST /api/admin/roles`; `POST /api/admin/roles/:id/delete` | List, create or change, and delete roles (`admin.platform`) |
| `GET /api/observables` | Observable sets, newest first, each with its lab `runs`, and `readingModel`, `labKits`, `labSelfApprove` (`intel.read`); `503` without a database |
| `GET /api/observables/:id` | One set with its masked source text and its lab `runs` (`intel.read`) |
| `POST /api/observables` | Read a source: `{ title, sourceKind: advisory \| writeup \| report \| patch \| poc, text }` (at most 40,000 characters). `201` with the new set; `200` and `reused: true` for a source read before; `502` when the reading model fails; `503` without a reading model (`POC_MODEL_*` or `STRONG_MODEL_*`) (`intel.manage`) |
| `POST /api/observables/:id/approve`, `…/reject` | `{ kept?: [positions], note? }`; once only, `409` after; an approved set keeps at least one value (`intel.manage`) |
| `POST /api/observables/:id/hunt` | Start a hunt from an approved set: `{ approvalMode? }`; `202` with the run, which carries `seeds` and its `briefReading` (`hunt.start`) |
| `POST /api/observables/:id/runs` | A new lab run of an approved set: `{ labId?, note? }` (`labId` names an approved kit of this set); `201` with the run, its `correlationId` and `marker` (`intel.manage`) |
| `POST /api/observables/:id/runs/:runId` | Report a run: `{ startedAt?, endedAt?, outcome?: failed, proofText?, result?: caught \| missed, huntRunId?, note? }`. `validation` is set by code: `verified` when `proofText` (at most 4,000 characters) holds the run's marker (`intel.manage`) |
| `POST /api/observables/:id/runs/:runId/check` | A lab check: searches `SPLUNKTH_LAB_INDEX` over the run's period and records `telemetry`, `detection` and one evidence row per value. `409` before the run's period is reported, without a lab index, or for a period wider than 7 days (`hunt.start`) |
| `POST /api/observables/:id/labs` | Make a lab kit for one CVE of an approved set: `{ cveId, target, sources? }` (`target` with its `version`, or `400`); `202` with `{ labId, state: generating, generation }`. `403` while `SPLUNKTH_POC_LAB` is off (every `/labs` route) (`intel.manage`) |
| `GET /api/observables/:id/labs`, `…/labs/:labId` | The set's kits; one kit with its research, assessment and scan report (`intel.read`) |
| `GET /api/observables/:id/labs/:labId/source` | Every file's content and the model's answer, to read before deciding (`intel.manage`) |
| `GET /api/observables/:id/labs/:labId/files/:path` | One file of an approved kit, as an attachment (`intel.manage`) |
| `POST /api/observables/:id/labs/:labId/approve`, `…/reject` | `{ expectedDigest, note? }` / `{ note? }`; approving also needs `intel.manage` (`403` without it); a `proposed`, `blocked` or `inconclusive` kit may be rejected, and an `approved` one too, which withdraws the approval; `409` for a digest that changed, a kit not proposed, or self-approval when not allowed (`lab.approve`) |
| `GET /api/vocabulary` | The brief vocabulary, proposed first, and `readingModel` (whether a reading model is configured) (`hunt.read`); `503` without a database |
| `GET /api/vocabulary/needs` | Needs no concept covers, with how many briefs asked (`hunt.read`) |
| `POST /api/vocabulary/:id/approve`, `…/reject` | An analyst's answer to a phrase, with an optional `note` (`soc.manage`) |
| `GET /api/known-benign` | Known benign entries, expired ones included (`hunt.read`); `503` without a database |
| `POST /api/known-benign/:id/approve`, `…/revoke` | An analyst's answer to an entry, with an optional `note` (`soc.manage`) |
| `GET /api/whitelist` | Whitelist rules, newest first (`hunt.read`); `503` without a database |
| `POST /api/whitelist` | Propose a rule: `{ name, reason, condition?: none \| isolated, members }` (`hunt.start`); `201`; `409` for a name already used |
| `POST /api/whitelist/:id/approve`, `…/revoke` | Put a proposed rule in force for 90 days, or take a rule out of every hunt; optional `note` (`soc.manage`) |

With `SPLUNKTH_AUTH=local`, every route but sign-in needs a session cookie, a
mutation also needs the `x-splunkth-csrf` header, and each route checks one
capability; the full contract is in [spec/API.md](spec/API.md).

Mutations carry `expectedRevision` and an `idempotencyKey`. A `409` means the
run changed; refetch before deciding again.

## 6. Knowledge packs

A knowledge pack tells the agent how one estate is laid out. It is advisory:
live telemetry always wins, and a disagreement is recorded.

Set `SPLUNKTH_KNOWLEDGE_PACK` to a JSON file:

```json
{
  "sourceId": "my-estate-pack",
  "indexes": [{ "name": "web", "description": "Edge proxies", "provenance": { "source": "knowledge", "sourceId": "wiki#web", "confidence": 0.9 } }],
  "sourcetypes": [
    { "name": "nginx:access", "index": "web", "coversConcepts": ["http request"], "provenance": { "source": "knowledge", "sourceId": "wiki#nginx", "confidence": 0.9 } }
  ],
  "fields": [
    { "name": "client_ip", "of": "nginx:access", "type": "string", "provenance": { "source": "knowledge", "sourceId": "wiki#nginx.client_ip", "confidence": 0.9 } }
  ],
  "existingDetectionsKnown": false
}
```

`coversConcepts` is what lets the mapper pick the right sourcetype. Use the
provenance shape found in `src/threat-hunting/knowledge/botsv1-knowledge.ts`,
which is also a complete worked example.

Without a pack, the shipped BOTSv1 lab pack is used only when
`SPLUNK_MCP_INDEXES` is exactly `botsv1`. Any other estate runs with knowledge
`unavailable`: the agent then relies on live profiling and on generic sourcetype
names such as `…:process` or `…_proxy`.

## 7. Artifacts on disk

Everything lives under `.splunkth/` in the project root, which is git-ignored.

| Path | Contents |
|---|---|
| `runs/<runId>/run.json` | Run state and result |
| `runs/<runId>/run.json` `seeds` | The values a hunt from an observable set started from |
| `runs/<runId>/program-execution.json` | The program bundle of a finished hunt, read when it is added to the program |
| `runs/<runId>/events.ndjson` | Append-only trace |
| `runs/<runId>/ledger.json` | The investigation ledger of a finished hunt: every entity it measured or aimed a search at, kept without the secrets a value held |
| `runs/<runId>/checkpoint.json` | Resume point |
| `runs/<runId>/approvals/` | Approval requests and decisions |
| `proposals/` | Detection proposals |
| `reviews/` | Immutable review decisions |
| `program.json` | Program executions and gaps |
| `live-acceptance/` | Output of `npm run live:bots-supervised` |

To clear local history, stop the server and delete `.splunkth/runs/`.

### The database

The cross-hunt graph is an index in PostgreSQL: tables `graph_runs`,
`graph_nodes` and `graph_links`, walked from hunt to hunt by a recursive query.
It is derived from `runs/`: the server brings it in line with the run records
whenever a cross-hunt view is opened, so emptying the tables loses nothing.
The hunt list is paged by the table `hunt_runs`, also derived from `runs/`:
written on each change of a run and rebuilt at start. Without a database the
list is paged from the files.

```
SPLUNKTH_DATABASE_URL=postgres://user:password@host:5432/database
```

| Part of the URL | Rule |
|---|---|
| host | Plaintext only for `127.0.0.1`, `localhost` and `[::1]`. Any other host is reached over TLS with the certificate verified |
| `?sslmode=` | `disable` (loopback only) or `verify-full`. Unverified TLS (`require`) is refused |
| `?sslrootcert=/path/ca.pem` | The certificate authority, for a private one |
| `?schema=name` | Work in this schema; it must exist |

The server signs in with SCRAM-SHA-256, the PostgreSQL default; a server set to
`md5` or `password` is refused. The client is part of this repository
(`src/storage/postgres.ts`) and uses Node built-ins only. Schema changes are
numbered migrations applied at start, all pending ones in one transaction. A
URL that cannot be read stops the server; a database that cannot be reached
does not.

A local server in a container, bound to loopback:

```bash
export POSTGRES_PASSWORD="$(openssl rand -hex 24)"
podman run -d --name splunkth-postgres -p 127.0.0.1:5432:5432 \
  -e POSTGRES_USER=splunkth -e POSTGRES_DB=splunkth -e POSTGRES_PASSWORD \
  -v splunkth-pgdata:/var/lib/postgresql/data docker.io/library/postgres:17-alpine
```

After a reboot, `podman start splunkth-postgres`. Back it up with `pg_dump`
once it holds more than the derived index.

## 8. npm scripts

| Script | Purpose |
|---|---|
| `npm run frontend` (alias `mvp`) | Start the UI and REST API |
| `npm run user:create -- <username> "<display name>" "<role[,role]>"` | Create or reset a local console user through a non-echoed password prompt |
| `npm start` | CLI |
| `npm test` | Deterministic test suite, offline. Tests that need PostgreSQL are reported as skipped |
| `npm run test:db` | The same suite with `.env` loaded, so the PostgreSQL tests run against `SPLUNKTH_TEST_DATABASE_URL` |
| `npm run typecheck` (alias `build`) | TypeScript check |
| `npm run eval -- <dir> [--repeat N] [--only ID,ID]` | Run scenarios with known answers against the live model and Splunk; prints pass and right-entity rates and keeps each run's trace under `.splunkth/eval/` |
| `npm run live:splunk` | MCP adapter smoke test against a real estate |
| `npm run live:deepseek` | Model provider smoke test |
| `npm run test:live:model` | Live model planner over test doubles |
| `npm run live:bots-supervised` | Full supervised hunt; `LIVE_BOTS_SCENARIO=web-recon` selects the web hunt |

## 9. Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `ECONNREFUSED 127.0.0.1:3008` | No tunnel to the MCP server. Start the `ssh -L` forward |
| Evidence pill shows `MCP UNREACHABLE` | Same, or the MCP server is down on the Splunk host |
| Every search returns 0 on old data | `SPLUNK_MCP_ESTATE_WINDOW` is unset, so windows end at the wall clock |
| `planner-error` or `repeated-invalid-actions` | The model returned nothing, timed out, or answered outside the action protocol. The trace line of each refused turn now states why. For prose or code fences set `MODEL_STRUCTURED_OUTPUT=json_object`; `json_schema` needs a server with strict structured output |
| Every planner turn fails after setting `MODEL_STRUCTURED_OUTPUT` | The server does not accept `response_format`. Use `json_object`, or `off` |
| `approval mode auto is not allowed here` | `SPLUNKTH_MAX_APPROVAL_MODE` caps the mode for this deployment |
| Graph says `unavailable … no database is configured` | Set `SPLUNKTH_DATABASE_URL` ([The database](#the-database)) and restart |
| Graph says `unavailable … connection was lost: connect ECONNREFUSED` | PostgreSQL is not running: `podman start splunkth-postgres`. The view returns by itself |
| `password authentication failed` or `does not speak (code …)` | Wrong password in the URL, or the server's `pg_hba.conf` asks for a method other than `scram-sha-256` |
| Server stops with `sslmode must be…` or `needs sslmode=verify-full` | The database URL asks for plaintext or unverified TLS to a host that is not loopback |
| A new page answers `unknown API route` | The console process is older than the code. Restart `npm run frontend`; F5 alone reloads only the page |
| Sign-in says `Invalid username or password` for a new account | Accounts are created through **Access** or `npm run user:create`; five failures lock an account for 15 minutes |
| `this would leave no active account that can manage access` | The change would remove the last active holder of `admin.platform`; give another account a role that has it first |
| `time-range-insane` | The planner asked for more than 7 days in one search |
| Verdict `insufficient-environment` | No sourcetype carries the needed concept. Add a knowledge pack or collect the telemetry |
| `inconclusive` with searches left | The planner concluded early; rerun, or add SOC context and replan |
