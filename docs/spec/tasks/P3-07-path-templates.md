# P3-07 · Paths that known vulnerabilities target

| Depends on | Size | Risk |
|---|---|---|
| P3-01 | S | medium |

## Outcome

For web vulnerabilities the platform knows the request paths an exploit or a
scanner uses, taken from a local checkout of a public template collection
(the Nuclei templates under `http/cves/`). The paths are stored per
vulnerability; card P3-09 compares them with the paths observed in the
organisation's own web logs.

The files are read as text. Nothing in them is executed, and no request is
sent to any asset.

## Read first

- `src/intel/types.ts`: `Collector`, `PathEntry`, `IntelWrite`
- `src/intel/runner.ts`: `importDirectory`
- `docs/HUONG-PHAT-TRIEN.md` section 4.3.5, strategy 4 (Vietnamese)

## Files

| Action | File |
|---|---|
| create | `src/intel/collectors/path-templates.ts` |
| modify | `src/intel/registry.ts` |
| create | `tests/intel-path-templates.test.ts` |

## Contract

```ts
// src/intel/collectors/path-templates.ts
export declare const MAX_PATHS_PER_TEMPLATE: 10
/** The CVE id and request paths of one template, or undefined when it names no CVE or no usable path. */
export declare function pathsFromTemplate(text: string): { readonly vulnId: string; readonly paths: readonly PathEntry[] } | undefined
export declare function pathTemplateCollector(): Collector
```

## Rules

1. The template format is YAML. The project has no YAML parser and adds none:
   `pathsFromTemplate` reads lines with regular expressions and takes only
   what it recognises. A file it cannot read gives `undefined`.
2. The vulnerability id is the first match of
   `/cve-id:\s*["']?(CVE-\d{4}-\d{4,})/i`; without one, the first match of
   `/^id:\s*["']?(CVE-\d{4}-\d{4,})/im`. The id is upper-cased. A template
   without either gives `undefined`.
3. Paths come from two forms:

   | Form | Pattern | Method |
   |---|---|---|
   | a path line | `/\{\{BaseURL\}\}(\/[^"'\s]*)/g` | none |
   | a raw request line | `/^\s*-?\s*\|?\s*(GET\|POST\|PUT\|DELETE\|PATCH\|HEAD)\s+(\/\S*)\s+HTTP\/1\.[01]\s*$/gm` | the captured method |

   In the second pattern `\|` is the alternation bar of a regular expression,
   escaped here only because the pattern sits in a table.
4. Each path is cut at the first `?` or `#`. A path is dropped when it is `/`,
   contains `{{`, is longer than 200 characters, or has a character outside
   printable ASCII. Duplicates (same method and path) are dropped. At most
   `MAX_PATHS_PER_TEMPLATE` are kept, in file order.
5. A template whose list ends empty gives `undefined`.
6. `pathTemplateCollector()` has `sourceId: "path-templates"`,
   `kind: "paths"`, `hosts: []` and `fileExtension: ".yaml"`. Its `collect`
   returns an empty result with `more: false`: this source is loaded with
   `npm run intel -- import path-templates <directory>` from a checkout the
   operator updates.
7. `parse` returns `[{ kind: "vulnerability", vulnId, paths }]` for a template
   `pathsFromTemplate` accepts and `[]` otherwise. It writes no summary and no
   affected entry: those belong to the CVE record.
8. The registry appends the collector after the others.
9. A path pattern says where an exploit knocks. It does not say the product is
   installed, and the store keeps it apart from `vuln_affected` for that
   reason.

## Tests

`tests/intel-path-templates.test.ts` — templates are short strings written in
the test. The directory test uses `withTestStore` in a `describe` with
`{ skip: NEEDS_DATABASE }`; the others need no store.

| Test | Expect |
|---|---|
| reads the id from the classification | `cve-id: CVE-2021-41773` → that id |
| falls back to the template id | `id: CVE-2023-1234` and no classification → that id |
| refuses a template without a CVE id | `id: tech-detect` → `undefined` |
| takes BaseURL paths | `- "{{BaseURL}}/cgi-bin/test.cgi"` → path `/cgi-bin/test.cgi`, no method |
| takes raw request lines with their method | `POST /api/v1/login HTTP/1.1` → `{ method: "POST", pathPattern: "/api/v1/login" }` |
| cuts the query string | `{{BaseURL}}/index.php?id=1` → `/index.php` |
| drops the bare root and templated paths | `{{BaseURL}}/` and `{{BaseURL}}/{{path}}/x` are absent |
| drops duplicates | the same path twice → once |
| keeps at most ten paths | twelve distinct paths → the first ten |
| refuses a template whose paths are all unusable | `undefined` |
| parses into one write with paths only | the write has `paths` and no `summary`, no `affected` |
| the collector reads .yaml files from a directory | `importDirectory` over a temp directory with one `.yaml` and one `.json` file → one raw item; the store has the paths under source `path-templates` |
| the collector never calls the network | `hosts` is empty and `collect` returns no item |

## Done when

- Every test in the table exists and passes under `npm run test:db`, with no
  test of this card skipped.
- `npm run typecheck` prints nothing and `npm test` has no failure.
- `package.json` has no new dependency.
