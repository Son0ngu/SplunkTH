# FRONTEND — Minimalism + Bento Box Grid + Dark Mode

**Ngày:** 2026-11-10
**Trạng thái:** thiết kế triển khai (chưa có code frontend trong repo)
**Sản phẩm:** SplunkTH — hunt → proposal → human decision, program, baseline, data plane.

---

## 0. Nguồn tham chiếu

Skill đã clone ở:

```
/home/sbx/Work/ui-ux-pro-max-skill-parent/ui-ux-pro-max-skill
```

Các file đã đọc (chỉ đọc dữ liệu, **không chạy** script Python của repo lạ):

- `src/ui-ux-pro-max/data/styles.csv` — style definitions.
- `src/ui-ux-pro-max/data/colors.csv` — product palettes.
- `src/ui-ux-pro-max/data/typography.csv` — font pairings.

Ba style được chọn, trích đúng từ catalog:

| Style | Điểm dùng | Điểm tránh |
|---|---|---|
| **Minimalism & Swiss Style** | grid 12–16 cột, whitespace, tương phản cao, một accent, không decoration thừa, radius 0, không shadow | portfolio sáng tạo, sản phẩm nhiều màu |
| **Bento Box Grid** | card module, span khác nhau (1x1, 2x1, 2x2), radius 16–24, nền trung tính, hover 1.02 | bảng dữ liệu dày, real-time monitoring |
| **Dark Mode** | nền tối, tương phản cao, accent tiết chế, focus rõ | nền trắng/độ sáng cao, in ấn |

**Cách kết hợp (quan trọng):** Minimalism quyết định *mật độ, typography, tương phản, kỷ luật màu*; Bento quyết định *cách nhóm module trên dashboard*; Dark là *theme mặc định*. Không dùng Bento cho bảng dữ liệu dày — hunt/query/evidence dùng full-width data table. Đây đúng là "Do Not Use For" của style Bento.

---

## 1. Kiến trúc frontend được chọn

### Khuyến nghị: static SPA + local API server, zero runtime dependency

```
frontend/                 # HTML/CSS/ES modules, không build step
scripts/frontend-server.ts# node:http + node:fs, không dependency
src/cli/...               # tái dùng runHunt/runProgram/runBaseline/data-collect
```

Lý do:

- Giữ đúng cam kết **zero runtime dependencies** của repo.
- Chạy offline, mở `http://127.0.0.1:<port>`； server bind loopback.
- Không cần Node để render UI; browser chỉ tải static files + JSON API.
- Có thể thêm Vite/React sau nếu cần, nhưng không phải điều kiện của MVP.

### Phương án thay thế (nếu team chấp nhận devDependencies)

- Vite + React + TypeScript + Tailwind, tokens map sang `tailwind.config.ts`.
- Vẫn dùng cùng design tokens/API; chỉ khác component layer.
- Không dùng shadcn/Radix ở MVP nếu muốn giữ bundle nhỏ; nếu dùng, phải giữ accessibility mặc định.

### Nguyên tắc dữ liệu

- Frontend **không tự gọi Splunk**. Mọi thao tác đi qua server, server gọi đúng lớp provider/CLI đã có.
- Server trả JSON đã qua `redactSecrets`; browser không nhận credential, endpoint thật, hay SPL chưa redacted.
- Nút "Run hunt" ghi threat ra file tạm và gọi `runHunt`; không cho model/browser cung cấp SPL.

---

## 2. Design tokens

Dark-first, có thể thêm light sau. Contrast tính theo WCAG AA (text thường ≥ 4.5:1, large ≥ 3:1; mục tiêu 7:1 cho text chính).

```css
/* frontend/styles/tokens.css */
:root {
  color-scheme: dark;

  /* Surfaces — không dùng pure #000 (OLED smear, theo Modern Dark) */
  --bg-canvas:        #0B0D10;
  --bg-base:          #0F1218;
  --surface-1:        #141922;
  --surface-2:        #1A202B;
  --surface-hover:    #1F2632;
  --surface-inset:    #0C0F14;

  /* Borders — hairline, không dùng grey đặc */
  --border:           rgba(255, 255, 255, 0.08);
  --border-strong:    rgba(255, 255, 255, 0.14);
  --divider:          rgba(255, 255, 255, 0.06);

  /* Text */
  --text-primary:     #E8EBF0;   /* ~13:1 trên --bg-base */
  --text-secondary:   #A7B0BE;   /* ~7:1 */
  --text-muted:       #7B8494;   /* ~4.6:1, chỉ dùng phụ */
  --text-inverse:     #0B0D10;

  /* Accent — một accent duy nhất (minimalism) */
  --accent:           #7C8CFF;   /* indigo-blue, đủ sáng trên dark */
  --accent-strong:    #9AA6FF;
  --accent-soft:      rgba(124, 140, 255, 0.12);
  --accent-contrast:  #0B0D10;

  /* Semantic status — luôn kèm icon + label, không chỉ màu */
  --status-supported: #4ADE80;
  --status-refuted:   #F87171;
  --status-open:      #FBBF24;
  --status-env:       #94A3B8;
  --status-info:      #60A5FA;
  --status-supported-soft: rgba(74, 222, 128, 0.12);
  --status-refuted-soft:   rgba(248, 113, 113, 0.12);
  --status-open-soft:      rgba(251, 191, 36, 0.12);
  --status-env-soft:       rgba(148, 163, 184, 0.12);

  /* Spacing — 8px scale (density: dashboard) */
  --space-1: 4px;  --space-2: 8px;  --space-3: 12px; --space-4: 16px;
  --space-5: 24px; --space-6: 32px; --space-7: 48px; --space-8: 64px;

  /* Radius — minimalism gợi ý 0; Bento 16–24. Chọn 12–16 để cân bằng */
  --radius-sm: 8px;
  --radius-md: 12px;
  --radius-lg: 16px;
  --radius-pill: 999px;

  /* Elevation — hairline + surface, không shadow nặng */
  --shadow-1: 0 1px 0 rgba(255,255,255,0.04) inset;
  --shadow-2: 0 8px 24px rgba(0,0,0,0.24);

  /* Typography */
  --font-ui: "Inter", "Geist", system-ui, -apple-system, "Segoe UI", sans-serif;
  --font-mono: "JetBrains Mono", "SFMono-Regular", Consolas, monospace;
  --text-xs: 12px; --text-sm: 13px; --text-md: 15px; --text-lg: 18px;
  --text-xl: 24px; --text-2xl: 32px; --text-3xl: 40px;
  --leading-tight: 1.2; --leading-body: 1.5;

  /* Motion */
  --ease-out: cubic-bezier(0.16, 1, 0.3, 1);
  --dur-fast: 120ms; --dur-base: 180ms; --dur-slow: 240ms;

  /* Layout */
  --rail-width: 232px;
  --content-max: 1440px;
  --bento-gap: 16px;
  --page-pad: 24px;
}
```

Light mode (tuỳ chọn, chưa cần cho MVP):

```css
@media (prefers-color-scheme: light) {
  :root:not([data-theme="dark"]) {
    color-scheme: light;
    --bg-canvas: #F6F7F9;
    --bg-base: #FFFFFF;
    --surface-1: #FFFFFF;
    --surface-2: #F1F3F6;
    --border: rgba(15, 23, 42, 0.10);
    --text-primary: #0F172A;
    --text-secondary: #475569;
    --text-muted: #64748B;
    --accent: #3B5BDB;
    --accent-soft: rgba(59, 91, 219, 0.10);
  }
}
```

Quy tắc:

- Không dùng raw hex trong component; chỉ dùng var.
- Không dùng gradient trang trí; accent duy nhất.
- Icon SVG (Lucide/Phosphor inline hoặc sprite), **không emoji**.
- Body text ≥ 15px; label ≥ 12px; line-height 1.5.
- Mỗi trạng thái có **màu + icon + chữ**; không truyền đạt chỉ bằng màu.

---

## 3. Layout: shell + bento grid

### Shell

```
┌──────────────────────────────────────────────────────────────────────┐
│  SplunkTH        [SYNTHETIC/LIVE]     [⌘K Search]      [Theme] [Help]│ 48px
├──────────┬───────────────────────────────────────────────────────────┤
│ Overview │                                                           │
│ Hunts    │   main content (bento)                                    │
│ Proposals│                                                           │
│ Program  │                                                           │
│ Data     │                                                           │
│ Baseline │                                                           │
│ Status   │                                                           │
└──────────┴───────────────────────────────────────────────────────────┘
```

- Rail 232px trên desktop; thu thành icon rail 64px ở 1024px; drawer + top bar ở ≤ 768px.
- Top bar dính, nền `--bg-canvas` + hairline dưới.
- Environment pill: `SYNTHETIC` (xám) / `LIVE` (xanh) — lấy từ `evidencePlane` label; không giấu.
- Command palette `⌘K`/`Ctrl K` mở dialog tìm kiếm lệnh và trang.

### Bento grid

```css
.bento {
  display: grid;
  grid-template-columns: repeat(12, minmax(0, 1fr));
  gap: var(--bento-gap);
  max-width: var(--content-max);
  padding: var(--page-pad);
}
.tile { grid-column: span 4; }        /* 3 cột */
.tile--half { grid-column: span 6; }  /* 2 cột */
.tile--wide { grid-column: span 8; }  /* 2/3 */
.tile--full { grid-column: 1 / -1; }  /* full-width, dùng cho table */
@media (max-width: 1024px) {
  .tile, .tile--half, .tile--wide { grid-column: span 6; }
}
@media (max-width: 768px) {
  .bento { grid-template-columns: 1fr; padding: 16px; }
  .tile, .tile--half, .tile--wide { grid-column: 1 / -1; }
}
```

Quy tắc Bento:

- Mỗi tile = một ý; không lồng card trong card.
- 4–6 tile lớn mỗi màn hình; không nhồi 12 KPI nhỏ.
- Tile KPI: label nhỏ, số lớn (32–40px, mono/tabular), delta + sparkline nhỏ.
- Tile rộng cho timeline/table; tile vuông cho KPI/status.
- Trên màn hình dữ liệu dày (query/evidence), dùng **full-width table**, không bẻ thành bento.
- Hover chỉ khi tile clickable: `transform: translateY(-1px); border-color: var(--border-strong)`; scale 1.01, không 1.05.
- Radius 12–16px toàn hệ; không trộn 0px và 24px.

Tile anatomy:

```
┌ tile ─────────────────────────────┐
│ Label (12px, secondary)   [action]│
│ Value / content                   │
│ meta / footer (12px, muted)       │
└───────────────────────────────────┘
```

---

## 4. Typography & iconography

- **UI:** Inter (fallback Geist/system) — dashboards/enterprise; một family, weight 400/500/600.
- **Data/code:** JetBrains Mono cho SPL, field names, timestamp, ID, số liệu bảng.
- Scale: 12 / 13 / 15 / 18 / 24 / 32 / 40; weight 400 body, 500 label, 600 heading.
- Heading không dùng letter-spacing âm mạnh (minimalism, không exaggerated).
- Số liệu KPI dùng `font-variant-numeric: tabular-nums`.
- Icon: Lucide/Phosphor, 16/18/20px, stroke 1.5–1.75; icon-only button phải có `aria-label` + tooltip.
- Không dùng emoji làm icon (catalog cấm).

---

## 5. Các màn hình

### 5.1 Overview

```
┌ Hunts today ┐┌ Supported ┐┌ Candidates ┐┌ Env-limited ┐   (4 KPI, span 3)
└─────────────┘└───────────┘└────────────┘└─────────────┘
┌ Recent hunts (span 8) ──────────────┐┌ Verification (span 4) ┐
│ table: threat, status, termination  ││ LIVE/SYNTHETIC        │
│ planner turns, evidence, proposal   ││ wire smoke: passed    │
└─────────────────────────────────────┘│ live hunt: inconclusive│
┌ Program gaps (span 6) ──────────────┐└───────────────────────┘
│ open/closed/recurring + top gaps    │┌ Data plane (span 6) ──┐
└─────────────────────────────────────┘│ indexes, sourcetypes  │
                                       └───────────────────────┘
```

Nguồn: `runProgram report` + `docs/MVP.md` status; data plane từ `runDataAll` (live) hoặc trạng thái "not configured".

Trạng thái rỗng: "No hunts recorded. Run a hunt or open the demo." Một CTA.

### 5.2 Hunts — new + history

- Form: threat JSON (id/kind/title/text), provider (`fake`/`deepseek`), evidence plane (auto từ env), justification (optional), proposal path.
- Nút **Run hunt** → `POST /api/hunts`; confirm vì chạy query thật.
- Kết quả: verdict (`supported/refuted/inconclusive/insufficient-environment`), termination, planner turns, evidence count, proposal link hoặc refusal code.
- History table: time, threat, status, detection, proposal, environment.
- Không cho nhập SPL. Không có nút publish.

### 5.3 Hunt detail

- Timeline dọc các planner turn: action type, allowed list, accepted/refused, outcome.
- Query table: stage, concept, generated SPL (mono, copy), guard status, rows, total events.
- Evidence samples: bảng field/value, badge "bounded sample".
- Verdict card + links proposal.
- Nếu refusal: hiện đúng mã (`exclusion-absent`, `no-projection`, …), không diễn giải thành "no finding".

### 5.4 Proposal review

- Rule (mono), validation failures/admissible, backtest window + disjointness + firings, existing detection overlap (`known/unknown`), open questions.
- Decision panel: Approve / Reject + reviewer id + reason; gọi `reviewProposal` qua API; hiện rõ đây là **human decision**, không phải publish.
- Nếu `awaiting-human`: banner "Not approved. Not deployed."

### 5.5 Program

- Store selector (path), summary tiles: hunts, supported rate, candidates, environment-limited.
- Gap register table: kind/status/occurrences/detail/remedy; filter open/closed.
- Report card: id, generatedAt, findings/gaps/open questions/not hunted; caveats list.
- `record` mode: chọn threat + store; hiện execution mới.

### 5.6 Data

- `data-all`: index tiles (events/extent), sourcetype table, accelerated models **UNKNOWN** nếu không có knowledge provider (đúng như CLI; không hiển thị synthetic).
- `data-collect`: input field + optional index; bảng match: index, sourcetype, type, coverage, samples.
- Banner `LIVE` bắt buộc; nếu không có endpoint, hiện refusal của CLI, không fake.
- Loading lâu: hiện progress theo từng sourcetype (server có thể stream NDJSON; MVP dùng spinner + note "scanning N sourcetypes").

### 5.7 Baseline

- Form: index, concept, sourcetype/entity/value (optional), lookback 1–7 ngày.
- Kết quả: `profile` line, offer list (usable/excluded + lý do), `baseline` status/reason, `guard`, `spl`, outlier table (entity, exclusive, events, reason), ambiguous/warnings.
- Outlier không được gọi là "malicious".

### 5.8 Status

- Product decision (link `docs/STATUS.md`), verified/unverified table (`docs/MVP.md` §6).
- Live smoke evidence (pass/fail, thời điểm, host đã che).
- Known limits: live hunt chưa supported, NotebookLM/DeepSeek chưa live, data command cần endpoint.
- Nút "Copy diagnostic" (redacted).

---

## 6. Component inventory

| Component | Quy tắc |
|---|---|
| `Tile` | surface-1, border hairline, radius 12, padding 20; header label + optional action |
| `Kpi` | label 12, value 32 tabular, delta 12 + arrow icon; không màu-only |
| `StatusPill` | icon + label + soft background; supported/refuted/open/env/info |
| `DataTable` | full-width, sticky header, zebra nhẹ hoặc hairline rows, mono cho ID/SPL |
| `Timeline` | dọc, line hairline, dot theo status, mỗi item action + outcome |
| `EvidenceSample` | key/value grid; badge "bounded"; không render raw event lớn |
| `CodeBlock` | mono, copy button, wrap toggle; SPL có thể dài |
| `EmptyState` | icon + 1 câu + 1 CTA; không minh hoạ lớn |
| `ErrorState` | mã lỗi + thông điệp + retry; lỗi field đặt cạnh field |
| `Skeleton` | giữ đúng layout, không spinner toàn trang |
| `CommandPalette` | `⌘K`, list trang/lệnh, keyboard nav, ESC |
| `Toast` | góc dưới-phải, 4s, aria-live polite; lỗi dùng assertive |
| `Badge` | SYNTHETIC/LIVE, DET-01/PEAK, verified/unverified |

Không dùng modal cho luồng chính; dùng page/drawer. Modal chỉ cho confirm ngắn (run hunt, reject proposal).

---

## 7. API layer (server)

`scripts/frontend-server.ts` — `node:http`, JSON, serve `frontend/`, bind `127.0.0.1`, sinh token mỗi lần chạy.

| Endpoint | Nguồn | Ghi chú |
|---|---|---|
| `GET /api/status` | `docs/MVP.md` metadata + env | live/synthetic, endpoint đã che |
| `GET /api/program?store=` | `runProgram({mode:"report"})` | trả lines + parsed summary |
| `GET /api/data/all` | `runDataAll` | live; 4xx nếu thiếu endpoint |
| `GET /api/data/collect?field=&index=` | `runDataCollect` | live |
| `GET /api/proposal?path=` | `readProposalDocument` | chỉ file trong allowlist |
| `POST /api/hunts` | `runHunt` | body threat + options; confirm; trả proposal path/refusal |
| `POST /api/baselines` | `runBaseline` | body index/concept/… |
| `POST /api/reviews` | `reviewProposal` | reviewer/decision/reason; ghi decision artifact |

Quy tắc server:

- Mọi response JSON: `{ ok, data, lines, exitCode }`.
- Chạy CLI functions với `write` thu lines; parse các dòng `key value` cho UI, vẫn giữ `lines` để debug.
- Không expose `SPLUNK_MCP_ENDPOINT`/credential; chỉ hiện label.
- `redactSecrets` trên mọi line/response.
- Path allowlist: proposal/store chỉ trong workspace hoặc thư mục được cấu hình; chống path traversal.
- Token: header `X-SplunkTH-Token`; static HTML nhận token qua meta hoặc cookie same-origin; không đưa vào URL.
- Rate limit nhẹ cho endpoint chạy hunt/baseline; chạy tuần tự để tránh 2 query nặng.

Ví dụ response `/api/data/collect`:

```json
{
  "ok": true,
  "exitCode": 0,
  "data": {
    "evidence": "live MCP http://127.0.0.1:3008/mcp",
    "field": "new_process_name",
    "matches": [
      { "index": "botsv1", "sourcetype": "WinEventLog",
        "field": "new_process_name", "type": "string",
        "coverage": 0.26, "samples": ["splunk-powershell.exe"] }
    ]
  },
  "lines": ["evidence ...", "match ..."]
}
```

---

## 8. Motion

- Hover tile: `transform: translateY(-1px)`, border sáng hơn, `180ms var(--ease-out)`.
- Press: scale 0.99, 120ms.
- Page/tab transition: fade + 8px translate, 180ms.
- Timeline item mới: fade-in, không animate height.
- Skeleton shimmer rất nhẹ hoặc không; ưu tiên tĩnh.
- `@media (prefers-reduced-motion: reduce) { * { animation: none !important; transition: none !important; } }`.
- Không animate width/height; không parallax; không auto-play.

---

## 9. Accessibility

- Focus ring 2px `--accent` + offset 2px; **không bỏ focus**.
- Keyboard: tab order theo DOM; `⌘K`; ESC đóng; arrow keys trong palette/table.
- Touch target ≥ 44×44px; spacing ≥ 8px.
- Contrast: text chính ≥ 7:1; secondary ≥ 4.5:1; kiểm tra bằng axe/DevTools.
- Status không chỉ màu: icon + label (`Supported`, `Refuted`, `Open`, `Env-limited`).
- Bảng: `<caption>`, `<th scope>`, sortable có `aria-sort`; empty state trong `<tbody>`.
- Live updates (hunt status): `aria-live="polite"`, lỗi `assertive`.
- Chart/sparkline: có text summary; không phụ thuộc màu.
- Form: label visible, helper text, error cạnh field, không chỉ placeholder.

---

## 10. Responsive

| Breakpoint | Shell | Bento |
|---|---|---|
| ≥ 1280 | rail 232 + content | 12 cột, KPI 3 cột |
| 1024–1279 | rail 64 icon | 12 cột, tile span 6 |
| 768–1023 | rail 64 + top bar | 6 cột; table scroll ngang có sticky first column |
| < 768 | top bar + drawer | 1 cột; table chuyển card list cho hunt/proposal; data table giữ scroll |

Không horizontal scroll toàn trang; chỉ table wrapper được scroll.

---

## 11. Bảo mật & an toàn

- Server chỉ bind `127.0.0.1`; không `0.0.0.0`.
- Token per-run; static files không chứa secret.
- Không có nút publish/deploy/enable/schedule — đúng ranh giới sản phẩm.
- "Approve" ghi decision artifact; "Reject" ghi lý do; không tự chuyển `awaiting-human` thành approved.
- Run hunt/baseline: confirm dialog nêu rõ sẽ chạy query thật và ước lượng phạm vi.
- Mọi output qua `redactSecrets`; không log credential.
- Data commands không fallback synthetic; nếu thiếu endpoint, hiện lỗi như CLI.
- CSP: `default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:`; không inline script (trừ bootstrap token an toàn).

---

## 12. Cấu trúc file & lệnh

```
frontend/
  index.html
  styles/tokens.css
  styles/app.css
  js/api.js
  js/router.js
  js/components/{tile,kpi,status-pill,data-table,timeline,code-block,empty-state}.js
  js/views/{overview,hunts,hunt-detail,proposals,program,data,baseline,status}.js
  assets/icons/…
scripts/frontend-server.ts
docs/FRONTEND.md
```

Lệnh dự kiến:

```bash
npm run frontend          # node scripts/frontend-server.ts
# mở http://127.0.0.1:4718
npm run typecheck
npm test
```

Thêm script vào `package.json` (khi implement):

```json
"frontend": "node --env-file-if-exists=.env scripts/frontend-server.ts"
```

---

## 13. Lộ trình

### M0 — Shell + tokens (1–2 ngày)
- `index.html`, tokens, shell, rail/top bar, responsive, theme toggle.
- Trang Overview với dữ liệu tĩnh (fixture JSON).
- Acceptance: Lighthouse a11y ≥ 95; không horizontal scroll; keyboard đi hết nav.

### M1 — Data plane (2–3 ngày)
- Server endpoints `/api/data/all`, `/api/data/collect`; error/refusal states; `LIVE` badge.
- Acceptance: chạy live với BOTSv1 qua tunnel; không có endpoint thì hiện đúng lỗi; output redacted.

### M2 — Program + Baseline (2–3 ngày)
- `/api/program`, `/api/baselines`; bảng gaps/outliers; empty/error.
- Acceptance: report từ store thật; baseline endpoint synthetic + live.

### M3 — Hunts + Proposal (4–6 ngày)
- New hunt form, run endpoint, timeline, query/evidence tables, proposal review + decision.
- Acceptance: một hunt offline từ form → proposal; refusal hiển thị đúng mã; không có publish.

### M4 — Polish (2–3 ngày)
- Command palette, skeletons, toasts, reduced motion, contrast audit, mobile tables.
- Acceptance: axe 0 critical; keyboard-only hoàn thành luồng review; docs cập nhật.

---

## 14. Test & verification

- **Offline:** `node:test` cho server route (JSON shape, token, path allowlist, redaction, refusal codes) với provider/dependency injection; không gọi mạng.
- **UI:** test thuần DOM? Nếu không muốn thêm jsdom, dùng Playwright như **devDependency tuỳ chọn** và chỉ chạy local; hoặc kiểm tra bằng script + ảnh chụp thủ công.
- **Live smoke:** chạy `scripts/live-splunk-smoke.ts` trước khi demo; gắn kết quả vào Status page.
- **Visual check:** 3 breakpoints (1440, 1024, 390), dark + light, 200% zoom, reduced motion.
- **Không** đưa dữ liệu thật/credential vào fixture hay screenshot.

---

## 15. Quyết định cần chốt

1. **Stack:** static zero-dep (khuyến nghị) hay React/Vite/Tailwind.
2. **Light mode:** chỉ dark cho MVP, hay dark-first + light toggle.
3. **Server auth:** token per-run (khuyến nghị) hay không cần vì loopback.
4. **Phạm vi review:** UI chỉ hiển thị quyết định, hay ghi decision artifact qua `--review`.
5. **Live hunt:** giữ `inconclusive` là kết quả hợp lệ trên BOTSv1, hay chốt một lab scenario/threshold trước khi demo frontend.

---

## 16. Kết luận

MVP frontend nên là một **static shell tối giản, bento cho overview, table full-width cho dữ liệu dày, dark-first, zero runtime dependency**, nối vào đúng các hàm CLI đã có. Nó không mở thêm quyền hạn nào: không publish, không deploy, không cho model/browser cấp SPL, và mọi dữ liệu đi qua redaction.

Nếu chốt stack static, bước tiếp theo là scaffold `frontend/` + `scripts/frontend-server.ts` và làm M0 với fixture JSON; nếu chốt React/Vite, map tokens sang Tailwind và giữ nguyên API/route.
