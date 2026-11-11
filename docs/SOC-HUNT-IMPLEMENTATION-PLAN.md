# Kế hoạch chuyển Agent Hunt thành SOC Copilot có kiểm soát

**Trạng thái:** implementation record — MVP cutover, crash-gap receipts và live BOTSv1 release gate đã hoàn thành  
**Cập nhật:** 2026-11-11  
**Phạm vi:** backend, frontend, persistence, permission, kiểm thử và tài liệu kiến trúc

## 1. Kết quả cần đạt

Agent được quyền **đề xuất và điều tra**, nhưng SOC vận hành giữ quyền quyết định tại
những điểm làm thay đổi phạm vi hoặc đọc bằng chứng thô. Một hunt phải:

1. xuất hiện ngay sau khi người dùng bấm **Start agent hunt**;
2. tiếp tục chạy khi đổi tab hoặc đóng kết nối HTTP;
3. hiển thị nó đang lập kế hoạch, gọi MCP nào, chạy SPL đã qua guard nào và nhận
   kết quả tổng hợp gì;
4. dừng bền vững để chờ SOC khi cần duyệt, không giữ một Promise treo trong RAM;
5. tiếp tục đúng checkpoint sau khi duyệt hoặc sau khi server khởi động lại;
6. không tự publish/deploy detection;
7. không biến `inconclusive` thành lỗi: phải chỉ ra đã kiểm tra gì, thiếu gì và SOC
   cần cung cấp hoặc quyết định gì tiếp theo.

Đây là thay đổi từ **bounded autonomous hunt** sang **SOC-supervised copilot**.
DeepSeek đề xuất; code tất định kiểm tra; SOC cấp quyền; Splunk MCP thực thi.

## 2. Baseline trước cutover và kết quả hiện tại

> Phần 2.1–2.2 giữ lại baseline dùng để lập kế hoạch. Nó không còn mô tả đường
> chạy hiện tại. Web hiện tạo durable run qua `HuntJobService`; mọi search mà
> `HuntController` chấp nhận đều qua `ThreatHuntActionExecutor`, generic
> permission runtime và digest-bound SOC gates.

### 2.1 Có thể tái sử dụng ngay

- `src/core/` đã có transcript, registry, agent loop và tool runtime.
- `src/permissions/` đã có coordinator, engine, hard constraints, profile, approval
  resolver và phân tích rủi ro SPL.
- `src/threat-hunting/tools/register-threat-hunting-tools.ts` đã đăng ký các tool
  có kiểu, không cho model truyền SPL tuỳ ý.
- Permission facts đã phân biệt `metadata`, `aggregate`, `evidence`; bằng chứng thô
  đã có ngữ nghĩa `ASK`.
- `HuntController` đã có closed action protocol, query budget, query guard,
  reconciliation, evidence/planner/query ledger và termination rõ ràng.
- Web đã có durable run artifact, polling và live trace dạng dòng.

### 2.2 Khoảng trống phải đóng

Đường web hiện tại là:

```text
POST /api/hunts
  → background Promise trong frontend-server
  → cli/hunt-run.runHunt()
  → new HuntController(...).run()
  → SplunkProvider
```

Đường này không đi qua `ToolRuntime → PermissionCoordinator → ApprovalResolver`.
Vì vậy policy đúng đã tồn tại nhưng không phải cửa bắt buộc của Agent Hunt. Ngoài
ra, run artifact mới chỉ có `running/completed/failed`, chưa có checkpoint,
pending approval, operator context, revision hay resume.

Các giới hạn contract hiện tại cần xử lý rõ ràng:

- `ToolRuntime` giải quyết `ASK` bằng cách `await ApprovalResolver`; chưa có kết
  quả `suspended` để worker persist rồi thoát.
- Resolver mặc định là `DenyAllApprovalResolver`; `RuleStore` mặc định chỉ ở RAM.
- `HuntAction` có bảy action điều tra/kết luận nhưng chưa có action đề xuất plan
  hoặc yêu cầu SOC cung cấp context.
- Web progress là snapshot `lines[]`; chưa có sequence event, approval correlation
  hoặc execution receipt để chống chạy lặp sau restart.
- Proposal review đã bền vững nhưng diễn ra cuối pipeline; nó không thay thế quyền
  duyệt plan/evidence trong khi hunt đang chạy.

`HuntController` vẫn nên được giữ vì closed action union an toàn hơn một agent được
phép gọi tool tuỳ ý. Việc tái sử dụng generic core **không có nghĩa** thay controller
bằng Bash agent; nó có nghĩa mọi capability của controller phải đi qua chung một
runtime, permission boundary và audit model.

## 3. Kiến trúc đã triển khai

```mermaid
flowchart LR
    SOC["SOC analyst"]
    UI["Web UI\nHunts + Decision queue"]
    API["Loopback API\nauth + validation"]
    JOB["HuntJobService\nstate machine + lease"]
    STORE["RunStore\nEventStore\nApprovalStore\nCheckpointStore"]
    HS["SessionKernel\ntranscript + registry + policy"]
    HC["HuntController\nclosed action protocol"]
    EX["ThreatHuntActionExecutor"]
    TR["ToolRuntime\ntwo-phase prepare/execute"]
    PC["PermissionCoordinator\nPermissionEngine"]
    QR["QueryPlanner → Optimizer → Guard"]
    MCP["Splunk MCP provider"]
    DS["DeepSeek planner adapter"]
    PROPOSAL["Proposal + immutable review"]

    SOC <--> UI
    UI <--> API
    API --> JOB
    JOB <--> STORE
    JOB --> HS
    HS --> HC
    HC <--> DS
    HC --> EX
    EX --> TR
    TR --> PC
    TR --> QR
    QR --> MCP
    TR --> STORE
    JOB --> PROPOSAL
    PROPOSAL --> UI
```

### 3.1 Ranh giới bắt buộc

- Web API không được `new HuntController()` hoặc gọi `runHunt()` trực tiếp.
- `HuntJobService` là nơi duy nhất chuyển state và sở hữu lease của run.
- Model chỉ tạo `HuntAction`/intent; model không tạo executable SPL.
- `ThreatHuntActionExecutor` ánh xạ action đã validate sang registered tool có kiểu.
- Mọi thao tác Splunk đi qua `ToolRuntime` và `PermissionCoordinator`.
- `QueryGuard` vẫn chạy sau khi compose SPL và trước transport. Permission approval
  không thay thế query guard; query guard cũng không thay thế approval.
- Một approval chỉ hợp lệ cho đúng digest của input đã validate, permission facts,
  guarded SPL, scope và budget.
- Proposal review và permission approval là hai loại quyết định khác nhau, không
  dùng chung artifact.

### 3.2 Hấp thụ phần tốt của `KE-HOACH-PHAT-TRIEN.md`

Không port cây Python hoặc kiến trúc nhánh được mô tả trong tài liệu kia vào
TypeScript project này. Ta lấy các nguyên tắc vận hành tốt và gắn chúng vào những
component đang có:

| Ý tưởng từ kế hoạch kia | Chỗ đặt trong kiến trúc này |
|---|---|
| PEAK Prepare | structured hunt plan, scope, duration, assumptions và plan approval |
| PEAK Execute | typed tools, QueryGuard, permission gate, MCP receipts và live trace |
| PEAK Act | conclusion limitations, proposal review, program disposition, stakeholder summary |
| PEAK Knowledge | immutable SOC decisions, denial/revision reasons, monthly quality metrics |
| `plan_digest` | `requestDigest`/plan revision; kết quả hoặc approval khác digest bị từ chối |
| `human_required` | durable `awaiting_*` states, không phải câu hỏi trong generated runbook |
| scope/time là input thật | plan contract + permission facts + approval drawer |
| backlog không để hunt biến mất | `HuntProgram` + explicit “Add to program” action |
| đánh giá trung thực | report supported/refuted/inconclusive/insufficient riêng; đo cả precision/coverage |

Không mang sang các giả định không còn đúng với repo này: `src/hunting/*.py`, merge
nhánh `huy/tune`, quy trình execute bằng file thủ công, hoặc tuyên bố “không kết
nối SIEM”. Splunk MCP live, TypeScript contracts và durable web workflow là nguồn
chuẩn của project hiện tại.

## 4. Tận dụng các folder hiện có

“Tận dụng hết” được hiểu là dùng lại đúng trách nhiệm, không ép mọi module vào một
đường chạy dù không phù hợp.

| Khu vực | Cách dùng trong kiến trúc đích | Thay đổi cần có |
|---|---|---|
| `src/core/transcript.ts` | lưu prompt SOC, plan, quyết định và kết quả model-visible theo thứ tự | thêm persistence/restore qua session kernel |
| `src/core/tool-registry.ts` | registry duy nhất cho threat-hunting capabilities | tạo registry profile chỉ chứa threat-hunting tools |
| `src/core/tool-runtime.ts` | authorize và thực thi tool có thứ tự, phát audit event | tách prepare/authorize/execute để hỗ trợ durable pause |
| `src/core/session.ts` | nguồn chung cho registry, permission state, transcript, file state | tách `SessionKernel`; CLI `SessionManager` và hunt runtime cùng dùng |
| `src/core/agent-loop.ts` | hội thoại giải thích/thu thập context và những flow model-tool thông thường | thêm `SUSPENDED` chỉ nếu AgentLoop dùng durable approval; không thay closed `HuntController` |
| `src/core/context-assembler.ts` | dựng request hội thoại SOC, không dựng SPL | giữ thuần; đưa decision/context vào model-visible transcript |
| `src/core/file-state.ts` | audit file read/write của generic CLI | giữ nguyên; Agent Hunt không có file tool nên không tạo quyền thừa |
| `src/tools/` | tiếp tục phục vụ generic CLI | **không** đăng ký `Bash`, `Write`, `Edit` vào SOC Hunt profile |
| `src/types/` | chuẩn hoá state, event, permission, tool, provider contracts | thêm durable approval/run/checkpoint/event types ở file domain mới; không nhét tất cả vào `Json` |
| `src/util/redact.ts` | redaction trước khi persist và trả API | bắt buộc tại EventStore/RunStore boundary |
| `src/util/glob.ts` | matcher permission hiện tại | dùng gián tiếp qua rule engine, không viết matcher thứ hai |
| `src/util/walk.ts` | generic file tools | không dùng trong Agent Hunt vì hunt không được quét workspace |
| `src/permissions/coordinator.ts` | chuẩn hoá facts và fail-closed | dùng cho mọi tool call của hunt |
| `src/permissions/engine.ts` | quyết định thuần allow/ask/deny | giữ thuần, không thêm HTTP/UI/persistence |
| `src/permissions/profiles.ts` | compile policy | thêm profile dữ liệu `soc-hunt`, không thêm `if` vào engine |
| `src/permissions/approval.ts` | terminal/test resolvers | giữ; web dùng resolver/store bền vững mới |
| `src/permissions/spl-risk.ts` | derive risk từ SPL thay vì tin model | đưa risk flags vào approval request và trace |
| `src/permissions/constraints.ts` | hard deny | bổ sung constraint Splunk nếu chưa được QueryGuard bao phủ, không duplicate rule |
| `src/threat-hunting/autonomy/` | planner/controller/budget/closed actions | refactor execution qua `ThreatHuntActionExecutor`, thêm request SOC input |
| `src/threat-hunting/tools/` | capability có kiểu và permission facts | trở thành đường thực thi thật, xoá vai trò “đăng ký nhưng bị bypass” |
| `src/threat-hunting/planning/` | intent → SPL → guard | giữ là nguồn duy nhất tạo executable SPL |
| `src/threat-hunting/splunk/` | MCP transport/provider | chỉ nhận `GuardedSearch` đã authorize |
| `src/threat-hunting/analysis/` | reduce và stance | xuất summary an toàn cho UI, không gửi raw event mặc định |
| `src/threat-hunting/detection/` | build/validate/backtest/proposal | giữ cổng human review hiện tại |
| `src/threat-hunting/program/` | backlog, gaps, program metrics | tự động liên kết completed hunt vào program khi SOC chọn, không trộn ad-hoc count |

## 5. State machine bền vững

```mermaid
stateDiagram-v2
    [*] --> queued
    queued --> planning
    planning --> awaiting_plan_approval: plan revision persisted
    awaiting_plan_approval --> profiling: approve
    awaiting_plan_approval --> planning: edit scope / request revision
    awaiting_plan_approval --> denied: reject
    profiling --> investigating
    investigating --> awaiting_evidence_approval: raw evidence required
    awaiting_evidence_approval --> investigating: approve exact request
    awaiting_evidence_approval --> investigating: deny and replan
    investigating --> awaiting_scope_approval: new index required
    awaiting_scope_approval --> investigating: approve exact expansion / deny
    investigating --> awaiting_soc_context: operational ambiguity
    awaiting_soc_context --> investigating: context supplied
    investigating --> concluding
    concluding --> awaiting_proposal_review: candidate admissible
    concluding --> completed: no proposal
    awaiting_proposal_review --> completed: separate review workflow
    queued --> cancelled
    planning --> failed
    profiling --> failed
    investigating --> failed
    concluding --> failed
```

### 5.1 Quy tắc state

- Mỗi transition dùng compare-and-swap với `revision`; request cũ không được ghi đè
  state mới.
- `awaiting_*` là trạng thái bình thường, không phải `failed` hoặc `cancelled`.
- Server restart quét `queued`, lease hết hạn và `awaiting_*`; không tự chạy lại
  query đã có execution receipt.
- Explicit cancel mới abort run. Disconnect, route change và refresh không phát
  `AbortSignal` cho worker.
- Mỗi action có idempotency key `runId:stepId:attempt`.

## 6. Mô hình approval

### 6.1 Policy mặc định `soc-hunt`

| Capability | Mặc định | Lý do |
|---|---|---|
| knowledge lookup | ALLOW | không đọc enterprise events |
| metadata discovery/profile | ALLOW | schema/count, không trả raw event |
| aggregate search | ALLOW trong scope đã duyệt | bounded summary; scope đổi thì hỏi lại |
| evidence search | ASK | đọc raw events |
| plan/scope revision mở rộng | ASK | thay đổi authority đã cấp |
| detection proposal build/backtest | ALLOW có bounded window | chỉ tạo local artifact |
| proposal accept/reject | HUMAN REVIEW | quyết định SOC riêng biệt |
| publish/deploy/schedule/enable | DENY | ngoài phạm vi MVP |
| Bash/Write/Edit | không đăng ký | không phải capability của hunt |

### 6.2 `ApprovalRequest` tối thiểu

```ts
interface HuntApprovalRequest {
  version: 1
  approvalId: string
  runId: string
  runRevision: number
  stepId: string
  kind: "hunt-plan" | "evidence-search" | "scope-expansion" | "soc-context"
  status: "pending" | "approved" | "denied" | "expired" | "superseded"
  reason: string
  toolName?: string
  operation?: "metadata" | "aggregate" | "evidence"
  indexes: readonly string[]
  sourcetypes: readonly string[]
  lookbackSeconds?: number
  guardedSpl?: string
  risk: SplRiskAnalysis
  budgets: { maxResultRows?: number; maxRawEvents?: number; remainingSearches: number }
  requestDigest: string
  createdAt: string
  expiresAt?: string
  decision?: {
    kind: "allow-once" | "allow-scope" | "deny" | "request-revision"
    operatorId: string
    comment: string
    decidedAt: string
  }
}
```

`requestDigest` được tính trên canonical JSON của input đã validate + permission
facts + guarded SPL + budget. Resume phải prepare lại và so digest; lệch một byte
thì approval cũ thành `superseded`.

### 6.3 Không dùng Promise treo làm nguồn sự thật

`PromptApprovalResolver` vẫn phù hợp cho CLI. Web cần cơ chế hai pha:

1. `ToolRuntime.prepare()` validate, derive facts, chạy hard constraints và policy.
2. Nếu `ASK`, worker persist approval + checkpoint rồi trả `suspended`.
3. API ghi decision bất biến.
4. Worker nhận job resume, prepare lại, kiểm digest và gọi
   `ToolRuntime.executePrepared()`.

`executeAll()` hiện tại được giữ làm compatibility wrapper cho CLI/tests. Không
được giữ resolver chờ vô hạn trong tiến trình web vì restart sẽ mất waiter.

## 7. Run artifact, event và checkpoint

### 7.1 Layout đề xuất

```text
.splunkth/
  runs/<runId>/run.json
  runs/<runId>/events.ndjson
  runs/<runId>/checkpoint.json
  runs/<runId>/approvals/<approvalId>.json
  proposals/<proposal>.json
  reviews/<proposal>.review.json
  program.json
```

Migrate reader phải đọc được artifact v1 dạng `.splunkth/runs/<runId>.json`; writer
mới chỉ ghi v2 directory layout. Khi đã qua một release, cung cấp command migrate
rồi mới xoá reader v1.

### 7.2 Event công khai cho UI

| Event | Nội dung được phép |
|---|---|
| `run.created` | threat id/title, người khởi tạo |
| `phase.changed` | phase cũ/mới và lý do |
| `plan.proposed` | steps, scope, budgets, assumptions |
| `planner.action` | action type, accepted/refused, reason |
| `permission.decided` | allow/ask/deny, matched policy, risk summary |
| `approval.requested` | approval id và safe summary |
| `query.guarded` | exact guarded SPL, guard status, scope |
| `query.started` | MCP operation, query id |
| `query.completed` | rows/events/elapsed/partial; không raw payload |
| `analysis.updated` | stance, confidence, finding, evidence ids |
| `soc.context_added` | author và redacted text |
| `run.concluded` | verdict, limitations, next action |

Không persist chain-of-thought, token, endpoint, credential hoặc raw event payload
vào trace. Raw sample nếu cần xem phải đi qua evidence approval và endpoint riêng
có redaction + retention.

### 7.3 Checkpoint

Checkpoint chứa state tất định cần để tiếp tục: planner state, budgets, accepted
plan revision, reconciliation snapshot id, ledger ids, next step, pending approval
id và execution receipts. Không serialize provider socket, Promise, `AbortController`
hoặc instance class.

## 8. API đích

| Method | Route | Chức năng |
|---|---|---|
| `POST` | `/api/hunts` | tạo run, trả `202 {runId, revision, state}` sau khi persist |
| `GET` | `/api/hunts` | list summary, có active/pending state |
| `GET` | `/api/hunts/:runId` | snapshot đầy đủ + pending decision summary |
| `GET` | `/api/hunts/:runId/events?after=<seq>` | polling trace tăng dần; SSE có thể làm sau |
| `POST` | `/api/hunts/:runId/cancel` | explicit cancellation có audit |
| `GET` | `/api/approvals?status=pending` | SOC decision queue |
| `GET` | `/api/approvals/:approvalId` | exact scope/SPL/risk/budget/digest |
| `POST` | `/api/approvals/:approvalId/decision` | approve/deny/revision, bắt buộc operator/comment/revision |
| `POST` | `/api/hunts/:runId/context` | thêm context vận hành của SOC |
| `POST` | `/api/hunts/:runId/replan` | yêu cầu plan revision, không sửa artifact cũ |

Tất cả mutation nhận `Idempotency-Key` và `expectedRevision`. Response `409` khi
revision cũ; submit lại cùng idempotency key trả decision cũ thay vì tạo bản ghi
mới.

## 9. Frontend đích

### 9.1 Agent Hunts

- Sau submit, chèn run `queued/running` vào đầu danh sách ngay từ response `202`.
- Header hiển thị phase, elapsed time, budget còn lại và “safe to leave”.
- Trace có filter `Planner / Permission / Query / MCP / Analysis / SOC`.
- SPL hiển thị trong code block có copy, guard badge, indexes, window, row limit.
- `inconclusive` hiển thị ba phần: **đã kiểm tra**, **không thể chứng minh**, **bước
  tiếp theo cần SOC**.
- Không hiển thị run cũ như kết quả của submit mới; active `runId` là nguồn chọn.

### 9.2 Decision Queue

Overview và màn hình riêng hiển thị:

- plan approval;
- raw evidence approval;
- scope expansion;
- SOC context request;
- detection proposal review (nhóm riêng, không nhập nhằng với permission).

Drawer quyết định phải cho xem exact guarded SPL, scope, time window, risk flags,
budget, lý do planner, dữ liệu nào sẽ rời Splunk và digest. Nút gồm `Approve once`,
`Approve this scope`, `Request revision`, `Deny`; không có “approve everything”.

### 9.3 Program Hunts

Ad-hoc Agent Hunt không tự tăng `Program hunts`. Khi completed, UI cho SOC chọn
“Add to program” và nhập disposition. Sau mutation thành công mới cập nhật
`program.json` và metric.

## 10. Thay đổi backend theo file

### 10.1 Contract và persistence

| ID | File | Thay đổi |
|---|---|---|
| B01 | `src/threat-hunting/runtime/types.ts` (mới) | `HuntRunState`, checkpoint, event, approval, execution receipt unions |
| B02 | `src/threat-hunting/runtime/run-store.ts` (mới) | atomic v2 artifact, CAS revision, v1 read compatibility |
| B03 | `src/threat-hunting/runtime/event-store.ts` (mới) | append-only sequence, redaction trước ghi |
| B04 | `src/threat-hunting/runtime/approval-store.ts` (mới) | immutable decision, pending index, digest verification |
| B05 | `src/threat-hunting/runtime/checkpoint-store.ts` (mới) | atomic checkpoint + schema/version validation |
| B06 | `src/threat-hunting/runtime/job-service.ts` (mới) | queue, lease, resume, retry classification, explicit cancel |

### 10.2 Core và permission

| ID | File | Thay đổi |
|---|---|---|
| C01 | `src/core/session.ts` | tách `SessionKernel` khỏi provider loop; giữ API CLI tương thích |
| C02 | `src/core/tool-runtime.ts` | thêm prepare/execute hai pha và result `pending-approval`; wrapper cũ không đổi hành vi |
| C03 | `src/types/agent.ts` | thêm `SUSPENDED` nếu generic AgentLoop thật sự consume pending result |
| C04 | `src/types/events.ts` | event permission/approval có correlation ids, không mang secret |
| C05 | `src/types/permission.ts` | thêm serializable approval descriptor/digest ref; giữ engine decision union thuần |
| C06 | `src/permissions/profiles.ts` | profile `soc-hunt` bằng rules dữ liệu |
| C07 | `src/permissions/approval.ts` | thêm adapter durable không phụ thuộc HTTP; terminal resolver giữ nguyên |
| C08 | `src/permissions/spl-risk.ts` | canonical risk summary dùng cho digest/UI; thêm regression cho obfuscated SPL |

### 10.3 Threat-hunting runtime

| ID | File | Thay đổi |
|---|---|---|
| H01 | `src/threat-hunting/autonomy/actions.ts` | thêm `PROPOSE_HUNT_PLAN` và `REQUEST_SOC_INPUT`; vẫn không có SPL/tool name |
| H02 | `src/threat-hunting/autonomy/action-validator.ts` | validate reason, requested fields và giới hạn context request |
| H03 | `src/threat-hunting/autonomy/allowed-actions.ts` | state matrix cho plan/context/approval resume |
| H04 | `src/threat-hunting/autonomy/hunt-controller.ts` | tách chọn action khỏi execute; trả `suspended` có checkpoint thay vì tự chạy tiếp |
| H05 | `src/threat-hunting/runtime/action-executor.ts` (mới) | map accepted action → registered typed tool → ToolRuntime |
| H06 | `src/threat-hunting/tools/register-threat-hunting-tools.ts` | split `run_hunt` facade khỏi primitive tools; facts phải chứa exact scope/budget/SPL |
| H07 | `src/threat-hunting/autonomy/model/prompt.ts` | dạy planner biết khi nào yêu cầu SOC, không cho model tự quyết approval |
| H08 | `src/threat-hunting/autonomy/planner-state.ts` | accepted plan revision, SOC context refs, pending decision refs |
| H09 | `src/cli/hunt-run.ts` | dùng cùng `HuntJobService` ở foreground; CLI resolver duyệt tương tác hoặc fail-closed |
| H10 | `src/cli/frontend-server.ts` | bỏ direct `runHunt`; route chỉ gọi service/store |

### 10.4 Frontend

| ID | File | Thay đổi |
|---|---|---|
| F01 | `frontend/js/api.js` | typed-ish clients cho events, approvals, context, cancel; giữ domain error body |
| F02 | `frontend/js/app.js` | active run keyed by `runId`, polling lifecycle độc lập route, stale render guard |
| F03 | `frontend/js/views.js` | trace timeline, decision queue, inconclusive explanation, program handoff |
| F04 | `frontend/js/ui.js` | semantic status/approval/SPL components dùng `textContent` |
| F05 | `frontend/styles/app.css` | Aurora tối giản: focus glow có kiểm soát, trace rail, approval drawer, responsive tables |
| F06 | `frontend/styles/tokens.css` | tokens cho waiting/denied/risk, contrast AA; không thêm màu hard-code ở component |

## 11. Trình tự triển khai

### Pha 0 — Khoá contract và regression hiện tại

**Mục tiêu:** trước khi refactor phải ghim hành vi tốt đang có.

- Chụp fixture cho một run completed, failed, inconclusive và provider-error.
- Test web submit trả run mới ngay, đổi tab không cancel, trace có exact guarded SPL.
- Test evidence tool qua generic runtime thật sự cho `ASK`.
- Source test chặn `frontend-server → runHunt/HuntController` sau cutover.
- Chốt schema v2 và state transition table.

**Gate:** toàn bộ test hiện tại xanh; schema/state tests mới xanh; chưa đổi runtime.

### Pha 1 — Durable stores và state machine

- Làm B01–B06, chưa nối model.
- Test atomic write, crash giữa rename, duplicate decision, stale revision, lease
  recovery, idempotency và v1 reader.
- Tạo worker giả để đi đủ state machine.

**Gate:** kill/restart ở mọi state không mất run và không double-execute receipt.

### Pha 2 — Permission runtime hai pha

- Làm C01–C08.
- Giữ CLI/generic tool tests không thay đổi.
- Test prepared input digest, changed SPL invalidates approval, hard constraint luôn
  thắng saved approval, evidence luôn `ASK`, metadata/aggregate đúng scope mới allow.

**Gate:** không có Splunk operation nào execute khi chưa có `allow` hoặc approval
khớp digest.

### Pha 3 — Refactor HuntController qua action executor

- Làm H01–H08.
- Chuyển từng action một, bắt đầu metadata, aggregate, evidence; không big-bang.
- So ledger/output của old path và new path trên deterministic fixtures.
- `REQUEST_SOC_INPUT` chỉ tạo pending item; không gọi provider liên tục khi đang chờ.

**Gate:** mọi MCP call có `permission.decided` và `query.guarded` đứng trước
`query.started` trong event sequence.

### Pha 4 — API và CLI cutover

- Làm H09–H10 và API mục 8.
- CLI foreground dùng service chung nhưng terminal resolver; web dùng durable store.
- Xoá direct web execution chỉ sau source/contract tests.

**Gate:** disconnect/reload/server restart không cancel; explicit cancel có audit;
pending approval resume đúng step.

### Pha 5 — SOC UX

- Làm F01–F06.
- Overview đếm riêng pending permissions, proposal reviews và program hunts.
- Test accessibility keyboard/focus, narrow viewport, stale render, XSS payload và
  concurrent runs.

**Gate:** SOC có thể hiểu và quyết định một evidence request mà không mở log server.

### Pha 6 — Cutover, hardening và xoá đường cũ

- Chạy BOTSv1 acceptance scenarios với live Splunk MCP.
- So chi phí, số query, time-to-first-trace, pause/resume latency.
- Mặc định `soc-hunt`; giữ old mode chỉ dưới feature flag một release và không cho
  nó raw evidence ngoài test.
- Sau soak period, xoá old direct path, flag và writer v1.

**Gate:** Definition of Done ở mục 14 đạt toàn bộ.

## 12. Ma trận kiểm thử bắt buộc

| Nhóm | Ca tối thiểu |
|---|---|
| state | mọi transition hợp lệ; transition trái phép; stale revision |
| durability | restart khi planning, waiting, query completed, proposal writing |
| permission | allow/ask/deny; hard deny; saved scope; changed digest; expired approval |
| query safety | wildcard index, forbidden command, unbounded time, row/raw cap, rewrite |
| MCP | timeout, partial, network error, duplicate receipt, late response after cancel |
| planner | invalid action, repeated action, request SOC input, revised plan, budget exhaust |
| API | auth, body cap, idempotency, 409 revision, 404 run, immutable decision |
| frontend | run appears immediately, exact active run, polling after route switch, decision UX |
| security | redaction, no raw event in trace, no secrets in artifacts, CSP/XSS |
| compatibility | CLI tools, proposal review, program store, v1 artifact reader |

Live tests phải tách khỏi unit suite nhưng là release gate cho thay đổi MCP.

## 13. Rủi ro và cách giảm

| Rủi ro | Giảm thiểu |
|---|---|
| ép generic AgentLoop làm mất closed protocol | giữ `HuntController`; chỉ dùng core runtime/session primitives |
| approval được cấp cho query khác | canonical digest + re-prepare + supersede |
| restart chạy query hai lần | execution receipt + idempotency key + lease |
| approval queue bị spam | dedupe theo digest, expiry, planner invalid-action budget |
| SOC bị mệt vì hỏi quá nhiều | plan-level scope approval; evidence vẫn hỏi; metrics denial/revision |
| trace làm lộ log/secret | structured event allowlist + redaction tại persistence boundary |
| migration làm mất lịch sử | v1 read compatibility, v2 write-only, migration command có dry-run |
| “tận dụng hết” thành mở quyền nguy hiểm | closed registry; Bash/Write/Edit không đăng ký |

## 14. Definition of Done và trạng thái cutover

- [x] Web và tests dùng `HuntJobService`; CLI/controller dùng chung action executor khi được inject.
- [x] HTTP route không sở hữu background Promise/controller; composition runner nằm sau job service.
- [x] Metadata, aggregate và evidence của controller đi qua shared permission runtime.
- [x] Evidence query không thể chạy thiếu approval khớp digest.
- [x] Pending run sống qua navigation; restart khôi phục từ durable plan/checkpoint.
- [x] UI hiển thị current run, plan, guarded SPL, MCP status, result summary và
      lý do inconclusive.
- [x] SOC có thể approve, deny, yêu cầu revise và thêm context; mọi quyết định có
      operator/time/comment.
- [x] Proposal vẫn cần review riêng; không có publish/deploy API.
- [x] Overview counts lấy từ durable stores, không dùng placeholder.
- [x] Execution receipts được persist trước transport; receipt `started`/`failed`
      chặn replay đúng request digest sau crash giữa transport và completion checkpoint.
- [x] BOTSv1 live acceptance chạy qua SSH tunnel tới MCP thật và lưu artifact
      tái lập. Lần chạy 2026-11-11 dùng DeepSeek thật, profile 13 sourcetype,
      chạy 3 aggregate + 3 evidence SPL đã guard, ghi 4 quyết định SOC (plan +
      3 raw-evidence approval) và kết thúc an toàn ở `inconclusive`. Artifact:
      `.splunkth/live-acceptance/2026-11-11T09-21-44-472Z/acceptance.json`.
      Gate cũng xác nhận các read-model frontend: run có trong history, pending
      decision về 0, Program API đọc được, và proposal vắng mặt đúng vì run không
      tạo detection candidate.
- [x] Unit/integration/security tests xanh (`1,253/1,253` tại lần full suite
      2026-11-11).
- [x] `docs/` mô tả workflow vận hành; `design/` mô tả contracts và trust boundary;
      không ghi planned behavior như thể đã triển khai.

## 15. Thứ tự giao việc ngắn gọn

Chuỗi phụ thuộc chính là:

```text
B01 → B02/B03/B04/B05 → B06
  → C02/C05/C06/C07
  → H05 → H04/H01/H03/H08
  → H10/API
  → F01/F02 → F03/F04/F05/F06
  → live acceptance → cutover
```

Pha persistence và UI component có thể làm song song sau khi schema B01 được khoá.
Không bắt đầu frontend decision actions trước khi API có revision/idempotency contract.
