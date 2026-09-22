# TOOLS — Hợp đồng công cụ

**Luật:** *chỉ giữ hợp đồng CORE tổng quát học được từ reverse-engineering.*
**KHÔNG** tái tạo 60 trường mở rộng của Claude.

---

## 1. `ToolDescriptor` tối thiểu

```
interface ToolDescriptor<I = JsonValue, O = ToolOutput> {
  // ── định danh ────────────────────────────────
  name: string                          // duy nhất, khớp [a-z_]+
  description: string                   // cho model đọc

  // ── lược đồ ──────────────────────────────────
  inputSchema: JsonSchema               // JSON Schema

  // ── phân tích tĩnh (THUẦN, không I/O) ────────
  isReadOnly(input: I): boolean
  isConcurrencySafe(input: I): boolean
  isEnabled(context: ToolContext): boolean

  // ── kiểm tra (THUẦN, không I/O) ──────────────
  validateInput(input: unknown): ValidationResult

  // ⛔ KHÔNG có checkPermission / describeTargetPath / describeCommand / mutationKind.
  //    Suy luận an toàn KHÔNG nằm trên descriptor — xem §1.2 và §9.

  // ── thực thi (CÓ I/O) ────────────────────────
  execute(input: I, context: ToolContext, signal: AbortSignal): Promise<O>

  // ── tuỳ chọn ─────────────────────────────────
  resultSerializer?(output: O): ContentBlock[]
  resultSizeLimit?: number              // byte; vượt ⇒ cắt
}
```

⭐⭐ **Bảy phương thức, không phải sáu mươi trường.** Claude có ~60 trường trên `ToolDescriptor`
(`tool-descriptor.md`). Hầu hết phục vụ: UI, telemetry, classifier, MCP, prompt-cache tuning,
và các biến thể theo model. Harness này chỉ giữ thứ **cần cho vòng lặp hoạt động đúng**.

### 1.1 Phân loại phương thức

| nhóm | phương thức | thuần? | gọi khi |
|---|---|---|---|
| metadata | `name`, `description`, `inputSchema` | — | lắp ghép context |
| phân tích tĩnh | `isReadOnly`, `isConcurrencySafe`, `isEnabled` | **✓** | trước khi chạy |
| kiểm tra | `validateInput` | **✓** | sau khi parse input |
| thực thi | `execute` | ✗ (I/O) | khi được phép |

⭐ **Sáu phương thức, không phải bảy.** `checkPermission` **đã bị loại khỏi descriptor** (xem
§1.2). Quyền đến từ `TrustedToolPermissionAdapter` do **harness** đăng ký, không từ tool.

⭐⭐ **Ranh giới thuần/không-thuần là ranh giới thiết kế quan trọng nhất.** Mọi thứ **trừ**
`execute` đều thuần ⇒ test được không cần sandbox, và `isReadOnly`/`isConcurrencySafe` có thể
gọi **nhiều lần** mà không sợ tác dụng phụ.

### 1.2 ⛔ Vì sao `checkPermission` bị loại khỏi `ToolDescriptor`

`ToolDescriptor` là **điểm mở rộng**: tương lai sẽ có tool MCP/plugin/bên ngoài.

Nếu gợi ý quyền nằm **trên descriptor**, một tool bên ngoài chỉ cần khai:

```
readOnly = true
mutationKind = "read"
requiresPermission = false
```

…là **thoát mọi ràng buộc cứng** của harness. Đó là lỗ hổng kiến trúc, không phải chi tiết cài đặt.

⭐⭐ **Nguyên tắc:** *tool cung cấp HÀNH VI; harness cung cấp SỰ THẬT QUYỀN.* Sự thật quyền phải
đến từ một **adapter tách rời** do harness viết — không phải từ một trường mà tool tự khai.

⭐ **Hệ quả với `isReadOnly`:** giữ lại (cần cho lắp ghép context và thực thi song song) nhưng
**đánh dấu rõ**: nó **KHÔNG BAO GIỜ** là đầu vào cho quyết định an toàn. Xem §8 bất biến T10.

⭐ **Chi tiết đầy đủ:** `design/PERMISSIONS.md` §6 (ranh giới trích xuất đáng tin) và §9 dưới đây.

---

## 2. `ToolContext`

```
interface ToolContext {
  sessionId: string
  workingDirectory: string          // ⭐ mọi đường dẫn tương đối tính từ đây
  signal: AbortSignal
  permissionState: PermissionState  // chỉ đọc
  emit: (event: ToolEvent) => void  // tiến độ
  fileState: FileStateView          // ⭐ đã đọc gì, đã sửa gì
}
```

⚠️ **`ToolContext` KHÔNG chứa provider, model, hay transcript.** Tool không được biết về model
— đây là bất biến tách biệt.

---

## 3. `ValidationResult`

```
type ValidationResult =
  | { ok: true;  value: JsonValue }                    // đã chuẩn hoá
  | { ok: false; message: string; path?: string }      // cho model đọc

// ⛔ KHÔNG dùng. Xem §1.2 và §9 — gợi ý quyền KHÔNG nằm trên ToolDescriptor.
// interface PermissionHint { … }
```

### 3.1 ⭐ `validateInput` là ranh giới uỷ quyền

```
RAW INPUT  →  validateInput  →  VALIDATED INPUT  →  quyền  →  execute
                                     ⭐ CÙNG MỘT ĐỐI TƯỢNG
```

⭐⭐ **`VALIDATED INPUT` là đối tượng **duy nhất** được cả đánh giá quyền lẫn `execute()` dùng.**
`ToolRuntime` đóng băng giá trị trả về của `validateInput` và truyền **chính nó** cho `execute`.
Không có chỗ nào viết lại input giữa hai bước. Bất biến **T9**.

⭐ **`validateInput` ĐƯỢC PHÉP chuẩn hoá/ép kiểu** (đường dẫn tương đối → tuyệt đối, mặc định
trường thiếu). Nó **KHÔNG ĐƯỢC** thay đổi **ngữ nghĩa** hành động — không biến `rm -rf /` thành
`echo`, không thu hẹp phạm vi. Nếu làm vậy, người dùng đã uỷ quyền một thứ khác với thứ chạy.

---

## 4. `ToolOutput`

```
type ToolOutput =
  | { kind: "text";   text: string }
  | { kind: "blocks"; blocks: ContentBlock[] }
  | { kind: "json";   value: JsonValue }
  | { kind: "error";  message: string; detail?: string }

interface ToolResult {
  toolUseId: string
  content: ContentBlock[]           // đã serialize
  isError: boolean
  truncated: boolean
  originalSize?: number
  durationMs: number
  metadata?: Record<string, JsonValue>
}
```

⭐ **`ToolOutput` là thứ tool trả; `ToolResult` là thứ vào transcript.** `ToolRuntime` chuyển
đổi, áp `resultSerializer` và `resultSizeLimit`.

---

## 5. `ToolRegistry`

```
interface ToolRegistry {
  // ⭐ ĐĂNG KÝ KÈM ADAPTER QUYỀN — không có đường nào đăng ký descriptor trần.
  register(tool: RegisteredTool): void

  registerLazy(name: string, factory: () => Promise<RegisteredTool>): void

  get(name: string): RegisteredTool | undefined
  enabled(context: ToolContext): RegisteredTool[]
  schemas(context: ToolContext): ToolSchema[]        // cho ContextAssembler
}

interface RegisteredTool {
  descriptor: ToolDescriptor
  permission: TrustedToolPermissionAdapter    // ⭐ do HARNESS cấp — xem §9
}
```

| loại | MVP | tương lai |
|---|---|---|
| built-in tĩnh | ✓ | ✓ |
| factory lazy | ✓ (hạ tầng) | ✓ |
| công cụ ngoài / MCP | ✗ | ✓ qua `registerLazy` |

⭐⭐ **`registerLazy` được cài ngay từ MVP dù chưa dùng** — vì nó ảnh hưởng **hình dạng** của
`ContextAssembler` (tool schema có thể đến muộn). Thêm sau sẽ là thay đổi phá vỡ.

⭐ **Factory lỗi ⇒ tool bị ẩn, không sập registry.** Bất biến I-ranh giới-lỗi của E3.

---

## 6. Vòng đời thực thi

```mermaid
flowchart TB
    PARSE["parse input (từ tool_input_delta)"]
    VAL{"validateInput"}
    BAD["ToolResult(isError:true)<br/>cho model đọc"]
    PREP["PermissionCoordinator.prepare<br/>facts · realpath · hard constraints"]
    ENG["PermissionEngine.evaluate<br/>(THUẦN)"]
    ASK["ApprovalResolver"]
    DENY["ToolResult(isError:true)<br/>'bị từ chối'"]
    CONC{"isConcurrencySafe?"}
    SER["chạy TUẦN TỰ"]
    PAR["chạy SONG SONG"]
    EXE["execute(prepared.validatedInput)"]
    SER2["resultSerializer + resultSizeLimit"]
    RES["ToolResult"]

    PARSE --> VAL
    VAL -->|fail| BAD
    VAL -->|ok| PREP
    PREP -->|"chuẩn bị lỗi / ràng buộc cứng DENY"| DENY
    PREP -->|"PreparedEvaluation"| ENG
    ENG -->|"ASK"| ASK
    ASK -->|"allow-once / allow-and-save"| CONC
    ASK -->|"deny"| DENY
    ENG -->|"DENY"| DENY
    ENG -->|"ALLOW"| CONC
    CONC -->|safe| PAR
    CONC -->|unsafe| SER
    SER --> EXE
    PAR --> EXE
    EXE --> SER2 --> RES
```

### 6.1 Quy tắc thực thi song song

| # | quy tắc |
|---|---|
| 1 | Gom các tool_use liên tiếp `isConcurrencySafe` thành một **lô** |
| 2 | Tool `isConcurrencySafe: false` là **hàng rào** — chia lô |
| 3 | Trong một lô, chạy song song với trần `maxParallel` |
| 4 | **Kết quả luôn ghép theo thứ tự `tool_use` gốc** — bất kể thứ tự hoàn thành |
| 5 | Một tool lỗi **không** huỷ các tool khác trong lô |
| 6 | ⭐ `execute` nhận **chính** `prepared.validatedInput` — không tạo lại, không sao chép, không viết lại (T9) |

⭐⭐ **Quy tắc 4 là bất biến G2 (tất định).** Thứ tự hoàn thành phụ thuộc thời gian; thứ tự
**kết quả** thì không. Đây là điều làm tool runtime trở nên tất định.

---

## 7. Sáu công cụ built-in

| # | tool | `isReadOnly` | `isConcurrencySafe` | ghi chú |
|---|---|---|---|---|
| 1 | `Read` | ✓ luôn | ✓ | hỗ trợ khoảng dòng **và** khoảng byte |
| 2 | `Write` | ✗ | ✗ | tạo/ghi đè |
| 3 | `Edit` | ✗ | ✗ | thay thế chuỗi chính xác |
| 4 | `Glob` | ✓ | ✓ | tìm theo mẫu |
| 5 | `Grep` | ✓ | ✓ | tìm nội dung, **trả offset** |
| 6 | `Bash` | ✗ | ✗ | chạy lệnh, timeout |

| # | tuỳ chọn | `isReadOnly` | `isConcurrencySafe` |
|---|---|---|---|
| 7 | `GitStatus` | ✓ | ✓ |
| 8 | `GitDiff` | ✓ | ✓ |

### 7.1 Ghi chú thiết kế cho workflow reverse-engineering

⭐⭐ **`Read` hỗ trợ khoảng byte** — không chỉ dòng. Đây là yêu cầu trực tiếp từ E2 §4: đọc nhị
phân từng phần là workflow chính.

⭐⭐ **`Grep` trả offset trong output.** Claude trả dòng; harness này trả **cả** dòng **và**
offset byte, để kết quả grep dùng được trực tiếp làm đầu vào cho `Read` theo khoảng byte.

⭐ **`Bash` có timeout mặc định** và trả `exitCode`, `stdout`, `stderr` tách biệt.

---

## 8. Bất biến

| # | bất biến |
|---|---|
| T1 | Mọi `tool_use` sinh đúng một `ToolResult` (kể cả lỗi/từ chối) |
| T2 | `execute` chỉ được gọi **sau** khi `PermissionOutcome` là `allow` (hoặc `ask` đã được `ApprovalResolver` giải quyết thành allow) |
| T3 | Tool lỗi ⇒ `isError: true`, **không** ném ra ngoài |
| T4 | Thứ tự `ToolResult` khớp thứ tự `tool_use` |
| T5 | `resultSizeLimit` được áp **sau** `resultSerializer` |
| T6 | Mọi phương thức trừ `execute` là **thuần** |
| T7 | `ToolDescriptor` không chứa trường đặc thù provider |
| T8 | Tool không truy cập `ToolContext` ngoài các trường đã khai |
| T9 | ⭐ **`execute` nhận đúng đối tượng `validatedInput` đã được đánh giá quyền** — `AUTHORIZED INPUT == EXECUTED INPUT` |
| T10 | ⭐ `readOnly` / `isReadOnly` **KHÔNG BAO GIỜ** là đầu vào của quyết định an toàn |
| T11 | ⭐ `ToolDescriptor` **không** chứa trường suy luận an toàn (`checkPermission`, `describeTargetPath`, `mutationKind`) |
| T12 | ⭐ `register` **bắt buộc** có `permission` adapter — không có đường đăng ký descriptor trần |

---

## 9. ⭐ Seam quyền — `TrustedToolPermissionAdapter`

> **Nguồn chuẩn tắc:** `design/PERMISSIONS.md` §6 và §12–§13. Mục này định nghĩa **seam**; ngữ nghĩa
> đầy đủ nằm ở tài liệu kia.

### 9.1 Hợp đồng

```
interface RegisteredTool {
  descriptor: ToolDescriptor
  permission: TrustedToolPermissionAdapter      // ⭐ do HARNESS cấp
}

interface TrustedToolPermissionAdapter {
  // ⭐ BẮT BUỘC. ĐƯỢC PHÉP dẫn xuất sự thật. ⛔ KHÔNG ĐƯỢC viết lại input.
  deriveFacts(
    validatedInput: JsonValue,
    context: PermissionPreparationContext
  ): Promise<PermissionFacts>

  // ⭐ TUỲ CHỌN. Gợi ý thuần. CHỈ được tin khi toolOrigin === "harness".
  permissionHint?(
    validatedInput: JsonValue,
    facts: PermissionFacts
  ): TrustedPermissionHint
}
```

### 9.2 ⭐ Ranh giới tin cậy

```
ToolRegistry
    │
    ├── ToolDescriptor                    ← tool cung cấp HÀNH VI
    │
    └── TrustedToolPermissionAdapter      ← HARNESS cung cấp SỰ THẬT QUYỀN
                    │
                    ▼
            PermissionFacts               ← nguồn sự thật duy nhất cho an toàn
```

⭐⭐ **Hai thứ này TÁCH RỜI có chủ đích.** Ngay cả tool do harness viết cũng không tự khai sự thật
quyền của mình — sự thật đến từ adapter **bên ngoài descriptor**. Điều này ngăn một tool (kể cả
tool harness viết kém) vô tình nâng quyền cho chính nó.

| `toolOrigin` | adapter | `permissionHint` được tin? | `facts` |
|---|---|---|---|
| `harness` | có | ✅ | chính xác |
| `harness` | thiếu (lỗi lập trình) | ⛔ | thận trọng tối đa |
| `external` | có (harness viết) | ✅ | chính xác |
| **`external`** | **thiếu** | ⛔ | ⭐ **thận trọng tối đa** |

⭐ **Tool ngoài không có adapter mặc định là `{kind:"process", operation:"execute"}`** — chịu đúng
mức thận trọng như `Bash`. Nó **không thể** tự chứng nhận vô hại. Muốn nhẹ hơn ⇒ phải có người
**viết adapter**. Chi tiết: `PERMISSIONS.md` §6.3 và §12.3.

### 9.3 `deriveFacts` trả gì

```
PermissionFacts {
  toolName: string                   // ⭐ CHỈ hiển thị
  readOnly: boolean                  // ⭐ CHỈ gợi ý — KHÔNG cho logic an toàn (T10)
  resources: ResourceAccess[]        // ⭐ NGUỒN SỰ THẬT DUY NHẤT
  command?: CommandFacts
  scope?: string
}
```

| tool | `resources` |
|---|---|
| `Read` | `[{filesystem, read, <path>}]` |
| `Write` (tồn tại) | `[{filesystem, write, <path>}]` |
| `Write` (mới) | `[{filesystem, **create**, <path>}]` |
| `Edit` | `[{filesystem, write, <path>}]` |
| `Glob` / `Grep` | `[{filesystem, read, <root>}]` |
| `Bash` | `[{process, execute}]` ⛔ **không tự khai đường dẫn** |

⭐⭐ **Sự tồn tại của đường dẫn KHÔNG ngụ ý đột biến.** `Read` cũng có đích. Đột biến nằm ở
`operation`, không suy từ tên tool, không suy từ việc có `path`. Chi tiết: `PERMISSIONS.md` §5.

### 9.4 Trách nhiệm của tool vs adapter

| việc | ai làm |
|---|---|
| khai schema, mô tả, hành vi | `ToolDescriptor` |
| chuẩn hoá input | `ToolDescriptor.validateInput` |
| ⭐ khai **tài nguyên** mà tool chạm | `TrustedToolPermissionAdapter.deriveFacts` |
| ⭐ khai tool có cần quyền không | `TrustedToolPermissionAdapter.permissionHint` |
| áp biên an toàn | `HardConstraint` (harness) |
| quyết định cuối | `PermissionEngine` (thuần) |
| hỏi người dùng | `ApprovalResolver` |

⭐ **Tool KHÔNG quyết định quyền của chính nó.** Nó chỉ **mô tả** mình chạm gì. Quyết định thuộc
về rule + ràng buộc cứng.

### 9.5 Ví dụ — `Read` và `Write`

```
Read.permission.deriveFacts(input, ctx):
    return {
        toolName: "Read",
        readOnly: true,
        resources: [{ kind:"filesystem", operation:"read", requestedPath: input.file_path }]
    }

Write.permission.deriveFacts(input, ctx):
    op = exists(input.file_path) ? "write" : "create"      // ⭐ create vs write
    return {
        toolName: "Write",
        readOnly: false,
        resources: [{ kind:"filesystem", operation: op, requestedPath: input.file_path }]
    }
```

⭐⭐ **Chú ý `Read` và `Write` khác nhau ở `operation`, KHÔNG ở việc có `requestedPath`.** Cả hai
đều có đích. Nếu ai đó "tối ưu" bằng cách suy writer từ `requestedPath != null`, **`Read` sẽ bị
áp biên ghi** — hoặc tệ hơn, `Write` sẽ không bị áp.
