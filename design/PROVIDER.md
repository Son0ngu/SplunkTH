# PROVIDER — Giao diện provider

**Luật:** *không phơi kiểu event đặc thù OpenAI/Anthropic cho `AgentLoop`.*
DeepSeek được cài đặt như một **adapter**.

---

## 1. Giao diện

```
interface Provider {
  readonly id: string                       // "deepseek"
  readonly capabilities: ProviderCapabilities

  stream(request: ProviderRequest, signal: AbortSignal)
      : AsyncIterable<ProviderEvent>

  countTokens(request: ProviderRequest): Promise<TokenCount>   // ⭐ tuỳ chọn
}

interface ProviderCapabilities {
  contextWindow: number          // token
  maxOutputTokens: number
  supportsThinking: boolean
  supportsToolUse: boolean
  supportsParallelToolUse: boolean
  supportsImages: boolean
  supportsPromptCache: boolean
  stopReasons: Set<string>       // giá trị `stop_reason` mà provider phát ra
}
```

⭐⭐ **`capabilities` là dữ liệu, không phải hành vi.** `CompactionEngine` (E10) và
`ContextAssembler` (E9) đọc nó để quyết định — chúng **không** hỏi adapter "làm được không".

⭐ **`countTokens` là tuỳ chọn** vì không phải provider nào cũng có endpoint đếm. Nếu `null`,
dùng ước lượng cục bộ (xem §5).

---

## 2. `ProviderRequest`

```
interface ProviderRequest {
  model: string
  messages: InternalMessage[]        // đã lọc visibility = MODEL
  system: SystemInstruction[]        // ⭐ mảng, không phải chuỗi
  tools: ToolSchema[]                // đã lọc theo quyền + trạng thái
  thinking?: ThinkingConfig
  maxTokens: number
  temperature?: number
  stopSequences?: string[]
  metadata: RequestMetadata
}

interface SystemInstruction2 {       // dạng gửi đi
  text: string
  cacheHint?: CacheHint
}

interface ToolSchema {
  name: string
  description: string
  inputSchema: JsonSchema
}

interface ThinkingConfig {
  enabled: boolean
  budgetTokens?: number
  effort?: "low" | "medium" | "high"
}

interface RequestMetadata {
  sessionId: string
  turnIndex: number
  requestIndex: number          // ⭐ lần gọi thứ mấy TRONG lượt này
  purpose: "conversation" | "summarize" | "title"   // ⭐ cho compaction
}

interface CacheHint {
  scope: "global" | "session" | "none"
  ttlSeconds?: number
}
```

⭐⭐ **`system` là MẢNG, không phải chuỗi.** Claude làm điều này (`KAs` chia thành khối có
`cache_control` riêng — D8). Giữ dạng mảng cho phép adapter gắn cache hint **theo khối**, và
cho phép `/context --dump` hiển thị chính xác ranh giới khối.

⭐ **`metadata.purpose`** phân biệt request hội thoại với request tóm tắt. Adapter có thể chọn
model khác, tắt tool, hoặc tắt cache cho request tóm tắt. **Đây là trường quan trọng** — Claude
dùng `compactionRequestKind` cho cùng mục đích.

⚠️ **`internalMessage` KHÔNG có trường `purpose`** — nó thuộc request, không thuộc message.

---

## 3. `ProviderEvent` — union có tag

```
type ProviderEvent =
  | { kind: "text_delta";        text: string }
  | { kind: "thinking_delta";    text: string; signature?: string }
  | { kind: "tool_use_start";    id: string; name: string }
  | { kind: "tool_input_delta";  id: string; partialJson: string }
  | { kind: "tool_use_complete"; id: string; input: JsonValue; rawInput: string }
  | { kind: "usage";             usage: Usage }
  | { kind: "message_complete";  message: AssistantMessage }
  | { kind: "provider_error";    error: ProviderError }
```

### 3.1 Trình tự hợp lệ

```
BẮT BUỘC:
  (text_delta | thinking_delta | tool_use_start | tool_input_delta | tool_use_complete | usage)*
  message_complete
  [kết thúc stream]

LỖI:
  (bất kỳ event nào ở trên)*
  provider_error
  [kết thúc stream]        ⚠️ KHÔNG có message_complete sau provider_error
```

⭐⭐ **`message_complete` và `provider_error` loại trừ nhau.** Sau `provider_error`, stream **kết
thúc ngay**. `AgentLoop` biết chắc: hoặc có message hoàn chỉnh, hoặc có lỗi — không bao giờ cả hai.

⭐ **`tool_use_complete` mang cả `input` (đã parse) và `rawInput` (chuỗi gốc).** Giữ `rawInput`
cho phép chẩn đoán khi parse hỏng, và cho phép `ToolRuntime` thử parse lại.

### 3.2 Bất biến trình tự tool

| # | bất biến |
|---|---|
| E1 | `tool_use_start` trước mọi `tool_input_delta`/`tool_use_complete` cho cùng `id` |
| E2 | `tool_input_delta` chỉ đến giữa `start` và `complete` |
| E3 | `tool_use_complete` đến **đúng một lần** cho mỗi `id` |
| E4 | Mọi `id` đã `start` đều có `complete` **trừ khi** stream kết thúc bằng `provider_error` |

⚠️ **E4 là trường hợp cần chú ý.** Nếu stream đứt giữa chừng, có `tool_use_start` mà không có
`complete`. `AgentLoop` phải **huỷ** các tool_use dở dang (không chạy chúng) và đặt
`stopReason = ERROR`.

---

## 4. `ProviderError`

```
interface ProviderError {
  kind: ProviderErrorKind
  message: string
  retryable: boolean           // ⭐ adapter quyết định
  retryAfterMs?: number        // ⭐ từ header Retry-After
  httpStatus?: number
  providerCode?: string        // mã gốc, để chẩn đoán
  requestId?: string
}

enum ProviderErrorKind {
  NETWORK              // không kết nối được
  TIMEOUT              // quá hạn
  RATE_LIMITED         // 429
  OVERLOADED           // 503 / quá tải
  SERVER_ERROR         // 5xx khác
  AUTH                 // 401/403
  BILLING              // 402 / hết tiền
  MODEL_NOT_FOUND      // 404 model
  INVALID_REQUEST      // 400 (lỗi phía harness)
  CONTEXT_TOO_LONG     // vượt cửa sổ
  CONTENT_FILTER       // bị chặn nội dung
  ABORTED              // người dùng huỷ
  UNKNOWN
}
```

### 4.1 Ánh xạ sang `RetryCause` (E5)

| `ProviderErrorKind` | `RetryCause` | `retryable` |
|---|---|---|
| `NETWORK`, `TIMEOUT`, `OVERLOADED`, `SERVER_ERROR` | `API_UNAVAILABLE` | ✓ |
| `RATE_LIMITED` | `RATE_LIMITED` | ✓ |
| `CONTEXT_TOO_LONG` | → kích hoạt **COMPACT**, không retry | ✗ |
| `AUTH`, `BILLING`, `MODEL_NOT_FOUND` | **FATAL** | ✗ |
| `INVALID_REQUEST` | **FATAL** (lỗi harness) | ✗ |
| `CONTENT_FILTER` | **FATAL** | ✗ |
| `ABORTED` | **ABORT** | ✗ |
| `UNKNOWN` | `UNCLASSIFIED` | ✓ |

⭐⭐ **`CONTEXT_TOO_LONG` không phải lỗi retry — nó là tín hiệu compact.** Đây là khác biệt quan
trọng: Claude có cả trigger chủ động (đo token) và phản ứng (prompt-too-long → reactive compact
— D6 §3). Harness này giữ cả hai: `needsCompaction()` chủ động, và `CONTEXT_TOO_LONG` phản ứng.

---

## 5. Đếm token

```
interface TokenCount {
  input: number
  method: "provider" | "estimate"
  confidence: "exact" | "approximate"
}
```

| chiến lược | khi nào | chất lượng |
|---|---|---|
| `provider` | adapter có endpoint đếm | `exact` |
| `estimate` | tokenizer cục bộ | `approximate` |

⭐ **Ba tầng ước lượng dự phòng** khi không có tokenizer:

| # | phương pháp | độ chính xác |
|---|---|---|
| 1 | tokenizer cục bộ (nếu có) | ±5 % |
| 2 | `chars / 4` cho văn bản Latin | ±20 % |
| 3 | `bytes / 3` cho mã nguồn | ±25 % |

⚠️ **`CompactionEngine` phải dùng biên an toàn** khi độ tin cậy là `approximate` — xem E10.

---

## 6. Adapter DeepSeek

```
class DeepSeekProvider implements Provider {
  id = "deepseek"
  capabilities = {
    contextWindow: <từ cấu hình>,     // ⚠️ O3 của E2
    maxOutputTokens: <từ cấu hình>,
    supportsThinking: true,
    supportsToolUse: true,
    supportsParallelToolUse: true,
    supportsImages: false,            // ⚠️ kiểm chứng khi cài
    supportsPromptCache: true,
    stopReasons: {"stop","length","tool_calls","content_filter"}
  }
}
```

| hướng | công việc |
|---|---|
| **đi** | `ProviderRequest` → payload OpenAI-compatible |
| **về** | SSE chunk → `ProviderEvent` |

### 6.1 Điểm cần chú ý khi dịch

| # | vấn đề | xử lý |
|---|---|---|
| 1 | `tool_result` phải thành message `role:"tool"` **riêng** | tách khỏi message user |
| 2 | `thinking` là trường `reasoning_content`, không phải khối | gộp `thinking_delta` thành trường |
| 3 | `tool_calls` đến theo **chỉ số**, không theo id | ánh xạ chỉ số → `toolUseId` |
| 4 | `system` là message đầu, không phải trường riêng | nối các `SystemInstruction` |
| 5 | `stop_reason` dùng từ vựng khác | ánh xạ qua bảng E4 §6.2 |
| 6 | `usage` chỉ đến ở chunk cuối (hoặc chunk riêng) | phát `usage` khi thấy |
| 7 | Cache không có API điều khiển | đặt `cacheHint: none` |

⭐⭐ **Điểm #1 là khác biệt cấu trúc lớn nhất** giữa Anthropic và OpenAI. Mô hình nội bộ chọn
dạng Anthropic (`tool_result` trong `content`) nhưng adapter DeepSeek **tách ra**. Lựa chọn này
có chủ đích: dạng trong-`content` giữ được **thứ tự tương đối** giữa tool_result và các khối
khác, điều mà dạng message-riêng làm mất.

---

## 7. Provider giả (cho test)

```
class FakeProvider implements Provider {
  id = "fake"
  capabilities = { contextWindow: 8000, maxOutputTokens: 1024, ... }

  // kịch bản tường minh — KHÔNG gọi mạng
  constructor(script: FakeScript)

  stream(request, signal): AsyncIterable<ProviderEvent>
}
```

⭐ **`FakeProvider` là thành phần hạng nhất, không phải phụ kiện test.** E16 yêu cầu test lõi
chạy **không cần mạng**. Xem E16 §3.

---

## 8. Bất biến

| # | bất biến |
|---|---|
| P1 | `AgentLoop` không bao giờ thấy kiểu dữ liệu DeepSeek/OpenAI |
| P2 | Cùng `ProviderRequest` ⇒ cùng chuỗi `ProviderEvent` (với provider tất định) |
| P3 | Stream kết thúc bằng `message_complete` **hoặc** `provider_error`, không bao giờ cả hai |
| P4 | `provider_error` là event **cuối cùng** |
| P5 | Không log khoá API ở bất kỳ tầng nào |
| P6 | `capabilities` bất biến trong vòng đời provider |
| P7 | `countTokens` không bao giờ ném — trả ước lượng khi thất bại |
