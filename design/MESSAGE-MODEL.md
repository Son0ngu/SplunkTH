# MESSAGE-MODEL — Mô hình thông điệp chuẩn nội bộ

**Luật:** *không sao chép kiểu wire của Anthropic.* Đây là **biểu diễn chuẩn nội bộ**.
Adapter provider **phải** dịch `InternalMessage ↔ ProviderMessage`.

---

## 1. Nguyên tắc thiết kế

| # | nguyên tắc | lý do |
|---|---|---|
| P1 | **Nội dung là mảng khối có kiểu** | một message có thể chứa text + thinking + tool_use cùng lúc |
| P2 | **Mọi entry có `seq` tăng đơn điệu** | thay `parentUuid` của Claude (không cần rewind) |
| P3 | **`visibility` là trường hạng nhất** | bài học D3: transcript-visible ≠ model-visible |
| P4 | **`origin` phân biệt thật/tổng hợp** | tool_result tổng hợp, summary, attachment |
| P5 | **Không có trường nào chỉ phục vụ một provider** | adapter tự thêm khi dịch |
| P6 | **Lỗi là trạng thái của ToolResult, không phải message riêng** | đơn giản hơn |

---

## 2. Kiểu nền

```
type Seq        = number          // tăng đơn điệu, duy nhất trong phiên
type Uuid       = string
type Timestamp  = string          // ISO 8601

enum Role { USER, ASSISTANT, SYSTEM }

enum Visibility {
  MODEL,            // gửi tới provider
  TRANSCRIPT_ONLY,  // lưu, KHÔNG gửi
  UI_ONLY           // hiện cho người dùng, không lưu, không gửi
}

enum Origin {
  NATIVE,           // người dùng hoặc model tạo ra
  SYNTHETIC,        // harness tạo (tool_result giả, nhắc nhở)
  SUMMARY,          // từ compaction
  ATTACHMENT        // ngữ cảnh đính kèm
}
```

⭐⭐ **`Visibility` là ba giá trị, không phải hai.** Claude chỉ có nhị phân (gửi/không gửi)
nhưng thực tế có ba nhu cầu: gửi model, lưu mà không gửi, và chỉ hiện UI.

---

## 3. Khối nội dung

```
interface ContentBlock {
  type: BlockType
}

enum BlockType { TEXT, THINKING, TOOL_USE, TOOL_RESULT, IMAGE }

interface TextBlock extends ContentBlock {
  type: TEXT
  text: string
}

interface ThinkingBlock extends ContentBlock {
  type: THINKING
  text: string
  signature?: string      // provider-specific, opaque
  redacted?: boolean      // nội dung bị provider che
}

interface ToolUseBlock extends ContentBlock {
  type: TOOL_USE
  toolUseId: string       // ⭐ BẮT BUỘC, ổn định
  name: string
  input: JsonValue        // đã validate
  rawInput?: string       // chuỗi gốc nếu parse một phần
}

interface ToolResultBlock extends ContentBlock {
  type: TOOL_RESULT
  toolUseId: string       // ⭐ khớp ToolUseBlock
  content: string | ContentBlock[]
  isError: boolean        // ⭐ trạng thái lỗi nằm Ở ĐÂY
  truncated?: boolean
  originalSize?: number
}

interface ImageBlock extends ContentBlock {
  type: IMAGE
  mediaType: string
  data: string            // base64
}
```

### 3.1 Bất biến của `toolUseId`

| # | bất biến |
|---|---|
| T1 | Mọi `ToolUseBlock` có `toolUseId` **duy nhất** trong phiên |
| T2 | Mọi `ToolResultBlock` tham chiếu `toolUseId` **tồn tại** |
| T3 | Mỗi `toolUseId` có **đúng một** `ToolResultBlock` (kể cả khi lỗi) |
| T4 | Tool bị từ chối quyền **vẫn** sinh `ToolResultBlock` với `isError: true` |
| T5 | Nếu tool crash, harness **tổng hợp** `ToolResultBlock` (`origin: SYNTHETIC`) |

⭐⭐ **T4 và T5 là quan trọng nhất.** Claude làm điều này (D4: cặp tool_use/tool_result dở dang
là trạng thái không dựng lại được). Harness này **bảo đảm** không bao giờ có cặp dở dang.

---

## 4. Entry thông điệp

```
interface InternalMessage {
  seq: Seq
  uuid: Uuid
  role: Role
  content: ContentBlock[]
  timestamp: Timestamp
  visibility: Visibility
  origin: Origin

  // metadata tuỳ chọn
  model?: string              // model đã sinh ra (assistant)
  stopReason?: StopReason
  usage?: Usage
  parentUuid?: Uuid           // ⚠️ chỉ để hiển thị, KHÔNG dùng để dựng lại
}

enum StopReason {
  END_TURN, MAX_TOKENS, TOOL_USE, STOP_SEQUENCE,
  CONTENT_FILTER, ERROR, ABORTED, UNKNOWN
}

interface Usage {
  inputTokens: number
  outputTokens: number
  cacheReadTokens?: number
  cacheWriteTokens?: number
  reasoningTokens?: number     // ⭐ cho model có thinking
}
```

⚠️ `parentUuid` **có** nhưng **chỉ để hiển thị**. Việc dựng lại dùng `seq` (xem E11).
Đây là khác biệt có chủ đích so với chuỗi liên kết của Claude.

---

## 5. Các kiểu chuyên biệt

```
interface UserMessage extends InternalMessage {
  role: USER
  origin: NATIVE | ATTACHMENT
}

interface AssistantMessage extends InternalMessage {
  role: ASSISTANT
  model: string
  stopReason: StopReason
  usage?: Usage
}

interface SystemInstruction {
  seq: Seq
  text: string
  cacheHint?: CacheHint       // ⭐ trừu tượng, adapter dịch
  visibility: Visibility
}

interface Attachment {
  seq: Seq
  kind: string                // "file", "diff", "diagnostic", ...
  source: string              // đường dẫn hoặc mô tả
  content: string
  visibility: Visibility      // thường TRANSCRIPT_ONLY hoặc MODEL
}

interface CompactSummary {
  seq: Seq
  text: string                // nội dung tóm tắt
  replacesFromSeq: Seq        // ⭐ mốc bị thay
  replacesToSeq: Seq
  metadata: CompactMetadata
  visibility: MODEL
  origin: SUMMARY
}

interface CompactMetadata {
  trigger: "auto" | "manual"
  preTokens: number
  postTokens: number
  cumulativeDroppedTokens: number   // ⭐ tích luỹ (bài học D7)
  createdAt: Timestamp
  summarizerModel: string
}
```

⭐⭐ **`CompactSummary` giữ `replacesFromSeq`/`replacesToSeq`** — biên giới bị thay là **dữ liệu**,
không phải suy luận. Claude dùng `compact_boundary` + `Vi()` để cắt; harness này ghi thẳng khoảng.

⭐ **`cumulativeDroppedTokens`** lấy trực tiếp từ bài học D7 — nó cho biết tổng lượng ngữ cảnh
đã mất qua **mọi** lần compact, hữu ích cho chẩn đoán.

---

## 6. Đường dịch của adapter

```
InternalMessage[]                            ProviderMessage[]
   │                                              ▲
   │  1. lọc visibility != MODEL                  │
   │  2. gộp entry liên tiếp cùng role (tuỳ provider)
   │  3. ánh xạ ContentBlock → provider block     │
   │  4. chèn trường đặc thù provider              │
   │  5. chuẩn hoá thứ tự tool_use/tool_result     │
   └──────────────────────────────────────────────┘
```

### 6.1 Bảng ánh xạ khối

| nội bộ | Anthropic | OpenAI-compatible (DeepSeek) |
|---|---|---|
| `TextBlock` | `{type:"text", text}` | `{type:"text", text}` |
| `ThinkingBlock` | `{type:"thinking", thinking, signature}` | `reasoning_content` (chuỗi riêng) |
| `ToolUseBlock` | `{type:"tool_use", id, name, input}` | `tool_calls[]` trên assistant |
| `ToolResultBlock` | `{type:"tool_result", tool_use_id, content, is_error}` | message `role:"tool"` |
| `ImageBlock` | `{type:"image", source:{...}}` | `{type:"image_url", image_url:{url}}` |

⚠️ **Khác biệt cấu trúc quan trọng:**
- Anthropic: `tool_result` nằm **trong** `content` của message `user`.
- OpenAI/DeepSeek: `tool_result` là **message riêng** với `role:"tool"`.

⇒ Adapter phải **tách/gộp** message. Đây là lý do P5 (không có trường provider-specific trong
mô hình nội bộ) quan trọng.

### 6.2 Bảng ánh xạ `StopReason`

| nội bộ | Anthropic | OpenAI |
|---|---|---|
| `END_TURN` | `end_turn` | `stop` |
| `MAX_TOKENS` | `max_tokens` | `length` |
| `TOOL_USE` | `tool_use` | `tool_calls` |
| `STOP_SEQUENCE` | `stop_sequence` | `stop` |
| `CONTENT_FILTER` | — | `content_filter` |
| `ERROR` | — | — |
| `ABORTED` | — | — |
| `UNKNOWN` | *(mặc định)* | *(mặc định)* |

⭐ **`ERROR` và `ABORTED` là giá trị nội bộ** — không provider nào phát ra chúng; harness tự đặt
khi stream đứt hoặc người dùng huỷ.

---

## 7. Bất biến toàn cục của mô hình

| # | bất biến |
|---|---|
| M1 | `seq` tăng đơn điệu, không khoảng trống trong một phiên |
| M2 | Mọi `toolUseId` được tham chiếu đều tồn tại (T2) |
| M3 | Mỗi `toolUseId` có đúng một kết quả (T3) |
| M4 | Chỉ entry `visibility: MODEL` được gửi provider |
| M5 | `CompactSummary` không lồng nhau — mỗi lần compact tạo **một** summary mới, cái cũ bị thay |
| M6 | Thứ tự khối trong một message được giữ nguyên khi dịch |
| M7 | Mô hình nội bộ **không** chứa trường đặc thù provider nào |

⭐ **M5 quan trọng:** Claude có thể có nhiều `compact_boundary` trong lịch sử. Harness này đơn
giản hơn — mỗi lần compact thay thế summary cũ. Lịch sử gốc vẫn trên đĩa (E10).

---

## 8. Ví dụ đầy đủ

```
seq=1  role=USER      visibility=MODEL  origin=NATIVE
       content=[TextBlock("sửa lỗi rò rỉ bộ nhớ trong driver.c")]

seq=2  role=ASSISTANT visibility=MODEL  origin=NATIVE  stopReason=TOOL_USE
       content=[ThinkingBlock("cần đọc file trước"),
                TextBlock("Tôi sẽ đọc file."),
                ToolUseBlock(id="t1", name="Read", input={path:"driver.c"})]

seq=3  role=USER      visibility=MODEL  origin=SYNTHETIC
       content=[ToolResultBlock(toolUseId="t1", content="...", isError=false)]

seq=4  role=ASSISTANT visibility=MODEL  origin=NATIVE  stopReason=END_TURN
       content=[TextBlock("Đã tìm thấy lỗi ở dòng 142...")]

seq=5  role=USER      visibility=TRANSCRIPT_ONLY  origin=ATTACHMENT
       kind="diagnostic"  content="3 warnings từ clang-tidy"
```

⭐ **`seq=5` minh hoạ `TRANSCRIPT_ONLY`**: nó nằm trong transcript (để resume và hiển thị) nhưng
**không** được gửi model — trừ khi một bộ lọc sau đó quyết định đưa vào.
