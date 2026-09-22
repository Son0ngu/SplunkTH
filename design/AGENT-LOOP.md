# AGENT-LOOP — Hợp đồng vòng lặp agent

**Cơ chế tổng quát đã reverse (C15/C16) — dùng làm nền, không sao chép từ vựng Claude.**

---

## 1. Vòng lặp

```
AgentLoop.run(input):
    state = AgentState.init(input)

    while state.active:
        # ── 1. LẤP GHÉP ──────────────────────────────
        request = ContextAssembler.assemble(state)
        emit(RequestAssembled{report: request.report})   # ⭐ G3

        # ── 2. GỌI PROVIDER ──────────────────────────
        requestState = RequestState.init()
        stream = Provider.stream(request, state.signal)

        # ── 3. TIÊU THỤ STREAM ───────────────────────
        for await event of stream:
            switch event.kind:
                TextDelta        -> emit(AssistantText{delta})
                ThinkingDelta    -> emit(AssistantThinking{delta})
                ToolUseStart     -> requestState.openToolUse(event)
                ToolInputDelta   -> requestState.appendToolInput(event)
                ToolUseComplete  -> requestState.closeToolUse(event)
                Usage            -> state.usage.accumulate(event.usage)
                MessageComplete  -> requestState.finish(event.message)
                ProviderError    -> handleError(event)

        # ── 4. PHÁT ASSISTANT ────────────────────────
        assistant = requestState.buildAssistantMessage()
        state.transcript.append(assistant)               # qua SessionManager
        emit(AssistantMessage{message: assistant})

        # ── 5. ĐIỀU PHỐI CÔNG CỤ ─────────────────────
        toolUses = assistant.content.where(type == TOOL_USE)
        if toolUses.isEmpty:
            state.transition = NEXT_TURN_COMPLETE
            break

        for each toolUse: emit(ToolRequested{toolUse})

        results = await ToolRuntime.executeAll(toolUses, state.toolContext)

        # ── 6. TÍCH HỢP KẾT QUẢ ──────────────────────
        resultMessage = UserMessage(origin=SYNTHETIC, content=results)
        state.transcript.append(resultMessage)
        for each r in results: emit(ToolCompleted{result: r})

        # ── 7. QUYẾT ĐỊNH ────────────────────────────
        state.transition = decide(state)

        # ── 8. COMPACTION (trước lượt kế) ────────────
        if state.transition == NEXT_TURN:
            if CompactionEngine.needsCompaction(state):
                compactResult = await CompactionEngine.compact(state)
                emit(ContextCompacted{result: compactResult})

    return TurnResult{transition: state.transition, reason: state.reason}
```

⭐⭐ **Bước 8 chạy SAU quyết định `NEXT_TURN`, TRƯỚC lượt kế.** Claude làm ngược lại (compact
đầu vòng lặp — T1). Đặt sau có lợi: **không** compact khi lượt vừa kết thúc.

---

## 2. Từ vựng chuyển tiếp — GIỮ NHỎ

```
enum Transition {
  NEXT_TURN     // có tool_use, tiếp tục
  COMPLETE      // model kết thúc tự nhiên, không còn việc
  ABORT         // người dùng huỷ (signal)
  RETRY         // lỗi tạm thời, thử lại
  COMPACT       // cần compact trước lượt kế
  ERROR         // lỗi không phục hồi được
}
```

| # | chuyển tiếp | điều kiện | hành động |
|---|---|---|---|
| 1 | `NEXT_TURN` | có ≥1 `tool_use` **và** chưa chạm trần | lặp |
| 2 | `COMPLETE` | không có `tool_use` **hoặc** model dừng tự nhiên | thoát |
| 3 | `ABORT` | `signal.aborted` | thoát ngay |
| 4 | `RETRY` | lỗi provider thuộc nhóm tạm thời **và** ngân sách retry còn | gọi lại **cùng lượt** |
| 5 | `COMPACT` | `needsCompaction` **và** `NEXT_TURN` | compact rồi lặp |
| 6 | `ERROR` | lỗi không phục hồi **hoặc** hết ngân sách | thoát với lỗi |

### 2.1 So sánh với Claude (chỉ để thấy khác biệt)

| Claude (C15) | Harness | ghi chú |
|---|---|---|
| 17 exit + 7 reiteration = 24 | **6** transition | giảm mạnh |
| `max_output_tokens` recovery riêng | **gộp vào `RETRY`** | cùng bản chất: gọi lại |
| `malformed_tool_use` recovery riêng | **gộp vào `RETRY`** | |
| `thinking_only` nudge riêng | **bỏ** | DeepSeek-specific, chưa cần |
| `stop_hook_blocking` riêng | **bỏ** | không có hook (N8) |
| `rapid_refill_breaker` | **gộp vào `COMPACT`** | thành breaker nội bộ |
| `max_turns_reached` attachment | **bỏ** | xem §4 |

⭐⭐ **Giảm từ 24 xuống 6 là hợp lệ** vì hầu hết 24 chuyển tiếp Claude là **cơ chế phục hồi cho
hành vi model cụ thể** (Claude hay sinh tool_use hỏng, hay dừng vì thinking). DeepSeek có hành
vi khác — sẽ thêm chuyển tiếp **khi có bằng chứng thực tế**, không suy đoán trước.

---

## 3. Ba tầng state

```
class AgentState {          // LOOP-LIFETIME
  sessionId: SessionId
  transcript: TranscriptRef
  model: string
  signal: AbortSignal
  usage: UsageAccumulator       // ⭐ tích luỹ TOÀN BỘ vòng lặp
  compaction: CompactionState
  retryBudget: RetryBudget
  transition: Transition?
  reason: string?
  active: boolean
  turnCount: number             // ⭐ KHÔNG BAO GIỜ reset (bài học C.1)
}

class TurnState {           // TURN-LOCAL — tạo mới mỗi lượt
  turnIndex: number
  pendingToolUses: ToolUse[]
  maxTokensOverride?: number
  // ⚠️ KHÔNG có bộ đếm phục hồi ở đây — chúng thuộc RequestState
}

class RequestState {        // REQUEST-LOCAL — tạo mới mỗi lần gọi provider
  openToolUses: Map<id, PartialToolUse>
  textBuffer: string
  thinkingBuffer: string
  finalMessage: AssistantMessage?
  streamError: ProviderError?
}
```

| state | vòng đời | sống qua lượt? |
|---|---|---|
| `AgentState` | LOOP-LIFETIME | ✓ |
| `TurnState` | TURN-LOCAL | ✗ |
| `RequestState` | REQUEST-LOCAL | ✗ |

⭐⭐ **`turnCount` không bao giờ reset** — bài học trực tiếp từ C.1 (`turnCount` là biến duy nhất
trong `Fe` không bị reset bởi bất kỳ chuyển tiếp nào).

⭐ **Bộ đếm phục hồi nằm ở `RequestState`, không ở `TurnState`.** Claude đặt chúng ở `Fe`
(turn-level), nhưng vì phục hồi **không tiêu tốn lượt** (C.1), đặt ở request-level mới đúng
ngữ nghĩa.

---

## 4. Trần lượt

```
decide(state):
    if state.signal.aborted:        return ABORT

    if state.toolUses.isEmpty:      return COMPLETE

    # ⭐ trần CHỈ áp dụng khi được cấu hình tường minh
    if config.maxTurns is set and state.turnCount >= config.maxTurns:
        state.reason = "max_turns"
        return COMPLETE

    if state.retryBudget.exhausted: return ERROR
    if needsCompaction(state):      return COMPACT
    return NEXT_TURN
```

⭐⭐ **KHÔNG có trần lượt mặc định.** Đây là bài học quyết định từ C.1: `maxTurns` trên đường
tương tác chính của Claude là `undefined` — tức là **không có trần**. Harness này giữ nguyên
triết lý đó: **trần là quyết định của người dùng, mặc định tắt.**

| cấu hình | hành vi |
|---|---|
| không đặt | chạy tới khi model kết thúc hoặc người dùng huỷ |
| `maxTurns: N` | dừng sau N lượt với `reason: "max_turns"` |

---

## 5. Ngân sách retry

```
class RetryBudget {
  maxAttempts: number = 3          // ⭐ cùng con số với Claude (`ler=3`)
  attempts: Map<RetryCause, number>
  backoffMs: (attempt) => min(1000 * 2^attempt, 30000)
}

enum RetryCause {
  API_UNAVAILABLE      // 5xx, mạng
  RATE_LIMITED         // 429
  OUTPUT_LIMIT         // model dừng vì max_tokens
  MALFORMED_TOOL_USE   // model sinh tool_use không parse được
  UNCLASSIFIED
}
```

| `RetryCause` | hành vi |
|---|---|
| `API_UNAVAILABLE` | backoff rồi gọi lại **cùng lượt** |
| `RATE_LIMITED` | backoff dài hơn, tôn trọng `Retry-After` |
| `OUTPUT_LIMIT` | gọi lại **không** backoff, giảm `maxTokens` |
| `MALFORMED_TOOL_USE` | gọi lại kèm nhắc nhở sửa định dạng |
| `UNCLASSIFIED` | backoff, tối đa `maxAttempts` |

⭐ **`maxAttempts = 3`** lấy từ Claude (`ler=3`, `wtr=3`) — cùng bậc độ lớn cho cùng loại vấn đề.

⭐⭐ **`OUTPUT_LIMIT` tiêu tốn ngân sách riêng.** Claude tách `ro` (max-output recovery) khỏi các
bộ đếm khác; harness này giữ sự tách biệt đó vì lý do **khác nhau**: output limit là vấn đề
**kích thước**, API unavailable là vấn đề **hạ tầng**.

---

## 6. Xử lý lỗi

```
handleError(event):
    cause = classify(event)

    match cause:
        ABORTED:
            state.transition = ABORT; state.active = false

        RECOVERABLE:                       # API_UNAVAILABLE, RATE_LIMITED, OUTPUT_LIMIT,
            if retryBudget.spend(cause):   # MALFORMED_TOOL_USE
                state.transition = RETRY
                await backoff(cause)
            else:
                state.transition = ERROR
                state.reason = "retry_budget_exhausted"
                state.active = false

        FATAL:                             # 401, 403, model không tồn tại, hết tiền
            state.transition = ERROR
            state.reason = cause
            state.active = false
```

| nhóm | `RetryCause` | hành vi |
|---|---|---|
| **ABORTED** | — | thoát ngay |
| **RECOVERABLE** | `API_UNAVAILABLE`, `RATE_LIMITED`, `OUTPUT_LIMIT`, `MALFORMED_TOOL_USE`, `UNCLASSIFIED` | RETRY nếu còn ngân sách |
| **FATAL** | xác thực, model, thanh toán, yêu cầu sai | ERROR ngay |

⭐⭐ **Khác Claude:** Claude phân loại thành **4** nhóm (`none`/`pause`/`stop`/`retry` — D10) vì nó
phục vụ **goal subsystem**. Harness này chỉ có **3** nhóm vì không có goal subsystem.
`pause` của Claude (dừng nhưng có thể tiếp) **không có tương ứng** — người dùng tự quyết định
bằng cách chạy lại.

---

## 7. Sơ đồ trạng thái

```mermaid
stateDiagram-v2
    [*] --> Assembling
    Assembling --> Streaming: assemble xong
    Streaming --> Streaming: delta
    Streaming --> Integrating: stream kết thúc
    Integrating --> Dispatching: có tool_use
    Integrating --> Complete: không có tool_use
    Dispatching --> Integrating: tool_result xong
    Streaming --> Retrying: lỗi RECOVERABLE + còn ngân sách
    Retrying --> Assembling: backoff xong
    Streaming --> Aborted: signal.aborted
    Streaming --> Failed: lỗi FATAL / hết ngân sách
    Integrating --> Compacting: needsCompaction
    Compacting --> Assembling: compact xong
    Complete --> [*]
    Aborted --> [*]
    Failed --> [*]
```

⭐ **`Compacting` chỉ có một mũi tên vào** (từ `Integrating`) — vì quyết định compact nằm trong
`decide()`, sau khi đã tích hợp tool_result. Đơn giản hơn Claude (compact ở đầu vòng, T1).

---

## 8. Bất biến

| # | bất biến |
|---|---|
| L1 | Mỗi `tool_use` sinh **đúng một** `tool_result` (kể cả lỗi/từ chối) |
| L2 | `turnCount` tăng **chỉ** khi có `tool_use`, không bao giờ giảm |
| L3 | Phục hồi (`RETRY`) **không** tiêu tốn lượt |
| L4 | `AgentLoop` không ghi transcript trực tiếp |
| L5 | Mọi lần gọi provider đều có `RequestState` **mới** |
| L6 | `AgentState.usage` tích luỹ qua **toàn bộ** vòng lặp, không reset |
| L7 | Không có trần lượt mặc định |
| L8 | Stream đứt luôn để lại `stopReason = ERROR` hoặc `ABORTED`, không bao giờ `END_TURN` |
