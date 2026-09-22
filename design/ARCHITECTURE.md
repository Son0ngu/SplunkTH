# ARCHITECTURE — Ranh giới thành phần

**Luật bất biến:** *không thành phần nào được phụ thuộc trực tiếp vào kiểu request đặc thù
DeepSeek — trừ adapter DeepSeek Provider.*

---

## 1. Sơ đồ tổng thể

```mermaid
flowchart TB
    CLI["CLI / VS Code terminal"]
    EB["EventBus"]
    SM["SessionManager"]
    TR["Transcript"]
    CA["ContextAssembler"]
    AL["AgentLoop"]
    PV["Provider (interface)"]
    DS["DeepSeekProvider (adapter)"]
    TRG["ToolRegistry"]
    TRT["ToolRuntime"]
    PE["PermissionEngine"]
    CE["CompactionEngine"]
    ST["Storage"]

    CLI <--> EB
    SM --> ST
    SM --> TR
    SM --> AL
    AL --> CA
    AL --> PV
    PV -.->|implements| DS
    AL --> TRT
    TRT --> TRG
    TRT --> PE
    AL --> CE
    CE --> TR
    AL --> EB
    TRT --> EB
    CE --> EB
    ST --> TR
```

⭐ **Chiều phụ thuộc một chiều.** `AgentLoop` biết `Provider` (interface), **không** biết
`DeepSeekProvider`. Chỉ `SessionManager` (nơi khởi tạo) biết adapter cụ thể.

---

## 2. Đặc tả từng thành phần

### 2.1 `Harness`

| | |
|---|---|
| **Trách nhiệm** | lắp ráp thành phần, vòng đời tiến trình, cấu hình |
| **State sở hữu** | `Config` (bất biến sau khởi tạo) |
| **Input** | argv, biến môi trường, file cấu hình |
| **Output** | đối tượng `Harness` đã nối dây |
| **Phụ thuộc** | tất cả (nơi duy nhất được phép) |
| **Vòng đời** | tiến trình |
| **Ranh giới lỗi** | khởi tạo thất bại ⇒ thoát với mã lỗi, không có state ghi một phần |

### 2.2 `SessionManager`

| | |
|---|---|
| **Trách nhiệm** | tạo/nạp/lưu phiên; sở hữu `SessionState` |
| **State sở hữu** | `SessionState` (xem E11) |
| **Input** | `sessionId?`, `workingDirectory`, `model`, cấu hình |
| **Output** | `Session` handle |
| **Phụ thuộc** | `Storage`, `Transcript`, `Provider` (để lấy năng lực) |
| **Vòng đời** | SESSION-LIFETIME |
| **Ranh giới lỗi** | lưu thất bại ⇒ **không** làm hỏng phiên đang chạy; ghi lỗi vào EventBus |

### 2.3 `Transcript`

| | |
|---|---|
| **Trách nhiệm** | lưu trữ chuỗi entry; cung cấp truy vấn |
| **State sở hữu** | chuỗi entry (xem E4) |
| **Input** | `append(entry)`, `appendRun(entries)` |
| **Output** | `entries()`, `since(uuid)`, `modelVisible()` |
| **Phụ thuộc** | `Storage` |
| **Vòng đời** | PERSISTED-ACROSS-RESUME |
| **Ranh giới lỗi** | ghi thất bại ⇒ lỗi nghiêm trọng, dừng lượt (không được mất dữ liệu âm thầm) |

⭐⭐ **Khác Claude:** harness này dùng **mảng có thứ tự + `seq`**, **không** dùng chuỗi `parentUuid`.
Lý do: chuỗi liên kết phục vụ rewind/grafting của Claude Code — tính năng **không có** trong MVP.
Đơn giản hơn, và `seq` đủ để resume.

⚠️ **Đây là quyết định thiết kế có chủ đích, không phải thiếu sót.**

### 2.4 `ContextAssembler`

| | |
|---|---|
| **Trách nhiệm** | dựng `ProviderRequest` từ state + transcript |
| **State sở hữu** | **không** — hàm thuần |
| **Input** | `SessionState`, `Transcript`, `ToolRegistry`, `RuntimeState` |
| **Output** | `ProviderRequest` + `AssemblyReport` (cho `/context --dump`) |
| **Phụ thuộc** | `ToolRegistry`, `CompactionEngine` (đọc) |
| **Vòng đời** | REQUEST-LOCAL |
| **Ranh giới lỗi** | lắp ghép thất bại ⇒ lỗi trước khi gọi provider; **không** gửi request một phần |

⭐ **`AssemblyReport` là bắt buộc, không phải tuỳ chọn** — đây là G3.

### 2.5 `AgentLoop`

| | |
|---|---|
| **Trách nhiệm** | vòng lặp lượt; tiêu thụ provider; điều phối công cụ |
| **State sở hữu** | `AgentState`, `TurnState`, `RequestState` (xem E5) |
| **Input** | `AgentInput` (messages, context, tools, config) |
| **Output** | `AsyncIterable<AgentEvent>` + `TurnResult` |
| **Phụ thuộc** | `ContextAssembler`, `Provider`, `ToolRuntime`, `CompactionEngine`, `EventBus` |
| **Vòng đời** | LOOP-LIFETIME (một lần gọi = một chuỗi lượt) |
| **Ranh giới lỗi** | **sở hữu** chuyển tiếp `ERROR`; phân loại lỗi provider thành retry/abort |

⭐⭐ **`AgentLoop` KHÔNG ghi transcript.** Nó phát event; `SessionManager` ghi. Đây là bài học
trực tiếp từ D10 (ranh giới commit nằm ở caller).

### 2.6 `Provider` (interface)

| | |
|---|---|
| **Trách nhiệm** | trừu tượng hoá model |
| **State sở hữu** | **không** (adapter có thể giữ state nội bộ như lịch sử cache) |
| **Input** | `ProviderRequest`, `AbortSignal` |
| **Output** | `AsyncIterable<ProviderEvent>` |
| **Phụ thuộc** | **không** — đây là lá |
| **Vòng đời** | SESSION-LIFETIME |
| **Ranh giới lỗi** | lỗi mạng/API ⇒ phát `ProviderErrorEvent`, **không** ném xuyên qua iterator |

### 2.7 `DeepSeekProvider` (adapter)

| | |
|---|---|
| **Trách nhiệm** | dịch `ProviderRequest` ↔ payload DeepSeek; dịch ngược stream |
| **State sở hữu** | cấu hình endpoint, khoá API (**không** log) |
| **Input/Output** | như `Provider` |
| **Phụ thuộc** | HTTP client |
| **Vòng đời** | SESSION-LIFETIME |
| **Ranh giới lỗi** | ánh xạ mã lỗi HTTP → `ProviderErrorKind` chuẩn hoá |

⚠️ **Đây là thành phần DUY NHẤT được biết kiểu DeepSeek.**

### 2.8 `ToolRegistry`

| | |
|---|---|
| **Trách nhiệm** | đăng ký & tra cứu tool |
| **State sở hữu** | map `name → ToolDescriptor` + factory |
| **Input** | `register(descriptor)`, `registerLazy(name, factory)` |
| **Output** | `get(name)`, `enabled(context)` |
| **Phụ thuộc** | **không** |
| **Vòng đời** | SESSION-LIFETIME |
| **Ranh giới lỗi** | factory lỗi ⇒ tool bị **ẩn**, không làm sập registry |

### 2.9 `ToolRuntime`

| | |
|---|---|
| **Trách nhiệm** | thực thi tool_use; quản lý song song; sinh tool_result |
| **State sở hữu** | state thực thi tạm thời (REQUEST-LOCAL) |
| **Input** | `ToolUse` + `ToolContext` |
| **Output** | `ToolResult` |
| **Phụ thuộc** | `ToolRegistry`, `PermissionEngine`, `EventBus` |
| **Vòng đời** | REQUEST-LOCAL |
| **Ranh giới lỗi** | tool lỗi ⇒ `ToolResult` với `isError`, **không** ném |

⭐ **Bất biến (G2):** thứ tự thực thi tất định. Tool `isConcurrencySafe` có thể chạy song song,
nhưng **kết quả luôn được ghép theo thứ tự `tool_use` gốc**.

### 2.10 `PermissionEngine`

| | |
|---|---|
| **Trách nhiệm** | quyết định allow/ask/deny |
| **State sở hữu** | `PermissionState` (rule đã nhớ, chế độ hiện tại) |
| **Input** | `(tool, input, context)` |
| **Output** | `PermissionDecision` |
| **Phụ thuộc** | **không** |
| **Vòng đời** | SESSION-LIFETIME (state) / REQUEST-LOCAL (quyết định) |
| **Ranh giới lỗi** | lỗi đánh giá ⇒ **DENY** (fail-closed) |

### 2.11 `CompactionEngine`

| | |
|---|---|
| **Trách nhiệm** | phát hiện cần compact; sinh summary; thay context model-visible |
| **State sở hữu** | `CompactionState` (hysteresis) |
| **Input** | `Transcript`, `ProviderCapabilities`, `SessionState` |
| **Output** | `CompactResult` |
| **Phụ thuộc** | `Provider` (để gọi model tóm tắt), `Transcript` |
| **Vòng đời** | SESSION-LIFETIME |
| **Ranh giới lỗi** | compact lỗi ⇒ **giữ nguyên context cũ**, tăng bộ đếm lỗi; không làm hỏng phiên |

### 2.12 `Storage`

| | |
|---|---|
| **Trách nhiệm** | đọc/ghi bền vững |
| **State sở hữu** | thư mục phiên trên đĩa |
| **Input/Output** | `save(sessionId, data)`, `load(sessionId)` |
| **Phụ thuộc** | hệ thống file |
| **Vòng đời** | tiến trình |
| **Ranh giới lỗi** | ghi nguyên tử (temp + rename); lỗi ⇒ ném lên `SessionManager` |

### 2.13 `EventBus`

| | |
|---|---|
| **Trách nhiệm** | phát/đăng ký event |
| **State sở hữu** | danh sách subscriber |
| **Input** | `emit(event)` |
| **Output** | `subscribe(handler)` |
| **Phụ thuộc** | **không** |
| **Vòng đời** | tiến trình |
| **Ranh giới lỗi** | handler lỗi ⇒ **cô lập**, không chặn producer |

---

## 3. Ma trận phụ thuộc

| ↓ phụ thuộc → | SM | TR | CA | AL | PV | TRG | TRT | PE | CE | ST | EB |
|---|---|---|---|---|---|---|---|---|---|---|---|
| **Harness** | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| **SessionManager** | — | ✓ | | ✓ | ✓ | | | | | ✓ | ✓ |
| **Transcript** | | — | | | | | | | | ✓ | |
| **ContextAssembler** | | ✓ | — | | | ✓ | | | ✓ | | |
| **AgentLoop** | | | ✓ | — | ✓ | | ✓ | | ✓ | | ✓ |
| **Provider** | | | | | — | | | | | | |
| **ToolRegistry** | | | | | | — | | | | | |
| **ToolRuntime** | | | | | | ✓ | — | ✓ | | | ✓ |
| **PermissionEngine** | | | | | | | | — | | | |
| **CompactionEngine** | | ✓ | | | ✓ | | | | — | | ✓ |
| **Storage** | | | | | | | | | | — | |

⭐⭐ **Không có chu trình.** `Provider`, `ToolRegistry`, `PermissionEngine`, `EventBus` là **lá**
(không phụ thuộc gì) — đây là lý do chúng dễ test nhất.

---

## 4. Bất biến toàn cục

| # | bất biến | kiểm chứng bằng |
|---|---|---|
| I1 | Chỉ `DeepSeekProvider` biết kiểu DeepSeek | grep import trong CI |
| I2 | Chỉ `SessionManager` ghi `Transcript` | kiểm tra quyền truy cập |
| I3 | `AgentLoop` không gọi UI trực tiếp | chỉ `emit` |
| I4 | Mọi quyết định quyền đều qua `PermissionEngine` | test: tool nguy hiểm không thể chạy thiếu quyết định |
| I5 | `ContextAssembler` là hàm thuần | cùng input ⇒ cùng output |
| I6 | Ghi đĩa là nguyên tử | test crash giữa chừng |
| I7 | Không log khoá API | test quét log |
