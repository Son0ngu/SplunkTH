# GOALS — Mục tiêu harness

**Sản phẩm:** harness coding-agent chạy cục bộ, tối ưu cho **DeepSeek 4.1 Flash**.

**Môi trường chính:**
Linux · VS Code terminal (ban đầu) · công việc lập trình hướng repository · C/C++ ·
dự án Windows kernel/driver · dự án Linux kernel/eBPF · quy trình reverse-engineering

---

## 1. Vì sao không sao chép sản phẩm tham chiếu

Sản phẩm tham chiếu được thiết kế cho: một họ model cụ thể, hạ tầng của nhà cung cấp (classifier,
cache betas, safeguards), và một sản phẩm thương mại đa tính năng (teams, FleetView, MCP,
hooks, subagents, remote agents).

Harness này được thiết kế cho: **DeepSeek 4.1 Flash**, chạy **cục bộ**, phục vụ **một người
dùng**, trên **workflow reverse-engineering và kernel/driver**.

⭐ **"Đơn giản hơn" không phải mục tiêu — "đúng cho bối cảnh này" mới là mục tiêu.**

---

## 2. Mục tiêu MVP

| # | mục tiêu | nghĩa cụ thể | đo được bằng |
|---|---|---|---|
| G1 | **Khởi động nhanh** | từ gõ lệnh tới sẵn sàng < 300 ms | đo `time` khi chạy |
| G2 | **Tool runtime tất định** | cùng input ⇒ cùng thứ tự thực thi; không phụ thuộc thời gian/ngẫu nhiên | test lặp 100 lần |
| G3 | **Lắp ghép context minh bạch** | in ra được **chính xác** cái gì được gửi model, từng token | lệnh `/context --dump` |
| G4 | **Kiểm soát token** | dự đoán được chi phí trước khi gửi; có trần cứng cấu hình được | đếm token trước/sau |
| G5 | **Chính sách quyền tường minh** | mọi hành động ghi/nguy hiểm đi qua policy **đọc được** | log quyết định + lý do |
| G6 | **Phiên resume được** | đóng terminal, mở lại, tiếp tục đúng chỗ | test khôi phục |
| G7 | **State hội thoại compact được** | chạy dài không tràn context | test nhiều lượt |
| G8 | **Lõi độc lập provider** | đổi provider không sửa AgentLoop | test adapter giả |
| G9 | **DeepSeek trước tiên** | adapter DeepSeek hoàn chỉnh trước mọi provider khác | chạy thật |

### 2.1 Ưu tiên khi xung đột

```
G3 (minh bạch) > G4 (token) > G5 (quyền) > G1 (tốc độ) > G7 (compact) > G6 (resume) > G8 (độc lập) > G2 (tất định)
```

⭐ **Minh bạch thắng tốc độ.** Một harness chậm mà giải thích được mình làm gì tốt hơn một
harness nhanh mà không.

⭐ **Độc lập provider xếp thấp** vì DeepSeek là mục tiêu thật. Trừu tượng hoá chỉ để phục vụ
DeepSeek sạch sẽ — không phải để chứng minh tính tổng quát.

---

## 3. Non-goals MVP

| # | không làm | vì sao |
|---|---|---|
| N1 | **tương thích sản phẩm tham chiếu** | không phải mục tiêu sản phẩm |
| N2 | **ngang tính năng sản phẩm tham chiếu** | đó là sản phẩm đa tính năng; harness này không |
| N3 | **FleetView** | điều khiển từ xa — ngoài phạm vi |
| N4 | **teams** | một người dùng |
| N5 | **schedules** | chạy tương tác |
| N6 | **remote agents** | chạy cục bộ |
| N7 | **MCP đầy đủ** | registry **có** hook cho tương lai; MVP chỉ built-in |
| N8 | **hệ sinh thái hook** | không có hook PreCompact/PostToolUse |
| N9 | **GUI/TUI bóng bẩy** | CLI + đầu ra terminal |
| N10 | **auto-mode classifier** | không có phân loại an toàn tự động |

⚠️ Mục **N7** khác biệt tinh tế: `ToolRegistry` **phải** hỗ trợ lazy factory (E7) để sau này
gắn MCP — nhưng **MVP không cài đặt** MCP.

---

## 4. Bối cảnh sử dụng quyết định thiết kế

| bối cảnh | hệ quả thiết kế |
|---|---|
| **C/C++** | file lớn, nhiều `#include`; `Read` phải cắt theo khoảng dòng, không đọc cả file |
| **Windows kernel/driver** | build chậm; phải có `Bash` với timeout dài; output lớn cần cắt |
| **Linux kernel/eBPF** | cần `Grep` nhanh trên cây nguồn lớn; cần đọc log kernel |
| **reverse-engineering** | cần đọc nhị phân từng phần; cần ghi lại phát hiện có provenance |
| **VS Code terminal** | đầu ra phải sạch, không ký tự điều khiển lạ; phải resize được |
| **repository-oriented** | `workingDirectory` là khái niệm hạng nhất (E11) |

⭐⭐ **Reverse-engineering là workflow chính, không phải phụ.** Nghĩa là:
- Cần `Read` với **khoảng byte/dòng** chính xác, không chỉ đọc file.
- Cần `Grep` với **offset** trong output.
- Cần **ghi lại phát hiện** kèm bằng chứng — đây là lý do G3 (minh bạch context) đứng đầu.
- Cần giữ **vết lập luận** qua phiên dài ⇒ G6 + G7.

---

## 5. Ràng buộc kỹ thuật

| # | ràng buộc | nguồn |
|---|---|---|
| C1 | DeepSeek API dùng giao thức **tương thích OpenAI** | chọn provider |
| C2 | DeepSeek 4.1 Flash có cửa sổ context **hữu hạn** — cần compaction | G7 |
| C3 | Có **prompt cache** nhưng cơ chế khác nhà cung cấp | không dùng cache hint đặc thù |
| C4 | Chạy **cục bộ**, một tiến trình, không server | N6 |
| C5 | Thao tác file phải **an toàn** — không phá dữ liệu người dùng | G5 |
| C6 | Không phụ thuộc dịch vụ ngoài cho test lõi | E16 |

---

## 6. Tiêu chí thành công

| # | tiêu chí | ngưỡng |
|---|---|---|
| S1 | Hoàn thành một task sửa lỗi C++ nhiều file | không can thiệp thủ công |
| S2 | Chạy 50 lượt liên tiếp không tràn context | compaction hoạt động |
| S3 | Đóng/mở lại terminal giữa chừng | tiếp tục đúng |
| S4 | Từ chối ghi file ngoài `workingDirectory` | policy chặn |
| S5 | In ra được payload chính xác trước khi gửi | `/context --dump` khớp byte |
| S6 | Test lõi chạy không cần mạng | 100 % pass ngoại tuyến |

---

## 7. Câu hỏi mở

| # | câu hỏi | chặn gì |
|---|---|---|
| O1 | Ngôn ngữ cài đặt | E13 |
| O2 | Prompt hệ thống cho DeepSeek | E10 — **prompt riêng, prompt của tham chiếu là DEFERRED** |
| O3 | Cửa sổ context chính xác của DeepSeek 4.1 Flash | E10 — ngưỡng compaction |
| O4 | Cơ chế prompt cache của DeepSeek | ảnh hưởng thứ tự lắp ghép (E9) |
| O5 | Định dạng tool-call của DeepSeek | E6, E7 |
