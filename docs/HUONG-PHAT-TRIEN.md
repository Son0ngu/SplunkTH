# Hướng phát triển: từ Threat Hunting tới nền tảng SOC AI có chủ quyền dữ liệu

| | |
|---|---|
| Loại tài liệu | Hoạch định chiến lược, nghiên cứu cách làm, kiến trúc và lộ trình |
| Trạng thái | Đề xuất, chưa triển khai |
| Ngày lập | 11/11/2026 |
| Liên quan | [ROADMAP.md](ROADMAP.md) (việc gần), [DESIGN.md](DESIGN.md) (kiến trúc hiện tại), [USAGE.md](USAGE.md) |

Phần pháp lý trong tài liệu là tóm tắt để định hướng thiết kế, không phải tư vấn
pháp luật. Cần bộ phận pháp chế xác nhận trước khi áp dụng.

## Mục lục

1. [Tóm tắt](#1-tóm-tắt)
2. [Điểm xuất phát](#2-điểm-xuất-phát)
3. [Tầm nhìn và nguyên tắc](#3-tầm-nhìn-và-nguyên-tắc)
4. [Năm bài toán: nghiên cứu và lời giải](#4-năm-bài-toán-nghiên-cứu-và-lời-giải)
5. [Kiến trúc chi tiết](#5-kiến-trúc-chi-tiết)
6. [Use case](#6-use-case)
7. [Luồng xử lý](#7-luồng-xử-lý)
8. [Class diagram](#8-class-diagram)
9. [Sequence diagram](#9-sequence-diagram)
10. [Lộ trình](#10-lộ-trình)
11. [Đo lường](#11-đo-lường)
12. [Rủi ro](#12-rủi-ro)
13. [Việc cần bạn quyết định](#13-việc-cần-bạn-quyết-định)
14. [Nguồn tham khảo](#14-nguồn-tham-khảo)

---

## 1. Tóm tắt

**Luận điểm.** SplunkTH đã có phần khó làm nhất: một *động cơ điều tra có giới
hạn*. Model chỉ chọn hành động trong một tập đóng; code kiểm tra, giới hạn ngân
sách, tự dựng truy vấn và thực thi; con người duyệt những bước có hệ quả. Threat
hunting chỉ là một cách kích hoạt động cơ đó.

Hướng đi là **giữ một động cơ, thêm nguồn kích hoạt và thêm nền móng**:

- Hai nguồn kích hoạt mới: *alert* (giám sát Tier 1 và Tier 2) và *tin tình báo*
  (CVE, rò rỉ dữ liệu, kỹ thuật tấn công mới).
- Ba nền móng dùng chung: *model plane nội bộ*, *access plane* (phân quyền) và
  *asset và knowledge plane* (kho tài sản, kho tình báo, trí nhớ case).

Sản phẩm trở thành **lớp suy luận nằm giữa SIEM và SOAR**, chạy trọn trong hạ
tầng của tổ chức. SIEM phát hiện, SplunkTH điều tra và đề xuất, SOAR thực thi,
con người quyết định.

**Năm bài toán bạn nêu và hướng giải:**

| Bài toán | Hướng giải | Mục |
|---|---|---|
| Luật không cho đưa dữ liệu ra nước ngoài, AI nội bộ chưa đủ thông minh | Mặc định không dữ liệu nào của tổ chức rời hạ tầng. Không đi tìm model nội bộ giỏi như cloud, mà thu hẹp việc của model: tập hành động đóng, ép schema, code làm phần tính toán, model chỉ thấy mã bí danh thay cho định danh thật. Chọn model bằng bộ đo riêng của dự án. | [4.1](#41-pháp-lý-và-ai-nội-bộ) |
| Quá nhiều case giám sát, tấn công mới liên tục, playbook kém SOAR | Không viết playbook cho từng case. Mỗi alert là một giả thuyết; agent trả lời tám câu hỏi điều tra phổ quát về thực thể. SOAR vẫn là nơi thực thi. Mức tự động của từng lớp alert được nâng bằng số liệu đồng thuận với analyst. | [4.2](#42-giám-sát-soc-tier-1-và-tier-2) |
| CVE và rò rỉ dữ liệu ra liên tục, chưa biết crawl thế nào | Kéo toàn bộ nguồn có cấu trúc (nhỏ và rẻ), khớp tất định với kho tài sản trước, chỉ đưa phần khớp cho model đọc. Kết quả là exposure finding theo từng tài sản, kèm một hunt kiểm tra đã bị khai thác chưa. | [4.3](#43-threat-intelligence-và-kiểm-tra-phơi-nhiễm) |
| Phân quyền credential, dữ liệu, truy cập | Một policy engine cho cả người và agent. Agent không bao giờ có quyền hơn người khởi chạy nó. Credential nằm ở broker, model không thấy. Nhãn phân loại dữ liệu quyết định ai, model nào, kênh nào được thấy gì. | [4.4](#44-phân-quyền-truy-cập-dữ-liệu-credential) |
| Bot Telegram để ra lệnh | Làm một cổng ChatOps trung lập kênh; Telegram là một adapter. Kênh chat chỉ mang lệnh và siêu dữ liệu mức thấp. Telegram đặt máy chủ ở nước ngoài và từng bị yêu cầu chặn tại Việt Nam năm 2025, nên cần thêm adapter Zalo Bot hoặc Mattermost tự host. | [4.5](#45-chatops-và-bot-telegram) |

**Thứ tự làm đề xuất:** củng cố nền (P0) → model nội bộ và phân quyền bản đầu
(P1, P2, song song) → Intel và kiểm tra phơi nhiễm (P3) → giám sát Tier 1 (P4) →
Tier 2 và ứng phó (P5). ChatOps bản đầu chen ngay sau P2. Intel đi trước giám
sát vì nó dùng dữ liệu công khai, ít phụ thuộc chất lượng model nội bộ, và tạo
ra kho tài sản mà triage cần làm ngữ cảnh. Chi tiết ở [mục 10](#10-lộ-trình).

**Giả định của tài liệu:** Splunk là SIEM chính; tổ chức đặt tại Việt Nam; đội
phát triển 1 đến 2 người có AI hỗ trợ; có thể đầu tư ít nhất một máy chủ GPU
hoặc thuê GPU trong nước. Sai giả định nào thì xem [mục 13](#13-việc-cần-bạn-quyết-định).

---

## 2. Điểm xuất phát

### 2.1 Thứ đã có và dùng lại được

| Đã có | Nằm ở | Dùng lại cho |
|---|---|---|
| Vòng điều tra có giới hạn: 7 action đóng, validator, budget, query guard | `src/threat-hunting/autonomy/`, `planning/` | Triage alert, hunt kiểm tra khai thác CVE |
| Xếp hạng theo phân bố, drill-down, quét lùi thời gian | `analysis/result-reducer.ts`, `autonomy/hunt-controller.ts` | Câu hỏi "hiếm so với nhóm" trong triage |
| Run bền vững, hàng đợi duyệt, event trace | `src/threat-hunting/runtime/` | Case, mọi loại phê duyệt, ChatOps |
| Permission engine (`allow` / `ask` / `deny`, 6 profile) | `src/permissions/` | Mở rộng thành phân quyền theo vai trò |
| Provider tương thích OpenAI, base URL cấu hình được | `src/providers/deepseek.ts` | Trỏ vào model nội bộ |
| Knowledge pack theo từng estate | `src/threat-hunting/knowledge/` | Asset và knowledge plane |
| Pipeline detection: IR, validator, backtest, review | `src/threat-hunting/detection/` | Detection sinh từ tình báo, tinh chỉnh rule ồn |
| Hunting program và gap register | `src/threat-hunting/program/` | Bản đồ độ phủ theo ATT&CK |
| Baseline profiler | `src/threat-hunting/baseline/` | Hunt định kỳ không cần rule |
| Console web và REST API | `frontend/`, `src/cli/frontend-server.ts` | Thêm màn hình mới |
| MCP có `list_saved_searches` | Máy chủ Splunk MCP | Nạp danh mục rule hiện có |
| Thống kê trên toàn quần thể ngay trong câu query (cỡ, trung vị, tổng), sổ điều tra không cắt và điều tra tiếp theo lệnh (đợt TH8) | `planning/spl-optimizer.ts`, `autonomy/hunt-ledger.ts`, `runtime/entity-investigator.ts` | Triage: xem các thực thể xếp sau, hỏi sâu một thực thể bằng aggregate |
| Luật whitelist do analyst viết, hợp nhất với known benign: có nhãn thì vẫn hiện và xếp hạng, không bị đào sâu tự động (TH8) | `analysis/whitelist.ts`, `runtime/whitelist-store.ts` | Giảm việc cho Tier 1 mà không che dữ liệu |
| Bài học từ finding analyst xác nhận: giữ hình dạng phép đo, không giữ giá trị (TH8) | `analysis/hunt-lessons.ts` | Tự học cho triage và hunt định kỳ |

### 2.2 Điểm yếu phải xử lý trước khi mở rộng

| Điểm yếu | Hệ quả | Xử lý ở |
|---|---|---|
| Planner state gửi giá trị thực thể thật (IP, host) tới nhà cung cấp model | Dùng API nước ngoài với dữ liệu thật là đưa dữ liệu ra ngoài | P0: mã bí danh |
| Một người dùng, chỉ loopback, một token trang | Chưa dùng được cho một đội SOC | P2 |
| Lưu bằng file JSON trong `.splunkth/` | Không truy vấn, không đồng thời | P0: PostgreSQL |
| Verdict còn dựa vào danh sách marker theo concept | Hành vi lạ kết thúc `inconclusive` | P0 |
| Chưa có một run trọn vẹn do model lái (nhà cung cấp lỗi mạng khi thử) | Chưa đo được chất lượng planner | P0, P1 |
| Aggregate chỉ biết đếm | Không hỏi được "lần đầu thấy", "bao nhiêu thực thể khác nhau" | P0 |

---

## 3. Tầm nhìn và nguyên tắc

### 3.1 Một động cơ, nhiều nguồn kích hoạt

```mermaid
flowchart LR
  subgraph TRG["Nguồn kích hoạt"]
    T1["Threat brief<br/>(hunt, đã có)"]
    T2["Alert từ SIEM<br/>(Tier 1 và Tier 2)"]
    T3["Tin tình báo<br/>(CVE, rò rỉ, kỹ thuật mới)"]
    T4["Lịch định kỳ<br/>(baseline, kiểm tra lại)"]
  end
  ENG["Động cơ điều tra có giới hạn<br/>giả thuyết → câu hỏi → bằng chứng → kết luận"]
  subgraph OUT["Kết quả"]
    O1["Case và disposition"]
    O2["Exposure finding"]
    O3["Đề xuất detection"]
    O4["Đề xuất hành động ứng phó"]
  end
  HUM{{"Con người duyệt"}}
  ACT["SOAR, ticket, triển khai rule"]
  subgraph FND["Nền móng dùng chung"]
    F1["Model plane nội bộ"]
    F2["Access plane"]
    F3["Asset và knowledge plane"]
  end
  T1 --> ENG
  T2 --> ENG
  T3 --> ENG
  T4 --> ENG
  ENG --> O1
  ENG --> O2
  ENG --> O3
  ENG --> O4
  O1 --> HUM
  O2 --> HUM
  O3 --> HUM
  O4 --> HUM
  HUM --> ACT
  FND -.-> ENG
```

Vị trí trong hệ sinh thái SOC:

| Lớp | Việc | Ai làm |
|---|---|---|
| Phát hiện | Khớp mẫu đã biết trên khối lượng lớn | SIEM (Splunk) |
| **Suy luận** | **Điều tra, đánh giá, chọn việc cần làm** | **SplunkTH** |
| Thực thi | Chạy hành động tất định, có tích hợp sẵn | SOAR |
| Quyết định | Duyệt những gì có hệ quả | Con người |

### 3.2 Tám nguyên tắc

1. **Chủ quyền mặc định.** Không dữ liệu nào của tổ chức rời hạ tầng. Dữ liệu
   công khai đi vào; chỉ siêu dữ liệu điều khiển mức thấp đi ra.
2. **Model đề xuất, code quyết định.** Tập hành động đóng, validator, budget và
   guard đứng giữa model và mọi hệ thống.
3. **Câu hỏi phổ quát thay cho playbook.** Hỏi về thực thể và phân bố, không
   viết luật riêng cho từng dataset, sourcetype hay loại alert.
4. **Không có bằng chứng thì không có kết luận.** Mọi verdict dẫn chứng. Không
   biết khác với không có.
5. **Tự động hóa theo mức, lên mức bằng số liệu.** Mỗi lớp alert có mức tự động
   riêng, quyết định bởi tỉ lệ đồng thuận đo được với analyst.
6. **Con người duyệt hệ quả.** Hành động ứng phó, bằng chứng thô, detection mới
   đều qua người.
7. **Một policy engine cho người và agent.** Agent không bao giờ vượt quyền
   người khởi chạy nó.
8. **Bổ sung cho SIEM và SOAR, không thay thế.**

---

## 4. Năm bài toán: nghiên cứu và lời giải

### 4.1 Pháp lý và AI nội bộ

#### 4.1.1 Bối cảnh pháp lý (tra cứu tháng 11/2026)

| Văn bản | Hiệu lực | Điểm liên quan tới SOC dùng AI |
|---|---|---|
| Luật An ninh mạng 2025 (116/2025/QH15) | 01/07/2026 | Hợp nhất các quy định hiện hành. Doanh nghiệp phải lưu trữ dữ liệu người dùng tại Việt Nam; hệ thống thông tin phân theo 5 cấp độ; Bộ Công an chủ trì; có điều kiện kinh doanh sản phẩm, dịch vụ an ninh mạng. |
| Luật Bảo vệ dữ liệu cá nhân (91/2025/QH15), Nghị định 356/2025/NĐ-CP | 01/01/2026 | Chuyển dữ liệu cá nhân xuyên biên giới phải lập hồ sơ đánh giá tác động. Mức phạt tối đa với tổ chức vi phạm quy định này là 5% doanh thu năm trước liền kề. |
| Luật Dữ liệu (60/2024/QH15), Nghị định 165/2025/NĐ-CP | 01/07/2025 | Dữ liệu cốt lõi và dữ liệu quan trọng phải được đánh giá tác động trước khi chuyển ra nước ngoài; hồ sơ dữ liệu cốt lõi gửi Bộ Công an hoặc Bộ Quốc phòng. |
| Dự thảo Luật An ninh dữ liệu | Chưa ban hành | Khung pháp lý còn tiếp tục thay đổi. |

Vì sao SOC nằm trong phạm vi: log bảo mật chứa địa chỉ IP, tên tài khoản, email,
lịch sử truy cập. Đó là dữ liệu cá nhân, và với hệ thống quan trọng còn có thể
thuộc nhóm dữ liệu quan trọng. Gửi các giá trị đó trong prompt tới API model đặt
ở nước ngoài là chuyển dữ liệu xuyên biên giới.

**Kết luận thiết kế:** không thiết kế bám theo một điều khoản, vì điều khoản còn
đổi. Thiết kế theo *chủ quyền mặc định*, với ba chế độ vận hành:

| Chế độ | Dữ liệu của tổ chức | Dữ liệu công khai (CVE, báo cáo) | Dùng khi |
|---|---|---|---|
| Kín | Chỉ model nội bộ | Chỉ model nội bộ; feed nạp một chiều | Hệ thống cấp độ cao, mạng cách ly |
| Chủ quyền mặc định | Chỉ model nội bộ | Được dùng model ngoài | Mặc định cho doanh nghiệp |
| Lab | Được dùng model ngoài | Được dùng model ngoài | Chỉ với dataset công khai như BOTSv1 |

Dự án hiện đang ở chế độ Lab. Dữ liệu công khai được phép dùng model ngoài vì mô
tả CVE và báo cáo kỹ thuật không chứa dữ liệu của tổ chức. Để câu hỏi gửi đi
không tiết lộ tổ chức dùng sản phẩm gì, hệ thống làm giàu mọi CVE vượt ngưỡng
tín hiệu chứ không riêng CVE khớp với mình; việc khớp luôn làm tại chỗ.

Ngoại lệ có chủ ý: lab kit (`SPLUNKTH_POC_LOOKUP=on`, mặc định tắt) tra NVD,
GitHub advisory, bản ghi CVE và tối đa ba patch cho đúng một CVE analyst chọn.
Chỉ mã CVE và `owner/repo/commit` công khai rời hệ thống, nhưng mỗi lần tra vẫn
cho các dịch vụ đó biết tổ chức đang quan tâm CVE nào. Khi P3-01/P3-03 có code,
phần tra cứu này đọc từ kho intel thay vì gọi trực tiếp. Văn bản analyst dán
vào được che (địa chỉ, host, email, tài khoản) trước khi tới model đọc PoC;
bản ghi công khai và patch tra về thì gửi nguyên văn, vì chúng không chứa dữ
liệu của tổ chức và việc che làm hỏng code trong patch.

Hai điểm cần hỏi pháp chế:

- Nền tảng này tự nó là một hệ thống thông tin, cần được xác định cấp độ và bảo
  vệ tương ứng.
- Nếu định thương mại hóa hoặc cung cấp dịch vụ giám sát cho bên khác, Luật 2025
  có điều kiện kinh doanh sản phẩm, dịch vụ an ninh mạng.

#### 4.1.2 Làm cho AI nội bộ đủ dùng

Vấn đề "model nội bộ chưa đủ thông minh" không giải bằng cách chờ model tốt hơn.
Nó giải bằng cách **giảm lượng thông minh mà hệ thống cần ở model**. Kiến trúc
hiện tại đã đi đúng hướng này; dưới đây là mười đòn bẩy, theo thứ tự nên làm.

| # | Đòn bẩy | Cách làm trong dự án | Khi nào |
|---|---|---|---|
| 1 | Thu hẹp việc của model | Tập hành động đóng, validator, budget | Đã có |
| 2 | Code tính, model chọn | Xếp hạng, tỉ lệ so với trung vị, khớp phiên bản đều do code làm | Đã có một phần |
| 3 | Ép schema khi sinh | Thêm `responseSchema` vào request của provider; sinh JSON Schema từ bảng `ALLOWED_FIELDS` trong `decode.ts`; máy chủ suy luận nội bộ ép đầu ra theo schema | P0 |
| 4 | Mã bí danh thay định danh | Planner thấy `ent-17` kèm thuộc tính suy ra (loại, trong hay ngoài mạng, lần đầu thấy) thay vì IP hay hostname; code điền lại giá trị thật khi hiển thị cho người có quyền | P0 |
| 5 | Truy hồi tri thức nội bộ | ATT&CK, Sigma, runbook, hunt và disposition cũ; embedding chạy nội bộ. Vài chục nghìn đoạn thì nạp vector vào bộ nhớ một lần rồi quét tuyến tính là đủ; khi vượt quá thì bật extension `pgvector` của PostgreSQL, chưa cần vector DB riêng | P1 |
| 6 | Phân vai model | Model nhỏ cho phân loại và trích xuất, model lớn hơn cho lập kế hoạch, một model embedding; router chọn theo nhãn dữ liệu và loại việc | P1 |
| 7 | Bộ đo riêng | Kịch bản có đáp án trên dataset công khai; đo tỉ lệ action hợp lệ, số lượt tới kết luận, tỉ lệ verdict đúng, thời gian | P0 rồi P1 |
| 8 | Chưng cất từ dữ liệu công khai | Model "thầy" mạnh chạy trên dataset công khai sinh ra các quỹ đạo đã qua validator và khớp đáp án; dùng để tinh chỉnh model "trò" nhỏ | P6 |
| 9 | Phản hồi của analyst | Disposition lưu vào case memory và được truy hồi làm ví dụ, không cần huấn luyện lại | P4 |
| 10 | Bí thì hỏi người | Model nội bộ thất bại quá số lượt thì chuyển cho người, không chuyển ra cloud | Đã có (ngưỡng lỗi) |

Ghi chú cho từng đòn bẩy quan trọng:

- **Đòn bẩy 3** loại bỏ đúng lớp lỗi đã gặp khi chạy thật: model trả JSON bọc
  trong văn xuôi hoặc tự đặt tên trường. Decoder vẫn giữ nghiêm như hiện nay. Một
  nghiên cứu năm 2026 ("Constraint Tax") cho thấy ràng buộc đầu ra có thể làm
  giảm chất lượng gọi công cụ ở một số model mở, nên phải đo trên đúng model và
  cấu hình sẽ dùng (đòn bẩy 7).
- **Đòn bẩy 4** có ba lợi ích cùng lúc: giảm dữ liệu nhạy cảm trong prompt, chặn
  prompt injection qua giá trị trong log, và cho phép giữ trần nhãn dữ liệu của
  mọi model ở mức C2 (xem [5.3](#53-nhãn-phân-loại-dữ-liệu-và-định-tuyến)).
- **Đòn bẩy 8** không đụng tới dữ liệu của tổ chức: thầy chỉ thấy dataset công
  khai (BOTS, Splunk attack_data, OTRF Security Datasets; cần kiểm tra giấy phép
  từng bộ). Cần đọc điều khoản của nhà cung cấp model thầy về việc dùng đầu ra để
  huấn luyện; an toàn nhất là thầy cũng là model mở chạy trên GPU trong nước.

#### 4.1.3 Chạy model ở đâu

| Lựa chọn | Phù hợp khi | Lưu ý |
|---|---|---|
| Một máy chủ GPU tại chỗ (24 đến 48 GB VRAM) | Khối lượng nhỏ, model cỡ 14 đến 32 tỉ tham số đã lượng tử hóa | Đủ cho planner và triage khối lượng thấp |
| Hai GPU 48 GB hoặc một GPU 80 GB | Model lớn hơn, nhiều analyst cùng lúc | Dùng vLLM để phục vụ đồng thời |
| Thuê GPU đặt tại Việt Nam | Cần model lớn mà chưa mua phần cứng | FPT AI Factory và Viettel Cloud AI-Native có GPU H100, H200. FPT có cả vùng Việt Nam và Nhật, phải chọn đúng vùng. Vẫn là bên thứ ba, cần hợp đồng xử lý dữ liệu |

Về phần mềm phục vụ: vLLM, llama.cpp và Ollama đều cung cấp API tương thích
OpenAI. Provider hiện tại gọi `<base URL>/chat/completions`, nên về nguyên tắc
chỉ cần đặt `DEEPSEEK_BASE_URL` trỏ vào máy chủ nội bộ là chạy (chưa thử). Ở P0
nên đổi tên provider thành `openai-compatible` cho đúng bản chất.

Về chọn model: các họ model mở đang được nhắc tới cho việc gọi công cụ tại thời
điểm viết gồm Qwen 3.x, GLM-5.x, Kimi K2.x, Mistral và Devstral, Gemma, Llama;
có thêm model chuyên bảo mật như Foundation-sec cho việc trích xuất tình báo.
Xếp hạng trên mạng thay đổi theo quý và phần lớn nguồn là trang tổng hợp, nên
tài liệu này không khuyến nghị một tên cụ thể. Quy tắc: **model nào thắng trên
bộ đo của dự án, chạy trên phần cứng thật của bạn, thì dùng model đó.**

### 4.2 Giám sát SOC Tier 1 và Tier 2

#### 4.2.1 Vì sao không cạnh tranh với SOAR

Bạn đúng: nếu AI chỉ chạy playbook thì nó kém SOAR. Nhưng playbook và điều tra
là hai việc khác nhau.

| | Rule của SIEM | Playbook của SOAR | Agent điều tra |
|---|---|---|---|
| Mạnh ở | Mẫu đã biết, khối lượng lớn | Thực thi tất định, nhanh, kiểm toán được | Câu hỏi mở, ngữ cảnh mới, tóm tắt |
| Yếu ở | Mù với cái chưa biết, ồn | Giòn, phải viết cho từng case, không biết phán đoán | Chậm hơn, có xác suất, cần rào chắn |
| Vai trò | Phát hiện | Thực thi | Điều tra và chọn việc cần làm |

Khoảng trống giữa SIEM và SOAR là nơi analyst tốn thời gian nhất: *alert này có
thật không, còn gì xảy ra nữa, phạm vi tới đâu, nên làm gì*. Đó là việc của
agent. Khi cần hành động, agent **chọn và điền tham số** cho một playbook có sẵn
trong SOAR; nó không tự thực thi.

#### 4.2.2 Alert là một giả thuyết

Mỗi alert được chuyển thành một giả thuyết ("alert này phản ánh hành vi X độc
hại trên thực thể Y") và đưa vào đúng vòng điều tra đang dùng cho hunt, với ngân
sách nhỏ hơn. Vì các bước điều tra là *câu hỏi phổ quát* chứ không phải kịch bản
theo loại alert, loại alert mới không đòi viết gì thêm.

**Tám câu hỏi điều tra phổ quát:**

| # | Câu hỏi | Trả lời bằng | Tín hiệu thu được |
|---|---|---|---|
| 1 | Thực thể này là gì? | Tra asset graph, danh tính, exposure finding (không cần search) | Mức quan trọng, có lộ Internet không, lỗ hổng đang mở |
| 2 | Quanh thời điểm alert nó làm gì? | Đếm sự kiện theo khung thời gian và theo loại | Chuỗi hành vi trước và sau |
| 3 | Việc này có mới với chính nó không? | Lần đầu thấy của giá trị theo thực thể trong N ngày | Hiếm so với chính nó |
| 4 | Nhóm tương đương có làm vậy không? | Đếm số thực thể khác nhau mang cùng giá trị | Độ phổ biến; phổ biến thường là phần mềm hợp lệ |
| 5 | Còn ai khác dính? | Tìm cùng chỉ dấu trên thực thể khác | Phạm vi lan |
| 6 | Trước và sau đó là gì? | Alert và hành vi khác của thực thể, xếp theo chiến thuật ATT&CK | Tiến triển của chuỗi tấn công |
| 7 | Tình báo nói gì? | Khớp chỉ dấu với intel store tại chỗ | Trùng IOC, hạ tầng đã biết |
| 8 | Trước đây ta đã kết luận gì? | Tra case memory theo fingerprint | Lành tính đã biết, tái diễn |

Phần cần thêm vào giao thức hiện tại rất nhỏ: bốn dạng truy vấn đóng (đếm phân
biệt, lần đầu thấy, đếm theo khung thời gian, tỉ lệ) và ba action
(`ENRICH_ENTITY`, `PROPOSE_RESPONSE`, `DISPOSE_CASE`). Mọi dạng truy vấn vẫn qua
query guard như hiện nay.

#### 4.2.3 Điều tra thực thể, không điều tra từng alert

Trước khi model thấy gì, code đã làm ba việc tất định:

1. **Chuẩn hóa:** alert → thực thể có kiểu (host, user, IP, tiến trình, URL,
   hash, email). Với rule có schema lạ, model nội bộ đề xuất ánh xạ trường một
   lần, người xác nhận, lưu lại dùng mãi. Học schema một lần cho mỗi rule, không
   phải cho mỗi alert.
2. **Gom nhóm:** cùng thực thể chính, gần nhau về thời gian, cùng rule hoặc cùng
   chuỗi chiến thuật → một case. Điểm rủi ro cộng dồn theo thực thể.
3. **Tra trí nhớ:** fingerprint đã có disposition lành tính được duyệt thì đi
   đường tắt.

Agent chỉ điều tra case vượt ngưỡng rủi ro, không điều tra từng alert. Đây là
cách xử lý khối lượng.

#### 4.2.4 Bảng điểm bằng chứng

Kết luận không do model tự nói. Mỗi câu hỏi ở trên cho ra một đặc trưng có số;
một bảng điểm minh bạch cộng chúng lại và cho ra lớp disposition.

| Đặc trưng | Nguồn | Chiều tác động |
|---|---|---|
| Hiếm so với chính nó | Câu hỏi 3 | Tăng nghi ngờ |
| Hiếm so với nhóm | Câu hỏi 4 | Tăng nghi ngờ |
| Phổ biến trên nhiều thực thể | Câu hỏi 4 | Giảm nghi ngờ |
| Khớp tình báo | Câu hỏi 7 | Tăng mạnh |
| Mức quan trọng và độ phơi của tài sản | Câu hỏi 1 | Tăng mức ưu tiên |
| Số chiến thuật khác nhau trong cửa sổ | Câu hỏi 6 | Tăng mạnh |
| Kết quả của biện pháp kiểm soát (đã chặn hay cho qua) | Câu hỏi 2 | Giảm nếu đã chặn |
| Khớp lành tính đã duyệt | Câu hỏi 8 | Giảm mạnh |

Trọng số ban đầu đặt tay. Khi đã có đủ disposition của analyst, hiệu chỉnh bằng
hồi quy logistic: chạy tại chỗ, giải thích được, không cần LLM. Việc của model
chỉ còn là chọn câu hỏi tiếp theo trong ngân sách và viết tóm tắt. Quy tắc hiện
có vẫn giữ: planner không được kết luận trái với bằng chứng.

Các lớp disposition: độc hại, đúng nhưng lành tính (hoạt động hợp lệ), báo động
giả (lỗi logic của rule), không rõ cần leo thang, thiếu telemetry (đi vào gap
register).

#### 4.2.5 Tự động hóa theo mức

| Mức | Agent làm gì | Điều kiện lên mức |
|---|---|---|
| 0. Bóng | Triage song song, analyst không thấy; chỉ ghi số liệu so với quyết định của analyst | Mặc định cho mọi lớp alert mới |
| 1. Trợ lý | Case tới tay analyst đã có điều tra, bằng chứng và đề xuất | Đồng thuận đạt ngưỡng ở mức bóng |
| 2. Đóng tự động có kiểm mẫu | Tự đóng lớp lành tính đã được duyệt; lấy mẫu ngẫu nhiên cho người kiểm | Đồng thuận rất cao, không bỏ sót mức cao, quản lý SOC phê duyệt cho từng lớp |
| Không bao giờ | Tự thực thi hành động ứng phó có hệ quả | Không có |

Ngưỡng đề xuất để bắt đầu: đồng thuận từ 95% trên ít nhất 200 case của lớp mới
được lên mức 2; tụt ngưỡng thì hệ thống tự hạ mức. Đây là điểm xuất phát để hiệu
chỉnh, không phải con số đã được kiểm chứng.

#### 4.2.6 Đối phó với kỹ thuật tấn công mới

| Cơ chế | Cách hoạt động | Dựa trên |
|---|---|---|
| Hành vi thay cho chữ ký | Hunt định kỳ theo phân bố: thực thể lệch nhóm, giá trị lần đầu xuất hiện, cặp tiến trình cha con mới. Lead đi vào hàng đợi Tier 1 ở mức ưu tiên thấp | Baseline profiler và xếp hạng outlier đã có |
| Tình báo thành hunt trong vài giờ | Báo cáo hoặc CVE mới → trích hành vi → threat brief → hunt → nếu có căn cứ thì đề xuất detection → người review | Pipeline hunt và detection đã có |
| Bản đồ độ phủ | Mỗi kỹ thuật ATT&CK có ba cột: có telemetry, có detection, có hunt gần đây. Ô trống đi vào gap register | Gap register đã có |

Cơ chế thứ hai là câu trả lời cho "tấn công mới liên tục xuất hiện": cái mới đi
vào qua kênh tình báo và trở thành hunt, không cần ai viết playbook trước.

#### 4.2.7 Tier 2 và ứng phó

Tier 2 nhận case đã leo thang. Agent làm bốn việc:

1. **Xác định phạm vi:** lặp câu hỏi 5 có ngân sách, dựng đồ thị sự cố (thực thể
   và quan hệ).
2. **Dựng dòng thời gian** và gắn với chiến thuật ATT&CK.
3. **Kiểm giả thuyết** bằng hunt (đã có).
4. **Soạn báo cáo sự cố** để người sửa và ký.

Ứng phó đi qua một **action broker** với danh mục đóng. Mỗi hành động (cô lập
máy, khóa tài khoản, chặn IP hay tên miền, đặt lại mật khẩu, thu hồi phiên) khai
báo: playbook SOAR tương ứng, schema tham số, mức rủi ro, có đảo ngược được
không, vai trò được duyệt. Agent đề xuất; người duyệt (hai người với mức rủi ro
cao); broker gọi SOAR; kết quả ghi vào case. Không có hành động tự do.

#### 4.2.8 Một case mẫu

Rule "nhiều lần đăng nhập thất bại" bắn cho tài khoản U từ địa chỉ A lúc 02:13.

1. Intake gộp với hai alert trước đó của U trong 4 giờ thành một case.
2. Triage run, ngân sách 6 search:
   - Ngữ cảnh: U là nhân viên kế toán, không đặc quyền, có MFA.
   - Dòng thời gian: 30 lần thất bại rồi 1 lần thành công từ A.
   - Hiếm so với chính nó: A chưa từng xuất hiện với U trong 30 ngày.
   - So với nhóm: A đang thử 40 tài khoản khác. Đây là dấu hiệu rải mật khẩu.
   - Tình báo và lịch sử: không khớp.
3. Bảng điểm: hiếm, kiểu rải, có thành công sau thất bại → nghi ngờ cao, leo
   thang. Đề xuất playbook "tài khoản bị chiếm": đặt lại mật khẩu U, thu hồi
   phiên, chặn A.
4. Analyst mở case, thấy tóm tắt, bằng chứng và các truy vấn đã chạy, bấm duyệt.
   SOAR thực thi.

Làm tay, năm lần pivot này ước chừng mất 15 đến 20 phút cho mỗi case.

#### 4.2.9 Ước lượng năng lực

Giả sử mỗi lượt planner nội bộ mất 5 đến 15 giây, một triage dùng tối đa 8 lượt
và 6 search trên cửa sổ hẹp: khoảng 1 đến 2,5 phút mỗi case. Một luồng GPU chạy
tuần tự xử lý cỡ 600 đến 1.400 case mỗi ngày. Sau khi gom alert thành case, một
GPU đủ cho một SOC cỡ vừa. Đây là ước lượng, cần đo ở P1.

### 4.3 Threat Intelligence và kiểm tra phơi nhiễm

#### 4.3.1 Tình hình nguồn dữ liệu lỗ hổng năm 2026

Hai sự kiện quyết định thiết kế:

- **NVD không còn làm giàu mọi CVE.** Tháng 4/2026 NIST chuyển sang mô hình theo
  rủi ro: chỉ làm giàu CVE nằm trong KEV, ảnh hưởng phần mềm dùng trong chính
  phủ liên bang Mỹ, hoặc thuộc nhóm "phần mềm trọng yếu". Phần còn lại gắn nhãn
  "Not Scheduled". NIST cũng thôi chấm điểm CVSS riêng, dùng điểm của CNA.
- **Chương trình CVE từng suýt gián đoạn** tháng 4/2025; hợp đồng gia hạn hết
  vào tháng 3/2026 và tôi không xác minh được trạng thái sau đó. GCVE, một cơ
  chế định danh phân tán, ra mắt công khai tháng 1/2026.

Hệ quả: không dựa vào một nguồn. Khóa chính là mã CVE cùng danh sách alias; dữ
liệu "sản phẩm nào, phiên bản nào" lấy từ chính bản ghi CVE (CNA và ADP), OSV,
GHSA và advisory của hãng. NVD chỉ là nguồn phụ.

#### 4.3.2 Danh mục nguồn

**Lỗ hổng và khai thác:**

| Nguồn | Cho biết | Cách lấy | Tần suất |
|---|---|---|---|
| CVE List (`cvelistV5`) | Bản ghi gốc, trường `affected` của CNA, kèm ADP của CISA (Vulnrichment: SSVC, CWE, CVSS) | Git, bản delta | Mỗi giờ |
| CISA KEV | Lỗ hổng đã bị khai thác thực tế | JSON | Mỗi giờ |
| EPSS (FIRST) | Xác suất bị khai thác trong 30 ngày tới | CSV hoặc API | Mỗi ngày |
| OSV.dev | Gói mã nguồn mở, khoảng phiên bản chính xác theo hệ sinh thái | Dump theo hệ sinh thái, API batch | Mỗi ngày |
| GitHub Advisory Database | Advisory đã rà soát cho gói mã nguồn mở | Repo hoặc GraphQL | Mỗi ngày |
| Advisory của hãng dạng CSAF và VEX (Microsoft, Red Hat, Cisco) | Sản phẩm thương mại; trạng thái "không bị ảnh hưởng" | Theo provider metadata | Mỗi ngày |
| Tracker của bản phân phối (Ubuntu, Debian, RHEL, Alpine) | Bản vá backport | JSON, OVAL | Mỗi ngày |
| Nuclei templates | Đường dẫn và matcher để nhận diện lỗ hổng | Git | Mỗi ngày |
| Exploit-DB, module Metasploit, PoC trên GitHub | Đã có mã khai thác công khai | Git, RSS | Mỗi ngày |
| NVD API 2.0 | CPE và CVSS cho phần CVE được làm giàu | API có key | 2 giờ một lần |
| GCVE, EUVD | Định danh thay thế, dự phòng | API | Mỗi ngày |

**Kỹ thuật, chiến dịch, chỉ dấu:**

| Nguồn | Cho biết | Cách lấy | Tần suất |
|---|---|---|---|
| MITRE ATT&CK (STIX) | Kỹ thuật và quan hệ | Git | Theo bản phát hành |
| Cảnh báo trong nước (VNCERT, Trung tâm An ninh mạng quốc gia, công an địa phương) | Cảnh báo và chỉ đạo áp dụng tại Việt Nam | Web, PDF | Mỗi ngày |
| Blog hãng và CERT (danh sách chọn lọc) | Kỹ thuật mới, chiến dịch | RSS | 30 đến 60 phút |
| abuse.ch (URLhaus, ThreatFox, MalwareBazaar), feed MISP | IOC | API, CSV | Mỗi giờ |

**Rò rỉ dữ liệu và phơi nhiễm bên ngoài:**

| Nguồn | Cho biết | Cách lấy | Lưu ý |
|---|---|---|---|
| Have I Been Pwned, tra theo tên miền | Tài khoản thuộc tên miền của mình trong các vụ lộ | API, tên miền phải xác minh, có phí | Truy vấn chỉ lộ tên miền của mình |
| Pwned Passwords tải về | Mật khẩu nội bộ có nằm trong tập đã lộ | Tải toàn bộ, so khớp tại chỗ | Trích hash nội bộ là thao tác đặc quyền |
| Tình báo stealer log | Máy nhiễm stealer, cookie phiên bị lấy | API của nhà cung cấp | Gói trả phí |
| Trang theo dõi leak site của ransomware | Tổ chức hoặc đối tác bị đăng | API, RSS | Dùng trang tổng hợp, không vào leak site |
| Tìm kiếm mã nguồn công khai và quét secret | Khóa, mã nguồn bị lộ | API | Quét cả repo nội bộ |
| Certificate Transparency, dnstwist | Tài sản bóng, tên miền giả mạo | API | |
| Shodan, Censys trên dải IP của mình | Dịch vụ đang lộ ra Internet | API | Chỉ tra dải của mình |
| Diễn đàn và kênh chat rao bán dữ liệu | Rao bán dữ liệu của tổ chức | Qua nhà cung cấp chuyên | Tự thu thập có rủi ro pháp lý và an toàn tác nghiệp |

#### 4.3.3 Crawl thế nào cho hợp lý và tối ưu

Điểm mấu chốt: **việc tải về không phải chỗ tốn kém**. Toàn bộ KEV, EPSS, CVE
List và OSV chỉ cỡ vài GB cho lần tải đầu, sau đó cập nhật gia tăng. Chỗ tốn là *sự chú ý* của model
và của người. Tám quy tắc:

1. **Feed và API có cấu trúc trước, HTML sau cùng.**
2. **Đồng bộ gia tăng.** Mỗi collector giữ con trỏ riêng (thời điểm sửa cuối,
   ETag, commit), có lịch, giới hạn tốc độ và backoff riêng.
3. **Lưu thô bất biến rồi mới chuẩn hóa.** Sửa parser hay luật khớp thì chạy lại
   trên kho thô, không tải lại.
4. **Kéo toàn bộ, khớp tại chỗ.** Không gửi danh sách sản phẩm hay IOC của mình
   cho dịch vụ bên ngoài.
5. **Phễu chú ý.** Model chỉ đọc phần đã qua lọc tất định (xem sơ đồ ở
   [7.3](#73-pipeline-tình-báo)).
6. **Khớp hai chiều.** CVE mới khớp với toàn bộ tài sản; tài sản mới khớp với
   toàn bộ kho CVE.
7. **Mỗi trường có nguồn gốc và thời điểm quan sát**, đúng cách code hiện tại
   đang làm với `provenance`.
8. **Nội dung crawl là dữ liệu không tin cậy.** Nó không bao giờ trực tiếp kích
   hoạt một action.

Phễu chú ý, theo thứ tự lọc:

| Tầng | Điều kiện | Ai xử lý |
|---|---|---|
| 1. Mọi CVE (hơn 100 mỗi ngày) | Không | Code: lưu, chuẩn hóa |
| 2. Khớp kho tài sản, hoặc có trong KEV, hoặc EPSS vượt ngưỡng | Lọc tất định | Model: trích điều kiện, đường dẫn, hành vi |
| 3. Đã xác nhận ảnh hưởng và ưu tiên cao | Xếp ưu tiên | Người: xác nhận, giao việc |

#### 4.3.4 Kho tài sản là điều kiện tiên quyết

Không trả lời được "công ty có dính CVE này không" nếu không biết công ty đang
chạy gì. Kho tài sản (asset graph) lấy từ năm nguồn, theo thứ tự dễ làm:

| Nguồn | Cho biết | Ghi chú |
|---|---|---|
| Suy ra thụ động từ Splunk | Tiến trình và dịch vụ đang chạy; header và đường dẫn web; phần mềm lộ qua log | Không cần agent mới. Ví dụ trên BOTSv1: đường dẫn `/joomla/administrator` cho biết máy chủ web chạy Joomla |
| SBOM từ CI (CycloneDX, SPDX) | Thư viện và phiên bản chính xác của ứng dụng tự phát triển | Chính xác nhất cho mã nguồn mở |
| Xuất từ CMDB, EDR, MDM | Phần mềm cài đặt kèm phiên bản | |
| Kết quả máy quét lỗ hổng đã có trong Splunk | Lỗ hổng do máy quét xác nhận | |
| Khai báo tay | Chủ sở hữu, mức quan trọng, lộ Internet | Chỉ cho hệ thống quan trọng |

Mô hình: Tài sản → Thành phần (tên, phiên bản, purl hoặc CPE, nguồn, thời điểm
quan sát, độ tin cậy) → Điểm phơi (URL, cổng, tiền tố đường dẫn) → Chủ sở hữu và
mức quan trọng.

#### 4.3.5 Khớp CVE với tài sản

Năm chiến lược, chạy theo thứ tự, mỗi chiến lược cho ra độ tin cậy riêng:

| # | Chiến lược | Dữ liệu dùng | Độ tin cậy | Bẫy cần tránh |
|---|---|---|---|---|
| 1 | purl và khoảng phiên bản | OSV, GHSA × SBOM | Cao | |
| 2 | Gói của hệ điều hành | Tracker bản phân phối × danh sách gói | Cao | Bản vá backport: so theo ngữ nghĩa phiên bản của dpkg, rpm |
| 3 | CPE và khoảng phiên bản | `affected` của bản ghi CVE, NVD × inventory | Trung bình | Tên CPE lệch nhau: giữ bảng alias đã được người xác nhận |
| 4 | Dấu vân tay và đường dẫn | Nuclei template, đường dẫn trích từ advisory × URL quan sát được trong log | Trung bình | Mã 200 có thể là route bắt mọi đường dẫn |
| 5 | Điều kiện tiên quyết (tính năng có bật không) | Model trích từ advisory | Thấp nếu chưa xác minh | Ghi rõ "chưa xác minh", không giả định |

Trạng thái của mỗi finding theo kiểu VEX: `affected`, `not_affected`, `fixed`,
`under_investigation`. Dùng cùng từ vựng với VEX để nạp được VEX của hãng và tự
bác các kết quả dương tính giả.

Riêng chiến lược 4 trả lời hai câu hỏi cùng lúc trên log web:

- Máy chủ của mình **có phục vụ** đường dẫn dễ tổn thương không (bằng chứng phơi
  nhiễm).
- Có ai bên ngoài **đang gọi** đường dẫn đó không (bằng chứng bị dò hoặc bị khai
  thác).

Quét chủ động bằng Nuclei trên tài sản của mình là tùy chọn, chỉ dùng template an
toàn, và là một hành động đặc quyền phải qua phê duyệt.

#### 4.3.6 Xếp ưu tiên

Không xếp theo CVSS đơn lẻ. Dùng cây quyết định kiểu SSVC với bốn đầu vào: đang
bị khai thác (KEV hoặc có dấu vết trong log của mình), có mã khai thác công khai
hoặc EPSS vượt ngưỡng, tài sản có lộ Internet, mức quan trọng của tài sản. Bốn
mức đầu ra: Xử lý ngay, Ưu tiên, Lên kế hoạch, Theo dõi. Sơ đồ ở
[7.4](#74-xếp-ưu-tiên-một-cve-đã-khớp). Ngưỡng EPSS do tổ chức đặt theo năng lực
vá (ví dụ 0,1).

#### 4.3.7 Từ finding tới hành động

Mỗi exposure finding mức Ưu tiên trở lên tự sinh bốn việc:

1. Một **threat brief** hỏi "lỗ hổng này đã bị khai thác ở đây chưa", chạy qua
   động cơ hunt hiện có. Khi analyst có sẵn advisory, writeup, report, bản vá
   hoặc PoC công khai, trang **Exploit intel** đã làm được phần này (đã có):
   model đọc văn bản đã che dữ liệu, chỉ trỏ vào các giá trị có nguyên văn trong
   văn bản (đường dẫn, tham số, user agent, chuỗi payload, tiến trình, file),
   analyst giữ hoặc bỏ từng giá trị rồi duyệt, hunt bắt đầu từ các giá trị đó
   như entity `observable:<giá trị>`. Nguyên tắc (tiếng Anh, giống mọi tài liệu
   khác): "The server never runs a PoC, a container or a kit. With `SPLUNKTH_POC_LAB=on`, the reading model may write a benign reproducer for an isolated lab: it triggers the flaw and leaves only a marker from a closed list. Code scans it, a person holding `lab.approve` approves it, and only then can it be downloaded." Một người chạy lại PoC trong lab cô lập; mỗi lần là một lab
   run có correlation id, và lab check đo telemetry, detection bằng search.
2. Một **đề xuất detection** nếu hunt cho thấy có telemetry phù hợp.
3. Một **thông báo cho chủ tài sản** kèm hạn xử lý.
4. Một lần **kiểm tra lại sau khi vá** để đóng finding.

#### 4.3.8 Rò rỉ dữ liệu thành đánh giá hiểm họa

| Loại rò rỉ | Kiểm tra tại chỗ | Hunt | Hành động đề xuất |
|---|---|---|---|
| Tài khoản và mật khẩu | Còn hoạt động, đặc quyền, MFA, đã đổi mật khẩu sau ngày lộ | Đăng nhập bất thường từ ngày lộ | Đặt lại mật khẩu, thu hồi phiên |
| Máy nhiễm stealer | Thiết bị nào, của ai, công ty hay cá nhân | Hoạt động từ thiết bị đó | Cô lập máy, thu hồi phiên và token |
| Khóa API, mã nguồn | Khóa còn hiệu lực, phạm vi quyền | Việc dùng khóa từ nguồn lạ | Thu hồi và cấp lại khóa |
| Tổ chức hoặc đối tác trên leak site | Dữ liệu và kết nối liên quan | Truy cập bất thường qua kênh đối tác | Leo thang quản lý |
| Tên miền giả mạo | Có ai trong tổ chức truy cập chưa | Truy cập tới tên miền đó | Chặn, yêu cầu gỡ |

Quy tắc xử lý dữ liệu rò rỉ: nó là dữ liệu cá nhân của người khác. Chỉ lưu tối
thiểu (băm có khóa của thông tin đăng nhập, nguồn, ngày lộ), không lưu mật khẩu
rõ, gắn nhãn C3, và không tải về nguyên bộ dữ liệu bị lộ.

### 4.4 Phân quyền: truy cập, dữ liệu, credential

#### 4.4.1 Bốn nguyên tắc

1. **Một engine cho người và agent.** Permission engine hiện trả lời "agent có
   được làm X không". Mở rộng đầu vào thành "*chủ thể* này có được làm X trên
   tài nguyên R với ràng buộc nào". Cùng một dạng quyết định `allow`, `ask`,
   `deny` kèm lý do.
2. **Agent không vượt người.** Quyền hiệu lực của một run là giao của profile
   agent và quyền của người khởi chạy.
3. **Tách nhiệm vụ.** Người yêu cầu khác người duyệt với hành động rủi ro cao;
   người viết detection khác người review.
4. **Mặc định từ chối, mọi quyết định có lý do và được ghi lại.**

#### 4.4.2 Truy cập: vai trò

| Vai trò | Xem case | Quyết định disposition | Chạy hunt | Duyệt bằng chứng thô | Duyệt ứng phó | Duyệt detection | Quản trị |
|---|---|---|---|---|---|---|---|
| Viewer | Đã che định danh | | | | | | |
| Analyst Tier 1 | Có | Có | Theo mẫu | | | | |
| Analyst Tier 2 | Có | Có | Có | Có | Đề xuất | | |
| Hunter, detection engineer | Có | | Có | Có | | Đề xuất | |
| TI analyst | Finding | | Hunt từ tình báo | | | | Nguồn intel |
| Quản lý SOC | Có | Có | Có | Có | Có | Có | Mức tự động |
| Admin nền tảng | | | | | | | Có, không xem dữ liệu |
| Auditor | Chỉ đọc | | | | | | Đọc audit log |

Thêm thuộc tính (đơn vị, ca trực, mức được xem dữ liệu) để lọc trong cùng một
vai trò.

Bản đầu nên đặt ứng dụng sau một reverse proxy xác thực (ví dụ oauth2-proxy với
Keycloak nối AD) và đọc danh tính từ header đã ký. Cách này không phải tự viết
mã xác thực. OIDC gắn trực tiếp vào ứng dụng để sau, và khi làm thì dùng thư
viện đã được kiểm chứng; đây là ngoại lệ hợp lý cho thói quen không thêm phụ
thuộc của dự án.

#### 4.4.3 Dữ liệu

- **Chặn tại nguồn.** Mỗi mức tin cậy dùng một tài khoản dịch vụ Splunk riêng
  với danh sách index và bộ lọc tìm kiếm riêng. Tier 1 không thể search index
  của Tier 2 dù code nền tảng có lỗi.
- **Chặn tại nền tảng.** Allowlist index theo vai trò (hiện là một biến môi
  trường chung), che trường theo vai trò, trần số dòng theo vai trò, và mỗi
  truy vấn phải gắn với một case hoặc một run.
- **Nhãn phân loại** đi theo mọi mẩu bằng chứng và quyết định nó được hiển thị ở
  đâu (xem [5.3](#53-nhãn-phân-loại-dữ-liệu-và-định-tuyến)).

**Run grant.** Mỗi run mang một giấy phép có thời hạn:

| Trường | Ý nghĩa |
|---|---|
| Chủ thể | Người khởi chạy và profile agent |
| Phạm vi | Index, concept, dạng truy vấn được phép |
| Ngân sách | Số lượt, số search, số sự kiện thô |
| Trần nhãn | Mức dữ liệu cao nhất run được chạm tới |
| Hạn dùng | Hết hạn thì mọi bước bị từ chối |

Với triage khối lượng lớn, duyệt tay từng lần lấy bằng chứng thô là không khả
thi. Quản lý SOC cấp **grant thường trực theo lớp alert**: cho phép lấy mẫu thô
có giới hạn, chỉ trên thực thể có tên trong alert, chỉ trên index đã liệt kê,
mọi lần dùng đều ghi lại. Đây là tổng quát hóa của quyết định "Allow matching
scope" đang có.

#### 4.4.4 Credential

- **Model không bao giờ thấy credential.** Mẫu hiện tại đã đúng: máy chủ MCP giữ
  credential của Splunk, SplunkTH chỉ biết một địa chỉ. Tổng quát hóa thành
  *credential broker*: code xin token ngắn hạn theo phạm vi của grant, dùng xong
  bỏ.
- **Mỗi tích hợp một credential có phạm vi hẹp nhất:** Splunk theo mức, SOAR,
  bot chat, API tình báo.
- **Bí mật rời khỏi `.env` khi lên production:** dùng trình quản lý bí mật chạy
  tại chỗ (Vault hoặc OpenBao). Bản đầu có thể dùng file bí mật với quyền hệ
  điều hành.
- **Xoay vòng** theo lịch và ngay khi có finding rò rỉ liên quan.

#### 4.4.5 Kiểm toán

- Audit log dạng **chuỗi băm**: mỗi sự kiện chứa băm của sự kiện trước. Định kỳ
  ghi băm đầu chuỗi sang một nơi khác (một index Splunk riêng) để phát hiện sửa
  đổi.
- Mỗi phê duyệt gắn với **digest của đúng yêu cầu** (đã có cho truy vấn), người
  duyệt, thời điểm, và có hay không xác thực tăng cường.
- Auditor đọc được toàn bộ chuỗi mà không cần quyền xem dữ liệu.

#### 4.4.6 Prompt injection là bài toán phân quyền

Log và nội dung crawl do kẻ tấn công kiểm soát một phần (user-agent, tên file,
nội dung advisory giả). Ba quy tắc:

1. Nội dung không tin cậy không bao giờ thay đổi quyền, và đầu ra của model chỉ
   chọn được action trong tập đóng.
2. Model nào đọc dữ liệu riêng tư thì không có đường ra ngoài: không công cụ
   web, không tự soạn tin nhắn chat.
3. Tin nhắn gửi kênh ngoài do code dựng từ mẫu, không phải văn bản tự do của
   model.

#### 4.4.7 Ánh xạ vào code

| Thay đổi | Ở đâu |
|---|---|
| Thêm chủ thể (`Principal`) vào đầu vào của engine | `src/permissions/engine.ts`, `src/types/permission.ts` |
| Thêm loại tài nguyên: case, finding, hành động ứng phó, lệnh chat | `src/types/permission.ts` (hiện có filesystem, process, splunk-search) |
| Run grant, kiểm ở mỗi bước | `src/threat-hunting/runtime/action-executor.ts` |
| Grant thường trực | Mở rộng approval store hiện có |
| Audit chuỗi băm | Mở rộng event store hiện có |

### 4.5 ChatOps và bot Telegram

#### 4.5.1 Hai dữ kiện cần biết trước

- **Telegram đặt máy chủ ở nước ngoài.** Mọi tin nhắn bot gửi đi rời khỏi Việt
  Nam. Điều này mâu thuẫn trực tiếp với ràng buộc ở mục 4.1 nếu tin nhắn chứa
  dữ liệu của tổ chức.
- **Tình trạng pháp lý của Telegram tại Việt Nam chưa rõ.** Tháng 5/2025 Cục
  Viễn thông yêu cầu các nhà mạng chặn Telegram theo đề nghị của A05, với lý do
  nhiều nhóm vi phạm pháp luật và Telegram chưa đăng ký dịch vụ viễn thông. Một
  nguồn thứ cấp dẫn số liệu đo cho rằng năm 2026 Telegram truy cập được bình
  thường, nhưng tôi không tìm thấy thông báo gỡ chặn chính thức. Cần pháp chế
  xác nhận trước khi dùng cho công việc; không thiết kế dựa vào VPN.

Vì vậy: làm **cổng ChatOps trung lập kênh**, Telegram là một adapter. Hai adapter
nên có song song:

| Kênh | Máy chủ | Ghi chú |
|---|---|---|
| Telegram | Nước ngoài | Bot API quen thuộc; rủi ro pháp lý như trên |
| Zalo Bot Platform | Việt Nam | API có `getUpdates`, `sendMessage`, webhook, gần giống Telegram nên adapter gần như dùng chung; tin nhắn khoảng 2.000 ký tự (theo tài liệu bên thứ ba, cần kiểm tra lại) |
| Mattermost tự host | Trong hạ tầng | Không có bên thứ ba; trần dữ liệu có thể cao hơn |

#### 4.5.2 Thiết kế

- **Long polling, chỉ kết nối đi ra.** Gateway gọi `getUpdates`; không mở cổng
  nào ra Internet, không cần tên miền công khai.
- **Liên kết danh tính bằng mã dùng một lần.** Người dùng đăng nhập console, lấy
  mã, gửi cho bot. Không tin tên hiển thị hay username của nền tảng chat.
- **Chỉ chat riêng.** Tắt quyền thêm bot vào nhóm; chỉ nhận tin từ chat-id đã
  liên kết.
- **Trần dữ liệu C1 cho kênh ngoài.** Tin nhắn chỉ có mã, mức độ, số đếm, trạng
  thái và một liên kết mở console trong mạng nội bộ. Không IP, hostname, tên
  người dùng, SPL hay sự kiện thô.
- **Tin nhắn do code dựng từ mẫu.** Model không soạn tin gửi ra ngoài.
- **Hàng đợi gửi bền vững (outbox).** Thông báo được ghi trước, gửi sau, thử lại
  có backoff, chống trùng. "Đã xếp hàng" khác "đã gửi".

**Bộ lệnh:**

| Lệnh | Việc | Vai trò tối thiểu | Xác nhận |
|---|---|---|---|
| `/status` | Tình trạng evidence, model, hàng đợi | Viewer | Không |
| `/cases` | Số case theo mức và trạng thái | Tier 1 | Không |
| `/case <mã>` | Tóm tắt mức C1 và liên kết console | Tier 1 | Không |
| `/hunt <mẫu hoặc mô tả>` | Tạo run, dừng ở bước duyệt kế hoạch | Tier 2, Hunter | Hỏi lại ý định |
| `/approve <mã>` | Duyệt yêu cầu rủi ro thấp | Theo loại yêu cầu | Nút bấm, dùng một lần |
| `/deny <mã>` | Từ chối yêu cầu | Theo loại yêu cầu | Nút bấm |
| `/cve <mã CVE>` | Số tài sản bị ảnh hưởng theo mức ưu tiên | TI, Tier 2 | Không |
| `/leak` | Số finding rò rỉ đang mở | TI, quản lý SOC | Không |
| `/oncall`, `/mute` | Trực ca, tạm tắt thông báo | Mọi vai trò | Không |

**Lệnh bằng ngôn ngữ tự nhiên.** Model nội bộ chuyển câu nói thành một lệnh
trong đúng bộ lệnh trên (schema đóng), bot hỏi lại "Bạn muốn chạy hunt X trên
phạm vi Y?" rồi mới thực hiện. Câu nói không bao giờ được thực thi trực tiếp.

**Duyệt qua chat.** Chỉ duyệt trong chat những yêu cầu mô tả được trọn vẹn ở mức
C1: kế hoạch theo mẫu đã duyệt trước, hành động rủi ro thấp. Yêu cầu cần xem SPL
hay bằng chứng, hoặc có rủi ro cao, thì bot gửi liên kết và việc duyệt diễn ra
trên console với xác thực tăng cường.

#### 4.5.3 Mối đe dọa và cách giảm

| Mối đe dọa | Cách giảm |
|---|---|
| Tài khoản chat của analyst bị chiếm | Trần C1; hành động rủi ro cao chỉ duyệt trên console; hủy liên kết từ console |
| Bot giả mạo | Console hiển thị tên bot chính thức; liên kết luôn bắt đầu từ console |
| Phát lại lệnh | Mỗi nút bấm mang nonce dùng một lần; API đã có khóa idempotency và kiểm revision |
| Lộ token bot | Token nằm ở trình quản lý bí mật; bot không có quyền gì ngoài gọi API của gateway |
| Dữ liệu rò qua tin nhắn | Tin dựng từ mẫu; kiểm thử tự động rằng không mẫu nào vượt C1 |
| Kênh bị chặn hoặc ngừng | Nhiều adapter; console luôn là kênh chính |

---

## 5. Kiến trúc chi tiết

### 5.1 Kiến trúc logic

Tám lớp, lớp trên dùng lớp dưới. Lớp 5 là động cơ đã có; các lớp còn lại bao
quanh nó.

![Kiến trúc logic: tám lớp, từ kênh con người xuống hệ thống ngoài](diagrams/architecture-logical.png)

Bản vector: [architecture-logical.svg](diagrams/architecture-logical.svg). Nguồn
chỉnh sửa (HTML và SVG nội tuyến): [architecture-logical.html](diagrams/architecture-logical.html).

Các lời gọi chính giữa những thành phần trên:

| Từ | Tới | Việc |
|---|---|---|
| Console, ChatOps gateway | REST API | Mọi thao tác của người dùng |
| REST API | Policy engine | Kiểm quyền từng yêu cầu, cấp run grant |
| Policy engine | IdP | Lấy danh tính và nhóm |
| Alert intake | Splunk qua MCP | Kéo alert theo con trỏ thời gian |
| Intel intake | Nguồn tình báo công khai | Kéo feed, chạy trong DMZ |
| Hunt brief, Monitor, Intel, bộ lập lịch | Controller | Mở một lần điều tra |
| Controller | Planner, rồi model router, rồi LLM nội bộ | Chọn action tiếp theo |
| Controller | Validator, query guard, credential broker, rồi Splunk | Thực thi một search có giới hạn |
| Controller | Asset và knowledge plane | Đọc ngữ cảnh, ghi kết quả |
| Controller | Detection | Sinh đề xuất khi verdict có căn cứ |
| Monitor | Respond, rồi SOAR | Đề xuất hành động; sau khi được duyệt thì gọi playbook |
| Mọi thành phần | Audit log | Ghi quyết định và hành động |
| Bộ đo | Planner | Chấm điểm model trên kịch bản có đáp án |

Chi tiết từng luồng nằm ở các sequence diagram trong [mục 9](#9-sequence-diagram).

### 5.2 Triển khai và vùng mạng

Quy tắc về hướng kết nối: vùng lõi luôn là bên **khởi tạo** kết nối. Không gì từ
DMZ hay Internet mở được kết nối vào lõi.

![Triển khai và vùng mạng: vùng SOC lõi, DMZ, Internet và các đường được phép](diagrams/architecture-zones.png)

Bản vector: [architecture-zones.svg](diagrams/architecture-zones.svg). Nguồn
chỉnh sửa: [architecture-zones.html](diagrams/architecture-zones.html).

Ảnh gộp các nút cùng vùng để dễ đọc: CSDL, máy chủ model và quản lý bí mật nằm
trong ô *Ứng dụng*; bốn hệ thống của doanh nghiệp nằm trong một ô. Hai đường
chấm kết thúc bằng vạch chặn là hai đường **không tồn tại**: lõi không tự ra
Internet, và không gì từ ngoài mở được kết nối vào lõi. Bản đầy đủ 15 nút:

<details>
<summary>Sơ đồ Mermaid đầy đủ</summary>

```mermaid
flowchart LR
  subgraph NET["Internet"]
    TIS["Nguồn tình báo công khai"]
    CHAT["Máy chủ chat<br/>Telegram, Zalo"]
    RM["Model ngoài, tùy chọn"]
  end
  subgraph DMZ["Vùng DMZ: chỉ có kết nối đi ra qua proxy"]
    PX["Proxy egress<br/>allowlist theo tên máy chủ"]
    COL["Collector và bộ làm giàu C0"]
    RAW[("Kho thô bất biến")]
    CG["Chat gateway"]
  end
  subgraph CORE["Vùng SOC lõi: không có đường ra Internet"]
    APP["Ứng dụng<br/>API, động cơ, job"]
    DB[("CSDL")]
    GPU["Máy chủ model có GPU"]
    VAULT["Quản lý bí mật"]
  end
  subgraph ENT["Hạ tầng doanh nghiệp"]
    SPL["Splunk và MCP"]
    SOAR["SOAR"]
    IDP["IdP"]
    INV["CMDB, EDR, SBOM"]
  end
  COL --> PX
  PX --> TIS
  COL --> RAW
  APP -- "kéo dữ liệu C0" --> RAW
  APP --> DB
  APP --> GPU
  APP --> VAULT
  APP -- "search có guard" --> SPL
  APP --> SOAR
  APP --> IDP
  APP -- "kéo inventory" --> INV
  APP -- "đẩy tin C1, kéo lệnh" --> CG
  CG --> PX
  PX --> CHAT
  PX -. "chỉ C0, chế độ chủ quyền mặc định" .-> RM
```

</details>

Bộ làm giàu C0 đặt ở DMZ. Nếu dùng model ngoài cho dữ liệu công khai thì chính nó
gọi, qua proxy; vùng lõi không bao giờ nói chuyện với Internet.

Kiểm chứng được bằng một câu: trên proxy egress, không gói tin nào xuất phát từ
vùng lõi, và mọi nội dung đi ra chỉ thuộc ba loại: yêu cầu kéo feed công khai,
văn bản công khai gửi model ngoài (nếu bật), tin nhắn chat dựng từ mẫu C1.

**Bản dựng đầu so với sơ đồ đích.** Bộ thẻ trong [`docs/spec/`](spec/README.md)
dựng collector và chat gateway chạy **trong cùng tiến trình** với ứng dụng: mỗi
collector chỉ gọi được các tên máy chủ nó khai báo, và ở chế độ `sealed` thì
không gọi mạng mà nhập từ thư mục. Việc tách hai thành phần này sang DMZ là bước
triển khai sau, không đổi interface (`Collector`, `ChannelAdapter`,
`ChatBackend`).

### 5.3 Nhãn phân loại dữ liệu và định tuyến

Một bảng nhãn dùng chung cho định tuyến model, hiển thị, kênh chat và lưu trữ.

| Nhãn | Gồm | Ví dụ |
|---|---|---|
| C0. Công khai | Tình báo công khai | Mô tả CVE, advisory, ATT&CK |
| C1. Siêu dữ liệu vận hành | Mã, trạng thái, mức độ, số đếm | "Case C-1042, mức cao, chờ duyệt" |
| C2. Nội bộ | Tên index, sourcetype, trường; tóm tắt đã thay định danh bằng mã bí danh; giá trị hành vi đã làm sạch | "`ent-17` gấp 27 lần trung vị", tên tiến trình |
| C3. Hạn chế | Định danh thật, sự kiện thô, dữ liệu rò rỉ, credential | IP, hostname, tài khoản, raw log |

Trần của từng nơi nhận:

| Nơi nhận | Trần | Ghi chú |
|---|---|---|
| Model ngoài | C0 | Chỉ ở chế độ chủ quyền mặc định và Lab |
| LLM nội bộ | C2 | Không cần C3: model làm việc với mã bí danh, code điền lại giá trị thật khi hiển thị |
| Telegram, Zalo | C1 | |
| Mattermost tự host | C2 | C3 do tổ chức quyết định |
| Console | Theo vai trò, tới C3 | Viewer thấy bản đã che |
| Log ứng dụng | C2 | C3 chỉ nằm trong kho bằng chứng mã hóa |

Điểm đáng chú ý: **không model nào cần thấy C3**. Model lập luận trên mã bí danh
và thuộc tính suy ra; phần điền lại định danh thật cho người có quyền là việc
tất định của code.

### 5.4 Module mới trong mã nguồn

| Thư mục | Trách nhiệm | Giai đoạn |
|---|---|---|
| `src/storage/` | Lớp lưu trữ PostgreSQL sau một interface, client tự viết bằng thư viện sẵn có của Node | P0 |
| `src/model/` | Nhãn dữ liệu, router, embedding, bộ đo | P0, P1 |
| `src/knowledge-base/` | Kho tri thức cục bộ và truy hồi | P1 |
| `src/server/` | Route module và ngữ cảnh kiểm quyền | P2 |
| `src/access/` | Danh tính, grant, audit chuỗi băm, bí mật | P2 |
| `src/chatops/` | Gateway, adapter, mẫu tin, outbox | Sau P2 |
| `src/assets/` | Asset graph và nguồn inventory | P3 |
| `src/intel/` | Collector, kho, làm giàu, khớp, ưu tiên, rò rỉ | P3 |
| `src/monitor/` | Intake, case, triage, bảng điểm, case memory | P4 |
| `src/respond/` | Danh mục hành động, broker tới SOAR | P5 |
| `src/threat-hunting/` | Giữ nguyên: động cơ điều tra và hunt | Đã có |

### 5.5 Lưu trữ

Run, proposal và review của hunt vẫn là file JSON. Mọi dữ liệu mới nằm trong
**PostgreSQL**, đặt sau một interface lưu trữ (`Store` trong
`src/storage/database.ts`). Lý do chọn PostgreSQL: nhiều tiến trình và nhiều
nút cùng ghi được (console, collector, gateway chat về sau chạy ở các vùng
mạng khác nhau), có khóa theo hàng và truy vấn đệ quy cho đồ thị liên-hunt, và
mở rộng được bằng `pgvector` khi kho tri thức lớn lên.

Client PostgreSQL được viết trong repo bằng `node:net`, `node:tls` và
`node:crypto` (`src/storage/postgres.ts`), nên dự án vẫn không có phụ thuộc
runtime nào. Client chỉ nói SCRAM-SHA-256, và bắt buộc TLS có xác minh chứng
chỉ với mọi host không phải loopback.

Cái giá phải trả so với một file nhúng:

- Có thêm một máy chủ để vận hành. Chuỗi kết nối nằm trong
  `SPLUNKTH_DATABASE_URL`; mật khẩu của nó là một bí mật như khóa model.
- Sao lưu bằng `pg_dump` theo lịch. Cho tới thẻ P2-04, database chỉ chứa chỉ
  mục đồ thị liên-hunt, là dữ liệu dẫn xuất dựng lại được từ `runs/`; từ P2-04
  nó chứa dữ liệu gốc (grant, audit, intel, finding).
- Test đụng tới database cần một PostgreSQL thật (`npm run test:db`); bộ test
  offline (`npm test`) bỏ qua các test đó.

Hàng đợi công việc dùng luôn một bảng PostgreSQL (`FOR UPDATE SKIP LOCKED`).
Truy hồi vector ở quy mô này quét tuyến tính là đủ. Không thêm Kafka, Redis
hay vector DB cho tới khi có số liệu cho thấy cần.

---

## 6. Use case

### 6.1 Giám sát, điều tra, ứng phó

```mermaid
flowchart LR
  T1["Analyst Tier 1"]
  T2["Analyst Tier 2"]
  MG["Quản lý SOC"]
  subgraph SYS1["SplunkTH: giám sát và ứng phó"]
    U1(["Xem hàng đợi case đã triage"])
    U2(["Xem bằng chứng và truy vấn đã chạy"])
    U3(["Quyết định disposition"])
    U4(["Leo thang case"])
    U5(["Điều tra sâu và xác định phạm vi"])
    U6(["Soạn báo cáo sự cố"])
    U7(["Đề xuất hành động ứng phó"])
    U8(["Duyệt hành động ứng phó"])
    U9(["Phê duyệt mức tự động theo lớp alert"])
    U10(["Xem số liệu đồng thuận"])
  end
  SP{{"Splunk"}}
  SO{{"SOAR"}}
  T1 --- U1
  T1 --- U2
  T1 --- U3
  T1 --- U4
  T2 --- U2
  T2 --- U5
  T2 --- U6
  T2 --- U7
  MG --- U8
  MG --- U9
  MG --- U10
  U1 --- SP
  U5 --- SP
  U8 --- SO
```

### 6.2 Tình báo, hunt, quản trị, ChatOps

```mermaid
flowchart LR
  TI["TI analyst"]
  HU["Hunter, detection engineer"]
  OW["Chủ tài sản"]
  AD["Admin nền tảng"]
  AU["Auditor"]
  subgraph SYS2["SplunkTH: tình báo, hunt, quản trị"]
    V1(["Xem CVE ảnh hưởng tới tài sản"])
    V2(["Xác nhận hoặc bác exposure finding"])
    V3(["Theo dõi finding rò rỉ"])
    V4(["Quản lý nguồn intel và watchlist"])
    V5(["Gửi threat brief"])
    V6(["Duyệt kế hoạch và bằng chứng"])
    V7(["Review đề xuất detection"])
    V8(["Nhận thông báo và hạn vá"])
    V9(["Quản lý người dùng, vai trò, grant"])
    V10(["Quản lý model và chế độ chủ quyền"])
    V11(["Ra lệnh và nhận thông báo qua chat"])
    V12(["Đọc audit log"])
  end
  SRC{{"Nguồn tình báo công khai"}}
  INV{{"CMDB, EDR, SBOM"}}
  CHT{{"Kênh chat"}}
  TI --- V1
  TI --- V2
  TI --- V3
  TI --- V4
  HU --- V5
  HU --- V6
  HU --- V7
  OW --- V8
  AD --- V9
  AD --- V10
  AU --- V12
  TI --- V11
  HU --- V11
  V4 --- SRC
  V1 --- INV
  V11 --- CHT
  V8 --- CHT
```

---

## 7. Luồng xử lý

### 7.1 Triage một alert

```mermaid
flowchart TD
  A["Alert mới từ Splunk"] --> B["Chuẩn hóa, trích thực thể, tính fingerprint"]
  B --> C{"Thuộc case đang mở?"}
  C -- "có" --> C1["Gộp vào case, cộng điểm rủi ro"]
  C -- "không" --> C2["Mở case theo thực thể và cửa sổ thời gian"]
  C1 --> D{"Lớp alert đang ở mức tự động nào?"}
  C2 --> D
  D -- "mức 2 và khớp mẫu lành tính đã duyệt" --> E["Đóng tự động, lấy mẫu cho người kiểm"]
  D -- "mức 0 hoặc 1" --> F["Mở triage run với grant và ngân sách cố định"]
  F --> G["Planner chọn câu hỏi tiếp theo trong tập đóng"]
  G --> H["Validator, guard, thực thi, rút gọn"]
  H --> I["Cập nhật bảng điểm bằng chứng"]
  I --> J{"Đủ bằng chứng hoặc hết ngân sách?"}
  J -- "chưa" --> G
  J -- "rồi" --> K{"Bảng điểm cho kết quả gì?"}
  K -- "lành tính, có bằng chứng" --> L["Đề xuất đóng"]
  K -- "độc hại hoặc nghi ngờ cao" --> M["Leo thang Tier 2 kèm đề xuất ứng phó"]
  K -- "thiếu telemetry" --> N["Ghi gap register"]
  K -- "không rõ" --> O["Chuyển Tier 1 kèm việc đã kiểm"]
  L --> P["Analyst xác nhận hoặc sửa"]
  M --> P
  N --> P
  O --> P
  P --> Q["Ghi case memory và số liệu đồng thuận"]
```

### 7.2 Vòng đời của một case

```mermaid
stateDiagram-v2
  state "Mới" as s_new
  state "Đang triage" as s_triage
  state "Chờ analyst xác nhận" as s_review
  state "Đóng tự động" as s_auto
  state "Đóng: lành tính" as s_benign
  state "Đóng: báo động giả" as s_fp
  state "Đã leo thang" as s_esc
  state "Đang điều tra" as s_inv
  state "Chờ duyệt ứng phó" as s_wait
  state "Đang ứng phó" as s_resp
  state "Đã xử lý" as s_done
  [*] --> s_new
  s_new --> s_triage
  s_triage --> s_review: có đề xuất
  s_triage --> s_auto: mức 2, mẫu đã duyệt
  s_review --> s_benign: analyst đồng ý
  s_review --> s_fp: lỗi logic của rule
  s_review --> s_esc: nghi ngờ cao
  s_esc --> s_inv
  s_inv --> s_wait: có đề xuất ứng phó
  s_wait --> s_resp: đã duyệt
  s_wait --> s_inv: yêu cầu làm rõ
  s_resp --> s_done
  s_auto --> s_triage: kiểm mẫu phát hiện sai
  s_benign --> [*]
  s_fp --> [*]
  s_auto --> [*]
  s_done --> [*]
```

### 7.3 Pipeline tình báo

```mermaid
flowchart LR
  subgraph SRC["Nguồn"]
    S1["Feed có cấu trúc<br/>CVE List, KEV, EPSS, OSV, GHSA, CSAF"]
    S2["Nguồn không cấu trúc<br/>RSS, cảnh báo trong nước, báo cáo"]
    S3["Nguồn rò rỉ<br/>HIBP, trang theo dõi leak site, mã nguồn công khai"]
  end
  COL["Collector<br/>con trỏ, giới hạn tốc độ, backoff"]
  RAW[("Kho thô bất biến")]
  NORM["Chuẩn hóa và gộp theo mã CVE, alias<br/>mỗi trường có nguồn gốc"]
  ENR["Làm giàu tất định<br/>cờ KEV, điểm EPSS, có mã khai thác"]
  MATCH{"Khớp kho tài sản<br/>hoặc tín hiệu cao?"}
  LLM["Model đọc và trích<br/>điều kiện, đường dẫn, hành vi"]
  PRI["Xếp ưu tiên"]
  FND["Exposure finding"]
  ARCH[("Lưu, không xử lý thêm")]
  ACT["Hunt kiểm tra khai thác<br/>Đề xuất detection<br/>Thông báo chủ tài sản"]
  AG[("Asset graph")]
  S1 --> COL
  S2 --> COL
  S3 --> COL
  COL --> RAW
  RAW --> NORM
  NORM --> ENR
  ENR --> MATCH
  AG --> MATCH
  MATCH -- "có" --> LLM
  LLM --> PRI
  PRI --> FND
  FND --> ACT
  MATCH -- "không" --> ARCH
  AG -. "tài sản mới: khớp lại toàn bộ kho" .-> NORM
```

Bước "model đọc và trích" chạy ở đâu tùy chế độ vận hành. Dùng model nội bộ thì
chạy sau bước khớp như hình, chỉ trên phần đã khớp, để tiết kiệm. Dùng model
ngoài thì chạy trong DMZ, trước bước khớp, trên mọi CVE vượt ngưỡng tín hiệu,
để danh sách gửi đi không tiết lộ tổ chức đang dùng sản phẩm nào.

### 7.4 Xếp ưu tiên một CVE đã khớp

```mermaid
flowchart TD
  A["CVE khớp ít nhất một tài sản"] --> B{"Đang bị khai thác?<br/>KEV hoặc có dấu vết trong log của mình"}
  B -- "có" --> C{"Tài sản lộ Internet<br/>hoặc mức quan trọng cao?"}
  C -- "có" --> P1["Xử lý ngay"]
  C -- "không" --> P2["Ưu tiên"]
  B -- "không" --> D{"Có mã khai thác công khai<br/>hoặc EPSS vượt ngưỡng?"}
  D -- "có" --> E{"Tài sản lộ Internet?"}
  E -- "có" --> P2
  E -- "không" --> P3["Lên kế hoạch"]
  D -- "không" --> P4["Theo dõi"]
  P1 --> V{"Điều kiện tiên quyết<br/>đã xác minh?"}
  P2 --> V
  V -- "chưa" --> W["Giữ mức, mở việc xác minh,<br/>ghi rõ là chưa xác minh"]
  V -- "rồi" --> X["Mở finding kèm hạn xử lý"]
  W --> X
```

### 7.5 Vòng đời của một exposure finding

```mermaid
stateDiagram-v2
  state "Mở" as f_open
  state "Đang đánh giá" as f_inv
  state "Xác nhận bị ảnh hưởng" as f_aff
  state "Không bị ảnh hưởng" as f_not
  state "Chấp nhận rủi ro" as f_acc
  state "Đang khắc phục" as f_rem
  state "Đã vá, đã kiểm tra lại" as f_fix
  [*] --> f_open
  f_open --> f_inv
  f_inv --> f_aff: khớp và điều kiện đúng
  f_inv --> f_not: VEX của hãng hoặc người bác
  f_aff --> f_rem: đã giao chủ tài sản
  f_aff --> f_acc: có phê duyệt và hạn xem lại
  f_rem --> f_fix: phiên bản mới đã quan sát được
  f_fix --> f_open: phiên bản cũ xuất hiện lại
  f_acc --> f_open: hết hạn xem lại
  f_not --> [*]
  f_fix --> [*]
```

### 7.6 Xử lý một phát hiện rò rỉ

```mermaid
flowchart TD
  A["Bản ghi rò rỉ khớp watchlist"] --> B{"Loại rò rỉ"}
  B -- "tài khoản và mật khẩu" --> C["Tài khoản còn hoạt động, đặc quyền, MFA?<br/>Đã đổi mật khẩu sau ngày lộ?"]
  C --> C1["Hunt đăng nhập bất thường từ ngày lộ"]
  C1 --> C2["Đề xuất: đặt lại mật khẩu, thu hồi phiên"]
  B -- "máy nhiễm stealer" --> D["Xác định thiết bị và người dùng"]
  D --> D1["Hunt hoạt động từ thiết bị đó"]
  D1 --> D2["Đề xuất: cô lập máy, thu hồi phiên và token"]
  B -- "khóa hoặc mã nguồn" --> E["Khóa còn hiệu lực? Phạm vi quyền?"]
  E --> E1["Đề xuất: thu hồi và cấp lại khóa"]
  B -- "tổ chức hoặc đối tác trên leak site" --> F["Đánh giá dữ liệu và kết nối liên quan"]
  F --> F1["Leo thang quản lý SOC"]
  B -- "tên miền giả mạo" --> G["Kiểm tra truy cập tới tên miền đó trong log"]
  G --> G1["Đề xuất: chặn, yêu cầu gỡ"]
  C2 --> H["Con người duyệt, SOAR hoặc IdP thực thi"]
  D2 --> H
  E1 --> H
  F1 --> H
  G1 --> H
  H --> I["Theo dõi tới khi đóng finding"]
```

### 7.7 Định tuyến một lần gọi model

```mermaid
flowchart TD
  A["Yêu cầu gọi model"] --> B["Gắn nhãn bằng nhãn cao nhất của dữ liệu đầu vào"]
  B --> C{"Nhãn"}
  C -- "C3" --> X["Từ chối: thay định danh bằng mã bí danh rồi gửi lại"]
  C -- "C1 hoặc C2" --> L["Model nội bộ"]
  C -- "C0" --> D{"Chế độ vận hành"}
  D -- "Kín" --> L
  D -- "Chủ quyền mặc định" --> R["Model ngoài qua proxy, có ghi log"]
  L --> E{"Đầu ra đúng schema<br/>và qua validator?"}
  R --> E
  E -- "có" --> OK["Dùng kết quả"]
  E -- "không, còn lượt thử" --> A
  E -- "không, hết lượt" --> H["Chuyển cho người"]
```

---

## 8. Class diagram

### 8.1 Động cơ điều tra và giám sát

```mermaid
classDiagram
  direction LR
  class Trigger {
    <<abstract>>
    +id
    +kind
    +receivedAt
    +toHypothesis() Hypothesis
  }
  class ThreatBrief
  class AlertTrigger
  class IntelTrigger
  class ScheduleTrigger
  class Investigation {
    +id
    +state
    +budget
    +run()
    +cancel()
  }
  class Hypothesis {
    +statement
    +requiredTelemetry
    +alternatives
    +status
  }
  class PlannerAction {
    +type
    +reason
    +fingerprint
  }
  class QueryRecord {
    +spl
    +window
    +guardDecision
    +outcome
  }
  class Evidence {
    +summary
    +aliases
    +label
  }
  class Assessment {
    +verdict
    +confidence
    +reasoning
  }
  class Alert {
    +id
    +ruleName
    +time
    +severity
    +fingerprint
  }
  class Entity {
    +alias
    +type
    +attributes
    +criticality
  }
  class Case {
    +id
    +state
    +riskScore
    +autonomyLevel
    +addAlert(alert)
    +escalate()
  }
  class Scorecard {
    +features
    +score
    +explain()
  }
  class Disposition {
    +label
    +decidedBy
    +decidedAt
    +rationale
  }
  class CaseMemory {
    +lookup(fingerprint) Disposition
    +record(disposition)
  }
  Trigger <|-- ThreatBrief
  Trigger <|-- AlertTrigger
  Trigger <|-- IntelTrigger
  Trigger <|-- ScheduleTrigger
  Investigation --> Trigger : khởi từ
  Investigation *-- Hypothesis
  Investigation *-- PlannerAction
  PlannerAction --> QueryRecord : sinh ra
  QueryRecord --> Evidence : trả về
  Hypothesis --> Assessment : được đánh giá
  Assessment --> Evidence : dẫn chứng
  AlertTrigger --> Alert
  Case o-- Alert
  Case --> Entity : thực thể chính
  Case --> Investigation : triage và điều tra
  Case --> Scorecard
  Case --> Disposition
  CaseMemory ..> Disposition : lưu và truy hồi
```

### 8.2 Tình báo và tài sản

```mermaid
classDiagram
  direction LR
  class IntelSource {
    +id
    +kind
    +cadence
    +cursor
    +trust
  }
  class Collector {
    <<interface>>
    +fetch(cursor) List~RawItem~
  }
  class RawItem {
    +hash
    +sourceId
    +fetchedAt
    +body
  }
  class Vulnerability {
    +id
    +aliases
    +summary
    +kev
    +epss
    +provenance
  }
  class AffectedRange {
    +ecosystem
    +purl
    +cpe
    +introduced
    +fixed
  }
  class ExploitSignal {
    +kind
    +source
    +observedAt
  }
  class VulnerablePath {
    +method
    +pathPattern
    +source
  }
  class Asset {
    +id
    +name
    +type
    +owner
    +criticality
    +internetFacing
  }
  class Component {
    +name
    +version
    +purl
    +cpe
    +source
    +observedAt
    +confidence
  }
  class ExposurePoint {
    +url
    +port
    +pathPrefix
  }
  class ExposureFinding {
    +id
    +status
    +matchStrategy
    +confidence
    +priority
    +dueAt
  }
  class LeakFinding {
    +id
    +kind
    +subjectAlias
    +source
    +leakedAt
    +status
  }
  class Watchlist {
    +domains
    +brands
    +patterns
  }
  class Matcher {
    +match(vulnerability) List~ExposureFinding~
    +rematch(asset) List~ExposureFinding~
  }
  class Prioritizer {
    +rank(finding) Priority
  }
  IntelSource --> Collector
  Collector ..> RawItem
  RawItem --> Vulnerability : chuẩn hóa thành
  Vulnerability *-- AffectedRange
  Vulnerability *-- ExploitSignal
  Vulnerability *-- VulnerablePath
  Asset *-- Component
  Asset *-- ExposurePoint
  Matcher ..> Vulnerability
  Matcher ..> Asset
  Matcher --> ExposureFinding : tạo
  ExposureFinding --> Vulnerability
  ExposureFinding --> Asset
  Prioritizer ..> ExposureFinding
  Watchlist --> LeakFinding : khớp ra
  LeakFinding --> Asset : liên quan
```

### 8.3 Phân quyền, ChatOps, model

```mermaid
classDiagram
  direction LR
  class Principal {
    <<abstract>>
    +id
    +kind
  }
  class User {
    +roles
    +attributes
  }
  class AgentPrincipal {
    +onBehalfOf
    +profile
  }
  class Role {
    +name
    +permissions
  }
  class PolicyEngine {
    +evaluate(principal, action, resource) Decision
  }
  class Decision {
    +kind
    +reason
    +constraints
  }
  class RunGrant {
    +id
    +subject
    +indexes
    +budgets
    +labelCeiling
    +expiresAt
  }
  class CredentialRef {
    +name
    +scope
  }
  class CredentialBroker {
    +issue(ref, grant) Token
  }
  class Approval {
    +id
    +kind
    +digest
    +requester
    +approver
    +stepUp
  }
  class AuditEvent {
    +seq
    +actor
    +action
    +hash
    +prevHash
  }
  class ChatBinding {
    +channel
    +externalUserId
    +userId
    +verifiedAt
  }
  class ChatGateway {
    +dispatch(command)
    +notify(message)
  }
  class ChannelAdapter {
    <<interface>>
    +poll() Update
    +send(chatId, text)
  }
  class TelegramAdapter
  class ZaloAdapter
  class MattermostAdapter
  class ModelRouter {
    +route(task, label) ModelEndpoint
  }
  class ModelEndpoint {
    +id
    +location
    +labelCeiling
    +capabilities
  }
  Principal <|-- User
  Principal <|-- AgentPrincipal
  User --> Role
  AgentPrincipal --> User : thay mặt
  PolicyEngine ..> Principal
  PolicyEngine --> Decision
  PolicyEngine --> RunGrant : cấp
  CredentialBroker ..> RunGrant
  CredentialBroker --> CredentialRef
  Approval --> User : người duyệt
  AuditEvent --> Principal : tác nhân
  ChatGateway --> ChannelAdapter
  ChatGateway --> ChatBinding
  ChatGateway ..> PolicyEngine
  ChannelAdapter <|.. TelegramAdapter
  ChannelAdapter <|.. ZaloAdapter
  ChannelAdapter <|.. MattermostAdapter
  ChatBinding --> User
  ModelRouter --> ModelEndpoint
```

---

## 9. Sequence diagram

### 9.1 Alert tới disposition

```mermaid
sequenceDiagram
  autonumber
  participant SP as Splunk (MCP)
  participant IN as Alert intake
  participant CS as Case service
  participant PO as Policy
  participant EN as Động cơ điều tra
  participant PL as Planner (LLM nội bộ)
  participant AN as Analyst Tier 1
  IN->>SP: kéo alert mới theo con trỏ thời gian
  SP-->>IN: alert
  IN->>CS: chuẩn hóa, fingerprint, thực thể
  CS->>CS: gộp vào case, cộng điểm rủi ro
  CS->>PO: xin grant triage cho lớp alert này
  PO-->>CS: grant gồm index, ngân sách, trần nhãn
  CS->>EN: mở triage run với giả thuyết từ alert
  loop tới khi hết ngân sách hoặc đủ bằng chứng
    EN->>PL: trạng thái đã thay mã bí danh và action được phép
    PL-->>EN: một action dạng JSON theo schema
    EN->>EN: validator, budget, guard
    EN->>SP: search có giới hạn
    SP-->>EN: kết quả
    EN->>EN: rút gọn, cập nhật bảng điểm
  end
  EN-->>CS: verdict, bằng chứng, đề xuất
  CS->>AN: case đã điều tra sẵn
  AN-->>CS: disposition, đồng ý hoặc sửa
  CS->>CS: ghi case memory, cập nhật số liệu đồng thuận
```

### 9.2 CVE mới tới exposure finding và hunt

```mermaid
sequenceDiagram
  autonumber
  participant CO as Collector (DMZ)
  participant ST as Intel store
  participant MA as Matcher
  participant AG as Asset graph
  participant PR as Prioritizer
  participant EN as Động cơ điều tra
  participant TI as TI analyst
  participant CH as ChatOps
  CO->>CO: kéo delta từ feed theo con trỏ
  ST->>CO: kéo bản ghi thô mới từ kho DMZ
  ST->>ST: chuẩn hóa, gộp theo mã CVE và alias
  ST->>MA: CVE mới hoặc vừa thay đổi
  MA->>AG: thành phần nào khớp purl, CPE, gói, đường dẫn
  AG-->>MA: danh sách tài sản kèm độ tin cậy
  alt không khớp và tín hiệu thấp
    MA-->>ST: lưu và dừng
  else có khớp hoặc tín hiệu cao
    MA->>PR: ứng viên finding
    PR->>PR: KEV, EPSS, lộ Internet, mức quan trọng
    PR->>ST: exposure finding kèm mức ưu tiên
    PR->>EN: threat brief tự sinh, hỏi đã bị khai thác chưa
    EN-->>ST: verdict và bằng chứng gắn vào finding
    ST->>CH: thông báo mức C1, gồm mã finding, mức, số tài sản
    ST->>TI: finding chờ xác nhận trên console
    TI-->>ST: xác nhận, bác, hoặc chấp nhận rủi ro
  end
```

### 9.3 Lệnh qua chat và phê duyệt

```mermaid
sequenceDiagram
  autonumber
  participant AN as Analyst
  participant TG as Nền tảng chat
  participant GW as ChatOps gateway
  participant PO as Policy
  participant JS as Job service
  participant CN as Console nội bộ
  Note over AN,CN: Liên kết danh tính, làm một lần
  AN->>CN: đăng nhập, xin mã liên kết
  CN-->>AN: mã dùng một lần, hết hạn sau vài phút
  AN->>TG: gửi mã cho bot
  GW->>TG: getUpdates, kết nối đi ra
  TG-->>GW: tin nhắn chứa mã
  GW->>CN: đổi mã lấy liên kết giữa chat-id và người dùng
  Note over AN,CN: Ra lệnh
  AN->>TG: lệnh hunt kèm mô tả
  TG-->>GW: cập nhật
  GW->>PO: người dùng này được chạy hunt không
  PO-->>GW: cho phép
  GW->>TG: hỏi lại ý định bằng nút bấm
  AN->>TG: bấm xác nhận
  TG-->>GW: callback kèm nonce
  GW->>JS: tạo run thay mặt người dùng
  JS-->>GW: mã run, đang chờ duyệt kế hoạch
  GW->>TG: thông báo mức C1 kèm liên kết console
  Note over AN,CN: Phê duyệt
  alt yêu cầu rủi ro thấp, mô tả trọn ở mức C1
    AN->>TG: bấm duyệt
    TG-->>GW: callback kèm nonce
    GW->>JS: quyết định với danh tính đã liên kết
  else rủi ro cao hoặc cần xem SPL và bằng chứng
    AN->>CN: mở liên kết, xem chi tiết, duyệt có xác thực tăng cường
    CN->>JS: quyết định
  end
  JS-->>GW: kết quả
  GW->>TG: thông báo mức C1
```

### 9.4 Phân quyền cho một lần search của agent

```mermaid
sequenceDiagram
  autonumber
  participant US as Người dùng
  participant AP as API
  participant PO as Policy engine
  participant EN as Động cơ điều tra
  participant GD as Query guard
  participant CB as Credential broker
  participant MC as Splunk MCP
  participant AU as Audit log
  US->>AP: khởi chạy điều tra trong phiên đã xác thực
  AP->>PO: chủ thể, hành động, tài nguyên
  PO-->>AP: allow kèm ràng buộc
  AP->>EN: run kèm grant gồm index, ngân sách, trần nhãn, hạn dùng
  Note over EN: Quyền của agent là giao của profile agent và quyền người khởi chạy
  EN->>PO: agent xin search index X với dạng truy vấn Y
  alt ngoài grant
    PO-->>EN: deny kèm lý do
    EN->>AU: ghi lần từ chối
  else trong grant nhưng cần người duyệt
    PO-->>EN: ask
    EN->>US: yêu cầu duyệt kèm digest của truy vấn
    US-->>EN: duyệt
  else trong grant
    PO-->>EN: allow
  end
  EN->>GD: SPL do code dựng
  GD-->>EN: ALLOW hoặc DENY
  EN->>CB: xin token theo phạm vi của grant
  CB-->>EN: token ngắn hạn, model không thấy
  EN->>MC: search
  MC-->>EN: kết quả
  EN->>AU: ghi truy vấn, cửa sổ, số dòng, người chịu trách nhiệm
```

### 9.5 Rò rỉ credential tới đặt lại mật khẩu

```mermaid
sequenceDiagram
  autonumber
  participant LC as Leak collector
  participant ST as Intel store
  participant ID as Danh tính (IdP, AD)
  participant EN as Động cơ điều tra
  participant AN as Analyst
  participant AB as Action broker
  participant SO as SOAR hoặc IdP
  LC->>ST: bản ghi rò rỉ khớp tên miền của tổ chức
  ST->>ST: lưu tối thiểu, gồm băm có khóa, nguồn, ngày lộ
  ST->>ID: tài khoản còn hoạt động, đặc quyền, MFA, ngày đổi mật khẩu
  ID-->>ST: thuộc tính tài khoản
  alt đã đổi mật khẩu sau ngày lộ và có MFA
    ST->>ST: finding mức thấp, đóng kèm lý do
  else còn rủi ro
    ST->>EN: threat brief, hỏi đăng nhập bất thường từ ngày lộ
    EN-->>ST: verdict và bằng chứng
    ST->>AN: finding kèm đề xuất đặt lại mật khẩu và thu hồi phiên
    AN->>AB: duyệt hành động
    AB->>SO: chạy playbook đã định nghĩa
    SO-->>AB: kết quả
    AB->>ST: đóng finding, ghi audit
  end
```

---

## 10. Lộ trình

Thời lượng dưới đây giả định 1 đến 2 người phát triển có AI hỗ trợ. Đây là ước
lượng để xếp thứ tự, không phải cam kết.

```mermaid
gantt
  title Lộ trình đề xuất
  dateFormat YYYY-MM-DD
  axisFormat %m/%Y
  section Nền
  P0 Củng cố nền            :p0, 2026-11-16, 3w
  section Nền móng dùng chung
  P1 Model nội bộ           :p1, after p0, 4w
  P2 Phân quyền bản đầu     :p2, after p0, 3w
  ChatOps bản đầu           :p2b, after p2, 2w
  section Năng lực mới
  P3 Intel và phơi nhiễm    :p3, after p1, 6w
  P4 Giám sát Tier 1        :p4, after p3, 6w
  P5 Tier 2 và ứng phó      :p5, after p4, 6w
  section Liên tục
  P6 Bộ đo và chưng cất     :p6, after p1, 18w
```

Mỗi giai đoạn P0 đến P3 và ChatOps đã được cắt thành thẻ việc có chữ ký hàm,
hợp đồng API, schema và danh sách test: xem [`spec/README.md`](spec/README.md)
(38 thẻ) và [`spec/HUONG-DAN.md`](spec/HUONG-DAN.md) (cách giao việc cho model
viết code). P4 và P5 có spec mức hợp đồng:
[`spec/P4-MONITOR.md`](spec/P4-MONITOR.md), [`spec/P5-RESPOND.md`](spec/P5-RESPOND.md).

### 10.1 Việc và tiêu chí hoàn thành theo giai đoạn

| Giai đoạn | Việc chính | Tiêu chí hoàn thành đề xuất |
|---|---|---|
| **P0. Củng cố nền** | Verdict phổ quát và aggregate phong phú hơn (mục 1 và 2 của ROADMAP); mã bí danh trong planner state; lưu trữ PostgreSQL; provider `openai-compatible` có JSON Schema; bộ đo bản đầu | Hunt quét web do model lái, không dùng planner kịch bản, ra đúng kết luận trên BOTSv1 ít nhất 4 trong 5 lần |
| **P1. Model nội bộ** | Dựng máy chủ suy luận; router theo nhãn; truy hồi tri thức; chạy bộ đo trên vài model ứng viên; chọn model | Model nội bộ đạt từ 95% action hợp lệ và giải đúng từ 80% kịch bản của bộ đo; log proxy cho thấy không dữ liệu C1 trở lên nào ra ngoài |
| **P2. Phân quyền bản đầu** | Người dùng và vai trò sau proxy xác thực; engine nhận chủ thể; run grant; audit chuỗi băm; bí mật rời `.env`; TLS và mở khỏi loopback | Hai người dùng khác vai trò chỉ thấy và làm được phần của mình; sửa tay một dòng audit thì bước kiểm chuỗi phát hiện |
| **ChatOps bản đầu** | Gateway, một hoặc hai adapter, liên kết danh tính, `/status`, `/cases`, `/hunt`, duyệt kế hoạch mẫu, outbox | Kiểm thử tự động xác nhận không mẫu tin nào vượt C1; mất mạng 10 phút không làm mất thông báo |
| **P3. Intel và phơi nhiễm** | Collector cho CVE List, KEV, EPSS, OSV, GHSA; kho; asset graph từ Splunk và SBOM; năm chiến lược khớp; ưu tiên; màn hình finding; tự sinh hunt; rò rỉ bản đầu | Trên lab BOTSv1: nhận ra máy chủ web chạy Joomla từ log, liệt kê CVE Joomla khớp, tự sinh hunt; collector chạy 7 ngày liên tục không lỗi |
| **P4. Giám sát Tier 1** | Intake, gom case, bốn dạng truy vấn mới, bảng điểm, case memory, màn hình hàng đợi, chế độ bóng | Chế độ bóng chạy trên luồng alert thật; có số liệu đồng thuận theo lớp; ít nhất một lớp đạt ngưỡng lên mức 1 |
| **P5. Tier 2 và ứng phó** | Đồ thị sự cố, phạm vi, dòng thời gian, soạn báo cáo, danh mục hành động, broker tới SOAR, duyệt hai người | Một sự cố mô phỏng đi trọn: case, phạm vi, báo cáo, đề xuất, duyệt hai người, SOAR thực thi, đóng |
| **P6. Liên tục** | Mở rộng bộ đo; chưng cất model; nhiều tenant; sẵn sàng cao; báo cáo tuân thủ | Theo nhu cầu |

### 10.2 Vì sao theo thứ tự này

- **P0 trước hết** vì ba thứ trong đó (mã bí danh, lưu trữ, ép schema) là nền
  cho mọi giai đoạn sau, và vì chưa có một run trọn vẹn do model lái thì chưa đo
  được gì.
- **P1 và P2 song song** vì không phụ thuộc nhau, và cả Intel lẫn Monitor đều
  cần cả hai.
- **Intel trước Monitor** vì ba lý do: dữ liệu chính là công khai nên không
  vướng pháp lý; phần lớn việc là tất định nên ít phụ thuộc chất lượng model; và
  nó tạo ra asset graph mà triage cần cho câu hỏi số 1.
- **ChatOps sớm** vì nhỏ, bạn cần, và chỉ phụ thuộc phân quyền bản đầu.
- **Ứng phó sau cùng** vì rủi ro cao nhất và cần mọi lớp rào chắn đã chạy ổn.

---

## 11. Đo lường

| Nhóm | Chỉ số | Dùng để |
|---|---|---|
| Model | Tỉ lệ action hợp lệ; tỉ lệ giải đúng kịch bản của bộ đo; thời gian mỗi lượt | Chọn và thay model |
| Chủ quyền | Số byte dữ liệu C1 trở lên qua proxy egress (mục tiêu: 0 với model ngoài) | Chứng minh tuân thủ |
| Triage | Tỉ lệ đồng thuận với analyst theo lớp; tỉ lệ bỏ sót trong mẫu kiểm; thời gian tới disposition | Quyết định mức tự động |
| Hàng đợi | Số alert trên một case; thời gian chờ; số case mỗi analyst xử lý | Đo giá trị thật |
| Intel | Thời gian từ lúc CVE công bố tới lúc có finding; tỉ lệ finding bị bác (dương tính giả); độ phủ inventory | Chất lượng khớp |
| Phơi nhiễm | Thời gian tới khi vá theo mức ưu tiên; số finding quá hạn | Hiệu quả vận hành |
| Hunt | Số hunt sinh từ tình báo; tỉ lệ có kết luận; số detection được duyệt | Vòng khép kín |
| Phân quyền | Số lần từ chối; số phê duyệt theo vai trò; kết quả kiểm chuỗi audit | Kiểm toán |

---

## 12. Rủi ro

| Rủi ro | Mức | Cách giảm |
|---|---|---|
| Model nội bộ vẫn không đủ tốt cho lập kế hoạch | Cao | Mười đòn bẩy ở 4.1.2; bộ đo quyết định; lối lùi là để người chọn bước, agent chỉ thực thi và tóm tắt |
| Inventory kém làm kết quả khớp CVE sai | Cao | Bắt đầu từ nguồn chắc (SBOM, gói hệ điều hành); mọi finding mang độ tin cậy và nguồn; đo tỉ lệ bị bác |
| Analyst tin máy, bấm duyệt không đọc | Trung bình | Hiển thị bằng chứng trước kết luận; kiểm mẫu; yêu cầu ghi lý do khi sửa; tự hạ mức khi đồng thuận tụt |
| Prompt injection qua log hoặc nội dung crawl | Trung bình | Mã bí danh; tập hành động đóng; model đọc dữ liệu riêng tư không có đường ra; tin nhắn dựng từ mẫu |
| Kênh chat vướng pháp lý hoặc bị chặn | Trung bình | Cổng trung lập kênh; console luôn là kênh chính |
| Phạm vi quá rộng so với nhân lực | Cao | Tiêu chí hoàn thành rõ cho từng giai đoạn; không mở giai đoạn mới khi giai đoạn trước chưa đạt |
| Nguồn dữ liệu lỗ hổng tiếp tục xáo trộn | Trung bình | Đa nguồn, khóa theo alias, kho thô cho phép chạy lại |
| Phụ thuộc MCP chỉ đọc để lấy alert | Thấp | Đọc từ index notable hoặc summary index theo con trỏ; cùng guard |
| Hãng lớn ra trợ lý AI cho SOC | Trung bình | Khác biệt của dự án: chạy tại chỗ, mở, kiểm toán được, có cổng người duyệt |

---

## 13. Việc cần bạn quyết định

Các câu trả lời dưới đây thay đổi kế hoạch; tôi đã đặt giả định cho từng câu để
tài liệu này viết được.

| Câu hỏi | Giả định đang dùng | Nếu khác thì đổi gì |
|---|---|---|
| Tổ chức đích thuộc lĩnh vực nào (ngân hàng, cơ quan nhà nước, doanh nghiệp)? | Doanh nghiệp | Ngân hàng và cơ quan nhà nước nên dùng chế độ Kín và có thêm yêu cầu của ngành |
| Có ngân sách GPU không, tại chỗ hay thuê trong nước? | Có ít nhất một GPU | Không có GPU thì P1 lùi lại; P3 vẫn làm được vì phần lớn là tất định |
| Đã có SOAR nào chưa? | Sẽ có | Chưa có thì P5 cần thêm một bộ thực thi tối thiểu hoặc chọn SOAR mã nguồn mở |
| Nguồn inventory nào sẵn có (CMDB, EDR, SBOM)? | Chỉ có Splunk | Có SBOM hay EDR thì khớp CVE chính xác hơn nhiều ngay từ đầu |
| Splunk có Enterprise Security không? | Không chắc | Có thì intake đọc notable và risk index; không thì cần summary index cho alert |
| Kênh chat nào được phép dùng? | Chưa rõ | Quyết định adapter làm trước |
| Có định thương mại hóa hay cung cấp dịch vụ cho bên khác? | Chưa | Có thì cần nhiều tenant và hỏi về điều kiện kinh doanh |
| Ngôn ngữ của báo cáo và giao diện? | Tiếng Việt cho báo cáo | Ảnh hưởng tới chọn model |

---

## 14. Nguồn tham khảo

**Đã tra cứu trong tháng 11/2026:**

- Luật An ninh mạng 2025: [văn bản](https://thuvienphapluat.vn/van-ban/Cong-nghe-thong-tin/Luat-An-ninh-mang-2025-so-116-2025-QH15-666020.aspx), [tóm tắt của EY](https://www.ey.com/vi_vn/technical/tax/tax-and-law-updates/luat-an-ninh-mang-2025-cua-viet-nam-cac-diem-chinh-va-yeu-cau-tuan-thu)
- Luật Bảo vệ dữ liệu cá nhân và Nghị định 356/2025: [LuatVietnam](https://luatvietnam.vn/dan-su/nghi-dinh-356-2025-nd-cp-quy-dinh-chi-tiet-luat-bao-ve-du-lieu-ca-nhan-422896-d1.html), [PwC](https://www.pwc.com/vn/vn/publications/2026/20260128-new-rules-personal-data-protection.pdf), [Ngân hàng Nhà nước](https://sbv.gov.vn/en/w/tri%E1%BB%83n-khai-thi-h%C3%A0nh-lu%E1%BA%ADt-b%E1%BA%A3o-v%E1%BB%87-d%E1%BB%AF-li%E1%BB%87u-c%C3%A1-nh%C3%A2n-1)
- Luật Dữ liệu và Nghị định 165/2025: [LuatVietnam](https://luatvietnam.vn/thong-tin/luat-du-lieu-2024-so-60-2024-qh15-380165-d1.html), [tóm tắt nghị định](https://hethongphapluat.com/nghi-dinh-165-2025-nd-cp-huong-dan-luat-du-lieu.html)
- NVD chuyển sang làm giàu theo rủi ro: [Help Net Security](https://www.helpnetsecurity.com/2026/04/16/nist-national-vulnerability-database-nvd-enrichment)
- Hợp đồng chương trình CVE: [The Record](https://therecord.media/cisa-extends-cve-program-contract-with-mitre)
- Telegram tại Việt Nam: [Việt Nam News](https://bizhub.vietnamnews.vn/viet-nam-moves-to-block-telegram-over-serious-legal-and-cybersecurity-violations-post376009.html), [Nhà Đầu Tư](https://nhadautu.vn/ap-dung-bien-phap-ky-thuat-de-ngan-chan-hoat-dong-telegram-tai-viet-nam-d96446.html), [nguồn thứ cấp về tình trạng 2026](https://vietnamspot.ru/en/blog/vietnam-telegram-block)
- Zalo Bot Platform: [tài liệu](https://bot.zaloplatforms.com/docs)
- Have I Been Pwned: [API v3](https://haveibeenpwned.com/API/v3), [tra theo tên miền](https://www.troyhunt.com/welcome-to-the-new-have-i-been-pwned-domain-search-subscription-service/)
- GPU trong nước: [Viettel Cloud AI-Native](https://vnexpress.net/viettel-cloud-ai-native-tich-hop-chip-nvidia-h200-5103394.html), [FPT AI Factory](https://diendandoanhnghiep.vn/fpt-trien-khai-ha-tang-ai-voi-nvidia-gpu-the-he-moi-phat-trien-ai-suy-luan-10175166.html)
- Ràng buộc đầu ra và gọi công cụ ở model mở: [Constraint Tax](https://arxiv.org/pdf/2606.25605)
- Xếp hạng gọi công cụ (chỉ mang tính định hướng): [BenchLM](https://www.benchlm.ai/best/tool-use)

**Tài liệu gốc để tra khi triển khai (chưa mở lại trong lần này):**

- [CVE List V5](https://github.com/CVEProject/cvelistV5), [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog), [EPSS](https://www.first.org/epss/), [OSV](https://osv.dev/), [GitHub Advisory Database](https://github.com/github/advisory-database), [CISA Vulnrichment](https://github.com/cisagov/vulnrichment)
- [CSAF](https://oasis-open.github.io/csaf-documentation/), [SSVC của CISA](https://www.cisa.gov/stakeholder-specific-vulnerability-categorization-ssvc), [CycloneDX](https://cyclonedx.org/), [Nuclei templates](https://github.com/projectdiscovery/nuclei-templates)
- [MITRE ATT&CK](https://attack.mitre.org/), [Sigma](https://github.com/SigmaHQ/sigma)
- [Telegram Bot API](https://core.telegram.org/bots/api), [vLLM](https://docs.vllm.ai/)
- Cảnh báo trong nước: [VNCERT](https://vncert.gov.vn/)
