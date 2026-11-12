# Hướng dẫn dùng bộ spec với Gemini

File này viết cho bạn, người điều phối. Các file còn lại trong `docs/spec/` và
`AGENTS.md` viết bằng tiếng Anh cho model đọc.

- [Bộ spec gồm gì](#bộ-spec-gồm-gì)
- [Chuẩn bị một lần](#chuẩn-bị-một-lần)
- [Giao một thẻ](#giao-một-thẻ)
- [Kiểm tra trước khi nhận](#kiểm-tra-trước-khi-nhận)
- [Thứ tự và mốc dừng](#thứ-tự-và-mốc-dừng)
- [Thay đổi hành vi bạn sẽ gặp](#thay-đổi-hành-vi-bạn-sẽ-gặp)
- [Điểm chưa kiểm chứng](#điểm-chưa-kiểm-chứng)
- [Việc cần bạn quyết định](#việc-cần-bạn-quyết-định)
- [Khi Gemini làm sai](#khi-gemini-làm-sai)

## Bộ spec gồm gì

| File | Vai trò |
|---|---|
| `AGENTS.md` (gốc repo) | Luật chung và vòng làm việc. Model đọc mỗi phiên |
| `docs/spec/README.md` | Mục lục và thứ tự 38 thẻ |
| `docs/spec/tasks/*.md` | 38 thẻ việc. Mỗi thẻ: kết quả, file được đụng, chữ ký hàm, luật đánh số, bảng test, điều kiện xong |
| `docs/spec/CONVENTIONS.md` | Cách viết module, test, route, view trong repo này |
| `docs/spec/GLOSSARY.md` | Mỗi thuật ngữ một nghĩa |
| `docs/spec/DATA-MODEL.md` | Toàn bộ DDL PostgreSQL (11 migration, 27 bảng; đã chạy thử trên PostgreSQL 17) |
| `docs/spec/API.md` | Hợp đồng REST của các route mới |
| `docs/spec/P4-MONITOR.md`, `P5-RESPOND.md` | Spec giai đoạn giám sát và ứng phó, mức hợp đồng; chưa tách thẻ |

Đã có sẵn trong repo để Gemini bám theo: bộ dựng test
`tests/support/scripted-splunk-provider.ts`, `web-estate.ts`,
`recording-planner.ts` và bài test mẫu
`tests/threat-hunting/scripted-estate.test.ts`.

## Chuẩn bị một lần

1. **Cho Gemini đọc `AGENTS.md`.** Gemini CLI mặc định đọc `GEMINI.md`. Thêm
   vào `.gemini/settings.json` của repo:

   ```json
   { "context": { "fileName": ["AGENTS.md", "GEMINI.md"] } }
   ```

   Nếu dùng công cụ khác, dán nội dung `AGENTS.md` vào phần chỉ dẫn hệ thống
   của nó.
2. **Commit bộ spec trước.** Mỗi thẻ kết thúc bằng việc so `git status` với
   danh sách file của thẻ; cây làm việc sạch thì phép so mới có nghĩa.
3. **Chạy PostgreSQL và đặt hai biến trong `.env`:** `SPLUNKTH_DATABASE_URL`
   cho console và `SPLUNKTH_TEST_DATABASE_URL` cho test (mỗi test tự tạo một
   schema riêng rồi xoá, nên hai biến có thể trỏ cùng một database). Client
   PostgreSQL nằm sẵn trong repo (`src/storage/postgres.ts`), không cài thêm
   gói nào.
4. **Ghi lại số test hiện tại** bằng hai lệnh. `npm test` chạy offline và báo
   các test cần database là *skipped*. `npm run test:db` nạp `.env` và chạy
   tất cả; đây là con số dùng để nghiệm thu các thẻ có đụng tới database.
   Ngày 12/11/2026: `npm run test:db` đạt 1456; `npm test` đạt 1431, phần cần
   database bị bỏ qua.

Năm thẻ đã được cài sẵn và không cần giao: **P0-01, P0-02, P0-03, P0-05,
P0-06**. Thẻ đầu tiên giao cho Gemini là **P0-04**. Mỗi thẻ đã cài có mục *As
built* ghi chỗ code khác thẻ.

## Giao một thẻ

Một thẻ một phiên mới. Phiên dài làm model yếu trôi khỏi luật. Lời giao:

```text
Implement the card docs/spec/tasks/P0-04-entity-aliases.md.
Follow the task loop in AGENTS.md. Change only the files the card lists.
When something outside the card must change, stop and report it.
Finish with: files changed, test count before and after, and anything in the
card you did not do, with the reason.
```

Không cần giải thích thêm. Nếu bạn thấy phải giải thích, đó là dấu hiệu thẻ
thiếu; sửa thẻ rồi giao lại thì các thẻ sau cũng được lợi.

Gemini Flash hợp với thẻ cỡ S và M. Với thẻ cỡ L hoặc rủi ro `high`, nên dùng
model mạnh hơn nếu có, hoặc giữ Flash và đọc kỹ diff.

## Kiểm tra trước khi nhận

| Việc | Lệnh hoặc cách |
|---|---|
| Chỉ đụng file trong thẻ | `git status --short` so với mục **Files** |
| Không thêm phụ thuộc | `git diff package.json`: mục `dependencies` vẫn trống |
| Typecheck sạch | `npm run typecheck` không in gì |
| Test đủ và đạt | `npm run test:db`; số đạt bằng số cũ cộng số dòng bảng **Tests**, không test nào của thẻ bị *skipped*. `npm test` (offline) vẫn không có lỗi |
| Test thật sự kiểm tra | Mở file test: mỗi dòng trong bảng có một `it(...)` và có `assert` trên giá trị, không phải `assert.ok(true)` |
| Điều kiện xong | Chạy từng lệnh trong **Done when** |
| Không hardcode dữ liệu | `grep -rn "botsv1\|acunetix\|joomla" src` không có dòng mới |

Thẻ có dòng *Review by a person* là thẻ đổi quyền hạn hoặc cách ra kết luận:
P0-05, P1-03, P2-02, P2-03, P2-04, CH-02, CH-04, P3-08, P3-09, P3-14. Đọc toàn
bộ diff của các thẻ này.

Git: `AGENTS.md` cấm agent commit. Bạn tự commit sau khi nhận, một commit một
thẻ.

## Thứ tự và mốc dừng

Làm theo đúng thứ tự trong `docs/spec/README.md`; thứ tự file đã là thứ tự phụ
thuộc. Bốn mốc nên dừng lại đo trước khi đi tiếp:

| Sau thẻ | Việc của bạn | Vì sao |
|---|---|---|
| P0-05 (đã cài sẵn, không cần giao) | Đã đo ngày 12/11/2026: hunt quét web trên BOTSv1 ra `supported` trong 96 giây, hai nguồn 192.168.250.100 và 192.168.2.50 là outlier cả về lượng lẫn độ rộng. Chạy lại khi đổi model | Đây là thẻ đổi cách ra verdict |
| P0-07 | Dựng 5 đến 10 kịch bản có đáp án, chạy `npm run eval` với model nội bộ định dùng | Số này quyết định model nào đủ dùng, trước khi đầu tư P1 trở đi |
| P2-05 | Bật `SPLUNKTH_AUTH=proxy` sau một reverse proxy thật, thử từng vai trò | Phân quyền chỉ có nghĩa khi thử bằng danh tính thật |
| P3-11 | Nạp một SBOM thật và chạy các nguồn | Xem finding có đúng với hệ thống của bạn không trước khi làm giao diện |

P4 và P5 chưa tách thẻ. Khi tới nơi, đưa `P4-MONITOR.md` cho một model mạnh và
yêu cầu tách thành thẻ theo đúng khuôn các thẻ hiện có.

## Thay đổi hành vi bạn sẽ gặp

| Sau thẻ | Điều thay đổi | Cần làm |
|---|---|---|
| đã cài (P0-01) | Đặt `MODEL_BASE_URL` hoặc `MODEL_API_KEY` thì console dùng model đó thay cho DeepSeek | Muốn giữ DeepSeek thì để trống hai biến này |
| đã cài (P0-02) | `MODEL_STRUCTURED_OUTPUT` mặc định `off` | Bật `json_object` nếu model hay bọc JSON trong văn bản; `json_schema` chỉ khi máy chủ model hỗ trợ strict |
| đã cài (P0-06) | Lưu trữ là PostgreSQL, cấu hình bằng `SPLUNKTH_DATABASE_URL`. Hiện chỉ có chỉ mục đồ thị liên-hunt nằm trong đó | Chưa cần sao lưu: chỉ mục là dữ liệu dẫn xuất, xoá bảng thì server dựng lại từ `runs/`. Không đặt biến này thì hunt vẫn chạy, hai route liên-hunt trả `503`. Host không phải loopback bắt buộc TLS có xác minh (`sslmode=verify-full`) |
| đã cài | `SPLUNKTH_MAX_APPROVAL_MODE` giới hạn chế độ duyệt cao nhất | Trên dữ liệu thật nên đặt `plan` cho tới khi allowlist index được rà soát |
| P0-04 | Planner mặc định thấy mã bí danh (`e1`, `e2`) thay cho IP, hostname | Không cần làm gì; muốn như cũ để gỡ lỗi thì đặt `SPLUNKTH_PLANNER_DISCLOSURE=values` |
| P1-03 | Chế độ mặc định là `sovereign`: chỉ có model ngoài thì hunt bị từ chối ngay lượt đầu với lý do `model routing refused` | Lab BOTSv1 dùng DeepSeek: đặt `SPLUNKTH_MODE=lab`. Dữ liệu thật: cấu hình `MODEL_LOCAL_BASE_URL` |
| P2-04 | Database bắt đầu chứa dữ liệu gốc (grant, rồi audit, intel, finding). Với `SPLUNKTH_AUTH=proxy`, server không khởi động nếu thiếu `SPLUNKTH_DATABASE_URL` | Đưa database vào kế hoạch sao lưu (`pg_dump` theo lịch). Chế độ một người dùng (`SPLUNKTH_AUTH=off`) vẫn chạy được không cần database, khi đó không có grant và audit |
| P2-06 | Bí mật có thể để trong file, ví dụ `MODEL_LOCAL_API_KEY_FILE=/run/secrets/model-key` | Chuyển dần khỏi `.env` khi lên production |
| P3-11 | Collector **không** tự chạy | Muốn chạy theo lịch thì đặt `SPLUNKTH_INTEL_SCHEDULE=on` |
| CH-04 | Bot không duyệt được yêu cầu, chỉ từ chối được | Đây là chủ ý: duyệt cần đọc SPL và bằng chứng, việc đó ở console |

## Điểm chưa kiểm chứng

Những chỗ spec dựa vào tài liệu bên ngoài mà tôi không gọi thử được. Thẻ tương
ứng đã bắt Gemini ghi vào báo cáo; bạn nên thử thật một lần.

| Thẻ | Điểm cần thử với dịch vụ thật |
|---|---|
| CH-05 | Zalo `getUpdates` trả `result` là một đối tượng hay một mảng; có tham số offset không. Adapter chấp nhận cả hai và tự chống trùng |
| P3-02 | URL EPSS `https://api.first.org/data/v1/epss?cve=…` và dạng trả về. Trang tài liệu EPSS trả 404 lúc tôi tra, nên URL này lấy từ hiểu biết sẵn có |
| P3-14 | Dạng trả về của `haveibeenpwned.com/api/v3/breacheddomain/<domain>` (cần khóa trả phí và xác minh tên miền); feed leak-site `api.ransomware.live/v2/recentvictims` tôi chưa tra lại, tên trường có thể khác |
| P2-02 | Tên header danh tính mặc định (`x-forwarded-user`, `x-forwarded-groups`) theo oauth2-proxy; đổi được bằng biến môi trường nếu proxy của bạn dùng tên khác |
| CH-04 | Tham số `link_preview_options` của Telegram `sendMessage` |
| P3-03, P3-04 | Đường dẫn `deltaLog.json` của cvelistV5 và `modified_id.csv` của OSV đã tra tài liệu trong phiên này, chưa tải thử |

Tình trạng pháp lý của Telegram tại Việt Nam vẫn chưa rõ (xem
`docs/HUONG-PHAT-TRIEN.md` mục 4.5.1). Zalo có máy chủ trong nước nên là kênh
nên bật trước cho dữ liệu thật.

## Việc cần bạn quyết định

| Trước thẻ | Quyết định | Mặc định trong spec |
|---|---|---|
| P1-02 | Model nội bộ nào, chạy ở đâu | Bất kỳ máy chủ tương thích OpenAI trên host nội bộ |
| P2-01 | Bảng vai trò có khớp tổ chức của bạn không | 8 vai trò theo mục 4.4.2 của bản hoạch định |
| P2-02 | Reverse proxy và nguồn danh tính | oauth2-proxy với IdP của tổ chức |
| P3-04 | Hệ sinh thái nào cần theo dõi | Không có; bạn liệt kê trong `OSV_ECOSYSTEMS` |
| P3-10 | Ngưỡng EPSS và hạn xử lý theo mức | 0,1; 2, 14, 60 ngày |
| P3-14 | Có mua khóa HIBP không | Không có khóa thì chỉ chạy nguồn leak-site |
| P4 | Sáu quyết định ở đầu `P4-MONITOR.md` | Có mặc định cho từng cái |
| P5 | SOAR nào, gọi bằng cách nào | Webhook có chữ ký |

## Khi Gemini làm sai

| Triệu chứng | Cách xử lý |
|---|---|
| Sửa file ngoài thẻ | Bỏ thay đổi đó (`git checkout -- <file>`), nhắc lại luật 1 trong `AGENTS.md`. Nếu file đó thật sự phải đổi, thẻ thiếu: sửa thẻ |
| Thêm gói npm | Bỏ. Dự án không có phụ thuộc runtime; thẻ nào cũng làm được bằng module có sẵn của Node |
| Dùng `enum`, `namespace`, thuộc tính tham số của constructor | Node chạy thẳng file `.ts` bằng cách bỏ kiểu nên các cú pháp đó lỗi lúc chạy. Mục *Gotchas* của `AGENTS.md` có cách viết thay thế |
| Test đạt nhưng không kiểm tra gì | Yêu cầu viết lại đúng cột **Expect** của bảng test |
| Tự ghép chuỗi SPL | Vi phạm luật 3. SPL chỉ sinh ở `spl-optimizer.ts` từ một `QueryIntent` |
| Sửa test cũ cho đạt | Chỉ chấp nhận khi thẻ ghi rõ file test đó trong **Files**. Ngoài ra là dấu hiệu làm hỏng hành vi cũ |
| Báo "xong" mà thiếu một dòng **Done when** | Chưa xong. Yêu cầu chạy đúng lệnh đó và dán kết quả |
| Kẹt vì thẻ mâu thuẫn với code | Ưu tiên code hiện có, ghi lại chỗ lệch, sửa thẻ. Thẻ được viết từ việc đọc code ở thời điểm tháng 11/2026 và code sẽ thay đổi sau mỗi thẻ |
