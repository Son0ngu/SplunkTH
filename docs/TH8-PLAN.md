# TH8 · Kế hoạch nâng cấp: đo đúng, hunt sâu, whitelist, tự học, giao diện Aurora

Tài liệu này là kế hoạch thực thi của đợt TH8 và được cập nhật trạng thái trong
lúc làm. Phần "Trạng thái" ở cuối ghi việc nào đã xong, việc nào để lại.

## 1. Mục tiêu

| # | Mục tiêu | Đo bằng |
|---|---|---|
| 1 | Hunt không bỏ sót thực thể nổi bật vì giới hạn hiển thị | Ngoại lai hạng 11 trở đi vẫn là entity và có trong sổ điều tra |
| 2 | Số đo dựa trên toàn bộ quần thể, không dựa trên 250 dòng đầu | Trung vị, cỡ quần thể, tổng do Splunk tính trong chính câu query |
| 3 | Analyst đặt được luật whitelist; entity whitelist vẫn hiện nhưng không bị đào sâu tự động | Luật theo tập giá trị, hợp nhất với known benign |
| 4 | Giữ đủ danh sách những gì hunt đã đo và đã điều tra; bấm để điều tra các kết quả xếp sau | Sổ điều tra không cắt, nút "Investigate" trên hunt đã xong |
| 5 | Hunt sâu bằng query tổng hợp, không bằng log thô | Hồ sơ entity: field, phân bố theo giờ, có mặt ở nguồn khác |
| 6 | Hệ thống học từ quyết định của analyst | Bài học từ finding được xác nhận, gợi ý cho hunt sau cùng kiểu |
| 7 | Ngân sách hunt cấu hình được tới 50 search | Biến môi trường, có trần |
| 8 | Giao diện Minimalism + Bento Grid + Aurora, giữ ba theme dark, light, graphite | Ảnh chụp ba theme |
| 9 | Kiểm chứng trên dữ liệu thật | 15 kịch bản BOTSv1 chưa từng chạy, chạy qua console, ảnh lưu ở `proofs/` |

## 2. Hiện trạng đã đo (trước TH8)

- **Điểm mù top 10.** `result-reducer.ts` chỉ biến 10 giá trị đầu mỗi field thành entity; `observationsFrom` chỉ đọc các entity đó. Chạy thử offline: 12 địa chỉ cao từ 10 lần trung vị, hạng 11 và 12 không thành entity.
- **Số đếm của mẫu đè lên số đếm thật.** Entity xuất hiện trước trong mẫu 100 sự kiện giữ số đếm 60 thay vì 29.000 của phép xếp hạng (`hunt-controller.ts`, phép gộp chỉ chèn khi chưa có).
- **Trung vị tính trên phần bị cắt.** Splunk trả tối đa 250 dòng; trung vị và "phần trong tổng" tính trên 250 dòng đó.
- **Dòng trả về từ Splunk thật đều là chuỗi.** Bộ rút gọn phân loại cột theo kiểu dữ liệu, nên các cột `dc_1`, `first_seen`, `last_seen` thành phân bố rác.
- **Whitelist chỉ có known benign** sinh từ kiểm tra routine, khớp đúng nguồn + field + giá trị, 30 ngày.
- **Summary cắt ở 12 entity và 10 nghi vấn**; không có danh sách đầy đủ.
- **Vòng đánh giá trước:** 6 kịch bản đã chạy, 24 kịch bản chưa từng chạy.

## 3. Nguyên tắc giữ nguyên

1. Model chỉ chọn hành động trong tập đóng; code dựng mọi câu SPL qua một builder và mọi search qua guard.
2. Logic viết theo vai trò và hình dạng dữ liệu; không tên index, sourcetype, sản phẩm hay giá trị của một sổ tay SOC nào trong `src/`.
3. Chưa biết thì ghi là chưa biết: search lỗi hoặc thiếu không thành kết luận âm.
4. Whitelist là nhãn: entity vẫn được xếp hạng và hiển thị. Điểm mới của TH8: entity có nhãn không bị đào sâu tự động; analyst bấm thì mới điều tra.
5. Kiểm tra tốn search theo từng entity chỉ chạy khi analyst bấm.
6. Không thêm phụ thuộc; chỉ dùng thư viện có sẵn của Node.

## 4. Các gói việc

### A. Đo đúng trên toàn quần thể

| Việc | Nơi sửa |
|---|---|
| A1. Builder thêm thống kê quần thể vào phép xếp hạng một field: `… \| stats … by G \| eventstats count as population_size median(count) as population_median sum(count) as population_total \| sort - count` | `planning/spl-optimizer.ts` |
| A2. Bộ rút gọn đọc các cột do builder viết theo tên (dòng là chuỗi), loại chúng và `dc_N`, `first_seen`, `last_seen` khỏi phân bố | `analysis/result-reducer.ts` |
| A3. Vị thế của entity tính trên quần thể thật khi có cột; khi Splunk trả đủ mọi dòng thì dùng trung vị tính tại chỗ (chính xác) | `analysis/result-reducer.ts` |
| A4. Entity mỗi field: 10 đầu bảng cộng mọi dòng từ 10 lần trung vị, tối đa 25; phần còn lại vào sổ điều tra | `analysis/result-reducer.ts` |
| A5. Phép gộp entity: số đo của phép xếp hạng toàn quần thể thay số đếm của mẫu | `autonomy/hunt-controller.ts` |
| A6. Danh sách entity đưa cho planner xếp nặng trước, có trần, phần dư là con số | `autonomy/hunt-controller.ts`, `planner-state.ts` |

Không đổi luật ngoại lai (từ 10 lần trung vị, quần thể từ 5). Với quần thể lớn, trung vị thật thấp hơn trung vị của 250 dòng đầu nên nhiều entity vượt ngưỡng hơn; trần 25 mỗi phép xếp hạng giữ cho danh sách của planner không phình, sổ điều tra giữ tất cả.

### B. Whitelist hợp nhất

| Việc | Nơi sửa |
|---|---|
| B1. Migration 12 `whitelist_rules`: tên, lý do, điều kiện (`none`, `isolated`), thành viên (JSON), trạng thái, người tạo, người duyệt, hạn | `storage/migrations.ts`, `docs/spec/DATA-MODEL.md` |
| B2. Kho luật và phép khớp: thành viên là địa chỉ hoặc CIDR thì khớp theo dải, còn lại khớp đúng giá trị | `runtime/whitelist-store.ts`, `analysis/whitelist.ts` |
| B3. Controller nhận luật đã duyệt; entity khớp luật hoặc known benign mang nhãn | `autonomy/hunt-controller.ts` |
| B4. Từ chối ở mức thực thi mọi bước đào sâu vào entity có nhãn (đọc bằng chứng, xếp hạng thu hẹp vào nó); không tính là hành động sai; seed do người chỉ định được miễn | `autonomy/hunt-controller.ts` |
| B5. Lời dặn planner và summary: nêu entity có nhãn chưa điều tra; kho luật không đọc được thì nói rõ | `autonomy/model/prompt.ts`, `autonomy/hunt-summary.ts` |
| B6. Route `GET/POST /api/whitelist`, `POST /api/whitelist/:id/(approve\|revoke)` kèm dòng phân quyền | `cli/frontend-server.ts`, `access/http-policy.ts` |
| B7. Trang Known benign thành trang Whitelist: luật, form đề xuất, mục routine | `frontend/js/views.js` |

### C. Sổ điều tra

| Việc | Nơi sửa |
|---|---|
| C1. Cuối hunt, controller xuất sổ: mọi dòng của mọi phép xếp hạng toàn quần thể kèm số đo, những entity đã thu hẹp, mô tả, đọc thô, và nhãn lúc hunt | `autonomy/hunt-summary.ts`, `autonomy/hunt-controller.ts` |
| C2. Ghi một lần thành `ledger.json` cạnh `run.json` | `runtime/run-store.ts`, `runtime/job-service.ts` |
| C3. `GET /api/hunts/:runId/ledger` phân trang, gộp lúc đọc với các lần điều tra sau và nhãn đang có hiệu lực | `cli/frontend-server.ts` |
| C4. Khối "Investigation ledger" trên trang hunt; thêm sheet vào file xuất | `frontend/js/views.js`, `export/hunt-export.ts` |

### D. Điều tra tiếp (hunt sâu do code dựng)

| Việc | Nơi sửa |
|---|---|
| D1. `POST /api/hunts/:runId/investigate` cho một entity của hunt đã xong | `cli/frontend-server.ts`, `access/http-policy.ts` |
| D2. Bộ chạy: mô tả field trên mẫu mới nhất của entity, phân bố theo giờ, đếm giá trị đó ở tối đa 3 nguồn khác mà hunt đã mở; không đọc log thô | `runtime/entity-investigator.ts` |
| D3. Kết quả ghi thành sự kiện `entity.investigated`, hiện trong sổ | `runtime/job-service.ts`, `runtime/types.ts` |
| D4. Nút trên từng dòng và nút "Investigate next 3" | `frontend/js/views.js` |

### E. Kiểm "cô lập" cho luật whitelist

Khi entity khớp luật có điều kiện `isolated` và nguồn đang xếp hạng có đúng hai field kiểu địa chỉ, controller chạy tối đa hai phép đếm (thành viên là nguồn với đích ngoài tập, và ngược lại). Kết quả: đúng, vỡ (thành viên nào), hoặc chưa kiểm chứng. Luật vỡ thì entity coi như chưa có nhãn.

### F. Hunt rộng hơn

| Việc | Nơi sửa |
|---|---|
| F1. Ngân sách cấu hình được: `SPLUNKTH_HUNT_MAX_SEARCHES` (mặc định 15, trần 50), số lượt planner và các trần con suy ra từ đó | `cli/hunt-run.ts`, `.env.example` |
| F2. Đầu mối mở cho planner: ngoại lai trên chiều brief nêu mà chưa được mô tả hay đọc | `autonomy/hunt-controller.ts` |

### G. Tự học

| Việc | Nơi sửa |
|---|---|
| G1. Bài học: khi analyst xác nhận một finding, lưu cách đọc brief, các câu hỏi và chuỗi phép đo đã dẫn tới entity đó | `runtime/hunt-memory-store.ts`, migration 13 |
| G2. Hunt sau có cùng cách đọc brief nhận tối đa hai bài học làm gợi ý; hiện trên thẻ plan | `autonomy/hunt-controller.ts`, `model/prompt.ts`, `frontend/js/views.js` |

### H. Giao diện

| Việc | Nơi sửa |
|---|---|
| H1. Token Aurora cho ba theme: nền chuyển sắc, bề mặt kính, viền mảnh | `frontend/styles/tokens.css` |
| H2. Lưới Bento cho Overview, trang hunt, các trang danh sách; tối giản chữ và viền | `frontend/styles/app.css`, `frontend/js/views.js` |
| H3. Khối sổ điều tra, trang Whitelist, thẻ bài học | `frontend/js/views.js` |

### I. Kiểm chứng trên lab

1. Vòng baseline: 15 kịch bản chưa từng chạy, trên `main` nguyên trạng.
2. Vòng sau khi làm: cùng 15 kịch bản, chạy qua console thứ hai (cổng riêng, thư mục trạng thái riêng, schema riêng), ảnh lưu `proofs/`.
3. Kịch bản sai thì sửa ở phép đo hoặc luật, không sửa bằng cách đưa đáp án vào code; chạy lại riêng kịch bản đó.

### J. Audit, tài liệu, phát hành

1. `npm run typecheck`, `npm test`, `npm run test:db`.
2. Rà phân quyền của mọi route mới, đường dựng SPL từ thành viên luật, và việc che bí mật.
3. Cập nhật USAGE, DESIGN, FRONTEND, API, DATA-MODEL, GLOSSARY, ROADMAP, README, hai card P0-03 và P0-05.
4. Commit theo từng gói, push branch, merge vào `main` bằng merge commit.

## 5. Thứ tự

A → B → C → D → F → G → H → I → sửa theo kết quả → E → J.

E xếp sau vì nó chạm sâu vào controller và không chặn các gói khác; nếu không kịp, luật `isolated` hiện trạng thái "chưa kiểm chứng" và phần này được ghi rõ là chưa làm.

## 6. Rủi ro phải kiểm trên Splunk thật

| Rủi ro | Cách xử lý |
|---|---|
| `median` của Splunk xấp xỉ khi có trên khoảng 1.000 giá trị khác nhau | Khi Splunk trả đủ mọi dòng thì dùng trung vị tính tại chỗ; ghi rõ trong tài liệu |
| `eventstats` vượt giới hạn bộ nhớ thì có dòng thiếu cột | Dòng nào thiếu cột thì coi như không có thống kê quần thể, quay về cách tính tại chỗ |
| Quần thể lớn làm nhiều entity vượt 10 lần trung vị | Trần 25 mỗi phép xếp hạng cho planner; sổ điều tra giữ tất cả |
| CIDR trong `field="a.b.c.d/nn"` | Chỉ dùng ở gói E; thử trên lab trước khi bật |
| Mô tả một entity lớn có thể quá thời gian | Mô tả trên mẫu mới nhất có giới hạn |

## 7. Trạng thái

| Gói | Trạng thái |
|---|---|
| Merge `poc` vào `main` | xong (`65aa99b`) |
| A. Đo đúng trên toàn quần thể | xong (`405c837`) |
| B. Whitelist hợp nhất | backend xong (`a3e8bc7`); trang console ở gói H |
| C. Sổ điều tra | backend xong (`384527e`); khối console ở gói H |
| D. Điều tra tiếp | backend xong (`384527e`); nút bấm ở gói H |
| E. Kiểm "cô lập" | xong (`4346717`) |
| F. Ngân sách và đầu mối mở | xong (`39ff33a`) |
| G. Tự học (bài học) | xong (`39ff33a`) |
| H. Giao diện | đang làm |
| I. Kiểm chứng trên lab | baseline đang chạy; vòng sau chờ gói H |
| J. Audit, tài liệu, phát hành | tài liệu backend xong (`c40194e`); audit đang chạy |

Phát sinh trong lúc làm:

| Việc | Vì sao | Commit |
|---|---|---|
| Model trả về rỗng thì hỏi lại trong cùng lượt | Vòng baseline: 2 trong 3 hunt đầu kết thúc `planner-error` sau bốn lượt liên tiếp không có chữ | `6001a26` |
| API từ chối mọi route không có dòng trong bảng phân quyền | Trước đó route thiếu dòng phân quyền sẽ mở cho mọi người đã đăng nhập; rà 95 cặp method/path thì hiện chưa route nào bị | `aaa499a` |
