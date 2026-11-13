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
| H. Giao diện | xong: token Aurora và lưới Bento cho ba theme (`cc86a37`, merge `38003cd`); khối sổ điều tra, thẻ bài học và trang Whitelist (`2154bd9`) |
| I. Kiểm chứng trên lab | xem mục 8 |
| J. Audit, tài liệu, phát hành | hai bản review độc lập (bảo mật, tính đúng) đã xử lý, xem mục 9; tài liệu cập nhật theo |

Phát sinh trong lúc làm:

| Việc | Vì sao | Commit |
|---|---|---|
| Model trả về rỗng thì hỏi lại trong cùng lượt | Vòng baseline: 2 trong 3 hunt đầu kết thúc `planner-error` sau bốn lượt liên tiếp không có chữ | `6001a26` |
| API từ chối mọi route không có dòng trong bảng phân quyền | Trước đó route thiếu dòng phân quyền sẽ mở cho mọi người đã đăng nhập; rà 95 cặp method/path thì hiện chưa route nào bị | `aaa499a` |
| Hành động bị từ chối được đưa lại cho planner ở lượt sau | Lỗi có sẵn trên `main`: planner không hề biết vì sao bị từ chối nên gửi lại đúng hành động cũ; vòng baseline có một hunt chết vì bốn lần liên tiếp thiếu `questionIds` | `9c9bab5` |
| Trần đầu ra của planner 16384 token, lời báo lỗi nói rõ reply dừng vì đâu | Vòng baseline mất 30 trên 126 lượt gọi vì reply rỗng; mỗi lượt rỗng dài đúng bằng thời gian sinh 4096 token, tức phần suy luận dùng hết trần | `6001a26`, `b128a08` |
| Trang trạng thái đọc cấu hình model như hunt đọc | Console cấu hình model qua `MODEL_*` vẫn báo "Model not-configured" | `5e04c54` |
| Sổ điều tra vào file xuất | Mục C4 | `c5a2694` |

## 8. Kết quả kiểm chứng trên lab

Bảng đầy đủ kèm ảnh từng run nằm ở `proofs/README.md` (ảnh không vào repository, xem `.gitignore`).

Cách đo: 15 kịch bản BOTSv1 chưa từng chạy, mỗi kịch bản một lần, ngân sách mặc định 15 search.

| Vòng | Code | Cách chạy |
|---|---|---|
| Baseline | `main` trước TH8 (`65aa99b`) | dòng lệnh `npm run eval` |
| Vòng TH8 | `68fa835` | form **Agent hunts** trên console thứ hai, không có database nên không có trí nhớ giữa các hunt |
| Chạy lại | `5d0ac91` | ba kịch bản vòng TH8 kết luận sai và một kịch bản rớt mạng |

| Kết quả | Baseline | Vòng TH8 | Sau khi chạy lại |
|---|---|---|---|
| Nêu đúng thực thể, đúng verdict | 4 | 7 | 7 |
| Nêu đúng thực thể, verdict `inconclusive` (người quyết định) | 4 | 2 | 3 |
| Thực thể đúng có trong danh sách nghi vấn hoặc sổ, chưa được nêu | 0 | 3 | 2 |
| Không nêu được hoặc nêu sai | 1 | 2 | 3 |
| Không chạy hết (planner hoặc nhà cung cấp) | 6 | 1 | 0 |
| Trong các dòng trên: verdict `supported` mà không thực thể nào được nêu nằm trong đáp án | 1 | 3 | 0 |
| Lượt gọi planner không trả lời | 80 trên 286 | 9 trên 253 | |
| Hành động bị từ chối | 14 | 4 | |

Những gì rút ra và đã sửa ngay trong đợt này (đều là luật tổng quát, không theo kịch bản):

| Quan sát trên lab | Sửa | Commit |
|---|---|---|
| Console có database cho hunt sau thấy "đã gặp trong 5 hunt khác, supported": lộ gợi ý giữa các kịch bản | Vòng đo chạy trên console không có database; ghi vào cách đo | — |
| Hunt về web shell nêu IP có lưu lượng lớn nhất thay vì script chỉ một client gọi | Lời dặn planner: với "thứ ít tác nhân dùng nhưng dùng nhiều", xếp hạng chính thứ đó kèm số tác nhân khác nhau trước khi thu hẹp | `68fa835` |
| Ba hunt kết luận `supported` sai nhờ luật "giá trị có ở hai nguồn là liên kết hai giai đoạn" | Liên kết chỉ được ghi nhận và đề xuất; luật bằng chứng không tự xác nhận một chuỗi giai đoạn | `8059554` |
| Brief "workstation tải từ site ngoài" bị đọc là tác nhân bên ngoài; "một lần" bị đọc là volume; quan hệ cha con của tiến trình bị đọc là liên kết | Lời dặn của bộ đọc brief nói rõ phía hành động là phía của tác nhân, hiếm không phải volume, quan hệ trong một bản ghi không phải liên kết | `f7deffe`, `8059554` |
| Finding đề xuất trên địa chỉ nội bộ khi brief nói tác nhân bên ngoài | Từ chối finding ở sai phía | `dcf7515` |
| Proxy của model rớt kết nối bốn lần liên tiếp | Chờ 2, 5, 12 giây rồi hỏi lại trong cùng lượt gọi | `56f4595` |
| Phép kiểm cô lập không chạy được trên nguồn có IP, MAC và bí danh của cùng một đầu | Chọn cặp field từ các field IP, bỏ bí danh | `140e92f` |
| Vẫn không chạy trên nguồn HTTP của lab: ba field IP (`c_ip`, `src_ip`, `dest_ip`) có mẫu khác nhau nên không field nào bị coi là bí danh | Hai đầu kết nối lấy từ vai trò nguồn và đích của mapping trước; cách đếm field IP chỉ là đường lùi. Chạy lại trên console: hai search của phép kiểm đều `ok`, luật `isolated` vỡ với bốn máy (20091, 576, 3 và 1 sự kiện với địa chỉ ngoài luật), các máy đó mất nhãn và được điều tra như thường | `14a342a` |
| Chi tiết điều tra mở trong hàng làm lệch bảng sổ; trang run đứng im khi một lần gọi API lỗi | Chi tiết mở dưới bảng; vòng theo dõi hỏi lại và báo khi dừng | `e50875d`, `5d0ac91` |
| Hunt từ observable dò hai giá trị trong một search (`"A" OR "B"`), nhận về một sự kiện, rồi ghi "also present" cho cả hai, cho phép trích search đó làm số đo của từng giá trị, và mô tả search là "A and B" | Giá trị cùng field, hoặc các giá trị cùng được lần theo, trong một search là các lựa chọn thay thế: không ghi liên kết cho riêng giá trị nào, search đó không tính là phép đo của riêng giá trị nào, và câu mô tả ghi `("A" or "B")` đúng như search được dựng. Kết quả rỗng vẫn nói được là không giá trị nào có mặt | `e856b7a` |

Kiểm chứng tính năng trên console thứ hai có database (schema riêng), ảnh và file kết quả ở `proofs/features/`:

| Tính năng | Đã làm trên trang | Kết quả |
|---|---|---|
| Bài học | Xác nhận một finding ngay trên trang run | Hunt sau của cùng kiểu brief được đưa một bài học, chỉ gồm hình dạng các search (không có giá trị nào của hunt trước) |
| Whitelist | Đề xuất và duyệt hai luật trên trang Whitelist, rồi hunt lại cùng brief | Thực thể thuộc luật vẫn có trong bảng với đủ số đo và nhãn, không bị điều tra tự động, và được nêu tên trong *Not established* |
| Sổ điều tra | Lọc theo nhóm, bấm *Investigate next 3* | Ba thực thể kế tiếp được điều tra (mô tả field, hoạt động theo giờ), kết quả mở dưới bảng |
| Luật `isolated` | Hunt lại trên commit `14a342a` | Hai search của phép kiểm chạy và có trong trace; bốn máy của luật bị thấy nói chuyện với địa chỉ ngoài luật nên mất nhãn trong hunt đó |
| Exploit intel | Dán một advisory, đọc thành 7 observable, duyệt, bấm *Start hunt* | Hunt thứ nhất lộ lỗi ở dòng cuối bảng trên. Hunt thứ hai, trên code đã sửa, kết thúc `inconclusive` với ba đề xuất cho người quyết định, trong đó có địa chỉ tấn công và file thực thi được chạy trên máy chủ web; bảng *Seed coverage* ghi từng giá trị đã tìm ở nguồn nào, khoảng thời gian nào |
| Ba theme | Chụp bốn trang ở `dark`, `light`, `graphite` | Không có lỗi trang ở bất kỳ bước nào |

Chưa giải quyết được, đã ghi vào `docs/ROADMAP.md`: brief về thứ hiếm hoặc một lần chưa có chiều đo riêng; chuỗi
"A rồi B trên cùng host" chưa đo được nên luôn kết thúc bằng đề xuất; kịch bản endpoint phải quét từng ngày của log
tiến trình rất lớn nên với 15 search thường không tới được ngày xảy ra sự kiện; cùng một máy dưới tên host và dưới
địa chỉ là hai thực thể.

## 9. Hai bản review độc lập và cách xử lý

Hai agent đọc 25 file đã đổi, một về bảo mật, một về tính đúng. Không có lỗi mức cao về chèn SPL, chèn SQL hay vượt
quyền. Các phát hiện đã kiểm chứng lại trong code trước khi sửa:

| Phát hiện | Xử lý | Commit |
|---|---|---|
| Bài học lưu câu hỏi kèm giá trị entity (`within src_ip="…"`) và đưa lại cho planner của hunt sau | Bài học chỉ giữ "hình dạng" của search: phép đo, field nhóm, tên field bị thu hẹp. Planner không thấy tiêu đề hunt cũ. Brief chưa đọc được thì không có bài học. Chỉ finding `supported` mới thành bài học | `31932bd` |
| Thành viên IPv6 như `::/32` khớp mọi địa chỉ IPv4 (đã thử bằng `BlockList` của Node) | Từ chối thành viên IPv6 chạm vùng `::ffff:0:0/96`; khớp theo đúng họ địa chỉ | `31932bd` |
| Nhãn khớp giá trị ở bất kỳ field nào (ví dụ user agent ghi một địa chỉ whitelist) | Địa chỉ và dải chỉ gắn nhãn ở field mà hồ sơ estate cho thấy chứa địa chỉ | `31932bd` |
| Giá trị chứa `"` làm guard từ chối mọi search nhắc tới nó | Bộ đọc term của guard hiểu `\"` và `\\` như builder viết | `bbd5a18` |
| Giá trị chứa `*` bị Splunk đọc là wildcard | Builder từ chối thu hẹp, loại trừ hay lần theo giá trị như vậy | `bbd5a18` |
| Luật `isolated` không được kiểm mà không nói; phép kiểm chạy ngoài sổ query và bước cấp phép | Mọi trường hợp chưa kiểm chứng đều ghi vào *Not established*; search của phép kiểm đi qua cấp phép, dừng khi hunt bị hủy, có trong trace | `31932bd` |
| Thành viên bị phát hiện ra ngoài vẫn giữ nhãn đã gắn trước đó | Bỏ nhãn cũ khi phép kiểm thấy luật vỡ | `31932bd` |
| Số đo trong bộ lọc thành "vị thế" của entity, không ghi bộ lọc | Entity và dòng sổ mang `within`; số đo toàn quần thể được ưu tiên và xếp trước | `31932bd` |
| Trung vị "độ đa dạng" của phép đo profile tính trên 250 dòng đầu | Search tự tính trung vị từng cột trên toàn quần thể | `1a6d19f` |
| Một lần thử không đọc được gì vẫn tính là đã điều tra | Chỉ search có kết quả mới tính | `31932bd` |
| Luật đã thu hồi vẫn hiện là đang hiệu lực trong sổ | Sổ đọc nhãn đang hiệu lực; chỉ dùng nhãn lúc hunt khi không đọc được kho luật | `31932bd` |
| Sổ điều tra và kết quả điều tra không qua bước che bí mật | Che như sự kiện của run; giá trị từng chứa bí mật không điều tra lại được | `31932bd` |
| Điều tra theo lệnh trả giá trị thật chỉ cần `hunt.start` | Cần thêm `data.unmask`; mỗi hunt một lần một lúc, tối đa 200 | `31932bd` |
| Kết quả rỗng không rõ lý do bị đọc là 0 | Chỉ "cửa sổ không có gì" (`no-data`) mới là 0 | `7858230` |
| Danh sách luật không giới hạn, tên luật đã thu hồi không dùng lại được nhưng thông báo nói ngược | Tối đa 200 luật chờ duyệt; sửa thông báo | `4fa8b24` |

Để lại, có ghi trong `docs/ROADMAP.md`:

- Thành viên là tên (tài khoản, host) khớp theo giá trị ở mọi field; cần luật có vai trò field.
- Kết quả bị cắt ở trần số dòng không được MCP client báo là `partial` (biểu thức thiếu cờ nhiều dòng, có từ trước
  TH8). Các nơi dùng hiện tự kiểm theo số dòng; bật lại cần rà từng nơi dùng, nên chưa đổi trong đợt này.
- Nhãn known benign của routine: verdict đầu tiên theo entity được giữ cho cả hunt khi cùng entity có ở hai nguồn.
