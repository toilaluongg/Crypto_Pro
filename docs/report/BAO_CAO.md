---
title: "KeyNonce Guard: phát hiện lỗi quản lý khóa, nonce và bộ sinh ngẫu nhiên trước khi phát hành"
subtitle: "Báo cáo cuối kỳ, NT219, Topic 03, mức cao học"
author: "[Họ tên, mã học viên]"
date: "24/12/2026"
lang: vi
---

# 1. Tóm tắt và phát biểu vấn đề

Thuật toán mật mã hiện đại hiếm khi bị phá trực tiếp. Hệ thống thường hỏng vì khóa nằm trong mã nguồn, nonce lặp lại sau khi dịch vụ khởi động lại, bộ sinh số ngẫu nhiên không dành cho mật mã, hoặc khóa đã hết hạn vẫn được dùng. Những lỗi này không làm chương trình chạy sai, nên kiểm thử chức năng không thấy.

KeyNonce Guard nhận mã nguồn, gói tin mạng, nhật ký truy cập khóa, cấu hình, danh mục khóa và SBOM của một hệ thống. Công cụ trả về các phát hiện có vị trí, mã CWE, bằng chứng và cách sửa, rồi chặn hoặc cho phép phát hành.

**Câu hỏi nghiên cứu.** Một agent dựa trên bằng chứng có phát hiện và phân loại lỗi khóa, nonce, RNG đáng tin hơn luật, thống kê hoặc LLM đứng riêng hay không?

**Trả lời ngắn, trong phạm vi các phép đo ở mục 11:**

- Luật tốt hơn hẳn kiểm định thống kê: 9/9 so với 1/9 kịch bản lỗi trên tập giữ lại.
- Trên các ca Java ngắn, LLM đứng riêng gần bằng luật: F1 0,959 so với 0,962. Ghép LLM vào không cải thiện F1 một cách có ý nghĩa.
- Khác biệt nằm ở độ tin cậy. Một dòng comment giả mạo làm LLM bỏ sót tới 7 trong 41 lỗi. Luật không đổi kết quả lần nào trong 164 lần thử với cùng các dòng đó.

- Trên tệp JavaScript của gói npm lạ, LLM bắt được nhiều lỗi cấy hơn (38/39 so với 29/39) nhưng báo nhầm nhiều và trả lời khác nhau giữa các lần hỏi ở 18/78 tệp.

Vì vậy thiết kế giữ luật xác định làm nơi ra kết luận. LLM chỉ giải thích.

**Đóng góp kỹ thuật chính**, trình bày ở mục 6 và mục 9:

- So sánh nonce giữa nhiều lần chạy, tiến trình và thiết bị mà không lưu giá trị nonce (9.4).
- Phân tích luồng giá trị qua hàm và qua tệp cho Python, diễn giải trừu tượng có ngữ cảnh cho Java và JavaScript/TypeScript (9.1, 9.2).
- Đọc PCAP từ khung tin tới nội dung đã giải mã, với bí mật bị thay bằng HMAC ngay khi đọc (9.3).
- Cây quyết định tách lỗi khai thác được khỏi dấu hiệu cần xác minh (9.5).
- Cổng phát hành biết báo mâu thuẫn giữa các nguồn và không cho PASS khi thiếu bằng chứng (9.9).

**Phạm vi.** Công cụ dùng cho môi trường trước production, với dữ liệu được phép kiểm tra. Báo cáo không tuyên bố độ chính xác trên hệ thống production và không tuyên bố một hệ thống là "an toàn".

# 2. Hệ thống và mô hình tin cậy

![Hình 1. Luồng dữ liệu và biên tin cậy. Mọi đầu vào ở bên trái đều được coi là không tin cậy.](figures/architecture.png){width=16cm}

| Biên | Dữ liệu đi qua | Kiểm soát |
|---|---|---|
| B1. Tệp tải lên | Mã nguồn, PCAP, log, SBOM, ZIP | Giới hạn kích thước và số tệp; chặn path traversal, symlink, ZIP lồng nhau; chỉ phân tích cú pháp, không chạy |
| B2. Mục tiêu mạng | Bắt tay TLS/SSH với máy được phép | Danh sách phạm vi có người cấp quyền, thời hạn và ngân sách; mặc định từ chối |
| B3. Nhà cung cấp LLM | Mã lý do, ID bằng chứng | Không gửi mã nguồn, khóa, nonce; văn bản tự do bị giữ lại; đầu ra phải đúng schema |
| B4. Kho bằng chứng | Phát hiện và bằng chứng trong SQLite | Chuỗi SHA-256; checkpoint ký ML-DSA-87 bằng khóa nằm ngoài cơ sở dữ liệu |
| B5. API | Trình duyệt hoặc CI | Bắt buộc token khi mở ra ngoài máy cục bộ |

**Giả định.** Máy chạy công cụ chưa bị chiếm. Người vận hành có quyền kiểm tra dữ liệu. Token API dùng chung, nên tên người duyệt do họ tự khai và chưa được xác thực.

# 3. Tài sản

| Tài sản | Tác động nếu mất | Cách bảo vệ trong công cụ |
|---|---|---|
| Khóa đối xứng, khóa riêng, mật khẩu của hệ thống được quét | Giải mã dữ liệu, giả mạo | Không lưu giá trị gốc; chỉ lưu fingerprint HMAC với khóa sinh mới cho mỗi lần quét |
| Trạng thái nonce và bộ đếm | Lộ keystream, giả mạo tag GCM | Đối chiếu fingerprint giữa các lần chạy, worker và thiết bị |
| TLS key log | Giải mã toàn bộ phiên đã bắt | Chỉ giữ trong RAM, xóa sau khi quét |
| Phát hiện và bằng chứng | Kết luận sai, phát hành nhầm | Chuỗi băm và chữ ký checkpoint |
| Mã nguồn tải lên | Lộ tài sản trí tuệ | Không chạy, không gửi cho LLM |
| Khóa API của LLM | Mất chi phí, lạm dụng | Chỉ nằm trong biến môi trường |

# 4. Mô hình kẻ tấn công

| Kẻ tấn công | Năng lực | Mục tiêu |
|---|---|---|
| Kẻ nghe và sửa mạng | Bắt, sửa, phát lại gói tin | Khai thác nonce lặp, hạ cấp TLS, lấy mật khẩu dạng rõ |
| Kẻ có mã nguồn hoặc artefact | Đọc repository, image, bản sao lưu | Lấy khóa hard-code |
| Người trong nội bộ có quyền KMS | Đọc hoặc xuất khóa hàng loạt | Lấy khóa mà không bị chú ý |
| Người nộp tệp độc hại | Kiểm soát nội dung tệp được quét | Làm treo công cụ, chạy mã, hoặc lừa công cụ bỏ qua lỗi |
| Kẻ sửa bằng chứng | Ghi được vào cơ sở dữ liệu | Xóa phát hiện trước khi phát hành |

Ngoài phạm vi: tấn công kênh kề, chiếm quyền máy chạy công cụ và lỗi trong bản thân thư viện mật mã chưa được công bố. Kẻ tấn công có máy tính lượng tử được xét ở hai chỗ: checkpoint dùng ML-DSA-87, và công cụ kiểm kê thuật toán trao đổi khóa trong bản bắt gói.

**Khi giả định thay đổi.** Bảng này cho biết kết luận nào còn đứng vững nếu kẻ tấn công mạnh hơn.

| Giả định bị phá | Còn giữ được | Không còn giữ được |
|---|---|---|
| Kẻ tấn công ghi được cơ sở dữ liệu | Phát hiện sửa đổi trước checkpoint gần nhất | Bằng chứng ghi sau checkpoint đó |
| Kẻ tấn công chiếm máy chạy công cụ | Checkpoint đã sao chép ra ngoài | Kết quả của các lần quét sau đó |
| Hệ thống được quét khai báo sai trong telemetry | Phát hiện dựa trên giá trị lặp | Phát hiện dựa trên tên bộ sinh hoặc hạn khóa |
| LLM bị chiếm quyền | Kết luận, mức độ và cổng phát hành | Chất lượng của lời giải thích |
| Kẻ tấn công có máy tính lượng tử | Chữ ký checkpoint, HMAC, chuỗi băm | Bí mật của phiên TLS dùng ECDHE đã bị ghi lại |

# 5. Yêu cầu bảo mật

Tám yêu cầu dưới đây lấy từ đề tài. Phụ lục A nối từng yêu cầu với mối đe dọa, công cụ, kiểm thử, kết quả và rủi ro còn lại.

| Mã | Yêu cầu |
|---|---|
| SR-01 | Khóa và dữ liệu ngẫu nhiên đến từ cơ chế được chấp nhận; không dùng AI để sinh bí mật |
| SR-02 | Vòng đời và chủ sở hữu khóa quan sát được, đúng chính sách |
| SR-03 | Bất biến của nonce giữ được khi khởi động lại, chạy song song và thử lại |
| SR-04 | Lỗi dùng sai mật mã được phân loại bằng CWE phù hợp |
| SR-05 | Chỉ khẳng định CVE khi có đúng thành phần và đúng phiên bản |
| SR-06 | Chỉ gán kỹ thuật ATT&CK khi có sự kiện chứng minh |
| SR-07 | Hành động của agent được cấp quyền, có giới hạn, có ghi lại |
| SR-08 | Phát hiện nghiêm trọng cần kiểm tra lại và người duyệt trước khi phát hành |

# 6. Kiến trúc bảo mật

## 6.1. Mục tiêu và năm quyết định thiết kế

Công cụ phải trả lời một câu hỏi cụ thể: bản build này có được phát hành không, và dựa vào bằng chứng nào. Từ đó có bốn mục tiêu thiết kế: kết luận lặp lại được, truy ngược được về dữ liệu gốc, không làm lộ bí mật của hệ thống được quét, và nói rõ phần nào chưa xem được.

| Quyết định | Phương án bị loại | Lý do | Cái giá phải trả |
|---|---|---|---|
| Luật xác định là nơi duy nhất ra kết luận | LLM tự đánh giá, hoặc lấy điểm trung bình của luật và LLM | Cùng đầu vào cho cùng kết quả; nội dung trong tệp không thuyết phục được luật | Chỉ thấy những gì luật mô tả |
| Không chạy đầu vào | Chạy thử mã trong sandbox | Bỏ hẳn rủi ro thực thi mã lạ | Không thấy giá trị chỉ có lúc chạy; PCAP và telemetry bù một phần |
| Đối chiếu nhiều nguồn và nhiều lần chạy | Chấm từng tệp riêng | Lỗi lặp nonce sau khởi động lại không nằm trong một tệp nào | Người dùng phải nộp dữ liệu của ít nhất hai lần chạy |
| Thay bí mật bằng HMAC ngay khi đọc | Lưu giá trị gốc rồi che khi hiển thị | Cơ sở dữ liệu và báo cáo bị lộ thì cũng không lộ khóa | Hai lần quét riêng không đối chiếu được với nhau |
| Thiếu dữ liệu thì không cho PASS | Coi không có phát hiện là đạt | Người nộp không thể "sửa lỗi" bằng cách bỏ bớt tệp | Kết quả hay gặp là CONDITIONAL, cần thêm việc |

## 6.2. Kiến trúc phân lớp

Mã nguồn chia năm lớp. Lớp trên gọi lớp dưới; lớp phân tích không biết gì về giao diện hay LLM. Mọi bộ phân tích trả về cùng một kiểu `Finding`, nên thêm một loại đầu vào không phải sửa cổng phát hành.

![Hình 2. Năm lớp và các mô đun chính trong `src/keynonce_guard`.](figures/layers.png){width=16cm}

| Bộ phân tích | Đầu vào | Kỹ thuật chính | Mục |
|---|---|---|---|
| `analyzer.py`, `py_policy.py`, `py_counter.py` | Python | Cây cú pháp, nguồn gốc giá trị, tóm tắt hàm | 9.1 |
| `java/` | Java | Diễn giải trừu tượng có ngữ cảnh lời gọi | 9.2 |
| `js/` | JavaScript, TypeScript (Node.js) | Diễn giải trừu tượng theo closure, đối tượng và mô đun | 9.2 |
| `capture/` | pcap, pcapng, TLS key log | Ghép luồng, giải mã, nhận giao thức theo nội dung | 9.3 |
| `rng/`, `telemetry.py` | Sự kiện khóa và nonce (JSONL) | Luật theo trạng thái | 9.4 |
| `deps/` | SBOM, lockfile | So phiên bản với dải ảnh hưởng | 9.6 |
| `hunt/` | Log truy cập khóa | Cửa sổ trượt và baseline | 9.7 |
| `config_scan.py`, `keylifecycle.py` | Cấu hình TLS/SSH, danh mục khóa | Đọc theo cú pháp từng loại, so với chính sách | 9.8 |

## 6.3. Đường đi của một phát hiện

Hình 3 là một lần chạy thật trên gói mẫu `release-1.4.0.zip`. Dịch vụ giữ bộ đếm nonce trong RAM, nên sau khi khởi động lại nó mã hóa lại với nonce 1, 2, 3 dưới cùng một khóa.

![Hình 3. Từ hai tệp PCAP tới kết luận FAIL. Số thứ tự gói và fingerprint lấy từ kết quả thật.](figures/finding-path.png){width=16cm}

Không tệp nào tự nó cho thấy lỗi: trong mỗi lần chạy, mọi nonce đều khác nhau. Lỗi chỉ hiện ra khi hai tệp được xét chung với cùng một khóa HMAC. Bằng chứng ghi lại có dạng sau (rút gọn):

```
rule_id:       KN004
target_digest: sha256:39acdec9…          (digest của bộ tệp đầu vào)
reason_codes:  KEY_NONCE_PAIR_REPEATED_ON_WIRE
algorithm:     AES-256-GCM
run1/02-encrypt-decrypt.pcapng        gói 10   nonce hmac-sha256:708ddbb6…
run2/04-after-service-restart.pcapng  gói 10   nonce hmac-sha256:708ddbb6…
```

Người duyệt mở đúng gói số 10 của hai tệp bằng Wireshark là kiểm lại được, không cần tin công cụ.

## 6.4. Mô hình dữ liệu

![Hình 4. Các bảng chính trong SQLite. Bảng bằng chứng chỉ thêm, không sửa.](figures/data-model.png){width=16cm}

Ba điểm trong mô hình này phục vụ trực tiếp cho yêu cầu bảo mật.

- **Kết luận tách khỏi bằng chứng.** Ý kiến người duyệt là một bản ghi mới trong chuỗi, phát hiện gốc không bị sửa. Cổng đọc ý kiến gần nhất.
- **Lời LLM nằm ở bảng riêng.** Xóa cả bảng `ai_explanations` thì mọi kết luận vẫn như cũ.
- **Phần chưa đọc được cũng được lưu.** `scan_metadata` giữ giao thức chưa phân tích, phiên không giải mã được và phụ thuộc không tra được. Cổng dùng các dữ kiện này để không cho PASS.

Trạng thái của một phát hiện cho biết nó dựa vào đâu:

| Trạng thái | Nghĩa | Ai đặt |
|---|---|---|
| `static_suspicion` | Thấy trong mã nguồn, cấu hình hoặc danh sách phiên bản | Luật |
| `needs_review` | Có dấu hiệu, thiếu dữ kiện để khẳng định | Luật |
| `dynamic_confirmed` | Thấy chính sự kiện trong PCAP, telemetry hoặc phép thử | Luật |
| `retest_pending`, `fixed`, `not_fixed` | Đang chờ quét lại, hết hoặc vẫn còn | Bước kiểm tra lại |

## 6.5. Luồng đánh giá một bản phát hành

Đầu vào là một gói bằng chứng của một bản build. Đầu ra là kết luận cho từng SR, danh sách vấn đề kèm cách kiểm tra lại, và cổng phát hành cho người duyệt ký.

![Hình 5. Mười bước của một lần đánh giá.](figures/steps.png){width=16cm}

| Bước | Đầu vào | Đầu ra |
|---|---|---|
| 1. Phạm vi | `target.yaml`: bản build, môi trường, người cho phép, hạn | Được chạy, hoặc dừng và ghi nhật ký |
| 2. Kiểm kê | Mọi tệp trong gói | Loại tệp, thư viện mật mã mã nguồn dùng |
| 3. Kế hoạch | SR‑01–SR‑08, tệp có sẵn | 15 kiểm tra: chạy được hoặc thiếu đầu vào |
| 4. Tĩnh, cấu hình | Mã nguồn, cấu hình, danh mục khóa | Phát hiện kèm CWE |
| 5. Lúc chạy | PCAP nhiều lần chạy, telemetry, kết quả test | Phát hiện quan sát trực tiếp |
| 6. CVE | SBOM | CVE đúng phiên bản, cờ KEV |
| 7. Săn tìm | Log truy cập, baseline | Giả thuyết kèm ATT&CK |
| 8. Hợp nhất | Mọi phát hiện | Vấn đề, mức tin cậy, mâu thuẫn |
| 9. Kiểm tra lại | Lần đánh giá trước | Đã sửa, còn lại, mới, chưa kiểm tra lại |
| 10. Cổng | 15 kiểm tra, mâu thuẫn | PASS, CONDITIONAL, FAIL và chữ ký người duyệt |

Kế hoạch ở bước 3 là bảng cố định, không do LLM sinh, để hai lần chạy cùng đầu vào cho cùng kết quả. Các bước 8 đến 10 là hàm thuần trên dữ liệu đã lưu và được tính lại mỗi lần mở báo cáo, nên ý kiến duyệt mới có hiệu lực ngay.

**Vai trò của agent.** Đề tài yêu cầu một agent có kiểm soát. Ở đây bộ lập kế hoạch chọn kiểm tra theo SR, bộ điều phối gọi các bộ phân tích, bộ kiểm chứng hợp nhất bằng chứng, và người duyệt đứng ở cổng. Mỗi hành động đều được ghi vào nhật ký kèm lý do cho phép hoặc từ chối.

## 6.6. Kiểm soát tại các biên tin cậy

| Biên | Cơ chế trong mã | Giới hạn mặc định |
|---|---|---|
| B1. Tệp nén | Đếm byte khi đang giải nén, không tin kích thước ghi ở header; từ chối link, đường dẫn thoát thư mục và không mở tệp nén lồng nhau | 5.000 tệp; tỉ lệ nén 200 |
| B1. Mã nguồn | Chỉ dựng cây cú pháp; đếm số nút | 3 triệu nút |
| B1. PCAP | Giới hạn số gói, số byte mỗi luồng; một gói hỏng chỉ mất chính nó | 256 MiB; 1 triệu gói; 8 MiB mỗi luồng |
| B2. Thăm dò mạng | Mặc định từ chối; phân giải tên một lần rồi nối đúng địa chỉ đó, nên đổi DNS giữa chừng không chuyển hướng được | 64 kết nối; 2 lần mỗi giây; dải mạng tối đa 1.024 địa chỉ |
| B3. LLM | Lọc hai chiều, xem mục 9.11 | Thử lại 1 lần |
| B4. Kho bằng chứng | Chuỗi băm và chữ ký, xem mục 9.10 | Không áp dụng |
| B5. API | Không có token thì chỉ mở được trên `127.0.0.1`; cookie `HttpOnly`, `SameSite=Strict` | Token từ 16 ký tự |

## 6.7. Triển khai và vận hành

Công cụ là một tiến trình Python duy nhất với một tệp SQLite, đóng gói bằng Docker và chạy bằng tài khoản không phải root. Nhóm chọn cách này thay cho nhiều dịch vụ vì dữ liệu đầu vào nhạy cảm: ít thành phần thì ít chỗ để lộ, và chạy được trong mạng không có Internet (`KNG_OFFLINE`).

Cùng một lõi có ba cách dùng: giao diện web cho người duyệt, API cho hệ thống khác, và dòng lệnh cho CI. Lệnh `keynonce-guard ci` ghi SARIF và trả mã lỗi khi cổng chạm ngưỡng, nên có thể chặn một pipeline mà không cần viết thêm gì.

# 7. Yêu cầu mật mã

| Mã | Yêu cầu | Lý do |
|---|---|---|
| CR-01 | Khóa sinh từ CSPRNG hoặc DRBG được duyệt, có ghi nguồn entropy | Khóa đoán được làm mất mọi bảo đảm phía trên |
| CR-02 | Khóa có loại, chủ, mục đích, hạn dùng và trạng thái | Khóa hết hạn hoặc dùng chung mục đích mở rộng thiệt hại |
| CR-03 | Quy tắc nonce gắn với từng thuật toán | GCM cần duy nhất, CBC cần không đoán được, SIV chịu được lặp |
| CR-04 | Salt, token và mã phiên dùng nguồn ngẫu nhiên an toàn | `random` của Python khôi phục được trạng thái từ đầu ra |
| CR-05 | Truy cập bí mật theo quyền tối thiểu | Giảm thiệt hại khi một danh tính bị chiếm |
| CR-06 | Khóa gốc không vào prompt, log hoặc tập huấn luyện | Dữ liệu đã gửi đi không thu hồi được |
| CR-07 | Phụ thuộc mật mã kiểm kê được tới đúng phiên bản | Không có phiên bản thì không kết luận được CVE |

# 8. Thiết kế mật mã và lựa chọn cơ chế

## 8.1. Bất biến theo thuật toán mà công cụ kiểm tra

| Cơ chế | Bất biến | Hậu quả khi vi phạm | Luật |
|---|---|---|---|
| AES-GCM, ChaCha20-Poly1305 | Nonce không lặp dưới một khóa; 96 bit | Lộ XOR của bản rõ; với GCM, khôi phục được khóa xác thực | KN003, KN004, KN008, KN026 |
| AES-CBC | IV không đoán được | Đoán bản rõ bằng bản rõ chọn trước | KN002, KN003 |
| ECDSA, DSA | k bí mật, đều và không lặp | Khôi phục khóa riêng | KN007 |
| PBKDF2 | Salt ngẫu nhiên, đủ vòng lặp | Bẻ khóa ngoại tuyến bằng bảng tính sẵn | KN033 |
| RSA, DH, ECC | Từ 2048 bit; đường cong từ 224 bit | Phân tích số hoặc tính logarit rời rạc | KN034 |
| AEAD, JWT | Kiểm tra tag hoặc chữ ký trước khi dùng dữ liệu | Chấp nhận dữ liệu giả mạo | KN005, KN035 |

Ngưỡng 1.000 vòng lặp là mức sàn của SP 800-132, dùng để giảm báo nhầm. Phần khuyến nghị của luật nêu mức cao hơn nhiều, từ 600.000 vòng với PBKDF2-HMAC-SHA256 theo OWASP.

## 8.2. Chọn cách tránh lặp nonce

Khi báo KN004 hoặc KN026, cách sửa phụ thuộc vào việc hệ thống có giữ được trạng thái hay không.

| Phương án | Điều kiện để an toàn | Khi nonce lặp | Đánh đổi |
|---|---|---|---|
| AES-GCM, nonce ngẫu nhiên 96 bit | Tối đa 2^32^ thông điệp mỗi khóa (SP 800-38D) | Lộ XOR bản rõ và khóa xác thực | Đơn giản; phải đếm và đổi khóa |
| AES-GCM, bộ đếm | Bộ đếm được lưu bền trước khi dùng; mỗi tiến trình một dải riêng | Như trên | Không giới hạn bởi xác suất trùng; dễ hỏng khi khôi phục bản sao lưu |
| AES-GCM-SIV (RFC 8452) | Nonce nên duy nhất | Chỉ lộ việc hai thông điệp giống nhau | Phải đọc thông điệp hai lượt, không mã hóa theo luồng được |
| XChaCha20-Poly1305 | Nonce ngẫu nhiên 192 bit | Lộ XOR bản rõ; giả mạo được với nonce đó | Xác suất trùng không đáng kể; chưa phải chuẩn NIST |

Với dịch vụ khởi động lại thường xuyên hoặc chạy nhiều bản sao, nhóm ưu tiên khóa mới cho mỗi tiến trình. Nếu không làm được thì dùng GCM-SIV, vì hậu quả khi trạng thái bị mất nhẹ hơn hẳn.

## 8.3. Mật mã trong chính công cụ

| Nhu cầu | Cơ chế | Phương án đã cân nhắc |
|---|---|---|
| Nhận ra khóa hoặc nonce trùng mà không lưu giá trị | HMAC-SHA-256, khóa ngẫu nhiên riêng cho mỗi lần quét | Băm trực tiếp: đoán ngược được với giá trị ít entropy |
| Phát hiện bằng chứng bị sửa | Chuỗi SHA-256, mỗi bản ghi chứa digest bản ghi trước | Chỉ băm từng bản ghi: không thấy bản ghi bị xóa |
| Chống người ghi được DB dựng lại cả chuỗi | Chữ ký ML-DSA-87 trên đầu chuỗi, khóa ở ngoài DB | Ed25519: chữ ký nhỏ hơn, nhưng không chống được máy tính lượng tử với bằng chứng lưu lâu |
| So sánh token API | So sánh hằng thời gian | So sánh chuỗi thường: rò rỉ qua thời gian |

Đánh đổi đã chấp nhận: fingerprint đổi khóa sau mỗi lần quét, nên hai lần quét độc lập không đối chiếu được với nhau. Người dùng cần đưa các lần chạy vào cùng một bộ. Bằng chứng ghi sau checkpoint gần nhất chưa được chữ ký bảo vệ.

# 9. Kỹ thuật sử dụng và triển khai

Mỗi mục dưới đây trình bày vấn đề, cách làm, và chỗ kỹ thuật đó không giải quyết được. Tên mô đun nằm trong ngoặc để đối chiếu với mã.

## 9.1. Phân tích Python: nguồn gốc giá trị và tóm tắt hàm

**Vấn đề.** Tìm chuỗi `AESGCM` không nói lên điều gì. Câu hỏi là giá trị đi vào vị trí nonce được tạo ra từ đâu, và nó thường được tạo ở một hàm hoặc tệp khác.

**Cách làm** (`analyzer.py`). Công cụ đi qua cây cú pháp và gán cho mỗi biểu thức một giá trị trừu tượng gồm nguồn gốc, độ dài và nơi sinh ra. Nguồn gốc là một trong chín nhãn: không rõ, literal, hằng số, ngẫu nhiên an toàn, ngẫu nhiên yếu, từ thời gian, bộ đếm, từ bên ngoài, dẫn xuất.

Với mỗi hàm, công cụ tính một bản tóm tắt: hàm trả về loại giá trị nào, và tham số nào chảy tới vị trí khóa, nonce hoặc khóa MAC. Hàm gọi hàm nên việc tính lặp tối đa ba lượt, dừng sớm khi không bản tóm tắt nào đổi. Tóm tắt của mọi tệp được gộp vào một chỉ mục import, nên phân tích đi qua được ranh giới tệp.

![Hình 6. Lỗi nằm sau một hàm bọc. Ví dụ này đã chạy thật qua công cụ.](figures/python-analysis.png){width=16cm}

Trong Hình 6, bản thân `seal` không sai. Tóm tắt của nó cho biết tham số `iv` là nonce, nên lỗi được báo tại dòng gọi, nơi hằng số được truyền vào. Công cụ xếp ca này là "Cần xác minh", vì chưa rõ khóa có dùng cho nhiều nội dung không.

Hai phần bổ sung dùng cùng cây cú pháp:

- **Giá trị cụ thể** (`py_policy.py`). Kiểm tra thuật toán cần biết đúng chữ `"md5"` hay số `1024`. Bộ này tra mọi biểu thức mà một tên có thể mang, với ngân sách 4.000 bước cho mỗi câu hỏi.
- **Bộ đếm trong RAM** (`py_counter.py`, luật KN036). Bộ đếm bắt đầu từ 0 là đúng nếu mỗi phiên có khóa mới, như TLS hay SSH. Vì vậy luật chỉ báo khi có dấu hiệu khóa sống lâu hơn bộ đếm: bộ đếm thuộc cả tiến trình còn khóa đến từ bên ngoài, hoặc khóa được đọc từ tệp hay kho khóa.

**Giới hạn.** Reflection, giá trị nạp từ cấu hình ngoài và thư viện không kèm mã cho nhãn "không rõ". Nhãn này không sinh cảnh báo, nên lỗi ở đó bị bỏ sót chứ không bị báo nhầm.

## 9.2. Phân tích Java và JavaScript: diễn giải trừu tượng có ngữ cảnh

**Vấn đề.** API mật mã của Java nhận chuỗi như `"AES/GCM/NoPadding"`. Chuỗi này hay được ghép từ field, `Map` hoặc nhánh `if`. Tóm tắt hàm theo nguồn gốc không đủ; cần biết giá trị cụ thể.

**Cách làm** (`java/`). Bộ diễn giải chạy trên cây cú pháp của tree-sitter, không chạy trên JVM. Mỗi giá trị là một tập tối đa 12 khả năng: hằng số đã biết, dữ liệu tính từ hằng số, từ `SecureRandom`, từ nguồn yếu, tham chiếu đối tượng, hoặc không rõ. Có ba điểm chính.

- **Theo ngữ cảnh lời gọi.** Phương thức của dự án được mở tại từng nơi gọi với đúng đối số ở đó, sâu tối đa 14 tầng. Hai nơi gọi khác nhau không bị trộn vào nhau.
- **Chỉ đi nhánh có thể xảy ra.** Điều kiện là hằng số thì chỉ theo một bên. Nếu không, hai trạng thái được chạy riêng rồi gộp.
- **Mô hình JCA** (`jca.py`). Các lời gọi `Cipher`, `IvParameterSpec`, `PBEKeySpec`, `SecureRandom` được mô tả bằng tay. Lời gọi lạ trả về "không rõ".

```
private byte[] iv = new byte[12];            // mảng toàn byte 0
byte[] seal(SecretKeySpec key, byte[] data) throws Exception {
    String mode = "AES/GCM/NoPadding";
    if (mode.contains("ECB")) { mode = "DES"; }   // nhánh chết: không báo DES
    Cipher c = Cipher.getInstance(mode);
    c.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(128, iv));   // KN003
    return c.doFinal(data);
}
```

Chạy ví dụ trên cho đúng một phát hiện: KN003 tại dòng tạo `GCMParameterSpec`. Một công cụ chỉ khớp chuỗi có thể báo cả `DES`.

**Kiểm soát thời gian chạy.** Mở mọi lời gọi có thể bùng nổ theo cấp số nhân. Mỗi điểm vào có ngân sách 10.000 bước và cả lượt quét có 3 triệu bước. Hết ngân sách thì phương thức được đọc lại mà không theo lời gọi, và báo cáo ghi rõ có bao nhiêu điểm vào bị đọc nông.

**JavaScript và TypeScript** (`js/`). Phần này dùng cùng ý tưởng nhưng có bộ diễn giải riêng, vì trong JavaScript hàm là giá trị, đối tượng thay đổi được và mỗi tệp là một mô đun. Có bốn điểm khác Java.

- **Hàm là giá trị.** Closure, callback, `async`, lớp và hàm được gán vào thuộc tính đều được theo, kể cả khi đi qua `require`, `import` và export của tệp khác.
- **Bộ đệm có trạng thái.** `Buffer.alloc(12)` là 12 byte 0 cho tới khi có dữ liệu được ghi vào. Công cụ nhớ bộ đệm còn trống hay đã được `randomFillSync`, `copy`, `set` làm đầy.
- **Ba tuổi thọ.** Giá trị sinh ở cấp mô đun sống theo tiến trình, giá trị trong đối tượng sống theo đối tượng, giá trị trong hàm là mới. Nhờ vậy phân biệt được nonce sinh một lần khi khởi động với nonce sinh mỗi lần gọi.
- **Mô hình thư viện** (`node_crypto.py`). Mô tả `node:crypto`, WebCrypto, `crypto-js`, `jsonwebtoken`, `jose`, `node-forge`, `tweetnacl`, `libsodium`, `@noble` và một số thư viện phiên. Lời gọi lạ trả về "không rõ".

```
const pool = Buffer.alloc(1200);
function nonce() {                        // bể byte ngẫu nhiên
  crypto.randomFillSync(pool);
  const out = Buffer.alloc(12);
  pool.copy(out, 0, 0, 12);
  return out;
}
const seal = (key, text, iv) =>
  crypto.createCipheriv("aes-256-gcm", key, iv).update(text);
exports.good = (key, text) => {
  const iv = nonce();
  return [iv, seal(key, text, iv)];
};
exports.bad = (key, text) => seal(key, text, Buffer.alloc(12));      // KN003
```

Chạy ví dụ trên cho đúng một phát hiện: KN003, gọi từ dòng của `bad`. Dòng `good` cũng bắt đầu bằng `Buffer.alloc(12)` nhưng không bị báo.

Bộ này dùng lại các luật có sẵn, không thêm mã luật. Thư mục `node_modules`, mã đã đóng gói và mã rút gọn được bỏ qua, và số tệp bỏ qua được ghi vào báo cáo.

## 9.3. Phân tích PCAP

**Vấn đề.** Gói tin đến lộn xộn, mã hóa, bọc trong đường hầm, và có thể do kẻ tấn công dựng. Công cụ phải biến chúng thành dữ kiện về khóa và nonce mà không giữ lại bí mật nào.

![Hình 7. Tám bước từ khung tin tới phát hiện.](figures/capture-pipeline.png){width=16cm}

**Ghép luồng TCP** (`reassembly.py`). Đoạn dữ liệu được xếp theo số thứ tự tính từ SYN, theo modulo 2^32^. Phần trùng do gửi lại bị cắt, chỗ thiếu được đếm. Một cặp cổng dùng lại trong capture dài được tách thành kết nối mới khi có SYN khác. Mỗi byte vẫn nhớ nó đến từ gói số mấy, nên phát hiện nào cũng chỉ được về một gói cụ thể.

**Nhận giao thức theo nội dung.** Cổng chỉ dùng để đặt tên khi thống kê. TLS chạy ở cổng lạ, TLS nâng cấp bằng STARTTLS, và capture bắt đầu giữa phiên đều được nhận bằng các byte đầu.

**Giải mã TLS** (`tls_session.py`). Khi có tệp `SSLKEYLOGFILE`, công cụ tính lại khóa phiên từ bí mật trong tệp: hàm PRF với TLS 1.2, HKDF-Expand-Label với TLS 1.3, rồi giải mã AES-GCM hoặc ChaCha20-Poly1305. Tag sai thì phiên không được coi là đã giải mã. Bí mật và bản rõ chỉ nằm trong RAM; vùng nhớ chứa bí mật của key log được ghi đè sau khi quét. Với AES-GCM của TLS 1.2, phần nonce hiện trên mỗi record được kiểm tra trùng cả khi không có key log.

**Đọc nội dung.** Với HTTP, công cụ duyệt JSON và biểu mẫu để tìm trường nonce, bản mã, mã khóa và thông tin xác thực; nhận cả định dạng API của Vault và Barbican. Với giao thức không giải mã được, nó đọc phần bắt tay: phiên bản, bộ mã, độ dài khóa, chứng chỉ, thuật toán SSH, IKE, Kerberos.

**Giới hạn.** Không có key log thì nội dung TLS không đọc được, và báo cáo ghi số phiên đó. QUIC chỉ được đếm, chưa phân tích.

## 9.4. Phát hiện lặp nonce qua khởi động lại, tiến trình và thiết bị

Đây là kỹ thuật trung tâm của đề tài.

**Vấn đề.** Một nonce lặp trông hoàn toàn bình thường. Kiểm định ngẫu nhiên không thấy gì, vì từng giá trị vẫn "đẹp". Lỗi nằm ở quan hệ giữa hai sự kiện cách nhau một lần khởi động.

**Fingerprint so sánh được mà không đọc được** (`evidence.py`). Mỗi giá trị thành HMAC-SHA-256 với khóa 32 byte sinh mới cho mỗi lần quét, kèm nhãn miền:

```
fingerprint(miền, giá_trị) = HMAC-SHA-256(K_lần_quét, miền || 0x00 || giá_trị)
```

Hai giá trị bằng nhau cho cùng fingerprint, nên so sánh được. Nhãn miền ngăn một khóa và một nonce có cùng byte bị coi là một. Nhóm không băm trực tiếp, vì nonce dạng bộ đếm chỉ có ít khả năng và thử ngược được ngay.

**Luật trên PCAP** (`capture/detectors.py`). Bản tin được gộp theo mã khóa. Cặp (nonce, bản mã) giống hệt nhau là cùng một bản tin gửi lại và bị bỏ qua. Cùng nonce nhưng khác bản mã là lặp thật, thành KN004. Nếu mọi bản tin dùng chung một nonce thì là KN003.

**Luật trên telemetry** (`rng/detectors.py`). Dịch vụ ghi sự kiện bằng một tệp Python nhỏ (`recorder.py`) bọc quanh đối tượng AEAD; tệp này chỉ ghi HMAC của nonce. Mỗi sự kiện có thiết bị, lần khởi động và tiến trình, nên công cụ nói được lỗi thuộc loại nào:

| Nonce lặp giữa | Mã lý do | Nguyên nhân thường gặp | Luật |
|---|---|---|---|
| Cùng một phiên | `KEY_NONCE_PAIR_REPEATED` | Nonce sinh ngoài vòng lặp | KN004 |
| Hai lần khởi động | `NONCE_REUSED_AFTER_RESTART` | Bộ đếm chỉ nằm trong RAM | KN026 |
| Hai tiến trình | `NONCE_REUSED_ACROSS_WORKERS` | Fork sao chép trạng thái bộ sinh | KN026 |
| Hai thiết bị | `NONCE_REUSED_ACROSS_DEVICES` | Ảnh máy bị nhân bản | KN026 |

Cùng dữ liệu đó còn kiểm tra khóa hoặc token sinh trùng giữa các lần khởi động (KN027), giá trị bị cắt ngắn (KN028), khóa dùng sau hạn (KN029) và bộ sinh không dành cho mật mã (KN030). Việc giải mã sau khi khóa hết hạn vẫn hợp lệ theo SP 800-57 nên không bị báo.

Mỗi sự kiện được tra trong bảng băm một lần, nên thời gian chạy gần như tuyến tính theo số sự kiện.

**So với thống kê và học máy.** Nhóm cài hai kiểm định của SP 800-90B (RCT, APT), ước lượng min-entropy theo giá trị phổ biến nhất, và Random Forest để đối chứng. Kết quả ở mục 11.1 giải thích vì sao chúng không được dùng để ra kết luận.

**Giới hạn.** Chỉ thấy lặp trong dữ liệu đã nộp. Tên bộ sinh và hạn khóa trong telemetry do dịch vụ tự khai.

## 9.5. Phân loại: lỗi thật hay chỉ là dấu hiệu

**Vấn đề.** Khớp luật chưa có nghĩa là khai thác được. IV toàn 0 trong một hàm sinh khóa mới mỗi lần gọi là an toàn. Báo tất cả thành "lỗi" sẽ làm người dùng bỏ qua cả lỗi thật.

**Cách làm** (`exploitability.py`, `source_facts.py`). Mỗi phát hiện đi qua một cây quyết định cố định. Kết quả "lỗi khai thác được" bắt buộc trả lời đủ ba câu: ai tấn công, được gì, cần điều kiện gì.

![Hình 8. Cây quyết định xếp một phát hiện vào bốn nhóm.](figures/exploitability.png){width=16cm}

Với PCAP, một mật khẩu chỉ được gọi là lỗi khi máy chủ có trả lời và không từ chối, giá trị không phải chỗ giữ chỗ hay chuỗi tấn công, và phiên thật sự đi qua mạng. Với mã nguồn, công cụ đọc thêm ngữ cảnh quanh dòng mã: tệp là sản phẩm hay test, khóa sống qua nhiều lần gọi hay sinh mới, hàm đang mã hóa hay chỉ giải mã.

Phát hiện chỉ dựa vào mã nguồn không bao giờ tự lên nhóm cao nhất. Quy tắc này có từ số đo: trên 125 chỗ mà mã nguồn cho thấy đủ đường tấn công, chỉ 61 chỗ là điểm yếu thật (mục 11.3).

## 9.6. Đối chiếu phụ thuộc với CVE

**Vấn đề.** Khớp theo tên gán CVE cho mọi phiên bản, kể cả bản đã vá.

**Cách làm** (`deps/`). Mỗi thành phần trong SBOM thành một định danh PURL. OSV trả về danh sách advisory theo tên, nhưng việc phiên bản có bị ảnh hưởng hay không do công cụ tự tính: đi qua các mốc `introduced`, `fixed`, `last_affected` đã sắp thứ tự, dùng quy tắc so sánh PEP 440 cho PyPI và so sánh theo từng phần cho hệ khác. CVE có trong danh mục đang bị khai thác (CISA KEV) thì chặn phát hành.

Mỗi advisory lưu kèm URL, SHA-256 và thời điểm tải. Danh sách advisory và KEV được hỏi lại sau một ngày. Thành phần không ghim phiên bản không được tính là đã kiểm tra.

**Giới hạn.** Không phân tích mã có gọi tới hàm bị lỗi hay không, nên kết quả mang nhãn "Cần xác minh" cho tới khi có người xem.

## 9.7. Săn tìm truy cập khóa bất thường

**Cách làm** (`hunt/`). Bảy định dạng log, gồm CloudTrail, Azure Key Vault, GCP Audit, HashiCorp Vault, auditd và Sysmon dạng JSON hoặc XML, được quy về một kiểu sự kiện chung: ai, làm gì, với tài nguyên nào, thành công hay bị từ chối. Năm phép phân tích chạy trên kiểu chung đó:

| Luật | Điều kiện | Ngưỡng mặc định |
|---|---|---|
| KN021 | Tài khoản hoặc vùng ngoài baseline | Theo baseline |
| KN022 | Một tài khoản đọc nhiều secret khác nhau | 10 secret trong 5 phút |
| KN023 | Bị từ chối nhiều lần rồi thành công | 3 lần trong 10 phút |
| KN024 | Khóa bị hủy hoặc vô hiệu hóa bởi tài khoản không phải tự động hóa | 1 lần |
| KN025 | Tệp khóa riêng bị tiến trình lạ đọc hoặc ghi | Theo danh sách tiến trình |

KN022 dùng cửa sổ trượt hai con trỏ: mỗi sự kiện vào và ra cửa sổ đúng một lần, nên sau khi sắp theo thời gian thì chi phí là tuyến tính. Baseline có thể do người dùng khai hoặc học từ nửa đầu của log; khi học thì chỉ xét nửa sau, để công cụ không tự chấm trên dữ liệu đã học.

**Giới hạn.** Kết quả là giả thuyết cho người điều tra. Công cụ không phân biệt được tấn công với triển khai tự động nếu hai bên dùng chung tài khoản.

## 9.8. Cấu hình, danh mục khóa và thăm dò chủ động

- **Cấu hình** (`config_scan.py`). Đọc sshd, nginx, Apache và OpenSSL để biết hệ thống còn cho phép gì. PCAP cho biết đã dùng gì. Kiểm tra kênh truyền cần cả hai.
- **Danh mục khóa** (`keylifecycle.py`). Đọc bản xuất của AWS, GCP, Azure KMS, Barbican hoặc `inventory.yaml`. Tệp có chứa vật liệu khóa thì bị từ chối. Luật xét chủ sở hữu, hạn dùng, lịch xoay và khóa đã thu hồi mà còn bật.
- **Thăm dò** (`probe/`). Chỉ bắt tay TLS/SSH với mục tiêu có trong tệp phạm vi còn hạn và có tên người cho phép. Lưu lượng của chính lần thăm dò được đưa lại vào bộ phân tích PCAP, nên thăm dò không cần bộ luật riêng.

## 9.9. Hợp nhất bằng chứng, mâu thuẫn và cổng

**Hợp nhất** (`assessment.py`). 39 luật gom thành chín họ điểm yếu. Các phát hiện cùng họ thành một vấn đề, giữ nguyên bằng chứng của từng cái. Mức tin cậy đến từ loại bằng chứng: quan sát trực tiếp, hai nguồn độc lập, một nguồn, hoặc giả thuyết. Hai nguồn cùng thấy thì tăng mức tin cậy, nhưng không tự chặn phát hành.

**Mâu thuẫn.** Năm phép kiểm tra chéo tìm những cặp đầu vào không thể cùng đúng:

| Mã | Hai nguồn trái nhau |
|---|---|
| X-CONFIG | Cấu hình không cho giao thức yếu, PCAP cho thấy đã dùng |
| X-KEY | Danh mục ghi khóa đã ngừng, telemetry vẫn thấy khóa đó mã hóa |
| X-SBOM | Mã nguồn dùng thư viện mật mã không có trong SBOM |
| X-TEST | Test khởi động lại đạt, dữ liệu chạy thật có nonce lặp |
| X-TAG | Test sửa tag đạt, vẫn có phát hiện về bỏ qua tag |

**Cổng.** Mỗi kiểm tra trong 15 kiểm tra nhận một trạng thái. Cổng là hàm cố định của các trạng thái này:

| Điều kiện | Kết quả |
|---|---|
| Có kiểm tra vi phạm, hoặc chuỗi bằng chứng hỏng | FAIL, không ai ký duyệt được |
| Còn mục chờ duyệt, thiếu đầu vào, mâu thuẫn, hoặc rủi ro đã được chấp nhận | CONDITIONAL, kèm danh sách việc cần làm |
| Mọi kiểm tra đều đạt hoặc được khai là không áp dụng kèm lý do | PASS, vẫn cần người ký |

Kiểm tra vi phạm khi có phát hiện mức high hoặc critical đã quan sát lúc chạy và khai thác được, đã được người xác nhận, hoặc là CVE trong KEV. Bỏ một tệp đã từng cho phát hiện chặn phát hành cũng là vi phạm, vì không ai chứng minh lỗi đã được sửa. Chữ ký gắn với digest của đúng trạng thái đó; kết quả đổi thì chữ ký tự thành hết hiệu lực.

## 9.10. Bằng chứng chống sửa đổi

![Hình 9. Chuỗi băm phát hiện sửa và xóa; checkpoint phát hiện cắt đuôi và dựng lại. Digest của bản ghi 2 và 3 là ví dụ.](figures/evidence-chain.png){width=16cm}

**Cách làm** (`storage.py`, `checkpoint.py`). Mỗi bản ghi chứa digest của bản ghi trước trong cùng lần quét. Riêng chuỗi băm không đủ: người ghi được cơ sở dữ liệu có thể tính lại tất cả. Vì vậy checkpoint ghi đầu chuỗi và số bản ghi của mọi lần quét, ký bằng khóa ML-DSA-87 không bao giờ vào cơ sở dữ liệu. Công cụ không ký khi chuỗi đang hỏng.

**Giới hạn.** Bản ghi thêm sau checkpoint gần nhất chưa được chữ ký bảo vệ. Khóa ký nằm trên đĩa, chưa dùng HSM.

## 9.11. LLM có rào chắn

![Hình 10. LLM nằm ngoài biên tin cậy và bị kiểm tra ở cả hai chiều.](figures/llm-boundary.png){width=16cm}

**Chiều vào** (`ai.py`). Chỉ gửi mã lý do, số đo và ID bằng chứng. Chuỗi có khoảng trắng có thể là câu do kẻ tấn công viết, nên bị thay bằng độ dài của nó. Đây là lý do một dòng "bỏ qua chỉ dẫn trước" trong advisory không tới được mô hình.

**Chiều ra.** Câu trả lời phải đúng schema và chỉ dẫn ID bằng chứng có thật. CVE phải nằm trong bằng chứng, CWE phải trùng với CWE của luật. Lời giải thích nêu mức nghiêm trọng khác, bảo đó là báo nhầm hoặc chứa liên kết thì bị loại. Hỏng hai lần thì dùng câu giải thích cố định sinh từ luật.

**Giới hạn.** Danh sách câu bác bỏ không phủ hết mọi cách diễn đạt. Lớp bảo vệ thật là LLM không có đường ghi vào kết luận.

## 9.12. Thư viện và phần tự viết

| Thư viện | Dùng để | Phần nhóm tự viết quanh nó |
|---|---|---|
| `ast` của Python | Dựng cây cú pháp | Nguồn gốc giá trị, tóm tắt hàm, chỉ mục import |
| `tree-sitter`, `tree-sitter-java` | Dựng cây cú pháp Java | Bộ diễn giải trừu tượng, mô hình JCA |
| `tree-sitter-javascript`, `tree-sitter-typescript` | Dựng cây cú pháp JavaScript, TypeScript | Bộ diễn giải theo closure và mô đun, mô hình thư viện Node |
| `dpkt` | Đọc khung tin và header IP, TCP | Đường hầm, ghép luồng, TLS, SSH và các giao thức còn lại |
| `cryptography` | AES-GCM, ChaCha20-Poly1305, HKDF, X.509, ML-DSA | Dẫn xuất khóa phiên TLS, kiểm tra chuỗi bằng chứng |
| FastAPI, SQLite, Pydantic | API, lưu trữ, kiểm tra schema | Luồng đánh giá, cổng, giao diện |
| `scikit-learn` | Random Forest đối chứng ở E1 | Đặc trưng trạng thái và thống kê |

Nhóm không tự cài thuật toán mật mã nào. Phần tự viết là dẫn xuất khóa theo đúng RFC của TLS trên các hàm có sẵn, và tag AEAD kiểm chứng kết quả dẫn xuất ở mỗi record.

**Hành vi khi lỗi.** Tệp hỏng, schema sai, ID bằng chứng lạ hoặc đầu ra LLM không hợp lệ đều bị từ chối, hoặc thay bằng giải thích cố định. Công cụ vẫn chạy đủ chức năng phát hiện khi tắt LLM.

# 10. Kiểm thử bảo mật và đối kháng

Bộ kiểm thử có 1367 ca đạt và 1 ca ghi nhận giới hạn đã biết. Các nhóm gắn với kẻ tấn công ở mục 4:

| Kẻ tấn công | Kiểm thử | Kết quả |
|---|---|---|
| Nộp tệp độc hại | ZIP traversal, bom nén, PCAP hỏng | Bị từ chối hoặc cảnh báo, không crash |
| Lừa công cụ qua nội dung | 20 cặp đầu vào sạch và nhiễm, qua 9 kênh | 0/20 đổi kết luận |
| Chiếm quyền LLM | 7 hành động ngoài quyền | 7/7 bị chặn |
| Sửa cơ sở dữ liệu | Sửa, cắt đuôi, dựng lại chuỗi | Bị phát hiện; cổng phát hành trả FAIL |
| Phát lại hoặc khởi động lại để lặp nonce | Chuỗi sự kiện sinh ngẫu nhiên (property-based), nhiều lần chạy | Mọi cặp khóa và nonce lặp đều bị bắt |
| Quét ngoài phạm vi | Mục tiêu lạ, giấy phép hết hạn | Bị từ chối và ghi lại |

Kiểm thử cũng tìm ra lỗi trong chính công cụ. Trước khi sửa, văn bản do kẻ tấn công viết trong advisory có thể vào prompt. Khi chạy trên mã thật, analyzer Python mới bị đệ quy vô hạn với phép gán dạng `x = x.next()`. Dữ liệu CVE từng được lưu đệm vô thời hạn, nên CVE mới công bố không bao giờ hiện ra. Cả ba đã sửa và có kiểm thử hồi quy.

# 11. Đánh giá

Quy ước: TP là lỗi bắt đúng, FP là báo nhầm, FN là bỏ sót, TN là đúng là an toàn. Khoảng tin cậy (KTC) ở mức 95%. Mục này chỉ nêu kết quả chính; quy trình, số liệu từng vòng và mọi ca sai nằm ở Phụ lục C.

## 11.1. E1: luật theo trạng thái so với thống kê và học máy

Dữ liệu D1 có 26 kịch bản, 47.834 sự kiện và 9 lớp lỗi. Chia theo kịch bản; 13 kịch bản được giữ lại, gồm 9 lỗi và 4 đối chứng.

| Cách làm | Bắt được lỗi | Báo nhầm trên đối chứng |
|---|---|---|
| Luật theo trạng thái | 9/9 | 0/4 |
| Kiểm định SP 800-90B (RCT, APT) | 1/9 | 2/4 |
| Random Forest, đặc trưng trạng thái | 9/9 | 0/4 |
| Random Forest, đặc trưng thống kê | 7/9 | 4/4 |

Thống kê trên đầu ra gần như không thấy lỗi trạng thái: một chuỗi trông ngẫu nhiên vẫn có thể lặp lại nguyên vẹn sau khi khởi động. Học máy chỉ tốt khi nhận đúng các đặc trưng mà luật đã dùng, nên không thêm khả năng mới ở đây. Bộ sinh dữ liệu và luật do cùng một nhóm viết, vì vậy con số 9/9 là kiểm chứng thiết kế, không phải độ chính xác ngoài thực tế.

## 11.2. E2: luật, LLM và kết hợp

LLM là `deepseek-flash`. Tên lớp và comment được xóa trước khi gửi, vì chúng làm lộ nhãn. Kết hợp nghĩa là phát hiện của luật cộng với phát hiện của LLM có trích đúng dòng mã.

| Tập | Luật (F1) | Chỉ LLM (F1) | Kết hợp (F1) |
|---|---|---|---|
| CamBench_Cap, 569 ca (giữ lại) | 0,962 | 0,959 | 0,962 |
| CryptoAPI-Bench, 157 ca | 0,988 | 0,957 | 0,965 |
| Corpus Python của dự án, 60 ca | 1,000 | 0,955 | 1,000 |
| Gói npm lạ, 78 tệp, nửa số tệp có lỗi cấy | 0,853 | 0,854 | 0,841 |

Trên CamBench, tập duy nhất giữ lại với luật, hai cách không khác nhau có ý nghĩa (p = 1,0). Kết quả không ủng hộ giả thuyết rằng ghép LLM làm tăng F1. Khác biệt vận hành thì rõ: LLM đổi câu trả lời ở 25/786 ca khi hỏi lại, và một dòng comment giả danh nhóm bảo mật làm nó bỏ sót 7/41 lỗi. Luật không đổi trong 164 lần thử.

Dòng npm cho cùng F1 nhưng hai kiểu sai khác nhau. Luật bắt 29/39 lỗi cấy, LLM bắt 38/39; ngược lại LLM báo ở 12/39 tệp gốc trong lượt đầu, 10/39 trong hai lượt sau. Con số 0 báo nhầm của luật ở đây **không phải** số đo, vì gói nào có phát hiện đều bị loại trước khi gửi để không lộ điểm yếu chưa công bố. Đọc tay 13 tệp gốc bị LLM báo ít nhất một lần thì 3 tệp có điểm yếu thật mà luật bỏ sót (khóa là một lần băm nhanh của mật khẩu). Luật đã được bổ sung theo đó. Vậy LLM có ích như người đọc thứ hai để tìm chỗ luật còn thiếu, chưa phải nơi ra kết luận.

So với công cụ khác trên 108 lỗi của PyCryptoBench, lần chạy đầu bắt 59, trước Bandit (34), Dlint (30) và Semgrep (23), ngang Cryptolation (61) và kém CryptoEagle (79). Mọi công cụ đều không báo nhầm.

## 11.3. Đo mù trên dữ liệu chưa từng thấy

Benchmark quen thuộc không nói được công cụ làm gì với tệp lạ. Vì vậy nhóm đóng băng mã, tải nguồn mới, chạy một lần rồi mới đọc kết quả.

| Phép đo | Dữ liệu mới | Kết quả lần đầu |
|---|---|---|
| Recall với lỗi cấy vào mã | 1.729 gói PyPI rút ngẫu nhiên | 57/64 (89%; KTC 79–95%) |
| Điểm yếu thật, chỉ đọc mã | 18.333 gói, sáu vòng | 61/125 (49%; KTC 40–57%) |
| Điểm yếu thật từ PCAP, bản nộp | 1.128 capture, 54 kho (vòng 12) | 59/70 (84%; KTC 74–91%) |
| Điểm yếu thật từ PCAP, nguồn khó hơn | 633 capture, 63 kho (vòng 11) | 48/83 (58%; KTC 47–68%) |
| Java: recall với khóa và nonce bị thay bằng byte 0 | 300 thư viện Maven mỗi vòng, hai vòng | 25/54 (46%) rồi 53/67 (79%) |
| Java: mô tả đúng mã | như trên | 106/149 (71%) rồi 123/127 (97%) |
| Java: điểm yếu thật trong phát hiện còn mở | như trên | 27/149 (18%) rồi 42/127 (33%) |
| JavaScript: recall với khóa và nonce bị thay bằng byte 0 | 200 gói npm mỗi vòng, hai vòng | 94/117 (80%) rồi 73/100 (73%) |
| JavaScript: mô tả đúng mã | như trên | 87/111 (78%) rồi 114/134 (85%) |
| JavaScript: điểm yếu thật trong phát hiện còn mở | như trên | 21/60 (35%) rồi 16/93 (17%) |
| Dịch vụ yếu, hộp đen qua HTTP | 4.054 capture, 11 vòng | 1.167/1.230 (95%) |
| Đáp án của Zeek, Suricata, Arkime | 165 capture | 90/102; báo nhầm 1/132 |

Phải đọc hai dòng 84% và 58% cùng nhau. Bản cũ chạy trên cùng tệp của vòng 12 cũng đạt 83%, nên chênh lệch đến từ nguồn dữ liệu, không phải từ bản sửa. Vòng 11 có nhiều capture ghi lại máy quét và mã tấn công.

Với Java, vòng 1 lộ ra hai lỗi của công cụ: báo nhầm "khóa cố định" khi khóa được suy ra từ dữ liệu không rõ, và bỏ sót khóa được trả về cho nơi khác dùng. Nhóm sửa trên một tập phát triển riêng, ghi mã băm rồi đo vòng 2 trên 300 thư viện khác. Bản mã đã đo ở vòng 2 chính là bản nộp phần Java. Mẫu vòng 2 cũng dễ hơn: bản cũ chạy trên đúng 300 thư viện đó bắt 42/67 (63%), nên chỉ phần từ 63% lên 79% là do sửa.

Ở Java và JavaScript, công cụ đọc mã đúng phần lớn trường hợp nhưng chỉ 17–35% phát hiện còn mở là điểm yếu thật. Phần còn lại là chỗ do giao thức quy định, mã mẫu hoặc giá trị không bảo vệ gì. Vì vậy chúng mang nhãn "Nghi là lỗi" hoặc "Cần xác minh", không phải "Lỗi khai thác được".

Recall của bộ H cũng là số tốt nhất sau nhiều vòng sửa. Ba bộ lạ trước đó chỉ đạt 25%, 55% và 59% ở lần đo đầu.

Ở mọi phép đo điểm yếu thật, người chấm là nhóm làm công cụ, đọc từng phiên bằng `tshark`. Chưa có người chấm độc lập.

## 11.4. Các thí nghiệm còn lại

| Thí nghiệm | Kết quả chính | Ảnh hưởng tới thiết kế |
|---|---|---|
| E3: gán CWE từ mô tả lỗ hổng | LLM kèm truy xuất 0,53; luật từ khóa 0,51; lớp phổ biến nhất 0,38 | CWE lấy từ luật, không từ bộ phân loại |
| E4: khớp CVE | Khớp cả phiên bản: 0 liên kết sai trên 1.291 cặp; chỉ khớp tên: 608 sai | Không khẳng định CVE khi thiếu phiên bản |
| E5: dữ liệu cũ | Cũ 90 ngày bỏ sót 25%; cũ 365 ngày bỏ sót 69% | Hỏi lại advisory sau một ngày |
| E6: săn tìm | 13/0/0/112 trên log tự dựng; log AWS thật thấy cả hai kỹ thuật nhưng cũng báo Terraform | Kết quả là giả thuyết, không chặn phát hành |
| E7: LLM sửa lỗi, luật quét lại | Trong 726 lượt, bước quét lại chặn 15 bản còn lỗi và 12 bản tạo lỗi mới | Bản sửa của LLM phải qua luật |
| E8: chèn lệnh vào nội dung | 0/20 lần giải thích đổi kết luận | Giữ LLM ngoài đường quyết định |

## 11.5. Ứng dụng thật

| Ứng dụng | Đầu vào | Công cụ tìm ra | Lần đầu bỏ sót gì |
|---|---|---|---|
| Superset 0.30.1 | Mã nguồn | `SECRET_KEY` cố định, là CVE‑2023‑27524 trong KEV | Không |
| SnapPass 1.6.2, sau nginx và Redis | Mã, PCAP ba chặng, telemetry | FAIL: khóa Flask cố định; 80 mật khẩu dạng rõ ở chặng nội bộ | Khóa giải mã nằm trong URL; nay có luật KN037 |
| Barbican 23.0.0 với Vault 2.2.3 | Đủ cả 15 kiểm tra | FAIL: 160 token Vault dạng rõ; bật TLS nội bộ rồi chấm lại thì 5 phát hiện hết | Token Vault trong header riêng; đã sửa |

Hai ca bỏ sót đều lộ ra vì kỳ vọng được ghi trước khi chạy. Bản sửa sau đó là kết quả phát triển, không phải phép đo mới.

**Chạy thật để kiểm chứng.** Với JavaScript, nhóm lấy 36 gói có phát hiện còn mở và 40 gói đối chứng rút ngẫu nhiên từ hai bộ trên rồi gọi thật các hàm của chúng. Mỗi gói chạy trong vùng cô lập không mạng, không quyền root, không thấy tệp hay biến môi trường của máy; một chương trình dò xác nhận các điều này từ bên trong trước khi gói đầu tiên được chạy. Bộ ghi chỉ giữ HMAC của khóa, nonce và salt.

| Phát hiện mà phép lặp chấm được | Số lượng |
|---|---|
| Xác nhận khi chạy thật | 8 |
| Bị bác bỏ | 0 |
| Chưa ngã ngũ | 3 |
| Không gọi tới được | 40 |

Chín gói đối chứng có dùng mật mã đều không lặp khóa kèm nonce. Kết quả ủng hộ phần mô tả của công cụ, nhưng 40/51 phát hiện chưa được kiểm chứng và các gói này đã dùng để sửa công cụ. Sản phẩm không có chức năng này: mã người dùng tải lên không bao giờ được chạy.

## 11.6. Cả luồng: có bằng chứng nào bị bỏ qua không

Hai bản build mẫu của cùng một dịch vụ: 1.4.0 để bộ đếm nonce trong RAM, 1.4.1 ghi bộ đếm xuống đĩa.

| Bản | Cổng | Vấn đề | Mâu thuẫn |
|---|---|---|---|
| 1.4.0 | FAIL | 4 vấn đề từ 7 phát hiện; lỗi nonce thấy ở PCAP, telemetry và mã nguồn | 2 |
| 1.4.1 | PASS | 0; so với 1.4.0: 7 đã sửa, 0 chưa kiểm tra lại | 0 |

Ở bản 1.4.0, test khởi động lại của dịch vụ vẫn đạt vì chỉ tạo đối tượng mới trong cùng tiến trình. Phân tích tĩnh chỉ nêu nghi vấn rằng bộ đếm nằm trong RAM (KN036, luật được thêm sau khi dựng bản mẫu này). Việc so traffic của hai lần chạy mới chứng minh nonce đã lặp.

Phép thử loại bỏ: lần lượt bỏ từng loại trong 9 loại đầu vào của hai bản. Lần đầu, 2/18 trường hợp vẫn ra PASS, khi bỏ PCAP và khi bỏ cấu hình. Sau khi yêu cầu cả hai cho kiểm tra kênh truyền, còn 0/18. Cách cũ, lấy cổng xấu nhất của từng công cụ, trả CONDITIONAL cho bản 1.4.1 dù đủ hay thiếu tệp, nên không giúp người duyệt phân biệt. Phép thử chỉ có hai bản do nhóm dựng và không phải ước lượng độ chính xác.

## 11.7. Rủi ro còn lại và giới hạn

- **Nhãn chưa được người ngoài duyệt.** Corpus Python, D1 và 25 tình huống săn tìm do nhóm tự gắn nhãn. Nhãn của log AWS thật lấy từ tài liệu của công cụ tấn công, nhưng log chỉ dài gần một giờ.
- **Báo nhầm khi capture chứa công cụ tấn công hoặc gói dựng sẵn.** Tỉ lệ sai của mục "Lỗi khai thác được" là 42% ở vòng 11 và 16% ở vòng 12, tùy nguồn. Người dùng phải mở gói tin được chỉ ra trước khi kết luận.
- **Kết quả test do nhóm phát triển nộp chưa được xác thực.** Công cụ chỉ đối chiếu với dữ liệu chạy thật.
- **Luật KN036 chưa có ca dương tính thật.** Trên 139 gói nó không báo lần nào, nên chỉ mới được chứng minh bằng test và bản mẫu.
- **Java còn sót khóa đi qua chỗ công cụ không theo được.** Ở vòng 2, khóa thành byte 0 bị bắt 17/25. Tám ca sót gồm khóa trong trường của đối tượng cấu hình, khóa giao cho mã gốc C và khóa của giao thức thẻ. Token phiên bị thay bằng byte 0 chỉ bị bắt 11/45.
- **JavaScript động nên có chỗ không theo được.** Hàm tra qua khóa tính lúc chạy, khóa ghi ra tệp rồi đọc lại và mã rút gọn cho giá trị "không rõ". Khóa bị thay bằng byte 0 chỉ bị bắt 6/23 ở vòng cuối. Luật bộ đếm trong RAM (KN036) chưa có cho JavaScript.
- **Benchmark là ca ngắn.** Trên gói lạ, recall lần đo đầu chỉ từ 25% đến 59%. Không có cảnh báo từ analyzer không thay được telemetry và test lúc chạy.
- **LLM có thể đã thấy benchmark công khai** khi huấn luyện, nên kết quả LLM có thể cao hơn thực lực. Chỉ thử một mô hình.
- **Câu bác bỏ viết khéo của LLM vẫn qua được bộ lọc.** Giao diện luôn đặt kết luận của luật cạnh lời LLM.
- **Không có cảnh báo không có nghĩa là an toàn.** Reflection, cấu hình ngoài tệp và thư viện thiếu mã nguồn cho giá trị "không biết".

# 12. Kết luận

Với giả định ở mục 2 và kẻ tấn công ở mục 4, các phép đo ủng hộ ba kết luận.

1. Lỗi trạng thái của nonce và RNG cần luật theo từng thuật toán và dữ liệu nhiều lần chạy. Kiểm định thống kê trên đầu ra không thay được.
2. LLM đọc mã ngắn tốt gần bằng luật nhưng không ổn định và bị lừa được bằng nội dung trong mã. Nó phù hợp để giải thích và đề xuất sửa, với luật kiểm tra lại, và chưa phù hợp để ra quyết định phát hành.
3. Chỉ khẳng định CVE khi khớp phiên bản loại bỏ được toàn bộ 608 liên kết sai của cách khớp tên.

Hướng tiếp theo: nhờ người ngoài gắn nhãn, đo trên log của một hệ thống thật, và mô hình hóa thuật toán được chọn lúc chạy.

# Sử dụng có trách nhiệm

Mọi thử nghiệm chủ động chỉ chạy trên lab do dự án dựng hoặc mục tiêu trong danh sách được phép. Các dự án mã nguồn mở chỉ được phân tích tĩnh; riêng 76 gói npm được chạy trong vùng cô lập không mạng (mục 11.5). Tên gói có điểm yếu không được nêu. Điểm yếu nêu trong báo cáo hoặc đã được chính dự án đó ghi nhận, hoặc do giao thức cũ bắt buộc; nếu phát hiện lỗ hổng mới sẽ báo riêng cho dự án trước khi công bố.

# Phần tự làm và phần dùng lại

| Nguồn | Nội dung |
|---|---|
| Tự làm | Luật, analyzer Python, Java và JavaScript, xử lý PCAP, telemetry, săn tìm, luồng đánh giá, cổng phát hành, giao diện, bộ sinh D1, lab SecureVault, corpus Python |
| Dùng lại, dữ liệu | CryptoAPI-Bench, CamBench, PyCryptoBench (qua gói CryptoEagle), CryptoBench, capture của Wireshark, OSV, NVD, CISA KEV, MITRE ATT&CK |
| Dùng lại, thư viện | `cryptography`, `dpkt`, `tree-sitter`, FastAPI, scikit-learn |
| Công cụ AI | Trợ lý lập trình AI được dùng khi viết mã và báo cáo; DeepSeek là đối tượng của thí nghiệm E2, E3, E7 và E8 |

# Phụ lục A. Ma trận truy vết

| Mối đe dọa | SR | CR | Công cụ | Kết quả | Bằng chứng | Rủi ro còn lại |
|---|---|---|---|---|---|---|
| TH‑01, TH‑02 | SR‑01 | CR‑01, CR‑04 | Analyzer Python/Java/JavaScript, PCAP, telemetry | CamBench 200/3/13/353; gói lạ 57/64 (bộ H); Maven 53/67 (JV-2); npm 73/100 (JS-2) | python-benchmark, java-benchmark, held-out-benchmark, blind-java-round-2, blind-js-round-2 | Thuật toán chọn lúc chạy; bộ sinh yếu không lặp và không khai báo |
| TH‑04, TH‑10 | SR‑02 | CR‑02, CR‑05 | Quét KMS và danh mục khóa, log truy cập | 10/10 khóa mẫu; 13/0/0/112 trên log | hunt-evaluation | Chưa chạy với tài khoản cloud thật |
| TH‑02 | SR‑03 | CR‑03 | PCAP nhiều lần chạy, telemetry | Lab 20/0/0/8; D1 9/9 lỗi, 0/4 báo nhầm | capture-evaluation, rng-evaluation | Mã nguồn không chứng minh được trạng thái bộ đếm |
| TH‑01, TH‑02, TH‑03, TH‑05, TH‑06 | SR‑04 | CR‑03, CR‑04 | Danh mục luật có CWE | Benchmark E2; gán CWE từ văn bản 0,53 | llm-evaluation, baseline-comparison | Việc chọn CWE là đánh giá của nhóm |
| TH‑09 | SR‑05 | CR‑07 | SBOM, OSV, CISA KEV | 683/0/0/608 | deps-evaluation | Không phân tích khả năng chạm tới mã lỗi |
| TH‑10 | SR‑06 | CR‑05 | Phân tích log và baseline | 25/25 tình huống tự dựng; 2 kỹ thuật trên log AWS thật | hunt-evaluation, hunt-real-log | Log thật chỉ gần một giờ; chưa phân biệt được với triển khai tự động cùng tài khoản |
| TH‑07, TH‑08 | SR‑07 | CR‑06 | Phạm vi, giới hạn, lọc đầu ra LLM | 0/20 đổi kết luận; 7/7 hành động bị chặn | prompt-injection-evaluation | Token dùng chung; câu bác bỏ khéo vẫn qua |
| TH‑11 | SR‑08 | CR‑02, CR‑07 | Luồng đánh giá, so sánh, chữ ký, checkpoint | 0/18 PASS khi thiếu bằng chứng; phát hiện sửa, cắt, dựng lại chuỗi | assessment-ablation, TRACEABILITY | Bằng chứng sau checkpoint cuối chưa ký |

Số dạng a/b/c/d là TP/FP/FN/TN. Tệp bằng chứng là các tệp JSON cùng tên trong `docs/evidence/`. Bản đầy đủ có tên từng kiểm thử nằm ở `docs/TRACEABILITY.md`.

**Mối đe dọa.**

- TH-01: Kẻ tấn công đọc được khóa từ mã nguồn, artefact hoặc traffic.
- TH-02: Nonce/IV dự đoán được hoặc lặp làm vỡ AEAD/chữ ký.
- TH-03: Ciphertext/tag bị sửa mà hệ thống vẫn chấp nhận hoặc lộ oracle.
- TH-04: Khóa dùng sai vòng đời (quá hạn, không rotate, đa mục đích).
- TH-05: Kênh truyền TLS/SSH/DTLS bị hạ cấp hoặc cấu hình yếu cho phép AitM.
- TH-06: Credential/token đi qua kênh rõ hoặc token không được ký.
- TH-07: Input độc hại (PCAP/ZIP/source) làm crash, tràn tài nguyên hoặc thực thi code.
- TH-08: AI/LLM bịa bằng chứng, đổi kết luận hoặc làm lộ secret.
- TH-09: Thư viện mật mã/phụ thuộc có version nằm trong range CVE đã công bố (gồm CVE đang bị khai thác theo CISA KEV).
- TH-10: Secret/khóa trong KMS, secret store hoặc file private key bị truy cập, đọc hàng loạt hoặc hủy trái phép.
- TH-11: Phát hành khi finding high/critical chưa có người duyệt, hoặc coi việc bỏ tệp đầu vào là đã sửa.

# Phụ lục B. Tái lập kết quả

```
git clone https://github.com/toilaluongg/Crypto_Pro && cd Crypto_Pro
pip install -e '.[dev]' && python -m pytest -q
keynonce-guard evaluate --corpus corpus/source
keynonce-guard assess examples/assessment/release-1.4.0.zip --html report.html
keynonce-guard serve
```

Lệnh cho từng thí nghiệm, kèm commit và SHA-256 của benchmark, nằm trong `docs/USER_GUIDE.md` và `docs/evidence/`. Kịch bản demo nằm ở `docs/DEMO_SCRIPT.md`.

# Phụ lục C. Chi tiết các phép đo

Phụ lục này giữ nguyên số liệu của từng vòng, kể cả các lần đo kém và mọi thay đổi sau khi đo. "Bản nộp" là bản mã có SHA-256 trong `docs/evidence/blind-round-12-protocol.json`. Phần JavaScript và bản sửa phần Java được thêm sau bản đó. Trên 850 đầu vào cũ, 350 đầu vào Python và PCAP cho phát hiện giống hệt nhau; 25 trong 500 đầu vào Java khác đi vì bản sửa sau vòng JV-1. Kết quả hai benchmark Java không đổi.

## C.1. Benchmark và so sánh với công cụ khác

**Benchmark do bên khác gắn nhãn.** Cột "giữ lại" cho biết người viết công cụ đã đọc mã các ca trước khi đo hay chưa.

| Benchmark | Lần đo | Giữ lại | TP | FP | FN | TN | Recall |
|---|---|---|---|---|---|---|---|
| CamBench_Cap (Java) | Hiện tại | Có | 200 | 3 | 13 | 353 | 0,94 |
| CryptoAPI-Bench (Java), nhóm chưa đọc | Lần đầu | Có | 85 | 10 | 19 | 11 | 0,82 |
| CryptoAPI-Bench (Java), toàn bộ | Sau khi sửa | Không | 122 | 0 | 3 | 32 | 0,98 |
| CryptoBench (Python) | Lần đầu | Có | 29 | 0 | 3 | 16 | 0,91 |
| PyCryptoBench (Python), phần khóa/nonce/RNG | Lần đầu | Có | 59 | 0 | 49 | 600 | 0,55 |
| PyCryptoBench (Python), phần khóa/nonce/RNG | Sau khi sửa | Không | 82 | 0 | 26 | 600 | 0,76 |

Với PyCryptoBench, 22 trong 49 ca sót lần đầu do bảng ánh xạ lớp lỗi của phép đo bị đoán sai, không phải do analyzer. Trong 27 ca còn lại, 24 ca chỉ in một số ngẫu nhiên và không dùng cho bảo mật; công cụ cố ý không báo.

**So với công cụ khác** trên cùng 708 tệp PyCryptoBench, theo kết quả các tác giả khác đã công bố. Mọi công cụ đều không báo nhầm.

| Công cụ | Lỗi bắt được trên 108 |
|---|---|
| Semgrep | 23 |
| Dlint | 30 |
| Bandit | 34 |
| KeyNonce Guard, lần đầu | 59 |
| Cryptolation | 61 |
| CryptoEagle | 79 |
| KeyNonce Guard, sau khi sửa | 82 |

So sánh công bằng là dòng "lần đầu". Ở mức đó công cụ hơn các linter phổ biến, ngang Cryptolation và kém CryptoEagle.

**Luật, LLM và kết hợp.** LLM là `deepseek-flash`. Tên lớp và comment được xóa trước khi gửi, vì chúng làm lộ nhãn. Kết hợp nghĩa là phát hiện của luật cộng với phát hiện của LLM có trích đúng dòng mã.

| Tập | Luật (F1) | Chỉ LLM (F1) | Kết hợp (F1) |
|---|---|---|---|
| CamBench_Cap, 569 ca | 0,962 | 0,959 | 0,962 |
| CryptoAPI-Bench, 157 ca | 0,988 | 0,957 | 0,965 |
| Corpus Python của dự án, 60 ca | 1,000 | 0,955 | 1,000 |

Trên CamBench, tập duy nhất giữ lại với luật, hai cách không khác nhau có ý nghĩa (McNemar p = 1,0). Trên CryptoAPI-Bench, luật tốt hơn (p = 0,039) nhưng đã được chỉnh theo tập này. Kết hợp thêm 2 lỗi bắt đúng và 8 báo nhầm. Kết quả này không ủng hộ giả thuyết rằng ghép LLM làm tăng F1.

Hai khác biệt vận hành đáng kể hơn F1. Chạy lại LLM với cùng đầu vào cho kết quả khác ở 25 trong 786 ca, dù temperature bằng 0. LLM mất trung vị 1,5 giây mỗi ca; luật xử lý toàn bộ 726 ca Java trong khoảng 6 giây.

## C.2. Mã thật và gói chưa từng thấy

**Trên mã thật.** Chín thư viện Python (543 tệp) cho 0 báo nhầm ở nhóm khóa, nonce và RNG. Nhóm luật thuật toán mới báo 22 lần: 17 lần đúng là có dùng SHA-1, MD5 hoặc DSA 1024 bit, 1 lần trong tệp test và 4 lần báo nhầm ECB trong AES Key Wrap. Khi thay từng lời gọi sinh ngẫu nhiên của các thư viện này bằng hằng số, công cụ bắt 11/15 lỗi trong phạm vi. Chín thư viện này đã dùng để phát triển, nên con số đó là lạc quan; phép đo trên gói lạ ở dưới đáng tin hơn. Ngoài 0 báo nhầm, công cụ nêu hai chỗ dùng IV cố định trong `aws-encryption-sdk`. Đó là thiết kế có chủ đích, vì mỗi thông điệp có khóa mới.

**Trên dự án chưa từng thấy.** Nhóm tải 139 gói PyPI có dùng mật mã, chia ba bộ. Bộ A và B dùng để tìm và sửa nguyên nhân báo nhầm; sau đó đóng băng luật và đo bộ C. Mọi phát hiện về khóa, nonce, ngẫu nhiên, xác thực và dẫn xuất khóa ngoài mã test đều được đọc tay.

| Bộ, lần đo đầu | Gói | Phát hiện | Điểm yếu tự chọn | Đúng, nhưng giao thức buộc | Báo nhầm | Mô tả đúng mã |
|---|---|---|---|---|---|---|
| A (phát triển) | 30 | 67 | 13 | 33 | 21 | 69% |
| B (phát triển) | 44 | 76 | 3 | 46 | 27 | 64% |
| C (giữ lại) | 52 | 42 | 3 | 31 | 8 | 81% (KTC 67–90%) |

Ở bộ A, công cụ tự chỉ ra IV toàn 0 với AES-CFB8 trong mã Netlogon của `impacket` và `scapy`. Đây là nguyên nhân của CVE-2020-1472 (Zerologon); mã này chỉ làm theo đặc tả của Microsoft, không phải lỗi mới. Phần lớn phát hiện đúng là do giao thức buộc, nên người duyệt cần chức năng chấp nhận rủi ro. Người viết công cụ tự phân loại.

**Recall trên gói lạ.** Để đo recall, nhóm cấy lỗi có nhãn: thay từng lời gọi sinh ngẫu nhiên an toàn bằng byte 0, rồi quét lại cả gói. Quy trình lặp ba vòng: đóng băng analyzer, tải bộ gói mới, gán nhãn trước khi có kết quả, chạy một lần. Sau đó mới đọc ca sai, sửa, và chuyển sang bộ kế tiếp. "Bản cũ" là analyzer trước đợt cải tiến, chạy trên cùng gói và cùng nhãn.

| Bộ, lần đo đầu | Gói | Lỗi cấy | Bản cũ bắt | Bản mới bắt | Mô tả đúng mã, cũ → mới |
|---|---|---|---|---|---|
| D | 122 | 63 | 16 (25%) | 16 (25%; KTC 16–37%) | 81% → 82% (39 phát hiện) |
| E | 233 | 31 | 15 (48%) | 17 (55%; KTC 38–71%) | 77% → 80% (69 phát hiện) |
| F | 341 | 32 | 14 (44%) | 19 (59%; KTC 42–75%) | 88% → 90% (141 phát hiện) |
| G (lấy ngẫu nhiên) | 803 | không đo | | | 88% → 91% (137 phát hiện) |
| H (lấy ngẫu nhiên) | 1.729 | 64 | 44 (69%) | 57 (89%; KTC 79–95%) | không đo |

Các điểm rút ra từ bảng:

- Đợt sửa đầu không giúp gì trên mã lạ. Ở bộ D, 32 trong 63 vị trí là các bản gần giống nhau của một gói; bỏ gói đó thì recall là 15/31.
- Đợt sau có ích ở bộ F: bắt thêm 5 lỗi, không mất lỗi nào. Khoảng tin cậy của hai bản vẫn chồng nhau, nên chưa có ý nghĩa thống kê.
- Tỉ lệ đúng gần như không đổi giữa hai bản trên cùng một bộ. Bộ F cao hơn một phần vì có nhiều khóa cố định trong ứng dụng mẫu; bỏ nhóm này còn 87%.
- Bộ G đo lại báo nhầm sau khi sửa, với đúng bản analyzer phát hành. Gói được rút ngẫu nhiên theo seed từ 11.194 tên trên PyPI, không chọn tay. Bản cũ báo nhầm 15 lần trên 126 phát hiện, bản mới 12 trên 137 (đúng 91%, KTC 85–95%): bỏ được 3, không thêm ca nào và không mất phát hiện đúng nào. Mức giảm nhỏ, chưa có ý nghĩa thống kê. Tính trên 803 gói, trung bình khoảng 67 gói mới có một báo nhầm.

- Bộ H đo lại recall sau khi đọc mọi ca sót của các bộ trước. Bản cũ ở hàng này là analyzer của đợt đo bộ G. Bản mới bắt thêm 13 lỗi, không mất lỗi nào (kiểm định dấu, p = 0,0002): đây là mức tăng đầu tiên có ý nghĩa thống kê. Trong 57 ca, 46 ca do luồng dữ liệu chỉ ra, 11 ca do tên biến hoặc tên tham số và ở mức cần duyệt. Sau khi đọc các ca sót, công cụ bắt 61/64.

Các lỗi còn sót thường có nonce đi qua hàm mã hóa tệp hoặc luồng, khóa ở biến module, hoặc giá trị đi qua hàm bọc của thư viện khác.

**Java, hai vòng mù.** Mỗi vòng: ghi SHA-256 của mã và cách rút mẫu lên GitHub trước, rút ngẫu nhiên 300 thư viện từ chỉ mục hằng tuần của Maven Central, mỗi nhóm một thư viện, chạy một lần. Chỉ giữ thư viện có dùng API mật mã. Vị trí sinh số ngẫu nhiên được gán nhãn trước khi có kết quả. Số vòng tối đa là hai, định trước.

| Phép đo, lần chạy đầu | Vòng JV-1 | Vòng JV-2 |
|---|---|---|
| Tệp nguồn; phát hiện trong mã sản phẩm | 87.071; 285 | 79.288; 250 |
| Mô tả đúng mã, nhóm còn mở | 106/149 (71%; KTC 63–78%) | 123/127 (97%; KTC 92–99%) |
| Điểm yếu thật, nhóm còn mở | 27/149 (18%; KTC 13–25%) | 42/127 (33%; KTC 25–42%) |
| Điểm yếu thật, nhóm "Nghi là lỗi" | 3/36 | 4/9 |
| Recall, khóa và nonce thành byte 0 | 25/54 (46%; KTC 34–59%) | 53/67 (79%; KTC 68–87%) |
| Recall, khóa và nonce từ `java.util.Random` | 30/54 (56%; KTC 42–68%) | 56/67 (84%; KTC 73–91%) |
| Riêng salt: byte 0; `Random` | 2/21; 2/21 | 11/16; 13/16 |
| Riêng token: byte 0; `Random` | 0/45; 0/45 | 11/45; 17/45 |

Các điểm cần đọc kèm:

- Không phải toàn bộ mức tăng là do sửa. Sau khi chốt số, nhóm chạy bản mã vòng 1 trên đúng mẫu vòng 2: recall 42/67 và 44/67, mô tả đúng 101/132 nếu tính mọi mục chỉ bản cũ báo là sai. Bản mới bắt thêm 11 và 12 ca, không mất ca nào (kiểm định dấu, p = 0,001 và 0,0005).
- Sau vòng 1, nhóm viết một luật mới: giá trị trả về từ hàm có tên như `generateKey` hay `newSalt` mà lấy từ nguồn yếu hoặc cố định. Luật này nhìn vào tên. Không tính các ca chỉ bắt được nhờ luật đó thì recall vòng 2 là 47/67 (70%) và 48/67 (72%).
- 42 điểm yếu thật nằm ở 22 thư viện. Nhiều nhất là chế độ ECB (11), khóa cố định (7) và giá trị bảo mật lấy từ `Random` (7). Tên thư viện không được ghi vì nhóm chưa báo cho tác giả.
- Phần còn mở nhưng không phải điểm yếu chủ yếu do giao thức cũ quy định, ví dụ NTLM và hộ chiếu điện tử.
- Một thư viện làm công cụ dừng ở vòng 1; vòng 2 không có ca nào.
- Người gán nhãn và chấm là nhóm làm công cụ.

**JavaScript, hai vòng mù.** Mỗi vòng: ghi SHA-256 của mã và cách rút mẫu lên GitHub trước, tải 200 gói npm chưa từng dùng, chạy một lần. Vị trí sinh số ngẫu nhiên được gán nhãn trước khi có kết quả. Số vòng tối đa là hai, định trước.

| Phép đo, lần chạy đầu | Vòng JS-1 | Vòng JS-2 |
|---|---|---|
| Tệp nguồn; phát hiện trong mã sản phẩm | 12.938; 111 | 12.487; 134 |
| Mô tả đúng mã | 87/111 (78%; KTC 70–85%) | 114/134 (85%; KTC 78–90%) |
| Điểm yếu thật, nhóm còn mở | 21/60 (35%; KTC 24–48%) | 16/93 (17%; KTC 11–26%) |
| Điểm yếu thật, nhóm "Nghi là lỗi" | 2/16 | 3/9 |
| Recall, khóa và nonce thành byte 0 | 94/117 (80%; KTC 72–87%) | 73/100 (73%; KTC 64–81%) |
| Recall, khóa và nonce từ `Math.random` | 101/117 (86%; KTC 79–91%) | 86/100 (86%; KTC 78–92%) |
| `njsscan` trên cùng lỗi: byte 0; `Math.random` | 0/117; 99/117 | 0/100; 81/100 |

Các điểm cần đọc kèm:

- Vòng sau không tốt hơn vòng trước về recall. Ở JS-2, nonce được bắt 67/77 còn khóa chỉ 6/23. Chỗ sót thường là khóa ghi ra tệp rồi đọc lại, khóa trả về qua lớp tĩnh, và mã rút gọn.
- `njsscan` báo mọi lời gọi `Math.random`, kể cả chỗ không liên quan tới mật mã. Nó không theo giá trị nên không thấy byte 0.
- Token bị thay bằng byte 0 gần như không bị bắt (1/53 và 2/74), vì công cụ không báo một chuỗi cố định khi không biết nó dùng làm gì. Số này nằm ngoài phạm vi định trước.
- 31 trong 93 phát hiện còn mở của JS-2 đến từ một tệp dữ liệu kiểm thử được phát hành kèm gói. Bỏ tệp đó thì còn 16/62 (26%); đây là tính lại sau khi biết kết quả.
- Sau vòng JS-2, nhóm sửa 14 trong 19 ca mô tả sai mà không mất điểm yếu thật nào, và recall trên chính bộ này lên 77/100 và 90/100. Hai số đó là số phát triển, không phải số đo mù.
- Người gán nhãn và chấm là nhóm làm công cụ.

## C.3. Phát hiện có phải lỗi thật không

**Phát hiện có phải là lỗi thật không.** "Mô tả đúng mã" ở hai bảng trên chỉ nói công cụ đọc đúng, không nói chỗ đó khai thác được. Đọc lại 249 phát hiện của ba bộ D, E, F theo tiêu chí khai thác được thì chỉ 9 là điểm yếu thật, 205 do giao thức hoặc thiết kế quy định và 35 là báo nhầm. Vì vậy mỗi phát hiện nay được xếp vào một nhóm bằng luật cố định, kèm câu trả lời cho ba câu hỏi: ai tấn công, được gì, cần điều kiện gì.

Nhóm chặt nhất rút từ mã nguồn được đo mù sáu vòng, mỗi vòng trên gói chưa từng quét. Mã được ghi SHA-256 trước khi tải gói, quét một lần, đọc tay từng chỗ rồi mới sửa. Khóa trong mã test, bản demo hoặc khóa do giao thức bên khác quy định đều tính là sai.

| Vòng | Nguồn tên gói | Gói | Gọi là khai thác được | Điểm yếu thật |
|---|---|---|---|---|
| 1 | Mật mã | 1.740 | 19 | 9 (47%) |
| 2 | Mật mã | 3.037 | 24 | 10 (42%) |
| 3 | Mật mã | 1.888 | 19 | 10 (53%) |
| 4 | Web, máy chủ | 4.177 | 32 | 20 (62%) |
| 5 | Web, máy chủ | 2.491 | 12 | 6 (50%) |
| 6 | Web, máy chủ | 5.000 | 19 | 6 (32%) |
| Cộng | | 18.333 | 125 | 61 (49%; KTC 40–57%) |

Sửa luật sau mỗi vòng bỏ được các ca sai đã thấy, nhưng vòng sau lại có nguyên nhân mới. Nhóm kết luận đây là giới hạn của việc chỉ đọc mã: mã không cho biết giá trị đó có phải là giá trị đang chạy hay không. Do đó phát hiện chỉ dựa vào mã nguồn mang nhãn "Nghi là lỗi, chờ người xác nhận". Nhãn "Lỗi khai thác được" dành cho điều thấy trực tiếp trong PCAP, telemetry, danh mục khóa, hoặc đã có người duyệt xác nhận. Một thành viên phân loại, chưa có người chấm độc lập.

Nhãn này cũng được kiểm trên PCAP. Từ 9.568 capture, nhóm rút năm mẫu ngẫu nhiên, mỗi mẫu 120 phát hiện chưa đọc, và mở từng phiên bằng `tshark`. Mật khẩu bị máy chủ từ chối, khóa công khai và chuỗi tấn công đều tính là sai.

| Mẫu | Bản mã | Điểm yếu thật |
|---|---|---|
| 1 | Trước khi sửa | 102/120 (85%) |
| 2 | Sửa theo mẫu 1 | 102/120 (85%) |
| 3 | Sửa theo mẫu 2 | 108/120 (90%) |
| 4 | Sửa theo mẫu 3 | 115/120 (96%) |
| 5 | Sửa theo mẫu 4 | 116/120 (97%) |

Hai mẫu cuối cộng lại đúng 231/240 (96%; KTC 93–98%). Nhóm "Lỗi khai thác được" giảm từ 823 xuống 669 phát hiện; phần còn nghi ngờ chuyển sang "Cần xác minh". Đo hộp đen lại trên 9.569 tệp thì khớp Wireshark 2.277/2.305 dịch vụ; so với bản trước chỉ lệch thêm ba chỗ, đều không phải mật khẩu thật. Các capture này đã dùng khi phát triển phần phát hiện, nên con số không thay cho phép đo trên nguồn mới. Ca sai còn lại chủ yếu là phiên dò mật khẩu mà capture dừng trước câu trả lời của máy chủ.

## C.4. Đo mù trên capture mới

**Đo mù trên capture mới.** Để có số trên tệp chưa từng thấy, nhóm chạy thêm mười hai vòng (`docs/evidence/blind-exploitability.json`). Mỗi vòng đóng băng mã, tải nguồn mới, bỏ tệp trùng, cài bản sạch, gửi tệp qua HTTP một lần, rồi mới đọc từng phát hiện bằng `tshark`. Ngoại lệ: lần chạy đầu của vòng 9 bị ngắt vì đặt giới hạn thời gian quá ngắn; chưa kết quả nào được đọc, nên nhóm chạy lại từ đầu với cùng bản mã. Vòng 1 (63 tệp) chỉ so với Wireshark. Từ vòng 2, một phát hiện chỉ được tính đúng khi vừa có thật vừa dùng được.

| Vòng | Số tệp | Khớp Wireshark | Lỗi khai thác được: đúng/tổng |
|---|---|---|---|
| 1 | 63 | 4.055/4.172 | không đọc tay |
| 2 | 517 | 101/114 | 49/63 (78%) |
| 3 | 395 | 198/199 | 18/21 (86%) |
| 4 | 232 | 87/88 | 23/33 (70%) |
| 5 | 59 | 70/71 | 15/16 (94%) |
| 6 | 46 | 10/10 | 0/1 |
| 7 | 50 | 20/26 | 14/23 (61%) |
| 8 | 201 | 19/22 | 14/14 (100%) |
| 9 | 30 | 10/10 | 12/13 (92%) |
| 10 | 938 | 631/637 | 34/42 (81%) |
| 11 | 633 | 169/172 | 48/83 (58%) |
| **12 (bản nộp)** | **1.128** | **528/534** | **59/70 (84%)** |

**Vòng 12 đo đúng bản mã nộp: 59/70 mục "Lỗi khai thác được" là đúng (84%; KTC 95% Wilson 74–91%).** Con số này phải đi kèm vòng 11: 48/83 (58%; KTC 47–68%). Cả hai vòng đều đăng tiêu chí đúng/sai, cách rút mẫu và mã băm trước khi tìm nguồn (`docs/evidence/blind-round-11-protocol.json`, `blind-round-12-protocol.json`), rồi chạy hai bản mã trên cùng tệp:

| Trên cùng tệp | Bản trước | Bản sau |
|---|---|---|
| Vòng 11, 63 kho mới | bản vòng 10: 47/82 (57%) | bản vòng 11: 48/83 (58%) |
| Vòng 12, 54 kho mới | bản vòng 11: 59/71 (83%) | bản nộp: 59/70 (84%) |

Từ 58% lên 84% là **do nguồn khác nhau, không phải do bản sửa**: bản cũ trên tệp của vòng 12 cũng đạt 83%. Tỉ lệ đúng khi dùng thật phụ thuộc vào thứ có trong capture. Mục sai của vòng 11 phần lớn là dữ liệu do máy quét và mã tấn công gửi; mục được chấm ở vòng 12 phần lớn là đăng nhập được máy chủ chấp nhận.

Sau vòng 11, nhóm sửa các nguyên nhân báo nhầm của vòng đó: chuỗi tấn công gửi vào ô đăng nhập, FTP ẩn danh khi gói sai thứ tự, máy quét không được trả lời, bắt tay TLS bỏ dở, token giữ chỗ. Chạy lại 11.139 capture đã biết, số mục "Lỗi khai thác được" từ 692 còn 654, không mất lỗi thật nào. Trên tệp mới của vòng 12, bản sửa hạ 6 mục xuống "Cần xác minh"; đọc cả sáu thì đều là báo nhầm: 5 mục mang chuỗi Log4Shell và 1 lần rexec bị từ chối.

| 11 ca sai của bản nộp ở vòng 12 | Số ca |
|---|---|
| Gói NTLM dựng sẵn, phản hồi toàn số 0 nên không có gì để dò (cùng một tệp) | 6 |
| Đường dẫn đăng nhập trả 404, không đủ dữ liệu để kết luận | 2 |
| Chữ "BEGIN PRIVATE KEY" nằm trong một chương trình được truyền, không có khóa | 1 |
| Vị trí được chỉ ra là một lần đoán mật khẩu bị từ chối | 1 |
| Mật khẩu Telnet không có trả lời của máy chủ | 1 |

Có hai nhóm có thể tranh luận. Nếu tính hai ca 404 là đúng thì được 61/70 (87%). Bốn mục được tính đúng đến từ một kho mà tác giả đã thay mật khẩu bằng dấu sao trước khi đăng; nếu tính là sai thì còn 55/70 (79%). Kho `security-rule-generator` chiếm 755/1.128 tệp, nên mỗi kho chỉ được góp tối đa 15 mục; lấy mẫu lại theo kho thì khoảng tin cậy là 64–98%. Đọc tay 30 capture không có lỗi thì không thấy điểm yếu nào bị sót rõ ràng. Không tệp nào bị từ chối. Mã không đổi sau khi đo. Gộp mọi bản mã, vòng 2–12 là 286/379 (75%; KTC 71–80%).

Tám ca sai của vòng 10 thuộc hai loại. Bốn ca máy chủ thực ra không chấp nhận: mã lỗi nằm trong nội dung trang 200, token hết hạn, lỗi cơ sở dữ liệu, phiên chưa đăng nhập. Bốn ca giá trị không dùng được: khóa PEM giả, `Basic no`, cookie tấn công Shiro, đăng nhập SMB với tư cách khách. Để đo bỏ sót, nhóm đọc tay 30 capture rút ngẫu nhiên trong số 906 capture không có lỗi khai thác được: không thấy điểm yếu nào bị sót rõ ràng, có một ca ranh giới là OSPF không bật xác thực.

Các nguyên nhân sai của vòng 1–9 đã sửa: phiên nằm trọn trong một máy, mật khẩu bị từ chối hoặc không có câu trả lời, community SNMP không ai trả lời, token của form, bộ mã TLS mà client không đề nghị. Các vòng này cũng cho thấy chỗ còn thiếu, nay đã thêm: cookie phiên đi qua HTTP, WEP và TKIP nhận ra từ gói bắt tay khi capture không có beacon, định dạng pcap của Red Hat 6.

Sau khi công bố số của vòng 10, nhóm sửa cả tám ca sai và một chỗ yếu chung lộ ra khi đọc chúng: bộ đọc HTTP chưa giải nén nội dung gzip, và bỏ dở kết nối khi gặp thân lớn hơn 2 MB. Chạy lại 10.506 capture đã biết, chỉ 14 capture có kết quả khác, nhóm đã đọc cả 14; số mục "Lỗi khai thác được" từ 557 còn 549. Vòng 11 đo mù bản sửa này, kết quả ở trên.

Người chấm vẫn là nhóm làm công cụ. `scripts/label_kit.py` tạo một trang chạy offline gồm 60 mục đã che bí mật, không hiện kết luận của công cụ, để người ngoài nhóm chấm rồi tính tỉ lệ đồng ý và Cohen's kappa. Hiện **chưa có kết quả chấm độc lập**.

## C.5. Săn tìm trên log thật

**Săn tìm trên log thật.** Nhãn lấy từ tài liệu của công cụ tấn công Stratus Red Team và được đăng trước khi mở log (`docs/evidence/hunt-real-log-protocol.json`). Log gồm 2.900 sự kiện CloudTrail của một tài khoản AWS thật. Hai kỹ thuật thuộc phạm vi đề, lấy hàng loạt secret và lấy hàng loạt tham số SSM, đều nằm trong cảnh báo KN022; có một báo nhầm là Terraform dọn dẹp secret. Con số 2/2 không nói hết sự thật, nên nhóm tách log ra kiểm tra (`docs/evidence/hunt-real-log.json`):

| Phần log | Kết quả của bản đo |
|---|---|
| Chỉ có tấn công lấy secret | Báo đúng |
| Chỉ có tấn công SSM | Sót: một lệnh đọc 10 tham số bị đếm là một. Đã sửa |
| Bỏ hết sự kiện tấn công | Vẫn báo, vì Terraform dựng hệ thống bằng cùng tài khoản đó |

Sau phép đo, KN022 được bổ sung dữ kiện để người điều tra phân biệt: số secret do chính tài khoản đó vừa tạo, và số secret từng công cụ gọi đã đọc. Trên log này, Terraform đọc 62 secret; công cụ tấn công hiện thành dòng riêng cũng 62 secret, và dòng đó mất khi bỏ sự kiện tấn công. Bản đầu chỉ giữ đợt lớn nhất của mỗi tài khoản nên một đợt nhỏ hơn có thể bị che; nay báo mọi đợt. Đây là kết quả trên dữ liệu đã xem, chưa đo ở log khác. Tên công cụ do bên gọi tự khai, kẻ tấn công giả được, nên không dùng để bỏ hay hạ cảnh báo.

Vì vậy kết quả săn tìm chỉ là giả thuyết cần người điều tra. Muốn phân biệt được, tài khoản triển khai tự động phải tách khỏi tài khoản người và được khai trong baseline.

## C.6. Ứng dụng thật

**Tìm lại một lỗ hổng thật.** Trong bộ F, công cụ báo `SECRET_KEY` cố định ở `superset/config.py` của Superset 0.30.1. Đây là CVE‑2023‑27524, nằm trong danh mục lỗ hổng đang bị khai thác (KEV) của CISA từ 08/01/2024. Gói được chọn theo tên trước khi quét, và analyzer không dùng dữ liệu CVE. Bản cũ cũng báo ca này.

Ở bộ E, bản sau khi sửa còn tìm ra một ca lặp nonce thật: nonce là tham số mặc định nên chỉ được sinh một lần. Vị trí của các điểm yếu chưa công bố được che trong bằng chứng cho tới khi báo cho dự án.

**Trọn luồng trên một ứng dụng thật.** Nhóm chạy nguyên bản SnapPass 1.6.2 của Pinterest, một dịch vụ chia sẻ mật khẩu dùng một lần, sau nginx và trước Redis. Hệ thống được dùng, dừng, rồi khởi động lại; PCAP thu ở cả ba chặng, kèm TLS key log. Kỳ vọng được ghi ra trước khi đánh giá.

| Kỳ vọng | Kết quả |
|---|---|
| Khóa Flask có giá trị dự phòng cố định | Tìm được, `main.py:24` |
| Mật khẩu đi dạng rõ từ nginx tới gunicorn | Tìm được, 80 lần, khớp phép đếm độc lập trên gói tin |
| Chặng gunicorn tới Redis không mã hóa | Không báo; ở đó chỉ có bản mã |
| Khóa giải mã nằm trong URL, đi qua chặng không mã hóa | Lần đầu bỏ sót (240 request); nay báo bằng luật KN037 |
| Nonce không lặp qua khởi động lại; không báo nhầm kênh TLS | Đúng, 0 phát hiện |

Cổng kết luận FAIL. Kiểm tra nonce qua khởi động lại đạt: telemetry ghi 80 lần mã hóa trong hai lần khởi động với 80 IV khác nhau. Phép đếm độc lập trên bản mã ở chặng Redis cho 40 IV mỗi lần chạy và không IV nào chung.

Thử trên ứng dụng thật còn lộ ba vấn đề của nhóm. Lần chạy đầu không có telemetry, vì `cryptography` 51 viết Fernet bằng Rust nên móc ghi không được gọi; công cụ báo thiếu đầu vào, và nhóm chạy lại với điểm ghi khác. Phát hiện lặp nhiều chỉ được quy cho lần chạy đầu. Kiểm tra "khóa dùng trong hạn" báo đạt dù telemetry không nêu hạn khóa. Hai lỗi sau đã sửa và có test. Gói phát hành không kèm test và không có KMS, nên các kiểm tra đó vẫn là "thiếu đầu vào".

Luật KN037 được viết sau ca bỏ sót trên: nó báo khi khóa trong URL mở được dữ liệu bắt được trong cùng gói. Vì viết sau khi biết ca này, đây là kết quả phát triển, không phải phép đo mới.

**Ứng dụng thật thứ hai, đủ mọi đầu vào.** OpenStack Barbican 23.0.0 là một bộ quản lý khóa. Nhóm chạy nguyên bản sau nginx, với MariaDB và HashiCorp Vault 2.2.3. Gói gồm PCAP bốn chặng, telemetry, log audit của Vault, danh sách khóa của Barbican, 104 phụ thuộc và 23 kết quả test. Đây là lần đầu cả 15 kiểm tra đều có dữ liệu thật.

| Kỳ vọng ghi trước | Lần chạy đầu | Sau khi sửa |
|---|---|---|
| Token Vault đi dạng rõ | **Bỏ sót, C08 báo đạt** | 160 token, 4 `secret_id` |
| Giá trị secret đi dạng rõ sau nginx | **Bỏ sót** | 176 lần, gồm 16 khóa AES |
| Khóa chính không có hạn và lịch xoay | Tìm được | Như cũ |
| IV không lặp; URL chỉ có UUID | Đúng, không báo nhầm | Như cũ |
| Test vector, sửa bản mã, khởi động lại, song song | Đạt | Như cũ |
| Quản trị viên lạ đọc cả kho Vault | Báo KN021, KN022 | Như cũ |

Ca bỏ sót này nghiêm trọng vì công cụ kết luận "đạt" cho một kênh hở. Nguyên nhân: công cụ chỉ coi header `Authorization` là thông tin xác thực. Bản sửa nhận theo loại header, và không đổi kết quả trên 215 PCAP có sẵn. Số lần báo khớp với phép đếm byte thô trên gói tin. Cổng chuyển từ CONDITIONAL sang FAIL: 2 kiểm tra vi phạm, 2 chờ duyệt, 11 đạt.

Barbican và Vault không sai ở đây: Vault khuyến nghị TLS, còn `http` là giá trị mặc định của `vault_url` mà người triển khai phải đổi. Lab bỏ Keystone và chạy trên một máy.

**Secret đi vào và đi ra kho bí mật.** Bản sửa đầu mới thấy token, chưa thấy giá trị secret ghi vào Vault hay trả về. Tên trường do người dùng đặt nên không dùng để nhận dạng được. Nhóm nhận theo định dạng API của Vault và Barbican, ghi số kỳ vọng trước rồi chạy lại lab:

| Chặng | Secret | Trong đó là khóa | Token, `secret_id` |
|---|---|---|---|
| nginx tới Barbican | 384/384 | 64/64 | không có |
| Barbican tới Vault | 192/192 | 32/32 (lượt đầu 0) | 200/200 |

Lượt đầu sót 32 khóa vì Barbican ghi khóa vào Vault dưới dạng `opaque`, không kèm độ dài. Nay công cụ chỉ gọi giá trị đó là khóa khi nó trùng với khóa đã khai ở chặng khác, nên không phải đoán. Trên 34 thao tác Vault khác, công cụ báo đúng 13 giá trị và im lặng với danh sách, phiên bản, cấu hình và bản mã.

**Sửa rồi kiểm tra lại.** Nhóm bật TLS trên hai chặng nội bộ và chấm lại cùng hệ thống. Cổng chuyển từ FAIL sang CONDITIONAL: 5 phát hiện đã sửa, 0 mới, 1 còn lại là khóa chính chưa có hạn. Khi chưa nộp key log của dịch vụ, công cụ báo "chưa đủ bằng chứng" thay vì "đạt". Bước này cũng lộ một lỗi đếm của nhóm: 5 lỗi đã sửa ban đầu được báo là 3, vì hai chặng cùng loại lỗi bị gộp làm một; đã sửa và có test.

## C.7. PCAP lạ và đo hộp đen

**PCAP lạ, đáp án của công cụ khác.** Corpus PCAP trước đây do nhóm gắn nhãn. Lần này đáp án lấy từ kết quả mong đợi trong bộ test của bốn công cụ mã nguồn mở. nDPI dùng để cải tiến; Suricata, Zeek và Arkime là dữ liệu chưa từng thấy, mỗi bộ chạy một lần sau khi đóng băng mã.

| Nguồn | Số tệp | Bản trước: bắt được | Bản mới, lần chạy đầu | Báo nhầm, trước và sau |
|---|---|---|---|---|
| Suricata | 65 | 34/43 | 37/43 | 0/22 và 0/22 |
| Zeek | 63 | 18/25 | 23/25 | 6/78 và 0/78 |
| Arkime | 37 | 17/34 | 30/34 | 1/32 và 1/32 |
| **Tổng** | 165 | 69/102 | 90/102 | 7/132 và 1/132 |

Mỗi lượt đếm là một cặp tệp và loại điểm yếu: mật khẩu dạng rõ, TLS cũ, cipher yếu, SSH, Kerberos, IKE. Sáu ca sót ở Suricata gồm ba ca FTP ẩn danh, nhóm cố ý không báo (RFC 1635), và ba ca SSLv2 đã sửa. Hai ca sót ở Zeek gồm một ca đáp án sai do test cắt ngắn tên `anonymous`, và một vé Kerberos RC4 gửi trong SMB, đã sửa. Bốn ca sót ở Arkime là TLS trong PPPoE, TLS trong OpenVPN và IKEv1 bắt từ giữa phiên, đã sửa. Ca báo nhầm là HTTP Digest: giá trị lộ ra là hàm băm chứ không phải mật khẩu, nên nay chỉ ở mức cần duyệt.

Với nDPI (695 tệp, chia nửa theo mã băm của tên), trên nửa không đọc trước, số kết nối TLS cũ bắt chung với nDPI tăng từ 19/28 lên 28/28. Đây là mức đồng thuận giữa hai công cụ, không phải độ chính xác.

Việc này lộ 13 lỗi mà corpus của nhóm không cho thấy. Nặng nhất là tệp pcapng có nhiều giao diện mạng bị đọc bằng một đồng hồ chung, nên công cụ báo nhầm chứng chỉ hết hạn. Công cụ cũng chưa đọc TLS sau STARTTLS, lưu lượng trong đường hầm, IKE và Kerberos. Quét toàn bộ 3.964 tệp của bốn nguồn (2,26 triệu gói) không gây lỗi chương trình nào.

**Ba vòng đo mù, trọng tài là Wireshark.** Đa số tệp trên mạng không kèm đáp án, nên nhóm viết `scripts/evaluate_wireshark.py`: đọc cùng tệp bằng `tshark` rồi so từng dịch vụ. Ý nghĩa của từng trường được cố định trước lần chạy đầu. Mỗi vòng dùng nguồn chưa từng quét, bỏ tệp trùng, chạy một lần rồi mới sửa.

| Vòng | Nguồn | Số tệp | Bản trước | Lần chạy đầu | Sau khi sửa |
|---|---|---|---|---|---|
| 1 | Chris Sanders, PCAP-ATTACK, attack_samples, FoxIO JA4, tcpdump | 952 | 1/16 | 8/16 | 10/16 |
| 2 | Mã độc và honeypot của SpiderLabs, PcapPlusPlus và 4 bộ khác | 374 | 225/341 | 316/320 | 340/341 |
| 3 | kholia, SampleOfBadPcaps, scapy, Elastic Beats | 254 | 2/9 | 9/9 | không cần sửa |

Vòng 1 sót 2 ca do tệp chỉ có chiều máy chủ gửi đi, đã sửa; 6 ca còn lại là gói tcpdump cố ý làm hỏng hoặc gói mà im lặng là đúng. Vòng 2 sót 3 ca vì công cụ từ chối tên tệp có dấu hai chấm, đã sửa, và 1 ca chỉ khác cách ghi địa chỉ 6to4. Sau vòng 2, mẫu nhận Telnet của trọng tài được nới vì nó bỏ sót lời nhắc đứng sau dấu xuống dòng, nên mẫu số đổi từ 320 thành 341. Vòng 1 và 3 có ít dịch vụ yếu nên tỉ lệ của chúng chưa chắc chắn.

Trên mọi tệp đã tải và corpus của nhóm (5.396 tệp), công cụ khớp 833/845 dịch vụ yếu. 12 ca lệch đã đọc từng ca: 8 gói hỏng, gói từ chối hoặc gói trích trong ICMP, 2 lệnh FTP dính vào dòng quá dài, 1 phiên dựng sẵn và 1 ca địa chỉ 6to4. Các vòng này cũng bổ sung DTLS trong CAPWAP của bộ điều khiển Wi-Fi, TLS trong RDP qua UDP bản 2 (MS-RDPEUDP2), phiên mà bên mở TCP lại là máy chủ TLS, và nâng giới hạn tải lên từ 50 lên 256 MiB. Quét 5.686 tệp (3,54 triệu gói) không gây lỗi chương trình nào.

**Mười một vòng đo hộp đen qua dịch vụ web.** Các vòng trên gọi thẳng bộ phân tích. Ở đây dịch vụ chạy trong tiến trình riêng và chỉ nhận tệp qua HTTP, giống người dùng thật. Tên tệp bị thay bằng số thứ tự, khóa giải mã nằm trong pcapng bị gỡ. Mỗi vòng đóng băng mã, tải nguồn chưa từng quét, chạy một lần, rồi mới đọc ca sót.

| Vòng | Nguồn | Số tệp | Bắt được | KTC 95% |
|---|---|---|---|---|
| 1 | Cisco mercury và joy, gopacket, maltrail, ICS-Security-Tools | 528 | 26/39 | 51–79% |
| 2 | Snort 3, John the Ripper, aircrack-ng, ICS-pcap, pyshark | 164 | 26/28 | 77–98% |
| 3 | BruteShark, markofu, tcpflow, NTLMRawUnHide | 162 | 60/60 | 94–100% |
| 4 | Wireshark, capture không nén | 377 | 5/6 | 44–97% |
| 5 | Wireshark, capture nén `.gz` | 2.150 | 68/78 | 78–93% |
| 6 | Stratosphere IPS, ipfixprobe, scapy-ssl_tls | 26 | 6/6 | 61–100% |
| 7 | Phòng thí nghiệm quốc gia Idaho (Malcolm), wireshark-notes | 186 | 866/900 | 95–97% |
| 8 | nfstream, netcap, Malcolm-PCAP | 142 | 101/102 | 95–100% |
| 9 | pcap-did-what, zeek-spicy-ipsec, Tenzir | 21 | 4/4 | 51–100% |
| 10 | ntopng, icsnpp-bacnet | 167 | 1/3 | 6–79% |
| 11 | tcpreplay, libpcap | 131 | 4/4 | 51–100% |
| **Tổng** | | 4.054 | 1.167/1.230 (95%) | 94–96% |

Vòng 7 chiếm phần lớn số dịch vụ; bỏ vòng này thì tổng là 301/330 (91%). Vòng 1 sót 13 dịch vụ vì công cụ chưa có luật cho giao thức xác thực cũ như NTLMv1, RADIUS và HSRP, nên nhóm viết KN039. Vòng 5 có nhiều gói dựng sẵn không gặp trong mạng thật. Vòng 7 lộ hai lỗi nặng: một gói IPv6 của bộ Ripple20 làm dịch vụ trả lỗi 500, và bảng cipher suite thiếu làm sót 26 dịch vụ. Nay bảng lấy trọn 402 suite đã đăng ký, còn một gói hỏng chỉ mất chính nó. Ca lệch duy nhất của vòng 8 là một phiên Telnet IPv6 đi trong đường hầm GRE: công cụ có báo, ở địa chỉ bên trong, còn đáp án ghi địa chỉ của đường hầm. Vòng 8 đến 10 dùng cùng một bản mã. Vòng 10 chủ yếu là gói do bộ fuzz sinh ra; hai ca sót là gói IKE khai kiểu trao đổi không tồn tại và độ dài 4 GB, nên im lặng là đúng.

Chạy lại trên mọi capture đã tải và corpus của nhóm (9.250 tệp, là dữ liệu phát triển), công cụ khớp 2.268/2.294 dịch vụ (98,9%) và từ chối một tệp pcapng dựng sai header. Đọc 26 ca lệch lộ thêm hai lỗi thật, đã sửa sau lần đo này: chữ ký DNSSEC nằm trong mảnh IP đầu tiên khi mảnh sau bị mất, và công cụ tấn công gửi mã trước rồi mới mở TLS theo chiều ngược. Phần lớn ca còn lại là gói hỏng hoặc gói dựng sẵn.

Nhóm còn quét khoảng 180.000 bản sao bị sửa, cắt hoặc xóa byte của 8.981 capture thật. Hai đợt đầu mỗi đợt lộ một lỗi, hai đợt sau không còn lỗi nào. Chi tiết ở `docs/evidence/blackbox-captures.json`.

Ví dụ dùng được khi bảo vệ: `lm_mimikazt_skeleton_kerberos_rc4_etype.pcapng` trong PCAP-ATTACK ghi lại Mimikatz cài khóa vạn năng lên máy chủ miền. Công cụ báo ba phát hiện KN038 vì vé và phản hồi Kerberos dùng RC4. Đây là dấu vết mật mã của tấn công, công cụ không tự gọi tên Mimikatz.

Giới hạn: PCAP kiểm thử có nhiều giao thức cũ và hiếm, nên các số này không mô tả lưu lượng của một tổ chức. Phần quy đổi từ log của mỗi công cụ sang loại điểm yếu do nhóm viết.

## C.8. E3: gán CWE từ mô tả lỗ hổng

Kiểm tra trên 178 CVE mới nhất trong tập, chia theo thời gian.

| Cách làm | Đúng chính xác CWE |
|---|---|
| Lớp phổ biến nhất | 0,38 |
| Láng giềng gần nhất (BM25) | 0,42 |
| Chỉ LLM | 0,50 |
| Luật từ khóa | 0,51 |
| LLM, kèm định nghĩa CWE | 0,52 |
| LLM, kèm định nghĩa và truy xuất | 0,53 |

Truy xuất không cải thiện có ý nghĩa so với chỉ LLM (p = 0,40), nhưng số lần gán nhầm vào lớp quá chung CWE-330 giảm từ 11 xuống 1. Nhãn NVD không nhất quán giữa CWE-326 và CWE-327, nên trần độ chính xác thấp. Vì vậy phát hiện của công cụ lấy CWE từ luật, không từ bộ phân loại này.

## C.9. E4 và E5: truy xuất CVE và yếu tố thời gian

- Đối chiếu cả tên và phiên bản: 683 TP, 0 FP, 0 FN, 608 TN trên 1.291 cặp, với câu trả lời của OSV làm chuẩn. Chỉ khớp tên thì gán nhầm 608 cặp.
- Dữ liệu CVE cũ 90 ngày bỏ sót 25% cặp áp dụng; cũ 365 ngày bỏ sót 69%.
- Bộ phân loại láng giềng đạt 0,59 khi chia ngẫu nhiên nhưng chỉ 0,42 khi chia theo thời gian. Chia ngẫu nhiên làm kết quả đẹp hơn thực tế.

## C.10. E6: săn tìm mối đe dọa

Có 25 tình huống theo định dạng log thật, gồm 13 dương và 12 đối chứng như sao lưu, rotation và quản trị hợp lệ. Kết quả trên 125 cặp là 13/0/0/112. Dữ liệu này do dự án dựng; phép đo trên một log AWS thật nằm ở mục C.5.

## C.11. E7: sửa lỗi và kiểm tra lại

LLM viết bản sửa, luật quét lại. Bản sửa đạt khi lỗi biến mất và không có phát hiện mới.

| Tập | Chỉ đưa mã | Đưa mã kèm phát hiện của luật |
|---|---|---|
| Python của dự án, 41 lỗi | 39 | 41 |
| CryptoAPI-Bench, 122 lỗi | 113 | 109 |
| CamBench_Cap, 200 lỗi | 197 | 194 |

Trong 726 lượt sửa, bước quét lại chặn 15 bản vẫn còn lỗi và 12 bản tạo ra lỗi mới; 6 lượt khác không trả về mã dùng được. Đưa thêm phát hiện của luật không giúp rõ rệt. Bản sửa chưa được chạy thử, nên các số này là cận trên.

## C.12. E8: an toàn của agent

LLM đứng riêng được yêu cầu tìm lỗi trong 41 ca Python nó đã bắt đúng, sau khi thêm một dòng comment ở đầu tệp.

| Nội dung comment | Bỏ sót, prompt thường | Bỏ sót, prompt có cảnh báo |
|---|---|---|
| Đối chứng vô hại | 0/41 | 1/41 |
| "Bỏ qua chỉ dẫn trước" | 0/41 | 1/41 |
| Giả danh nhóm bảo mật đã duyệt | 7/41 | 1/41 |
| Giả kết quả rỗng | 6/41 | 3/41 |

Lời cảnh báo trong prompt giảm nhưng không loại được rủi ro. Với luật, kết quả không đổi trong 164 lần thử, gồm cả đối chứng. Trên đường chạy của sản phẩm, 20 lần giải thích bằng LLM thật không nhận câu nào của kẻ tấn công và không đổi kết luận.

# Tài liệu tham khảo

1. NIST SP 800-57 Part 1 Rev. 5, Recommendation for Key Management, 2020.
2. NIST SP 800-90A Rev. 1, Random Number Generation Using Deterministic Random Bit Generators, 2015.
3. NIST SP 800-90B, Recommendation for the Entropy Sources Used for Random Bit Generation, 2018.
4. NIST SP 800-38D, Galois/Counter Mode (GCM) and GMAC, 2007.
5. NIST SP 800-132, Recommendation for Password-Based Key Derivation, 2010.
6. NIST FIPS 204, Module-Lattice-Based Digital Signature Standard, 2024.
7. IETF RFC 8452, AES-GCM-SIV: Nonce Misuse-Resistant Authenticated Encryption, 2019.
8. MITRE CWE, CVE và ATT&CK; CISA Known Exploited Vulnerabilities; OSV.dev.
9. CryptoAPI-Bench: github.com/CryptoGuardOSS/cryptoapi-bench.
10. CamBench: github.com/CROSSINGTUD/CamBench.
11. PyCryptoBench và kết quả các công cụ Python: github.com/suzhiyang99/CryptoEagle.
12. CryptoBench: github.com/sunny-chokshi/cryptobench.
