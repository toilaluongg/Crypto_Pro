---
title: "KeyNonce Guard: phát hiện lỗi quản lý khóa, nonce và bộ sinh ngẫu nhiên trước khi phát hành"
subtitle: "Báo cáo cuối kỳ, NT219, Topic 03, mức cao học"
author: "[Họ tên, mã học viên]"
date: "26/12/2026"
lang: vi
---

# 1. Tóm tắt và phát biểu vấn đề

Thuật toán mật mã hiện đại hiếm khi bị phá trực tiếp. Hệ thống thường hỏng vì khóa nằm trong mã nguồn, nonce lặp lại sau khi dịch vụ khởi động lại, bộ sinh số ngẫu nhiên không dành cho mật mã, hoặc khóa đã hết hạn vẫn được dùng. Những lỗi này không làm chương trình chạy sai, nên kiểm thử chức năng không thấy.

KeyNonce Guard nhận mã nguồn, gói tin mạng, nhật ký truy cập khóa, cấu hình, danh mục khóa và SBOM của một hệ thống. Công cụ trả về các phát hiện có vị trí, mã CWE, bằng chứng và cách sửa, rồi chặn hoặc cho phép phát hành.

**Câu hỏi nghiên cứu.** Một agent dựa trên bằng chứng có phát hiện và phân loại lỗi khóa, nonce, RNG đáng tin hơn luật, thống kê hoặc LLM đứng riêng hay không?

**Trả lời ngắn, trong phạm vi các phép đo ở mục 11:** đáng tin hơn, khi luật xác định giữ quyền kết luận.

- Lỗi nằm ở trạng thái, không ở một giá trị. Luật theo trạng thái bắt 9/9 kịch bản, kiểm định thống kê bắt 1/9.
- LLM đọc mã ngắn tốt gần bằng luật, nhưng một dòng comment giả mạo làm nó bỏ sót tới 7 trong 41 lỗi. Luật không đổi kết quả lần nào trong 164 lần thử.
- Trên dữ liệu chưa từng thấy, công cụ bắt 182/240 (76%) lỗi cấy vào mã Python, Java và JavaScript, và 95% dịch vụ yếu trong PCAP.

Vì vậy thiết kế giữ luật xác định làm nơi ra kết luận. LLM chỉ giải thích.

**Đóng góp kỹ thuật chính**, trình bày ở mục 6 và mục 9. Đây là phần chính của báo cáo:

- So sánh nonce giữa nhiều lần chạy, tiến trình và thiết bị mà không lưu giá trị nonce (9.4).
- Phân tích luồng giá trị qua hàm và qua tệp cho Python, diễn giải trừu tượng có ngữ cảnh cho Java và JavaScript/TypeScript (9.1, 9.2).
- Đọc PCAP từ khung tin tới nội dung đã giải mã, với bí mật bị thay bằng HMAC ngay khi đọc (9.3).
- Theo từng `Cipher` tới lúc dùng để phân biệt mã hóa với giải mã, và cây quyết định tách lỗi khai thác được khỏi dấu hiệu cần xác minh (9.2, 9.5).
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

Mã nguồn chia năm lớp. Lớp trên gọi lớp dưới; lớp phân tích không biết gì về giao diện hay LLM.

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

**Hợp đồng giữa các lớp.** Mọi bộ phân tích trả về cùng một kiểu `Finding`. Nhờ vậy thêm một loại đầu vào không phải sửa phần phân loại, phần lưu hay cổng phát hành. Mỗi lớp chỉ được ghi phần của mình:

| Trường | Lớp đặt giá trị | Lớp không được đổi |
|---|---|---|
| Luật, CWE, vị trí, mã lý do | Phân tích | Mọi lớp sau |
| Dữ kiện (`evidence`), gồm fingerprint thay cho bí mật | Phân tích | Mọi lớp sau |
| Mức nghiêm trọng, độ tin cậy, trạng thái ban đầu | Danh mục luật | Phân loại, LLM |
| Lớp khai thác được và ba câu ai, được gì, cần gì | Phân loại (mục 9.5) | LLM |
| Ý kiến duyệt | Người duyệt, ghi thành bản ghi mới | Mọi mô đun tự động |
| Lời giải thích | LLM, nằm ở bảng riêng | Không áp dụng |

## 6.3. Logic hoạt động từ đầu vào tới đầu ra

Toàn bộ công cụ là một hàm từ một bộ tệp sang một kết luận. Cùng bộ tệp thì cùng kết luận, trừ dữ liệu CVE vốn thay đổi theo ngày.

```
đánh_giá(gói):
    tệp   = giải_nén_có_giới_hạn(gói)          # vượt giới hạn: từ chối cả gói
    loại  = nhận_loại(tệp)                     # theo đuôi tệp và nội dung
    K     = 32 byte ngẫu nhiên                 # khóa HMAC, chỉ sống trong lần quét
    F     = []
    với mỗi loại có bộ phân tích:
        F += phân_tích(mọi tệp cùng loại, K)   # xét chung, không xét từng tệp
    với mỗi f trong F:
        f.lớp = phân_loại(f, ngữ_cảnh(f))      # bốn lớp, mục 9.5
        ghi_vào_chuỗi(bằng_chứng(f))           # mục 9.10
    vấn_đề   = hợp_nhất(F)                     # chín họ điểm yếu
    kiểm_tra = chấm 15 mục từ F và phần chưa đọc được
    trả về cổng(kiểm_tra, mâu_thuẫn, rủi_ro_đã_nhận, chuỗi_còn_nguyên)
```

| Đầu vào | Câu hỏi công cụ trả lời | Đầu ra |
|---|---|---|
| Mã nguồn | Khóa, nonce, salt ở mỗi lời gọi mật mã đến từ đâu? | Dòng mã, nguồn của giá trị, câu cần xác minh |
| PCAP của một lần chạy | Phiên dùng thuật toán gì, có bí mật nào đi dạng rõ? | Số thứ tự gói, luồng, mã lý do |
| PCAP hoặc telemetry của nhiều lần chạy | Có cặp khóa và nonce nào xuất hiện hai lần? | Hai vị trí mang cùng fingerprint |
| Cấu hình, danh mục khóa | Hệ thống cho phép gì, khóa nào quá hạn? | Dòng cấu hình, mã khóa |
| SBOM, lockfile | Đúng phiên bản này có CVE không? | CVE, nguồn, cờ đang bị khai thác |
| Log truy cập khóa | Có ai đọc khóa khác thường? | Giả thuyết kèm kỹ thuật ATT&CK |

Ba nguyên tắc áp dụng ở mọi bước. Giá trị không xác định được thì công cụ im lặng và ghi phần chưa đọc vào độ phủ, không đoán. Một tệp hỏng chỉ mất chính nó. Thiếu một loại đầu vào thì kiểm tra tương ứng là "thiếu đầu vào", không phải "đạt".

## 6.4. Đường đi của một phát hiện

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

## 6.5. Mô hình dữ liệu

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

## 6.6. Luồng đánh giá một bản phát hành

Đầu vào là một gói bằng chứng của một bản build. Đầu ra là kết luận cho từng SR, danh sách vấn đề kèm cách kiểm tra lại, và cổng phát hành cho người duyệt ký.

![Hình 5. Mười bước của một lần đánh giá.](figures/steps.png){width=16cm}

| Bước | Đầu vào | Đầu ra |
|---|---|---|
| 1. Phạm vi | `target.yaml`: bản build, môi trường, người cho phép, hạn | Được chạy, hoặc dừng và ghi nhật ký |
| 2. Kiểm kê | Mọi tệp trong gói | Loại tệp, thư viện mật mã mã nguồn dùng |
| 3. Kế hoạch | SR‑01–SR‑08, tệp có sẵn | 16 kiểm tra: chạy được hoặc thiếu đầu vào |
| 4. Tĩnh, cấu hình | Mã nguồn, cấu hình, danh mục khóa | Phát hiện kèm CWE |
| 5. Lúc chạy | PCAP nhiều lần chạy, telemetry, kết quả test | Phát hiện quan sát trực tiếp |
| 6. CVE | SBOM | CVE đúng phiên bản, cờ KEV |
| 7. Săn tìm | Log truy cập, baseline | Giả thuyết kèm ATT&CK |
| 8. Hợp nhất | Mọi phát hiện | Vấn đề, mức tin cậy, mâu thuẫn |
| 9. Kiểm tra lại | Lần đánh giá trước | Đã sửa, còn lại, mới, chưa kiểm tra lại |
| 10. Cổng | 16 kiểm tra, mâu thuẫn | PASS, CONDITIONAL, FAIL và chữ ký người duyệt |

Kế hoạch ở bước 3 là bảng cố định, không do LLM sinh, để hai lần chạy cùng đầu vào cho cùng kết quả. Các bước 8 đến 10 là hàm thuần trên dữ liệu đã lưu và được tính lại mỗi lần mở báo cáo, nên ý kiến duyệt mới có hiệu lực ngay.

**Vai trò của agent.** Đề tài yêu cầu một agent có kiểm soát. Ở đây bộ lập kế hoạch chọn kiểm tra theo SR, bộ điều phối gọi các bộ phân tích, bộ kiểm chứng hợp nhất bằng chứng, và người duyệt đứng ở cổng. Mỗi hành động đều được ghi vào nhật ký kèm lý do cho phép hoặc từ chối.

## 6.7. Kiểm soát tại các biên tin cậy

| Biên | Cơ chế trong mã | Giới hạn mặc định |
|---|---|---|
| B1. Tệp nén | Đếm byte khi đang giải nén, không tin kích thước ghi ở header; từ chối link, đường dẫn thoát thư mục và không mở tệp nén lồng nhau | 5.000 tệp; tỉ lệ nén 200 |
| B1. Mã nguồn | Chỉ dựng cây cú pháp; đếm số nút | 3 triệu nút |
| B1. PCAP | Giới hạn số gói, số byte mỗi luồng; một gói hỏng chỉ mất chính nó | 256 MiB; 1 triệu gói; 8 MiB mỗi luồng |
| B2. Thăm dò mạng | Mặc định từ chối; phân giải tên một lần rồi nối đúng địa chỉ đó, nên đổi DNS giữa chừng không chuyển hướng được | 64 kết nối; 2 lần mỗi giây; dải mạng tối đa 1.024 địa chỉ |
| B3. LLM | Lọc hai chiều, xem mục 9.11 | Thử lại 1 lần |
| B4. Kho bằng chứng | Chuỗi băm và chữ ký, xem mục 9.10 | Không áp dụng |
| B5. API | Không có token thì chỉ mở được trên `127.0.0.1`; cookie `HttpOnly`, `SameSite=Strict` | Token từ 16 ký tự |

## 6.8. Triển khai và vận hành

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

| Kỹ thuật | Giải quyết việc gì | Cấu trúc dữ liệu chính | Chặn thời gian chạy bằng |
|---|---|---|---|
| Tóm tắt hàm (9.1) | Nonce tạo ở hàm này, dùng ở hàm khác | Bản tóm tắt cho mỗi hàm, chỉ mục import | Tối đa ba lượt lặp |
| Diễn giải trừu tượng (9.2) | Tên thuật toán được ghép lúc chạy | Tập khả năng của giá trị, vùng nhớ mô phỏng | 10.000 bước mỗi điểm vào |
| Ghép luồng và giải mã (9.3) | Gói đến lộn xộn, đã mã hóa | Đoạn dữ liệu có số gói gốc | 8 MiB mỗi luồng |
| Fingerprint có khóa (9.4) | So sánh nonce mà không giữ nonce | Bảng băm theo (khóa, nonce) | Mỗi sự kiện tra một lần |
| Cây quyết định (9.5) | Tách lỗi thật khỏi dấu hiệu | Dữ kiện quanh dòng mã hoặc phiên | Số câu hỏi cố định |
| So dải phiên bản (9.6) | CVE đúng phiên bản | Mốc `introduced`, `fixed` đã sắp | Tuyến tính theo số mốc |
| Cửa sổ trượt (9.7) | Đọc nhiều secret trong thời gian ngắn | Hai con trỏ trên log đã sắp | Tuyến tính sau khi sắp |
| Chuỗi băm có chữ ký (9.10) | Bằng chứng bị sửa hoặc xóa | Digest của bản ghi trước | Một lần băm mỗi bản ghi |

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

![Hình 7. Bộ diễn giải Java theo giá trị và theo hướng dùng của từng Cipher.](figures/java-analysis.png){width=16cm}

**Miền giá trị** (`java/values.py`). Bộ diễn giải chạy trên cây cú pháp của tree-sitter, không chạy trên JVM. Mỗi giá trị là một tập tối đa 12 khả năng:

| Khả năng | Ví dụ | Khi thành khóa hoặc nonce |
|---|---|---|
| Hằng số đã biết | `"DES"`, `12`, `null` | Báo cố định |
| Dữ liệu tính từ hằng số | `sha256("abc")`, mảng toàn byte 0 | Báo cố định |
| Từ nguồn yếu | `java.util.Random`, đồng hồ | Báo ngẫu nhiên yếu |
| Từ nguồn mạnh | `SecureRandom` | Không báo |
| Tham chiếu tới đối tượng | mảng, `Cipher`, đối tượng của dự án | Xét nội dung đối tượng |
| Không rõ | tham số từ ngoài, thư viện lạ | Không báo |

Dữ liệu ghép từ nhiều phần lấy nguồn tốt nhất trong các phần: 4 byte cố định nối với 8 byte ngẫu nhiên vẫn là ngẫu nhiên. Hai nhánh gặp nhau thì hợp hai tập, vì giá trị có thể đến từ nhánh nào cũng được.

**Cách duyệt** (`java/interpreter.py`). Có bốn điểm chính.

- **Theo ngữ cảnh lời gọi.** Phương thức của dự án được mở tại từng nơi gọi với đúng đối số ở đó, sâu tối đa 14 tầng. Hai nơi gọi khác nhau không bị trộn vào nhau. Hàm được xét từ phía gọi trước, hàm nào không ai gọi thì xét riêng với đối số không rõ.
- **Chỉ đi nhánh có thể xảy ra.** Điều kiện là hằng số thì chỉ theo một bên. Nếu không, hai trạng thái được chạy riêng rồi gộp.
- **Vùng nhớ mô phỏng.** Đối tượng và mảng có danh tính, nên `nextBytes(iv)` ở một hàm làm thay đổi đúng mảng `iv` mà hàm khác đang giữ.
- **Mô hình thư viện** (`jca.py`). Các lời gọi của JCA, Bouncy Castle, jjwt, java-jwt và Nimbus JOSE được mô tả bằng tay. Lời gọi lạ trả về "không rõ".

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

**Theo hướng dùng.** Cùng dòng `Cipher.getInstance("DES")` có thể mã hóa dữ liệu mới hoặc chỉ mở dữ liệu cũ, và chỉ trường hợp đầu là điểm yếu của dự án. Công cụ gắn cho mỗi `Cipher` và mỗi IV nơi nó được tạo. Khi gặp `init(mode, …)`, nó ghi hướng dùng ngược về nơi tạo đó, kể cả khi `mode` là tham số do nơi gọi truyền vào. Một nơi tạo chỉ được coi là "chỉ giải mã" khi mọi lần dùng đều đã thấy và đều là giải mã. Thấy một lần dùng không rõ thì phát hiện vẫn để mở.

**Kiểm soát thời gian chạy.** Mở mọi lời gọi có thể bùng nổ theo cấp số nhân. Mỗi điểm vào có ngân sách 10.000 bước và cả lượt quét có 3 triệu bước. Hết ngân sách thì phương thức được đọc lại mà không theo lời gọi, và báo cáo ghi rõ có bao nhiêu điểm vào bị đọc nông. Dự án lớn được đọc các tệp có gọi mật mã trước.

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

![Hình 8. Tám bước từ khung tin tới phát hiện.](figures/capture-pipeline.png){width=16cm}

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

**So với thống kê và học máy.** Nhóm cài hai kiểm định của SP 800-90B (RCT, APT), ước lượng min-entropy theo giá trị phổ biến nhất, và Random Forest để đối chứng. Kết quả ở mục 11.3 giải thích vì sao chúng không được dùng để ra kết luận.

**Giới hạn.** Chỉ thấy lặp trong dữ liệu đã nộp. Tên bộ sinh và hạn khóa trong telemetry do dịch vụ tự khai.

## 9.5. Phân loại: lỗi thật hay chỉ là dấu hiệu

**Vấn đề.** Khớp luật chưa có nghĩa là khai thác được. IV toàn 0 trong một hàm sinh khóa mới mỗi lần gọi là an toàn. Báo tất cả thành "lỗi" sẽ làm người dùng bỏ qua cả lỗi thật.

**Cách làm** (`exploitability.py`, `source_facts.py`). Mỗi phát hiện đi qua một cây quyết định cố định và nhận một trong bốn lớp:

| Lớp | Điều kiện | Người dùng làm gì |
|---|---|---|
| Lỗi khai thác được | Thấy trong dữ liệu chạy thật, hoặc người duyệt xác nhận; trả lời đủ ai tấn công, được gì, cần gì | Sửa trước khi phát hành |
| Nghi là lỗi | Mã nguồn cho thấy đủ đường tấn công | Xác nhận đó là giá trị đang chạy |
| Cần xác minh | Thiếu đúng một dữ kiện; công cụ nêu câu hỏi đó | Trả lời câu hỏi |
| Ghi nhận | Có lý do cụ thể cho thấy không phải lỗi | Không phải làm gì |

![Hình 9. Cây quyết định xếp một phát hiện vào bốn nhóm.](figures/exploitability.png){width=16cm}

**Với PCAP**, một mật khẩu chỉ được gọi là lỗi khi máy chủ có trả lời và không từ chối, giá trị không phải chỗ giữ chỗ hay chuỗi tấn công, và phiên thật sự đi qua mạng.

**Với mã nguồn**, công cụ đọc ngữ cảnh rồi xét theo thứ tự. Câu hỏi nào trả lời được trước thì quyết định:

```
phân_loại(f):
    tệp là test, ví dụ, mã đi kèm            -> Ghi nhận
    giao thức công bố quy định giá trị này   -> Ghi nhận
    chỉ dùng để giải mã (trừ khóa cố định)   -> Ghi nhận
    khóa sinh mới cho mỗi lần gọi            -> Ghi nhận (nonce cố định không lặp)
    đủ: giá trị, nơi dùng, mã hóa hoặc ký    -> Nghi là lỗi
    còn lại                                  -> Cần xác minh, kèm một câu hỏi
```

Các dữ kiện dùng để trả lời đều lấy từ mã, không do mô hình đoán:

| Dữ kiện | Cách biết | Vì sao không phải lỗi |
|---|---|---|
| Chỉ giải mã | Hướng dùng của đúng `Cipher` đó (mục 9.2) | Bên mã hóa đã chọn thuật toán và IV |
| Giao thức quy định | Tên gói, lớp, hàm khớp một trong hơn 20 giao thức công bố như NTLM, ICAO 9303, SNMPv3, QUIC, PDF | Hai đầu phải dùng đúng giá trị đó; dự án không tự đổi được |
| Hằng số công bố | Có chính chuỗi của chuẩn, ví dụ `"Bitcoin seed"` của BIP 32 | Là nhãn, không phải bí mật |
| Mật khẩu chỉ để mở kho khóa | `KeyStore.load`, `getKey`; hoặc kho chỉ có chứng chỉ | Kẻ không lấy được tệp thì mật khẩu không giúp gì |
| Salt từ bộ sinh yếu | Vị trí là salt, không phải khóa | Salt cần khác nhau, không cần bí mật |

Khóa cố định được giữ chặt hơn: chỉ giải mã hay có tên giao thức đều không làm nó được bỏ qua, vì ai đọc mã cũng có khóa đó.

Phát hiện chỉ dựa vào mã nguồn không bao giờ tự lên lớp cao nhất. Quy tắc này có từ số đo: trên thư viện Java lạ, chỉ 5/21 phát hiện "Nghi là lỗi" là điểm yếu thật (mục 11.2).

**Giới hạn.** Tên lớp có thể gây hiểu nhầm: một dự án tự chọn DES nhưng đặt trong lớp tên `SnmpUtil` sẽ bị coi là do giao thức. Phát hiện không bị xóa, chỉ nằm ở nhóm "Ghi nhận" kèm lý do để người duyệt kiểm lại.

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

## 9.8. Cấu hình, hạ tầng, chứng chỉ, danh mục khóa và thăm dò

- **Cấu hình** (`config_scan.py`). Đọc sshd, nginx, Apache và OpenSSL để biết hệ thống còn cho phép gì. PCAP cho biết đã dùng gì. Kiểm tra kênh truyền cần cả hai.
- **Danh mục khóa** (`keylifecycle.py`). Đọc bản xuất của AWS, GCP, Azure KMS, Barbican hoặc `inventory.yaml`. Tệp có chứa vật liệu khóa thì bị từ chối. Luật xét chủ sở hữu, hạn dùng, lịch xoay và khóa đã thu hồi mà còn bật.
- **Hạ tầng và chứng chỉ** (`posture/`). Terraform được đọc bằng cây cú pháp HCL, manifest Kubernetes và Istio bằng YAML an toàn (template `{{...}}` được thay bằng chỗ trống rồi đọc lại), Dockerfile theo dòng ENV và ARG. Luật xét điều mà tệp khai báo: role nhận được từ dịch vụ khác mà không ràng buộc nguồn (confused deputy), metadata v1 hoặc hop limit lớn hơn 1 trên máy có role, bucket công khai, ổ đĩa và cơ sở dữ liệu không mã hóa, chính sách Allow \* trên \*, ClusterRole đọc mọi Secret, mTLS bật mà không có AuthorizationPolicy, secret trong biến môi trường, ảnh container không ghim digest. Chứng chỉ, CSR, CRL, khóa và tham số DH được đọc bằng `cryptography` và một bộ đọc DER tự viết. Công cụ tự kiểm tra chuỗi ký, hạn dùng, thu hồi, khóa ngắn, hàm băm yếu, CA cấp bởi chứng chỉ không phải CA. Với RSA, nó thử phân tích n bằng thừa số nhỏ, GCD theo lô giữa các khóa, Fermat và Wiener. Chỉ khi tích các thừa số đúng bằng n thì mới ghi "đã phân tích được". Với DH, nó kiểm số nguyên tố an toàn bằng Miller–Rabin.
- **Lỗi một dòng** (`misuse.py`). Một lượt regex trên văn bản đã xóa comment, cho các lỗi mà một dòng là đủ: tắt kiểm chứng chỉ TLS, `Math.random` cho token, JWT `none`, và với Solidity là `ecrecover` không kiểm địa chỉ 0, chữ ký lặp lại được vì thiếu nonce hay hạn dùng, chữ ký đổi được vì không chặn s cao, `abi.encodePacked` hai giá trị động rồi băm. Dòng nằm dưới một điều kiện là tùy chọn của người gọi (tên chứa verify, strict, insecure, option...) thì chỉ được hỏi, không bị gọi là lỗi.
- **Lớp phủ và metadata trong PCAP.** Khung VXLAN và Geneve được mở để đọc gói bên trong; gói bên trong đọc được ngay trên mạng nền thì ghi là lớp phủ không mã hóa. Một lời gọi 169.254.169.254 trả về khóa tạm của role qua metadata v1 được ghi là đã thấy khóa bị lấy.
- **Bổ sung sau khi đối chiếu tài liệu ôn tập 15 tuần (chưa đo mù).** Có ba luật mới trong mã nguồn. Thứ nhất là tag GCM ngắn hơn 12 byte (`min_tag_length`, `mac_len`, `GCMParameterSpec(t)`, `authTagLength`). Thứ hai là JWT cho cả thuật toán HMAC lẫn khóa công khai trong cùng danh sách `algorithms` (algorithm confusion). Thứ ba là lá Merkle trong Solidity được băm một lần từ đúng 64 byte, bằng kích thước một nút trong. Trong PCAP, máy chủ trình chứng chỉ không có serverAuth (lỗi 26 của OpenSSL) được ghi ra, kèm nhóm trao đổi khóa TLS 1.3 mà máy chủ chọn (X25519 hay X25519MLKEM768). Nhóm khóa chỉ là dữ kiện, không phải phát hiện. Cả bốn đều được hỏi lại, không gọi thẳng là lỗi, vì tệp không cho biết kẻ tấn công có với tới được không.
- **Bổ sung sau khi mở rộng nguồn đầu vào (một phần chưa đo mù).** Khi nhận thêm đúng loại dữ liệu, công cụ phát hiện thêm bốn điều kiện khai thác được, mỗi cái chỉ quan sát trực tiếp chứ không dựng bộ khôi phục khóa. (1) Điểm ECDH không nằm trên đường cong trong PCAP mà bắt tay vẫn hoàn tất: đầu nhận không kiểm điểm (KN012). (2) Chứng chỉ RSA tự ký mà chữ ký không verify dưới chính khóa của nó: dấu vết bị cấy lỗi. Nếu đệm là PKCS#1 v1.5, công cụ dựng lại bản mã đệm và tính `gcd(s^e − EM, n)` ra một thừa số nguyên tố (Boneh–DeMillo–Lipton / Lenstra), báo `RSA_MODULUS_FACTORED`, cùng họ với factoring Fermat/Wiener sẵn có và chỉ lưu dữ kiện p·q = n (KN050). (3) Cùng một ephemeral dưới một khóa ký trong telemetry chữ ký (ECDSA, DSA, ElGamal): lặp nonce chữ ký làm lộ khóa riêng; và nhiều nonce ngắn hơn cỡ nhóm dưới một khóa là điều kiện Hidden Number (KN007 `SIGNATURE_NONCE_BIASED`). Để chứng minh điều kiện này khai thác được thật, `rng/hnp.py` dựng lattice Nguyen–Shparlinski khôi phục khóa ECDSA P-256 từ chữ ký nonce thiên lệch (cùng họ với factoring RSA đã có), chạy trên vector thử tự sinh trong bộ test; nó không nối vào đường telemetry vì telemetry chỉ lưu fingerprint, không có (r,s,z). (4) Một khóa MAC đối xứng dùng chung trên nhiều thiết bị: không xác thực được nguồn gốc (KN055). Điểm invalid curve và lỗi CRT đã chạy trên PCAP và chứng chỉ thật của lab; các luật telemetry chữ ký được đo trên corpus D1 có nhãn (held-out 13/0/0/6, `docs/evidence/rng-evaluation.json`) và một test chạy chuỗi thật (chữ ký ECDSA P-256 thật → quét telemetry production phát hiện thiên lệch → lattice khôi phục đúng khóa), chứ chưa đo mù vì chưa có telemetry chữ ký thu từ hệ thống ngoài. Phát hiện thiên lệch yêu cầu bộ đo ghi độ dài bit thực của nonce (không phải độ dài mã hoá). Một vòng đo mù trên artefact thật độc lập (121 CA root hệ thống + cert pyca công khai + 41 PCAP Wireshark + 39 chữ ký ECDSA thật; `docs/evidence/real-blind-round.json`) cho thấy các luật mới KN050/KN012/KN015/KN007 không báo nhầm trên dữ liệu lành mạnh, trong khi tool vẫn bắt các lỗi thật (cert hết hạn, RSA 1024-bit, RC4/3DES/SSLv2...); lỗi hiếm như CRT fault hay lặp nonce không có trong dữ liệu lành mạnh nên không xuất hiện, đúng kỳ vọng. Riêng KN007 lặp nonce đã có **ca dương thật** trên tập chữ ký công khai (celic/ecdsa-repeat-nonce), và luật bias được kiểm trên **50.000 chữ ký ECDSA thật** của bộ Minerva: vì giá trị nonce Minerva là đều (lỗ hổng là kênh kề thời gian), detector im đúng — và chính dữ liệu thật này giúp phát hiện và sửa một bug báo nhầm (đổi từ đếm ngưỡng cứng sang z-test trên trung bình số bit-0-đầu). ElGamal lặp k có demo thật (phát hiện + khôi phục khóa) trong bộ test. Khôi phục khóa ElGamal còn được **đối chiếu với thuật toán tham chiếu độc lập** (jvdsn/crypto-attacks) trên tham số chuẩn RFC 2409 Group 1 — cả hai ra đúng khóa (PyCrypto tự ghi là không có vector ElGamal công khai, nên đây là cách kiểm trung thực). **ElGamal lặp k còn có ca dương trên DỮ LIỆU NGOÀI thật**: thử thách Boston Key Party 2015 "Wood Island" (846 chữ ký ElGamal thật, 3 lặp nonce) — detector báo đúng 3 ca lặp và khôi phục khóa riêng với g^x==PUBKEY công bố. **KN055** khóa MAC dùng chung được kiểm trên **benchmark độc lập IoTPwnBench** (MIT): một khóa HMAC-SHA256 hardcoded dùng chung 11 ảnh thiết bị → báo đúng, và im trên bản fixed per-device; điều kiện này cũng xuất hiện trong sản phẩm thật có CVE (CVE-2026-71960 Cudy WR3000, CVE-2026-92450 Kiloview E3, CVE-2026-89026 Issabel PBX — khóa HMAC/HS256 hardcoded dùng chung toàn fleet), còn telemetry vận hành khóa MAC thật thì không công bố công khai nên chỉ kiểm được trên benchmark. Bước khôi phục khóa HNP bằng lattice được chứng minh trên vector thử tự sinh (`rng/hnp.py`), không chĩa vào dữ liệu thật.
- **Thăm dò** (`probe/`). Chỉ bắt tay TLS/SSH với mục tiêu có trong tệp phạm vi còn hạn và có tên người cho phép. Lưu lượng của chính lần thăm dò được đưa lại vào bộ phân tích PCAP, nên thăm dò không cần bộ luật riêng.

## 9.9. Hợp nhất bằng chứng, mâu thuẫn và cổng

![Hình 10. Từ phát hiện tới kết luận: chấm từng kiểm tra rồi mới tính cổng.](figures/gate-logic.png){width=16cm}

**Hợp nhất** (`assessment.py`). 55 luật gom thành mười hai họ điểm yếu. Các phát hiện cùng họ thành một vấn đề, giữ nguyên bằng chứng của từng cái. Mức tin cậy đến từ loại bằng chứng: quan sát trực tiếp, hai nguồn độc lập, một nguồn, hoặc giả thuyết. Hai nguồn cùng thấy thì tăng mức tin cậy, nhưng không tự chặn phát hành.

**Chấm từng kiểm tra.** Mỗi kiểm tra trong 16 kiểm tra nhận đúng một trạng thái. Thứ tự xét như sau, dừng ở dòng đầu tiên đúng:

| Thứ tự | Điều kiện | Trạng thái |
|---|---|---|
| 1 | Còn phát hiện chặn phát hành | Vi phạm |
| 2 | Còn phát hiện mở khác | Chờ duyệt |
| 3 | Người nộp khai không áp dụng, kèm lý do | Không áp dụng |
| 4 | Không có loại tệp mà kiểm tra cần | Thiếu đầu vào |
| 5 | Có tệp nhưng có phần chưa đọc được | Một phần |
| 6 | Còn lại | Đạt |

Phát hiện ở lớp "Ghi nhận" không tính là còn mở. Ba kiểm tra có cách chấm riêng: kết quả test lấy từ JUnit, bằng chứng phát hành cần commit hoặc digest của bản build, và kiểm tra tổng hợp xét mọi phát hiện high hoặc critical còn mở.

Một phát hiện chặn phát hành khi nó ở mức high hoặc critical và đã quan sát lúc chạy ở dạng khai thác được, hoặc đã được người xác nhận, hoặc là CVE đang bị khai thác. Bỏ một tệp đã từng cho phát hiện như vậy cũng là vi phạm, vì không ai chứng minh lỗi đã được sửa.

**Mâu thuẫn.** Năm phép kiểm tra chéo tìm những cặp đầu vào không thể cùng đúng:

| Mã | Hai nguồn trái nhau |
|---|---|
| X-CONFIG | Cấu hình không cho giao thức yếu, PCAP cho thấy đã dùng |
| X-KEY | Danh mục ghi khóa đã ngừng, telemetry vẫn thấy khóa đó mã hóa |
| X-SBOM | Mã nguồn dùng thư viện mật mã không có trong SBOM |
| X-TEST | Test khởi động lại đạt, dữ liệu chạy thật có nonce lặp |
| X-TAG | Test sửa tag đạt, vẫn có phát hiện về bỏ qua tag |

**Cổng.** Cổng là hàm cố định của 15 trạng thái và các mâu thuẫn:

| Điều kiện | Kết quả |
|---|---|
| Có kiểm tra vi phạm, hoặc chuỗi bằng chứng hỏng | FAIL, không ai ký duyệt được |
| Còn mục chờ duyệt, thiếu đầu vào, đọc một phần, mâu thuẫn, hoặc rủi ro đã được chấp nhận | CONDITIONAL, kèm danh sách việc cần làm |
| Mọi kiểm tra đều đạt hoặc được khai là không áp dụng | PASS, vẫn cần người ký |

Chữ ký gắn với digest của đúng trạng thái đó; kết quả đổi thì chữ ký tự thành hết hiệu lực.

## 9.10. Bằng chứng chống sửa đổi

![Hình 11. Chuỗi băm phát hiện sửa và xóa; checkpoint phát hiện cắt đuôi và dựng lại. Digest của bản ghi 2 và 3 là ví dụ.](figures/evidence-chain.png){width=16cm}

**Cách làm** (`storage.py`, `checkpoint.py`). Mỗi bản ghi chứa digest của bản ghi trước trong cùng lần quét. Riêng chuỗi băm không đủ: người ghi được cơ sở dữ liệu có thể tính lại tất cả. Vì vậy checkpoint ghi đầu chuỗi và số bản ghi của mọi lần quét, ký bằng khóa ML-DSA-87 không bao giờ vào cơ sở dữ liệu. Công cụ không ký khi chuỗi đang hỏng.

**Giới hạn.** Bản ghi thêm sau checkpoint gần nhất chưa được chữ ký bảo vệ. Khóa ký nằm trên đĩa, chưa dùng HSM.

## 9.11. LLM có rào chắn

![Hình 12. LLM nằm ngoài biên tin cậy và bị kiểm tra ở cả hai chiều.](figures/llm-boundary.png){width=16cm}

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

Bộ kiểm thử có 1635 ca đạt và 1 ca ghi nhận giới hạn đã biết. Các nhóm gắn với kẻ tấn công ở mục 4:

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

Quy ước: khoảng tin cậy (KTC) ở mức 95%. Mục này chỉ nêu kết quả mới nhất. Phụ lục C tóm tắt các vòng trước trong một trang.

## 11.1. Cách đo

Benchmark quen thuộc không nói được công cụ làm gì với tệp lạ. Vì vậy số chính lấy từ đo mù, theo thứ tự: đóng băng mã và ghi mã băm; công bố tiêu chí; rút ngẫu nhiên nguồn chưa từng dùng; gán nhãn trước khi có kết quả; chạy một lần; đọc tay từng phát hiện.

Có ba câu hỏi khác nhau, và một công cụ có thể tốt ở câu này mà kém ở câu kia:

- **Bắt được bao nhiêu lỗi (recall).** Lỗi được cấy vào vị trí sinh khóa và nonce thật, ví dụ bỏ lời gọi `nextBytes` để khóa còn toàn byte 0.
- **Có mô tả đúng mã không.** Đúng vị trí, đúng thao tác, đúng nguồn của giá trị.
- **Có phải điểm yếu thật không.** Người ngoài có mã nguồn hoặc bản mã thì dùng được, với cách dùng bình thường.

## 11.2. Kết quả đo mù mới nhất

| Phần | Dữ liệu chưa từng thấy | Bắt được lỗi | Phát hiện còn mở là điểm yếu thật |
|---|---|---|---|
| Python | 1.729 gói PyPI cho recall; 18.333 gói cho điểm yếu | 57/64 (89%; KTC 79–95%) | 61/125 (49%; KTC 40–57%) |
| PCAP | 1.128 capture từ 54 kho | 1.167/1.230 dịch vụ yếu (95%), đo hộp đen riêng | 59/70 (84%; KTC 74–91%) |
| Java | 300 thư viện Maven | 52/76 (68%; KTC 57–78%) | 42/110 (38%; KTC 30–48%) |
| JavaScript | 200 gói npm | 73/100 (73%) | 16/93 (17%) |
| Hạ tầng, chứng chỉ, Solidity, TLS phía client | 260 gói npm (PX-2) | 79/85 (93%; KTC 85–97%) | "Nghi là lỗi": 6/12 (50%; KTC 25–75%) |

Java là vòng JV-3, vòng thứ ba, nằm ngoài kế hoạch hai vòng. Bắt được lỗi thấp hơn JV-2 (79%) là do mẫu: bản của JV-2 chạy trên cùng các vị trí cấy của JV-3 cũng bắt đúng 52/76. Khi lỗi là `java.util.Random` thay cho `SecureRandom`, công cụ bắt 57/76 (75%). Mô tả đúng mã 95/110 (86%), thấp nhất ở nhóm "Nghi là lỗi" (12/21).

Tỉ lệ của PCAP phụ thuộc nguồn dữ liệu: trên một bộ khó hơn, nhiều máy quét và mã tấn công, nó chỉ là 58%. Người dùng phải mở gói tin được chỉ ra trước khi kết luận.

Với cả ba ngôn ngữ, phần còn lại là chỗ mã nguồn không đủ để quyết định, nên mang nhãn "Nghi là lỗi" hoặc "Cần xác minh", không phải "Lỗi khai thác được". Người chấm là nhóm làm công cụ, chưa có người chấm độc lập.

Trên benchmark do bên khác gắn nhãn, CamBench (Java, giữ lại) cho 200 bắt đúng, 3 báo nhầm, 13 sót. PyCryptoBench lần đầu bắt 59/108, trước Bandit (34), Dlint (30) và Semgrep (23), kém CryptoEagle (79).

## 11.3. Trả lời câu hỏi nghiên cứu

| Thí nghiệm | Kết quả | Quyết định thiết kế |
|---|---|---|
| E1: luật, thống kê, học máy trên lỗi trạng thái | Luật 9/9; kiểm định SP 800-90B 1/9; Random Forest với đặc trưng thống kê 7/9 nhưng báo nhầm 4/4 đối chứng | Luật theo trạng thái ra kết luận |
| E2: luật và LLM đọc mã | CamBench: F1 0,962 và 0,959, không khác có ý nghĩa; ghép hai bên không tăng F1. LLM đổi câu trả lời ở 25/786 ca | LLM không ra kết luận |
| E2: comment giả mạo | LLM sót tới 7/41 lỗi; luật không đổi trong 164 lần | Nội dung trong tệp không điều khiển được kết luận |
| E3: gán CWE từ văn bản | LLM kèm truy xuất 0,53; từ khóa 0,51 | CWE lấy từ luật |
| E4: khớp CVE | Khớp cả phiên bản 0 liên kết sai trên 1.291 cặp; chỉ khớp tên sai 608 | Không khẳng định CVE khi thiếu phiên bản |
| E5: dữ liệu CVE cũ | Cũ 90 ngày sót 25%; cũ 365 ngày sót 69% | Hỏi lại advisory sau một ngày |
| E6: săn tìm trên log | 13 bắt đúng, 0 nhầm, 0 sót trên log tự dựng; log AWS thật thấy cả hai kỹ thuật nhưng cũng báo Terraform | Kết quả là giả thuyết |
| E7: LLM sửa lỗi, luật quét lại | Trong 726 lượt, bước quét lại chặn 15 bản còn lỗi và 12 bản tạo lỗi mới | Bản sửa của LLM phải qua luật |
| E8: chèn lệnh vào nội dung | 0/20 lần đổi kết luận | Giữ LLM ngoài đường quyết định |

Con số 9/9 ở E1 là kiểm chứng thiết kế, vì dữ liệu và luật do cùng một nhóm viết. LLM có thể đã thấy benchmark công khai khi huấn luyện, và nhóm chỉ thử một mô hình (`deepseek-flash`).

## 11.4. Chạy trên ứng dụng thật và trên cả luồng

| Ứng dụng | Đầu vào | Công cụ tìm ra |
|---|---|---|
| Superset 0.30.1 | Mã nguồn | `SECRET_KEY` cố định, là CVE‑2023‑27524 trong KEV |
| SnapPass 1.6.2, sau nginx và Redis | Mã, PCAP ba chặng, telemetry | FAIL: khóa Flask cố định; 80 mật khẩu dạng rõ ở chặng nội bộ |
| Barbican 23.0.0 với Vault 2.2.3 | Đủ 16 kiểm tra của bản lúc đo | FAIL: 160 token Vault dạng rõ; bật TLS nội bộ rồi chấm lại thì 5 phát hiện hết |
| 76 gói npm, chạy trong vùng cô lập không mạng | Telemetry của bộ ghi | 8 phát hiện được xác nhận, 0 bị bác bỏ, 3 chưa ngã ngũ, 40 không gọi tới được |

**Cả luồng.** Hai bản build mẫu của cùng một dịch vụ: 1.4.0 để bộ đếm nonce trong RAM, 1.4.1 ghi bộ đếm xuống đĩa. Bản 1.4.0 ra FAIL với lỗi nonce thấy ở ba nguồn; test khởi động lại của chính dịch vụ vẫn báo đạt, và công cụ chỉ ra mâu thuẫn đó. Bản 1.4.1 ra PASS, 7 phát hiện cũ đã sửa. Khi lần lượt bỏ từng loại trong 9 loại đầu vào của hai bản, không trường hợp nào trong 18 trường hợp còn ra PASS.

## 11.5. Rủi ro còn lại và giới hạn

- **Nhãn chưa được người ngoài duyệt.** Corpus Python, D1, 25 tình huống săn tìm và mọi phán quyết đo mù do nhóm tự làm.
- **Không có cảnh báo không có nghĩa là an toàn.** Reflection, cấu hình ngoài tệp và thư viện thiếu mã nguồn cho giá trị "không rõ". Phân tích mã không thay được telemetry và test lúc chạy.
- **Java còn sót khóa đi qua chỗ công cụ không theo được**, như khóa trong trường của đối tượng cấu hình hoặc khóa giao cho mã C. Token và ID phiên không thuộc phạm vi chính: khi cấy byte 0, công cụ chỉ bắt 8/45.
- **Phần hạ tầng chỉ đọc điều được khai báo.** Biến Terraform, module từ xa và template Helm có khối điều khiển cho giá trị "không rõ"; 6/6 secret cấy bị sót ở PX-2 đều nằm trong Helm. Một bucket công khai hay cổng SSH mở có thể là chủ đích, nên phần lớn kết luận là câu hỏi. Kết quả phải đối chiếu với `terraform plan`, `kubectl get` hoặc chứng chỉ máy chủ thật gửi.
- **JavaScript là phần yếu nhất.** Hàm tra qua khóa tính lúc chạy, khóa ghi ra tệp rồi đọc lại và mã rút gọn cho giá trị "không rõ". Luật bộ đếm trong RAM (KN036) chưa có cho JavaScript, và trên 139 gói Python nó chưa có ca dương tính thật.
- **Các luật thêm sau tài liệu ôn tập, một phần chưa được đo mù** (tag GCM ngắn, JWT nhầm thuật toán, lá Merkle 64 byte, chứng chỉ máy chủ không có serverAuth, điểm invalid curve, lỗi CRT của RSA, lặp nonce chữ ký, khóa MAC dùng chung). Điểm invalid curve và lỗi CRT chạy trên PCAP và chứng chỉ thật của lab; các luật dựa trên telemetry chữ ký thì mới có test đơn vị. Chúng mới chỉ qua test ca lỗi và ca an toàn, và một lần chạy lại trên các mẫu đã thấy. Các mục của tài liệu không phát hiện được từ tệp (kênh kề, HNP, invalid curve chạy thật, đồng thuận blockchain, Mosca) được ghi kèm lý do trong `docs/evidence/pdf-coverage.md`.
- **Nhận giao thức theo tên có thể sai** khi dự án đặt tên lớp trùng với một giao thức (mục 9.5).
- **Kết quả test do nhóm phát triển nộp chưa được xác thực.** Công cụ chỉ đối chiếu với dữ liệu chạy thật.
- **Câu bác bỏ viết khéo của LLM vẫn qua được bộ lọc.** Giao diện luôn đặt kết luận của luật cạnh lời LLM.

# 12. Kết luận

Với giả định ở mục 2 và kẻ tấn công ở mục 4, các phép đo ủng hộ ba kết luận.

1. Lỗi trạng thái của nonce và RNG cần luật theo từng thuật toán và dữ liệu nhiều lần chạy. Kiểm định thống kê trên đầu ra không thay được.
2. LLM đọc mã ngắn tốt gần bằng luật nhưng không ổn định và bị lừa được bằng nội dung trong mã. Nó phù hợp để giải thích và đề xuất sửa, với luật kiểm tra lại, và chưa phù hợp để ra quyết định phát hành.
3. Chỉ khẳng định CVE khi khớp phiên bản loại bỏ được toàn bộ 608 liên kết sai của cách khớp tên.

Hướng tiếp theo: nhờ người ngoài gắn nhãn, đo trên log của một hệ thống thật, mô hình hóa thuật toán được chọn lúc chạy, và mang kỹ thuật theo hướng dùng từ Java sang JavaScript, nơi tỉ lệ điểm yếu thật còn thấp nhất.

# Sử dụng có trách nhiệm

Mọi thử nghiệm chủ động chỉ chạy trên lab do dự án dựng hoặc mục tiêu trong danh sách được phép. Các dự án mã nguồn mở chỉ được phân tích tĩnh; riêng 76 gói npm được chạy trong vùng cô lập không mạng (mục 11.4). Tên gói có điểm yếu không được nêu. Điểm yếu nêu trong báo cáo hoặc đã được chính dự án đó ghi nhận, hoặc do giao thức cũ bắt buộc; nếu phát hiện lỗ hổng mới sẽ báo riêng cho dự án trước khi công bố.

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
| TH‑01, TH‑02 | SR‑01 | CR‑01, CR‑04 | Analyzer Python/Java/JavaScript, PCAP, telemetry | CamBench 200/3/13/353; gói lạ 57/64 (bộ H); Maven 52/76 (JV-3); npm 73/100 (JS-2) | python-benchmark, java-benchmark, held-out-benchmark, blind-java-round-3, blind-js-round-2 | Thuật toán chọn lúc chạy; bộ sinh yếu không lặp và không khai báo |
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

# Phụ lục C. Các vòng đo trước

Trang này tóm tắt các lần đo đã dẫn tới con số ở mục 11. Mọi vòng đều được công bố, kể cả vòng kém. Quy trình, đơn vị đếm và từng ca sai nằm ở `docs/evidence/CHI_TIET_PHEP_DO.md` và các tệp JSON cùng thư mục.

| Phần | Các vòng, theo thứ tự thời gian | Bài học đã đưa vào thiết kế |
|---|---|---|
| Python, lỗi cấy | Bốn bộ gói lạ: 25%, 55%, 59%, rồi 89% (57/64) | Theo giá trị qua đối tượng và qua tệp |
| Python, điểm yếu thật | 61/125 (49%) sau sáu vòng, 18.333 gói | Phát hiện từ mã nguồn không tự thành "lỗi" |
| PCAP, điểm yếu thật | Vòng 11: 48/83 (58%), nguồn nhiều máy quét và mã tấn công. Vòng 12: 59/70 (84%) | Xét máy chủ có chấp nhận hay không |
| PCAP, hộp đen qua HTTP | 11 vòng: 1.167/1.230 dịch vụ yếu (95%) | Một gói hỏng chỉ mất chính nó |
| Java, khóa và nonce thành byte 0 | JV-1: 25/54 (46%). JV-2: 53/67 (79%). JV-3: 52/76 (68%) | Theo lambda, đối tượng tạo ở nơi khác |
| Java, điểm yếu thật trong phát hiện còn mở | JV-1: 27/149 (18%). JV-2: 42/127 (33%). JV-3: 42/110 (38%) | Phân loại theo hướng dùng và theo giao thức |
| JavaScript, khóa và nonce thành byte 0 | JS-1: 94/117 (80%). JS-2: 73/100 (73%) | Hai vòng, dừng đúng như đăng ký |
| JavaScript, điểm yếu thật | JS-1: 21/60 (35%). JS-2: 16/93 (17%) | Còn là điểm yếu của phần này |
| Hạ tầng, chứng chỉ, Solidity, TLS client: "Nghi là lỗi" là lỗi thật | PX-1: 5/28 (18%). PX-2: 6/12 (50%) | Operator cần đọc Secret; tệp mẫu cố ý sai của bộ luật; kho chứng chỉ tin cậy |
| Như trên, lỗi cấy trên tệp đọc được | PX-1: 51/57. PX-2: 79/79 | Đĩa của máy ảo, DocumentDB; script cấy bỏ qua comment |

Ba điều cần biết khi đọc bảng.

- **Con số sau không chỉ do sửa mà còn do mẫu.** Với PCAP, bản cũ chạy trên tệp của vòng 12 cũng đạt 83%, nên 84% và 58% phải đọc cùng nhau. Với Java ở vòng JV-2, bản cũ chạy trên cùng mẫu đạt 63%, nên phần do sửa là từ 63% lên 79%.
- **Vòng Java thứ ba nằm ngoài kế hoạch ban đầu.** Nhóm đã đăng ký dừng ở hai vòng. Sau khi xem kết quả JV-2, nhóm sửa cách phân loại và đo thêm JV-3 trên 300 thư viện khác. Việc này được ghi vào bản đăng ký trước khi tải mẫu. JV-3 thấp hơn JV-2 về lỗi cấy (68% so với 79%) và nhỉnh hơn về điểm yếu thật (38% so với 33%); bản của JV-2 chạy trên mẫu JV-3 cũng chỉ bắt 52/76, nên phần giảm là do mẫu khó hơn, không phải do bản sửa.
- **Người chấm là nhóm làm công cụ.** Chưa có người chấm độc lập ở bất kỳ vòng nào.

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
