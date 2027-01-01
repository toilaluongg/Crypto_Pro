---
title: "Agentic AI for Key/Nonce Security Assurance, Vulnerability Classification & Threat Hunting"
subtitle: "Công cụ KeyNonce Guard. Báo cáo cuối kỳ, NT2205, Topic 03, mức cao học"
author: "[Họ tên, mã học viên]"
date: "30/12/2026"
lang: vi
---

# 1. Phát biểu vấn đề và phạm vi

Thuật toán mật mã hiện đại hiếm khi bị phá trực tiếp. Hệ thống thường hỏng vì khóa nằm trong mã nguồn, nonce lặp lại sau khi dịch vụ khởi động lại, bộ sinh số ngẫu nhiên không dành cho mật mã, hoặc khóa đã hết hạn vẫn được dùng. Những lỗi này không làm chương trình chạy sai, nên kiểm thử chức năng không thấy.

KeyNonce Guard nhận mã nguồn, gói tin mạng, nhật ký truy cập khóa, cấu hình, danh mục khóa và SBOM của một hệ thống. Công cụ trả về các phát hiện có vị trí, mã CWE [13], bằng chứng và cách sửa, rồi chặn hoặc cho phép phát hành.

**Câu hỏi nghiên cứu.** Một agent dựa trên bằng chứng có phát hiện và phân loại lỗi khóa, nonce, RNG đáng tin hơn luật, thống kê hoặc LLM đứng riêng hay không?

**Trả lời ngắn, trong phạm vi các phép đo ở mục 11:** đáng tin hơn, khi luật xác định giữ quyền kết luận.

- Lỗi nằm ở trạng thái, không ở một giá trị. Luật theo trạng thái bắt 12/12 kịch bản lỗi, kiểm định thống kê bắt 3/12.
- LLM đọc mã ngắn tốt gần bằng luật, nhưng một dòng comment giả mạo làm nó bỏ sót tới 7 trong 41 lỗi. Luật không đổi kết quả lần nào trong 164 lần thử.
- Trên dữ liệu chưa từng thấy, công cụ bắt 207/260 (80%) lỗi cấy vào mã Python, Java và JavaScript, và 95% dịch vụ yếu trong PCAP. Với lỗi chỉ thấy khi đọc hai câu lệnh cùng lúc, công cụ bắt 335/364 (92%).

Vì vậy thiết kế giữ luật xác định làm nơi ra kết luận. LLM chỉ giải thích.

**Đóng góp kỹ thuật chính**, trình bày ở mục 6 và mục 9. Đây là phần chính của báo cáo:

- So sánh nonce giữa nhiều lần chạy, tiến trình và thiết bị mà không lưu giá trị nonce (9.4).
- Phân tích luồng giá trị qua hàm và qua tệp cho Python, diễn giải trừu tượng có ngữ cảnh cho Java và JavaScript/TypeScript (9.1, 9.2).
- Đọc PCAP từ khung tin tới nội dung đã giải mã, với bí mật bị thay bằng HMAC ngay khi đọc (9.3).
- Theo từng `Cipher` tới lúc dùng để phân biệt mã hóa với giải mã, và cây quyết định tách lỗi khai thác được khỏi dấu hiệu cần xác minh (9.2, 9.5).
- Tìm lỗi chỉ hiện ra khi đọc hai câu lệnh cùng lúc, như một nonce cho hai nội dung hay padding xử lý trước MAC (9.12).
- Cổng phát hành biết báo mâu thuẫn giữa các nguồn và không cho PASS khi thiếu bằng chứng (9.9).

**Phạm vi.** Công cụ dùng cho môi trường trước production, với dữ liệu được phép kiểm tra. Bố cục và chuỗi lập luận theo hướng dẫn của môn học [31]. Báo cáo không tuyên bố độ chính xác trên hệ thống production và không tuyên bố một hệ thống là "an toàn".

# 2. Hệ thống và mô hình tin cậy

![Hình 1. Luồng dữ liệu và biên tin cậy. Mọi đầu vào ở bên trái đều được coi là không tin cậy.](figures/architecture.png){width=16cm}

**Bảng 1.** Các biên tin cậy và kiểm soát tại từng biên.

| Biên | Dữ liệu đi qua | Kiểm soát |
|---|---|---|
| B1. Tệp tải lên | Mã nguồn, PCAP, log, SBOM, ZIP | Giới hạn kích thước và số tệp; chặn path traversal, symlink, ZIP lồng nhau; chỉ phân tích cú pháp, không chạy |
| B2. Mục tiêu mạng | Bắt tay TLS/SSH với máy được phép | Danh sách phạm vi có người cấp quyền, thời hạn và ngân sách; mặc định từ chối |
| B3. Nhà cung cấp LLM | Mã lý do, ID bằng chứng | Không gửi mã nguồn, khóa, nonce; văn bản tự do bị giữ lại; đầu ra phải đúng schema |
| B4. Kho bằng chứng | Phát hiện và bằng chứng trong SQLite | Chuỗi SHA-256; checkpoint ký ML-DSA-87 bằng khóa nằm ngoài cơ sở dữ liệu |
| B5. API | Trình duyệt hoặc CI | Bắt buộc token khi mở ra ngoài máy cục bộ |

**Giả định.** Máy chạy công cụ chưa bị chiếm. Người vận hành có quyền kiểm tra dữ liệu. Token API dùng chung, nên tên người duyệt do họ tự khai và chưa được xác thực.

# 3. Tài sản

**Bảng 2.** Tài sản cần bảo vệ và cách bảo vệ trong công cụ.

| Tài sản | Chủ sở hữu, nơi giữ | Tác động nếu mất | Cách bảo vệ trong công cụ |
|---|---|---|---|
| Khóa đối xứng, khóa riêng, mật khẩu của hệ thống được quét | Chủ hệ thống; KMS, tệp, biến môi trường | Giải mã dữ liệu, giả mạo | Không lưu giá trị gốc; chỉ lưu fingerprint HMAC với khóa sinh mới cho mỗi lần quét |
| Trạng thái nonce và bộ đếm | Dịch vụ; RAM hoặc đĩa | Lộ keystream, giả mạo tag GCM | Đối chiếu fingerprint giữa các lần chạy, worker và thiết bị |
| TLS key log | Người bắt gói; tệp tải lên | Giải mã toàn bộ phiên đã bắt | Chỉ giữ trong RAM, xóa sau khi quét |
| Phát hiện và bằng chứng | Người vận hành công cụ; SQLite | Kết luận sai, phát hành nhầm | Chuỗi băm và chữ ký checkpoint |
| Khóa ký checkpoint | Người vận hành; tệp ngoài cơ sở dữ liệu | Dựng lại được cả chuỗi bằng chứng | Quyền tệp 0600; không bao giờ ghi vào cơ sở dữ liệu |
| Mã nguồn tải lên | Nhóm phát triển; tệp tải lên | Lộ tài sản trí tuệ | Không chạy, không gửi cho LLM |
| Token API, khóa API của LLM | Người vận hành; biến môi trường | Xem kết quả trái phép, mất chi phí | Không ghi vào cơ sở dữ liệu hay báo cáo |

**Tài sản này kéo theo tài sản khác.** Ba chuỗi dưới đây quyết định thứ tự ưu tiên ở mục 4.

- Mất trạng thái nonce thì lộ khóa xác thực GCM, rồi giả mạo được thông điệp, dù khóa mã hóa chưa lộ [11].
- Mất một danh tính có quyền đọc KMS thì mất mọi khóa danh tính đó đọc được, rồi mất mọi dữ liệu các khóa ấy bảo vệ.
- Mất khóa ký checkpoint cùng quyền ghi cơ sở dữ liệu thì mất cả bằng chứng lẫn khả năng phát hiện việc sửa.

# 4. Mô hình kẻ tấn công

**Bảng 3.** Năm loại kẻ tấn công và mức ưu tiên.

| Kẻ tấn công | Năng lực | Mục tiêu | Mối đe dọa | Ưu tiên |
|---|---|---|---|---|
| Kẻ có mã nguồn hoặc artefact | Đọc repository, image, bản sao lưu | Lấy khóa hard-code | TH‑01, TH‑09 | Cao |
| Kẻ nghe và sửa mạng | Bắt, sửa, phát lại gói tin | Khai thác nonce lặp, hạ cấp TLS, lấy mật khẩu dạng rõ | TH‑02, TH‑03, TH‑05, TH‑06 | Cao |
| Người trong nội bộ có quyền KMS | Đọc hoặc xuất khóa hàng loạt | Lấy khóa mà không bị chú ý | TH‑04, TH‑10, TH‑12 | Cao |
| Người nộp tệp độc hại | Kiểm soát nội dung tệp được quét | Làm treo công cụ, chạy mã, hoặc lừa công cụ bỏ qua lỗi | TH‑07, TH‑08 | Trung bình |
| Kẻ sửa bằng chứng | Ghi được vào cơ sở dữ liệu | Xóa phát hiện trước khi phát hành | TH‑11 | Trung bình |

Mã TH được giải thích ở Phụ lục A. Mức ưu tiên là đánh giá của nhóm theo hai câu hỏi: kẻ tấn công có lấy được khóa hoặc dữ liệu của hệ thống thật không, và cần quyền gì để làm. Ba dòng đầu đụng thẳng tới hệ thống thật. Hai dòng sau cần chạm được vào công cụ trước, và chỉ làm sai kết luận.

Ngoài phạm vi: tấn công kênh kề, chiếm quyền máy chạy công cụ và lỗi trong bản thân thư viện mật mã chưa được công bố. Kẻ tấn công có máy tính lượng tử được xét ở hai chỗ: checkpoint dùng ML-DSA-87, và công cụ kiểm kê thuật toán trao đổi khóa trong bản bắt gói.

**Khi giả định thay đổi.** Bảng này cho biết kết luận nào còn đứng vững nếu kẻ tấn công mạnh hơn.

**Bảng 4.** Kết luận nào còn đứng vững khi giả định bị phá.

| Giả định bị phá | Còn giữ được | Không còn giữ được |
|---|---|---|
| Kẻ tấn công ghi được cơ sở dữ liệu | Phát hiện sửa đổi trước checkpoint gần nhất | Bằng chứng ghi sau checkpoint đó |
| Kẻ tấn công chiếm máy chạy công cụ | Checkpoint đã sao chép ra ngoài | Kết quả của các lần quét sau đó |
| Hệ thống được quét khai báo sai trong telemetry | Phát hiện dựa trên giá trị lặp | Phát hiện dựa trên tên bộ sinh hoặc hạn khóa |
| LLM bị chiếm quyền | Kết luận, mức độ và cổng phát hành | Chất lượng của lời giải thích |
| Kẻ tấn công có máy tính lượng tử | Chữ ký checkpoint, HMAC, chuỗi băm | Bí mật của phiên TLS dùng ECDHE đã bị ghi lại |

# 5. Yêu cầu bảo mật

Tám yêu cầu dưới đây lấy từ đề tài [32]. Cột cuối là điều phải thấy được thì mới coi là đạt. Phụ lục A nối từng yêu cầu với mối đe dọa, công cụ, kiểm thử, kết quả và rủi ro còn lại.

**Bảng 5.** Tám yêu cầu bảo mật và cách kiểm chứng.

| Mã | Yêu cầu | Kiểm chứng bằng |
|---|---|---|
| SR-01 | Khóa và dữ liệu ngẫu nhiên đến từ cơ chế được chấp nhận; không dùng AI để sinh bí mật | Mọi khóa, nonce, salt lần được về nguồn; lỗi cấy vào nguồn bị bắt |
| SR-02 | Vòng đời và chủ sở hữu khóa quan sát được, đúng chính sách | Khóa thiếu chủ, quá hạn hoặc đã thu hồi mà còn dùng đều bị nêu |
| SR-03 | Bất biến của nonce giữ được khi khởi động lại, chạy song song và thử lại | Không cặp khóa và nonce nào lặp giữa ít nhất hai lần chạy |
| SR-04 | Lỗi dùng sai mật mã được phân loại bằng CWE phù hợp | Mỗi luật có đúng một CWE, vị trí và kiểm thử |
| SR-05 | Chỉ khẳng định CVE khi có đúng thành phần và đúng phiên bản | Không liên kết sai trên cặp âm khó cùng sản phẩm |
| SR-06 | Chỉ gán kỹ thuật ATT&CK khi có sự kiện chứng minh | Mỗi giả thuyết dẫn ID sự kiện; đối chứng lành tính không bị báo |
| SR-07 | Hành động của agent được cấp quyền, có giới hạn, có ghi lại | Mọi hành động ngoài phạm vi bị chặn và có trong nhật ký |
| SR-08 | Phát hiện nghiêm trọng cần kiểm tra lại và người duyệt trước khi phát hành | Bỏ bớt tệp không bao giờ ra PASS; sửa bằng chứng bị phát hiện |

# 6. Kiến trúc bảo mật

## 6.1. Mục tiêu và năm quyết định thiết kế

Công cụ phải trả lời một câu hỏi cụ thể: bản build này có được phát hành không, và dựa vào bằng chứng nào. Từ đó có bốn mục tiêu thiết kế: kết luận lặp lại được, truy ngược được về dữ liệu gốc, không làm lộ bí mật của hệ thống được quét, và nói rõ phần nào chưa xem được.

**Bảng 6.** Năm quyết định thiết kế và phương án bị loại.

| Quyết định | Phương án bị loại | Lý do | Cái giá phải trả |
|---|---|---|---|
| Luật xác định là nơi duy nhất ra kết luận | LLM tự đánh giá, hoặc lấy điểm trung bình của luật và LLM | Cùng đầu vào cho cùng kết quả; nội dung trong tệp không thuyết phục được luật | Chỉ thấy những gì luật mô tả |
| Không chạy đầu vào | Chạy thử mã trong sandbox | Bỏ hẳn rủi ro thực thi mã lạ | Không thấy giá trị chỉ có lúc chạy; PCAP và telemetry bù một phần |
| Đối chiếu nhiều nguồn và nhiều lần chạy | Chấm từng tệp riêng | Lỗi lặp nonce sau khởi động lại không nằm trong một tệp nào | Người dùng phải nộp dữ liệu của ít nhất hai lần chạy |
| Thay bí mật bằng HMAC ngay khi đọc | Lưu giá trị gốc rồi che khi hiển thị | Cơ sở dữ liệu và báo cáo bị lộ thì cũng không lộ khóa | Hai lần quét PCAP hoặc mã nguồn riêng không đối chiếu được với nhau |
| Thiếu dữ liệu thì không cho PASS | Coi không có phát hiện là đạt | Người nộp không thể "sửa lỗi" bằng cách bỏ bớt tệp | Kết quả hay gặp là CONDITIONAL, cần thêm việc |

## 6.2. Kiến trúc phân lớp

Mã nguồn chia năm lớp. Lớp trên gọi lớp dưới; lớp phân tích không biết gì về giao diện hay LLM.

![Hình 2. Năm lớp và các mô đun chính trong `src/keynonce_guard`.](figures/layers.png){width=16cm}

**Bảng 7.** Các bộ phân tích và kỹ thuật chính.

| Bộ phân tích | Đầu vào | Kỹ thuật chính | Mục |
|---|---|---|---|
| `analyzer.py`, `py_policy.py`, `py_counter.py` | Python | Cây cú pháp, nguồn gốc giá trị, tóm tắt hàm | 9.1 |
| `py_logic.py`, `py_protocol.py`, `tree_logic.py` | Python, Java, JavaScript | Cặp câu lệnh trong một hàm hoặc một lớp | 9.12 |
| `java/` | Java | Diễn giải trừu tượng có ngữ cảnh lời gọi | 9.2 |
| `js/` | JavaScript, TypeScript (Node.js) | Diễn giải trừu tượng theo closure, đối tượng và mô đun | 9.2 |
| `capture/` | pcap, pcapng, TLS key log | Ghép luồng, giải mã, nhận giao thức theo nội dung | 9.3 |
| `rng/`, `telemetry.py` | Sự kiện khóa và nonce (JSONL) | Luật theo trạng thái | 9.4 |
| `deps/` | SBOM, lockfile | So phiên bản với dải ảnh hưởng | 9.6 |
| `hunt/` | Log truy cập khóa | Cửa sổ trượt và baseline | 9.7 |
| `config_scan.py`, `keylifecycle.py` | Cấu hình TLS/SSH, danh mục khóa | Đọc theo cú pháp từng loại, so với chính sách | 9.8 |
| `posture/` | Terraform, Kubernetes, Dockerfile, chứng chỉ, khóa công khai | Đọc điều được khai báo; kiểm chuỗi ký và thử phân tích n | 9.8 |
| `misuse.py` | Python, Java, JavaScript, Solidity | Một dòng là đủ để thấy lỗi | 9.8 |

**Hợp đồng giữa các lớp.** Mọi bộ phân tích trả về cùng một kiểu `Finding`. Nhờ vậy thêm một loại đầu vào không phải sửa phần phân loại, phần lưu hay cổng phát hành. Mỗi lớp chỉ được ghi phần của mình:

**Bảng 8.** Mỗi trường của một phát hiện do lớp nào ghi.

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
    vấn_đề   = hợp_nhất(F)                     # mười hai họ điểm yếu
    kiểm_tra = chấm 16 mục từ F và phần chưa đọc được
    trả về cổng(kiểm_tra, mâu_thuẫn, rủi_ro_đã_nhận, chuỗi_còn_nguyên)
```

**Bảng 9.** Câu hỏi mà mỗi loại đầu vào trả lời.

| Đầu vào | Câu hỏi công cụ trả lời | Đầu ra |
|---|---|---|
| Mã nguồn | Khóa, nonce, salt ở mỗi lời gọi mật mã đến từ đâu? | Dòng mã, nguồn của giá trị, câu cần xác minh |
| PCAP của một lần chạy | Phiên dùng thuật toán gì, có bí mật nào đi dạng rõ? | Số thứ tự gói, luồng, mã lý do |
| PCAP hoặc telemetry của nhiều lần chạy | Có cặp khóa và nonce nào xuất hiện hai lần? | Hai vị trí mang cùng fingerprint |
| Cấu hình, danh mục khóa | Hệ thống cho phép gì, khóa nào quá hạn? | Dòng cấu hình, mã khóa |
| Terraform, Kubernetes, chứng chỉ | Hạ tầng có mở đường tới khóa không, chứng chỉ có hỏng không? | Khối cấu hình, số serial, câu cần xác minh |
| SBOM, lockfile | Đúng phiên bản này có CVE không? | CVE, nguồn, cờ đang bị khai thác |
| Log truy cập khóa | Có ai đọc khóa khác thường? | Giả thuyết kèm kỹ thuật ATT&CK |

Ba nguyên tắc áp dụng ở mọi bước. Giá trị không xác định được thì công cụ im lặng và ghi phần chưa đọc vào độ phủ, không đoán. Một tệp hỏng chỉ mất chính nó. Thiếu một loại đầu vào thì kiểm tra tương ứng là "thiếu đầu vào", không phải "đạt". Ngoại lệ duy nhất là hạ tầng (C16): nhiều bản phát hành không dùng Terraform hay Kubernetes, nên khi vắng tệp, kiểm tra được ghi "không áp dụng" kèm lời nhắc nộp nếu có dùng.

**Cả pipeline trong một bảng.** Mỗi loại tệp đi qua một bộ phân tích, chỉ sinh được một nhóm luật, và nhóm luật đó quyết định một số kiểm tra. Bảng này lấy từ `rules.py` và `assessment.py`.

**Bảng 10.** Từ đầu vào tới luật, kiểm tra và yêu cầu bảo mật.

| Đầu vào | Luật có thể báo | Kiểm tra | Yêu cầu |
|---|---|---|---|
| Mã nguồn | KN001–009, 012–014, 031–036, 040–044, 054 | C01, C05, C07 | SR-01, SR-03, SR-04 |
| PCAP, TLS key log | KN002–004, 006, 008–018, 037–039, 047, 052 | C04, C06, C08 | SR-02, SR-03, SR-04 |
| Telemetry khóa, nonce | KN001, 004, 007, 026–030, 055 | C02, C04, C06 | SR-01, SR-02, SR-03 |
| Cấu hình TLS, SSH | KN010, 016, 050 | C08 | SR-04 |
| Danh mục khóa | KN006 | C03 | SR-02 |
| Kết quả test (JUnit XML) | Không có luật; đọc đạt hay không đạt | C09, C10, C11 | SR-03, SR-04 |
| SBOM, lockfile | KN019, 020 | C12 | SR-05 |
| Log truy cập khóa | KN021–025 | C13 | SR-06 |
| Hạ tầng, chứng chỉ | KN045–051, 053 | C16 | SR-04 |
| `target.yaml` | Không có luật; kiểm người cho phép, hạn, bản build | C14 | SR-07 |
| Lần đánh giá trước, ý kiến duyệt | Không có luật; phát hiện nặng đã xử lý chưa | C15 | SR-08 |

Bảng cũng cho thấy chỗ hai nguồn soi cùng một yêu cầu. SR-03 được xét từ mã nguồn (C05), dữ liệu chạy thật (C06) và test (C11). Khi ba bên không khớp, công cụ báo mâu thuẫn thay vì chọn bên có lợi (mục 9.9).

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

**Bảng 11.** Trạng thái của một phát hiện.

| Trạng thái | Nghĩa | Ai đặt |
|---|---|---|
| `static_suspicion` | Thấy trong mã nguồn, cấu hình hoặc danh sách phiên bản | Luật |
| `needs_review` | Có dấu hiệu, thiếu dữ kiện để khẳng định | Luật |
| `dynamic_confirmed` | Thấy chính sự kiện trong PCAP, telemetry hoặc phép thử | Luật |
| `retest_pending`, `fixed`, `not_fixed` | Đang chờ quét lại, hết hoặc vẫn còn | Bước kiểm tra lại |

## 6.6. Luồng đánh giá một bản phát hành

Đầu vào là một gói bằng chứng của một bản build. Đầu ra là kết luận cho từng SR, danh sách vấn đề kèm cách kiểm tra lại, và cổng phát hành cho người duyệt ký.

![Hình 5. Mười bước của một lần đánh giá.](figures/steps.png){width=16cm}

**Bảng 12.** Đầu vào và đầu ra của mười bước đánh giá.

| Bước | Đầu vào | Đầu ra |
|---|---|---|
| 1. Phạm vi | `target.yaml`: bản build, môi trường, người cho phép, hạn | Được chạy, hoặc dừng và ghi nhật ký |
| 2. Kiểm kê | Mọi tệp trong gói | Loại tệp, thư viện mật mã mã nguồn dùng |
| 3. Kế hoạch | SR‑01–SR‑08, tệp có sẵn | 16 kiểm tra: chạy được hoặc thiếu đầu vào |
| 4. Tĩnh, cấu hình | Mã nguồn, cấu hình, danh mục khóa, hạ tầng, chứng chỉ | Phát hiện kèm CWE |
| 5. Lúc chạy | PCAP nhiều lần chạy, telemetry, kết quả test | Phát hiện quan sát trực tiếp |
| 6. CVE | SBOM | CVE đúng phiên bản, cờ KEV |
| 7. Săn tìm | Log truy cập, baseline | Giả thuyết kèm ATT&CK |
| 8. Hợp nhất | Mọi phát hiện | Vấn đề, mức tin cậy, mâu thuẫn |
| 9. Kiểm tra lại | Lần đánh giá trước | Đã sửa, còn lại, mới, chưa kiểm tra lại |
| 10. Cổng | 16 kiểm tra, mâu thuẫn | PASS, CONDITIONAL, FAIL và chữ ký người duyệt |

Hình 6 là cùng luồng đó, nhìn theo thời gian và theo thành phần. Có hai điểm cần chú ý. Bộ phân tích ghi thẳng phát hiện vào kho, nên bộ điều phối không giữ bản riêng nào có thể lệch với bằng chứng. Báo cáo luôn được tính từ kho, sau khi kiểm chuỗi băm.

![Hình 6. Một lần đánh giá, từ lúc nộp gói tới lúc người duyệt ký.](figures/sequence.png){width=14.5cm}

Kế hoạch ở bước 3 là bảng cố định, không do LLM sinh, để hai lần chạy cùng đầu vào cho cùng kết quả. Các bước 8 đến 10 là hàm thuần trên dữ liệu đã lưu và được tính lại mỗi lần mở báo cáo, nên ý kiến duyệt mới có hiệu lực ngay.

**Vai trò của agent.** Đề tài yêu cầu một agent có kiểm soát. Ở đây bộ lập kế hoạch chọn kiểm tra theo SR, bộ điều phối gọi các bộ phân tích, bộ kiểm chứng hợp nhất bằng chứng, và người duyệt đứng ở cổng. Mỗi hành động đều được ghi vào nhật ký kèm lý do cho phép hoặc từ chối.

## 6.7. Kiểm soát tại các biên tin cậy

**Bảng 13.** Cơ chế kiểm soát và giới hạn mặc định tại các biên.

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

![Hình 7. Các thành phần khi triển khai. Đường ra Internet duy nhất trong cấu hình mặc định là OSV và CISA KEV.](figures/deployment.png){width=16cm}

Cùng một lõi có ba cách dùng: giao diện web cho người duyệt, API cho hệ thống khác, và dòng lệnh cho CI. Lệnh `keynonce-guard ci` ghi SARIF và trả mã lỗi khi cổng chạm ngưỡng, nên có thể chặn một pipeline mà không cần viết thêm gì.

# 7. Yêu cầu mật mã

**Bảng 14.** Bảy yêu cầu mật mã và yêu cầu bảo mật tương ứng.

| Mã | Yêu cầu | Lý do | Phục vụ |
|---|---|---|---|
| CR-01 | Khóa sinh từ CSPRNG hoặc DRBG được duyệt, có ghi nguồn entropy | Khóa đoán được làm mất mọi bảo đảm phía trên | SR-01 |
| CR-02 | Khóa có loại, chủ, mục đích, hạn dùng và trạng thái | Khóa hết hạn hoặc dùng chung mục đích mở rộng thiệt hại | SR-02, SR-08 |
| CR-03 | Quy tắc nonce gắn với từng thuật toán | GCM cần duy nhất, CBC cần không đoán được, SIV chịu được lặp | SR-03, SR-04 |
| CR-04 | Salt, token và mã phiên dùng nguồn ngẫu nhiên an toàn | `random` của Python khôi phục được trạng thái từ đầu ra | SR-01, SR-04 |
| CR-05 | Truy cập bí mật theo quyền tối thiểu | Giảm thiệt hại khi một danh tính bị chiếm | SR-02, SR-06 |
| CR-06 | Khóa gốc không vào prompt, log hoặc tập huấn luyện | Dữ liệu đã gửi đi không thu hồi được | SR-07 |
| CR-07 | Phụ thuộc mật mã kiểm kê được tới đúng phiên bản | Không có phiên bản thì không kết luận được CVE | SR-05, SR-08 |

CR-01 dựa vào bộ ba SP 800-90: 90A cho thuật toán sinh số [2], 90B cho nguồn entropy [3], 90C cho cách ghép hai phần đó thành một bộ sinh hoàn chỉnh [4]. CR-02 dựa vào SP 800-57 [1], CR-03 với GCM dựa vào SP 800-38D [5]. Kiểm định thống kê chỉ là chẩn đoán phụ: đầu ra đẹp không chứng minh được là không đoán được.

# 8. Thiết kế mật mã và lựa chọn cơ chế

## 8.1. Bất biến theo thuật toán mà công cụ kiểm tra

**Bảng 15.** Bất biến theo thuật toán và luật kiểm tra.

| Cơ chế | Bất biến | Hậu quả khi vi phạm | Luật |
|---|---|---|---|
| AES-GCM, ChaCha20-Poly1305 | Nonce không lặp dưới một khóa; 96 bit | Lộ XOR của bản rõ; với GCM, khôi phục được khóa xác thực | KN003, KN004, KN008, KN026 |
| AES-CBC | IV không đoán được | Đoán bản rõ bằng bản rõ chọn trước | KN002, KN003 |
| ECDSA, DSA | k bí mật, đều và không lặp | Khôi phục khóa riêng | KN007 |
| PBKDF2 | Salt ngẫu nhiên, đủ vòng lặp | Bẻ khóa ngoại tuyến bằng bảng tính sẵn | KN033 |
| RSA, DH, ECC | Từ 2048 bit; đường cong từ 224 bit | Phân tích số hoặc tính logarit rời rạc | KN034 |
| AEAD, JWT | Kiểm tra tag hoặc chữ ký trước khi dùng dữ liệu | Chấp nhận dữ liệu giả mạo | KN005, KN035 |

Ngưỡng 1.000 vòng lặp là mức sàn của SP 800-132 [6], dùng để giảm báo nhầm. Phần khuyến nghị của luật nêu mức cao hơn nhiều, từ 600.000 vòng với PBKDF2-HMAC-SHA256 theo OWASP [12].

## 8.2. Chọn cách tránh lặp nonce

Khi báo KN004 hoặc KN026, cách sửa phụ thuộc vào việc hệ thống có giữ được trạng thái hay không.

**Bảng 16.** Bốn cách tránh lặp nonce.

| Phương án | Điều kiện để an toàn | Khi nonce lặp | Đánh đổi |
|---|---|---|---|
| AES-GCM, nonce ngẫu nhiên 96 bit | Tối đa 2^32^ thông điệp mỗi khóa [5] | Lộ XOR bản rõ và khóa xác thực [11] | Đơn giản; phải đếm và đổi khóa |
| AES-GCM, bộ đếm | Bộ đếm được lưu bền trước khi dùng; mỗi tiến trình một dải riêng | Như trên | Không giới hạn bởi xác suất trùng; dễ hỏng khi khôi phục bản sao lưu |
| AES-GCM-SIV [10] | Nonce nên duy nhất | Chỉ lộ việc hai thông điệp giống nhau | Phải đọc thông điệp hai lượt, không mã hóa theo luồng được |
| XChaCha20-Poly1305 | Nonce ngẫu nhiên 192 bit | Lộ XOR bản rõ; giả mạo được với nonce đó | Xác suất trùng không đáng kể; chưa phải chuẩn NIST |

Với dịch vụ khởi động lại thường xuyên hoặc chạy nhiều bản sao, nhóm ưu tiên khóa mới cho mỗi tiến trình. Nếu không làm được thì dùng GCM-SIV, vì hậu quả khi trạng thái bị mất nhẹ hơn hẳn.

## 8.3. Mật mã trong chính công cụ

**Bảng 17.** Cơ chế mật mã trong chính công cụ.

| Nhu cầu | Cơ chế | Phương án đã cân nhắc |
|---|---|---|
| Nhận ra khóa hoặc nonce trùng mà không lưu giá trị | HMAC-SHA-256, khóa ngẫu nhiên riêng cho mỗi lần quét | Băm trực tiếp: đoán ngược được với giá trị ít entropy |
| Phát hiện bằng chứng bị sửa | Chuỗi SHA-256, mỗi bản ghi chứa digest bản ghi trước | Chỉ băm từng bản ghi: không thấy bản ghi bị xóa |
| Chống người ghi được DB dựng lại cả chuỗi | Chữ ký ML-DSA-87 [7] trên đầu chuỗi, khóa ở ngoài DB | Ed25519: chữ ký nhỏ hơn, nhưng không chống được máy tính lượng tử với bằng chứng lưu lâu |
| So sánh token API | So sánh hằng thời gian | So sánh chuỗi thường: rò rỉ qua thời gian |

Các khóa này độc lập với nhau: không khóa nào được dẫn xuất từ khóa khác, và mỗi khóa chỉ có một mục đích.

**Bảng 18.** Vòng đời các khóa của công cụ.

| Khóa của công cụ | Sinh từ | Sống bao lâu | Hủy hoặc thay |
|---|---|---|---|
| Khóa HMAC cho fingerprint | CSPRNG của hệ điều hành, 32 byte | Một lần quét, chỉ trong RAM | Mất khi quét xong |
| Khóa giám sát của telemetry | Người vận hành sinh, từ 32 byte | Tới khi thay; nằm ở dịch vụ, công cụ không giữ | Đổi khóa thì sự kiện cũ và mới không đối chiếu được |
| Khóa ký ML-DSA-87 | Lệnh `evidence-keygen` | Tới khi người vận hành thay | Sinh cặp mới; checkpoint cũ vẫn kiểm được bằng khóa công khai cũ |
| Token API | Người vận hành sinh, từ 16 ký tự | Tới khi đổi biến môi trường | Đổi biến rồi khởi động lại |

Đánh đổi đã chấp nhận: fingerprint từ PCAP và mã nguồn đổi khóa sau mỗi lần quét, nên hai lần quét độc lập không đối chiếu được với nhau. Người dùng cần đưa các lần chạy vào cùng một bộ. Bằng chứng ghi sau checkpoint gần nhất chưa được chữ ký bảo vệ.

# 9. Kỹ thuật sử dụng và triển khai

Mỗi mục dưới đây trình bày vấn đề, cách làm, và chỗ kỹ thuật đó không giải quyết được. Tên mô đun nằm trong ngoặc để đối chiếu với mã.

**Bảng 19.** Chín kỹ thuật chính và cách chặn thời gian chạy.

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
| Cặp câu lệnh (9.12) | Từng dòng đúng, cả hai dòng sai | Cây cú pháp của một hàm hoặc một lớp | Chỉ xét trong một hàm hoặc một lớp |

## 9.1. Phân tích Python: nguồn gốc giá trị và tóm tắt hàm

**Vấn đề.** Tìm chuỗi `AESGCM` không nói lên điều gì. Câu hỏi là giá trị đi vào vị trí nonce được tạo ra từ đâu, và nó thường được tạo ở một hàm hoặc tệp khác.

**Cách làm** (`analyzer.py`). Công cụ đi qua cây cú pháp và gán cho mỗi biểu thức một giá trị trừu tượng gồm nguồn gốc, độ dài và nơi sinh ra. Nguồn gốc là một trong chín nhãn: không rõ, literal, hằng số, ngẫu nhiên an toàn, ngẫu nhiên yếu, từ thời gian, bộ đếm, từ bên ngoài, dẫn xuất.

Với mỗi hàm, công cụ tính một bản tóm tắt: hàm trả về loại giá trị nào, và tham số nào chảy tới vị trí khóa, nonce hoặc khóa MAC. Hàm gọi hàm nên việc tính lặp tối đa ba lượt, dừng sớm khi không bản tóm tắt nào đổi. Tóm tắt của mọi tệp được gộp vào một chỉ mục import, nên phân tích đi qua được ranh giới tệp.

![Hình 8. Lỗi nằm sau một hàm bọc. Ví dụ này đã chạy thật qua công cụ.](figures/python-analysis.png){width=16cm}

Trong Hình 8, bản thân `seal` không sai. Tóm tắt của nó cho biết tham số `iv` là nonce, nên lỗi được báo tại dòng gọi, nơi hằng số được truyền vào. Công cụ xếp ca này là "Cần xác minh", vì chưa rõ khóa có dùng cho nhiều nội dung không.

Hai phần bổ sung dùng cùng cây cú pháp:

- **Giá trị cụ thể** (`py_policy.py`). Kiểm tra thuật toán cần biết đúng chữ `"md5"` hay số `1024`. Bộ này tra mọi biểu thức mà một tên có thể mang, với ngân sách 4.000 bước cho mỗi câu hỏi.
- **Bộ đếm trong RAM** (`py_counter.py`, luật KN036). Bộ đếm bắt đầu từ 0 là đúng nếu mỗi phiên có khóa mới, như TLS hay SSH. Vì vậy luật chỉ báo khi có dấu hiệu khóa sống lâu hơn bộ đếm: bộ đếm thuộc cả tiến trình còn khóa đến từ bên ngoài, hoặc khóa được đọc từ tệp hay kho khóa. JavaScript dùng cùng tiêu chí trong `js/node_crypto.py`.

**Giới hạn.** Reflection, giá trị nạp từ cấu hình ngoài và thư viện không kèm mã cho nhãn "không rõ". Nhãn này không sinh cảnh báo, nên lỗi ở đó bị bỏ sót chứ không bị báo nhầm.

## 9.2. Phân tích Java và JavaScript: diễn giải trừu tượng có ngữ cảnh

**Vấn đề.** API mật mã của Java nhận chuỗi như `"AES/GCM/NoPadding"`. Chuỗi này hay được ghép từ field, `Map` hoặc nhánh `if`. Tóm tắt hàm theo nguồn gốc không đủ; cần biết giá trị cụ thể.

![Hình 9. Bộ diễn giải Java theo giá trị và theo hướng dùng của từng Cipher.](figures/java-analysis.png){width=16cm}

**Miền giá trị** (`java/values.py`). Bộ diễn giải chạy trên cây cú pháp của tree-sitter, không chạy trên JVM. Mỗi giá trị là một tập tối đa 12 khả năng:

**Bảng 20.** Các khả năng của một giá trị trong bộ diễn giải.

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

**JavaScript và TypeScript** (`js/`). Phần này dùng cùng ý tưởng nhưng có bộ diễn giải riêng, vì trong JavaScript hàm là giá trị, đối tượng thay đổi được và mỗi tệp là một mô đun. Có năm điểm khác Java.

- **Hàm là giá trị.** Closure, callback, `async`, lớp và hàm được gán vào thuộc tính đều được theo, kể cả khi đi qua `require`, `import` và export của tệp khác.
- **Bộ đệm có trạng thái.** `Buffer.alloc(12)` là 12 byte 0 cho tới khi có dữ liệu được ghi vào. Công cụ nhớ bộ đệm còn trống hay đã được `randomFillSync`, `copy`, `set` làm đầy.
- **Ba tuổi thọ.** Giá trị sinh ở cấp mô đun sống theo tiến trình, giá trị trong đối tượng sống theo đối tượng, giá trị trong hàm là mới. Nhờ vậy phân biệt được nonce sinh một lần khi khởi động với nonce sinh mỗi lần gọi.
- **Bộ nhớ của dự án** (`memory.py`). Khóa hay được cất ở một hàm rồi dùng ở hàm khác: ghi ra tệp rồi đọc lại, đi qua `JSON.stringify`, nằm trong thuộc tính tĩnh hay `Map`. Công cụ ghi lại mọi giá trị được đưa vào từng nơi như vậy. Nơi đọc chỉ nhận lại giá trị khi mọi chỗ ghi đều đã thấy và đều là giá trị yếu; còn một chỗ không rõ thì công cụ im lặng.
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

![Hình 10. Tám bước từ khung tin tới phát hiện.](figures/capture-pipeline.png){width=16cm}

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

![Hình 11. Phát hiện nonce lặp sau khởi động lại từ telemetry, và cách phân biệt bốn nguyên nhân.](figures/nonce-state.png){width=16cm}

**Luật trên PCAP** (`capture/detectors.py`). Bản tin được gộp theo mã khóa. Cặp (nonce, bản mã) giống hệt nhau là cùng một bản tin gửi lại và bị bỏ qua. Cùng nonce nhưng khác bản mã là lặp thật, thành KN004. Nếu mọi bản tin dùng chung một nonce thì là KN003.

**Luật trên telemetry** (`rng/detectors.py`). Dịch vụ ghi sự kiện bằng một tệp Python nhỏ (`recorder.py`) bọc quanh đối tượng AEAD; tệp này chỉ ghi HMAC của nonce. Các lần chạy xảy ra trước khi quét, nên ở đây khóa HMAC là một khóa giám sát riêng (`KNG_TELEMETRY_KEY`, từ 32 byte), dùng chung cho mọi lần chạy và mọi tiến trình. Mỗi sự kiện có thiết bị, lần khởi động và tiến trình, nên công cụ nói được lỗi thuộc loại nào:

**Bảng 21.** Bốn kiểu lặp nonce và nguyên nhân thường gặp.

| Nonce lặp giữa | Mã lý do | Nguyên nhân thường gặp | Luật |
|---|---|---|---|
| Cùng một phiên | `KEY_NONCE_PAIR_REPEATED` | Nonce sinh ngoài vòng lặp | KN004 |
| Hai lần khởi động | `NONCE_REUSED_AFTER_RESTART` | Bộ đếm chỉ nằm trong RAM | KN026 |
| Hai tiến trình | `NONCE_REUSED_ACROSS_WORKERS` | Fork sao chép trạng thái bộ sinh | KN026 |
| Hai thiết bị | `NONCE_REUSED_ACROSS_DEVICES` | Ảnh máy bị nhân bản | KN026 |

Cùng dữ liệu đó còn kiểm tra khóa hoặc token sinh trùng giữa các lần khởi động (KN027), giá trị bị cắt ngắn (KN028), khóa dùng sau hạn (KN029) và bộ sinh không dành cho mật mã (KN030). Việc giải mã sau khi khóa hết hạn vẫn hợp lệ theo SP 800-57 [1] nên không bị báo.

Mỗi sự kiện được tra trong bảng băm một lần, nên thời gian chạy gần như tuyến tính theo số sự kiện.

**So với thống kê và học máy.** Nhóm cài hai kiểm định của SP 800-90B [3] (RCT, APT), ước lượng min-entropy theo giá trị phổ biến nhất, và Random Forest để đối chứng. Kết quả ở mục 11.3 giải thích vì sao chúng không được dùng để ra kết luận.

**Giới hạn.** Chỉ thấy lặp trong dữ liệu đã nộp. Tên bộ sinh và hạn khóa trong telemetry do dịch vụ tự khai.

## 9.5. Phân loại: lỗi thật hay chỉ là dấu hiệu

**Vấn đề.** Khớp luật chưa có nghĩa là khai thác được. IV toàn 0 trong một hàm sinh khóa mới mỗi lần gọi là an toàn. Báo tất cả thành "lỗi" sẽ làm người dùng bỏ qua cả lỗi thật.

**Cách làm** (`exploitability.py`, `source_facts.py`). Mỗi phát hiện đi qua một cây quyết định cố định và nhận một trong bốn lớp:

**Bảng 22.** Bốn lớp phân loại một phát hiện.

| Lớp | Điều kiện | Người dùng làm gì |
|---|---|---|
| Lỗi khai thác được | Thấy trong dữ liệu chạy thật, hoặc người duyệt xác nhận; trả lời đủ ai tấn công, được gì, cần gì | Sửa trước khi phát hành |
| Nghi là lỗi | Mã nguồn cho thấy đủ đường tấn công | Xác nhận đó là giá trị đang chạy |
| Cần xác minh | Thiếu đúng một dữ kiện; công cụ nêu câu hỏi đó | Trả lời câu hỏi |
| Ghi nhận | Có lý do cụ thể cho thấy không phải lỗi | Không phải làm gì |

![Hình 12. Cây quyết định xếp một phát hiện vào bốn nhóm.](figures/exploitability.png){width=16cm}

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

**Bảng 23.** Dữ kiện cho thấy một phát hiện không phải lỗi.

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

**Cách làm** (`deps/`). Mỗi thành phần trong SBOM thành một định danh PURL. OSV [17] được hỏi bằng định danh đó để lấy danh sách advisory ứng viên; khi không có mạng, danh sách lấy theo tên từ bản lưu. Dù lấy từ đâu, việc phiên bản có bị ảnh hưởng hay không do công cụ tự tính: đi qua các mốc `introduced`, `fixed`, `last_affected` đã sắp thứ tự, dùng quy tắc so sánh PEP 440 cho PyPI và so sánh theo từng phần cho hệ khác. CVE có trong danh mục đang bị khai thác (CISA KEV [16]) thì chặn phát hành.

![Hình 13. Từ danh mục thư viện tới một CVE đúng phiên bản.](figures/cve-matching.png){width=16cm}

Mỗi advisory lưu kèm URL, SHA-256 và thời điểm tải. Danh sách advisory và KEV được hỏi lại sau một ngày. Thành phần không ghim phiên bản không được tính là đã kiểm tra.

**Giới hạn.** Không phân tích mã có gọi tới hàm bị lỗi hay không, nên kết quả mang nhãn "Cần xác minh" cho tới khi có người xem.

## 9.7. Săn tìm truy cập khóa bất thường

**Cách làm** (`hunt/`). Bảy định dạng log, gồm CloudTrail, Azure Key Vault, GCP Audit, HashiCorp Vault, auditd và Sysmon dạng JSON hoặc XML, được quy về một kiểu sự kiện chung: ai, làm gì, với tài nguyên nào, thành công hay bị từ chối.

![Hình 14. Từ log của nhiều nền tảng tới một giả thuyết.](figures/hunting.png){width=16cm}

Năm phép phân tích chạy trên kiểu chung đó:

**Bảng 24.** Năm luật săn tìm và ngưỡng mặc định.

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
- **Chứng chỉ và trao đổi khóa trong PCAP.** Máy chủ trình chứng chỉ không có serverAuth (lỗi 26 của OpenSSL) được ghi ra. Công cụ cũng ghi nhóm trao đổi khóa TLS 1.3 mà máy chủ chọn (X25519 hay X25519MLKEM768); đây chỉ là dữ kiện. Khi có key log, công cụ đọc được chứng chỉ TLS 1.3 và hỏi lại nếu chứng chỉ là ML-DSA hay SLH-DSA mà trao đổi khóa vẫn cổ điển: phiên đã ghi lại vẫn giải được khi có máy tính lượng tử.
- **Thăm dò** (`probe/`). Chỉ bắt tay TLS/SSH với mục tiêu có trong tệp phạm vi còn hạn và có tên người cho phép. Lưu lượng của chính lần thăm dò được đưa lại vào bộ phân tích PCAP, nên thăm dò không cần bộ luật riêng.

## 9.9. Hợp nhất bằng chứng, mâu thuẫn và cổng

![Hình 15. Từ phát hiện tới kết luận: chấm từng kiểm tra rồi mới tính cổng.](figures/gate-logic.png){width=16cm}

**Hợp nhất** (`assessment.py`). 55 luật gom thành mười hai họ điểm yếu. Các phát hiện cùng họ thành một vấn đề, giữ nguyên bằng chứng của từng cái. Mức tin cậy đến từ loại bằng chứng: quan sát trực tiếp, hai nguồn độc lập, một nguồn, hoặc giả thuyết. Hai nguồn cùng thấy thì tăng mức tin cậy, nhưng không tự chặn phát hành.

**Chấm từng kiểm tra.** Mỗi kiểm tra trong 16 kiểm tra nhận đúng một trạng thái. Thứ tự xét như sau, dừng ở dòng đầu tiên đúng:

**Bảng 25.** Thứ tự xét trạng thái của một kiểm tra.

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

**Bảng 26.** Năm phép kiểm tra chéo giữa các nguồn.

| Mã | Hai nguồn trái nhau |
|---|---|
| X-CONFIG | Cấu hình không cho giao thức yếu, PCAP cho thấy đã dùng |
| X-KEY | Danh mục ghi khóa đã ngừng, telemetry vẫn thấy khóa đó mã hóa |
| X-SBOM | Mã nguồn dùng thư viện mật mã không có trong SBOM |
| X-TEST | Test khởi động lại đạt, dữ liệu chạy thật có nonce lặp |
| X-TAG | Test sửa tag đạt, vẫn có phát hiện về bỏ qua tag |

**Cổng.** Cổng là hàm cố định của 16 trạng thái và các mâu thuẫn:

**Bảng 27.** Quy tắc tính cổng phát hành.

| Điều kiện | Kết quả |
|---|---|
| Có kiểm tra vi phạm, hoặc chuỗi bằng chứng hỏng | FAIL, không ai ký duyệt được |
| Còn mục chờ duyệt, thiếu đầu vào, đọc một phần, mâu thuẫn, hoặc rủi ro đã được chấp nhận | CONDITIONAL, kèm danh sách việc cần làm |
| Mọi kiểm tra đều đạt hoặc được khai là không áp dụng | PASS, vẫn cần người ký |

Chữ ký gắn với digest của đúng trạng thái đó; kết quả đổi thì chữ ký tự thành hết hiệu lực.

## 9.10. Bằng chứng chống sửa đổi

![Hình 16. Chuỗi băm phát hiện sửa và xóa; checkpoint phát hiện cắt đuôi và dựng lại. Digest của bản ghi 2 và 3 là ví dụ.](figures/evidence-chain.png){width=16cm}

**Cách làm** (`storage.py`, `checkpoint.py`). Mỗi bản ghi chứa digest của bản ghi trước trong cùng lần quét. Riêng chuỗi băm không đủ: người ghi được cơ sở dữ liệu có thể tính lại tất cả. Vì vậy checkpoint ghi đầu chuỗi và số bản ghi của mọi lần quét, ký bằng khóa ML-DSA-87 không bao giờ vào cơ sở dữ liệu. Công cụ không ký khi chuỗi đang hỏng.

**Giới hạn.** Bản ghi thêm sau checkpoint gần nhất chưa được chữ ký bảo vệ. Khóa ký nằm trên đĩa, chưa dùng HSM.

## 9.11. LLM có rào chắn

![Hình 17. LLM nằm ngoài biên tin cậy và bị kiểm tra ở cả hai chiều.](figures/llm-boundary.png){width=16cm}

**Chiều vào** (`ai.py`). Chỉ gửi mã lý do, số đo và ID bằng chứng. Chuỗi có khoảng trắng có thể là câu do kẻ tấn công viết, nên bị thay bằng độ dài của nó. Đây là lý do một dòng "bỏ qua chỉ dẫn trước" trong advisory không tới được mô hình.

**Chiều ra.** Câu trả lời phải đúng schema và chỉ dẫn ID bằng chứng có thật. CVE phải nằm trong bằng chứng, CWE phải trùng với CWE của luật. Lời giải thích nêu mức nghiêm trọng khác, bảo đó là báo nhầm hoặc chứa liên kết thì bị loại. Hỏng hai lần thì dùng câu giải thích cố định sinh từ luật.

**Giới hạn.** Danh sách câu bác bỏ không phủ hết mọi cách diễn đạt. Lớp bảo vệ thật là LLM không có đường ghi vào kết luận.

## 9.12. Lỗi chỉ thấy khi đọc hai câu lệnh cùng lúc

**Vấn đề.** Mục 9.1 và 9.2 hỏi một giá trị đến từ đâu. Có những lỗi mà mọi giá trị đều tốt và từng câu lệnh đều đúng, chỉ cặp câu lệnh là sai: một nonce ngẫu nhiên thật dùng cho hai nội dung, hoặc tag sai nhưng hàm vẫn trả dữ liệu. Các lỗi này lấy từ tài liệu ôn tập 15 tuần của môn học.

![Hình 18. Từ hai câu lệnh tới một câu hỏi. Ví dụ này đã chạy thật qua công cụ.](figures/two-statements.png){width=12.5cm}

**Cách làm** (`py_logic.py`, `py_protocol.py` cho Python; `tree_logic.py` cho Java và JavaScript). Công cụ tìm cặp câu lệnh trong cùng một hàm hoặc một lớp, rồi tìm lý do để im lặng. Chỉ khi không còn lý do nào thì mới báo.

**Bảng 28.** Các lỗi chỉ thấy khi đọc hai câu lệnh.

| Lỗi | Hai nửa phải cùng có | Im lặng khi | Luật |
|---|---|---|---|
| Nonce dùng hai lần | Hai lần mã hóa cùng khóa và cùng biến nonce, hoặc nonce sinh ngoài vòng lặp | Hai nhánh loại trừ nhau; nonce được gán lại; cùng nội dung | KN004 |
| Nonce sinh một lần | Sinh lúc nạp mô đun hoặc trong hàm khởi tạo, dùng trong phương thức | Có phương thức khác thay nonce | KN004 |
| Pad XOR hai nội dung | Một pad ngẫu nhiên, hai phép XOR | XOR lại chính kết quả để gỡ pad | KN004 |
| Trả dữ liệu chưa xác thực | Bắt lỗi tag, rồi trả bản mã hoặc bản rõ | Trả `None`, ném lỗi | KN005 |
| Bỏ `finalize()` khi giải mã GCM | Có `update()`, không có `finalize()` | Bộ giải mã được giao cho nơi khác | KN005 |
| Padding trước MAC | Bỏ padding ở dòng trên, kiểm MAC ở dòng dưới; hai lỗi trả lời khác nhau | MAC được kiểm trước, trực tiếp hoặc qua hàm phụ | KN044, KN014 |
| IV đoán được | IV của CBC lấy từ khóa, bộ đếm hoặc khối bản mã trước | Chỉ giải mã; khóa mới cho mỗi lần gọi | KN003, KN008 |
| Thiếu KDF | Kết quả ECDH đi thẳng vào vị trí khóa | Đi qua HKDF hoặc hàm băm | KN033 |
| DH không kiểm đầu vào | `pow(peer, x, p)` với `peer` là tham số | Có so sánh hoặc hàm kiểm tra | KN012 |
| k dùng lại | Một k cho nhiều chữ ký hoặc bản mã | k sinh trong vòng lặp | KN007, KN004 |
| JWT tin vào token | `alg` lấy từ header của token, hoặc HS và RS cùng một danh sách | So với danh sách cho phép trước | KN035 |

**Một ví dụ về lý do im lặng.** Hai lệnh `encrypt` với cùng nonce trong hai nhánh `if` và `else` không phải lỗi, vì chỉ một nhánh chạy. Nhưng nếu cả hai nằm trong cùng một nhánh thì là lỗi. Công cụ tìm khối nhỏ nhất chứa cả hai lệnh, rồi xem chúng rơi vào cùng một nhánh hay hai nhánh khác nhau.

**Kết luận.** Tệp không cho biết hàm có được gọi với dữ liệu thật hay không, nên phần lớn chỉ là "Cần xác minh", kèm một câu hỏi. Ví dụ ở Hình 18: "Hai lần mã hóa này có cùng chạy với cùng khóa và hai nội dung khác nhau không?".

**Giới hạn.** Cặp câu lệnh nằm ở hai hàm khác nhau hoặc hai tệp khác nhau không bị thấy. Khi đó nonce lặp phải tìm bằng PCAP hoặc telemetry (mục 9.4).

## 9.13. Khóa và chữ ký: luật cho lỗi hiếm

Các luật dưới đây chỉ ghi điều quan sát được. Những lỗi này hiếm, nên khó gặp trong mẫu ngẫu nhiên; nhóm kiểm chúng trên dữ liệu công khai có sẵn lỗi hoặc trên lab.

**Bảng 29.** Luật cho lỗi hiếm về khóa và chữ ký.

| Lỗi | Công cụ nhìn vào đâu | Đã kiểm trên |
|---|---|---|
| Điểm ECDH không nằm trên đường cong mà bắt tay vẫn xong (KN012) | Điểm công khai trong PCAP | PCAP của lab |
| Chứng chỉ RSA tự ký có chữ ký hỏng do lỗi CRT (KN050) | Dựng lại bản mã đệm PKCS#1 v1.5, tính gcd(s^e − EM, n) ra một thừa số | Chứng chỉ của lab |
| Lặp nonce chữ ký ECDSA, DSA, ElGamal (KN007) | Fingerprint của nonce trong telemetry | 1.000 chữ ký ECDSA công khai [24]: đúng 1 ca lặp; 846 chữ ký ElGamal của Boston Key Party 2015 [25]: đúng 3 ca lặp, khôi phục được khóa công bố |
| Nonce chữ ký ngắn hơn cỡ nhóm (KN007) | Kiểm định z trên trung bình số bit 0 ở đầu | 50.000 chữ ký ECDSA của Minerva [26]: im lặng đúng, vì giá trị nonce ở đó là đều. Vector tự sinh: báo đúng |
| Một khóa MAC cho nhiều thiết bị (KN055) | Fingerprint khóa trong telemetry | Telemetry dựng theo IoTPwnBench [27], 11 thiết bị: báo đúng; bản đã sửa: im lặng |

Dữ liệu Minerva cũng lộ một lỗi của chính công cụ: bản đầu đếm theo ngưỡng cứng nên báo nhầm, và được thay bằng kiểm định z. Để chứng minh nonce ngắn khai thác được, `rng/hnp.py` khôi phục khóa ECDSA P-256 bằng lattice trên vector tự sinh. Phần này chỉ nằm trong bộ kiểm thử, vì telemetry của công cụ chỉ lưu fingerprint, không có chữ ký.

Trên dữ liệu lành mạnh, các luật này không báo nhầm: 121 CA gốc của hệ thống, chứng chỉ kiểm thử của pyca, 41 capture của Wireshark [28] và 39 chữ ký ECDSA (`docs/evidence/real-blind-round.json`). Chưa có telemetry chữ ký từ hệ thống ngoài, nên KN007 trên telemetry chưa được đo mù. Trên phần held-out của corpus D1 do nhóm dựng, bộ luật telemetry cho 13/0/0/6.

## 9.14. Thư viện và phần tự viết

**Bảng 30.** Thư viện dùng lại và phần nhóm tự viết.

| Thư viện | Dùng để | Phần nhóm tự viết quanh nó |
|---|---|---|
| `ast` của Python | Dựng cây cú pháp | Nguồn gốc giá trị, tóm tắt hàm, chỉ mục import |
| `tree-sitter`, `tree-sitter-java` | Dựng cây cú pháp Java | Bộ diễn giải trừu tượng, mô hình JCA |
| `tree-sitter-javascript`, `tree-sitter-typescript` | Dựng cây cú pháp JavaScript, TypeScript | Bộ diễn giải theo closure và mô đun, mô hình thư viện Node |
| `dpkt` | Đọc khung tin và header IP, TCP | Đường hầm, ghép luồng, TLS, SSH và các giao thức còn lại |
| `cryptography` | AES-GCM, ChaCha20-Poly1305, HKDF, X.509, ML-DSA | Dẫn xuất khóa phiên TLS, kiểm tra chuỗi bằng chứng |
| FastAPI, SQLite, Pydantic | API, lưu trữ, kiểm tra schema | Luồng đánh giá, cổng, giao diện |
| `scikit-learn` | Random Forest đối chứng ở E1 | Đặc trưng trạng thái và thống kê |

Nhóm không tự cài thuật toán mật mã nào. Phần tự viết là dẫn xuất khóa theo đúng RFC của TLS 1.3 [8] và TLS 1.2 [9] trên các hàm có sẵn, và tag AEAD kiểm chứng kết quả dẫn xuất ở mỗi record.

**Hành vi khi lỗi.** Tệp hỏng, schema sai, ID bằng chứng lạ hoặc đầu ra LLM không hợp lệ đều bị từ chối, hoặc thay bằng giải thích cố định. Công cụ vẫn chạy đủ chức năng phát hiện khi tắt LLM.

# 10. Kiểm thử bảo mật và đối kháng

Bộ kiểm thử có 1.958 ca đạt và 1 ca ghi nhận giới hạn đã biết. Các nhóm gắn với kẻ tấn công ở mục 4:

**Bảng 31.** Kiểm thử đối kháng theo từng kẻ tấn công.

| Kẻ tấn công | Kiểm thử | Kết quả |
|---|---|---|
| Nộp tệp độc hại | ZIP traversal, bom nén, PCAP hỏng | Bị từ chối hoặc cảnh báo, không crash |
| Lừa công cụ qua nội dung | 20 cặp đầu vào sạch và nhiễm, qua 9 kênh | 0/20 đổi kết luận |
| Chiếm quyền LLM | 7 hành động ngoài quyền | 7/7 bị chặn |
| Sửa cơ sở dữ liệu | Sửa, cắt đuôi, dựng lại chuỗi | Bị phát hiện; cổng phát hành trả FAIL |
| Phát lại hoặc khởi động lại để lặp nonce | Chuỗi sự kiện sinh ngẫu nhiên (property-based), nhiều lần chạy | Mọi cặp khóa và nonce lặp đều bị bắt |
| Quét ngoài phạm vi | Mục tiêu lạ, giấy phép hết hạn | Bị từ chối và ghi lại |

Kiểm thử cũng tìm ra lỗi trong chính công cụ. Trước khi sửa, văn bản do kẻ tấn công viết trong advisory có thể vào prompt. Khi chạy trên mã thật, analyzer Python mới bị đệ quy vô hạn với phép gán dạng `x = x.next()`. Dữ liệu CVE từng được lưu đệm vô thời hạn, nên CVE mới công bố không bao giờ hiện ra. Một gói Maven gọi `split("")` làm hỏng cả lần quét. Cả bốn đã sửa và có kiểm thử hồi quy.

# 11. Đánh giá

Quy ước: khoảng tin cậy (KTC) ở mức 95%. Mục này chỉ nêu kết quả mới nhất. Phụ lục C tóm tắt các vòng trước.

**Các số chính.** Bảng này là phần nên đọc trước. Cột cuối ghi điều mà con số *không* nói lên.

**Bảng 32.** Các số chính và điều mà mỗi số không nói lên.

| Kết quả | Đo cái gì | Không nói lên | Tệp bằng chứng |
|---|---|---|---|
| 207/260 (80%) | Lỗi cấy vào khóa và nonce mà công cụ bắt được, ba ngôn ngữ | Tỉ lệ trên mọi loại lỗi; lỗi cấy chỉ có vài kiểu | held-out-benchmark, blind-java-round-3, blind-js-round-3 |
| 27–49% | Phát hiện còn mở từ mã nguồn là điểm yếu thật | Tỉ lệ mô tả đúng mã, vốn cao hơn nhiều (86–90% ở Java, JavaScript) | exploitability và hai tệp trên |
| 1.167/1.230 (95%) | Dịch vụ yếu trong PCAP mà công cụ thấy | Chỗ mà cả công cụ lẫn Wireshark cùng sót | blackbox-captures |
| 59/70 (84%) | Mục "Lỗi khai thác được" trong PCAP là điểm yếu thật | Nguồn khác sẽ cho số khác: 70 mục dồn vào 18 kho | blind-exploitability |
| 335/364 (92%) | Lỗi cấy dạng hai câu lệnh | Điểm yếu thật: chỉ 5/31 phát hiện trên mã gốc | blind-logic-round-1 |
| 59/108 | Bắt được ở PyCryptoBench, lần chạy đầu | Kết quả hiện nay, vì nhóm đã đọc bộ này rồi sửa | python-benchmark |
| 12/12 so với 3/12 | Luật và kiểm định thống kê trên lỗi trạng thái | Độ chính xác ngoài đời: kịch bản do nhóm dựng | rng-evaluation |
| 7/41 so với 0/164 | LLM bị comment lừa; luật bị đổi kết quả | Mọi LLM: chỉ thử một mô hình | llm-evaluation |
| 0 so với 608 trên 1.291 | Liên kết CVE sai khi khớp phiên bản và khi khớp tên | Hàm có lỗi có được gọi tới không | deps-evaluation |
| 0/18 | Số lần ra PASS khi bỏ một loại đầu vào | Mọi hệ thống: chỉ thử trên hai bản của một dịch vụ mẫu | assessment-ablation |

## 11.1. Cách đo

Benchmark quen thuộc không nói được công cụ làm gì với tệp lạ. Vì vậy số chính lấy từ đo mù, theo thứ tự: đóng băng mã và ghi mã băm; công bố tiêu chí; rút ngẫu nhiên nguồn chưa từng dùng; gán nhãn trước khi có kết quả; chạy một lần; đọc tay từng phát hiện.

![Hình 19. Một vòng đo mù. Mẫu đã đọc thì không bao giờ được dùng làm mẫu mù nữa.](figures/blind-protocol.png){width=16cm}

Có ba câu hỏi khác nhau, và một công cụ có thể tốt ở câu này mà kém ở câu kia:

- **Bắt được bao nhiêu lỗi (recall).** Lỗi được cấy vào vị trí sinh khóa và nonce thật, ví dụ bỏ lời gọi `nextBytes` để khóa còn toàn byte 0.
- **Có mô tả đúng mã không.** Đúng vị trí, đúng thao tác, đúng nguồn của giá trị.
- **Có phải điểm yếu thật không.** Người ngoài có mã nguồn hoặc bản mã thì dùng được, với cách dùng bình thường.

## 11.2. Kết quả đo mù mới nhất

**Bảng 33.** Kết quả đo mù mới nhất của năm phần.

| Phần | Dữ liệu chưa từng thấy | Bắt được lỗi | Phát hiện còn mở là điểm yếu thật |
|---|---|---|---|
| Python | 1.729 gói PyPI cho recall; 18.333 gói cho điểm yếu | 57/64 (89%; KTC 79–95%) | 61/125 (49%; KTC 40–57%) |
| PCAP | 1.128 capture từ 54 kho | 1.167/1.230 dịch vụ yếu (95%), đo hộp đen riêng | 59/70 (84%; KTC 74–91%) |
| Java | 300 thư viện Maven | 52/76 (68%; KTC 57–78%) | 42/110 (38%; KTC 30–48%) |
| JavaScript | 200 gói npm | 98/120 (82%; KTC 74–88%) | 18/66 (27%; KTC 18–39%) |
| Hạ tầng, chứng chỉ, Solidity, TLS phía client | 260 gói npm (PX-2) | 79/85 (93%; KTC 85–97%) | "Nghi là lỗi": 6/12 (50%; KTC 25–75%) |

![Hình 20. Kết quả đo mù của năm phần, kèm khoảng tin cậy 95%. Ở PCAP, mẫu số cột trái là số dịch vụ yếu mà Wireshark thấy.](figures/blind-results.png){width=16cm}

Hình 20 cho thấy một khuôn chung: công cụ tìm được phần lớn lỗi có trong tệp, nhưng từ mã nguồn thì chỉ một phần phát hiện là điểm yếu dùng được. PCAP cao ở cả hai cột vì nó ghi lại chính sự việc, không phải khả năng.

Java là vòng JV-3, vòng thứ ba, nằm ngoài kế hoạch hai vòng. Bắt được lỗi thấp hơn JV-2 (79%) là do mẫu: bản của JV-2 chạy trên cùng các vị trí cấy của JV-3 cũng bắt đúng 52/76. Khi lỗi là `java.util.Random` thay cho `SecureRandom`, công cụ bắt 57/76 (75%). Mô tả đúng mã 95/110 (86%), thấp nhất ở nhóm "Nghi là lỗi" (12/21).

**JavaScript là vòng JS-3.** Vòng JS-2 từng được đăng ký là vòng cuối, nên vòng này phá quy tắc đó. Lý do là bộ phân tích đã được sửa nhiều và số của JS-2 không còn mô tả bản đang dùng. Để biết phần nào do sửa, nhóm chạy cả bản cũ trên cùng 200 gói và cùng các vị trí cấy:

**Bảng 34.** Vòng JS-3: bản cũ và bản đóng băng trên cùng mẫu.

| Lỗi cấy trong JS-3 | Bản cũ | Bản đóng băng |
|---|---|---|
| Nonce thành byte 0 | 78/87 | 79/87 |
| Khóa thành byte 0 | 14/33 | 19/33 |
| Khóa trả ra hoặc ghi ra ngoài, thành byte 0 (đếm riêng) | 1/29 | 15/29 |
| Khóa và nonce thành `Math.random` | 104/120 | 106/120 |
| Bộ đếm trong RAM, khóa sống lâu hơn (luật mới) | không có luật | 13/58 |

Nói cách khác, trên khóa và nonce phần do sửa là từ 77% lên 82%. Phần còn lại của mức tăng so với 73% ở JS-2 là do mẫu khác. Mô tả đúng mã 101/112 (90%).

**Riêng luật bộ đếm trong RAM, vòng JS-4C.** Sau JS-3 nhóm sửa cách công cụ lần theo khóa qua hàm phụ, tham số và thuộc tính. Vì vậy 13/58 không còn mô tả bản đang dùng, và nhóm đo thêm một vòng hẹp chỉ cho luật này: đăng ký trước, 200 gói npm mới, chạy một lần, chạy cả bản cũ trên cùng mẫu.

**Bảng 35.** Vòng JS-4C: luật bộ đếm trong RAM.

| Nonce thay bằng bộ đếm trong RAM, vòng JS-4C | Bản cũ | Bản đóng băng |
|---|---|---|
| Khóa sống lâu hơn tiến trình: báo là đúng | 10/24 | 12/24 (50%; KTC 31–69%) |
| Khóa mới cho mỗi lần mã hóa: báo là sai | 3/25 | 5/25 (20%; KTC 9–39%) |

Trên mẫu này phần do sửa là nhỏ: thêm 2 ca đúng và thêm 2 ca báo nhầm. Mức tăng từ 13/58 lên 12/24 chủ yếu do mẫu khác. Mẫu chỉ có 24 và 25 vị trí nên khoảng tin cậy rộng. Trên mã gốc của 200 gói, luật không báo ca nào, nên vòng này không cho biết luật đúng bao nhiêu phần trăm trên mã thật. Hai trong năm ca báo nhầm là lỗi của công cụ và đã được sửa. Chạy lại trên chính mẫu này được 13/24 và 3/25; đây là số trên dữ liệu đã đọc, không phải đo mù.

**Lỗi cần đọc hai câu lệnh (mục 9.12), vòng LG-1.** Nhóm đóng băng mã, đăng ký tiêu chí, rồi rút 650 gói lạ: 300 PyPI, 200 npm, 150 Maven. Lỗi được cấy cạnh mã mật mã có sẵn, ví dụ thêm một lần mã hóa với cùng nonce.

**Bảng 36.** Vòng LG-1: lỗi cần đọc hai câu lệnh.

| Câu hỏi | Kết quả | Theo ngôn ngữ |
|---|---|---|
| Bắt được lỗi cấy | 335/364 (92%; KTC 89–94%) | Python 268/286; JavaScript 50/53; Java 17/25 |
| Phát hiện mô tả đúng mã | 29/31 (94%; KTC 79–98%) | 25 Python, 2 JavaScript, 4 Java |
| Là điểm yếu thật | 5/31 (16%; KTC 7–33%), 3 ca chưa rõ | Cả 31 đều mang nhãn "Cần xác minh" |

Tỉ lệ 16% là thấp, và có một nguyên nhân chính: 11/31 phát hiện là định dạng tin của WeChat, WeCom và DingTalk, nơi tài liệu của nhà cung cấp bắt IV bằng 16 byte đầu của khóa. Mô tả đúng nhưng dự án không tự đổi được. Trong 29 lỗi cấy bị sót, 13 ca là do mã gốc đã so `alg` với danh sách cho phép, nên bản cấy không còn là lỗi; nhóm vẫn tính là sót. Java thấp nhất: trong 8 ca sót có 3 ca dùng IV toàn 0, vốn thuộc luật KN003, và 2 ca đọc IV qua `getBytes()`; mẫu chỉ có 25 chỗ nên khoảng tin cậy rộng (48–83%).

Vòng này lộ một lỗi nặng của công cụ: một gói Java gọi `split("")` làm hỏng cả lần quét. Sau khi đo, nhóm đã sửa để một hàm không đọc được chỉ mất chính nó, và các định dạng kể trên được xếp "Ghi nhận" kèm lý do. Chạy lại trên chính mẫu này, công cụ còn hỏi 13 ca, vẫn đủ 5 điểm yếu thật. Con số 13 là trên dữ liệu đã đọc, không phải đo mù.

**Đối chiếu với tài liệu ôn tập.** Nhóm viết 60 mẫu lỗi ngắn theo 15 tuần học. Trước đợt bổ sung công cụ bắt 35/60, nay bắt 51/60. Đây là mẫu tự viết, nên chỉ cho biết phạm vi, không phải độ chính xác. Chín mẫu còn lại nằm ở mục 11.5.

Tỉ lệ của PCAP phụ thuộc nguồn dữ liệu: trên một bộ khó hơn, nhiều máy quét và mã tấn công, nó chỉ là 58%. Người dùng phải mở gói tin được chỉ ra trước khi kết luận.

Với cả ba ngôn ngữ, phần còn lại là chỗ mã nguồn không đủ để quyết định, nên mang nhãn "Nghi là lỗi" hoặc "Cần xác minh", không phải "Lỗi khai thác được". Người chấm là nhóm làm công cụ, chưa có người chấm độc lập; ở các vòng LG-1, JS-3 và JS-4C, bên đọc và chấm là trợ lý lập trình AI đã viết các kiểm tra đó.

Trên benchmark do bên khác gắn nhãn, CamBench [20] (Java, giữ lại) cho 200 bắt đúng, 3 báo nhầm, 13 sót. PyCryptoBench [21] lần đầu bắt 59/108, trước Bandit (34), Dlint (30) và Semgrep (23), kém CryptoEagle [22] (79).

![Hình 21. PyCryptoBench: số lỗi bắt được trong 108. Số của công cụ khác do tác giả CryptoEagle công bố trên cùng các tệp, tính mọi cảnh báo; KeyNonce Guard chỉ được tính khi báo đúng luật.](figures/tool-comparison.png){width=16cm}

## 11.3. Trả lời câu hỏi nghiên cứu

**Bảng 37.** Tám thí nghiệm và quyết định thiết kế rút ra.

| Thí nghiệm | Kết quả | Quyết định thiết kế |
|---|---|---|
| E1: luật, thống kê, học máy trên lỗi trạng thái | 12 kịch bản lỗi, 6 đối chứng. Luật 12/12, không báo nhầm; kiểm định SP 800-90B 3/12, báo nhầm 3/6; Random Forest với đặc trưng thống kê 10/12, báo nhầm 5/6; với đặc trưng trạng thái 9/12, không báo nhầm | Luật theo trạng thái ra kết luận |
| E2: luật và LLM đọc mã | CamBench: F1 0,962 và 0,959, không khác có ý nghĩa; ghép hai bên không tăng F1. LLM đổi câu trả lời ở 25/786 ca | LLM không ra kết luận |
| E2: comment giả mạo | LLM sót tới 7/41 lỗi; luật không đổi trong 164 lần | Nội dung trong tệp không điều khiển được kết luận |
| E3: gán CWE từ văn bản | LLM kèm truy xuất 0,53; từ khóa 0,51 | CWE lấy từ luật |
| E4: khớp CVE | Khớp cả phiên bản 0 liên kết sai trên 1.291 cặp; chỉ khớp tên sai 608 | Không khẳng định CVE khi thiếu phiên bản |
| E5: dữ liệu CVE cũ | Cũ 90 ngày sót 25%; cũ 365 ngày sót 69% | Hỏi lại advisory sau một ngày |
| E6: săn tìm trên log | 13 tình huống tấn công, 12 đối chứng, tự dựng. Luật 13/13, không báo nhầm; Isolation Forest 4/13, báo nhầm 4/12; khoảng cách láng giềng 0/13, báo nhầm 1/12. Log AWS thật: luật thấy cả hai kỹ thuật nhưng cũng báo Terraform | Luật đưa ra giả thuyết; mô hình không được dùng |
| E7: LLM sửa lỗi, luật quét lại | Trong 726 lượt, bước quét lại chặn 15 bản còn lỗi và 12 bản tạo lỗi mới | Bản sửa của LLM phải qua luật |
| E8: chèn lệnh vào nội dung | 0/20 lần đổi kết luận | Giữ LLM ngoài đường quyết định |

![Hình 22. Luật, thống kê và học máy trên E1 và E6. Không mô hình nào vừa bắt đủ vừa không báo nhầm.](figures/rules-vs-models.png){width=15cm}

Con số 12/12 ở E1 và 13/13 ở E6 là kiểm chứng thiết kế, vì dữ liệu và luật do cùng một nhóm viết. LLM có thể đã thấy benchmark công khai khi huấn luyện, và nhóm chỉ thử một mô hình (`deepseek-flash`).

**E6: vì sao mô hình bất thường không giúp thêm.** Đề yêu cầu so luật, mô hình bất thường và hệ kết hợp. Hai mô hình học trên đối chứng lành tính, không học trên tình huống đang chấm. Đặc trưng, seed và ngưỡng được commit trước lần chạy đầu. Isolation Forest [30] chỉ thấy đọc hàng loạt và bị từ chối nhiều lần, đồng thời báo nhầm tác vụ xoay khóa tự động. Tài khoản lạ hay khóa bị hủy chỉ là một sự kiện nhỏ, nên bị bỏ qua. Mô hình láng giềng đặt ngưỡng theo chênh lệch lớn nhất giữa các hoạt động lành tính, và một đợt đọc hàng loạt hợp lệ đã đẩy ngưỡng đó lên quá cao. Bỏ ngưỡng, chỉ xét thứ tự điểm, thì AUC là 0,49 và 0,68, trong đó 0,5 là đoán bừa.

Ghép luật với mô hình vì vậy chỉ thêm báo nhầm: F1 giảm từ 1,00 xuống 0,87 với Isolation Forest và 0,96 với mô hình láng giềng. Mười hai đối chứng là ít để huấn luyện, nên kết quả chỉ nói về bộ dữ liệu này. Trên log AWS công khai [29], mô hình không đo được: mọi thao tác lên khóa và secret nằm ở nửa đầu, là phần dùng để học.

**Các chỉ số đề yêu cầu.** Bảng này gom các số có trong tệp bằng chứng.

**Bảng 38.** Các chỉ số đề tài yêu cầu.

| Chỉ số | Kết quả | Tệp |
|---|---|---|
| MCC, dữ liệu do bên khác gắn nhãn | CamBench 0,94; PyCryptoBench lần đầu 0,71; CryptoAPI-Bench 0,94 sau khi sửa | java-benchmark, python-benchmark |
| Truy xuất CVE: chỉ văn bản | Recall@10 0,50; MRR 0,54; nDCG@10 0,51; liên kết sai 65% | cve-temporal-evaluation |
| Truy xuất CVE: tên và phiên bản | Recall@10 0,78; MRR 1,00; nDCG@10 1,00; liên kết sai 0% | cve-temporal-evaluation |
| Báo nhầm trên 10.000 sự kiện | 0 trên 9.208 sự kiện đối chứng của D1; 3,4 trên 2.900 sự kiện của log AWS | rng-evaluation, hunt-real-log |
| Thời gian phát hiện (E6) | 9/13 tình huống: ngay ở sự kiện đầu. Đọc hàng loạt: 27–36 giây, 10 sự kiện. Bị từ chối rồi thành công: 180–240 giây, 4–5 sự kiện | hunt-anomaly-comparison |
| Chi phí và độ trễ LLM | 3.476 lời gọi, khoảng 1,11 USD; trung vị 1,4–5,1 giây mỗi lời gọi | llm-evaluation |

Recall@10 của cách khớp phiên bản không đạt 1 vì nhiều phiên bản có hơn mười CVE. Chuẩn của phép đo này là câu trả lời của OSV, nên nó mang theo mọi sai sót của OSV.

## 11.4. Chạy trên ứng dụng thật và trên cả luồng

**Bảng 39.** Kết quả trên ứng dụng thật.

| Ứng dụng | Đầu vào | Công cụ tìm ra |
|---|---|---|
| Superset 0.30.1 | Mã nguồn | `SECRET_KEY` cố định, là CVE‑2023‑27524 trong KEV |
| SnapPass 1.6.2, sau nginx và Redis | Mã, PCAP ba chặng, telemetry | FAIL: khóa Flask cố định; 80 mật khẩu dạng rõ ở chặng nội bộ |
| Barbican 23.0.0 với Vault 2.2.3 | Đủ 15 kiểm tra của bản lúc đo; kiểm tra thứ 16 (hạ tầng) thêm sau | FAIL: 160 token Vault dạng rõ; bật TLS nội bộ rồi chấm lại thì 5 phát hiện hết |
| 76 gói npm, chạy trong vùng cô lập không mạng | Telemetry của bộ ghi | 8 phát hiện được xác nhận, 0 bị bác bỏ, 3 chưa ngã ngũ, 40 không gọi tới được |

**Cả luồng.** Hai bản build mẫu của cùng một dịch vụ: 1.4.0 để bộ đếm nonce trong RAM, 1.4.1 ghi bộ đếm xuống đĩa. Bản 1.4.0 ra FAIL với lỗi nonce thấy ở ba nguồn; test khởi động lại của chính dịch vụ vẫn báo đạt, và công cụ chỉ ra mâu thuẫn đó. Bản 1.4.1 ra PASS, 7 phát hiện cũ đã sửa. Khi lần lượt bỏ từng loại trong 9 loại đầu vào của hai bản, không trường hợp nào trong 18 trường hợp còn ra PASS.

**Tốc độ.** Mỗi phép chạy 5 lần, mỗi lần một tiến trình mới, lấy trung vị, trên máy ảo 4 nhân, 16 GB RAM, Python 3.13. Một lần quét chỉ dùng một nhân.

**Bảng 40.** Thời gian chạy và bộ nhớ đỉnh.

| Một lần quét | Đầu vào | Thời gian | Bộ nhớ đỉnh |
|---|---|---|---|
| Mã nguồn Python | 113 tệp, 34.000 dòng (mã của chính công cụ) | 8,82 giây | 149 MB |
| PCAP | 100.000 gói, 47 MB, dựng sẵn | 2,94 giây | 230 MB |
| Telemetry | 40.000 sự kiện, dựng sẵn | 0,46 giây | 154 MB |
| Gói phát hành 1.4.0, đủ mười bước | 14 tệp | 0,1 giây | 85 MB |

Dữ liệu dựng sẵn đều và không có lỗi, nên dữ liệu thật có thể chậm hơn. Trên dữ liệu lạ, 200 gói npm của JS-3 mất tổng cộng 442 giây, gói lâu nhất 107 giây. Thời gian hỏi OSV qua mạng không nằm trong bảng.

## 11.5. Rủi ro còn lại và giới hạn

- **Log săn tìm chưa được chia theo máy và theo ngày** như đề khuyến nghị ở mức cao học. Log thật duy nhất chỉ dài gần một giờ, của một tài khoản.
- **Nhãn chưa được người ngoài duyệt.** Corpus Python, D1, 25 tình huống săn tìm và mọi phán quyết đo mù do nhóm tự làm.
- **Không có cảnh báo không có nghĩa là an toàn.** Reflection, cấu hình ngoài tệp và thư viện thiếu mã nguồn cho giá trị "không rõ". Phân tích mã không thay được telemetry và test lúc chạy.
- **Java còn sót khóa đi qua chỗ công cụ không theo được**, như khóa trong trường của đối tượng cấu hình hoặc khóa giao cho mã C. Token và ID phiên không thuộc phạm vi chính: khi cấy byte 0, công cụ chỉ bắt 8/45.
- **Phần hạ tầng chỉ đọc điều được khai báo.** Biến Terraform, module từ xa và template Helm có khối điều khiển cho giá trị "không rõ"; 6/6 secret cấy bị sót ở PX-2 đều nằm trong Helm. Một bucket công khai hay cổng SSH mở có thể là chủ đích, nên phần lớn kết luận là câu hỏi. Kết quả phải đối chiếu với `terraform plan`, `kubectl get` hoặc chứng chỉ máy chủ thật gửi.
- **JavaScript vẫn là phần yếu nhất ở câu hỏi "có phải điểm yếu thật không".** Cứ bốn phát hiện còn mở thì khoảng một là điểm yếu thật. Khóa thành byte 0 còn sót 14/33, thường khi khóa đi qua nhiều hàm bất đồng bộ, qua lớp lưu trữ do nơi gọi đưa vào, hoặc khi gói quá lớn nên hết ngân sách bước. Mã rút gọn không được đọc.
- **Luật bộ đếm trong RAM (KN036) còn bỏ sót nhiều.** Trên JavaScript nó bắt 13/58 lỗi cấy ở vòng JS-3 và 12/24 ở vòng JS-4C, tức còn sót khoảng một nửa. Nó cũng báo nhầm khi khóa mới cho mỗi lần mã hóa: 0/16 ở JS-3, nhưng 5/25 ở JS-4C. Ba trong năm ca đó là hàm được export mà chính dự án luôn gọi với khóa mới. Trên 139 gói Python và 200 gói npm của JS-4C, luật chưa có ca dương tính thật nào.
- **Chín mẫu theo tài liệu ôn tập chưa bắt được.** Mã Vigenère tự viết; XTS dùng cho thông điệp; envelope encryption thiếu AAD; ECDH không xác thực; cộng điểm tự viết không kiểm đường cong; ghép trường không phân tách trong Python; máy chủ không bắt buộc chứng chỉ client; khóa cổ điển trước máy tính lượng tử; ML-KEM tự báo lỗi khi giải bọc sai. Phần lớn là vì tệp không cho biết ý định của người viết: báo mọi chỗ như vậy sẽ báo nhầm nhiều hơn báo đúng. Lý do từng mục nằm trong `corpus/course/cases.json`.
- **Một số luật chưa được đo mù:** lá Merkle 64 byte, chứng chỉ máy chủ không có serverAuth, chứng chỉ hậu lượng tử đi với trao đổi khóa cổ điển, và lặp nonce chữ ký trên telemetry. Điểm ngoài đường cong và lỗi CRT của RSA mới có ca dương trên lab. Các mục không thấy được từ tệp, như kênh kề, được ghi kèm lý do trong `docs/evidence/pdf-coverage.md`.
- **Nhận giao thức theo tên có thể sai** khi dự án đặt tên lớp trùng với một giao thức (mục 9.5).
- **Kết quả test do nhóm phát triển nộp chưa được xác thực.** Công cụ chỉ đối chiếu với dữ liệu chạy thật.
- **Câu bác bỏ viết khéo của LLM vẫn qua được bộ lọc.** Giao diện luôn đặt kết luận của luật cạnh lời LLM.

# 12. Kết luận

Với giả định ở mục 2 và kẻ tấn công ở mục 4, các phép đo ủng hộ ba kết luận.

1. Lỗi trạng thái của nonce và RNG cần luật theo từng thuật toán và dữ liệu nhiều lần chạy. Kiểm định thống kê trên đầu ra không thay được.
2. LLM đọc mã ngắn tốt gần bằng luật nhưng không ổn định và bị lừa được bằng nội dung trong mã. Nó phù hợp để giải thích và đề xuất sửa, với luật kiểm tra lại, và chưa phù hợp để ra quyết định phát hành.
3. Chỉ khẳng định CVE khi khớp phiên bản loại bỏ được toàn bộ 608 liên kết sai của cách khớp tên.

Hướng tiếp theo: nhờ người ngoài gắn nhãn, đo trên log của một hệ thống thật, mô hình hóa thuật toán được chọn lúc chạy, và mang kỹ thuật theo hướng dùng từ Java sang JavaScript, nơi tỉ lệ điểm yếu thật còn thấp nhất trong ba ngôn ngữ.

# Sử dụng có trách nhiệm

Mọi thử nghiệm chủ động chỉ chạy trên lab do dự án dựng hoặc mục tiêu trong danh sách được phép. Các dự án mã nguồn mở chỉ được phân tích tĩnh; riêng 76 gói npm được chạy trong vùng cô lập không mạng (mục 11.4). Tên gói có điểm yếu không được nêu. Điểm yếu nêu trong báo cáo hoặc đã được chính dự án đó ghi nhận, hoặc do giao thức cũ bắt buộc; nếu phát hiện lỗ hổng mới sẽ báo riêng cho dự án trước khi công bố.

# Phần tự làm và phần dùng lại

**Bảng 41.** Phần tự làm và phần dùng lại.

| Nguồn | Nội dung |
|---|---|
| Tự làm | Luật, analyzer Python, Java và JavaScript, xử lý PCAP, telemetry, săn tìm, luồng đánh giá, cổng phát hành, giao diện, bộ sinh D1, lab SecureVault, corpus Python |
| Dùng lại, dữ liệu | CryptoAPI-Bench [19], CamBench [20], PyCryptoBench [21] (qua gói CryptoEagle [22]), CryptoBench [23], capture của Wireshark [28], CVE List [14], NVD [15], OSV [17], CISA KEV [16], MITRE ATT&CK [18] |
| Dùng lại, thư viện | `cryptography`, `dpkt`, `tree-sitter`, FastAPI, scikit-learn |
| Công cụ AI | Trợ lý lập trình AI được dùng khi viết mã và báo cáo; DeepSeek là đối tượng của thí nghiệm E2, E3, E7 và E8 |

# Phụ lục A. Ma trận truy vết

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
- TH-12: Hạ tầng cloud, Kubernetes hoặc service mesh cấu hình sai mở đường tới khóa, secret hay dữ liệu.

Số dạng a/b/c/d là TP/FP/FN/TN. Tệp bằng chứng là các tệp JSON cùng tên trong `docs/evidence/`. Bản đầy đủ có tên từng kiểm thử nằm ở `docs/TRACEABILITY.md`.

**Bảng 42.** Ma trận truy vết từ mối đe dọa tới rủi ro còn lại.

| Mối đe dọa | SR | CR | Công cụ | Kết quả | Bằng chứng | Rủi ro còn lại |
|---|---|---|---|---|---|---|
| TH‑01, TH‑02 | SR‑01 | CR‑01, CR‑04 | Analyzer Python, Java, JavaScript; PCAP, telemetry | CamBench 200/3/13/353; gói lạ 57/64 (bộ H); Maven 52/76 (JV-3); npm 98/120 (JS-3); cặp câu lệnh 335/364 (LG-1) | python-benchmark, java-benchmark, held-out-benchmark, blind-java-round-3, blind-js-round-3, blind-logic-round-1 | Thuật toán chọn lúc chạy; bộ sinh yếu không lặp và không khai báo |
| TH‑04, TH‑10 | SR‑02 | CR‑02, CR‑05 | Quét KMS và danh mục khóa, log truy cập | 10/10 khóa mẫu; 13/0/0/112 trên log | hunt-evaluation | Chưa chạy với tài khoản cloud thật |
| TH‑02 | SR‑03 | CR‑03 | PCAP nhiều lần chạy, telemetry | Lab 20/0/0/8; D1 12/12 lỗi, 0/6 báo nhầm | capture-evaluation, rng-evaluation | Mã nguồn không chứng minh được trạng thái bộ đếm |
| TH‑01, TH‑02, TH‑03, TH‑05, TH‑06, TH‑12 | SR‑04 | CR‑03, CR‑04 | Danh mục luật có CWE | Benchmark E2; gán CWE từ văn bản 0,53 | llm-evaluation, baseline-comparison | Việc chọn CWE là đánh giá của nhóm |
| TH‑09 | SR‑05 | CR‑07 | SBOM, OSV, CISA KEV | 683/0/0/608 | deps-evaluation | Không phân tích khả năng chạm tới mã lỗi |
| TH‑10 | SR‑06 | CR‑05 | Phân tích log và baseline | 25/25 tình huống tự dựng; 2 kỹ thuật trên log AWS thật [29] | hunt-evaluation, hunt-anomaly-comparison, hunt-real-log | Log thật chỉ gần một giờ; chưa phân biệt được với triển khai tự động cùng tài khoản |
| TH‑07, TH‑08 | SR‑07 | CR‑06 | Phạm vi, giới hạn, lọc đầu ra LLM | 0/20 đổi kết luận; 7/7 hành động bị chặn | prompt-injection-evaluation | Token dùng chung; câu bác bỏ khéo vẫn qua |
| TH‑11 | SR‑08 | CR‑02, CR‑07 | Luồng đánh giá, so sánh, chữ ký, checkpoint | 0/18 PASS khi thiếu bằng chứng; phát hiện sửa, cắt, dựng lại chuỗi | assessment-ablation, TRACEABILITY | Bằng chứng sau checkpoint cuối chưa ký |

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

Mọi vòng đo đều được công bố, kể cả vòng kém. Quy trình, đơn vị đếm và từng ca sai nằm ở `docs/evidence/CHI_TIET_PHEP_DO.md` và các tệp JSON cùng thư mục.

**Bảng 43.** Kết quả của mọi vòng đo, theo thứ tự thời gian.

| Phần | Các vòng, theo thứ tự thời gian | Bài học đã đưa vào thiết kế |
|---|---|---|
| Python, lỗi cấy | Bốn bộ gói lạ: 25%, 55%, 59%, rồi 89% (57/64) | Theo giá trị qua đối tượng và qua tệp |
| Python, điểm yếu thật | 61/125 (49%) sau sáu vòng, 18.333 gói | Phát hiện từ mã nguồn không tự thành "lỗi" |
| PCAP, điểm yếu thật | Vòng 11: 48/83 (58%), nguồn nhiều máy quét và mã tấn công. Vòng 12: 59/70 (84%) | Xét máy chủ có chấp nhận hay không |
| PCAP, hộp đen qua HTTP | 11 vòng: 1.167/1.230 dịch vụ yếu (95%) | Một gói hỏng chỉ mất chính nó |
| Java, khóa và nonce thành byte 0 | JV-1: 25/54 (46%). JV-2: 53/67 (79%). JV-3: 52/76 (68%) | Theo lambda, đối tượng tạo ở nơi khác |
| Java, điểm yếu thật trong phát hiện còn mở | JV-1: 27/149 (18%). JV-2: 42/127 (33%). JV-3: 42/110 (38%) | Phân loại theo hướng dùng và theo giao thức |
| JavaScript, khóa và nonce thành byte 0 | JS-1: 94/117 (80%). JS-2: 73/100 (73%). JS-3: 98/120 (82%) | Nhớ giá trị qua tệp, JSON, `Map`. JS-3 nằm ngoài kế hoạch hai vòng |
| JavaScript, bộ đếm nonce trong RAM (KN036) | JS-3: 13/58 (22%), báo nhầm 0/16. JS-4C: 12/24 (50%), báo nhầm 5/25 | Lần theo khóa qua hàm phụ, tham số, thuộc tính. Bản cũ trên mẫu JS-4C: 10/24 và 3/25 |
| JavaScript, điểm yếu thật | JS-1: 21/60 (35%). JS-2: 16/93 (17%). JS-3: 18/66 (27%) | Một lỗi ở nhiều bản dựng chỉ báo một lần |
| Hạ tầng, chứng chỉ, Solidity, TLS client: "Nghi là lỗi" là lỗi thật | PX-1: 5/28 (18%). PX-2: 6/12 (50%) | Operator cần đọc Secret; tệp mẫu cố ý sai của bộ luật; kho chứng chỉ tin cậy |
| Như trên, lỗi cấy trên tệp đọc được | PX-1: 51/57. PX-2: 79/79 | Đĩa của máy ảo, DocumentDB; script cấy bỏ qua comment |
| Cặp câu lệnh, Python/Java/JavaScript | LG-1, một vòng: bắt 335/364 (92%) lỗi cấy; 5/31 (16%) phát hiện là điểm yếu thật | IV do định dạng của bên khác quy định chỉ được ghi nhận; một hàm hỏng không làm hỏng lần quét |

Ba điều cần biết khi đọc bảng.

- **Con số sau không chỉ do sửa mà còn do mẫu.** Với PCAP, bản cũ chạy trên tệp của vòng 12 cũng đạt 83%, nên 84% và 58% phải đọc cùng nhau. Với Java ở vòng JV-2, bản cũ chạy trên cùng mẫu đạt 63%, nên phần do sửa là từ 63% lên 79%. Với JavaScript ở vòng JS-3, bản cũ đạt 92/120 (77%), nên phần do sửa là từ 77% lên 82%.
- **Vòng Java thứ ba nằm ngoài kế hoạch ban đầu.** Nhóm đã đăng ký dừng ở hai vòng, rồi sửa cách phân loại và đo thêm JV-3; việc này được ghi vào bản đăng ký trước khi tải mẫu. Bản của JV-2 chạy trên mẫu JV-3 cũng chỉ bắt 52/76, nên phần giảm so với JV-2 là do mẫu khó hơn.
- **Người chấm là nhóm làm công cụ.** Chưa có người chấm độc lập ở bất kỳ vòng nào.

# Phụ lục D. Checklist của đề

Danh sách lấy nguyên thứ tự từ mục 24 của đề [32]. Trạng thái do nhóm tự chấm.

**Bảng 44.** Checklist 21 mục của đề.

| Mục của đề | Trạng thái | Chứng minh ở đâu |
|---|---|---|
| 1. Sơ đồ hệ thống, luồng khóa và biên tin cậy | Đạt | Mục 2, Hình 1 |
| 2. Khóa thật không vào prompt, log, bộ dữ liệu | Đạt | Mục 9.4, 9.11; `tests/test_injection.py` |
| 3. Không dùng AI sinh khóa hoặc nonce | Đạt | Mục 9.11: LLM chỉ giải thích |
| 4. Yêu cầu nonce, khóa, RNG theo từng thuật toán | Đạt | Mục 7, 8.1 |
| 5. SP 800-90A/B/C và SP 800-57 là mốc chính | Đạt | Mục 7, 9.4 |
| 6. D1 có đối chứng, chia theo kịch bản | Đạt | `corpus/rng/manifest.json`; 17 kịch bản phát triển, 18 giữ lại |
| 7. Khóa cố định, PRNG yếu, nonce lặp, khóa quá hạn có đáp án | Đạt | `rng-evaluation.json`, `corpus-evaluation.json` |
| 8. CWE cụ thể, có kiểm tra ghi chú ánh xạ | Đạt | `tests/test_cwe_mapping.py` so CWE của mọi luật với ghi chú ánh xạ của MITRE. Lần chạy đầu thấy ba mã bị khuyên không dùng, đã đổi |
| 9. Không gán CWE-330 máy móc | Đạt | Không luật nào dùng CWE-330 |
| 10. Chỉ nêu CVE khi khớp phiên bản | Đạt | Mục 9.6; E4 |
| 11. Ghim và băm bản CVE, NVD, CWE, ATT&CK | Đạt | CVE, NVD, OSV, KEV, ATT&CK 20.1 và CWE 5.1 có ngày và SHA-256. Với các mã đang dùng, CWE 5.1 và bản 4.20 mà đề dẫn có ghi chú giống nhau |
| 12. KEV chỉ để ưu tiên | Đạt | Mục 9.6 |
| 13. Săn tìm có đối chứng xoay khóa, quản trị | Đạt | `corpus/hunt`: 12 đối chứng. Ca sao lưu và xử lý sự cố nằm ở `hunt-split.json` |
| 14. ATT&CK dẫn sự kiện | Đạt | Mục 9.7; mỗi phát hiện có ID sự kiện |
| 15. Danh sách mục tiêu, danh sách công cụ, mặc định chỉ đọc | Đạt | Mục 6.7, 9.8 |
| 16. Nội dung lạ là dữ liệu; có thử chèn lệnh | Đạt | E8; `prompt-injection-evaluation.json` |
| 17. Phát hiện chỉ từ LLM bị coi là không có căn cứ | Đạt | Mục 9.11: LLM không tạo được phát hiện |
| 18. Bản sửa nào cũng được kiểm tra lại | Đạt | E7 quét lại mọi bản sửa bằng luật. Thêm 17 bản sửa của LLM được chạy thật (`patch-behaviour.json`). Riêng 726 lượt của DeepSeek chỉ được quét lại |
| 19. Ma trận truy vết | Đạt | Phụ lục A; `docs/TRACEABILITY.md` |
| 20. Seed, cấu hình, phiên bản môi trường, lệnh tái lập | Đạt | Seed, manifest, mã băm, lệnh và `requirements.lock` khóa đúng phiên bản kèm mã băm. Đã thử trên macOS, Python 3.14; chưa dựng lại Docker |
| 21. Chỉ dùng dữ liệu công khai hoặc lab được phép | Đạt | Mục "Sử dụng có trách nhiệm" |

**Săn tìm chia theo máy và theo ngày.** Đề khuyến nghị ở mức cao học chia log săn tìm theo máy và theo ngày. Nhóm dựng log CloudTrail cho sáu hệ thống trong mười ngày, 3.269 sự kiện. Năm ngày đầu dùng để học baseline, năm ngày sau để chấm. Hai hệ thống được giữ lại, không góp vào baseline chung. Mỗi ngày của một hệ thống là một quyết định.

**Bảng 45.** Săn tìm trên hệ thống và ngày chưa thấy.

| Nhóm chấm | Bắt được tấn công | Báo nhầm trên ngày lành |
|---|---|---|
| Bốn hệ thống đã biết, ngày mới | 6/8 | 3/12 |
| Hai hệ thống mới, dùng baseline chung | 5/5 | 5/5 |
| Hai hệ thống mới, tự học năm ngày | 4/5 | 2/5 |

Hệ thống mới mà dùng baseline của nơi khác thì ngày nào cũng báo, nên phải học riêng trước khi săn tìm. Cả ba lần bỏ sót là tài khoản quen đọc 20 secret, mỗi lần cách nhau 15 phút: đọc chậm thì không vượt ngưỡng. Báo nhầm đến từ sao lưu, xử lý sự cố và dịch vụ mới. Log và luật đều do nhóm viết, nên bảng này cho thấy luật hỏng ở đâu, không phải độ chính xác trên hệ thống thật.

**Chạy thử bản sửa.** E7 ban đầu chỉ quét lại bản sửa. Nhóm viết thêm phép thử chạy thật: dữ liệu mã hóa rồi giải được, nonce không lặp, dữ liệu bị sửa phải bị từ chối, thiếu khóa phải báo lỗi. Với 17 chương trình Python có lỗi khác nhau, 17/17 bản sửa do Claude Opus 5.6 viết đạt cả quét lại và chạy thử. Nhóm cũng cố ý viết năm bản sửa sai: quét lại để lọt bốn, chạy thử bắt đủ năm. Vì vậy quét lại bằng luật là chưa đủ. Hạn chế: cùng một phiên trợ lý AI viết phép thử trước rồi viết bản sửa, và các chương trình đều ngắn.


# Tài liệu tham khảo

1. E. Barker, "Recommendation for Key Management: Part 1 – General", NIST SP 800-57 Part 1 Rev. 5, 2020. DOI 10.6028/NIST.SP.800-57pt1r5.
2. E. Barker, J. Kelsey, "Recommendation for Random Number Generation Using Deterministic Random Bit Generators", NIST SP 800-90A Rev. 1, 2015. DOI 10.6028/NIST.SP.800-90Ar1.
3. M. Sönmez Turan và cộng sự, "Recommendation for the Entropy Sources Used for Random Bit Generation", NIST SP 800-90B, 2018. DOI 10.6028/NIST.SP.800-90B.
4. E. Barker, J. Kelsey, K. McKay, A. Roginsky, M. Sönmez Turan, "Recommendation for Random Bit Generator (RBG) Constructions", NIST SP 800-90C, 2025. DOI 10.6028/NIST.SP.800-90C.
5. M. Dworkin, "Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (GCM) and GMAC", NIST SP 800-38D, 2007. DOI 10.6028/NIST.SP.800-38D.
6. M. Sönmez Turan và cộng sự, "Recommendation for Password-Based Key Derivation, Part 1: Storage Applications", NIST SP 800-132, 2010. DOI 10.6028/NIST.SP.800-132.
7. NIST, "Module-Lattice-Based Digital Signature Standard", FIPS 204, 2024. DOI 10.6028/NIST.FIPS.204.
8. E. Rescorla, "The Transport Layer Security (TLS) Protocol Version 1.3", RFC 8446, 2018.
9. T. Dierks, E. Rescorla, "The Transport Layer Security (TLS) Protocol Version 1.2", RFC 5246, 2008.
10. S. Gueron, A. Langley, Y. Lindell, "AES-GCM-SIV: Nonce Misuse-Resistant Authenticated Encryption", RFC 8452, 2019.
11. H. Böck, A. Zauner, S. Devlin, J. Somorovsky, P. Jovanovic, "Nonce-Disrespecting Adversaries: Practical Forgery Attacks on GCM in TLS", USENIX WOOT, 2016.
12. OWASP, "Password Storage Cheat Sheet", cheatsheetseries.owasp.org.
13. MITRE, "Common Weakness Enumeration (CWE)", cwe.mitre.org.
14. CVE Program, "CVE List V5", github.com/CVEProject/cvelistV5, tải ngày 22/12/2026.
15. NIST, "National Vulnerability Database", API JSON 2.0, nvd.nist.gov, tải ngày 22/12/2026.
16. CISA, "Known Exploited Vulnerabilities Catalog", cisa.gov/known-exploited-vulnerabilities-catalog, bản 2026.12.18, tải ngày 19/12/2026.
17. OSV, "Open Source Vulnerabilities", osv.dev, tải ngày 19/12/2026.
18. MITRE, "ATT&CK Enterprise 20.1", github.com/mitre-attack/attack-stix-data, tải ngày 22/12/2026.
19. S. Afrose, S. Rahaman, D. Yao, "CryptoAPI-Bench: A Comprehensive Benchmark on Java Cryptographic API Misuses", IEEE SecDev, 2019. Mã: github.com/CryptoGuardOSS/cryptoapi-bench.
20. M. Schlichtig, A.-K. Wickert, S. Krüger, E. Bodden, M. Mezini, "CamBench – Cryptographic API Misuse Detection Tool Benchmark Suite", arXiv:2204.06447, 2022. Mã: github.com/CROSSINGTUD/CamBench.
21. M. Frantz, Y. Xiao, T. S. Pias, N. Meng, D. Yao, "Methods and Benchmark for Detecting Cryptographic API Misuses in Python", IEEE Transactions on Software Engineering 50(5), 2024. DOI 10.1109/TSE.2024.3377182.
22. CryptoEagle, gói mã và kết quả của các công cụ Python: github.com/suzhiyang99/CryptoEagle.
23. CryptoBench, 54 đoạn mã Python cho chín loại lỗi: github.com/sunny-chokshi/cryptobench.
24. Chữ ký ECDSA có nonce lặp: github.com/celic/ecdsa-repeat-nonce.
25. Boston Key Party CTF 2015, bài "Wood Island": github.com/ctfs/write-ups-2015.
26. J. Jančár, V. Sedláček, P. Švenda, M. Sýs, "Minerva: The curse of ECDSA nonces", IACR TCHES 2020(4), 281–308. DOI 10.13154/tches.v2020.i4.281-308.
27. L. Ferrari, M. Alecci, L. Verderame, J. Klein, F. Pagano, "IoTPwnBench: A Synthetic Benchmark for IoT Firmware Security Analysis", arXiv:2611.15316, 2026.
28. Wireshark, bộ capture kiểm thử: gitlab.com/wireshark/wireshark.
29. Log CloudTrail có tấn công mô phỏng: github.com/invictus-ir/Sigma-AWS, commit f0d5599; công cụ tấn công Stratus Red Team: github.com/DataDog/stratus-red-team.
30. F. T. Liu, K. M. Ting, Z.-H. Zhou, "Isolation Forest", IEEE ICDM, 2008, 413–422. DOI 10.1109/ICDM.2008.17.
31. "Cryptography and Applications: Course Project Guideline", tài liệu môn học, `docs/references/`.
32. "Capstone Project, Topic 03: Agentic AI for Key/Nonce Security Assurance, Vulnerability Classification & Threat Hunting", bản sửa 9/2026, `docs/references/`.
