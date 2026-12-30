---
title: "Tài liệu ôn bảo vệ"
subtitle: "KeyNonce Guard, NT2205. Dùng cho buổi trình bày 15 phút"
---

# Cách dùng tài liệu này

Đọc theo thứ tự: mười lăm số phải nhớ, những câu không được nói, lời nói theo từng trang, rồi mới tới câu hỏi. Mỗi câu hỏi có ba phần:

- **Ngắn**: nói trước, một hoặc hai câu.
- **Sâu hơn**: chỉ nói khi được hỏi tiếp.
- **Ở đâu**: trang slide dự phòng (tr.), mục báo cáo, tệp mã hoặc tệp bằng chứng để mở ra.

Khi không biết, nói: "Phần này em chưa đo" hoặc "Em chưa chắc, em xin mở mã ra xem". Báo cáo đã ghi sẵn giới hạn, nên thừa nhận không mất điểm. Đoán sai mới mất điểm.

# Mười lăm số phải nhớ

| Số | Nghĩa | Khi bị hỏi thêm |
|---|---|---|
| 55 luật, 16 kiểm tra, 5 mâu thuẫn | Kích thước của phần ra kết luận | 12 họ điểm yếu, mỗi luật một CWE |
| 8 bộ phân tích | Mã nguồn, PCAP, telemetry, cấu hình, khóa, phụ thuộc, hạ tầng, log | Lớp phân tích, tr. 22 |
| 207/260 (80%) | Lỗi cấy vào khóa, nonce trong Python, Java, JavaScript lạ mà công cụ bắt được | 57/64, 52/76, 98/120 |
| 49%, 38%, 27% | Phát hiện từ mã Python, Java, JavaScript là điểm yếu thật | 61/125, 42/110, 18/66 |
| 95% | Dịch vụ yếu trong PCAP mà công cụ thấy, so với Wireshark | 1.167/1.230 |
| 84% | Phát hiện PCAP là điểm yếu thật | 59/70; nguồn khó hơn chỉ 58% |
| 92% và 5/31 | Lỗi hai câu lệnh: bắt được, và điểm yếu thật | 335/364 |
| 12/12 so với 3/12 | Luật và kiểm định thống kê trên lỗi trạng thái | Kịch bản do nhóm dựng |
| 13/13 so với 4/13 | Luật và Isolation Forest khi săn tìm | Isolation Forest báo nhầm 4/12 |
| 7/41 so với 0/164 | LLM bị một dòng comment lừa; luật không đổi | Một mô hình duy nhất |
| 59/108 | PyCryptoBench, lần chạy đầu | CryptoEagle 79, Bandit 34, Semgrep 23 |
| 0 so với 608 trên 1.291 | Liên kết CVE sai khi khớp phiên bản, khi khớp tên | Chuẩn so sánh là OSV |
| 0/18 | Số lần ra PASS khi bỏ một loại đầu vào | Hai bản của một dịch vụ mẫu |
| 7 phát hiện | Số phát hiện của bản 1.4.0, hết ở bản 1.4.1 | 4 vấn đề, 2 mâu thuẫn |
| 0,1 giây | Đánh giá gói 1.4.0 | 100.000 gói PCAP: 2,94 giây |

# Những câu không được nói

| Không nói | Vì sao sai | Nói thế này |
|---|---|---|
| "PASS nghĩa là an toàn" | PASS chỉ nói về bộ tệp đã nộp và 16 kiểm tra | "Mọi kiểm tra bắt buộc đều có bằng chứng trên bộ tệp này" |
| "Độ chính xác của công cụ là 95%" | Mỗi phần có hai số khác nhau, trên dữ liệu khác nhau | Nêu số kèm mẫu số: "1.167 trên 1.230 dịch vụ yếu trong PCAP" |
| "Công cụ tìm được 12/12, tức 100%" | Dữ liệu và luật do cùng một nhóm viết | "Số này kiểm chứng thiết kế, không phải độ chính xác ngoài đời" |
| "Công cụ hơn mọi công cụ khác" | CryptoEagle bắt 79/108, hơn bản của nhóm (59) | "Hơn các công cụ phổ thông, kém CryptoEagle" |
| "Kết quả đã được kiểm chứng độc lập" | Người chấm là nhóm; ba vòng mới nhất do trợ lý AI chấm | "Chưa có người chấm độc lập, đây là giới hạn lớn nhất" |
| "LLM vô dụng" | Trên CamBench, F1 của LLM là 0,959, gần bằng luật | "LLM tốt khi giải thích, nhưng bị nội dung trong tệp lừa" |
| "Phát hiện nào cũng là lỗi" | Từ mã nguồn, chưa tới một nửa là điểm yếu thật | "Công cụ ghi là nghi vấn, kèm câu cần trả lời" |
| "Đã phát hiện nonce lặp trong hệ thống thật" | Ca nonce lặp nằm ở dịch vụ mẫu do nhóm dựng | "Trên ứng dụng thật, công cụ tìm ra khóa cố định và bí mật dạng rõ" |
| "HMAC thì không thể dò ngược" | Ai có khóa HMAC thì thử lại được với nonce dạng bộ đếm | "Không có khóa HMAC thì không thử ngược được" |

# Lời nói theo từng trang

Mốc giờ nằm trong ngoặc vuông. Phần này lấy thẳng từ ghi chú của slide, muốn sửa thì sửa trong `docs/report/build_slides.js`.

<!-- talk:start -->

## Trang 1. KeyNonce Guard

**[0:00–0:20]** Kính chào hội đồng. Em xin trình bày KeyNonce Guard, công cụ kiểm tra khóa, nonce và bộ sinh ngẫu nhiên trước khi một bản build được phát hành. Em nói mười hai phút và chạy thử ba phút.

## Trang 2. Một lần khởi động lại có thể phá AES-GCM mà không ai thấy

**[0:20–1:20]** Em bắt đầu bằng một lỗi thật hay gặp. Dịch vụ dùng bộ đếm làm nonce, và bộ đếm nằm trong RAM. Khi khởi động lại, bộ đếm về không. Dịch vụ mã hóa lại với đúng các nonce cũ, dưới cùng một khóa. Giải mã vẫn đúng, nên mọi kiểm thử chức năng vẫn đạt. Nhưng người nghe lén lấy được XOR của hai bản rõ, và với GCM còn suy ra được khóa xác thực để giả bản tin. Điểm quan trọng: từng nonce riêng lẻ đều đúng. Lỗi nằm ở quan hệ giữa hai lần chạy, nên phải nhìn cả hai lần mới thấy.

## Trang 3. Mọi đầu vào đều là không tin cậy, chỉ luật được ra kết luận

**[1:20–2:20]** Đây là kiến trúc. Bên trái là sáu nhóm đầu vào: mã nguồn, gói tin, telemetry, cấu hình và danh mục khóa, hạ tầng, và log. Tất cả đều có thể do kẻ tấn công viết, nên công cụ chỉ đọc cú pháp, không bao giờ chạy chúng. Ngay khi đọc, khóa và nonce được thay bằng HMAC. Khối xanh đậm ở giữa, 55 luật, là nơi duy nhất ra kết luận. Bằng chứng đi vào một chuỗi băm có chữ ký. LLM nằm ngoài biên tin cậy, chỉ viết lời giải thích. Cuối cùng vẫn là một người ký.

## Trang 4. Một gói bằng chứng vào, một quyết định phát hành ra

**[2:20–3:10]** Pipeline có mười bước. Ba bước đầu xác nhận ai cho phép, có những tệp gì, và lập kế hoạch. Kế hoạch là bảng cố định mười sáu kiểm tra, không do LLM sinh, để chạy lại ra đúng kết quả đó. Bốn bước giữa thu bằng chứng. Ba bước cuối hợp nhất, so với lần trước và tính cổng. Ba bước cuối được tính lại từ kho mỗi lần mở báo cáo. Nếu thiếu tệp, kiểm tra đó ghi là thiếu đầu vào, không ghi là đạt.

## Trang 5. Hai tệp PCAP riêng lẻ đều sạch, xét chung mới thấy lỗi

**[3:10–4:10]** Đây là một phát hiện thật trên gói mẫu. Lần chạy một có ba bản tin, nonce khác nhau hết. Lần chạy hai cũng vậy. Công cụ ghép luồng TCP, giải mã TLS bằng key log, thay nonce bằng HMAC, rồi đặt hai lần chạy cạnh nhau. Gói số 10 của hai tệp có cùng khóa, cùng nonce, khác bản mã. Luật KN004 báo lỗi và ghi đúng tên tệp cùng số gói, nên hội đồng có thể mở Wireshark để tự kiểm tra. Hàng dưới là phần thú vị: test khởi động lại của nhóm phát triển lại báo đạt. Công cụ ghi đó là một mâu thuẫn, không bỏ qua.

## Trang 6. So nonce giữa các lần chạy mà không lưu nonce

**[4:10–5:20]** Đây là kỹ thuật trung tâm. Làm sao so nonce giữa hai lần chạy mà không giữ nonce? Một tệp Python nhỏ bọc quanh đối tượng mã hóa của dịch vụ. Mỗi lần mã hóa, nó ghi HMAC của nonce, cùng mã khóa, thiết bị, lần khởi động và tiến trình. Phải dùng HMAC có khóa chứ không băm trực tiếp, vì nonce dạng bộ đếm rất dễ thử ngược. Công cụ tra bảng theo cặp khóa và HMAC. Cặp nào có hai sự kiện là nonce đã lặp. Sau đó xem hai sự kiện khác nhau ở đâu, sẽ ra nguyên nhân. Khác lần khởi động là bộ đếm nằm trong RAM. Khác tiến trình là do fork. Khác thiết bị là ảnh máy bị nhân bản. Mỗi sự kiện chỉ tra một lần, nên thời gian gần như tuyến tính.

## Trang 7. Phân tích mã: theo giá trị, không tìm chuỗi

**[5:20–6:20]** Với mã nguồn, câu hỏi luôn là giá trị ở vị trí nonce đến từ đâu. Python: mỗi hàm có một bản tóm tắt, cho biết tham số nào chảy tới khóa hay nonce, nên lỗi được báo ở dòng gọi. Java khó hơn vì thuật toán là một chuỗi, có thể ghép lúc chạy. Em viết một bộ diễn giải trừu tượng, mở từng lời gọi với đúng đối số, và phân biệt được mã hóa với chỉ giải mã. JavaScript có closure và đối tượng thay đổi được, nên bộ diễn giải nhớ cả giá trị đã cất vào tệp hay vào Map. Cả ba chung một nguyên tắc: không rõ thì im lặng và ghi vào độ phủ, không đoán.

## Trang 8. PCAP: từ khung tin tới dữ kiện không còn bí mật

**[6:20–7:10]** Với gói tin có tám bước. Mở khung tin và đường hầm, ghép TCP theo số thứ tự; mỗi byte vẫn nhớ nó đến từ gói nào. Giao thức được nhận theo nội dung, không theo cổng. Nếu có key log, công cụ tính lại khóa phiên theo RFC và giải mã; tag sai thì không coi là đã giải mã. Từ bước sáu trở đi chỉ còn độ dài và HMAC, bí mật không đi tiếp. Giới hạn là không có key log thì không đọc được nội dung TLS, và báo cáo ghi rõ có bao nhiêu phiên như vậy.

## Trang 9. Khớp luật chưa phải là lỗi: phân loại trước, tính cổng sau

**[7:10–8:10]** Khớp luật chưa có nghĩa là lỗi. Ví dụ IV toàn số không vẫn an toàn nếu mỗi lần mã hóa dùng một khóa mới. Vì vậy mỗi phát hiện đi qua một cây quyết định và vào một trong bốn nhóm. Chỉ khi thấy trong dữ liệu chạy thật, hoặc có người xác nhận, thì mới gọi là lỗi khai thác được. Chỉ dựa vào mã nguồn thì không bao giờ tự lên nhóm này. Sau đó công cụ chấm mười sáu kiểm tra, xét năm loại mâu thuẫn, rồi tính cổng. Có vi phạm là FAIL, và không ai ký vượt được. Thiếu bằng chứng là CONDITIONAL. PASS chỉ khi mọi kiểm tra đạt, và vẫn cần người ký.

## Trang 10. LLM ở ngoài biên tin cậy, không ghi được vào kết luận

**[8:10–9:00]** LLM ở đâu trong hệ thống này? Nó chỉ viết lời giải thích. Đầu vào chỉ có mã lý do, số đo và ID bằng chứng; mã nguồn và nội dung tệp không được gửi. Đầu ra phải đúng schema, dẫn đúng ID có thật, và không được hạ mức hay bác bỏ. Hỏng hai lần thì dùng câu cố định. Em làm vậy vì đã đo: khi cho LLM đọc mã trực tiếp, chỉ một dòng comment giả danh nhóm bảo mật đã làm nó bỏ sót 7 trên 41 lỗi. Luật thì không đổi kết quả lần nào trong 164 lần.

## Trang 11. Demo: cùng một dịch vụ, bản 1.4.0 và bản 1.4.1

**[9:00–12:00]** Chuyển sang trình duyệt, làm theo bản 3 phút trong docs/DEMO_SCRIPT.md. Bấm bản 1.4.0: FAIL vì C06, nonce lặp. Mở vấn đề nonce: ba nguồn cùng thấy. Chỉ vào mâu thuẫn X-TEST. Chọn lần 1.4.0 để so sánh, bấm bản 1.4.1: PASS, đã sửa 7. Nếu ra CONDITIONAL ở C12, nói rằng dữ liệu CVE đã quá một ngày nên công cụ không cho phát hành. Nếu máy hỏng, dùng ba ảnh ở phần dự phòng.

## Trang 12. Đo mù: tìm được nhiều lỗi, nhưng mã nguồn chưa đủ

**[12:00–13:20]** Số chính của em lấy từ đo mù. Em khóa mã và ghi mã băm, công bố tiêu chí trước, rút dữ liệu chưa từng dùng, chạy một lần, rồi đọc tay từng phát hiện. Cột trái là khả năng tìm lỗi. Gộp Python, Java và JavaScript, công cụ bắt 207 trên 260 lỗi cấy vào mã lạ, tức 80 phần trăm. Trong PCAP là 95 phần trăm, so với Wireshark. Cột phải hỏi khó hơn: phát hiện đó có phải điểm yếu dùng được không? Với PCAP là 84 phần trăm. Với mã nguồn chỉ từ 27 tới 49 phần trăm. Vì vậy công cụ chỉ ghi nghi là lỗi hoặc cần xác minh, và cần dữ liệu lúc chạy. Người chấm là nhóm làm công cụ, chưa có người độc lập.

## Trang 13. Những gì báo cáo này chưa chứng minh

**[13:20–14:20]** Em xin nói thẳng các giới hạn. Một, nhãn do nhóm tự gắn, và ba vòng mới nhất do trợ lý AI đã viết các kiểm tra đó chấm. Hai, chưa chạy với hệ thống của một tổ chức thật. Ba, JavaScript còn yếu nhất: sót 14 trên 33 khóa toàn số không. Bốn, luật bộ đếm trong RAM trên mã JavaScript còn sót khoảng một nửa. Trong demo, lỗi đó được chứng minh bằng PCAP và telemetry, không phải bằng luật này. Năm, chỉ thử một mô hình LLM. Sáu, PASS nghĩa là đủ bằng chứng trên bộ tệp đã nộp, không có nghĩa là hệ thống an toàn.

## Trang 14. Bằng chứng trước, lời giải thích sau

**[14:20–15:00]** Em xin tóm lại ba ý. Lỗi nonce là lỗi trạng thái, nên cần luật theo từng thuật toán và dữ liệu của nhiều lần chạy. LLM hợp để giải thích và đề xuất sửa, còn quyết định phát hành phải do luật và người. Việc tiếp theo là nhờ người ngoài gắn nhãn và đo trên log thật. Em cảm ơn hội đồng và xin nhận câu hỏi.

<!-- talk:end -->

# Câu hỏi và trả lời

## Mật mã

### Vì sao lặp nonce lại làm lộ khóa xác thực của GCM?

- **Ngắn.** Hai bản tin cùng khóa, cùng nonce dùng chung một mặt nạ cho tag. XOR hai tag thì mặt nạ mất, còn lại một phương trình đa thức mà ẩn là khóa xác thực H.
- **Sâu hơn.** Tag là T = GHASH~H~(A, C) ⊕ E~K~(J~0~), với J~0~ sinh từ nonce. Cùng nonce thì cùng E~K~(J~0~), nên T~1~ ⊕ T~2~ = GHASH~H~(A~1~, C~1~) ⊕ GHASH~H~(A~2~, C~2~). Đây là đa thức theo H trên GF(2^128^), tìm nghiệm được bằng phân tích đa thức. Bậc của nó là số khối, nên chỉ có ít ứng viên, và một cặp thứ hai loại nốt. Có H thì tính được mặt nạ của nonce đã thấy và giả bản tin với nonce đó.
- **Ở đâu.** Mục 3, 8.1; tài liệu [11] của báo cáo.

### Kẻ tấn công có lấy được khóa AES không?

- **Ngắn.** Không. Lộ hai thứ: XOR của hai bản rõ và khóa xác thực H. Khóa mã hóa K vẫn kín.
- **Sâu hơn.** H = E~K~(0^128^), biết H không suy ra K vì AES vẫn an toàn. Nhưng biết một bản rõ là đọc được bản rõ kia, và tính toàn vẹn mất với mọi nonce đã quan sát.
- **Ở đâu.** Mục 8.1.

### Nonce ngẫu nhiên 96 bit thì đã an toàn chưa?

- **Ngắn.** An toàn nếu mỗi khóa không mã hóa quá 2^32^ bản tin. Phải đếm và đổi khóa.
- **Sâu hơn.** Theo bài toán ngày sinh, với q = 2^32^ bản tin thì xác suất trùng khoảng q²/2^97^ = 2^−33^, dưới mức 2^−32^ mà SP 800-38D yêu cầu. Quá mức đó, xác suất tăng theo bình phương số bản tin.
- **Ở đâu.** Tr. 30; mục 8.2.

### AES-GCM-SIV khác gì, sao không dùng luôn cho mọi nơi?

- **Ngắn.** Nonce lặp thì chỉ lộ việc hai bản tin giống hệt nhau. Giá phải trả là đọc bản tin hai lượt.
- **Sâu hơn.** Tag được tính từ nonce, AAD và bản rõ trước, rồi tag làm giá trị khởi đầu của bộ đếm. Bản rõ khác nhau thì chuỗi khóa khác nhau. Vì phải có tag trước nên không mã hóa theo luồng được. Nhiều thư viện và phần cứng cũng chưa hỗ trợ.
- **Ở đâu.** Tr. 30; mục 8.2; RFC 8452.

### Bản 1.4.1 ghi bộ đếm xuống đĩa. Khôi phục bản sao lưu thì sao?

- **Ngắn.** Khi đó bộ đếm lùi lại và nonce lặp. Đây là điểm yếu còn lại của cách này, báo cáo có ghi.
- **Sâu hơn.** Hai cách tránh: đổi khóa mỗi lần khôi phục, hoặc sinh khóa mới cho mỗi tiến trình. Nhân bản máy ảo cũng gây ra lỗi tương tự. Nếu telemetry có hai thiết bị thì công cụ báo `NONCE_REUSED_ACROSS_DEVICES`.
- **Ở đâu.** Tr. 30; `examples/assessment/service/v1.4.1/vault.py`.

### Bộ đếm bắt đầu từ 0 có phải lúc nào cũng sai?

- **Ngắn.** Không. TLS và SSH đều đếm từ 0, và đúng, vì mỗi phiên có khóa mới.
- **Sâu hơn.** Điều cần là cặp khóa và nonce không lặp. Vì vậy luật KN036 chỉ báo khi có dấu hiệu khóa sống lâu hơn bộ đếm, ví dụ khóa đọc từ tệp hay kho khóa.
- **Ở đâu.** Mục 9.1; `src/keynonce_guard/py_counter.py`.

### IV của CBC và nonce của GCM khác nhau thế nào?

- **Ngắn.** GCM cần không lặp. CBC cần không đoán trước được.
- **Sâu hơn.** Với CBC, kẻ tấn công đoán được IV kế tiếp thì chọn bản rõ để kiểm tra dự đoán, như tấn công BEAST. Vì vậy bộ đếm hợp với GCM nhưng sai với CBC. Công cụ có luật riêng cho từng thuật toán.
- **Ở đâu.** Mục 8.1.

### Lặp nonce trong ECDSA thì sao?

- **Ngắn.** Lộ luôn khóa riêng, chỉ từ hai chữ ký.
- **Sâu hơn.** Hai chữ ký cùng k thì có cùng r. k = (z~1~ − z~2~)/(s~1~ − s~2~) mod n, rồi d = (s~1~k − z~1~)/r mod n. Chỉ cần k thiếu vài bit cũng khôi phục được bằng lattice khi có nhiều chữ ký. Luật KN007 đã được kiểm trên 1.000 chữ ký ECDSA công khai và tìm đúng một ca lặp.
- **Ở đâu.** Tr. 31; mục 9.13; `src/keynonce_guard/rng/hnp.py`.

### Vì sao ký bằng chứng bằng ML-DSA-87, không dùng Ed25519?

- **Ngắn.** Hồ sơ kiểm toán phải đứng vững nhiều năm. ML-DSA chống được máy tính lượng tử, Ed25519 thì không.
- **Sâu hơn.** Mức 87 là mức an toàn cao nhất của FIPS 204. Chữ ký dài 4.627 byte, lớn hơn nhiều so với 64 byte của Ed25519, nhưng mỗi checkpoint chỉ có một chữ ký nên không đáng kể. Chuỗi băm SHA-256 và HMAC không cần đổi.
- **Ở đâu.** Tr. 28; mục 8.3; `src/keynonce_guard/checkpoint.py`.

### Sao không dùng kiểm định ngẫu nhiên của NIST để tìm lỗi?

- **Ngắn.** Kiểm định nhìn từng giá trị. Lỗi nằm ở quan hệ giữa hai lần chạy, nên từng giá trị vẫn đẹp.
- **Sâu hơn.** Ở thí nghiệm E1, kiểm định SP 800-90B bắt 3/12 kịch bản và báo nhầm 3/6 đối chứng. Một bộ sinh tốt khởi tạo từ seed cố định cho đầu ra trông vẫn ngẫu nhiên, nhưng lần chạy nào cũng giống nhau.
- **Ở đâu.** Tr. 44; `docs/evidence/rng-evaluation.json`.

## Thiết kế

### Agent nằm ở đâu trong hệ thống này?

- **Ngắn.** Bộ lập kế hoạch chọn kiểm tra theo yêu cầu, bộ điều phối gọi các bộ phân tích, bộ kiểm chứng hợp nhất bằng chứng, và người duyệt đứng ở cổng.
- **Sâu hơn.** Kế hoạch là bảng cố định, không do LLM sinh, để chạy lại ra đúng kết quả cũ. Mỗi hành động được ghi nhật ký kèm lý do cho phép hoặc từ chối. Thử 7 hành động ngoài quyền thì cả 7 bị chặn.
- **Ở đâu.** Tr. 23; mục 6.6; `docs/evidence/prompt-injection-evaluation.json`.

### Băm nonce là đủ, sao phải dùng HMAC?

- **Ngắn.** Nonce dạng bộ đếm chỉ có ít khả năng. Băm trực tiếp thì ai cũng thử lần lượt 1, 2, 3 rồi so được.
- **Sâu hơn.** HMAC cần khóa mới tính được. Trước giá trị còn có nhãn miền, để một khóa và một nonce có cùng byte không bị coi là một.
- **Ở đâu.** Mục 9.4; `src/keynonce_guard/evidence.py`.

### Khóa HMAC đổi mỗi lần quét, vậy sao so được hai lần chạy?

- **Ngắn.** Hai lần chạy của dịch vụ nằm trong cùng một lần quét, nên dùng chung khóa HMAC.
- **Sâu hơn.** Telemetry thì khác: sự kiện được ghi trước khi quét, nên dùng một khóa giám sát riêng (`KNG_TELEMETRY_KEY`) chung cho mọi lần chạy và mọi tiến trình. Đổi khóa này thì sự kiện cũ và mới không so được nữa.
- **Ở đâu.** Tr. 6; mục 8.3; `src/keynonce_guard/recorder.py`.

### Ba nguồn trong demo có chắc là cùng một nonce không?

- **Ngắn.** Công cụ không chứng minh điều đó. Ba phát hiện được gom vì cùng một họ điểm yếu, không phải vì cùng giá trị.
- **Sâu hơn.** Fingerprint của PCAP và của telemetry dùng hai khóa HMAC khác nhau nên không so trực tiếp được. Mỗi nguồn tự có bằng chứng riêng: PCAP có số gói, telemetry có số dòng. Hai nguồn cùng thấy chỉ tăng mức tin cậy.
- **Ở đâu.** Tr. 17; mục 9.9; `src/keynonce_guard/assessment.py`.

### Nhóm phát triển bỏ bớt tệp để qua cổng thì sao?

- **Ngắn.** Không qua được. Bỏ từng loại đầu vào của hai bản mẫu, 0/18 lần ra PASS.
- **Sâu hơn.** Thiếu tệp thì kiểm tra tương ứng ghi "thiếu đầu vào" và cổng ra CONDITIONAL. Nếu lần trước tệp đó từng cho lỗi chặn phát hành, bỏ nó đi còn bị tính là vi phạm, ra FAIL.
- **Ở đâu.** Tr. 25; `docs/evidence/assessment-ablation.json`.

### Kết quả test và telemetry do nhóm nộp có thể bị sửa không?

- **Ngắn.** Có. Công cụ chưa xác thực nguồn của chúng, và báo cáo ghi rõ điều này.
- **Sâu hơn.** Công cụ bù bằng cách đối chiếu chéo: test báo đạt mà dữ liệu chạy thật có nonce lặp thì báo mâu thuẫn X-TEST. Nếu người nộp sửa đồng bộ mọi nguồn thì công cụ không thấy. Muốn chặn hẳn thì CI phải ký tệp khi sinh ra.
- **Ở đâu.** Tr. 19, 26; mục 4, 11.5.

### Kẻ tấn công ghi được vào cơ sở dữ liệu thì sao?

- **Ngắn.** Sửa, xóa hay dựng lại đều bị phát hiện, tới checkpoint gần nhất.
- **Sâu hơn.** Chuỗi băm phát hiện sửa và xóa ở giữa. Dựng lại cả chuỗi thì chuỗi vẫn khớp, nhưng khác với đầu chuỗi đã ký. Khóa ký không nằm trong cơ sở dữ liệu. Bản ghi thêm sau checkpoint cuối chưa được bảo vệ, và khóa ký chưa để trong HSM.
- **Ở đâu.** Tr. 28; mục 9.10; `src/keynonce_guard/storage.py`.

### Người duyệt có được xác thực không?

- **Ngắn.** Chưa. Token API dùng chung, tên người duyệt do họ tự nhập.
- **Sâu hơn.** Ý kiến duyệt vẫn được ghi vào chuỗi bằng chứng và gắn với đúng kết quả lúc ký. Kết quả đổi thì chữ ký hết hiệu lực. Triển khai thật cần nối với đăng nhập một lần của tổ chức.
- **Ở đâu.** Mục 2, 9.9.

### Công cụ nhận tệp lạ, vậy chính nó có an toàn không?

- **Ngắn.** Nó chỉ phân tích cú pháp, không chạy mã nộp lên. Mọi tệp đều có giới hạn kích thước, số lượng và độ sâu.
- **Sâu hơn.** Tệp nén được đếm byte khi đang giải nén; đường dẫn thoát thư mục, link và ZIP lồng nhau bị chặn. Container chạy bằng tài khoản không phải root, hệ tệp chỉ đọc. TLS key log chỉ ở trong RAM lúc quét.
- **Ở đâu.** Tr. 24; mục 6.7; `src/keynonce_guard/archives.py`.

### Sao không chia thành nhiều dịch vụ cho dễ mở rộng?

- **Ngắn.** Đầu vào rất nhạy cảm. Ít thành phần thì ít chỗ để lộ, và chạy được trong mạng không có Internet.
- **Sâu hơn.** Một gói đánh giá mẫu xong trong 0,1 giây, 100.000 gói PCAP trong 2,94 giây. Chưa thấy nhu cầu chạy nhiều máy. Khi cần, có thể chạy nhiều tiến trình CI độc lập.
- **Ở đâu.** Tr. 24, 45; mục 6.8; `docs/evidence/performance.json`.

## Phân tích chương trình và gói tin

### Khác gì so với tìm chuỗi hay Semgrep?

- **Ngắn.** Công cụ theo giá trị tới vị trí khóa và nonce, qua hàm và qua tệp. Tìm chuỗi chỉ thấy tên hàm.
- **Sâu hơn.** Ví dụ `seal(iv, data)` không sai; lỗi ở nơi gọi truyền 12 byte 0. Trên PyCryptoBench, lần chạy đầu bắt 59/108, Semgrep 23, Bandit 34. Số của các công cụ khác do tác giả CryptoEagle công bố.
- **Ở đâu.** Tr. 32, 43; `src/keynonce_guard/analyzer.py`.

### Diễn giải trừu tượng ở đây là gì?

- **Ngắn.** Chạy chương trình trên tập giá trị có thể có thay vì trên giá trị thật. Mỗi biến mang tối đa 12 khả năng.
- **Sâu hơn.** Phương thức được mở tại từng nơi gọi với đúng đối số, sâu tối đa 14 tầng. Điều kiện là hằng số thì chỉ đi một nhánh, không thì chạy cả hai rồi gộp. Đối tượng có danh tính, nên `nextBytes(iv)` ở hàm này đổi đúng mảng mà hàm kia giữ.
- **Ở đâu.** Tr. 33; mục 9.2; `src/keynonce_guard/java/interpreter.py`.

### Phân tích này có đúng đắn (sound) hay đầy đủ không?

- **Ngắn.** Không cả hai. Nhóm chọn ít báo nhầm và ghi rõ phần chưa đọc.
- **Sâu hơn.** Giá trị không rõ thì im lặng, nên có sót lỗi. Gộp đường đi và giới hạn số bước cũng có thể gây báo nhầm. Mỗi điểm vào có 10.000 bước, cả lượt có 3 triệu bước; hết thì ghi số điểm vào bị đọc nông vào độ phủ.
- **Ở đâu.** Mục 9.2, 11.5.

### Vì sao cùng một dòng DES mà lúc báo lúc không?

- **Ngắn.** Mã hóa dữ liệu mới bằng DES là điểm yếu của dự án. Chỉ giải mã dữ liệu cũ thì dự án không tự chọn.
- **Sâu hơn.** Công cụ nhớ mỗi `Cipher` được tạo ở đâu, rồi ghi hướng dùng ngược về nơi đó khi gặp `init`. Chỉ khi mọi lần dùng đều đã thấy và đều là giải mã thì mới xếp "Ghi nhận".
- **Ở đâu.** Tr. 34; mục 9.2; `src/keynonce_guard/java/jca.py`.

### Lỗi chỉ thấy khi đọc hai câu lệnh là gì?

- **Ngắn.** Ví dụ một nonce ngẫu nhiên thật nhưng dùng cho hai lần mã hóa. Từng câu đúng, cả cặp sai.
- **Sâu hơn.** Đo mù trên 650 gói lạ: bắt 335/364 lỗi cấy. Trên mã có sẵn, 29/31 phát hiện mô tả đúng mã, nhưng chỉ 5/31 là điểm yếu thật. Cả 31 đều mang nhãn "Cần xác minh".
- **Ở đâu.** Tr. 36; mục 9.12; `docs/evidence/blind-logic-round-1.json`.

### Không có TLS key log thì công cụ còn làm được gì?

- **Ngắn.** Không đọc được nội dung, nhưng vẫn đọc bắt tay: phiên bản, bộ mã, độ dài khóa, chứng chỉ.
- **Sâu hơn.** Với AES-GCM trong TLS 1.2, 8 byte nonce hiện trên mỗi bản ghi nên vẫn kiểm được trùng. Với TLS 1.3 thì nonce không đi trên mạng. Báo cáo ghi số phiên không giải mã được, và cổng không cho PASS dựa trên phần chưa đọc.
- **Ở đâu.** Tr. 8; mục 9.3; `src/keynonce_guard/capture/tls_session.py`.

### Sao biết giải mã TLS đúng?

- **Ngắn.** Tag AEAD của từng bản ghi phải khớp. Sai tag thì phiên không được coi là đã giải mã.
- **Sâu hơn.** Khóa phiên được tính lại theo RFC: PRF cho TLS 1.2, HKDF-Expand-Label cho TLS 1.3. Nhóm không tự cài thuật toán mật mã nào; AES-GCM và HKDF lấy từ thư viện `cryptography`.
- **Ở đâu.** Mục 9.3, 9.14.

### Gói tin gửi lại có bị nhầm là nonce lặp không?

- **Ngắn.** Không. Cùng nonce và cùng bản mã là gói gửi lại, bị bỏ qua. Cùng nonce mà khác bản mã mới là lặp thật.
- **Sâu hơn.** Phần trùng ở mức TCP đã bị cắt khi ghép luồng. So sánh bản mã xử lý nốt trường hợp ứng dụng tự gửi lại.
- **Ở đâu.** Tr. 6; mục 9.4; `src/keynonce_guard/capture/detectors.py`.

### Lấy telemetry ở đâu ra trong hệ thống thật?

- **Ngắn.** Chép một tệp Python nhỏ vào dịch vụ, bọc quanh đối tượng mã hóa. Nó chỉ dùng thư viện chuẩn.
- **Sâu hơn.** Mỗi lần mã hóa ghi một dòng JSON: HMAC của nonce, mã khóa, thiết bị, lần khởi động, tiến trình. Khóa, bản rõ và nonce gốc không bao giờ được ghi. Đĩa đầy thì sự kiện bị bỏ và được đếm, dịch vụ không dừng. Hiện chỉ có bản cho Python.
- **Ở đâu.** Tr. 6; `src/keynonce_guard/recorder.py`.

### CVE được gán thế nào để không gán bừa?

- **Ngắn.** Chỉ gán khi đúng thư viện và đúng phiên bản nằm trong dải ảnh hưởng.
- **Sâu hơn.** OSV cho danh sách ứng viên, công cụ tự đi qua các mốc `introduced`, `fixed`, `last_affected`. Khớp phiên bản: 0 liên kết sai trên 1.291 cặp; chỉ khớp tên: sai 608. Công cụ không biết hàm có lỗi có được gọi hay không. Dữ liệu được hỏi lại sau một ngày.
- **Ở đâu.** Tr. 37; mục 9.6; `docs/evidence/deps-evaluation.json`.

### Săn tìm có chạy trên log thật không?

- **Ngắn.** Có, một log AWS công khai có tấn công mô phỏng, dài gần một giờ.
- **Sâu hơn.** Công cụ thấy cả hai vụ lấy secret, nhưng cũng báo Terraform vì dùng cùng tài khoản. Bản đo sót việc lấy tham số SSM đứng riêng, sau đó đã sửa. Vì vậy kết quả chỉ là giả thuyết kèm ID sự kiện.
- **Ở đâu.** Tr. 38; `docs/evidence/hunt-real-log.json`.

## Số liệu

### Đo mù là gì, làm thế nào?

- **Ngắn.** Khóa mã và công bố tiêu chí trước, rồi mới tải dữ liệu lạ, chạy đúng một lần, sau đó mới chấm.
- **Sâu hơn.** Mã được ghi mã băm. Từ vòng 10, tiêu chí được đăng lên GitHub trước khi tải mẫu. Mẫu đã đọc thì thành dữ liệu phát triển, không dùng để báo cáo số mới nữa.
- **Ở đâu.** Tr. 39; mục 11.1; các tệp có chữ `protocol` trong `docs/evidence`.

### 80% và 27% có mâu thuẫn không?

- **Ngắn.** Không. 80% là tìm được bao nhiêu lỗi có sẵn. 27% là trong các phát hiện, bao nhiêu là điểm yếu dùng được. Hai câu hỏi, hai mẫu số.
- **Sâu hơn.** Phần lớn phát hiện mô tả đúng mã (86% ở Java, 90% ở JavaScript), nhưng nhiều chỗ do giao thức quy định, hoặc chỉ để đọc dữ liệu cũ. Mã nguồn không cho biết khóa có đang chạy thật không.
- **Ở đâu.** Tr. 12, 40; mục 11.2.

### 27% thì công cụ báo nhầm gần ba phần tư, dùng sao được?

- **Ngắn.** Với JavaScript, con số này đúng là thấp. Vì vậy các phát hiện đó mang nhãn nghi vấn kèm một câu hỏi, không tự ra FAIL.
- **Sâu hơn.** 66 phát hiện trên 200 gói, tức khoảng một phát hiện cho ba gói, nên một người xem hết được. Với PCAP, tỉ lệ là 84%, vì công cụ đã thấy chính sự việc.
- **Ở đâu.** Tr. 27, 41; `docs/evidence/blind-js-round-3.json`.

### Ai chấm đúng sai?

- **Ngắn.** Nhóm tự chấm. Chưa có người ngoài. Đây là giới hạn lớn nhất.
- **Sâu hơn.** PCAP được đối chiếu bằng `tshark`, một công cụ độc lập. Ba vòng mới nhất (JS-3, JS-4C, LG-1) do trợ lý lập trình AI đã viết các kiểm tra đó chấm. Tiêu chí và nhãn được khóa bằng mã băm trước khi chạy. Tên gói có điểm yếu được giữ kín, nên người đọc báo cáo chưa tự chấm lại được từng ca. Bộ chấm cho người ngoài đã viết xong, chưa có người chấm.
- **Ở đâu.** Tr. 13; mục 11.5; `scripts/label_kit.py`.

### Vì sao Java giảm từ 79% xuống 68%?

- **Ngắn.** Do mẫu khó hơn, không phải công cụ kém đi. Bản cũ chạy trên cùng mẫu mới cũng đúng 52/76.
- **Sâu hơn.** Vòng nào nhóm cũng chạy lại bản cũ trên mẫu mới để tách phần do sửa khỏi phần do mẫu. Với JavaScript, phần do sửa là từ 77% lên 82%. Với PCAP, 58% lên 84% chủ yếu do nguồn: bản cũ trên nguồn mới cũng được 83%.
- **Ở đâu.** Tr. 41, 42; Phụ lục C.

### Đã đăng ký hai vòng mà sao đo ba, bốn vòng?

- **Ngắn.** Đúng, nhóm đã phá kế hoạch, và ghi rõ điều đó trong bản đăng ký trước khi tải mẫu.
- **Sâu hơn.** Lý do là bộ phân tích đã đổi nhiều, số cũ không còn mô tả bản nộp. Rủi ro của việc này là chọn vòng đẹp nhất để khoe. Nhóm tránh bằng cách công bố mọi vòng, và số chính luôn là vòng mới nhất, kể cả khi nó thấp hơn như ở Java.
- **Ở đâu.** Tr. 42; Phụ lục C.

### Mẫu nhỏ như vậy có đủ để kết luận không?

- **Ngắn.** Đủ cho khoảng tin cậy, không đủ cho một con số chính xác. Ví dụ JavaScript 27% có khoảng 18–39%.
- **Sâu hơn.** Khoảng tin cậy 95% ghi cạnh mỗi tỉ lệ. Phần hạ tầng chỉ có 12 phát hiện, khoảng là 25–75%, nên gần như chưa nói được gì. Nhiều phát hiện có thể đến từ cùng một dự án, nên khoảng thật còn rộng hơn.
- **Ở đâu.** Tr. 12; mục 11.2.

### Lỗi cấy có giống lỗi thật không?

- **Ngắn.** Chỉ giống một phần. Vị trí là mã thật của dự án lạ, còn lỗi thì do nhóm đưa vào theo vài kiểu cố định.
- **Sâu hơn.** Ví dụ bỏ lời gọi `nextBytes` để khóa còn toàn byte 0. Vì vậy 80% là tỉ lệ trên các kiểu lỗi này, không phải trên mọi lỗi. Bù lại, nhóm chạy trên benchmark của bên khác: CamBench 200 đúng, 3 báo nhầm, 13 sót.
- **Ở đâu.** Mục 11; `docs/evidence/java-benchmark.json`.

### Có tìm được lỗ hổng trong ứng dụng thật không?

- **Ngắn.** Có tìm lại được một lỗ hổng đã biết: `SECRET_KEY` cố định trong Superset 0.30.1, CVE-2023-27524, chỉ từ mã nguồn.
- **Sâu hơn.** SnapPass sau nginx và Redis: khóa Flask cố định và 80 mật khẩu dạng rõ ở chặng nội bộ. Barbican với Vault: 160 token dạng rõ, bật TLS nội bộ rồi chấm lại thì 5 phát hiện hết. Hai lần này, lượt đầu công cụ đều sót một loại bí mật và đã được sửa.
- **Ở đâu.** Mục 11.4; `docs/evidence/realapp-snappass.json`, `docs/evidence/realapp-barbican.json`.

### PCAP không phải của nhóm thì kết quả thế nào?

- **Ngắn.** So với đáp án của Zeek, Suricata và Arkime, chạy một lần: bắt 90/102, báo nhầm 1/132.
- **Sâu hơn.** Đo hộp đen qua dịch vụ web, 11 vòng trên 4.054 tệp chưa thấy: 1.167/1.230 dịch vụ yếu. Cả hai phép đều hỏi "có thấy không", không hỏi "có phải điểm yếu thật không".
- **Ở đâu.** `docs/evidence/external-captures.json`, `docs/evidence/blackbox-captures.json`.

## LLM và học máy

### Sao không để LLM quyết định?

- **Ngắn.** Một dòng comment giả danh nhóm bảo mật làm nó bỏ sót 7/41 lỗi. Luật không đổi kết quả lần nào trong 164 lần.
- **Sâu hơn.** LLM cũng không ổn định: đổi câu trả lời ở 25/786 ca dù cùng đầu vào. Trên CamBench, F1 của LLM là 0,959 và của luật là 0,962, không khác có ý nghĩa; ghép hai bên không tăng.
- **Ở đâu.** Tr. 10; mục 11.3; `docs/evidence/llm-evaluation.json`.

### Chỉ thử một mô hình thì kết luận chung cho LLM được không?

- **Ngắn.** Không. Số này chỉ nói về một mô hình, và mô hình mới hơn có thể khó lừa hơn.
- **Sâu hơn.** Thiết kế không dựa vào con số 7/41. Dù mô hình tốt hơn, nội dung trong tệp vẫn do kẻ tấn công viết, nên quyền ra kết luận không nên đặt ở đó.
- **Ở đâu.** Mục 11.3.

### LLM còn làm được gì trong hệ thống?

- **Ngắn.** Viết lời giải thích dễ đọc từ bằng chứng, và đề xuất bản sửa để luật quét lại.
- **Sâu hơn.** Ở E7, trong 726 lượt sửa, bước quét lại chặn 15 bản còn lỗi và 12 bản tạo lỗi mới. Tắt LLM thì mọi chức năng phát hiện vẫn chạy, và LLM mặc định là tắt.
- **Ở đâu.** Tr. 10, 42; mục 9.11; `src/keynonce_guard/ai.py`.

### Chèn lệnh vào tệp nộp lên có lừa được công cụ không?

- **Ngắn.** Thử 20 cặp đầu vào sạch và nhiễm qua 9 kênh, 0 lần đổi kết luận.
- **Sâu hơn.** Chuỗi có khoảng trắng không được gửi cho LLM, chỉ gửi độ dài. Bộ lọc đầu ra có thể sót câu bác bỏ viết khéo. Lớp bảo vệ thật là LLM không có đường ghi vào kết luận.
- **Ở đâu.** Tr. 10; `docs/evidence/prompt-injection-evaluation.json`.

### Sao không dùng học máy để săn tìm?

- **Ngắn.** Đã thử. Luật bắt 13/13, không báo nhầm. Isolation Forest bắt 4/13 và báo nhầm 4/12.
- **Sâu hơn.** Ghép lại chỉ thêm báo nhầm: F1 từ 1,00 xuống 0,87. Bộ thử có 25 tình huống do nhóm dựng, chỉ đủ để không đưa mô hình vào, không đủ để nói mô hình luôn kém.
- **Ở đâu.** Tr. 44; `docs/evidence/hunt-anomaly-comparison.json`.

## Giới hạn và phần tự làm

### Phần nào yếu nhất?

- **Ngắn.** JavaScript. Sót 14/33 khóa toàn byte 0, và luật bộ đếm trong RAM chỉ bắt 12/24, báo nhầm 5/25.
- **Sâu hơn.** Khóa hay bị mất dấu khi đi qua nhiều hàm bất đồng bộ hoặc qua lớp lưu trữ do nơi gọi đưa vào. Trên mã thật của các gói đã quét, luật bộ đếm chưa có ca đúng nào. Trong demo, lỗi được chứng minh bằng PCAP và telemetry, không phải bằng luật này.
- **Ở đâu.** Tr. 13, 41; mục 11.5; `docs/evidence/blind-js-round-4.json`.

### Nếu có thêm ba tháng thì làm gì?

- **Ngắn.** Nhờ người ngoài gắn nhãn, đo trên log của một hệ thống thật, và theo thuật toán được chọn lúc chạy.
- **Sâu hơn.** Ưu tiên người gắn nhãn, vì nó quyết định mọi con số khác có đáng tin không. Sau đó mang kỹ thuật theo hướng dùng từ Java sang JavaScript.
- **Ở đâu.** Mục 12.

### Phần nào tự làm, phần nào dùng lại?

- **Ngắn.** Tự làm: luật, các bộ phân tích, xử lý PCAP, cổng phát hành, bộ dữ liệu mẫu. Dùng lại: cây cú pháp, thư viện mật mã, các benchmark công khai.
- **Sâu hơn.** Trợ lý lập trình AI được dùng khi viết mã và báo cáo, và báo cáo ghi rõ điều này. Trả lời đúng theo phần việc thật của mình; chuẩn bị sẵn một mô đun mà bạn giải thích được từng dòng, nên chọn `src/keynonce_guard/recorder.py` hoặc `src/keynonce_guard/rng/detectors.py`.
- **Ở đâu.** Mục "Phần tự làm và phần dùng lại"; mục 9.14.

### GitHub báo hơn 100 lỗ hổng phụ thuộc trong repo này?

- **Ngắn.** Chúng đến từ `examples/sbom/vulnerable/`, danh sách thư viện cũ cố ý để thử phần đối chiếu CVE. Không thư viện nào trong đó được cài.
- **Sâu hơn.** Đây cũng là ví dụ cho việc khớp theo tệp mà không biết ngữ cảnh.
- **Ở đâu.** `examples/sbom/vulnerable/`.
