# Kịch bản demo (khoảng 11 phút)

Một hệ thống, hai bản build. Bản 1.4.0 bị chặn, bản 1.4.1 được phát hành.

## Chuẩn bị

```bash
./scripts/start.sh        # Windows: .\scripts\start.ps1
```

Mở `http://127.0.0.1:8000`. Cần mạng để tra CVE mới nhất. Không có mạng thì bản 1.4.1 ra CONDITIONAL tại
C12, đúng thiết kế: dữ liệu CVE cũ không đủ để cho phát hành.

## 1. Đầu vào (1 phút)

Giải nén `examples/assessment/release-1.4.0.zip` cho hội đồng xem: `target.yaml`, mã nguồn, SBOM, cấu hình,
danh mục khóa, telemetry, log KMS, kết quả test, và PCAP của hai lần chạy (`run1/`, `run2/`).

Nói: đây là những gì một nhóm phát triển thật có thể nộp trước khi phát hành. Mã nguồn không bị chạy.

## 2. Đánh giá bản 1.4.0 (3 phút)

Tab **Đánh giá phát hành** → **Ví dụ: bản có lỗi 1.4.0**.

1. **FAIL**, do C06: nonce lặp sau khi khởi động lại.
2. Bảng **Các bước đã chạy**: chỉ cột đầu vào và đầu ra của 10 bước.
3. **Vấn đề → Nonce**: KN004 từ PCAP, KN026 từ telemetry, KN036 từ mã nguồn. Ba nguồn, CWE-323.
4. **Hai mâu thuẫn**, phần từng công cụ riêng lẻ không thấy:
   - Test khởi động lại của nhóm phát triển báo đạt, nhưng traffic thật có nonce lặp. Mở
     `examples/assessment/tests/service_crypto_checks.py`: test chỉ tạo đối tượng mới trong cùng tiến trình.
   - Danh mục ghi khóa 2025 đã ngừng, telemetry vẫn thấy mã hóa bằng khóa đó.
5. Mã nguồn chỉ cho nghi vấn (KN036, `needs_review`: bộ đếm nằm trong RAM). PCAP và telemetry mới chứng minh
   nonce đã lặp.

## 3. CVE và săn tìm (2 phút)

- **Phụ thuộc có lỗ hổng**: `cryptography 3.2`, `pyjwt 1.7.1`. CVE chỉ được nêu khi phiên bản nằm trong dải
  ảnh hưởng.
- **Truy cập secret bất thường**: KN022, một principal đọc nhiều secret trong thời gian ngắn. Trạng thái là
  giả thuyết kèm ATT&CK, không tự chặn phát hành.

## 4. Sửa và đánh giá lại (2 phút)

So hai tệp `service/v1.4.0/vault.py` và `service/v1.4.1/vault.py`: bộ đếm được ghi xuống đĩa dưới khóa tệp
trước khi dùng.

Chọn lần 1.4.0 ở ô **So với lần đánh giá trước** → **Ví dụ: bản đã sửa 1.4.1**. Kết quả: PASS, đã sửa 7, còn
lại 0, mới 0, chưa kiểm tra lại 0. Nhập tên và lý do → **Duyệt phát hành**.

## 5. Thử lách (1 phút)

Giải nén bản 1.4.1, xóa `run1/`, `run2/`, `telemetry/`, nén lại, tải lên và so với lần 1.4.0. Kết quả: FAIL, vì
lỗi nonce lần trước chưa được kiểm tra lại. Bỏ tệp không được tính là đã sửa.

## 6. PCAP lạ (2 phút)

Tab **Pentest PCAP** → `ssh_coverage.pcap`, `mysql_coverage.pcap`, `sip.pcapng` trong
`corpus/pcap/public/wireshark-unseen/`: SSH dùng cipher yếu, MySQL gửi mật khẩu dạng rõ, SIP chỉ kiểm kê. Thêm `ikev1-certs.pcap`: VPN IKEv1 với 3DES, MD5 và nhóm DH 2.

**Giáo viên đưa tệp tại chỗ.** Nhận `.pcap`, `.pcapng`, `.cap` hoặc ZIP, rồi làm bốn bước:

1. Tải lên, đọc dòng tổng kết theo bốn nhóm.
2. Bấm vào một dòng **Lỗi khai thác được**: đọc "Ai", "Được gì", "Điều kiện", "Căn cứ", rồi mở đúng số gói đó trong Wireshark cho hội đồng xem.
3. Bấm vào một dòng **Cần xác minh**: đọc phần "Cần trả lời". Nói rõ công cụ không gọi đây là lỗi.
4. Không có phát hiện thì mở "Độ phủ giao thức". Nói: không thấy gì trong tệp này không có nghĩa là hệ thống an toàn.

## Câu hỏi thường gặp

| Câu hỏi | Trả lời |
|---|---|
| Agent ở đâu? | Bộ lập kế hoạch chọn kiểm tra theo SR, bộ điều phối gọi phân tích, bộ kiểm chứng hợp nhất bằng chứng, người duyệt ở cổng. Kế hoạch là bảng cố định để tái lập được |
| Sao không để LLM quyết định? | Một dòng comment giả mạo làm LLM bỏ sót 7/41 lỗi; luật không đổi kết quả (`llm-evaluation.json`) |
| Độ chính xác? | CamBench F1 0,962; CryptoAPI-Bench 0,988; lỗi cấy vào gói lạ, lần đo đầu: 16/63, 17/31, 19/32, rồi 57/64 ở bộ H rút ngẫu nhiên sau khi sửa (`held-out-benchmark.json`). Ca sót: nonce đi qua hàm mã hóa tệp, khóa ở biến module, hàm bọc của thư viện khác |
| Tìm ra là lỗi thật à? | Chỉ nhóm "Lỗi khai thác được" mới gọi là lỗi: thấy trực tiếp trong PCAP, telemetry, danh mục khóa, hoặc đã có người xác nhận. Phát hiện chỉ từ mã nguồn mang nhãn "Nghi là lỗi, chờ người xác nhận", vì đo mù trên 18.333 gói lạ chỉ 61/125 chỗ là điểm yếu thật. Nhóm lỗi lấy từ PCAP: đọc tay 240 phát hiện rút ngẫu nhiên sau khi sửa, 231 là điểm yếu thật; các PCAP này đã dùng khi phát triển (`exploitability.json`). Bản nộp đo trên 1.128 PCAP chưa từng thấy, tiêu chí đăng ký trước khi tìm nguồn: 59/70 đúng, 84%, khoảng tin cậy 74–91%. Vòng trước, nguồn khó hơn: 48/83, 58% (`blind-exploitability.json`) |
| Đo mù là gì? | Khóa mã (có mã băm), rồi mới tải tệp lạ, chạy một lần, sau đó mới chấm. Từ vòng 10 còn đăng tiêu chí đúng/sai lên GitHub trước khi tải. Sửa mã xong thì tệp đó thành dữ liệu phát triển, không dùng để khoe số nữa |
| Vòng 11 được 58%, vòng 12 được 84%, nhờ sửa à? | Không, chủ yếu do nguồn. Bản cũ chạy trên cùng tệp vòng 12 cũng đạt 83%. Bản sửa chỉ bỏ thêm 6 báo nhầm và không mất lỗi thật nào. Vòng 11 nhiều capture ghi lại máy quét và mã Log4Shell, nên sai nhiều hơn. Nhóm công bố cả hai số |
| Còn sai gì? | 11 ca ở vòng 12: 6 gói NTLM dựng sẵn toàn số 0, 2 đường dẫn 404, 1 chữ "PRIVATE KEY" trong chương trình, 2 lần đoán mật khẩu không thành. Chưa sửa để bản nộp đúng là bản đã đo; sửa thì phải đo lại bằng nguồn mới |
| Ai chấm đúng sai? | Nhóm chấm. PCAP được đối chiếu bằng `tshark`. Các vòng JavaScript gần nhất do trợ lý AI đã viết phần sửa đổi chấm. Đây là giới hạn lớn nhất. Bộ chấm cho người ngoài đã có (`scripts/label_kit.py`), chưa có người chấm |
| Có đọc được JavaScript không? | Có. Vòng JS-3, 200 gói npm lạ: bắt 98/120 lỗi cấy vào khóa và nonce, nhưng chỉ 18/66 phát hiện còn mở là điểm yếu thật, thấp nhất trong ba ngôn ngữ. Riêng bộ đếm nonce trong RAM (KN036) còn yếu: 13/58 ở JS-3, 12/24 ở JS-4C kèm 5/25 báo nhầm; bản cũ trên cùng mẫu JS-4C là 10/24 và 3/25 (`blind-js-round-3.json`, `blind-js-round-4.json`) |
| Lỗi chỉ thấy khi đọc hai câu lệnh thì sao? | Ví dụ hai lần mã hóa cùng một nonce. Đo mù trên 650 gói lạ: bắt 335/364 lỗi cấy. Trên mã có sẵn, 29/31 phát hiện mô tả đúng mã nhưng chỉ 5/31 là điểm yếu thật; cả 31 đều mang nhãn "Cần xác minh" (`blind-logic-round-1.json`) |
| Có lần chạy nào bị bỏ không? | Vòng 9 bị ngắt vì giới hạn thời gian, chưa xem kết quả nào, chạy lại cùng mã. Vòng 10 từng bị khởi động trùng, kết quả lấy từ lần đầu. Cả hai đều ghi trong bằng chứng |
| Săn tìm có chạy trên log thật không? | Có, một log AWS có tấn công mô phỏng (`hunt-real-log.json`). Cảnh báo chứa cả hai vụ lấy secret, nhưng cũng báo với Terraform dùng cùng tài khoản. Lấy tham số SSM đứng riêng thì bản đo bị sót, đã sửa |
| Sao không dùng học máy để săn tìm? | Đã thử trên 25 tình huống tự dựng: luật bắt 13/13, không báo nhầm; Isolation Forest bắt 4/13 và báo nhầm 4/12; ghép lại chỉ thêm báo nhầm (`hunt-anomaly-comparison.json`). Bộ này nhỏ và do nhóm dựng, nên chỉ đủ để không đưa mô hình vào, không đủ để nói mô hình luôn kém |
| Báo nhầm trên dự án lạ? | Bộ G, 803 gói PyPI: 125/137 phát hiện mô tả đúng mã, 12 báo nhầm. Mô tả đúng mã chưa có nghĩa là lỗi; phần lớn do giao thức quy định |
| Đã thử trên ứng dụng thật chưa? | Rồi, SnapPass 1.6.2 nguyên bản sau nginx và Redis (`realapp-snappass.json`). Gate FAIL: 80 mật khẩu dạng rõ ở chặng nội bộ, khóa Flask cố định. Nonce đạt: 80 IV khác nhau qua hai lần khởi động. Lần đầu bỏ sót khóa nằm trong URL, nay có luật KN037. Thứ hai là Barbican 23.0.0 với Vault (`realapp-barbican.json`): đủ dữ liệu cho cả 15 kiểm tra lúc đó (nay có 16); lần đầu bỏ sót token Vault dạng rõ, đã sửa. Bật TLS nội bộ rồi chấm lại: FAIL thành CONDITIONAL, 5 lỗi đã sửa, 0 mới |
| PCAP không phải của nhóm thì sao? | Chấm theo đáp án của Zeek, Suricata và Arkime, chạy một lần: bắt 90/102, báo nhầm 1/132; bản cũ 69/102 và 7/132 (`external-captures.json`). Ba vòng đo mù với Wireshark, lần chạy đầu: 8/16, 316/320 (mã độc, honeypot), 9/9. Sau khi sửa, trên 5.396 tệp: khớp 833/845, 12 ca lệch đã đọc từng ca. Đo hộp đen qua dịch vụ web, 11 vòng trên 4.054 tệp chưa thấy: 1.167/1.230, riêng vòng 8 101/102 (`blackbox-captures.json`) |
| Có tìm được lỗ hổng thật không? | Có. Superset 0.30.1: `SECRET_KEY` cố định, CVE-2023-27524, có trong KEV. Tìm lại được từ mã nguồn, không dùng dữ liệu CVE |
| Lấy telemetry ở đâu? | `keynonce_guard/recorder.py` bọc đối tượng AEAD của dịch vụ, chỉ ghi HMAC của nonce |
| PASS có nghĩa là an toàn? | Không. Nghĩa là mọi kiểm tra bắt buộc có bằng chứng trên đúng bộ tệp này |
| Thiếu tệp thì sao? | Bỏ từng loại đầu vào của hai bản mẫu: 0/18 lần ra PASS (`assessment-ablation.json`) |
| Có chạy mã nộp lên không? | Không. Chỉ phân tích cú pháp. Kết quả test đọc từ JUnit XML |
| GitHub báo hơn 100 lỗ hổng phụ thuộc? | Đến từ `examples/sbom/vulnerable/`, danh sách thư viện cũ cố ý để thử phần đối chiếu CVE. Không có thư viện nào trong đó được cài |
| Key log có bị lưu? | Không, chỉ ở RAM trong lúc quét |
| Tin kết quả test do nhóm nộp được không? | Chưa xác thực nguồn. Vì vậy tool so nó với traffic thật và báo mâu thuẫn |
| CVE mới ra hôm nay? | Có mạng thì danh sách advisory và KEV được hỏi lại sau một ngày |
| Người duyệt có được xác thực? | Chưa. Token API dùng chung; tên người duyệt do người dùng nhập |
