# Kịch bản demo (khoảng 10 phút)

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

## 6. PCAP lạ (1 phút, nếu còn giờ)

Tab **Pentest PCAP** → `ssh_coverage.pcap`, `mysql_coverage.pcap`, `sip.pcapng` trong
`corpus/pcap/public/wireshark-unseen/`: SSH dùng cipher yếu, MySQL gửi mật khẩu dạng rõ, SIP chỉ kiểm kê. Thêm `ikev1-certs.pcap`: VPN IKEv1 với 3DES, MD5 và nhóm DH 2.
Giáo viên có thể đưa một PCAP bất kỳ. Nếu không có phát hiện, mở mục "Độ phủ giao thức" để thấy phần nào chưa được đọc sâu.

## Câu hỏi thường gặp

| Câu hỏi | Trả lời |
|---|---|
| Agent ở đâu? | Bộ lập kế hoạch chọn kiểm tra theo SR, bộ điều phối gọi phân tích, bộ kiểm chứng hợp nhất bằng chứng, người duyệt ở cổng. Kế hoạch là bảng cố định để tái lập được |
| Sao không để LLM quyết định? | Một dòng comment giả mạo làm LLM bỏ sót 7/41 lỗi; luật không đổi kết quả (`llm-evaluation.json`) |
| Độ chính xác? | CamBench F1 0,962; CryptoAPI-Bench 0,988; lỗi cấy vào gói lạ, lần đo đầu: 16/63, 17/31, 19/32, rồi 57/64 ở bộ H rút ngẫu nhiên sau khi sửa (`held-out-benchmark.json`). Ca sót: nonce đi qua hàm mã hóa tệp, khóa ở biến module, hàm bọc của thư viện khác |
| Tìm ra là lỗi thật à? | Chỉ nhóm "Lỗi khai thác được" mới gọi là lỗi: thấy trực tiếp trong PCAP, telemetry, danh mục khóa, hoặc đã có người xác nhận. Phát hiện chỉ từ mã nguồn mang nhãn "Nghi là lỗi, chờ người xác nhận", vì đo mù trên 18.333 gói lạ chỉ 61/125 chỗ là điểm yếu thật. Nhóm lỗi lấy từ PCAP: đọc tay 240 phát hiện rút ngẫu nhiên sau khi sửa, 231 là điểm yếu thật; các PCAP này đã dùng khi phát triển (`exploitability.json`). Trên 231 PCAP chưa từng thấy, mã đã đóng băng: 26/27 đúng, khoảng tin cậy 82–99% (`blind-exploitability.json`) |
| Báo nhầm trên dự án lạ? | Bộ G, 803 gói PyPI: 125/137 phát hiện mô tả đúng mã, 12 báo nhầm. Mô tả đúng mã chưa có nghĩa là lỗi; phần lớn do giao thức quy định |
| Đã thử trên ứng dụng thật chưa? | Rồi, SnapPass 1.6.2 nguyên bản sau nginx và Redis (`realapp-snappass.json`). Gate FAIL: 80 mật khẩu dạng rõ ở chặng nội bộ, khóa Flask cố định. Nonce đạt: 80 IV khác nhau qua hai lần khởi động. Lần đầu bỏ sót khóa nằm trong URL, nay có luật KN037. Thứ hai là Barbican 23.0.0 với Vault (`realapp-barbican.json`): đủ dữ liệu cho cả 15 kiểm tra; lần đầu bỏ sót token Vault dạng rõ, đã sửa. Bật TLS nội bộ rồi chấm lại: FAIL thành CONDITIONAL, 5 lỗi đã sửa, 0 mới |
| PCAP không phải của nhóm thì sao? | Chấm theo đáp án của Zeek, Suricata và Arkime, chạy một lần: bắt 90/102, báo nhầm 1/132; bản cũ 69/102 và 7/132 (`external-captures.json`). Ba vòng đo mù với Wireshark, lần chạy đầu: 8/16, 316/320 (mã độc, honeypot), 9/9. Sau khi sửa, trên 5.396 tệp: khớp 833/845, 12 ca lệch đã đọc từng ca. Đo hộp đen qua dịch vụ web, 11 vòng trên 4.054 tệp chưa thấy: 1.167/1.230, riêng vòng 8 101/102 (`blackbox-captures.json`) |
| Có tìm được lỗ hổng thật không? | Có. Superset 0.30.1: `SECRET_KEY` cố định, CVE-2023-27524, có trong KEV. Tìm lại được từ mã nguồn, không dùng dữ liệu CVE |
| Lấy telemetry ở đâu? | `keynonce_guard/recorder.py` bọc đối tượng AEAD của dịch vụ, chỉ ghi HMAC của nonce |
| PASS có nghĩa là an toàn? | Không. Nghĩa là mọi kiểm tra bắt buộc có bằng chứng trên đúng bộ tệp này |
| Thiếu tệp thì sao? | Bỏ từng loại đầu vào của hai bản mẫu: 0/18 lần ra PASS (`assessment-ablation.json`) |
| Có chạy mã nộp lên không? | Không. Chỉ phân tích cú pháp. Kết quả test đọc từ JUnit XML |
| Key log có bị lưu? | Không, chỉ ở RAM trong lúc quét |
| Tin kết quả test do nhóm nộp được không? | Chưa xác thực nguồn. Vì vậy tool so nó với traffic thật và báo mâu thuẫn |
| CVE mới ra hôm nay? | Có mạng thì danh sách advisory và KEV được hỏi lại sau một ngày |
| Người duyệt có được xác thực? | Chưa. Token API dùng chung; tên người duyệt do người dùng nhập |
