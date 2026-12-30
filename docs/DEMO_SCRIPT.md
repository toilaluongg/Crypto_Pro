# Kịch bản demo

Một dịch vụ, hai bản build. Bản 1.4.0 bị chặn, bản 1.4.1 được phát hành. Bản 3 phút dùng trong buổi báo cáo 15 phút. Các phần thêm chỉ làm khi còn giờ hoặc khi hội đồng hỏi.

Câu hỏi thường gặp và cách trả lời nằm ở [Tài liệu ôn bảo vệ](report/ON_BAO_VE.md#câu-hỏi-và-trả-lời).

## Việc phải làm trước giờ

Trong vòng **24 giờ** trước buổi báo cáo, khi máy đang có mạng:

1. Chạy `./scripts/start.sh` (Windows: `.\scripts\start.ps1`), mở `http://127.0.0.1:8000`.
2. Bấm **Ví dụ: bản đã sửa 1.4.1** và chờ kết quả **PASS**. Lần chạy này tải dữ liệu CVE mới về máy.
3. Tắt mạng, bấm lại 1.4.1. Kết quả vẫn phải là PASS.
4. Bấm **Ví dụ: bản có lỗi 1.4.0** một lần để chắc rằng ra FAIL.
5. Mở sẵn slide dự phòng 16–18 (ba ảnh chụp của demo) phòng khi máy hỏng.

Vì sao phải làm bước 2: dữ liệu CVE được dùng lại trong một ngày. Quá một ngày mà không có mạng thì kiểm tra C12 chỉ đạt một phần và bản 1.4.1 ra **CONDITIONAL**. Đây là thiết kế, không phải lỗi. Dữ liệu nằm trong `data/vulndb`, nên hôm báo cáo phải chạy từ đúng thư mục đã chạy hôm trước.

Ngay trước khi lên: phóng to trình duyệt 125%, tắt thông báo, để tab **Đánh giá phát hành** mở sẵn.

## Bản 3 phút

| Thời gian | Làm | Nói |
|---|---|---|
| 0:00–0:20 | Chỉ tab **Đánh giá phát hành** | "Gói này có 14 tệp: mã nguồn, gói tin của hai lần chạy, telemetry, danh mục khóa, SBOM, log và kết quả test. Công cụ chỉ đọc, không chạy mã." |
| 0:20–0:50 | Bấm **Ví dụ: bản có lỗi 1.4.0** | "FAIL. Lý do đầu tiên là C06: nonce lặp sau khi khởi động lại." |
| 0:50–1:35 | Mở vấn đề **Nonce cố định, lặp hoặc bị đặt lại** | "Ba nguồn cùng chỉ một lỗi. Gói tin và telemetry là quan sát trực tiếp. Mã nguồn chỉ là câu hỏi: khóa có sống lâu hơn tiến trình không? Đây là số thứ tự gói, mở bằng Wireshark là kiểm lại được." |
| 1:35–2:00 | Cuộn lên hai dòng **Mâu thuẫn** | "Test khởi động lại của nhóm phát triển báo đạt, nhưng dữ liệu thật có nonce lặp. Test đó chỉ tạo đối tượng mới trong cùng một tiến trình." |
| 2:00–2:40 | Ô **So với lần đánh giá trước** chọn 1.4.0, bấm **Ví dụ: bản đã sửa 1.4.1** | "Bản sửa ghi bộ đếm xuống đĩa trước khi dùng. PASS: đã sửa 7, còn lại 0, mới 0." |
| 2:40–3:00 | Chỉ ô duyệt | "PASS chưa phải là phát hành. Vẫn cần một người ký, kèm lý do." |

**Khi có sự cố:**

| Sự cố | Làm gì |
|---|---|
| 1.4.1 ra CONDITIONAL | Chỉ dòng C12 và nói: "Dữ liệu CVE đã quá một ngày và không có mạng, nên công cụ không cho phát hành. Nó không đoán là an toàn." |
| Giao diện không mở được | Chuyển sang slide 16, 17, 18 |
| Trình duyệt hỏng, dòng lệnh còn chạy | `keynonce-guard assess examples/assessment/release-1.4.0.zip` |

## Phần thêm

### Đầu vào (1 phút)

Giải nén `examples/assessment/release-1.4.0.zip` cho hội đồng xem: `target.yaml`, mã nguồn, SBOM, cấu hình, danh mục khóa, telemetry, log KMS, kết quả test, và PCAP của hai lần chạy (`run1/`, `run2/`).

### Mã trước và sau khi sửa (1 phút)

So hai tệp `examples/assessment/service/v1.4.0/vault.py` và `examples/assessment/service/v1.4.1/vault.py`: bộ đếm được ghi xuống đĩa dưới khóa tệp trước khi dùng. Mở `examples/assessment/tests/service_crypto_checks.py` để thấy vì sao test cũ vẫn đạt.

### CVE và săn tìm (2 phút)

- **Phụ thuộc có lỗ hổng**: `cryptography 3.2`, `pyjwt 1.7.1`. CVE chỉ được nêu khi phiên bản nằm trong dải ảnh hưởng.
- **Truy cập secret bất thường**: KN022, một tài khoản đọc nhiều secret trong thời gian ngắn. Đây là giả thuyết kèm mã ATT&CK, không tự chặn phát hành.

### Thử lách (1 phút)

Giải nén bản 1.4.1, xóa `run1/`, `run2/`, `telemetry/`, nén lại, tải lên và so với lần 1.4.0. Kết quả: FAIL, vì lỗi nonce lần trước chưa được kiểm tra lại. Bỏ tệp không được tính là đã sửa.

### PCAP lạ (2 phút)

Tab **Pentest PCAP**, chọn tệp trong `corpus/pcap/public/wireshark-unseen/`:

- `ssh_coverage.pcap`: SSH dùng cipher yếu.
- `mysql_coverage.pcap`: MySQL gửi mật khẩu dạng rõ.
- `sip.pcapng`: chỉ kiểm kê.
- `ikev1-certs.pcap`: VPN IKEv1 với 3DES, MD5 và nhóm DH 2.

**Giáo viên đưa tệp tại chỗ.** Nhận `.pcap`, `.pcapng`, `.cap` hoặc ZIP, rồi làm bốn bước:

1. Tải lên, đọc dòng tổng kết theo bốn nhóm.
2. Bấm vào một dòng **Lỗi khai thác được**: đọc "Ai", "Được gì", "Điều kiện", "Căn cứ", rồi mở đúng số gói đó trong Wireshark.
3. Bấm vào một dòng **Cần xác minh**: đọc phần "Cần trả lời". Nói rõ công cụ không gọi đây là lỗi.
4. Không có phát hiện thì mở "Độ phủ giao thức". Nói: "Không thấy gì trong tệp này không có nghĩa là hệ thống an toàn."
