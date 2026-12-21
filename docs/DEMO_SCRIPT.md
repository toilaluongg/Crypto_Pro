# Kịch bản demo (≈ 10 phút)

Mục tiêu theo yêu cầu giảng viên: **input là nhiều file PCAP bắt từ một hệ thống** lúc trao đổi khóa,
mã hóa/giải mã và lưu khóa; hệ thống pentest phải tự phát hiện lỗ hổng từ chính traffic đó.

## Chuẩn bị (trước giờ demo)

```powershell
.\scripts\start.ps1            # hoặc ./scripts/start.sh
```

Mở `http://127.0.0.1:8000`. Kiểm tra nhanh: `python -m pytest -q` (toàn bộ test pass).

Dữ liệu dùng trong demo:

| Thư mục | Nội dung |
|---|---|
| `corpus/pcap/demo/vulnerable-system.zip` | Toàn bộ capture của các kịch bản lỗi trong lab SecureVault + keylog |
| `corpus/pcap/demo/hardened-system.zip` | Cùng hệ thống sau khi gia cố (đối chứng) |
| `corpus/pcap/lab/development/<scenario>/` | Từng kịch bản riêng: `01-key-exchange.pcapng`, `02-encrypt-decrypt.pcapng`, `03-kms-store-key.pcapng`, … |
| `corpus/pcap/public/wireshark-unseen/` | 23 capture công khai **không do dự án tạo** (SSH, FTP, LDAP, MySQL, MQTT, DTLS…) |

## Bước 1 — Giới thiệu (1 phút)

Tab **Bắt đầu**: nhấn mạnh 3 nguyên tắc — chỉ parse không thực thi; kết luận do rule xác định kèm
evidence; AI chỉ giải thích, không đổi kết luận. Chỉ số đánh giá ở cuối trang là trên corpus kiểm soát,
không phải độ chính xác production.

## Bước 2 — Pentest hệ thống có lỗi bằng nhiều PCAP (3 phút)

1. Tab **Pentest PCAP** → kéo thả **toàn bộ** file trong
   `corpus/pcap/lab/development/counter-reset-on-restart/` (4 file pcapng + `sslkeylog.txt`) →
   **Phân tích capture**. (Thử bỏ `sslkeylog.txt`: lỗi nằm trong payload TLS nên không thấy, và
   report ghi rõ "phiên TLS không giải mã được" trong phần giới hạn.)
2. Kết quả: `KN004 Tái sử dụng cặp key và nonce`, `dynamic_confirmed`, mở chi tiết: occurrences nằm ở
   **hai file khác nhau** (trước và sau khi dịch vụ restart) → bộ đếm nonce bị reset.
3. Quay lại, bấm **Demo hệ thống có lỗ hổng** (≈ 60 file một lúc): gate `FAIL`, khoảng 28 finding thuộc
   15 rule — nonce cố định/lặp, nonce theo thời gian, nonce ngắn, ECB, padding oracle, KMS trả khóa thô qua
   HTTP, TLS hạ cấp/RC4/RSA key transport, DH 1024, chứng chỉ RSA-1024 hết hạn, SSH 3DES-CBC/DSA,
   JWT `alg=none`, mật khẩu FTP dạng rõ, nonce GCM lặp trong record TLS 1.2.
4. Mở một finding SSH: **CVE ứng viên** (import từ CVE List chính thức) và **ATT&CK T1557**.

## Bước 3 — Đối chứng hệ thống đã gia cố (1 phút)

Bấm **Demo hệ thống đã gia cố**: 0 finding nhưng gate `CONDITIONAL` vì có phiên TLS không có keylog →
hệ thống trung thực về giới hạn, không tuyên bố "an toàn".

## Bước 4 — PCAP lạ không do dự án tạo (2 phút)

Tab **Pentest PCAP** → chọn `ssh_coverage.pcap`, `mysql_coverage.pcap`, `ldap_coverage.pcap`,
`sip.pcapng` trong `corpus/pcap/public/wireshark-unseen/`:

- KN016: SSH thương lượng cipher `none`/3DES-CBC, host key DSA;
- KN018: MySQL `mysql_clear_password`, LDAP simple bind dạng rõ;
- Bảng **Độ phủ giao thức**: `udp/sip` = *chỉ kiểm kê* → minh bạch phần chưa phân tích.

## Bước 5 — Báo cáo và kiểm toán (2 phút)

1. **Mở báo cáo HTML**: run/report ID, UTC timestamp, content digest, config fingerprint, corpus digest, digest từng
   file input, evidence ID từng finding, ma trận truy vết, giới hạn.
2. Tải **SARIF** → có thể đưa vào GitHub code scanning / CI.
3. Tab **Lịch sử scan** → **Kiểm tra toàn vẹn evidence**: chuỗi hash hợp lệ. (Nếu ai đó sửa DB, report
   chuyển finding sang `not_verified` và gate `FAIL` — có test `test_tampered_evidence_…`.)

## Câu hỏi thường gặp khi bảo vệ

- *Có chạy code/bắt gói thật không?* Không thực thi input; PCAP chỉ được parse với giới hạn tài nguyên.
- *Keylog có bị lưu?* Không — chỉ trong RAM, bị xóa sau scan; test canary chứng minh không có trong DB,
  response, report hay payload AI.
- *CVE lấy ở đâu?* `keynonce-guard intel-sync` tải từ `CVEProject/cvelistV5` (+ NVD nếu bật) và MITRE
  ATT&CK STIX, có SHA-256 từng bản ghi. Xem `docs/RULES.md`.
- *Độ chính xác?* Xem `docs/evidence/*.json`: P/R/F1, macro-F1, MCC theo split; nhãn public-unseen gán
  sau khi chạy, chưa blind review.
