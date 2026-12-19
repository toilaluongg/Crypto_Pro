# Hướng dẫn sử dụng KeyNonce Guard

KeyNonce Guard kiểm thử an toàn quản lý **khóa, nonce/IV, RNG và kênh mã hóa** từ ba loại input:

| Input | Dùng khi | Kết quả |
|---|---|---|
| Nhiều file **PCAP/PCAPNG** (hoặc ZIP) bắt từ hệ thống, kèm `sslkeylog.txt` nếu có | Pentest hệ thống đang chạy: trao đổi khóa, mã hóa/giải mã, lưu khóa vào KMS, SSH, credential | Lỗ hổng quan sát trực tiếp trong traffic (`dynamic_confirmed`) hoặc cần review |
| Mã nguồn **Python** (`.py` hoặc `.zip`) | Review trước khi đưa lên production | Nghi vấn tĩnh (`static_suspicion`) có vị trí dòng |
| **Telemetry JSONL** (chỉ HMAC fingerprint) | Hệ thống production không được phép gửi traffic/secret | Xác nhận lặp cặp key/nonce |

Nội dung tải lên chỉ được **parse**, không bao giờ được import hoặc thực thi. Key, nonce, mật khẩu,
token và keylog chỉ tồn tại trong RAM của một lần scan; nơi khác chỉ có HMAC fingerprint ngẫu nhiên
theo scan.

---

## 1. Cài đặt và khởi chạy

Yêu cầu: Python **3.12+**. Không cần Wireshark/tshark.

**Windows (PowerShell)** — một lệnh:

```powershell
.\scripts\start.ps1
```

**Linux/macOS**:

```bash
./scripts/start.sh
```

Script tạo `.venv`, cài gói và mở giao diện tại `http://127.0.0.1:8000`. Cài thủ công:

```bash
python -m venv .venv
.venv/bin/python -m pip install -e ".[dev]"     # Windows: .\.venv\Scripts\python ...
.venv/bin/python -m keynonce_guard.cli serve    # --host 0.0.0.0 --port 8000 nếu cần
```

**Docker**: `docker compose up --build` rồi mở `http://127.0.0.1:8000`.

Cấu hình qua biến môi trường (xem `.env.example`):

| Biến | Mặc định | Ý nghĩa |
|---|---|---|
| `KEYNONCE_DB_PATH` | `data/keynonce_guard.db` | SQLite lưu scan/finding/evidence (không chứa secret) |
| `AI_ENABLED` | `false` | Bật giải thích bằng LLM; tắt thì dùng giải thích xác định |
| `AI_BASE_URL`, `AI_MODEL`, `AI_API_KEY` | — | Endpoint tương thích OpenAI; key chỉ đặt trong môi trường, không commit |

---

## 2. Dùng giao diện web

Thanh menu có 6 tab:

1. **Bắt đầu** — nút **Demo hệ thống có lỗ hổng** / **Demo hệ thống đã gia cố** chạy ngay bộ capture
   mẫu (không cần file). Bên dưới là số liệu đánh giá trên corpus của dự án.
2. **Pentest PCAP** — kéo thả nhiều `.pcap/.pcapng`, hoặc một `.zip`, cộng thêm (tùy chọn):
   - `sslkeylog.txt` (định dạng NSS: `CLIENT_RANDOM …`, `CLIENT_TRAFFIC_SECRET_0 …`) để giải mã TLS
     trong RAM;
   - `topology.json` để gán vai trò máy (ví dụ `{"10.0.0.5": "kms"}`).

   Giới hạn: 200 file, tổng 50 MiB, 1 triệu gói.
3. **Quét mã Python** — một `.py` hoặc `.zip` (≤ 5 MiB, ≤ 200 file Python).
4. **Telemetry** — file `.jsonl`, mỗi dòng có `event_id, timestamp, operation, algorithm,
   key_fingerprint, nonce_fingerprint, source_id`; fingerprint dạng `hmac-sha256:<64 hex>`.
   Trường thô `key/nonce/iv/secret` bị từ chối. Mẫu: `corpus/telemetry/`.
5. **Lịch sử scan** — mọi scan đã chạy; bấm để mở lại. Nút **Kiểm tra toàn vẹn evidence** xác minh
   chuỗi hash của evidence.
6. **Rule & tài liệu** — danh mục rule, ý nghĩa trạng thái, đường dẫn tài liệu và OpenAPI (`/docs`).

### Đọc trang kết quả

- **Release gate**: `PASS` / `CONDITIONAL` / `FAIL` — khuyến nghị xác định, **luôn cần người duyệt ký**.
  - `FAIL`: có finding high/critical đã xác nhận động, hoặc evidence bị sửa.
  - `CONDITIONAL`: còn finding medium/cần review, hoặc có giới hạn phân tích (phiên TLS không giải mã
    được, giao thức chỉ kiểm kê, mất gói).
  - `PASS`: không finding và không giới hạn nào trong phạm vi input.
- **Lỗ hổng phát hiện**: bấm một dòng để xem finding/evidence ID, cách khắc phục, truy vết
  Threat → Requirement, **CVE ứng viên** và **kỹ thuật MITRE ATT&CK**. Nút **Giải thích chi tiết** gọi
  AI (hoặc fallback xác định); AI không thể đổi status/severity/confidence.
- **Threat hunting (ATT&CK)**: giả thuyết săn tìm và cách loại trừ trường hợp lành tính.
- **Độ phủ giao thức** (PCAP): giao thức nào được phân tích sâu, giao thức nào **chỉ kiểm kê**
  (QUIC, Kerberos, IKE, SMB3, SIP…). Không có finding ≠ an toàn.
- **Giới hạn**, **content digest**, **config fingerprint**: dùng để tái lập và kiểm toán.
- Nút **Mở báo cáo HTML**, **JSON**, **SARIF**: tải báo cáo để nộp hoặc đưa vào CI (GitHub code
  scanning đọc được SARIF 2.1.0).

### Ý nghĩa trạng thái finding

| Status | Nghĩa |
|---|---|
| `dynamic_confirmed` | Quan sát trực tiếp trong input (capture/telemetry/fixture) |
| `static_suspicion` | Nghi vấn từ phân tích tĩnh, cần xác nhận |
| `needs_review` | Cần người duyệt (ví dụ: SSH chỉ *offer* thuật toán yếu; tên chứng chỉ lệch SNI) |
| `fixed` / `not_fixed` | Kết quả re-test sau khi sửa mã |
| `not_verified` (chỉ trong report) | Chuỗi evidence không hợp lệ nên không tin kết luận |

---

## 3. Dòng lệnh (CLI)

```bash
keynonce-guard serve [--host 127.0.0.1] [--port 8000]       # giao diện web + API
keynonce-guard demo [--output-dir reports]                    # scan 2 bundle demo, ghi report HTML
keynonce-guard capture-scan a.pcapng b.pcap bundle.zip [--keylog sslkeylog.txt] [--topology t.json] [--no-store]
keynonce-guard scan app.py | project.zip                      # quét mã Python
keynonce-guard report --scan-id CS-xxxx --format html|json|sarif --output out.html
keynonce-guard evaluate --corpus corpus/source                # đánh giá corpus mã nguồn
keynonce-guard evaluate-captures --corpus corpus/pcap         # đánh giá corpus PCAP
keynonce-guard ai-harness                                     # kiểm thử hợp đồng AI
keynonce-guard intel-sync [--nvd]                             # import CVE/ATT&CK từ nguồn chính
keynonce-guard docs                                           # sinh lại docs/RULES.md, TRACEABILITY.md
```

(Nếu chưa cài script `keynonce-guard`, dùng `python -m keynonce_guard.cli …`.)

---

## 4. Tự bắt capture từ hệ thống của bạn

Chỉ bắt traffic trên hệ thống **bạn sở hữu hoặc được phép kiểm thử**.

```bash
# Linux: bắt traffic giữa client, app server và KMS
sudo tcpdump -i any -w kx-session.pcapng 'host 10.0.0.5 or port 443 or port 22'
# Ghi keylog TLS từ client hỗ trợ NSS keylog (curl, Firefox, Chrome, Python ssl)
export SSLKEYLOGFILE=$PWD/sslkeylog.txt
curl https://app.lab.local/api/encrypt ...
```

Nên bắt nhiều file theo từng giai đoạn (trao đổi khóa, mã hóa/giải mã, lưu khóa vào KMS, khởi động lại
dịch vụ…) rồi tải **cùng lúc**: rule KN004 đối chiếu nonce lặp **xuyên file** (ví dụ bộ đếm nonce
reset sau restart).

---

## 5. Dữ liệu CVE / ATT&CK

Không có dữ liệu CVE/ATT&CK nào được gõ tay. Lệnh `keynonce-guard intel-sync` tải:

- bản ghi CVE JSON 5 từ **CVE List chính thức** (`CVEProject/cvelistV5`) — mô tả, CWE, CVSS (CNA/ADP),
  dải phiên bản bị ảnh hưởng;
- tùy chọn `--nvd`: NVD CVE API 2.0 (CVSS NVD + dải CPE `versionEndExcluding`);
- **MITRE ATT&CK Enterprise STIX 2.1** (`mitre-attack/attack-stix-data`) — tên, tactic, URL; kỹ thuật
  bị revoke được tự ánh xạ sang kỹ thuật thay thế qua quan hệ `revoked-by`.

Kết quả ghi vào `src/keynonce_guard/resources/threat_intel.json` kèm URL, thời điểm và SHA-256 của
từng bản ghi gốc. Phần do dự án tự định nghĩa chỉ là `intel_watchlist.json`: reason code nào liên quan
CVE nào, rule nào liên quan kỹ thuật nào, và giả thuyết hunt. Khi scan không có truy cập mạng; CVE chỉ
là **ứng viên** trừ khi phiên bản sản phẩm quan sát được (ví dụ banner `OpenSSH_9.3`) nằm trong dải
phiên bản lấy từ bản ghi gốc.

---

## 6. Xử lý sự cố

| Hiện tượng | Cách xử lý |
|---|---|
| `Loại tệp không được hỗ trợ` | Chỉ nhận `.pcap .pcapng .cap .zip` + keylog `.txt/.keylog/.keys/.log` + `topology.json` |
| `header capture không hợp lệ` | File không phải pcap/pcapng (kiểm tra magic) hoặc bị hỏng ngay đầu |
| Cảnh báo "capture bị cắt" | File bị cắt; phần trước đó vẫn được phân tích và ghi trong *Giới hạn* |
| Phiên TLS "không giải mã" | Thiếu keylog khớp `client_random`; chỉ kiểm tra handshake + nonce explicit |
| Không có finding | Xem bảng *Độ phủ giao thức* và *Giới hạn* trước khi kết luận |
| Muốn xóa dữ liệu | Dừng server và xóa file SQLite ở `KEYNONCE_DB_PATH` |
