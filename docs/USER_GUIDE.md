# Hướng dẫn sử dụng

## 1. Thu thập gì từ hệ thống

Lấy được gì thì nộp nấy. Bảng dưới xếp theo công sức thu thập.

| Thu gì | Cách lấy | Mở được |
|---|---|---|
| Chứng chỉ, khóa công khai | tệp `.pem`, `.crt`, `.der`, `.csr`, `.pub` trên máy chủ | K04, K09 |
| Cấu hình | `sshd_config`, cấu hình nginx/Apache, `openssl.cnf` | K07, K09 |
| Danh sách thư viện | `requirements.txt`, `package-lock.json`, `go.mod`, `pom.xml`, CycloneDX | K13 |
| Log truy cập khóa | CloudTrail, Azure Key Vault, GCP Audit, HashiCorp Vault, auditd, Sysmon | K12 |
| Mô tả bình thường | `baseline.yaml` (xem `examples/hunt/baseline.yaml`) | dấu hiệu “chủ thể lạ” của K12 |
| Gói tin | `tcpdump -i eth0 -s 0 -w phien.pcapng` | K07, K08, K09 |
| TLS key log | đặt `SSLKEYLOGFILE` cho client hoặc server trước khi bắt gói | K01, K05, K10, K11 |
| Danh mục khóa | xuất từ AWS KMS, Azure Key Vault, GCP KMS | K06 |
| Telemetry | ứng dụng ghi JSONL, **chỉ fingerprint**, không bao giờ ghi khóa hay nonce thật | K01, K02, K03, K06 |

Bắt gói cho đủ thì công cụ mới loại trừ được lỗi:

- `-s 0` (không cắt gói), cả hai chiều trên cùng một card, bắt **trước** khi client kết nối.
- Bản bắt thiếu (gói bị cắt, một chiều, vào giữa chừng, mất đoạn) vẫn được đọc và vẫn báo lỗi tìm
  thấy, nhưng mọi câu “không thấy” thành “mới kiểm một phần”.

Chỉ bắt gói trên hệ thống mà bạn được phép. TLS key log giải được mọi phiên đã bắt: giữ nó như giữ
khóa, và xóa sau khi phân tích.

## 2. Phân tích

```bash
keynonce-guard scan thu-thap/ --html bao-cao.html --json ket-qua.json
keynonce-guard scan thu-thap/ --baseline baseline.yaml
keynonce-guard scan thu-thap/ --fail-on FAIL      # mã thoát 1 nếu khuyến nghị là FAIL
keynonce-guard route thu-thap/                    # mỗi tệp được đọc như loại gì
keynonce-guard rules
```

Kết quả gồm:

1. **Khuyến nghị**: `FAIL` khi có lỗi mức cao đã đủ điều kiện khai thác hoặc chuỗi bằng chứng hỏng;
   `CONDITIONAL` khi còn phát hiện mở hoặc còn phần chưa kiểm được; còn lại là `PASS`.
2. **Bảng 13 luật**, mỗi dấu hiệu một trong bốn trả lời. “Không kiểm được” không phải là “sạch”.
3. **Phát hiện**: mã dấu hiệu, CWE, vị trí, mã bằng chứng, và khai thác được đến đâu
   (khai thác được · chưa chứng minh, kèm câu hỏi cần trả lời · trái chuẩn).
4. **Nên thu thập tiếp**: thứ mở được nhiều dấu hiệu còn mù nhất. Người dùng quyết định và thực hiện.

## 3. Duyệt và kiểm lại

```bash
keynonce-guard review F-xxxx --decision confirmed --reviewer an --reason "đã thử lại"
keynonce-guard review F-xxxx --decision accepted_risk --reviewer an --reason "..." --expires-at 2027-06-01
keynonce-guard compare BD-lần-trước BD-lần-sau
```

Quyết định được nối vào chuỗi bằng chứng, không sửa phát hiện gốc. Khi so hai lần quét, loại đầu vào
không nộp lại thì không được coi là đã sửa.

## 4. Trang web

```bash
keynonce-guard serve                       # http://127.0.0.1:8000
KNG_API_TOKEN=... keynonce-guard serve --host 0.0.0.0
```

Nghe ngoài máy mà không đặt token (từ 16 ký tự) thì máy chủ không khởi động.

## 5. Giải thích bằng LLM (tùy chọn, mặc định tắt)

Đặt `AI_ENABLED=true`, `AI_API_KEY`, `AI_MODEL` (và `AI_BASE_URL` nếu không dùng OpenAI), rồi
`keynonce-guard explain F-xxxx`. LLM chỉ nhận phát hiện và bằng chứng đã làm sạch. Câu trả lời viện
dẫn mã bằng chứng không có thật hoặc đổi kết luận thì bị bỏ; `keynonce-guard ai-harness` kiểm các
rào chắn đó. LLM không quyết định phát hiện nào.

## 6. Biến môi trường

Xem `.env.example`. `KNG_OFFLINE=true` để không gọi OSV/KEV; `KEYNONCE_DB_PATH` đổi nơi lưu bằng
chứng; `KNG_MAX_CAPTURE_MB` giới hạn dung lượng nộp.
