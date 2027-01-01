# Hướng dẫn sử dụng KeyNonce Guard

KeyNonce Guard kiểm thử an toàn quản lý **khóa, nonce/IV, RNG và kênh mã hóa** từ ba loại input:

| Input | Dùng khi | Kết quả |
|---|---|---|
| Nhiều file **PCAP/PCAPNG** (hoặc ZIP) bắt từ hệ thống, kèm `sslkeylog.txt` nếu có | Pentest hệ thống đang chạy: trao đổi khóa, mã hóa/giải mã, lưu khóa vào KMS, SSH, credential | Lỗ hổng quan sát trực tiếp trong traffic (`dynamic_confirmed`) hoặc cần review |
| Mã nguồn **Python**, **Java**, **JavaScript/TypeScript** (`.py`, `.java`, `.js`, `.mjs`, `.cjs`, `.jsx`, `.ts`, `.mts`, `.cts`, `.tsx`, hoặc gói `.zip`, `.whl`, `.tar.gz`) | Review trước khi đưa lên production | Nghi vấn tĩnh (`static_suspicion`) có vị trí dòng |
| **Telemetry JSONL** (chỉ HMAC fingerprint) | Hệ thống production không được phép gửi traffic/secret | Xác nhận lặp cặp key/nonce |

Nội dung tải lên chỉ được **parse**, không bao giờ được import hoặc thực thi. Key, nonce, mật khẩu,
token và keylog chỉ tồn tại trong RAM của một lần scan; nơi khác chỉ có HMAC fingerprint ngẫu nhiên
theo scan.

## Mục lục

- [1. Cài đặt và khởi chạy](#1-cài-đặt-và-khởi-chạy)
- [2. Đánh giá một bản phát hành (luồng chính)](#2-đánh-giá-một-bản-phát-hành-luồng-chính)
- [3. Dòng lệnh (CLI)](#3-dòng-lệnh-cli)
- [4. Tự bắt capture từ hệ thống của bạn](#4-tự-bắt-capture-từ-hệ-thống-của-bạn)
  - [4.1. Chạy chương trình nhiều lần: cho tool biết tệp nào thuộc lần chạy nào](#41-chạy-chương-trình-nhiều-lần-cho-tool-biết-tệp-nào-thuộc-lần-chạy-nào)
  - [4.2. Tải cả bộ: PCAP + log + SBOM trong một lần](#42-tải-cả-bộ-pcap--log--sbom-trong-một-lần)
- [5. Quét hệ thống thật: probe endpoint và file cấu hình](#5-quét-hệ-thống-thật-probe-endpoint-và-file-cấu-hình)
  - [5.1. Viết scope (bắt buộc, deny-by-default)](#51-viết-scope-bắt-buộc-deny-by-default)
  - [5.2. Chạy probe](#52-chạy-probe)
  - [5.3. Quét file cấu hình](#53-quét-file-cấu-hình)
  - [5.4. Thư viện / phụ thuộc có CVE (SBOM, lockfile)](#54-thư-viện--phụ-thuộc-có-cve-sbom-lockfile)
  - [5.5. Threat hunting trên audit log thật](#55-threat-hunting-trên-audit-log-thật)
  - [5.6. Người duyệt ký, kiểm tra lại sau khi sửa và chạy trong CI](#56-người-duyệt-ký-kiểm-tra-lại-sau-khi-sửa-và-chạy-trong-ci)
  - [5.7. Quy trình dùng trên hệ thống thật, từ đầu đến cuối](#57-quy-trình-dùng-trên-hệ-thống-thật-từ-đầu-đến-cuối)
  - [5.8. Ký checkpoint evidence (chống sửa DB)](#58-ký-checkpoint-evidence-chống-sửa-db)
  - [5.9. Vòng đời khóa từ KMS / Key Vault](#59-vòng-đời-khóa-từ-kms--key-vault)
- [6. Dữ liệu CVE / ATT&CK](#6-dữ-liệu-cve--attck)
- [7. Xử lý sự cố](#7-xử-lý-sự-cố)
- [8. Giao diện web: các tab quét lẻ](#8-giao-diện-web-các-tab-quét-lẻ)
- [9. Telemetry trạng thái khóa/nonce (KN026–KN030)](#9-telemetry-trạng-thái-khóanonce-kn026kn030)
- [10. Phân tích Java (JCA)](#10-phân-tích-java-jca)
- [11. Phân tích JavaScript và TypeScript (Node.js)](#11-phân-tích-javascript-và-typescript-nodejs)
- [12. Lỗi cần đọc hai câu lệnh cùng lúc](#12-lỗi-cần-đọc-hai-câu-lệnh-cùng-lúc)
- [13. Thuật toán và tham số trong mã Python](#13-thuật-toán-và-tham-số-trong-mã-python)
- [14. Bật giải thích bằng LLM](#14-bật-giải-thích-bằng-llm)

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

**Docker**: tạo `.env` cạnh `compose.yaml` với `KNG_API_TOKEN=<chuỗi ngẫu nhiên ≥ 16 ký tự>` (ví
dụ `python -c "import secrets; print(secrets.token_urlsafe(32))"`), rồi `docker compose up --build`
và mở `http://127.0.0.1:8000`. Trình duyệt hỏi token một lần và đổi nó thành cookie HttpOnly.

**Mở ra ngoài máy (LAN, server).** `serve --host` khác `127.0.0.1` sẽ từ chối khởi động nếu chưa đặt
`KNG_API_TOKEN`. Mọi lời gọi `/api/` khi đó cần `Authorization: Bearer <token>` (hoặc cookie sau khi
đăng nhập trên giao diện). `/health` và trang giao diện không cần token vì không chứa dữ liệu. Token
là khóa dùng chung của người vận hành, **không** phải danh tính từng người: tên người duyệt trong
review vẫn là tên người đó tự gõ. Chạy sau reverse proxy có TLS để token không đi dạng rõ.

Cấu hình qua biến môi trường (xem `.env.example`):

| Biến | Mặc định | Ý nghĩa |
|---|---|---|
| `KEYNONCE_DB_PATH` | `data/keynonce_guard.db` | SQLite lưu scan/finding/evidence (không chứa secret) |
| `AI_ENABLED` | `false` | Bật giải thích bằng LLM; tắt thì dùng giải thích xác định |
| `AI_BASE_URL`, `AI_MODEL`, `AI_API_KEY` | — | Endpoint tương thích OpenAI; key chỉ đặt trong môi trường, không commit |
| `KNG_API_TOKEN` | — | Bắt buộc khi bind ngoài loopback (≥ 16 ký tự); bật kiểm tra token cho `/api/` |
| `KNG_OFFLINE` | `false` | Không gọi OSV/KEV/NVD; chỉ dùng cache và snapshot đã ghim |
| `KNG_SCOPE_FILE` | — | `scope.yaml` phía server, bật probe từ giao diện |

---

## 2. Đánh giá một bản phát hành (luồng chính)

Câu hỏi được trả lời: **bản build này đã đủ bằng chứng để phát hành chưa?**

```bash
keynonce-guard assess goi-bang-chung/ --html bao-cao.html
```

Hoặc mở tab **Đánh giá phát hành**, kéo thả ZIP hay chọn cả thư mục. Thử ngay với hai gói mẫu trong
`examples/assessment/`: `release-1.4.0.zip` (FAIL) và `release-1.4.1.zip` (PASS khi có mạng).

### Đầu vào

Một thư mục hoặc ZIP. Tool nhận loại tệp theo tên và nội dung, nên cách đặt thư mục là tùy bạn, trừ
`run1/`, `run2/`: mỗi lần chạy dịch vụ để riêng một thư mục.

```text
target.yaml              hệ thống, phiên bản, commit, môi trường, người cho phép, hạn
src/                     mã nguồn .py, .java, .js, .ts
requirements.txt         hoặc SBOM CycloneDX/SPDX, lockfile
config/                  nginx.conf, ssl.conf, sshd_config
keys/inventory.yaml      hoặc bản export KMS, chỉ metadata
telemetry/*.jsonl        sự kiện khóa/nonce, chỉ có HMAC fingerprint
run1/ run2/              PCAP và sslkeylog.txt trước và sau khi khởi động lại dịch vụ
logs/                    CloudTrail, Key Vault, GCP, Vault, auditd, Sysmon, kèm baseline.yaml
reports/*.xml            JUnit XML từ test mật mã của nhóm phát triển
```

`target.yaml`:

```yaml
name: payment-api
version: 1.4.1
commit: 9f2c1e7                      # hoặc image_digest: sha256:...
environment: staging                 # lab, staging, pre-production
authorized_by: Nguyễn Văn A
expires_at: 2027-01-31
tests:                               # tên test trong JUnit XML
  known_answer: [test_gcm_known_answer]
  tamper_rejected: [test_modified_tag_is_rejected]
  restart: [test_nonce_after_restart]
  concurrency: [test_nonce_across_workers]
not_applicable:                      # tùy chọn, luôn hiện trong lý do của cổng phát hành
  C13: dịch vụ không dùng KMS hay secret store
```

`target.yaml` sai, thiếu người cho phép hoặc hết hạn thì tool dừng trước khi phân tích và ghi nhật ký.
Không có tệp này thì tool vẫn phân tích thụ động, nhưng kết luận tốt nhất là CONDITIONAL.

### Mười bước

| Bước | Vào | Ra |
|---|---|---|
| 1. Xác nhận phạm vi | `target.yaml` | Được phép chạy, hoặc dừng |
| 2. Kiểm kê | Mọi tệp | Loại từng tệp, thư viện mật mã mã nguồn đang dùng |
| 3. Lập kế hoạch | SR-01–SR-08, loại tệp có sẵn | 16 kiểm tra: chạy được, thiếu đầu vào, không áp dụng |
| 4. Phân tích tĩnh và cấu hình | Mã nguồn, cấu hình, danh mục khóa | Phát hiện kèm CWE |
| 5. Phân tích hành vi lúc chạy | PCAP, telemetry, JUnit XML | Phát hiện quan sát trực tiếp, kết quả test |
| 6. Đối chiếu CVE và KEV | SBOM hoặc lockfile | CVE đúng phiên bản |
| 7. Săn tìm | Log truy cập, baseline | Giả thuyết kèm ATT&CK |
| 8. Hợp nhất bằng chứng | Mọi phát hiện | Vấn đề gộp theo nhóm lỗi, mức tin cậy, mâu thuẫn |
| 9. Sửa và kiểm tra lại | Lần đánh giá trước | Đã sửa, còn lại, mới, chưa kiểm tra lại |
| 10. Cổng phát hành | 16 kiểm tra, mâu thuẫn | PASS, CONDITIONAL hoặc FAIL, rồi người duyệt ký |

### Bốn nhóm phát hiện

Mỗi phát hiện thuộc đúng một nhóm. Chỉ nhóm đầu được gọi là lỗi.

| Nhóm | Khi nào | Báo cáo ghi gì |
|---|---|---|
| **Lỗi khai thác được** | Thấy trực tiếp trong PCAP, telemetry hoặc danh mục khóa, hay đã được người duyệt xác nhận | Kẻ tấn công ở đâu, lấy được gì, cần điều kiện gì, căn cứ nào |
| **Nghi là lỗi, chờ người xác nhận** | Mã nguồn cho thấy đủ đường tấn công, nhưng chưa rõ bản đang chạy có dùng đúng giá trị đó không | Như trên, kèm câu hỏi cần trả lời |
| **Cần xác minh** | Chỗ yếu là thật, nhưng còn thiếu một dữ kiện để biết có khai thác được không | Câu hỏi người duyệt phải trả lời |
| **Ghi nhận, không phải lỗi** | Mã test, ví dụ, chỉ giải mã định dạng cũ, MD5 làm mã kiểm, khóa sinh mới mỗi lần gọi | Lý do không phải lỗi |

Nhóm được tính bằng luật cố định từ chính bằng chứng của phát hiện, không dùng AI, và không đổi status,
severity hay confidence. Người duyệt chọn `confirmed` thì phát hiện chuyển sang nhóm đầu; chọn
`false_positive` thì chuyển sang nhóm ghi nhận.

Phát hiện chỉ dựa vào mã nguồn không bao giờ tự vào nhóm đầu. Đo mù trên 18.333 gói PyPI lạ, 61 trong 125 chỗ
thuộc nhóm nghi ngờ là điểm yếu thật (`docs/evidence/exploitability.json`), nên hãy đọc lại từng chỗ trước
khi xác nhận hoặc báo cho dự án khác.

Với PCAP, các trường hợp sau nằm ở nhóm "Cần xác minh": mật khẩu bị máy chủ từ chối hoặc capture không có câu trả lời
của máy chủ, khóa API của trang web, community SNMP không ai trả lời, phiên nằm trọn trong một máy, cookie phiên chưa
rõ đã đăng nhập hay chưa, token bị trả 401/403, đăng nhập SMB với tư cách khách, khối PEM không giải mã được thành khóa.
Vòng đo mù mới nhất, 1.128 capture chưa từng thấy: 59 trong 70 mục của nhóm đầu là điểm yếu thật (84%, khoảng tin cậy
74–91%). Ở vòng trước, nguồn có nhiều máy quét và mã tấn công hơn, chỉ 48 trong 83 (58%;
`docs/evidence/blind-exploitability.json`). Vì vậy **phải mở gói tin được chỉ ra trước khi kết luận**. Các kiểu báo nhầm đã gặp:

- gói dựng sẵn để thử công cụ khác, ví dụ phản hồi NTLM toàn số 0;
- chữ `BEGIN PRIVATE KEY` nằm trong một chương trình, không phải khóa;
- một lần đoán mật khẩu bị từ chối, hoặc capture dừng trước câu trả lời;
- đăng nhập vào một đường dẫn không tồn tại (404).

Các trường hợp sau công cụ tự nhận ra và để ở "Cần xác minh":

| Mã lý do | Nghĩa |
|---|---|
| `ATTACK_STRING_SENT_AS_LOGIN` | Ô đăng nhập chứa chuỗi tấn công (Log4Shell, SQL injection, XSS) |
| `LOGIN_SENT_BACK_BY_SERVER` | Máy chủ chuyển về trang đăng nhập hoặc trang lỗi |
| `PASSWORD_WITHOUT_ITS_ACCOUNT` | Có mật khẩu nhưng không thấy tài khoản, nên chưa loại trừ FTP ẩn danh |
| `VALUE_NAMED_KEY_IN_FORM` | Trường tên `key`, chưa rõ giá trị có phải khóa không |
| `R_COMMAND_NOT_ACCEPTED_IN_CAPTURE` | rsh, rlogin, rexec không được máy chủ chấp nhận |

Bộ mã TLS yếu mà bắt tay bị bỏ dở cũng nằm ở nhóm này, vì chưa có phiên nào bị lộ.

**Nhờ người khác chấm lại.** Cần có `tshark`:

```bash
python scripts/label_kit.py make thu-muc-pcap/ --count 60 --out cham
python scripts/label_kit.py score cham/key.json ket-qua-cham.csv
```

Gửi `cham/page.html` cho người chấm, giữ lại `key.json`. Trang chạy offline, đã che mật khẩu, khóa, email và nội dung thư, và không
hiện kết luận của công cụ. Trang vẫn chứa địa chỉ IP và tên máy trong capture, nên chỉ gửi cho người được phép xem.

### Đọc kết quả

- **FAIL**: một kiểm tra bị vi phạm. Có phát hiện high/critical quan sát trực tiếp và khai thác được, hoặc
  được người duyệt xác nhận, CVE thuộc CISA KEV, test khai báo bị trượt, hoặc lỗi chặn phát hành lần trước chưa được
  kiểm tra lại.
- **CONDITIONAL**: chưa vi phạm, nhưng còn thiếu tệp, còn phát hiện chờ duyệt, còn mâu thuẫn giữa các
  nguồn, hoặc có rủi ro được chấp nhận. Mục "Cần làm để đạt PASS" ghi rõ phải nộp gì.
- **PASS**: đủ bằng chứng cho mọi kiểm tra và không còn phát hiện mở. Chỉ đúng với bộ tệp đã nộp.

Mức tin cậy dựa trên loại bằng chứng: quan sát trực tiếp, nhiều nguồn cùng chỉ ra, một nguồn, giả thuyết.

Tool báo mâu thuẫn khi hai đầu vào không thể cùng đúng: cấu hình cấm giao thức yếu nhưng PCAP cho thấy đã
dùng; khóa đã ngừng trong danh mục nhưng telemetry vẫn thấy dùng; mã nguồn dùng thư viện không có trong
SBOM; test khởi động lại đạt nhưng nonce vẫn lặp. Để so khóa, `key_id_hash` trong telemetry phải là key ID
hoặc `sha256:` kèm SHA-256 của key ID.

### Sửa, đánh giá lại và ký

```bash
keynonce-guard assess goi-moi/ --previous AS-xxxxxxxxxxxx
keynonce-guard assess-sign AS-yyyyyyyyyyyy --decision approve --reviewer "Tên" --reason "Lý do"
```

Không ký duyệt được khi gate là FAIL hoặc còn phát hiện high/critical chưa duyệt. Nếu kết quả đổi sau khi
ký, chữ ký bị đánh dấu không còn khớp. Trong CI, `assess` trả mã 0 khi đạt, 1 khi FAIL (thêm
`--fail-on CONDITIONAL` để chặt hơn), 2 khi không chạy được.

---

## 3. Dòng lệnh (CLI)

```bash
keynonce-guard serve [--host 127.0.0.1] [--port 8000]       # giao diện web + API
keynonce-guard assess goi-bang-chung/ [--previous AS-xxxx] [--html r.html] [--json r.json]  # luồng chính
keynonce-guard demo [--output-dir reports]                    # scan 2 bundle demo, ghi report HTML
keynonce-guard capture-scan a.pcapng b.pcap bundle.zip [--keylog sslkeylog.txt] [--topology t.json] [--no-store]
keynonce-guard scan app.py | App.java | app.js | project.zip  # quét mã Python/Java/JavaScript/TypeScript
keynonce-guard report --scan-id CS-xxxx --format html|json|sarif --output out.html
keynonce-guard evaluate --corpus corpus/source                # đánh giá corpus mã nguồn
keynonce-guard evaluate-captures --corpus corpus/pcap         # đánh giá corpus PCAP
keynonce-guard ai-harness                                     # kiểm thử hợp đồng AI
python scripts/evaluate_injection.py --output docs/evidence/prompt-injection-evaluation.json  # E8: prompt injection
keynonce-guard intel-sync [--nvd]                             # import CVE/ATT&CK từ nguồn chính
keynonce-guard docs                                           # sinh lại docs/RULES.md, TRACEABILITY.md
keynonce-guard probe --scope scope.yaml [--target host:port] [--save-captures dir] [--report html --output r.html]
keynonce-guard config-scan sshd_config nginx.conf ssl.conf    # quét file cấu hình (hoặc một .zip)
keynonce-guard posture-scan main.tf deploy.yaml server.pem    # Terraform, Kubernetes/Istio, Dockerfile, chứng chỉ, CSR, CRL, khóa công khai (tệp, thư mục hoặc .zip)
keynonce-guard audit [--limit 50]                             # nhật ký mọi kết nối được phép / bị từ chối
keynonce-guard sbom-scan sbom.json package-lock.json [--offline]  # phụ thuộc có CVE (OSV + CISA KEV)
keynonce-guard evaluate-cve [--output docs/evidence/cve-temporal-evaluation.json]  # E4/E5: xếp hạng, độ cũ của snapshot, chia theo thời gian
keynonce-guard evaluate-deps [--output docs/evidence/deps-evaluation.json]  # E4: version-aware vs name-only
keynonce-guard hunt-scan logs… [--baseline baseline.yaml]      # hunting CloudTrail/Key Vault/GCP/Vault/auditd/Sysmon
keynonce-guard telemetry-scan events.jsonl       # nonce/khóa/token: restart, fork, entropy boot, hết hạn
keynonce-guard rng-corpus --out DIR [--scale 8]   # sinh lại corpus D1 (chỉ manifest nằm trong repo)
keynonce-guard evaluate-rng [--output docs/evidence/rng-evaluation.json]  # E1; nhánh ML cần pip install -e '.[ml]'
keynonce-guard evaluate-hunt [--output docs/evidence/hunt-evaluation.json]  # E6: luật trên 25 tình huống có đối chứng
keynonce-guard evaluate-hunt --arms [--cloudtrail DIR]  # E6: so luật, mô hình bất thường và cả hai; cần pip install -e '.[ml]'
python scripts/evaluate_java.py CRYPTOAPI_DIR [CAMBENCH_DIR] --output docs/evidence/java-benchmark.json  # E2: benchmark Java
python -I scripts/sample_npm.py PROTOCOL.json EXCLUDE.txt OUT_DIR LIST.json   # rút gói npm, chỉ tải và giải nén
python scripts/evaluate_js.py scan|sites|mutants OUT_DIR OUT.json             # đo analyzer JavaScript, không chạy gói
python scripts/run_npm_lab.py WORK OUT.json --scan SCAN.json --list LIST.json # chạy thử gói npm trong vùng cô lập (cần root)
pip install -e '.[eval]' && python -I scripts/baseline_bandit.py docs/evidence/baseline-comparison.json [--benchmark DIR]  # E2: Bandit baseline
keynonce-guard bundle-scan evidence/ [--offline] [--baseline b.yaml]  # PCAP + log + SBOM, ghép theo lần chạy (§4.2)
keynonce-guard review --finding F-… --decision confirmed|false_positive|accepted_risk|fixed --reviewer … --reason … [--expires YYYY-MM-DD]
keynonce-guard compare --baseline SB-… --rescan SB-…            # đã sửa / mới / vẫn còn / chưa kiểm tra lại
keynonce-guard ci evidence/ --fail-on FAIL|CONDITIONAL [--sarif out.sarif]  # mã thoát 0/1/2 cho CI
keynonce-guard key-scan keys-aws.json gcp-keys.json inventory.yaml [--max-rotation-days 365]  # vòng đời khóa (§5.9)
keynonce-guard evidence-keygen --out ~/kng-keys                 # khóa ML-DSA-87 ký checkpoint (§5.8)
keynonce-guard evidence-checkpoint --key …/evidence-signing.key --out cp.json
keynonce-guard evidence-verify --checkpoint cp.json --public-key …/evidence-signing.pub  # 0 hợp lệ / 1 bị sửa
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

Khi các chặng nội bộ cũng dùng TLS, hãy đặt `SSLKEYLOGFILE` cho cả dịch vụ Python trên staging và nộp tệp đó với tên
kết thúc bằng `sslkeylog.txt`. Thiếu nó, kiểm tra C06 và C08 báo "chưa đủ bằng chứng". Không bật trên production.

Nên bắt nhiều file theo từng giai đoạn (trao đổi khóa, mã hóa/giải mã, lưu khóa vào KMS, khởi động lại
dịch vụ…) rồi tải **cùng lúc**: rule KN004 đối chiếu nonce lặp **xuyên file** (ví dụ bộ đếm nonce
reset sau restart).

Khóa và thông tin xác thực trên đường truyền:

- **KN018**: thông tin xác thực đi dạng rõ. Ngoài `Authorization`, công cụ nhận các header như `X-Vault-Token`,
  `X-Auth-Token`, `Private-Token`, `Api-Key`; bỏ qua token CSRF, phân trang và theo dõi.
- **KN018** cũng báo giá trị secret gửi tới (`STORED_SECRET_SENT_IN_CLEARTEXT`) hoặc trả về từ
  (`STORED_SECRET_RETURNED_IN_CLEARTEXT`) kho bí mật: Vault (KV, cubbyhole, transit), Barbican, AWS Secrets Manager,
  Kubernetes Secret. Danh sách, phiên bản, cấu hình và bản mã không bị báo.
- **KN009**: khóa đi dạng rõ, gồm khóa mà API khai là khóa và mọi giá trị trùng với khóa đó trong cùng lần nộp.
- **KN018** còn đọc mật khẩu của FTP, POP3, IMAP, SMTP (SASL PLAIN và LOGIN), LDAP, MQTT, NNTP, IRC, XMPP, SQL Server,
  proxy HTTP, SOCKS5, Telnet và chuỗi community của SNMP v1/v2c. FTP ẩn danh không bị báo (RFC 1635). HTTP Digest chỉ ở mức
  cần duyệt, vì lộ hàm băm chứ không lộ mật khẩu.
- **KN010** đọc cả TLS bắt đầu giữa kết nối (STARTTLS, PostgreSQL, HTTP CONNECT) và SSLv2. Khi chỉ thấy phía máy khách và
  máy khách chỉ hỗ trợ dưới TLS 1.2, phát hiện ở mức cần duyệt.
- **KN038**: VPN IPsec (IKE) hoặc Kerberos dùng thuật toán yếu: IKEv1, aggressive mode với khóa chia sẻ, DES/3DES, MD5,
  nhóm DH dưới 2048 bit; vé Kerberos mã hóa bằng RC4 hoặc DES, kể cả vé gửi trong SMB, LDAP và HTTP Negotiate. Với IKE,
  câu trả lời của máy chủ quyết định; chỉ có lời đề nghị của máy khách thì ở mức cần duyệt.
- **KN018** báo cookie đăng nhập (`LOGIN_COOKIE_IN_CLEARTEXT`) và cookie phiên (`SESSION_COOKIE_IN_CLEARTEXT`) đi qua HTTP.
- **KN039**: giao thức xác thực hoặc mã hóa đường truyền đã lỗi thời: NTLMv1, LM, MS-CHAP, LEAP (DES), WEP và TKIP (RC4), lớp
  bảo mật cũ của RDP, xác thực VNC, RADIUS thiếu Message-Authenticator (CVE-2024-3596), TACACS+, định tuyến, TCP và NTP dùng MD5 có
  khóa, DNSSEC ký bằng SHA-1. Phản hồi có thể đoán ngoại tuyến (NTLMv2, CHAP, CRAM-MD5, EAP-MD5, MySQL, PostgreSQL) ở mức cần duyệt.
- Lưu lượng trong VLAN, PPPoE, MPLS, VXLAN, GENEVE, GRE, ERSPAN, L2TP, IP-in-IP, GTP-U và Wi-Fi không mã hóa được mở
  ra để đọc; phân mảnh IPv4 và IPv6 được ghép lại; nếu mảnh sau bị mất, phần đầu vẫn được đọc. TLS trong OpenVPN được đọc, trừ khi dùng tls-crypt. Nếu tệp có gói mang giờ trước năm 2000, công cụ không
  kết luận về hạn chứng chỉ của các gói đó và nêu cảnh báo.
- **KN037**: khóa hoặc mật khẩu nằm trong URL, kể cả khi có TLS, vì URL bị ghi vào log và lịch sử trình duyệt.

### 4.1. Chạy chương trình nhiều lần: cho tool biết tệp nào thuộc lần chạy nào

Nhiều tệp **không** đồng nghĩa nhiều lần chạy. Tool chỉ gán lần chạy khi bundle nói rõ, theo thứ tự ưu
tiên sau:

1. **`runs.json`** đặt cùng các tệp: `{"runs": {"build-7-a": ["client.pcapng", "server.pcapng"]}}`.
2. **Mỗi lần chạy một thư mục** trong ZIP, ví dụ `run1/…`, `run2/…`, `run3/…`. Tệp trùng tên giữa các
   lần chạy vẫn được phân biệt.
3. **Tên tệp có `run-N` / `run_N` / `lanN`**, ví dụ `capture_run-2_client.pcapng`.

Kết quả có mục **Lần chạy**: số lần chạy, các tệp và số gói của từng lần, finding nằm ở lần nào, finding
lặp ở mọi lần hay chỉ ở một số lần.

- Nếu không có căn cứ nào ở trên, báo cáo ghi "chưa xác định được lần chạy" và vẫn phân tích từng tệp.
- Phân tích chéo (ví dụ nonce lặp sau restart) vẫn chạy trên toàn bộ tệp.
- Tệp trùng nội dung (cùng SHA-256) chỉ được phân tích một lần để không đếm trùng finding. Tệp bị
  bỏ qua được liệt kê trong phần giới hạn.

### 4.2. Tải cả bộ: PCAP + log + SBOM trong một lần

Khi mỗi lần chạy có cả capture lẫn log, đặt chúng chung một thư mục:

```text
evidence.zip
├── run1/  client.pcapng  sslkeylog.txt  audit.log
├── run2/  client.pcapng  cloudtrail.json
└── requirements.txt          (SBOM/lockfile: ngữ cảnh phiên bản, không phải một lần chạy)
```

Tải ZIP ở thẻ **Tải cả bộ** trên trang Bắt đầu, hoặc chạy:

```bash
keynonce-guard bundle-scan evidence/        # thư mục hoặc .zip; giữ run1/, run2/ làm mã lần chạy
```

- Tool tách tệp theo loại. PCAP/keylog đi vào phân tích capture. CloudTrail, Key Vault, GCP,
  auditd và Sysmon đi vào hunting. SBOM/lockfile đi vào tra CVE. File cấu hình (nhận ra qua
  directive như `Ciphers`, `ssl_protocols`, `SSLProtocol`) đi vào quét cấu hình. Giống SBOM, cấu
  hình là ngữ cảnh, không tính là một lần chạy.
- Mỗi phần thành một scan riêng, có báo cáo và evidence chain riêng.
- Lần chạy được gán **một lần cho cả PCAP và log**, nên `run2` của PCAP và `run2` của log là cùng
  một lần chạy.
- Bảng "Theo lần chạy" hiện từng lần với số gói, số sự kiện và số finding của mỗi nguồn. Lần chạy
  chỉ có một nguồn bị đánh dấu, gate gộp không thể là PASS, và tool không suy ra nguồn còn thiếu.
- Với mỗi lần chạy có cả hai nguồn, tool so khoảng thời gian của gói tin và của sự kiện log. Lệch
  quá 10 phút thì cột "Thời gian PCAP ↔ log" báo đỏ và gate gộp không PASS, vì có thể đã ghép nhầm
  nguồn hoặc đồng hồ hai máy lệch nhau. Tool chỉ cảnh báo, không tự ghép lại.
- Bundle được lưu lại. Mở lại ở tab **Lịch sử scan → Bộ dữ liệu đã tải cả bộ**.
- Gate gộp là gate xấu nhất của các phần. Phần không phân tích được (ví dụ log không nhận dạng)
  được ghi rõ, các phần khác vẫn chạy.

---

## 5. Quét hệ thống thật: probe endpoint và file cấu hình

Dùng khi bạn có một hệ thống staging/production **được phép kiểm thử** và muốn biết nó thực sự cho phép
gì, thay vì chỉ phân tích capture có sẵn.

### 5.1. Viết scope (bắt buộc, deny-by-default)

Sao chép `examples/scope.example.yaml` rồi sửa. Các trường bắt buộc:

| Trường | Ý nghĩa |
|---|---|
| `name`, `authorized_by` | Tên đợt kiểm thử và **ai đã cho phép** (ticket, email phê duyệt). |
| `expires_at` | Hết hạn thì mọi probe bị từ chối. |
| `targets[].host` | Tên miền (khớp chính xác), IP hoặc CIDR ≤ 1024 địa chỉ. Không cho wildcard. |
| `targets[].ports`, `protocols` | Port và giao thức (`tls`, `ssh`) được phép. |
| `rate_limit_per_second`, `max_connections`, `timeout_seconds` | Giới hạn tải lên hệ thống đích. |

Tên miền được phân giải **một lần** khi kiểm tra scope và probe kết nối đúng địa chỉ đó. Target ngoài
scope không có kết nối nào được mở. Mọi quyết định (allow/deny/stop) đều được ghi vào audit log.

### 5.2. Chạy probe

```bash
keynonce-guard probe --scope my-scope.yaml --save-captures evidence/ --report html --output probe.html
```

Mỗi endpoint TLS được thử:
- một handshake thật bằng thư viện TLS của hệ điều hành (TLS 1.3 và TLS 1.2). Key log của **chính
  phiên probe** chỉ nằm trong RAM, để đọc được certificate TLS 1.3;
- các ClientHello chỉ đề nghị SSLv3, TLS 1.0, TLS 1.1, RC4, 3DES, EXPORT/DES, NULL/anon, RSA key
  transport hoặc DHE. Probe đọc phản hồi của server rồi đóng kết nối.

Endpoint SSH chỉ được đọc banner + KEXINIT, không trao đổi khóa và không đăng nhập. Version trong
banner (ví dụ `OpenSSH_8.2p1`) được đối chiếu với affected range của CVE.

Byte thật của mọi kết nối được ghi thành file `.pcapng` (mở được bằng Wireshark). File đó đi qua đúng
pipeline phân tích capture, nên finding, CVE/ATT&CK, report và release gate giống hệt khi upload PCAP.

Trên giao diện web, tab **Quét hệ thống** chỉ chạy probe khi người vận hành máy chủ đặt
`KNG_SCOPE_FILE`. Người dùng web không tự tải scope lên được, nên không thể biến công cụ thành máy quét
tùy ý:

```bash
KNG_SCOPE_FILE=/etc/keynonce/scope.yaml keynonce-guard serve
```

### 5.3. Quét file cấu hình

Kéo thả `sshd_config`, `nginx.conf`, `ssl.conf`/`httpd.conf`, `openssl.cnf` (hoặc một `.zip`) vào tab
**Quét hệ thống**, hoặc dùng `keynonce-guard config-scan`. File chỉ được đọc như văn bản. Finding cấu
hình có status `static_suspicion`, nghĩa là cấu hình *cho phép*. Hãy xác nhận bằng probe hoặc capture.
Có sẵn ví dụ yếu/cứng trong `examples/configs/`.

### 5.4. Thư viện / phụ thuộc có CVE (SBOM, lockfile)

Tool tìm thư viện mật mã/xác thực đang dùng version có lỗ hổng đã công bố. Ví dụ: `cryptography`,
`pyjwt`, `paramiko`, `node-forge`, `jsonwebtoken`, `golang.org/x/crypto`, BouncyCastle, Log4j.

1. Lấy inventory thật của hệ thống. Có thể dùng một trong các nguồn sau:
   - Lockfile có sẵn trong repo: `requirements.txt` (chỉ dòng `==`), `poetry.lock`,
     `Pipfile.lock`, `package-lock.json`, `go.mod`, `pom.xml`.
   - SBOM sinh bằng `syft dir:. -o cyclonedx-json > sbom.json`.
   - SBOM của container: `syft <image> -o cyclonedx-json`, hoặc `cyclonedx-py` / `cyclonedx-npm`
     (SPDX JSON cũng được).
2. Upload ở tab **Quét hệ thống → 3. Thư viện / phụ thuộc**, hoặc chạy:

```bash
keynonce-guard sbom-scan sbom.json package-lock.json      # online: tra OSV + CISA KEV
keynonce-guard sbom-scan --offline requirements.txt       # chỉ dùng cache + snapshot đã ghim
```

Máy chủ web chạy trong mạng kín thì đặt `KNG_OFFLINE=1` để không gọi ra ngoài.

**Độ phủ.** Thẻ "Độ phủ" trong trang kết quả cho biết bao nhiêu mục khai báo đã thực sự được
đối chiếu advisory, ví dụ `4/258 (1,55%)`. Thẻ cũng đếm riêng mục chưa tra được (offline và
không có trong snapshot), mục không ghim version và mục SBOM không có PURL hỗ trợ. Khi độ phủ chưa
đủ, gate không bao giờ là PASS, kể cả khi có 0 finding. Lý do gate ghi rõ tỷ lệ. Muốn kiểm tra
phần còn lại, chạy online hoặc bổ sung snapshot.

Cách tool quyết định:

- Mỗi component được chuẩn hóa thành PURL. Tool lấy danh sách advisory từ OSV (`api.osv.dev`, gồm
  GHSA/PyPA/Go/…).
- **Tự kiểm tra version** theo range của từng advisory: PEP 440 cho PyPI, so sánh theo version cho
  npm/Go/Maven. Kết quả là một trong ba nhãn:
  - `applicable`: version nằm trong range ảnh hưởng.
  - `not_affected`: cùng package nhưng là bản đã vá.
  - `candidate`: không đủ dữ liệu để kết luận.
- Chỉ nhãn `applicable` mới sinh finding:
  - **KN019** nếu là thư viện mật mã/xác thực hoặc CWE liên quan mật mã.
  - **KN020** cho phụ thuộc khác.
- Advisory trùng (GHSA và PYSEC cùng một CVE) được gộp lại.
- CVE thuộc danh mục **CISA KEV** (mirror chính thức `cisagov/kev-data`) được gắn nhãn
  "đang bị khai thác". Severity của finding thành `critical` và release gate thành `FAIL`.
- Mỗi finding có "nâng lên" = version vá nhỏ nhất xử lý được mọi advisory áp dụng.
- Package không ghim version không được kết luận và được liệt kê ở phần **Giới hạn**.
- Mọi advisory được cache kèm URL, sha256 và thời điểm tải. Repo có sẵn snapshot ghim tại
  `corpus/deps/vulndb` để demo offline. Khi mất mạng, tool tự lùi về cache và ghi rõ trong báo cáo.
- Đây là kiểm tra *có khai báo dùng version lỗi*. Tool chưa chứng minh code lỗi thực sự được gọi
  tới (reachability).

Có sẵn ví dụ trong `examples/sbom/vulnerable` (gồm log4j-core 2.14.1, thuộc KEV) và
`examples/sbom/hardened` (cùng package, bản đã vá → 0 finding).
Đánh giá E4 nằm ở `docs/evidence/deps-evaluation.json` (`keynonce-guard evaluate-deps`). Kết quả:
1291 cặp component–version, nhãn lấy từ chính OSV. Khớp theo version cho false-linkage 0. Khớp chỉ
theo tên (baseline) cho false-linkage 47%.

### 5.5. Threat hunting trên audit log thật

Tab **Telemetry → 1. Audit log**, hoặc chạy:

```bash
keynonce-guard hunt-scan cloudtrail.json keyvault.json gcp.jsonl audit.log sysmon.xml --baseline baseline.yaml
```

Nguồn log hỗ trợ và cách lấy:

| Nguồn | Cách export |
|---|---|
| AWS CloudTrail | `aws s3 sync s3://<trail-bucket>/AWSLogs/… ./ct`, rồi giải nén `.json.gz` |
| Azure Key Vault | Diagnostic settings → category AuditEvent → Storage/Log Analytics (JSON `records`) |
| GCP Audit Logs | `gcloud logging read 'logName:"cloudaudit.googleapis.com%2Fdata_access"' --format=json` |
| HashiCorp Vault | `vault audit enable file file_path=/var/log/vault-audit.log`; đọc engine KV và transit, tên principal là `approle:<role>` hoặc `display_name` |
| Linux auditd | `auditctl -w /etc/ssl/private -p r -k tls_private_keys`, rồi lấy `/var/log/audit/audit.log` |
| Sysmon | `wevtutil qe Microsoft-Windows-Sysmon/Operational /f:xml`, hoặc JSON từ Winlogbeat/Elastic |

Các analytic:

- **KN021**: principal hoặc region ngoài baseline dùng secret/khóa.
- **KN022**: một principal đọc ≥ N secret khác nhau trong cửa sổ thời gian. Báo mọi đợt vượt ngưỡng, kèm số secret do chính
  principal đó vừa tạo và số secret từng công cụ đã đọc (Terraform, aws-cli…). Hãy tìm công cụ mà không đợt triển khai nào giải
  thích được. Tên công cụ do bên gọi tự khai nên tool không dùng nó để bỏ hay hạ cảnh báo.
- **KN023**: bị từ chối nhiều lần rồi thành công.
- **KN024**: disable/xóa/purge khóa bởi principal không phải automation.
- **KN025**: process ngoài danh sách được phép đọc hoặc ghi file private key.

Mọi finding có status `needs_review`: đó là **giả thuyết cần điều tra**, kèm event ID gốc để tra lại
log. Tên secret/khóa chỉ hiển thị dạng HMAC. `baseline.yaml` (xem `examples/hunt/baseline.yaml`)
khai báo các mục sau:

- principal được phép dùng secret/khóa;
- role automation (dạng glob);
- region hợp lệ;
- process được đọc file khóa;
- ngưỡng burst/denied.

Nên tách tài khoản triển khai tự động (Terraform, CI) khỏi tài khoản người và khai nó là automation. Trên log AWS thật,
Terraform dựng 20 secret bằng tài khoản người bị báo giống hệt một vụ lấy hàng loạt (`docs/evidence/hunt-real-log.json`).
Mỗi lần nhận tối đa 2.000 tệp log, 50 MB.

Nếu không có baseline, tool học từ nửa đầu khoảng thời gian của log và chỉ đánh giá nửa sau. Đánh giá
E6: `keynonce-guard evaluate-hunt`, kết quả ở `docs/evidence/hunt-evaluation.json`. So với mô hình bất thường:
thêm `--arms`, kết quả ở `docs/evidence/hunt-anomaly-comparison.json`. Mô hình chỉ dùng trong thí nghiệm này, không dùng khi quét.

**Nhiều lần chạy.** Log được gán lần chạy theo đúng quy tắc của PCAP ở mục 4.1: `runs.json`, thư
mục `run1/`, `run2/` hoặc tên `run-N`. Đặt log và PCAP của cùng một lần chạy trong thư mục cùng
tên thì hai báo cáo dùng chung mã lần chạy, ví dụ `run2`, và đối chiếu được theo mã đó. Log trùng
nội dung bị bỏ qua để không đếm sự kiện hai lần. Baseline và analytic vẫn chạy trên toàn bộ log.

---

### 5.6. Người duyệt ký, kiểm tra lại sau khi sửa và chạy trong CI

**Ký duyệt từng finding.** Mở finding trong trang kết quả, chọn quyết định, ghi tên và lý do:

| Quyết định | Ý nghĩa | Gate |
|---|---|---|
| `confirmed` | Lỗi thật | high/critical → FAIL |
| `false_positive` | Báo nhầm | không chặn |
| `accepted_risk` | Chấp nhận có thời hạn (bắt buộc ngày hết hạn, tối đa 365 ngày) | không chặn tới khi hết hạn; hết hạn thì mở lại |
| `fixed` | Đã sửa | không chặn |

Quyết định được ghi thành bản ghi mới trong evidence chain, không sửa finding gốc. Gate chỉ PASS khi
mọi finding còn mở đã được duyệt và không còn giới hạn phạm vi. SARIF đánh dấu finding đã duyệt là
`suppressions`. CLI tương đương:

```bash
keynonce-guard review --finding F-xxxx --decision accepted_risk --reviewer an.nguyen \
  --reason "WAF chặn, vá trong sprint 12" --expires 2027-03-01
```

**Kiểm tra lại sau khi sửa.** Quét lại cùng loại dữ liệu, rồi ở trang kết quả chọn **So sánh với scan
trước**, hoặc chạy:

```bash
keynonce-guard compare --baseline SB-trước --rescan SB-sau
```

Kết quả chia bốn nhóm:

- **Đã sửa**: tệp đầu vào được đọc lại và finding không còn.
- **Mới xuất hiện**.
- **Vẫn còn**.
- **Chưa kiểm tra lại**: finding biến mất vì tệp đầu vào không có trong lần quét sau. Bỏ tệp không
  phải là sửa. Ví dụ `examples/sbom/vulnerable` → `hardened`: 11 đã sửa, 2 chưa kiểm tra lại
  (Log4j và Bouncy Castle, vì bản sau không có `pom.xml`).

Hai phát hiện cùng luật trong một tệp được ghép riêng: cùng dịch vụ (cổng) trước, rồi tới dòng gần nhất.
Tool từ chối so sánh hai scan khác loại, và cảnh báo khi hai scan không có tệp nào trùng tên.

**Trong CI.**

```bash
keynonce-guard assess evidence/ --fail-on FAIL --html assessment.html --sarif keynonce-guard.sarif
```

`examples/ci/keynonce-guard.yml` chạy lệnh này trên GitHub Actions: đánh giá 10 bước, lưu báo cáo cho người
duyệt và upload SARIF. Khi chưa có `target.yaml`, dùng `keynonce-guard ci evidence/` với cùng mã thoát.

Lệnh `ci` nhận thư mục hoặc ZIP giống `bundle-scan` (PCAP, log, SBOM). Mã thoát: 0 khi gate dưới ngưỡng,
1 khi gate đạt hoặc vượt ngưỡng, 2 khi không đọc được tệp nào. File cấu hình (`sshd_config`, nginx, Apache, `openssl.cnf`) đặt
chung trong thư mục cũng được quét, như `config-scan`.

### 5.7. Quy trình dùng trên hệ thống thật, từ đầu đến cuối

Chỉ làm trên hệ thống bạn sở hữu hoặc có văn bản cho phép kiểm thử.

1. **Thu dữ liệu cho mỗi lần chạy** vào `evidence/runN/`:
   - Traffic: `tcpdump -i any -w evidence/run1/app.pcapng …`, chạy client với
     `SSLKEYLOGFILE=evidence/run1/sslkeylog.txt` (mục 4).
   - Log kiểm toán cùng khoảng thời gian:
     - CloudTrail: `aws cloudtrail lookup-events --start-time … > evidence/run1/cloudtrail.json`,
       hoặc lấy file từ S3 trail.
     - Azure Key Vault: Diagnostic settings → Storage/Log Analytics, xuất `AuditEvent` dạng JSON.
     - GCP: `gcloud logging read 'protoPayload.serviceName="secretmanager.googleapis.com"' --format=json`.
     - Linux: `ausearch -k keyfiles --raw > evidence/run1/audit.log` (với rule `-w /etc/ssl/private -k keyfiles`).
     - Windows: xuất Sysmon (EID 1/10/11) bằng `wevtutil qe Microsoft-Windows-Sysmon/Operational /f:xml`.
   - Chạy lại chương trình, kể cả khởi động lại dịch vụ, và lưu vào `run2/`, `run3/`… Lỗi nonce
     lặp sau restart chỉ thấy được khi có nhiều lần chạy.
2. **Kiểm kê phiên bản**: `syft dir:. -o cyclonedx-json > evidence/sbom.cdx.json` (hoặc lockfile).
3. **Cấu hình**: copy `sshd_config`, `nginx.conf`, `ssl.conf` vào `evidence/config/`; bundle tự quét.
4. **Endpoint đang chạy** (tùy chọn): viết `scope.yaml` có người cấp quyền và hạn, rồi chạy `probe`
   (mục 5.1–5.2). Ngoài scope thì tool từ chối và ghi audit.
5. **Phân tích**: thêm `target.yaml` rồi chạy `keynonce-guard assess evidence/` (mục 2). Kiểm tra bảng
   "Theo lần chạy": lần chạy thiếu nguồn hoặc lệch thời gian giữa PCAP và log nghĩa là dữ liệu chưa
   đủ để kết luận.
6. **Đọc giới hạn trước khi đọc số 0**: độ phủ SBOM, phiên TLS không giải mã, log không nhận dạng.
7. **Người duyệt ký** từng finding (mục 5.6). Accepted risk phải có hạn.
8. **Sửa → quét lại cùng loại dữ liệu → So sánh**. Chỉ "đã sửa" mới là bằng chứng remediation;
   "chưa kiểm tra lại" nghĩa là thiếu tệp.
9. **Đưa vào CI**: `keynonce-guard assess evidence/ --fail-on FAIL --sarif …` (ví dụ
   `examples/ci/keynonce-guard.yml`).
10. **Nộp báo cáo** HTML/JSON/SARIF. Báo cáo có digest đầu vào, config fingerprint, evidence ID và
    tên người duyệt.

11. **Khóa evidence** (mục 5.8) trước khi nộp, để người nhận kiểm tra DB không bị sửa sau đó.

Tool không chứng minh hệ thống an toàn ngoài dữ liệu đã đưa vào, và không thay thế đánh giá của
người có thẩm quyền.

### 5.8. Ký checkpoint evidence (chống sửa DB)

Mỗi run có hash chain trong SQLite, nhưng ai sửa được DB thì có thể tính lại cả chain hoặc xóa bản ghi
cuối. Checkpoint ghi đầu chuỗi và số bản ghi của từng run, ký bằng khóa ML-DSA-87 (FIPS 204) không
nằm trong DB.

```bash
keynonce-guard evidence-keygen --out ~/kng-keys
```

```bash
keynonce-guard evidence-checkpoint --key ~/kng-keys/evidence-signing.key --out checkpoint-2026-12-21.json
```

```bash
keynonce-guard evidence-verify --checkpoint checkpoint-2026-12-21.json --public-key ~/kng-keys/evidence-signing.pub
```

- Giữ `evidence-signing.key` (quyền 0600) ngoài máy chủ chứa DB và ngoài repo; `keygen` không ghi đè
  khóa có sẵn. Gửi `evidence-signing.pub` cho người kiểm tra.
- Lưu file checkpoint nơi không sửa được: bucket WORM/object lock, đính kèm ticket, hoặc commit có ký.
- `evidence-verify` thoát 0 khi hợp lệ, 1 khi có vấn đề: `rewritten` (chain bị dựng lại), `truncated`
  (mất bản ghi cuối), `run_missing`, `bad_signature`, `signed_by_other_key`, `root_mismatch`.
  Bản ghi thêm sau checkpoint được chấp nhận và đếm trong `records_appended_since`.
- Tool từ chối ký khi chain đang hỏng. Bản ghi sau checkpoint mới nhất chưa được bảo vệ; tạo
  checkpoint mới sau mỗi đợt quét quan trọng.

### 5.9. Vòng đời khóa từ KMS / Key Vault

Kiểm owner, mục đích, hạn dùng, rotation và thu hồi của khóa (rule KN006) từ **metadata** đã export.
Không gửi key material: file có trường như `key_material`, `privateKey` hoặc JWK `d` bị từ chối.

| Nguồn | Lệnh export |
|---|---|
| AWS KMS | `aws kms describe-key --key-id <id>`; gộp thêm `KeyRotationEnabled`, `RotationPeriodInDays`, `NextRotationDate` từ `aws kms get-key-rotation-status` và `Tags` từ `aws kms list-resource-tags` vào cùng object (xem `examples/keys/aws-kms.json`) |
| GCP Cloud KMS | `gcloud kms keys list --location <loc> --keyring <ring> --format=json` |
| Azure Key Vault | `az keyvault key list --vault-name <vault>` (hoặc `key show`); thêm `rotationPolicy` từ `az keyvault key rotation-policy show` nếu có |
| OpenStack Barbican | `GET /v1/secrets?limit=100` (đi hết các trang `next`); chỉ xét secret loại `symmetric` và `private`. `creator_id` được dùng làm owner; Barbican không lưu mục đích khóa |
| Khóa ngoài KMS (HSM, file, cấu hình app) | inventory YAML/JSON có `keys:` gồm `key_id, owner, purpose, algorithm, state, created, activation, expires, rotation{enabled, period_days, last_rotated, next_rotation}, revocation{revoked_at, reason}` (xem `examples/keys/inventory.yaml`) |

Ví dụ gộp AWS cho mọi khóa của tài khoản:

```bash
for k in $(aws kms list-keys --query 'Keys[].KeyId' --output text); do jq -s '.[0] + .[1] + {Tags: .[2].Tags}' <(aws kms describe-key --key-id "$k") <(aws kms get-key-rotation-status --key-id "$k" 2>/dev/null || echo '{}') <(aws kms list-resource-tags --key-id "$k" 2>/dev/null || echo '{"Tags":[]}'); done | jq -s . > aws-kms.json
```

```bash
keynonce-guard key-scan aws-kms.json gcp-kms.json azure-keyvault.json inventory.yaml
```

Hoặc thẻ **Quét hệ thống → 4. Vòng đời khóa**, hoặc đặt file vào thư mục bundle (§4.2).

| Lý do | Ý nghĩa | Severity |
|---|---|---|
| `revoked_but_enabled` | đã thu hồi/bị lộ nhưng vẫn enabled | high |
| `expired_but_enabled` | quá `expires`/`ValidTo` nhưng vẫn enabled | high |
| `no_rotation_or_expiry` | đang hoạt động, không bật rotation, không có hạn dùng | medium |
| `rotation_period_exceeds_policy` | chu kỳ rotation dài hơn chính sách (mặc định 365 ngày, `--max-rotation-days`) | medium |
| `rotation_overdue` | quá thời điểm rotation dự kiến hơn 7 ngày | medium |
| `missing_owner` | không có tag/label `owner` (hoặc `team`, `contact`) | medium |
| `missing_purpose` / `multi_purpose` | inventory không có mục đích, hoặc một khóa vừa mã hóa vừa ký | medium |

Khóa do nhà cung cấp quản lý (AWS-managed, Azure `managed`) chỉ được kiểm trạng thái thu hồi. Finding luôn
là `needs_review`: export cho thấy khoảng trống vòng đời, không chứng minh khóa còn được dùng hay đã lộ.
Sửa xong thì export lại và **So sánh** với scan trước (§5.6).

## 6. Dữ liệu CVE / ATT&CK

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

## 7. Xử lý sự cố

| Hiện tượng | Cách xử lý |
|---|---|
| `Loại tệp không được hỗ trợ` | Nhận pcap, pcapng, bản nén của chúng, keylog `.txt/.keylog/.keys/.log` và `topology.json`. Định dạng khác (Sun snoop, NetMon, ERF): đổi bằng `editcap -F pcap VÀO RA.pcap` |
| `header capture không hợp lệ` | File không phải pcap/pcapng (kiểm tra magic) hoặc bị hỏng ngay đầu |
| Cảnh báo "capture bị cắt" | File bị cắt; phần trước đó vẫn được phân tích và ghi trong *Giới hạn* |
| Phiên TLS "không giải mã" | Thiếu keylog khớp `client_random`; chỉ kiểm tra handshake + nonce explicit |
| Không có finding | Xem bảng *Độ phủ giao thức* và *Giới hạn* trước khi kết luận |
| Muốn xóa dữ liệu | Dừng server và xóa file SQLite ở `KEYNONCE_DB_PATH` |

## 8. Giao diện web: các tab quét lẻ

Ngoài tab **Đánh giá phát hành**, mỗi loại dữ liệu có tab riêng:

1. **Quét lẻ** — nút **Demo hệ thống có lỗ hổng** / **Demo hệ thống đã gia cố** chạy ngay bộ capture
   mẫu (không cần file). Bên dưới là số liệu đánh giá trên corpus của dự án.
2. **Pentest PCAP** — kéo thả nhiều `.pcap/.pcapng`, bản nén `.gz`, `.bz2`, `.xz`, hoặc một `.zip`, `.tar`, `.tar.gz`.
   Công cụ nhận ra capture theo nội dung, không theo đuôi tệp. Cộng thêm (tùy chọn):
   - `sslkeylog.txt` (định dạng NSS: `CLIENT_RANDOM …`, `CLIENT_TRAFFIC_SECRET_0 …`) để giải mã TLS
     trong RAM;
   - `topology.json` để gán vai trò máy (ví dụ `{"10.0.0.5": "kms"}`).

   Giới hạn: 200 file, tổng 256 MiB (đổi bằng `KNG_MAX_CAPTURE_MB`), 1 triệu gói. Tệp quá số gói vẫn
   được đọc tới giới hạn và báo cáo ghi rõ đã đọc bao nhiêu gói. Gói hoặc kết nối dị dạng chỉ mất chính nó và được nêu trong
   phần giới hạn.
3. **Quét mã nguồn** — một `.py`, `.java`, `.js`, `.ts`, `.zip`, `.whl` hoặc `.tar.gz` (tải lên ≤ 64 MiB, giải nén ≤ 256 MiB, ≤ 5.000 file
   nguồn; đổi bằng `KNG_MAX_SOURCE_FILES`, `KNG_MAX_AST_NODES`). Dự án quá lớn được phân tích một phần, mã test xếp sau, và các
   file chưa phân tích được liệt kê. Thử với
   `examples/java/PaymentCrypto.java`: phải ra KN001, KN003 và KN031;
   `examples/node/orders-service-1.0.0.zip` phải ra 9 phát hiện, còn bản 1.1.0 thì không.
4. **Telemetry** — file `.jsonl`, mỗi dòng có `event_id, timestamp, operation, algorithm,
   key_fingerprint, nonce_fingerprint, source_id`; fingerprint dạng `hmac-sha256:<64 hex>`.
   Trường thô `key/nonce/iv/secret` bị từ chối. Mẫu: `corpus/telemetry/`.
5. **Lịch sử scan** — mọi scan đã chạy; bấm để mở lại. Nút **Kiểm tra toàn vẹn evidence** xác minh
   chuỗi hash của evidence.
6. **Rule & tài liệu** — danh mục rule, ý nghĩa trạng thái, đường dẫn tài liệu và OpenAPI (`/docs`).

### Đọc trang kết quả

- **Release gate**: `PASS` / `CONDITIONAL` / `FAIL` — khuyến nghị xác định, **luôn cần người duyệt ký**.
  - `FAIL`: có finding high/critical đã xác nhận động và khai thác được, hoặc evidence bị sửa.
  - `CONDITIONAL`: còn finding medium/cần review, phát hiện nghi là lỗi từ mã nguồn, hoặc có giới hạn phân tích (phiên TLS không giải mã
    được, giao thức chỉ kiểm kê, mất gói).
  - `PASS`: không finding và không giới hạn nào trong phạm vi input.
- **Phát hiện**: xếp theo bốn nhóm ở trên, lỗi khai thác được đứng đầu. Bấm một dòng để xem finding/evidence ID, cách khắc phục, truy vết
  Threat → Requirement, **CVE ứng viên** và **kỹ thuật MITRE ATT&CK**. Nút **Giải thích chi tiết** gọi
  AI (hoặc fallback xác định); AI không thể đổi status/severity/confidence.
- **Threat hunting (ATT&CK)**: giả thuyết săn tìm và cách loại trừ trường hợp lành tính.
- **Độ phủ giao thức** (PCAP): giao thức nào được phân tích sâu, giao thức nào **chỉ kiểm kê**
  (QUIC, SMB3, SIP…). Không có finding ≠ an toàn.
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

## 9. Telemetry trạng thái khóa/nonce (KN026–KN030)

Mỗi dòng JSONL là một lần sinh hoặc dùng khóa, nonce, token. Trường bắt buộc: `event_id`, `timestamp`
(có múi giờ), `component_id`, `device_id`, `boot_id`, `operation`, `material_type`, `algorithm_profile`,
`value_fingerprint` (`hmac-sha256:<64 hex>`), `value_bits`. Nonce cần thêm `key_id_hash`. Nên có
`worker_id`, `generator_provider`, `seed_source`, `lifecycle_state`, `expires_at`, `key_scope`
(`device`/`service`). Tệp có trường chứa giá trị thô hoặc trường lạ bị từ chối. Fingerprint phải dùng
cùng một khóa HMAC giám sát, nếu không thì giá trị lặp sẽ không khớp nhau.

| Rule | Bắt được | Không bắt được |
|---|---|---|
| KN004/KN026 | Nonce lặp dưới cùng khóa: trong phiên, sau restart, giữa worker, giữa thiết bị | Nonce lặp nằm ngoài log đã nộp |
| KN027 | Khóa/token/salt lặp giữa các lần boot hoặc thiết bị | Bộ sinh yếu không tạo giá trị lặp |
| KN028 | Giá trị ngắn hơn mức tối thiểu của profile | Giá trị đủ dài nhưng entropy thấp |
| KN029 | Mã hóa/ký sau khi khóa hết hạn hoặc bị thu hồi (giải mã dữ liệu cũ thì hợp lệ) | Log không có `expires_at`/`lifecycle_state` |
| KN030 | Provider khai báo là bộ sinh không mật mã hoặc seed bằng thời gian (`needs_review`) | Hệ thống không khai báo provider |

### Ghi telemetry từ dịch vụ thật

`keynonce_guard/recorder.py` chỉ dùng thư viện chuẩn, có thể chép riêng tệp này vào dịch vụ:

```python
recorder = NonceRecorder("telemetry.jsonl", component="payment-api")
aead = recorder.wrap(AESGCM(key), key_id="kms-key-2026")
aead.encrypt(nonce, data, aad)   # như cũ, và ghi thêm một dòng JSON
```

- Đặt `KNG_TELEMETRY_KEY` (ít nhất 32 byte, khác khóa mã hóa), dùng chung cho mọi worker và mọi lần chạy.
- Chạy dịch vụ, khởi động lại rồi chạy tiếp; nộp `telemetry.jsonl` trong gói đánh giá.
- Tệp chỉ có HMAC của nonce và SHA-256 của mã khóa, không có khóa, nonce thô hay dữ liệu. Nonce dạng bộ đếm
  đoán được nếu lộ `KNG_TELEMETRY_KEY`, nên giữ khóa này như một bí mật.
- Truyền `expires_at=` (kiểu `datetime`) cho `wrap()`/`record()`. Thiếu nó và `lifecycle_state` thì C04 không đạt, vì không biết khóa có còn hạn không.
- Fernet của `cryptography` 51 viết bằng Rust, không móc vào bên trong được. Hãy ghi IV từ token: `base64.urlsafe_b64decode(token)[9:25]` (ví dụ: `lab/realapp/snappass_run.py`).
- Lỗi ghi tệp không làm dừng dịch vụ; số sự kiện mất nằm ở `recorder.dropped`.

## 10. Phân tích Java (JCA)

Mã Java được đọc bằng `tree-sitter` rồi diễn giải trừu tượng; không biên dịch, không chạy. Hằng số được
lần theo qua biến, field, mảng, `Map`, tham số và giá trị trả về giữa các lớp trong cùng lần upload.

| Rule | Bắt gì |
|---|---|
| KN001 | Khóa, mật khẩu PBE hoặc mật khẩu keystore cố định |
| KN002 | Khóa/IV/salt/seed lấy từ `Random`, `Math.random` hoặc thời gian; `SecureRandom` có seed cố định; hàm có tên như `generateKey`, `newSalt`, `createToken` trả về giá trị từ nguồn yếu hoặc cố định |
| KN003 | IV hoặc nonce GCM cố định |
| KN013 | AES chế độ ECB, kể cả `getInstance("AES")` (mặc định là ECB) |
| KN031, KN032 | DES, 3DES, RC2, RC4, Blowfish, IDEA; MD2, MD4, MD5, SHA-1 |
| KN033, KN034 | Salt cố định, dưới 1.000 vòng lặp; RSA/DH dưới 2048 bit, đường cong dưới 224 bit |

Kết quả đo trên benchmark do bên khác gắn nhãn (`docs/evidence/java-benchmark.json`):

- CamBench_Cap: TP 200, FP 3, FN 13, TN 353 (recall 0,94; precision 0,99). Người viết chưa đọc mã các ca này.
- CryptoAPI-Bench: lần chạy đầu trên các nhóm chưa đọc là 85/10/19/11 (TP/FP/FN/TN). Sau khi đọc lỗi và sửa,
  toàn bộ 157 ca trong phạm vi cho 122/0/3/32; đây là số của tập phát triển.
- Đo mù trên thư viện Maven Central lạ, ba vòng, mỗi vòng 300 thư viện (`blind-java-round-1.json` tới `blind-java-round-3.json`):
  khóa và nonce bị thay bằng byte 0 bắt được 25/54, 53/67 rồi 52/76 (68%); phát hiện còn mở mô tả đúng mã 106/149, 123/127 rồi 95/110;
  là điểm yếu thật 27/149, 42/127 rồi 42/110. Vì vậy phải đọc mã ở chỗ được chỉ ra trước khi kết luận. Bản hiện tại là bản đã đo
  ở vòng 3. Vòng này nằm ngoài kế hoạch hai vòng đã đăng ký.
- Chỗ chỉ dùng để giải mã, và thuật toán do giao thức công bố quy định (NTLM, ICAO 9303, SNMPv3, PDF…), được xếp "Ghi nhận" kèm lý do.
  Khóa cố định thì không được bỏ qua theo hai lý do này. Trên mẫu vòng 3, 94 phát hiện được hạ mức như vậy và không mất điểm yếu thật nào.
- 5 dự án thật (3.062 file): 27 cảnh báo, mỗi dự án không quá 30 giây. Không có nhãn nên không tính được recall.

Giới hạn: lời gọi qua reflection, framework DI, cấu hình ngoài file và thư viện không có mã nguồn đều cho giá
trị "không biết", tức là không cảnh báo. Khi hết ngân sách, phần chưa lần theo lời gọi được ghi trong báo cáo.

## 11. Phân tích JavaScript và TypeScript (Node.js)

Công cụ đọc `.js .mjs .cjs .jsx .ts .mts .cts .tsx` bằng `tree-sitter` rồi diễn giải trừu tượng. Không chạy mã, không cần
Node, không chạy `npm install`. Giá trị được theo qua hàm, closure, lớp, `require`/`import` và giữa các tệp.

| Rule | Bắt gì trong Node.js |
|---|---|
| KN001, KN006 | Khóa hoặc bí mật JWT cố định; giá trị dự phòng `process.env.X \|\| "..."` |
| KN002 | `Math.random`, `Date.now` làm khóa, IV, token, mã khôi phục |
| KN003, KN008 | IV hoặc nonce cố định, sinh một lần khi khởi động, suy từ khóa, sai độ dài |
| KN005, KN035 | Giải mã GCM không kiểm tra tag; JWT không ký hoặc chỉ `decode` |
| KN013, KN031, KN032 | ECB; DES, RC4; MD5, SHA-1 |
| KN033, KN034 | Salt cố định, ít vòng lặp, khóa là một lần băm nhanh của mật khẩu; khóa RSA ngắn |
| KN036 | Nonce lấy từ bộ đếm chỉ nằm trong RAM, trong khi khóa đọc từ env, tệp hoặc do nơi gọi đưa vào |

Thư viện được hiểu: `node:crypto`, WebCrypto, `crypto-js`, `jsonwebtoken`, `jose`, `node-forge`, `tweetnacl`, `libsodium`,
`@noble/ciphers`, `@noble/hashes`, `@stablelib`, `aes-js` và các thư viện phiên của Express, Fastify, Koa, Nest.

`node_modules`, tệp khai báo `.d.ts`, bản đóng gói (`dist`, khi có mã gốc) và mã rút gọn được bỏ qua; số tệp bỏ qua có trong kết quả.

Khóa cất ở một nơi rồi lấy ra ở nơi khác (tệp cùng đường dẫn, `JSON.stringify`, thuộc tính tĩnh, `Map`) được theo tiếp nếu thấy
mọi chỗ ghi. Cùng một lỗi nằm trong nhiều bản dựng chỉ hiện một lần; các vị trí còn lại ở dòng "Cũng có ở".

Kết quả đo mù qua ba vòng (`docs/evidence/blind-js-round-1.json` tới `blind-js-round-3.json`): mô tả đúng mã 78%, 85% rồi 90%; khóa và
nonce bị thay bằng byte 0 được bắt 80%, 73% rồi 82%. Chỉ 35%, 17% rồi 27% phát hiện còn mở là điểm yếu thật, nên hãy trả lời câu hỏi
"Cần xác minh" trước khi coi là lỗi.

Giới hạn: khóa đi qua lớp lưu trữ do nơi gọi đưa vào, đường dẫn tệp không rõ và mã rút gọn cho giá trị "không biết". KN036 còn bỏ
sót nhiều (bắt 13/58 ở vòng JS-3, 12/24 ở vòng JS-4C), nên không có KN036 không có nghĩa là bộ đếm đã được lưu. KN036 cũng có thể
báo nhầm (5/25 ở JS-4C) khi hàm mã hóa được export nhưng dự án luôn đưa vào khóa mới. Hãy xem khóa đến từ đâu trước khi sửa.

## 12. Lỗi cần đọc hai câu lệnh cùng lúc

Các kiểm tra dưới đây xét **cách dùng** khóa và nonce, không chỉ nguồn gốc của chúng. Tất cả có status `needs_review`
và nằm ở nhóm "Cần xác minh", trừ KN043 và `mac_len` ngắn của KN005: hai lỗi này giữ status `static_suspicion`. Mã: `py_logic.py`, `py_protocol.py`,
`tree_logic.py`.

| Rule | Bắt gì | Ngôn ngữ | Không báo |
|---|---|---|---|
| KN004 | Một nonce cho hai lần mã hóa cùng khóa trong một hàm, hoặc cho mọi phần tử của vòng lặp | Python, Java, Node.js | Hai nhánh loại trừ nhau; nonce được sinh lại hoặc đưa vào hàm lạ ở giữa; AES-GCM-SIV |
| KN004 | Nonce sinh một lần cho cả tiến trình hoặc cả đối tượng | Python, Java (Node.js: KN003) | Nonce sinh lại trong hàm, hoặc có phương thức khác thay nó |
| KN004 | ElGamal dùng lại k; một pad XOR cho hai nội dung | Python | k hoặc pad sinh cho từng tin; XOR lại để gỡ pad |
| KN005 | Tag sai thì trả lại chính bản mã | Python, Java, Node.js | Trả lỗi hoặc `None` |
| KN005 | Bộ giải mã GCM không gọi `finalize()`; `mac_len` dưới 12 byte | Python (Java, Node.js đã có) | Bộ giải mã được chuyển cho nơi khác |
| KN014, KN044 | Bỏ padding CBC trước khi kiểm MAC; KN014 khi hai lỗi trả lời khác nhau | Python | Kiểm MAC trước, trong hàm hoặc qua hàm phụ |
| KN012 | `pow(peer, x, p)` mà không kiểm `peer` | Python | Có phép so sánh hoặc hàm kiểm tra; ElGamal, RSA |
| KN033 | Bí mật ECDH dùng thẳng làm khóa mã hóa | Python, Java, Node.js | Đi qua HKDF hoặc hàm băm |
| KN007 | Chữ ký ECDSA tự viết dùng chung một k | Python | k sinh trong từng lần ký |
| KN003 | IV lấy từ chính khóa | Python, Java (Node.js đã có) | Khóa và IV là hai đoạn khác nhau của một bí mật dài hơn |
| KN008 | CBC có IV là bộ đếm hoặc khối bản mã trước | Python | CTR, GCM |
| KN035 | `alg` lấy từ header của chính token | Python, Node.js | `alg` được so với danh sách cho phép trước |
| KN043 | `update(secret)` rồi `update(message)` với MD5, SHA-1, SHA-256, SHA-512 | Python, Java, Node.js | SHA-3, bí mật ở cuối, hàm dẫn xuất khóa |

Giới hạn: hai lần mã hóa nằm ở hai hàm hoặc hai tệp khác nhau thì mã nguồn không cho thấy; cần PCAP hoặc telemetry.

## 13. Thuật toán và tham số trong mã Python

Từ analyzer 0.2.0, mã Python cũng được kiểm tra các lỗi KN013 (ECB), KN031–KN034 như bảng Java ở mục 10, và:

| Rule | Bắt gì | Không báo |
|---|---|---|
| KN001 | Khóa JWT, khóa HMAC, `secret_key` của Flask, mật khẩu PBKDF2 cố định, kể cả khi chỉ là giá trị dự phòng (`os.environ.get("K", "...")`); số mũ riêng DH giải mã từ byte cố định | Khóa trong file test; salt toàn byte 0 của HKDF |
| KN002 | `random.*` gán vào tên bảo mật (token, otp, password, salt, session key…) | `random` dùng cho việc khác; `SystemRandom` |
| KN032 | MD2/MD4/MD5/SHA-1 qua `hashlib`, pycryptodome, `cryptography` (`needs_review`) | `usedforsecurity=False`; HMAC-SHA1 |
| KN033 | Thêm: băm mật khẩu bằng SHA-2 trực tiếp | — |
| KN035 | `jwt.decode` tắt xác minh chữ ký hoặc cho phép `none` (`needs_review`) | — |
| KN036 | Nonce AEAD lấy từ bộ đếm chỉ có trong RAM, trong khi khóa sống lâu hơn tiến trình (`needs_review`) | Giao thức phiên có khóa mới mỗi phiên |

Số đo: `docs/evidence/python-benchmark.json` và `docs/evidence/unseen-packages.json` (139 gói PyPI thật) và `docs/evidence/held-out-benchmark.json` (đo recall trên lỗi cấy vào gói lạ: 16/63, 17/31, 19/32, rồi 57/64 ở bộ H sau khi sửa; 803 gói đo báo nhầm: 12/137). Trên mã lạ analyzer vẫn bỏ sót một phần lỗi; hãy nộp thêm telemetry, PCAP và kết quả test. Báo nhầm đã biết: ECB dùng làm khối dựng trong AES Key Wrap.

## 14. Bật giải thích bằng LLM

Ví dụ với DeepSeek (endpoint tương thích OpenAI). Key chỉ đặt trong môi trường:

```bash
AI_ENABLED=true AI_BASE_URL=https://api.deepseek.com AI_MODEL=deepseek-flash AI_TIMEOUT_SECONDS=60 AI_API_KEY=... keynonce-guard serve
```

Sản phẩm không gửi mã nguồn, khóa hay nonce cho LLM. Chạy lại thí nghiệm E2, E3, E7, E8 (chỉ gửi mã mẫu của dự
án và benchmark công khai):

```bash
AI_API_KEY=... python scripts/evaluate_llm.py e2 --cache .llm-cache --cryptoapi DIR --cambench DIR --repeats 2 --output e2.json
```

Kết quả: `docs/evidence/llm-evaluation.json`.
