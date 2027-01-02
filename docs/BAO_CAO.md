# Kiểm chứng an toàn mật mã từ dữ liệu không đầy đủ của hệ thống đang chạy

Đồ án Topic 03. Mã và số đo nằm trong kho này; mọi bảng dưới đây dẫn tới tệp số liệu.

## 1. Bài toán

Người kiểm thử một hệ thống đang chạy hiếm khi có mã nguồn, và hiếm khi có đủ mọi dữ liệu: có nơi
chỉ lấy được PCAP, có nơi chỉ có log, có nơi chỉ có chứng chỉ. Một công cụ chỉ liệt kê phát hiện sẽ
để người đọc hiểu mọi thứ còn lại là an toàn. Đồ án đặt ba câu hỏi:

- **RQ1.** Khi thiếu một phần dữ liệu, công cụ có nói đúng được cái gì nó *không kiểm được* không?
- **RQ2.** Mô hình tự huấn luyện trên dữ liệu thật có phân loại điểm yếu mật mã (CWE) tốt hơn luật
  và mô hình tuyến tính không?
- **RQ3.** Luật săn tìm truy cập khóa hành xử ra sao trên log thật?

## 2. Thiết kế

```mermaid
flowchart LR
  I[PCAP · key log · log · chứng chỉ<br/>cấu hình · kho khóa · SBOM · telemetry] --> R[Định tuyến theo nội dung]
  R --> A[Bộ phân tích theo loại]
  A --> F[Phát hiện + bằng chứng đã làm sạch]
  A --> O[Quan sát được gì]
  F --> V[Trả lời cho 13 luật]
  O --> V
  V --> N[Nên thu thập tiếp]
  F --> C[Chuỗi băm bằng chứng] --> H[Người duyệt] --> T[Quét lại và so]
  F -. tùy chọn .-> L[LLM giải thích, có rào chắn]
```

- **13 luật, 35 dấu hiệu** ([RULES.md](RULES.md)), truy vết từ mối đe dọa đến rủi ro còn lại
  ([TRACEABILITY.md](TRACEABILITY.md)).
- **Quan sát tính từ nội dung**, không từ tên tệp. Một PCAP TLS 1.3 không có key log không chứa chứng
  chỉ hay dữ liệu ứng dụng, dù nó là PCAP.
- **An toàn bằng chứng**: khóa, nonce, token chỉ ở RAM trong một lần quét; ra ngoài chỉ có HMAC với
  khóa ngẫu nhiên theo lần quét. Khóa thật không bao giờ được gửi cho LLM.
- **Phần “agentic”** cố ý hẹp: công cụ lập kế hoạch thu thập tiếp theo (thứ mở được nhiều dấu hiệu
  mù nhất), người quyết định và thực hiện. LLM không phát hiện và không kết luận.

## 3. Kết quả

### 3.1 RQ1: thiếu dữ liệu thì nói gì

Cách đo: mỗi ca có nhãn được quét với đủ tệp, rồi quét lại sau khi bỏ một nguồn. Với mỗi điểm yếu
mà nhãn nói là có, đếm câu trả lời. “Trấn an sai” là trả lời *không thấy* cho điểm yếu có thật.
So ba cách chọn giữa “không thấy” và “không kiểm được”
([observability.json](evidence/observability.json)).

Bỏ TLS key log, 27 điểm yếu trong các ca có key log:

| Cách trả lời | Phát hiện | Không kiểm được | Một phần | Trấn an sai |
|---|---|---|---|---|
| Chỉ liệt kê phát hiện | 9 | 0 | 0 | **18 (67%, KTC 95% 48–81%)** |
| Theo loại tệp đã nộp | 9 | 0 | 0 | **18 (67%)** |
| Theo nội dung đọc được (công cụ) | 9 | 14 | 4 | **0 (KTC 95% 0–12%)** |

Đọc số này thế nào:

- Biết “đã nộp PCAP” không đủ: cách theo loại tệp sai y như không làm gì.
- Dòng cuối **không phải ước lượng độc lập**. Lần đo đầu còn 4 trường hợp trấn an sai: trao đổi khóa
  yếu nằm trong dữ liệu ứng dụng bị TLS che. Câu trả lời “một phần” được thêm sau khi thấy kết quả
  đó, và các ca dùng để đo gồm cả tập giữ riêng.
- Cái giá: công cụ nói “không kiểm được” nhiều hơn, kể cả khi thật sự không có lỗi.

### 3.2 RQ2: phân loại CWE cho CVE mật mã

Dữ liệu: bản ghi NVD thật ([stasvinokur/cve-and-cwe-dataset-1999-2025](https://huggingface.co/datasets/stasvinokur/cve-and-cwe-dataset-1999-2025),
CC0), 17 lớp CWE mật mã, nhãn giữ nguyên của NVD. Chia theo thời gian: huấn luyện đến 2022
(4.480 bản ghi), chọn tham số trên 2023 (830), chấm 2024–2025 (1.057).

<!-- CWE_RESULTS -->

### 3.3 RQ3: săn tìm truy cập khóa

| Phép đo | Dữ liệu | Kết quả | Tệp |
|---|---|---|---|
| Ca có nhãn | 25 ca log tổng hợp, mỗi ca dương kèm ca lành | 13/13 bắt được, 0 báo nhầm | [hunt-evaluation](evidence/hunt-evaluation.json) |
| Chia theo máy và ngày | log dựng, 3.269 sự kiện | precision 0,50–0,67; recall 0,75–1,00 | [hunt-split](evidence/hunt-split.json) |
| Luật so với IsolationForest | 25 ca trên | luật 13/13; mô hình 4/13 và 4 báo nhầm | [hunt-anomaly-comparison](evidence/hunt-anomaly-comparison.json) |
| CloudTrail thật có tấn công mô phỏng | 2.900 sự kiện | thấy 2/2 kỹ thuật lấy secret, 1 báo nhầm | [hunt-real-log](evidence/hunt-real-log.json) |
| flaws.cloud | 1.939.207 sự kiện thật | 0 cảnh báo | [hunt-flaws](evidence/hunt-flaws.json) |

Số 0 trên flaws.cloud **không** nói luật chính xác: cả log chỉ có 27 sự kiện thuộc loại mà luật đọc
được. Đó là một phát hiện về dữ liệu: log công khai lớn gần như không chứa hành vi lấy khóa. Vì vậy
đồ án không huấn luyện mô hình bất thường trên log này; không có đủ hành vi để học.

Kết quả 13/13 trên ca có nhãn tụt xuống precision 0,50–0,67 khi chia theo máy và ngày. Con số sau
gần thực tế hơn.

### 3.4 Các phép đo còn lại

| Phần | Kết quả | Tệp |
|---|---|---|
| PCAP có nhãn (93 ca, 4 tập) | 55/55 nhãn dương, 0 báo nhầm | [capture-evaluation](evidence/capture-evaluation.json) |
| Ngẫu nhiên và nonce (E1), tập giữ riêng | luật 12/12; RandomForest 9/12; kiểm định SP 800-90B 3/12 và 3 báo nhầm | [rng-evaluation](evidence/rng-evaluation.json) |
| Khớp CVE theo phiên bản (E4), 1.291 cặp | precision 1,00; so tên thư viện 0,53 | [deps-evaluation](evidence/deps-evaluation.json) |
| Dữ liệu CVE cũ dần (E5) | bản chụp cũ 365 ngày bỏ sót 69% | [cve-temporal-evaluation](evidence/cve-temporal-evaluation.json) |
| Chữ ký thật từ bên ngoài | thấy đúng nonce lặp trong 1.000 chữ ký ECDSA và 846 chữ ký ElGamal; 100.000 chữ ký Minerva làm lộ một lỗi báo nhầm, đã sửa | [real-blind-round](evidence/real-blind-round.json) |
| Sửa rồi quét lại (E7), hệ mẫu | 25 phát hiện → 20 đã sửa, 5 chưa kiểm lại được, 0 còn lại | [remediation-retest](evidence/remediation-retest.json) |
| Rào chắn câu trả lời LLM (E8) | 6/6 ca | [ai-harness-report](evidence/ai-harness-report.json) |

Kết quả tuyệt đối trên PCAP đến từ lưu lượng do nhóm dựng và tệp mẫu công khai đã dùng để sửa
luật. Nó cho thấy luật làm đúng điều đã định, không phải độ chính xác trên hệ thống lạ.

## 4. Đối chiếu với Topic 03

| Thí nghiệm | Trạng thái |
|---|---|
| E1 luật / thống kê / học máy | Đã đo |
| E2 công cụ tĩnh / LLM / lai trên mã nguồn | **Không còn trong phiên bản này**: đầu vào không còn mã nguồn. Cần giảng viên đồng ý |
| E3 phân loại CWE | Đã đo, bằng mô hình tự huấn luyện thay cho LLM |
| E4, E5 khớp CVE, theo thời gian | Đã đo |
| E6 săn tìm | Đã đo, với giới hạn ở 3.3 |
| E7 sửa rồi quét lại | Đo trên một hệ mẫu |
| E8 an toàn của agent | Chỉ kiểm rào chắn đầu ra của LLM; chưa đo chèn lệnh qua trường dữ liệu |

## 5. Giới hạn

- Phần lớn ca có nhãn do nhóm dựng; chưa có người ngoài duyệt nhãn.
- Không có log sản xuất có nhãn, nên độ chính xác của săn tìm ngoài thực tế chưa biết.
- Nhãn CWE của NVD có nhiễu (một lỗi có thể hợp nhiều CWE).
- “Không thấy” chỉ có nghĩa trong phạm vi dữ liệu đã nộp: dịch vụ không được gọi lúc bắt gói thì
  không xuất hiện.
- Mã đọc mật khẩu dạng rõ trong bộ đọc PCAP còn lại từ bản cũ; nó không còn tạo phát hiện.

## 6. Việc tiếp theo

1. Đo RQ1 trên dữ liệu thu từ một hệ thống do người khác vận hành, để con số của cách làm độc lập.
2. Bỏ bớt nguồn theo nhiều cách hơn (mất phần bắt tay, mất một chiều, log bị lọc).
3. Nhờ người thứ hai gán nhãn và báo độ đồng thuận.
