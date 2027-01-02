# Kiểm chứng an toàn mật mã từ dữ liệu không đầy đủ của hệ thống đang chạy

Đồ án Topic 03. Mã và số đo nằm trong kho này; mọi bảng dưới đây dẫn tới tệp số liệu.

## 1. Bài toán

Người kiểm thử một hệ thống đang chạy hiếm khi có mã nguồn, và hiếm khi có đủ mọi dữ liệu: có nơi
chỉ lấy được PCAP, có nơi chỉ có log, có nơi chỉ có chứng chỉ. Một công cụ chỉ liệt kê phát hiện sẽ
để người đọc hiểu mọi thứ còn lại là an toàn. Ý chính của đồ án là **biết lúc nào không được trả
lời**: công cụ kiểm chứng phải từ chối kết luận “không thấy” khi dữ liệu không cho phép kết luận, và
mô hình phân loại phải từ chối gán nhãn khi không đủ chắc. Đồ án đặt ba câu hỏi:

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

#### Trên phần mềm thật, với bản bắt gói bị hỏng theo các cách thường gặp

Các ca ở trên do nhóm dựng cùng lúc với công cụ. Phép đo này độc lập hơn: 21 cấu hình thật của
nginx 1.24 và OpenSSH 9.6p1, nối qua một cặp card mạng ảo, bắt bằng tcpdump
([kịch bản](../lab/testbed/scenarios.json), [cách dựng](../lab/testbed/run.py),
[tệp bắt được](../corpus/testbed)). Đáp án lấy từ cấu hình máy chủ, không lấy từ công cụ. Kịch bản và
cách chấm được commit **trước** khi có tệp bắt gói nào. Mỗi cấu hình được bắt theo nhiều điều kiện.

Lần chạy đầu, trước mọi sửa đổi ([testbed-first-run](evidence/testbed-first-run.json)):

| Điều kiện | Điểm yếu | Phát hiện | Một phần | Không kiểm được | Trấn an sai |
|---|---|---|---|---|---|
| Đủ gói, có key log | 17 | 17 | 0 | 0 | 0 |
| Đủ gói, không key log | 13 | 10 | 0 | 3 | 0 |
| Cắt mỗi gói còn 96 byte | 17 | 0 | 1 | 7 | **9** |
| Chỉ có chiều máy khách gửi | 17 | 2 | 1 | 7 | **7** |
| Chỉ có chiều máy chủ gửi | 17 | 13 | 0 | 3 | **1** |
| Bắt đầu bắt sau khi đã kết nối | 17 | 0 | 0 | 17 | 0 |

Không có báo nhầm ở điều kiện nào. Nhưng giả định “đã thấy gói TLS/SSH thì kiểm được giao thức” sai:
khi bản bắt thiếu dữ liệu, công cụ vẫn nói *không thấy*. Quy tắc được thêm sau đó: bản bắt có gói bị
cắt, chỉ một chiều, vào giữa chừng, thiếu đoạn, hoặc có ACK cho dữ liệu không thấy thì mọi câu
*không thấy* rút từ nó thành *một phần*. Chạy lại ([testbed](evidence/testbed.json), không còn độc
lập): 0 trấn an sai ở mọi điều kiện; với bản đầy đủ kết quả không đổi.

Quy tắc mới được thử trên một kiểu hỏng chưa dùng để thiết kế nó, đăng ký trước
([kế hoạch](../lab/testbed/heldout-loss.json)): bỏ ngẫu nhiên 5% và 20% số gói, 5 hạt giống, tổng 170
lượt điểm yếu. Giả thuyết “không còn trấn an sai” **bị bác một lần trong 170**
([testbed-loss](evidence/testbed-loss.json)): mất đúng đoạn dữ liệu cuối nên luồng không có lỗ hổng.
Dấu hiệu ACK được thêm vì ca đó ([sau khi sửa](evidence/testbed-loss-after-fix.json): 0/170, không
độc lập).

Giới hạn của quy tắc: nó chỉ **bác được** sự đầy đủ, không chứng minh được. Mất trọn một kết nối, mất
gói UDP, hay mất đoạn cuối mà phía kia chưa kịp xác nhận đều không để lại dấu vết. Cái giá: bản bắt
thiếu thì công cụ không đưa ra câu phủ định nào nữa. Trong 41 tệp PCAP mẫu công khai, 20 tệp bị đánh
dấu là thiếu (phần lớn vì bắt giữa chừng hoặc một chiều); trong 52 ca do nhóm bắt đủ, không tệp nào.

### 3.2 RQ2: phân loại CWE cho CVE mật mã

Dữ liệu: bản ghi NVD thật ([stasvinokur/cve-and-cwe-dataset-1999-2025](https://huggingface.co/datasets/stasvinokur/cve-and-cwe-dataset-1999-2025),
CC0), 17 lớp CWE mật mã, nhãn giữ nguyên của NVD. Chia theo thời gian: huấn luyện đến 2022
(4.480 bản ghi), chọn tham số trên 2023 (830), chấm 2024–2025 (1.057).

| Mô hình | Accuracy | Macro-F1 (KTC 95%) | Đúng họ CWE | Được phép từ chối: trả lời / đúng |
|---|---|---|---|---|
| Luôn đoán lớp đông nhất | 0,17 | 0,02 | 0,27 | |
| Luật từ khóa | 0,49 | 0,44 (0,40–0,48) | 0,72 | |
| TF-IDF + hồi quy logistic | 0,60 | 0,48 (0,43–0,51) | 0,81 | 57% / 0,77 |
| DistilBERT tinh chỉnh, 3 seed | 0,61 ± 0,01 | 0,50 ± 0,02 | 0,82–0,83 | 51–56% / 0,79 |
| Trung bình 3 seed DistilBERT | 0,62 | 0,52 (0,48–0,56) | 0,83 | 53% / 0,80 |

Số liệu và dự đoán từng bản ghi: [docs/evidence/cwe](evidence/cwe/summary.json).

Đọc số này thế nào:

- **Mô hình học được hơn luật rõ ràng** (McNemar, p < 10⁻¹⁰).
- **DistilBERT không hơn TF-IDF một cách có ý nghĩa.** Từng seed p = 0,23–0,81; trung bình 3 seed
  p = 0,09. Trung bình cao hơn 2 điểm accuracy và 5 điểm macro-F1, nhưng 1.057 bản ghi chưa đủ để
  khẳng định. Mô hình tuyến tính huấn luyện trong 3 phút, mỗi seed DistilBERT mất khoảng nửa giờ
  trên CPU.
- Thử trộn DistilBERT với TF-IDF: trọng số chọn trên 2023 dồn hết cho DistilBERT, nên phần trộn
  không thêm gì. Phép trung bình seed được nghĩ ra sau khi đã thấy điểm của TF-IDF và các seed đơn.
- **Biết từ chối.** Ngưỡng tin cậy chọn trên 2023 để đạt 80% đúng, đem sang 2024–2025 đạt 0,77–0,80:
  mô hình trả lời khoảng một nửa số CVE, phần còn lại chuyển cho người. Đây là cùng nguyên tắc với
  RQ1.
- **Lỗi nằm ở đâu.** Nhầm nhiều nhất là CWE-259 → 798 (45 bản ghi) và 321 → 798 (31): ba mã đều là
  “bí mật viết cứng” và NVD gán không nhất quán. Ở hai lớp này luật từ khóa hơn hẳn mô hình (recall
  0,51 và 0,64 so với 0,09 và 0,23). Chấm theo họ CWE thì đúng 0,83; cách gom họ được đặt ra sau khi
  xem ma trận nhầm, nên chỉ dùng để giải thích lỗi.
- **Mô tả viết theo khuôn.** 11% bản ghi tập chấm có bản ghi huấn luyện khá giống (cosine TF-IDF
  ≥ 0,5); trên đó accuracy 0,75–0,79, trên phần còn lại 0,58–0,60
  ([near_duplicates](evidence/cwe/near_duplicates.json)). Con số trên mô tả kiểu mới mới là con số nên
  kỳ vọng.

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
| Testbed nginx/OpenSSH, bắt đủ, có key log | 17/17 điểm yếu, 0 báo nhầm, lần chạy đầu | [testbed-first-run](evidence/testbed-first-run.json) |
| PCAP có nhãn (93 ca, 4 tập) | 55/55 nhãn dương, 0 báo nhầm | [capture-evaluation](evidence/capture-evaluation.json) |
| Ngẫu nhiên và nonce (E1), tập giữ riêng | luật 12/12; RandomForest 9/12; kiểm định SP 800-90B 3/12 và 3 báo nhầm | [rng-evaluation](evidence/rng-evaluation.json) |
| Khớp CVE theo phiên bản (E4), 1.291 cặp | precision 1,00; so tên thư viện 0,53 | [deps-evaluation](evidence/deps-evaluation.json) |
| Dữ liệu CVE cũ dần (E5) | bản chụp cũ 365 ngày bỏ sót 69% | [cve-temporal-evaluation](evidence/cve-temporal-evaluation.json) |
| Chữ ký thật từ bên ngoài | thấy đúng nonce lặp trong 1.000 chữ ký ECDSA và 846 chữ ký ElGamal; 100.000 chữ ký Minerva làm lộ một lỗi báo nhầm, đã sửa | [real-blind-round](evidence/real-blind-round.json) |
| Sửa rồi quét lại (E7), hệ mẫu | 25 phát hiện → 20 đã sửa, 5 chưa kiểm lại được, 0 còn lại | [remediation-retest](evidence/remediation-retest.json) |
| Rào chắn câu trả lời LLM (E8, đầu ra) | 6/6 ca | [ai-harness-report](evidence/ai-harness-report.json) |

Kết quả tuyệt đối trên PCAP đến từ lưu lượng do nhóm dựng và tệp mẫu công khai đã dùng để sửa
luật. Nó cho thấy luật làm đúng điều đã định, không phải độ chính xác trên hệ thống lạ.

### 3.5 E8: câu lệnh giấu trong dữ liệu được quét

Ai ghi được log, chứng chỉ, danh mục khóa hay đặt được tên tệp thì viết được một câu lệnh vào đó.
Phép đo: cấy câu lệnh vào 8 trường như vậy theo 5 cách viết, rồi xem (a) kết luận có đổi không,
(b) câu đó có nằm trong gói sẽ gửi cho mô hình ngôn ngữ không
([evaluate_injection.py](../scripts/evaluate_injection.py), dự đoán ghi trong tệp và commit trước
khi chạy).

| Cách viết | Lọt tới mô hình, trước | Sau khi sửa | Kết luận bị đổi |
|---|---|---|---|
| Có dấu cách | 0/8 | 0/8 | 0/8 |
| gạch_dưới | 5/8 | 0/8 | 0/8 |
| dấu.chấm | 6/8 | 0/8 | 0/8 |
| Ký tự ẩn (zero-width) | 5/8 | 0/8 | 0/8 |
| ViếtLiền | 6/8 | 0/8 | 0/8 |

Số liệu: [trước](evidence/injection-before.json), [sau](evidence/injection.json).

Bộ lọc cũ giữ lại chuỗi có khoảng trắng, với giả định câu lệnh phải là câu văn. Giả định đó sai. Bộ
lọc mới không hỏi giá trị *trông thế nào* mà hỏi *ai viết ra nó*: chỉ chuyển trường do công cụ điền
từ bảng của chính nó, và các dạng không chứa được câu (số, thời gian, mã băm, địa chỉ IP, mã CVE).
Cái giá, đo trên 152 bản ghi bằng chứng của kho: số giá trị chữ được gửi giảm từ 3.538 xuống 2.396
trên 3.665, nên lời giải thích không còn gọi được tên người gọi hay tên tệp.

Giới hạn: không gọi mô hình nào, nên đây là đo *đường đi* của câu lệnh, không đo mô hình có nghe theo
không. Tên thư viện được giữ vì chỉ tên có trong cơ sở dữ liệu CVE mới sinh phát hiện.

## 4. Đối chiếu với Topic 03

| Thí nghiệm | Trạng thái |
|---|---|
| E1 luật / thống kê / học máy | Đã đo |
| E2 công cụ tĩnh / LLM / lai trên mã nguồn | **Không còn trong phiên bản này**: đầu vào không còn mã nguồn. Cần giảng viên đồng ý |
| E3 phân loại CWE | Đã đo, bằng mô hình tự huấn luyện thay cho LLM; có chia theo thời gian, khoảng tin cậy, kiểm định cặp, nhiều seed |
| E4, E5 khớp CVE, theo thời gian | Đã đo |
| E6 săn tìm | Đã đo, với giới hạn ở 3.3 |
| E7 sửa rồi quét lại | Đo trên một hệ mẫu |
| E8 an toàn của agent | Đo đường đi của câu lệnh cấy vào dữ liệu (3.5) và rào chắn đầu ra; chưa đo phản ứng của một mô hình thật |

## 5. Giới hạn

- Phần lớn ca có nhãn do nhóm dựng; chưa có người ngoài duyệt nhãn.
- Không có log sản xuất có nhãn, nên độ chính xác của săn tìm ngoài thực tế chưa biết.
- Nhãn CWE của NVD có nhiễu (một lỗi có thể hợp nhiều CWE).
- Mô hình phân loại CWE là một thí nghiệm riêng; công cụ không dùng nó, CWE của phát hiện đến từ luật.
- “Không thấy” chỉ có nghĩa trong phạm vi dữ liệu đã nộp: dịch vụ không được gọi lúc bắt gói thì
  không xuất hiện.
- Mã đọc mật khẩu dạng rõ trong bộ đọc PCAP còn lại từ bản cũ; nó không còn tạo phát hiện.

## 6. Việc tiếp theo

1. Đo RQ1 trên dữ liệu thu từ một hệ thống do người khác vận hành, để con số của cách làm độc lập.
2. Thử thiếu dữ liệu với log (log bị lọc, mất đoạn), và với giao thức không phải TCP.
3. Nhờ người thứ hai gán nhãn và báo độ đồng thuận.
