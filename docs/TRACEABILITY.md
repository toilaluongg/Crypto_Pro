<!-- Sinh bằng scripts/build_docs.py; đừng sửa tay. -->

# Truy vết: mối đe dọa → yêu cầu → luật → bằng chứng

## Mối đe dọa

- **TH-01**: Kẻ tấn công lấy được khóa khi lưu hoặc truyền
- **TH-02**: Nonce hoặc giá trị ngẫu nhiên đoán được, bị lặp, làm vỡ mã hóa hay chữ ký
- **TH-03**: Dữ liệu, token hoặc khóa công khai yếu bị giả mạo hay bị dò bản rõ
- **TH-04**: Khóa dùng quá hạn, sau khi thu hồi hoặc dùng chung
- **TH-05**: Kẻ đứng giữa hạ cấp hoặc phá kênh truyền
- **TH-06**: Khóa hoặc secret bị truy cập, đọc hàng loạt hay hủy trái phép
- **TH-07**: Thư viện mật mã có lỗ hổng đã công bố

## Yêu cầu bảo mật

- **SR-01**: Khóa và giá trị ngẫu nhiên đến từ cơ chế được chấp nhận và không bị lộ
- **SR-02**: Bất biến của nonce giữ được trong mọi điều kiện vận hành
- **SR-03**: Vòng đời và chủ thể của khóa quan sát được, đúng chính sách
- **SR-04**: Giao thức, chứng chỉ, bản mã và token dùng mật mã đúng cách
- **SR-05**: Truy cập khóa bất thường được phát hiện từ log
- **SR-06**: Phụ thuộc mật mã được đối chiếu đúng phiên bản

## Từng luật

Cột “ca có nhãn” đếm số ca trong `corpus/pcap` và `corpus/hunt` có lỗi của luật đó; 0 nghĩa là luật chỉ có kiểm thử đơn vị hoặc phép đo riêng.

| Đe dọa | Yêu cầu | Yêu cầu mật mã (căn cứ) | Luật | Kiểm thử | Ca có nhãn | Số đo (docs/evidence) | Rủi ro còn lại |
|---|---|---|---|---|---|---|---|
| TH-02 | SR-02 | Nonce/IV duy nhất theo khóa, giữ được qua khởi động lại và chạy song song (SP 800-38D §8) | K01.1, K01.2, K01.3, K01.4 | `test_capture.py`, `test_rng.py` | 8 | capture-evaluation.json, rng-evaluation.json | Không giải mã được phiên thì không thấy nonce của dữ liệu ứng dụng. |
| TH-02 | SR-02 | Nonce chữ ký không lặp, không lệch (FIPS 186-5) | K02.1 | `test_rng.py` | 0 | rng-evaluation.json, real-blind-round.json | Cần chữ ký và khóa công khai trong telemetry; độ lệch nhỏ của k cần rất nhiều chữ ký. |
| TH-02 | SR-01 | Giá trị bí mật sinh từ bộ sinh được chấp nhận (SP 800-90A/C) | K03.1, K03.2, K03.3, K03.4 | `test_rng.py` | 2 | rng-evaluation.json | Bộ sinh yếu mà đầu ra không lặp, không ngắn và không khai nguồn thì không thấy được. |
| TH-03 | SR-01 | Khóa công khai đúng độ dài và cấu trúc số học (SP 800-131A) | K04.1 | `test_real_blind.py` | 0 | real-blind-round.json | Chỉ bắt được điểm yếu số học đã biết (modulus chung, thừa số nhỏ, Fermat, ROCA). |
| TH-01 | SR-01 | Khóa bí mật không lộ khi lưu và truyền (SP 800-57 Pt1) | K05.1, K05.2 | `test_capture.py` | 2 | capture-evaluation.json | Khóa nằm trong đĩa, bộ nhớ hay mã nguồn không được nộp thì không thấy. |
| TH-04 | SR-03 | Khóa chỉ dùng trong vòng đời và đúng chủ thể (SP 800-57 Pt1 §5.3) | K06.1, K06.2, K06.3 | `test_keylifecycle.py` | 2 | kiểm thử đơn vị | Phụ thuộc telemetry có thời hạn và chủ thể; chưa đo trên hệ thống thật. |
| TH-05 | SR-04 | Chỉ dùng giao thức và bộ mã còn được chấp nhận (RFC 9325, RFC 9142) | K07.1, K07.2, K07.3, K07.4, K07.5 | `test_capture.py` | 20 | capture-evaluation.json | Chỉ thấy phiên có trong PCAP; dịch vụ không được gọi lúc bắt gói thì không thấy. |
| TH-05 | SR-04 | Trao đổi khóa đủ mạnh, kiểm tra điểm đầu vào (SP 800-56A) | K08.1 | `test_capture.py` | 6 | capture-evaluation.json, observability.json | Trao đổi khóa trong dữ liệu ứng dụng bị TLS che khi không có key log. |
| TH-05 | SR-04 | Chứng chỉ hợp lệ, đúng tên, đúng mục đích (RFC 5280) | K09.1, K09.2 | `test_real_blind.py` | 7 | capture-evaluation.json, real-blind-round.json | Không kiểm thu hồi trực tuyến (OCSP/CRL). |
| TH-03 | SR-04 | Bản mã không lộ cấu trúc, lỗi giải mã không phân biệt được (SP 800-38A) | K10.1, K10.2 | `test_capture.py` | 4 | capture-evaluation.json | Cần đủ bản mã lặp hoặc đủ lần giải mã lỗi trong dữ liệu. |
| TH-03 | SR-04 | Token phải được ký và kiểm chữ ký (RFC 8725) | K11.1 | `test_capture.py` | 2 | capture-evaluation.json | Chỉ thấy token đi trong phiên đọc được. |
| TH-06 | SR-05 | Truy cập khóa/secret quan sát được và đối chiếu với bình thường (ATT&CK T1552.004, T1555.006) | K12.1, K12.2, K12.3, K12.4, K12.5 | `test_hunt.py` | 13 | hunt-evaluation.json, hunt-real-log.json, hunt-split.json, hunt-anomaly-comparison.json, hunt-flaws.json | Cảnh báo là giả thuyết; log công khai gần như không có hành vi lấy khóa nên độ chính xác thực tế chưa biết. |
| TH-07 | SR-06 | Chỉ khẳng định CVE khi đúng thành phần và phiên bản (NVD/OSV) | K13.1 | `test_deps.py` | 0 | deps-evaluation.json, cve-temporal-evaluation.json | Chỉ đúng với thành phần có trong SBOM; dữ liệu CVE cũ dần. |

Mỗi phát hiện khi chạy có mã bằng chứng (`evidence_ids`) nối vào chuỗi băm trong cơ sở dữ liệu; `keynonce-guard review` ghi quyết định của người duyệt vào cùng chuỗi.
