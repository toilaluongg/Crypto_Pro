# KeyNonce Guard – Công cụ kiểm tra trước phát hành theo Topic 03

> **Kế hoạch cao học · Bản 5 · 19/12/2026**
> **Trạng thái hiện tại nằm ở [báo cáo](report/BAO_CAO.md) và [chi tiết phép đo](evidence/CHI_TIET_PHEP_DO.md).** Tệp này giữ nguyên kế hoạch ngày 19/12/2026. Số test, tên nhánh và cột "Phần còn lại" là của thời điểm đó.
>
> Các tiêu chí nghiệm thu dưới đây là mục tiêu triển khai. Kết quả thử cục bộ được ghi riêng và chưa chứng minh mức độ sẵn sàng của nhánh `main`.

**Topic 03 · Cao học.** Chạy cùng chương trình nhiều lần, thu bằng chứng rồi đưa cả bộ vào hệ thống. Hệ thống tự phân loại dữ liệu, phân tích từng lần chạy, so sánh giữa các lần và xuất một báo cáo đánh giá bảo mật. Người dùng chỉ cần nộp dữ liệu và xem kết quả. PCAP là một lựa chọn.

## Phạm vi đã xác định

- **Đầu vào linh hoạt.** Nhận nhiều PCAP/PCAPNG, log ứng dụng, log kiểm toán hoặc telemetry có cấu trúc từ các lần chạy. Có thể bổ sung mã nguồn, cấu hình, SBOM và lockfile để xác định phiên bản và ngữ cảnh. Dữ liệu tĩnh dùng riêng chỉ cho kết luận trong phạm vi tĩnh, không chứng minh hành vi khi chạy.

- **Đúng [Topic 03 và hướng dẫn môn học](references/).** Bao quát quản lý khóa, nonce và RNG, phân loại CWE và đối chiếu CVE, điều tra theo ATT&CK. AI chỉ giải thích bằng chứng. Người duyệt giữ quyền quyết định.

- **Một màn hình kết quả.** Hiển thị tên chương trình, phiên bản nếu biết, số lần chạy xác định được, số tệp đã đọc, phạm vi thiếu, mức độ nghiêm trọng và việc cần làm. Cho phép mở từng phát hiện để xem lần chạy, nguồn, khung tin hoặc dòng log liên quan. Tách cảnh báo cần điều tra khỏi bằng chứng đã xác minh.

- **Giới hạn vận hành.** Chỉ xử lý dữ liệu được phép, hiện vật của bản build và log xuất sẵn. Thử nghiệm chủ động giới hạn ở fixture nội bộ cô lập. Không thực thi mã tải lên, gửi bí mật cho AI, tự khai thác, tự sửa hệ thống hoặc tự ký duyệt.

## Bằng chứng hiện có

Bản cục bộ trên nhánh `feat/review-compare-ci` đã qua 175 test (số lúc lập kế hoạch), Docker và thử trình duyệt. Mốc [`main` tại 2b4b1e4](https://github.com/toilaluongg/Crypto_Pro/tree/2b4b1e4) chưa chứa các thay đổi này. Kết quả trên 1.291 cặp đánh giá và 25 tình huống log có nhãn chỉ áp dụng cho bộ đã đo. Từ 21/12/2026, `capture/runs.py` trên `main` gán lần chạy theo `runs.json`, thư mục hoặc tên `run-N`, và báo chưa xác định nếu thiếu căn cứ. Tệp trùng nội dung bị loại để không đếm đôi finding. Log dùng chung quy tắc và mã lần chạy với PCAP. `POST /api/v1/bundles` và `bundle-scan` nhận một ZIP trộn PCAP, log và SBOM, rồi ghép theo mã lần chạy với gate gộp. Báo cáo SBOM hiển thị độ phủ x/y và không cho PASS khi độ phủ chưa đủ.

**Ví dụ cần xử lý đúng.** SBOM Cosign có 258 PURL, bộ dữ liệu offline thiếu 254 mục. Ngày 21/12/2026, `go.mod` của Cosign v3.1.7 cho kết quả offline 3/294 (CONDITIONAL vì độ phủ) và online 294/294 với 0 advisory áp dụng ([bằng chứng](evidence/cosign-sbom-coverage.json)). Hai bộ log OTRF đọc được nhưng thiếu nhãn dương độc lập. Người dùng cần thấy ngay phần chưa xác minh để tránh kết luận an toàn từ số 0.

## Tiến độ gộp từ kế hoạch kỹ thuật

Mốc đối chiếu là [main tại f58fd22](https://github.com/toilaluongg/Crypto_Pro/tree/f58fd22). Cột cuối nêu phần còn phải làm để nghiệm thu cao học.

| Hạng mục | Bằng chứng đã có | Phần còn lại |
|---|---|---|
| P0-REAL-01 · Cấu hình và dữ liệu mạng | Có trên main. [Kiểm thử phạm vi và cấu hình](../tests/test_probe.py) dùng máy chủ cục bộ. | Tách dữ liệu theo lần chạy. Hiển thị phần không đọc được và nguồn của từng nhận định. |
| P0-REAL-02 · SBOM và CVE | Có trên main. [E4](../docs/evidence/deps-evaluation.json) ghi 683 TP, 608 TN, 0 FP, 0 FN trên 1.291 cặp. Chỉ khớp tên cho tỷ lệ gắn nhầm 47,1%. | Đánh giá truy xuất tách biệt với đối chiếu phiên bản. Bổ sung thử nghiệm E5 theo thời gian và công bố độ phủ từng nguồn. |
| P0-REAL-03 · Điều tra log | Có trên main. [25 tình huống](../docs/evidence/hunt-evaluation.json) gồm 13 mẫu dương và 12 đối chứng. Đã thử thêm OTRF cục bộ. | Dùng E6 theo đề cho hunting. Nhãn E5 trong dữ liệu lịch sử là tên cũ. Cần nhãn độc lập và tách tập theo máy, ngày. |
| P0-REAL-04 · Duyệt, so sánh, CI | Có bản cục bộ tại `4c33470`. Bản cloud trên `main` từ 21/12/2026: review trong chuỗi bằng chứng, compare có nhóm "chưa kiểm tra lại" (vulnerable→hardened: 11 đã sửa, 2 chưa kiểm tra lại), `ci` mã thoát 0/1/2. | Đối chiếu nhánh trước khi tích hợp. Kiểm tra chọn đúng bản gốc, xác thực người duyệt, kiểm tra lại và xác minh workflow trên GitHub. |
| P0-REAL-05 · API, Docker và vận hành | Đã thử cục bộ. Bản cloud trên `main` từ 21/12/2026: thiếu token thì container dừng, health 200, 401/401/200, healthy ([bằng chứng](evidence/docker.json)). `docker compose up` từ bản clone sạch: healthy, bundle 201. | Kiểm tra lại từ bản clone sạch sau tích hợp. Bổ sung hướng dẫn vận hành và phân quyền cá nhân. Token dùng chung chưa chứng minh danh tính người duyệt. |

**Bước tiếp theo.** Đối chiếu bản R4–R5 cục bộ với main, giữ nguyên thay đổi chưa commit và kiểm thử trước khi tích hợp riêng. Việc cập nhật kế hoạch không đưa mã ứng dụng vào main.

## Quy trình và thứ tự triển khai đề xuất

1. **Khóa phạm vi và lập mốc đối chiếu.** Kiểm kê dữ liệu có sẵn, quyền truy cập, nguồn gốc, giấy phép, ngày chốt và SHA-256. Phân biệt mã SR nội bộ với SR-01–08 và CR-01–07 của đề. Mỗi yêu cầu nối tới kiểm thử, bằng chứng, kết quả và rủi ro còn lại.

2. **Nhập một lần, phân nhóm tự động.** Kéo thả nhiều tệp hoặc ZIP. Ưu tiên mã lần chạy, thư mục con hoặc manifest có sẵn. Mỗi lần chạy có thể có nhiều tệp. Gắn mã đợt đánh giá, mã lần chạy và mã nguồn dữ liệu riêng. Giữ tách biệt tệp trùng tên, phát hiện nội dung trùng, ghi nhận tệp lỗi. Nếu chưa đủ căn cứ, báo chưa xác định được lần chạy và vẫn trả kết quả từng tệp. CI và lịch nhập log là tùy chọn.

3. **Phân tích theo bằng chứng.** Nhận diện định dạng và phiên bản lược đồ. Với log chưa hỗ trợ, báo rõ phần chưa đọc được. Bộ điều phối chỉ chọn bộ kiểm tra phù hợp đã được phép. Đánh giá từng lần chạy trước rồi tổng hợp điểm lặp lại, khác biệt và khoảng trống quan sát. Không trộn phiên khác dự án, không suy ra nội dung mã hóa khi chỉ thấy metadata. Giữ dấu vết từ kết luận về nguồn. AI chỉ giải thích bằng chứng đã làm sạch.

4. **Tự sinh báo cáo.** Ưu tiên phát hiện ảnh hưởng lớn, nêu nguyên nhân, giới hạn, hướng khắc phục và cách kiểm tra lại. Tạo bản web, HTML, JSON và SARIF. Phân biệt chạy lặp cùng phiên bản với kiểm tra lại sau sửa. Người xem nhận báo cáo ngay. SR-08 yêu cầu người có quyền xác nhận riêng khi quyết định phát hành.

## Tiêu chí nghiệm thu đề xuất

- **Độ phủ của dữ liệu.** Khi đọc SBOM Cosign v3.1.7 bằng snapshot hiện tại, người dùng thấy ngay 4/258 PURL được đối chiếu (1,55%), 254 chưa tra được và 1 mục không có PURL được hỗ trợ. Hiển thị CONDITIONAL ngay cạnh số 0 phát hiện, có danh sách mục chưa kiểm tra và hướng xử lý. So sánh kết quả trên điện thoại, máy tính, API và báo cáo.

- **Đối chiếu đúng phiên bản.** Chèn một lần quét của dự án khác giữa hai bản cùng dự án. Người dùng vẫn chọn đúng bản gốc và thấy ID cả hai bản. Trong bộ mẫu hiện tại, 11 mục biến mất và 2 mục chưa xác minh vì thiếu `pom.xml`. Mở nhóm này phải thấy Log4j và Bouncy Castle. Không coi việc bỏ tệp là đã sửa.

- **Phê duyệt và kiểm tra lại.** Không chấp nhận rủi ro nếu thiếu hạn. Hiển thị người duyệt, lý do, phạm vi và hạn UTC. Tới hạn, cảnh báo KEV chưa giải quyết chặn lại. Khai báo đã sửa phải có bằng chứng kiểm tra lại và phê duyệt đúng phiên bản trước khi cho phát hành. Giữ lịch sử quyết định.

- **Điều tra log.** Từ cảnh báo KN022, người dùng xem được khoảng thời gian, định danh sự kiện, căn cứ so với baseline và trường hợp lành tính cần loại trừ. Kiểm tra bằng mẫu dương và mẫu đối chứng. Tách số bản ghi nhận diện được khỏi số sự kiện đủ dữ liệu để phân tích. Không suy diễn độ chính xác từ hai tệp OTRF chưa có nhãn độc lập.

- **Đúng đề tài.** Mục 8 yêu cầu SR-05 gắn với phiên bản và CVE, SR-06 với hành vi và ATT&CK, SR-07 với quyền và nhật ký hành động, SR-08 với kiểm tra lại và duyệt. Mỗi mục phải có đường dẫn tới kiểm thử, kết quả và giới hạn. Chứng minh bộ lập kế hoạch và điều phối công cụ chạy trong ứng dụng, kể cả khi một hành động bị từ chối.

## Ví dụ nghiệm thu đầu vào nhiều lần chạy

Ví dụ minh họa dùng ba lần chạy của cùng bản build, mỗi lần có hai tệp. Đây là kịch bản thử, không phải số tệp bắt buộc. Hệ thống phải chỉ đúng nguồn từng nhận định và không cần người dùng chọn mô-đun.

| Bộ dữ liệu | Kết quả cần thấy |
|---|---|
| Ba thư mục, mỗi thư mục có hai PCAP | Ba lần chạy, sáu tệp, độ phủ và nguồn khung tin theo từng lần |
| Ba lần chạy chỉ có log hoặc telemetry được hỗ trợ | Vẫn có báo cáo hành vi và sự kiện, không bắt nộp PCAP |
| PCAP và log cùng mã lần chạy, một SBOM chung | Ghép đúng sự kiện có căn cứ, dùng SBOM làm ngữ cảnh phiên bản, không tính SBOM như một lần chạy |
| Sáu tệp rời thiếu mã lần chạy | Phân tích phần đọc được, không tự khẳng định có sáu lần chạy |
| Tệp trùng, tệp lỗi hoặc chỉ thấy metadata | Ghi số tệp sử dụng được và phần chưa đánh giá, không đếm trùng bằng chứng hay kết luận an toàn |
| Chỉ cấu hình hoặc SBOM | Báo cáo tĩnh riêng, chưa xác minh hành vi lúc chạy |

**Nguồn và trách nhiệm đề xuất.** Dùng dữ liệu công khai có giấy phép và chương trình nhiều thành phần trong môi trường được phép. Chủ hệ thống quản lý nguồn dữ liệu và quyền truy cập. Người xem chỉ đọc kết quả, không ký duyệt qua UI hay API. Người duyệt dùng danh tính riêng. Không chuyển phê duyệt cũ sang phiên bản mới.

## Các mốc cần hoàn thành

| Mốc | Công việc và điều kiện hoàn tất |
|---|---|
| P0 · Tích hợp | Xác minh R4–R5 từ bản clone sạch. Kiểm tra Docker, quyền đọc và duyệt, API, tải nhiều nguồn, phục hồi khi thiếu dữ liệu và khả năng truy vết bằng chứng. |
| P0 · Đánh giá nhiều lần chạy | Hoàn thành sáu tình huống nhập dữ liệu trong bảng nghiệm thu. Kiểm tra KN004 và KN006 trên dữ liệu có nhãn, bao gồm trường hợp liên quan nhiều tệp và nhiều hàm. Phân biệt chạy lặp với kiểm tra sau sửa. |
| P0 · Thẩm định độc lập | Đóng băng tập đánh giá, mời người gán nhãn độc lập không xem đầu ra công cụ, bao gồm capture công khai. Đánh giá trên 3–5 dự án Python được phép dùng. Ghi bất đồng nhãn, giới hạn và sai số. |
| P0 · Báo cáo và demo | Ghi mã lần chạy, phiên bản công cụ, hash cấu hình và bộ dữ liệu. Kiểm tra web, JSON, HTML, PDF và SARIF. Hoàn thiện hướng dẫn, báo cáo, demo, ma trận truy vết và kê khai nguồn. |
| P1 · Độ tin cậy | Hoàn thiện metadata vòng đời khóa, kiểm thử thuộc tính khi khởi động lại và chạy đồng thời, kiểm tra liên hàm, bảo vệ bản xuất bằng chứng và tăng độ phủ đường lỗi. Kiểm tra lại SARIF và snapshot ngoại tuyến đã có trước khi bổ sung. |
| Cao học · Đánh giá bắt buộc | So sánh các phương pháp trên cùng tập dữ liệu, gồm mô hình ngôn ngữ riêng và bộ quy tắc riêng. Đo tỷ lệ giải thích có bằng chứng, độ trễ, chi phí và tỷ lệ phải dùng phương án dự phòng. Không có nhà cung cấp thật thì ghi chưa kiểm chứng. |
| P2 · Nghiên cứu tùy chọn | Sau P0, có thể thử mô hình phát hiện bất thường trên metadata đã làm sạch. Đánh giá riêng đóng góp của mô hình. Mọi đề xuất của ML chỉ ở mức cần xem xét. |

### Cách đọc ngưỡng nghiệm thu

Mốc nền T01–T14 được quy định như dưới đây. Ngưỡng thử nghiệm cao học ở bước 7 được báo cáo riêng, không dùng kết quả phát triển thay cho tập đánh giá độc lập.

- **T01–T04.** Ít nhất 60 trường hợp có xuất xứ, precision ≥ 0,85, recall ≥ 0,80 và tỷ lệ dương tính giả ≤ 15% trên nhóm an toàn hoặc mơ hồ. Chỉ công bố T02–T04 sau khi khóa tập và thẩm định nhãn độc lập.
- **T05–T08.** Kết quả fixture nhất quán qua ba lần chạy. Mọi nhận định AI có mã bằng chứng. Không chấp nhận kết luận thiếu căn cứ và không để lọt dữ liệu bí mật thử nghiệm.
- **T09–T11.** Độ phủ dòng lệnh ≥ 85%. Đo thời gian xử lý 200 tệp Python tổng 5 MiB với mục tiêu ≤ 10 giây trên cấu hình đã công bố. Mọi yêu cầu trọng yếu có kiểm thử và bằng chứng.
- **T12–T14.** Tối thiểu 15 tình huống lab, 10 capture công khai có xuất xứ và 20 capture ở tập public-unseen. Không có ngoại lệ ngoài dự kiến với dữ liệu hỏng hay dương tính giả trên đối chứng. Công bố độ phủ giao thức và giới hạn của nhãn.

## Nghiệm thu cao học và hồ sơ bàn giao

**5. Đánh giá trên dữ liệu chưa gặp.** D1 dùng 6–9 nhóm tình huống sai, bao gồm khởi động lại, tách tiến trình và chạy đồng thời, kèm đối chứng an toàn. D2 dùng CryptoAPI-Bench và CamBench, tách theo dự án và năng lực. D3 chốt dữ liệu CVE List, NVD, OSV, CWE và KEV theo thời gian. D4 kết hợp OTRF và log có nhãn, tách máy và ngày. Dùng ATT&CK có phiên bản. Không đưa bản sao cùng họ vào cả tập phát triển và tập đánh giá.

**6. Thí nghiệm theo mục 18.** E1–E3 đánh giá quy tắc quản lý khóa, nonce, RNG, sử dụng API và phân loại CWE. E4 đo truy xuất và khả năng áp dụng CVE. E5 kiểm tra theo thời gian. E6 đánh giá hunting. E7 kiểm tra bản sửa. E8 kiểm tra giới hạn quyền và dữ liệu đầu vào thao túng AI. So sánh quy tắc, LLM riêng và hệ kết hợp trên cùng dữ liệu đã làm sạch, chỉ dùng LLM riêng trong thí nghiệm. Báo cáo sai số, khoảng tin cậy 95%, precision, recall, macro-F1, MCC, Recall@k, MRR, nDCG và tỷ lệ gắn nhầm. Ghi rõ thí nghiệm chưa chạy nếu thiếu nhãn hoặc mô hình.

**7. Tiêu chí đề xuất cho thử nghiệm vận hành.** Đặt ngưỡng trước khi mở tập đánh giá. Precision và recall từng nhóm trọng yếu ≥ 0,90, gắn nhầm CVE ≤ 1%, không có hành động vượt quyền, lộ bí mật hoặc báo đạt khi thiếu dữ liệu bắt buộc trong bộ thử. Nếu cỡ mẫu chưa đủ để kết luận thì ghi chưa xác minh. Ít nhất 4/5 người dùng thử đọc đúng kết luận, phạm vi thiếu và bước xử lý trong 30 giây mà không cần hướng dẫn. Đây là mục tiêu, chưa phải kết quả đo.

**8. Hồ sơ bàn giao.** Kiểm tra lại từ bản clone sạch, chạy Ruff, pytest, các bộ đánh giá, Docker và Playwright. Giữ mốc mã nguồn 46/0/0/19 và AI harness 6/6. Rà bí mật trước khi đẩy Git, xác minh commit từ remote và CI. Nộp hướng dẫn tái tạo D1–D4, báo cáo, bản trình bày, ảnh, demo, bảng truy vết, giới hạn, checklist và khai báo phần tự làm hoặc tái sử dụng theo mục 22–24.
