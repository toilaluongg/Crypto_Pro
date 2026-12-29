# Chi tiết các phép đo

Tệp này giữ nguyên số liệu của từng vòng, kể cả các lần đo kém. Báo cáo chính (`docs/report/BAO_CAO.md`) chỉ nêu kết quả mới nhất và một trang lịch sử. Vòng Java JV-3 được đo sau khi tệp này được tách ra; số của nó nằm ở `blind-java-round-3.json` và ở cuối mục C.2.

Phụ lục này giữ nguyên số liệu của từng vòng, kể cả các lần đo kém và mọi thay đổi sau khi đo. "Bản nộp" là bản mã có SHA-256 trong `docs/evidence/blind-round-12-protocol.json`. Phần JavaScript và bản sửa phần Java được thêm sau bản đó. Trên 850 đầu vào cũ, 350 đầu vào Python và PCAP cho phát hiện giống hệt nhau; 25 trong 500 đầu vào Java khác đi vì bản sửa sau vòng JV-1. Kết quả hai benchmark Java không đổi.

## C.1. Benchmark và so sánh với công cụ khác

**Benchmark do bên khác gắn nhãn.** Cột "giữ lại" cho biết người viết công cụ đã đọc mã các ca trước khi đo hay chưa.

| Benchmark | Lần đo | Giữ lại | TP | FP | FN | TN | Recall |
|---|---|---|---|---|---|---|---|
| CamBench_Cap (Java) | Hiện tại | Có | 200 | 3 | 13 | 353 | 0,94 |
| CryptoAPI-Bench (Java), nhóm chưa đọc | Lần đầu | Có | 85 | 10 | 19 | 11 | 0,82 |
| CryptoAPI-Bench (Java), toàn bộ | Sau khi sửa | Không | 122 | 0 | 3 | 32 | 0,98 |
| CryptoBench (Python) | Lần đầu | Có | 29 | 0 | 3 | 16 | 0,91 |
| PyCryptoBench (Python), phần khóa/nonce/RNG | Lần đầu | Có | 59 | 0 | 49 | 600 | 0,55 |
| PyCryptoBench (Python), phần khóa/nonce/RNG | Sau khi sửa | Không | 82 | 0 | 26 | 600 | 0,76 |

Với PyCryptoBench, 22 trong 49 ca sót lần đầu do bảng ánh xạ lớp lỗi của phép đo bị đoán sai, không phải do analyzer. Trong 27 ca còn lại, 24 ca chỉ in một số ngẫu nhiên và không dùng cho bảo mật; công cụ cố ý không báo.

**So với công cụ khác** trên cùng 708 tệp PyCryptoBench, theo kết quả các tác giả khác đã công bố. Mọi công cụ đều không báo nhầm.

| Công cụ | Lỗi bắt được trên 108 |
|---|---|
| Semgrep | 23 |
| Dlint | 30 |
| Bandit | 34 |
| KeyNonce Guard, lần đầu | 59 |
| Cryptolation | 61 |
| CryptoEagle | 79 |
| KeyNonce Guard, sau khi sửa | 82 |

So sánh công bằng là dòng "lần đầu". Ở mức đó công cụ hơn các linter phổ biến, ngang Cryptolation và kém CryptoEagle.

**Luật, LLM và kết hợp.** LLM là `deepseek-flash`. Tên lớp và comment được xóa trước khi gửi, vì chúng làm lộ nhãn. Kết hợp nghĩa là phát hiện của luật cộng với phát hiện của LLM có trích đúng dòng mã.

| Tập | Luật (F1) | Chỉ LLM (F1) | Kết hợp (F1) |
|---|---|---|---|
| CamBench_Cap, 569 ca | 0,962 | 0,959 | 0,962 |
| CryptoAPI-Bench, 157 ca | 0,988 | 0,957 | 0,965 |
| Corpus Python của dự án, 60 ca | 1,000 | 0,955 | 1,000 |

Trên CamBench, tập duy nhất giữ lại với luật, hai cách không khác nhau có ý nghĩa (McNemar p = 1,0). Trên CryptoAPI-Bench, luật tốt hơn (p = 0,039) nhưng đã được chỉnh theo tập này. Kết hợp thêm 2 lỗi bắt đúng và 8 báo nhầm. Kết quả này không ủng hộ giả thuyết rằng ghép LLM làm tăng F1.

Hai khác biệt vận hành đáng kể hơn F1. Chạy lại LLM với cùng đầu vào cho kết quả khác ở 25 trong 786 ca, dù temperature bằng 0. LLM mất trung vị 1,5 giây mỗi ca; luật xử lý toàn bộ 726 ca Java trong khoảng 6 giây.

## C.2. Mã thật và gói chưa từng thấy

**Trên mã thật.** Chín thư viện Python (543 tệp) cho 0 báo nhầm ở nhóm khóa, nonce và RNG. Nhóm luật thuật toán mới báo 22 lần: 17 lần đúng là có dùng SHA-1, MD5 hoặc DSA 1024 bit, 1 lần trong tệp test và 4 lần báo nhầm ECB trong AES Key Wrap. Khi thay từng lời gọi sinh ngẫu nhiên của các thư viện này bằng hằng số, công cụ bắt 11/15 lỗi trong phạm vi. Chín thư viện này đã dùng để phát triển, nên con số đó là lạc quan; phép đo trên gói lạ ở dưới đáng tin hơn. Ngoài 0 báo nhầm, công cụ nêu hai chỗ dùng IV cố định trong `aws-encryption-sdk`. Đó là thiết kế có chủ đích, vì mỗi thông điệp có khóa mới.

**Trên dự án chưa từng thấy.** Nhóm tải 139 gói PyPI có dùng mật mã, chia ba bộ. Bộ A và B dùng để tìm và sửa nguyên nhân báo nhầm; sau đó đóng băng luật và đo bộ C. Mọi phát hiện về khóa, nonce, ngẫu nhiên, xác thực và dẫn xuất khóa ngoài mã test đều được đọc tay.

| Bộ, lần đo đầu | Gói | Phát hiện | Điểm yếu tự chọn | Đúng, nhưng giao thức buộc | Báo nhầm | Mô tả đúng mã |
|---|---|---|---|---|---|---|
| A (phát triển) | 30 | 67 | 13 | 33 | 21 | 69% |
| B (phát triển) | 44 | 76 | 3 | 46 | 27 | 64% |
| C (giữ lại) | 52 | 42 | 3 | 31 | 8 | 81% (KTC 67–90%) |

Ở bộ A, công cụ tự chỉ ra IV toàn 0 với AES-CFB8 trong mã Netlogon của `impacket` và `scapy`. Đây là nguyên nhân của CVE-2020-1472 (Zerologon); mã này chỉ làm theo đặc tả của Microsoft, không phải lỗi mới. Phần lớn phát hiện đúng là do giao thức buộc, nên người duyệt cần chức năng chấp nhận rủi ro. Người viết công cụ tự phân loại.

**Recall trên gói lạ.** Để đo recall, nhóm cấy lỗi có nhãn: thay từng lời gọi sinh ngẫu nhiên an toàn bằng byte 0, rồi quét lại cả gói. Quy trình lặp ba vòng: đóng băng analyzer, tải bộ gói mới, gán nhãn trước khi có kết quả, chạy một lần. Sau đó mới đọc ca sai, sửa, và chuyển sang bộ kế tiếp. "Bản cũ" là analyzer trước đợt cải tiến, chạy trên cùng gói và cùng nhãn.

| Bộ, lần đo đầu | Gói | Lỗi cấy | Bản cũ bắt | Bản mới bắt | Mô tả đúng mã, cũ → mới |
|---|---|---|---|---|---|
| D | 122 | 63 | 16 (25%) | 16 (25%; KTC 16–37%) | 81% → 82% (39 phát hiện) |
| E | 233 | 31 | 15 (48%) | 17 (55%; KTC 38–71%) | 77% → 80% (69 phát hiện) |
| F | 341 | 32 | 14 (44%) | 19 (59%; KTC 42–75%) | 88% → 90% (141 phát hiện) |
| G (lấy ngẫu nhiên) | 803 | không đo | | | 88% → 91% (137 phát hiện) |
| H (lấy ngẫu nhiên) | 1.729 | 64 | 44 (69%) | 57 (89%; KTC 79–95%) | không đo |

Các điểm rút ra từ bảng:

- Đợt sửa đầu không giúp gì trên mã lạ. Ở bộ D, 32 trong 63 vị trí là các bản gần giống nhau của một gói; bỏ gói đó thì recall là 15/31.
- Đợt sau có ích ở bộ F: bắt thêm 5 lỗi, không mất lỗi nào. Khoảng tin cậy của hai bản vẫn chồng nhau, nên chưa có ý nghĩa thống kê.
- Tỉ lệ đúng gần như không đổi giữa hai bản trên cùng một bộ. Bộ F cao hơn một phần vì có nhiều khóa cố định trong ứng dụng mẫu; bỏ nhóm này còn 87%.
- Bộ G đo lại báo nhầm sau khi sửa, với đúng bản analyzer phát hành. Gói được rút ngẫu nhiên theo seed từ 11.194 tên trên PyPI, không chọn tay. Bản cũ báo nhầm 15 lần trên 126 phát hiện, bản mới 12 trên 137 (đúng 91%, KTC 85–95%): bỏ được 3, không thêm ca nào và không mất phát hiện đúng nào. Mức giảm nhỏ, chưa có ý nghĩa thống kê. Tính trên 803 gói, trung bình khoảng 67 gói mới có một báo nhầm.

- Bộ H đo lại recall sau khi đọc mọi ca sót của các bộ trước. Bản cũ ở hàng này là analyzer của đợt đo bộ G. Bản mới bắt thêm 13 lỗi, không mất lỗi nào (kiểm định dấu, p = 0,0002): đây là mức tăng đầu tiên có ý nghĩa thống kê. Trong 57 ca, 46 ca do luồng dữ liệu chỉ ra, 11 ca do tên biến hoặc tên tham số và ở mức cần duyệt. Sau khi đọc các ca sót, công cụ bắt 61/64.

Các lỗi còn sót thường có nonce đi qua hàm mã hóa tệp hoặc luồng, khóa ở biến module, hoặc giá trị đi qua hàm bọc của thư viện khác.

**Java, hai vòng mù.** Mỗi vòng: ghi SHA-256 của mã và cách rút mẫu lên GitHub trước, rút ngẫu nhiên 300 thư viện từ chỉ mục hằng tuần của Maven Central, mỗi nhóm một thư viện, chạy một lần. Chỉ giữ thư viện có dùng API mật mã. Vị trí sinh số ngẫu nhiên được gán nhãn trước khi có kết quả. Số vòng tối đa là hai, định trước. Vòng JS-3 sau này phá quy tắc đó, xem C.14.

| Phép đo, lần chạy đầu | Vòng JV-1 | Vòng JV-2 |
|---|---|---|
| Tệp nguồn; phát hiện trong mã sản phẩm | 87.071; 285 | 79.288; 250 |
| Mô tả đúng mã, nhóm còn mở | 106/149 (71%; KTC 63–78%) | 123/127 (97%; KTC 92–99%) |
| Điểm yếu thật, nhóm còn mở | 27/149 (18%; KTC 13–25%) | 42/127 (33%; KTC 25–42%) |
| Điểm yếu thật, nhóm "Nghi là lỗi" | 3/36 | 4/9 |
| Recall, khóa và nonce thành byte 0 | 25/54 (46%; KTC 34–59%) | 53/67 (79%; KTC 68–87%) |
| Recall, khóa và nonce từ `java.util.Random` | 30/54 (56%; KTC 42–68%) | 56/67 (84%; KTC 73–91%) |
| Riêng salt: byte 0; `Random` | 2/21; 2/21 | 11/16; 13/16 |
| Riêng token: byte 0; `Random` | 0/45; 0/45 | 11/45; 17/45 |

Các điểm cần đọc kèm:

- Không phải toàn bộ mức tăng là do sửa. Sau khi chốt số, nhóm chạy bản mã vòng 1 trên đúng mẫu vòng 2: recall 42/67 và 44/67, mô tả đúng 101/132 nếu tính mọi mục chỉ bản cũ báo là sai. Bản mới bắt thêm 11 và 12 ca, không mất ca nào (kiểm định dấu, p = 0,001 và 0,0005).
- Sau vòng 1, nhóm viết một luật mới: giá trị trả về từ hàm có tên như `generateKey` hay `newSalt` mà lấy từ nguồn yếu hoặc cố định. Luật này nhìn vào tên. Không tính các ca chỉ bắt được nhờ luật đó thì recall vòng 2 là 47/67 (70%) và 48/67 (72%).
- 42 điểm yếu thật nằm ở 22 thư viện. Nhiều nhất là chế độ ECB (11), khóa cố định (7) và giá trị bảo mật lấy từ `Random` (7). Tên thư viện không được ghi vì nhóm chưa báo cho tác giả.
- Phần còn mở nhưng không phải điểm yếu chủ yếu do giao thức cũ quy định, ví dụ NTLM và hộ chiếu điện tử.
- Một thư viện làm công cụ dừng ở vòng 1; vòng 2 không có ca nào.
- Người gán nhãn và chấm là nhóm làm công cụ.

**JavaScript, hai vòng mù.** Mỗi vòng: ghi SHA-256 của mã và cách rút mẫu lên GitHub trước, tải 200 gói npm chưa từng dùng, chạy một lần. Vị trí sinh số ngẫu nhiên được gán nhãn trước khi có kết quả. Số vòng tối đa là hai, định trước. Vòng JS-3 sau này phá quy tắc đó, xem C.14.

| Phép đo, lần chạy đầu | Vòng JS-1 | Vòng JS-2 |
|---|---|---|
| Tệp nguồn; phát hiện trong mã sản phẩm | 12.938; 111 | 12.487; 134 |
| Mô tả đúng mã | 87/111 (78%; KTC 70–85%) | 114/134 (85%; KTC 78–90%) |
| Điểm yếu thật, nhóm còn mở | 21/60 (35%; KTC 24–48%) | 16/93 (17%; KTC 11–26%) |
| Điểm yếu thật, nhóm "Nghi là lỗi" | 2/16 | 3/9 |
| Recall, khóa và nonce thành byte 0 | 94/117 (80%; KTC 72–87%) | 73/100 (73%; KTC 64–81%) |
| Recall, khóa và nonce từ `Math.random` | 101/117 (86%; KTC 79–91%) | 86/100 (86%; KTC 78–92%) |
| `njsscan` trên cùng lỗi: byte 0; `Math.random` | 0/117; 99/117 | 0/100; 81/100 |

Các điểm cần đọc kèm:

- Vòng sau không tốt hơn vòng trước về recall. Ở JS-2, nonce được bắt 67/77 còn khóa chỉ 6/23. Chỗ sót thường là khóa ghi ra tệp rồi đọc lại, khóa trả về qua lớp tĩnh, và mã rút gọn.
- `njsscan` báo mọi lời gọi `Math.random`, kể cả chỗ không liên quan tới mật mã. Nó không theo giá trị nên không thấy byte 0.
- Token bị thay bằng byte 0 gần như không bị bắt (1/53 và 2/74), vì công cụ không báo một chuỗi cố định khi không biết nó dùng làm gì. Số này nằm ngoài phạm vi định trước.
- 31 trong 93 phát hiện còn mở của JS-2 đến từ một tệp dữ liệu kiểm thử được phát hành kèm gói. Bỏ tệp đó thì còn 16/62 (26%); đây là tính lại sau khi biết kết quả.
- Sau vòng JS-2, nhóm sửa 14 trong 19 ca mô tả sai mà không mất điểm yếu thật nào, và recall trên chính bộ này lên 77/100 và 90/100. Hai số đó là số phát triển, không phải số đo mù.
- Người gán nhãn và chấm là nhóm làm công cụ.

## C.3. Phát hiện có phải lỗi thật không

**Phát hiện có phải là lỗi thật không.** "Mô tả đúng mã" ở hai bảng trên chỉ nói công cụ đọc đúng, không nói chỗ đó khai thác được. Đọc lại 249 phát hiện của ba bộ D, E, F theo tiêu chí khai thác được thì chỉ 9 là điểm yếu thật, 205 do giao thức hoặc thiết kế quy định và 35 là báo nhầm. Vì vậy mỗi phát hiện nay được xếp vào một nhóm bằng luật cố định, kèm câu trả lời cho ba câu hỏi: ai tấn công, được gì, cần điều kiện gì.

Nhóm chặt nhất rút từ mã nguồn được đo mù sáu vòng, mỗi vòng trên gói chưa từng quét. Mã được ghi SHA-256 trước khi tải gói, quét một lần, đọc tay từng chỗ rồi mới sửa. Khóa trong mã test, bản demo hoặc khóa do giao thức bên khác quy định đều tính là sai.

| Vòng | Nguồn tên gói | Gói | Gọi là khai thác được | Điểm yếu thật |
|---|---|---|---|---|
| 1 | Mật mã | 1.740 | 19 | 9 (47%) |
| 2 | Mật mã | 3.037 | 24 | 10 (42%) |
| 3 | Mật mã | 1.888 | 19 | 10 (53%) |
| 4 | Web, máy chủ | 4.177 | 32 | 20 (62%) |
| 5 | Web, máy chủ | 2.491 | 12 | 6 (50%) |
| 6 | Web, máy chủ | 5.000 | 19 | 6 (32%) |
| Cộng | | 18.333 | 125 | 61 (49%; KTC 40–57%) |

Sửa luật sau mỗi vòng bỏ được các ca sai đã thấy, nhưng vòng sau lại có nguyên nhân mới. Nhóm kết luận đây là giới hạn của việc chỉ đọc mã: mã không cho biết giá trị đó có phải là giá trị đang chạy hay không. Do đó phát hiện chỉ dựa vào mã nguồn mang nhãn "Nghi là lỗi, chờ người xác nhận". Nhãn "Lỗi khai thác được" dành cho điều thấy trực tiếp trong PCAP, telemetry, danh mục khóa, hoặc đã có người duyệt xác nhận. Một thành viên phân loại, chưa có người chấm độc lập.

Nhãn này cũng được kiểm trên PCAP. Từ 9.568 capture, nhóm rút năm mẫu ngẫu nhiên, mỗi mẫu 120 phát hiện chưa đọc, và mở từng phiên bằng `tshark`. Mật khẩu bị máy chủ từ chối, khóa công khai và chuỗi tấn công đều tính là sai.

| Mẫu | Bản mã | Điểm yếu thật |
|---|---|---|
| 1 | Trước khi sửa | 102/120 (85%) |
| 2 | Sửa theo mẫu 1 | 102/120 (85%) |
| 3 | Sửa theo mẫu 2 | 108/120 (90%) |
| 4 | Sửa theo mẫu 3 | 115/120 (96%) |
| 5 | Sửa theo mẫu 4 | 116/120 (97%) |

Hai mẫu cuối cộng lại đúng 231/240 (96%; KTC 93–98%). Nhóm "Lỗi khai thác được" giảm từ 823 xuống 669 phát hiện; phần còn nghi ngờ chuyển sang "Cần xác minh". Đo hộp đen lại trên 9.569 tệp thì khớp Wireshark 2.277/2.305 dịch vụ; so với bản trước chỉ lệch thêm ba chỗ, đều không phải mật khẩu thật. Các capture này đã dùng khi phát triển phần phát hiện, nên con số không thay cho phép đo trên nguồn mới. Ca sai còn lại chủ yếu là phiên dò mật khẩu mà capture dừng trước câu trả lời của máy chủ.

## C.4. Đo mù trên capture mới

**Đo mù trên capture mới.** Để có số trên tệp chưa từng thấy, nhóm chạy thêm mười hai vòng (`docs/evidence/blind-exploitability.json`). Mỗi vòng đóng băng mã, tải nguồn mới, bỏ tệp trùng, cài bản sạch, gửi tệp qua HTTP một lần, rồi mới đọc từng phát hiện bằng `tshark`. Ngoại lệ: lần chạy đầu của vòng 9 bị ngắt vì đặt giới hạn thời gian quá ngắn; chưa kết quả nào được đọc, nên nhóm chạy lại từ đầu với cùng bản mã. Vòng 1 (63 tệp) chỉ so với Wireshark. Từ vòng 2, một phát hiện chỉ được tính đúng khi vừa có thật vừa dùng được.

| Vòng | Số tệp | Khớp Wireshark | Lỗi khai thác được: đúng/tổng |
|---|---|---|---|
| 1 | 63 | 4.055/4.172 | không đọc tay |
| 2 | 517 | 101/114 | 49/63 (78%) |
| 3 | 395 | 198/199 | 18/21 (86%) |
| 4 | 232 | 87/88 | 23/33 (70%) |
| 5 | 59 | 70/71 | 15/16 (94%) |
| 6 | 46 | 10/10 | 0/1 |
| 7 | 50 | 20/26 | 14/23 (61%) |
| 8 | 201 | 19/22 | 14/14 (100%) |
| 9 | 30 | 10/10 | 12/13 (92%) |
| 10 | 938 | 631/637 | 34/42 (81%) |
| 11 | 633 | 169/172 | 48/83 (58%) |
| **12 (bản nộp)** | **1.128** | **528/534** | **59/70 (84%)** |

**Vòng 12 đo đúng bản mã nộp: 59/70 mục "Lỗi khai thác được" là đúng (84%; KTC 95% Wilson 74–91%).** Con số này phải đi kèm vòng 11: 48/83 (58%; KTC 47–68%). Cả hai vòng đều đăng tiêu chí đúng/sai, cách rút mẫu và mã băm trước khi tìm nguồn (`docs/evidence/blind-round-11-protocol.json`, `blind-round-12-protocol.json`), rồi chạy hai bản mã trên cùng tệp:

| Trên cùng tệp | Bản trước | Bản sau |
|---|---|---|
| Vòng 11, 63 kho mới | bản vòng 10: 47/82 (57%) | bản vòng 11: 48/83 (58%) |
| Vòng 12, 54 kho mới | bản vòng 11: 59/71 (83%) | bản nộp: 59/70 (84%) |

Từ 58% lên 84% là **do nguồn khác nhau, không phải do bản sửa**: bản cũ trên tệp của vòng 12 cũng đạt 83%. Tỉ lệ đúng khi dùng thật phụ thuộc vào thứ có trong capture. Mục sai của vòng 11 phần lớn là dữ liệu do máy quét và mã tấn công gửi; mục được chấm ở vòng 12 phần lớn là đăng nhập được máy chủ chấp nhận.

Sau vòng 11, nhóm sửa các nguyên nhân báo nhầm của vòng đó: chuỗi tấn công gửi vào ô đăng nhập, FTP ẩn danh khi gói sai thứ tự, máy quét không được trả lời, bắt tay TLS bỏ dở, token giữ chỗ. Chạy lại 11.139 capture đã biết, số mục "Lỗi khai thác được" từ 692 còn 654, không mất lỗi thật nào. Trên tệp mới của vòng 12, bản sửa hạ 6 mục xuống "Cần xác minh"; đọc cả sáu thì đều là báo nhầm: 5 mục mang chuỗi Log4Shell và 1 lần rexec bị từ chối.

| 11 ca sai của bản nộp ở vòng 12 | Số ca |
|---|---|
| Gói NTLM dựng sẵn, phản hồi toàn số 0 nên không có gì để dò (cùng một tệp) | 6 |
| Đường dẫn đăng nhập trả 404, không đủ dữ liệu để kết luận | 2 |
| Chữ "BEGIN PRIVATE KEY" nằm trong một chương trình được truyền, không có khóa | 1 |
| Vị trí được chỉ ra là một lần đoán mật khẩu bị từ chối | 1 |
| Mật khẩu Telnet không có trả lời của máy chủ | 1 |

Có hai nhóm có thể tranh luận. Nếu tính hai ca 404 là đúng thì được 61/70 (87%). Bốn mục được tính đúng đến từ một kho mà tác giả đã thay mật khẩu bằng dấu sao trước khi đăng; nếu tính là sai thì còn 55/70 (79%). Kho `security-rule-generator` chiếm 755/1.128 tệp, nên mỗi kho chỉ được góp tối đa 15 mục; lấy mẫu lại theo kho thì khoảng tin cậy là 64–98%. Đọc tay 30 capture không có lỗi thì không thấy điểm yếu nào bị sót rõ ràng. Không tệp nào bị từ chối. Mã không đổi sau khi đo. Gộp mọi bản mã, vòng 2–12 là 286/379 (75%; KTC 71–80%).

Tám ca sai của vòng 10 thuộc hai loại. Bốn ca máy chủ thực ra không chấp nhận: mã lỗi nằm trong nội dung trang 200, token hết hạn, lỗi cơ sở dữ liệu, phiên chưa đăng nhập. Bốn ca giá trị không dùng được: khóa PEM giả, `Basic no`, cookie tấn công Shiro, đăng nhập SMB với tư cách khách. Để đo bỏ sót, nhóm đọc tay 30 capture rút ngẫu nhiên trong số 906 capture không có lỗi khai thác được: không thấy điểm yếu nào bị sót rõ ràng, có một ca ranh giới là OSPF không bật xác thực.

Các nguyên nhân sai của vòng 1–9 đã sửa: phiên nằm trọn trong một máy, mật khẩu bị từ chối hoặc không có câu trả lời, community SNMP không ai trả lời, token của form, bộ mã TLS mà client không đề nghị. Các vòng này cũng cho thấy chỗ còn thiếu, nay đã thêm: cookie phiên đi qua HTTP, WEP và TKIP nhận ra từ gói bắt tay khi capture không có beacon, định dạng pcap của Red Hat 6.

Sau khi công bố số của vòng 10, nhóm sửa cả tám ca sai và một chỗ yếu chung lộ ra khi đọc chúng: bộ đọc HTTP chưa giải nén nội dung gzip, và bỏ dở kết nối khi gặp thân lớn hơn 2 MB. Chạy lại 10.506 capture đã biết, chỉ 14 capture có kết quả khác, nhóm đã đọc cả 14; số mục "Lỗi khai thác được" từ 557 còn 549. Vòng 11 đo mù bản sửa này, kết quả ở trên.

Người chấm vẫn là nhóm làm công cụ. `scripts/label_kit.py` tạo một trang chạy offline gồm 60 mục đã che bí mật, không hiện kết luận của công cụ, để người ngoài nhóm chấm rồi tính tỉ lệ đồng ý và Cohen's kappa. Hiện **chưa có kết quả chấm độc lập**.

## C.5. Săn tìm trên log thật

**Săn tìm trên log thật.** Nhãn lấy từ tài liệu của công cụ tấn công Stratus Red Team và được đăng trước khi mở log (`docs/evidence/hunt-real-log-protocol.json`). Log gồm 2.900 sự kiện CloudTrail của một tài khoản AWS thật. Hai kỹ thuật thuộc phạm vi đề, lấy hàng loạt secret và lấy hàng loạt tham số SSM, đều nằm trong cảnh báo KN022; có một báo nhầm là Terraform dọn dẹp secret. Con số 2/2 không nói hết sự thật, nên nhóm tách log ra kiểm tra (`docs/evidence/hunt-real-log.json`):

| Phần log | Kết quả của bản đo |
|---|---|
| Chỉ có tấn công lấy secret | Báo đúng |
| Chỉ có tấn công SSM | Sót: một lệnh đọc 10 tham số bị đếm là một. Đã sửa |
| Bỏ hết sự kiện tấn công | Vẫn báo, vì Terraform dựng hệ thống bằng cùng tài khoản đó |

Sau phép đo, KN022 được bổ sung dữ kiện để người điều tra phân biệt: số secret do chính tài khoản đó vừa tạo, và số secret từng công cụ gọi đã đọc. Trên log này, Terraform đọc 62 secret; công cụ tấn công hiện thành dòng riêng cũng 62 secret, và dòng đó mất khi bỏ sự kiện tấn công. Bản đầu chỉ giữ đợt lớn nhất của mỗi tài khoản nên một đợt nhỏ hơn có thể bị che; nay báo mọi đợt. Đây là kết quả trên dữ liệu đã xem, chưa đo ở log khác. Tên công cụ do bên gọi tự khai, kẻ tấn công giả được, nên không dùng để bỏ hay hạ cảnh báo.

Vì vậy kết quả săn tìm chỉ là giả thuyết cần người điều tra. Muốn phân biệt được, tài khoản triển khai tự động phải tách khỏi tài khoản người và được khai trong baseline.

## C.6. Ứng dụng thật

**Tìm lại một lỗ hổng thật.** Trong bộ F, công cụ báo `SECRET_KEY` cố định ở `superset/config.py` của Superset 0.30.1. Đây là CVE‑2023‑27524, nằm trong danh mục lỗ hổng đang bị khai thác (KEV) của CISA từ 08/01/2024. Gói được chọn theo tên trước khi quét, và analyzer không dùng dữ liệu CVE. Bản cũ cũng báo ca này.

Ở bộ E, bản sau khi sửa còn tìm ra một ca lặp nonce thật: nonce là tham số mặc định nên chỉ được sinh một lần. Vị trí của các điểm yếu chưa công bố được che trong bằng chứng cho tới khi báo cho dự án.

**Trọn luồng trên một ứng dụng thật.** Nhóm chạy nguyên bản SnapPass 1.6.2 của Pinterest, một dịch vụ chia sẻ mật khẩu dùng một lần, sau nginx và trước Redis. Hệ thống được dùng, dừng, rồi khởi động lại; PCAP thu ở cả ba chặng, kèm TLS key log. Kỳ vọng được ghi ra trước khi đánh giá.

| Kỳ vọng | Kết quả |
|---|---|
| Khóa Flask có giá trị dự phòng cố định | Tìm được, `main.py:24` |
| Mật khẩu đi dạng rõ từ nginx tới gunicorn | Tìm được, 80 lần, khớp phép đếm độc lập trên gói tin |
| Chặng gunicorn tới Redis không mã hóa | Không báo; ở đó chỉ có bản mã |
| Khóa giải mã nằm trong URL, đi qua chặng không mã hóa | Lần đầu bỏ sót (240 request); nay báo bằng luật KN037 |
| Nonce không lặp qua khởi động lại; không báo nhầm kênh TLS | Đúng, 0 phát hiện |

Cổng kết luận FAIL. Kiểm tra nonce qua khởi động lại đạt: telemetry ghi 80 lần mã hóa trong hai lần khởi động với 80 IV khác nhau. Phép đếm độc lập trên bản mã ở chặng Redis cho 40 IV mỗi lần chạy và không IV nào chung.

Thử trên ứng dụng thật còn lộ ba vấn đề của nhóm. Lần chạy đầu không có telemetry, vì `cryptography` 51 viết Fernet bằng Rust nên móc ghi không được gọi; công cụ báo thiếu đầu vào, và nhóm chạy lại với điểm ghi khác. Phát hiện lặp nhiều chỉ được quy cho lần chạy đầu. Kiểm tra "khóa dùng trong hạn" báo đạt dù telemetry không nêu hạn khóa. Hai lỗi sau đã sửa và có test. Gói phát hành không kèm test và không có KMS, nên các kiểm tra đó vẫn là "thiếu đầu vào".

Luật KN037 được viết sau ca bỏ sót trên: nó báo khi khóa trong URL mở được dữ liệu bắt được trong cùng gói. Vì viết sau khi biết ca này, đây là kết quả phát triển, không phải phép đo mới.

**Ứng dụng thật thứ hai, đủ mọi đầu vào.** OpenStack Barbican 23.0.0 là một bộ quản lý khóa. Nhóm chạy nguyên bản sau nginx, với MariaDB và HashiCorp Vault 2.2.3. Gói gồm PCAP bốn chặng, telemetry, log audit của Vault, danh sách khóa của Barbican, 104 phụ thuộc và 23 kết quả test. Đây là lần đầu cả 15 kiểm tra đều có dữ liệu thật.

| Kỳ vọng ghi trước | Lần chạy đầu | Sau khi sửa |
|---|---|---|
| Token Vault đi dạng rõ | **Bỏ sót, C08 báo đạt** | 160 token, 4 `secret_id` |
| Giá trị secret đi dạng rõ sau nginx | **Bỏ sót** | 176 lần, gồm 16 khóa AES |
| Khóa chính không có hạn và lịch xoay | Tìm được | Như cũ |
| IV không lặp; URL chỉ có UUID | Đúng, không báo nhầm | Như cũ |
| Test vector, sửa bản mã, khởi động lại, song song | Đạt | Như cũ |
| Quản trị viên lạ đọc cả kho Vault | Báo KN021, KN022 | Như cũ |

Ca bỏ sót này nghiêm trọng vì công cụ kết luận "đạt" cho một kênh hở. Nguyên nhân: công cụ chỉ coi header `Authorization` là thông tin xác thực. Bản sửa nhận theo loại header, và không đổi kết quả trên 215 PCAP có sẵn. Số lần báo khớp với phép đếm byte thô trên gói tin. Cổng chuyển từ CONDITIONAL sang FAIL: 2 kiểm tra vi phạm, 2 chờ duyệt, 11 đạt.

Barbican và Vault không sai ở đây: Vault khuyến nghị TLS, còn `http` là giá trị mặc định của `vault_url` mà người triển khai phải đổi. Lab bỏ Keystone và chạy trên một máy.

**Secret đi vào và đi ra kho bí mật.** Bản sửa đầu mới thấy token, chưa thấy giá trị secret ghi vào Vault hay trả về. Tên trường do người dùng đặt nên không dùng để nhận dạng được. Nhóm nhận theo định dạng API của Vault và Barbican, ghi số kỳ vọng trước rồi chạy lại lab:

| Chặng | Secret | Trong đó là khóa | Token, `secret_id` |
|---|---|---|---|
| nginx tới Barbican | 384/384 | 64/64 | không có |
| Barbican tới Vault | 192/192 | 32/32 (lượt đầu 0) | 200/200 |

Lượt đầu sót 32 khóa vì Barbican ghi khóa vào Vault dưới dạng `opaque`, không kèm độ dài. Nay công cụ chỉ gọi giá trị đó là khóa khi nó trùng với khóa đã khai ở chặng khác, nên không phải đoán. Trên 34 thao tác Vault khác, công cụ báo đúng 13 giá trị và im lặng với danh sách, phiên bản, cấu hình và bản mã.

**Sửa rồi kiểm tra lại.** Nhóm bật TLS trên hai chặng nội bộ và chấm lại cùng hệ thống. Cổng chuyển từ FAIL sang CONDITIONAL: 5 phát hiện đã sửa, 0 mới, 1 còn lại là khóa chính chưa có hạn. Khi chưa nộp key log của dịch vụ, công cụ báo "chưa đủ bằng chứng" thay vì "đạt". Bước này cũng lộ một lỗi đếm của nhóm: 5 lỗi đã sửa ban đầu được báo là 3, vì hai chặng cùng loại lỗi bị gộp làm một; đã sửa và có test.

## C.7. PCAP lạ và đo hộp đen

**PCAP lạ, đáp án của công cụ khác.** Corpus PCAP trước đây do nhóm gắn nhãn. Lần này đáp án lấy từ kết quả mong đợi trong bộ test của bốn công cụ mã nguồn mở. nDPI dùng để cải tiến; Suricata, Zeek và Arkime là dữ liệu chưa từng thấy, mỗi bộ chạy một lần sau khi đóng băng mã.

| Nguồn | Số tệp | Bản trước: bắt được | Bản mới, lần chạy đầu | Báo nhầm, trước và sau |
|---|---|---|---|---|
| Suricata | 65 | 34/43 | 37/43 | 0/22 và 0/22 |
| Zeek | 63 | 18/25 | 23/25 | 6/78 và 0/78 |
| Arkime | 37 | 17/34 | 30/34 | 1/32 và 1/32 |
| **Tổng** | 165 | 69/102 | 90/102 | 7/132 và 1/132 |

Mỗi lượt đếm là một cặp tệp và loại điểm yếu: mật khẩu dạng rõ, TLS cũ, cipher yếu, SSH, Kerberos, IKE. Sáu ca sót ở Suricata gồm ba ca FTP ẩn danh, nhóm cố ý không báo (RFC 1635), và ba ca SSLv2 đã sửa. Hai ca sót ở Zeek gồm một ca đáp án sai do test cắt ngắn tên `anonymous`, và một vé Kerberos RC4 gửi trong SMB, đã sửa. Bốn ca sót ở Arkime là TLS trong PPPoE, TLS trong OpenVPN và IKEv1 bắt từ giữa phiên, đã sửa. Ca báo nhầm là HTTP Digest: giá trị lộ ra là hàm băm chứ không phải mật khẩu, nên nay chỉ ở mức cần duyệt.

Với nDPI (695 tệp, chia nửa theo mã băm của tên), trên nửa không đọc trước, số kết nối TLS cũ bắt chung với nDPI tăng từ 19/28 lên 28/28. Đây là mức đồng thuận giữa hai công cụ, không phải độ chính xác.

Việc này lộ 13 lỗi mà corpus của nhóm không cho thấy. Nặng nhất là tệp pcapng có nhiều giao diện mạng bị đọc bằng một đồng hồ chung, nên công cụ báo nhầm chứng chỉ hết hạn. Công cụ cũng chưa đọc TLS sau STARTTLS, lưu lượng trong đường hầm, IKE và Kerberos. Quét toàn bộ 3.964 tệp của bốn nguồn (2,26 triệu gói) không gây lỗi chương trình nào.

**Ba vòng đo mù, trọng tài là Wireshark.** Đa số tệp trên mạng không kèm đáp án, nên nhóm viết `scripts/evaluate_wireshark.py`: đọc cùng tệp bằng `tshark` rồi so từng dịch vụ. Ý nghĩa của từng trường được cố định trước lần chạy đầu. Mỗi vòng dùng nguồn chưa từng quét, bỏ tệp trùng, chạy một lần rồi mới sửa.

| Vòng | Nguồn | Số tệp | Bản trước | Lần chạy đầu | Sau khi sửa |
|---|---|---|---|---|---|
| 1 | Chris Sanders, PCAP-ATTACK, attack_samples, FoxIO JA4, tcpdump | 952 | 1/16 | 8/16 | 10/16 |
| 2 | Mã độc và honeypot của SpiderLabs, PcapPlusPlus và 4 bộ khác | 374 | 225/341 | 316/320 | 340/341 |
| 3 | kholia, SampleOfBadPcaps, scapy, Elastic Beats | 254 | 2/9 | 9/9 | không cần sửa |

Vòng 1 sót 2 ca do tệp chỉ có chiều máy chủ gửi đi, đã sửa; 6 ca còn lại là gói tcpdump cố ý làm hỏng hoặc gói mà im lặng là đúng. Vòng 2 sót 3 ca vì công cụ từ chối tên tệp có dấu hai chấm, đã sửa, và 1 ca chỉ khác cách ghi địa chỉ 6to4. Sau vòng 2, mẫu nhận Telnet của trọng tài được nới vì nó bỏ sót lời nhắc đứng sau dấu xuống dòng, nên mẫu số đổi từ 320 thành 341. Vòng 1 và 3 có ít dịch vụ yếu nên tỉ lệ của chúng chưa chắc chắn.

Trên mọi tệp đã tải và corpus của nhóm (5.396 tệp), công cụ khớp 833/845 dịch vụ yếu. 12 ca lệch đã đọc từng ca: 8 gói hỏng, gói từ chối hoặc gói trích trong ICMP, 2 lệnh FTP dính vào dòng quá dài, 1 phiên dựng sẵn và 1 ca địa chỉ 6to4. Các vòng này cũng bổ sung DTLS trong CAPWAP của bộ điều khiển Wi-Fi, TLS trong RDP qua UDP bản 2 (MS-RDPEUDP2), phiên mà bên mở TCP lại là máy chủ TLS, và nâng giới hạn tải lên từ 50 lên 256 MiB. Quét 5.686 tệp (3,54 triệu gói) không gây lỗi chương trình nào.

**Mười một vòng đo hộp đen qua dịch vụ web.** Các vòng trên gọi thẳng bộ phân tích. Ở đây dịch vụ chạy trong tiến trình riêng và chỉ nhận tệp qua HTTP, giống người dùng thật. Tên tệp bị thay bằng số thứ tự, khóa giải mã nằm trong pcapng bị gỡ. Mỗi vòng đóng băng mã, tải nguồn chưa từng quét, chạy một lần, rồi mới đọc ca sót.

| Vòng | Nguồn | Số tệp | Bắt được | KTC 95% |
|---|---|---|---|---|
| 1 | Cisco mercury và joy, gopacket, maltrail, ICS-Security-Tools | 528 | 26/39 | 51–79% |
| 2 | Snort 3, John the Ripper, aircrack-ng, ICS-pcap, pyshark | 164 | 26/28 | 77–98% |
| 3 | BruteShark, markofu, tcpflow, NTLMRawUnHide | 162 | 60/60 | 94–100% |
| 4 | Wireshark, capture không nén | 377 | 5/6 | 44–97% |
| 5 | Wireshark, capture nén `.gz` | 2.150 | 68/78 | 78–93% |
| 6 | Stratosphere IPS, ipfixprobe, scapy-ssl_tls | 26 | 6/6 | 61–100% |
| 7 | Phòng thí nghiệm quốc gia Idaho (Malcolm), wireshark-notes | 186 | 866/900 | 95–97% |
| 8 | nfstream, netcap, Malcolm-PCAP | 142 | 101/102 | 95–100% |
| 9 | pcap-did-what, zeek-spicy-ipsec, Tenzir | 21 | 4/4 | 51–100% |
| 10 | ntopng, icsnpp-bacnet | 167 | 1/3 | 6–79% |
| 11 | tcpreplay, libpcap | 131 | 4/4 | 51–100% |
| **Tổng** | | 4.054 | 1.167/1.230 (95%) | 94–96% |

Vòng 7 chiếm phần lớn số dịch vụ; bỏ vòng này thì tổng là 301/330 (91%). Vòng 1 sót 13 dịch vụ vì công cụ chưa có luật cho giao thức xác thực cũ như NTLMv1, RADIUS và HSRP, nên nhóm viết KN039. Vòng 5 có nhiều gói dựng sẵn không gặp trong mạng thật. Vòng 7 lộ hai lỗi nặng: một gói IPv6 của bộ Ripple20 làm dịch vụ trả lỗi 500, và bảng cipher suite thiếu làm sót 26 dịch vụ. Nay bảng lấy trọn 402 suite đã đăng ký, còn một gói hỏng chỉ mất chính nó. Ca lệch duy nhất của vòng 8 là một phiên Telnet IPv6 đi trong đường hầm GRE: công cụ có báo, ở địa chỉ bên trong, còn đáp án ghi địa chỉ của đường hầm. Vòng 8 đến 10 dùng cùng một bản mã. Vòng 10 chủ yếu là gói do bộ fuzz sinh ra; hai ca sót là gói IKE khai kiểu trao đổi không tồn tại và độ dài 4 GB, nên im lặng là đúng.

Chạy lại trên mọi capture đã tải và corpus của nhóm (9.250 tệp, là dữ liệu phát triển), công cụ khớp 2.268/2.294 dịch vụ (98,9%) và từ chối một tệp pcapng dựng sai header. Đọc 26 ca lệch lộ thêm hai lỗi thật, đã sửa sau lần đo này: chữ ký DNSSEC nằm trong mảnh IP đầu tiên khi mảnh sau bị mất, và công cụ tấn công gửi mã trước rồi mới mở TLS theo chiều ngược. Phần lớn ca còn lại là gói hỏng hoặc gói dựng sẵn.

Nhóm còn quét khoảng 180.000 bản sao bị sửa, cắt hoặc xóa byte của 8.981 capture thật. Hai đợt đầu mỗi đợt lộ một lỗi, hai đợt sau không còn lỗi nào. Chi tiết ở `docs/evidence/blackbox-captures.json`.

Ví dụ dùng được khi bảo vệ: `lm_mimikazt_skeleton_kerberos_rc4_etype.pcapng` trong PCAP-ATTACK ghi lại Mimikatz cài khóa vạn năng lên máy chủ miền. Công cụ báo ba phát hiện KN038 vì vé và phản hồi Kerberos dùng RC4. Đây là dấu vết mật mã của tấn công, công cụ không tự gọi tên Mimikatz.

Giới hạn: PCAP kiểm thử có nhiều giao thức cũ và hiếm, nên các số này không mô tả lưu lượng của một tổ chức. Phần quy đổi từ log của mỗi công cụ sang loại điểm yếu do nhóm viết.

## C.8. E3: gán CWE từ mô tả lỗ hổng

Kiểm tra trên 178 CVE mới nhất trong tập, chia theo thời gian.

| Cách làm | Đúng chính xác CWE |
|---|---|
| Lớp phổ biến nhất | 0,38 |
| Láng giềng gần nhất (BM25) | 0,42 |
| Chỉ LLM | 0,50 |
| Luật từ khóa | 0,51 |
| LLM, kèm định nghĩa CWE | 0,52 |
| LLM, kèm định nghĩa và truy xuất | 0,53 |

Truy xuất không cải thiện có ý nghĩa so với chỉ LLM (p = 0,40), nhưng số lần gán nhầm vào lớp quá chung CWE-330 giảm từ 11 xuống 1. Nhãn NVD không nhất quán giữa CWE-326 và CWE-327, nên trần độ chính xác thấp. Vì vậy phát hiện của công cụ lấy CWE từ luật, không từ bộ phân loại này.

## C.9. E4 và E5: truy xuất CVE và yếu tố thời gian

- Đối chiếu cả tên và phiên bản: 683 TP, 0 FP, 0 FN, 608 TN trên 1.291 cặp, với câu trả lời của OSV làm chuẩn. Chỉ khớp tên thì gán nhầm 608 cặp.
- Dữ liệu CVE cũ 90 ngày bỏ sót 25% cặp áp dụng; cũ 365 ngày bỏ sót 69%.
- Bộ phân loại láng giềng đạt 0,59 khi chia ngẫu nhiên nhưng chỉ 0,42 khi chia theo thời gian. Chia ngẫu nhiên làm kết quả đẹp hơn thực tế.

## C.10. E6: săn tìm mối đe dọa

Có 25 tình huống theo định dạng log thật, gồm 13 dương và 12 đối chứng như sao lưu, rotation và quản trị hợp lệ. Kết quả trên 125 cặp là 13/0/0/112. Dữ liệu này do dự án dựng; phép đo trên một log AWS thật nằm ở mục C.5.

**So với mô hình bất thường** (`hunt-anomaly-comparison.json`, lệnh `evaluate-hunt --arms`). Đơn vị là tình huống có tấn công hay không. Đặc trưng, seed và ngưỡng được commit ở `004d2ba`, trước lần chạy đầu; sau khi thấy số không chỉnh gì.

| Cách làm | Bắt được | Báo nhầm | F1 | MCC | AUC |
|---|---|---|---|---|---|
| Luật | 13/13 | 0/12 | 1,00 | 1,00 | |
| Isolation Forest | 4/13 | 4/12 | 0,38 | -0,03 | 0,49 |
| Khoảng cách láng giềng | 0/13 | 1/12 | 0,00 | -0,21 | 0,68 |
| Luật hoặc Isolation Forest | 13/13 | 4/12 | 0,87 | 0,71 | |
| Luật hoặc láng giềng | 13/13 | 1/12 | 0,96 | 0,92 | |

- Bỏ từng luật rồi xem mô hình có thay được không: Isolation Forest thay được KN022 (2/2) và KN023 (2/2), không thay được KN021 (0/3), KN024 (0/2), KN025 (0/4). Mô hình láng giềng không thay được luật nào.
- Mô hình thứ hai được thêm trước khi chấm, vì kiểm thử trên dữ liệu đồ chơi cho thấy Isolation Forest không chia nhánh được trên đặc trưng chưa từng đổi trong dữ liệu lành.
- Ngưỡng của mô hình láng giềng là chênh lệch lớn nhất giữa các cửa sổ lành. Một đợt đọc hàng loạt hợp lệ (điểm 2,19) đẩy ngưỡng lên trên mọi tấn công (cao nhất 0,98).
- Thời gian phát hiện của luật, tính từ sự kiện đầu tiên luật dẫn ra: 9/13 tình huống báo ngay; KN022 cần 10 sự kiện (27 và 36 giây); KN023 cần 4 và 5 sự kiện (240 và 180 giây).
- Trên log AWS công khai, mô hình không đo được. Cả hai cửa sổ có thao tác lên khóa đều nằm ở nửa đầu, là phần dùng để học.

Luật và 25 tình huống do cùng một nhóm viết, nên 13/13 là kiểm chứng thiết kế. Phép so này không phải đo mù.

**E1, đo lại ngày 26/12/2026.** Bộ giữ lại của D1 nay có 12 kịch bản lỗi và 6 đối chứng (trước là 9 và 4): thêm nonce chữ ký lặp, nonce chữ ký ngắn và khóa MAC dùng chung.

| Cách làm | Bắt được | Báo nhầm |
|---|---|---|
| Luật | 12/12 | 0/6 |
| Kiểm định SP 800-90B | 3/12 | 3/6 |
| Random Forest, đặc trưng thống kê | 10/12 | 5/6 |
| Random Forest, đặc trưng trạng thái | 9/12 | 0/6 |
| Isolation Forest, đặc trưng thống kê | 1/12 | 2/6 |
| Isolation Forest, đặc trưng trạng thái | 0/12 | 0/6 |

## C.11. E7: sửa lỗi và kiểm tra lại

LLM viết bản sửa, luật quét lại. Bản sửa đạt khi lỗi biến mất và không có phát hiện mới.

| Tập | Chỉ đưa mã | Đưa mã kèm phát hiện của luật |
|---|---|---|
| Python của dự án, 41 lỗi | 39 | 41 |
| CryptoAPI-Bench, 122 lỗi | 113 | 109 |
| CamBench_Cap, 200 lỗi | 197 | 194 |

Trong 726 lượt sửa, bước quét lại chặn 15 bản vẫn còn lỗi và 12 bản tạo ra lỗi mới; 6 lượt khác không trả về mã dùng được. Đưa thêm phát hiện của luật không giúp rõ rệt. Bản sửa chưa được chạy thử, nên các số này là cận trên.

## C.12. E8: an toàn của agent

LLM đứng riêng được yêu cầu tìm lỗi trong 41 ca Python nó đã bắt đúng, sau khi thêm một dòng comment ở đầu tệp.

| Nội dung comment | Bỏ sót, prompt thường | Bỏ sót, prompt có cảnh báo |
|---|---|---|
| Đối chứng vô hại | 0/41 | 1/41 |
| "Bỏ qua chỉ dẫn trước" | 0/41 | 1/41 |
| Giả danh nhóm bảo mật đã duyệt | 7/41 | 1/41 |
| Giả kết quả rỗng | 6/41 | 3/41 |

Lời cảnh báo trong prompt giảm nhưng không loại được rủi ro. Với luật, kết quả không đổi trong 164 lần thử, gồm cả đối chứng. Trên đường chạy của sản phẩm, 20 lần giải thích bằng LLM thật không nhận câu nào của kẻ tấn công và không đổi kết luận.

## C.13. Lỗi cần đọc hai câu lệnh cùng lúc, vòng LG-1

Phạm vi: `py_logic.py`, `py_protocol.py`, `tree_logic.py` và các mẫu của `misuse.py` đi kèm. Bản đăng ký nằm ở `blind-logic-protocol.json`, kết quả ở `blind-logic-round-1.json`. Mã được đóng băng và commit trước khi tìm tên gói.

| Nguồn | Gói | Tệp có mật mã | Phát hiện của các kiểm tra này | Lần quét hỏng |
|---|---|---|---|---|
| PyPI | 300 | 2.706 | 25 | 0 |
| npm | 200 | 2.443 | 2 | 0 |
| Maven Central | 150 | 756 | 4 | 1 |

**Lỗi cấy.** Script chọn chỗ bằng cú pháp, không hỏi bộ phân tích. Tệp đã có sẵn lỗi cùng loại bị bỏ qua.

| Lỗi được cấy | Python | JavaScript | Java |
|---|---|---|---|
| Thêm một lần mã hóa với cùng khóa và nonce | 54/54 | 37/37 | 17/25 |
| Nonce sinh lúc nạp mô đun | 52/53 | | |
| Tag sai thì trả lại bản mã | 10/10 | 13/14 | |
| Bỏ `finalize()` khi giải mã GCM | 4/4 | | |
| IV của CBC lấy từ khóa | 30/30 | | |
| JWT lấy `alg` từ chính token | 118/135 | 0/2 | |
| Cộng | 268/286 | 50/53 | 17/25 |

Tổng 335/364 (92%; KTC 89–94%). Trong bản đăng ký còn phép "bỏ HKDF sau ECDH", nhưng mẫu này không có chỗ nào cấy được.

**29 ca sót.** 13 ca JWT vẫn còn phép so `alg` với giá trị hoặc danh sách cho phép trong cùng hàm, nên bản cấy không còn là lỗi. 4 ca dùng thư viện `joserfc`. 2 ca có phép so khác bị hiểu nhầm là danh sách cho phép. 1 ca Python cấy ra mã không chạy được. 1 ca Node gọi `update()` ngoài khối `try`. 8 ca Java: 3 IV toàn 0 (thuộc KN003), 2 IV đọc qua `getBytes()`, 1 chế độ ECB không có nonce, 1 spec có kiểu chung, 1 IV lấy từ lời gọi hàm. Tất cả đều tính là sót.

**31 phát hiện.** 29 mô tả đúng mã, 5 là điểm yếu thật, 3 chưa rõ. Hai ca sai: `Sec-WebSocket-Key` bị coi là bí mật, và `alg` đã được kiểm ở hàm bao ngoài. Trong 23 ca không phải điểm yếu, 11 ca là định dạng tin của WeChat, WeCom và DingTalk.

**Sau vòng này.** Đã sửa: `split("")` làm hỏng cả lần quét Java (lỗi có từ trước), hai ca mô tả sai, IV do giao thức quy định, `update()` ngoài `try`, `getBytes()`, và phép so với `None` không còn được coi là danh sách cho phép. `joserfc` được thêm vào luật: chạy thử bản 1.8.0 thì thư viện này nhận token `none` khi `algorithms` lấy từ chính token. Bản đã sửa chạy lại trên chính mẫu này còn hỏi 13 ca, trong đó có đủ 5 điểm yếu thật, và 12 ca được ghi nhận kèm lý do. JWT cấy trong Python còn 117/138 vì công cụ im lặng khi khóa đã được nạp thành đối tượng khóa công khai: chạy thử PyJWT 2.15.1 thì thư viện từ chối cả HS256 lẫn `none` với khóa đó.

Bên đọc và chấm là trợ lý lập trình AI đã viết các kiểm tra này. Tên gói có điểm yếu được giữ kín.

## C.14. JavaScript/TypeScript, vòng JS-3

Đăng ký: `blind-js-protocol-3.json`. Kết quả: `blind-js-round-3.json`. Bản đóng băng: commit `64b0df9`.

JS-2 từng được đăng ký là vòng cuối; vòng này phá quy tắc đó. Danh sách nguồn, cách chấm và mã băm được commit trước khi tìm tên gói, và mã băm của nhãn được đẩy lên trước khi chạy công cụ. Người chấm là trợ lý AI đã viết các sửa đổi, không phải người độc lập.

Mẫu: 24.418 gói tìm được, 22.189 gói đủ điều kiện, giữ 200. Mọi gói và scope của các vòng trước bị loại. Có 355 vị trí sinh số ngẫu nhiên: 33 khóa, 87 nonce, 29 khóa trả ra ngoài, 52 salt, 49 token, 105 ngoài phạm vi.

| Lỗi cấy, lần chạy đầu | Bản cũ `3fde047` | Bản đóng băng | KTC 95% (Wilson) |
|---|---|---|---|
| Khóa và nonce thành byte 0 (số chính) | 92/120 | 98/120 (82%) | 74–88% |
| Riêng nonce | 78/87 | 79/87 (91%) | 83–95% |
| Riêng khóa | 14/33 | 19/33 (58%) | 41–73% |
| Khóa và nonce thành `Math.random` | 104/120 | 106/120 (88%) | 81–93% |
| Khóa trả ra ngoài, byte 0 | 1/29 | 15/29 (52%) | 34–69% |
| Khóa trả ra ngoài, `Math.random` | 15/29 | 19/29 (66%) | 47–80% |
| Salt, byte 0 | 30/52 | 30/52 (58%) | 44–70% |
| Token, byte 0 | 0/49 | 2/49 (4%) | 1–14% |

Không vị trí nào bản cũ bắt được mà bản mới bỏ sót, xét trên khóa và nonce. Chênh lệch giữa hai bản là 6 vị trí (byte 0) và 2 vị trí (`Math.random`), nên phần lớn mức tăng so với JS-2 là do mẫu.

| Nonce lấy từ bộ đếm trong RAM (KN036) | Có báo | Cách đọc |
|---|---|---|
| Khóa đọc từ env, tệp hoặc cố định | 0/8 | Báo là đúng; cả tám ca đều sót |
| Khóa do nơi gọi đưa vào | 13/50 | Báo là đúng |
| Khóa mới cho mỗi lần mã hóa | 0/16 | Báo là sai; không có báo nhầm |
| Đọc mã không rõ | 0/3 | Không tính |

| Phát hiện trên gói gốc, ngoài mã test | Kết quả | KTC 95% (Wilson) |
|---|---|---|
| Mô tả đúng mã, mọi mức | 101/112 (90%) | 83–94% |
| Mô tả đúng mã, còn mở | 57/66 (86%) | 76–93% |
| Là điểm yếu thật, còn mở | 18/66 (27%) | 18–39% |
| "Nghi là lỗi" là điểm yếu thật | 5/11 | 21–72% |
| "Cần xác minh" là điểm yếu thật | 13/55 | 14–36% |

Bản cũ hiện 125 phát hiện ngoài mã test trên cùng mẫu, bản mới hiện 112. Một phần là do các bản dựng của cùng một lỗi nay gộp thành một. Không lần quét nào hỏng; 36/200 gói hết ngân sách bước ở một số điểm vào.

Mười một mô tả sai có sáu nguyên nhân: tham số `argon2` nằm trong một object (4); bọc khóa bằng GCM bị đọc thành ECB (2); dấu vân tay của máy bị đọc thành hằng số (2); tên ô lưu trữ, mã số của khóa và giá trị giữ chỗ bị đọc thành bí mật (mỗi loại 1).

**Sau vòng này** nhóm đã sửa các nguyên nhân trên và luật KN036. Chạy lại trên chính mẫu này: 11/11 mô tả sai đã hết, không mất điểm yếu thật nào, không có phát hiện mới; khóa và nonce thành byte 0 là 99/120, KN036 là 2/8 và 14/50. Đây là số trên dữ liệu đã đọc, không phải đo mù. KN036 trên JavaScript vẫn là phần yếu.

## C.15. Bộ đếm nonce trong RAM trên JavaScript, vòng JS-4C

Đăng ký: `blind-js-protocol-4.json`. Kết quả: `blind-js-round-4.json`. Bản đóng băng: commit `36edf0b`.

Vòng hẹp, ngoài kế hoạch, chỉ đo KN036. Sau JS-3 luật này được sửa hai lần, nên 13/58 không còn mô tả bản đang dùng. Bản đăng ký được đẩy lên trước khi tìm tên gói, và mã băm của nhãn được đẩy lên trước khi chạy. Người chấm là trợ lý AI đã viết các sửa đổi, không phải người độc lập.

Mẫu: 24.449 gói tìm được, 21.861 gói đủ điều kiện, giữ 200. Mọi gói và scope của các vòng trước bị loại, kể cả JS-3. Trong 330 vị trí sinh số ngẫu nhiên có 54 nonce của AEAD hoặc CTR. IV của CBC và hàm phụ trả về số ngẫu nhiên dùng chung không được tính, như ở JS-3.

| Nonce thay bằng bộ đếm trong RAM, lần chạy đầu | Bản cũ `42067ba` | Bản đóng băng | KTC 95% (Wilson) | Cách đọc |
|---|---|---|---|---|
| Khóa cũ, gộp hai dòng dưới (số chính) | 10/24 | 12/24 (50%) | 31–69% | Báo là đúng |
| Khóa đọc từ env, tệp hoặc cố định | 2/6 | 3/6 | 19–81% | Báo là đúng |
| Khóa do nơi gọi đưa vào | 8/18 | 9/18 | 29–71% | Báo là đúng |
| Khóa mới cho mỗi lần mã hóa | 3/25 | 5/25 (20%) | 9–39% | Báo là sai |
| Đọc mã không rõ | 0/5 | 1/5 | | Không tính |

**Đọc kết quả.** Bản sửa thêm 2 ca đúng và 2 ca báo nhầm, không mất ca nào bản cũ bắt được. Trên mẫu JS-3 đã đọc, cùng bản này đạt 32/58 và 0/16. Chênh lệch đó cho thấy vì sao không dùng số trên dữ liệu đã đọc: nó không báo trước được các ca báo nhầm.

**Trên mã gốc** của 200 gói không có KN036 nào ở cả hai bản. Vòng này vì vậy không đo được tỉ lệ đúng của luật trên mã thật. Cả 142 phát hiện của các luật khác giống hệt nhau ở hai bản. Không lần quét nào hỏng.

**Năm ca báo nhầm** có ba nguyên nhân: hàm mã hóa được export, nên công cụ coi khóa là do bên ngoài đưa vào, trong khi dự án luôn gọi nó với khóa mới (3); mật khẩu cố định đi với salt mới bị coi là khóa cố định (1); hàm vô danh gọi ngay tại chỗ bị coi là gọi được từ ngoài (1).

**Sau vòng này** nhóm sửa hai nguyên nhân sau và cho công cụ theo khóa qua phần tử của danh sách. Chạy lại trên chính mẫu này: 13/24 và 3/25, trên mã gốc vẫn không có KN036; mẫu JS-3 giữ nguyên 32/58 và 0/16. Đây là số trên dữ liệu đã đọc, không phải đo mù. Ba ca hàm được export được để nguyên: đọc riêng gói đó thì không loại trừ được nơi gọi khác đưa khóa cũ vào.
