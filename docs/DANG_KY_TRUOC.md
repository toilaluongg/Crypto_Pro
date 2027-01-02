# Đăng ký trước phép đo

Tệp này được commit **trước lần huấn luyện đầu tiên**, cùng mã băm của các tập kiểm tra (`datasets/manifest.json`). Mọi thay đổi sau đó được ghi ở cuối tệp.

## Câu hỏi và giả thuyết

| | Câu hỏi | Giả thuyết |
|---|---|---|
| H1 | Mô hình nhỏ nhận ra lỗi nào từ dữ liệu thô? | Với lỗi **thấy được** (17 loại), mô hình phân biệt ca lỗi với ca gần giống tốt hơn hẳn so với lỗi **phải tính** (10 loại). Đo bằng độ chính xác cân bằng trên T1. |
| H2 | Chứng minh bằng phép tính giúp gì? | Tỉ lệ báo nhầm của mô hình giảm về gần 0 khi có kiểm chứng. |
| H3 | Có hơn cách không dùng AI không? | Trên T2, mô hình có kiểm chứng đúng nhiều hơn cách chọn cột theo tên. So với vét cạn, **không** kỳ vọng đúng hơn, chỉ kỳ vọng cần ít lần thử hơn ít nhất 10 lần. |

Cột "thấy được" hay "phải tính" của từng loại lỗi nằm trong `src/cryptofail/catalog.py`.

## Dữ liệu

| Tập | Số ca | Khác tập huấn luyện ở đâu |
|---|---|---|
| Huấn luyện | 6.000 (lấy 500, 2.000, 6.000) | |
| Dev | 216 | Cùng kiểu. Dùng để chọn cấu hình |
| T1 | 432 | Cùng kiểu, số ngẫu nhiên khác |
| T2 | 432 | Tên trường mới, bố cục và cách mã hóa mới, hoặc cả hai; câu chữ mới |
| T3 | 432 | Kích thước khóa, đường cong, hàm băm, số bản ghi mới; câu chữ mới |
| T4 | 15 | Dữ liệu đã công bố: Bitcoin 2012, Boston Key Party 2015, NIST, RFC, chứng chỉ thật |

Mỗi loại lỗi trong T1–T3 có 10 ca lỗi và 6 ca gần giống nhưng không lỗi. Nhãn do bộ sinh quyết định, và mọi ca đều đã được tấn công thật xác nhận với đúng các cột.

T1–T3 là dữ liệu do nhóm sinh ra. Chúng đo khả năng trên các dạng này, không đo tần suất lỗi ngoài đời.

## Các cách được so

1. **Theo tên:** chọn cột theo các tên có trong tập huấn luyện, cho phép tên gần giống, rồi chạy mọi tấn công.
2. **Vét cạn:** thử mọi cách gán cột, tối đa 5.000 cách mỗi tấn công và 30 giây mỗi ca.
3. **TF-IDF + hồi quy logistic:** chỉ đoán tên lỗi.
4. **Qwen gốc:** Qwen2.5-0.5B-Instruct chưa huấn luyện, có ví dụ mẫu.
5. **Qwen đã tinh chỉnh:** lấy nhãn có xác suất cao nhất.
6. **Qwen đã tinh chỉnh + kiểm chứng:** chạy tấn công cho tối đa 3 nhãn có xác suất cao nhất; chỉ kết luận khi có chứng minh.
7. **Cách 6 + vét cạn dự phòng:** nếu cách 6 không chứng minh được gì thì chuyển sang cách 2.

## Chỉ số

- **Đúng:** ca lỗi được nêu đúng tên lỗi, ca không lỗi được trả "không thấy lỗi". Đây là chỉ số chính, đo trên T2.
- Macro-F1 trên 28 nhãn; tỉ lệ báo nhầm trên ca không lỗi; tỉ lệ ca lỗi được chứng minh; số lần chạy tấn công; thời gian.
- Khoảng tin cậy 95%: Wilson cho tỉ lệ, bootstrap 2.000 lần cho macro-F1. So hai cách trên cùng ca bằng kiểm định McNemar chính xác.

## Quy tắc

- Cấu hình huấn luyện chỉ chọn theo tập Dev. T1–T4 chạy một lần cho mỗi cách.
- Nếu phải sửa lỗi chương trình sau khi đã chạy T1–T4, ghi rõ lỗi, và báo cả số trước lẫn sau khi sửa.
- Kết quả trái giả thuyết vẫn được báo.

## Thay đổi sau khi đăng ký

Các thay đổi dưới đây đều có trước khi đo bất kỳ cách nào trên T1–T4, trừ chỗ ghi khác.

- Trước khi viết tệp này, tôi đã chạy thử vét cạn với giới hạn 200 cách gán trên 200 ca đầu của T1 để soát nhãn. Nó đúng 172 ca. Vì vậy giới hạn được nâng lên 5.000.
- Phần rút gọn cho mô hình đọc hiện 9 giá trị mỗi cột thay vì 6, vì khoảng 5% ca có cặp trùng nằm ngoài 6 giá trị đầu. Đổi trước lần huấn luyện đầu tiên.
- Hai cách không dùng AI thử "lặp keystream" sau cùng. Lặp nonce GCM cũng làm lặp keystream, nên thử lỗi chung trước sẽ gọi sai tên.
- Sửa một lỗi thấy trên Dev: văn bản vốn đã đọc được bị coi là "XOR khóa lặp" với khóa chỉ đổi chữ hoa và chữ thường.
- Mô hình chỉ được chọn cột trong số các cột có thật trong dữ liệu.

Các ghi chú sau khi bắt đầu đo:

- Mô hình 500 ca được chạy thử một lần trên T4 để kiểm tra tập lệnh đo, trước lần đo chính thức. Không có gì được chỉnh theo kết quả đó.
- Lần đo đầu của mô hình 500 ca và Qwen gốc dừng vì lỗi tham số, trước khi đo ca nào.
- **Thêm sau khi thấy kết quả:** Qwen gốc trả lời `gcm_nonce_reuse` ở hầu hết mọi ca, tức nhãn của ví dụ mẫu đầu tiên, và chỉ đúng khoảng 2%. Con số này đo cách hỏi nhiều hơn là đo mô hình. Vì vậy có thêm hai cách: "Qwen gốc, hiệu chỉnh" (trừ điểm trung bình của mỗi nhãn trên 40 ca huấn luyện không kèm đáp án) và "Qwen gốc, hiệu chỉnh + chứng minh". Cách hiệu chỉnh được chọn trên Dev giữa bốn phương án. Số của bản chưa hiệu chỉnh vẫn được báo.
- **Thêm sau khi thấy kết quả:** thử cài câu lệnh giả vào dữ liệu, trên tập Dev.
