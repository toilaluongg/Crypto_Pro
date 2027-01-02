# Ôn bảo vệ

## Nói trong 30 giây

Hệ mật mạnh vẫn hỏng khi dùng sai. Đầu vào của nhóm chỉ là dữ liệu mật mã: bản mã, nonce, chữ ký, khóa công khai, token, chứng chỉ. Một mô hình ngôn ngữ nhỏ do nhóm tự tinh chỉnh đoán lỗi và chỉ ra các cột cần dùng. Sau đó chương trình chạy tấn công thật. Chỉ khi phép tính khớp thì công cụ mới kết luận.

## Năm phép tính phải viết được trên bảng

**1. ECDSA lặp nonce.** Cùng `k` thì cùng `r`.

$$s_1 - s_2 = k^{-1}(z_1 - z_2) \;\Rightarrow\; k = \frac{z_1 - z_2}{s_1 - s_2}, \qquad d = \frac{s_1 k - z_1}{r} \pmod n$$

Kiểm: `[d]G = Q`.

**2. Dùng lại keystream.** `C₁ ⊕ C₂ = P₁ ⊕ P₂`. Biết `P₁` thì `P₂ = C₁ ⊕ C₂ ⊕ P₁`.

**3. GCM lặp nonce.** Cộng hai tag cùng nonce, mặt nạ biến mất, `H` là nghiệm của một đa thức trên `GF(2^128)`. Kiểm: `H` dự đoán đúng tag của bản tin khác.

**4. RSA chung số nguyên tố.** `gcd(n₁, n₂) = p`. Kiểm: `p` chia hết cả hai modulus.

**5. RSA-CRT bị lỗi.** Chữ ký `s` đúng theo modulo `p`, sai theo modulo `q`. Vậy `sᵉ − EM` chia hết cho `p` mà không chia hết cho `q`, nên `gcd(sᵉ − EM, n) = p`.

## Câu hỏi về mật mã

**Vì sao cùng `r` lại chắc chắn là cùng `k`?** `r` là hoành độ của `[k]G`. Hai điểm `[k]G` và `[−k]G` có cùng hoành độ, nên cùng `r` nghĩa là `k₂ = k₁` hoặc `k₂ = −k₁`. Vì vậy chương trình thử cả `s` và `n − s`. Về lý thuyết còn có trường hợp hai hoành độ khác nhau cùng số dư theo `n`, nhưng xác suất không đáng kể. Dù sao `[d]G = Q` vẫn là bước quyết định.

**Nonce khác IV chỗ nào?** Nonce chỉ cần không lặp, nên bộ đếm là đủ cho GCM. IV của CBC còn phải không đoán trước được. `k` của ECDSA khắt khe nhất: phải bí mật, không lặp, và phân bố đều. Lệch vài bit ở nhiều chữ ký cũng đủ để lộ khóa.

**Lặp nonce của GCM và của ChaCha20-Poly1305 khác nhau thế nào?** Cả hai đều lộ `P₁ ⊕ P₂`. Với GCM, kẻ tấn công được `H`, dùng chung cho mọi nonce của khóa đó. Với Poly1305, khóa `(r, s)` chỉ thuộc về nonce bị lặp.

**Sao ECB và CBC lặp IV lại tính là lỗi khi AES chưa bị phá?** Vì mục tiêu là không phân biệt được hai bản rõ. Khối mã trùng nhau đã cho kẻ tấn công biết một điều về bản rõ.

**Sao HMAC không bị mở rộng độ dài?** HMAC băm hai lớp: `H(K₂ ‖ H(K₁ ‖ M))`. Kết quả ngoài không phải là trạng thái trong của lớp đầu.

**SHA-256 có bị hỏng không?** Không. Mở rộng độ dài là tính chất của cấu trúc Merkle–Damgård. Lỗi là dùng `H(K ‖ M)` làm MAC. SHA-3 không có tính chất này.

**RSA-4096 có sửa được lỗi chung số nguyên tố không?** Không. `gcd` vẫn chạy nhanh. Phải sửa bộ sinh ngẫu nhiên lúc sinh khóa.

**Nhóm Diffie–Hellman dài 1.024 bit mà vẫn bị phá?** Nếu `p − 1` chỉ có thừa số nhỏ thì Pohlig–Hellman giải từng phần. Cần `p = 2q + 1` với `q` nguyên tố, hoặc dùng nhóm chuẩn.

**Chứng chỉ dùng ML-DSA là an toàn trước máy tính lượng tử chưa?** Chưa đủ. Chữ ký chỉ bảo vệ danh tính lúc bắt tay. Bí mật của phiên đến từ trao khóa, nên cần ML-KEM ở đó. Phần trao khóa gấp hơn, vì kẻ nghe lén lưu dữ liệu hôm nay để giải mã sau.

**Tìm được chữ ký `(r, n − s)` là tìm được khóa à?** Không. Đó chỉ là chữ ký thứ hai hợp lệ cho cùng thông điệp. Nó gây hại khi hệ thống coi chữ ký là mã định danh duy nhất.

## Câu hỏi về phương pháp

**Đã có tấn công thật thì cần mô hình làm gì?** Tấn công cần biết cột nào là `r`, cột nào là `s`, cột nào là `z`. Tên cột có thể lạ. Mô hình đề xuất lỗi và các cột. Không có mô hình thì phải vét cạn hàng nghìn cách gán. Nhóm đo cả vét cạn và báo cả chỗ nó đúng hơn mô hình.

**Mô hình đoán sai thì sao?** Phép tính không khớp và kết luận bị loại. Nếu mô hình rất chắc mà không chứng minh được, công cụ chỉ ghi "nghi ngờ".

**"Không thấy lỗi" có phải là an toàn không?** Không. Nó chỉ có nghĩa là 27 tấn công này không thành công trên dữ liệu này.

**Mô hình có tính được ECDSA không?** Không, và nhóm không yêu cầu nó tính. Nó chỉ chọn nhãn và cột. Mã Python làm phép tính, và bước kiểm `[d]G = Q` dùng OpenSSL.

**Dữ liệu kiểm tra từ đâu ra?** Nhóm tự sinh bằng thư viện mật mã thật và khóa ngẫu nhiên. Mã băm của các tập được commit trước khi huấn luyện. Ngoài ra có 15 ca lấy từ nguồn công khai. Đây là giới hạn lớn nhất: dữ liệu tự sinh dễ hơn dữ liệu thật.
