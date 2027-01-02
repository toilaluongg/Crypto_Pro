# CryptoFail

Mô hình ngôn ngữ nhỏ đoán lỗi mật mã, phép tính chứng minh

---

# 1. Giới thiệu

## 1.1. Vấn đề

Một hệ thống có thể dùng AES-256 và vẫn lộ dữ liệu, vì nonce bị lặp. Một ví Bitcoin có thể dùng ECDSA và vẫn mất khóa, vì hai chữ ký dùng chung số ngẫu nhiên. Trong các trường hợp này, thuật toán không hỏng. Cái hỏng là một giả định mà thuật toán cần.

Dấu vết của lỗi thường nằm ngay trong dữ liệu công khai: bản mã, nonce, chữ ký, khóa công khai, token, chứng chỉ. Người có kinh nghiệm nhìn hai chữ ký cùng `r` là biết khóa đã lộ. Câu hỏi của đề tài là một mô hình ngôn ngữ nhỏ, tự tinh chỉnh, có học được cách nhìn đó không, và làm sao tin được điều nó nói.

## 1.2. Ý chính

Mô hình ngôn ngữ hay nói sai với giọng chắc chắn. Nhưng với mật mã, nhiều kết luận kiểm được bằng phép tính. Nếu mô hình nói "ECDSA lặp nonce", chương trình giải ra khóa `d` rồi thử `[d]G = Q`. Khớp thì kết luận đúng. Không khớp thì kết luận bị loại.

Vì vậy CryptoFail chia việc làm hai:

- **Mô hình đề xuất.** Qwen2.5-0.5B-Instruct được tinh chỉnh bằng LoRA để nêu tên lỗi và chỉ ra cột nào đóng vai trò gì.
- **Phép tính quyết định.** Chương trình chạy tấn công thật trên các cột đó, và một hàm kiểm tra riêng xác nhận lại.

![Hình 1. Đường đi của một đầu vào. Mô hình chỉ đề xuất; chỉ phép tính mới được kết luận "Đã chứng minh".](figures/pipeline.png)

## 1.3. Câu hỏi nghiên cứu

- **H1.** Mô hình nhỏ nhận ra lỗi nào từ dữ liệu thô? Lỗi **thấy được**, như hai nonce trùng nhau, khác với lỗi **phải tính**, như hai số nguyên tố gần nhau.
- **H2.** Bước chứng minh làm giảm báo nhầm bao nhiêu, và mất bao nhiêu ca đúng?
- **H3.** Mô hình có hơn các cách không dùng AI không, nhất là khi định dạng đầu vào lạ?

## 1.4. Đóng góp

1. Bộ 27 tấn công cho các lỗi mật mã của môn học. Mỗi tấn công trả về một chứng minh kiểm lại được, và không in khóa tìm thấy.
2. Bộ dữ liệu có ca lỗi và ca **gần giống nhưng không lỗi** cho từng loại. Ba tập kiểm tra được khóa mã băm trước khi huấn luyện.
3. Phép đo bảy cách trên cùng dữ liệu, có đăng ký trước, kể cả các cách không dùng AI.

Tìm kiếm của nhóm chưa thấy bài nào tinh chỉnh mô hình nhỏ trên dữ liệu mật mã thô rồi kiểm từng kết luận bằng tấn công. Đây là kết quả của một lượt tìm có giới hạn, không phải khẳng định rằng chưa ai làm.

# 2. Cơ sở

## 2.1. Năm bước phân tích

Môn học phân tích mọi lỗi theo năm bước. CryptoFail trả lời theo đúng khung này.

**Bảng 1.** Năm bước, với ví dụ ECDSA lặp nonce.

| Bước | Câu hỏi | Ví dụ |
|---|---|---|
{{five_steps('ecdsa_k_reuse')}}

Bước 5 chỉ ra lỗi nằm ở tầng nào trong bảy tầng: Toán học, Hàm băm, Nonce, Mã hóa biểu diễn, Cài đặt, Giữ khóa, Ngữ nghĩa giao thức. Chỉ đúng tầng là quan trọng. Thay AES-128 bằng AES-256 không sửa được lỗi lặp nonce.

## 2.2. 27 loại lỗi

**Bảng 2.** Các lỗi được nhận dạng. Cột "Dạng" cho biết một người đọc kỹ có thấy được lỗi không, hay phải tính.

| Tuần | Lỗi | Dạng | Chứng minh bằng |
|---|---|---|---|
{{failure_table()}}

Một số nội dung của môn học không thể thấy từ dữ liệu, nên nằm ngoài phạm vi: kênh kề (tuần 2), các yêu cầu quản lý khóa trên đám mây (tuần 14), và kế hoạch chuyển đổi hậu lượng tử theo bất đẳng thức Mosca (tuần 15).

## 2.3. Các bài liên quan

**Mô hình ngôn ngữ và mã nguồn.** Nhiều bài dùng mô hình lớn để tìm chỗ gọi sai hàm mật mã [1, 2], và ghi nhận nhiều báo nhầm. CryptoScope [3] cũng đọc mã nguồn. CryptoFail không đọc mã nguồn, chỉ đọc dữ liệu.

**Mô hình ngôn ngữ và phá mã.** CipherBank [4] đo khả năng giải mã cổ điển. AICrypto [5] đo trên 150 bài CTF, với mô hình lớn đóng vai tác tử. CryptanalysisBench [6] đo mô hình lớn trên các thuật toán đã và chưa bị phá, và cũng dựa vào tính chất mà đề tài này dùng: một tấn công mật mã kiểm được rõ ràng. Các bài này dùng mô hình lớn có sẵn. CryptoFail hỏi một mô hình 0,5 tỉ tham số, chạy trên máy cá nhân, học được gì.

**Nhận dạng loại mã.** Học máy đã được dùng để đoán loại mã cổ điển từ bản mã [7]. Bài toán đó hỏi "mã gì", còn đề tài này hỏi "sai ở đâu".

**Đề xuất rồi kiểm chứng.** VulAgent [8] coi mỗi cảnh báo lỗ hổng là một giả thuyết cần kiểm. PoC-Gym [9] cho thấy việc kiểm bằng cách chạy thử dễ đánh giá quá cao. Ở mật mã, phép kiểm là một đẳng thức toán học, nên chặt hơn nhiều.

**Công cụ không dùng AI.** RsaCtfTool [10] và FeatherDuster [11] chạy lần lượt nhiều tấn công. Cách "vét cạn" trong chương 6 thuộc nhóm này và là đối thủ mạnh nhất của mô hình.

# 3. Tấn công và chứng minh

Mỗi tấn công gồm hai hàm. Hàm `find` đi tìm bí mật. Hàm `check` nhận bí mật đó và dữ liệu gốc, rồi kiểm một đẳng thức. Kết luận chỉ được đưa ra khi `check` chấp nhận. Chương này trình bày sáu tấn công tiêu biểu. Phụ lục A liệt kê đủ 27.

## 3.1. ECDSA lặp nonce

Với khóa riêng `d`, mỗi chữ ký cần một số `k` mới:

$$r = ([k]G)_x \bmod n, \qquad s = k^{-1}(z + rd) \bmod n$$

Hai chữ ký cùng `k` thì cùng `r`. Lấy hiệu hai phương trình:

$$k = \frac{z_1 - z_2}{s_1 - s_2} \bmod n, \qquad d = \frac{s_1 k - z_1}{r} \bmod n$$

**Chứng minh:** `[d]G = Q`, với `Q` là khóa công khai đã cho. Chữ ký `(r, n − s)` cũng hợp lệ, nên chương trình thử cả hai dấu của `s`.

**Ca gần giống:** nhiều chữ ký có `r` khác nhau, hoặc cùng `r` nhưng là cùng một chữ ký được ghi hai lần.

## 3.2. ECDSA có nonce ngắn

Nếu các bit cao của mọi `k` đều bằng 0 thì không có cặp `r` nào trùng, và mắt thường không thấy gì. Từ mỗi chữ ký:

$$k_i = t_i d + u_i \bmod n, \qquad t_i = s_i^{-1} r_i, \quad u_i = s_i^{-1} z_i$$

Mỗi `k` nhỏ bất thường, nên bộ số này tương ứng với một vector ngắn trong một lưới. Thuật toán LLL tìm vector đó và cho ra `d` [16]. Phép chứng minh vẫn là `[d]G = Q`.

## 3.3. AES-GCM lặp nonce

Tag của GCM là một đa thức tính tại khóa xác thực `H` trên trường `GF(2^128)`, cộng với một mặt nạ chỉ phụ thuộc nonce. Hai bản tin cùng nonce có cùng mặt nạ. Cộng hai tag lại, mặt nạ biến mất và còn một đa thức nhận `H` làm nghiệm [17].

**Chứng minh:** tìm các nghiệm, rồi dùng một bản tin thứ ba cùng nonce để kiểm. Nếu `H` đoán được tính đúng tag của bản tin thứ ba thì nó là khóa thật. Với `H`, kẻ tấn công giả được tag.

## 3.4. RSA

Có sáu lỗi RSA, mỗi lỗi vỡ một giả định khác nhau:

- **p và q gần nhau.** Fermat tìm `a` sao cho `a² − n` là số chính phương, bắt đầu từ căn bậc hai của `n`.
- **Chung số nguyên tố.** `gcd(n₁, n₂)` lớn hơn 1. Lỗi này từng có trên nhiều thiết bị mạng thật [19].
- **Chung modulus.** Với `e₁`, `e₂` nguyên tố cùng nhau, `c₁^a · c₂^b = m`.
- **e nhỏ, không đệm.** Ghép các bản mã bằng định lý số dư Trung Hoa rồi lấy căn bậc `e`.
- **d nhỏ.** Phân số liên tục của `e/n` chứa `k/d` (Wiener) [14].
- **Lỗi khi ký bằng CRT.** `gcd(sᵉ − EM, n)` là một thừa số của `n` [15].

**Chứng minh:** `p · q = n`, hoặc `mᵉ mod n = c`.

## 3.5. Mở rộng độ dài

Với SHA-256, kết quả băm chính là trạng thái trong sau khối cuối. Ai có `H(K ‖ M)` và độ dài của `K` thì băm tiếp được. Trong dữ liệu, lỗi này để lại hai yêu cầu: `M` với tag thật, và `M ‖ đệm ‖ M′` với tag giả.

**Chứng minh:** nạp tag thứ nhất làm trạng thái trong, băm tiếp `M′`, và được đúng tag thứ hai. Điều này không xảy ra với HMAC.

## 3.6. Chứng chỉ

Chữ ký đúng chưa đủ để tin một chứng chỉ. Chương trình kiểm chữ ký từng mắt xích, thời hạn, tên máy chủ trong SAN, mục đích sử dụng (EKU), và quyền cấp chứng chỉ. Kết quả dùng mã lỗi của OpenSSL: 7, 10, 20, 26, 62, 79. Bộ kiểm thử dùng cả các chứng chỉ của NIST PKITS [24].

## 3.7. Chứng minh nói lên điều gì

**Đã chứng minh** nghĩa là đẳng thức đúng với các cột đã chọn. Xác suất để một đẳng thức như `[d]G = Q` đúng do tình cờ là không đáng kể. Ba chỗ yếu hơn:

- **RC4** [20] dựa vào thống kê, với ngưỡng 10⁻⁵ cho mỗi lần thử. Nó cũng bỏ sót khoảng 2% ca lỗi.
- **Vigenère và XOR lặp khóa** dựa vào việc bản rõ tìm được là văn bản đọc được.
- **Chứng chỉ, JWT và trao khóa** là kiểm tra quy tắc. Kết luận đúng hay sai phụ thuộc vào việc chọn đúng cột: nếu lấy chứng chỉ trung gian làm chứng chỉ máy chủ thì tên máy chủ dĩ nhiên không khớp.

Chương trình không in khóa tìm được. Nó chỉ in phép kiểm, ví dụ "giải ra khóa d và [d]G = Q".

# 4. Thiết kế hệ thống

## 4.1. Đầu vào

Đầu vào là một đoạn văn bản tối đa 64 KB: JSON, CSV, XML, YAML hoặc log. Tên trường không cố định. Giá trị có thể là hex, base64, số thập phân hoặc PEM.

```
{"pubkey": "04dbd0c6…", "inputs": [
  {"r": "d47ce4c0…", "s": "44e1ff2d…", "z": "c0e2d0a8…"},
  {"r": "d47ce4c0…", "s": "9a5f1c75…", "z": "17b0f41c…"}]}
```

Bước đọc đưa mọi định dạng về cùng một dạng: danh sách cột, mỗi cột có một đường dẫn và các giá trị. Ví dụ trên thành bốn cột `pubkey`, `inputs.*.r`, `inputs.*.s`, `inputs.*.z`. Bước này không biết gì về mật mã.

## 4.2. Mô hình nhìn thấy gì

Một số RSA dài hơn 600 chữ số, mà mô hình tách số thành từng chữ số. Vì vậy mỗi giá trị dài được rút còn phần đầu, sáu ký tự cuối và độ dài:

```
inputs.*.r: d47ce4c025c35ec440bc…843ad1(64) | d47ce4c025c35ec440bc…843ad1(64)
```

Hai giá trị bằng nhau vẫn trông bằng nhau. Chứng chỉ và JWT được giải mã thành các trường đọc được như `.not_after` hay `.alg`, vì đó là đọc định dạng, không phải phán đoán.

Việc rút gọn có cái giá: mô hình không có đủ chữ số để tính. Với các lỗi **phải tính**, nó chỉ có thể đoán theo hình dạng dữ liệu. Đây là nội dung của H1.

## 4.3. Mô hình trả lời thế nào

Câu trả lời mẫu có dạng:

```
ecdsa_k_reuse public=pubkey r=inputs.*.r s=inputs.*.s z=inputs.*.z
```

Khi chạy, chương trình không để mô hình viết tự do:

1. **Xếp hạng nhãn.** Tính xác suất của cả 28 nhãn (27 lỗi và `none`) sau cùng một câu hỏi.
2. **Chọn cột.** Với mỗi nhãn được thử, mô hình chọn cột cho từng vai trò, nhưng chỉ trong các cột có thật. Nó không thể bịa ra tên cột.
3. **Chứng minh.** Chạy tấn công cho tối đa ba nhãn lỗi có xác suất cao nhất, và dừng ở chứng minh đầu tiên.

## 4.4. Ba kết luận

- **Đã chứng minh.** Phép tính xác nhận.
- **Nghi ngờ.** Mô hình nêu một lỗi với xác suất từ 90%, nhưng phép tính không xác nhận. Cần người xem.
- **Không thấy lỗi trong dữ liệu này.** Không có nghĩa là hệ thống an toàn.

Khi mô hình không dẫn tới chứng minh nào, công cụ chuyển sang vét cạn, và ghi rõ kết luận đến từ đâu. Phần năm bước được lấy từ bản soạn sẵn theo bài giảng. Lời giải thích do mô hình tự viết được hiện riêng, có ghi nhãn.

## 4.5. An toàn của chính công cụ

- Dữ liệu chỉ được đọc, không được chạy. Tên trường lạ hay câu lệnh cài trong dữ liệu có thể làm mô hình đoán sai, nhưng không tạo ra được chứng minh.
- Máy chủ web chỉ nghe ở `127.0.0.1`, kiểm `Host` và `Origin`, giới hạn kích thước, và không ghi lại dữ liệu người dùng dán vào.
- Khóa tìm được không xuất hiện trong kết quả. Có kiểm thử cho điều này ở cả 27 lỗi.

# 5. Dữ liệu và huấn luyện

## 5.1. Sinh dữ liệu

Mỗi ca được tạo bằng phép toán thật: sinh khóa, ký, mã hóa, rồi gây đúng một lỗi. Sau đó ca được viết ra với tên trường, bố cục, cách mã hóa và vài trường gây nhiễu chọn ngẫu nhiên.

Mỗi loại lỗi có **ca gần giống**. Đó là dữ liệu cùng dạng nhưng không lỗi, và nhiều ca cố ý gây nhầm: cùng nonce nhưng khác khóa, RSA `e = 3` nhưng có đệm ngẫu nhiên, HMAC trên bản tin trông như đã bị nối thêm. Không có các ca này, mô hình chỉ cần nhận ra "đây là chữ ký ECDSA" là đủ điểm.

**Bảng 3.** Các tập dữ liệu.

| Tập | Số ca | Ca lỗi | Khác tập huấn luyện ở đâu |
|---|---|---|---|
{{data_table()}}

Mọi ca trong T1, T2 và T3 đều đã được chạy tấn công với đúng các cột: ca lỗi chứng minh được, ca gần giống thì không. Mã băm của các tập được commit trước lần huấn luyện đầu tiên.

## 5.2. Huấn luyện

**Bảng 4.** Cấu hình huấn luyện.

| Mục | Giá trị |
|---|---|
{{training_table()}}

Hàm mất mát chỉ tính trên phần trả lời. Trong tập huấn luyện, 20% ca có tên trường là chữ ngẫu nhiên, để mô hình phải nhìn vào giá trị chứ không chỉ nhìn tên. Cứ 16 ca thì có một ca kèm bài viết năm bước.

![Hình 2. Mất mát khi huấn luyện trên 6.000 ca. Điểm tròn là mất mát trên tập Dev.](figures/loss.png)

{{loss_sentence()}}

# 6. Cách đo

## 6.1. Bảy cách được so

**Bảng 5.** Các cách được so trên cùng dữ liệu.

| Cách | Mô tả |
|---|---|
| Theo tên | Chọn cột theo các tên có trong tập huấn luyện, chấp nhận tên gần giống, rồi chạy mọi tấn công |
| Vét cạn | Thử mọi cách gán cột, tối đa 5.000 cách mỗi tấn công và 30 giây mỗi ca |
| TF-IDF | Hồi quy logistic trên các cụm ký tự; chỉ đoán tên lỗi |
| Qwen gốc | Chưa tinh chỉnh, được cho danh sách lỗi và bốn ví dụ |
| Qwen tinh chỉnh | Lấy nhãn có xác suất cao nhất, không kiểm chứng |
| **Qwen + chứng minh** | Chỉ kết luận khi tấn công thành công, thử tối đa ba nhãn |
| Qwen + chứng minh + vét cạn | Chuyển sang vét cạn khi chưa chứng minh được |

Hai cách đầu dùng cùng bộ tấn công với mô hình, nên phép so tách riêng được phần đóng góp của mô hình.

## 6.2. Chỉ số

- **Đúng:** ca lỗi được nêu đúng tên, ca không lỗi được trả "không thấy lỗi". Chỉ số chính là tỉ lệ đúng trên T2.
- **Báo nhầm:** tỉ lệ ca không lỗi bị nêu một lỗi.
- **Số lần thử:** số lần chạy một tấn công trên một cách gán cột.
- Khoảng tin cậy 95% dùng Wilson cho tỉ lệ và bootstrap 2.000 lần cho macro-F1. Hai cách được so trên cùng ca bằng kiểm định McNemar chính xác.

Câu hỏi, giả thuyết, chỉ số và cách so được ghi trong `docs/DANG_KY_TRUOC.md` trước khi huấn luyện. Các thay đổi sau đó cũng được ghi ở cuối tệp này.

# Phụ lục A. 27 lỗi theo năm bước

Mỗi lỗi gồm năm dòng, theo thứ tự: tài sản cần bảo vệ, năng lực kẻ tấn công, giả định bị vỡ, thu được gì, sửa ở đâu.

{{appendix_steps()}}

# Phụ lục B. Đề tài và 15 tuần học

**Bảng 11.** Nội dung từng tuần được đưa vào công cụ tới đâu.

| Tuần | Nội dung | Có trong công cụ | Ngoài phạm vi, và lý do |
|---|---|---|---|
| 1–3 | Mã cổ điển, mã dòng | Vigenère, XOR lặp khóa, lặp keystream, RC4, ChaCha20-Poly1305 | Kênh kề: cần đo thời gian hoặc điện năng, không có trong dữ liệu |
| 4–5 | AES và chế độ vận hành | ECB, CBC lặp IV, GCM lặp nonce, padding oracle | XTS và GCM-SIV: dùng đúng thì không có lỗi để tìm |
| 6–8 | RSA, logarit rời rạc, đường cong | Sáu lỗi RSA, nhóm trơn, lặp k, k ngắn | Điểm trên đường cong sai: cần hỏi máy chủ nhiều lần |
| 9–10 | Hàm băm, MAC, JWT | Mở rộng độ dài, CRC, nhầm thuật toán, khóa yếu | Băm mật khẩu: là lựa chọn cấu hình, không phải phép tính sai |
| 11–13 | PKI, TLS, hậu lượng tử | Sáu mã lỗi chứng chỉ, chứng chỉ ML-DSA với trao khóa cổ điển | Thu hồi chứng chỉ (mã 23): cần danh sách thu hồi |
| 14–15 | Đám mây, chuỗi khối | Merkle nhân đôi lá, chữ ký có hai dạng | Yêu cầu quản lý khóa và bất đẳng thức Mosca: là quy trình và kế hoạch |

# Phụ lục C. Chạy lại

Bản này chạy được sau khi cài, không cần mạng nếu đã có mô hình gốc.

```
git clone -b claude/wizardly-maxwell-gjh87s https://github.com/toilaluongg/Crypto_Pro.git
cd Crypto_Pro
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[model,dev]"
pytest -q
cryptofail serve
```

Để đo lại từ các ca đã lưu, chạy `python -m cryptofail.summary`. Để dựng lại báo cáo, chạy `python docs/report/fill.py`, `node docs/report/build_figures.js`, rồi `python docs/report/build_latex.py`. Mọi số trong báo cáo được tính từ `docs/evidence/`, và có kiểm thử so khớp.
