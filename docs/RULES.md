<!-- Sinh bằng scripts/build_docs.py; đừng sửa tay. -->

# 13 luật mật mã

13 luật, 32 dấu hiệu. Mỗi dấu hiệu ghi rõ phải **nhìn thấy gì** thì mới được trả lời “không thấy”; thiếu thứ đó thì câu trả lời là “không kiểm được”.

## K01. Nonce hoặc IV bị lặp, cố định hay đoán được

Cùng khóa mà nonce lặp thì lộ quan hệ giữa các bản rõ, GCM còn bị giả mạo.

| Mã | Dấu hiệu | Mức | CWE | Phải nhìn thấy (một trong) |
|---|---|---|---|---|
| K01.1 | Nonce hoặc IV cố định | critical | CWE-323 | Nonce và bản mã của dữ liệu ứng dụng |
| K01.2 | Tái sử dụng cặp key và nonce | critical | CWE-323 | Nonce và bản mã của dữ liệu ứng dụng; Bắt tay TLS 1.2 trở xuống (thấy nonce tường minh); Sự kiện sinh và dùng khóa/nonce |
| K01.3 | Nonce lệch algorithm profile | medium | CWE-323 | Nonce và bản mã của dữ liệu ứng dụng |
| K01.4 | Nonce lặp lại dưới cùng khóa sau khởi động lại, giữa các worker/fork hoặc thiết bị | critical | CWE-323 | Sự kiện qua nhiều lần khởi động hoặc nhiều worker |

## K02. Nonce chữ ký làm lộ khóa ký

ECDSA/DSA lặp hoặc lệch nonce k cho phép giải ra khóa riêng.

| Mã | Dấu hiệu | Mức | CWE | Phải nhìn thấy (một trong) |
|---|---|---|---|---|
| K02.1 | Ephemeral signature nonce không an toàn | critical | CWE-338 | Sự kiện sinh và dùng khóa/nonce |

## K03. Nguồn ngẫu nhiên yếu

Giá trị bí mật lặp lại, quá ngắn hoặc sinh từ bộ sinh không dành cho mật mã.

| Mã | Dấu hiệu | Mức | CWE | Phải nhìn thấy (một trong) |
|---|---|---|---|---|
| K03.1 | Nguồn ngẫu nhiên không phù hợp | high | CWE-338 | Nonce và bản mã của dữ liệu ứng dụng |
| K03.2 | Khóa/token/salt sinh ra bị lặp giữa các lần boot hoặc thiết bị (entropy khi khởi động thấp) | high | CWE-331 | Sự kiện sinh và dùng khóa/nonce |
| K03.3 | Giá trị ngẫu nhiên ngắn hơn mức tối thiểu của profile (nonce/token/salt/khóa bị cắt) | high | CWE-331 | Sự kiện sinh và dùng khóa/nonce |
| K03.4 | Khóa/nonce/token được sinh bởi bộ sinh không mật mã hoặc seed bằng thời gian | high | CWE-338 | Sự kiện sinh và dùng khóa/nonce |

## K04. Khóa công khai phân tích được

RSA hoặc tham số DH yếu về số học, kiểm được bằng phép tính.

| Mã | Dấu hiệu | Mức | CWE | Phải nhìn thấy (một trong) |
|---|---|---|---|---|
| K04.1 | Khóa RSA phân tích được thành thừa số hoặc số mũ công khai quá nhỏ | critical | CWE-326 | Chứng chỉ, CSR hoặc khóa công khai dạng tệp |

## K05. Khóa hoặc bí mật bị lộ

Khóa nằm cố định hoặc đi trên đường truyền không được bảo vệ.

| Mã | Dấu hiệu | Mức | CWE | Phải nhìn thấy (một trong) |
|---|---|---|---|---|
| K05.1 | Khóa nằm cố định trong thiết bị hoặc lưu không mã hóa | high | CWE-321 | Sự kiện sinh và dùng khóa/nonce; Chứng chỉ, CSR hoặc khóa công khai dạng tệp |
| K05.2 | Khóa mật mã bị truyền/lưu ở dạng rõ trên mạng | critical | CWE-319 | Nội dung tầng ứng dụng |

## K06. Khóa dùng sai vòng đời hoặc dùng chung

Quá hạn, đã thu hồi mà còn dùng, hoặc một khóa cho nhiều thiết bị.

| Mã | Dấu hiệu | Mức | CWE | Phải nhìn thấy (một trong) |
|---|---|---|---|---|
| K06.1 | Vòng đời hoặc mục đích khóa chưa rõ | medium | CWE-324 | Kho khóa; Nội dung tầng ứng dụng |
| K06.2 | Khóa vẫn được dùng để mã hóa/ký sau khi hết hạn hoặc bị thu hồi | high | CWE-324 | Trạng thái và hạn của khóa trong sự kiện |
| K06.3 | Một khóa MAC/bí mật đối xứng dùng chung cho nhiều thiết bị (không xác thực được nguồn gốc) | high | CWE-321 | Sự kiện sinh và dùng khóa/nonce |

## K07. Giao thức hoặc bộ mã yếu, bị hạ cấp

TLS, SSH, VPN dùng hoặc còn cho phép thuật toán đã lỗi thời.

| Mã | Dấu hiệu | Mức | CWE | Phải nhìn thấy (một trong) |
|---|---|---|---|---|
| K07.1 | Phiên TLS dùng protocol/cipher suite yếu hoặc không có forward secrecy | high | CWE-327 | Bắt tay TLS/DTLS; Cấu hình TLS/SSH |
| K07.2 | SSH thương lượng hoặc cho phép thuật toán yếu / phiên bản cũ | medium | CWE-327 | Bắt tay SSH; Cấu hình TLS/SSH |
| K07.3 | VPN IPsec (IKE) hoặc Kerberos dùng thuật toán yếu | high | CWE-327 | Bắt tay IKE, Kerberos hoặc OpenVPN |
| K07.4 | Giao thức xác thực hoặc mã hóa đường truyền đã lỗi thời | high | CWE-327 | Gói tin của phiên thật |
| K07.5 | Server chấp nhận hạ cấp phiên bản TLS | high | CWE-757 | Bắt tay TLS/DTLS |

## K08. Trao đổi khóa yếu

Tham số Diffie–Hellman hoặc đường cong không đủ mạnh.

| Mã | Dấu hiệu | Mức | CWE | Phải nhìn thấy (một trong) |
|---|---|---|---|---|
| K08.1 | Trao đổi khóa yếu: tham số nhỏ hoặc khóa ephemeral bị tái sử dụng | high | CWE-326 | Bắt tay TLS/DTLS (và Nội dung tầng ứng dụng) |

## K09. Chứng chỉ sai

Hết hạn, sai tên, khóa yếu, chuỗi tin cậy hỏng.

| Mã | Dấu hiệu | Mức | CWE | Phải nhìn thấy (một trong) |
|---|---|---|---|---|
| K09.1 | Chứng chỉ server yếu, hết hạn hoặc chữ ký băm yếu | medium | CWE-295 | Chứng chỉ máy chủ |
| K09.2 | Chứng chỉ, CRL hoặc CSR sai: hết hạn, bị thu hồi, chữ ký không khớp, cấp sai quyền | high | CWE-295 | Chứng chỉ, CSR hoặc khóa công khai dạng tệp; Cấu hình TLS/SSH |

## K10. Bản mã làm lộ thông tin

Mã hóa tất định hoặc máy chủ trả lời khác nhau cho phép dò bản rõ.

| Mã | Dấu hiệu | Mức | CWE | Phải nhìn thấy (một trong) |
|---|---|---|---|---|
| K10.1 | Ciphertext có mẫu lặp (ECB/mã hóa xác định) | high | CWE-327 | Nội dung tầng ứng dụng |
| K10.2 | Endpoint giải mã trả lỗi phân biệt được (padding/MAC oracle) | high | CWE-209 | Nội dung tầng ứng dụng |

## K11. Token không được ký

JWT alg=none được chấp nhận.

| Mã | Dấu hiệu | Mức | CWE | Phải nhìn thấy (một trong) |
|---|---|---|---|---|
| K11.1 | Token JWT không ký (alg none) hoặc dùng thuật toán yếu | high | CWE-347 | Nội dung tầng ứng dụng |

## K12. Truy cập khóa hoặc secret bất thường

Hành vi lấy, đọc hàng loạt hay hủy khóa khác thường. Là giả thuyết để điều tra.

| Mã | Dấu hiệu | Mức | CWE | Phải nhìn thấy (một trong) |
|---|---|---|---|---|
| K12.1 | Secret/khóa KMS được dùng bởi principal hoặc từ region nằm ngoài baseline | medium | — | Mô tả hành vi bình thường |
| K12.2 | Một principal đọc nhiều secret/khóa khác nhau trong thời gian ngắn | high | — | Log truy cập khóa/secret |
| K12.3 | Nhiều lần bị từ chối truy cập secret/khóa rồi thành công | high | — | Log truy cập khóa/secret |
| K12.4 | Khóa/secret bị disable, lên lịch xóa hoặc purge bởi principal không phải automation | high | — | Log truy cập khóa/secret |
| K12.5 | File private key bị đọc/ghi bởi process ngoài danh sách dịch vụ được phép | high | — | Log tiến trình và tệp trên máy |

## K13. Thư viện mật mã có CVE

Đúng tên và đúng phiên bản nằm trong dải bị ảnh hưởng.

| Mã | Dấu hiệu | Mức | CWE | Phải nhìn thấy (một trong) |
|---|---|---|---|---|
| K13.1 | Thư viện mật mã/xác thực có lỗ hổng đã công bố áp dụng cho đúng version đang dùng | high | CWE-1395 | Danh sách thư viện có phiên bản |
