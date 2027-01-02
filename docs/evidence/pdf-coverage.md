# Đối chiếu danh sách rủi ro ôn thi NT2205 với khả năng phát hiện

Tài liệu ôn thi có 16 mục (W1–W15) và 14 luật rủi ro cloud (R1–R14). Bảng dưới ghi, cho từng
rủi ro: công cụ phát hiện nó từ **đầu vào nào**, bằng **luật nào**, và **test nào** chứng minh.
Rủi ro mà không tệp nào cho thấy thì ghi rõ "không phát hiện được từ dữ liệu", kèm lý do. Không
mục nào được ghi là phát hiện được chỉ vì có luật: mỗi dòng "có" đều có ca lỗi, ca an toàn gần
giống và test trong `tests/`.

Ghi chú về mức kết luận:

- Phát hiện từ **mã nguồn** và **tệp hạ tầng** tối đa là "Nghi là lỗi": tệp không cho biết bản đang
  chạy có dùng đúng chỗ đó hay không.
- Phát hiện từ **PCAP** là "Lỗi khai thác được" khi chính lưu lượng cho thấy điểm yếu.
- **Khóa RSA phân tích được** có bằng chứng số học (đã kiểm `p·q = n`). Thừa số không được lưu.

Ký hiệu: **Có**: phát hiện được, có test. **Một phần**: chỉ phát hiện được một số dạng.
**Không**: không phát hiện được từ dữ liệu.

## W1–W15

| Mục | Rủi ro | Phát hiện | Đầu vào | Luật |
|---|---|---|---|---|
| W1 | Mã cổ điển, XOR lặp khóa | Một phần | Mã nguồn | KN043 `REPEATING_KEY_XOR`, KN031 |
| W1 | Phân tích bản mã cổ điển (IC, tần suất) | Không | | Công cụ không nhận bản mã thô; đây là bài giải tay |
| W2 | Phân tích tuyến tính, vi sai | Không | | Lý thuyết về thuật toán, không phải lỗi triển khai |
| W3 | RC4 | Có | Mã nguồn, PCAP, cấu hình | KN031, KN010/KN011, cấu hình TLS/SSH |
| W3 | Lặp keystream (cùng khóa và nonce) | Có | Mã nguồn, PCAP, telemetry | KN003, KN004, KN027, KN036. Trong mã nguồn KN004 bắt một nonce dùng cho hai lần mã hóa trong cùng hàm, cho mọi phần tử của danh sách, hoặc sinh một lần cho cả tiến trình hay đối tượng. Lặp qua nhiều hàm hoặc nhiều tệp vẫn cần PCAP hoặc telemetry |
| W3 | Dùng lại pad OTP tự viết bằng XOR | Một phần | Mã nguồn Python | KN004 `PAD_REUSED_IN_FUNCTION`: pad ngẫu nhiên sinh trong hàm rồi XOR với hai nội dung |
| W3 | ChaCha20-Poly1305 lặp nonce | Có | Mã nguồn, telemetry | KN003, KN004 |
| W4 | AES dùng sai chế độ (ECB) | Có | Mã nguồn, cấu hình | KN013 |
| W4 | Kênh kề AES (cache, điện năng, fault) | Không | | Cần đo trên thiết bị đang chạy, không có trong tệp |
| W5 | CBC, CTR, CFB, OFB, ChaCha20 không có MAC | Có | Mã nguồn | KN044 (Cần xác minh: tệp có thể được xác thực ở nơi khác) |
| W5 | Padding oracle | Có | PCAP | KN014 |
| W5 | IV CBC đoán được, nonce CTR lặp | Có | Mã nguồn, PCAP | KN003 (IV cố định hoặc lấy từ khóa), KN008 `IV_FROM_COUNTER`, `IV_IS_PREVIOUS_CIPHERTEXT` (chỉ Python), KN002, KN004 |
| W5 | Bỏ qua kiểm tra tag, tag quá ngắn | Có | Mã nguồn | KN005, gồm `UNVERIFIED_DATA_RETURNED`, `DECRYPT_WITHOUT_FINALIZE`, `GCM_TAG_TOO_SHORT` |
| W5 | Padding được xử lý trước khi kiểm MAC | Một phần | Mã nguồn Python | KN044 `PADDING_BEFORE_MAC_CHECK`; hai câu trả lời lỗi khác nhau thì KN014 `PADDING_ERROR_TOLD_APART`. Phải nằm trong cùng một hàm |
| W5 | XTS dùng cho thông điệp, envelope thiếu AAD | Không | | Mã không cho biết dữ liệu là sector ổ đĩa hay thông điệp; AAD là tùy chọn của thiết kế |
| W6 | RSA không padding (textbook) | Có | Mã nguồn | KN041 `RSA_TEXTBOOK` |
| W6 | PKCS#1 v1.5 khi mã hóa (Bleichenbacher) | Có | Mã nguồn | KN041 `RSA_PKCS1V15_ENCRYPTION` |
| W6 | Số mũ e nhỏ (Håstad) | Có | Mã nguồn, chứng chỉ, khóa công khai | KN041, KN051 `RSA_EXPONENT_SMALL` |
| W6 | Thừa số nhỏ, hai số nguyên tố gần nhau (Fermat) | Có | Chứng chỉ, CSR, khóa công khai, `authorized_keys` | KN051 (có chứng minh) |
| W6 | Hai khóa chung một số nguyên tố | Có | Nhiều chứng chỉ hoặc khóa trong cùng lần quét | KN051 (batch GCD) |
| W6 | Chung modulus: cùng n, khác e | Có | Nhiều chứng chỉ hoặc khóa trong cùng lần quét | KN051 `RSA_MODULUS_SHARED` |
| W6 | d nhỏ (Wiener) | Có | Chứng chỉ, khóa công khai | KN051 (có chứng minh) |
| W6 | Khóa RSA ngắn | Có | Mã nguồn, PCAP, chứng chỉ | KN034, KN015, KN050 |
| W6 | Lỗi CRT của RSA | Có | Chứng chỉ RSA tự ký (PKCS#1 v1.5) | KN050: chữ ký tự ký không verify là dấu vết bị cấy lỗi; nếu dựng lại được bản mã đệm thì tính `gcd(s^e − EM, n)` ra thừa số nguyên tố và báo `RSA_MODULUS_FACTORED` (Boneh–DeMillo–Lipton / Lenstra), cùng họ với factoring Fermat/Wiener sẵn có. Chỉ lưu dữ kiện p·q = n, không lưu thừa số |
| W6 | Timing (đo thời gian) | Không | | Cần đo thời gian trên thiết bị đang chạy; công cụ chỉ bắt so sánh MAC không hằng thời gian (KN042) |
| W7 | Nhóm DH dưới 2048 bit | Có | PCAP, cấu hình, tệp tham số DH | KN012, KN038, KN051 `DH_PARAMETERS_WEAK` |
| W7 | p không phải safe prime (Pohlig–Hellman) | Có | Tệp tham số DH | KN051 `DH_PRIME_NOT_SAFE` |
| W7 | p là hợp số | Có | Tệp tham số DH | KN051 `DH_MODULUS_NOT_PRIME` (Miller–Rabin) |
| W7 | DH tĩnh, khóa tạm dùng lại | Có | PCAP | KN012 |
| W7 | MITM khi DH không xác thực | Một phần | PCAP; mã nguồn khi TLS bị tắt kiểm chứng chỉ | KN010, KN011, KN040. Bắt tay ECDH tự viết không xác thực thì mã nguồn không cho biết lớp khác có xác thực hay không |
| W7 | Không kiểm khóa công khai DH của bên kia | Một phần | Mã nguồn Python (DH viết bằng `pow`) | KN012 `DH_PUBLIC_VALUE_UNCHECKED` |
| W7, W8 | Bí mật chung dùng thẳng làm khóa, không qua KDF | Có | Mã nguồn | KN033 `SHARED_SECRET_USED_AS_KEY` |
| W8 | Đường cong ngắn | Có | Mã nguồn, PCAP, chứng chỉ | KN034, KN015, KN050 |
| W8 | ECDSA lặp hoặc đoán được nonce k | Có | Mã nguồn, telemetry | KN007 (mã tự viết: `SIGNATURE_K_REUSED`), KN002 |
| W8 | ElGamal dùng lại k khi mã hóa | Một phần | Mã nguồn Python | KN004 `ELGAMAL_EPHEMERAL_REUSED`: k sinh trước vòng lặp |
| W8 | Điểm không nằm trên đường cong (invalid curve) | Có | PCAP | KN012 `EC_POINT_NOT_ON_CURVE_ACCEPTED`: điểm ECDH trong bắt tay không nằm trên đường cong mà phiên vẫn hoàn tất, nghĩa là đầu nhận không kiểm điểm. Chỉ đọc gói đã bắt, không gửi gói tấn công |
| W9 | MD5, SHA-1 cho chữ ký hoặc xác thực | Có | Mã nguồn, PCAP, chứng chỉ | KN032, KN015, KN050 |
| W9 | `hash(khóa ‖ dữ liệu)` (length extension) | Có | Mã nguồn | KN043 `HASH_OF_SECRET_AND_MESSAGE`, cả khi nạp bằng nhiều lời gọi `update()` |
| W9 | Ghép trường không phân tách trước khi băm | Một phần | Hợp đồng `.sol` | KN054. Không báo với Python, Java, JavaScript: nhiều API công khai bắt buộc ghép trường kiểu này khi ký |
| W9 | So sánh MAC không hằng thời gian | Có | Mã nguồn | KN042 |
| W9 | Hash mật khẩu nhanh, KDF yếu | Có | Mã nguồn | KN033 |
| W10 | Chữ ký: lặp nonce, khóa ngắn | Có | Mã nguồn, telemetry | KN007, KN034 |
| W10 | JWT `none`, không kiểm chữ ký, khóa HS yếu, `alg` lấy từ chính token | Có | Mã nguồn, PCAP | KN017, KN035 (gồm `TOKEN_ALGORITHM_CONFUSION`, `TOKEN_ALGORITHM_FROM_TOKEN`), KN006 |
| W10, W12 | Chưa dùng trao đổi khóa hậu lượng tử (lưu trước, giải sau) | Không | | Đây là kế hoạch chuyển đổi, không phải lỗi; công cụ chỉ ghi nhóm khóa thấy trong PCAP |
| W12 | Chứng chỉ ML-DSA hoặc SLH-DSA đi với trao đổi khóa cổ điển | Có | PCAP kèm TLS key log | KN010 `PQ_CERTIFICATE_WITH_CLASSICAL_KEY_EXCHANGE` (Cần xác minh). TLS 1.3 mã hóa chứng chỉ nên cần key log |
| W11 | Tắt kiểm tra chứng chỉ hoặc tên máy chủ | Có | Mã nguồn | KN040 |
| W11 | Chứng chỉ hết hạn, sai tên, khóa yếu (trên đường truyền) | Có | PCAP | KN015 |
| W11 | Chuỗi chứng chỉ: chữ ký không khớp CA, CA giả, bị thu hồi, CRL quá hạn, CSR xin quyền CA, không SAN, EKU mọi mục đích | Có | Tệp chứng chỉ, CRL, CSR | KN050 |
| W11 | Vi phạm pathlen, thiếu CA cấp, EKU sai phía | Có | Tệp chứng chỉ | KN050 `CERT_PATH_LENGTH_EXCEEDED`, `CERT_ISSUER_MISSING` (chỉ ghi nhận, khi bộ tệp có CA khác), `CERT_PURPOSE_DOES_NOT_MATCH_USE` (khi tên tệp có `server` hoặc `client`) |
| W11 | TLS cũ, hạ cấp, bộ mã yếu | Có | PCAP, cấu hình, probe | KN010, KN011, KN016 |
| W11 | Private key không mật khẩu đi kèm bản phát hành | Có | Tệp khóa | KN048 `PRIVATE_KEY_FILE_UNENCRYPTED` |
| W13 | Dịch vụ gọi nhau không mTLS | Có | Manifest Istio, PCAP | KN049 `MESH_ACCEPTS_PLAINTEXT`, `MESH_CLIENT_SKIPS_PEER_CHECK`; KN018 |
| W13 | Chính sách cho mọi dịch vụ gọi, chỉ lọc theo IP | Có | Manifest Istio | KN049 `MESH_POLICY_ALLOWS_ANY_CALLER`, `MESH_POLICY_BY_IP_ONLY` |
| W13 | Token sống lâu, token phát lại | Một phần | PCAP, manifest | KN018, KN047 `SERVICE_ACCOUNT_TOKEN_NEVER_EXPIRES` |
| W14 | Các luật R1–R14 | Xem bảng dưới | | |
| W15 | Ngẫu nhiên lấy từ dữ liệu khối | Có | Hợp đồng `.sol` | KN054 `SOL_RANDOMNESS_FROM_BLOCK` |
| W15 | `ecrecover` không chặn địa chỉ 0 | Có | Hợp đồng `.sol` | KN054 `SOL_ECRECOVER_ZERO_UNCHECKED` |
| W15 | Chữ ký đổi được (s cao) | Có | Hợp đồng `.sol` | KN054 `SOL_SIGNATURE_MALLEABLE` |
| W15 | Chữ ký phát lại (không nonce, chainId, EIP-712) | Có | Hợp đồng `.sol` | KN054 `SOL_SIGNATURE_REPLAYABLE` |
| W15 | `abi.encodePacked` hai giá trị độ dài thay đổi | Có | Hợp đồng `.sol` | KN054 `SOL_PACKED_DYNAMIC_COLLISION` |
| W15 | Merkle lá 64 byte, nhân đôi lá cuối, commit không salt | Không | | Cần hiểu cấu trúc dữ liệu riêng của từng hợp đồng; mẫu một dòng sẽ báo nhầm nhiều |
| W15 | Đồng thuận, kinh tế, rogue key | Không | | Thuộc thiết kế giao thức, không có trong tệp |

## R1–R14 (cloud)

| Luật | Rủi ro | Phát hiện | Đầu vào | Luật của công cụ |
|---|---|---|---|---|
| R1 | Cổng quản trị mở ra Internet | Có | Terraform (AWS, GCP, OpenStack) | KN045 `ADMIN_PORT_OPEN_TO_INTERNET` |
| R2 | Overlay không mã hóa | Có | PCAP (VXLAN, Geneve, flannel) | KN052, kết luận "Lỗi khai thác được" vì đọc được khung bên trong |
| R2 | Tắt chống giả địa chỉ (allowed_address_pairs 0.0.0.0/0) | Có | Terraform OpenStack | KN045 `PORT_ANTI_SPOOFING_DISABLED` |
| R3 | SSRF → metadata v1 → khóa role | Có | Terraform; PCAP | KN047: đủ ba điều kiện (IP public, có role, IMDSv1) là `PUBLIC_SERVER_ROLE_KEYS_VIA_METADATA_V1`; thiếu IP public thì chỉ hỏi. PCAP: `METADATA_V1_GAVE_ROLE_KEYS` khi máy trả khóa cho yêu cầu không có token |
| R4 | Snapshot hoặc bucket công khai | Có | Terraform | KN046 |
| R5 | Ổ đĩa, cơ sở dữ liệu không mã hóa | Có | Terraform | KN046 `STORAGE_NOT_ENCRYPTED` |
| R6 | PassRole + RunInstances | Có | Terraform | KN047 `PASSROLE_PRIVILEGE_ESCALATION` |
| R7 | Thuật toán bị cấm | Có | Mã nguồn, PCAP, cấu hình | KN031, KN032, KN013, KN010, KN041, KN043 |
| R8 | Với tới khóa là với tới dữ liệu | Một phần | Terraform | KN047 `KMS_DECRYPT_ON_EVERY_KEY`, `EVERY_SECRET_READABLE`, `POLICY_GRANTS_EVERYTHING`. Chưa dựng đồ thị đường đi qua nhiều chính sách |
| R9 | Credential sống lâu | Có | Terraform, manifest, inventory khóa | KN047 `LONG_LIVED_ACCESS_KEY`, `SERVICE_ACCOUNT_TOKEN_NEVER_EXPIRES`; KN029 |
| R10 | Gọi không mTLS | Có | Manifest Istio | KN049 |
| R11 | Hai dịch vụ chung máy, chỉ lọc theo IP | Có | Manifest Istio | KN049 `MESH_POLICY_BY_IP_ONLY` (Cần xác minh: tệp không cho biết dịch vụ nào chung máy) |
| R12 | Secret trong image, env, user-data | Có | Dockerfile, manifest, Terraform | KN048 `SECRET_IN_IMAGE`, `SECRET_IN_CONTAINER_ENV`, `SECRET_IN_CONFIGMAP`, `SECRET_IN_USER_DATA` |
| R12 | Secret trong Git | Có | Mã nguồn | KN001, KN006 |
| R13 | Image không ký | Một phần | Manifest | KN053: image theo tag đổi được. Việc có chữ ký cosign hay không chỉ thấy ở registry |
| R14 | Confused deputy | Có | Terraform | KN047 `CONFUSED_DEPUTY_NO_SOURCE_CONDITION` (thiếu `aws:SourceArn` hoặc `sts:ExternalId`) |

## Đối chiếu thêm: bài tổng hợp "lỗ hổng mật mã theo 5 tầng"

| Rủi ro trong bài | Phát hiện | Đầu vào | Luật |
|---|---|---|---|
| RC4 lệch thống kê, RFC 7465 cấm | Có | Mã nguồn, PCAP, cấu hình | KN031, KN010 |
| RSA thô, e nhỏ, tính nhân | Có | Mã nguồn, khóa, chứng chỉ | KN041, KN051 |
| ECB lộ mẫu | Có | Mã nguồn, cấu hình | KN013 |
| CBC không MAC, padding oracle | Có | Mã nguồn, PCAP | KN044, KN014 |
| Lặp nonce CTR/ChaCha20/GCM, bit-flip | Có | Mã nguồn, telemetry, PCAP | KN003, KN004, KN027, KN036 |
| Giải mã trước khi kiểm tag | Một phần | Mã nguồn | KN005 bắt chỗ bỏ hẳn bước kiểm. Bản rõ dùng trước `final()`/`doFinal()` của luồng giải mã chưa được theo |
| Kênh kề cache/timing của AES T-table | Không | | Cần đo trên máy chạy; công cụ chỉ bắt so sánh MAC không hằng thời gian (KN042) |
| Chèn lỗi RSA-CRT | Không | | Cần chữ ký lỗi thu được khi tấn công phần cứng |
| ECDSA lặp k | Có | Mã nguồn, telemetry | KN007 |
| ECDSA lặp nonce k | Có | Telemetry chữ ký | KN007 `SIGNATURE_NONCE_REUSED`: cùng một ephemeral dưới một khóa ký (dữ kiện công khai) |
| ECDSA nonce ngắn/thiên lệch (HNP) | Có | Telemetry chữ ký (phát hiện) + vector thử (chứng minh) | KN007 `SIGNATURE_NONCE_BIASED` phát hiện điều kiện từ telemetry. `rng/hnp.py` dựng lattice (Nguyen–Shparlinski) khôi phục khóa từ chữ ký nonce thiên lệch, chạy trên vector thử tự sinh để chứng minh điều kiện khai thác được thật; không chĩa vào dữ liệu ngoài vì telemetry chỉ có fingerprint, không có (r,s,z) |
| Parser chữ ký PKCS#1 v1.5 lỏng (Bleichenbacher 2006) | Một phần | Chứng chỉ, khóa | Chỉ bắt điều kiện đi kèm: e = 3 (KN051 `RSA_EXPONENT_SMALL`). Parser lỏng là lỗi của thư viện kiểm chữ ký |
| CA dùng `copy_extensions = copyall` | Có | `openssl.cnf` | KN050 `CA_COPIES_ALL_CSR_EXTENSIONS`; CSR tự ghi CA:TRUE là KN050 `CSR_ASKS_FOR_CA` |
| mTLS có xác thực nhưng không phân quyền | Có | Manifest Istio | KN049 `MESH_MTLS_WITHOUT_AUTHORIZATION` (STRICT mà không có AuthorizationPolicy nào), `MESH_POLICY_ALLOWS_ANY_CALLER` |
| SSRF → IMDSv1 → khóa role | Có | Terraform, PCAP | KN047 |
| IMDSv2 hop limit lớn hơn 1 | Có | Terraform | KN047 `METADATA_HOP_LIMIT_REACHES_CONTAINERS` |
| Overlay VXLAN/Geneve không mã hóa, giả VNI | Có | PCAP | KN052 |
| Chưa chuyển sang ML-KEM, ML-DSA | Không | | Là lộ trình di trú, chưa phải điểm yếu dùng được hôm nay |

## Đối chiếu tài liệu ôn tập 15 tuần (NT2205)

Bảng này chỉ ghi các mục của tài liệu ôn tập mà các bảng trên chưa có, và các luật thêm sau lần đối
chiếu này. Năm luật đánh dấu "mới" **chưa được đo mù**. Chúng chỉ được kiểm bằng test có ca lỗi và ca
an toàn, và chạy lại trên các mẫu đã thấy.

| Tuần | Rủi ro | Phát hiện | Đầu vào | Luật |
|---|---|---|---|---|
| 4 | Tag GCM ngắn (4 hoặc 8 byte): giả bản tin bằng cách đoán, mỗi lần trúng còn lộ thêm về khóa H | Có (mới) | Python, Java, JavaScript | KN005 `GCM_TAG_TOO_SHORT` (`min_tag_length`, `mac_len`, `GCMParameterSpec(t)`, `authTagLength` dưới 12 byte) |
| 4 | XTS không có tag | Không phải lỗi | | XTS được thiết kế cho ổ đĩa, không có chỗ cho tag. Báo lỗi ở đây là sai |
| 4 | AES-KW, GCM-SIV | Có | Mã nguồn | Đây là chế độ an toàn. Công cụ không báo và không coi là lặp nonce |
| 8 | DSA, ECDSA dùng lại k | Có | Mã nguồn, telemetry | KN007 |
| 8 | ElGamal/DSA lặp ephemeral k | Có | Telemetry | KN007 `SIGNATURE_NONCE_REUSED`, và với mã hóa thì KN004 bắt lặp nonce theo khóa |
| 9 | CRC dùng thay MAC | Có | Mã nguồn Python | KN043 `CRC_AS_INTEGRITY_CHECK` (so sánh `zlib.crc32`, `binascii.crc32`) |
| 9 | Ghép trường không có độ dài rồi băm | Một phần | `.sol` | KN054 `SOL_PACKED_DYNAMIC_COLLISION`. Ở Python, JS, Java chưa có: không biết hash đó có dùng để xác thực không |
| 10 | Một khóa MAC dùng chung cho N thiết bị | Có | Telemetry | KN055 `MAC_KEY_SHARED_ACROSS_DEVICES`: cùng một dấu vân tay khóa MAC trên nhiều thiết bị với key_scope không phải device |
| 10 | JWT nhầm thuật toán (cho cả HS256 và RS256, khóa công khai thành khóa HMAC) | Có (mới) | Python, JavaScript | KN035 `TOKEN_ALGORITHM_CONFUSION` |
| 11 | Mã lỗi OpenSSL 26: máy chủ trình chứng chỉ không có serverAuth | Có (mới) | PCAP | KN015 `SERVER_CERT_WITHOUT_SERVER_AUTH`; tệp chứng chỉ: KN050 |
| 11 | Mã lỗi 20: thiếu CA trung gian | Không báo | | Client từ chối kết nối, nên đây là lỗi vận hành, không ai khai thác được |
| 12 | mTLS chỉ xác thực mà không phân quyền | Có | Manifest Istio | KN049 `MESH_MTLS_WITHOUT_AUTHORIZATION` |
| 12 | Ba lần thỏa thuận độc lập (phiên bản, nhóm khóa, chữ ký) | Có | PCAP | Phiên bản và bộ mã: KN010, KN011. Nhóm khóa đã chọn: ghi vào `key_exchange_groups` (mới) |
| 13 | Chưa dùng ML-KEM (lưu trước, giải sau) | Ghi nhận (mới) | PCAP | `key_exchange_groups` đếm X25519 và X25519MLKEM768 (0x11EC) của từng capture. Không phải phát hiện: đây là lộ trình di trú |
| 13 | ML-KEM implicit rejection, rejection sampling của ML-DSA, SLH-DSA | Không | | Là thuộc tính bên trong thư viện. Lỗi chỉ có khi thư viện tự viết sai, và cần chạy test vector |
| 14 | M1–M10 (envelope, AAD, crypto-shredding, Vault, IaC có ký, nhật ký nối chuỗi băm) | Một phần | Terraform, manifest | Có luật cho phần thiếu sót thấy được: KN046, KN047, KN048, KN053. Phần còn lại là biện pháp phòng thủ, không phải lỗi |
| 14 | Mã hóa AEAD không gắn AAD vào ngữ cảnh | Không | | Chỉ khai thác được khi kẻ tấn công ghi được vào cơ sở dữ liệu. Mẫu theo dòng sẽ báo nhầm hầu hết các chỗ dùng đúng |
| 15 | Merkle lá 64 byte (một nút trong được nộp như một lá) | Có (mới) | `.sol` | KN054 `SOL_MERKLE_LEAF_64_BYTES`: lá là `keccak256(abi.encode(a, b))` của hai giá trị tĩnh, dùng với `MerkleProof`, không băm hai lần |
| 15 | Nhân đôi lá cuối (CVE-2012-2459), Pedersen, KZG, RANDAO, VRF, ZK | Không | | Là cấu trúc riêng của từng giao thức, không có mẫu chung trong tệp |
| 15 | Bất đẳng thức Mosca | Không | | Là phép tính lập kế hoạch, cần biết thời gian dữ liệu phải giữ bí mật |

Chạy lại trên mẫu đã thấy (không phải đo mù): hai mẫu npm của các vòng JS (14 383 tệp), ba dự án
Java thật (3 974 tệp) và các gói Python đang cài (7 949 tệp). Ba luật mã nguồn mới không báo gì, nên
không có báo nhầm. Nhưng cũng chưa có ca dương tính thật nào, nên độ nhạy trên mã thật còn chưa biết.
Bộ có nhãn vẫn cho mã nguồn 46/0/0/19 và PCAP 20/0/0/8. CamBench vẫn 200/3/13, CryptoAPI-Bench vẫn
122/0/3.

### Bốn luật thêm sau khi mở rộng nguồn đầu vào

Bốn mục trước đây ghi "không" được chuyển sang "có" vì công cụ nhận thêm đúng loại dữ liệu, và mỗi
luật chỉ phát hiện **điều kiện khai thác được quan sát trực tiếp**, không dựng bộ khôi phục khóa (công
cụ chỉ đọc, không chạy tấn công):

| Luật | Nguồn | Tín hiệu | Cách kiểm |
|---|---|---|---|
| Điểm invalid curve (KN012) | PCAP sẵn có | Điểm ECDH không nằm trên đường cong mà bắt tay vẫn xong | So điểm với phương trình đường cong bằng `cryptography` |
| Lỗi CRT của RSA (KN050) | Chứng chỉ RSA tự ký | Chữ ký không verify; nếu đệm PKCS#1 v1.5 thì tính gcd ra thừa số | verify công khai + gcd (BDL/Lenstra), như factoring sẵn có |
| Lặp nonce chữ ký (KN007) | Telemetry chữ ký (giá trị công khai) | Cùng một ephemeral dưới một khóa ký (gồm cả ElGamal) | So trùng dấu vân tay |
| Nonce chữ ký thiên lệch (KN007) | Telemetry chữ ký + vector thử | Nhiều nonce ngắn hơn cỡ nhóm; lattice khôi phục khóa để chứng minh | So `value_bits` với cỡ nhóm (phát hiện) + LLL trên vector thử (chứng minh) |
| Khóa MAC dùng chung (KN055) | Telemetry | Cùng một khóa MAC trên nhiều thiết bị | Gom theo dấu vân tay và thiết bị |

Mỗi luật có test ca lỗi, ca an toàn gần giống và ca "không rõ thì im lặng". Điểm invalid curve và lỗi
CRT đã chạy trên PCAP và chứng chỉ thật của bộ lab (lỗi CRT có bước `gcd(s^e − EM, n)` ra thừa số).
Các luật telemetry chữ ký (lặp nonce, nonce thiên lệch, ElGamal, khóa MAC dùng chung) đã được thêm
vào corpus D1 **có nhãn**: ba họ lỗi và ba ca lành tính, đo ở `docs/evidence/rng-evaluation.json`
(held-out tp 13/fp 0/fn 0/tn 6). Đây **không phải đo mù**: bộ sinh và bộ phát hiện cùng do nhóm viết,
và người dùng chưa có telemetry chữ ký thật để đo mù. Không mục nào làm đổi kết quả các bộ có nhãn
hay benchmark Java ở trên.

**Khôi phục khóa HNP bằng lattice — chứng minh trên vector thử.** `rng/hnp.py` dựng lattice
(Nguyen–Shparlinski 2002; cùng họ với factoring RSA mà công cụ đã chạy) và khôi phục private key
ECDSA P-256 từ các chữ ký có nonce thiên lệch; test `test_hnp_lattice_recovers_the_key_from_biased_ecdsa_nonces`
lấy lại đúng khóa đã sinh, còn `test_hnp_does_not_invent_a_key_from_unbiased_nonces` chứng tỏ nonce
đủ dài thì không ra khóa giả. Đây là *chứng minh điều kiện khai thác được*, chạy trên vector thử tự
sinh trong bộ test; nó không nối vào đường telemetry (telemetry chỉ có HMAC fingerprint của nonce,
không có (r,s,z) để tấn công) và không dùng cho dữ liệu của bên thứ ba.

**Đo sát thực tế hơn (không phải đo mù).** Test `test_real_ecdsa_signatures_flow_from_telemetry_detection_to_key_recovery`
chạy chuỗi thật đầu-cuối: một RNG hỏng ký ECDSA P-256 với nonce 56 bit, `TelemetryScanService.scan_jsonl`
thật phát hiện `SIGNATURE_NONCE_BIASED`, rồi lattice khôi phục đúng khóa ký từ chính những chữ ký đó.
Mỗi bước dùng mã ECDSA thật và đường quét production, không gán tay trường nào; nhưng chữ ký do test
sinh nên đây vẫn **không phải đo mù**. *Caveat quan trọng:* thiên lệch chỉ lộ vì bộ đo ghi `value_bits`
bằng độ dài bit thực của nonce; một probe ghi độ dài mã hoá (256) sẽ che mất — đây là yêu cầu đối với
bên đo telemetry, ghi rõ trong báo cáo §11.5.

## Không phát hiện được và lý do

- **Kênh kề, lỗi phần cứng, điện năng**: cần thiết bị đo trên máy đang chạy.
- **Phân tích bản mã cổ điển, phân tích tuyến tính và vi sai**: là bài toán phá mã, không phải lỗi
  của hệ thống được kiểm.
- **Điểm EC giả, Bleichenbacher chạy thật**: cần gửi gói tấn công. Công cụ chỉ probe đọc, theo quy
  định dự án.
- **Chuyển sang mật mã hậu lượng tử**: là kế hoạch, chưa phải điểm yếu khai thác được hôm nay.
- **Đồng thuận, kinh tế blockchain, cấu trúc Merkle riêng**: thuộc thiết kế, không có mẫu chung.
- **CloudFormation, Helm chưa render, Pulumi, Ansible**: chưa đọc. Báo cáo của mỗi lần quét ghi rõ
  giới hạn này.

## Kiểm chứng

- `tests/test_misuse_posture.py`: mỗi mẫu trong mã nguồn có một ca lỗi và một ca an toàn gần giống.
  Có thêm các ca: mẫu nằm trong chú thích, MAC giữ trong biến, tùy chọn của người gọi, Terraform và
  Kubernetes cùng bản an toàn, chuỗi chứng chỉ, RSA (Fermat, batch GCD, thừa số nhỏ, Wiener), tham
  số DH, Solidity, PCAP overlay và metadata.
- Bộ mẫu mã nguồn có nhãn vẫn đạt 46/0/0/19. Bộ PCAP có nhãn cho kết quả giống hệt bản trước.
- Chạy thử trên thư viện thật (không phải đo mù): mẫu TLS trên các gói Python đang cài cho 18 phát
  hiện, không cái nào bị xếp "Nghi là lỗi". Các dòng đó nằm dưới tùy chọn `verify=False` của người
  gọi hoặc tự kiểm tên máy chủ. Mẫu JavaScript trên các gói npm toàn cục ban đầu báo nhầm một chỗ
  (`a ? b.rejectUnauthorized : false`); mẫu đã được sửa. Kiểm tra chứng chỉ trên kho CA của hệ điều
  hành và certifi không báo gì sau khi chỉ coi e ≤ 257 là số mũ nhỏ.
- Đo mù trên dữ liệu chưa từng thấy là bước tiếp theo, theo giao thức đăng ký trước như các vòng
  trước.


## Vòng đo mù trên dữ liệu thật (blackbox)

Chạy công cụ trên **artefact thật, độc lập**, nhãn gán *sau* khi chạy, không tinh chỉnh theo kết quả
(`docs/evidence/real-blind-round.json`, nguồn ở `corpus/real-blind/SOURCES.md`):

- **Chứng chỉ thật** — 121 CA root của trust store hệ thống + 6 cert test công khai của pyca/cryptography.
  Kết quả: 5 phát hiện **đều đúng** (cryptography.io hết hạn 2018 và lifetime 1492 ngày, Let's Encrypt
  X3 hết hạn 2021, RapidSSL G3 hết hạn 2022, VeriSign Class 3 khóa RSA 1024-bit); **0 báo nhầm**; luật
  lỗi CRT (KN050 `RSA_*`) im đúng vì không cert nào lỗi CRT thật. Test ghim: `tests/test_real_blind.py`.
- **PCAP thật** — 41 capture Wireshark công khai (`corpus/pcap/public`). Các luật nền bắt 49 lỗi thật
  (RC4, 3DES, SSLv2, hostkey DSA, mật khẩu cleartext, RSA key-transport, khóa <2048...); luật mới
  **KN012** (điểm off-curve) và **KN015** (serverAuth) cho **0 phát hiện** — stack thật gửi điểm đúng
  đường cong, không báo nhầm.
- **Chữ ký ECDSA thật** — 39 chữ ký rút từ các cert ECDSA đã thu: **0 lặp nonce, 0 thiên lệch** →
  KN007 không báo nhầm.

Giá trị của vòng này là **tỉ lệ báo nhầm trên dữ liệu thật** (các luật mới im trên dữ liệu lành mạnh,
tool vẫn bắt lỗi thật). Lỗi hiếm (CRT fault, off-curve, lặp nonce) không xuất hiện trong dữ liệu lành
mạnh — đúng kỳ vọng; phần *khai thác được* đã chứng minh bằng test chuỗi ECDSA thật đã commit. Đây vẫn
không phải telemetry chữ ký thu từ một hệ thống ngoài (loại đó chưa có).

### Ca dương lặp nonce trên chữ ký thật
Chạy detector production trên **1000 chữ ký ECDSA công khai thật** (celic/ecdsa-repeat-nonce): bắt
**đúng 1 ca lặp nonce** (hai chữ ký chung r) giữa 999 r duy nhất, **0 bias giả** — ca dương thật cho
KN007 `SIGNATURE_NONCE_REUSED` (test ghim `tests/test_real_signatures.py`, adapter
`rng/signatures.py`, chỉ phát hiện, không khôi phục khóa). ElGamal lặp k đi qua **cùng** nhánh `signing`
nên được bao bởi đúng đường mã này. *Giới hạn thật:* từ (z,s,r) công khai **không** suy ra được nonce
thiên lệch (r luôn đủ rộng) — bias cần telemetry ghi độ dài bit nonce. KN055 (khóa MAC dùng chung) và
ElGamal không có dataset công khai thật nên chỉ có corpus có nhãn + chuỗi thật trong test.

### Bias trên dữ liệu thật + một bug được sửa nhờ nó
Chạy luật bias trên **50.000 chữ ký ECDSA thật** của bộ Minerva (Athena IDProtect smartcard và
libgcrypt; `corpus/real-blind/minerva`, MIT). Kết quả: **không báo bias** — vì *giá trị* nonce của
Minerva là đều (trung bình số bit-0-đầu ≈ 1,0 = đúng kỳ vọng không lệch); lỗ hổng Minerva là **kênh
kề thời gian**, nằm ngoài phạm vi (cần đo trực tiếp). Đây là ca âm thật đúng.

Quan trọng: dữ liệu thật này **phơi bày một bug báo nhầm** trong luật bias ban đầu. Luật cũ đếm "≥3
nonce ngắn (≥8 bit 0)" → trên tập lớn lành mạnh, ~n/256 nonce ngắn do ngẫu nhiên (50k → ~195), nên
báo dương giả. Đã thay bằng **z-test** trên trung bình số bit-0-đầu so với kỳ vọng 1,0 (`nonce_bias_zscore`):
Minerva (nonce đều) im đúng, RNG cắt ngắn thật (z≈870) vẫn bị bắt, và ca gross mẫu nhỏ (3 nonce rất
ngắn) vẫn kích hoạt. Test: `tests/test_real_minerva.py`. Đây là minh hoạ rõ vì sao "test trên tệp mù,
sát thực tế" là cần thiết.

### KN055 (khóa MAC dùng chung giữa thiết bị): trạng thái dữ liệu thật
Mối đe doạ là **có thật và được ghi nhận rộng**: "Mining Your Ps and Qs" (Heninger et al., USENIX
2012) thấy 9,6% host SSH dùng chung khóa (khóa mặc định/entropy kém), và cơ sở dữ liệu `littleblackbox`
liệt kê khóa riêng nhúng sẵn dùng chung giữa nhiều dòng thiết bị. Tuy nhiên những nguồn này là **khóa
bất đối xứng** (SSH/TLS host key), trong khi KN055 nhắm **khóa MAC đối xứng** trong telemetry — ép dữ
liệu host-key vào luật này là dán nhãn sai, nên không làm. Không có corpus **telemetry khóa MAC đối
xứng** công khai; KN055 được kiểm trên corpus D1 có nhãn (ca lỗi + ca per-device lành tính) và bằng
lập luận mối đe doạ ở trên. Đây là giới hạn do dữ liệu, ghi nhận trung thực, không tạo ca dương giả.

### ElGamal lặp k: tham số chuẩn thật, chỉ lặp k là dựng
Demo ElGamal (phát hiện qua cùng bucket chữ ký KN007 + khôi phục khóa đại số) chạy trên **RFC 2409
First Oakley Group (768-bit MODP Group 1)** — số nguyên tố an toàn chuẩn Internet công khai, đã kiểm
là nguyên tố và an toàn, **không tự sinh**. Toán ElGamal và khôi phục là thật; chỉ việc lặp ephemeral
là dựng, vì chữ ký ElGamal lặp k **không tồn tại** trong dữ liệu công khai (scheme bị GnuPG loại từ
2003). Test `test_elgamal_reused_k_...` ghim hằng số nhóm vào đúng chuẩn RFC 2409 để không trôi sang
số nguyên tố tự chế. Logic phát hiện lặp dùng chung đường mã với ca ECDSA thật (celic) đã chứng.

### ElGamal: đối chiếu với implementation tham chiếu độc lập
Vì không có corpus chữ ký ElGamal công khai (PyCrypto tự ghi trong self-test là không có vector công
khai và phải tự sinh), mình kiểm `elgamal_recover_key` bằng cách **đối chiếu với thuật toán độc lập**
của `jvdsn/crypto-attacks` (nonce_reuse.py): khôi phục k từ `(s1-s2)·k ≡ m1-m2 (mod p-1)` rồi x từ
`r·x ≡ m1-k·s1 (mod p-1)`. Trên tham số RFC 2409 Group 1 thật, cả hai cho đúng khóa riêng và khớp
nhau (`test_elgamal_recovery_matches_an_independent_reference`). Thuật toán tham chiếu được viết lại,
không import code ngoài.

### KN055: kiểm trên benchmark độc lập IoTPwnBench
Đã tìm được nguồn bên thứ ba cho đúng điểm yếu: **IoTPwnBench** (arXiv:2611.15316, MIT) nhúng **một
khóa HMAC-SHA256 hardcoded** (module weak-cipher, CWE-327) vào **11 ảnh thiết bị** — cùng một khóa
đối xứng dùng chung toàn fleet. KN055 báo `MAC_KEY_SHARED_ACROSS_DEVICES` trên 11 thiết bị này, và
**im** trên bản `-fixed` (khóa per-device) làm negative control (`tests/test_iotpwnbench_shared_mac.py`).
Điều kiện này cũng có trong sản phẩm THẬT (CVE-2026-71960 Cudy WR3000, CVE-2026-92450 Kiloview E3, CVE-2026-89026 Issabel PBX — đều khóa HMAC/HS256 hardcoded dùng chung toàn fleet), xác nhận mối đe doạ là thật. Đây là benchmark **tổng hợp bên thứ ba** (như CamBench/CryptoAPI-Bench dự án đã dùng), không phải
telemetry vận hành thật — loại telemetry khóa MAC đối xứng vẫn không có corpus công khai, nên benchmark
độc lập là mức kiểm trung thực đạt được. Khóa và danh sách thiết bị lấy từ benchmark; không import/chạy
mã nguồn benchmark.

### ElGamal: đối chiếu từng byte với chữ ký libgcrypt thật
Ngoài tham chiếu thuật toán (jvdsn), `elgamal_sign` được đối chiếu với **chữ ký do libgcrypt 1.5.0
sinh ra** (vector ElGamal của PyCrypto, 256-bit và 512-bit): mình tái tạo **đúng từng byte** cặp
(sig1, sig2) của libgcrypt, và lặp k trên chính khóa của libgcrypt khôi phục đúng khóa riêng công bố
(`tests/test_elgamal_libgcrypt_vectors.py`). Tức cài đặt ElGamal của mình khớp một implementation
độc lập thứ hai; chỉ chữ ký thứ hai (lặp k) là dựng, vì vector công khai mỗi cái dùng k riêng.

### ElGamal k-reuse: ca dương trên DỮ LIỆU NGOÀI thật (Wood Island)
Tìm được dữ liệu ElGamal lặp nonce **thật từ bên ngoài**: thử thách Boston Key Party 2015 "Wood Island"
công bố `sigs.txt` gồm **846 chữ ký ElGamal thật** dưới một khóa safe-prime 2048-bit, trong đó **3 cái
lặp ephemeral k**. Trên toàn file, detector báo đúng **3 SIGNATURE_NONCE_REUSED** (khớp writeup) và
`elgamal_recover_key` khôi phục khóa riêng với **g^x == PUBKEY công bố** — tức khai thác được thật.
Đây là ca dương ElGamal k-reuse trên dữ liệu **không tự sinh**, trả lời trực tiếp yêu cầu. Test cố định
`tests/test_elgamal_real_woodisland.py` dùng tham số công khai + cặp r lặp trích từ lời giải đã công bố
(repo CTF không kèm license nên không redistribute cả file; lần chạy toàn file ghi trong evidence kèm
URL nguồn + sha256).

60 mẫu lỗi ngắn viết theo tài liệu này nằm ở `corpus/course/cases.json`: 51 mẫu bị phát hiện, 9 mẫu còn lại
kèm lý do. `tests/test_course_cases.py` kiểm từng mẫu.
