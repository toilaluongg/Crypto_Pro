# Danh mục rule

> Tệp sinh tự động bằng `keynonce-guard docs` từ `rules.py`, `intel_watchlist.json` và snapshot `threat_intel.json`. Không sửa tay.

| Rule | Category | Mô tả | CWE | Severity | Confidence | Status mặc định | Khắc phục |
|---|---|---|---|---|---|---|---|
| KN001 | `hardcoded_key` | Khóa mật mã được hard-code | CWE-321 | high | high | static_suspicion | Sinh khóa bằng API mật mã phù hợp hoặc lấy từ secret/KMS có kiểm soát. |
| KN002 | `weak_rng` | Nguồn ngẫu nhiên không phù hợp | CWE-338 | high | high | static_suspicion | Dùng secrets, os.urandom hoặc API generate_key của thư viện mật mã. |
| KN003 | `fixed_nonce` | Nonce hoặc IV cố định | CWE-323 | critical | high | static_suspicion | Tạo nonce duy nhất cho mỗi lần mã hóa dưới cùng khóa. |
| KN004 | `nonce_reuse` | Tái sử dụng cặp key và nonce | CWE-323 | critical | high | dynamic_confirmed | Duy trì trạng thái nonce theo khóa và kiểm tra restart/concurrency. |
| KN005 | `aead_tag_bypass` | Bỏ qua xác minh AEAD tag | CWE-325 | critical | high | static_suspicion | Dùng decrypt_and_verify hoặc kết thúc xử lý khi InvalidTag/ValueError xảy ra. |
| KN006 | `unsafe_lifecycle` | Vòng đời hoặc mục đích khóa chưa rõ | CWE-324 | medium | low | needs_review | Khai báo owner, purpose, activation, expiration, rotation và revocation cho khóa. |
| KN007 | `signature_nonce` | Ephemeral signature nonce không an toàn | CWE-338 | critical | medium | needs_review | Không truyền k cố định hoặc weak randfunc; ưu tiên API chữ ký được thư viện quản lý nonce. |
| KN008 | `nonce_policy` | Nonce lệch algorithm profile | CWE-323 | medium | medium | static_suspicion | Tuân thủ độ dài và construction nonce của algorithm profile được chọn. |
| KN009 | `key_material_in_transit` | Khóa mật mã bị truyền/lưu ở dạng rõ trên mạng | CWE-319 | critical | high | dynamic_confirmed | Chỉ truyền khóa đã wrap (KMS envelope/AES-KW) qua kênh TLS xác thực; không trả raw key. |
| KN010 | `weak_tls_configuration` | Phiên TLS dùng protocol/cipher suite yếu hoặc không có forward secrecy | CWE-327 | high | high | dynamic_confirmed | Chỉ bật TLS 1.2+/1.3 với AEAD và ECDHE; tắt RC4/3DES/NULL/EXPORT và RSA key transport. |
| KN011 | `protocol_downgrade` | Server chấp nhận hạ cấp phiên bản TLS | CWE-757 | high | high | dynamic_confirmed | Đặt minimum version TLS 1.2 ở server và hỗ trợ TLS_FALLBACK_SCSV/downgrade sentinel. |
| KN012 | `weak_key_exchange` | Trao đổi khóa yếu: tham số nhỏ hoặc khóa ephemeral bị tái sử dụng | CWE-326 | high | high | dynamic_confirmed | Sinh khóa ephemeral mới cho mỗi phiên; dùng X25519/P-256 hoặc FFDHE >= 2048 bit. |
| KN013 | `deterministic_encryption` | Ciphertext có mẫu lặp (ECB/mã hóa xác định) | CWE-327 | high | medium | static_suspicion | Dùng AEAD (AES-GCM/ChaCha20-Poly1305) với nonce duy nhất thay cho ECB/mã hóa xác định. |
| KN014 | `decryption_oracle` | Endpoint giải mã trả lỗi phân biệt được (padding/MAC oracle) | CWE-209 | high | medium | needs_review | Dùng AEAD; trả một lỗi chung, thời gian hằng cho mọi lỗi giải mã. |
| KN015 | `weak_certificate` | Chứng chỉ server yếu, hết hạn hoặc chữ ký băm yếu | CWE-295 | medium | high | dynamic_confirmed | Dùng RSA >= 2048/ECDSA P-256, chữ ký SHA-256+, theo dõi hạn và rotate chứng chỉ. |
| KN016 | `weak_ssh_configuration` | SSH thương lượng hoặc cho phép thuật toán yếu / phiên bản cũ | CWE-327 | medium | high | dynamic_confirmed | Chỉ bật curve25519/ECDH, hostkey ed25519/rsa-sha2, AEAD hoặc CTR+ETM; bật strict KEX. |
| KN017 | `unsigned_token` | Token JWT không ký (alg none) hoặc dùng thuật toán yếu | CWE-347 | high | high | dynamic_confirmed | Từ chối alg=none, cố định danh sách thuật toán ở phía verify, dùng RS256/ES256/EdDSA. |
| KN018 | `cleartext_credential` | Thông tin xác thực đi qua kênh không mã hóa | CWE-319 | high | high | dynamic_confirmed | Bắt buộc TLS (STARTTLS/implicit TLS) trước khi xác thực; rotate credential đã lộ. |
| KN019 | `vulnerable_crypto_dependency` | Thư viện mật mã/xác thực có lỗ hổng đã công bố áp dụng cho đúng version đang dùng | CWE-1395 | high | high | static_suspicion | Nâng cấp lên version đã vá (xem recommended_version); ưu tiên CVE nằm trong CISA KEV. |
| KN020 | `vulnerable_dependency` | Thành phần phụ thuộc có lỗ hổng đã công bố áp dụng cho đúng version đang dùng | CWE-1395 | medium | high | static_suspicion | Nâng cấp lên version đã vá; ưu tiên CVE trong CISA KEV hoặc thành phần lộ ra mạng. |
| KN021 | `secret_access_outside_baseline` | Secret/khóa KMS được dùng bởi principal hoặc từ region nằm ngoài baseline | — | medium | medium | needs_review | Xác minh principal/region với chủ hệ thống; nếu không hợp lệ thì thu hồi credential, xoay vòng secret và siết policy truy cập. |
| KN022 | `secret_retrieval_burst` | Một principal đọc nhiều secret/khóa khác nhau trong thời gian ngắn | — | high | medium | needs_review | Đối chiếu với job triển khai/backup đã biết; nếu không giải thích được thì xoay vòng các secret liên quan và điều tra credential của principal. |
| KN023 | `secret_access_denied_then_success` | Nhiều lần bị từ chối truy cập secret/khóa rồi thành công | — | high | medium | needs_review | Kiểm tra thay đổi policy/role ngay trước lần thành công; xoay vòng secret đã bị đọc nếu không có thay đổi được phê duyệt. |
| KN024 | `key_destruction_by_unexpected_principal` | Khóa/secret bị disable, lên lịch xóa hoặc purge bởi principal không phải automation | — | high | medium | needs_review | Hủy lịch xóa (CancelKeyDeletion/khôi phục soft-delete) trong thời gian chờ; bật purge protection và giới hạn quyền hủy khóa cho role break-glass có phê duyệt. |
| KN025 | `private_key_file_access_by_unexpected_process` | File private key bị đọc/ghi bởi process ngoài danh sách dịch vụ được phép | — | high | medium | needs_review | Xác minh process và người chạy; nếu không hợp lệ thì coi khóa đã lộ: thu hồi chứng chỉ, tạo khóa mới, chuyển khóa vào HSM/KMS và giới hạn quyền đọc file. |

## CVE ứng viên (import từ CVE List chính thức)

Snapshot `intel-2026-12-19-attack-20.1`, lấy lúc 2026-12-19T04:07:02+00:00 (NVD chưa dùng).

| CVE | CWE (từ bản ghi) | CVSS | Phiên bản bị ảnh hưởng | Reason code liên quan | Nguồn |
|---|---|---|---|---|---|
| CVE-2023-48795 | CWE-354 | 5.9 MEDIUM | OpenSSH < 9.6 (cve_record.description) | SSH_PREFIX_TRUNCATION_EXPOSURE_NO_STRICT_KEX | [record](https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/2023/48xxx/CVE-2023-48795.json) |
| CVE-2008-5161 | CWE-329 | 3.7 LOW | không có dải phiên bản máy đọc | SSH_NEGOTIATED_CIPHER_CBC_MODE, SSH_NEGOTIATED_CIPHER_3DES, SSH_NEGOTIATED_CIPHER_BLOWFISH, SSH_NEGOTIATED_CIPHER_CAST128 | [record](https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/2008/5xxx/CVE-2008-5161.json) |
| CVE-2016-2183 | CWE-200 | 7.5 HIGH | không có dải phiên bản máy đọc | WEAK_CIPHER_3DES, SSH_NEGOTIATED_CIPHER_3DES, SSH_NEGOTIATED_CIPHER_BLOWFISH | [record](https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/2016/2xxx/CVE-2016-2183.json) |
| CVE-2013-2566 | CWE-327 | 5.9 MEDIUM | không có dải phiên bản máy đọc | WEAK_CIPHER_RC4, SSH_NEGOTIATED_CIPHER_ARCFOUR | [record](https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/2013/2xxx/CVE-2013-2566.json) |
| CVE-2015-2808 | CWE-327 | 3.7 LOW | không có dải phiên bản máy đọc | WEAK_CIPHER_RC4, SSH_NEGOTIATED_CIPHER_ARCFOUR | [record](https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/2015/2xxx/CVE-2015-2808.json) |
| CVE-2009-3555 | CWE-300 | 9.8 CRITICAL | không có dải phiên bản máy đọc | SERVER_LACKS_SECURE_RENEGOTIATION_RFC5746 | [record](https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/2009/3xxx/CVE-2009-3555.json) |
| CVE-2015-4000 | CWE-295 | 3.7 LOW | không có dải phiên bản máy đọc | TLS_DHE_PRIME_BELOW_2048, SSH_NEGOTIATED_KEX_DH_GROUP1_1024_SHA1, DH_PRIME_BELOW_2048 | [record](https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/2015/4xxx/CVE-2015-4000.json) |
| CVE-2014-3566 | CWE-329 | 3.4 LOW | không có dải phiên bản máy đọc | TLS_VERSION_BELOW_1_2 | [record](https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/2014/3xxx/CVE-2014-3566.json) |
| CVE-2011-3389 | — | — — | không có dải phiên bản máy đọc | TLS_VERSION_BELOW_1_2 | [record](https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/2011/3xxx/CVE-2011-3389.json) |

## MITRE ATT&CK (Enterprise 20.1)

| Rule | Kỹ thuật | Tactic | Giả thuyết hunt | Loại trừ lành tính |
|---|---|---|---|---|
| KN001 | [T1552.001](https://attack.mitre.org/techniques/T1552/001) Credentials In Files | credential-access | Khóa hard-code trong source có thể bị trích xuất từ repo/artefact. | Literal là test vector công khai trong thư mục test. |
| KN009 | [T1040](https://attack.mitre.org/techniques/T1040) Network Sniffing | credential-access, discovery | Kẻ tấn công có vị trí trên đường truyền thu được credential/khóa đi dạng rõ hoặc mã hóa yếu. | Credential là tài khoản test trong segment cô lập, đã được rotate; xác nhận bằng inventory tài khoản. |
| KN009 | [T1552.004](https://attack.mitre.org/techniques/T1552/004) Private Keys | credential-access | Private key/khóa đối xứng rời khỏi ranh giới bảo vệ (trong traffic, hoặc file khóa bị process lạ đọc/xuất). | Key là public test vector hoặc khóa lab dùng một lần. |
| KN009 | [T1555.006](https://attack.mitre.org/techniques/T1555/006) Cloud Secrets Management Stores | credential-access | Kẻ tấn công lấy secret/khóa từ secret store hoặc KMS trên cloud (đọc trái phép, đọc hàng loạt), hoặc KMS trả khóa thô cho client. | Job triển khai/backup/rotation đã biết (principal automation), hoặc export khóa có chủ đích qua kênh được bảo vệ. |
| KN010 | [T1040](https://attack.mitre.org/techniques/T1040) Network Sniffing | credential-access, discovery | Kẻ tấn công có vị trí trên đường truyền thu được credential/khóa đi dạng rõ hoặc mã hóa yếu. | Credential là tài khoản test trong segment cô lập, đã được rotate; xác nhận bằng inventory tài khoản. |
| KN010 | [T1557](https://attack.mitre.org/techniques/T1557) Adversary-in-the-Middle | credential-access, collection | Cấu hình TLS/SSH cho phép AitM hạ cấp, giả mạo hoặc phá kênh. | Endpoint chỉ phục vụ client legacy nội bộ có compensating control (mTLS, segment riêng). |
| KN011 | [T1557](https://attack.mitre.org/techniques/T1557) Adversary-in-the-Middle | credential-access, collection | Cấu hình TLS/SSH cho phép AitM hạ cấp, giả mạo hoặc phá kênh. | Endpoint chỉ phục vụ client legacy nội bộ có compensating control (mTLS, segment riêng). |
| KN011 | [T1689](https://attack.mitre.org/techniques/T1689) Downgrade Attack | defense-impairment | Server chọn phiên bản thấp hơn khả năng của client (downgrade). | Server thực sự chỉ hỗ trợ bản cũ (không có middlebox can thiệp) — kiểm tra cấu hình server. |
| KN012 | [T1600.001](https://attack.mitre.org/techniques/T1600/001) Reduce Key Space | defense-impairment | Không gian khóa bị thu nhỏ (DH/RSA nhỏ) giúp phá mã offline. | Thiết bị legacy đã có kế hoạch thay thế được phê duyệt. |
| KN012 | [T1557](https://attack.mitre.org/techniques/T1557) Adversary-in-the-Middle | credential-access, collection | Cấu hình TLS/SSH cho phép AitM hạ cấp, giả mạo hoặc phá kênh. | Endpoint chỉ phục vụ client legacy nội bộ có compensating control (mTLS, segment riêng). |
| KN015 | [T1557](https://attack.mitre.org/techniques/T1557) Adversary-in-the-Middle | credential-access, collection | Cấu hình TLS/SSH cho phép AitM hạ cấp, giả mạo hoặc phá kênh. | Endpoint chỉ phục vụ client legacy nội bộ có compensating control (mTLS, segment riêng). |
| KN015 | [T1600.001](https://attack.mitre.org/techniques/T1600/001) Reduce Key Space | defense-impairment | Không gian khóa bị thu nhỏ (DH/RSA nhỏ) giúp phá mã offline. | Thiết bị legacy đã có kế hoạch thay thế được phê duyệt. |
| KN016 | [T1557](https://attack.mitre.org/techniques/T1557) Adversary-in-the-Middle | credential-access, collection | Cấu hình TLS/SSH cho phép AitM hạ cấp, giả mạo hoặc phá kênh. | Endpoint chỉ phục vụ client legacy nội bộ có compensating control (mTLS, segment riêng). |
| KN017 | [T1550.001](https://attack.mitre.org/techniques/T1550/001) Application Access Token | lateral-movement | Token truy cập có thể bị giả mạo (alg=none) hoặc đánh cắp để tái sử dụng. | Server từ chối token alg=none (kiểm tra bằng negative test có kiểm soát). |
| KN018 | [T1040](https://attack.mitre.org/techniques/T1040) Network Sniffing | credential-access, discovery | Kẻ tấn công có vị trí trên đường truyền thu được credential/khóa đi dạng rõ hoặc mã hóa yếu. | Credential là tài khoản test trong segment cô lập, đã được rotate; xác nhận bằng inventory tài khoản. |
| KN018 | [T1078](https://attack.mitre.org/techniques/T1078) Valid Accounts | stealth, persistence, privilege-escalation, initial-access | Credential lộ trên đường truyền có thể được dùng để đăng nhập hợp lệ. | Tài khoản đã bị vô hiệu hóa hoặc chỉ có quyền tối thiểu trong lab. |
| KN021 | [T1555.006](https://attack.mitre.org/techniques/T1555/006) Cloud Secrets Management Stores | credential-access | Kẻ tấn công lấy secret/khóa từ secret store hoặc KMS trên cloud (đọc trái phép, đọc hàng loạt), hoặc KMS trả khóa thô cho client. | Job triển khai/backup/rotation đã biết (principal automation), hoặc export khóa có chủ đích qua kênh được bảo vệ. |
| KN021 | [T1078.004](https://attack.mitre.org/techniques/T1078/004) Cloud Accounts | stealth, persistence, privilege-escalation, initial-access | Tài khoản cloud hợp lệ bị chiếm dụng được dùng để đọc secret/khóa. | Nhân sự mới/on-call được cấp quyền có ticket; region mới đã được phê duyệt cho DR. |
| KN022 | [T1555.006](https://attack.mitre.org/techniques/T1555/006) Cloud Secrets Management Stores | credential-access | Kẻ tấn công lấy secret/khóa từ secret store hoặc KMS trên cloud (đọc trái phép, đọc hàng loạt), hoặc KMS trả khóa thô cho client. | Job triển khai/backup/rotation đã biết (principal automation), hoặc export khóa có chủ đích qua kênh được bảo vệ. |
| KN023 | [T1555.006](https://attack.mitre.org/techniques/T1555/006) Cloud Secrets Management Stores | credential-access | Kẻ tấn công lấy secret/khóa từ secret store hoặc KMS trên cloud (đọc trái phép, đọc hàng loạt), hoặc KMS trả khóa thô cho client. | Job triển khai/backup/rotation đã biết (principal automation), hoặc export khóa có chủ đích qua kênh được bảo vệ. |
| KN023 | [T1078.004](https://attack.mitre.org/techniques/T1078/004) Cloud Accounts | stealth, persistence, privilege-escalation, initial-access | Tài khoản cloud hợp lệ bị chiếm dụng được dùng để đọc secret/khóa. | Nhân sự mới/on-call được cấp quyền có ticket; region mới đã được phê duyệt cho DR. |
| KN024 | [T1485](https://attack.mitre.org/techniques/T1485) Data Destruction | impact | Kẻ tấn công vô hiệu hóa hoặc xóa khóa KMS/secret để phá hủy khả năng giải mã dữ liệu (ransom/sabotage). | Quy trình rotation/decommission có change ticket, thực hiện bởi role automation. |
| KN025 | [T1552.004](https://attack.mitre.org/techniques/T1552/004) Private Keys | credential-access | Private key/khóa đối xứng rời khỏi ranh giới bảo vệ (trong traffic, hoặc file khóa bị process lạ đọc/xuất). | Key là public test vector hoặc khóa lab dùng một lần. |

Ánh xạ reason → CVE và rule → kỹ thuật là đánh giá phân tích của dự án; CVE chỉ là ứng viên trừ khi phiên bản sản phẩm quan sát được nằm trong dải phiên bản import từ bản ghi gốc. Enrichment không đổi status/severity/confidence.
