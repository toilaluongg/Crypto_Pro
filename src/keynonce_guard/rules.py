"""The 13 rules of the tool. A rule is one cryptographic weakness; its signs are the ways it shows.

Every sign names the kinds of input that can show it. That is what lets a report say "not seen"
apart from "cannot be checked with what was handed in".
"""

from __future__ import annotations

from dataclasses import dataclass

from .models import Confidence, FindingStatus, Severity


@dataclass(frozen=True)
class RuleDefinition:
    rule_id: str
    category: str
    title_vi: str
    cwe_id: str | None
    severity: Severity
    confidence: Confidence
    default_status: FindingStatus
    recommendation: str
    inputs: tuple[str, ...]

    @property
    def group(self) -> str:
        return self.rule_id.split(".")[0]


@dataclass(frozen=True)
class Group:
    group_id: str
    title_vi: str
    meaning_vi: str


INPUTS: dict[str, str] = {
    'capture': 'PCAP của phiên thật, kèm TLS key log nếu có',
    'telemetry': 'Bản ghi sự kiện khóa/nonce (chỉ dấu vân tay, không có giá trị bí mật)',
    'log': 'Log truy cập khóa: CloudTrail, Key Vault, GCP, auditd, Sysmon',
    'certificates': 'Chứng chỉ, CSR, CRL, khóa công khai',
    'keys': 'Kho khóa xuất từ KMS',
    'config': 'Tệp cấu hình TLS/SSH',
    'inventory': 'SBOM hoặc lockfile',
}

GROUPS: dict[str, Group] = {
    'K01': Group('K01', 'Nonce hoặc IV bị lặp, cố định hay đoán được',
                'Cùng khóa mà nonce lặp thì lộ quan hệ giữa các bản rõ, GCM còn bị giả mạo.'),
    'K02': Group('K02', 'Nonce chữ ký làm lộ khóa ký',
                'ECDSA/DSA lặp hoặc lệch nonce k cho phép giải ra khóa riêng.'),
    'K03': Group('K03', 'Nguồn ngẫu nhiên yếu',
                'Giá trị bí mật lặp lại, quá ngắn hoặc sinh từ bộ sinh không dành cho mật mã.'),
    'K04': Group('K04', 'Khóa công khai phân tích được',
                'RSA hoặc tham số DH yếu về số học, kiểm được bằng phép tính.'),
    'K05': Group('K05', 'Khóa hoặc bí mật bị lộ',
                'Khóa nằm cố định hoặc đi trên đường truyền không được bảo vệ.'),
    'K06': Group('K06', 'Khóa dùng sai vòng đời hoặc dùng chung',
                'Quá hạn, đã thu hồi mà còn dùng, hoặc một khóa cho nhiều thiết bị.'),
    'K07': Group('K07', 'Giao thức hoặc bộ mã yếu, bị hạ cấp',
                'TLS, SSH, VPN dùng hoặc còn cho phép thuật toán đã lỗi thời.'),
    'K08': Group('K08', 'Trao đổi khóa yếu',
                'Tham số Diffie–Hellman hoặc đường cong không đủ mạnh.'),
    'K09': Group('K09', 'Chứng chỉ sai',
                'Hết hạn, sai tên, khóa yếu, chuỗi tin cậy hỏng.'),
    'K10': Group('K10', 'Bản mã làm lộ thông tin',
                'Mã hóa tất định hoặc máy chủ trả lời khác nhau cho phép dò bản rõ.'),
    'K11': Group('K11', 'Token không được ký',
                'JWT alg=none được chấp nhận.'),
    'K12': Group('K12', 'Truy cập khóa hoặc secret bất thường',
                'Hành vi lấy, đọc hàng loạt hay hủy khóa khác thường. Là giả thuyết để điều tra.'),
    'K13': Group('K13', 'Thư viện mật mã có CVE',
                'Đúng tên và đúng phiên bản nằm trong dải bị ảnh hưởng.'),
}

RULES: dict[str, RuleDefinition] = {
    'K01.1': RuleDefinition(
        'K01.1', 'fixed_nonce', 'Nonce hoặc IV cố định',
        'CWE-323', Severity.CRITICAL, Confidence.HIGH,
        FindingStatus.STATIC_SUSPICION,
        'Tạo nonce duy nhất cho mỗi lần mã hóa dưới cùng khóa.',
        ('capture',),
    ),
    'K01.2': RuleDefinition(
        'K01.2', 'nonce_reuse', 'Tái sử dụng cặp key và nonce',
        'CWE-323', Severity.CRITICAL, Confidence.HIGH,
        FindingStatus.DYNAMIC_CONFIRMED,
        'Duy trì trạng thái nonce theo khóa và kiểm tra restart/concurrency.',
        ('capture', 'telemetry'),
    ),
    'K01.3': RuleDefinition(
        'K01.3', 'nonce_policy', 'Nonce lệch algorithm profile',
        'CWE-323', Severity.MEDIUM, Confidence.MEDIUM,
        FindingStatus.STATIC_SUSPICION,
        'Tuân thủ độ dài và construction nonce của algorithm profile được chọn.',
        ('capture',),
    ),
    'K01.4': RuleDefinition(
        'K01.4', 'nonce_state_reset_or_cloned', 'Nonce lặp lại dưới cùng khóa sau khởi động lại, giữa các worker/fork hoặc thiết bị',
        'CWE-323', Severity.CRITICAL, Confidence.HIGH,
        FindingStatus.DYNAMIC_CONFIRMED,
        'Lưu bền trạng thái counter (ghi trước khi dùng) hoặc dùng nonce ngẫu nhiên 96 bit từ CSPRNG; reseed DRBG sau fork, cấp khóa hoặc không gian nonce riêng cho từng worker/thiết bị. Xoay vòng khóa đã dùng với nonce trùng.',
        ('telemetry',),
    ),
    'K02.1': RuleDefinition(
        'K02.1', 'signature_nonce', 'Ephemeral signature nonce không an toàn',
        'CWE-338', Severity.CRITICAL, Confidence.MEDIUM,
        FindingStatus.NEEDS_REVIEW,
        'Không truyền k cố định hoặc weak randfunc; ưu tiên API chữ ký được thư viện quản lý nonce.',
        ('telemetry',),
    ),
    'K03.1': RuleDefinition(
        'K03.1', 'weak_rng', 'Nguồn ngẫu nhiên không phù hợp',
        'CWE-338', Severity.HIGH, Confidence.HIGH,
        FindingStatus.STATIC_SUSPICION,
        'Dùng secrets, os.urandom hoặc API generate_key của thư viện mật mã.',
        ('capture',),
    ),
    'K03.2': RuleDefinition(
        'K03.2', 'generated_material_repeated', 'Khóa/token/salt sinh ra bị lặp giữa các lần boot hoặc thiết bị (entropy khi khởi động thấp)',
        'CWE-331', Severity.HIGH, Confidence.HIGH,
        FindingStatus.DYNAMIC_CONFIRMED,
        'Chờ entropy pool sẵn sàng (getrandom/SP 800-90B health test) trước khi sinh khóa; không seed bằng thời gian hay pool cố định; thu hồi các khóa/token đã trùng.',
        ('telemetry',),
    ),
    'K03.3': RuleDefinition(
        'K03.3', 'random_output_too_short', 'Giá trị ngẫu nhiên ngắn hơn mức tối thiểu của profile (nonce/token/salt/khóa bị cắt)',
        'CWE-331', Severity.HIGH, Confidence.HIGH,
        FindingStatus.DYNAMIC_CONFIRMED,
        'Dùng đủ độ dài theo profile (token/salt ≥128 bit, GCM nonce 96 bit, khóa đúng độ dài thuật toán); không cắt đầu ra CSPRNG.',
        ('telemetry',),
    ),
    'K03.4': RuleDefinition(
        'K03.4', 'weak_generator_provenance', 'Khóa/nonce/token được sinh bởi bộ sinh không mật mã hoặc seed bằng thời gian',
        'CWE-338', Severity.HIGH, Confidence.MEDIUM,
        FindingStatus.NEEDS_REVIEW,
        'Dùng CSPRNG của hệ điều hành hoặc DRBG được phê duyệt (SP 800-90A/C); không dùng random/Math.random/rand() cho giá trị bảo mật.',
        ('telemetry',),
    ),
    'K04.1': RuleDefinition(
        'K04.1', 'factorable_rsa_key', 'Khóa RSA phân tích được thành thừa số hoặc số mũ công khai quá nhỏ',
        'CWE-326', Severity.CRITICAL, Confidence.HIGH,
        FindingStatus.STATIC_SUSPICION,
        'Thu hồi khóa và chứng chỉ, sinh khóa mới bằng thư viện chuẩn với bộ sinh ngẫu nhiên an toàn và số mũ 65537.',
        ('certificates',),
    ),
    'K05.1': RuleDefinition(
        'K05.1', 'hardcoded_key', 'Khóa nằm cố định trong thiết bị hoặc lưu không mã hóa',
        'CWE-321', Severity.HIGH, Confidence.HIGH,
        FindingStatus.STATIC_SUSPICION,
        'Sinh khóa bằng API mật mã phù hợp hoặc lấy từ secret/KMS có kiểm soát.',
        ('telemetry', 'certificates'),
    ),
    'K05.2': RuleDefinition(
        'K05.2', 'key_material_in_transit', 'Khóa mật mã bị truyền/lưu ở dạng rõ trên mạng',
        'CWE-319', Severity.CRITICAL, Confidence.HIGH,
        FindingStatus.DYNAMIC_CONFIRMED,
        'Chỉ truyền khóa đã wrap (KMS envelope/AES-KW) qua kênh TLS xác thực; không trả raw key.',
        ('capture',),
    ),
    'K06.1': RuleDefinition(
        'K06.1', 'unsafe_lifecycle', 'Vòng đời hoặc mục đích khóa chưa rõ',
        'CWE-324', Severity.MEDIUM, Confidence.LOW,
        FindingStatus.NEEDS_REVIEW,
        'Khai báo owner, purpose, activation, expiration, rotation và revocation cho khóa.',
        ('keys', 'capture'),
    ),
    'K06.2': RuleDefinition(
        'K06.2', 'key_used_outside_cryptoperiod', 'Khóa vẫn được dùng để mã hóa/ký sau khi hết hạn hoặc bị thu hồi',
        'CWE-324', Severity.HIGH, Confidence.HIGH,
        FindingStatus.DYNAMIC_CONFIRMED,
        'Chặn mã hóa/ký với khóa hết hạn hoặc bị thu hồi (SP 800-57 Phần 1 §5.3); chỉ cho phép giải mã dữ liệu cũ trong thời gian recipient-usage, rồi hủy khóa.',
        ('telemetry',),
    ),
    'K06.3': RuleDefinition(
        'K06.3', 'shared_symmetric_authenticator', 'Một khóa MAC/bí mật đối xứng dùng chung cho nhiều thiết bị (không xác thực được nguồn gốc)',
        'CWE-321', Severity.HIGH, Confidence.HIGH,
        FindingStatus.DYNAMIC_CONFIRMED,
        'MAC chỉ chứng minh người gửi biết khóa, không chứng minh là ai. Khi N thiết bị chung một khóa thì bất kỳ thiết bị nào (hoặc kẻ đọc được khóa trên một thiết bị) cũng giả được mọi thiết bị khác. Dùng chữ ký bất đối xứng (Ed25519/ECDSA) với khóa riêng cho từng thiết bị, hoặc khóa MAC riêng từng cặp.',
        ('telemetry',),
    ),
    'K07.1': RuleDefinition(
        'K07.1', 'weak_tls_configuration', 'Phiên TLS dùng protocol/cipher suite yếu hoặc không có forward secrecy',
        'CWE-327', Severity.HIGH, Confidence.HIGH,
        FindingStatus.DYNAMIC_CONFIRMED,
        'Chỉ bật TLS 1.2+/1.3 với AEAD và ECDHE; tắt RC4/3DES/NULL/EXPORT và RSA key transport.',
        ('capture', 'config'),
    ),
    'K07.2': RuleDefinition(
        'K07.2', 'weak_ssh_configuration', 'SSH thương lượng hoặc cho phép thuật toán yếu / phiên bản cũ',
        'CWE-327', Severity.MEDIUM, Confidence.HIGH,
        FindingStatus.DYNAMIC_CONFIRMED,
        'Chỉ bật curve25519/ECDH, hostkey ed25519/rsa-sha2, AEAD hoặc CTR+ETM; bật strict KEX.',
        ('capture', 'config'),
    ),
    'K07.3': RuleDefinition(
        'K07.3', 'weak_ipsec_or_kerberos', 'VPN IPsec (IKE) hoặc Kerberos dùng thuật toán yếu',
        'CWE-327', Severity.HIGH, Confidence.HIGH,
        FindingStatus.DYNAMIC_CONFIRMED,
        'IPsec: dùng IKEv2 với AES-GCM, SHA-256 trở lên và nhóm DH 14, 19, 20 hoặc 31; tắt aggressive mode. Kerberos: chỉ cho phép AES (etype 17-20), đổi mật khẩu tài khoản dịch vụ để sinh khóa AES.',
        ('capture',),
    ),
    'K07.4': RuleDefinition(
        'K07.4', 'broken_auth_or_link_protocol', 'Giao thức xác thực hoặc mã hóa đường truyền đã lỗi thời',
        'CWE-327', Severity.HIGH, Confidence.HIGH,
        FindingStatus.DYNAMIC_CONFIRMED,
        'Thay bằng giao thức còn an toàn: Kerberos AES thay NTLM; WPA2/WPA3 với AES thay WEP và TKIP; RDP qua TLS/NLA; VNC và R-command qua SSH; RADIUS qua TLS hoặc bắt buộc Message-Authenticator; SCRAM-SHA-256 cho PostgreSQL; HMAC-SHA-256 cho giao thức định tuyến.',
        ('capture',),
    ),
    'K07.5': RuleDefinition(
        'K07.5', 'protocol_downgrade', 'Server chấp nhận hạ cấp phiên bản TLS',
        'CWE-757', Severity.HIGH, Confidence.HIGH,
        FindingStatus.DYNAMIC_CONFIRMED,
        'Đặt minimum version TLS 1.2 ở server và hỗ trợ TLS_FALLBACK_SCSV/downgrade sentinel.',
        ('capture',),
    ),
    'K08.1': RuleDefinition(
        'K08.1', 'weak_key_exchange', 'Trao đổi khóa yếu: tham số nhỏ hoặc khóa ephemeral bị tái sử dụng',
        'CWE-326', Severity.HIGH, Confidence.HIGH,
        FindingStatus.DYNAMIC_CONFIRMED,
        'Sinh khóa ephemeral mới cho mỗi phiên; dùng X25519/P-256 hoặc FFDHE >= 2048 bit.',
        ('capture',),
    ),
    'K09.1': RuleDefinition(
        'K09.1', 'weak_certificate', 'Chứng chỉ server yếu, hết hạn hoặc chữ ký băm yếu',
        'CWE-295', Severity.MEDIUM, Confidence.HIGH,
        FindingStatus.DYNAMIC_CONFIRMED,
        'Dùng RSA >= 2048/ECDSA P-256, chữ ký SHA-256+, theo dõi hạn và rotate chứng chỉ.',
        ('capture',),
    ),
    'K09.2': RuleDefinition(
        'K09.2', 'certificate_chain_problem', 'Chứng chỉ, CRL hoặc CSR sai: hết hạn, bị thu hồi, chữ ký không khớp, cấp sai quyền',
        'CWE-295', Severity.HIGH, Confidence.HIGH,
        FindingStatus.STATIC_SUSPICION,
        'Cấp lại chứng chỉ từ CA đúng, có SAN, EKU đúng mục đích, hạn ngắn; cập nhật CRL; CA chỉ ký CSR sau khi bỏ các phần mở rộng do người xin tự ghi.',
        ('certificates', 'config'),
    ),
    'K10.1': RuleDefinition(
        'K10.1', 'deterministic_encryption', 'Ciphertext có mẫu lặp (ECB/mã hóa xác định)',
        'CWE-327', Severity.HIGH, Confidence.MEDIUM,
        FindingStatus.STATIC_SUSPICION,
        'Dùng AEAD (AES-GCM/ChaCha20-Poly1305) với nonce duy nhất thay cho ECB/mã hóa xác định.',
        ('capture',),
    ),
    'K10.2': RuleDefinition(
        'K10.2', 'decryption_oracle', 'Endpoint giải mã trả lỗi phân biệt được (padding/MAC oracle)',
        'CWE-209', Severity.HIGH, Confidence.MEDIUM,
        FindingStatus.NEEDS_REVIEW,
        'Dùng AEAD; trả một lỗi chung, thời gian hằng cho mọi lỗi giải mã.',
        ('capture',),
    ),
    'K11.1': RuleDefinition(
        'K11.1', 'unsigned_token', 'Token JWT không ký (alg none) hoặc dùng thuật toán yếu',
        'CWE-347', Severity.HIGH, Confidence.HIGH,
        FindingStatus.DYNAMIC_CONFIRMED,
        'Từ chối alg=none, cố định danh sách thuật toán ở phía verify, dùng RS256/ES256/EdDSA.',
        ('capture',),
    ),
    'K12.1': RuleDefinition(
        'K12.1', 'secret_access_outside_baseline', 'Secret/khóa KMS được dùng bởi principal hoặc từ region nằm ngoài baseline',
        None, Severity.MEDIUM, Confidence.MEDIUM,
        FindingStatus.NEEDS_REVIEW,
        'Xác minh principal/region với chủ hệ thống; nếu không hợp lệ thì thu hồi credential, xoay vòng secret và siết policy truy cập.',
        ('log',),
    ),
    'K12.2': RuleDefinition(
        'K12.2', 'secret_retrieval_burst', 'Một principal đọc nhiều secret/khóa khác nhau trong thời gian ngắn',
        None, Severity.HIGH, Confidence.MEDIUM,
        FindingStatus.NEEDS_REVIEW,
        'Đối chiếu với job triển khai/backup đã biết; nếu không giải thích được thì xoay vòng các secret liên quan và điều tra credential của principal.',
        ('log',),
    ),
    'K12.3': RuleDefinition(
        'K12.3', 'secret_access_denied_then_success', 'Nhiều lần bị từ chối truy cập secret/khóa rồi thành công',
        None, Severity.HIGH, Confidence.MEDIUM,
        FindingStatus.NEEDS_REVIEW,
        'Kiểm tra thay đổi policy/role ngay trước lần thành công; xoay vòng secret đã bị đọc nếu không có thay đổi được phê duyệt.',
        ('log',),
    ),
    'K12.4': RuleDefinition(
        'K12.4', 'key_destruction_by_unexpected_principal', 'Khóa/secret bị disable, lên lịch xóa hoặc purge bởi principal không phải automation',
        None, Severity.HIGH, Confidence.MEDIUM,
        FindingStatus.NEEDS_REVIEW,
        'Hủy lịch xóa (CancelKeyDeletion/khôi phục soft-delete) trong thời gian chờ; bật purge protection và giới hạn quyền hủy khóa cho role break-glass có phê duyệt.',
        ('log',),
    ),
    'K12.5': RuleDefinition(
        'K12.5', 'private_key_file_access_by_unexpected_process', 'File private key bị đọc/ghi bởi process ngoài danh sách dịch vụ được phép',
        None, Severity.HIGH, Confidence.MEDIUM,
        FindingStatus.NEEDS_REVIEW,
        'Xác minh process và người chạy; nếu không hợp lệ thì coi khóa đã lộ: thu hồi chứng chỉ, tạo khóa mới, chuyển khóa vào HSM/KMS và giới hạn quyền đọc file.',
        ('log',),
    ),
    'K13.1': RuleDefinition(
        'K13.1', 'vulnerable_crypto_dependency', 'Thư viện mật mã/xác thực có lỗ hổng đã công bố áp dụng cho đúng version đang dùng',
        'CWE-1395', Severity.HIGH, Confidence.HIGH,
        FindingStatus.STATIC_SUSPICION,
        'Nâng cấp lên version đã vá (xem recommended_version); ưu tiên CVE nằm trong CISA KEV.',
        ('inventory',),
    ),
}


def public_rule_catalog() -> list[dict[str, object]]:
    return [
        {
            "group": g.group_id,
            "title": g.title_vi,
            "meaning": g.meaning_vi,
            "signs": [
                {"rule_id": r.rule_id, "title": r.title_vi, "cwe_id": r.cwe_id,
                 "severity": r.severity.value, "inputs": list(r.inputs)}
                for r in RULES.values() if r.group == g.group_id
            ],
        }
        for g in GROUPS.values()
    ]
