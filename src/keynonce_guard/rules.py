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


RULES: dict[str, RuleDefinition] = {
    "KN001": RuleDefinition(
        "KN001",
        "hardcoded_key",
        "Khóa mật mã được hard-code",
        "CWE-321",
        Severity.HIGH,
        Confidence.HIGH,
        FindingStatus.STATIC_SUSPICION,
        "Sinh khóa bằng API mật mã phù hợp hoặc lấy từ secret/KMS có kiểm soát.",
    ),
    "KN002": RuleDefinition(
        "KN002",
        "weak_rng",
        "Nguồn ngẫu nhiên không phù hợp",
        "CWE-338",
        Severity.HIGH,
        Confidence.HIGH,
        FindingStatus.STATIC_SUSPICION,
        "Dùng secrets, os.urandom hoặc API generate_key của thư viện mật mã.",
    ),
    "KN003": RuleDefinition(
        "KN003",
        "fixed_nonce",
        "Nonce hoặc IV cố định",
        "CWE-323",
        Severity.CRITICAL,
        Confidence.HIGH,
        FindingStatus.STATIC_SUSPICION,
        "Tạo nonce duy nhất cho mỗi lần mã hóa dưới cùng khóa.",
    ),
    "KN004": RuleDefinition(
        "KN004",
        "nonce_reuse",
        "Tái sử dụng cặp key và nonce",
        "CWE-323",
        Severity.CRITICAL,
        Confidence.HIGH,
        FindingStatus.DYNAMIC_CONFIRMED,
        "Duy trì trạng thái nonce theo khóa và kiểm tra restart/concurrency.",
    ),
    "KN005": RuleDefinition(
        "KN005",
        "aead_tag_bypass",
        "Bỏ qua xác minh AEAD tag",
        "CWE-325",
        Severity.CRITICAL,
        Confidence.HIGH,
        FindingStatus.STATIC_SUSPICION,
        "Dùng decrypt_and_verify hoặc kết thúc xử lý khi InvalidTag/ValueError xảy ra.",
    ),
    "KN006": RuleDefinition(
        "KN006",
        "unsafe_lifecycle",
        "Vòng đời hoặc mục đích khóa chưa rõ",
        "CWE-324",
        Severity.MEDIUM,
        Confidence.LOW,
        FindingStatus.NEEDS_REVIEW,
        "Khai báo owner, purpose, activation, expiration, rotation và revocation cho khóa.",
    ),
    "KN007": RuleDefinition(
        "KN007",
        "signature_nonce",
        "Ephemeral signature nonce không an toàn",
        "CWE-338",
        Severity.CRITICAL,
        Confidence.MEDIUM,
        FindingStatus.NEEDS_REVIEW,
        "Không truyền k cố định hoặc weak randfunc; ưu tiên API chữ ký được thư viện quản lý nonce.",
    ),
    "KN008": RuleDefinition(
        "KN008",
        "nonce_policy",
        "Nonce lệch algorithm profile",
        "CWE-323",
        Severity.MEDIUM,
        Confidence.MEDIUM,
        FindingStatus.STATIC_SUSPICION,
        "Tuân thủ độ dài và construction nonce của algorithm profile được chọn.",
    ),
    "KN009": RuleDefinition(
        "KN009",
        "key_material_in_transit",
        "Khóa mật mã bị truyền/lưu ở dạng rõ trên mạng",
        "CWE-319",
        Severity.CRITICAL,
        Confidence.HIGH,
        FindingStatus.DYNAMIC_CONFIRMED,
        "Chỉ truyền khóa đã wrap (KMS envelope/AES-KW) qua kênh TLS xác thực; không trả raw key.",
    ),
    "KN010": RuleDefinition(
        "KN010",
        "weak_tls_configuration",
        "Phiên TLS dùng protocol/cipher suite yếu hoặc không có forward secrecy",
        "CWE-327",
        Severity.HIGH,
        Confidence.HIGH,
        FindingStatus.DYNAMIC_CONFIRMED,
        "Chỉ bật TLS 1.2+/1.3 với AEAD và ECDHE; tắt RC4/3DES/NULL/EXPORT và RSA key transport.",
    ),
    "KN011": RuleDefinition(
        "KN011",
        "protocol_downgrade",
        "Server chấp nhận hạ cấp phiên bản TLS",
        "CWE-757",
        Severity.HIGH,
        Confidence.HIGH,
        FindingStatus.DYNAMIC_CONFIRMED,
        "Đặt minimum version TLS 1.2 ở server và hỗ trợ TLS_FALLBACK_SCSV/downgrade sentinel.",
    ),
    "KN012": RuleDefinition(
        "KN012",
        "weak_key_exchange",
        "Trao đổi khóa yếu: tham số nhỏ hoặc khóa ephemeral bị tái sử dụng",
        "CWE-326",
        Severity.HIGH,
        Confidence.HIGH,
        FindingStatus.DYNAMIC_CONFIRMED,
        "Sinh khóa ephemeral mới cho mỗi phiên; dùng X25519/P-256 hoặc FFDHE >= 2048 bit.",
    ),
    "KN013": RuleDefinition(
        "KN013",
        "deterministic_encryption",
        "Ciphertext có mẫu lặp (ECB/mã hóa xác định)",
        "CWE-327",
        Severity.HIGH,
        Confidence.MEDIUM,
        FindingStatus.STATIC_SUSPICION,
        "Dùng AEAD (AES-GCM/ChaCha20-Poly1305) với nonce duy nhất thay cho ECB/mã hóa xác định.",
    ),
    "KN014": RuleDefinition(
        "KN014",
        "decryption_oracle",
        "Endpoint giải mã trả lỗi phân biệt được (padding/MAC oracle)",
        "CWE-209",
        Severity.HIGH,
        Confidence.MEDIUM,
        FindingStatus.NEEDS_REVIEW,
        "Dùng AEAD; trả một lỗi chung, thời gian hằng cho mọi lỗi giải mã.",
    ),
    "KN015": RuleDefinition(
        "KN015",
        "weak_certificate",
        "Chứng chỉ server yếu, hết hạn hoặc chữ ký băm yếu",
        "CWE-295",
        Severity.MEDIUM,
        Confidence.HIGH,
        FindingStatus.DYNAMIC_CONFIRMED,
        "Dùng RSA >= 2048/ECDSA P-256, chữ ký SHA-256+, theo dõi hạn và rotate chứng chỉ.",
    ),
    "KN016": RuleDefinition(
        "KN016",
        "weak_ssh_configuration",
        "SSH thương lượng hoặc cho phép thuật toán yếu / phiên bản cũ",
        "CWE-327",
        Severity.MEDIUM,
        Confidence.HIGH,
        FindingStatus.DYNAMIC_CONFIRMED,
        "Chỉ bật curve25519/ECDH, hostkey ed25519/rsa-sha2, AEAD hoặc CTR+ETM; bật strict KEX.",
    ),
    "KN017": RuleDefinition(
        "KN017",
        "unsigned_token",
        "Token JWT không ký (alg none) hoặc dùng thuật toán yếu",
        "CWE-347",
        Severity.HIGH,
        Confidence.HIGH,
        FindingStatus.DYNAMIC_CONFIRMED,
        "Từ chối alg=none, cố định danh sách thuật toán ở phía verify, dùng RS256/ES256/EdDSA.",
    ),
    "KN018": RuleDefinition(
        "KN018",
        "cleartext_credential",
        "Thông tin xác thực đi qua kênh không mã hóa",
        "CWE-319",
        Severity.HIGH,
        Confidence.HIGH,
        FindingStatus.DYNAMIC_CONFIRMED,
        "Bắt buộc TLS (STARTTLS/implicit TLS) trước khi xác thực; rotate credential đã lộ.",
    ),
    "KN019": RuleDefinition(
        "KN019",
        "vulnerable_crypto_dependency",
        "Thư viện mật mã/xác thực có lỗ hổng đã công bố áp dụng cho đúng version đang dùng",
        "CWE-1395",
        Severity.HIGH,
        Confidence.HIGH,
        FindingStatus.STATIC_SUSPICION,
        "Nâng cấp lên version đã vá (xem recommended_version); ưu tiên CVE nằm trong CISA KEV.",
    ),
    "KN020": RuleDefinition(
        "KN020",
        "vulnerable_dependency",
        "Thành phần phụ thuộc có lỗ hổng đã công bố áp dụng cho đúng version đang dùng",
        "CWE-1395",
        Severity.MEDIUM,
        Confidence.HIGH,
        FindingStatus.STATIC_SUSPICION,
        "Nâng cấp lên version đã vá; ưu tiên CVE trong CISA KEV hoặc thành phần lộ ra mạng.",
    ),
    "KN021": RuleDefinition(
        "KN021",
        "secret_access_outside_baseline",
        "Secret/khóa KMS được dùng bởi principal hoặc từ region nằm ngoài baseline",
        None,
        Severity.MEDIUM,
        Confidence.MEDIUM,
        FindingStatus.NEEDS_REVIEW,
        "Xác minh principal/region với chủ hệ thống; nếu không hợp lệ thì thu hồi credential, "
        "xoay vòng secret và siết policy truy cập.",
    ),
    "KN022": RuleDefinition(
        "KN022",
        "secret_retrieval_burst",
        "Một principal đọc nhiều secret/khóa khác nhau trong thời gian ngắn",
        None,
        Severity.HIGH,
        Confidence.MEDIUM,
        FindingStatus.NEEDS_REVIEW,
        "Đối chiếu với job triển khai/backup đã biết; nếu không giải thích được thì xoay vòng các "
        "secret liên quan và điều tra credential của principal.",
    ),
    "KN023": RuleDefinition(
        "KN023",
        "secret_access_denied_then_success",
        "Nhiều lần bị từ chối truy cập secret/khóa rồi thành công",
        None,
        Severity.HIGH,
        Confidence.MEDIUM,
        FindingStatus.NEEDS_REVIEW,
        "Kiểm tra thay đổi policy/role ngay trước lần thành công; xoay vòng secret đã bị đọc nếu "
        "không có thay đổi được phê duyệt.",
    ),
    "KN024": RuleDefinition(
        "KN024",
        "key_destruction_by_unexpected_principal",
        "Khóa/secret bị disable, lên lịch xóa hoặc purge bởi principal không phải automation",
        None,
        Severity.HIGH,
        Confidence.MEDIUM,
        FindingStatus.NEEDS_REVIEW,
        "Hủy lịch xóa (CancelKeyDeletion/khôi phục soft-delete) trong thời gian chờ; bật "
        "purge protection và giới hạn quyền hủy khóa cho role break-glass có phê duyệt.",
    ),
    "KN025": RuleDefinition(
        "KN025",
        "private_key_file_access_by_unexpected_process",
        "File private key bị đọc/ghi bởi process ngoài danh sách dịch vụ được phép",
        None,
        Severity.HIGH,
        Confidence.MEDIUM,
        FindingStatus.NEEDS_REVIEW,
        "Xác minh process và người chạy; nếu không hợp lệ thì coi khóa đã lộ: thu hồi chứng chỉ, "
        "tạo khóa mới, chuyển khóa vào HSM/KMS và giới hạn quyền đọc file.",
    ),
    "KN026": RuleDefinition(
        "KN026",
        "nonce_state_reset_or_cloned",
        "Nonce lặp lại dưới cùng khóa sau khởi động lại, giữa các worker/fork hoặc thiết bị",
        "CWE-323",
        Severity.CRITICAL,
        Confidence.HIGH,
        FindingStatus.DYNAMIC_CONFIRMED,
        "Lưu bền trạng thái counter (ghi trước khi dùng) hoặc dùng nonce ngẫu nhiên 96 bit từ CSPRNG; "
        "reseed DRBG sau fork, cấp khóa hoặc không gian nonce riêng cho từng worker/thiết bị. "
        "Xoay vòng khóa đã dùng với nonce trùng.",
    ),
    "KN027": RuleDefinition(
        "KN027",
        "generated_material_repeated",
        "Khóa/token/salt sinh ra bị lặp giữa các lần boot hoặc thiết bị (entropy khi khởi động thấp)",
        "CWE-331",
        Severity.HIGH,
        Confidence.HIGH,
        FindingStatus.DYNAMIC_CONFIRMED,
        "Chờ entropy pool sẵn sàng (getrandom/SP 800-90B health test) trước khi sinh khóa; không seed "
        "bằng thời gian hay pool cố định; thu hồi các khóa/token đã trùng.",
    ),
    "KN028": RuleDefinition(
        "KN028",
        "random_output_too_short",
        "Giá trị ngẫu nhiên ngắn hơn mức tối thiểu của profile (nonce/token/salt/khóa bị cắt)",
        "CWE-331",
        Severity.HIGH,
        Confidence.HIGH,
        FindingStatus.DYNAMIC_CONFIRMED,
        "Dùng đủ độ dài theo profile (token/salt ≥128 bit, GCM nonce 96 bit, khóa đúng độ dài thuật "
        "toán); không cắt đầu ra CSPRNG.",
    ),
    "KN029": RuleDefinition(
        "KN029",
        "key_used_outside_cryptoperiod",
        "Khóa vẫn được dùng để mã hóa/ký sau khi hết hạn hoặc bị thu hồi",
        "CWE-324",
        Severity.HIGH,
        Confidence.HIGH,
        FindingStatus.DYNAMIC_CONFIRMED,
        "Chặn mã hóa/ký với khóa hết hạn hoặc bị thu hồi (SP 800-57 Phần 1 §5.3); chỉ cho phép giải mã "
        "dữ liệu cũ trong thời gian recipient-usage, rồi hủy khóa.",
    ),
    "KN030": RuleDefinition(
        "KN030",
        "weak_generator_provenance",
        "Khóa/nonce/token được sinh bởi bộ sinh không mật mã hoặc seed bằng thời gian",
        "CWE-338",
        Severity.HIGH,
        Confidence.MEDIUM,
        FindingStatus.NEEDS_REVIEW,
        "Dùng CSPRNG của hệ điều hành hoặc DRBG được phê duyệt (SP 800-90A/C); không dùng "
        "random/Math.random/rand() cho giá trị bảo mật.",
    ),
}


def public_rule_catalog() -> list[dict[str, str | None]]:
    return [
        {
            "rule_id": r.rule_id,
            "category": r.category,
            "title": r.title_vi,
            "cwe_id": r.cwe_id,
            "severity": r.severity.value,
            "default_status": r.default_status.value,
        }
        for r in RULES.values()
    ]
