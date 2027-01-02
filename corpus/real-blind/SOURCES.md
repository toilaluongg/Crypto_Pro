# Nguồn dữ liệu thật — vòng đo mù (blackbox)

Các chứng chỉ **thật, do bên thứ ba (pyca/cryptography) công bố**, kéo từ raw.githubusercontent.com.
Dùng nguyên trạng, không chế theo detector. Nhãn gán *sau* khi chạy. Kéo ngày 2026-12-27.

| Tệp | Nguồn (repo nhánh đường dẫn) | sha256 |
|---|---|---|
| `pyca_GoodCACert.crt` | pyca/cryptography main vectors/cryptography_vectors/x509/PKITS_data/certs/GoodCACert.crt | `86d218374763fce7…` |
| `pyca_cryptography.io.pem` | pyca/cryptography main vectors/cryptography_vectors/x509/cryptography.io.pem | `898beccad5ad5928…` |
| `pyca_e-trust.ru.der` | pyca/cryptography main vectors/cryptography_vectors/x509/e-trust.ru.der | `4e450e4971f2d77d…` |
| `pyca_letsencryptx3.pem` | pyca/cryptography main vectors/cryptography_vectors/x509/letsencryptx3.pem | `e446c5e9dbef9d09…` |
| `pyca_rapidssl_sha256_ca_g3.pem` | pyca/cryptography main vectors/cryptography_vectors/x509/rapidssl_sha256_ca_g3.pem | `ba7f5742bb1b41cb…` |
| `pyca_verisign_md2_root.pem` | pyca/cryptography main vectors/cryptography_vectors/x509/verisign_md2_root.pem | `29b3dd325570432e…` |

Ngoài ra vòng mù còn quét: 121 CA root của trust store hệ thống (`/etc/ssl/certs`, phụ thuộc môi
trường nên không commit — 0 phát hiện), 41 PCAP Wireshark thật trong `corpus/pcap/public`, và 39
chữ ký ECDSA thật rút từ các cert ECDSA đã thu.

## Tập chữ ký ECDSA thật (lặp nonce)

`celic/ecdsa-repeat-nonce` — tệp `signatures` công khai (1000 chữ ký (z,s,r), có đúng 1 r lặp), kéo từ
`raw.githubusercontent.com/celic/ecdsa-repeat-nonce/master/signatures`, sha256
`fb2a0ba0cf2a57fa644b159eaabc14671f6f452162b8ca2bdc33ea6baa642da5`. Không commit cả tệp (của bên thứ
ba); `tests/test_real_signatures.py` nhúng đúng cặp r lặp thật + vài chữ ký duy nhất để tái lập. Dùng
để **phát hiện** (KN007), không khôi phục khóa.
