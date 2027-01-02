# CryptoFail

Dán **dữ liệu mật mã** vào: bản mã, nonce, chữ ký, khóa công khai, JWT hoặc chứng chỉ. Một mô hình ngôn ngữ nhỏ, do nhóm tự tinh chỉnh, đoán xem dữ liệu có lỗi gì. Sau đó chương trình **chạy tấn công thật để chứng minh**. Đoán sai thì phép tính không khớp, và kết luận bị loại.

```
$ cryptofail analyze examples/01-bitcoin-2012.json
Kết luận: Đã chứng minh
Lỗi: ECDSA lặp nonce k (tuần 8)
Chứng minh: chữ ký 1 và 2 cùng r; giải ra khóa d và [d]G = Q trên secp256k1
```

Đồ án môn Mật mã học và ứng dụng (NT2205).

## Cài và chạy

Cần Python 3.12 trở lên và khoảng 3 GB đĩa cho phần mô hình.

```bash
git clone -b claude/wizardly-maxwell-gjh87s https://github.com/toilaluongg/Crypto_Pro.git
cd Crypto_Pro
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[model]"
cryptofail serve
```

Mở <http://127.0.0.1:8765>, chọn một ví dụ rồi bấm **Tìm lỗi**. Lần đầu, chương trình tải mô hình gốc (khoảng 1 GB) từ Hugging Face. Sau đó không cần mạng.

Muốn thử ngay mà không tải mô hình: `pip install -e .` rồi `cryptofail serve --no-model`. Khi đó công cụ chỉ dùng vét cạn.

| Lệnh | Việc |
|---|---|
| `cryptofail analyze TỆP` | Phân tích một tệp; thêm `--json` để lấy JSON |
| `cryptofail serve` | Mở trang web trên máy này |
| `cryptofail list` | Liệt kê 27 lỗi |

## Ba kết luận

- **Đã chứng minh:** tấn công thành công và phép kiểm khớp.
- **Nghi ngờ:** mô hình rất chắc nhưng phép tính không xác nhận. Cần người xem.
- **Không thấy lỗi trong dữ liệu này:** không có nghĩa là hệ thống an toàn.

Công cụ không in khóa tìm được. Dữ liệu không rời máy.

## Trong repo có gì

| Thư mục | Nội dung |
|---|---|
| `src/cryptofail/attacks/` | 27 tấn công, mỗi tấn công có một hàm kiểm riêng |
| `src/cryptofail/data/` | Bộ sinh dữ liệu |
| `src/cryptofail/model/` | Câu hỏi cho mô hình, huấn luyện, suy luận |
| `datasets/` | Các tập kiểm tra, kèm mã băm |
| `models/cryptofail-lora/` | Phần tinh chỉnh (LoRA) |
| `docs/DANG_KY_TRUOC.md` | Câu hỏi và cách đo, viết trước khi huấn luyện |
| `docs/evidence/` | Kết quả từng ca |
| `docs/report/` | Báo cáo, slide, tài liệu ôn bảo vệ |

## Làm lại từ đầu

```bash
pip install -e ".[model,dev]"
pytest -q
python -m cryptofail.data.build datasets --only train
python -m cryptofail.model.train --data datasets --out runs/rows6000-seed1 --rows 6000
python -m cryptofail.evaluate tuned --adapter runs/rows6000-seed1 --name tuned-6000-s1
python -m cryptofail.summary
```

Huấn luyện mất khoảng 4 giờ trên 4 lõi CPU. Lệnh chạy lại sẽ tiếp tục từ điểm lưu gần nhất.
