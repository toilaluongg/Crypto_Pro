---
title: "KeyNonce Guard"
subtitle: "Phát hiện lỗi khóa, nonce và bộ sinh ngẫu nhiên trước khi phát hành. NT2205, Topic 03, mức cao học. [Họ tên, mã học viên]"
---

# Vấn đề

Dịch vụ giữ bộ đếm nonce trong RAM. Sau khi khởi động lại, bộ đếm về 0 và dịch vụ mã hóa lại với các nonce cũ dưới cùng một khóa. Giải mã vẫn đúng, mọi kiểm thử vẫn đạt, nhưng người nghe lén lấy được XOR của các bản rõ và khóa xác thực của AES-GCM. Lỗi không nằm ở một giá trị mà ở quan hệ giữa hai lần chạy, nên phải xét nhiều nguồn và nhiều lần chạy cùng lúc.

# Cách làm

![](figures/architecture.png){width=13.8cm}

- **Đọc, không chạy.** Tám bộ phân tích đọc mã Python, Java, JavaScript, gói tin, telemetry, cấu hình, khóa, SBOM, hạ tầng và log. Khóa và nonce được thay bằng HMAC ngay khi đọc.
- **Luật ra kết luận.** 55 luật tìm lỗi; 16 kiểm tra và 5 phép đối chiếu chéo cho ra PASS, CONDITIONAL hoặc FAIL. LLM chỉ viết lời giải thích.
- **Kiểm lại được.** Mỗi phát hiện chỉ đúng số gói hoặc dòng mã. Bằng chứng nằm trong chuỗi băm có chữ ký ML-DSA-87.

# Kết quả chính

| Kết quả | Ý nghĩa | Không nói lên |
|---|---|---|
| 207/260 (80%) | Lỗi cấy vào khóa và nonce trong mã Python, Java, JavaScript lạ mà công cụ bắt được | Tỉ lệ trên mọi loại lỗi |
| 1.167/1.230 (95%) | Dịch vụ yếu trong gói tin mà công cụ thấy, so với Wireshark | Chỗ cả hai cùng sót |
| 84% và 27–49% | Phát hiện là điểm yếu thật: từ gói tin, và từ mã nguồn | Dự án khác sẽ cho số khác |
| 12/12 so với 3/12 | Luật và kiểm định thống kê trên lỗi trạng thái | Độ chính xác ngoài đời, vì kịch bản tự dựng |
| 7/41 so với 0/164 | LLM bị một dòng comment lừa; luật không đổi kết quả | Mọi LLM, vì chỉ thử một mô hình |

**Chạy cả luồng.** Bản 1.4.0 của dịch vụ mẫu ra FAIL: nonce lặp thấy ở ba nguồn, trong khi test khởi động lại của nhóm phát triển vẫn báo đạt. Bản 1.4.1 ra PASS, 7 phát hiện đã sửa. Bỏ bất kỳ loại đầu vào nào của hai bản: 0/18 lần ra PASS.

# Giới hạn

- Người chấm là nhóm làm công cụ, ba vòng đo mới nhất do trợ lý AI chấm. Chưa có người chấm độc lập.
- Phát hiện từ mã nguồn chỉ là nghi vấn. JavaScript yếu nhất: sót 14/33 khóa toàn byte 0.
- Chưa chạy với hệ thống của một tổ chức thật. PASS chỉ nói về bộ tệp đã nộp, không có nghĩa là an toàn.
