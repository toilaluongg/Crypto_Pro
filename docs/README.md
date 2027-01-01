# Mục lục tài liệu

## Đọc gì trước

| Bạn là | Đọc theo thứ tự |
|---|---|
| Người chấm | [Báo cáo (PDF)](report/BAO_CAO.pdf), trong đó Phụ lục D là checklist 21 mục của đề → [Slide](report/BAO_VE.pdf) → [Ma trận truy vết](TRACEABILITY.md) → [Chi tiết từng phép đo](evidence/CHI_TIET_PHEP_DO.md) |
| Người trình bày | [Tài liệu ôn bảo vệ](report/ON_BAO_VE.md) → [Kịch bản demo 3 phút](DEMO_SCRIPT.md#bản-3-phút) → [Slide](report/BAO_VE.pdf) |
| Người dùng công cụ | [Hướng dẫn sử dụng](USER_GUIDE.md) → [Kịch bản demo](DEMO_SCRIPT.md) → [Danh mục luật](RULES.md) |
| Người phát triển, tích hợp | [REST API](API.md) → [Danh mục luật](RULES.md) → [Ma trận truy vết](TRACEABILITY.md) → [Kế hoạch ban đầu](PLAN.md) |

## Báo cáo, slide và đề tài

| Tài liệu | Tệp |
|---|---|
| Báo cáo | [PDF](report/BAO_CAO.pdf) · [LaTeX](report/latex/main.tex) · [Markdown](report/BAO_CAO.md), nơi sửa chữ. Dựng lại bằng `docs/report/build_latex.py` |
| Slide bảo vệ | [PDF](report/BAO_VE.pdf) · [PowerPoint](report/BAO_VE.pptx); 14 trang chính, từ trang 15 là dự phòng |
| Tóm tắt một trang | [PDF](report/TOM_TAT.pdf) · [Word](report/TOM_TAT.docx) · [Markdown](report/TOM_TAT.md) |
| Tài liệu ôn bảo vệ | [PDF](report/ON_BAO_VE.pdf) · [Word](report/ON_BAO_VE.docx) · [Markdown](report/ON_BAO_VE.md) |
| Proposal | [PDF](proposal/Agentic_Key_Nonce_Security_Proposal_VI.pdf) · [Word](proposal/Agentic_Key_Nonce_Security_Proposal_VI.docx) |
| Hướng dẫn đồ án của môn học | [Word](references/Cryptography_and_Applications_Project_Guideline.docx) |
| Đề Topic 03, bản sửa | [Word](references/Topic_03_Agentic_AI_Key_Nonce_Vulnerability_Hunting_Revised.docx) |

Hai tệp trong `references/` được giữ nguyên như khi nhận. `RULES.md` và `TRACEABILITY.md` do lệnh `keynonce-guard docs` sinh ra, đừng sửa tay.

## Tệp bằng chứng theo thí nghiệm

| Thí nghiệm | Câu hỏi | Tệp |
|---|---|---|
| E1 | Luật, thống kê hay học máy bắt lỗi trạng thái nonce tốt hơn? | [rng-evaluation](evidence/rng-evaluation.json) |
| E2 | Phân tích mã: luật, LLM và công cụ khác | [corpus-evaluation](evidence/corpus-evaluation.json), [java-benchmark](evidence/java-benchmark.json), [python-benchmark](evidence/python-benchmark.json), [baseline-comparison](evidence/baseline-comparison.json), [llm-evaluation](evidence/llm-evaluation.json) |
| E3 | Gán CWE từ mô tả lỗ hổng | [cve-temporal-evaluation](evidence/cve-temporal-evaluation.json), [llm-evaluation](evidence/llm-evaluation.json) |
| E4, E5 | Khớp CVE theo phiên bản, ảnh hưởng của thời gian | [deps-evaluation](evidence/deps-evaluation.json), [cve-temporal-evaluation](evidence/cve-temporal-evaluation.json) |
| E6 | Săn tìm trên log: luật, mô hình bất thường, cả hai | [hunt-evaluation](evidence/hunt-evaluation.json), [hunt-anomaly-comparison](evidence/hunt-anomaly-comparison.json), [hunt-real-log](evidence/hunt-real-log.json) |
| E7 | LLM sửa lỗi rồi quét lại | [llm-evaluation](evidence/llm-evaluation.json) |
| E8 | Chèn lệnh vào dữ liệu được quét | [prompt-injection-evaluation](evidence/prompt-injection-evaluation.json), [ai-harness-report](evidence/ai-harness-report.json), [llm-evaluation](evidence/llm-evaluation.json) |

## Tệp bằng chứng của các vòng đo mù và ứng dụng thật

| Nội dung | Tệp |
|---|---|
| PCAP lạ | [capture-evaluation](evidence/capture-evaluation.json), [external-captures](evidence/external-captures.json), [blackbox-captures](evidence/blackbox-captures.json), [blind-exploitability](evidence/blind-exploitability.json) |
| Mã Python lạ | [held-out-benchmark](evidence/held-out-benchmark.json), [unseen-packages](evidence/unseen-packages.json), [mutation-benchmark](evidence/mutation-benchmark.json), [repo-benchmark](evidence/repo-benchmark.json) |
| Mã Java lạ | vòng [1](evidence/blind-java-round-1.json), [2](evidence/blind-java-round-2.json), [3](evidence/blind-java-round-3.json) |
| Mã JavaScript lạ | vòng [1](evidence/blind-js-round-1.json), [2](evidence/blind-js-round-2.json), [3](evidence/blind-js-round-3.json), [4](evidence/blind-js-round-4.json), [chạy thử gói npm](evidence/npm-lab.json) |
| Lỗi cần đọc hai câu lệnh | [blind-logic-round-1](evidence/blind-logic-round-1.json) |
| Hạ tầng | vòng [1](evidence/blind-posture-round-1.json), [2](evidence/blind-posture-round-2.json) |
| Chữ ký và khóa MAC từ nguồn ngoài | [real-blind-round](evidence/real-blind-round.json) |
| Ứng dụng thật | [SnapPass](evidence/realapp-snappass.json), [Barbican](evidence/realapp-barbican.json) |
| Cổng phát hành khi thiếu đầu vào | [assessment-ablation](evidence/assessment-ablation.json) |
| Thời gian và bộ nhớ một lần quét | [performance](evidence/performance.json), đo bằng `scripts/measure_speed.py` |

Tệp có chữ `protocol` trong tên là tiêu chí chấm, được đăng trước khi tải dữ liệu của vòng đó. Mỗi tệp JSON là kết quả tại thời điểm chạy, không tự cập nhật theo mã. Vòng đo mù chỉ chạy một lần và không được tạo lại.
