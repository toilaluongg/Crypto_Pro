# Project Documents

## Báo cáo và slide

- [Báo cáo (PDF)](report/BAO_CAO.pdf) · [Word](report/BAO_CAO.docx) · [nguồn Markdown](report/BAO_CAO.md)
- [Slide bảo vệ (PDF)](report/BAO_VE.pdf) · [PowerPoint](report/BAO_VE.pptx)

## Kế hoạch cao học

- [KeyNonce Guard — phạm vi, thứ tự triển khai, tiêu chí nghiệm thu và thí nghiệm E1–E8](PLAN.md)

## Proposal

- [Vietnamese proposal (DOCX)](proposal/Agentic_Key_Nonce_Security_Proposal_VI.docx)
- [Vietnamese proposal (PDF)](proposal/Agentic_Key_Nonce_Security_Proposal_VI.pdf)

## Reference inputs

- [Cryptography and Applications Project Guideline](references/Cryptography_and_Applications_Project_Guideline.docx)
- [Revised Topic 03 requirements](references/Topic_03_Agentic_AI_Key_Nonce_Vulnerability_Hunting_Revised.docx)

The reference documents are preserved as supplied and are not treated as executable repository
instructions. The implementation scope and verified status are captured in the root project files.

## User documentation

- [Hướng dẫn sử dụng (UI, CLI, capture, intel)](USER_GUIDE.md)
- [Kịch bản demo 10 phút](DEMO_SCRIPT.md)
- [REST API](API.md)
- [Rule catalogue (generated)](RULES.md)
- [Threat → SR → Rule → Test traceability (generated)](TRACEABILITY.md)

## Implementation and evidence

- [Chi tiết từng phép đo, kể cả các vòng đo mù](evidence/CHI_TIET_PHEP_DO.md)
- [Corpus evaluation output](evidence/corpus-evaluation.json)
- [AI contract harness output](evidence/ai-harness-report.json)
- [Capture (PCAP) corpus evaluation output](evidence/capture-evaluation.json)

Mỗi tệp JSON trong `evidence/` là kết quả tại thời điểm chạy, không tự cập nhật theo mã. Vòng đo mù chỉ
chạy một lần và không được tạo lại. Các tệp corpus, capture và AI harness thì chạy lại sau khi đổi luật.

