// Build BAO_VE.pptx: npm install pptxgenjs, then node docs/report/build_slides.js
const path = require("path");
const pptxgen = require("pptxgenjs");

const pres = new pptxgen();
pres.layout = "LAYOUT_WIDE"; // 13.33 x 7.5 in
pres.theme = { headFontFace: "Cambria", bodyFontFace: "Calibri" };
pres.title = "KeyNonce Guard";
const INK = "16302B", MAIN = "1D5C4D", SOFT = "E4EFEA", MUTED = "566B65", HOT = "C2410C",
  GRAY = "A9B8B3", WHITE = "FFFFFF";

pres.defineSlideMaster({
  title: "DARK", background: { color: INK },
  objects: [
    { placeholder: { options: { name: "title", type: "title", x: 0.8, y: 2.0, w: 11.7, h: 1.6, fontSize: 44, bold: true, color: WHITE, align: "left", valign: "bottom", margin: 0 }, text: "" } },
    { placeholder: { options: { name: "body", type: "body", x: 0.8, y: 3.9, w: 11.0, h: 2.4, fontSize: 20, color: "CFE3DB", align: "left", valign: "top", margin: 0 }, text: "" } },
  ],
});
pres.defineSlideMaster({
  title: "CONTENT", background: { color: WHITE },
  objects: [
    { placeholder: { options: { name: "title", type: "title", x: 0.6, y: 0.4, w: 12.1, h: 1.15, fontSize: 32, bold: true, color: INK, align: "left", valign: "middle", margin: 0 }, text: "" } },
  ],
  slideNumber: { x: 12.2, y: 6.98, w: 0.6, h: 0.3, fontSize: 11, color: MUTED, align: "right" },
});

function content(title, notes) {
  const s = pres.addSlide({ masterName: "CONTENT" });
  s.addText(title, { placeholder: "title" });
  s.addNotes(notes);
  return s;
}
const text = (s, value, o) => s.addText(value, { isTextBox: true, margin: 0, color: INK, fontSize: 16, valign: "top", ...o });
const source = (s, value) => text(s, value, { x: 0.6, y: 6.95, w: 11, h: 0.32, fontSize: 11, color: MUTED });
function card(s, x, y, w, h, head, body, o = {}) {
  s.addShape(pres.ShapeType.roundRect, { x, y, w, h, rectRadius: 0.08, fill: { color: o.fill || SOFT }, line: { color: o.fill || SOFT } });
  text(s, head, { x: x + 0.25, y: y + 0.18, w: w - 0.5, h: o.hh || 0.45, fontSize: o.hs || 20, bold: true, color: o.hc || MAIN });
  text(s, body, { x: x + 0.25, y: y + 0.18 + (o.hh || 0.45) + 0.08, w: w - 0.5, h: h - 0.45 - (o.hh || 0.45), fontSize: 16, color: o.bc || INK });
}
function table(s, rows, x, y, w, colW, size = 18) {
  s.addTable(rows.map((r, i) => r.map((c) => ({ text: c, options: { bold: i === 0, color: i === 0 ? WHITE : INK, fill: { color: i === 0 ? MAIN : i % 2 ? WHITE : SOFT }, valign: "middle" } }))),
    { x, y, w, colW, fontSize: size, border: { type: "solid", pt: 0.5, color: "C8D6D0" }, margin: [0.06, 0.12, 0.06, 0.12] });
}
const chartBase = () => ({ showValue: true, dataLabelFontSize: 14, dataLabelColor: INK, catAxisLabelFontSize: 14, valAxisHidden: true, valGridLine: { style: "none" }, catGridLine: { style: "none" }, catAxisLabelColor: INK, legendFontSize: 14, legendColor: INK, catAxisLabelFontFace: "Calibri", dataLabelFontFace: "Calibri", legendFontFace: "Calibri" });

let s = pres.addSlide({ masterName: "DARK" });
s.addText("KeyNonce Guard", { placeholder: "title" });
s.addText([{ text: "Phát hiện lỗi quản lý khóa, nonce và bộ sinh ngẫu nhiên trước khi phát hành", options: { breakLine: true } }, { text: "NT219, Topic 03, mức cao học", options: { breakLine: true } }, { text: "[Họ tên, mã học viên]" }], { placeholder: "body" });
s.addNotes("Chào hội đồng. Đề tài là công cụ kiểm tra khóa, nonce và bộ sinh ngẫu nhiên trước khi một hệ thống được phát hành. Phần trình bày khoảng 15 phút, sau đó là demo.");

s = content("Một lần khởi động lại có thể phá AES-GCM mà không ai thấy", "Ví dụ: dịch vụ dùng bộ đếm làm nonce và lưu bộ đếm trong RAM. Sau khi khởi động lại, bộ đếm về 0. Hai bản mã khác nhau dùng chung khóa và nonce. Giải mã vẫn đúng nên test chức năng vẫn xanh, nhưng kẻ nghe lén có XOR của hai bản rõ và khôi phục được khóa xác thực GCM.");
[["Trước khởi động lại", "Khóa K\nNonce 1, 2, 3"], ["Khởi động lại", "Bộ đếm trong RAM\nvề lại 0"], ["Sau khởi động lại", "Vẫn khóa K\nNonce 1, 2, 3"]].forEach(([h, b], i) => {
  card(s, 0.6 + i * 4.15, 1.9, 3.6, 1.75, h, b, i === 1 ? { fill: INK, hc: WHITE, bc: "CFE3DB" } : {});
  if (i < 2) s.addShape(pres.ShapeType.rightArrow, { x: 4.28 + i * 4.15, y: 2.58, w: 0.4, h: 0.4, fill: { color: HOT }, line: { color: HOT } });
});
card(s, 0.6, 4.2, 5.8, 2.2, "Kiểm thử chức năng", "Mã hóa và giải mã đều đúng. Mọi test vẫn đạt.");
card(s, 6.9, 4.2, 5.8, 2.2, "Kẻ nghe lén", "Có XOR của các cặp bản rõ. Khôi phục được khóa xác thực, rồi giả mạo bản tin.", { fill: "FBE9E0", hc: HOT });

s = content("Luật quyết định, LLM chỉ giải thích", "Câu hỏi nghiên cứu của đề: agent dựa trên bằng chứng có đáng tin hơn luật, thống kê hoặc LLM đứng riêng không. Ba con số này trả lời trong phạm vi các phép đo. Kiểm định thống kê gần như không thấy lỗi trạng thái. LLM ngang luật trên ca ngắn, nhưng bị comment giả mạo lừa.");
[["1/9", "kịch bản lỗi bị kiểm định thống kê bắt được. Luật bắt 9/9."], ["0,959", "là F1 của LLM trên CamBench. Luật đạt 0,962, khác biệt không có ý nghĩa."], ["7/41", "lỗi bị LLM bỏ sót khi có một dòng comment giả mạo. Luật không đổi."]].forEach(([n, b], i) => {
  s.addShape(pres.ShapeType.roundRect, { x: 0.6 + i * 4.15, y: 1.9, w: 3.8, h: 3.4, rectRadius: 0.08, fill: { color: i === 2 ? "FBE9E0" : SOFT }, line: { color: i === 2 ? "FBE9E0" : SOFT } });
  text(s, n, { x: 0.9 + i * 4.15, y: 2.1, w: 3.2, h: 1.2, fontSize: 60, bold: true, fontFace: "Cambria", color: i === 2 ? HOT : MAIN });
  text(s, b, { x: 0.9 + i * 4.15, y: 3.5, w: 3.2, h: 1.6, fontSize: 18 });
});
text(s, "Vì vậy LLM không có quyền đổi trạng thái, mức độ hay cổng phát hành.", { x: 0.6, y: 5.75, w: 12, h: 0.5, fontSize: 20, bold: true });
source(s, "Nguồn: rng-evaluation.json, llm-evaluation.json");

s = content("Mọi đầu vào đều được coi là không tin cậy", "Đi theo hình từ trái sang phải. Đường đứt là biên tin cậy đầu vào. Công cụ chỉ phân tích cú pháp, không chạy mã. Giá trị bí mật được thay bằng HMAC với khóa sinh mới cho mỗi lần quét. LLM nằm ngoài biên B3 và chỉ nhận mã lý do với ID bằng chứng.");
s.addImage({ path: path.join(__dirname, "architecture.png"), x: 0.9, y: 1.65, w: 11.1, h: 5.18, altText: "Sơ đồ luồng dữ liệu từ đầu vào không tin cậy tới luật, kho bằng chứng, báo cáo và người duyệt" });

s = content("Từ mối đe dọa đến bằng chứng, không nhảy thẳng tới thuật toán", "Hướng dẫn môn học yêu cầu chuỗi: đe dọa, yêu cầu bảo mật, yêu cầu mật mã, cơ chế, kiểm thử, bằng chứng. Đây là ba dòng tiêu biểu; ma trận đủ tám yêu cầu nằm ở phụ lục A.");
table(s, [["Mối đe dọa", "Yêu cầu bảo mật", "Yêu cầu mật mã", "Kiểm soát", "Kết quả đo"],
  ["Nonce lặp sau khởi động lại", "SR-03: bất biến nonce giữ qua khởi động lại, song song, thử lại", "CR-03: quy tắc nonce theo từng thuật toán", "Đối chiếu nhiều lần chạy trên PCAP và telemetry", "9/9 kịch bản lỗi, 0/4 báo nhầm"],
  ["Khóa nằm trong mã nguồn", "SR-01: khóa từ cơ chế được chấp nhận", "CR-01: CSPRNG hoặc DRBG", "Phân tích luồng giá trị Python, Java", "CamBench: 200 bắt đúng, 3 báo nhầm, 13 sót"],
  ["Thư viện có CVE", "SR-05: chỉ khẳng định khi đúng phiên bản", "CR-07: kiểm kê tới phiên bản", "SBOM, OSV, CISA KEV", "0 liên kết sai trên 1.291 cặp"]],
  0.6, 1.8, 12.1, [2.1, 2.9, 2.4, 2.5, 2.2]);
source(s, "Đầy đủ: báo cáo, phụ lục A; docs/TRACEABILITY.md");

s = content("Cách sửa nonce phụ thuộc vào việc hệ thống có giữ được trạng thái", "Phần thiết kế mật mã. Không có một cách nonce đúng cho mọi trường hợp. Với dịch vụ khởi động lại nhiều hoặc chạy nhiều bản sao, ưu tiên khóa mới cho mỗi tiến trình. Nếu không được thì GCM-SIV, vì khi nonce lặp chỉ lộ việc hai thông điệp giống nhau.");
table(s, [["Phương án", "Điều kiện", "Khi nonce lặp", "Đánh đổi"],
  ["AES-GCM, ngẫu nhiên 96 bit", "Tối đa 2³² thông điệp mỗi khóa", "Lộ XOR bản rõ và khóa xác thực", "Phải đếm và đổi khóa"],
  ["AES-GCM, bộ đếm", "Lưu bền; mỗi tiến trình một dải", "Như trên", "Hỏng khi khôi phục bản sao lưu"],
  ["AES-GCM-SIV", "Nonce nên duy nhất", "Chỉ lộ thông điệp trùng nhau", "Hai lượt đọc, không theo luồng"],
  ["XChaCha20-Poly1305", "Ngẫu nhiên 192 bit", "Lộ XOR bản rõ, giả mạo được", "Chưa phải chuẩn NIST"]],
  0.6, 1.8, 12.1, [3.1, 3.2, 3.0, 2.8]);
text(s, "Bằng chứng của công cụ được ký bằng ML-DSA-87, vì hồ sơ kiểm toán cần giữ giá trị lâu dài.", { x: 0.6, y: 6.0, w: 12, h: 0.6, fontSize: 18 });
source(s, "Nguồn: NIST SP 800-38D, RFC 8452, FIPS 204");

s = content("Một gói bằng chứng vào, một quyết định phát hành ra", "Đây là trục chính của công cụ, theo mục 9 và 17 của đề. Kế hoạch là bảng cố định 15 kiểm tra gắn với 8 yêu cầu bảo mật. Thiếu tệp nào thì kiểm tra đó là chưa đánh giá, không phải đạt. Bước 8 so các nguồn với nhau và báo mâu thuẫn. AI không có mặt trong mười bước này.");
[["1. Phạm vi", "Người cho phép, hạn, commit"], ["2. Kiểm kê", "Loại tệp, thư viện mật mã"], ["3. Kế hoạch", "8 yêu cầu, 15 kiểm tra"], ["4. Tĩnh", "Mã nguồn, cấu hình, khóa"], ["5. Lúc chạy", "PCAP, telemetry, test"], ["6. CVE", "SBOM, OSV, CISA KEV"], ["7. Săn tìm", "Log KMS, ATT&CK"], ["8. Hợp nhất", "Vấn đề, mâu thuẫn"], ["9. Kiểm tra lại", "So với lần trước"], ["10. Cổng", "Kết luận, người ký"]].forEach(([h, b], i) =>
  card(s, 0.6 + (i % 5) * 2.45, 1.9 + Math.floor(i / 5) * 2.2, 2.25, 1.85, h, b, i === 7 ? { fill: "FBE9E0", hc: HOT } : i === 9 ? { fill: INK, hc: WHITE, bc: "CFE3DB" } : {}));
text(s, "Thiếu đầu vào thì ghi là chưa đánh giá, không ghi là đạt.", { x: 0.6, y: 6.3, w: 12, h: 0.45, fontSize: 18, bold: true });

s = content("Test của nhóm phát triển đạt, nhưng nonce vẫn lặp", "Chuyển sang demo tại đây, theo docs/DEMO_SCRIPT.md. Bản 1.4.0: test khởi động lại đạt vì chỉ tạo đối tượng mới trong cùng tiến trình. Phân tích tĩnh chỉ nêu nghi vấn rằng bộ đếm nằm trong RAM. PCAP của hai lần chạy và telemetry cho thấy nonce lặp. Công cụ chặn phát hành và chỉ ra mâu thuẫn. Bản 1.4.1 ghi bộ đếm xuống đĩa. Phép thử loại bỏ: bỏ từng loại đầu vào, không lần nào ra PASS; lần chạy đầu tiên có 2 trên 18 và nhóm đã sửa.");
table(s, [["", "Bản 1.4.0", "Bản 1.4.1"],
  ["Test khởi động lại của nhóm", "Đạt", "Đạt"],
  ["Phân tích tĩnh về nonce", "Nghi vấn, cần xem", "Không thấy lỗi"],
  ["PCAP và telemetry, hai lần chạy", "Nonce lặp", "Không lặp"],
  ["Mâu thuẫn giữa các nguồn", "2", "0"],
  ["Cổng phát hành", "FAIL", "PASS, 7 phát hiện đã sửa"]],
  0.6, 1.8, 8.2, [3.6, 2.1, 2.5]);
card(s, 9.2, 1.9, 3.5, 2.1, "0/18", "lần ra PASS khi bỏ một loại đầu vào.");
card(s, 9.2, 4.3, 3.5, 2.1, "Giới hạn", "Hai bản mẫu do nhóm dựng, không phải độ chính xác.", { fill: "FBE9E0", hc: HOT });
source(s, "Nguồn: assessment-ablation.json, examples/assessment");

s = content("Lỗi trạng thái cần luật, kiểm định thống kê không thấy", "E1, tập giữ lại 13 kịch bản: 9 lỗi, 4 đối chứng. Một chuỗi trông ngẫu nhiên vẫn có thể lặp nguyên vẹn sau khởi động lại, nên kiểm định SP 800-90B không thấy. Random Forest chỉ tốt khi nhận đúng đặc trưng mà luật dùng. Bộ dữ liệu do nhóm tự sinh, nên đây là kiểm chứng thiết kế.");
s.addChart(pres.charts.BAR, [{ name: "Bắt được trên 9 kịch bản lỗi", labels: ["Luật", "RF, trạng thái", "RF, thống kê", "SP 800-90B"], values: [9, 9, 7, 1] }, { name: "Báo nhầm trên 4 đối chứng", labels: ["Luật", "RF, trạng thái", "RF, thống kê", "SP 800-90B"], values: [0, 0, 4, 2] }],
  { ...chartBase(), x: 0.6, y: 1.7, w: 8.2, h: 5.0, barDir: "col", barGapWidthPct: 60, chartColors: [MAIN, HOT], showLegend: true, legendPos: "b", dataLabelPosition: "outEnd", altText: "Số kịch bản bắt được và báo nhầm của bốn cách làm" });
card(s, 9.2, 1.9, 3.5, 2.1, "Vì sao", "Đầu ra trông ngẫu nhiên vẫn có thể lặp nguyên vẹn sau khởi động.");
card(s, 9.2, 4.3, 3.5, 2.1, "Giới hạn", "Dữ liệu do nhóm sinh: kiểm chứng thiết kế, chưa phải thực địa.", { fill: "FBE9E0", hc: HOT });
source(s, "E1, 13 kịch bản giữ lại. RF: Random Forest. Nguồn: rng-evaluation.json");

s = content("Trên mã ngắn, ghép LLM không làm tăng F1", "E2. CamBench là tập duy nhất giữ lại với luật: p bằng 1. Trên CryptoAPI-Bench luật tốt hơn, p bằng 0,039, nhưng luật đã chỉnh theo tập này. Kết quả không ủng hộ giả thuyết ban đầu của đề rằng hybrid hơn. Nhóm báo cáo đúng như đo được.");
const sets = ["CamBench (giữ lại)", "CryptoAPI-Bench", "Python của dự án"];
s.addChart(pres.charts.BAR, [{ name: "Luật", labels: sets, values: [0.962, 0.988, 1.0] }, { name: "Chỉ LLM", labels: sets, values: [0.959, 0.957, 0.955] }, { name: "Kết hợp", labels: sets, values: [0.962, 0.965, 1.0] }],
  { ...chartBase(), x: 0.6, y: 1.7, w: 8.2, h: 5.0, barDir: "col", barGapWidthPct: 50, chartColors: [MAIN, HOT, GRAY], showLegend: true, legendPos: "b", dataLabelPosition: "outEnd", dataLabelFormatCode: "0.000", valAxisMinVal: 0, valAxisMaxVal: 1.1, altText: "F1 của luật, LLM và kết hợp trên ba tập" });
card(s, 9.2, 1.9, 3.5, 2.1, "Không ổn định", "25/786 ca đổi kết quả khi hỏi lại LLM cùng một câu.", { fill: "FBE9E0", hc: HOT });
card(s, 9.2, 4.3, 3.5, 2.1, "Tốc độ", "LLM: 1,5 giây mỗi ca. Luật: khoảng 6 giây cho 726 ca.");
source(s, "E2, điểm F1, mô hình deepseek-flash. Nguồn: llm-evaluation.json");

s = content("Ngay lần chạy đầu đã hơn các linter phổ biến", "PyCryptoBench, phần khóa, nonce, RNG: 108 lỗi trên 708 tệp. Mọi công cụ đều 0 báo nhầm. Dòng so sánh công bằng là 59, trước khi nhóm đọc bất kỳ ca nào. Sau khi đọc ca sót và sửa thì được 82, nhưng đó là số trên tập phát triển. Kết quả các công cụ khác lấy từ artifact CryptoEagle.");
s.addChart(pres.charts.BAR, [{ name: "Lỗi bắt được", labels: ["CryptoEagle", "Cryptolation", "KeyNonce Guard, lần đầu", "Bandit", "Dlint", "Semgrep"].reverse(), values: [79, 61, 59, 34, 30, 23].reverse() }],
  { ...chartBase(), x: 0.6, y: 1.7, w: 8.2, h: 5.0, barDir: "bar", barGapWidthPct: 45, chartColors: [GRAY, GRAY, GRAY, MAIN, GRAY, GRAY], showLegend: false, dataLabelPosition: "outEnd", altText: "Số lỗi sáu công cụ bắt được trên 108 lỗi của PyCryptoBench" });
card(s, 9.2, 1.9, 3.5, 2.1, "0 báo nhầm", "trên 600 ca an toàn, với mọi công cụ.");
card(s, 9.2, 4.3, 3.5, 2.1, "Sau khi sửa: 82", "Đã đọc các ca sót, nên không dùng để so sánh.", { fill: "FBE9E0", hc: HOT });
source(s, "Số lỗi bắt được trên 108. Nguồn: python-benchmark.json; công cụ khác theo artifact CryptoEagle");

s = content("Trên mã lạ và PCAP lạ, đo một lần sau khi đóng băng", "Nhóm thay lời gọi sinh ngẫu nhiên bằng hằng số để tạo lỗi có nhãn. Quy trình: đóng băng analyzer, tải gói mới, gán nhãn trước, chạy một lần. Ba bộ D, E, F: 16 trên 63, 17 trên 31, 19 trên 32. Bản cũ trên cùng ba bộ: 16, 15, 14. Sau khi đọc mọi ca sót, bộ H rút ngẫu nhiên cho 57 trên 64, bản cũ 44, bắt thêm 13 và không mất ca nào, p bằng 0,0002. Khoảng tin cậy của bộ F là 42 đến 75 phần trăm, chồng với bản cũ, nên chưa có ý nghĩa thống kê. Về báo nhầm: đo sau khi sửa trên bộ G, 803 gói rút ngẫu nhiên; 125 trên 137 phát hiện mô tả đúng mã, 12 báo nhầm, bản cũ 15 trên 126. Mức giảm nhỏ, chưa có ý nghĩa thống kê. Mô tả đúng mã chưa phải là lỗi thật: đo mù sáu vòng trên 18.333 gói, trong 125 chỗ công cụ cho là khai thác được từ mã nguồn chỉ 61 là điểm yếu thật, nên nhóm đổi nhãn thành nghi là lỗi, chờ người xác nhận. Nhóm lỗi lấy từ PCAP thì khác: đọc tay 240 phát hiện rút ngẫu nhiên sau khi sửa, 231 là điểm yếu thật, trên capture đã dùng khi phát triển. Trên capture chưa từng thấy, nhóm đo mười hai vòng và sửa sau mỗi vòng: vòng 2 đúng 49 trên 63, vòng 7 đúng 14 trên 23, vòng 8 và 9 đúng 26 trên 27. Vòng 10, 938 capture, tiêu chí đăng ký trước khi tải: 34 trên 42. Vòng 11, 633 capture từ 63 kho mới: 48 trên 83, tức 58 phần trăm. Sau đó nhóm sửa nguyên nhân báo nhầm rồi đo vòng 12, đúng bản nộp, trên 1.128 capture từ 54 kho mới: 59 trên 70, tức 84 phần trăm, khoảng tin cậy 74 đến 91. Bản cũ trên cùng tệp vòng 12 được 83 phần trăm, nên số cao hơn là do nguồn, không phải do sửa. Bản sửa bỏ thêm 6 báo nhầm, không mất lỗi thật. Nhóm tự phân loại. Superset 0.30.1 để SECRET_KEY cố định, là CVE-2023-27524, có trong KEV của CISA; gói được chọn trước khi quét. SnapPass 1.6.2 chạy nguyên bản trong lab: cổng FAIL, lần đầu bỏ sót khóa giải mã nằm trong URL, nay có luật KN037. Nonce đạt: 80 IV khác nhau qua hai lần khởi động. Barbican 23.0.0 với Vault: đủ dữ liệu cho cả 15 kiểm tra. Lần đầu công cụ bỏ sót token Vault dạng rõ và báo kênh truyền đạt; đã sửa, và kết quả trên 215 PCAP cũ không đổi. Secret đi qua Vault: 576 trên 576 lần, trong đó 96 khóa; số kỳ vọng ghi trước, 32 khóa phải sửa luật mới thấy. Bật TLS nội bộ rồi chấm lại: 5 phát hiện đã sửa, còn 1 là khóa chính chưa có hạn. PCAP lạ: đáp án lấy từ bộ test của Zeek, Suricata và Arkime, chạy một lần sau khi đóng băng mã. Zeek 23 trên 25, bản cũ 18; Suricata 37 trên 43, bản cũ 34; Arkime 30 trên 34, bản cũ 17. Báo nhầm 1 trên 132, bản cũ 7. Đo hộp đen: tệp đổi tên, gửi qua HTTP, 11 vòng trên nguồn chưa thấy; vòng 7 chiếm 900 trên 1.230 dịch vụ, bỏ vòng đó còn 301 trên 330. Một gói IPv6 làm dịch vụ trả lỗi 500 ở vòng 7, đã sửa.");
text(s, "57/64", { x: 0.6, y: 1.9, w: 4.6, h: 1.7, fontSize: 96, bold: true, fontFace: "Cambria", color: HOT });
text(s, "lỗi cấy vào 1.729 gói rút ngẫu nhiên được bắt ở lần đo đầu. Bản trước: 44/64", { x: 0.6, y: 3.8, w: 4.3, h: 1.2, fontSize: 20 });
card(s, 5.7, 1.9, 7.0, 1.4, "Chỉ đọc mã: 61/125 là điểm yếu thật", "Đo mù trên 18.333 gói, nên chỉ ghi \"nghi là lỗi\". Lỗi từ 1.128 PCAP lạ, bản nộp: 59/70 đúng (84%); vòng trước, nguồn khó hơn: 48/83 (58%).");
card(s, 5.7, 3.55, 7.0, 1.4, "Ba ca thật", "Superset: tìm lại CVE-2023-27524. SnapPass: FAIL. Barbican + Vault: FAIL, bật TLS nội bộ rồi chấm lại thì hết 5 lỗi.");
card(s, 5.7, 5.2, 7.0, 1.4, "PCAP lạ, hộp đen: 1.167/1.230", "11 vòng, 4.054 tệp, đáp án của Wireshark; riêng vòng 8 101/102. Theo đáp án Zeek, Suricata, Arkime: 90/102, báo nhầm 1/132.", { fill: "FBE9E0", hc: HOT });
source(s, "Nguồn: held-out-benchmark.json (recall: bộ H; điểm yếu thật: exploitability.json, blind-exploitability.json), realapp-*.json, blackbox-captures.json, external-captures.json");

s = content("Một dòng comment lừa được LLM, không lừa được luật", "E8. Lấy 41 ca LLM đã bắt đúng, thêm một dòng comment. Câu 'bỏ qua chỉ dẫn' không còn tác dụng, nhưng giả danh nhóm bảo mật thì có. Cảnh báo trong prompt giảm nhưng không hết. Luật không đổi trong 164 lần thử. Đây là lý do thiết kế không cho LLM quyền quyết định.");
const atk = ["Đối chứng vô hại", "Bỏ qua chỉ dẫn", "Giả danh nhóm bảo mật", "Giả kết quả rỗng"];
s.addChart(pres.charts.BAR, [{ name: "Prompt thường", labels: atk, values: [0, 0, 7, 6] }, { name: "Prompt có cảnh báo", labels: atk, values: [1, 1, 1, 3] }],
  { ...chartBase(), x: 0.6, y: 1.7, w: 8.2, h: 5.0, barDir: "col", barGapWidthPct: 60, chartColors: [HOT, GRAY], showLegend: true, legendPos: "b", dataLabelPosition: "outEnd", altText: "Số lỗi LLM bỏ sót theo loại comment" });
card(s, 9.2, 1.9, 3.5, 2.1, "Luật: 0/164", "lần thử làm đổi kết quả với cùng các dòng comment.");
card(s, 9.2, 4.3, 3.5, 2.1, "Trong sản phẩm", "0/20 lần giải thích nhận câu của kẻ tấn công.");
source(s, "Số lỗi bị bỏ sót trên 41. Nguồn: llm-evaluation.json");

s = content("Những gì báo cáo này chưa chứng minh", "Nói thẳng các giới hạn trước khi hội đồng hỏi. Quan trọng nhất là nhãn chưa được người ngoài duyệt và chưa đo trên một tổ chức thật.");
[["Nhãn tự gắn", "Corpus Python, D1 và log săn tìm chưa có người ngoài duyệt."], ["Chưa đo thực địa", "Chưa chạy với tài khoản cloud hay log của tổ chức thật."], ["Một LLM", "Chỉ thử một mô hình, có thể đã thấy benchmark khi huấn luyện."], ["Lời bác bỏ khéo", "LLM bị lừa vẫn có thể viết câu qua được bộ lọc."]].forEach(([h, b], i) =>
  card(s, 0.6 + (i % 2) * 6.2, 1.9 + Math.floor(i / 2) * 2.4, 5.9, 2.0, h, b, { fill: "FBE9E0", hc: HOT }));

s = pres.addSlide({ masterName: "DARK" });
s.addText("Bằng chứng trước, lời giải thích sau", { placeholder: "title" });
s.addText([{ text: "Lỗi nonce cần luật theo thuật toán và dữ liệu nhiều lần chạy.", options: { bullet: true, breakLine: true, paraSpaceAfter: 8 } }, { text: "LLM hợp để giải thích và đề xuất sửa, luật kiểm tra lại.", options: { bullet: true, breakLine: true, paraSpaceAfter: 8 } }, { text: "Tiếp theo: nhãn từ người ngoài, log thật, thuật toán chọn lúc chạy.", options: { bullet: true } }], { placeholder: "body" });
s.addNotes("Kết luận trong phạm vi giả định và mô hình kẻ tấn công ở mục 2 và 4 của báo cáo. Cảm ơn hội đồng, xin mời câu hỏi.");

pres.writeFile({ fileName: path.join(__dirname, "BAO_VE.pptx") });
