// Build BAO_VE.pptx: npm install pptxgenjs, then node docs/report/build_slides.js
const fs = require("fs");
const path = require("path");
const pptxgen = require("pptxgenjs");

const pres = new pptxgen();
pres.layout = "LAYOUT_WIDE"; // 13.33 x 7.5 in
pres.theme = { headFontFace: "Calibri", bodyFontFace: "Calibri" };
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
    { placeholder: { options: { name: "title", type: "title", x: 0.6, y: 0.4, w: 12.1, h: 1.15, fontSize: 34, bold: true, color: INK, align: "left", valign: "middle", margin: 0 }, text: "" } },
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
function figure(s, name, altText, o = {}) {
  const png = path.join(__dirname, "figures", name + ".png");
  const bytes = fs.readFileSync(png); // the PNG header holds the size
  const ratio = bytes.readUInt32BE(16) / bytes.readUInt32BE(20);
  const { x = 0.6, y = 1.7, w = 12.1, h = 5.1 } = o;
  const width = Math.min(w, h * ratio);
  s.addImage({ path: png, x: x + (w - width) / 2, y, w: width, h: width / ratio, altText });
}
function codeBox(s, lines, y, h) {
  s.addShape(pres.ShapeType.roundRect, { x: 0.6, y, w: 7.3, h, rectRadius: 0.05, fill: { color: "F3F5F4" }, line: { color: "D5DDDA" } });
  text(s, lines.map(([line, color], i) => ({ text: line, options: { color: color || INK, bold: color === HOT, breakLine: i < lines.length - 1 } })), { x: 0.85, y: y + 0.18, w: 6.9, h: h - 0.3, fontSize: 15, fontFace: "Courier New" });
}
const chartBase = () => ({ showValue: true, dataLabelFontSize: 14, dataLabelColor: INK, catAxisLabelFontSize: 14, valAxisHidden: true, valGridLine: { style: "none" }, catGridLine: { style: "none" }, catAxisLabelColor: INK, legendFontSize: 14, legendColor: INK, catAxisLabelFontFace: "Calibri", dataLabelFontFace: "Calibri", legendFontFace: "Calibri" });

// Fifteen minutes: twelve of talk and three of demo. "[from–to]" in the notes is the clock.
let s = pres.addSlide({ masterName: "DARK" });
s.addText("KeyNonce Guard", { placeholder: "title" });
s.addText([{ text: "Phát hiện lỗi quản lý khóa, nonce và bộ sinh ngẫu nhiên trước khi phát hành", options: { breakLine: true } }, { text: "NT2205, Topic 03, mức cao học", options: { breakLine: true } }, { text: "[Họ tên, mã học viên]" }], { placeholder: "body" });
s.addNotes("[0:00–0:20] Kính chào hội đồng. Em xin trình bày KeyNonce Guard, công cụ kiểm tra khóa, nonce và bộ sinh ngẫu nhiên trước khi một bản build được phát hành. Em nói mười hai phút và chạy thử ba phút.");

s = content("Một lần khởi động lại có thể phá AES-GCM mà không ai thấy", "[0:20–1:20] Em bắt đầu bằng một lỗi thật hay gặp. Dịch vụ dùng bộ đếm làm nonce, và bộ đếm nằm trong RAM. Khi khởi động lại, bộ đếm về không. Dịch vụ mã hóa lại với đúng các nonce cũ, dưới cùng một khóa. Giải mã vẫn đúng, nên mọi kiểm thử chức năng vẫn đạt. Nhưng người nghe lén lấy được XOR của hai bản rõ, và với GCM còn suy ra được khóa xác thực để giả bản tin. Điểm quan trọng: từng nonce riêng lẻ đều đúng. Lỗi nằm ở quan hệ giữa hai lần chạy, nên phải nhìn cả hai lần mới thấy.");
[["Trước khởi động lại", "Khóa K\nNonce 1, 2, 3"], ["Khởi động lại", "Bộ đếm trong RAM\nvề lại 0"], ["Sau khởi động lại", "Vẫn khóa K\nNonce 1, 2, 3"]].forEach(([h, b], i) => {
  card(s, 0.6 + i * 4.15, 1.9, 3.8, 1.75, h, b, i === 1 ? { fill: INK, hc: WHITE, bc: "CFE3DB" } : {});
  if (i < 2) s.addShape(pres.ShapeType.rightArrow, { x: 4.44 + i * 4.15, y: 2.63, w: 0.27, h: 0.3, fill: { color: HOT }, line: { color: HOT } });
});
card(s, 0.6, 4.2, 5.8, 1.6, "Kiểm thử chức năng", "Mã hóa và giải mã đều đúng. Mọi test vẫn đạt.");
card(s, 6.9, 4.2, 5.8, 1.6, "Kẻ nghe lén", "Có XOR của các cặp bản rõ. Khôi phục được khóa xác thực, rồi giả mạo bản tin.", { fill: "FBE9E0", hc: HOT });
text(s, "Lỗi không nằm trong một giá trị, mà ở quan hệ giữa hai lần chạy.", { x: 0.6, y: 6.2, w: 12.1, h: 0.45, fontSize: 18, bold: true });

s = content("Mọi đầu vào đều là không tin cậy, chỉ luật được ra kết luận", "[1:20–2:20] Đây là kiến trúc. Bên trái là sáu nhóm đầu vào: mã nguồn, gói tin, telemetry, cấu hình và danh mục khóa, hạ tầng, và log. Tất cả đều có thể do kẻ tấn công viết, nên công cụ chỉ đọc cú pháp, không bao giờ chạy chúng. Ngay khi đọc, khóa và nonce được thay bằng HMAC. Khối xanh đậm ở giữa, 55 luật, là nơi duy nhất ra kết luận. Bằng chứng đi vào một chuỗi băm có chữ ký. LLM nằm ngoài biên tin cậy, chỉ viết lời giải thích. Cuối cùng vẫn là một người ký.");
figure(s, "architecture", "Sơ đồ luồng dữ liệu từ sáu nhóm đầu vào không tin cậy tới luật, kho bằng chứng, cổng phát hành và người duyệt", { h: 5.25 });

s = content("Một gói bằng chứng vào, một quyết định phát hành ra", "[2:20–3:10] Pipeline có mười bước. Ba bước đầu xác nhận ai cho phép, có những tệp gì, và lập kế hoạch. Kế hoạch là bảng cố định mười sáu kiểm tra, không do LLM sinh, để chạy lại ra đúng kết quả đó. Bốn bước giữa thu bằng chứng. Ba bước cuối hợp nhất, so với lần trước và tính cổng. Ba bước cuối được tính lại từ kho mỗi lần mở báo cáo. Nếu thiếu tệp, kiểm tra đó ghi là thiếu đầu vào, không ghi là đạt.");
figure(s, "steps", "Mười bước đánh giá, chia ba giai đoạn chuẩn bị, phân tích và kết luận", { h: 4.45 });
text(s, "Thiếu đầu vào thì ghi là chưa đánh giá, không ghi là đạt.", { x: 0.6, y: 6.35, w: 12, h: 0.45, fontSize: 18, bold: true });

s = content("Hai tệp PCAP riêng lẻ đều sạch, xét chung mới thấy lỗi", "[3:10–4:10] Đây là một phát hiện thật trên gói mẫu. Lần chạy một có ba bản tin, nonce khác nhau hết. Lần chạy hai cũng vậy. Công cụ ghép luồng TCP, giải mã TLS bằng key log, thay nonce bằng HMAC, rồi đặt hai lần chạy cạnh nhau. Gói số 10 của hai tệp có cùng khóa, cùng nonce, khác bản mã. Luật KN004 báo lỗi và ghi đúng tên tệp cùng số gói, nên hội đồng có thể mở Wireshark để tự kiểm tra. Hàng dưới là phần thú vị: test khởi động lại của nhóm phát triển lại báo đạt. Công cụ ghi đó là một mâu thuẫn, không bỏ qua.");
figure(s, "finding-path", "Đường đi của một phát hiện nonce lặp từ hai tệp PCAP tới cổng FAIL");
source(s, "Chạy thật trên examples/assessment/release-1.4.0.zip");

s = content("So nonce giữa các lần chạy mà không lưu nonce", "[4:10–5:20] Đây là kỹ thuật trung tâm. Làm sao so nonce giữa hai lần chạy mà không giữ nonce? Một tệp Python nhỏ bọc quanh đối tượng mã hóa của dịch vụ. Mỗi lần mã hóa, nó ghi HMAC của nonce, cùng mã khóa, thiết bị, lần khởi động và tiến trình. Phải dùng HMAC có khóa chứ không băm trực tiếp, vì nonce dạng bộ đếm rất dễ thử ngược. Công cụ tra bảng theo cặp khóa và HMAC. Cặp nào có hai sự kiện là nonce đã lặp. Sau đó xem hai sự kiện khác nhau ở đâu, sẽ ra nguyên nhân. Khác lần khởi động là bộ đếm nằm trong RAM. Khác tiến trình là do fork. Khác thiết bị là ảnh máy bị nhân bản. Mỗi sự kiện chỉ tra một lần, nên thời gian gần như tuyến tính.");
figure(s, "nonce-state", "Từ hai lần chạy, qua bộ ghi HMAC và bảng tra, tới bốn nguyên nhân lặp nonce");
source(s, "Mô đun recorder.py, rng/detectors.py, capture/detectors.py");

s = content("Phân tích mã: theo giá trị, không tìm chuỗi", "[5:20–6:20] Với mã nguồn, câu hỏi luôn là giá trị ở vị trí nonce đến từ đâu. Python: mỗi hàm có một bản tóm tắt, cho biết tham số nào chảy tới khóa hay nonce, nên lỗi được báo ở dòng gọi. Java khó hơn vì thuật toán là một chuỗi, có thể ghép lúc chạy. Em viết một bộ diễn giải trừu tượng, mở từng lời gọi với đúng đối số, và phân biệt được mã hóa với chỉ giải mã. JavaScript có closure và đối tượng thay đổi được, nên bộ diễn giải nhớ cả giá trị đã cất vào tệp hay vào Map. Cả ba chung một nguyên tắc: không rõ thì im lặng và ghi vào độ phủ, không đoán.");
[["Python", "Tóm tắt hàm", ["def seal(iv, data):", "  gcm.encrypt(iv, data)", "seal(b\"\\0\" * 12, msg)"], 2, "Lỗi nằm ở dòng gọi, không ở seal."],
  ["Java", "Diễn giải trừu tượng", ["mode = \"AES/GCM\"", "if (mode.contains(\"ECB\"))", "  mode = \"DES\""], -1, "Nhánh DES không xảy ra, nên không báo."],
  ["JavaScript", "Nhớ nơi cất giá trị", ["write(P, alloc(32))", "key = read(P)", "cipher(alg, key, iv)"], 0, "Khóa toàn 0, cất ở hàm này, dùng ở hàm khác."]].forEach(([lang, how, code, hot, note], i) => {
  const x = 0.6 + i * 4.13;
  card(s, x, 1.8, 3.85, 4.3, lang, how);
  s.addShape(pres.ShapeType.roundRect, { x: x + 0.2, y: 3.0, w: 3.45, h: 1.45, rectRadius: 0.05, fill: { color: WHITE }, line: { color: "D5DDDA" } });
  text(s, code.map((line, k) => ({ text: line, options: { color: k === hot ? HOT : INK, bold: k === hot, breakLine: k < code.length - 1 } })), { x: x + 0.32, y: 3.0, w: 3.3, h: 1.45, fontSize: 14, fontFace: "Courier New", valign: "middle" });
  text(s, note, { x: x + 0.25, y: 4.75, w: 3.4, h: 1.1, fontSize: 17 });
});
text(s, "Không rõ thì im lặng và ghi vào độ phủ, không đoán.", { x: 0.6, y: 6.35, w: 12.1, h: 0.45, fontSize: 18, bold: true });

s = content("PCAP: từ khung tin tới dữ kiện không còn bí mật", "[6:20–7:10] Với gói tin có tám bước. Mở khung tin và đường hầm, ghép TCP theo số thứ tự; mỗi byte vẫn nhớ nó đến từ gói nào. Giao thức được nhận theo nội dung, không theo cổng. Nếu có key log, công cụ tính lại khóa phiên theo RFC và giải mã; tag sai thì không coi là đã giải mã. Từ bước sáu trở đi chỉ còn độ dài và HMAC, bí mật không đi tiếp. Giới hạn là không có key log thì không đọc được nội dung TLS, và báo cáo ghi rõ có bao nhiêu phiên như vậy.");
figure(s, "capture-pipeline", "Tám bước xử lý PCAP từ khung tin, ghép TCP, giải mã TLS tới phát hiện");
source(s, "Mô đun capture/: reader, layers, reassembly, tls_session, app_data, detectors");

s = content("Khớp luật chưa phải là lỗi: phân loại trước, tính cổng sau", "[7:10–8:10] Khớp luật chưa có nghĩa là lỗi. Ví dụ IV toàn số không vẫn an toàn nếu mỗi lần mã hóa dùng một khóa mới. Vì vậy mỗi phát hiện đi qua một cây quyết định và vào một trong bốn nhóm. Chỉ khi thấy trong dữ liệu chạy thật, hoặc có người xác nhận, thì mới gọi là lỗi khai thác được. Chỉ dựa vào mã nguồn thì không bao giờ tự lên nhóm này. Sau đó công cụ chấm mười sáu kiểm tra, xét năm loại mâu thuẫn, rồi tính cổng. Có vi phạm là FAIL, và không ai ký vượt được. Thiếu bằng chứng là CONDITIONAL. PASS chỉ khi mọi kiểm tra đạt, và vẫn cần người ký.");
[["Lỗi khai thác được", "Thấy trong dữ liệu chạy thật, hoặc đã có người xác nhận.", { fill: "FBE9E0", hc: HOT }], ["Nghi là lỗi", "Mã nguồn cho thấy đủ đường tấn công."], ["Cần xác minh", "Còn một câu hỏi phải trả lời."], ["Ghi nhận", "Có lý do cụ thể cho thấy không phải lỗi."]].forEach(([h, b, o], i) => card(s, 0.6 + i * 3.08, 1.75, 2.86, 1.75, h, b, { hs: 18, hh: 0.36, ...o }));
s.addShape(pres.ShapeType.downArrow, { x: 6.45, y: 3.62, w: 0.42, h: 0.34, fill: { color: INK }, line: { color: INK } });
card(s, 0.6, 4.08, 12.1, 0.85, "16 kiểm tra, 12 họ điểm yếu, 5 loại mâu thuẫn giữa các nguồn", "", { fill: MAIN, hc: WHITE });
s.addShape(pres.ShapeType.downArrow, { x: 6.45, y: 5.03, w: 0.42, h: 0.34, fill: { color: INK }, line: { color: INK } });
[["FAIL", "Có vi phạm, hoặc chuỗi bằng chứng hỏng. Không ai ký vượt được.", { fill: "FBE9E0", hc: HOT }], ["CONDITIONAL", "Còn chờ duyệt, thiếu đầu vào hoặc mâu thuẫn."], ["PASS", "Mọi kiểm tra đạt. Vẫn cần người ký.", { fill: INK, hc: WHITE, bc: "CFE3DB" }]].forEach(([h, b, o], i) => card(s, 0.6 + i * 4.13, 5.47, 3.84, 1.38, h, b, { hs: 18, hh: 0.34, ...o }));
source(s, "Mô đun exploitability.py, assessment.py");

s = content("LLM ở ngoài biên tin cậy, không ghi được vào kết luận", "[8:10–9:00] LLM ở đâu trong hệ thống này? Nó chỉ viết lời giải thích. Đầu vào chỉ có mã lý do, số đo và ID bằng chứng; mã nguồn và nội dung tệp không được gửi. Đầu ra phải đúng schema, dẫn đúng ID có thật, và không được hạ mức hay bác bỏ. Hỏng hai lần thì dùng câu cố định. Em làm vậy vì đã đo: khi cho LLM đọc mã trực tiếp, chỉ một dòng comment giả danh nhóm bảo mật đã làm nó bỏ sót 7 trên 41 lỗi. Luật thì không đổi kết quả lần nào trong 164 lần.");
figure(s, "llm-boundary", "LLM nằm giữa bộ lọc đầu vào và bộ kiểm tra đầu ra, tách khỏi trạng thái và cổng", { h: 4.3 });
text(s, "Một dòng comment giả danh làm LLM bỏ sót 7/41 lỗi. Luật không đổi trong 164 lần thử.", { x: 0.6, y: 6.25, w: 12.1, h: 0.45, fontSize: 18, bold: true });
source(s, "Mô đun ai.py. Nguồn số liệu: llm-evaluation.json");

s = content("Demo: cùng một dịch vụ, bản 1.4.0 và bản 1.4.1", "[9:00–12:00] Chuyển sang trình duyệt, làm theo bản 3 phút trong docs/DEMO_SCRIPT.md. Bấm bản 1.4.0: FAIL vì C06, nonce lặp. Mở vấn đề nonce: ba nguồn cùng thấy. Chỉ vào mâu thuẫn X-TEST. Chọn lần 1.4.0 để so sánh, bấm bản 1.4.1: PASS, đã sửa 7. Nếu ra CONDITIONAL ở C12, nói rằng dữ liệu CVE đã quá một ngày nên công cụ không cho phát hành. Nếu máy hỏng, dùng ba ảnh ở phần dự phòng.");
[["1. Nộp bản 1.4.0", "Bộ đếm nonce nằm trong RAM. Test khởi động lại của nhóm phát triển vẫn đạt.", "FAIL"], ["2. Mở vấn đề nonce", "PCAP, telemetry và mã nguồn cùng chỉ một lỗi. Test nói ngược lại: mâu thuẫn X-TEST.", "3 nguồn"], ["3. Nộp bản 1.4.1", "Bộ đếm được ghi xuống đĩa trước khi dùng. So với lần trước: 7 phát hiện đã sửa.", "PASS"]].forEach(([h, b, big], i) => {
  const hot = i === 0, last = i === 2, x = 0.6 + i * 4.13;
  s.addShape(pres.ShapeType.roundRect, { x, y: 1.9, w: 3.85, h: 4.2, rectRadius: 0.08, fill: { color: hot ? "FBE9E0" : last ? INK : SOFT }, line: { color: hot ? "FBE9E0" : last ? INK : SOFT } });
  text(s, big, { x: x + 0.25, y: 2.15, w: 3.35, h: 0.95, fontSize: 44, bold: true, color: hot ? HOT : last ? WHITE : MAIN, valign: "middle" });
  text(s, h, { x: x + 0.25, y: 3.3, w: 3.35, h: 0.45, fontSize: 20, bold: true, color: last ? WHITE : INK });
  text(s, b, { x: x + 0.25, y: 3.9, w: 3.35, h: 2.0, fontSize: 17, color: last ? "CFE3DB" : INK });
});
text(s, "Bỏ bất kỳ loại đầu vào nào của hai bản này: 0/18 lần ra PASS.", { x: 0.6, y: 6.35, w: 12.1, h: 0.45, fontSize: 18, bold: true });
source(s, "examples/assessment; phép thử bỏ đầu vào: assessment-ablation.json");

s = content("Đo mù: tìm được nhiều lỗi, nhưng mã nguồn chưa đủ", "[12:00–13:20] Số chính của em lấy từ đo mù. Em khóa mã và ghi mã băm, công bố tiêu chí trước, rút dữ liệu chưa từng dùng, chạy một lần, rồi đọc tay từng phát hiện. Cột trái là khả năng tìm lỗi. Gộp Python, Java và JavaScript, công cụ bắt 207 trên 260 lỗi cấy vào mã lạ, tức 80 phần trăm. Trong PCAP là 95 phần trăm, so với Wireshark. Cột phải hỏi khó hơn: phát hiện đó có phải điểm yếu dùng được không? Với PCAP là 84 phần trăm. Với mã nguồn chỉ từ 27 tới 49 phần trăm. Vì vậy công cụ chỉ ghi nghi là lỗi hoặc cần xác minh, và cần dữ liệu lúc chạy. Người chấm là nhóm làm công cụ, chưa có người độc lập.");
figure(s, "blind-results", "Đo mù năm phần. Bắt lỗi: PCAP 95%, hạ tầng 93%, Python 89%, Java 68%, JavaScript 82%. Điểm yếu thật: 84%, 50%, 49%, 38%, 27%", { y: 1.65, h: 5.2 });
source(s, "Nguồn: docs/evidence, báo cáo mục 11.2");

s = content("Những gì báo cáo này chưa chứng minh", "[13:20–14:20] Em xin nói thẳng các giới hạn. Một, nhãn do nhóm tự gắn, và ba vòng mới nhất do trợ lý AI đã viết các kiểm tra đó chấm. Hai, chưa chạy với hệ thống của một tổ chức thật. Ba, JavaScript còn yếu nhất: sót 14 trên 33 khóa toàn số không. Bốn, luật bộ đếm trong RAM trên mã JavaScript còn sót khoảng một nửa. Trong demo, lỗi đó được chứng minh bằng PCAP và telemetry, không phải bằng luật này. Năm, chỉ thử một mô hình LLM. Sáu, PASS nghĩa là đủ bằng chứng trên bộ tệp đã nộp, không có nghĩa là hệ thống an toàn.");
[["Nhãn tự gắn", "Chưa có người ngoài duyệt. Ba vòng mới nhất do trợ lý AI chấm."], ["Chưa đo thực địa", "Chưa chạy với tài khoản cloud hay log của tổ chức thật."], ["JavaScript còn yếu", "Sót 14/33 khóa toàn byte 0. Không đọc mã rút gọn."],
  ["KN036 còn yếu", "Trên JavaScript, bộ đếm trong RAM bắt 12/24 và báo nhầm 5/25."], ["Một LLM", "Chỉ thử một mô hình, có thể đã thấy benchmark khi huấn luyện."], ["PASS không là an toàn", "Chỉ nói về bộ tệp đã nộp và 16 kiểm tra."]].forEach(([h, b], i) =>
  card(s, 0.6 + (i % 3) * 4.13, 1.9 + Math.floor(i / 3) * 2.45, 3.85, 2.15, h, b, { fill: "FBE9E0", hc: HOT }));

s = pres.addSlide({ masterName: "DARK" });
s.addText("Bằng chứng trước, lời giải thích sau", { placeholder: "title" });
s.addText([{ text: "Lỗi nonce cần luật theo thuật toán và dữ liệu nhiều lần chạy.", options: { bullet: true, breakLine: true, paraSpaceAfter: 8 } }, { text: "LLM hợp để giải thích và đề xuất sửa, luật kiểm tra lại.", options: { bullet: true, breakLine: true, paraSpaceAfter: 8 } }, { text: "Tiếp theo: nhãn từ người ngoài, log thật, thuật toán chọn lúc chạy.", options: { bullet: true } }], { placeholder: "body" });
s.addNotes("[14:20–15:00] Em xin tóm lại ba ý. Lỗi nonce là lỗi trạng thái, nên cần luật theo từng thuật toán và dữ liệu của nhiều lần chạy. LLM hợp để giải thích và đề xuất sửa, còn quyết định phát hành phải do luật và người. Việc tiếp theo là nhờ người ngoài gắn nhãn và đo trên log thật. Em cảm ơn hội đồng và xin nhận câu hỏi.");

// Backup slides, by the topic of the question. The first one says where each is.
const index = [];
let topic = "", shown = 15;
function backup(title, notes) {
  shown += 1;
  index.push([topic, title, shown]);
  return content(title, notes);
}
const contents = content("Dự phòng: tìm trang theo câu hỏi", "Gõ số trang rồi Enter để nhảy tới trang đó khi đang trình chiếu.");

topic = "Demo";
s = backup("Demo, bước 1: bản 1.4.0 bị chặn", "Ảnh dự phòng khi máy hoặc mạng hỏng. Kết quả là FAIL do C06; hai mâu thuẫn nằm ở cuối danh sách.");
figure(s, "demo/1-fail", "Giao diện sau khi đánh giá bản 1.4.0: FAIL, danh sách lý do và việc cần làm", { h: 5.15 });
source(s, "Ảnh chụp ngày 30/12/2026, trên bản cài sạch của công cụ");

s = backup("Demo, bước 2: ba nguồn cùng thấy một lỗi nonce", "KN004 từ PCAP và KN026 từ telemetry là quan sát trực tiếp. KN036 từ mã nguồn chỉ là câu hỏi. Mỗi dòng có tệp và số gói hoặc số dòng.");
figure(s, "demo/2-nonce", "Vấn đề nonce trong giao diện: KN004 từ PCAP, KN036 từ mã nguồn, KN026 từ telemetry", { h: 5.15 });
source(s, "Ảnh chụp ngày 30/12/2026, trên bản cài sạch của công cụ");

s = backup("Demo, bước 3: bản 1.4.1 đạt, 7 phát hiện đã sửa", "Dữ liệu CVE trong ảnh là bản xuất chính thức của OSV và danh mục KEV của ngày chụp. Kiểm tra C16 không áp dụng vì gói không có tệp hạ tầng; công cụ nói rõ điều này.");
figure(s, "demo/3-pass", "Giao diện sau khi đánh giá bản 1.4.1: PASS, đã sửa 7, còn lại 0", { h: 3.6 });
card(s, 0.6, 5.1, 12.1, 1.5, "Khi mất mạng", "Dữ liệu CVE dưới 24 giờ thì vẫn PASS. Cũ hơn thì C12 chỉ đạt một phần và cổng trả CONDITIONAL.");
source(s, "Ảnh chụp ngày 30/12/2026; dữ liệu CVE từ bản xuất OSV và CISA KEV cùng ngày");

s = backup("Test của nhóm phát triển đạt, nhưng nonce vẫn lặp", "Bản 1.4.0: test khởi động lại đạt vì chỉ tạo đối tượng mới trong cùng tiến trình. Phân tích tĩnh chỉ nêu nghi vấn rằng bộ đếm nằm trong RAM. PCAP của hai lần chạy và telemetry cho thấy nonce lặp. Công cụ chặn phát hành và chỉ ra mâu thuẫn. Bản 1.4.1 ghi bộ đếm xuống đĩa. Phép thử loại bỏ: bỏ từng loại đầu vào, không lần nào ra PASS; lần chạy đầu tiên có 2 trên 18 và nhóm đã sửa.");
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
topic = "Thiết kế";
s = backup("Năm quyết định định hình toàn bộ thiết kế", "Mỗi quyết định có một phương án khác đã bị loại và một cái giá. Không chạy đầu vào thì mất giá trị chỉ có lúc chạy, nên cần PCAP và telemetry bù vào. HMAC đổi khóa mỗi lần quét nên hai lần quét riêng không đối chiếu được. Thiếu dữ liệu thì không PASS nên người dùng hay gặp CONDITIONAL. Nhóm chấp nhận các cái giá này vì công cụ kiểm tra bảo mật mà báo đạt sai thì hại hơn báo thiếu dữ liệu.");
table(s, [["Quyết định", "Phương án bị loại", "Cái giá phải trả"],
  ["Luật xác định ra kết luận", "LLM tự đánh giá hoặc lấy điểm trung bình", "Chỉ thấy những gì luật mô tả"],
  ["Không chạy đầu vào", "Chạy thử mã trong sandbox", "Không thấy giá trị chỉ có lúc chạy"],
  ["Đối chiếu nhiều nguồn, nhiều lần chạy", "Chấm từng tệp riêng", "Phải nộp dữ liệu của ít nhất hai lần chạy"],
  ["Thay bí mật bằng HMAC khi đọc", "Lưu giá trị gốc rồi che lúc hiển thị", "Hai lần quét PCAP riêng không đối chiếu được"],
  ["Thiếu dữ liệu thì không PASS", "Không có phát hiện nghĩa là đạt", "Kết quả hay gặp là CONDITIONAL"]],
  0.6, 1.8, 12.1, [4.2, 4.0, 3.9]);
source(s, "Lý do từng quyết định: báo cáo, mục 6.1");

s = backup("Logic hoạt động: mỗi loại tệp trả lời một câu hỏi", "Đây là toàn bộ logic vào và ra. Mỗi loại tệp có bộ phân tích riêng, trả lời đúng một câu hỏi và trả về vị trí kiểm lại được. Tệp cùng loại được xét chung, không xét từng tệp. Sau đó mọi phát hiện đi qua cùng một đường: phân loại, ghi vào chuỗi bằng chứng, hợp nhất, chấm 16 kiểm tra, rồi cổng. Ba nguyên tắc: không rõ thì im lặng và ghi vào độ phủ; tệp hỏng chỉ mất chính nó; thiếu đầu vào không bao giờ là đạt.");
table(s, [["Đầu vào", "Câu hỏi", "Đầu ra"],
  ["Mã nguồn", "Khóa, nonce, salt đến từ đâu?", "Dòng mã và nguồn của giá trị"],
  ["PCAP một lần chạy", "Dùng thuật toán gì, có gì đi dạng rõ?", "Số thứ tự gói, luồng"],
  ["PCAP, telemetry nhiều lần chạy", "Cặp khóa và nonce nào xuất hiện hai lần?", "Hai vị trí cùng fingerprint"],
  ["Cấu hình, danh mục khóa", "Cho phép gì, khóa nào quá hạn?", "Dòng cấu hình, mã khóa"],
  ["SBOM, lockfile", "Đúng phiên bản này có CVE không?", "CVE và cờ đang bị khai thác"],
  ["Terraform, K8s, chứng chỉ, Solidity", "Khai báo cho phép gì, khóa có phân tích được?", "Tài nguyên, dòng, chứng chỉ"],
  ["Log truy cập khóa", "Có ai đọc khóa khác thường?", "Giả thuyết kèm mã ATT&CK"]],
  0.6, 1.7, 12.1, [3.7, 4.7, 3.7], 15);
text(s, "Sau đó cùng một đường: phân loại, ghi bằng chứng, hợp nhất, 16 kiểm tra, cổng.", { x: 0.6, y: 6.2, w: 12.1, h: 0.45, fontSize: 18, bold: true });

s = backup("Năm lớp, mỗi lớp chỉ được ghi phần của mình", "Lớp trên gọi lớp dưới. Mọi bộ phân tích trả về cùng một kiểu Finding, nên thêm một loại đầu vào không phải sửa phần phân loại hay cổng. Lớp phân tích đặt vị trí và dữ kiện. Danh mục luật đặt mức nghiêm trọng. Lớp phân loại trả lời ai, được gì, cần gì. Người duyệt ghi thành bản ghi mới, không sửa phát hiện gốc. LLM ghi ở bảng riêng. Triển khai là một tiến trình Python với SQLite, chạy được trong mạng không có Internet.");
figure(s, "layers", "Năm lớp: giao diện, điều phối, phân tích, kết luận, bằng chứng", { h: 5.05 });
source(s, "Mã nguồn: src/keynonce_guard. Hợp đồng giữa các lớp: báo cáo, mục 6.2");

s = backup("Trình tự một lần đánh giá, theo từng thành phần", "Bộ phân tích ghi thẳng phát hiện vào kho. Bộ điều phối đọc lại từ kho và kiểm chuỗi băm trước khi chấm, nên báo cáo không thể lệch với bằng chứng.");
figure(s, "sequence", "Sơ đồ tuần tự giữa người dùng, API, bộ điều phối, bộ phân tích và kho bằng chứng", { y: 1.5, h: 5.4 });
source(s, "Mô đun app.py, assessment.py, bundle.py, storage.py");

s = backup("Triển khai: một tiến trình, một tệp dữ liệu, ít chỗ để lộ", "Nhóm chọn một tiến trình thay vì nhiều dịch vụ vì đầu vào nhạy cảm. Container chạy bằng tài khoản không phải root, hệ tệp chỉ đọc. Mở ra ngoài máy cục bộ mà không có token thì không khởi động.");
figure(s, "deployment", "Trình duyệt và CI gọi vào một container; container gọi ra OSV, KEV và LLM tùy chọn; khóa ký nằm ngoài cơ sở dữ liệu");
source(s, "Dockerfile, compose.yaml; báo cáo, mục 6.8");

s = backup("Chấm từng kiểm tra trước, rồi mới tính cổng", "Mỗi kiểm tra nhận đúng một trạng thái, xét theo thứ tự: vi phạm, chờ duyệt, không áp dụng, thiếu đầu vào, một phần, đạt. Phần chưa đọc được, ví dụ phiên TLS không giải mã được, đẩy kiểm tra xuống một phần. Cổng chỉ đọc các trạng thái này và các mâu thuẫn. LLM không tham gia. Có mâu thuẫn thì không thể PASS.");
figure(s, "gate-logic", "Phát hiện được gộp thành họ điểm yếu, chấm 16 kiểm tra, xét mâu thuẫn rồi ra FAIL, CONDITIONAL hoặc PASS");
source(s, "Mô đun assessment.py. Phần chưa đọc được không bao giờ thành đạt");

s = backup("Cổng là hàm cố định của 16 kiểm tra và 5 mâu thuẫn", "55 luật gom thành mười hai họ điểm yếu; các phát hiện cùng họ thành một vấn đề và giữ nguyên bằng chứng. Hai nguồn cùng thấy thì tăng mức tin cậy, nhưng không tự chặn phát hành. Bên trái là năm phép kiểm tra chéo: hai đầu vào không thể cùng đúng. Bên phải là luật của cổng. Bỏ một tệp từng cho phát hiện chặn phát hành cũng là FAIL, vì không ai chứng minh lỗi đã được sửa. Chữ ký gắn với digest của đúng trạng thái đó, nên kết quả đổi thì chữ ký hết hiệu lực.");
table(s, [["Mâu thuẫn", "Hai nguồn trái nhau"], ["X-CONFIG", "Cấu hình cấm giao thức yếu, PCAP thấy đã dùng"], ["X-KEY", "Danh mục ghi khóa đã ngừng, telemetry thấy còn mã hóa"], ["X-SBOM", "Mã nguồn dùng thư viện không có trong SBOM"], ["X-TEST", "Test khởi động lại đạt, dữ liệu thật có nonce lặp"], ["X-TAG", "Test sửa tag đạt, vẫn có phát hiện bỏ qua tag"]], 0.6, 1.8, 7.0, [1.5, 5.5], 17);
[["FAIL", "Có kiểm tra vi phạm, hoặc chuỗi bằng chứng hỏng. Không ai ký duyệt được.", { fill: "FBE9E0", hc: HOT }], ["CONDITIONAL", "Còn mục chờ duyệt, thiếu đầu vào, mâu thuẫn, hoặc rủi ro được chấp nhận có hạn.", {}], ["PASS", "Mọi kiểm tra đạt. Vẫn cần người ký.", { fill: INK, hc: WHITE, bc: "CFE3DB" }]].forEach(([h, b, o], i) => card(s, 7.9, 1.8 + i * 1.7, 4.8, 1.5, h, b, { hs: 18, hh: 0.36, ...o }));
source(s, "Mô đun assessment.py");

s = backup("Khớp luật chưa phải là lỗi: phải trả lời ai, được gì, cần gì", "IV toàn 0 trong hàm sinh khóa mới mỗi lần gọi là an toàn. Vì vậy sau khi khớp luật còn một cây quyết định cố định. Với PCAP: máy chủ có chấp nhận không, phiên có đi qua mạng không, giá trị có dùng được không. Với mã nguồn: tệp là sản phẩm hay test, khóa sống bao lâu. Chỉ dựa vào mã nguồn thì không bao giờ tự lên nhóm lỗi khai thác được, vì đo mù cho thấy phần lớn chỗ như vậy không phải điểm yếu thật: ở Java vòng 3 là 42 trên 110, ở JavaScript vòng 3 là 18 trên 66.");
figure(s, "exploitability", "Cây quyết định xếp phát hiện thành lỗi khai thác được, nghi là lỗi, cần xác minh hoặc ghi nhận");
source(s, "Mô đun exploitability.py, source_facts.py");

s = backup("Sửa, xóa, cắt đuôi hay dựng lại bằng chứng đều bị phát hiện", "Mỗi bản ghi chứa digest của bản ghi trước. Riêng chuỗi băm chưa đủ, vì người ghi được cơ sở dữ liệu có thể tính lại tất cả. Checkpoint ghi đầu chuỗi và số bản ghi, ký ML-DSA-87 bằng khóa nằm ngoài cơ sở dữ liệu. Chọn ML-DSA-87 vì hồ sơ kiểm toán phải giữ giá trị lâu. Giới hạn: bản ghi sau checkpoint cuối chưa được bảo vệ, và khóa ký chưa nằm trong HSM.");
figure(s, "evidence-chain", "Chuỗi băm ba bản ghi, checkpoint ký ML-DSA-87 và bốn kiểu tấn công bị phát hiện");
source(s, "Mô đun storage.py, checkpoint.py. Giới hạn: bản ghi sau checkpoint cuối chưa được ký bảo vệ. Digest 2 và 3 là ví dụ");

s = backup("Truy vết từ mối đe dọa đến bằng chứng", "Hướng dẫn môn học yêu cầu chuỗi: đe dọa, yêu cầu bảo mật, yêu cầu mật mã, cơ chế, kiểm thử, bằng chứng. Đây là ba dòng tiêu biểu; ma trận đủ tám yêu cầu nằm ở phụ lục A.");
table(s, [["Mối đe dọa", "Yêu cầu bảo mật", "Yêu cầu mật mã", "Kiểm soát", "Kết quả đo"],
  ["Nonce lặp sau khởi động lại", "SR-03: bất biến nonce giữ qua khởi động lại, song song, thử lại", "CR-03: quy tắc nonce theo từng thuật toán", "Đối chiếu nhiều lần chạy trên PCAP và telemetry", "12/12 kịch bản lỗi, 0/6 báo nhầm"],
  ["Khóa nằm trong mã nguồn", "SR-01: khóa từ cơ chế được chấp nhận", "CR-01: CSPRNG hoặc DRBG", "Phân tích luồng giá trị Python, Java, JavaScript", "CamBench: 200 bắt đúng, 3 báo nhầm, 13 sót"],
  ["Thư viện có CVE", "SR-05: chỉ khẳng định khi đúng phiên bản", "CR-07: kiểm kê tới phiên bản", "SBOM, OSV, CISA KEV", "0 liên kết sai trên 1.291 cặp"]],
  0.6, 1.8, 12.1, [2.1, 2.9, 2.4, 2.5, 2.2]);
source(s, "Đầy đủ: báo cáo, phụ lục A; docs/TRACEABILITY.md");
topic = "Mật mã";
s = backup("Cách sửa nonce tùy hệ thống có giữ được trạng thái", "Phần thiết kế mật mã. Không có một cách nonce đúng cho mọi trường hợp. Với dịch vụ khởi động lại nhiều hoặc chạy nhiều bản sao, ưu tiên khóa mới cho mỗi tiến trình. Nếu không được thì GCM-SIV, vì khi nonce lặp chỉ lộ việc hai thông điệp giống nhau.");
table(s, [["Phương án", "Điều kiện", "Khi nonce lặp", "Đánh đổi"],
  ["AES-GCM, ngẫu nhiên 96 bit", "Tối đa 2³² thông điệp mỗi khóa", "Lộ XOR bản rõ và khóa xác thực", "Phải đếm và đổi khóa"],
  ["AES-GCM, bộ đếm", "Lưu bền; mỗi tiến trình một dải", "Như trên", "Hỏng khi khôi phục bản sao lưu"],
  ["AES-GCM-SIV", "Nonce nên duy nhất", "Chỉ lộ thông điệp trùng nhau", "Hai lượt đọc, không theo luồng"],
  ["XChaCha20-Poly1305", "Ngẫu nhiên 192 bit", "Lộ XOR bản rõ, giả mạo được", "Chưa phải chuẩn NIST"]],
  0.6, 1.8, 12.1, [3.1, 3.2, 3.0, 2.8]);
text(s, "Bằng chứng của công cụ được ký bằng ML-DSA-87, vì hồ sơ kiểm toán cần giữ giá trị lâu dài.", { x: 0.6, y: 6.0, w: 12, h: 0.6, fontSize: 18 });
source(s, "Nguồn: NIST SP 800-38D, RFC 8452, FIPS 204");

s = backup("Luật chữ ký và khóa trên dữ liệu thật", "Đây là các luật khóa/nonce chữ ký, kiểm trên dữ liệu ngoài hoặc đối chiếu implementation độc lập, không phải dữ liệu tự chế cho công cụ. KN007 lặp nonce bắt đúng cặp r lặp trong 1000 chữ ký ECDSA công khai của celic. KN007 thiên lệch chạy trên 50 nghìn chữ ký ECDSA thật của bộ Minerva: nonce ở đó phân bố đều vì lỗ hổng là kênh thời gian, nên công cụ im đúng, và chính dữ liệu thật này phơi bày một lỗi báo nhầm mà nhóm đã sửa (đổi ngưỡng đếm cứng sang z-test). ElGamal lặp k có ca dương trên dữ liệu NGOÀI thật: thử thách Boston Key Party 2015 Wood Island công bố 846 chữ ký ElGamal thật, ba cái lặp nonce; công cụ báo đúng ba và khôi phục khóa riêng khớp public key. Cài đặt ElGamal còn khớp từng byte với chữ ký do libgcrypt sinh và với thuật toán tham chiếu jvdsn. KN055 khóa MAC dùng chung kiểm trên benchmark độc lập IoTPwnBench, một khóa HMAC dùng chung 11 thiết bị, và im trên bản sửa per-device.");
table(s, [["Luật", "Nguồn độc lập / dữ liệu thật", "Kết quả"],
  ["KN007 lặp nonce", "celic: 1.000 chữ ký ECDSA công khai", "Bắt đúng 1 cặp r lặp, 0 báo nhầm"],
  ["KN007 thiên lệch", "Minerva: 50.000 chữ ký ECDSA thật", "Im đúng (nonce đều) + sửa 1 bug báo nhầm"],
  ["ElGamal lặp k", "Wood Island: 846 chữ ký ElGamal thật", "Bắt đúng 3 lặp, khôi phục khóa (g^x=y)"],
  ["ElGamal (đối chiếu)", "libgcrypt, jvdsn/crypto-attacks", "Khớp từng byte, cùng khóa khôi phục"],
  ["KN055 khóa MAC chung", "IoTPwnBench 11 thiết bị + CVE thật", "Báo đúng; bản fixed per-device im"]],
  0.6, 1.75, 12.1, [2.9, 5.3, 3.9], 15);
card(s, 0.6, 4.95, 5.9, 1.75, "Không tự chế", "Chữ ký và khóa lấy từ CTF, bộ nghiên cứu, benchmark và implementation độc lập.");
card(s, 6.8, 4.95, 5.9, 1.75, "Giới hạn trung thực", "ElGamal lặp k ngoài đời chỉ có trong CTF; telemetry khóa MAC vận hành thật không công bố.", { fill: "FBE9E0", hc: HOT });
source(s, "Nguồn: docs/evidence/real-blind-round.json; tests/test_real_*, test_elgamal_*, test_iotpwnbench_shared_mac");
topic = "Phân tích";
s = backup("Python: theo giá trị tới vị trí nonce, qua cả hàm và tệp", "Tìm chuỗi AESGCM không nói lên gì. Câu hỏi là giá trị ở vị trí nonce được tạo ra từ đâu. Mỗi biểu thức có nguồn gốc, một trong chín nhãn, và độ dài. Mỗi hàm có bản tóm tắt: tham số nào chảy tới khóa, tới nonce. Trong ví dụ, hàm seal không sai; lỗi được báo ở dòng gọi nó với hằng số. Giá trị không rõ thì im lặng, nên sai theo hướng bỏ sót chứ không báo nhầm. Mô đun: analyzer.py, py_policy.py, py_counter.py.");
figure(s, "python-analysis", "Bốn bước phân tích Python trên một ví dụ có nonce hằng số nằm sau hàm bọc");
source(s, "Ví dụ đã chạy thật qua công cụ. Nhãn \"không rõ\" không sinh cảnh báo");

s = backup("Java: diễn giải trừu tượng để biết đúng chuỗi thuật toán", "API mật mã Java nhận chuỗi, và chuỗi hay được ghép qua field, Map hoặc nhánh if. Vì vậy phần Java dùng kỹ thuật khác Python: một bộ diễn giải trừu tượng chạy trên cây cú pháp của tree-sitter, không cần JVM. Mỗi giá trị là tập tối đa 12 khả năng. Phương thức được mở tại từng nơi gọi với đúng đối số. Trong ví dụ, điều kiện chứa ECB là sai, nên nhánh DES không bao giờ chạy và không bị báo. Chỉ có một phát hiện: IV là mảng toàn số 0. Có ngân sách bước để không bùng nổ; hết ngân sách thì ghi rõ trong báo cáo.");
codeBox(s, [["private byte[] iv = new byte[12];"], ["byte[] seal(SecretKeySpec key, byte[] data) {"], ['  String mode = "AES/GCM/NoPadding";'], ['  if (mode.contains("ECB")) { mode = "DES"; }', MUTED], ["  Cipher c = Cipher.getInstance(mode);"], ["  c.init(Cipher.ENCRYPT_MODE, key,"], ["         new GCMParameterSpec(128, iv));", HOT], ["  return c.doFinal(data);"], ["}"]], 1.8, 3.0);
table(s, [["Giá trị", "Công cụ suy ra", "Kết quả"], ["mode", "\"AES/GCM/NoPadding\"; nhánh DES không xảy ra", "Không báo"], ["iv", "12 byte, đều là 0", "KN003"]], 0.6, 5.05, 7.3, [1.1, 4.7, 1.5], 16);
[["Theo từng nơi gọi", "Mở phương thức với đúng đối số, sâu tối đa 14 tầng."], ["Theo từng nhánh", "Điều kiện là hằng số thì chỉ đi một bên, còn lại thì gộp."], ["Có ngân sách", "10.000 bước mỗi điểm vào. Hết thì báo là đọc nông."]].forEach(([h, b], i) => card(s, 8.2, 1.8 + i * 1.65, 4.5, 1.45, h, b, { hs: 18, hh: 0.36 }));
source(s, "Mô đun java/. Ví dụ đã chạy thật: đúng một phát hiện");

s = backup("Cùng một dòng DES: mã hóa thì giữ lại, chỉ giải mã thì bỏ", "Cùng dòng getInstance DES có thể mã hóa dữ liệu mới hoặc chỉ mở dữ liệu cũ. Công cụ nhớ nơi tạo của từng Cipher và từng IV. Khi gặp init với mode, nó ghi hướng dùng ngược về nơi tạo, kể cả khi mode do nơi gọi truyền vào. Chỉ khi mọi lần dùng đều thấy được và đều là giải mã thì mới hạ xuống ghi nhận. Một lần dùng không rõ thì vẫn để mở. Khóa cố định không được hưởng quy tắc này, vì ai đọc mã cũng có khóa.");
figure(s, "java-analysis", "Bộ diễn giải Java mở từng lời gọi, tính tập khả năng và ghi hướng dùng về nơi tạo Cipher");
source(s, "Mô đun java/interpreter.py, java/jca.py. Khóa cố định không áp dụng quy tắc này");

s = backup("JavaScript: khóa cất ở hàm này, dùng ở hàm khác vẫn bị thấy", "JavaScript có bộ diễn giải riêng, vì hàm là giá trị và đối tượng thay đổi được. Phần mới là bộ nhớ của dự án. Trong ví dụ, hàm init ghi khóa 32 byte 0 ra tệp, còn hàm seal đọc lại tệp đó để mã hóa. Công cụ nhớ mọi giá trị ghi vào từng nơi cất: tệp cùng đường dẫn, JSON, thuộc tính tĩnh, Map. Nơi đọc chỉ nhận lại giá trị khi mọi chỗ ghi đều thấy được và đều yếu. Đổi Buffer.alloc thành randomBytes thì công cụ im. Luật KN036 cũng đã có cho JavaScript: nó báo khi bộ đếm nonce nằm trong RAM còn khóa đọc từ env hoặc tệp, và im khi khóa mới cho mỗi lần mã hóa.");
codeBox(s, [["exports.init = () =>"], ["  fs.writeFileSync(PATH, Buffer.alloc(32));", HOT], [""], ["const loadKey = () => fs.readFileSync(PATH);"], [""], ["exports.seal = (data) => {"], ["  const iv = crypto.randomBytes(12);"], ["  const c = crypto.createCipheriv("], ['    "aes-256-gcm", loadKey(), iv);', HOT], ["  return [iv, c.update(data), c.final(),"], ["          c.getAuthTag()]; };"]], 1.8, 3.3);
table(s, [["Khóa ghi ra tệp", "Kết quả"], ["Buffer.alloc(32), toàn byte 0", "KN001, nghi là lỗi"], ["crypto.randomBytes(32)", "Không báo"]], 0.6, 5.3, 7.3, [4.3, 3.0], 16);
[["Nhớ nơi cất giá trị", "Tệp cùng đường dẫn, JSON, thuộc tính tĩnh, Map."], ["Không rõ thì im", "Còn một chỗ ghi không thấy được thì không báo."], ["Bộ đếm trong RAM", "KN036 báo khi khóa sống lâu hơn bộ đếm."]].forEach(([h, b], i) => card(s, 8.2, 1.8 + i * 1.65, 4.5, 1.45, h, b, { hs: 18, hh: 0.36 }));
source(s, "Mô đun js/memory.py, js/interpreter.py, js/node_crypto.py. Hai ví dụ đã chạy thật qua công cụ");

s = backup("Hai câu lệnh đều đúng, đặt cạnh nhau thì thành lỗi", "Loại lỗi này không nằm ở một giá trị. Nonce lấy từ urandom là đúng, mã hóa bằng GCM là đúng, nhưng một nonce dùng cho hai nội dung là sai. Công cụ tìm cặp câu lệnh trong cùng hàm hoặc cùng lớp, rồi tìm lý do để im lặng: hai nhánh không chạy cùng nhau, biến bị gán lại, hoặc đã có bước bù. Cùng cách này tìm được padding xử lý trước MAC, bản rõ dùng trước khi kiểm tag, JWT lấy thuật toán từ chính token. Đo mù vòng LG-1 trên 650 gói: bắt 335 trên 364 lỗi cấy. Chỉ 5 trên 31 phát hiện là điểm yếu thật, vì 11 ca là định dạng tin do WeChat, WeCom, DingTalk quy định, nên kết quả luôn mang nhãn cần xác minh.");
figure(s, "two-statements", "Từ hai câu lệnh dùng chung một nonce, qua ba câu hỏi loại trừ, tới một phát hiện cần xác minh", { h: 4.3 });
text(s, "Đo mù trên 650 gói: bắt 335/364 lỗi cấy (92%); 5/31 phát hiện là điểm yếu thật.", { x: 0.6, y: 6.25, w: 12.1, h: 0.45, fontSize: 18, bold: true });
source(s, "Mô đun py_logic.py, py_protocol.py, tree_logic.py. Nguồn số liệu: blind-logic-round-1.json");

s = backup("CVE: hỏi OSV để lấy ứng viên, tự tính phiên bản", "OSV chỉ cho danh sách ứng viên. Công cụ tự đi qua các mốc introduced, fixed, last_affected. Thư viện không ghim phiên bản không được tính là đã kiểm tra. Khớp cả phiên bản: 0 liên kết sai trên 1.291 cặp; chỉ khớp tên: sai 608.");
figure(s, "cve-matching", "Từ SBOM, qua định danh PURL và OSV, tới so phiên bản và cờ KEV", { h: 4.55 });
text(s, "0 liên kết sai trên 1.291 cặp; chỉ khớp tên thì sai 608.", { x: 0.6, y: 6.35, w: 12.1, h: 0.45, fontSize: 18, bold: true });
source(s, "Mô đun deps/. Nguồn số liệu: deps-evaluation.json");

s = backup("Săn tìm: bảy định dạng log về một kiểu sự kiện", "Baseline do người dùng khai, hoặc học từ nửa đầu của log rồi chỉ xét nửa sau. Kết quả là giả thuyết, vì trên log AWS thật công cụ cũng báo Terraform dùng cùng tài khoản.");
figure(s, "hunting", "Bảy định dạng log quy về một kiểu sự kiện, so với baseline, qua năm luật tới giả thuyết");
source(s, "Mô đun hunt/. Nguồn số liệu: hunt-evaluation.json, hunt-real-log.json");
topic = "Số liệu";
s = backup("Quy trình một vòng đo mù", "Tiêu chí được đăng lên GitHub trước khi tải dữ liệu. Mẫu đã đọc thì thành dữ liệu phát triển, không dùng làm mẫu mù nữa. Java và JavaScript có vòng thứ ba, ngoài kế hoạch hai vòng, và báo cáo ghi rõ điều đó.");
figure(s, "blind-protocol", "Bảy bước của một vòng đo mù, từ đóng băng mã tới công bố", { h: 4.8 });
source(s, "Tiêu chí của từng vòng: docs/evidence, các tệp có chữ protocol");

s = backup("Kết quả mới nhất: đo mù trên dữ liệu chưa từng thấy", "Số chính chỉ lấy từ đo mù: đóng băng mã, tải nguồn chưa từng dùng, gán nhãn trước khi chạy, chạy một lần, đọc tay từng phát hiện. Bắt được lỗi là lỗi cấy vào vị trí sinh khóa hoặc nonce thật, hoặc vào cấu hình hạ tầng. Cột cuối hỏi một câu khó hơn: người ngoài có dùng được không. Gộp Python, Java và JavaScript: 207 trên 260, tức 80%. Java và JavaScript là vòng thứ ba, nằm ngoài kế hoạch hai vòng đã đăng ký. Java thấp hơn vòng hai là do mẫu: bản cũ chạy trên cùng mẫu cũng bắt 52/76.");
table(s, [["Phần", "Dữ liệu mới", "Bắt được lỗi", "Phát hiện còn mở là điểm yếu thật"],
  ["PCAP", "1.128 capture, 54 kho", "1.167/1.230 (95%)", "59/70 (84%)"],
  ["Python", "1.729 và 18.333 gói PyPI", "57/64 (89%)", "61/125 (49%)"],
  ["Java", "300 thư viện Maven", "52/76 (68%)", "42/110 (38%)"],
  ["JavaScript", "200 gói npm (JS-3)", "98/120 (82%)", "18/66 (27%)"],
  ["Hạ tầng, chứng chỉ", "260 gói npm (PX-2)", "79/85 (93%)", "6/12 (50%)"]],
  0.6, 1.75, 12.1, [2.4, 3.4, 2.7, 3.6], 16);
card(s, 0.6, 4.75, 3.85, 1.95, "Cách đo", "Đóng băng mã, tải nguồn mới, gán nhãn trước, chạy một lần.");
card(s, 4.72, 4.75, 3.85, 1.95, "Ứng dụng thật", "Superset: tìm lại CVE-2023-27524. SnapPass, Barbican: FAIL.");
card(s, 8.85, 4.75, 3.85, 1.95, "Đọc cho đúng", "Còn mở nghĩa là cần xác minh. Chưa có người chấm độc lập.", { fill: "FBE9E0", hc: HOT });
source(s, "Nguồn: docs/evidence (held-out-benchmark, blind-exploitability, blackbox-captures, blind-java-round-3, blind-js-round-3, blind-posture-round-2)");

s = backup("JavaScript vòng JS-3: phần do sửa là từ 77% lên 82%", "Trang này tách phần do sửa khỏi phần do mẫu. Cả bản cũ và bản mới chạy trên cùng 200 gói npm lạ, cùng vị trí cấy. Trên khóa và nonce bị thay bằng byte 0, bản cũ bắt 92 trên 120, bản mới 98 trên 120. Mức tăng rõ nhất là ở khóa mà hàm sinh ra rồi trả ra ngoài: 1 lên 15 trên 29; loại này được đếm riêng, không nằm trong số 82%. So với 73% của vòng JS-2 thì phần còn lại là do mẫu khác. JS-2 từng được đăng ký là vòng cuối, nên vòng này phá quy tắc đó, và bản đăng ký ghi rõ điều này. KN036 còn yếu: ở JS-3 bắt 13 trên 58 lỗi cấy và không báo nhầm ca nào trong 16 ca an toàn. Sau khi sửa, nhóm đo mù thêm một vòng hẹp, JS-4C: bắt 12 trên 24 nhưng báo nhầm 5 trên 25. Bản cũ trên cùng mẫu đó là 10 trên 24 và 3 trên 25, nên phần do sửa là nhỏ, phần lớn chênh lệch là do mẫu. Người gán nhãn và chấm là trợ lý AI đã viết các sửa đổi, không phải người độc lập.");
s.addChart(pres.charts.BAR, [
  { name: "Bản cũ", labels: ["Nonce (87 vị trí)", "Khóa (33)", "Khóa trả ra ngoài (29)"], values: [78 / 87, 14 / 33, 1 / 29] },
  { name: "Bản mới", labels: ["Nonce (87 vị trí)", "Khóa (33)", "Khóa trả ra ngoài (29)"], values: [79 / 87, 19 / 33, 15 / 29] }],
  { x: 0.6, y: 1.75, w: 7.3, h: 5.0, barDir: "col", barGapWidthPct: 60, chartColors: [GRAY, MAIN], showLegend: true, legendPos: "b", dataLabelFormatCode: "0%", dataLabelPosition: "outEnd", valAxisMinVal: 0, valAxisMaxVal: 1, showTitle: true, title: "Tỉ lệ bắt được khi giá trị bị thay bằng byte 0", titleFontSize: 16, titleColor: INK, titleFontFace: "Calibri", altText: "Biểu đồ cột so bản cũ và bản mới: nonce 90% và 91%, khóa 42% và 58%, khóa trả ra ngoài 3% và 52%", ...chartBase() });
card(s, 8.2, 1.8, 4.5, 1.5, "98/120 khóa và nonce", "Bản cũ bắt 92/120 trên cùng mẫu.", { hs: 20 });
card(s, 8.2, 3.5, 4.5, 1.5, "18/66 là điểm yếu thật", "Vẫn thấp nhất trong ba ngôn ngữ.", { hs: 20, fill: "FBE9E0", hc: HOT });
card(s, 8.2, 5.2, 4.5, 1.5, "KN036: 13/58, rồi 12/24", "Bộ đếm trong RAM. Ở JS-4C báo nhầm 5/25; bản cũ 10/24 và 3/25.", { hs: 20, fill: "FBE9E0", hc: HOT });
source(s, "Nguồn: blind-js-round-3.json, blind-js-round-4.json. Hai vòng này nằm ngoài kế hoạch hai vòng đã đăng ký");

s = backup("Các vòng đo trước và thí nghiệm khác", "Mọi vòng đều công bố, kể cả vòng kém. Số sau không chỉ do sửa mà còn do mẫu: với PCAP, bản cũ chạy trên tệp vòng 12 cũng đạt 83%. Với Java vòng hai, bản cũ trên cùng mẫu đạt 63%, nên phần do sửa là từ 63% lên 79%. Với JavaScript vòng ba, bản cũ trên cùng mẫu đạt 77%, nên phần do sửa là từ 77% lên 82%. Hạ tầng và chứng chỉ có hai vòng, PX-1 và PX-2; sau PX-1 phần lớn Nghi là lỗi sai là ClusterRole của operator và tệp mẫu cố ý sai.");
table(s, [["Đo mù", "Các vòng theo thứ tự"],
  ["PCAP, điểm yếu thật", "58%, rồi 84%; khác nhau chủ yếu do nguồn"],
  ["Python, lỗi cấy", "25%, 55%, 59%, rồi 89%"],
  ["Java, lỗi cấy", "46%, 79%, rồi 68%"],
  ["Java, điểm yếu thật", "18%, 33%, rồi 38%"],
  ["JavaScript, lỗi cấy", "80%, 73%, rồi 82%"],
  ["JavaScript, điểm yếu thật", "35%, 17%, rồi 27%"],
  ["Hạ tầng: Nghi là lỗi đúng", "18%, rồi 50%"]], 0.6, 1.8, 5.9, [2.4, 3.5], 16);
table(s, [["Thí nghiệm", "Kết quả"],
  ["E1: lỗi trạng thái", "Luật 12/12; kiểm định thống kê 3/12"],
  ["E2: luật và LLM", "F1 0,962 và 0,959; ghép không hơn"],
  ["E4: CVE theo phiên bản", "0 liên kết sai; chỉ khớp tên sai 608"],
  ["E6: săn tìm trên log", "Luật 13/13; mô hình bất thường 4/13, báo nhầm 4/12"],
  ["E7: LLM sửa lỗi", "Quét lại chặn 27 bản sửa hỏng trên 726"],
  ["E8: chèn lệnh", "Luật 0/164 đổi; LLM sót tới 7/41"]], 6.8, 1.8, 5.9, [2.4, 3.5], 16);
text(s, "Vòng ba của Java và JavaScript nằm ngoài kế hoạch hai vòng; mọi vòng đều công bố.", { x: 0.6, y: 6.2, w: 12.1, h: 0.45, fontSize: 18, bold: true });
source(s, "Chi tiết: báo cáo, Phụ lục C; docs/evidence/CHI_TIET_PHEP_DO.md");

s = backup("PyCryptoBench: hơn công cụ phổ thông, kém CryptoEagle", "Số của KeyNonce Guard là lần chạy đầu, trước khi đọc bất kỳ ca nào. Số của các công cụ khác do tác giả CryptoEagle công bố trên cùng các tệp và tính mọi cảnh báo. KeyNonce Guard chỉ được tính khi báo đúng luật.");
figure(s, "tool-comparison", "Số lỗi bắt được trong 108: CryptoEagle 79, Cryptolation 61, KeyNonce Guard 59, Bandit 34, Dlint 30, Semgrep 23", { h: 4.4 });
source(s, "Nguồn: python-benchmark.json");

s = backup("Vì sao không dùng thống kê hay học máy để kết luận", "Kiểm định thống kê nhìn từng giá trị, còn lỗi nằm ở quan hệ giữa các sự kiện. Random Forest với đặc trưng thống kê bắt 10 trên 12 nhưng báo nhầm 5 trên 6 đối chứng. Dữ liệu do nhóm dựng nên con số 12 trên 12 chỉ kiểm chứng thiết kế.");
figure(s, "rules-vs-models", "E1 và E6: luật bắt đủ và không báo nhầm; các mô hình bắt ít hơn hoặc báo nhầm");
source(s, "Nguồn: rng-evaluation.json, hunt-anomaly-comparison.json");

const speed = JSON.parse(fs.readFileSync(path.join(__dirname, "../evidence/performance.json"), "utf8"));
const cost = (k) => [`${String(speed.results[k].seconds_median).replace(".", ",")} giây`, `${speed.results[k].peak_mb_median} MB`];
s = backup("Tốc độ: một gói phát hành chấm xong dưới một giây", "Mỗi phép năm lần, lấy trung vị, mỗi lần một tiến trình mới, trên máy ảo bốn nhân. PCAP và telemetry là dữ liệu dựng sẵn nên dữ liệu thật có thể chậm hơn. Trên 200 gói npm lạ, gói lâu nhất mất 107 giây.");
table(s, [["Một lần quét", "Đầu vào", "Thời gian", "Bộ nhớ đỉnh"], ["Mã nguồn Python", "113 tệp, 34.000 dòng", ...cost("source")], ["PCAP", "100.000 gói, 47 MB, dựng sẵn", ...cost("capture")], ["Telemetry", "40.000 sự kiện, dựng sẵn", ...cost("telemetry")], ["Gói phát hành 1.4.0", "14 tệp, đủ mười bước", ...cost("assessment")]], 0.6, 1.8, 12.1, [3.4, 4.5, 2.1, 2.1]);
card(s, 0.6, 4.9, 5.9, 1.7, "Trên dữ liệu lạ", "200 gói npm: tổng 442 giây, gói lâu nhất 107 giây.");
card(s, 6.8, 4.9, 5.9, 1.7, "Đọc cho đúng", "Một máy, một cấu hình. Không tính thời gian hỏi OSV.", { fill: "FBE9E0", hc: HOT });
source(s, "Nguồn: performance.json, blind-js-round-3.json; đo bằng scripts/measure_speed.py");

const half = Math.ceil(index.length / 2);
[index.slice(0, half), index.slice(half)].forEach((part, i) => table(contents, [["Chủ đề", "Trang", ""], ...part.map(([t, title, n]) => [t, title, String(n)])], 0.6 + i * 6.15, 1.6, 5.95, [1.05, 4.35, 0.55], 12));

pres.writeFile({ fileName: path.join(__dirname, "BAO_VE.pptx") }); // then: soffice --headless --convert-to pdf
