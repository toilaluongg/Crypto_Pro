// The twelve slides of BAO_VE.pptx, for 15 minutes with a 3-minute demo.
const { pres, R, vi, pct, of, content, text, card, figure, bullets, INK, BLUE, SOFT, MUTED, RED, REDBG, WHITE } = require("./build_slides.js");

const cellOf = (t, o = {}) => ({ text: t, options: { fontSize: 17, color: INK, valign: "middle", ...o } });
const head = (t) => cellOf(t, { bold: true, color: WHITE, fill: { color: INK } });
function grid(s, rows, o) {
  const line = { type: "solid", pt: 0.75, color: "C5CED8" }, none = { type: "none" };
  s.addTable([rows[0].map(head), ...rows.slice(1).map((r) => r.map((c) => (typeof c === "string" ? cellOf(c) : c)))],
    { x: 0.6, w: 12.1, border: [none, none, line, none], margin: [0.05, 0.12, 0.05, 0.12], ...o });
}

const chart = (o) => ({ x: 0.6, y: 1.7, barDir: "bar", catAxisOrientation: "maxMin", valAxisMinVal: 0, valAxisMaxVal: 1, valAxisHidden: true, valGridLine: { style: "none" }, chartColors: [BLUE], barGapWidthPct: 50, showValue: true, dataLabelFormatCode: "0%", dataLabelFontSize: 20, dataLabelColor: INK, dataLabelFontFace: "Calibri", catAxisLabelFontFace: "Calibri", catAxisLabelFontSize: 19, catAxisLabelColor: INK, showLegend: false, showTitle: false, ...o });

{ // 1
  const s = pres.addSlide({ masterName: "DARK" });
  s.addText("CryptoFail", { placeholder: "title" });
  s.addText("Tìm lỗi dùng sai mật mã chỉ từ dữ liệu, và chứng minh bằng chính phép tấn công", { placeholder: "body" });
  s.addNotes("30 giây. Chào thầy và các bạn. Đề tài tìm các lỗi dùng sai mật mã trong 15 tuần học, chỉ từ dữ liệu như chữ ký, nonce, bản mã. Mỗi kết luận đều kèm một phép tính kiểm lại được.");
}
{ // 2
  const s = content("Thuật toán không hỏng, giả định mới hỏng", "1 phút 15. Năm 2012, ví Bitcoin này ký hai lần với cùng một số k. ECDSA không bị phá. Cái vỡ là giả định k chỉ dùng một lần. Bốn ô dưới cho thấy chuyện tương tự ở các hệ mật khác.");
  card(s, 0.6, 1.7, 12.1, 1.75, "Một giao dịch Bitcoin năm 2012", "r₁ = d47ce4c025c35ec4…\nr₂ = d47ce4c025c35ec4…", { mono: true, bs: 20 });
  text(s, "Hai chữ ký cùng r, nên cùng k.\nAi đọc được chuỗi khối cũng tính ra khóa riêng.", { x: 6.9, y: 2.15, w: 5.5, h: 1.1, fontSize: 20 });
  [["AES-GCM", "nonce chỉ dùng một lần"], ["RSA", "p, q ngẫu nhiên, độc lập"], ["SHA-256", "H(K ‖ M) không phải MAC"], ["X.509", "chữ ký đúng chưa đủ để tin"]].forEach(([h, b], i) =>
    card(s, 0.6 + i * 3.1, 3.95, 2.8, 2.3, h, b, { hs: 24, bs: 20 }));
}
{ // 3
  const s = content("Vào là dữ liệu mật mã, ra là lỗi kèm chứng minh", "1 phút. Đầu vào chỉ là dữ liệu: bản mã, nonce, chữ ký, khóa công khai, token, chứng chỉ. Không có mã nguồn. Tên trường có thể lạ. Đầu ra theo năm bước phân tích của môn học.");
  card(s, 0.6, 1.7, 5.8, 4.9, "Vào", '{"pubkey": "04dbd0c6…",\n "inputs": [\n  {"r": "d47ce4c0…",\n   "s": "44e1ff2d…",\n   "z": "c0e2d0a8…"},\n  {"r": "d47ce4c0…",\n   "s": "9a5f1c75…",\n   "z": "17b0f41c…"}]}', { mono: true, bs: 18 });
  card(s, 6.9, 1.7, 5.8, 4.9, "Ra: ECDSA lặp nonce k, đã chứng minh", null, { hs: 21 });
  text(s, [["Tài sản", "khóa riêng d"], ["Kẻ tấn công", "chỉ cần đọc hai chữ ký"], ["Giả định vỡ", "k chỉ dùng một lần"], ["Thu được", "ký được mọi giao dịch"], ["Sửa ở tầng", "nonce: RFC 6979"]].flatMap(([a, b], i, all) => [
    { text: `${i + 1}. ${a}: `, options: { bold: true } }, { text: b, options: { breakLine: i < all.length - 1 } }]), { x: 7.15, y: 2.5, w: 5.3, h: 2.9, fontSize: 20, paraSpaceAfter: 10 });
  text(s, "Phép kiểm: [d]G = Q", { x: 7.15, y: 5.75, w: 5.3, h: 0.5, fontSize: 22, bold: true, color: BLUE });
}
{ // 4
  const s = content("27 lỗi: tầng nonce có nhiều nhất", "1 phút. Xếp 27 lỗi theo tầng cần sửa. Nonce đứng đầu. Nhìn cả bảng, hiếm lỗi nào sửa được bằng cách tăng độ dài khóa.");
  grid(s, [["Tầng", "Số lỗi", "Ví dụ", "Sửa"],
    ["Nonce", "7", "GCM, ChaCha20, ElGamal, ECDSA lặp nonce", "Bộ đếm bền, RFC 6979"],
    ["Giữ khóa", "5", "RSA chung số nguyên tố, JWT có khóa yếu", "Sinh khóa đủ ngẫu nhiên"],
    ["Toán học", "5", "Vigenère, RC4, ECB, nhóm Diffie–Hellman trơn", "Thuật toán và nhóm chuẩn"],
    ["Hàm băm", "3", "Mở rộng độ dài, CRC thay MAC, cây Merkle", "HMAC, gắn nhãn nút"],
    ["Ngữ nghĩa giao thức", "3", "JWT nhầm thuật toán, chứng chỉ sai", "Ghim thuật toán, kiểm đủ bước"],
    ["Mã hóa biểu diễn", "2", "RSA không đệm, hai chữ ký một giao dịch", "OAEP, low-s"],
    ["Cài đặt", "2", "Padding oracle, RSA-CRT bị lỗi", "Kiểm trước khi trả kết quả"]], { y: 1.7, colW: [2.6, 1.1, 5.0, 3.4], rowH: 0.58 });
}
{ // 5
  const s = content("ECDSA lặp nonce: hai phép chia là ra khóa", "1 phút 30. Viết lại trên bảng nếu thầy hỏi. Trừ hai phương trình thì r nhân d biến mất, còn lại k. Có k thì có d. Bước cuối là [d]G = Q, do OpenSSL tính, không phải do mô hình.");
  card(s, 0.6, 1.7, 5.8, 2.1, "Hai chữ ký, cùng k", "s₁ = k⁻¹ (z₁ + r·d) mod n\ns₂ = k⁻¹ (z₂ + r·d) mod n", { bs: 23 });
  card(s, 6.9, 1.7, 5.8, 2.1, "Lấy hiệu, r·d biến mất", "k = (z₁ − z₂) / (s₁ − s₂) mod n\nd = (s₁·k − z₁) / r mod n", { bs: 23 });
  card(s, 0.6, 4.2, 12.1, 1.0, null, "Chứng minh: [d]G = Q, với Q là khóa công khai đã cho", { fill: INK, bc: WHITE, bs: 26 });
  text(s, "k chỉ bị ngắn thì không có r nào trùng. Khi nửa cao của k bằng 0, rút gọn lưới (LLL) vẫn tìm ra d từ bốn chữ ký P-256.", { x: 0.6, y: 5.6, w: 12.1, h: 0.9, fontSize: 20 });
}
{ // 6
  const s = content("Cùng lỗi lặp nonce, thiệt hại khác nhau", "1 phút 15. Cùng một sai lầm. Mã dòng lộ quan hệ bản rõ. Poly1305 chỉ mất khóa của nonce đó. GCM mất H, dùng chung cho mọi nonce. ECDSA mất hẳn khóa ký.");
  grid(s, [["Hệ mật", "Phương trình còn lại", "Mất gì", "Phạm vi"],
    ["Mã dòng, CTR", "C₁ ⊕ C₂ = P₁ ⊕ P₂", "Bí mật của bản rõ", "Các bản tin trùng nonce"],
    ["ChaCha20-Poly1305", "Đa thức theo r, modulo 2¹³⁰ − 5", "Khóa dùng một lần (r, s)", "Nonce bị lặp"],
    ["AES-GCM", "Đa thức theo H trên GF(2¹²⁸)", "Khóa xác thực H", "Mọi nonce dưới khóa đó"],
    ["ElGamal, ECDSA", "Phương trình tuyến tính theo k", "Khóa ký", cellOf("Mọi chữ ký về sau", { bold: true, color: RED })]], { y: 1.8, colW: [2.7, 4.1, 2.8, 2.5], rowH: 0.78 });
  text(s, "AES-256 lặp nonce vẫn hỏng giống AES-128.", { x: 0.6, y: 6.05, w: 12.1, h: 0.5, fontSize: 22, bold: true, color: BLUE });
}
{ // 7
  const s = content("Mô hình đề xuất, phép tính quyết định", "1 phút 15. Tấn công cần biết cột nào là r, s, z. Tên cột có thể lạ. Mô hình đề xuất lỗi và cột. Mã mật mã chạy tấn công. Khớp thì mới được gọi là đã chứng minh.");
  figure(s, "pipeline", "Dữ liệu được đọc thành cột, mô hình đề xuất lỗi và cột, tấn công thật kiểm lại, rồi ra ba kết luận", { h: 4.1, y: 1.7 });
  text(s, "Đoán sai thì đẳng thức không khớp và kết luận bị loại. Mô hình không làm phép tính nào.", { x: 0.6, y: 6.05, w: 12.1, h: 0.5, fontSize: 20 });
}
{ // 8
  const n = R.sets.t2.proof.n;
  const s = content("Mỗi ca lỗi đi kèm một ca gần giống nhưng an toàn", `1 phút. Dữ liệu sinh bằng thư viện mật mã thật. Ca gần giống buộc công cụ phải phân biệt, chứ không chỉ nhận dạng thuật toán. Mô hình là Qwen2.5 0,5 tỉ tham số, nhóm tinh chỉnh bằng LoRA trên CPU. Mỗi tập kiểm tra có ${n} ca, mã băm được khóa trước khi huấn luyện.`);
  card(s, 0.6, 1.7, 5.8, 2.0, "Có lỗi", "Hai chữ ký cùng r, khác thông điệp", { fill: REDBG, hc: RED, bs: 21 });
  card(s, 6.9, 1.7, 5.8, 2.0, "Gần giống, không lỗi", "Cùng một chữ ký được ghi hai lần", { bs: 21 });
  grid(s, [["Tập", "Khác gì với lúc huấn luyện", "Số ca"],
    ["T1", "Cùng kiểu", String(n)], ["T2", "Tên trường, bố cục, cách mã hóa lạ", String(n)], ["T3", "Cỡ khóa, đường cong, độ dài lạ", String(n)],
    ["T4", "Dữ liệu thật: Bitcoin, CTF, RFC, NIST", String(R.public.length)]], { y: 4.0, colW: [1.6, 8.5, 2.0], rowH: 0.52 });
}
{ // 9
  const s = pres.addSlide({ masterName: "DARK" });
  s.addText("Chạy thử", { placeholder: "title" });
  s.addText("1. Hai chữ ký Bitcoin năm 2012\n2. Chữ ký mẫu RFC 6979: không có lỗi\n3. AES-GCM lặp nonce, tên trường lạ", { placeholder: "body" });
  s.addNotes("3 phút. Theo kịch bản demo trong ON_BAO_VE.md. Nếu máy trục trặc thì dùng ảnh chụp trong phụ lục.");
}
{ // 10
  const a = of("t2", "proof"), b = of("t2", "label"), c = of("t2", "force"), d = of("t2", "names");
  const s = content(`Thêm chứng minh: từ ${pct(b.accuracy)} lên ${pct(a.accuracy)} đúng trên dữ liệu lạ`, "1 phút 30. Trên tập T2, chỉ nghe mô hình thì sai nhiều. Thêm chứng minh thì báo nhầm gần như biến mất. Vét cạn vẫn đúng hơn, nhưng cần hàng nghìn lần thử.");
  const names = [["Chọn cột theo tên", d], ["Mô hình, không kiểm", b], ["Mô hình + chứng minh", a], ["Vét cạn", c]];
  s.addChart(pres.charts.BAR, [{ name: "Tỉ lệ đúng trên T2", labels: names.map((x) => x[0]), values: names.map((x) => x[1].accuracy) }], chart({ w: 7.2, h: 4.9, altText: names.map((x) => `${x[0]} ${pct(x[1].accuracy)}`).join(", ") }));
  card(s, 8.3, 1.7, 4.4, 2.25, "Báo nhầm", `${b.false_alarms}/${b.controls} khi không kiểm\n${a.false_alarms}/${a.controls} khi có chứng minh`, { bs: 21 });
  card(s, 8.3, 4.35, 4.4, 2.25, "Số lần thử mỗi ca", `${vi(a.tried_mean)} với mô hình\n${vi(c.tried_mean, 0)} với vét cạn`, { bs: 21 });
}
{ // 11
  const all = Object.entries(R.families).map(([k, x]) => [k, x.proof.found / x.proof.failing]).sort((a, b) => b[1] - a[1]);
  const s = content(`Khó nhất là ${all[all.length - 1][0]}`, "1 phút. Cộng ba tập kiểm tra, chia theo họ lỗi. Tấn công càng cần nhiều cột đúng cùng lúc thì càng khó.");
  s.addChart(pres.charts.BAR, [{ name: "Tỉ lệ tìm đúng", labels: all.map((x) => x[0]), values: all.map((x) => x[1]) }], chart({ w: 12.1, h: 5.1, altText: all.map((x) => `${x[0]} ${pct(x[1])}`).join(", ") }));
}
{ // 12
  const s = content("Biết nên thử gì, và chỉ tin phép tính", "1 phút. Nói thẳng giới hạn trước khi bị hỏi. Kết luận: mô hình nhỏ hữu ích để chọn việc cần thử, còn bằng chứng phải đến từ toán học.");
  card(s, 0.6, 1.7, 5.8, 4.7, "Kết luận", bullets(["Lỗi nằm ở giả định bị vỡ, ít khi ở thuật toán", "Mỗi kết luận có một đẳng thức kiểm lại được", "Mô hình nhỏ đủ để đoán lỗi và chọn cột", "Chỉ mô hình thì chưa đủ tin"]), { bs: 20 });
  card(s, 6.9, 1.7, 5.8, 4.7, "Giới hạn", bullets(["Dữ liệu kiểm tra chính do nhóm tự sinh", `Dữ liệu thật chỉ có ${R.public.length} ca`, "Vét cạn vẫn đúng hơn, chỉ tốn nhiều lần thử", "\"Không thấy lỗi\" không có nghĩa là an toàn"]), { bs: 20 });
}

const out = require("path").join(__dirname, "BAO_VE.pptx");
pres.writeFile({ fileName: out }).then(() => console.log(out));
