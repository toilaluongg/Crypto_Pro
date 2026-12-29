// Build the design figures (figures/*.png): node docs/report/build_figures.js
// Needs playwright with chromium. Every text is checked against its box, so nothing can overflow.
const fs = require("fs");
const path = require("path");
const { chromium } = require("playwright");

const OUT = path.join(__dirname, "figures");
const INK = "#16302B", MAIN = "#1D5C4D", SOFT = "#E4EFEA", LINE = "#A9C4BA", MUTED = "#566B65",
  HOT = "#C2410C", HOTBG = "#FBE9E0", WHITE = "#FFFFFF", GRAY = "#F3F5F4";
const KIND = {
  soft: { fill: SOFT, stroke: LINE, head: MAIN, body: INK },
  hot: { fill: HOTBG, stroke: "#E8B79E", head: HOT, body: INK },
  dark: { fill: INK, stroke: INK, head: WHITE, body: "#CFE3DB" },
  main: { fill: MAIN, stroke: MAIN, head: WHITE, body: "#E4EFEA" },
  plain: { fill: WHITE, stroke: "#B9C6C1", head: INK, body: INK },
  gray: { fill: GRAY, stroke: "#CBD5D1", head: INK, body: INK },
};
const esc = (t) => t.replace(/&/g, "&amp;").replace(/</g, "&lt;");
let n = 0;

function box(x, y, w, h, head, lines = [], kind = "soft", o = {}) {
  const k = KIND[kind], hs = o.hs || 24, bs = o.bs || 21, step = bs * 1.34, id = `b${n++}`;
  const headH = head ? hs * 1.2 : 0;
  const total = headH + lines.length * step + (head && lines.length ? 4 : 0);
  let at = o.top ? y + 16 : y + (h - total) / 2;
  const left = o.left, tx = left ? x + 18 : x + w / 2, anchor = left ? "start" : "middle";
  let s = `<rect id="${id}" x="${x}" y="${y}" width="${w}" height="${h}" rx="9" fill="${k.fill}" stroke="${k.stroke}" stroke-width="1.6"/>`;
  if (head) {
    s += `<text data-in="${id}" x="${tx}" y="${at + hs * 0.92}" font-size="${hs}" font-weight="700" fill="${k.head}" text-anchor="${anchor}">${esc(head)}</text>`;
    at += headH + 4;
  }
  lines.forEach((line, i) => {
    s += `<text data-in="${id}" xml:space="preserve" x="${tx}" y="${at + bs * 0.95 + i * step}" font-size="${bs}" ${o.mono ? 'font-family="Liberation Mono"' : ""} fill="${k.body}" text-anchor="${anchor}">${esc(line)}</text>`;
  });
  return s;
}
function arrow(points, o = {}) {
  const c = o.color || INK;
  return `<polyline points="${points.map((p) => p.join(",")).join(" ")}" fill="none" stroke="${c}" stroke-width="2.6" ${o.dash ? 'stroke-dasharray="8 7"' : ""} marker-end="url(#${c === HOT ? "ah" : "a"})"/>`;
}
const label = (x, y, t, o = {}) => `<text x="${x}" y="${y}" font-size="${o.size || 21}" font-weight="${o.bold ? 700 : 400}" fill="${o.color || MUTED}" text-anchor="${o.anchor || "middle"}">${esc(t)}</text>`;
const dashed = (x1, y1, x2, y2) => `<line x1="${x1}" y1="${y1}" x2="${x2}" y2="${y2}" stroke="${HOT}" stroke-width="2.6" stroke-dasharray="11 8"/>`;

const F = {};

// two statements, then the four questions that must all be answered before a finding is made
F["two-statements"] = [1200, 470, [
  box(10, 14, 540, 196, "Hai câu lệnh, từng câu đều đúng", ["n = os.urandom(12)", "a = AESGCM(key).encrypt(n, tin_1, None)", "b = AESGCM(key).encrypt(n, tin_2, None)", "return n, a, b"], "hot", { mono: true, left: true, bs: 19 }),
  arrow([[552, 112], [604, 112]]),
  box(608, 14, 582, 196, "Tìm cặp", ["Cùng một hàm hoặc một lớp", "Cùng khóa, cùng biến nonce", "Không cần biết giá trị của khóa hay nonce"], "soft"),
  arrow([[899, 212], [899, 236], [150, 236], [150, 262]]),
  box(10, 266, 280, 118, "Chạy cùng nhau?", ["Hai nhánh if/else", "thì im lặng"], "soft"),
  arrow([[292, 325], [306, 325]]),
  box(310, 266, 280, 118, "Giá trị còn nguyên?", ["Gán lại, hàm lạ nhận", "biến thì im lặng"], "soft"),
  arrow([[592, 325], [606, 325]]),
  box(610, 266, 280, 118, "Có bước bù?", ["finalize, HKDF, so sánh,", "danh sách cho phép"], "soft"),
  arrow([[892, 325], [906, 325]]),
  box(910, 266, 280, 118, "Cần xác minh", ["KN004, dòng thứ hai,", "kèm một câu hỏi"], "main"),
  box(10, 404, 1180, 54, "", ["Một câu trả lời \u201ckhông chắc\u201d ở bất kỳ bước nào cho kết quả im lặng, không cho cảnh báo."], "gray"),
]];

F["architecture"] = [1200, 560, [
  dashed(300, 10, 300, 548), label(312, 545, "B1, B2: biên đầu vào", { color: HOT, anchor: "start" }),
  box(10, 14, 262, 78, "Mã nguồn", ["Python, Java, JS, TS"], "hot"),
  box(10, 104, 262, 78, "PCAP, TLS key log", ["nhiều lần chạy"], "hot"),
  box(10, 194, 262, 78, "Telemetry, kết quả test", ["JSONL, JUnit XML"], "hot"),
  box(10, 284, 262, 78, "Cấu hình, khóa, SBOM", ["KMS export, lockfile"], "hot"),
  box(10, 374, 262, 78, "Log truy cập khóa", ["CloudTrail, Vault, auditd"], "hot"),
  ...[53, 143, 233, 323, 413].map((y) => arrow([[274, y], [334, y]])),
  box(338, 14, 250, 470, "Đọc và chuẩn hóa", ["Giới hạn kích thước", "Nhận loại tệp", "Không chạy đầu vào", "Bí mật thành HMAC", "", "Bảy bộ phân tích", "Mã nguồn, PCAP,", "telemetry, cấu hình,", "khóa, phụ thuộc, log"], "soft"),
  arrow([[590, 160], [642, 160]]),
  box(646, 60, 250, 200, "Luật KN001–KN055", ["nơi duy nhất", "ra kết luận", "CWE, vị trí, mức độ"], "main"),
  arrow([[898, 160], [950, 160]]),
  box(954, 60, 236, 200, "Đánh giá phát hành", ["16 kiểm tra", "Mâu thuẫn", "PASS, CONDITIONAL,", "FAIL"], "soft"),
  arrow([[771, 262], [771, 326]]),
  box(646, 330, 250, 154, "Kho bằng chứng", ["Chuỗi SHA-256", "Checkpoint ML-DSA-87"], "soft"),
  label(912, 352, "B4", { color: HOT, bold: true }),
  arrow([[1072, 262], [1072, 326]]),
  box(954, 330, 236, 74, "Người duyệt ký", ["qua web, API (B5)"], "dark"),
  dashed(930, 438, 1190, 438), label(1160, 430, "B3", { color: HOT, bold: true }),
  box(954, 462, 236, 84, "LLM (tùy chọn)", ["chỉ giải thích"], "hot"),
  arrow([[898, 474], [924, 474], [924, 504], [950, 504]]),
].join("")];

F["layers"] = [1200, 590, [
  ["Giao diện", [["Web, API", "app.py, auth.py"], ["Dòng lệnh, CI", "cli.py"], ["Báo cáo", "report.py: HTML, JSON, SARIF"]], "soft"],
  ["Điều phối", [["Gói bằng chứng", "bundle.py, archives.py"], ["Luồng 10 bước", "assessment.py"], ["Duyệt, so sánh", "review.py"]], "soft"],
  ["Phân tích", [["Mã nguồn", "analyzer.py, java/, js/"], ["PCAP, RNG, khóa", "capture/, rng/, keylifecycle.py"], ["CVE, log, cấu hình", "deps/, hunt/, config_scan.py"]], "soft"],
  ["Kết luận", [["55 luật", "rules.py"], ["Khai thác được không", "exploitability.py"], ["Dữ kiện quanh dòng mã", "source_facts.py"]], "main"],
  ["Bằng chứng", [["Chuỗi băm", "storage.py"], ["Chữ ký", "checkpoint.py"], ["Fingerprint HMAC", "evidence.py"]], "dark"],
].flatMap(([head, cells, kind], i) => {
  const y = 8 + i * 116;
  return [box(8, y, 190, 100, head, [], kind),
    ...cells.map(([h, b], j) => box(214 + j * 330, y, 316, 100, h, [b], "plain")),
    i < 4 ? arrow([[103, y + 101], [103, y + 115]]) : ""];
}).join("")];

F["finding-path"] = [1200, 560, [
  box(8, 10, 270, 118, "Lần chạy 1", ["run1/02-…pcapng", "gói 10, 14, 18"], "hot"),
  box(8, 146, 270, 118, "Lần chạy 2", ["run2/04-…pcapng", "gói 10, 14, 18"], "hot"),
  arrow([[280, 69], [310, 69], [310, 122], [338, 122]]), arrow([[280, 205], [310, 205], [310, 152], [338, 152]]),
  box(342, 40, 262, 194, "Ghép TCP, giải mã TLS", ["key log chỉ ở RAM", "đọc JSON của HTTP:", "key_id, nonce,", "ciphertext"], "soft"),
  arrow([[606, 137], [644, 137]]),
  box(648, 40, 262, 194, "Quan sát không bí mật", ["khóa: HMAC(key_id)", "nonce: 708ddb…", "bản mã: HMAC", "tệp, gói, luồng"], "soft"),
  arrow([[912, 137], [946, 137]]),
  box(950, 40, 242, 194, "Luật KN004", ["gộp theo khóa", "bỏ bản tin gửi lại", "nonce trùng, bản mã", "khác: lặp thật"], "main"),
  arrow([[1071, 236], [1071, 292]]),
  box(950, 296, 242, 150, "Phân loại", ["Lỗi khai thác được", "ai: người nghe mạng", "được gì: XOR bản rõ"], "soft"),
  arrow([[948, 371], [914, 371]]),
  box(648, 296, 262, 150, "Hợp nhất", ["thêm KN026 từ", "telemetry và KN036", "từ mã nguồn"], "soft"),
  arrow([[646, 371], [608, 371]]),
  box(342, 296, 262, 150, "Mâu thuẫn X-TEST", ["test khởi động lại", "báo đạt, dữ liệu", "thật thì lặp"], "hot"),
  arrow([[340, 371], [282, 371]]),
  box(8, 296, 270, 150, "Cổng: FAIL", ["C06 vi phạm SR-03", "chờ người duyệt ký"], "dark"),
  box(8, 470, 1184, 78, "", ["Mỗi phát hiện ghi một bản ghi bằng chứng: digest đầu vào, công cụ và phiên bản, dữ kiện quan sát,", "digest bản ghi trước. Không có nonce, khóa hay bản rõ."], "gray"),
].join("")];

F["data-model"] = [1200, 560, [
  box(8, 10, 350, 176, "assessments", ["assessment_id, target", "input_digest", "các lần quét, dữ kiện"], "main"),
  box(425, 10, 350, 176, "scans", ["scan_id, trạng thái", "số tệp, số phát hiện", "phiên bản bộ phân tích"], "soft"),
  box(842, 10, 350, 176, "scan_metadata", ["digest từng tệp", "độ phủ, cảnh báo", "phần chưa đọc được"], "soft"),
  arrow([[360, 98], [421, 98]]), label(391, 84, "1..n"), arrow([[777, 98], [838, 98]]), label(808, 84, "1..1"),
  arrow([[600, 188], [600, 252]]), label(640, 228, "1..n"),
  box(425, 256, 350, 214, "findings", ["rule_id, cwe_id, vị trí", "mức nghiêm trọng", "độ tin cậy, trạng thái", "reason_codes"], "main"),
  arrow([[777, 363], [838, 363]]), label(808, 349, "1..n"),
  box(842, 256, 350, 214, "evidence (chỉ thêm)", ["run_id, target_digest", "tool_id, tool_version", "observed", "parent_digest, record_digest"], "dark"),
  arrow([[423, 363], [362, 363]]), label(391, 349, "0..1"),
  box(8, 256, 350, 214, "ai_explanations", ["lời giải thích đã qua", "kiểm tra schema", "tách khỏi kết luận"], "hot"),
  box(8, 492, 1184, 58, "", ["action_audit: mọi hành động được phép hoặc bị từ chối, kèm mục tiêu và lý do"], "gray"),
].join("")];

F["steps"] = [1200, 500, (() => {
  const S = [["1. Phạm vi", ["target.yaml, hạn,", "người cho phép"]], ["2. Kiểm kê", ["loại tệp,", "thư viện mật mã"]], ["3. Kế hoạch", ["8 yêu cầu,", "16 kiểm tra"]],
    ["4. Tĩnh", ["mã, cấu hình,", "danh mục khóa"]], ["5. Lúc chạy", ["PCAP, telemetry,", "kết quả test"]], ["6. CVE", ["đúng phiên bản,", "cờ KEV"]], ["7. Săn tìm", ["log, baseline,", "ATT&CK"]],
    ["8. Hợp nhất", ["vấn đề,", "mâu thuẫn"]], ["9. Kiểm lại", ["đã sửa, còn, mới,", "chưa kiểm lại"]], ["10. Cổng", ["kết luận,", "người ký"]]];
  const X = [0, 1, 2].map((i) => 20 + i * 400), out = [];
  out.push(label(12, 28, "Chuẩn bị", { bold: true, color: MAIN, anchor: "start", size: 24 }));
  [0, 1, 2].forEach((i) => { out.push(box(10 + i * 400, 44, 370, 104, S[i][0], [S[i][1].join(" ")], "soft")); if (i < 2) out.push(arrow([[382 + i * 400, 96], [406 + i * 400, 96]])); });
  out.push(label(12, 192, "Phân tích", { bold: true, color: MAIN, anchor: "start", size: 24 }));
  [3, 4, 5, 6].forEach((k, i) => { out.push(box(10 + i * 298, 206, 280, 122, S[k][0], S[k][1], "plain")); });
  out.push(label(12, 372, "Kết luận", { bold: true, color: MAIN, anchor: "start", size: 24 }));
  [7, 8, 9].forEach((k, i) => { out.push(box(10 + i * 400, 386, 370, 104, S[k][0], [S[k][1].join(" ")], i === 2 ? "dark" : "main")); if (i < 2) out.push(arrow([[382 + i * 400, 438], [406 + i * 400, 438]])); });
  out.push(arrow([[600, 150], [600, 202]]), arrow([[600, 330], [600, 382]]));
  return out.join("");
})()];

F["python-analysis"] = [1200, 560, [
  box(8, 10, 420, 372, "Mã nguồn (không chạy)", ["def seal(key, iv, data):", "  return AESGCM(key)", "    .encrypt(iv, data, None)", "", "KEY = os.environ[\"APP_KEY\"]", "IV = b\"\\x00\" * 12", "", "def save(record):", "  return seal(KEY, IV, record)"], "gray", { left: true, mono: true, top: true, bs: 21 }),
  arrow([[430, 80], [476, 80]]),
  box(480, 10, 340, 140, "1. Cây cú pháp", ["ast.parse", "chuẩn hóa tên import"], "soft"),
  arrow([[822, 80], [866, 80]]),
  box(870, 10, 322, 140, "2. Nguồn gốc giá trị", ["IV: hằng số, 12 byte", "KEY: không rõ"], "soft"),
  arrow([[1031, 152], [1031, 204]]),
  box(870, 208, 322, 174, "3. Tóm tắt hàm", ["seal(key, iv, data)", "key đi vào khóa", "iv đi vào nonce"], "main"),
  arrow([[868, 295], [824, 295]]),
  box(480, 208, 340, 174, "4. Tại nơi gọi", ["seal(KEY, IV, …)", "nonce là hằng số", "báo KN003 tại dòng này"], "hot"),
  box(8, 414, 1184, 134, "Lặp bước 3 tối đa ba lần, tới khi tóm tắt không đổi", ["Hàm gọi hàm vẫn theo được. Tóm tắt của mọi tệp vào một chỉ mục import, nên lỗi", "nằm sau hàm bọc ở tệp khác cũng được chỉ ra ở đúng nơi gọi."], "plain"),
].join("")];

F["capture-pipeline"] = [1200, 560, [
  ...[["1. Khung tin", ["link type, VLAN,", "GRE, VXLAN, GTP,", "mảnh IP"], "soft"], ["2. Ghép TCP", ["theo số thứ tự,", "bỏ gói gửi lại,", "tách theo SYN"], "soft"], ["3. Nhận giao thức", ["theo byte đầu,", "không theo cổng;", "STARTTLS"], "soft"], ["4. Giải mã", ["TLS 1.2 và 1.3", "khi có key log,", "chỉ ở RAM"], "main"]]
    .flatMap(([h, b, k], i) => [box(8 + i * 302, 10, 278, 160, h, b, k), i < 3 ? arrow([[288 + i * 302, 90], [306 + i * 302, 90]]) : ""]),
  arrow([[1053, 172], [1053, 218]]),
  box(612, 222, 580, 150, "5. Đọc nội dung", ["HTTP, JSON, Vault, Barbican, JWT, mật khẩu", "TLS, SSH, DTLS, IKE, Kerberos, NTLM, SNMP"], "soft"),
  arrow([[610, 297], [574, 297]]),
  box(8, 222, 562, 150, "6. Quan sát không chứa bí mật", ["giá trị gốc chỉ tồn tại đủ lâu để đo độ dài", "và tính HMAC, rồi bỏ"], "main"),
  arrow([[289, 374], [289, 418]]),
  box(8, 422, 562, 126, "7. Luật theo trạng thái", ["cặp (khóa, nonce) lặp trong và giữa các tệp"], "soft"),
  arrow([[572, 485], [608, 485]]),
  box(612, 422, 580, 126, "8. Phát hiện kèm chỗ để kiểm lại", ["tệp, số thứ tự gói, luồng, mã lý do"], "dark"),
].join("")];

F["exploitability"] = [1200, 590, [
  box(8, 10, 250, 92, "Một phát hiện", ["từ luật KN0xx"], "dark"),
  arrow([[260, 56], [298, 56]]),
  box(302, 10, 890, 92, "Bằng chứng đến từ đâu?", [], "main"),
  arrow([[470, 104], [470, 142]]), arrow([[1000, 104], [1000, 142]]),
  label(484, 131, "PCAP, telemetry, danh mục khóa", { anchor: "start" }), label(1012, 131, "mã nguồn", { anchor: "start" }),
  box(8, 146, 790, 178, "Phải qua các câu hỏi loại trừ", ["Máy chủ có trả lời hoặc chấp nhận không? Bắt tay có xong không?", "Phiên có đi ra khỏi một máy không? Giá trị có dùng được không?", "Nonce lặp vẫn là lỗi dù phiên chỉ nằm trong một máy"], "soft"),
  box(822, 146, 370, 178, "Đường tấn công đủ chưa?", ["loại tệp, khóa sống bao lâu,", "có mã hóa thật không,", "giá trị có bị thay lúc chạy"], "soft"),
  arrow([[150, 326], [150, 396]]), label(160, 370, "qua hết", { anchor: "start" }),
  arrow([[400, 326], [400, 396]]), label(410, 352, "vướng", { anchor: "start" }), arrow([[860, 326], [860, 374], [540, 374], [540, 396]]), label(852, 352, "thiếu một dữ kiện", { anchor: "end" }),
    arrow([[935, 326], [935, 396]]), label(945, 370, "đủ", { anchor: "start" }),
  arrow([[1115, 326], [1115, 396]]), label(1105, 370, "test, demo", { anchor: "end" }),
  box(8, 400, 290, 110, "Lỗi khai thác được", ["ai, được gì, cần gì"], "hot", { bs: 21 }),
  box(322, 400, 290, 110, "Cần xác minh", ["nêu đúng một câu hỏi"], "plain"),
  box(636, 400, 370, 110, "Nghi là lỗi", ["chờ người xác nhận"], "plain"),
  box(1022, 400, 170, 110, "Ghi nhận", ["không phải lỗi"], "gray"),
  label(600, 560, "Người duyệt xác nhận thì thành lỗi thật; người duyệt bác bỏ thì thôi. Lớp này không đổi mức độ hay trạng thái.", { size: 22, color: INK }),
].join("")];

F["evidence-chain"] = [1200, 520, [
  ...[["Bản ghi 1", "parent: rỗng", "digest: 8ea7…"], ["Bản ghi 2", "parent: 8ea7…", "digest: 41c0…"], ["Bản ghi 3", "parent: 41c0…", "digest: d93b…"]].flatMap(([h, p, d], i) => [
    box(8 + i * 330, 10, 290, 190, h, ["digest đầu vào", "dữ kiện quan sát", p, d], "soft"), i < 2 ? arrow([[300 + i * 330, 105], [334 + i * 330, 105]]) : ""]),
  arrow([[960, 105], [988, 105]]),
  box(992, 10, 200, 190, "Đầu chuỗi", ["digest cuối", "và số bản ghi"], "main"),
  arrow([[1092, 202], [1092, 246]]),
  box(612, 250, 580, 116, "Checkpoint ký ML-DSA-87", ["khóa ký không nằm trong cơ sở dữ liệu", "tệp checkpoint cất ở nơi chỉ ghi thêm"], "dark"),
  box(8, 250, 580, 116, "Digest của một bản ghi", ["SHA-256 trên JSON đã sắp khóa,", "gồm cả digest của bản ghi trước"], "plain"),
  ...[["Sửa một bản ghi", "digest không khớp"], ["Xóa ở giữa", "parent không khớp"], ["Cắt đuôi", "thiếu so với checkpoint"], ["Dựng lại cả chuỗi", "khác digest đã ký"]].map(([h, b], i) => box(8 + i * 299, 398, 287, 112, h, [b], "hot")),
].join("")];

F["llm-boundary"] = [1200, 500, [
  box(8, 90, 240, 210, "Bằng chứng", ["mã lý do, số đo", "ID bằng chứng", "văn bản tự do"], "soft"),
  arrow([[250, 195], [284, 195]]),
  box(288, 90, 250, 210, "Lọc đầu vào", ["chỉ token không có", "khoảng trắng", "chữ tự do bị thay", "bằng độ dài"], "main"),
  dashed(566, 30, 566, 360), dashed(806, 30, 806, 360), label(686, 30, "ngoài biên B3", { color: HOT }),
  arrow([[540, 195], [582, 195]]),
  box(586, 110, 200, 170, "LLM", ["viết lời", "giải thích"], "hot"),
  arrow([[788, 195], [828, 195]]),
  box(832, 60, 360, 270, "Kiểm tra đầu ra", ["đúng schema, không trường thừa", "ID bằng chứng có thật", "CVE, CWE có trong bằng chứng", "không có liên kết", "không hạ mức, không bác bỏ"], "main"),
  arrow([[930, 332], [930, 384]]), label(942, 366, "đạt", { anchor: "start" }),
  arrow([[1110, 332], [1110, 384]], { color: HOT }), label(1100, 366, "không đạt", { anchor: "end", color: HOT }),
  box(832, 388, 170, 100, "Hiển thị", ["cạnh kết luận"], "soft"),
  box(1022, 388, 170, 100, "Thử lại 1 lần", ["rồi câu cố định"], "hot", { bs: 21 }),
  box(8, 388, 800, 100, "Trạng thái, mức độ, độ tin cậy, cổng phát hành", ["LLM không có đường ghi vào các trường này"], "dark"),
].join("")];

F["java-analysis"] = [1200, 590, [
  box(8, 10, 470, 330, "Mã nguồn (không chạy)", ["byte[] seal(key, data) {", "  return run(ENCRYPT_MODE,", "             key, data); }", "byte[] open(key, data) {", "  return run(DECRYPT_MODE,", "             key, data); }", "run(mode, k, d) {", "  c = getInstance(\"D\" + \"ES\");", "  c.init(mode, k); … }"], "gray", { mono: true, bs: 19, left: true, top: true }),
  arrow([[480, 80], [522, 80]]),
  box(526, 10, 320, 144, "1. Mở từng lời gọi", ["đúng đối số ở nơi gọi", "sâu tối đa 14 tầng"], "soft"),
  arrow([[848, 80], [888, 80]]),
  box(892, 10, 300, 144, "2. Tập khả năng", ["\"D\" + \"ES\" = {\"DES\"}", "k = {không rõ}"], "soft"),
  arrow([[1042, 156], [1042, 194]]),
  box(892, 198, 300, 142, "3. Mô hình JCA", ["DES: thuật toán yếu,", "nhớ nơi tạo Cipher"], "main"),
  arrow([[890, 269], [850, 269]]),
  box(526, 198, 320, 142, "4. Gặp init(mode, …)", ["ghi hướng dùng ngược", "về nơi tạo Cipher"], "main"),
  arrow([[686, 342], [686, 384]]),
  box(8, 388, 380, 110, "Chỉ thấy giải mã", ["Ghi nhận, không phải lỗi"], "plain"),
  box(410, 388, 380, 110, "Có mã hóa (ví dụ này)", ["KN031, để người xác minh"], "hot"),
  box(812, 388, 380, 110, "Có lần dùng không rõ", ["vẫn để mở"], "plain"),
  arrow([[600, 342], [600, 364], [198, 364], [198, 384]]), arrow([[770, 342], [770, 364], [1002, 364], [1002, 384]]),
  box(8, 516, 1184, 64, "", ["Hai nhánh gặp nhau thì hợp hai tập khả năng. Giá trị không rõ không sinh phát hiện."], "gray"),
].join("")];

F["gate-logic"] = [1200, 520, [
  box(8, 10, 260, 200, "Phát hiện", ["mã nguồn, PCAP,", "telemetry, SBOM,", "log, cấu hình"], "soft"),
  arrow([[270, 110], [306, 110]]),
  box(310, 10, 270, 200, "Mười hai họ điểm yếu", ["gộp bằng chứng", "cùng loại; hai nguồn", "thì tin hơn"], "soft"),
  arrow([[582, 110], [618, 110]]),
  box(622, 10, 280, 200, "16 kiểm tra", ["vi phạm, chờ duyệt,", "thiếu đầu vào,", "một phần, đạt"], "main"),
  arrow([[904, 110], [940, 110]]),
  box(944, 10, 248, 200, "Mâu thuẫn", ["năm cặp nguồn", "không thể cùng đúng"], "hot"),
  arrow([[762, 212], [762, 254]]), arrow([[1068, 212], [1068, 234], [800, 234], [800, 254]]),
  box(310, 258, 882, 74, "Cổng: hàm cố định, LLM không tham gia", [], "dark"),
  arrow([[450, 334], [450, 374]]), arrow([[751, 334], [751, 374]]), arrow([[1050, 334], [1050, 374]]),
  box(310, 378, 280, 130, "FAIL", ["có vi phạm hoặc", "chuỗi bằng chứng hỏng"], "hot"),
  box(611, 378, 280, 130, "CONDITIONAL", ["còn việc chưa rõ,", "liệt kê từng việc"], "plain"),
  box(912, 378, 280, 130, "PASS", ["mọi mục đạt,", "vẫn cần người ký"], "soft"),
  box(8, 258, 260, 250, "Phần chưa đọc", ["phiên không giải mã,", "tệp lỗi, thư viện", "không ghim bản:", "đẩy kiểm tra xuống", "“một phần”"], "gray"),
  arrow([[270, 300], [288, 300], [288, 234], [700, 234], [700, 212]]),
].join("")];

(async () => {
  fs.mkdirSync(OUT, { recursive: true });
  const browser = await chromium.launch();
  const page = await browser.newPage({ deviceScaleFactor: 2 });
  let bad = 0;
  for (const [name, [w, h, body]] of Object.entries(F)) {
    await page.setViewportSize({ width: w, height: h });
    await page.setContent(`<body style="margin:0;background:#fff"><svg xmlns="http://www.w3.org/2000/svg" width="${w}" height="${h}" font-family="Carlito, Calibri, sans-serif"><defs>${[["a", INK], ["ah", HOT]].map(([id, c]) => `<marker id="${id}" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="5.5" markerHeight="5.5" orient="auto"><path d="M0,0L10,5L0,10z" fill="${c}"/></marker>`).join("")}</defs>${body}</svg></body>`);
    const over = await page.evaluate(([W, H]) => [...document.querySelectorAll("text")].filter((t) => {
      const b = t.getBBox();
      if (b.x < 0 || b.y < -4 || b.x + b.width > W || b.y + b.height > H + 6) return true;
      if (!t.dataset.in) return false;
      const r = document.getElementById(t.dataset.in).getBBox();
      return b.width && (b.x < r.x + 6 || b.x + b.width > r.x + r.width - 6 || b.y < r.y || b.y + b.height > r.y + r.height + 2);
    }).map((t) => t.textContent), [w, h]);
    if (over.length) { bad = 1; console.error(name, "overflow:", over); }
    await page.screenshot({ path: path.join(OUT, `${name}.png`) });
  }
  await browser.close();
  process.exit(bad);
})();
