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
const label = (x, y, t, o = {}) => `<text x="${x}" y="${y}" font-size="${o.size || 21}" font-weight="${o.bold ? 700 : 400}" fill="${o.color || MUTED}" text-anchor="${o.anchor || "middle"}" stroke="#fff" stroke-width="4" paint-order="stroke">${esc(t)}</text>`;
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
  ...[["Mã nguồn", "Python, Java, JS, TS"], ["PCAP, TLS key log", "nhiều lần chạy"], ["Telemetry, kết quả test", "JSONL, JUnit XML"], ["Cấu hình, khóa, SBOM", "KMS export, lockfile"], ["Hạ tầng, chứng chỉ", "Terraform, K8s, PKI"], ["Log truy cập khóa", "CloudTrail, Vault, auditd"]]
    .flatMap(([h, b], i) => [box(10, 14 + i * 82, 262, 74, h, [b], "hot", { hs: 23, bs: 20 }), arrow([[274, 51 + i * 82], [334, 51 + i * 82]])]),
  box(338, 14, 250, 484, "Đọc và chuẩn hóa", ["Giới hạn kích thước", "Nhận loại tệp", "Không chạy đầu vào", "Bí mật thành HMAC", "", "Tám bộ phân tích", "Mã nguồn, PCAP,", "telemetry, cấu hình,", "khóa, phụ thuộc,", "hạ tầng, log"], "soft"),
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
  ["Phân tích", [["Mã nguồn", "analyzer.py, py_*.py,", "java/, js/, misuse.py"], ["PCAP, telemetry", "capture/,", "telemetry.py, rng/"], ["CVE, log", "deps/,", "hunt/"], ["Cấu hình, hạ tầng", "config_scan.py, posture/,", "keylifecycle.py"]], "soft"],
  ["Kết luận", [["55 luật", "rules.py"], ["Khai thác được không", "exploitability.py"], ["Dữ kiện quanh dòng mã", "source_facts.py"]], "main"],
  ["Bằng chứng", [["Chuỗi băm", "storage.py"], ["Chữ ký", "checkpoint.py"], ["Fingerprint HMAC", "evidence.py"]], "dark"],
].flatMap(([head, cells, kind], i) => {
  const y = 8 + i * 116;
  return [box(8, y, 190, 100, head, [], kind),
    ...cells.map(([h, ...b], j) => { const w = (976 + 14) / cells.length; return box(214 + j * w, y, w - 14, 100, h, b, "plain", b.length > 1 ? { hs: 22, bs: 19 } : {}); }),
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
    ["4. Tĩnh", ["mã, cấu hình,", "khóa, hạ tầng"]], ["5. Lúc chạy", ["PCAP, telemetry,", "kết quả test"]], ["6. CVE", ["đúng phiên bản,", "cờ KEV"]], ["7. Săn tìm", ["log, baseline,", "ATT&CK"]],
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

// the central technique: one nonce coming back under one key, and where the two events differ
F["nonce-state"] = [1200, 590, [
  box(8, 10, 262, 140, "Lần chạy 1", ["khóa K", "nonce 1, 2, 3"], "hot"),
  box(8, 190, 262, 140, "Lần chạy 2", ["vẫn khóa K, bộ đếm", "về 0: nonce 1, 2, 3"], "hot"),
  arrow([[139, 152], [139, 186]], { color: HOT }), label(152, 176, "khởi động lại", { anchor: "start", color: HOT }),
  arrow([[272, 80], [310, 80]]), arrow([[272, 260], [310, 260]]),
  box(314, 10, 268, 320, "Ghi, không giữ nonce", ["recorder.py bọc quanh", "đối tượng AEAD của", "dịch vụ, chỉ ghi ra:", "HMAC(nonce), mã khóa,", "thiết bị, lần khởi động,", "tiến trình"], "soft"),
  arrow([[584, 170], [618, 170]]),
  box(622, 10, 262, 320, "Bảng tra", ["khóa của bảng:", "(mã khóa, HMAC nonce)", "giá trị: các sự kiện", "", "hai sự kiện trở lên", "là nonce đã lặp"], "main"),
  arrow([[886, 170], [920, 170]]),
  box(924, 10, 268, 320, "Hai sự kiện khác nhau", ["ở điểm nào?", "", "So thiết bị,", "lần khởi động,", "tiến trình"], "soft"),
  arrow([[1058, 332], [1058, 356], [140, 356], [140, 382]]), arrow([[444, 356], [444, 382]]), arrow([[752, 356], [752, 382]]), arrow([[1058, 356], [1058, 382]]),
  ...[["Không khác: KN004", "nonce sinh ngoài", "vòng lặp", "plain"], ["Lần khởi động: KN026", "bộ đếm chỉ nằm", "trong RAM", "hot"], ["Tiến trình: KN026", "fork sao chép", "trạng thái bộ sinh", "plain"], ["Thiết bị: KN026", "ảnh máy", "bị nhân bản", "plain"]]
    .map(([h, a, b, k], i) => box(8 + i * 303, 386, 275, 122, h, [a, b], k)),
  box(8, 526, 1184, 54, "", ["Với PCAP có thêm bản mã để so: trùng cả bản mã là gói gửi lại, bỏ qua; khác bản mã mới là lặp thật."], "gray"),
].join("")];

F["sequence"] = [1200, 820, (() => {
  const X = { u: 110, a: 345, o: 590, p: 840, s: 1085 }, out = [];
  const life = (x) => `<line x1="${x}" y1="82" x2="${x}" y2="806" stroke="${LINE}" stroke-width="2.4" stroke-dasharray="6 6"/>`;
  Object.values(X).forEach((x) => out.push(life(x)));
  [["u", "Người dùng", "web, API", "hot"], ["a", "API", "app.py", "soft"], ["o", "Điều phối", "assessment, bundle", "main"], ["p", "Bộ phân tích", "tám loại", "soft"], ["s", "Kho bằng chứng", "storage.py", "dark"]]
    .forEach(([k, h, b, kind]) => out.push(box(X[k] - 105, 6, 210, 76, h, [b], kind, { hs: 23, bs: 19 })));
  const back = (x, y, w) => `<rect x="${x}" y="${y}" width="${w}" height="28" fill="#fff" opacity="0.94"/>`;
  const msg = (from, to, y, t) => { const a = X[from], b = X[to], d = Math.sign(b - a), w = t.length * 9.6; out.push(back((a + b) / 2 - w / 2, y - 32, w), label((a + b) / 2, y - 10, t, { color: INK, size: 20 }), arrow([[a + 4 * d, y], [b - 4 * d, y]])); };
  const self = (k, y, lines) => out.push(box(X[k] - 118, y, 236, 18 + lines.length * 27, "", lines, "gray", { bs: 20 }));
  msg("u", "a", 122, "gói bằng chứng");
  msg("a", "o", 150, "kiểm token, chuyển tệp");
  self("o", 164, ["giải nén có giới hạn", "đọc target.yaml", "nhận loại từng tệp"]);
  msg("o", "s", 302, "nhật ký: được chạy, hoặc từ chối và dừng");
  msg("o", "p", 346, "mỗi loại một lần");
  msg("p", "s", 390, "phát hiện, bằng chứng");
  msg("p", "o", 434, "mã lần quét, độ phủ");
  msg("o", "s", 478, "lưu lần đánh giá, kèm digest vào chuỗi");
  msg("s", "o", 524, "đọc lại mọi phát hiện, kiểm chuỗi băm");
  self("o", 538, ["hợp nhất, mâu thuẫn", "16 kiểm tra, cổng"]);
  msg("o", "u", 652, "PASS, CONDITIONAL hoặc FAIL, kèm việc còn lại");
  out.push(dashed(12, 676, 1188, 676), label(1186, 700, "sau khi đọc báo cáo", { color: HOT, anchor: "end" }));
  msg("u", "o", 738, "duyệt: tên và lý do");
  msg("o", "s", 782, "FAIL thì từ chối; còn lại ghi vào chuỗi");
  return out.join("");
})()];

F["deployment"] = [1200, 560, [
  box(8, 60, 236, 116, "Trình duyệt, API", ["token hoặc cookie", "HttpOnly"], "hot"),
  box(8, 330, 236, 116, "CI", ["keynonce-guard ci", "SARIF, mã thoát"], "hot"),
  `<rect x="318" y="10" width="560" height="452" rx="12" fill="#fff" stroke="${MAIN}" stroke-width="2.4"/>`,
  label(338, 42, "Một container hoặc một máy, một tiến trình Python", { anchor: "start", bold: true, color: MAIN, size: 22 }),
  box(338, 60, 520, 96, "FastAPI", ["mở ra ngoài 127.0.0.1 mà thiếu token thì không khởi động"], "soft", { bs: 20 }),
  arrow([[598, 158], [598, 184]]),
  box(338, 188, 520, 116, "Lõi dùng chung", ["phân tích, hợp nhất, cổng", "không chạy tệp được nộp"], "main"),
  arrow([[598, 306], [598, 332]]),
  box(338, 336, 520, 110, "SQLite trên ổ gắn ngoài", ["phát hiện, chuỗi bằng chứng, nhật ký", "không có khóa, nonce hay mã nguồn"], "dark"),
  arrow([[246, 108], [334, 108]]), arrow([[246, 388], [282, 388], [282, 246], [334, 246]]),
  box(956, 60, 236, 116, "OSV, CISA KEV", ["gửi tên, phiên bản", "thư viện"], "soft"),
  box(956, 194, 236, 104, "LLM", ["mặc định tắt"], "hot"),
  box(956, 330, 236, 116, "Khóa ký ML-DSA-87", ["tệp riêng, không", "nằm trong DB"], "dark"),
  arrow([[860, 212], [914, 212], [914, 118], [952, 118]]), arrow([[860, 246], [952, 246]]), arrow([[954, 388], [862, 388]]),
  box(8, 480, 1184, 70, "", ["Docker: người dùng 10001, hệ tệp chỉ đọc, bỏ mọi capability, 2 GB RAM, 64 tiến trình. KNG_OFFLINE: không gọi ra ngoài."], "gray", { bs: 21 }),
].join("")];

F["cve-matching"] = [1200, 480, [
  ...[["1. SBOM, lockfile", ["requirements, npm,", "go.mod, pom.xml,", "CycloneDX, SPDX"], "hot"], ["2. Định danh PURL", ["hệ, tên, phiên bản;", "không ghim bản:", "chưa kiểm tra"], "soft"], ["3. Hỏi OSV", ["lấy advisory ứng viên", "lưu URL, SHA-256,", "ngày; hạn một ngày"], "soft"], ["4. Tự so phiên bản", ["introduced, fixed,", "last_affected; PEP 440", "hoặc theo từng phần"], "main"]]
    .flatMap(([h, b, k], i) => [box(8 + i * 303, 10, 275, 170, h, b, k), i < 3 ? arrow([[285 + i * 303, 95], [307 + i * 303, 95]]) : ""]),
  arrow([[1054, 182], [1054, 226]]), arrow([[1054, 204], [140, 204], [140, 226]]),
  box(812, 230, 380, 128, "Nằm trong dải", ["có trong CISA KEV thì lên mức", "nghiêm trọng nhất"], "hot"),
  arrow([[810, 294], [774, 294]]),
  box(420, 230, 350, 128, "KN019 hoặc KN020", ["CVE, bản đã vá, nguồn", "chờ người xem"], "dark"),
  box(8, 230, 350, 128, "Ngoài dải", ["không báo, vẫn đếm", "là đã kiểm tra"], "plain"),
  box(8, 382, 1184, 88, "Độ phủ quyết định kiểm tra C12", ["Thiếu mạng, advisory tải lỗi hoặc thư viện không ghim phiên bản: C12 chỉ đạt một phần, cổng không cho PASS."], "gray", { hs: 22 }),
].join("")];

F["hunting"] = [1200, 520, [
  box(8, 10, 262, 250, "Bảy định dạng log", ["CloudTrail", "Azure Key Vault", "GCP Audit, Vault", "auditd", "Sysmon JSON, XML"], "hot"),
  arrow([[272, 135], [308, 135]]),
  box(312, 10, 262, 250, "Một kiểu sự kiện", ["ai", "làm gì", "tài nguyên nào", "được hay bị từ chối", "lúc nào, từ vùng nào"], "soft"),
  arrow([[576, 135], [612, 135]]),
  box(616, 10, 270, 250, "Baseline", ["người dùng khai,", "hoặc học từ nửa đầu", "của log; khi đó chỉ", "xét nửa sau"], "soft"),
  arrow([[888, 135], [924, 135]]),
  box(928, 10, 264, 250, "Giả thuyết", ["kèm ID sự kiện, ATT&CK", "tài nguyên thành HMAC", "luôn chờ người xem", "không tự gây FAIL"], "dark"),
  arrow([[751, 262], [751, 304]]), arrow([[1060, 304], [1060, 264]]),
  label(764, 290, "xét năm luật", { anchor: "start" }),
  ...[["KN021", "tài khoản, vùng", "ngoài baseline"], ["KN022", "10 secret", "trong 5 phút"], ["KN023", "3 lần bị từ chối", "rồi thành công"], ["KN024", "hủy khóa, không", "phải tự động hóa"], ["KN025", "tiến trình lạ mở", "tệp khóa riêng"]]
    .map(([h, a, b], i) => box(8 + i * 239, 308, 228, 124, h, [a, b], "main")),
  box(8, 452, 1184, 58, "", ["KN022 dùng cửa sổ trượt hai con trỏ: mỗi sự kiện vào và ra đúng một lần, nên chi phí là tuyến tính sau khi sắp."], "gray"),
].join("")];

F["blind-protocol"] = [1200, 470, [
  ...[["1. Đóng băng mã", ["ghi SHA-256 của", "bộ phân tích"], "main"], ["2. Công bố tiêu chí", ["thế nào là đúng,", "commit lên GitHub"], "main"], ["3. Rút mẫu", ["gói hoặc capture", "chưa từng dùng"], "soft"], ["4. Gán nhãn", ["trước khi biết", "kết quả, khóa băm"], "soft"]]
    .flatMap(([h, b, k], i) => [box(8 + i * 303, 10, 275, 130, h, b, k), i < 3 ? arrow([[285 + i * 303, 75], [307 + i * 303, 75]]) : ""]),
  arrow([[1054, 142], [1054, 186]]),
  box(917, 190, 275, 130, "5. Chạy một lần", ["không xem trước,", "không chỉnh"], "dark"),
  arrow([[915, 255], [893, 255]]),
  box(614, 190, 275, 130, "6. Đọc tay", ["từng phát hiện,", "đối chiếu mã gốc"], "soft"),
  arrow([[612, 255], [590, 255]]),
  box(311, 190, 275, 130, "7. Công bố", ["cả khi kết quả kém", "hơn vòng trước"], "soft"),
  arrow([[309, 255], [287, 255]]),
  box(8, 190, 275, 130, "Sửa công cụ", ["mẫu này thành dữ liệu", "phát triển"], "hot"),
  arrow([[145, 188], [145, 144]], { color: HOT }), label(158, 172, "vòng mới, mẫu mới", { anchor: "start", color: HOT }),
  box(8, 350, 1184, 110, "Hai thước đo riêng", ["Bắt được bao nhiêu lỗi: cấy lỗi vào vị trí thật. Có phải điểm yếu thật: đọc các phát hiện trên mã gốc.", "Người chấm vẫn là nhóm, chưa có bên độc lập."], "gray"),
].join("")];

// --- charts: every number is read from docs/evidence, none is typed here
const evidence = (name) => JSON.parse(fs.readFileSync(path.join(__dirname, "..", "evidence", name + ".json"), "utf8"));
const GOOD = "#0B7A5E", GRID = "#DCE5E1", REST = "#A9B8B3";
const vn = (v) => String(v).replace(/\B(?=(\d{3})+(?!\d))/g, ".");
const pct = (v) => `${Math.round(100 * v)}%`;
function wilson(hit, of) {
  const z = 1.96, p = hit / of, d = 1 + z * z / of, mid = (p + z * z / (2 * of)) / d;
  const half = z * Math.sqrt(p * (1 - p) / of + z * z / (4 * of * of)) / d;
  return [Math.max(0, mid - half), Math.min(1, mid + half)];
}
const gridline = (x, y1, y2) => `<line x1="${x}" y1="${y1}" x2="${x}" y2="${y2}" stroke="${GRID}" stroke-width="1.6"/>`;
const bar = (x, y, w, h, c) => (w < 1 ? ""
  : `<path d="M${x},${y}h${Math.max(0, w - 5)}q5,0 5,5v${h - 10}q0,5 -5,5h${-Math.max(0, w - 5)}z" fill="${c}"/>`);

F["blind-results"] = [1200, 520, (() => {
  const py = evidence("held-out-benchmark").sets.H.mutation_in_scope.frozen_analyzer, weak = evidence("exploitability").all_rounds;
  const box5 = evidence("blackbox-captures").blind_total, cap = evidence("blind-exploitability").last_code_measured;
  const java = evidence("blind-java-round-3"), js = evidence("blind-js-round-3").results, posture = evidence("blind-posture-round-2");
  const planted = Object.entries(posture.planted.by_operator);
  const rows = [
    ["PCAP", [box5.found, box5.expected], [cap.really_exploitable, cap.claimed_exploitable]],
    ["Hạ tầng, chứng chỉ", [planted.filter(([k]) => k.endsWith("detected")).reduce((a, [, v]) => a + v, 0), posture.planted.sites], [posture.read_by_hand.total.likely_real, posture.read_by_hand.total.likely]],
    ["Python", [py.detected, py.total], [weak.really_exploitable, weak.claimed_exploitable]],
    ["Java", [java.recall_planted.zeros.in_scope_key_and_nonce.hits, java.recall_planted.zeros.in_scope_key_and_nonce.total], [java.precision.real_weakness.hits, java.precision.real_weakness.total]],
    ["JavaScript", [js.recall_planted["zeros_nonce+key"].hit, js.recall_planted["zeros_nonce+key"].of], [js.precision.real_weakness_open.hit, js.precision.real_weakness_open.of]],
  ];
  const out = [], top = 96, step = 76, W = 300;
  [[222, "Bắt được bao nhiêu lỗi", GOOD, 1], [712, "Phát hiện là điểm yếu thật", HOT, 2]].forEach(([x0, title, color, col]) => {
    out.push(label(x0, 34, title, { anchor: "start", bold: true, color: INK, size: 24 }));
    [0, 0.25, 0.5, 0.75, 1].forEach((v) => out.push(gridline(x0 + v * W, 60, top + 5 * step - 24), label(x0 + v * W, top + 5 * step + 4, pct(v), { size: 19 })));
    rows.forEach((row, i) => {
      const [hit, of] = row[col], [lo, hi] = wilson(hit, of), y = top + i * step;
      out.push(`<line x1="${x0 + lo * W}" y1="${y}" x2="${x0 + hi * W}" y2="${y}" stroke="${color}" stroke-width="5" stroke-linecap="round" opacity="0.45"/>`,
        `<circle cx="${x0 + (hit / of) * W}" cy="${y}" r="10" fill="${color}" stroke="#fff" stroke-width="2.5"/>`,
        label(x0 + W + 22, y - 1, pct(hit / of), { anchor: "start", bold: true, color: INK, size: 23 }),
        label(x0 + W + 22, y + 22, `${vn(hit)}/${vn(of)}`, { anchor: "start", size: 18 }));
    });
  });
  rows.forEach(([name], i) => out.push(label(200, top + i * step + 7, name, { anchor: "end", color: INK, size: 22 })));
  out.push(label(12, 510, "Vạch là khoảng tin cậy 95%. Hai cột là hai phép đo riêng, không nhân với nhau.", { anchor: "start", size: 19 }));
  return out.join("");
})()];

F["tool-comparison"] = [1200, 430, (() => {
  const file = evidence("python-benchmark"), first = file.first_run_before_reading_any_case.pycryptobench;
  const rows = [...Object.entries(file.pycryptobench.published_results_same_files).map(([k, v]) => [k, v.tp]), ["KeyNonce Guard, lần đầu", first.tp]].sort((a, b) => b[1] - a[1]);
  const total = first.tp + first.fn, x0 = 280, W = 800, out = [];
  [0, 27, 54, 81, 108].forEach((v) => out.push(gridline(x0 + (v / total) * W, 14, 14 + rows.length * 56), label(x0 + (v / total) * W, 40 + rows.length * 56, String(v), { size: 19 })));
  rows.forEach(([name, tp], i) => {
    const own = name.startsWith("KeyNonce"), y = 24 + i * 56;
    out.push(label(x0 - 16, y + 24, name, { anchor: "end", color: INK, bold: own, size: 22 }), bar(x0, y, (tp / total) * W, 34, own ? GOOD : REST), label(x0 + (tp / total) * W + 12, y + 25, String(tp), { anchor: "start", color: INK, bold: own, size: 23 }));
  });
  out.push(label(x0, 420, `Số lỗi bắt được trong ${total} lỗi. Không công cụ nào báo nhầm trên ${first.tn} tệp đúng.`, { anchor: "start", size: 19 }));
  if (Object.values(file.pycryptobench.published_results_same_files).some((v) => v.fp) || first.fp) throw new Error("tool-comparison: the note about false alarms is wrong");
  return out.join("");
})()];

F["rules-vs-models"] = [1200, 560, (() => {
  const rng = evidence("rng-evaluation"), arms = evidence("hunt-anomaly-comparison").synthetic_cases.arms, ml = rng.ml_heldout;
  const groups = [
    ["E1: lỗi trạng thái của khóa và nonce", [["Luật", rng.rules_binary_heldout], ["Kiểm định SP 800-90B", rng.statistics_heldout.scenario_level], ["Random Forest, thống kê", ml.random_forest_statistical_features], ["Random Forest, trạng thái", ml.random_forest_invariant_features]]],
    ["E6: săn tìm trên log", [["Luật", arms.rules], ["Isolation Forest", arms.isolation_forest], ["Láng giềng gần nhất", arms.nearest_neighbour]]],
  ];
  const out = [], W = 280, A = 300, B = 760;
  out.push(label(A, 30, "Bắt được lỗi hoặc tấn công", { anchor: "start", bold: true, color: INK, size: 23 }), label(B, 30, "Báo nhầm trên đối chứng", { anchor: "start", bold: true, color: INK, size: 23 }));
  let y = 46;
  for (const [title, rows] of groups) {
    out.push(label(12, y + 26, title, { anchor: "start", bold: true, color: MAIN, size: 21 }));
    y += 42;
    [A, B].forEach((x) => [0, 0.5, 1].forEach((v) => out.push(gridline(x + v * W, y, y + rows.length * 50))));
    rows.forEach(([name, m]) => {
      const bad = m.tp + m.fn, fine = m.fp + m.tn;
      out.push(label(A - 16, y + 30, name, { anchor: "end", color: INK, bold: name === "Luật", size: 21 }),
        bar(A, y + 10, (m.tp / bad) * W, 28, GOOD), label(A + (m.tp / bad) * W + 12, y + 32, `${m.tp}/${bad}`, { anchor: "start", color: INK, size: 21 }),
        bar(B, y + 10, (m.fp / fine) * W, 28, HOT), label(B + (m.fp / fine) * W + 12, y + 32, `${m.fp}/${fine}`, { anchor: "start", color: INK, size: 21 }));
      y += 50;
    });
    y += 14;
  }
  [A, B].forEach((x) => [0, 0.5, 1].forEach((v) => out.push(label(x + v * W, y + 10, pct(v), { size: 18 }))));
  out.push(label(12, 552, "Dữ liệu và luật do cùng một nhóm viết, nên 12/12 và 13/13 chỉ kiểm chứng thiết kế.", { anchor: "start", size: 19 }));
  return out.join("");
})()];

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
    await page.pdf({ path: path.join(OUT, `${name}.pdf`), width: `${w}px`, height: `${h}px`, printBackground: true, pageRanges: "1" });
  }
  await browser.close();
  process.exit(bad);
})();
