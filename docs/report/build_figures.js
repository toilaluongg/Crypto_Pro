// Draw the figures (figures/*.pdf and *.png): node docs/report/build_figures.js
// Needs playwright with chromium. Numbers come from docs/evidence. Overflowing text is an error.
const fs = require("fs");
const path = require("path");
const { chromium } = require("playwright");

const OUT = path.join(__dirname, "figures"), EV = path.join(__dirname, "..", "evidence");
const R = JSON.parse(fs.readFileSync(path.join(EV, "results.json"), "utf8"));
const CAT = JSON.parse(fs.readFileSync(path.join(EV, "failures.json"), "utf8"));
const INK = "#17202b", SOFT = "#5a6675", LINE = "#dce1e7", BLUE = "#257de0", ORANGE = "#f47230", GRAY = "#aab4bf";
const esc = (t) => String(t).replace(/&/g, "&amp;").replace(/</g, "&lt;");
const vi = (x, d = 1) => x.toLocaleString("vi", { minimumFractionDigits: d, maximumFractionDigits: d });
const pct = (x) => vi(100 * x) + "%";
let n = 0;

const text = (x, y, t, o = {}) => `<text x="${x}" y="${y}" font-size="${o.size || 19}" font-weight="${o.bold ? 700 : 400}" fill="${o.color || INK}" text-anchor="${o.anchor || "start"}" ${o.in ? `data-in="${o.in}"` : ""}>${esc(t)}</text>`;
const line = (x1, y1, x2, y2, c = LINE, w = 1) => `<line x1="${x1}" y1="${y1}" x2="${x2}" y2="${y2}" stroke="${c}" stroke-width="${w}"/>`;
// a bar whose far end is rounded
const bar = (x, y, w, h, c) => w < 5 ? `<rect x="${x}" y="${y}" width="${Math.max(w, 1)}" height="${h}" fill="${c}"/>`
  : `<path d="M${x},${y}h${w - 4}a4,4 0 0 1 4,4v${h - 8}a4,4 0 0 1 -4,4h${4 - w}z" fill="${c}"/>`;
const whisker = (x, y, a, b, w) => line(x + a * w, y, x + b * w, y, INK, 1.4) + line(x + a * w, y - 4, x + a * w, y + 4, INK, 1.4) + line(x + b * w, y - 4, x + b * w, y + 4, INK, 1.4);

function box(x, y, w, h, head, lines, kind) {
  const [fill, stroke, color] = { plain: ["#f6f7f9", "#c5ced8", INK], model: ["#e5f0fc", BLUE, INK], proof: [INK, INK, "#fff"], end: ["#fff", "#c5ced8", INK] }[kind];
  const id = `b${n++}`, step = 25, total = 24 + lines.length * step;
  let at = y + (h - total) / 2 + 20, s = `<rect id="${id}" x="${x}" y="${y}" width="${w}" height="${h}" rx="9" fill="${fill}" stroke="${stroke}" stroke-width="1.5"/>`;
  s += text(x + w / 2, at, head, { bold: true, size: 21, anchor: "middle", color, in: id });
  for (const l of lines) s += text(x + w / 2, at += step, l, { anchor: "middle", color, in: id, size: 18 });
  return s;
}
const arrow = (...p) => `<polyline points="${p.map((q) => q.join(",")).join(" ")}" fill="none" stroke="${INK}" stroke-width="2" marker-end="url(#a)"/>`;

const F = {};
F.pipeline = [1180, 400, [
  box(8, 90, 190, 130, "Dữ liệu", ["JSON, CSV, XML,", "YAML hoặc log"], "plain"), arrow([198, 155], [236, 155]),
  box(240, 90, 190, 130, "Đọc thành cột", ["tên cột,", "danh sách giá trị"], "plain"), arrow([430, 155], [468, 155]),
  box(472, 90, 220, 130, "Qwen đã tinh chỉnh", ["xếp hạng 27 lỗi,", "chọn cột cho vai trò"], "model"), arrow([692, 155], [730, 155]),
  box(734, 90, 220, 130, "Tấn công thật", ["tìm bí mật,", "kiểm đẳng thức"], "proof"),
  arrow([954, 130], [974, 130], [974, 50], [990, 50]), arrow([954, 155], [990, 155]), arrow([954, 180], [974, 180], [974, 262], [990, 262]),
  box(994, 8, 178, 84, "Đã chứng minh", ["khớp"], "end"), box(994, 113, 178, 84, "Nghi ngờ", ["mô hình rất chắc"], "end"), box(994, 218, 178, 84, "Không thấy lỗi", ["còn lại"], "end"),
  arrow([335, 220], [335, 340], [844, 340], [844, 226]), box(472, 302, 220, 78, "Vét cạn", ["khi mô hình chưa tìm ra"], "plain"),
].join("")];

const runFile = (r) => path.join(EV, "training", r, "log.jsonl");
if (fs.existsSync(runFile(R.main))) F.loss = [1100, 400, (() => {
  const log = fs.readFileSync(runFile(R.main), "utf8").trim().split("\n").map((x) => JSON.parse(x));
  const X = 70, W = 980, Y = 30, H = 310, top = 3, max = log[log.length - 1].step;
  const px = (s) => X + (s / max) * W, py = (v) => Y + H - (Math.min(v, top) / top) * H;
  const out = [0, 1, 2, 3].map((v) => line(X, py(v), X + W, py(v)) + text(X - 12, py(v) + 6, v, { anchor: "end", color: SOFT, size: 17 }));
  const smooth = [];
  for (let i = 0; i < log.length; i += 15) { const part = log.slice(i, i + 15); smooth.push([px(part[part.length >> 1].step), py(part.reduce((a, b) => a + b.loss, 0) / part.length)]); }
  out.push(`<polyline points="${smooth.map((p) => p.join(",")).join(" ")}" fill="none" stroke="${GRAY}" stroke-width="2"/>`);
  const dev = log.filter((x) => x.dev_loss != null);
  dev.forEach((x) => out.push(`<circle cx="${px(x.step)}" cy="${py(x.dev_loss)}" r="5" fill="${BLUE}" stroke="#fff" stroke-width="2"/>`));
  for (let s = 0; s <= max; s += 500) out.push(text(px(s), Y + H + 26, vi(s, 0), { anchor: "middle", color: SOFT, size: 17 }));
  out.push(text(X + W / 2, Y + H + 54, "Bước", { anchor: "middle", color: SOFT, size: 17 }));
  out.push(line(820, 50, 850, 50, GRAY, 2), text(860, 56, "Huấn luyện"), `<circle cx="835" cy="80" r="5" fill="${BLUE}"/>`, text(860, 86, "Dev"));
  return out.join("");
})()];

const METHODS = [["names", "Theo tên"], ["force", "Vét cạn"], ["tfidf", "TF-IDF"], ["base", "Qwen gốc"], ["label", "Qwen tinh chỉnh"], ["proof", "Qwen + chứng minh"], ["both", "Qwen + chứng minh + vét cạn"]];
if (R.sets.t1 && METHODS.every(([m]) => R.sets.t1[m])) F.results = [1180, 420, (() => {
  const out = [], W = 200;
  [["t1", "T1: cùng kiểu"], ["t2", "T2: tên, bố cục lạ"], ["t3", "T3: cỡ khóa lạ"]].forEach(([set, title], j) => {
    const X = 270 + j * 305;
    out.push(text(X, 28, title, { bold: true }));
    [0, 0.5, 1].forEach((v) => out.push(line(X + v * W, 44, X + v * W, 380), text(X + v * W, 405, pct(v).replace(",0", ""), { anchor: "middle", color: SOFT, size: 16 })));
    METHODS.forEach(([m, name], i) => {
      const y = 54 + i * 47, x = R.sets[set][m], hot = m === "proof";
      if (!j) out.push(text(256, y + 21, name, { anchor: "end", bold: hot }));
      out.push(bar(X, y, x.accuracy * W, 28, hot ? BLUE : GRAY), whisker(X, y + 14, ...x.accuracy_ci, W), text(X + Math.max(x.accuracy_ci[1], x.accuracy) * W + 10, y + 21, pct(x.accuracy), { size: 18, bold: hot }));
    });
  });
  return out.join("");
})()];

if (R.by_failure.t1 && R.by_failure.t1.label) F["by-failure"] = [1180, 800, (() => {
  const each = R.by_failure.t1.label, out = [], X = 430, W = 560;
  const rows = CAT.map((f) => ({ ...f, v: each[f.id].balanced })).sort((a, b) => b.v - a.v || a.name.localeCompare(b.name));
  [0, 0.5, 1].forEach((v) => out.push(line(X + v * W, 40, X + v * W, 40 + rows.length * 27), text(X + v * W, 30, pct(v).replace(",0", ""), { anchor: "middle", color: SOFT, size: 16 })));
  rows.forEach((f, i) => {
    const y = 44 + i * 27;
    out.push(text(X - 14, y + 16, f.name, { anchor: "end", size: 17 }), bar(X, y, f.v * W, 19, f.visible ? BLUE : ORANGE), text(X + f.v * W + 9, y + 16, pct(f.v), { size: 16 }));
  });
  out.push(`<rect x="1068" y="60" width="16" height="16" rx="3" fill="${BLUE}"/>`, text(1092, 74, "Thấy được", { size: 17 }), `<rect x="1068" y="88" width="16" height="16" rx="3" fill="${ORANGE}"/>`, text(1092, 102, "Phải tính", { size: 17 }));
  return out.join("");
})()];

const sizes = Object.keys(R.runs).filter((r) => /-s1$/.test(r)).map((r) => [+r.split("-")[1], R.runs[r]]).sort((a, b) => a[0] - b[0]);
if (sizes.length > 1) F.learning = [1100, 380, (() => {
  const out = [], W = 300, H = 260, Y = 50;
  [["t1", "T1"], ["t2", "T2"], ["t3", "T3"]].forEach(([set, title], j) => {
    const X = 70 + j * 350, px = (i) => X + 30 + (i * (W - 60)) / (sizes.length - 1), py = (v) => Y + H - v * H;
    out.push(text(X, 28, title, { bold: true }));
    [0, 0.5, 1].forEach((v) => { out.push(line(X, py(v), X + W, py(v))); if (!j) out.push(text(X - 10, py(v) + 6, pct(v).replace(",0", ""), { anchor: "end", color: SOFT, size: 16 })); });
    sizes.forEach(([k], i) => out.push(text(px(i), Y + H + 26, vi(k, 0), { anchor: "middle", color: SOFT, size: 16 })));
    [["label", GRAY], ["proof", BLUE]].forEach(([m, c]) => {
      const pts = sizes.map(([, r], i) => [px(i), py(r[set][m].accuracy), r[set][m].accuracy]);
      out.push(`<polyline points="${pts.map((p) => p.slice(0, 2).join(",")).join(" ")}" fill="none" stroke="${c}" stroke-width="2.5"/>`);
      pts.forEach(([x, y, v]) => out.push(`<circle cx="${x}" cy="${y}" r="5" fill="${c}" stroke="#fff" stroke-width="2"/>`, m === "proof" ? text(x, y - 12, pct(v), { anchor: "middle", size: 16 }) : text(x, y + 24, pct(v), { anchor: "middle", size: 16, color: SOFT })));
    });
  });
  out.push(text(550, 362, "Số ca huấn luyện", { anchor: "middle", color: SOFT, size: 17 }), line(700, 356, 730, 356, BLUE, 2.5), text(738, 362, "có chứng minh", { size: 17 }), line(880, 356, 910, 356, GRAY, 2.5), text(918, 362, "chỉ nêu nhãn", { size: 17 }));
  return out.join("");
})()];

(async () => {
  fs.mkdirSync(OUT, { recursive: true });
  const browser = await chromium.launch(), page = await browser.newPage({ deviceScaleFactor: 2 });
  let bad = 0;
  for (const [name, [w, h, body]] of Object.entries(F)) {
    await page.setViewportSize({ width: w, height: h });
    await page.setContent(`<body style="margin:0;background:#fff"><svg xmlns="http://www.w3.org/2000/svg" width="${w}" height="${h}" font-family="Carlito, Calibri, sans-serif"><defs><marker id="a" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto"><path d="M0,0L10,5L0,10z" fill="${INK}"/></marker></defs>${body}</svg></body>`);
    const over = await page.evaluate(([W, H]) => [...document.querySelectorAll("text")].filter((t) => {
      const b = t.getBBox();
      if (b.x < 0 || b.y < 0 || b.x + b.width > W || b.y + b.height > H) return true;
      if (!t.dataset.in) return false;
      const r = document.getElementById(t.dataset.in).getBBox();
      return b.x < r.x + 6 || b.x + b.width > r.x + r.width - 6 || b.y < r.y || b.y + b.height > r.y + r.height;
    }).map((t) => t.textContent), [w, h]);
    if (over.length) { bad = 1; console.error(name, "overflow:", over); }
    await page.screenshot({ path: path.join(OUT, `${name}.png`) });
    await page.pdf({ path: path.join(OUT, `${name}.pdf`), width: `${w}px`, height: `${h}px`, printBackground: true, pageRanges: "1" });
  }
  await browser.close();
  console.log(Object.keys(F).join(" "));
  process.exit(bad);
})();
