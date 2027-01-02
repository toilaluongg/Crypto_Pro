// Build BAO_VE.pptx: npm install pptxgenjs, then node docs/report/build_slides.js
// Run build_figures.js first. Every measured number is read from docs/evidence/results.json.
const fs = require("fs");
const path = require("path");
const pptxgen = require("pptxgenjs");

const R = JSON.parse(fs.readFileSync(path.join(__dirname, "..", "evidence", "results.json"), "utf8"));
const vi = (x, d = 1) => x.toLocaleString("vi", { minimumFractionDigits: d, maximumFractionDigits: d });
const pct = (x, d = 0) => vi(100 * x, d) + "%";
const of = (set, m) => R.sets[set][m];

const pres = new pptxgen();
pres.layout = "LAYOUT_WIDE"; // 13.33 x 7.5 in
pres.theme = { headFontFace: "Calibri", bodyFontFace: "Calibri" };
pres.title = "CryptoFail";
const INK = "17202B", BLUE = "1C5D99", SOFT = "EAF1F8", MUTED = "5A6675", RED = "A3261D", REDBG = "FBEAE8", WHITE = "FFFFFF";

pres.defineSlideMaster({
  title: "DARK", background: { color: INK },
  objects: [
    { placeholder: { options: { name: "title", type: "title", x: 0.8, y: 1.9, w: 11.7, h: 1.7, fontSize: 44, bold: true, color: WHITE, align: "left", valign: "bottom", margin: 0 }, text: "" } },
    { placeholder: { options: { name: "body", type: "body", x: 0.8, y: 3.9, w: 11.0, h: 2.4, fontSize: 22, color: "C7D6E5", align: "left", valign: "top", margin: 0 }, text: "" } },
  ],
});
pres.defineSlideMaster({
  title: "CONTENT", background: { color: WHITE },
  objects: [{ placeholder: { options: { name: "title", type: "title", x: 0.6, y: 0.4, w: 12.1, h: 1.1, fontSize: 34, bold: true, color: INK, align: "left", valign: "middle", margin: 0 }, text: "" } }],
  slideNumber: { x: 12.2, y: 6.98, w: 0.6, h: 0.3, fontSize: 12, color: MUTED, align: "right" },
});

function content(title, notes) {
  const s = pres.addSlide({ masterName: "CONTENT" });
  s.addText(title, { placeholder: "title" });
  s.addNotes(notes);
  return s;
}
const text = (s, value, o) => s.addText(value, { isTextBox: true, margin: 0, color: INK, fontSize: 18, valign: "top", ...o });
function card(s, x, y, w, h, head, body, o = {}) {
  s.addShape(pres.ShapeType.roundRect, { x, y, w, h, rectRadius: 0.08, fill: { color: o.fill || SOFT }, line: { color: o.fill || SOFT } });
  if (head) text(s, head, { x: x + 0.25, y: y + 0.18, w: w - 0.5, h: 0.45, fontSize: o.hs || 21, bold: true, color: o.hc || BLUE });
  if (body) text(s, body, { x: x + 0.25, y: y + (head ? 0.72 : 0.2), w: w - 0.5, h: h - (head ? 0.85 : 0.35), fontSize: o.bs || 18, color: o.bc || INK, fontFace: o.mono ? "Courier New" : undefined });
}
function figure(s, name, altText, o = {}) {
  const png = path.join(__dirname, "figures", name + ".png");
  const bytes = fs.readFileSync(png); // the PNG header holds the size
  const ratio = bytes.readUInt32BE(16) / bytes.readUInt32BE(20);
  const { x = 0.6, y = 1.65, w = 12.1, h = 5.1 } = o;
  const width = Math.min(w, h * ratio);
  s.addImage({ path: png, x: x + (w - width) / 2, y, w: width, h: width / ratio, altText });
}
const lines = (items, o = {}) => items.map((t, i) => ({ text: t, options: { breakLine: i < items.length - 1, ...o } }));
const bullets = (items) => items.map((t, i) => ({ text: t, options: { bullet: true, paraSpaceAfter: 8, breakLine: i < items.length - 1 } }));

module.exports = { pres, R, vi, pct, of, content, text, card, figure, lines, bullets, INK, BLUE, SOFT, MUTED, RED, REDBG, WHITE };
if (require.main === module) require("./slides.js");
