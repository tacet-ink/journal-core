// copy-vendor-dist.cjs — build 尾段：把 src/secret/vendor/node_modules 鏡射至 dist/secret/vendor/node_modules。
// tsc 不複製非 TS 輸入（vendored @noble 為 vendored runtime artifacts，逐位元組同 npm tarball 產物），
// dist 發行面需要它能被 vendored 原始碼相對引入後的 bare specifier 解析到（node_modules 佈局原樣）。
// 逐檔 sha256 對帳 vendored 原件，錯一即 abort。
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const ROOT = path.join(__dirname, '..');
const SRC = path.join(ROOT, 'src', 'secret', 'vendor', 'node_modules');
const DST = path.join(ROOT, 'dist', 'secret', 'vendor', 'node_modules');

const sha256 = (buf) => crypto.createHash('sha256').update(buf).digest('hex');

function listAll(dir, base) {
  const out = [];
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    const abs = path.join(dir, e.name);
    const rel = base ? base + '/' + e.name : e.name;
    if (e.isDirectory()) out.push(...listAll(abs, rel));
    else out.push([abs, rel]);
  }
  return out;
}

if (!fs.existsSync(SRC)) { console.error('ABORT: vendored tree absent'); process.exit(1); }
if (fs.existsSync(DST)) fs.rmSync(DST, { recursive: true, force: true });
const files = listAll(SRC, '');
let n = 0;
for (const [abs, rel] of files) {
  const buf = fs.readFileSync(abs);
  const out = path.join(DST, rel);
  fs.mkdirSync(path.dirname(out), { recursive: true });
  fs.writeFileSync(out, buf);
  if (sha256(buf) !== sha256(fs.readFileSync(out))) { console.error(`ABORT: copy mismatch ${rel}`); process.exit(1); }
  n++;
}
console.log(`COPY-VENDOR-DIST-OK files=${n}`);
