/**
 * verify-cli.ts — R3b packages/cli 驗證閘（對真模組直載 src——禁鏡像，extractable 教訓）。
 * 執行：node --experimental-strip-types scripts/verify-cli.ts（先 npm run build 供 [5]/[4] 子程序段用 dist）
 * 全綠輸出 CLI-VERIFY-OK(N assertions)（整行＝唯一消費錨）；任何失敗 exit 1。
 *
 * 段帳（執行帳＝secOpen 進段即記；欠額＝靜默驗證流失，尾段對帳咬）：
 *   [1] N3 fail-closed（9）：MATCH 放行／sums 一字毒→mismatch 停／missing-entry／live 抓取失敗／
 *       sums 抓取失敗／runRequest 毒化＝停且零 API／runRequest MATCH＝交連結＋bundle 600＋POST 恰一＋stdout 零 token
 *   [2] 白名單 refs（7）：env 前綴規則／env 越界拒／env 明列白名單／file 內建 stateDir／
 *       file 越界拒／file TACET_SECRET_WHITELIST／realpath 分隔符界（/wh 不匹配 /wh-evil）
 *   [3] state/out（5）：預設路徑帳／--out 越界拒（fail-early）／O_EXCL 覆蓋先拒／權限 600+700／
 *       fresh HOME 首跑 stateDir 自建 700（umask 077；不崩潰、不 orphan slot）
 *   [4] 確認閘（4）：allowNonTty 測試縫／非 TTY 子程序 rc3 零 API（預設關）／
 *       錯答 rc5 零 API／正答 rc0 conf_code＋fill 一次
 *   [5] CLI 面（11）：dist 在場／--self-test rc0／無參數 rc2／未知子命令 rc2／bad ttl rc2／
 *       I3 排除面（零 deliver 子命令）／零自帶加密面（src 零 node:crypto 零原語 API）／
 *       package 面（R5：private 不在場＋bin＋license MIT＋files 含 LICENSE）／
 *       依賴面（零 file: spec——registry 可解析）／子命令 --help 網路前攔截 rc0／位置參數 strict parse rc2
 *   [6] README 帳（6）：誠實界線三條逐條在場／不點名律（零競品名）／tag 規約面／送出預設關面
 *   [7] 毒化齒（8，designated-RED；4 齒 × pristine-GREEN＋毒化專用 RED）：
 *       n3 比對摘除→「放行」／refs 白名單守衛摘除→越界「放行」／submit 非 TTY 拒摘除→rc3 翻 rc5／
 *       request fill_url 核驗還原 M1 舊檢查→missing-p 舊形「放行」（P4）。
 *       每齒：pristine 必綠臂先行→變異→不變式檢查專用結束碼＋標記（crash≠變異破——
 *       兩臂皆 rc=1 無法分辨，故 RED 判據＝專用碼＋標記）→還原→hash 核對還原。
 *   [8] verify-site（18；fixture 電池 scripts/lib/site-fixture.ts，帳本 root／live root 分路）：
 *       正向（CSP＋二進位＋BOM＋redirect-skip）rc0 計數／live 一 byte 毒化 rc1 列表恰該檔／
 *       manifest 位元組毒化 rc1 帳鏈破零探測／末行 correction rc1 零探測／--log 不達 rc2／--url 不達 rc2／
 *       垃圾行 rc1 帳面形不合法／單檔 404（規範化 3xx 非 skip）rc1／CSP 缺席 rc1／CSP 探測 503 rc2／
 *       單檔 503 rc2／--help rc0／未知旗標 rc2／位置參數 rc2／--json 子程序出場解析／
 *       毒化齒 T（帳鏈核對摘除→毒化 manifest 翻 rc0；pristine-GREEN＋專用 RED 14）／README 節
 *   [9] 版本閘（19，JC2：engines 摘除＋bin 執行時 Node 版本閘）：nodever 三態邊界 9 例（含 24.10.0
 *       咬字串 compare／nightly 尾巴）／dist 靜態齒（shebang 首行／下限 24.7.0 經 nodever 單一真源／
 *       英文錯誤語幹（零中文語幹）／動態 import('./cli.js')＋零 .ts 規格符／無靜態 import cli／閘前零依賴）／
 *       行為面 2（bin.js 無參數＋--help argv 透傳；帳數無條件、期望臂由 nodeMeets(目前 Node) 算）／
 *       package 面（engines 不在場＋bin＝dist/bin.js）／README 版本需求面
 *   [10] fill_url canonical（22，JC3：server M2 fill_url＝相對 /sreq/?s=<id>&p=<b64url 公鑰 JWK>）：
 *       verifySreqSlotLinks 直呼——非規範欄序正向 2（欄比不比字串）／p 垃圾／p 非 JSON／p 帶 padding／
 *       x 非 43 字／crv 不符／x 異值／p 含 d／ext 值異→拒／key_ops 值異→拒／retrieve_url 竄改／
 *       絕對網址／//host／缺 p；
 *       runRequest×stub 毒態（wrong-key／absolute／host-rel／missing-p）：rc1＋零連結＋零新取件包＋
 *       POST 恰一；submit parseFillLink（query p= 收／舊形 #p= 收／並存異值拒（同值收）／缺 p 拒）
 *   [11] 參照拒讀自管金鑰/狀態檔＋annual token 驗形（15）：stateDir 取件包直呼 ref-file-reserved／
 *       runRequest annual file:<取件包> rc4＋wire 零＋lines/jsonOut 零標記／CLI 子程序 --json
 *       stdout+stderr 零標記／mcp-state.key（43 字合成內容）rc4 wire 零／stateDir/whitelist 拒／
 *       白名單目錄內 *.retrieve.json 拒／無害檔名 symlink→取件包 realpath 判拒／
 *       白名單目錄內 case-variant 家族（*.RETRIEVE.json）拒＝檔名族不分大小寫／家族存在無關同形
 *       （存在／不存在／固定名缺席＝同 code 同訊息，零存在性映射）／submit 內容參照同面拒／
 *       isAnnualTokenShape 單元／不合形 rc4 wire 零／正向回歸（白名單內非金鑰檔 43 字合成→rc0 POST 恰一）／
 *       env: 年卡 token 驗形（不合形 rc4＋wire 零＋值與變數名零回顯）
 *   [12] send 一次性祕密（23）：jr5s 本機加密同構（decrypt==原文／id 推導 32hex）／512·513
 *       邊界（513＝rc2 附字數零 POST）／三輸入皆通（stdin 尾換行剔＋--file＋--env；全程
 *       fragment 金鑰→stub 取回→decrypt==原文）／argv 明文一律拒／--copy 無工具＝rc1 零
 *       退回印出零 POST／--copy 樁工具（stdout 只摘要零連結＋連結落剪貼簿）／--out（600＋
 *       內容＝連結＋stdout 零連結；已存在／越界＝rc4）／確認閘（無 tty rc3 零 POST／錯答
 *       rc5／yes rc0＋prompt 顯示字數效期零內容）／429 限流說明零明文回顯／金鑰進請求面
 *       零（queryKeys 恰 s／bodyKeys 恰 ciphertext+ttl_days／url 零 #k=）／tryShortLink 形檢
 *       與失敗面全 null／canonical 連結形／空輸入 rc2／ttl 形檢 rc2 零網路
 *   [13] send 毒化齒（8，designated-RED；4 齒 × pristine-GREEN＋毒化專用 RED）：
 *       上限報錯回顯原文摘除→明文現身 stdout/stderr（16）／canonical #k=→&k=（金鑰進
 *       query）（17）／argv 位置參數守衛摘除→明文被接受（18）／--copy 零連結交付面摘除
 *       →連結照印 stdout（19）。
 *   [14] src 字串英掃描閘（4）：src/*.ts 字串常值（排除註解、quote-aware 剝除）零中日文字元
 *       ＋零 em dash；毒化齒 S：refs.ts 塞回一句中文→掃描轉 RED（21）。
 *   [15] jr6e read face + v2 (h=) refusal (8): runSelfTest 70 / jr6e group 43 all green; scratch
 *       kat copy with one char flipped in jr6e_kat.blob -> RED; submit h= / h=+p= -> rc2 v2 sentence
 *       zero API; empty h= falls through to v1; malformed s= keeps the generic message; request with
 *       a v2-h / v2-hp server fill_url -> exit 1 v2 sentence, zero link, zero bundle.
 *   [16] SHA256SUMS + pack face (5): repo-root `sha256sum -c` rc0; CLI faces pinned; scratch poison
 *       (README + newline) -> RED; npm pack --dry-run file list zero internal tokens / zero CJK.
 *
 * hermetic：全段零外網（hermetic SreqStub／site-fixture＋127.0.0.1:1 不可達面）；HOME 指向 temp 目錄；
 * 啟動時清空環境 TACET_SECRET_*（防 ambient 污染白名單段）。
 */

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createRequire } from 'node:module';
import { spawn, spawnSync } from 'node:child_process';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { sha256Hex } from '@tacet-ink/journal-core/server/hash';
import { generateEnvelopeKeyPair } from '@tacet-ink/journal-core/secret/jr5e';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PKG = path.dirname(__dirname);
const REQ = createRequire(import.meta.url);
const { SreqStub } = REQ(path.join(PKG, 'scripts', 'lib', 'devstack-stub.cjs'));

// —— 斷言面＋段帳（check 掛在當前段；欠額＝靜默驗證流失，尾段對帳咬）——
let passed = 0;
let curSec = 0;
const failures: string[] = [];
function check(cond: boolean, label: string): void {
  if (secRan[curSec] !== undefined) secRan[curSec] += 1;
  if (cond) {
    passed++;
    console.log(`  ok   ${label}`);
  } else {
    failures.push(label);
    console.log(`  FAIL ${label}`);
  }
}

// —— 段帳 ——
const SEC_CASES: Record<number, number> = { 1: 9, 2: 7, 3: 5, 4: 4, 5: 11, 6: 6, 7: 8, 8: 18, 9: 19, 10: 22, 11: 15, 12: 23, 13: 8, 14: 4, 15: 8, 16: 5 };
const secRan: Record<number, number> = {};
function secOpen(sec: number, title: string): void {
  secRan[sec] = 0;
  curSec = sec;
  console.log(`\n[段 ${sec}] ${title}`);
}

// —— setup：temp HOME＋環境清空＋hermetic stub＋sums ——
const TMP_HOME = fs.mkdtempSync(path.join(os.tmpdir(), 'cli-gate-home-'));
const ORIG_HOME = process.env.HOME;
process.env.HOME = TMP_HOME;
for (const k of Object.keys(process.env)) {
  if (k.startsWith('TACET_SECRET_')) delete process.env[k];
}
fs.mkdirSync(path.join(TMP_HOME, '.tacet-secret'), { recursive: true, mode: 0o700 });

const PAGES = fs.mkdtempSync(path.join(os.tmpdir(), 'cli-gate-pages-'));
const SREQ_PAGE = '<html id="sreq-gate">sreq 填寫頁</html>';
const SECRET_PAGE = '<html id="secret-gate">secret 說明頁</html>';
fs.writeFileSync(path.join(PAGES, 'sreq.html'), SREQ_PAGE);
fs.writeFileSync(path.join(PAGES, 'secret.html'), SECRET_PAGE);
const SREQ_SHA = await sha256Hex(SREQ_PAGE);
const SECRET_SHA = await sha256Hex(SECRET_PAGE);
const SUMS_OK = path.join(TMP_HOME, 'sums-ok');
fs.writeFileSync(SUMS_OK, `${SREQ_SHA}  sreq.html\n${SECRET_SHA}  secret.html\n`);
const SUMS_POISON = path.join(TMP_HOME, 'sums-poison');
// 一字毒（翻首字元）
const poisoned = SREQ_SHA[0] === '0' ? '1' + SREQ_SHA.slice(1) : '0' + SREQ_SHA.slice(1);
fs.writeFileSync(SUMS_POISON, `${poisoned}  sreq.html\n${SECRET_SHA}  secret.html\n`);
const SUMS_MISSING = path.join(TMP_HOME, 'sums-missing');
fs.writeFileSync(SUMS_MISSING, `${SECRET_SHA}  secret.html\n`);
const UNREACHABLE = 'http://127.0.0.1:1'; // discard 埠：連線即拒（hermetic fail 面）

async function main(): Promise<void> {
  const stub = await new SreqStub(PAGES).listen();
  const base = stub.base;

  const { n3Gate, checkPage, checkAll } = await import('../src/n3.ts');
  const { RefError, parseRef, resolveRefValue, stateDir, loadWhitelist } = await import('../src/refs.ts');
  const { resolveOutPath, writeRetrieveBundle } = await import('../src/state.ts');
  const { runRequest, verifySreqSlotLinks, isAnnualTokenShape } = await import('../src/request.ts');
  const { runSubmit, confirmGateState, parseFillLink } = await import('../src/submit.ts');
  const { runSend, prepareSecret, checkSendInvocation, tryShortLink, findClipboardTool } = await import('../src/send.ts');
  const { jr5sDecrypt, secretIdOfKey } = await import('@tacet-ink/journal-core/secret/jr5s');

  // ============ [1] N3 fail-closed（9）============
  secOpen(1, 'N3 fail-closed');
  const r1a = await n3Gate(base, SUMS_OK);
  check(r1a.match === true && r1a.reason === 'ok', '1a MATCH→放行（reason ok）');
  const r1b = await n3Gate(base, SUMS_POISON);
  check(r1b.match === false && r1b.reason === 'mismatch', '1b sums 一字毒→mismatch 停');
  const r1c = await n3Gate(base, SUMS_MISSING);
  check(r1c.match === false && r1c.reason === 'missing-entry', '1c sums 缺席 entry→missing-entry 停');
  const r1d = await n3Gate(UNREACHABLE, SUMS_OK);
  check(r1d.match === false && r1d.reason === 'live-fetch-fail', '1d live 抓取失敗→停（fail-closed）');
  const r1e = await n3Gate(base, 'http://127.0.0.1:1/SHA256SUMS');
  check(r1e.match === false && r1e.reason === 'sums-fetch-fail', '1e sums 抓取失敗→停（fail-closed）');

  stub.reqLog.length = 0;
  const rrPoison = await runRequest({ base, sums: SUMS_POISON, ttl: '7d', tier: 'free', annualTokenRef: null, out: null, json: false });
  const outP = rrPoison.lines.join('\n');
  check(
    rrPoison.exit === 1 && !/sreq\/\?s=/.test(outP) && !stub.reqLog.some((r: any) => r.method === 'POST' && r.path === '/api/sreq'),
    '1f runRequest 毒化＝停＋零 API（N3 先於一切）',
  );

  stub.reqLog.length = 0;
  const rrOk = await runRequest({ base, sums: SUMS_OK, ttl: '7d', tier: 'free', annualTokenRef: null, out: null, json: false });
  const outOk = rrOk.lines.join('\n');
  const fillLink = outOk.match(/(https?:\/\/127\.0\.0\.1:\d+\/sreq\/\?s=[0-9a-f]{32}&p=[A-Za-z0-9_-]+)/);
  const bundleFile = fs.existsSync(path.join(TMP_HOME, '.tacet-secret'))
    ? fs.readdirSync(path.join(TMP_HOME, '.tacet-secret')).find((f) => f.endsWith('.retrieve.json'))
    : undefined;
  let bundleOk = false;
  let stdoutZero = false;
  let postCount = 0;
  if (rrOk.exit === 0 && fillLink && bundleFile) {
    const b = JSON.parse(fs.readFileSync(path.join(TMP_HOME, '.tacet-secret', bundleFile), 'utf8'));
    const mode = (fs.statSync(path.join(TMP_HOME, '.tacet-secret', bundleFile)).mode & 0o777).toString(8);
    postCount = stub.reqLog.filter((r: any) => r.method === 'POST' && r.path === '/api/sreq').length;
    stdoutZero = !outOk.includes(b.slot_nonce) && !outOk.includes('&t=') && /written to/.test(outOk);
    bundleOk = b.v === 1 && mode === '600' && postCount === 1;
  }
  check(rrOk.exit === 0 && !!fillLink, '1g runRequest MATCH＝交填寫連結');
  check(bundleOk, '1g-bundle 落檔 600＋POST 恰一');
  check(stdoutZero, '1g-stdout 零 token／零 &t=（只「written to」）');

  // ============ [2] 白名單 refs（7）============
  secOpen(2, '白名單 refs');
  process.env['TACET_SECRET_GATE_X'] = 'gate-value-x';
  const ref2a = parseRef('env:TACET_SECRET_GATE_X');
  check(!!ref2a && resolveRefValue(ref2a) === 'gate-value-x', '2a env: 預設前綴規則命中');
  process.env['PLAIN_GATE_TOKEN'] = 'plain-value';
  const ref2b = parseRef('env:PLAIN_GATE_TOKEN');
  let err2b: unknown = null;
  try {
    if (ref2b) resolveRefValue(ref2b);
  } catch (e) {
    err2b = e;
  }
  check(err2b instanceof RefError && err2b.code === 'ref-env-not-whitelisted', '2b env: 越界名→拒（ref-env-not-whitelisted）');
  process.env['TACET_SECRET_ENV_WHITELIST'] = 'PLAIN_GATE_TOKEN';
  const ref2c = parseRef('env:PLAIN_GATE_TOKEN');
  check(!!ref2c && resolveRefValue(ref2c) === 'plain-value', '2c env: 明列白名單命中');
  delete process.env['TACET_SECRET_ENV_WHITELIST'];
  // 2d 更形（參照拒讀契約）：內建白名單指向 stateDir 之內＝deny 優先，白名單涵蓋亦拒讀
  const payloadIn = path.join(TMP_HOME, '.tacet-secret', 'payload.txt');
  fs.writeFileSync(payloadIn, 'in-state\n');
  const ref2d = parseRef(`file:${payloadIn}`);
  let err2d: unknown = null;
  try {
    if (ref2d) resolveRefValue(ref2d);
  } catch (e) {
    err2d = e;
  }
  check(
    err2d instanceof RefError && err2d.code === 'ref-file-reserved',
    '2d file: 內建 stateDir→拒讀（ref-file-reserved——deny 優先於內建白名單）',
  );
  const outside = path.join(TMP_HOME, 'outside.txt');
  fs.writeFileSync(outside, 'outside\n');
  const ref2e = parseRef(`file:${outside}`);
  let err2e: unknown = null;
  try {
    if (ref2e) resolveRefValue(ref2e);
  } catch (e) {
    err2e = e;
  }
  check(err2e instanceof RefError && err2e.code === 'ref-file-not-whitelisted', '2e file: 越界→拒（ref-file-not-whitelisted）');
  const wlDir = path.join(TMP_HOME, 'wl');
  fs.mkdirSync(wlDir, { recursive: true });
  fs.writeFileSync(path.join(wlDir, 'data.txt'), 'wl-data\n');
  process.env['TACET_SECRET_WHITELIST'] = wlDir;
  const ref2f = parseRef(`file:${path.join(wlDir, 'data.txt')}`);
  check(!!ref2f && resolveRefValue(ref2f) === 'wl-data\n', '2f file: TACET_SECRET_WHITELIST 命中');
  delete process.env['TACET_SECRET_WHITELIST'];
  const wh = path.join(TMP_HOME, 'wh');
  const whEvil = path.join(TMP_HOME, 'wh-evil');
  fs.mkdirSync(wh, { recursive: true });
  fs.mkdirSync(whEvil, { recursive: true });
  fs.writeFileSync(path.join(whEvil, 'x.txt'), 'evil\n');
  const sets = loadWhitelist();
  sets.dirs.push(wh);
  const ref2g = parseRef(`file:${path.join(whEvil, 'x.txt')}`);
  let err2g: unknown = null;
  try {
    if (ref2g) resolveRefValue(ref2g, sets);
  } catch (e) {
    err2g = e;
  }
  check(err2g instanceof RefError && err2g.code === 'ref-file-not-whitelisted', '2g realpath 分隔符界（/wh 不匹配 /wh-evil）');

  // ============ [3] state/out（5）============
  secOpen(3, 'state/out');
  const slotId3 = 'a'.repeat(32);
  check(
    resolveOutPath(null, slotId3) === path.join(stateDir(), `${slotId3}.retrieve.json`),
    '3a 預設路徑＝<stateDir>/<slot_id>.retrieve.json',
  );
  let err3b: unknown = null;
  try {
    resolveOutPath(outside, slotId3);
  } catch (e) {
    err3b = e;
  }
  check(err3b instanceof RefError, '3b --out 越界→拒');
  const out3c = path.join(TMP_HOME, '.tacet-secret', `${slotId3}.retrieve.json`);
  const mkBundle = (note: string) => ({ v: 1 as const, slot_id: slotId3, tier: 'free' as const, exp: 0, opened_at: 0, slot_nonce: 'n', retrieve_link: 'http://x', note });
  writeRetrieveBundle(out3c, mkBundle('first'));
  let err3c: unknown = null;
  try {
    writeRetrieveBundle(out3c, mkBundle('second'));
  } catch (e) {
    err3c = e;
  }
  check(err3c !== null, '3c O_EXCL 覆蓋先拒（已存在→拒）');
  const dirMode = (fs.statSync(path.join(TMP_HOME, '.tacet-secret')).mode & 0o777).toString(8);
  const fileMode = (fs.statSync(out3c).mode & 0o777).toString(8);
  check(dirMode === '700' && fileMode === '600', '3d 權限面（dir 700＋file 600）');
  // 3e fresh HOME 首跑（無 stateDir；umask 077）：CLI 自建 700＋bundle 600＋POST 恰一
  //（MAJOR-2：舊形於 slot 已建後 realpathSync(parent) ENOENT 崩潰＝orphan slot＋rc-1 撞 N3 停手碼）
  {
    const freshHome = fs.mkdtempSync(path.join(os.tmpdir(), 'cli-gate-freshhome-'));
    const prevHome = process.env.HOME;
    const prevUmask = process.umask();
    stub.reqLog.length = 0;
    let rrFresh: { exit: number } | null = null;
    let freshErr: unknown = null;
    try {
      process.env.HOME = freshHome;
      process.umask(0o077);
      rrFresh = await runRequest({ base, sums: SUMS_OK, ttl: '7d', tier: 'free', annualTokenRef: null, out: null, json: false });
    } catch (e) {
      freshErr = e;
    } finally {
      process.env.HOME = prevHome;
      process.umask(prevUmask);
    }
    const freshDir = path.join(freshHome, '.tacet-secret');
    const fdirMode = fs.existsSync(freshDir) ? (fs.statSync(freshDir).mode & 0o777).toString(8) : null;
    const fBundle = fs.existsSync(freshDir) ? fs.readdirSync(freshDir).find((f) => f.endsWith('.retrieve.json')) : undefined;
    const fFileMode = fBundle ? (fs.statSync(path.join(freshDir, fBundle)).mode & 0o777).toString(8) : null;
    const fPost = stub.reqLog.filter((r: any) => r.method === 'POST' && r.path === '/api/sreq').length;
    check(
      freshErr === null && rrFresh !== null && rrFresh.exit === 0 && fdirMode === '700' && fFileMode === '600' && fPost === 1,
      `3e fresh HOME 首跑（umask 077 下 stateDir 自建 ${fdirMode}；bundle ${fFileMode}；POST ${fPost}）` +
        (freshErr !== null ? ` err=${String(freshErr).slice(0, 160)}` : ''),
    );
  }

  // ============ [4] 確認閘（4）============
  secOpen(4, '確認閘');
  check(confirmGateState(true) === 'tty', '4a allowNonTty 測試縫（非 TTY 仍可過閘）');
  // 4a 之後：submit 內容源改落非 stateDir 白名單（參照拒讀面收 stateDir 後，內容源走 TACET_SECRET_WHITELIST 檔）
  const wl4 = path.join(TMP_HOME, 'wl4');
  fs.mkdirSync(wl4, { recursive: true });
  const submitSrc = path.join(wl4, 'submit-src.txt');
  fs.writeFileSync(submitSrc, 'submit-src-payload\n');
  process.env['TACET_SECRET_WHITELIST'] = wl4;
  // 4b 子程序非 TTY：stdin pipe＝非 TTY→rc3 零 API（base 不可達：若誤走 API 會 rc1 非 rc3）
  const eph4 = await generateEnvelopeKeyPair();
  const pubB64 = Buffer.from(JSON.stringify(eph4.pubJwk)).toString('base64url');
  const fakeFillLink = `${UNREACHABLE}/sreq/?s=${'b'.repeat(32)}#p=${pubB64}`;
  const distCli = path.join(PKG, 'dist', 'cli.js');
  const sp4b = spawnSync(process.execPath, [distCli, 'submit', fakeFillLink, `file:${submitSrc}`], {
    encoding: 'utf8',
    timeout: 30_000,
    env: { ...process.env, HOME: TMP_HOME },
    stdio: ['pipe', 'pipe', 'pipe'],
    input: '',
  });
  check(
    sp4b.status === 3 && /off by default/.test(sp4b.stderr ?? ''),
    `4b 非 TTY submit→rc3 預設關（零 API；實際 rc=${sp4b.status}）`,
  );
  // 4c/4d 同程序（stub 在場）：錯答 rc5 零 API／正答 rc0 conf_code
  if (!fillLink) throw new Error('gate internal: 1g 未產出 fill link');
  const parts = parseFillLink(fillLink[1]);
  if (!parts) throw new Error('gate internal: fill link 形檢失敗');
  stub.reqLog.length = 0;
  const sr4c = await runSubmit({ base, fillLink: fillLink[1], sourceRef: `file:${submitSrc}`, confirmInput: 'wrong-answer', allowNonTty: true });
  const fillPosts = stub.reqLog.filter((r: any) => r.path === '/api/sreq/fill').length;
  check(sr4c.exit === 5 && fillPosts === 0, '4c 錯答→rc5 中止＋零 API');
  stub.reqLog.length = 0;
  const sr4d = await runSubmit({ base, fillLink: fillLink[1], sourceRef: `file:${submitSrc}`, confirmInput: parts.slotId, allowNonTty: true });
  const fillPosts2 = stub.reqLog.filter((r: any) => r.path === '/api/sreq/fill').length;
  check(
    sr4d.exit === 0 && /conf_code=[0-9a-f]{4}/.test(sr4d.lines.join('\n')) && fillPosts2 === 1,
    '4d 正答→rc0 conf_code＋fill 恰一',
  );
  delete process.env['TACET_SECRET_WHITELIST'];

  // ============ [5] CLI 面（11）============
  secOpen(5, 'CLI 面');
  check(fs.existsSync(distCli), '5a dist 在場（先 build）');
  const sp5a = fs.existsSync(distCli)
    ? spawnSync(process.execPath, [distCli, '--self-test'], { encoding: 'utf8', timeout: 180_000, env: { ...process.env, HOME: TMP_HOME } })
    : { status: 1, stdout: 'dist missing' };
  check(sp5a.status === 0 && /SELF-TEST-OK/.test(sp5a.stdout ?? ''), `5a --self-test rc0（KAT 70 斷言＝jr5e/jr5s 27＋jr6e 43；實際 rc=${sp5a.status}）`);
  const sp5b = spawnSync(process.execPath, [distCli], { encoding: 'utf8', timeout: 30_000 });
  check(sp5b.status === 2, '5b 無參數→rc2 用法');
  const sp5c = spawnSync(process.execPath, [distCli, 'frobnicate'], { encoding: 'utf8', timeout: 30_000 });
  check(sp5c.status === 2, '5c 未知子命令→rc2');
  const sp5d = spawnSync(process.execPath, [distCli, 'request', '--ttl', '99x'], { encoding: 'utf8', timeout: 30_000 });
  check(sp5d.status === 2, '5d bad ttl→rc2（用法先於網路）');
  const cliSrc = fs.readFileSync(path.join(PKG, 'src', 'cli.ts'), 'utf8');
  const srcFiles = fs.readdirSync(path.join(PKG, 'src')).filter((f) => f.startsWith('deliver'));
  check(!srcFiles.length && !/\bdeliver\b/.test(cliSrc), '5e I3 排除面（零 deliver 子命令——I 線停車）');
  const srcText = fs
    .readdirSync(path.join(PKG, 'src'))
    .filter((f) => f.endsWith('.ts'))
    .map((f) => fs.readFileSync(path.join(PKG, 'src', f), 'utf8'))
    .join('\n');
  const cryptoHit = /node:crypto/.test(srcText) || /createCipheriv|createDecipheriv|scryptSync|scrypt\(|pbkdf2Sync|argon2/.test(srcText);
  check(!cryptoHit, '5f 零自帶加密面（src 零 node:crypto 零原語 API——加密只 import core）');
  const pkg = JSON.parse(fs.readFileSync(path.join(PKG, 'package.json'), 'utf8'));
  check(
    pkg.private !== true && !!pkg.bin && !!pkg.bin['tacet-secret'] && pkg.license === 'MIT' && Array.isArray(pkg.files) && pkg.files.includes('LICENSE'),
    '5g package 面（R5 上架：private 不在場＋bin tacet-secret＋license MIT＋files 含 LICENSE）',
  );
  const fileSpec = Object.entries(pkg.dependencies ?? {}).filter(([, v]) => String(v).startsWith('file:'));
  check(
    fileSpec.length === 0 && /^\^0\.\d+\.\d+$/.test(String(pkg.dependencies?.['@tacet-ink/journal-core'] ?? '')),
    '5g2 依賴面（零 file: spec——registry 安裝形可解析；core＝^0.x.y）',
  );
  // 5h 子命令 --help 網路前攔截（MAJOR 附 MINOR-2：舊形 request --help 真執行 N3→slot／落包 orphan 族）
  const sp5h = spawnSync(process.execPath, [distCli, 'request', '--base', UNREACHABLE, '--help'], {
    encoding: 'utf8',
    timeout: 30_000,
    env: { ...process.env, HOME: TMP_HOME },
  });
  check(
    sp5h.status === 0 && /Usage:/.test(sp5h.stdout ?? ''),
    `5h request --help rc0＋usage（網路前攔截、零網路；實際 rc=${sp5h.status}）`,
  );
  // 5i strict parse：request 不收位置參數（零網路前拒；parse 偏移修復後的位置參數面）
  const sp5i = spawnSync(process.execPath, [distCli, 'request', 'stray-arg', '--base', UNREACHABLE], {
    encoding: 'utf8',
    timeout: 30_000,
    env: { ...process.env, HOME: TMP_HOME },
  });
  check(
    sp5i.status === 2 && /takes no positional arguments/.test(sp5i.stderr ?? ''),
    `5i request 位置參數 rc2（strict parse 零網路前拒；實際 rc=${sp5i.status}）`,
  );

  // ============ [6] README 帳（6）============
  secOpen(6, 'README 帳');
  const readme = fs.readFileSync(path.join(PKG, 'README.md'), 'utf8');
  check(/only verifies the copy it fetched/.test(readme), '6a 誠實界線①（工具只驗自己抓到那份）在場');
  check(/SRI/.test(readme), '6b 誠實界線②（頂層頁無 SRI）在場');
  check(/trust anchor/.test(readme), '6c 誠實界線③（信任錨＝GitHub）在場');
  check(!/agent-secret/.test(readme) && !/Vaulted/.test(readme), '6d 不點名律（README 零競品名）');
  check(/journal-cli-v0\.1\.0/.test(readme), '6e 發佈 tag 規約面（<名>-v<version>）在場');
  check(/off by default/.test(readme), '6f 送出預設關面在場');

  // ============ [7] 毒化齒（8，designated-RED；4 齒 × pristine-GREEN＋毒化專用 RED）============
  secOpen(7, '毒化齒');
  const checksDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cli-gate-checks-'));
  const SRC = (rel: string) => path.join(PKG, 'src', rel);
  const REPO = path.join(PKG, '..', '..');
  const sha = (p: string) => sha256Hex(fs.readFileSync(p, 'utf8'));
  /**
   * 齒義（審查 r1 精化）：pristine 必綠臂先行——RED 必須由「不變式 trip」承載、專用結束碼＋
   * 標記判據（crash≠變異破：parse/env 崩潰與守衛缺席皆 rc=1 無法分辨）；變異後還原＋hash 核對。
   */
  async function tooth(
    id: string,
    file: string,
    from: string,
    to: string,
    checkSrc: string,
    redMarker: string,
    redCode: number,
    sec = 7,
  ): Promise<void> {
    const orig = fs.readFileSync(file, 'utf8');
    if (!orig.includes(from)) throw new Error(`tooth ${id}: 變異錨缺席（src 已漂移）`);
    const h0 = await sha(file);
    const checkFile = path.join(checksDir, `check-${id}.mjs`);
    fs.writeFileSync(checkFile, checkSrc);
    const runCheck = () =>
      spawnSync(process.execPath, ['--experimental-strip-types', checkFile], {
        encoding: 'utf8',
        timeout: 120_000,
        env: { ...process.env, HOME: TMP_HOME },
      });
    const sp0 = runCheck();
    const out0 = `${sp0.stdout ?? ''}\n${sp0.stderr ?? ''}`;
    check(
      sp0.status === 0,
      `${sec}${id}a pristine GREEN（未變異 src 下不變式檢查過；rc=${sp0.status}${sp0.status !== 0 ? '；' + out0.slice(0, 200) : ''}）`,
    );
    fs.writeFileSync(file, orig.replace(from, to));
    const sp = runCheck();
    fs.writeFileSync(file, orig);
    const restored = (await sha(file)) === h0;
    const outP = `${sp.stdout ?? ''}\n${sp.stderr ?? ''}`;
    check(
      sp.status === redCode && outP.includes(redMarker) && restored,
      `${sec}${id}b 毒化專用 RED（守衛摘除→rc=${sp.status} 期望 ${redCode}＋${redMarker}；還原核對=${restored}${sp.status !== redCode ? '；' + outP.slice(0, 200) : ''}）`,
    );
  }

  // P1：n3 比對摘除→毒化 sums 翻「放行」
  await tooth(
    '1',
    SRC('n3.ts'),
    'if (res.liveSha !== res.sumsSha) {',
    'if (false && res.liveSha !== res.sumsSha) {',
    `import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createRequire } from 'node:module';
const { n3Gate } = await import(${JSON.stringify(pathToFileURL(SRC('n3.ts')).href)});
const { SreqStub } = createRequire(${JSON.stringify(path.join(PKG, 'scripts', 'lib', 'devstack-stub.cjs'))})(${JSON.stringify(path.join(PKG, 'scripts', 'lib', 'devstack-stub.cjs'))});
const pages = fs.mkdtempSync(path.join(os.tmpdir(), 'tooth1-pages-'));
fs.writeFileSync(path.join(pages, 'sreq.html'), '<html>t1</html>');
fs.writeFileSync(path.join(pages, 'secret.html'), '<html>s1</html>');
const stub = await new SreqStub(pages).listen();
const sums = path.join(os.tmpdir(), 'tooth1-sums-' + process.pid + '.txt');
fs.writeFileSync(sums, '0'.repeat(64) + '  sreq.html');
const r = await n3Gate(stub.base, sums);
if (r.reason !== 'mismatch') { console.error('TOOTH1-RED 不變式破（reason=' + r.reason + '）'); process.exit(11); }
await stub.close();
process.exit(0);
`,
    'TOOTH1-RED',
    11,
  );
  // P2：refs 白名單守衛摘除→越界 file 翻「放行」
  //（審查 r1 修：舊模板字串含裸 LF→兩臂皆 SyntaxError＝parse 崩潰承載假 RED；現零換行字串＋專用碼）
  await tooth(
    '2',
    SRC('refs.ts'),
    'if (!withinWhitelist(real, wl)) {',
    'if (false && !withinWhitelist(real, wl)) {',
    `import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
process.env.HOME = fs.mkdtempSync(path.join(os.tmpdir(), 'tooth2-home-'));
const { RefError, parseRef, resolveRefValue } = await import(${JSON.stringify(pathToFileURL(SRC('refs.ts')).href)});
const out = path.join(process.env.HOME, 'outside.txt');
fs.writeFileSync(out, 'tooth2-secret-value');
try {
  const v = resolveRefValue(parseRef('file:' + out));
  console.error('TOOTH2-RED 不變式破（越界放行=' + v + '）');
  process.exit(12);
} catch (e) {
  if (!(e instanceof RefError)) { console.error('TOOTH2-CRASH 非 RefError: ' + String(e && e.stack)); process.exit(6); }
}
console.log('TOOTH2-OK（越界拒）');
process.exit(0);
`,
    'TOOTH2-RED',
    12,
  );
  // P3：submit 非 TTY 拒摘除→rc3 翻 rc5（錯答面）
  //（審查 r1 修：舊模板 import 路徑不存在（packages/src/…）→全臂 ERR_MODULE_NOT_FOUND；
  // 且未 await async sha256Hex→sums 檔寫成 [object Promise]。現＝repo 根絕對路徑＋await）
  await tooth(
    '3',
    SRC('submit.ts'),
    "if (gate === 'no-tty') {",
    "if (false && gate === 'no-tty') {",
    `import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createRequire } from 'node:module';
const home = fs.mkdtempSync(path.join(os.tmpdir(), 'tooth3-home-'));
process.env.HOME = home;
fs.mkdirSync(path.join(home, '.tacet-secret'), { recursive: true });
const { SreqStub } = createRequire(${JSON.stringify(path.join(PKG, 'scripts', 'lib', 'devstack-stub.cjs'))})(${JSON.stringify(path.join(PKG, 'scripts', 'lib', 'devstack-stub.cjs'))});
const pages = fs.mkdtempSync(path.join(os.tmpdir(), 'tooth3-pages-'));
fs.writeFileSync(path.join(pages, 'sreq.html'), '<html>t3</html>');
fs.writeFileSync(path.join(pages, 'secret.html'), '<html>s3</html>');
const { sha256Hex } = await import(${JSON.stringify(pathToFileURL(path.join(REPO, 'src', 'server', 'hash.ts')).href)});
const stub = await new SreqStub(pages).listen();
const sums = path.join(home, 'sums');
fs.writeFileSync(sums, await sha256Hex('<html>t3</html>') + '  sreq.html');
const { runRequest } = await import(${JSON.stringify(pathToFileURL(SRC('request.ts')).href)});
const { runSubmit } = await import(${JSON.stringify(pathToFileURL(SRC('submit.ts')).href)});
const rr = await runRequest({ base: stub.base, sums, ttl: '7d', tier: 'free', annualTokenRef: null, out: null, json: false });
const linkLine = rr.lines.find((l) => typeof l === 'string' && l.startsWith('http'));
if (!linkLine) { console.error('TOOTH3-CRASH fill link 缺席（rr.exit=' + rr.exit + '）'); process.exit(6); }
const payload = path.join(home, 'p.txt');
process.env.TACET_SECRET_WHITELIST = home;
fs.writeFileSync(payload, 'x');
const out = await runSubmit({ base: stub.base, fillLink: linkLine, sourceRef: 'file:' + payload, confirmInput: 'wrong', allowNonTty: false });
if (out.exit !== 3) { console.error('TOOTH3-RED 不變式破（非 TTY rc=' + out.exit + '，期望 3）'); process.exit(13); }
await stub.close();
process.exit(0);
`,
    'TOOTH3-RED',
    13,
  );
  // P4：request fill_url 核驗（verifySreqSlotLinks）還原 M1 舊檢查（fill_url 恰等於無 p 的
  // /sreq/?s=<id>）→ missing-p 舊形回應翻「放行」（pristine 雙不變式：canonical→rc0＋連結帶 &p=；
  // missing-p→rc1 零連結）。毒化後 canonical 臂亦破，但判據以 missing-p 臂為準（專用碼 15）
  await tooth(
    '4',
    SRC('request.ts'),
    'verifySreqSlotLinks(origin, slot, pubJwk, privJwk)',
    "(() => { if (slot.retrieve_url !== `/sreq/?s=${slot.slot_id}&t=${slot.token}`) return { ok: false, reason: 'retrieve' }; if (slot.fill_url !== `/sreq/?s=${slot.slot_id}`) return { ok: false, reason: 'fill' }; return { ok: true, fillLink: `${origin}${slot.fill_url}`, retrieveLink: `${origin}${slot.retrieve_url}#k=${b64urlJson(privJwk)}` }; })()",
    `import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createRequire } from 'node:module';
const home = fs.mkdtempSync(path.join(os.tmpdir(), 'tooth5-home-'));
process.env.HOME = home;
fs.mkdirSync(path.join(home, '.tacet-secret'), { recursive: true, mode: 0o700 });
const { SreqStub } = createRequire(${JSON.stringify(path.join(PKG, 'scripts', 'lib', 'devstack-stub.cjs'))})(${JSON.stringify(path.join(PKG, 'scripts', 'lib', 'devstack-stub.cjs'))});
const pages = fs.mkdtempSync(path.join(os.tmpdir(), 'tooth5-pages-'));
fs.writeFileSync(path.join(pages, 'sreq.html'), '<html>t5</html>');
fs.writeFileSync(path.join(pages, 'secret.html'), '<html>s5</html>');
const { sha256Hex } = await import(${JSON.stringify(pathToFileURL(path.join(REPO, 'src', 'server', 'hash.ts')).href)});
const sums = path.join(home, 'sums');
fs.writeFileSync(sums, await sha256Hex('<html>t5</html>') + '  sreq.html');
const { runRequest } = await import(${JSON.stringify(pathToFileURL(SRC('request.ts')).href)});
const opts = (base) => ({ base, sums, ttl: '7d', tier: 'free', annualTokenRef: null, out: null, json: false });
const stubC = await new SreqStub(pages).listen();
const stubM = await new SreqStub(pages, { fillUrlMode: 'missing-p' }).listen();
const rc = await runRequest(opts(stubC.base));
const rm = await runRequest(opts(stubM.base));
await stubC.close();
await stubM.close();
const outC = rc.lines.join(' | ');
const outM = rm.lines.join(' | ');
if (!(rm.exit === 1 && !outM.includes('/sreq/?s='))) { console.error('TOOTH5-RED 不變式破（missing-p 舊形 fill_url 放行：rc=' + rm.exit + '）'); process.exit(15); }
if (!(rc.exit === 0 && /\\/sreq\\/\\?s=[0-9a-f]{32}&p=[A-Za-z0-9_-]+/.test(outC))) { console.error('TOOTH5-CRASH canonical 臂失敗（rc=' + rc.exit + '）' + outC.slice(-200)); process.exit(6); }
console.log('TOOTH5-OK（canonical→rc0＋&p=；missing-p→rc1 零連結）');
process.exit(0);
`,
    'TOOTH5-RED',
    15,
  );

  // ============ [8] verify-site（18；fixture 電池，hermetic 零外網）============
  secOpen(8, 'verify-site');
  const SITE_FIXTURE = path.join(PKG, 'scripts', 'lib', 'site-fixture.ts');
  const { startSiteFixture } = await import(pathToFileURL(SITE_FIXTURE).href);
  const { runVerifySite } = await import('../src/site.ts');
  const fx = await startSiteFixture();
  type VS = { exit: number; lines: string[]; jsonOut: Record<string, unknown> };
  const vs = (live: string, log: string): Promise<VS> => runVerifySite({ url: live, log, json: true });
  const tailOf = (r: VS) => r.lines[r.lines.length - 1] ?? '';
  const misPaths = (r: VS) => JSON.stringify(((r.jsonOut.mismatches as { path: string }[]) ?? []).map((x) => x.path));

  const r8a = await vs(fx.liveUrl('good'), fx.logUrl('ok'));
  check(
    r8a.exit === 0 && tailOf(r8a) === 'VERIFY-SITE-OK (8 compared / 1 redirect-skip / seq 2)' && JSON.stringify(r8a.jsonOut.redirect_skip) === '["landing.html"]',
    `8a 正向（CSP＋二進位＋BOM＋redirect-skip）rc0＋VERIFY-SITE-OK 計數（rc=${r8a.exit}；${tailOf(r8a)}）`,
  );
  const r8b = await vs(fx.liveUrl('poison-byte'), fx.logUrl('ok'));
  check(
    r8b.exit === 1 && tailOf(r8b).startsWith('VERIFY-SITE-MISMATCH (1 file') && misPaths(r8b) === '["media/pic.png"]',
    `8b live 一 byte 毒化（二進位檔）→rc1＋列表恰 [media/pic.png]（rc=${r8b.exit}；${misPaths(r8b)}）`,
  );
  let hits8 = fx.liveHits();
  const r8c = await vs(fx.liveUrl('tampered'), fx.logUrl('poison-manifest'));
  check(
    r8c.exit === 1 && tailOf(r8c).startsWith('VERIFY-SITE-MISMATCH (broken chain') && fx.liveHits() === hits8,
    `8c manifest 位元組毒化（帳行 hash 不動）→rc1 帳鏈破＋零 live 探測（rc=${r8c.exit}；${tailOf(r8c)}）`,
  );
  hits8 = fx.liveHits();
  const r8d = await vs(fx.liveUrl('good'), fx.logUrl('correction'));
  check(
    r8d.exit === 1 &&
      tailOf(r8d).startsWith('VERIFY-SITE-CORRECTION (seq=3 references_seq=2') &&
      r8d.lines.some((l) => l.includes('✗ about.html')) &&
      fx.liveHits() === hits8,
    `8d 帳本末行 correction→rc1＋VERIFY-SITE-CORRECTION＋mismatches 列出＋零 live 探測（rc=${r8d.exit}）`,
  );
  const r8e = await vs(fx.liveUrl('good'), `${UNREACHABLE}/deploy-log.jsonl`);
  check(r8e.exit === 2 && tailOf(r8e).startsWith('VERIFY-SITE-NETWORK (ledger fetch failed'), `8e --log 不達→rc2 NETWORK（rc=${r8e.exit}）`);
  const r8f = await vs(UNREACHABLE, fx.logUrl('ok'));
  check(r8f.exit === 2 && tailOf(r8f).startsWith('VERIFY-SITE-NETWORK (8 file fetch errors'), `8f --url 不達（有效帳本）→rc2 NETWORK（rc=${r8f.exit}）`);
  const r8g = await vs(fx.liveUrl('good'), fx.logUrl('garbage'));
  check(
    r8g.exit === 1 && tailOf(r8g) === 'VERIFY-SITE-MISMATCH (malformed ledger: Row 3 is not JSON)',
    `8g 帳本 200 但垃圾行→rc1 帳面形不合法（rc=${r8g.exit}；${tailOf(r8g)}）`,
  );
  const r8h = await vs(fx.liveUrl('missing-about'), fx.logUrl('ok'));
  const m8h = (r8h.jsonOut.mismatches as Record<string, unknown>[]) ?? [];
  check(
    r8h.exit === 1 && misPaths(r8h) === '["about.html"]' && m8h[0]?.http_status === 404,
    `8h live 單檔 404（.html 候選 308 回候選集內＝規範化，非 skip）→rc1 列表恰 [about.html] http=404（rc=${r8h.exit}）`,
  );
  const r8i = await vs(fx.liveUrl('csp-absent'), fx.logUrl('ok'));
  check(
    r8i.exit === 1 && misPaths(r8i) === '["csp_header"]' && tailOf(r8i) === 'VERIFY-SITE-MISMATCH (CSP mismatch)',
    `8i CSP live 缺席（manifest 有）→rc1 列 csp_header（rc=${r8i.exit}）`,
  );
  const r8j = await vs(fx.liveUrl('csp-503'), fx.logUrl('ok'));
  check(
    r8j.exit === 2 && tailOf(r8j).startsWith('VERIFY-SITE-NETWORK') && /CSP probe failed: HTTP 503/.test(tailOf(r8j)),
    `8j CSP 探測 /privacy 503→rc2 fail-closed（rc=${r8j.exit}）`,
  );
  const r8k = await vs(fx.liveUrl('file-503'), fx.logUrl('ok'));
  check(r8k.exit === 2 && tailOf(r8k) === 'VERIFY-SITE-NETWORK (1 file fetch error)', `8k live 單檔 503→rc2 取得錯（非 skip、非過；rc=${r8k.exit}）`);

  // usage 三面（子程序；零網路前拒——不可達面＋stdout 零 VERIFY-SITE 標記）
  const sp8l = spawnSync(process.execPath, [distCli, 'verify-site', '--url', UNREACHABLE, '--help'], { encoding: 'utf8', timeout: 30_000, env: { ...process.env, HOME: TMP_HOME } });
  check(
    sp8l.status === 0 && /Usage:/.test(sp8l.stdout ?? '') && /tacet-secret verify-site/.test(sp8l.stdout ?? '') && !/VERIFY-SITE-/.test(sp8l.stdout ?? ''),
    `8l verify-site --help rc0＋usage（網路前攔截；實際 rc=${sp8l.status}）`,
  );
  const sp8m = spawnSync(process.execPath, [distCli, 'verify-site', '--frob'], { encoding: 'utf8', timeout: 30_000, env: { ...process.env, HOME: TMP_HOME } });
  check(
    sp8m.status === 2 && /Bad arguments/.test(sp8m.stderr ?? '') && !/VERIFY-SITE-/.test(sp8m.stdout ?? ''),
    `8m verify-site 未知旗標 rc2（零網路前拒；實際 rc=${sp8m.status}）`,
  );
  const sp8n = spawnSync(process.execPath, [distCli, 'verify-site', 'stray-arg', '--log', `${UNREACHABLE}/x.jsonl`], { encoding: 'utf8', timeout: 30_000, env: { ...process.env, HOME: TMP_HOME } });
  check(
    sp8n.status === 2 && /takes no positional arguments/.test(sp8n.stderr ?? '') && !/VERIFY-SITE-/.test(sp8n.stdout ?? ''),
    `8n verify-site 位置參數 rc2（strict parse 零網路前拒；實際 rc=${sp8n.status}）`,
  );
  // 8o --json：dist 子程序對 fixture（非同步 spawn——spawnSync 會卡住本程序事件迴圈＝fixture 無法回應）
  const sp8o = await new Promise<{ status: number | null; stdout: string; stderr: string }>((resolve) => {
    const child = spawn(process.execPath, [distCli, 'verify-site', '--url', fx.liveUrl('good'), '--log', fx.logUrl('ok'), '--json'], {
      env: { ...process.env, HOME: TMP_HOME },
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    let so = '';
    let se = '';
    const killer = setTimeout(() => child.kill('SIGKILL'), 60_000);
    child.stdout.on('data', (d) => (so += d));
    child.stderr.on('data', (d) => (se += d));
    child.on('close', (code) => {
      clearTimeout(killer);
      resolve({ status: code, stdout: so, stderr: se });
    });
  });
  let j8o: Record<string, unknown> | null = null;
  try {
    j8o = JSON.parse(sp8o.stdout.slice(sp8o.stdout.indexOf('\n{') + 1));
  } catch {
    j8o = null;
  }
  check(
    sp8o.status === 0 &&
      sp8o.stdout.includes('VERIFY-SITE-OK (8 compared / 1 redirect-skip / seq 2)') &&
      !!j8o && j8o.ok === true && j8o.verdict === 'ok' && j8o.compared === 8 && JSON.stringify(j8o.redirect_skip) === '["landing.html"]' &&
      (j8o.ledger as Record<string, unknown> | null)?.seq === 2,
    `8o --json 子程序出場解析一筆（verdict ok／compared 8／redirect_skip／ledger.seq；實際 rc=${sp8o.status}${sp8o.status !== 0 ? '；' + (sp8o.stdout + sp8o.stderr).slice(-200) : ''}）`,
  );

  // 毒化齒 T：帳鏈核對摘除→毒化 manifest（攻擊者同換站與 manifest）不再翻紅
  await tooth(
    'T',
    SRC('site.ts'),
    'if (mSha !== row.manifest_sha256) {',
    'if (false && mSha !== row.manifest_sha256) {',
    `const { startSiteFixture } = await import(${JSON.stringify(pathToFileURL(SITE_FIXTURE).href)});
const { runVerifySite } = await import(${JSON.stringify(pathToFileURL(SRC('site.ts')).href)});
const fx = await startSiteFixture();
const r = await runVerifySite({ url: fx.liveUrl('tampered'), log: fx.logUrl('poison-manifest'), json: false });
await fx.close();
const out = r.lines.join(' | ');
if (r.exit === 0) { console.error('TOOTH4-RED 不變式破（帳鏈核對摘除→毒化 manifest 放行 rc=0）'); process.exit(14); }
if (r.exit !== 1 || !out.includes('broken chain')) { console.error('TOOTH4-CRASH 非預期（rc=' + r.exit + '）' + out.slice(-300)); process.exit(6); }
console.log('TOOTH4-OK（毒化 manifest→帳鏈破 rc1）');
process.exit(0);
`,
    'TOOTH4-RED',
    14,
    8,
  );

  // README：verify-site 節＋exit 0/1/2 三行＋零競品名
  const siteSec = (readme.split('## Deployment verification (verify-site)')[1] ?? '').split('\n## ')[0];
  check(
    siteSec.length > 0 &&
      /^\| 0 \| All match/m.test(siteSec) &&
      /^\| 1 \| Mismatch/m.test(siteSec) &&
      /^\| 2 \| Network/m.test(siteSec) &&
      /tacet-secret verify-site/.test(readme) &&
      !/agent-secret/.test(readme) &&
      !/Vaulted/.test(readme),
    '8p README verify-site 節在場＋exit 0/1/2 三行＋零競品名',
  );
  await fx.close();

  // ============ [9] 版本閘（19；JC2：engines 摘除＋bin 執行時 Node 版本閘）============
  secOpen(9, '版本閘');
  const { MIN_NODE_VERSION, nodeMeets } = await import('../src/nodever.ts');
  // 9a-9i nodever 三態邊界（低於／恰等／高於）＋字串 compare 咬點（24.10.0）＋nightly 尾巴
  const NV_CASES: [string, string, boolean][] = [
    ['9a', '24.6.9', false],
    ['9b', '24.7.0', true],
    ['9c', '24.7.1', true],
    ['9d', '23.99.99', false],
    ['9e', '25.0.0', true],
    ['9f', '26.8.1', true],
    ['9g', '22.22.1', false],
    ['9h', '24.10.0', true],
    ['9i', '24.7.0-nightly20250415abc', true],
  ];
  for (const [id, v, want] of NV_CASES) {
    const got = nodeMeets(v, MIN_NODE_VERSION);
    check(got === want, `${id} nodeMeets('${v}', '${MIN_NODE_VERSION}')→${want}（實際 ${got}）`);
  }

  // 9j-9o dist 靜態齒（emit 形：shebang／版本下限／英文錯誤語幹（零中文）／動態 import cli／閘前零依賴）
  const distBin = path.join(PKG, 'dist', 'bin.js');
  const distNodever = path.join(PKG, 'dist', 'nodever.js');
  const binJs = fs.existsSync(distBin) ? fs.readFileSync(distBin, 'utf8') : '';
  const nodeverJs = fs.existsSync(distNodever) ? fs.readFileSync(distNodever, 'utf8') : '';
  check(binJs.split('\n')[0] === '#!/usr/bin/env node', '9j dist/bin.js 首行 shebang（#!/usr/bin/env node）');
  // 下限字面 emit 在 nodever.js（bin.js 經 ./nodever.js 取 MIN_NODE_VERSION——單一真源）
  check(
    MIN_NODE_VERSION === '24.7.0' &&
      /export const MIN_NODE_VERSION = '24\.7\.0';/.test(nodeverJs) &&
      /from '\.\/nodever\.js'/.test(binJs) &&
      /\bMIN_NODE_VERSION\b/.test(binJs),
    '9k 版本下限 24.7.0（dist/nodever.js 常數 emit＋dist/bin.js 經 ./nodever.js 取用）',
  );
  check(
    binJs.includes('tacet-secret requires Node.js >=') && !binJs.includes('需要 Node.js'),
    '9l dist/bin.js contains English error stem (requires Node.js >=) + zero Chinese stems',
  );
  check(
    /import\('\.\/cli\.js'\)/.test(binJs) && !/(?:from\s+|import\(\s*)'[^']*\.ts'/.test(binJs),
    "9m dist/bin.js 動態 import('./cli.js') 在＋emit 零 .ts 規格符（rewriteRelativeImportExtensions 生效）",
  );
  check(!/^import\s[^;]*'\.\/cli\.js'/m.test(binJs), '9n dist/bin.js 無靜態 import cli（版本檢查先於 cli／core 載入）');
  // 閘前零依賴：bin.js 靜態 import 恰 ./nodever.js 一條；nodever.js 零 import（舊 Node 可解析執行）
  const binStaticFrom = [...binJs.matchAll(/^import\s+(?:[^;'(]*?\sfrom\s+)?'([^']+)'/gm)].map((m) => m[1]);
  const binDynamic = [...binJs.matchAll(/\bimport\(\s*'([^']+)'\s*\)/g)].map((m) => m[1]);
  check(
    JSON.stringify(binStaticFrom) === '["./nodever.js"]' &&
      JSON.stringify(binDynamic) === '["./cli.js"]' &&
      nodeverJs.length > 0 &&
      !/^\s*import[\s({]/m.test(nodeverJs) &&
      !/\bimport\(/.test(nodeverJs) &&
      !/\brequire\(/.test(nodeverJs),
    `9o 閘前零依賴（bin.js 靜態 import=${JSON.stringify(binStaticFrom)}／動態=${JSON.stringify(binDynamic)}；nodever.js 零 import）`,
  );

  // 9p-9q 行為面（帳數無條件；期望臂由 nodeMeets(目前 Node) 決定——node 26 CI 走放行臂，<24.7 走擋臂）
  const curNode = process.versions.node;
  const expectPass = nodeMeets(curNode, MIN_NODE_VERSION);
  const gateHit = (se: string) =>
    se.includes(`tacet-secret requires Node.js >= ${MIN_NODE_VERSION} (current v${curNode})`) &&
    !se.includes('需要 Node.js');
  const sp9p = spawnSync(process.execPath, [distBin], { encoding: 'utf8', timeout: 30_000, env: { ...process.env, HOME: TMP_HOME } });
  const se9p = sp9p.stderr ?? '';
  const so9p = sp9p.stdout ?? '';
  check(
    expectPass
      ? sp9p.status === 2 && !/需要 Node\.js/.test(se9p) && /Usage:/.test(so9p + se9p)
      : sp9p.status !== 0 && sp9p.status !== null && gateHit(se9p) && !/Usage:/.test(so9p),
    `9p bin.js 無參數（Node v${curNode}：期望${expectPass ? '放行→rc2 用法面＋stderr 無版本錯誤' : '擋→rc≠0＋English error with current version＋stdout no usage'}；實際 rc=${sp9p.status}）`,
  );
  // argv 透傳：bin.js --help（放行＝rc0＋用法；擋＝rc1＋英文錯誤——CLI 不載入）
  const sp9q = spawnSync(process.execPath, [distBin, '--help'], { encoding: 'utf8', timeout: 30_000, env: { ...process.env, HOME: TMP_HOME } });
  check(
    expectPass
      ? sp9q.status === 0 && /Usage:/.test(sp9q.stdout ?? '') && !/需要 Node\.js/.test(sp9q.stderr ?? '')
      : sp9q.status === 1 && gateHit(sp9q.stderr ?? '') && !/Usage:/.test(sp9q.stdout ?? ''),
    `9q bin.js --help argv 透傳（期望${expectPass ? '放行 rc0＋用法' : '擋 rc1＋English error'}；實際 rc=${sp9q.status}）`,
  );

  // 9r package 面：engines 殘留→紅；bin 指向版本閘入口且 dist 在場
  const pkg9 = JSON.parse(fs.readFileSync(path.join(PKG, 'package.json'), 'utf8'));
  check(
    !('engines' in pkg9) && pkg9.bin?.['tacet-secret'] === 'dist/bin.js' && fs.existsSync(path.join(PKG, pkg9.bin['tacet-secret'])),
    "9r package 面（engines 不在場＋bin tacet-secret＝dist/bin.js＋dist 檔在場）",
  );
  // 9s README face — anchor words: 「24.7.0」＋「runtime version gate」＋「`engines` removed」＋「dist/bin.js」
  check(
    /24\.7\.0/.test(readme) && /runtime version gate/.test(readme) && /`engines` removed/.test(readme) && /dist\/bin\.js/.test(readme),
    '9s README 版本需求面（24.7.0＋執行時版本閘＋engines 已摘除＋dist/bin.js）',
  );

  // ============ [10] fill_url canonical（22；JC3：server M2 fill_url query p=）============
  secOpen(10, 'fill_url canonical');
  {
    const ORIGIN = 'https://tacet.example';
    const kp = await generateEnvelopeKeyPair();
    const pub = kp.pubJwk as unknown as Record<string, string>;
    const sid = 'c'.repeat(32);
    const tok = 'T'.repeat(43);
    const b64j = (o: unknown) => Buffer.from(JSON.stringify(o), 'utf8').toString('base64url');
    const canonP = b64j({ kty: 'EC', crv: 'P-256', x: pub.x, y: pub.y, ext: true });
    const slotOf = (fill: string, retrieve = `/sreq/?s=${sid}&t=${tok}`) => ({ slot_id: sid, token: tok, fill_url: fill, retrieve_url: retrieve });
    const canonFill = `/sreq/?s=${sid}&p=${canonP}`;
    type Chk = { ok: true; fillLink: string; retrieveLink: string } | { ok: false; reason: string };
    const v = (fill: string, jwk: Record<string, unknown> = pub, retrieve?: string): Chk =>
      verifySreqSlotLinks(ORIGIN, slotOf(fill, retrieve), jwk, kp.privJwk) as Chk;
    const reasonOf = (c: Chk) => (c.ok ? '(ok)' : c.reason);

    // a) 欄序不比字串：本機公鑰以非規範欄序物件比對 canonical p=
    const c10a = v(canonFill, { crv: pub.crv, x: pub.x, y: pub.y, ext: true, kty: pub.kty });
    const privBack = c10a.ok ? JSON.parse(Buffer.from(c10a.retrieveLink.split('#k=')[1] ?? '', 'base64url').toString('utf8')) : null;
    check(
      c10a.ok &&
        c10a.fillLink === ORIGIN + canonFill &&
        !c10a.fillLink.includes('#') &&
        c10a.retrieveLink.startsWith(`${ORIGIN}/sreq/?s=${sid}&t=${tok}#k=`) &&
        privBack?.d === (kp.privJwk as unknown as Record<string, string>).d,
      `10a 非規範欄序 {crv,x,y,ext,kty}→ok（fillLink＝origin＋fill_url 零 #；retrieveLink＝origin＋retrieve_url＋#k= 私鑰；${reasonOf(c10a)}）`,
    );
    const c10b = v(canonFill, { ext: true, key_ops: [], y: pub.y, x: pub.x, crv: pub.crv, kty: pub.kty });
    check(c10b.ok, `10b ext/key_ops 前置欄序→ok（${reasonOf(c10b)}）`);

    // b) p 解碼面
    const c10c = v(`/sreq/?s=${sid}&p=!==`);
    check(!c10c.ok, `10c p 垃圾（!==）→拒（${reasonOf(c10c)}）`);
    const c10d = v(`/sreq/?s=${sid}&p=${Buffer.from('not-json{', 'utf8').toString('base64url')}`);
    check(!c10d.ok && /failed to decode/.test(reasonOf(c10d)), `10d p 非 JSON（b64url 可解）→拒（解碼失敗；${reasonOf(c10d)}）`);
    const c10e = v(`/sreq/?s=${sid}&p=${canonP}=`);
    check(!c10e.ok, `10e p 帶 = padding→拒（${reasonOf(c10e)}）`);
    const x42 = pub.x.slice(0, 42);
    const c10f = v(`/sreq/?s=${sid}&p=${b64j({ kty: 'EC', crv: 'P-256', x: x42, y: pub.y, ext: true })}`, { ...pub, x: x42 });
    check(!c10f.ok && /public key/.test(reasonOf(c10f)), `10f x 非 43 字（本機同值亦拒）→拒（${reasonOf(c10f)}）`);
    const c10g = v(`/sreq/?s=${sid}&p=${b64j({ kty: 'EC', crv: 'P-384', x: pub.x, y: pub.y, ext: true })}`);
    check(!c10g.ok && /public key/.test(reasonOf(c10g)), `10g crv 不符（P-384）→拒（${reasonOf(c10g)}）`);
    const c10h = v(`/sreq/?s=${sid}&p=${b64j({ kty: 'EC', crv: 'P-256', x: 'B'.repeat(43), y: pub.y, ext: true })}`);
    check(!c10h.ok && /public key/.test(reasonOf(c10h)), `10h x 異值（wrong-key）→拒（${reasonOf(c10h)}）`);
    const c10i = v(`/sreq/?s=${sid}&p=${b64j({ kty: 'EC', crv: 'P-256', x: pub.x, y: pub.y, ext: true, d: 'D'.repeat(43) })}`);
    check(!c10i.ok, `10i p 含私鑰欄 d→拒（${reasonOf(c10i)}）`);
    const c10i2 = v(`/sreq/?s=${sid}&p=${b64j({ kty: 'EC', crv: 'P-256', x: pub.x, y: pub.y, ext: false })}`);
    check(!c10i2.ok && /public key/.test(reasonOf(c10i2)), `10i2 ext 值異（p= ext:false／本機 ext:true）→拒（${reasonOf(c10i2)}）`);
    const c10i3 = v(`/sreq/?s=${sid}&p=${b64j({ kty: 'EC', crv: 'P-256', x: pub.x, y: pub.y, ext: true, key_ops: ['deriveBogus'] })}`);
    check(!c10i3.ok && /public key/.test(reasonOf(c10i3)), `10i3 key_ops 值異（p= ['deriveBogus']／本機 []）→拒（${reasonOf(c10i3)}）`);

    // c) retrieve_url 竄改／fill_url origin 劫持面／缺 p
    const c10j = v(canonFill, pub, `/sreq/?s=${sid}&t=${'U'.repeat(43)}`);
    check(!c10j.ok && /retrieve/.test(reasonOf(c10j)), `10j retrieve_url 竄改→拒（reason 點名 retrieve；${reasonOf(c10j)}）`);
    const c10k = v(`https://attacker.example${canonFill}`);
    check(!c10k.ok && /absolute URLs and \/\/host are refused/.test(reasonOf(c10k)), `10k fill_url 絕對網址→拒（${reasonOf(c10k)}）`);
    const c10l = v(`//attacker.example${canonFill}`);
    check(!c10l.ok && /absolute URLs and \/\/host are refused/.test(reasonOf(c10l)), `10l fill_url //host→拒（${reasonOf(c10l)}）`);
    const c10m = v(`/sreq/?s=${sid}`);
    check(!c10m.ok && /not in canonical form/.test(reasonOf(c10m)), `10m fill_url 缺 p（M1 舊形）→拒（${reasonOf(c10m)}）`);

    // d/e) runRequest×stub 毒態：rc1＋零連結＋零新取件包＋POST 恰一（零重試）；reason 不回顯 server 值
    const stateD = path.join(TMP_HOME, '.tacet-secret');
    const bundles = () => fs.readdirSync(stateD).filter((f) => f.endsWith('.retrieve.json')).sort();
    for (const [id, mode] of [['10n', 'wrong-key'], ['10o', 'absolute'], ['10p', 'host-rel'], ['10q', 'missing-p']] as const) {
      const ps = await new SreqStub(PAGES, { fillUrlMode: mode }).listen();
      const before = JSON.stringify(bundles());
      const rr = await runRequest({ base: ps.base, sums: SUMS_OK, ttl: '7d', tier: 'free', annualTokenRef: null, out: null, json: false });
      const out = rr.lines.join('\n');
      const posts = ps.reqLog.filter((r: any) => r.method === 'POST' && r.path === '/api/sreq').length;
      const after = JSON.stringify(bundles());
      await ps.close();
      check(
        rr.exit === 1 &&
          !out.includes('/sreq/?s=') &&
          !out.includes('attacker.example') &&
          /Stopped without building a link/.test(out) &&
          before === after &&
          posts === 1,
        `${id} runRequest×stub ${mode}→rc1＋零連結＋零新取件包＋POST 恰一（rc=${rr.exit}；POST ${posts}；包 ${before === after ? '不變' : '新增'}）`,
      );
    }

    // submit parseFillLink：query p=（M2）收／舊形 #p= 收／兩形並存異值拒（同值收）／缺 p 拒
    const pubP = b64j(pub);
    const okQ = parseFillLink(`${ORIGIN}/sreq/?s=${sid}&p=${canonP}`);
    const okF = parseFillLink(`${ORIGIN}/sreq/?s=${sid}#p=${pubP}`);
    const other = (await generateEnvelopeKeyPair()).pubJwk as unknown as Record<string, string>;
    const both = parseFillLink(`${ORIGIN}/sreq/?s=${sid}&p=${canonP}#p=${b64j(other)}`);
    const noP = parseFillLink(`${ORIGIN}/sreq/?s=${sid}`);
    check(
      !!okQ && okQ.slotId === sid && okQ.pubJwk.x === pub.x &&
        !!okF && okF.pubJwk.x === pub.x &&
        both === null &&
        noP === null,
      '10r submit parseFillLink（query p= 收／舊形 #p= 收／並存異值→拒（null）／缺 p 拒）',
    );
    const bothEq = parseFillLink(`${ORIGIN}/sreq/?s=${sid}&p=${canonP}#p=${canonP}`);
    check(!!bothEq && bothEq.pubJwk.x === pub.x, '10r2 並存同值→收');
    // 填寫連結 p= 解碼＝規範欄序 JWK 字串（server 重組形；stub canonical 與真 route 同欄序）
    check(
      Buffer.from(canonP, 'base64url').toString('utf8') === `{"kty":"EC","crv":"P-256","x":"${pub.x}","y":"${pub.y}","ext":true}`,
      '10s canonical p= 解碼＝{kty,crv,x,y,ext:true} 規範欄序',
    );
  }

  // ============ [11] 參照拒讀自管金鑰/狀態檔＋annual token 驗形（15）============
  // 合成值一律 SYNTH 前綴（真值零入）；檔名不含標記——拒絕訊息回顯參照字面（路徑），
  // 斷言針對的是「檔案內容」零外洩。
  secOpen(11, '參照拒讀自管金鑰/狀態檔＋annual token 驗形');
  {
    const MARK = 'SYNTH';
    const sd11 = path.join(TMP_HOME, '.tacet-secret');
    const anyReq11 = () => stub.reqLog.length; // 全請求數（GET+POST——deny/驗形負向鐵齒：連 N3 核對都零）
    const posts11 = () => stub.reqLog.filter((r: any) => r.method === 'POST' && r.path === '/api/sreq').length;
    const synthBundle = (sid: string) =>
      JSON.stringify(
        {
          v: 1,
          slot_id: `${MARK}slot${sid}`,
          tier: 'free',
          exp: 0,
          opened_at: 0,
          slot_nonce: `${MARK}nonce`,
          retrieve_link: `http://127.0.0.1:1/sreq/?s=${MARK}slot${sid}&t=${MARK}token${sid}#k=${MARK}key${sid}`,
          note: `${MARK} placeholder bundle`,
        },
        null,
        2,
      ) + '\n';
    const reservedOf = (refLit: string): { code: string | null; msg: string } => {
      const r = parseRef(refLit);
      try {
        if (r) resolveRefValue(r);
        return { code: null, msg: '(resolved)' };
      } catch (e) {
        return e instanceof RefError ? { code: e.code, msg: e.message } : { code: 'non-RefError', msg: String(e) };
      }
    };
    const RESERVED_RE = /never read as a reference/;

    // 合成取件包（stateDir 預設落包位）
    const bundleIn = path.join(sd11, `${'e'.repeat(32)}.retrieve.json`);
    fs.writeFileSync(bundleIn, synthBundle('01'), { mode: 0o600 });

    // 11a resolveRefValue 直呼：stateDir 取件包→ref-file-reserved（訊息零內容）
    const r11a = reservedOf(`file:${bundleIn}`);
    check(
      r11a.code === 'ref-file-reserved' && RESERVED_RE.test(r11a.msg) && !r11a.msg.includes(MARK) && !/#k|&t/.test(r11a.msg),
      `11a stateDir 取件包 file: 參照→ref-file-reserved（訊息零內容；code=${r11a.code}）`,
    );

    // 11b runRequest（in-process，json:true）：annual file:<取件包>→rc4＋零請求（含 N3 GET）＋全輸出零標記
    const p11b = anyReq11();
    const rr11b = await runRequest({ base, sums: SUMS_OK, ttl: '7d', tier: 'annual', annualTokenRef: `file:${bundleIn}`, out: null, json: true });
    const all11b = rr11b.lines.join('\n') + JSON.stringify(rr11b.jsonOut ?? {});
    check(
      rr11b.exit === 4 && RESERVED_RE.test(all11b) && !all11b.includes(MARK) && anyReq11() === p11b,
      `11b runRequest annual file:<取件包>→rc4＋拒讀＋wire 零（REQ ${anyReq11() - p11b}）＋lines/jsonOut 零標記（rc=${rr11b.exit}）`,
    );

    // 11c dist 子程序（--json；async spawn——stub 同程序，不可阻塞事件迴圈）：stdout+stderr 全面零標記＋wire 零
    const p11c = anyReq11();
    const sp11c = await new Promise<{ status: number | null; out: string }>((resolve) => {
      const cp = spawn(
        process.execPath,
        [distCli, 'request', '--annual', '--annual-token', `file:${bundleIn}`, '--base', base, '--sums', SUMS_OK, '--json'],
        { env: { ...process.env, HOME: TMP_HOME }, stdio: ['ignore', 'pipe', 'pipe'] },
      );
      let out = '';
      cp.stdout.on('data', (c) => (out += String(c)));
      cp.stderr.on('data', (c) => (out += String(c)));
      const t = setTimeout(() => cp.kill('SIGKILL'), 60_000);
      cp.on('close', (status) => {
        clearTimeout(t);
        resolve({ status, out });
      });
    });
    check(
      sp11c.status === 4 && RESERVED_RE.test(sp11c.out) && !sp11c.out.includes(MARK) && anyReq11() === p11c,
      `11c CLI 子程序 request --annual-token file:<取件包>→rc4＋stdout/stderr 零標記＋wire 零（rc=${sp11c.status}；REQ ${anyReq11() - p11c}）`,
    );

    // 11d mcp-state.key（內容刻意合成為 43 字 b64url 形＝無拒讀面時會通過驗形直上 wire）
    const mcpKey = path.join(sd11, 'mcp-state.key');
    fs.writeFileSync(mcpKey, MARK + 'A'.repeat(43 - MARK.length), { mode: 0o600 });
    const p11d = anyReq11();
    const rr11d = await runRequest({ base, sums: SUMS_OK, ttl: '7d', tier: 'annual', annualTokenRef: `file:${mcpKey}`, out: null, json: true });
    fs.rmSync(mcpKey, { force: true });
    const all11d = rr11d.lines.join('\n') + JSON.stringify(rr11d.jsonOut ?? {});
    check(
      rr11d.exit === 4 && RESERVED_RE.test(all11d) && !all11d.includes(MARK) && anyReq11() === p11d,
      `11d stateDir/mcp-state.key（43 字合成內容）→rc4＋拒讀＋wire 零（rc=${rr11d.exit}；REQ ${anyReq11() - p11d}）`,
    );

    // 11e stateDir/whitelist（工具設定檔）→ref-file-reserved（測後即刪，不污染其他段）
    const wlFile = path.join(sd11, 'whitelist');
    fs.writeFileSync(wlFile, `# ${MARK} whitelist\n/nonexistent/${MARK}-path\n`);
    const r11e = reservedOf(`file:${wlFile}`);
    fs.rmSync(wlFile, { force: true });
    check(
      r11e.code === 'ref-file-reserved' && !r11e.msg.includes(MARK),
      `11e stateDir/whitelist→ref-file-reserved（code=${r11e.code}）`,
    );

    // 11f／11g 白名單目錄（TACET_SECRET_WHITELIST）內：*.retrieve.json 任意處拒＋symlink 以 realpath 判
    const wl11 = fs.mkdtempSync(path.join(os.tmpdir(), 'cli-gate-wl11-'));
    process.env['TACET_SECRET_WHITELIST'] = wl11;
    let r11f: { code: string | null; msg: string } = { code: null, msg: '' };
    let r11g1: { code: string | null; msg: string } = { code: null, msg: '' };
    let r11g2: { code: string | null; msg: string } = { code: null, msg: '' };
    let r11m: { code: string | null; msg: string } = { code: null, msg: '' };
    let r11m2: { code: string | null; msg: string } = { code: null, msg: '' };
    try {
      const outsideBundle = path.join(wl11, 'custom-out.retrieve.json');
      fs.writeFileSync(outsideBundle, synthBundle('02'), { mode: 0o600 });
      r11f = reservedOf(`file:${outsideBundle}`);
      // 無害檔名 symlink → stateDir 取件包／→ 白名單內 .retrieve.json：realpath 對比，原始字面不可繞
      const link1 = path.join(wl11, 'token-a.txt');
      const link2 = path.join(wl11, 'token-b.txt');
      fs.symlinkSync(bundleIn, link1);
      fs.symlinkSync(outsideBundle, link2);
      r11g1 = reservedOf(`file:${link1}`);
      r11g2 = reservedOf(`file:${link2}`);
      // case-variant 家族（realpath 不摺疊大小寫——檔名族比對須不分大小寫，否則白名單內可讀出）
      const cv = path.join(wl11, 'pick.RETRIEVE.json');
      fs.writeFileSync(cv, synthBundle('03'), { mode: 0o600 });
      r11m = reservedOf(`file:${cv}`);
      // 別名終點 case-variant：無害名 symlink→變體取件包（此形不落詞法預拒——realpath 終點面＋不分大小寫族判拒）
      fs.symlinkSync(cv, path.join(wl11, 'alias.txt'));
      r11m2 = reservedOf(`file:${path.join(wl11, 'alias.txt')}`);
    } finally {
      delete process.env['TACET_SECRET_WHITELIST'];
    }
    check(
      r11f.code === 'ref-file-reserved' && !r11f.msg.includes(MARK),
      `11f 白名單目錄內 *.retrieve.json（stateDir 外；--out 自訂落包形）→ref-file-reserved（code=${r11f.code}）`,
    );
    check(
      r11g1.code === 'ref-file-reserved' && r11g2.code === 'ref-file-reserved' && !(r11g1.msg + r11g2.msg).includes(MARK),
      `11g 無害檔名 symlink→取件包（stateDir 內／外）realpath 判拒（code=${r11g1.code}/${r11g2.code}）`,
    );
    check(
      r11m.code === 'ref-file-reserved' && RESERVED_RE.test(r11m.msg) && !r11m.msg.includes(MARK),
      `11m 白名單目錄內 case-variant 家族（pick.RETRIEVE.json）→ref-file-reserved（檔名族不分大小寫；code=${r11m.code}）`,
    );
    check(
      r11m2.code === 'ref-file-reserved' && RESERVED_RE.test(r11m2.msg) && r11m2.msg === r11m.msg && !(r11m.msg + r11m2.msg).includes(MARK),
      `11m2 別名終點（無害名 symlink→case-variant 取件包）realpath 終點不分大小寫判拒＋訊息同形（code=${r11m2.code}）`,
    );

    // 11n 家族存在／不存在（含固定名缺席）三探針：同 code 同訊息（嚴格全等）＝零存在性映射
    // 前提自核：存在探針確在盤、兩缺席探針確不在盤（11d 已 rm mcp-state.key；d×32 名未寫盤）
    const absent11n = path.join(sd11, `${'d'.repeat(32)}.retrieve.json`);
    const absentKey11n = path.join(sd11, 'mcp-state.key');
    const premise11n = fs.existsSync(bundleIn) && !fs.existsSync(absent11n) && !fs.existsSync(absentKey11n);
    const r11nA = reservedOf(`file:${bundleIn}`);
    const r11nB = reservedOf(`file:${absent11n}`);
    const r11nC = reservedOf(`file:${absentKey11n}`);
    check(
      premise11n &&
        r11nA.code === 'ref-file-reserved' && r11nB.code === 'ref-file-reserved' && r11nC.code === 'ref-file-reserved' &&
        r11nA.msg === r11nB.msg && r11nA.msg === r11nC.msg &&
        !(r11nA.msg + r11nB.msg + r11nC.msg).includes(MARK),
      `11n 家族存在／不存在（含固定名缺席）同 code 同訊息＝零存在性映射（code=${r11nA.code}/${r11nB.code}/${r11nC.code}；前提=${premise11n}）`,
    );

    // 11h submit 內容參照同面拒：file:<取件包>→rc4＋零 fill POST＋零標記
    const f11h = anyReq11();
    const sr11h = await runSubmit({ base, fillLink: fillLink[1], sourceRef: `file:${bundleIn}`, confirmInput: parts.slotId, allowNonTty: true });
    const all11h = [...sr11h.lines, ...(sr11h.stderr ?? [])].join('\n');
    check(
      sr11h.exit === 4 && RESERVED_RE.test(all11h) && !all11h.includes(MARK) && anyReq11() === f11h,
      `11h submit 內容參照 file:<取件包>→rc4＋自管拒＋零 fill POST＋零標記（rc=${sr11h.exit}）`,
    );

    // 11i isAnnualTokenShape 單元：43 字 b64url 收；42/44/padding/+/ /尾換行/空 拒
    const shape = (v: string) => (typeof isAnnualTokenShape === 'function' ? isAnnualTokenShape(v) : null);
    const shapeOk =
      shape('A'.repeat(43)) === true &&
      shape('aZ09_-'.repeat(7) + 'x') === true &&
      shape('A'.repeat(42)) === false &&
      shape('A'.repeat(44)) === false &&
      shape('A'.repeat(42) + '=') === false &&
      shape('A'.repeat(43) + '=') === false &&
      shape('A'.repeat(42) + '+') === false &&
      shape('A'.repeat(42) + '/') === false &&
      shape('A'.repeat(43) + '\n') === false &&
      shape('') === false;
    check(shapeOk, `11i isAnnualTokenShape（43 字 b64url 收；42/44/=/+/ //尾換行/空 拒；export=${typeof isAnnualTokenShape}）`);

    // 11j 驗形負向：合引用（白名單內普通檔）＋值不合形→rc4＋「權杖形」＋wire 零＋值零回顯
    // 11k 正向回歸：白名單內非金鑰檔（43 字合成 b64url）→照舊走通至 stub
    const wl11b = fs.mkdtempSync(path.join(os.tmpdir(), 'cli-gate-wl11b-'));
    const shortTok = path.join(wl11b, 'short.txt');
    const goodTok = path.join(wl11b, 'annual.txt');
    fs.writeFileSync(shortTok, `${MARK}short`);
    fs.writeFileSync(goodTok, 'A'.repeat(43));
    process.env['TACET_SECRET_WHITELIST'] = wl11b;
    let rr11j: { exit: number; lines: string[]; jsonOut?: Record<string, unknown> } | null = null;
    let rr11k: { exit: number; lines: string[]; jsonOut?: Record<string, unknown> } | null = null;
    let d11j = -1;
    let d11k = -1;
    try {
      const p0 = anyReq11();
      rr11j = await runRequest({ base, sums: SUMS_OK, ttl: '7d', tier: 'annual', annualTokenRef: `file:${shortTok}`, out: null, json: true });
      d11j = anyReq11() - p0;
      const p1 = posts11();
      rr11k = await runRequest({ base, sums: SUMS_OK, ttl: '14d', tier: 'annual', annualTokenRef: `file:${goodTok}`, out: null, json: true });
      d11k = posts11() - p1;
    } finally {
      delete process.env['TACET_SECRET_WHITELIST'];
    }
    const all11j = (rr11j?.lines ?? []).join('\n') + JSON.stringify(rr11j?.jsonOut ?? {});
    check(
      rr11j !== null && rr11j.exit === 4 && /wrong shape/.test(all11j) && !all11j.includes(MARK) && d11j === 0,
      `11j annual token 不合形（合引用）→rc4＋權杖形＋wire 零＋值零回顯（rc=${rr11j?.exit}；REQ ${d11j}）`,
    );
    const all11k = (rr11k?.lines ?? []).join('\n') + JSON.stringify(rr11k?.jsonOut ?? {});
    check(
      rr11k !== null && rr11k.exit === 0 && /tier annual/.test(all11k) && d11k === 1 && !all11k.includes('A'.repeat(43)),
      `11k 正向回歸：白名單內非金鑰檔 file:（43 字合成）→rc0＋tier annual＋POST 恰一＋值零回顯（rc=${rr11k?.exit}；POST ${d11k}）`,
    );

    // 11o env: 形驗形負向（仿 11j）：env 白名單預設前綴 TACET_SECRET_ 放行＋值 42 字不合形
    //     →rc4＋權杖形＋wire 零（含 N3 GET）＋值與變數名零回顯
    process.env['TACET_SECRET_PROBE_ANN'] = 'B'.repeat(42);
    let rr11o: { exit: number; lines: string[]; jsonOut?: Record<string, unknown> } | null = null;
    let d11o = -1;
    try {
      const p0 = anyReq11();
      rr11o = await runRequest({ base, sums: SUMS_OK, ttl: '7d', tier: 'annual', annualTokenRef: 'env:TACET_SECRET_PROBE_ANN', out: null, json: true });
      d11o = anyReq11() - p0;
    } finally {
      delete process.env['TACET_SECRET_PROBE_ANN'];
    }
    const all11o = (rr11o?.lines ?? []).join('\n') + JSON.stringify(rr11o?.jsonOut ?? {});
    check(
      rr11o !== null && rr11o.exit === 4 && /wrong shape/.test(all11o) && d11o === 0 &&
        !all11o.includes('B'.repeat(42)) && !all11o.includes('TACET_SECRET_PROBE_ANN'),
      `11o env: 年卡 token 不合形→rc4＋權杖形＋wire 零＋值零回顯（rc=${rr11o?.exit}；REQ ${d11o}）`,
    );
  }

  // ============ [12] send 一次性祕密（23）============
  secOpen(12, 'send 一次性祕密');
  {
    const sd12 = path.join(TMP_HOME, '.tacet-secret');
    const secretsPosts = () => stub.reqLog.filter((r: any) => r.method === 'POST' && r.path === '/api/secrets').length;
    const b64ToKey = (s: string) => new Uint8Array(Buffer.from(s, 'base64url'));

    // 12a jr5s 本機加密同構：decrypt(wire,key,id)==原文（wire 前綴 jr5s.）
    const text12a = 'TACET-SEND-12A-one-time-fake';
    const p12a = await prepareSecret(text12a);
    check(
      p12a.wire.startsWith('jr5s.') && (await jr5sDecrypt(p12a.wire, p12a.key, p12a.id)) === text12a,
      '12a prepareSecret：jr5sDecrypt(wire,key,id)==原文（與網頁同構）',
    );

    // 12b id 推導：id==sha256(b64url(S)) 前 32 hex＋S b64url 43 字
    check(
      p12a.id === (await secretIdOfKey(p12a.keyB64url)) && /^[0-9a-f]{32}$/.test(p12a.id) && p12a.keyB64url.length === 43,
      '12b id==sha256(S)[:32]（32 hex）＋S b64url 43 字',
    );

    // 12c 512/513 邊界（513＝rc2 附字數＋零 POST）
    const r12c512 = await runSend({ base, ttlDays: 1, stdinText: 'x'.repeat(512), copy: false, out: null, yes: true });
    check(r12c512.exit === 0 && stub.secrets.size >= 1, `12c1 512 字元（帽上）＝rc0 建立（rc=${r12c512.exit}）`);
    const post12c = secretsPosts();
    const r12c513 = await runSend({ base, ttlDays: 1, stdinText: 'x'.repeat(513), copy: false, out: null, yes: true });
    const allc513 = r12c513.lines.join('\n') + (r12c513.stderr ?? []).join('\n');
    check(
      r12c513.exit === 2 && allc513.includes('513') && secretsPosts() === post12c,
      `12c2 513 字元＝rc2 報錯附字數＋零 POST（rc=${r12c513.exit}；POST 增量 ${secretsPosts() - post12c}）`,
    );

    // 12d 三輸入皆通＋客戶端全程（fragment 金鑰→stub 取回→decrypt==原文；12d1 兼尾換行剔）
    const rt12 = async (link: string, expect: string): Promise<boolean> => {
      const q = /\/secret\/\?s=([0-9a-f]{32})#k=([A-Za-z0-9_-]{43})$/.exec(link);
      if (!q) return false;
      const res = await fetch(`${base}/api/secrets/${q[1]}`);
      if (res.status !== 200) return false;
      const j = (await res.json()) as { ciphertext?: string };
      if (typeof j.ciphertext !== 'string') return false;
      return (await jr5sDecrypt(j.ciphertext, b64ToKey(q[2]), q[1])) === expect;
    };
    const t12stdin = 'TACET-12D-stdin-fake';
    const r12stdin = await runSend({ base, ttlDays: 1, stdinText: t12stdin + '\n', copy: false, out: null, yes: true });
    check(
      r12stdin.exit === 0 && r12stdin.lines.length === 1 && (await rt12(r12stdin.lines[0], t12stdin)),
      `12d1 stdin 輸入＝rc0＋尾換行剔＋全程 decrypt==原文（rc=${r12stdin.exit}）`,
    );
    const wl12 = fs.mkdtempSync(path.join(os.tmpdir(), 'cli-gate-wl12-'));
    const f12 = path.join(wl12, 'send-12d-file.txt');
    fs.writeFileSync(f12, 'TACET-12D-file-fake', { mode: 0o600 });
    let r12file: { exit: number; lines: string[] } | null = null;
    try {
      process.env.TACET_SECRET_WHITELIST = wl12; // stateDir 子樹＝ reserved（不供參照讀取）——白名單另關目錄
      r12file = await runSend({ base, ttlDays: 3, fileArg: f12, copy: false, out: null, yes: true });
    } finally {
      delete process.env.TACET_SECRET_WHITELIST;
    }
    check(
      r12file !== null && r12file.exit === 0 && (await rt12(r12file.lines[0], 'TACET-12D-file-fake')),
      `12d2 --file 白名單輸入＝rc0＋全程 decrypt==原文（ttl 3；rc=${r12file?.exit}）`,
    );
    process.env['TACET_SECRET_PROBE_12D'] = 'TACET-12D-env-fake';
    let r12env: { exit: number; lines: string[] } | null = null;
    try {
      r12env = await runSend({ base, ttlDays: 7, envArg: 'TACET_SECRET_PROBE_12D', copy: false, out: null, yes: true });
    } finally {
      delete process.env['TACET_SECRET_PROBE_12D'];
    }
    check(
      r12env !== null && r12env.exit === 0 && (await rt12(r12env.lines[0], 'TACET-12D-env-fake')),
      `12d3 --env 白名單輸入＝rc0＋全程 decrypt==原文（ttl 7；rc=${r12env?.exit}）`,
    );

    // 12e argv 明文一律拒（位置參數≠null＝拒；空＝放行）
    check(
      checkSendInvocation(['TACET-12E-argv-plaintext']) !== null && checkSendInvocation([]) === null,
      '12e argv 位置參數＝拒（明文永不進 argv）；空位置參數＝放行',
    );

    // 12f --copy 無剪貼簿工具＝rc1 報錯＋stdout 零連結＋不退回印出＋零 POST
    const origPath12 = process.env.PATH;
    const post12f = secretsPosts();
    let r12f: { exit: number; lines: string[]; stderr?: string[] } | null = null;
    try {
      process.env.PATH = '';
      r12f = await runSend({ base, ttlDays: 1, stdinText: 'TACET-12F', copy: true, out: null, yes: true });
    } finally {
      process.env.PATH = origPath12;
    }
    const allf = (r12f?.lines ?? []).join('\n') + (r12f?.stderr ?? []).join('\n');
    check(
      r12f !== null && r12f.exit === 1 && allf.includes('clipboard') && r12f.lines.length === 0 && !allf.includes('#k=') && secretsPosts() === post12f,
      `12f --copy 無工具＝rc1＋stdout 零連結零退回印出＋零 POST（rc=${r12f?.exit}；POST 增量 ${secretsPosts() - post12f}）`,
    );

    // 12g --copy 成功面（PATH 樁 pbcopy：連結落剪貼簿、stdout 只摘要零連結）
    const bin12 = fs.mkdtempSync(path.join(os.tmpdir(), 'cli-gate-bin12-'));
    const clipTarget = path.join(bin12, 'clip-target.txt');
    fs.writeFileSync(path.join(bin12, 'pbcopy'), '#!/bin/sh\ncat > ' + clipTarget + '\n', { mode: 0o755 });
    let r12g: { exit: number; lines: string[]; stderr?: string[] } | null = null;
    let toolFound12 = false;
    try {
      process.env.PATH = bin12 + path.delimiter + origPath12;
      toolFound12 = findClipboardTool() !== null;
      r12g = await runSend({ base, ttlDays: 1, stdinText: 'TACET-12G-copy', copy: true, out: null, yes: true });
    } finally {
      process.env.PATH = origPath12;
    }
    const allg = (r12g?.lines ?? []).join('\n');
    check(
      r12g !== null && r12g.exit === 0 && toolFound12 && !allg.includes('#k=') && allg.includes('Created:'),
      `12g1 --copy 樁工具＝rc0＋stdout 只摘要零連結（rc=${r12g?.exit}；tool=${toolFound12}）`,
    );
    let clip12 = '';
    try {
      clip12 = fs.readFileSync(clipTarget, 'utf8');
    } catch {
      clip12 = '';
    }
    check(/^http\S*\/secret\/\?s=[0-9a-f]{32}#k=[A-Za-z0-9_-]{43}$/.test(clip12), '12g2 --copy 連結落剪貼簿面（樁 pbcopy 收完整連結）');

    // 12h --out 面：600＋內容＝連結＋stdout 零連結；已存在／越界＝rc4
    const o12 = path.join(sd12, 'send-12h.txt');
    const r12h = await runSend({ base, ttlDays: 1, stdinText: 'TACET-12H-out', copy: false, out: o12, yes: true });
    const allh = (r12h.lines ?? []).join('\n');
    let mode12 = 0;
    let content12 = '';
    try {
      mode12 = fs.statSync(o12).mode & 0o777;
      content12 = fs.readFileSync(o12, 'utf8');
    } catch {
      /* 缺席面 */
    }
    check(
      r12h.exit === 0 && mode12 === 0o600 && content12.startsWith('http') && content12.includes('#k=') && !allh.includes('#k=') && allh.includes('Created:'),
      `12h1 --out＝rc0＋檔 600 內容＝連結＋stdout 只摘要零連結（rc=${r12h.exit}；mode=${mode12.toString(8)}）`,
    );
    fs.writeFileSync(path.join(sd12, 'send-12h2.txt'), 'x');
    const r12h2 = await runSend({ base, ttlDays: 1, stdinText: 'TACET-12H2', copy: false, out: path.join(sd12, 'send-12h2.txt'), yes: true });
    check(r12h2.exit === 4, `12h2 --out 已存在＝rc4 不覆蓋（rc=${r12h2.exit}）`);
    const r12h3 = await runSend({ base, ttlDays: 1, stdinText: 'TACET-12H3', copy: false, out: path.join(TMP_HOME, 'send-12h3-outside.txt'), yes: true });
    check(
      r12h3.exit === 4 && (r12h3.stderr ?? []).join('').includes('not whitelisted'),
      `12h3 --out 越界＝rc4（rc=${r12h3.exit}）`,
    );

    // 12i 確認閘：無 tty＝rc3 零 POST／錯答＝rc5 零 POST／yes＝rc0＋prompt 零內容
    const post12i = secretsPosts();
    const r12i3 = await runSend({ base, ttlDays: 1, stdinText: 'TACET-12I', copy: false, out: null, yes: false, ttyIO: null });
    check(r12i3.exit === 3 && secretsPosts() === post12i, `12i1 無 /dev/tty 且無 --yes＝rc3＋零 POST（rc=${r12i3.exit}）`);
    const r12i5 = await runSend({
      base, ttlDays: 1, stdinText: 'TACET-12I', copy: false, out: null, yes: false,
      ttyIO: { write() {}, readLine: () => 'nope', close() {} },
    });
    check(r12i5.exit === 5 && secretsPosts() === post12i, `12i2 錯答＝rc5 中止＋零 POST（rc=${r12i5.exit}）`);
    const prompts12: string[] = [];
    const r12i0 = await runSend({
      base, ttlDays: 1, stdinText: 'TACET-12I-yes', copy: false, out: null, yes: false,
      ttyIO: { write: (s: string) => prompts12.push(s), readLine: () => 'yes', close: () => {} },
    });
    check(
      r12i0.exit === 0 && prompts12.length === 1 && prompts12[0].includes('13 characters') && prompts12[0].includes('1 day') && !prompts12[0].includes('TACET-12I-yes'),
      `12i3 yes＝rc0＋prompt 顯示字數/效期＋零內容（rc=${r12i0.exit}）`,
    );

    // 12j 429 限流面（rc1＋說明＋零明文回顯）
    stub.secretsMode = 'limit429';
    let r12j: { exit: number; lines: string[]; stderr?: string[] } | null = null;
    try {
      r12j = await runSend({ base, ttlDays: 1, stdinText: 'TACET-12J', copy: false, out: null, yes: true });
    } finally {
      stub.secretsMode = 'ok';
    }
    const allj = (r12j?.stderr ?? []).join('');
    check(
      r12j !== null && r12j.exit === 1 && allj.includes('429') && allj.includes('2 per IP per minute') && allj.includes('20 per day') && !allj.includes('TACET-12J'),
      `12j 429＝rc1＋限流說明＋零明文回顯（rc=${r12j?.exit}）`,
    );

    // 12k 金鑰 never 進請求面：queryKeys 恰 s、bodyKeys 恰 ciphertext+ttl_days、url 零 #k=
    const logOk12 =
      stub.secretsLog.length >= 3 &&
      stub.secretsLog.every(
        (e: any) => e.queryKeys.join() === 's' && e.bodyKeys.slice().sort().join() === 'ciphertext,ttl_days' && !e.url.includes('#k='),
      );
    check(
      logOk12,
      `12k 金鑰 never 進請求（secretsLog ${stub.secretsLog.length} 筆：queryKeys 恰 s／bodyKeys 恰二鍵／url 零 #k=）`,
    );

    // 12l tryShortLink：正形收；邪形／HTTP 錯／網路例外全 null（靜默退回面）
    const fakeFetch = (body: unknown, fail = false): typeof fetch =>
      (async () => {
        if (fail) throw new Error('net-down');
        return { ok: true, json: async () => body } as Response;
      }) as unknown as typeof fetch;
    const okShort = await tryShortLink('a'.repeat(32), 1, fakeFetch({ short: 'https://s.tacet.ink/ab3de' }));
    const evilShort = await tryShortLink('a'.repeat(32), 1, fakeFetch({ short: 'https://evil.example/xxxxx' }));
    const httpErr = await tryShortLink(
      'a'.repeat(32),
      1,
      (async () => ({ ok: false, json: async () => ({}) })) as unknown as typeof fetch,
    );
    const netErr = await tryShortLink('a'.repeat(32), 1, fakeFetch(null, true));
    check(
      okShort === 'https://s.tacet.ink/ab3de' && evilShort === null && httpErr === null && netErr === null,
      '12l tryShortLink：正形收／邪形／HTTP 錯／網路例外全 null',
    );

    // 12m canonical 連結形（stub base：正典恆在、無短連結嘗試）
    const escBase12 = base.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    check(
      new RegExp('^' + escBase12 + '/secret/\\?s=[0-9a-f]{32}#k=[A-Za-z0-9_-]{43}$').test(r12stdin.lines[0]),
      '12m 連結＝canonical 形（/secret/?s=<32hex>#k=<43 字>）',
    );

    // 12n 空輸入＝rc2＋零 POST
    const post12n = secretsPosts();
    const r12n = await runSend({ base, ttlDays: 1, stdinText: '', copy: false, out: null, yes: true });
    check(
      r12n.exit === 2 && (r12n.stderr ?? []).join('').includes('empty') && secretsPosts() === post12n,
      `12n 空輸入＝rc2＋零 POST（rc=${r12n.exit}）`,
    );

    // 12o ttl 形檢：2 不在白名單＝rc2 零網路
    const post12o = secretsPosts();
    const r12o = await runSend({ base, ttlDays: 2, stdinText: 'TACET-12O', copy: false, out: null, yes: true });
    check(r12o.exit === 2 && secretsPosts() === post12o, `12o --ttl 2＝rc2（白名單 1/3/7）＋零網路（rc=${r12o.exit}）`);
  }

  // ============ [13] send 毒化齒（8，designated-RED；4 齒 × pristine-GREEN＋毒化專用 RED）============
  secOpen(13, 'send 毒化齒');
  // ①明文現身 stdout/stderr：上限報錯回顯原文（字數→原文前 40 字）
  await tooth(
    '6',
    SRC('send.ts'),
    'Input exceeds the server limit: ${content.length} characters',
    'Input exceeds the server limit: ${content.slice(0, 40)} characters',
    `import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createRequire } from 'node:module';
const home = fs.mkdtempSync(path.join(os.tmpdir(), 'tooth6-home-'));
process.env.HOME = home;
fs.mkdirSync(path.join(home, '.tacet-secret'), { recursive: true, mode: 0o700 });
const { SreqStub } = createRequire(${JSON.stringify(path.join(PKG, 'scripts', 'lib', 'devstack-stub.cjs'))})(${JSON.stringify(path.join(PKG, 'scripts', 'lib', 'devstack-stub.cjs'))});
const pages = fs.mkdtempSync(path.join(os.tmpdir(), 'tooth6-pages-'));
const stub = await new SreqStub(pages).listen();
const { runSend } = await import(${JSON.stringify(pathToFileURL(SRC('send.ts')).href)});
const CANARY = 'TOOTH6-PLAINTEXT-CANARY';
const r = await runSend({ base: stub.base, ttlDays: 1, stdinText: CANARY + 'x'.repeat(520), copy: false, out: null, yes: true });
const all = r.lines.join(' | ') + ' | ' + (r.stderr ?? []).join(' | ');
await stub.close();
if (r.exit !== 2 || all.includes(CANARY)) { console.error('TOOTH6-RED 不變式破（明文現身輸出面：rc=' + r.exit + '）'); process.exit(16); }
console.log('TOOTH6-OK（上限報錯＝僅字數、零明文）');
process.exit(0);
`,
    'TOOTH6-RED',
    16,
    13,
  );
  // ②金鑰進 query 而非 fragment：canonical #k=→&k=
  await tooth(
    '7',
    SRC('send.ts'),
    'const canonical = `${base0}/secret/?s=${sealed.id}#k=${sealed.keyB64url}`;',
    'const canonical = `${base0}/secret/?s=${sealed.id}&k=${sealed.keyB64url}`;',
    `import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createRequire } from 'node:module';
const home = fs.mkdtempSync(path.join(os.tmpdir(), 'tooth7-home-'));
process.env.HOME = home;
fs.mkdirSync(path.join(home, '.tacet-secret'), { recursive: true, mode: 0o700 });
const { SreqStub } = createRequire(${JSON.stringify(path.join(PKG, 'scripts', 'lib', 'devstack-stub.cjs'))})(${JSON.stringify(path.join(PKG, 'scripts', 'lib', 'devstack-stub.cjs'))});
const pages = fs.mkdtempSync(path.join(os.tmpdir(), 'tooth7-pages-'));
const stub = await new SreqStub(pages).listen();
const { runSend } = await import(${JSON.stringify(pathToFileURL(SRC('send.ts')).href)});
const r = await runSend({ base: stub.base, ttlDays: 1, stdinText: 'TOOTH7-fake-text', copy: false, out: null, yes: true });
if (r.exit !== 0) { console.error('TOOTH7-CRASH 非預期（rc=' + r.exit + '）' + (r.stderr ?? []).join(' ').slice(-200)); process.exit(6); }
const link = r.lines[0] ?? '';
const km = /#k=([A-Za-z0-9_-]{43})$/.exec(link);
const last = stub.secretsLog[stub.secretsLog.length - 1];
const wireOk = km !== null && !link.includes('&k=') && last !== undefined && last.queryKeys.join() === 's' && !last.url.includes(km[1]);
await stub.close();
if (!wireOk) { console.error('TOOTH7-RED 不變式破（金鑰現身 query 面）'); process.exit(17); }
console.log('TOOTH7-OK（金鑰只在 fragment；請求 query 恰 s）');
process.exit(0);
`,
    'TOOTH7-RED',
    17,
    13,
  );
  // ③接受 argv 明文：位置參數守衛摘除
  await tooth(
    '8',
    SRC('send.ts'),
    'if (positional.length > 0) {',
    'if (false && positional.length > 0) {',
    `const { checkSendInvocation } = await import(${JSON.stringify(pathToFileURL(SRC('send.ts')).href)});
const msg = checkSendInvocation(['TOOTH8-argv-plaintext']);
if (msg === null) { console.error('TOOTH8-RED 不變式破（argv 明文被接受）'); process.exit(18); }
if (checkSendInvocation([]) !== null) { console.error('TOOTH8-CRASH 空位置參數誤拒'); process.exit(6); }
console.log('TOOTH8-OK（argv 位置參數拒）');
process.exit(0);
`,
    'TOOTH8-RED',
    18,
    13,
  );
  // ④--copy 模式連結照印 stdout：零連結交付面摘除
  await tooth(
    '9',
    SRC('send.ts'),
    'if (o.copy || o.out) {',
    'if (false && (o.copy || o.out)) {',
    `import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createRequire } from 'node:module';
const home = fs.mkdtempSync(path.join(os.tmpdir(), 'tooth9-home-'));
process.env.HOME = home;
fs.mkdirSync(path.join(home, '.tacet-secret'), { recursive: true, mode: 0o700 });
const { SreqStub } = createRequire(${JSON.stringify(path.join(PKG, 'scripts', 'lib', 'devstack-stub.cjs'))})(${JSON.stringify(path.join(PKG, 'scripts', 'lib', 'devstack-stub.cjs'))});
const pages = fs.mkdtempSync(path.join(os.tmpdir(), 'tooth9-pages-'));
const stub = await new SreqStub(pages).listen();
const bin = fs.mkdtempSync(path.join(os.tmpdir(), 'tooth9-bin-'));
const target = path.join(bin, 'clip.txt');
fs.writeFileSync(path.join(bin, 'pbcopy'), '#!/bin/sh\\ncat > ' + target + '\\n', { mode: 0o755 });
process.env.PATH = bin + path.delimiter + process.env.PATH;
const { runSend } = await import(${JSON.stringify(pathToFileURL(SRC('send.ts')).href)});
const r = await runSend({ base: stub.base, ttlDays: 1, stdinText: 'TOOTH9-fake-text', copy: true, out: null, yes: true });
if (r.exit !== 0) { console.error('TOOTH9-CRASH 非預期（rc=' + r.exit + '）' + (r.stderr ?? []).join(' ').slice(-200)); process.exit(6); }
const out = r.lines.join(' | ');
let clip = '';
try { clip = fs.readFileSync(target, 'utf8'); } catch { clip = ''; }
await stub.close();
if (out.includes('#k=')) { console.error('TOOTH9-RED 不變式破（--copy 模式 stdout 照印連結）'); process.exit(19); }
if (!clip.includes('#k=')) { console.error('TOOTH9-CRASH 剪貼簿面未落（pristine 臂應綠）'); process.exit(6); }
console.log('TOOTH9-OK（--copy stdout 零連結；連結落剪貼簿）');
process.exit(0);
`,
    'TOOTH9-RED',
    19,
    13,
  );

  // ============ [14] src 字串英掃描閘（4；字串常值排除註解：零中日文字元＋零 em dash；毒化齒證明偵測）============
  secOpen(14, 'src 字串英掃描閘');
  const { scanSrcStrings } = await import(pathToFileURL(path.join(PKG, 'scripts', 'lib', 'scan-src-strings.ts')).href);
  const viol14 = scanSrcStrings(path.join(PKG, 'src'));
  check(
    viol14.length === 0,
    `14a src 字串常值零中日文字元（排除註解；quote-aware 剝除；violations ${viol14.length}${viol14.length > 0 ? ': ' + viol14.slice(0, 3).map((x: { file: string; line: number; kind: string }) => `${x.file}:${x.line} ${x.kind}`).join('; ') : ''})`,
  );
  const em14 = viol14.filter((x: { kind: string }) => x.kind === 'EMDASH');
  check(em14.length === 0, `14b src 字串常值零 em dash（violations ${em14.length}）`);
  // 毒化齒 S：refs.ts 塞回一句中文→掃描閘轉 RED（專用碼 21）——卡面 §4「毒化＝塞回一句中文→轉紅」
  await tooth(
    'S',
    SRC('refs.ts'),
    "const RESERVED_REF_MSG = 'file reference rejected: the path is inside the tool state directory or matches the retrieve bundle file family; it is never read as a reference';",
    "const RESERVED_REF_MSG = '檔案參照被拒：此路徑在工具狀態目錄內或屬於取件包檔案家族；永不供參照讀取';",
    `const { scanSrcStrings } = await import(${JSON.stringify(pathToFileURL(path.join(PKG, 'scripts', 'lib', 'scan-src-strings.ts')).href)});
const v = scanSrcStrings(${JSON.stringify(path.join(PKG, 'src'))});
if (v.length > 0) { console.error('SCAN-RED invariant broken (poisoned Chinese string present: ' + v.length + ' violations)'); process.exit(21); }
console.log('SCAN-OK (zero CJK in src strings)');
process.exit(0);
`,
    'SCAN-RED',
    21,
    14,
  );

  // ============ [15] jr6e read face + v2 (h=) refusal (8) ============
  secOpen(15, 'jr6e read face (KAT self-test) + v2 (h=) fill-link refusal');
  {
    const { runSelfTest, runJr6eSelfTest, corePackageRoot } = await import('../src/selftest.ts');
    const full = await runSelfTest();
    check(
      full.ok && full.assertions === 70,
      `15a runSelfTest all green, 70 assertions (jr5e/jr5s 27 unchanged + jr6e 43; got ok=${full.ok} n=${full.assertions}${full.failures.length > 0 ? ': ' + full.failures.slice(0, 2).join('; ') : ''})`,
    );
    const j6 = await runJr6eSelfTest();
    check(j6.ok && j6.assertions === 43, `15b jr6e group alone all green, 43 assertions (got ok=${j6.ok} n=${j6.assertions})`);
    const katP = JSON.parse(fs.readFileSync(path.join(corePackageRoot(), 'docs', 'vectors', 'kat.json'), 'utf8'));
    const b15 = String(katP.jr6e_kat.blob);
    katP.jr6e_kat.blob = b15.slice(0, 40) + (b15[40] === 'A' ? 'B' : 'A') + b15.slice(41);
    const katPoison = path.join(TMP_HOME, 'kat-poison-jr6e.json');
    fs.writeFileSync(katPoison, JSON.stringify(katP));
    const jp = await runJr6eSelfTest({ katPath: katPoison });
    check(
      !jp.ok && jp.failures.some((f: string) => /^jr6e_kat derandom seal matches the KAT blob/.test(f)) && jp.failures.some((f: string) => /^jr6e_kat open restores/.test(f)),
      `15c poison: one char flipped in a scratch copy of jr6e_kat.blob -> RED (${jp.failures.length} failures)`,
    );
    fs.rmSync(katPoison, { force: true });

    const V2 = /the v2 \(h=\) form/;
    const slot15 = 'ab'.repeat(16);
    const pub15 = (await generateEnvelopeKeyPair()).pubJwk;
    const p15 = Buffer.from(JSON.stringify({ kty: pub15.kty, crv: pub15.crv, x: pub15.x, y: pub15.y }), 'utf8').toString('base64url');
    const h15 = 'H'.repeat(43);
    const errOf = (r: { stderr?: string[] }) => (r.stderr ?? []).join('\n');
    const req0 = stub.reqLog.length;
    const sH = await runSubmit({ base, fillLink: `${base}/sreq/?s=${slot15}&h=${h15}`, sourceRef: 'env:TACET_SECRET_NONE', confirmInput: null, allowNonTty: false });
    const sHP = await runSubmit({ base, fillLink: `${base}/sreq/?s=${slot15}&p=${p15}&h=${h15}`, sourceRef: 'env:TACET_SECRET_NONE', confirmInput: null, allowNonTty: false });
    check(
      sH.exit === 2 && V2.test(errOf(sH)) && sHP.exit === 2 && V2.test(errOf(sHP)) && stub.reqLog.length === req0,
      '15d submit: h= link and h=+p= link -> exit 2 with the v2 (h=) sentence, zero API',
    );
    const sE = await runSubmit({ base, fillLink: `${base}/sreq/?s=${slot15}&p=${p15}&h=`, sourceRef: 'not-a-reference', confirmInput: null, allowNonTty: false });
    check(
      sE.exit === 2 && /content source must be a reference/.test(errOf(sE)) && !V2.test(errOf(sE)),
      '15e submit: empty h= falls through to the v1 p= path (link accepted; stops at the reference check)',
    );
    const sB = await runSubmit({ base, fillLink: `${base}/sreq/?s=${slot15.slice(1)}&h=${h15}`, sourceRef: 'env:TACET_SECRET_NONE', confirmInput: null, allowNonTty: false });
    check(sB.exit === 2 && /has an invalid form/.test(errOf(sB)) && !V2.test(errOf(sB)), '15f submit: h= with a malformed s= keeps the generic invalid-form message');
    const bundles15 = () => fs.readdirSync(path.join(TMP_HOME, '.tacet-secret')).filter((f) => f.endsWith('.retrieve.json')).sort().join(',');
    for (const [mode, label] of [['v2-h', '15g'], ['v2-hp', '15h']] as const) {
      const stubV = await new SreqStub(PAGES, { fillUrlMode: mode }).listen();
      const b0 = bundles15();
      const rr = await runRequest({ base: stubV.base, sums: SUMS_OK, ttl: '7d', tier: 'free', annualTokenRef: null, out: null, json: false });
      const posts = stubV.reqLog.filter((r: any) => r.method === 'POST' && r.path === '/api/sreq').length;
      await stubV.close();
      const txt = rr.lines.join('\n');
      check(
        rr.exit === 1 && V2.test(txt) && !/\/sreq\/\?s=/.test(txt) && posts === 1 && bundles15() === b0,
        `${label} request: server fill_url in the ${mode} shape -> exit 1 with the v2 (h=) sentence, zero link, zero bundle (posts ${posts})`,
      );
    }
  }

  // ============ [16] SHA256SUMS pins + pack face (5) ============
  secOpen(16, 'SHA256SUMS pins + npm pack face');
  {
    const RF = REQ(path.join(PKG, 'scripts', 'lib', 'release-faces.cjs'));
    const ROOT16 = path.resolve(PKG, '..', '..');
    const sc = RF.sumsCheck(ROOT16);
    check(sc.status === 0, `16a sha256sum -c SHA256SUMS at the repo root rc0 (got rc=${sc.status}${sc.status !== 0 ? ': ' + String(sc.out).slice(0, 160) : ''})`);
    const { pins, malformed } = RF.sumsPins(ROOT16);
    const want16 = ['packages/cli/package.json', 'packages/cli/README.md', 'packages/cli/LICENSE'];
    check(malformed === 0 && want16.every((w) => pins.includes(w)), `16b SHA256SUMS pins the CLI faces (${want16.join(', ')}; ${pins.length} pins, ${malformed} malformed)`);
    const pt = RF.sumsPoisonTooth(ROOT16, 'packages/cli/README.md');
    check(pt.pristine === 0 && pt.poisoned !== 0, `16c poison: scratch copy, packages/cli/README.md + one newline -> sha256sum -c RED (pristine rc=${pt.pristine}, poisoned rc=${pt.poisoned})`);
    const pk = RF.packFileList(PKG);
    const hits = pk.files.filter((f: string) => RF.INTERNAL_RE.test(f));
    check(pk.status === 0 && pk.files.includes('dist/bin.js') && hits.length === 0, `16d npm pack --dry-run file list: zero internal tokens (${pk.files.length} files; hits ${hits.join(',') || 'none'})`);
    const cjk = pk.files.filter((f: string) => RF.CJK_RE.test(f));
    check(pk.status === 0 && pk.files.length > 0 && cjk.length === 0, `16e npm pack --dry-run file list: zero CJK characters (hits ${cjk.join(',') || 'none'})`);
  }

  // ============ 帳面收口 ============
  await stub.close();
  process.env.HOME = ORIG_HOME;
  const ledgerOk = Object.entries(SEC_CASES).every(([s, n]) => secRan[Number(s)] === n);
  const totals = Object.values(secRan).reduce((a, b) => a + b, 0);
  if (!ledgerOk) {
    console.error('\n段帳欠額（靜默驗證流失）：期望 ' + JSON.stringify(SEC_CASES) + ' 實跑 ' + JSON.stringify(secRan));
  }
  if (failures.length > 0 || !ledgerOk || totals !== Object.values(SEC_CASES).reduce((a, b) => a + b, 0)) {
    console.error(`\nCLI-VERIFY-FAIL（${failures.length} 失敗／${totals} 斷言）`);
    for (const f of failures) console.error('  ✗ ' + f);
    process.exit(1);
  }
  console.log(`\nCLI-VERIFY-OK(${totals} assertions)`);
}

main().catch((e) => {
  console.error('CLI-VERIFY-FAIL（gate internal error）', e);
  process.exit(1);
});
