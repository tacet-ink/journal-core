/**
 * e2e-cli.cjs — R3b 過程層 e2e（hermetic：devstack stub＋tmp HOME＋PTY submit；零外網）。
 *
 * 沙箱紀律（實測，2026-11-15）：本機 egress guard 對「子程序→環回臨時埠」的連線吞
 * SYN（ESTABLISHED 假象、伺服器零收包）；「同程序 fetch→環回」與「子程序→白名單
 * 遠端」皆正常。故本 e2e 雙層：
 *   - 網路面（N3／API／全鏈）＝in-process（dist 模組直載＋同程序 fetch 到 stub）
 *   - 離線面（argv／exit code／非 TTY 拒／白名單拒）＝子程序（零網路，sandbox 可達）
 * 全程自 re-exec 於真 PTY（pty-run.py）：submit 人確認走真 TTY stdin（答列由
 * answers mailbox 檔供給——內層在觸發每個 prompt 前依序補答）。
 *
 * 覆蓋（card §5）：request 全形＋N3 毒化（改一字→停手不給連結、零 API）＋verify
 * 四方帳（MATCH／MISMATCH／fail-closed／--json）＋白名單毒化（file 越界/env 非名單）
 * ＋annual 參照＋submit 人確認（非 TTY 拒零 API；TTY 正確＝送出＋conf_code＋burn
 * 取件＋全鏈解密；錯答中止；write-once；token 單用）＋--out 碰撞＋用法錯面
 * ＋fresh HOME 首跑（clean-HOME walkthrough：無 .tacet-secret→CLI 自建 700＋bundle 600＋POST 恰一
 * ＋填寫連結正規形＋p= 公鑰＝取件包私鑰同對）
 * ＋fresh HOME 寫入面直呼（R4b：無 .tacet-secret→writeRetrieveBundle 預設形首寫即過＋stateDir 700
 * （umask 022）＋bundle 600；explicit 非 stateDir 父缺席＝照舊白名單拒＝mkdir 副作用不擴白名單）
 * ＋request --help 網路前攔截（rc0 零網路）。
 * ＋send 一次性祕密（SE1-SE7：TTY 確認全鏈——建立→讀即焚 404→jr5s 解密還原原文；--copy
 * 樁工具 stdout 零連結；--out 600 零連結；無 tty rc3 零 POST；錯答 rc5；429 限流說明；
 * 用法錯面離線子程序——argv 明文拒／--ttl 形檢／外來旗標拒／--help）。
 */

'use strict';

const { spawnSync } = require('node:child_process');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { pathToFileURL } = require('node:url');

const PKG = path.resolve(__dirname, '..'); // packages/cli
const ORIG_HOME_FOR_NPM = process.env.HOME; // captured before innerMain points HOME at a temp dir
const CLI = path.join(PKG, 'dist', 'cli.js');
const PYTHON3 = process.env.PYTHON3 || 'python3';
const PTY_RUN = path.join(PKG, 'scripts', 'lib', 'pty-run.py');
const PROMPT_MARKER = 'Type the slot id to confirm delivery|Type yes to send';
const FILL_RE = /^(https?:\/{2}127\.0\.0\.1:\d+\/sreq\/\?s=[0-9a-f]{32}&p=[A-Za-z0-9_-]+)$/m;
const SEND_LINK_RE = /^(https?:\/\/127\.0\.0\.1:\d+\/secret\/\?s=([0-9a-f]{32})#k=([A-Za-z0-9_-]{43}))$/m;

let assertions = 0;
const failures = [];
function check(cond, label, detail) {
  assertions++;
  if (!cond) {
    failures.push(label + (detail ? `（${detail}）` : ''));
    process.stderr.write(`  ✗ ${label}${detail ? `（${detail}）` : ''}\n`);
  }
}
function sha256Hex(s) {
  return crypto.createHash('sha256').update(s, 'utf8').digest('hex');
}

// ============ 外層：無 PTY 時自 re-exec 於真 PTY ============
function outerRun() {
  const answers = path.join(os.tmpdir(), `e2e-cli-answers-${process.pid}-${Date.now()}.txt`);
  fs.writeFileSync(answers, '');
  const r = spawnSync(
    PYTHON3,
    [PTY_RUN, PROMPT_MARKER, answers, '600', '--', process.execPath, __filename],
    { encoding: 'utf8', timeout: 630_000, env: { ...process.env, E2E_UNDER_PTY: '1', E2E_ANSWERS_FILE: answers }, stdio: ['ignore', 'pipe', 'pipe'] },
  );
  const strip = (s) => (s || '').replace(/\r/g, '');
  process.stdout.write(strip(r.stdout));
  process.stderr.write(strip(r.stderr));
  try {
    fs.unlinkSync(answers);
  } catch {
    /* 殘檔不致命 */
  }
  process.exit(r.status === null ? 1 : r.status);
}

function phase(name) {
  process.stderr.write(`[e2e] ${name}\n`);
}

// ============ 內層（PTY 下）============
async function innerMain() {
  const TMP = {
    home: fs.mkdtempSync(path.join(os.tmpdir(), 'tacet-cli-e2e-home-')),
    pages: fs.mkdtempSync(path.join(os.tmpdir(), 'tacet-cli-e2e-pages-')),
  };
  TMP.answers = process.env.E2E_ANSWERS_FILE; // mail-box 由外層（pty-run 的供給方）指定
  if (!TMP.answers) {
    process.stderr.write('E2E-CLI-FAIL：E2E_ANSWERS_FILE 缺席（須經外層 re-exec 進入）\n');
    process.exit(1);
  }
  fs.writeFileSync(TMP.answers, '');
  process.env.HOME = TMP.home; // in-process os.homedir() 面
  fs.mkdirSync(path.join(TMP.home, '.tacet-secret'), { recursive: true, mode: 0o700 });

  const SREQ_PAGE = '<!doctype html><html lang="zh-Hant"><head><meta charset="utf-8"><title>tacet.ink — 索取祕密</title></head><body><h1>索取祕密</h1><p>e2e fixture page（sreq）</p></body></html>';
  const SECRET_PAGE = '<!doctype html><html lang="zh-Hant"><head><meta charset="utf-8"><title>tacet.ink — 祕密連結</title></head><body><h1>祕密連結</h1><p>e2e fixture page（secret）</p></body></html>';
  fs.writeFileSync(path.join(TMP.pages, 'sreq.html'), SREQ_PAGE);
  fs.writeFileSync(path.join(TMP.pages, 'secret.html'), SECRET_PAGE);
  const sumsGood = `${sha256Hex(SREQ_PAGE)}  sreq.html\n${sha256Hex(SECRET_PAGE)}  secret.html\n`;
  const sumsFile = path.join(TMP.home, 'SHA256SUMS.good');
  fs.writeFileSync(sumsFile, sumsGood);

  const { SreqStub } = require(path.join(PKG, 'scripts', 'lib', 'devstack-stub.cjs'));
  const stub = await new SreqStub(TMP.pages).listen();
  const base = stub.base;

  // in-process dist 模組（網路面）
  const { runRequest } = await import(pathToFileURL(path.join(PKG, 'dist', 'request.js')));
  const { runVerify } = await import(pathToFileURL(path.join(PKG, 'dist', 'verify.js')));
  const { runSubmit, confirmGateState } = await import(pathToFileURL(path.join(PKG, 'dist', 'submit.js')));
  const { runSend } = await import(pathToFileURL(path.join(PKG, 'dist', 'send.js')));

  // 內容來源（白名單內）＋annual 權杖
  // canary（claude Q2②）：隨機值，任何 fixture 天然不該含它——掃 submit 全路徑 stdout+stderr+burn 回應
  const canary = 'CANARY-' + crypto.randomBytes(8).toString('hex');
  const secretContent = `e2e 祕密內容 ${canary}\n第 2 行（UTF-8 多行＋換行原樣）\n`;
  // 內容來源落非 stateDir 白名單（參照拒讀面收 stateDir 子樹後，submit 內容源改走環境白名單檔）
  const wlS = path.join(TMP.home, 'wl-s');
  fs.mkdirSync(wlS, { recursive: true, mode: 0o700 });
  const secretFile = path.join(wlS, 'payload.txt');
  fs.writeFileSync(secretFile, secretContent, { mode: 0o600 });
  // 合成權杖（annual 權杖形＝43 字 b64url 無 padding；送出前驗形）
  const annualToken = 'annual-e2e-token-XYZ' + 'Q'.repeat(23);

  /** 子程序（離線面；零網路）：回 {status, stdout, stderr} */
  const child = (args, { env = {}, input } = {}) => {
    const r = spawnSync(process.execPath, [CLI, ...args], {
      cwd: PKG,
      encoding: 'utf8',
      timeout: 60_000,
      env: { ...process.env, HOME: TMP.home, ...env },
      input,
    });
    return { status: r.status, stdout: r.stdout || '', stderr: r.stderr || '' };
  };
  /** 補一答（mail-box）：在觸發下一個互動 prompt 前呼叫 */
  const pushAnswer = (line) => fs.appendFileSync(TMP.answers, line + '\n');

  try {
    // ---- B1 self-test（子程序；離線）----
    phase('B1 self-test');
    {
      const r = child(['--self-test']);
      check(r.status === 0, 'B1 self-test rc0', `rc=${r.status} err=${r.stderr.slice(0, 200)}`);
      check(/SELF-TEST-OK/.test(r.stdout), 'B1 self-test SELF-TEST-OK 行');
    }

    // ---- N2 verify 雙 MATCH（in-process）----
    phase('N2-N5 verify');
    {
      const r = await runVerify({ base, sums: sumsFile, json: false });
      const out = r.lines.join('\n');
      check(r.exit === 0, 'N2 verify rc0（雙 MATCH）', `exit=${r.exit}`);
      check((out.match(/MATCH/g) || []).length >= 2, 'N2 verify 兩頁 MATCH');
      check(out.includes(sha256Hex(SREQ_PAGE)), 'N2 verify live sha 在帳（sreq）');
      check(out.includes(sha256Hex(SECRET_PAGE)), 'N2 verify live sha 在帳（secret）');
    }

    // ---- N3 verify 毒化（sums 一字改）----
    {
      const sumsBad = path.join(TMP.home, 'SHA256SUMS.bad');
      fs.writeFileSync(sumsBad, sumsGood.replace(sha256Hex(SECRET_PAGE), '0'.repeat(64)));
      const r = await runVerify({ base, sums: sumsBad, json: false });
      const out = r.lines.join('\n');
      check(r.exit === 1, 'N3 verify 毒化 rc1（MISMATCH）', `exit=${r.exit}`);
      check(/MISMATCH/.test(out), 'N3 verify MISMATCH 判定在場');
      check(/MATCH/.test(out), 'N3 verify 未毒頁仍 MATCH（sreq 面）');
    }

    // ---- N4 verify fail-closed（dead base；抓取失敗＝不過）----
    {
      const r = await runVerify({ base: 'http://127.0.0.1:1', sums: sumsFile, json: false });
      check(r.exit === 1, 'N4 verify dead base rc1（fail-closed）', `exit=${r.exit}`);
      const out = r.lines.join('\n');
      check(/MISMATCH/.test(out), 'N4 verify 失敗面判 MISMATCH');
    }

    // ---- N5 verify --json 形 ----
    {
      const r = await runVerify({ base, sums: sumsFile, json: true });
      check(!!r.jsonOut && Array.isArray(r.jsonOut.results) && r.jsonOut.results.length === 2, 'N5 verify --json results[2]');
      check(!!r.jsonOut && r.jsonOut.ok === true, 'N5 verify --json ok=true');
    }

    // ---- R1 request 全形（free 預設 7d；N3 先於 API）----
    let r1fill = null;
    let r1bundle = null; // R1 落檔真 bundle（R4b 寫入面直呼的內容來源）
    phase('R1 request full');
    {
      stub.reqLog.length = 0;
      const r = await runRequest({ base, sums: sumsFile, ttl: '7d', tier: 'free', annualTokenRef: null, out: null, json: true });
      const out = r.lines.join('\n');
      check(r.exit === 0, 'R1 request rc0', `exit=${r.exit} out=${out.slice(0, 300)}`);
      check(/^Page check ok:/m.test(out), 'R1 Page check ok 行在場');
      const m = out.match(FILL_RE);
      check(!!m, 'R1 填寫連結正規形（M2：?s=＋&p= query）');
      r1fill = m ? m[1] : null;
      check(/Retrieve link written to/.test(out), 'R1「已寫入」語義在場');
      check(stub.countPaths((p) => p === '/api/sreq') === 1, 'R1 server 恰一 POST /api/sreq');
      const iPage = stub.reqLog.findIndex((x) => x.method === 'GET' && x.path === '/sreq');
      const iApi = stub.reqLog.findIndex((x) => x.method === 'POST' && x.path === '/api/sreq');
      check(iPage !== -1 && iApi !== -1 && iPage < iApi, 'R1 N3（GET /sreq）先於建 slot');
      const slots = stub.slotIds();
      const outFile = path.join(TMP.home, '.tacet-secret', `${slots[0]}.retrieve.json`);
      check(fs.existsSync(outFile), 'R1 取件包落檔（stateDir 預設路徑）');
      const st = fs.statSync(outFile);
      check((st.mode & 0o777) === 0o600, 'R1 取件包 mode 600', `mode=${(st.mode & 0o777).toString(8)}`);
      const bundle = JSON.parse(fs.readFileSync(outFile, 'utf8'));
      r1bundle = bundle;
      const token = bundle.retrieve_link.match(/&t=([^&#]+)/)[1];
      check(bundle.retrieve_link.includes('#k='), 'R1 retrieve_link 含 #k=');
      check(!out.includes(token), 'R1 token 原值零明文（stdout 無 token）');
      const priv = JSON.parse(Buffer.from(bundle.retrieve_link.split('#k=')[1], 'base64url').toString('utf8'));
      check(priv.d && !out.includes(priv.d), 'R1 私鑰 d 零明文（stdout 無私鑰）');
      check(!out.includes(secretContent), 'R1 內容零明文');
      check(/only to the person who should fill it in/.test(out), 'R1 W1 提醒行在場');
      check(!!r.jsonOut && r.jsonOut.fill_url === r1fill, 'R1 --json fill_url＝stdout 連結');
      // 真形釘住（MAJOR-3）：連結＝N3 實抓 origin＋正規路徑；server 欄位只做一致性斷言
      const rl = bundle.retrieve_link;
      const rlT = (rl.match(/&t=/g) || []).length;
      check(rlT === 1 && /#k=/.test(rl), 'R1 retrieve_link 真形（&t= 恰一＋#k=；零雙 token）');
      const rlUrl = new URL(rl);
      check(
        rlUrl.origin === new URL(base).origin && rlUrl.pathname.replace(/\/$/, '') === '/sreq' && rlUrl.searchParams.get('s') === slots[0],
        'R1 retrieve_link origin＝N3 實抓 origin＋/sreq/?s=<slot>',
      );
      check(
        r1fill && new URL(r1fill).origin === new URL(base).origin && new URL(r1fill).pathname.replace(/\/$/, '') === '/sreq',
        'R1 填寫連結 origin＋路徑真形',
      );
      // M2 公鑰段在 query p=（fragment 只剩取件 #k=）：填寫連結零 #；p 解碼＝規範欄序公鑰 JWK，
      // x/y 與取件包 #k= 私鑰同一金鑰對
      check(!!r1fill && !r1fill.includes('#'), 'R1 填寫連結零 fragment（零 #）', r1fill);
      let pJson = null;
      try {
        pJson = Buffer.from(new URL(r1fill).searchParams.get('p') || '', 'base64url').toString('utf8');
      } catch {
        pJson = null;
      }
      check(
        pJson === JSON.stringify({ kty: 'EC', crv: 'P-256', x: priv.x, y: priv.y, ext: true }),
        'R1 填寫連結 p= 解碼＝{kty,crv,x,y,ext:true} 規範欄序＋x/y＝取件包私鑰同對',
        pJson,
      );
    }

    // ---- R2 request N3 毒化（sums 一字改→停手不給連結、零 API）----
    phase('R2-R3 request N3 poison / annual');
    {
      const sumsBad = path.join(TMP.home, 'SHA256SUMS.bad2');
      fs.writeFileSync(sumsBad, sumsGood.replace(sha256Hex(SREQ_PAGE), 'f'.repeat(64)));
      stub.reqLog.length = 0;
      const r = await runRequest({ base, sums: sumsBad, ttl: '7d', tier: 'free', annualTokenRef: null, out: null, json: false });
      const out = r.lines.join('\n');
      check(r.exit === 1, 'R2 N3 毒化 rc1（停手）', `exit=${r.exit}`);
      check(/Page check stopped/.test(out) && /No link was handed out/.test(out), 'R2 停手告知＋不給連結語義');
      check(!/\/sreq\/\?s=/.test(out), 'R2 無填寫連結（零 /sreq/?s=）');
      check(stub.countPaths((p) => p === '/api/sreq') === 0, 'R2 零 API 呼叫（不建 slot）');
    }

    // ---- R3 annual 正常（env 白名單形＋14d）----
    {
      process.env.TACET_SECRET_ANNUAL_TOKEN = annualToken;
      try {
        const r = await runRequest({ base, sums: sumsFile, ttl: '14d', tier: 'annual', annualTokenRef: 'env:TACET_SECRET_ANNUAL_TOKEN', out: null, json: false });
        const out = r.lines.join('\n');
        check(r.exit === 0, 'R3 annual 14d rc0', `exit=${r.exit} out=${out.slice(0, 300)}`);
        check(!out.includes(annualToken), 'R3 annual token 零明文');
        check(/tier annual/.test(out), 'R3 tier annual 落帳');
      } finally {
        delete process.env.TACET_SECRET_ANNUAL_TOKEN;
      }
    }

    // ---- W1 白名單毒化（file: 越界；零 API）----
    phase('W1-W3 whitelist / out');
    {
      const outside = path.join(TMP.home, 'outside-annual.txt');
      fs.writeFileSync(outside, 'OUTSIDE-TOKEN-SECRET');
      stub.reqLog.length = 0;
      const r = await runRequest({ base, sums: sumsFile, ttl: '7d', tier: 'annual', annualTokenRef: `file:${outside}`, out: null, json: false });
      const out = r.lines.join('\n');
      check(r.exit === 4, 'W1 file 越界 rc4（白名單拒）', `exit=${r.exit}`);
      check(/not whitelisted/.test(out), 'W1 白名單拒告知');
      check(!out.includes('OUTSIDE-TOKEN-SECRET'), 'W1 值零外洩');
      check(stub.countPaths((p) => p === '/api/sreq') === 0, 'W1 拒後零 API 呼叫');
    }

    // ---- W2 白名單毒化（env: 非白名單名）----
    {
      process.env.RAW_TOKEN = 'RAW-VALUE-SHOULD-NOT-PASS';
      try {
        const r = await runRequest({ base, sums: sumsFile, ttl: '7d', tier: 'annual', annualTokenRef: 'env:RAW_TOKEN', out: null, json: false });
        const out = r.lines.join('\n');
        check(r.exit === 4, 'W2 env 非白名單名 rc4', `exit=${r.exit}`);
        check(/not whitelisted/.test(out), 'W2 env 白名單拒告知');
        check(!out.includes('RAW-VALUE-SHOULD-NOT-PASS'), 'W2 env 值零外洩');
      } finally {
        delete process.env.RAW_TOKEN;
      }
    }

    // ---- W3 --out 碰撞（不覆蓋）----
    {
      const outp = path.join(TMP.home, '.tacet-secret', 'fixed-out.retrieve.json');
      const r1 = await runRequest({ base, sums: sumsFile, ttl: '7d', tier: 'free', annualTokenRef: null, out: `file:${outp}`, json: false });
      check(r1.exit === 0, 'W3 首寫 rc0', `exit=${r1.exit}`);
      const r2 = await runRequest({ base, sums: sumsFile, ttl: '7d', tier: 'free', annualTokenRef: null, out: `file:${outp}`, json: false });
      check(r2.exit === 4 && /already exists/.test(r2.lines.join('\n')), 'W3 二寫 rc4（不覆蓋）', `exit=${r2.exit}`);
    }

    // ---- R4 fresh HOME 首跑（clean-HOME walkthrough；in-process——沙箱吞子程序環回）----
    {
      const freshHome = fs.mkdtempSync(path.join(os.tmpdir(), 'tacet-cli-e2e-freshhome-'));
      check(!fs.existsSync(path.join(freshHome, '.tacet-secret')), 'R4 首呼前置 stateDir 不存在（helper 預建＝毒化齒咬）');
      const prevHome = process.env.HOME;
      const prevUmask = process.umask();
      stub.reqLog.length = 0;
      let rr = null;
      let freshErr = null;
      try {
        process.env.HOME = freshHome;
        process.umask(0o077);
        rr = await runRequest({ base, sums: sumsFile, ttl: '7d', tier: 'free', annualTokenRef: null, out: null, json: false });
      } catch (e) {
        freshErr = e;
      } finally {
        process.env.HOME = prevHome;
        process.umask(prevUmask);
      }
      const dir = path.join(freshHome, '.tacet-secret');
      const dirMode = fs.existsSync(dir) ? (fs.statSync(dir).mode & 0o777) : null;
      const names = fs.existsSync(dir) ? fs.readdirSync(dir) : [];
      const bname = names.find((f) => f.endsWith('.retrieve.json'));
      const fileMode = bname ? (fs.statSync(path.join(dir, bname)).mode & 0o777) : null;
      check(freshErr === null && rr !== null && rr.exit === 0, 'R4 fresh HOME 首跑 rc0（不崩潰、不 orphan slot）', `err=${freshErr ? String(freshErr).slice(0, 160) : `exit=${rr && rr.exit}`}`);
      check(dirMode === 0o700, 'R4 stateDir 自建 700（umask 077 下）', `mode=${dirMode === null ? 'absent' : dirMode.toString(8)}`);
      check(fileMode === 0o600, 'R4 取件包 600', `mode=${fileMode === null ? 'absent' : fileMode.toString(8)}`);
      check(stub.countPaths((p) => p === '/api/sreq') === 1, 'R4 恰一 POST /api/sreq（無重試、無 orphan）');
      // M2 形同 R1：填寫連結零 #；p 解碼＝規範欄序公鑰 JWK，x/y＝fresh HOME 落檔取件包 #k= 私鑰同對
      const r4out = rr ? rr.lines.join('\n') : '';
      const r4m = r4out.match(FILL_RE);
      const r4fill = r4m ? r4m[1] : null;
      check(!!r4fill && !r4fill.includes('#'), 'R4 填寫連結正規形（?s=＋&p= query；零 #）', r4fill || r4out.slice(0, 200));
      let r4p = null;
      let r4priv = null;
      try {
        r4p = Buffer.from(new URL(r4fill).searchParams.get('p') || '', 'base64url').toString('utf8');
        const b4 = JSON.parse(fs.readFileSync(path.join(dir, bname), 'utf8'));
        r4priv = JSON.parse(Buffer.from(b4.retrieve_link.split('#k=')[1], 'base64url').toString('utf8'));
      } catch {
        /* 缺席＝下行斷言紅 */
      }
      check(
        !!r4priv && r4p === JSON.stringify({ kty: 'EC', crv: 'P-256', x: r4priv.x, y: r4priv.y, ext: true }),
        'R4 填寫連結 p= 解碼＝{kty,crv,x,y,ext:true} 規範欄序＋x/y＝取件包私鑰同對',
        r4p,
      );
    }

    // ---- R4b fresh HOME 寫入面直呼（in-process；無 .tacet-secret，stateDir 預設形首寫）----
    // MCP 預設路徑不 pre-ensure stateDir（CLI request 面 resolveOutPath 先建＝對本形免疫）：
    // 寫入面須先 mkdir 700 才載白名單——白名單先載＝空界線拒＝slot 已建後才拒。
    // explicit 非 stateDir 路徑（父缺席）照舊白名單拒：mkdir 副作用不擴白名單。
    {
      const { writeRetrieveBundle } = await import(pathToFileURL(path.join(PKG, 'dist', 'state.js')));
      const { RefError, stateDir } = await import(pathToFileURL(path.join(PKG, 'dist', 'refs.js')));
      const freshHome = fs.mkdtempSync(path.join(os.tmpdir(), 'tacet-cli-e2e-freshwb-'));
      const sd = path.join(freshHome, '.tacet-secret');
      const target = path.join(sd, 'r4b-test.retrieve.json');
      const xPath = path.join(freshHome, 'wb-out', 'x.json');
      const prevHome = process.env.HOME;
      const prevUmask = process.umask();
      const prevWl = process.env.TACET_SECRET_WHITELIST;
      let sdLive = null;
      let wrote = null;
      let wErr = null;
      let xErr = null;
      try {
        process.env.HOME = freshHome;
        delete process.env.TACET_SECRET_WHITELIST;
        process.umask(0o022);
        sdLive = stateDir();
        try {
          wrote = writeRetrieveBundle(path.join(sdLive, 'r4b-test.retrieve.json'), r1bundle);
        } catch (e) {
          wErr = e;
        }
        try {
          writeRetrieveBundle(xPath, r1bundle);
        } catch (e) {
          xErr = e;
        }
      } finally {
        process.env.HOME = prevHome;
        process.umask(prevUmask);
        if (prevWl === undefined) delete process.env.TACET_SECRET_WHITELIST;
        else process.env.TACET_SECRET_WHITELIST = prevWl;
      }
      const sdMode = fs.existsSync(sd) ? (fs.statSync(sd).mode & 0o777) : null;
      const fMode = fs.existsSync(target) ? (fs.statSync(target).mode & 0o777) : null;
      check(
        sdLive === sd && wErr === null && fs.existsSync(target) && wrote === fs.realpathSync(target),
        'R4b fresh HOME 寫入面首寫即過（無 RefError；回 realpath）',
        wErr ? `${wErr.code || ''} ${String(wErr.message || wErr).slice(0, 160)}` : `wrote=${wrote} sd=${sdLive}`,
      );
      check(sdMode === 0o700, 'R4b stateDir 700（umask 022 下＝顯式 chmod 面）', `mode=${sdMode === null ? 'absent' : sdMode.toString(8)}`);
      check(fMode === 0o600, 'R4b 取件包 600', `mode=${fMode === null ? 'absent' : fMode.toString(8)}`);
      check(
        xErr instanceof RefError && xErr.code === 'ref-file-not-whitelisted' && /not whitelisted/.test(xErr.message) && !fs.existsSync(xPath),
        'R4b explicit 非 stateDir（父缺席）→ 白名單拒＋零落檔（mkdir 副作用不擴白名單）',
        xErr ? `${xErr.code || ''} ${String(xErr.message || xErr).slice(0, 160)}` : 'no-throw',
      );
    }

    // ---- S1 submit 非 TTY＝拒（子程序；零網路）----
    phase('S1 submit non-TTY');
    process.env.TACET_SECRET_WHITELIST = wlS; // 僅 S1-S3 面在場（W1-W3 需無環境白名單態）
    {
      const r0 = await runRequest({ base, sums: sumsFile, ttl: '7d', tier: 'free', annualTokenRef: null, out: null, json: false });
      const fillLink = r0.lines.join('\n').match(FILL_RE)[1];
      const r = child(['submit', fillLink, `file:${secretFile}`], { input: '' });
      check(r.status === 3, 'S1 submit 非 TTY rc3', `rc=${r.status}`);
      check(/Nothing was sent/.test(r.stderr), 'S1「未送出」告知');
      check(!r.stdout.includes(canary) && !r.stderr.includes(canary), 'S1 canary 零洩漏（rc3 面 stdout+stderr）');
    }

    // ---- S1b 確認閘判定（in-process 雙態）----
    {
      check(confirmGateState(false) === 'tty' && true, 'S1b PTY 下 gate＝tty（本 e2e 於真 TTY 執行）', `got=${confirmGateState(false)}`);
      const wasIn = process.stdin.isTTY, wasOut = process.stdout.isTTY;
      Object.defineProperty(process.stdin, 'isTTY', { value: false, configurable: true });
      Object.defineProperty(process.stdout, 'isTTY', { value: false, configurable: true });
      let g = null;
      try {
        g = confirmGateState(false);
      } finally {
        Object.defineProperty(process.stdin, 'isTTY', { value: wasIn, configurable: true });
        Object.defineProperty(process.stdout, 'isTTY', { value: wasOut, configurable: true });
      }
      check(g === 'no-tty', 'S1b 非 TTY 態 gate＝no-tty（決定面）', `got=${g}`);
    }

    // ---- S2 submit TTY 正確（互動 stdin；全鏈）----
    phase('S2 submit TTY full chain');
    {
      const r0 = await runRequest({ base, sums: sumsFile, ttl: '7d', tier: 'free', annualTokenRef: null, out: null, json: false });
      const fillLink = r0.lines.join('\n').match(FILL_RE)[1];
      const sid = fillLink.match(/s=([0-9a-f]{32})/)[1];
      const outFile = path.join(TMP.home, '.tacet-secret', `${sid}.retrieve.json`);
      const bundle = JSON.parse(fs.readFileSync(outFile, 'utf8'));
      const token = bundle.retrieve_link.match(/&t=([^&#]+)/)[1];
      stub.reqLog.length = 0;
      pushAnswer(sid); // mail-box：下一 prompt 的答
      const r = await runSubmit({ base, fillLink, sourceRef: `file:${secretFile}`, confirmInput: null, allowNonTty: false });
      const out = r.lines.join('\n');
      check(r.exit === 0, 'S2 submit TTY rc0（互動確認過）', `exit=${r.exit} out=${out.slice(0, 300)}`);
      check(!out.includes(canary), 'S2 canary 零洩漏（成功面 stdout）');
      const confMatch = out.match(/conf_code=([0-9a-f]{4})/);
      check(!!confMatch, 'S2 conf_code 在場（「已寫入」面）');
      check(stub.countPaths((p) => p === '/api/sreq/fill') === 1, 'S2 fill 恰一呼叫（零重試）');
      // burn 取件（in-process 同程序 fetch）
      const burnRes = await (await fetch(`${base}/api/sreq/${sid}?t=${encodeURIComponent(token)}`)).json();
      check(burnRes.ciphertext && String(burnRes.ciphertext).startsWith('jr5e.'), 'S2 burn 取件 ciphertext 在場（jr5e. 形）');
      check(!JSON.stringify(burnRes).includes(canary), 'S2 canary 零洩漏（burn 回應密文面）');
      check(confMatch && burnRes.conf_code === confMatch[1], 'S2 burn conf_code＝submit conf_code');
      // 全鏈解密（core 真模組＋取件包私鑰）
      const { openEnvelope } = await import(pathToFileURL(path.join(PKG, '..', '..', 'dist', 'secret', 'jr5e.js')));
      const priv = JSON.parse(Buffer.from(bundle.retrieve_link.split('#k=')[1], 'base64url').toString('utf8'));
      const opened = await openEnvelope(burnRes.ciphertext, priv, `jr5e:${sid}`);
      check(opened === secretContent, 'S2 全鏈解密還原原文（request→submit→burn→open）');
      // token 單用：二取＝404
      const burn2 = await fetch(`${base}/api/sreq/${sid}?t=${encodeURIComponent(token)}`);
      check(burn2.status === 404, 'S2 token 單用（二取 404）', `status=${burn2.status}`);
      // write-once：二送（互動正確答）＝404 不可區分
      pushAnswer(sid);
      const r2 = await runSubmit({ base, fillLink, sourceRef: `file:${secretFile}`, confirmInput: null, allowNonTty: false });
      check(r2.exit === 1 && /no longer be filled/.test(r2.lines.join('\n')), 'S2 write-once 二送 rc1「已無法填寫」', `exit=${r2.exit}`);
    }

    // ---- S3 submit TTY 錯答＝中止（互動 stdin）----
    phase('S3 submit TTY wrong answer');
    {
      const r0 = await runRequest({ base, sums: sumsFile, ttl: '7d', tier: 'free', annualTokenRef: null, out: null, json: false });
      const fillLink = r0.lines.join('\n').match(FILL_RE)[1];
      stub.reqLog.length = 0;
      pushAnswer('wrong-answer-not-the-slot');
      const r = await runSubmit({ base, fillLink, sourceRef: `file:${secretFile}`, confirmInput: null, allowNonTty: false });
      check(r.exit === 5, 'S3 錯答 rc5（中止）', `exit=${r.exit}`);
      check(/Aborted\. Nothing was sent\./.test(r.lines.join('\n')), 'S3「已中止（未送出）」告知');
      check(!r.lines.join('\n').includes(canary) && !(r.stderr ?? []).join('\n').includes(canary), 'S3 canary 零洩漏（rc5 面 stdout+stderr）');
      check(stub.countPaths((p) => p === '/api/sreq/fill') === 0, 'S3 中止零 fill 呼叫');
    }
    delete process.env.TACET_SECRET_WHITELIST;

    // ---- U1 用法錯面（子程序；離線）----
    {
      const r1 = child([]);
      check(r1.status === 2 && /Usage/.test(r1.stdout), 'U1 無參 rc2＋usage', `rc=${r1.status}`);
      const r2 = child(['request', '--base', base, '--sums', sumsFile, '--bogus-flag']);
      check(r2.status === 2, 'U1 未知旗標 rc2', `rc=${r2.status}`);
      const r3 = child(['request', '--base', base, '--sums', sumsFile, '--ttl', '9x']);
      check(r3.status === 2, 'U1 壞 ttl rc2', `rc=${r3.status}`);
      const r4 = child(['request', '--base', base, '--sums', sumsFile, '--ttl', '14d']);
      check(r4.status === 2, 'U1 14d 缺 --annual rc2', `rc=${r4.status}`);
      const r5 = child(['frobnicate']);
      check(r5.status === 2, 'U1 未知子命令 rc2', `rc=${r5.status}`);
      const r6 = child(['submit', 'not-a-url', 'env:whatever']);
      check(r6.status === 2, 'U1 submit 壞連結 rc2（零網路前拒）', `rc=${r6.status}`);
      const r7 = child(['request', '--base', base, '--sums', sumsFile, '--help']);
      check(r7.status === 0 && /Usage:/.test(r7.stdout), 'U1 request --help rc0＋usage（網路前攔截、零網路）', `rc=${r7.status} out=${r7.stdout.slice(0, 80)}`);
    }

    // ---- SE1 send 全鏈（in-process＋真 TTY 確認；建立→讀即焚→解密還原）----
    phase('SE1 send full chain');
    {
      const sendText = `send e2e 內容 ${canary}\n第二行（多行原樣）`;
      pushAnswer('yes'); // mail-box：SE1 prompt 的答
      const r = await runSend({ base, ttlDays: 1, stdinText: sendText, copy: false, out: null, yes: false });
      const out = r.lines.join('\n');
      check(r.exit === 0, 'SE1 send TTY yes rc0', `exit=${r.exit} err=${(r.stderr ?? []).join(' ').slice(0, 200)}`);
      const m = SEND_LINK_RE.exec(out);
      check(!!m, 'SE1 連結 canonical 形（/secret/?s=<32hex>#k=<43>）', out.slice(0, 120));
      check(!out.includes(canary), 'SE1 canary 零洩漏（stdout）');
      check(stub.countPaths((p) => p === '/api/secrets') === 1, 'SE1 server 恰一 POST /api/secrets');
      if (m) {
        const id = m[2];
        const key = new Uint8Array(Buffer.from(m[3], 'base64url'));
        const res1 = await fetch(`${base}/api/secrets/${id}`);
        check(res1.status === 200, 'SE1 一開 200', `status=${res1.status}`);
        const j1 = await res1.json();
        const { jr5sDecrypt } = await import(pathToFileURL(path.join(PKG, '..', '..', 'dist', 'secret', 'jr5s.js')));
        const opened = await jr5sDecrypt(j1.ciphertext, key, id);
        check(opened === sendText, 'SE1 全鏈解密還原原文（send→取回→jr5sDecrypt）');
        const res2 = await fetch(`${base}/api/secrets/${id}`);
        check(res2.status === 404, 'SE1 讀即焚：二開 404', `status=${res2.status}`);
      }
    }

    // ---- SE2 send --copy（PATH 樁 pbcopy；stdout 零連結）----
    phase('SE2 send --copy');
    {
      const bin = fs.mkdtempSync(path.join(os.tmpdir(), 'e2e-send-bin-'));
      const target = path.join(bin, 'clip.txt');
      fs.writeFileSync(path.join(bin, 'pbcopy'), '#!/bin/sh\ncat > ' + target + '\n', { mode: 0o755 });
      const prevPath = process.env.PATH;
      let r = null;
      try {
        process.env.PATH = bin + path.delimiter + prevPath;
        r = await runSend({ base, ttlDays: 1, stdinText: `copy e2e ${canary}`, copy: true, out: null, yes: true });
      } finally {
        process.env.PATH = prevPath;
      }
      const out = (r?.lines ?? []).join('\n');
      check(r !== null && r.exit === 0, 'SE2 --copy rc0', `exit=${r?.exit}`);
      check(!out.includes('#k=') && !out.includes(canary), 'SE2 --copy stdout 零連結零 canary');
      let clip = '';
      try {
        clip = fs.readFileSync(target, 'utf8');
      } catch {
        clip = '';
      }
      check(SEND_LINK_RE.test(clip), 'SE2 --copy 連結落剪貼簿面（樁 pbcopy 收完整連結）');
    }

    // ---- SE3 send --out（白名單檔 600；stdout 零連結）----
    phase('SE3 send --out');
    {
      const outp = path.join(TMP.home, '.tacet-secret', 'send-e2e-out.txt');
      const r = await runSend({ base, ttlDays: 3, stdinText: `out e2e ${canary}`, copy: false, out: outp, yes: true });
      const out = (r.lines ?? []).join('\n');
      check(r.exit === 0, 'SE3 --out rc0', `exit=${r.exit}`);
      const st = fs.existsSync(outp) ? fs.statSync(outp) : null;
      check(st !== null && (st.mode & 0o777) === 0o600, 'SE3 --out 檔 600', st ? `mode=${(st.mode & 0o777).toString(8)}` : 'absent');
      const content = st ? fs.readFileSync(outp, 'utf8') : '';
      check(SEND_LINK_RE.test(content), 'SE3 --out 內容＝連結');
      check(!out.includes('#k=') && !out.includes(canary), 'SE3 --out stdout 零連結零 canary');
    }

    // ---- SE4 send 無 /dev/tty＝rc3（in-process 注入面；零 POST）----
    {
      const posts0 = stub.countPaths((p) => p === '/api/secrets');
      const r = await runSend({ base, ttlDays: 1, stdinText: `notty e2e ${canary}`, copy: false, out: null, yes: false, ttyIO: null });
      check(r.exit === 3, 'SE4 無 tty rc3', `exit=${r.exit}`);
      check(stub.countPaths((p) => p === '/api/secrets') === posts0, 'SE4 rc3 零 POST');
      check(!r.lines.join('\n').includes(canary) && !(r.stderr ?? []).join('\n').includes(canary), 'SE4 canary 零洩漏');
    }

    // ---- SE5 send TTY 錯答＝rc5（互動 stdin）----
    phase('SE5 send TTY wrong answer');
    {
      const posts0 = stub.countPaths((p) => p === '/api/secrets');
      pushAnswer('nope-not-yes');
      const r = await runSend({ base, ttlDays: 1, stdinText: `wrong e2e ${canary}`, copy: false, out: null, yes: false });
      check(r.exit === 5, 'SE5 錯答 rc5（中止）', `exit=${r.exit}`);
      check(/Aborted\. Nothing was sent\./.test((r.stderr ?? []).join('\n')), 'SE5「已中止（未送出）」告知');
      check(stub.countPaths((p) => p === '/api/secrets') === posts0, 'SE5 中止零 POST');
      check(!r.lines.join('\n').includes(canary) && !(r.stderr ?? []).join('\n').includes(canary), 'SE5 canary 零洩漏');
    }

    // ---- SE6 send 429 限流面----
    phase('SE6 send 429');
    {
      stub.secretsMode = 'limit429';
      let r = null;
      try {
        r = await runSend({ base, ttlDays: 1, stdinText: `429 e2e ${canary}`, copy: false, out: null, yes: true });
      } finally {
        stub.secretsMode = 'ok';
      }
      const err = (r?.stderr ?? []).join('\n');
      check(r !== null && r.exit === 1, 'SE6 429 rc1', `exit=${r?.exit}`);
      check(err.includes('429') && err.includes('2 per IP per minute') && err.includes('20 per day'), 'SE6 限流說明在場');
      check(!err.includes(canary) && !(r?.lines ?? []).join('\n').includes(canary), 'SE6 canary 零洩漏');
    }

    // ---- SE7 send 用法錯面（子程序；離線——全拒於網路前）----
    phase('SE7 send usage');
    {
      const r1 = child(['send', '--ttl', '2', '--yes'], { input: '' });
      check(r1.status === 2 && /--ttl/.test(r1.stderr), 'SE7 --ttl 2 rc2（白名單 1/3/7）', `rc=${r1.status}`);
      const r2 = child(['send', `PLAINTEXT-${canary}`], { input: '' });
      check(r2.status === 2 && /positional arguments/.test(r2.stderr), 'SE7 argv 明文 rc2（位置參數拒）', `rc=${r2.status}`);
      check(!r2.stdout.includes(canary) && !r2.stderr.includes(canary), 'SE7 拒面 canary 零回顯');
      const r3 = child(['send', '--json', '--yes'], { input: '' });
      check(r3.status === 2, 'SE7 外來旗標 --json rc2', `rc=${r3.status}`);
      const r4 = child(['send', '--help']);
      check(r4.status === 0 && /send/.test(r4.stdout) && /--copy/.test(r4.stdout), 'SE7 send --help rc0＋usage（網路前攔截）', `rc=${r4.status}`);
      const r5 = child(['send', '--file', 'nonexistent-x.dat', '--yes'], { input: '' });
      check(r5.status === 4, 'SE7 --file 缺席 rc4（白名單面）', `rc=${r5.status}`);
    }

    // ---- PV v2 (h=) fill-link matrix + previous version (0.13.1, registry) fail-closed ----
    phase('PV v2 (h=) refusal + previous-version fail-closed');
    {
      const RF = require(path.join(PKG, 'scripts', 'lib', 'release-faces.cjs'));
      const gitState = () => spawnSync('git', ['status', '--porcelain'], { cwd: PKG, encoding: 'utf8' }).stdout;
      const tree0 = gitState();
      const slotHex = crypto.randomBytes(16).toString('hex');
      const pub = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' }).publicKey.export({ format: 'jwk' });
      const pQ = Buffer.from(JSON.stringify({ kty: pub.kty, crv: pub.crv, x: pub.x, y: pub.y }), 'utf8').toString('base64url');
      const hQ = crypto.createHash('sha256').update(`v2-ek-${slotHex}`).digest('base64url');
      const L = {
        h: `${base}/sreq/?s=${slotHex}&h=${hQ}`,
        hp: `${base}/sreq/?s=${slotHex}&p=${pQ}&h=${hQ}`,
        p: `${base}/sreq/?s=${slotHex}&p=${pQ}`,
        pEmptyH: `${base}/sreq/?s=${slotHex}&p=${pQ}&h=`,
        badS: `${base}/sreq/?s=${slotHex.slice(1)}&p=${pQ}`,
      };
      const V2 = /the v2 \(h=\) form/;
      const INVALID = /has an invalid form/;
      const runBin = (bin, link) => {
        const home = fs.mkdtempSync(path.join(os.tmpdir(), 'tacet-pv-home-')); // fresh HOME per run
        try {
          return spawnSync(process.execPath, [bin, 'submit', link, 'env:TACET_SECRET_E2E_PV'], {
            cwd: os.tmpdir(),
            encoding: 'utf8',
            timeout: 60_000,
            input: '',
            env: { ...process.env, HOME: home, TACET_SECRET_E2E_PV: 'pv-fixture-content' },
          });
        } finally {
          fs.rmSync(home, { recursive: true, force: true });
        }
      };
      const show = (r) => `rc=${r.status} err=${String(r.stderr).slice(0, 220)}`;
      const req0 = stub.reqLog.length;
      const cH = runBin(CLI, L.h);
      check(cH.status === 2 && V2.test(cH.stderr) && !INVALID.test(cH.stderr), 'PV1 current submit h= link -> rc2 + the v2 (h=) sentence', show(cH));
      const cHP = runBin(CLI, L.hp);
      check(cHP.status === 2 && V2.test(cHP.stderr), 'PV2 current submit h=+p= link -> rc2 + the v2 (h=) sentence (h= present = v2 shape)', show(cHP));
      const cP = runBin(CLI, L.p);
      check(cP.status === 3 && !V2.test(cP.stderr) && !INVALID.test(cP.stderr), 'PV3 control: current submit valid v1 p= link -> rc3 non-TTY refusal (link accepted, not the v2 sentence)', show(cP));
      const cE = runBin(CLI, L.pEmptyH);
      check(cE.status === 3 && !V2.test(cE.stderr), 'PV4 current submit p= link with an empty h= -> falls through to v1 (rc3)', show(cE));
      const cB = runBin(CLI, L.badS);
      check(cB.status === 2 && INVALID.test(cB.stderr) && !V2.test(cB.stderr), 'PV5 current submit malformed s= -> rc2 generic invalid-form message (unchanged)', show(cB));
      check(stub.reqLog.length === req0, 'PV6 current-binary matrix: zero API (stub request log unchanged)', `${stub.reqLog.length - req0} requests`);
      const prev = RF.installPrevious('@tacet-ink/journal-cli@0.13.1', ORIG_HOME_FOR_NPM);
      const prevPkg = path.join(prev.dir, 'node_modules', '@tacet-ink', 'journal-cli');
      const prevBin = path.join(prevPkg, 'dist', 'bin.js');
      let prevVer = null;
      try {
        prevVer = JSON.parse(fs.readFileSync(path.join(prevPkg, 'package.json'), 'utf8')).version;
      } catch {
        prevVer = null;
      }
      check(prev.status === 0 && prevVer === '0.13.1' && fs.existsSync(prevBin), 'PV7 registry install @tacet-ink/journal-cli@0.13.1 into a scratch dir', `rc=${prev.status} ver=${prevVer} ${prev.err}`);
      const oH = runBin(prevBin, L.h);
      check(oH.status === 2 && INVALID.test(oH.stderr) && !V2.test(oH.stderr), 'PV8 0.13.1 submit h=-only link -> rc2 + "has an invalid form" (fails closed; the visible cause is the missing p= the old v1 form check requires, not an h=-specific check)', show(oH));
      const oB = runBin(prevBin, L.badS);
      check(oB.status === 2 && INVALID.test(oB.stderr), 'PV9 0.13.1 companion tooth: malformed s= p= link -> rc2 invalid form', show(oB));
      const oP = runBin(prevBin, L.p);
      check(oP.status === 3 && !INVALID.test(oP.stderr), 'PV10 0.13.1 control: valid v1 p= link accepted (rc3 non-TTY); the h=-only rc2 above is the missing-p= form check, not an h= check', show(oP));
      const oHP = runBin(prevBin, L.hp);
      check(oHP.status === 3 && !INVALID.test(oHP.stderr) && !V2.test(oHP.stderr), 'PV10b 0.13.1 decisive leg: a link carrying both p= and h= is parsed as a plain v1 request (rc3 non-TTY, same shape as PV10; the old parser ignores the non-empty h= and only the jr6e. request-format line stops it)', show(oHP));
      const oEH = runBin(prevBin, L.pEmptyH);
      check(oEH.status === 3 && !INVALID.test(oEH.stderr), 'PV10c 0.13.1 companion: a p= link with an empty h= also rides the v1 path (rc3, same shape)', show(oEH));
      fs.rmSync(prev.dir, { recursive: true, force: true });
      check(gitState() === tree0, 'PV11 zero writes to the repo (git status unchanged by the scratch install)');
    }
  } finally {
    await stub.close();
  }

  if (failures.length > 0) {
    process.stderr.write(`E2E-CLI-FAIL（${failures.length}/${assertions} 失敗）\n`);
    process.exit(1);
  }
  console.log(`E2E-CLI-OK（${assertions} 斷言；request/verify/submit/send/N3 毒化/白名單/真 TTY 確認全過）`);
}

if (!process.env.E2E_UNDER_PTY) {
  outerRun();
} else {
  innerMain().catch((e) => {
    process.stderr.write(`E2E-CLI-FAIL（未預期）：${e && e.stack ? e.stack : String(e)}\n`);
    process.exit(1);
  });
}
