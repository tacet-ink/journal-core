/**
 * verify-mcp.ts — R3c packages/mcp 驗證閘（直載 src 真模組；鏡像禁——可提取教訓）。
 * 跑法：npm run build -w @tacet-ink/journal-mcp（dist import 面）後
 *       node --experimental-strip-types packages/mcp/scripts/verify-mcp.ts
 * 全綠印 MCP-VERIFY-OK(N assertions)（整行＝唯一消費錨）；任一失敗 exit 1。
 *
 * 段帳（執行帳＝secOpen 進段即記；缺段＝靜默驗失，尾段對帳咬）：
 *   [1] 協議面（5）：discover 形／tools 列表 modern（零 submit）／bare request -32600／
 *       缺 clientCapabilities -32602／不支持版本 -32022
 *   [2] 交付決策（6）：modern+spec形 url:{}→MRTR／modern+寬鬆 url:true→MRTR／
 *       modern+spec形 form-only:{}→貼連結／modern+寬鬆 form:true→貼連結／
 *       modern 無能力→貼連結／legacy→貼連結
 *   [11] jr6e read face (6): the CLI runner (@tacet-ink/journal-cli/dist/selftest.js) jr6e group 43 /
 *       runSelfTest 70 green; MCP and CLI resolve one journal-core root (one kat.json); scratch kat
 *       poison -> RED; v2-h / v2-hp server fill_url -> isError + v2 (h=) sentence, zero link/bundle.
 *   [12] SHA256SUMS + pack face (5): repo-root `sha256sum -c` rc0; MCP faces pinned; scratch poison
 *       -> RED; npm pack --dry-run file list zero internal tokens / zero CJK.
 *   [3] requestState（5）：sign/verify 回環／MAC 偽造→mac／過期→expired／
 *       principal 不符→principal／digest 不符→digest
 *   [4] 舊流程殘字面 census=0（4）：elicitationId／elicitation/complete／-32042／
 *       notifications/elicitation/complete（2026-07-28 完成通知面退場）
 *   [5] 零自帶加密＋零遠端 MCP（3）：src 零 node:crypto 零原語 API／
 *       零 SDK 零 SSE 零 WebSocket 零子程序／state 金鑰 0600
 *   [6] 值紀律（2）：貼連結文本零 token 零 #k= 零 &t= 零私鑰 d／
 *       MRTR 面 URL 形（M2：&p= 規範 JWK＋零 #）＋requestState 形＋零 &t=
 *   [7] 毒化牙（6，designated-RED；3 牙 × pristine-GREEN＋毒化 dedicated RED）：
 *       N3 閘移除→毒 sums「通過」／白名單守衛移除→越界「通過」／MAC 驗證移除→偽造 state「受理」。
 *       每牙：pristine 必綠臂先 → 變異 → 專屬 exit code＋marker（crash≠變異生效）→ 還原 → hash 驗證。
 *   [8] 上架套件形（8）：版本三處對位／registry 契約面／名恆等三點／plugin 安裝面 npx 釘版 lockstep／docs 版本帳（census=0＋新版面在場）
 *   [9] annual_token_ref 拒讀＋驗形（6）：file:<stateDir 取件包>／file:<mcp-state.key> 自管拒＋wire 零／
 *       不合形 fail＋wire 零／正向回歸（白名單內非金鑰檔 43 字合成→走通、POST 恰一）／
 *       env: 參照值不合形 fail 權杖形＋wire 零＋值零回顯／非參照值毒化→不回顯拒＋結果文字零含該值
 *   [10] 零中日字元（5）：回模型失敗文字零 CJK（每條附路徑錨）：RefError 拒讀／token 驗形拒／
 *       網路拒連（127.0.0.1:1）／N3 不符（毒 sums）／verify 判定面 MISMATCH（runVerify 文字）
 *
 * hermetic：全程零外網（in-process hermetic SreqStub＋127.0.0.1:1 拒連面）；
 * HOME 指暫存目錄；啟動清 TACET_SECRET_* 環境（防白名單段被 ambient 污染）。
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createRequire } from 'node:module';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { sha256Hex } from '@tacet-ink/journal-core/server/hash';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PKG = path.dirname(__dirname); // packages/mcp
const REQ = createRequire(import.meta.url);
const { SreqStub } = REQ(path.join(PKG, '..', 'cli', 'scripts', 'lib', 'devstack-stub.cjs'));

const META_SERVER_INFO_KEY = 'io.modelcontextprotocol/serverInfo';

let passed = 0;
let curSec = 0;
const failures: string[] = [];

type CheckFn = (cond: boolean, label: string, detail?: unknown) => void;
let check: CheckFn = (cond, label, detail) => {
  if (cond) {
    passed++;
    process.stdout.write(`  ok   [${curSec}] ${label}\n`);
  } else {
    failures.push(`[${curSec}] ${label}${detail !== undefined ? `（${JSON.stringify(detail)}）` : ''}`);
    process.stdout.write(`  FAIL [${curSec}] ${label}${detail !== undefined ? `（${JSON.stringify(detail)}）` : ''}\n`);
  }
};

const SEC_CASES: Record<number, number> = { 1: 5, 2: 6, 3: 5, 4: 4, 5: 3, 6: 2, 7: 6, 8: 10, 9: 6, 10: 5, 11: 6, 12: 5 };
const secRan: Record<number, number> = {};
function secOpen(sec: number, title: string): void {
  curSec = sec;
  secRan[sec] = 0;
  process.stdout.write(`\n== [${sec}] ${title} ==\n`);
}
const origCheck: CheckFn = check;
check = (cond, label, detail) => {
  if (curSec > 0) secRan[curSec] = (secRan[curSec] ?? 0) + 1;
  origCheck(cond, label, detail);
};

// —— hermetic 環境 ——
const TMP_HOME = fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-gate-home-'));
const ORIG_HOME = process.env.HOME;
process.env.HOME = TMP_HOME;
for (const k of Object.keys(process.env)) if (k.startsWith('TACET_SECRET_')) delete process.env[k];
fs.mkdirSync(path.join(TMP_HOME, '.tacet-secret'), { recursive: true, mode: 0o700 });

const PAGES = fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-gate-pages-'));
const SREQ_PAGE = '<html id="sreq-mcp">sreq fill page fixture</html>';
const SECRET_PAGE = '<html id="secret-mcp">secret page fixture</html>';
fs.writeFileSync(path.join(PAGES, 'sreq.html'), SREQ_PAGE);
fs.writeFileSync(path.join(PAGES, 'secret.html'), SECRET_PAGE);
const SREQ_SHA = await sha256Hex(SREQ_PAGE);
const SECRET_SHA = await sha256Hex(SECRET_PAGE);
const SUMS_OK = path.join(TMP_HOME, 'sums-ok.txt');
fs.writeFileSync(SUMS_OK, `${SREQ_SHA}  sreq.html\n${SECRET_SHA}  secret.html\n`);
const SUMS_POISON = path.join(TMP_HOME, 'sums-poison.txt');
const poisoned = SREQ_SHA[0] === '0' ? '1' + SREQ_SHA.slice(1) : '0' + SREQ_SHA.slice(1);
fs.writeFileSync(SUMS_POISON, `${poisoned}  sreq.html\n${SECRET_SHA}  secret.html\n`);

async function main(): Promise<void> {
  const stub = await new SreqStub(PAGES).listen();
  const base = stub.base;

  const { McpSession } = await import('../src/session.ts');
  const { chooseDelivery } = await import('../src/request-tool.ts');
  const { signState, verifyState, STATE_TTL_MS } = await import('../src/requeststate.ts');
  const { SERVER_INFO, PROTO_MODERN, META_PROTOCOL_VERSION, META_CLIENT_CAPABILITIES } = await import(
    '../src/protocol.ts'
  );

  const modernMeta = (caps: Record<string, unknown> = {}) => ({
    _meta: { [META_PROTOCOL_VERSION]: PROTO_MODERN, [META_CLIENT_CAPABILITIES]: caps },
  });
  let nextId = 1;
  const call = async (
    s: InstanceType<typeof McpSession>,
    method: string,
    params: Record<string, unknown>,
  ): Promise<Record<string, any> | null> => {
    const id = nextId++;
    const out = await s.handleLine(JSON.stringify({ jsonrpc: '2.0', id, method, params }));
    return out === null ? null : (JSON.parse(out) as Record<string, any>);
  };

  // —— [1] 協議面（5）——
  secOpen(1, '協議面');
  {
    const s = new McpSession();
    const disc = await call(s, 'server/discover', modernMeta());
    check(
      disc?.result?.resultType === 'complete' &&
        Array.isArray(disc.result.supportedVersions) &&
        disc.result.supportedVersions.includes('2026-07-28') &&
        !!disc.result.capabilities?.tools &&
        typeof disc.result.instructions === 'string' &&
        disc.result._meta?.[META_SERVER_INFO_KEY]?.name === SERVER_INFO.name,
      '1a server/discover 形（resultType/supportedVersions/capabilities/instructions/serverInfo）',
      disc,
    );
    const tl = await call(s, 'tools/list', modernMeta());
    const tools = (tl?.result?.tools ?? []) as Array<Record<string, any>>;
    check(
      tl?.result?.resultType === 'complete' &&
        tools.length === 2 &&
        tools.some((t) => t.name === 'request') &&
        tools.some((t) => t.name === 'verify') &&
        !tools.some((t) => /submit|fill|deliver/i.test(String(t.name))) &&
        tools.every(
          (t) =>
            typeof t.description === 'string' &&
            t.description.length > 10 &&
            t.inputSchema?.type === 'object' &&
            t.inputSchema.additionalProperties === false,
        ),
      '1b tools/list modern（request/verify 兩工具；零 submit＝送出預設關缺席面；schema 面齊）',
      tools.map((t) => t.name),
    );
    const bare = await call(new McpSession(), 'tools/list', {});
    check(bare?.error?.code === -32600, `1c bare request（無 _meta）→ -32600 era 歧義（got ${bare?.error?.code}）`);
    const nocaps = await call(new McpSession(), 'tools/list', {
      _meta: { [META_PROTOCOL_VERSION]: PROTO_MODERN },
    });
    check(nocaps?.error?.code === -32602, `1d 缺 clientCapabilities → -32602（got ${nocaps?.error?.code}）`);
    const badver = await call(new McpSession(), 'tools/list', {
      _meta: { [META_PROTOCOL_VERSION]: '2099-01-01', [META_CLIENT_CAPABILITIES]: {} },
    });
    check(
      badver?.error?.code === -32022 &&
        Array.isArray(badver?.error?.data?.supported) &&
        badver.error.data.supported.includes('2026-07-28'),
      `1e 不支持版本 → -32022（data.supported 在場；got ${badver?.error?.code}）`,
    );
  }

  // —— [2] 交付決策（6）——
  secOpen(2, '交付決策（貼連結主路徑／MRTR 增強面）');
  check(
    chooseDelivery('modern', { elicitation: { url: {} } }) === 'mrtr',
    '2a modern＋spec 形 elicitation.url＝{}（JSONObject 存在式；schema 2026-07-28:769-773）→ MRTR 增強面',
  );
  check(
    chooseDelivery('modern', { elicitation: { url: true } }) === 'mrtr',
    '2b modern＋寬鬆 elicitation.url＝true → MRTR 增強面（寬鬆面兩吃）',
  );
  check(
    chooseDelivery('modern', { elicitation: { form: {} } }) === 'paste-link',
    '2c modern＋spec 形 form-only＝{} → 貼連結主路徑（降級；url 未宣稱）',
  );
  check(
    chooseDelivery('modern', { elicitation: { form: true } }) === 'paste-link',
    '2d modern＋寬鬆 form-only＝true → 貼連結主路徑（降級）',
  );
  check(chooseDelivery('modern', {}) === 'paste-link', '2e modern 無能力 → 貼連結主路徑');
  check(chooseDelivery('legacy', null) === 'paste-link', '2f legacy → 貼連結主路徑（無 MRTR）');

  // —— [3] requestState（5）——
  secOpen(3, 'requestState 完整性');
  const mkPayload = (over: Record<string, unknown> = {}) => ({
    v: 1 as const,
    tool: 'request' as const,
    slot_id: 'a'.repeat(32),
    tier: 'free' as const,
    exp: Date.now() + 3_600_000,
    origin: 'http://example.invalid',
    out_path: '/tmp/x.retrieve.json',
    fill_link: 'http://example.invalid/sreq/?s=' + 'a'.repeat(32) + '#p=eyJhIjoxfQ',
    req_digest: 'd'.repeat(64),
    principal: os.userInfo().username,
    iat: Date.now(),
    ...over,
  });
  {
    const DIGEST = 'd'.repeat(64);
    const tok = await signState(mkPayload());
    const v1 = await verifyState(tok, DIGEST);
    check(v1.ok === true, '3a sign/verify 回環（MAC＋TTL＋principal＋digest 全過）', v1);
    const [b, m] = tok.split('.');
    const tampered = (m[0] === 'A' ? 'B' : 'A') + m.slice(1);
    const v2 = await verifyState(b + '.' + tampered, DIGEST);
    check(v2.ok === false && v2.reason === 'mac', `3b MAC 偽造 → mac（got ${JSON.stringify(v2)}）`);
    const v3 = await verifyState(await signState(mkPayload({ iat: Date.now() - STATE_TTL_MS - 60_000 })), DIGEST);
    check(v3.ok === false && v3.reason === 'expired', `3c TTL 過期 → expired（got ${JSON.stringify(v3)}）`);
    const v4 = await verifyState(await signState(mkPayload({ principal: 'someone-else' })), DIGEST);
    check(v4.ok === false && v4.reason === 'principal', `3d principal 不符 → principal（got ${JSON.stringify(v4)}）`);
    const v5 = await verifyState(tok, 'e'.repeat(64));
    check(v5.ok === false && v5.reason === 'digest', `3e 重試參數不符 → digest（got ${JSON.stringify(v5)}）`);
  }

  // —— [4] 舊流程殘字面 census=0（4）——
  secOpen(4, '舊流程殘字面 census=0（完成通知面退場）');
  {
    const files: string[] = [
      ...fs.readdirSync(path.join(PKG, 'src')).filter((f) => f.endsWith('.ts')).map((f) => path.join(PKG, 'src', f)),
      path.join(PKG, 'README.md'),
      path.join(PKG, 'skills', 'tacet-secret', 'SKILL.md'),
      path.join(PKG, '.claude-plugin', 'plugin.json'),
      path.join(PKG, '.mcp.json'),
    ];
    const all = files.map((f) => fs.readFileSync(f, 'utf8')).join('\n');
    const lits = ['elicitationId', 'elicitation/complete', '-32042', 'notifications/elicitation/complete'];
    for (let i = 0; i < lits.length; i++) {
      check(!all.includes(lits[i]), `4${'abcd'[i]} 舊流程字面「${lits[i]}」census=0（2026-07-28 移除面）`);
    }
  }

  // —— [5] 零自帶加密＋零遠端 MCP（3）——
  secOpen(5, '零自帶加密＋零遠端 MCP');
  {
    const srcText = fs
      .readdirSync(path.join(PKG, 'src'))
      .filter((f) => f.endsWith('.ts'))
      .map((f) => fs.readFileSync(path.join(PKG, 'src', f), 'utf8'))
      .join('\n');
    const cryptoHit =
      /node:crypto/.test(srcText) ||
      /createCipheriv|createDecipheriv|createHmac|createSign|createVerify|scryptSync|pbkdf2Sync|argon2/.test(srcText);
    check(!cryptoHit, '5a 零自帶加密面（src 零 node:crypto 零密碼原語 API——HMAC 在 core sha256 上手寫）');
    const remoteHit =
      /@modelcontextprotocol\/sdk|streamableHttp|WebSocket|EventSource|child_process|node:worker/.test(srcText);
    check(!remoteHit, '5b 零遠端 MCP 面（src 零 SDK 零 SSE 零 WebSocket 零子程序——stdio only 裁定）');
    const keyPath = path.join(TMP_HOME, '.tacet-secret', 'mcp-state.key');
    check(
      fs.existsSync(keyPath) && (fs.statSync(keyPath).mode & 0o777) === 0o600,
      `5c state 金鑰在 stateDir（0600；mode=${fs.existsSync(keyPath) ? (fs.statSync(keyPath).mode & 0o777).toString(8) : 'absent'}）`,
    );
  }

  // —— [6] 值紀律（2）——
  secOpen(6, '值紀律（零明文）');
  {
    stub.reqLog.length = 0;
    const s = new McpSession();
    const r = await call(s, 'tools/call', {
      name: 'request',
      arguments: { base, sums: SUMS_OK },
      ...modernMeta({ elicitation: { url: false } }),
    });
    const text = r?.result?.content?.[0]?.text ?? '';
    const slotIds = stub.slotIds();
    const bundleFile =
      slotIds.length > 0 ? path.join(TMP_HOME, '.tacet-secret', `${slotIds[slotIds.length - 1]}.retrieve.json`) : null;
    const bundle = bundleFile ? (JSON.parse(fs.readFileSync(bundleFile, 'utf8')) as Record<string, any>) : null;
    const tok = bundle?.retrieve_link?.match(/&t=([^&#]+)/)?.[1] ?? null;
    const priv = bundle
      ? (JSON.parse(Buffer.from(String(bundle.retrieve_link).split('#k=')[1], 'base64url').toString('utf8')) as Record<string, any>)
      : null;
    check(
      r?.result?.resultType === 'complete' &&
        r.result.isError === false &&
        /Fill-in link/.test(text) &&
        /written to/.test(text) &&
        !!tok &&
        !text.includes(tok) &&
        !text.includes('&t=') &&
        !text.includes('#k=') &&
        !!priv?.d &&
        !text.includes(String(priv.d)),
      '6a 貼連結文本：連結＋已寫入語義＋零 token 零 &t= 零 #k= 零私鑰 d',
      text.slice(0, 200),
    );
    stub.reqLog.length = 0;
    const s2 = new McpSession();
    const r2 = await call(s2, 'tools/call', {
      name: 'request',
      arguments: { base, sums: SUMS_OK },
      ...modernMeta({ elicitation: { url: true } }),
    });
    const ir = r2?.result;
    const irJson = JSON.stringify(ir ?? {});
    const fillUrl = ir?.inputRequests?.fill?.params?.url;
    // M2 形：公鑰段在 query p=（b64url 規範欄序 JWK），填寫連結零 fragment
    const fm = typeof fillUrl === 'string' ? /\/sreq\/\?s=[0-9a-f]{32}&p=([A-Za-z0-9_-]+)$/.exec(fillUrl) : null;
    let fp: Record<string, unknown> | null = null;
    try {
      fp = fm ? (JSON.parse(Buffer.from(fm[1], 'base64url').toString('utf8')) as Record<string, unknown>) : null;
    } catch {
      fp = null;
    }
    check(
      ir?.resultType === 'input_required' &&
        ir?.inputRequests?.fill?.method === 'elicitation/create' &&
        ir.inputRequests.fill.params.mode === 'url' &&
        typeof fillUrl === 'string' &&
        !!fm &&
        !!fp &&
        Buffer.from(fm[1], 'base64url').toString('utf8') ===
          JSON.stringify({ kty: 'EC', crv: 'P-256', x: fp.x, y: fp.y, ext: true }) &&
        !String(fillUrl).includes('#') &&
        typeof ir.inputRequests.fill.params.message === 'string' &&
        String(ir.inputRequests.fill.params.message).length > 10 &&
        typeof ir.requestState === 'string' &&
        /^\S+\.\S+$/.test(String(ir.requestState)) &&
        !irJson.includes('&t=') &&
        !irJson.includes('#k='),
      '6b MRTR 面：InputRequiredResult（elicitation/create url mode＋message＋requestState；fill 連結 &p= 規範 JWK＋零 #；零 &t= 零 #k=）',
      ir,
    );
  }

  // —— [7] 毒化牙（6：3 牙 × pristine-GREEN＋毒化 dedicated RED）——
  secOpen(7, '毒化牙（designated-RED）');
  const checksDir = fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-gate-checks-'));
  const SRC = (rel: string) => path.join(PKG, 'src', rel);
  // cli dist 解析面（cli 0.13.0 版鎖後 mcp dep ^0.12.x 不含 workspace 版——預期行為：
  // MCP 面不含 send；npm ci 把 registry 版嵌套進 packages/mcp/node_modules；request-tool.ts
  // 的包名 import 恆隨解析落地）。牙隨解析面：workspace symlink 形與嵌套 registry 形都打中
  // 執行期真檔（createRequire 錨本包＝與 request-tool.ts 同一解析演算法）。
  const CLI_REFS = REQ.resolve('@tacet-ink/journal-cli/dist/refs.js');
  const TOOTH1_POISON_ANCHOR = 'if (false) await n3Gate(base, sums);';
  const TOOTH2_POISON_ANCHOR = 'if (false && !allowed) {';
  const TOOTH3_POISON_ANCHOR = 'if (false && !ctEqual(expectedMac, token.slice(dot + 1)))';

  const TOOTH1_CHECK = `
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createRequire } from 'node:module';
import { pathToFileURL } from 'node:url';
const REQ = createRequire(import.meta.url);
const MCPPKG = ${JSON.stringify(PKG)};
const { SreqStub } = REQ(${JSON.stringify(path.join(PKG, '..', 'cli', 'scripts', 'lib', 'devstack-stub.cjs'))});
const HOME = fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-tooth1-home-'));
process.env.HOME = HOME;
for (const k of Object.keys(process.env)) if (k.startsWith('TACET_SECRET_')) delete process.env[k];
fs.mkdirSync(path.join(HOME, '.tacet-secret'), { recursive: true, mode: 0o700 });
const PAGES = fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-tooth1-pages-'));
const SREQ_PAGE = '<html id="sreq-tooth1">sreq fixture</html>';
const SECRET_PAGE = '<html id="secret-tooth1">secret fixture</html>';
fs.writeFileSync(path.join(PAGES, 'sreq.html'), SREQ_PAGE);
fs.writeFileSync(path.join(PAGES, 'secret.html'), SECRET_PAGE);
// sha256：直接手算（WebCrypto 全域；與 core sha256Hex 同算法）
async function sha(s) {
  const d = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(s));
  return Array.from(new Uint8Array(d)).map((b) => b.toString(16).padStart(2, '0')).join('');
}
const SUMS_POISON = path.join(HOME, 'sums-poison.txt');
fs.writeFileSync(SUMS_POISON, ${JSON.stringify('0'.repeat(64))} + '  sreq.html\\n' + ${JSON.stringify('1'.repeat(64))} + '  secret.html\\n');
const stub = await new SreqStub(PAGES).listen();
const { handleRequestTool } = await import(pathToFileURL(path.join(MCPPKG, 'src', 'request-tool.ts')).href);
const r = await handleRequestTool({ base: stub.base, sums: SUMS_POISON }, 'modern', { elicitation: { url: false } }, null);
const text = r.kind === 'result' ? r.text : JSON.stringify(r);
const poisonInSrc = fs.readFileSync(path.join(MCPPKG, 'src', 'request-tool.ts'), 'utf8').includes(${JSON.stringify(TOOTH1_POISON_ANCHOR)});
if (r.kind === 'result' && r.isError === true && /Page check stopped/.test(text) && !/\\/sreq\\/\\?s=/.test(text)) {
  console.log('TOOTH1-OK（pristine 不變量：毒 sums → N3 停止、零連結）');
  await stub.close();
  process.exit(0);
}
if (poisonInSrc) {
  console.error('TOOTH-N-RED 不變量被毒化打破（毒 sums「通過」了 N3 閘）：' + text.slice(0, 160));
  await stub.close().catch(() => {});
  process.exit(11);
}
console.error('TOOTH1-ENV-FAIL（不變量破但毒化錨不在場——環境病，非毒化）：' + text.slice(0, 160));
process.exit(1);
`;

  // P2：env 白名單守衛移除（cli dist/refs.js＝運行時解析面，見上 CLI_REFS）→ 越界 env
  // 「通過」（pristine：越界 env 參照必拒＋零 API；值不入 API body）。out 路徑面是雙層守衛
  // （resolveOutPath 預核＋writeRetrieveBundle 複驗，R3b 既有）——單摘被次層接住（記憶雙毒化
  // 母型），故牙打單層且值攔截面。毒化落點＝執行期實際解析到的 dist（執行時面）。
  const TOOTH2_CHECK = `
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createRequire } from 'node:module';
import { pathToFileURL } from 'node:url';
const REQ = createRequire(import.meta.url);
const MCPPKG = ${JSON.stringify(PKG)};
const REFS = ${JSON.stringify(CLI_REFS)};
const { SreqStub } = REQ(${JSON.stringify(path.join(PKG, '..', 'cli', 'scripts', 'lib', 'devstack-stub.cjs'))});
const HOME = fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-tooth2-home-'));
process.env.HOME = HOME;
for (const k of Object.keys(process.env)) if (k.startsWith('TACET_SECRET_')) delete process.env[k];
process.env.RAW_TOKEN_E2E = 'RAW-E2E-VALUE';
fs.mkdirSync(path.join(HOME, '.tacet-secret'), { recursive: true, mode: 0o700 });
const PAGES = fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-tooth2-pages-'));
const SREQ_PAGE = '<html id="sreq-tooth2">sreq fixture</html>';
const SECRET_PAGE = '<html id="secret-tooth2">secret fixture</html>';
fs.writeFileSync(path.join(PAGES, 'sreq.html'), SREQ_PAGE);
fs.writeFileSync(path.join(PAGES, 'secret.html'), SECRET_PAGE);
async function sha(s) {
  const d = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(s));
  return Array.from(new Uint8Array(d)).map((b) => b.toString(16).padStart(2, '0')).join('');
}
const SUMS_OK = path.join(HOME, 'sums-ok.txt');
fs.writeFileSync(SUMS_OK, (await sha(SREQ_PAGE)) + '  sreq.html\\n' + (await sha(SECRET_PAGE)) + '  secret.html\\n');
const stub = await new SreqStub(PAGES).listen();
const { handleRequestTool } = await import(pathToFileURL(path.join(MCPPKG, 'src', 'request-tool.ts')).href);
const r = await handleRequestTool(
  { base: stub.base, sums: SUMS_OK, annual: true, annual_token_ref: 'env:RAW_TOKEN_E2E' },
  'modern',
  { elicitation: { url: false } },
  null,
);
const text = r.kind === 'result' ? r.text : JSON.stringify(r);
const apiCalls = stub.countPaths((p) => p === '/api/sreq');
const poisonInSrc = fs.readFileSync(REFS, 'utf8').includes(${JSON.stringify(TOOTH2_POISON_ANCHOR)});
if (r.kind === 'result' && r.isError === true && /not whitelisted/.test(text) && apiCalls === 0) {
  console.log('TOOTH2-OK（pristine 不變量：越界 env 參照 → 白名單拒、零 API）');
  await stub.close();
  process.exit(0);
}
if (poisonInSrc) {
  console.error('TOOTH-W-RED 不變量被毒化打破（越界 env「通過」了白名單守衛）：' + text.slice(0, 160) + ' apiCalls=' + apiCalls);
  await stub.close().catch(() => {});
  process.exit(12);
}
console.error('TOOTH2-ENV-FAIL（不變量破但毒化錨不在場——環境病，非毒化）：' + text.slice(0, 160));
process.exit(1);
`;

  // P3：MAC 驗證移除 → 偽造 state「受理」（pristine：偽造 MAC 必拒）
  const TOOTH3_CHECK = `
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
const MCPPKG = ${JSON.stringify(PKG)};
const HOME = fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-tooth3-home-'));
process.env.HOME = HOME;
for (const k of Object.keys(process.env)) if (k.startsWith('TACET_SECRET_')) delete process.env[k];
fs.mkdirSync(path.join(HOME, '.tacet-secret'), { recursive: true, mode: 0o700 });
const { signState, verifyState } = await import(pathToFileURL(path.join(MCPPKG, 'src', 'requeststate.ts')).href);
const payload = {
  v: 1, tool: 'request', slot_id: 'b'.repeat(32), tier: 'free', exp: Date.now() + 3600000,
  origin: 'http://example.invalid', out_path: '/tmp/x', fill_link: 'http://example.invalid/sreq/?s=' + 'b'.repeat(32) + '#p=eyJhIjoxfQ',
  req_digest: 'f'.repeat(64), principal: os.userInfo().username, iat: Date.now(),
};
const tok = await signState(payload);
const [b, m] = tok.split('.');
const tampered = b + '.' + ((m[0] === 'A' ? 'B' : 'A') + m.slice(1));
const v = await verifyState(tampered, 'f'.repeat(64));
const poisonInSrc = fs.readFileSync(path.join(MCPPKG, 'src', 'requeststate.ts'), 'utf8').includes(${JSON.stringify(TOOTH3_POISON_ANCHOR)});
if (v.ok === false && v.reason === 'mac') {
  console.log('TOOTH3-OK（pristine 不變量：偽造 MAC → mac 拒）');
  process.exit(0);
}
if (poisonInSrc) {
  console.error('TOOTH-S-RED 不變量被毒化打破（偽造 MAC 的 state 被受理）：' + JSON.stringify(v));
  process.exit(13);
}
console.error('TOOTH3-ENV-FAIL（不變量破但毒化錨不在場——環境病，非毒化）：' + JSON.stringify(v));
process.exit(1);
`;

  const checkPath = (n: number) => path.join(checksDir, `check-${n}.mjs`);
  fs.writeFileSync(checkPath(1), TOOTH1_CHECK);
  fs.writeFileSync(checkPath(2), TOOTH2_CHECK);
  fs.writeFileSync(checkPath(3), TOOTH3_CHECK);

  const runCheck = (n: number) =>
    spawnSync(process.execPath, ['--experimental-strip-types', checkPath(n)], {
      encoding: 'utf8',
      timeout: 120_000,
      env: { ...process.env },
    });

  async function tooth(
    n: number,
    file: string,
    from: string,
    to: string,
    redCode: number,
    marker: string,
  ): Promise<void> {
    const orig = fs.readFileSync(file, 'utf8');
    const origSha = await sha256Hex(orig);
    if (!orig.includes(from)) {
      failures.push(`[7] 牙${n}：錨不在場（src 形態已變）——拒絕變異`);
      process.stdout.write(`  FAIL [7] 牙${n}：錨不在場\n`);
      return;
    }
    const p1 = runCheck(n);
    check(
      p1.status === 0,
      `7.${n * 2 - 1} 牙${n} pristine 臂（不變量必綠；rc=${p1.status}）`,
      (p1.stdout || '') + (p1.stderr || ''),
    );
    fs.writeFileSync(file, orig.split(from).join(to));
    try {
      const p2 = runCheck(n);
      check(
        p2.status === redCode && (p2.stderr || '').includes(marker),
        `7.${n * 2} 牙${n} 毒化臂（dedicated rc=${redCode}＋${marker}；got rc=${p2.status}）`,
        (p2.stdout || '') + (p2.stderr || ''),
      );
    } finally {
      fs.writeFileSync(file, orig);
      const restoredSha = await sha256Hex(fs.readFileSync(file, 'utf8'));
      if (restoredSha !== origSha) {
        failures.push(`[7] 牙${n}：還原 hash 不符（${restoredSha} ≠ ${origSha}）`);
        process.stdout.write(`  FAIL [7] 牙${n}：還原 hash 不符\n`);
      }
    }
  }

  await tooth(
    1,
    SRC('request-tool.ts'),
    'const n3: N3Result = await n3Gate(base, sums);',
    'const n3: N3Result = { page: \'sreq.html\', url: \'http://127.0.0.1:1/sreq\', liveSha: \'l\', sumsSha: \'s\', match: true, reason: \'ok\', detail: \'\' }; if (false) await n3Gate(base, sums);',
    11,
    'TOOTH-N-RED',
  );
  await tooth(
    2,
    CLI_REFS,
    'if (!allowed) {',
    'if (false && !allowed) {',
    12,
    'TOOTH-W-RED',
  );
  await tooth(
    3,
    SRC('requeststate.ts'),
    'if (!ctEqual(expectedMac, token.slice(dot + 1))) return { ok: false, reason: \'mac\' };',
    'if (false && !ctEqual(expectedMac, token.slice(dot + 1))) return { ok: false, reason: \'mac\' };',
    13,
    'TOOTH-S-RED',
  );

  // —— [8] 上架套件形（8：純 fs 讀斷言；零子程序零網路）——
  secOpen(8, '上架套件形（JCM1 0.11.1）');
  {
    const readJson = (rel: string) => JSON.parse(fs.readFileSync(path.join(PKG, rel), 'utf8')) as Record<string, any>;
    const pkg = readJson('package.json');
    const serverJson = readJson('server.json');
    const pluginJson = readJson(path.join('.claude-plugin', 'plugin.json'));
    const mcpJson = readJson('.mcp.json');
    const p0 = (Array.isArray(serverJson.packages) ? serverJson.packages[0] : undefined) as Record<string, any> | undefined;

    check(
      serverJson.version === pkg.version &&
        Array.isArray(serverJson.packages) &&
        serverJson.packages[0]?.version === pkg.version,
      '8a server.json 版本三處對位（top==packages[0]==package.json）',
      { pkg: pkg.version, top: serverJson.version, p0: p0?.version },
    );
    check(
      pluginJson.version === pkg.version,
      '8b plugin.json 版本對位（==package.json）',
      { pkg: pkg.version, plugin: pluginJson.version },
    );
    check(
      p0?.identifier === pkg.name && p0?.registryType === 'npm' && p0?.transport?.type === 'stdio',
      '8c registry packages[0] 契約面（identifier==包名／registryType npm／stdio）',
      p0,
    );
    check(
      typeof pkg.mcpName === 'string' && pkg.mcpName === serverJson.name,
      '8d 名恆等三點之一二（package.json mcpName === server.json name）',
      { mcpName: pkg.mcpName, serverName: serverJson.name },
    );
    const serverKeys = Object.keys((mcpJson.mcpServers ?? {}) as Record<string, unknown>);
    const nameTail = typeof serverJson.name === 'string' ? serverJson.name.split('/')[1] : undefined;
    check(
      serverKeys.length === 1 && serverKeys[0] === pluginJson.name && pluginJson.name === nameTail,
      '8e 名恆等三點之三（.mcp.json key===plugin.json name===server.json 後段；恰一 key）',
      { keys: serverKeys, plugin: pluginJson.name, serverTail: nameTail },
    );
    const entry = Object.values((mcpJson.mcpServers ?? {}) as Record<string, any>)[0];
    check(
      entry?.command === 'npx' && JSON.stringify(entry?.args) === JSON.stringify(['-y', `${pkg.name}@${pkg.version}`]),
      '8f plugin 安裝面 npx 釘版 lockstep（command npx｜args=[-y, name@version]）',
      entry,
    );
    const docRels = ['docs/RELEASE.md', 'packages/mcp/README.md'];
    const docs = docRels.map((rel) => ({ rel, text: fs.readFileSync(path.join(PKG, '..', '..', rel), 'utf8') }));
    const banned = [
      'gh run rerun',
      'Add a package',
      'tactet-secret',
      'journal-cli-v0.11.0',
      'journal-mcp-v0.11.0',
      '@tacet-ink/journal-mcp@0.11.0',
    ];
    let firstHit: { literal: string; file: string } | undefined;
    for (const lit of banned) {
      const d = docs.find((x) => x.text.includes(lit));
      if (d) {
        firstHit = { literal: lit, file: d.rel };
        break;
      }
    }
    check(firstHit === undefined, '8g docs 版本殘舊句 census=0（RELEASE/mcp README；6 字面）', firstHit);
    const releaseText = docs[0].text;
    check(
      releaseText.includes('journal-cli-v0.12.0') && releaseText.includes('journal-mcp-v0.11.1'),
      '8h docs 新版面在場（RELEASE.md journal-cli-v0.12.0＋journal-mcp-v0.11.1）',
      {
        cli: releaseText.includes('journal-cli-v0.12.0'),
        mcp: releaseText.includes('journal-mcp-v0.11.1'),
      },
    );
    check(
      releaseText.includes('PR merge 後推新 tag') &&
        releaseText.includes('tag 與 merge 的順序：建議先 merge PR') &&
        releaseText.includes('再對 main 上的 commit 推 tag') &&
        releaseText.includes('禁 rerun 11-16 兩條舊 run'),
      '8i 發行順序錨在場（RELEASE 動線句＋tag 順序建議句）',
      {
        release: releaseText.includes('PR merge 後推新 tag'),
        orderRule: releaseText.includes('tag 與 merge 的順序：建議先 merge PR') && releaseText.includes('再對 main 上的 commit 推 tag'),
        noRerun: releaseText.includes('禁 rerun 11-16 兩條舊 run'),
      },
    );
    check(
      SERVER_INFO.version === pkg.version && SERVER_INFO.name === 'tacet-secret',
      '8j serverInfo 自報版本與包面 lockstep（SERVER_INFO==package.json）',
      { serverInfo: SERVER_INFO, pkg: pkg.version },
    );
  }

  // [9] annual_token_ref 拒讀自管金鑰/狀態檔＋token 驗形（6）
  // 合成值一律 SYNTH 前綴（真值零入）；檔名不含標記（拒絕訊息回顯參照字面）。
  secOpen(9, 'annual_token_ref 拒讀自管金鑰/狀態檔＋token 驗形');
  {
    const { handleRequestTool } = await import('../src/request-tool.ts');
    const MARK = 'SYNTH';
    const RESERVED_RE = /never read as a reference/;
    const posts = () => stub.reqLog.filter((r: any) => r.method === 'POST' && r.path === '/api/sreq').length;
    const anyReq = () => stub.reqLog.length; // 全請求數（GET+POST——拒讀/驗形負向鐵齒：連 N3 核對都零）
    const textOf = (r: Awaited<ReturnType<typeof handleRequestTool>>) => (r.kind === 'result' ? r.text : JSON.stringify(r));
    const annualCall = (ref: string, ttl = '7d') =>
      handleRequestTool(
        { base, sums: SUMS_OK, ttl, annual: true, annual_token_ref: ref },
        'modern',
        { elicitation: { url: false } },
        null,
      );
    const sd = path.join(TMP_HOME, '.tacet-secret');
    const bundleIn = path.join(sd, `${'f'.repeat(32)}.retrieve.json`);
    fs.writeFileSync(
      bundleIn,
      JSON.stringify({
        v: 1,
        slot_id: `${MARK}slot09`,
        tier: 'free',
        exp: 0,
        opened_at: 0,
        slot_nonce: `${MARK}nonce`,
        retrieve_link: `http://127.0.0.1:1/sreq/?s=${MARK}slot09&t=${MARK}token09#k=${MARK}key09`,
        note: `${MARK} placeholder bundle`,
      }) + '\n',
      { mode: 0o600 },
    );

    const p9a = anyReq();
    const r9a = await annualCall(`file:${bundleIn}`);
    const t9a = textOf(r9a);
    check(
      r9a.kind === 'result' && r9a.isError === true && RESERVED_RE.test(t9a) && !t9a.includes(MARK) && anyReq() === p9a,
      '9a annual_token_ref file:<stateDir 取件包>→fail 拒讀＋wire 零＋零標記',
      { kind: r9a.kind, req: anyReq() - p9a, text: t9a.slice(0, 160) },
    );

    // mcp-state.key（[3]/[5] 段已由 signState 於 TMP_HOME 生成——測試期隨機金鑰）
    const keyPath = path.join(sd, 'mcp-state.key');
    const p9b = anyReq();
    const r9b = fs.existsSync(keyPath) ? await annualCall(`file:${keyPath}`) : null;
    const t9b = r9b ? textOf(r9b) : '(key absent)';
    const keyHex = fs.existsSync(keyPath) ? Buffer.from(fs.readFileSync(keyPath)).toString('hex') : '';
    const keyB64 = fs.existsSync(keyPath) ? Buffer.from(fs.readFileSync(keyPath)).toString('base64') : '';
    check(
      !!r9b && r9b.kind === 'result' && r9b.isError === true && RESERVED_RE.test(t9b) && anyReq() === p9b &&
        !t9b.includes(keyHex) && !t9b.includes(keyB64),
      '9b annual_token_ref file:<stateDir/mcp-state.key>→fail 拒讀＋wire 零＋金鑰內容零出現',
      { req: anyReq() - p9b, text: t9b.slice(0, 160) },
    );

    const wl = fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-gate-wl9-'));
    const shortTok = path.join(wl, 'short.txt');
    const goodTok = path.join(wl, 'annual.txt');
    fs.writeFileSync(shortTok, `${MARK}short`);
    fs.writeFileSync(goodTok, 'A'.repeat(43));
    process.env['TACET_SECRET_WHITELIST'] = wl;
    let r9c: Awaited<ReturnType<typeof handleRequestTool>> | null = null;
    let r9d: Awaited<ReturnType<typeof handleRequestTool>> | null = null;
    let d9c = -1;
    let d9d = -1;
    try {
      const p0 = anyReq();
      r9c = await annualCall(`file:${shortTok}`);
      d9c = anyReq() - p0;
      const p1 = posts();
      r9d = await annualCall(`file:${goodTok}`, '14d');
      d9d = posts() - p1;
    } finally {
      delete process.env['TACET_SECRET_WHITELIST'];
    }
    const t9c = r9c ? textOf(r9c) : '';
    check(
      !!r9c && r9c.kind === 'result' && r9c.isError === true && /wrong shape/.test(t9c) && !t9c.includes(MARK) && d9c === 0,
      '9c annual token 不合形（合引用）→fail 權杖形＋wire 零＋值零回顯',
      { post: d9c, text: t9c.slice(0, 160) },
    );
    const t9d = r9d ? textOf(r9d) : '';
    check(
      !!r9d && r9d.kind === 'result' && r9d.isError === false && /tier annual/.test(t9d) && d9d === 1 && !t9d.includes('A'.repeat(43)),
      '9d 正向回歸：白名單內非金鑰檔 file:（43 字合成）→走通至 stub＋POST 恰一＋值零回顯',
      { post: d9d, text: t9d.slice(0, 160) },
    );

    // 9e env: 形驗形負向：env 白名單預設前綴 TACET_SECRET_ 放行＋值 42 字不合形→fail 權杖形＋wire 零＋值零回顯
    process.env['TACET_SECRET_PROBE_ANN'] = 'B'.repeat(42);
    let r9e: Awaited<ReturnType<typeof handleRequestTool>> | null = null;
    let d9e = -1;
    try {
      const p0 = anyReq();
      r9e = await annualCall(`env:TACET_SECRET_PROBE_ANN`);
      d9e = anyReq() - p0;
    } finally {
      delete process.env['TACET_SECRET_PROBE_ANN'];
    }
    const t9e = r9e ? textOf(r9e) : '';
    check(
      !!r9e && r9e.kind === 'result' && r9e.isError === true && /wrong shape/.test(t9e) && d9e === 0 && !t9e.includes('B'.repeat(42)) && !t9e.includes('TACET_SECRET_PROBE_ANN'),
      '9e annual_token_ref env:（值不合形）→fail 權杖形＋wire 零＋值零回顯',
      { req: d9e, text: t9e.slice(0, 160) },
    );

    // 9f 非參照值毒化：原始 token 值直接進欄位（非 env:/file: 形）→ 不回顯拒＋wire 零＋結果文字零含該值
    const POISON_REF = 'tok-poison-1234567890';
    const p9f = anyReq();
    const r9f = await annualCall(POISON_REF);
    const t9f = textOf(r9f);
    check(
      r9f.kind === 'result' && r9f.isError === true &&
        /must be an env:NAME or file:PATH reference/.test(t9f) &&
        anyReq() === p9f && !t9f.includes(POISON_REF),
      '9f annual_token_ref 非參照值毒化→fail 不回顯＋wire 零＋結果文字零含該值',
      { req: anyReq() - p9f, text: t9f.slice(0, 160) },
    );
  }

  // [10] 零中日字元：回模型失敗文字（tools/call content[0].text 同位元組）（5）
  // 每條＝路徑錨（證明該失敗路徑確實產出文字——空文字不得白綠）＋零 CJK 掃描。
  secOpen(10, '零中日字元（回模型失敗文字）');
  {
    // 零中日字元定義鏡像 cli scripts/lib/scan-src-strings.ts:13 CJK_RE（ranges 保持同步）
    const CJK_RE = /[\u3000-\u303F\u3400-\u4DBF\u4E00-\u9FFF\uF900-\uFAFF\uFF00-\uFFEF\u3040-\u309F\u30A0-\u30FF]/;
    const { handleRequestTool } = await import('../src/request-tool.ts');
    const { handleVerifyTool } = await import('../src/verify-tool.ts');
    const posts = () => stub.reqLog.filter((r: any) => r.method === 'POST' && r.path === '/api/sreq').length;
    const anyReq = () => stub.reqLog.length;
    const textOf = (r: Awaited<ReturnType<typeof handleRequestTool>>) => (r.kind === 'result' ? r.text : JSON.stringify(r));
    const LINK_RE = /\/sreq\/\?s=/;
    const callReq = (args: Record<string, unknown>) =>
      handleRequestTool(args, 'modern', { elicitation: { url: false } }, null);

    // 10a RefError 拒讀：stateDir 內取件包形檔（內容無關）
    const sd = path.join(TMP_HOME, '.tacet-secret');
    const bundle10 = path.join(sd, `${'e'.repeat(32)}.retrieve.json`);
    fs.writeFileSync(bundle10, '{"v":1,"note":"placeholder bundle"}\n', { mode: 0o600 });
    let r10a: Awaited<ReturnType<typeof handleRequestTool>> | null = null;
    let d10a = -1;
    try {
      const p0 = anyReq();
      r10a = await callReq({ base, sums: SUMS_OK, annual: true, annual_token_ref: `file:${bundle10}` });
      d10a = anyReq() - p0;
    } finally {
      fs.rmSync(bundle10, { force: true });
    }
    const t10a = r10a ? textOf(r10a) : '';
    check(
      !!r10a && r10a.kind === 'result' && r10a.isError === true && /never read as a reference/.test(t10a) &&
        !CJK_RE.test(t10a) && d10a === 0,
      '10a RefError 拒讀（stateDir 取件包參照）→fail 文字零中日字元＋wire 零',
      { req: d10a, text: t10a.slice(0, 160) },
    );

    // 10b token 驗形拒：env 白名單預設前綴放行＋值 42 字不合形
    process.env['TACET_SECRET_PROBE_CJK'] = 'B'.repeat(42);
    let r10b: Awaited<ReturnType<typeof handleRequestTool>> | null = null;
    let d10b = -1;
    try {
      const p0 = anyReq();
      r10b = await callReq({ base, sums: SUMS_OK, annual: true, annual_token_ref: 'env:TACET_SECRET_PROBE_CJK' });
      d10b = anyReq() - p0;
    } finally {
      delete process.env['TACET_SECRET_PROBE_CJK'];
    }
    const t10b = r10b ? textOf(r10b) : '';
    check(
      !!r10b && r10b.kind === 'result' && r10b.isError === true && /wrong shape/.test(t10b) &&
        !CJK_RE.test(t10b) && !t10b.includes('B'.repeat(42)) && d10b === 0,
      '10b token 驗形拒（env 42 字不合形）→fail 文字零中日字元＋值零回顯',
      { req: d10b, text: t10b.slice(0, 160) },
    );

    // 10c 網路拒連：127.0.0.1:1 拒連面（hermetic，立即拒）
    const p10c = posts();
    const r10c = await callReq({ base: 'http://127.0.0.1:1', sums: SUMS_OK });
    const t10c = textOf(r10c);
    check(
      r10c.kind === 'result' && r10c.isError === true && /Page check stopped/.test(t10c) && /live-fetch-fail/.test(t10c) &&
        !CJK_RE.test(t10c) && !LINK_RE.test(t10c) && posts() === p10c,
      '10c 網路拒連（127.0.0.1:1）→Page check stopped 文字零中日字元＋零連結',
      { post: posts() - p10c, text: t10c.slice(0, 160) },
    );

    // 10d N3 不符：毒 sums（sreq sha 改一字）
    const p10d = posts();
    const r10d = await callReq({ base, sums: SUMS_POISON });
    const t10d = textOf(r10d);
    check(
      r10d.kind === 'result' && r10d.isError === true && /Page check stopped/.test(t10d) && /sha256 mismatch/.test(t10d) &&
        !CJK_RE.test(t10d) && !LINK_RE.test(t10d) && posts() === p10d,
      '10d N3 不符（毒 sums）→停止文字零中日字元＋零連結＋零 POST',
      { post: posts() - p10d, text: t10d.slice(0, 160) },
    );

    // 10e verify 判定面：MISMATCH 是 verdict（isError false——語義不變），runVerify 文字原樣回模型
    const v = await handleVerifyTool({ base, sums: SUMS_POISON });
    check(
      v.isError === false && /MISMATCH/.test(v.text) && !CJK_RE.test(v.text) && v.text.length > 0,
      '10e verify 判定面（毒 sums→MISMATCH）→runVerify 回傳文字零中日字元',
      { isError: v.isError, text: v.text.slice(0, 160) },
    );
  }

  // —— [11] jr6e read face through the CLI's own KAT runner + v2 (h=) response refusal (6) ——
  // Reuse choice: import @tacet-ink/journal-cli/dist/selftest.js (runJr6eSelfTest / runSelfTest /
  // corePackageRoot) so both packages run the identical assertion body on the same kat.json.
  secOpen(11, 'jr6e KAT via the CLI runner (same kat.json) + v2 (h=) response refusal');
  {
    const RF11 = REQ(path.join(PKG, '..', 'cli', 'scripts', 'lib', 'release-faces.cjs'));
    const cliSelf = await import('@tacet-ink/journal-cli/dist/selftest.js');
    const j6 = await cliSelf.runJr6eSelfTest();
    check(j6.ok && j6.assertions === 43, 'jr6e group via @tacet-ink/journal-cli/dist/selftest.js: all green, 43 assertions', { ok: j6.ok, n: j6.assertions, f: j6.failures.slice(0, 2) });
    const full = await cliSelf.runSelfTest();
    check(full.ok && full.assertions === 70, 'CLI runner runSelfTest locally: ok, 70 assertions (jr5e/jr5s/jr6e)', { ok: full.ok, n: full.assertions });
    const mcpCoreRoot = path.resolve(path.dirname(fileURLToPath(import.meta.resolve('@tacet-ink/journal-core/secret/jr6e'))), '..', '..');
    check(
      fs.realpathSync(mcpCoreRoot) === fs.realpathSync(cliSelf.corePackageRoot()) && fs.existsSync(path.join(mcpCoreRoot, 'docs', 'vectors', 'kat.json')),
      'same vector source: the MCP-resolved journal-core root equals the CLI runner root (one kat.json)',
      { mcp: mcpCoreRoot, cli: cliSelf.corePackageRoot() },
    );
    const katP = JSON.parse(fs.readFileSync(path.join(mcpCoreRoot, 'docs', 'vectors', 'kat.json'), 'utf8'));
    const b11 = String(katP.jr6e_kat.blob);
    katP.jr6e_kat.blob = b11.slice(0, 40) + (b11[40] === 'A' ? 'B' : 'A') + b11.slice(41);
    const katPoison = path.join(TMP_HOME, 'kat-poison-jr6e.json');
    fs.writeFileSync(katPoison, JSON.stringify(katP));
    const jp = await cliSelf.runJr6eSelfTest({ katPath: katPoison });
    fs.rmSync(katPoison, { force: true });
    check(
      !jp.ok && jp.failures.some((f: string) => /^jr6e_kat derandom seal matches the KAT blob/.test(f)),
      'poison: one char flipped in a scratch copy of jr6e_kat.blob -> the same runner turns RED',
      { failures: jp.failures.length },
    );
    const { handleRequestTool } = await import('../src/request-tool.ts');
    const bundles11 = () => fs.readdirSync(path.join(TMP_HOME, '.tacet-secret')).filter((f) => f.endsWith('.retrieve.json')).sort().join(',');
    for (const mode of ['v2-h', 'v2-hp']) {
      const stubV = await new SreqStub(PAGES, { fillUrlMode: mode }).listen();
      const b0 = bundles11();
      const r = await handleRequestTool({ base: stubV.base, sums: SUMS_OK }, 'modern', { elicitation: { url: false } }, null);
      const posts = stubV.reqLog.filter((x: any) => x.method === 'POST' && x.path === '/api/sreq').length;
      await stubV.close();
      const text = r.kind === 'result' ? r.text : JSON.stringify(r);
      check(
        r.kind === 'result' && r.isError === true && /the v2 \(h=\) form/.test(text) && !/\/sreq\/\?s=/.test(text) &&
          !RF11.CJK_RE.test(text) && posts === 1 && bundles11() === b0,
        `request: server fill_url in the ${mode} shape -> isError + the v2 (h=) sentence (zero CJK), zero link, zero bundle`,
        { posts, text: text.slice(0, 160) },
      );
    }
  }

  // —— [12] SHA256SUMS pins + npm pack face (5) ——
  secOpen(12, 'SHA256SUMS pins + npm pack face');
  {
    const RF = REQ(path.join(PKG, '..', 'cli', 'scripts', 'lib', 'release-faces.cjs'));
    const ROOT12 = path.resolve(PKG, '..', '..');
    const sc = RF.sumsCheck(ROOT12);
    check(sc.status === 0, 'sha256sum -c SHA256SUMS at the repo root rc0', { rc: sc.status, out: String(sc.out).slice(0, 160) });
    const { pins, malformed } = RF.sumsPins(ROOT12);
    const want12 = ['package.json', 'README.md', 'LICENSE', '.mcp.json', '.claude-plugin/plugin.json', 'skills/tacet-secret/SKILL.md'].map((f) => `packages/mcp/${f}`);
    check(malformed === 0 && want12.every((w) => pins.includes(w)), 'SHA256SUMS pins the MCP faces (package.json/README/LICENSE/.mcp.json/plugin.json/SKILL.md)', { pins: pins.length, malformed });
    const pt = RF.sumsPoisonTooth(ROOT12, 'packages/mcp/.mcp.json');
    check(pt.pristine === 0 && pt.poisoned !== 0, 'poison: scratch copy, packages/mcp/.mcp.json + one newline -> sha256sum -c RED', { pristine: pt.pristine, poisoned: pt.poisoned });
    const pk = RF.packFileList(PKG);
    const hits = pk.files.filter((f: string) => RF.INTERNAL_RE.test(f));
    check(
      pk.status === 0 && ['.mcp.json', '.claude-plugin/plugin.json', 'skills/tacet-secret/SKILL.md', 'dist/server.js'].every((f) => pk.files.includes(f)) && hits.length === 0,
      'npm pack --dry-run file list: zero internal tokens (faces present)',
      { files: pk.files.length, hits },
    );
    const cjk = pk.files.filter((f: string) => RF.CJK_RE.test(f));
    check(pk.status === 0 && pk.files.length > 0 && cjk.length === 0, 'npm pack --dry-run file list: zero CJK characters', { cjk });
  }

  // —— 收尾 ——
  await stub.close();
  process.env.HOME = ORIG_HOME;

  // 段帳對帳（缺段／多段＝靜默驗失）
  for (const [sec, want] of Object.entries(SEC_CASES)) {
    const got = secRan[Number(sec)] ?? 0;
    if (got !== want) {
      failures.push(`[帳] 段 ${sec} 計數不符（記 ${want}，實跑 ${got}）`);
    }
  }

  if (failures.length > 0) {
    process.stderr.write(`\nMCP-VERIFY-FAIL (${failures.length} 失敗)\n`);
    for (const f of failures) process.stderr.write('  - ' + f + '\n');
    process.exit(1);
  }
  process.stdout.write(`\nMCP-VERIFY-OK(${passed} assertions)\n`);
}

main().catch((e) => {
  process.stderr.write(`MCP-VERIFY-FAIL (unexpected): ${e && e.stack ? e.stack : String(e)}\n`);
  process.exit(1);
});
