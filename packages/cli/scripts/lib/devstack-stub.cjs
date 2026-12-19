/**
 * devstack-stub.cjs — R3b e2e 的 hermetic /sreq 站 stub（零外網；仿 tacet devstack＋probe 母型）。
 *
 * 實作 request-secret 的 API 面（R1 問 5/8/9/10 契約）：
 *   GET  /sreq、/secret      → 頁 fixture（e2e 可換頁做 N3 毒化）
 *   POST /api/sreq           → 開 slot（a_pub_jwk 形檢＋ttl 白名單＋annual 層）
 *   POST /api/sreq/fill?s=   → write-once 填內容（ciphertext 形檢；404 三因不可區分）
 *   GET  /api/sreq/<id>?t=   → burn 取件（token 單用；過期 410；已燒 404）
 *   GET  /api/sreq/status?s= → 狀態（filled/pending；404/410）
 *   POST /api/secrets?s=     → 建立一次性祕密（query s 32hex 形檢＋body ttl_days 1..7；重複 409）
 *   GET  /api/secrets/<id>   → 讀即焚（hit→200 {ciphertext,exp} 並刪；miss 404；過期 410）
 *
 * 請求日誌（method＋path）公開給 probe 做斷言（N3 先於 API、fill 零重試、token 單用等）。
 *
 * fillUrlMode（建構子 opts；預設 canonical）＝POST /api/sreq 回應 fill_url 的形（client 核驗毒化面）：
 *   canonical  M2 真形：/sreq/?s=<id>&p=<b64url(規範欄序公鑰 JWK)>
 *   wrong-key  同 canonical 形但 x/y＝固定異值（公鑰逐欄不符）
 *   absolute   https://attacker.example/sreq/?s=…&p=…（絕對網址＝origin 劫持面）
 *   host-rel   //attacker.example/sreq/?s=…&p=…（protocol-relative＝origin 劫持面）
 *   missing-p  /sreq/?s=<id>（M1 舊形，缺公鑰段）
 *   v2-h       /sreq/?s=<id>&h=<43 b64url>（v2 (h=) form; this client version must refuse it）
 *   v2-hp      /sreq/?s=<id>&p=<p>&h=<43 b64url>（h= present next to p= = still the v2 shape）
 */

'use strict';

const http = require('node:http');
const crypto = require('node:crypto');

const JR5E_PREFIX = 'jr5e.';
// blob = jr5e. + b64url( eph_pub[65] ‖ iv[12] ‖ ct ‖ tag[16] )；raw 最小＝65+12+1+16＝94B
// （JR5E_BLOB_MIN_BYTES；最小形字元＝5 + b64url(94B)＝133）
const RAW_MIN = 94;
const BLOB_MAX = 96093;

function hex(n) {
  return crypto.randomBytes(n).toString('hex');
}

function b64url(buf) {
  return buf.toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function sha256Hex(s) {
  return crypto.createHash('sha256').update(s, 'utf8').digest('hex');
}

function confCodeOf(ephPubBytes, nonceHex) {
  return crypto.createHash('sha256').update(Buffer.concat([ephPubBytes, Buffer.from(nonceHex, 'hex')])).digest('hex').slice(0, 4);
}

const FILL_URL_MODES = ['canonical', 'wrong-key', 'absolute', 'host-rel', 'missing-p', 'v2-h', 'v2-hp'];

/**
 * 公鑰 JWK 規範形字串（對齊真後端 validSreqAPubJwk：欄序 kty,crv,x,y,ext；ext:true 在內）。
 */
function canonicalPubJwkJson(x, y) {
  return JSON.stringify({ kty: 'EC', crv: 'P-256', x, y, ext: true });
}

/** fill_url 按模式產出（canonical 形對齊 backend/src/routes/sreq.ts openSlotRoute M2 形）。 */
function fillUrlFor(mode, id, jwk) {
  const p = b64url(Buffer.from(canonicalPubJwkJson(jwk.x, jwk.y), 'utf8'));
  switch (mode) {
    case 'canonical':
      return `/sreq/?s=${id}&p=${p}`;
    case 'wrong-key':
      return `/sreq/?s=${id}&p=${b64url(Buffer.from(canonicalPubJwkJson('B'.repeat(43), 'C'.repeat(43)), 'utf8'))}`;
    case 'absolute':
      return `https://attacker.example/sreq/?s=${id}&p=${p}`;
    case 'host-rel':
      return `//attacker.example/sreq/?s=${id}&p=${p}`;
    case 'missing-p':
      return `/sreq/?s=${id}`;
    case 'v2-h':
      return `/sreq/?s=${id}&h=${b64url(crypto.createHash('sha256').update(`v2-ek-${id}`).digest())}`;
    case 'v2-hp':
      return `/sreq/?s=${id}&p=${p}&h=${b64url(crypto.createHash('sha256').update(`v2-ek-${id}`).digest())}`;
    default:
      throw new Error(`stub: 未知 fillUrlMode ${mode}`);
  }
}

class SreqStub {
  constructor(
    pagesDir,
    {
      freeTtls = [600000, 3600000, 259200000, 604800000],
      annualTtls = [600000, 3600000, 259200000, 604800000, 1209600000],
      fillUrlMode = 'canonical',
    } = {},
  ) {
    if (!FILL_URL_MODES.includes(fillUrlMode)) throw new Error(`stub: 未知 fillUrlMode ${fillUrlMode}`);
    this.pagesDir = pagesDir;
    this.freeTtls = freeTtls;
    this.annualTtls = annualTtls;
    this.fillUrlMode = fillUrlMode;
    this.slots = new Map(); // slotId -> slot
    this.reqLog = []; // {method, path}
    // ── /api/secrets 面（send 段；與 prod 同構：建立＋讀即焚）──
    // POST /api/secrets?s=<32hex>：query s 驗形＋body {ciphertext,ttl_days}（ttl 整數 1..7）；
    //   重複 id＝409；secretsMode='limit429'→429（含 X-RateLimit-* 頭）、'badshape'→400。
    // GET /api/secrets/<id>：hit→200 {ciphertext,exp} 並刪（讀即焚）；miss＝404；
    //   secrets404/secretsExpired＝強制錯面開關（測試用）。
    // secretsLog：{url, queryKeys, bodyKeys, status}——金鑰不得現身在 query/body 鍵面。
    this.secrets = new Map(); // id -> {ciphertext, ttlDays, exp}
    this.secretsLog = [];
    this.secretsMode = 'ok'; // ok | limit429 | badshape
    this.secrets404 = false;
    this.secretsExpired = false;
    this.server = http.createServer((req, res) => {
      this.reqLog.push({ method: req.method, path: req.url.split('?')[0] });
      this.handle(req, res).catch((e) => {
        res.writeHead(500, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ error: 'stub-internal: ' + String(e) }));
      });
    });
  }

  listen() {
    return new Promise((resolve) => {
      this.server.listen(0, '127.0.0.1', () => {
        this.port = this.server.address().port;
        this.base = `http://127.0.0.1:${this.port}`;
        resolve(this);
      });
    });
  }

  close() {
    return new Promise((resolve) => this.server.close(() => resolve()));
  }

  countPaths(pred) {
    return this.reqLog.filter((r) => pred(r.path)).length;
  }

  slotIds() {
    return [...this.slots.keys()];
  }

  async handle(req, res) {
    const u = new URL(req.url, this.base);
    const m = req.method;
    const readBody = () =>
      new Promise((resolve, reject) => {
        const chunks = [];
        req.on('data', (c) => chunks.push(c));
        req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
        req.on('error', reject);
      });
    const json = (code, obj) => {
      res.writeHead(code, { 'content-type': 'application/json' });
      res.end(JSON.stringify(obj));
    };

    if (m === 'GET' && (u.pathname === '/sreq' || u.pathname === '/secret')) {
      const fs = require('node:fs');
      const name = u.pathname === '/sreq' ? 'sreq.html' : 'secret.html';
      try {
        const b = fs.readFileSync(`${this.pagesDir}/${name}`);
        res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
        res.end(b);
      } catch {
        res.writeHead(404);
        res.end('stub: page fixture missing');
      }
      return;
    }

    if (m === 'POST' && u.pathname === '/api/sreq') {
      const body = JSON.parse((await readBody()) || '{}');
      const jwk = body.a_pub_jwk;
      if (
        !jwk ||
        jwk.kty !== 'EC' ||
        jwk.crv !== 'P-256' ||
        typeof jwk.x !== 'string' ||
        jwk.x.length !== 43 ||
        typeof jwk.y !== 'string' ||
        jwk.y.length !== 43
      ) {
        return json(400, { error: 'a_pub_jwk 形不符（P-256 JWK：kty/crv/x/y）' });
      }
      if (jwk.d !== undefined) return json(400, { error: 'a_pub_jwk 不得含私鑰欄 d' });
      const ttl = body.ttl_ms;
      const isAnnual = body.annual_token !== undefined;
      if (isAnnual && (typeof body.annual_token !== 'string' || body.annual_token.length === 0)) {
        return json(400, { error: 'annual_token 需非空字串' });
      }
      const allowed = isAnnual ? this.annualTtls : this.freeTtls;
      if (typeof ttl === 'number' && !allowed.includes(ttl)) {
        return json(400, { error: `ttl_ms 不在白名單（tier=${isAnnual ? 'annual' : 'free'}）` });
      }
      const ttlMs = typeof ttl === 'number' ? ttl : 604800000; // 缺席＝預設 7d
      const id = hex(16);
      const token = b64url(crypto.randomBytes(32)); // 43 字 b64url（真後端 generateSreqToken 同形）
      const nonce = hex(16);
      this.slots.set(id, {
        id,
        token,
        tokenHash: sha256Hex(token),
        nonce,
        pubJwk: jwk,
        tier: isAnnual ? 'annual' : 'free',
        openedAt: Date.now(),
        exp: Date.now() + ttlMs,
        ciphertext: null,
        ephPub: null,
        writtenAt: 0,
        taken: false,
      });
      return json(200, {
        ok: true,
        slot_id: id,
        token,
        slot_nonce: nonce,
        exp: Date.now() + ttlMs,
        // 欄序與真後端 backend/src/routes/sreq.ts openSlotRoute（M2）同：ok,slot_id,token,slot_nonce,exp,
        // fill_url,retrieve_url；canonical＝相對路徑、fill 帶 query p=（規範欄序公鑰 JWK）、retrieve 帶 &t
        fill_url: fillUrlFor(this.fillUrlMode, id, jwk),
        retrieve_url: `/sreq/?s=${id}&t=${token}`,
      });
    }

    if (m === 'POST' && u.pathname === '/api/sreq/fill') {
      const s = u.searchParams.get('s');
      const slot = s ? this.slots.get(s) : null;
      if (!slot || slot.taken || slot.ciphertext !== null || slot.exp <= Date.now()) {
        return json(404, { error: '此請求已無法填寫' }); // 三因不可區分（R1 問 9）
      }
      const body = JSON.parse((await readBody()) || '{}');
      const ct = body.ciphertext;
      if (typeof ct !== 'string' || !ct.startsWith(JR5E_PREFIX) || ct.length > BLOB_MAX) {
        return json(400, { error: 'ciphertext 形不符（jr5e. 前綴＋長帽）' });
      }
      const raw = Buffer.from(ct.slice(JR5E_PREFIX.length), 'base64url');
      if (raw.length < RAW_MIN) return json(400, { error: 'ciphertext 解碼後過短（<94B 最小形）' });
      slot.ciphertext = ct;
      slot.ephPub = raw.subarray(0, 65); // eph_pub 在 blob 頭（65B 0x04 點）
      slot.writtenAt = Date.now();
      return json(200, { ok: true, conf_code: confCodeOf(slot.ephPub, slot.nonce) });
    }

    if (m === 'GET' && u.pathname === '/api/sreq/status') {
      const s = u.searchParams.get('s');
      const slot = s ? this.slots.get(s) : null;
      if (!slot || slot.taken) return json(404, { error: '不存在' });
      if (slot.exp <= Date.now()) return json(410, { error: '已過期' });
      return json(200, { state: slot.ciphertext !== null ? 'filled' : 'pending' });
    }

    const burn = /^\/api\/sreq\/([0-9a-f]{32})$/.exec(u.pathname);
    if (m === 'GET' && burn) {
      const slot = this.slots.get(burn[1]);
      const t = u.searchParams.get('t');
      if (!slot || slot.taken || (t && sha256Hex(t) !== slot.tokenHash)) return json(404, { error: '不存在' });
      if (slot.exp <= Date.now()) return json(410, { error: '已過期' });
      if (slot.ciphertext === null) {
        return json(200, { ciphertext: null, written_at: 0, conf_code: null });
      }
      slot.taken = true;
      return json(200, { ciphertext: slot.ciphertext, written_at: slot.writtenAt, conf_code: confCodeOf(slot.ephPub, slot.nonce) });
    }

    // POST /api/secrets?s=<32hex> — 建立一次性祕密（與 backend/src/routes/secrets.ts 同構面）
    if (m === 'POST' && u.pathname === '/api/secrets') {
      const rawBody = await readBody();
      let body = {};
      try {
        body = JSON.parse(rawBody || '{}');
      } catch {
        body = {};
      }
      const s = u.searchParams.get('s');
      const validId = typeof s === 'string' && /^[0-9a-f]{32}$/.test(s);
      this.secretsLog.push({
        url: req.url,
        queryKeys: [...u.searchParams.keys()],
        bodyKeys: Object.keys(body),
        status: 0,
      });
      const entry = this.secretsLog[this.secretsLog.length - 1];
      if (this.secretsMode === 'limit429') {
        entry.status = 429;
        res.writeHead(429, {
          'content-type': 'application/json',
          'x-ratelimit-limit': '2',
          'x-ratelimit-remaining': '0',
          'retry-after': '60',
        });
        return res.end(JSON.stringify({ error: 'rate_limited' }));
      }
      if (!validId || this.secretsMode === 'badshape') {
        entry.status = 400;
        return json(400, { error: 's 形不符（32 hex）' });
      }
      const ct = typeof body.ciphertext === 'string' ? body.ciphertext : '';
      const ttl = body.ttl_days;
      if (!ct || !Number.isInteger(ttl) || ttl < 1 || ttl > 7) {
        entry.status = 400;
        return json(400, { error: 'ciphertext/ttl_days 形不符' });
      }
      if (this.secrets.has(s)) {
        entry.status = 409;
        return json(409, { error: '已存在' });
      }
      const exp = Math.floor(Date.now() / 1000) + ttl * 86400;
      this.secrets.set(s, { ciphertext: ct, ttlDays: ttl, exp });
      entry.status = 200;
      return json(200, { ok: true, id: s, exp });
    }

    // GET /api/secrets/<id> — 讀即焚（hit→200 並刪；miss 404；secretsExpired 410）
    const sm = /^\/api\/secrets\/([^/]+)$/.exec(u.pathname);
    if (m === 'GET' && sm) {
      const id = decodeURIComponent(sm[1]);
      if (this.secrets404) return json(404, { error: '不存在' });
      if (this.secretsExpired) return json(410, { error: '已過期' });
      const rec = this.secrets.get(id);
      if (!rec) return json(404, { error: '不存在' });
      if (rec.exp <= Math.floor(Date.now() / 1000)) {
        this.secrets.delete(id);
        return json(410, { error: '已過期' });
      }
      this.secrets.delete(id); // 讀即焚
      return json(200, { ciphertext: rec.ciphertext, exp: rec.exp });
    }

    json(404, { error: 'not found' });
  }
}

module.exports = { SreqStub };
