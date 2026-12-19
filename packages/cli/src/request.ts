/**
 * request.ts — `tacet-secret request`（主路徑：把填寫連結交給人）。
 *
 * 動線（N3 在一切 API 之前——失敗＝零 API 呼叫、不給連結）：
 *   1. （annual 時）annual-token 參照解析（白名單守衛；自管金鑰/狀態檔拒讀；值只進程序記憶體）
 *      ＋權杖驗形（43 字 b64url 無 padding；不合形＝exit 4、零網路）
 *   2. N3 三步：抓 /sreq→sha256→比對 SHA256SUMS；不符＝停、告知、不給連結（exit 1）
 *   3. A 金鑰對（core generateEnvelopeKeyPair；P-256）
 *   4. pre-POST 驗收（fail-early 零 slot 灼燒）：explicit --out 越界／已存在拒＋
 *      stateDir 700 自建（乾淨機首跑前提）
 *   5. POST /api/sreq（開 slot；canonical 回應＝相對路徑 URL 欄）
 *   6. 連結核驗＋組裝（verifySreqSlotLinks；origin＝N3 實抓 origin，server URL 欄只收相對
 *      canonical 形）：M2 填寫連結＝/sreq/?s=<id>&p=<b64url 公鑰 JWK>（公鑰段在 query；
 *      p= 解碼後與本機公鑰逐欄比對，可交人）；取件連結＝/sreq/?s=<id>&t=<token>＋#k=
 *      私鑰 fragment（fragment 只剩取件 #k=）
 *   7. 取件連結寫入白名單路徑（600）——stdout 只有「已寫入 <path>」（值零明文）
 *
 * 輸出紀律（L127-129）：stdout 永不含 token 原值／私鑰 JWK／明文內容；
 * 元資料（slot_id／exp／slot_nonce）＝A 端本就有權知道的設計暴露面。
 */

import path from 'node:path';
import {
  generateEnvelopeKeyPair,
} from '@tacet-ink/journal-core/secret/jr5e';
import { n3Gate, type N3Result } from './n3.ts';
import { RefError, parseRef, resolveRefValue, stateDir } from './refs.ts';
import { resolveOutPath, writeRetrieveBundle, type RetrieveBundle } from './state.ts';

export const TTL_CHOICES = ['10m', '1h', '3d', '7d', '14d'] as const;
export type TtlChoice = (typeof TTL_CHOICES)[number];
export const TTL_MS: Record<TtlChoice, number> = {
  '10m': 600_000,
  '1h': 3_600_000,
  '3d': 3 * 86_400_000,
  '7d': 7 * 86_400_000,
  '14d': 14 * 86_400_000,
};

/** 效期檔位（R1 問 8）：free＝10m/1h/3d/7d（預設 7d）；annual 另加 14d。 */
export function resolveTtlMs(ttl: TtlChoice, tier: 'free' | 'annual'): number {
  if (ttl === '14d' && tier !== 'annual') {
    throw new RefError('ref-invalid-form', 'The 14d TTL is annual-only (free tier: 10m/1h/3d/7d)');
  }
  return TTL_MS[ttl];
}

/**
 * annual 權杖形（server 生成式：32B random→b64url 無 padding＝43 字）。送出前驗形——
 * 不合形於任何網路請求前拒（含 N3 抓取），值永不回顯。
 */
const ANNUAL_TOKEN_RE = /^[A-Za-z0-9_-]{43}$/;
export function isAnnualTokenShape(v: string): boolean {
  return ANNUAL_TOKEN_RE.test(v);
}

export const ANNUAL_TOKEN_SHAPE_REJECT = 'The annual token has the wrong shape (it must be 43 base64url characters with no padding). Nothing was sent.';

function b64urlJson(obj: unknown): string {
  return Buffer.from(JSON.stringify(obj), 'utf8').toString('base64url');
}

/** POST /api/sreq 回應中參與連結核驗的欄位（need[] 形檢在前）。 */
export interface SreqSlotLike {
  slot_id: string;
  token: string;
  fill_url: string;
  retrieve_url: string;
}

/** 本機 A 公鑰 JWK（比對 kty/crv/x/y＋ext／key_ops parity（p= 有帶才比）；欄序無關）。 */
export interface SreqPubJwkLike {
  kty?: unknown;
  crv?: unknown;
  x?: unknown;
  y?: unknown;
  ext?: unknown;
  key_ops?: unknown;
}

export type SreqSlotLinkCheck =
  | { ok: true; fillLink: string; retrieveLink: string }
  | { ok: false; reason: string };

const SREQ_SLOT_ID_RE = /^[0-9a-f]{32}$/;
const SREQ_B64URL_RE = /^[A-Za-z0-9_-]+$/;
const SREQ_B64URL_43_RE = /^[A-Za-z0-9_-]{43}$/;
/** server validSreqAPubJwk 收的欄位集；p= 解碼物件出此集（如私鑰欄 d）＝拒。 */
const SREQ_PUB_JWK_KEYS = new Set(['kty', 'crv', 'x', 'y', 'ext', 'key_ops']);

function sameKeyOps(a: unknown, b: unknown): boolean {
  if (!Array.isArray(a) || !Array.isArray(b)) return false;
  return a.length === b.length && a.every((v, i) => v === b[i]);
}

/**
 * server URL 欄核驗＋連結組裝（cli request 與 mcp request 工具共用的單一真源）。
 *
 * server M2 回應（backend routes/sreq.ts openSlotRoute）：
 *   fill_url     ＝相對 /sreq/?s=<slot_id>&p=<b64url(規範欄序公鑰 JWK)>（b64url 無 padding）
 *   retrieve_url ＝相對 /sreq/?s=<slot_id>&t=<token>
 * 核驗：
 *   1. retrieve_url 恆 exact 等於 canonical 相對形
 *   2. fill_url 全錨相對形（絕對網址／//host／缺 p＝拒——origin 一律取呼叫端 N3 實抓值，
 *      server 欄位不得改寫 origin＝外洩通道封閉；禁 new URL(fill_url, base) 天真解法）
 *   3. p 解碼（b64url→JSON 物件）→ kty/crv/x/y 與本機公鑰逐欄相等（server 以規範欄序重組，
 *      故比欄不比字串）；ext／key_ops parity（p= 有帶才比；key_ops 逐位）；x/y 須 43 字 b64url；kty/crv 須 EC/P-256
 * 通過：fillLink＝origin＋fill_url（公鑰在 query p=，零 fragment）；
 *       retrieveLink＝origin＋retrieve_url＋#k=<b64url 私鑰 JWK>（私鑰只在 fragment）。
 * 失敗 reason 不回顯 server 值與 token（stdout 紀律）。
 */
/**
 * v2 (h=) fill-link shape: /sreq path, s=<32 hex>, non-empty query h= (with or without p=).
 * This version fills and creates v1 (p=) links only; both receive faces (submit link, request
 * server fill_url) refuse the v2 shape with a stable sentence. An empty h= is not the v2 shape
 * (falls through to the unchanged v1 p= checks). `base` resolves a relative server fill_url.
 */
export function isV2FillLink(link: unknown, base?: string): boolean {
  if (typeof link !== 'string') return false;
  let u: URL;
  try {
    u = base === undefined ? new URL(link) : new URL(link, base);
  } catch {
    return false;
  }
  if (u.protocol !== 'http:' && u.protocol !== 'https:') return false;
  if (u.pathname !== '/sreq' && u.pathname !== '/sreq/') return false;
  const s = u.searchParams.get('s');
  if (!s || !SREQ_SLOT_ID_RE.test(s)) return false;
  const h = u.searchParams.get('h');
  return h !== null && h.length > 0;
}

/** Stable refusal sentences (test contract substring: `the v2 (h=) form`). */
export const V2_SUBMIT_REFUSAL =
  'submit rejected: this fill-in link is the v2 (h=) form; this CLI version fills only v1 (p=) links; fill the v2 link in the browser on the /sreq page';
export const V2_REQUEST_REFUSAL =
  'request stopped: the server returned a fill-in link in the v2 (h=) form; this version creates v1 (p=) requests only';

export function verifySreqSlotLinks(
  origin: string,
  slot: SreqSlotLike,
  aPubJwk: SreqPubJwkLike,
  aPrivJwk: unknown,
): SreqSlotLinkCheck {
  if (typeof slot.slot_id !== 'string' || !SREQ_SLOT_ID_RE.test(slot.slot_id)) {
    return { ok: false, reason: 'slot_id has an invalid form (32 hex characters required)' };
  }
  const retrievePath = `/sreq/?s=${slot.slot_id}&t=${slot.token}`;
  if (slot.retrieve_url !== retrievePath) {
    return { ok: false, reason: 'retrieve_url is not in canonical form (it must be a relative path with s=<slot_id> and t=<token>)' };
  }
  const fillPrefix = `/sreq/?s=${slot.slot_id}&p=`;
  const fillUrl = slot.fill_url;
  const p = typeof fillUrl === 'string' && fillUrl.startsWith(fillPrefix) ? fillUrl.slice(fillPrefix.length) : null;
  if (p === null || !SREQ_B64URL_RE.test(p)) {
    return {
      ok: false,
      reason: 'fill_url is not in canonical form (it must be a relative path with s=<slot_id> and p=<b64url public key JWK>; absolute URLs and //host are refused)',
    };
  }
  let parsed: unknown;
  try {
    const raw = Buffer.from(p, 'base64url');
    if (raw.toString('base64url') !== p) throw new Error('non-canonical b64url');
    parsed = JSON.parse(raw.toString('utf8'));
  } catch {
    parsed = undefined;
  }
  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
    return { ok: false, reason: 'fill_url p= failed to decode (it is not a b64url JSON object)' };
  }
  const got = parsed as Record<string, unknown>;
  const fieldsOk =
    Object.keys(got).every((k) => SREQ_PUB_JWK_KEYS.has(k)) &&
    got.kty === 'EC' &&
    got.crv === 'P-256' &&
    typeof got.x === 'string' &&
    SREQ_B64URL_43_RE.test(got.x) &&
    typeof got.y === 'string' &&
    SREQ_B64URL_43_RE.test(got.y) &&
    got.kty === aPubJwk.kty &&
    got.crv === aPubJwk.crv &&
    got.x === aPubJwk.x &&
    got.y === aPubJwk.y &&
    ('ext' in got ? got.ext === aPubJwk.ext : true) &&
    ('key_ops' in got ? sameKeyOps(got.key_ops, aPubJwk.key_ops) : true);
  if (!fieldsOk) {
    return { ok: false, reason: 'fill_url p= public key does not match the local key pair field by field (kty/crv/x/y/ext/key_ops)' };
  }
  return {
    ok: true,
    fillLink: `${origin}${fillUrl}`,
    retrieveLink: `${origin}${retrievePath}#k=${b64urlJson(aPrivJwk)}`,
  };
}

export interface RequestOpts {
  base: string;
  sums: string;
  ttl: TtlChoice;
  tier: 'free' | 'annual';
  /** annual 權杖參照（env:NAME｜file:PATH）——annual 必填 */
  annualTokenRef: string | null;
  out: string | null;
  json: boolean;
}

export interface RequestOutcome {
  exit: number;
  lines: string[]; // stdout 行（呼叫端逐行 print）
  jsonOut?: Record<string, unknown>;
}

export async function runRequest(o: RequestOpts): Promise<RequestOutcome> {
  const lines: string[] = [];
  // 1. annual 權杖參照（白名單；值永不上 stdout）
  let annualToken: string | null = null;
  if (o.tier === 'annual') {
    if (!o.annualTokenRef) {
      return fail(lines, 2, 'The annual tier requires --annual-token env:NAME or file:PATH');
    }
    const ref = parseRef(o.annualTokenRef);
    if (!ref) {
      return fail(lines, 4, `--annual-token needs a reference of the form env:NAME or file:PATH (the value never goes on the command line)`);
    }
    try {
      annualToken = resolveRefValue(ref);
    } catch (e) {
      if (e instanceof RefError) return fail(lines, 4, e.message);
      throw e;
    }
    // 驗形（N3 之前＝不合形零網路；值不回顯）
    if (!isAnnualTokenShape(annualToken)) {
      return fail(lines, 4, ANNUAL_TOKEN_SHAPE_REJECT);
    }
  }
  // 2. N3 門（交付前必跑；失敗＝不建 slot、不給連結）
  const n3: N3Result = await n3Gate(o.base, o.sums);
  if (!n3.match) {
    lines.push('Page check stopped: the live /sreq page does not match the public repo\'s SHA256SUMS (or could not be fetched). No link was handed out and no slot was opened.');
    lines.push(`  live:   ${n3.url}`);
    if (n3.liveSha) lines.push(`  live sha256:   ${n3.liveSha}`);
    if (n3.sumsSha) lines.push(`  sums sha256:   ${n3.sumsSha}`);
    lines.push(`  reason: ${n3.reason} (${n3.detail})`);
    lines.push('  Trust anchor: the public repo on GitHub. This stop means the page check is working as designed.');
    return { exit: 1, lines };
  }
  lines.push(`Page check ok: /sreq sha256 matches SHA256SUMS (${n3.liveSha!.slice(0, 12)}...)`);
  // 4. pre-POST 驗收（fail-early：explicit --out 越界／已存在拒＝零 slot 灼燒；
  //    預設路徑＝stateDir 700 自建——乾淨機首跑不再於 slot 已建後崩潰）
  let preOutPath: string | null = null;
  try {
    preOutPath = resolveOutPath(o.out, null);
  } catch (e) {
    if (e instanceof RefError) return fail(lines, 4, e.message);
    throw e;
  }
  // 5. A 金鑰對
  const pair = await generateEnvelopeKeyPair();
  const { privJwk, pubJwk } = pair;
  // 6. 開 slot
  const base0 = o.base.replace(/\/+$/, '');
  const body: Record<string, unknown> = { a_pub_jwk: pubJwk, ttl_ms: resolveTtlMs(o.ttl, o.tier) };
  if (annualToken !== null) body.annual_token = annualToken;
  let slot: any;
  try {
    const res = await fetch(`${base0}/api/sreq`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(body),
    });
    const text = await res.text();
    if (!res.ok) {
      let msg = text;
      try {
        const j = JSON.parse(text);
        if (j && typeof j.error === 'string') msg = j.error;
      } catch {
        /* 非 JSON 錯體＝原文 */
      }
      lines.push(`Slot creation failed: HTTP ${res.status} (${msg.slice(0, 300)})`);
      return { exit: 1, lines };
    }
    slot = JSON.parse(text);
  } catch (e) {
    lines.push(`Slot creation failed (network): ${e instanceof Error ? e.message : String(e)}`);
    return { exit: 1, lines };
  }
  // 形檢 fail-closed：canonical 回應必備欄（token 形＝真後端 43 字 b64url，與取件面同族）
  const need: Array<[string, (v: unknown) => boolean]> = [
    ['slot_id', (v) => typeof v === 'string' && /^[0-9a-f]{32}$/.test(v)],
    ['token', (v) => typeof v === 'string' && v.length === 43 && /^[A-Za-z0-9_-]+$/.test(v)],
    ['slot_nonce', (v) => typeof v === 'string' && /^[0-9a-f]{32}$/.test(v)],
    ['exp', (v) => typeof v === 'number'],
    ['fill_url', (v) => typeof v === 'string' && v.length > 0],
    ['retrieve_url', (v) => typeof v === 'string' && v.length > 0],
  ];
  for (const [k, f] of need) {
    if (!f(slot?.[k])) {
      lines.push(`The server response has an invalid shape (${k} is missing or invalid). Stopped without building a link.`);
      return { exit: 1, lines };
    }
  }
  // 7. 連結核驗＋組裝——origin＝N3 實抓 origin；server URL 欄只收相對 canonical 形（M2：
  //    fill_url 帶 query p= 公鑰段，解碼後逐欄比對本機公鑰）；不符即停、不組連結
  const origin = new URL(n3.url).origin; // N3 實抓 URL＝信任 origin
  // v2 (h=) fill_url from the server: stop with the stable sentence, hand out nothing
  if (isV2FillLink(slot.fill_url, origin)) {
    lines.push(V2_REQUEST_REFUSAL);
    return { exit: 1, lines };
  }
  const chk = verifySreqSlotLinks(origin, slot, pubJwk, privJwk);
  if (!chk.ok) {
    lines.push(`The server response URL fields are not in canonical form (${chk.reason}). Stopped without building a link.`);
    return { exit: 1, lines };
  }
  const fillLink = chk.fillLink;
  const retrieveLink = chk.retrieveLink;
  // 8. 取件連結落檔（白名單＋600）；stdout 只有「已寫入」
  const bundle: RetrieveBundle = {
    v: 1,
    slot_id: slot.slot_id,
    tier: o.tier,
    exp: slot.exp,
    opened_at: Date.now(),
    slot_nonce: slot.slot_nonce,
    retrieve_link: retrieveLink,
    note: 'The retrieve_link holds the decryption key (fragment #k=) and the retrieval token (&t=). It is for local retrieval only; never paste it into a chat.',
  };
  let outPath: string;
  try {
    const target = preOutPath ?? path.join(stateDir(), `${slot.slot_id}.retrieve.json`);
    outPath = writeRetrieveBundle(target, bundle);
  } catch (e) {
    if (e instanceof RefError) return fail(lines, 4, e.message);
    throw e;
  }
  lines.push(`slot ${slot.slot_id} (tier ${o.tier}, expires ${new Date(slot.exp).toISOString()})`);
  lines.push('Fill-in link (it carries only the slot id and a public key, so it is safe to send to the person who will fill it in):');
  lines.push(fillLink);
  lines.push(`Retrieve link written to ${outPath} (chmod 600; it carries the private key and the retrieve token, so never paste it into the chat)`);
  lines.push('Reminder: whoever has the fill-in link can fill it in first, so send it only to the person who should fill it in.');
  const outcome: RequestOutcome = {
    exit: 0,
    lines,
    jsonOut: {
      ok: true,
      n3: { page: n3.page, url: n3.url, sha256: n3.liveSha },
      slot_id: slot.slot_id,
      tier: o.tier,
      ttl_ms: body.ttl_ms,
      exp: slot.exp,
      fill_url: fillLink,
      retrieve_written_to: outPath,
      slot_nonce: slot.slot_nonce,
    },
  };
  return outcome;
}

function fail(lines: string[], exit: number, msg: string): RequestOutcome {
  lines.push(msg);
  return { exit, lines };
}
