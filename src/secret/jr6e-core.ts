/**
 * jr6e-core.ts — X-Wing 單向索取封裝共享邏輯（jr6e. 抗量子 request-secret v2 原語族）。
 *
 * 本檔＝内部實作（非 exports 子路徑——`util.ts` 同款先例）；兩個入口再分裁：
 *   - `jr6e.ts`（正式入口）：隨機 keygen／封裝／解封——**零注入面**（derandom 名不見此入口）；
 *   - `jr6e/testing.ts`（derandom 入口）：seed 固定 keygen＋eseed 封裝，閘／向量專用。
 *
 * 位元組規格（凍結契約；X-Wing draft-connolly-cfrg-xwing-kem-11 §5 為原語真源）：
 *   keygen  : (dk_R, ek_R) = XWing.keygen(seed_R[32])            ; ek_R = 1216B, dk_R = seed_R 32B
 *   encaps  : (ss, ct)     = XWing.encapsulate(ek_R, eseed[64])  ; ct = 1120B, ss = 32B
 *   combiner: SHA3-256(ss_M ‖ ss_X ‖ ct_X ‖ pk_X ‖ XWingLabel='\\.//^\\') ——照上游 ml_kem768_x25519
 *             原樣（vendored @noble/post-quantum 為組合器單一來源；本卡零自寫組合器）。
 *   th      : SHA-256('jr6e:th'[7] ‖ slot_id_raw[16] ‖ ek_R[1216] ‖ ct_xwing[1120])
 *   ekh     : SHA-256('jr6e:ek'[7] ‖ ek_R[1216])                  （填寫連結 h= ＝ b64url(ekh)，43 字）
 *   k       : HKDF-SHA256(ikm＝ss[32], salt＝th[32], info＝'jr6e:<slot_id>'[37], L=32) → AES-256-GCM
 *   fp      : SHA-256('jr6e:fp'[7] ‖ slot_id_raw[16] ‖ ct_xwing[1120])[0..80bit] → Crockford base32
 *             16 字 XXXX-XXXX-XXXX-XXXX（80-bit 顯示面）
 *   wire    : 'jr6e.' + b64url( ct_xwing[1120] ‖ iv[12] ‖ AES-256-GCM(明文)[n+16] )   （無 padding；n ≥ 1）
 *
 * 每個雜湊/KDF 輸入皆定長欄位依序串接（零自訂長度編碼）；slot_id 雜湊輸入一律 16B raw
 * （線上表示層為 32 lowercase hex；hex ＝文字表示，不進雜湊輸入——兩代對拍同構）。
 *
 * 解封裝語意（ML-KEM implicit rejection）：竄改密文不解拋、解回不同 ss → AEAD 認證層
 * 統一呈現為 null（open 契約）；錯 dk 同形。展開私鑰紀律：X-Wing 展開物（SHAKE256 96B）
 * 不得傳輸或存儲——API 只進出 root seed（dk_R ＝ 32B）。
 *
 * S1（公鑰形檢）：封裝前置＝vendored 底層 ML-KEM pk modulus 檢查——畸形 ek（含係數 ≥ q）
 * 由 encapsulate 丟錯（fail-loud）；解封裝不做 pk 形檢（implicit rejection 面無 key check 義務）。
 *
 * 失敗契約：open 面（前綴/b64 正形/長度/封裝/GCM 認證/UTF-8）任何一環回 null 不拋；
 * seal／hash 原語壞輸入 fail-loud（TypeError）。
 */

import { b64urlDecode, b64urlEncode, concatBytes3 } from './util.ts';
import { ml_kem768_x25519 } from './vendor/node_modules/@noble/post-quantum/hybrid.js';

/** wire 前綴（ASCII 契約字面；升級＝換新前綴，舊前綴照常可解） */
export const JR6E_PREFIX = 'jr6e.';
/** AAD／HKDF info 域前綴（部署＝slot 綁結 'jr6e:<slot_id>'） */
export const JR6E_AAD_DOMAIN = 'jr6e:';
/** 公鑰承諾域（ekh 輸入域字面） */
export const JR6E_EK_DOMAIN = 'jr6e:ek';
/** 對話摘要域（th 輸入域字面） */
export const JR6E_TH_DOMAIN = 'jr6e:th';
/** 指紋域（fp 輸入域字面） */
export const JR6E_FP_DOMAIN = 'jr6e:fp';
/** X-Wing 封裝公鑰（pk = ML-KEM-768[1184] ‖ X25519[32]；draft-11 §5.1） */
export const JR6E_EK_BYTES = 1216;
/** X-Wing 封裝密文（ct = ML-KEM[1088] ‖ X25519[32]；draft-11 §5.1） */
export const JR6E_CT_XWING_BYTES = 1120;
/** seed_R（root seed ＝ dk_R；展開面 96B 不外流） */
export const JR6E_SEED_BYTES = 32;
/** eseed（encaps 二段：ML-KEM m[32] ‖ X25519 一次性私鑰[32]；draft-11 §5.4.1） */
export const JR6E_ESEED_BYTES = 64;
/** slot_id 雜湊輸入面（16B raw；線上 32hex 表示層） */
export const JR6E_SLOT_BYTES = 16;
export const JR6E_IV_BYTES = 12;
export const JR6E_GCM_TAG_BYTES = 16;
/** blob 下限＝至少 1 byte 真明文（1148B 頭＋tag 域下限） */
/** payload 固定開銷＝ct_xwing(1120)+iv(12)+GCM tag(16)；plaintext 帽由此導出（design §1.7 帳面常數鏈）。 */
export const JR6E_PAYLOAD_OVERHEAD_BYTES = JR6E_CT_XWING_BYTES + JR6E_IV_BYTES + JR6E_GCM_TAG_BYTES;

export const JR6E_BLOB_MIN_BYTES = JR6E_PAYLOAD_OVERHEAD_BYTES + 1;
/** blob 上限（free tier：24000 UTF-8 bytes 上界） */
export const JR6E_BLOB_MAX_FREE_BYTES = JR6E_PAYLOAD_OVERHEAD_BYTES + 24000;
/** plaintext 帽（free tier 實封上限＝24000 chars；sealCore 帽由此導出） */
export const JR6E_PLAINTEXT_MAX_FREE_CHARS = JR6E_BLOB_MAX_FREE_BYTES - JR6E_PAYLOAD_OVERHEAD_BYTES;
/** blob 上限（annual tier：96000 UTF-8 bytes 上界＝全家族帽；tier 收口在路由層） */
export const JR6E_BLOB_MAX_BYTES = JR6E_CT_XWING_BYTES + JR6E_IV_BYTES + 96000 + JR6E_GCM_TAG_BYTES;
/** wire 字元帽（5 前綴＋ceil(blob×4/3)；b64url 無 padding）。ceil 以模數式純算術承載（top-level
 * 零呼叫初始化＝[14] sideEffects 白名單契約；等值 ceil(x/3)＝(x+2-x%3)/3 對非負整數 x）。 */
export const JR6E_CIPHER_MIN_CHARS = JR6E_PREFIX.length + (JR6E_BLOB_MIN_BYTES * 4 + 2 - (JR6E_BLOB_MIN_BYTES * 4 + 2) % 3) / 3;
export const JR6E_CIPHER_MAX_FREE_CHARS = JR6E_PREFIX.length + (JR6E_BLOB_MAX_FREE_BYTES * 4 + 2 - (JR6E_BLOB_MAX_FREE_BYTES * 4 + 2) % 3) / 3;
export const JR6E_CIPHER_MAX_CHARS = JR6E_PREFIX.length + (JR6E_BLOB_MAX_BYTES * 4 + 2 - (JR6E_BLOB_MAX_BYTES * 4 + 2) % 3) / 3;

/** Crockford base32 字母表（fp 顯示形；80bit → 16 字 'XXXX-XXXX-XXXX-XXXX'） */
const CROCKFORD = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';

// encoder/decoder 逐呼叫建置（頂層零執行點——house 慣例同 util.ts/jr5e.ts 形）。
function enc(): TextEncoder { return new TextEncoder(); }
function dec(): TextDecoder { return new TextDecoder('utf-8', { fatal: true }); }

/** 可變參數位元組串接（util concatBytes3 三段母型的 N 段推广；零展開副作用）。 */
export function concatN(...parts: Uint8Array[]): Uint8Array {
  const n = parts.reduce((s, x) => s + x.length, 0);
  const out = new Uint8Array(n);
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
}

function bytesOf(v: unknown): Uint8Array | null {
  return v instanceof Uint8Array ? v : null;
}

/** Crockford base32 顯示形（80bit＝10B → 16 字大寫 4-4-4-4 橫槓分組）。 */
export function crockford16(digest10: Uint8Array): string {
  if (!(digest10 instanceof Uint8Array) || digest10.length !== 10) throw new TypeError('jr6e: crockford16 wants 10 bytes (80-bit)');
  let out = '', acc = 0, bits = 0;
  for (let i = 0; i < 10; i++) {
    acc = (acc << 8) | digest10[i]; bits += 8;
    while (bits >= 5) { out += CROCKFORD[(acc >>> (bits - 5)) & 31]; bits -= 5; }
  }
  return out.slice(0, 4) + '-' + out.slice(4, 8) + '-' + out.slice(8, 12) + '-' + out.slice(12, 16);
}

/**
 * 公鑰承諾 ekh：SHA-256('jr6e:ek' ‖ ek_R[1216])。
 * 填寫連結 h= ＝ b64url(ekh)（43 字）——頁面取 ek 後自算比對；伺服器替換公鑰必被承諾揭穿。
 */
export async function ekHashOf(ek: Uint8Array): Promise<Uint8Array> {
  if (bytesOf(ek) === null || ek.length !== JR6E_EK_BYTES) throw new TypeError('jr6e: ek must be ' + JR6E_EK_BYTES + ' bytes');
  return new Uint8Array(await crypto.subtle.digest('SHA-256', concatN(enc().encode(JR6E_EK_DOMAIN), ek) as BufferSource));
}

/**
 * 對話摘要 th：SHA-256('jr6e:th' ‖ slot_id_raw[16] ‖ ek_R[1216] ‖ ct_xwing[1120])。
 * AEAD salt；ek/ct 綁入＝協定選擇（承諾與密文同域收口）。
 */
export async function dialogHashOf(slotId: Uint8Array, ek: Uint8Array, ctXwing: Uint8Array): Promise<Uint8Array> {
  if (bytesOf(slotId) === null || slotId.length !== JR6E_SLOT_BYTES) throw new TypeError('jr6e: slotId must be ' + JR6E_SLOT_BYTES + ' bytes raw');
  if (bytesOf(ek) === null || ek.length !== JR6E_EK_BYTES) throw new TypeError('jr6e: ek must be ' + JR6E_EK_BYTES + ' bytes');
  if (bytesOf(ctXwing) === null || ctXwing.length !== JR6E_CT_XWING_BYTES) throw new TypeError('jr6e: ctXwing must be ' + JR6E_CT_XWING_BYTES + ' bytes');
  return new Uint8Array(await crypto.subtle.digest('SHA-256',
    concatN(enc().encode(JR6E_TH_DOMAIN), slotId, ek, ctXwing) as BufferSource));
}

/** HKDF-SHA256 位元組面（KAT 重算原語）：ikm＝ss[32]、salt＝th[32]、info＝aad 字串、L＝32。 */
export async function aeadKeyOf(ss: Uint8Array, th: Uint8Array, aad: string): Promise<Uint8Array> {
  if (bytesOf(ss) === null || ss.length !== 32) throw new TypeError('jr6e: ss must be 32 bytes');
  if (bytesOf(th) === null || th.length !== 32) throw new TypeError('jr6e: th must be 32 bytes');
  if (typeof aad !== 'string' || aad.length === 0) throw new TypeError('jr6e: aad must be a non-empty string');
  const hk = await crypto.subtle.importKey('raw', ss as BufferSource, { name: 'HKDF' }, false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits(
    { name: 'HKDF', hash: 'SHA-256', salt: th as BufferSource, info: enc().encode(aad) as BufferSource },
    hk, 256);
  return new Uint8Array(bits);
}

/** AES-GCM CryptoKey 派生（HKDF-SHA256(ikm＝ss, salt＝th, info＝aad) → AES-GCM 256；usage 注入）。 */
async function deriveGcmKey(ss: Uint8Array, th: Uint8Array, aad: string, usage: KeyUsage): Promise<CryptoKey> {
  const hk = await crypto.subtle.importKey('raw', ss as BufferSource, { name: 'HKDF' }, false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt: th as BufferSource, info: enc().encode(aad) as BufferSource },
    hk, { name: 'AES-GCM', length: 256 }, false, [usage]);
}

/** 隨機 eseed（64B；ML-KEM m[32] ‖ X25519 一次性私鑰[32]）——正式入口唯一隨機面。 */
function freshEseed(): Uint8Array {
  return crypto.getRandomValues(new Uint8Array(JR6E_ESEED_BYTES));
}

/** 指紋 fp：SHA-256('jr6e:fp' ‖ slot_id_raw[16] ‖ ct_xwing[1120])[0..10B] → Crockford 16 字。 */
export async function fingerprintOf(slotId: Uint8Array, ctXwing: Uint8Array): Promise<string> {
  if (bytesOf(slotId) === null || slotId.length !== JR6E_SLOT_BYTES) throw new TypeError('jr6e: slotId must be ' + JR6E_SLOT_BYTES + ' bytes raw');
  if (bytesOf(ctXwing) === null || ctXwing.length !== JR6E_CT_XWING_BYTES) throw new TypeError('jr6e: ctXwing must be ' + JR6E_CT_XWING_BYTES + ' bytes');
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256',
    concatN(enc().encode(JR6E_FP_DOMAIN), slotId, ctXwing) as BufferSource));
  return crockford16(digest.subarray(0, 10));
}

/**
 * X-Wing keygen（seed 全量輸入形）：seed_R[32] → { pk[1216], seed[32] }。
 * 底層＝vendored ml_kem768_x25519.keygen（SHAKE256(seed, 96) 展開面不回傳——紀律面）。
 */
export function requestKeyPairOf(seed: Uint8Array): { pk: Uint8Array; seed: Uint8Array } {
  if (bytesOf(seed) === null || seed.length !== JR6E_SEED_BYTES) throw new TypeError('jr6e: seed must be ' + JR6E_SEED_BYTES + ' bytes');
  const gen = ml_kem768_x25519.keygen(seed);
  if (gen.publicKey.length !== JR6E_EK_BYTES || gen.secretKey.length !== JR6E_SEED_BYTES) {
    throw new TypeError('jr6e: keygen shape mismatch');
  }
  return { pk: gen.publicKey, seed: gen.secretKey };
}

/** 封裝核心（B 端寫面共用）：eseed 注入由 derandom 入口提供；正式入口以內部 64B 隨機走同一形。 */
export async function sealCore(plaintext: string, ek: Uint8Array, slotId: Uint8Array, aad: string, iv: Uint8Array, eseed: Uint8Array | null): Promise<string> {
  if (typeof plaintext !== 'string' || plaintext.length === 0 || plaintext.length > JR6E_PLAINTEXT_MAX_FREE_CHARS) {
    throw new TypeError('jr6e: plaintext must be non-empty and at most ' + JR6E_PLAINTEXT_MAX_FREE_CHARS + ' chars');
  }
  if (bytesOf(ek) === null || ek.length !== JR6E_EK_BYTES) throw new TypeError('jr6e: ek must be ' + JR6E_EK_BYTES + ' bytes');
  if (bytesOf(slotId) === null || slotId.length !== JR6E_SLOT_BYTES) throw new TypeError('jr6e: slotId must be ' + JR6E_SLOT_BYTES + ' bytes raw');
  if (typeof aad !== 'string' || aad.length === 0) throw new TypeError('jr6e: aad must be a non-empty string');
  if (bytesOf(iv) === null || iv.length !== JR6E_IV_BYTES) throw new TypeError('jr6e: iv must be ' + JR6E_IV_BYTES + ' bytes');
  if (eseed !== null && (bytesOf(eseed) === null || eseed.length !== JR6E_ESEED_BYTES)) {
    throw new TypeError('jr6e: eseed must be ' + JR6E_ESEED_BYTES + ' bytes');
  }
  // S1（公鑰形檢）：底層 ML-KEM pk modulus 檢查——畸形 ek（係數 ≥ q）由此拋錯（fail-loud 上拋）。
  const kem = await ml_kem768_x25519.encapsulate(ek, eseed === null ? freshEseed() : eseed);
  if (kem.cipherText.length !== JR6E_CT_XWING_BYTES || kem.sharedSecret.length !== 32) {
    throw new TypeError('jr6e: encapsulate shape mismatch');
  }
  const th = await dialogHashOf(slotId, ek, kem.cipherText);
  const gcmKey = await deriveGcmKey(kem.sharedSecret, th, aad, 'encrypt');
  const ctTag = new Uint8Array(await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv: iv as BufferSource, additionalData: enc().encode(aad) as BufferSource },
    gcmKey, enc().encode(plaintext) as BufferSource));
  return JR6E_PREFIX + b64urlEncode(concatBytes3(kem.cipherText, iv, ctTag));
}

/**
 * 解封核心（A 端讀面共用，null 母型）：驗序＝前綴 → b64url 正形（無 padding）→ 長度窗
 * [BLOB_MIN, BLOB_MAX] → decapsulate（implicit rejection 不拋）→ th 重算（slot/ek 綁結）
 * → HKDF(salt＝th, info＝AAD) → GCM 認證 → UTF-8 fatal 解碼。
 */
export async function openCore(blob: unknown, seed: unknown, slotId: unknown, ek: unknown, aad: unknown): Promise<string | null> {
  if (typeof blob !== 'string' || !blob.startsWith(JR6E_PREFIX)) return null;
  const seedOk = bytesOf(seed);
  if (seedOk === null || seedOk.length !== JR6E_SEED_BYTES) return null;
  const slotOk = bytesOf(slotId);
  if (slotOk === null || slotOk.length !== JR6E_SLOT_BYTES) return null;
  const ekOk = bytesOf(ek);
  if (ekOk === null || ekOk.length !== JR6E_EK_BYTES) return null;
  if (typeof aad !== 'string' || aad.length === 0) return null;
  let raw: Uint8Array;
  try { raw = b64urlDecode(blob.slice(JR6E_PREFIX.length)); } catch { return null; }
  if (raw.length < JR6E_BLOB_MIN_BYTES || raw.length > JR6E_BLOB_MAX_BYTES) return null;
  const ctXwing = raw.subarray(0, JR6E_CT_XWING_BYTES);
  const iv = raw.subarray(JR6E_CT_XWING_BYTES, JR6E_CT_XWING_BYTES + JR6E_IV_BYTES);
  const ctTag = raw.subarray(JR6E_CT_XWING_BYTES + JR6E_IV_BYTES);
  let ss: Uint8Array;
  try { ss = ml_kem768_x25519.decapsulate(ctXwing, seedOk); } catch { return null; }
  if (ss.length !== 32) return null;
  try {
    const th = await dialogHashOf(slotOk, ekOk, ctXwing);
    const gcmKey = await deriveGcmKey(ss, th, aad, 'decrypt');
    // WebCrypto 語意：subtle.decrypt 吃完整 ciphertext‖tag（不得剝尾 16B）。
    const plain = new Uint8Array(await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: iv as BufferSource, additionalData: enc().encode(aad) as BufferSource },
      gcmKey, ctTag as BufferSource));
    if (plain.length === 0) return null;
    return dec().decode(plain);
  } catch { return null; }
}
