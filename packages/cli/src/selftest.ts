/**
 * selftest.ts — `tacet-secret --self-test`（可選自檢；card 目標 6）。
 *
 * 向量來源＝journal-core 隨 package 出貨的 docs/vectors/kat.json（workspaces symlink
 * 時＝repo 內同一份）。全走真模組（import journal-core）——本檔零加密鏡像：
 *   - jr5e：KAT 封包逐位元組相等＋KAT 解包＋負向量 n1-n4 全拒＋新生成金鑰對 sanity＋
 *           隨機 eph/iv 回圈＋AAD 敏感性
 *   - jr5s：KAT 加密逐字元相等＋KAT 解密＋負向量 n1-n7 全拒＋secretIdOfKey
 *   - jr6e（讀面；v2 request-secret）：每個 jr6e_kat* 案例組（seed_r+ek+slot_id+aad+
 *           plaintext+blob 齊備者）derandom keygen/封裝逐位元組＝KAT、open＝明文、
 *           ekh/th/aead_key/fp 對 KAT、線形帳（前綴/長度界/拆位）、負向量全 null；
 *           族牙（jr5e./jr6e. 互丟＝null、空明文 fail-loud）＋正式入口隨機回圈
 * 任一斷言失敗＝SELF-TEST-FAIL（exit 1）——agent 可先跑自檢再跑主命令。
 *
 * 向量結構（kat.json 現形）：jr5e_kat／jr5s_kat／jr6e_kat／jr6e_kat_v2 各自含 negatives
 * （name→blob）；jr6e 中間值 ss 為 KAT 輸入（解封裝不在公開 API——aeadKeyOf 以 KAT ss 驗）。
 * opts.katPath＝閘的毒化齒專用（指向 scratch 副本）；CLI 入口不傳。
 */

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  JR5E_AAD_DOMAIN,
  JR5E_IV_BYTES,
  JR5E_PREFIX,
  generateEnvelopeKeyPair,
  jwkPubRaw,
  openEnvelope,
  sealEnvelope,
  type JwkEC,
} from '@tacet-ink/journal-core/secret/jr5e';
import {
  JR5S_IV_BYTES,
  jr5sDecrypt,
  jr5sEncrypt,
  secretIdOfKey,
} from '@tacet-ink/journal-core/secret/jr5s';
import {
  JR6E_AAD_DOMAIN,
  JR6E_BLOB_MAX_BYTES,
  JR6E_BLOB_MIN_BYTES,
  JR6E_CIPHER_MAX_CHARS,
  JR6E_CIPHER_MIN_CHARS,
  JR6E_CT_XWING_BYTES,
  JR6E_EK_BYTES,
  JR6E_IV_BYTES,
  JR6E_PREFIX,
  JR6E_SEED_BYTES,
  JR6E_SLOT_BYTES,
  aeadKeyOf,
  dialogHashOf,
  ekHashOf,
  fingerprintOf,
  generateRequestKeyPair,
  openRequestBlob,
  sealRequestBlob,
} from '@tacet-ink/journal-core/secret/jr6e';
import { generateRequestKeyPairDerandom, sealRequestBlobDerandom } from '@tacet-ink/journal-core/secret/jr6e/testing';

export interface SelfTestOutcome {
  ok: boolean;
  assertions: number;
  failures: string[];
}

export interface SelfTestOptions {
  /** kat.json path override (gate poison probes only); default = the resolved journal-core package. */
  katPath?: string;
}

type Check = (cond: boolean, label: string) => void;

function hexToBytes(hex: string): Uint8Array {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

function bytesHex(b: Uint8Array | null | undefined): string {
  return b instanceof Uint8Array ? Buffer.from(b).toString('hex') : '';
}

/** 例外收成 null（KAT 毒化時派生函式 fail-loud——單斷言失敗，不中斷整個自檢）。 */
async function orNull<T>(f: () => T | Promise<T>): Promise<T | null> {
  try {
    return await f();
  } catch {
    return null;
  }
}

/** 定位 journal-core package 根（workspaces symlink／npm 安裝形皆成立）。 */
export function corePackageRoot(): string {
  const url = import.meta.resolve('@tacet-ink/journal-core/secret/jr5e');
  const p = fileURLToPath(url);
  // …/<root>/dist/secret/jr5e.js → <root>（dirname＝<root>/dist/secret，上兩層）
  return path.resolve(path.dirname(p), '..', '..');
}

function loadKat(opts: SelfTestOptions): Record<string, unknown> {
  const p = opts.katPath ?? path.join(corePackageRoot(), 'docs', 'vectors', 'kat.json');
  return JSON.parse(fs.readFileSync(p, 'utf8')) as Record<string, unknown>;
}

interface Jr6eCase {
  slot_id: string;
  aad: string;
  seed_r: string;
  eseed?: string;
  ek: string;
  ekh?: string;
  th?: string;
  ss?: string;
  ct_xwing?: string;
  aead_key?: string;
  fp?: string;
  iv_hex?: string;
  plaintext: string;
  blob: string;
  blob_bytes?: number;
  wire_chars?: number;
  negatives?: Record<string, string>;
}

function isJr6eCase(v: unknown): v is Jr6eCase {
  if (typeof v !== 'object' || v === null) return false;
  const o = v as Record<string, unknown>;
  return ['seed_r', 'ek', 'slot_id', 'aad', 'plaintext', 'blob'].every((k) => typeof o[k] === 'string');
}

/** jr6e 案例組鍵（generic：/^jr6e_kat/ 且案例欄齊備；外錨組 jr6e_xwing_anchors 不入）。 */
export function jr6eCaseKeys(kat: Record<string, unknown>): string[] {
  return Object.keys(kat).filter((k) => /^jr6e_kat/.test(k) && isJr6eCase(kat[k]));
}

async function jr6eGroup(kat: Record<string, unknown>, check: Check): Promise<void> {
  const keys = jr6eCaseKeys(kat);
  check(
    keys.includes('jr6e_kat') && keys.includes('jr6e_kat_v2'),
    `jr6e KAT case groups present (jr6e_kat + jr6e_kat_v2; got ${keys.join(',') || 'none'})`,
  );
  // wrong-dk negatives (n3_wrong_dk_seed = the genuine blob) open with the NEXT case's seed_r
  // (V1 <-> V2, same pairing as the core gate); a lone case falls back to a bit-flipped own seed.
  const seeds = keys.map((k) => hexToBytes((kat[k] as Jr6eCase).seed_r));
  for (const [idx, key] of keys.entries()) {
    const c = kat[key] as Jr6eCase;
    const otherSeed = keys.length > 1 ? seeds[(idx + 1) % keys.length]! : seeds[idx]!.map((x, j) => (j === 0 ? x ^ 1 : x));
    const slot = hexToBytes(c.slot_id);
    const ek = hexToBytes(c.ek);
    const seed = hexToBytes(c.seed_r);
    const iv = hexToBytes(c.iv_hex ?? '');
    const eseed = hexToBytes(c.eseed ?? '');

    // ---- keygen（derandom）＋ekh ----
    const kp = await orNull(() => generateRequestKeyPairDerandom(seed));
    check(kp !== null && kp.pk.length === JR6E_EK_BYTES && bytesHex(kp.pk) === c.ek, `${key} derandom keygen(seed_r) public key equals the KAT ek (${JR6E_EK_BYTES}B)`);
    check(seed.length === JR6E_SEED_BYTES && kp !== null && bytesHex(kp.seed) === c.seed_r, `${key} keygen returns the ${JR6E_SEED_BYTES}B seed_r unchanged`);
    check(bytesHex(await orNull(() => ekHashOf(ek))) === c.ekh, `${key} ekHashOf(ek) equals the KAT ekh`);

    // ---- 封裝（derandom）逐位元組 ----
    const sealed = await orNull(() => sealRequestBlobDerandom(c.plaintext, ek, slot, c.aad, iv, eseed));
    check(sealed === c.blob, `${key} derandom seal matches the KAT blob byte for byte (got ${String(sealed).slice(0, 24)}..., want ${c.blob.slice(0, 24)}...)`);

    // ---- 線形帳：前綴＋AAD 形＋長度界＋拆位 ----
    const prefixed = c.blob.startsWith(JR6E_PREFIX);
    const payload = prefixed ? new Uint8Array(Buffer.from(c.blob.slice(JR6E_PREFIX.length), 'base64url')) : new Uint8Array(0);
    check(prefixed && slot.length === JR6E_SLOT_BYTES && c.aad === JR6E_AAD_DOMAIN + c.slot_id, `${key} blob prefix ${JR6E_PREFIX} and AAD = ${JR6E_AAD_DOMAIN}<slot_id> (${JR6E_SLOT_BYTES}B slot)`);
    check(
      payload.length === c.blob_bytes && payload.length >= JR6E_BLOB_MIN_BYTES && payload.length <= JR6E_BLOB_MAX_BYTES,
      `${key} payload ${payload.length}B equals KAT blob_bytes, inside [${JR6E_BLOB_MIN_BYTES}, ${JR6E_BLOB_MAX_BYTES}]`,
    );
    check(
      c.blob.length === c.wire_chars && c.blob.length >= JR6E_CIPHER_MIN_CHARS && c.blob.length <= JR6E_CIPHER_MAX_CHARS,
      `${key} wire ${c.blob.length} chars equals KAT wire_chars, inside [${JR6E_CIPHER_MIN_CHARS}, ${JR6E_CIPHER_MAX_CHARS}]`,
    );
    const ct = payload.slice(0, JR6E_CT_XWING_BYTES);
    check(
      bytesHex(ct) === c.ct_xwing && bytesHex(payload.slice(JR6E_CT_XWING_BYTES, JR6E_CT_XWING_BYTES + JR6E_IV_BYTES)) === c.iv_hex,
      `${key} payload split: ct_xwing (${JR6E_CT_XWING_BYTES}B) and iv (${JR6E_IV_BYTES}B) equal the KAT fields`,
    );

    // ---- 派生面（公開 API 實產值對 KAT）----
    check(bytesHex(await orNull(() => dialogHashOf(slot, ek, ct))) === c.th, `${key} dialogHashOf(slot, ek, ct_xwing) equals the KAT th`);
    check(
      bytesHex(await orNull(() => aeadKeyOf(hexToBytes(c.ss ?? ''), hexToBytes(c.th ?? ''), c.aad))) === c.aead_key,
      `${key} aeadKeyOf(KAT ss, KAT th, aad) equals the KAT aead_key (ss is a KAT input; decapsulation is not public API)`,
    );
    check((await orNull(() => fingerprintOf(slot, ct))) === c.fp, `${key} fingerprintOf(slot, ct_xwing) equals the KAT fp`);

    // ---- open＋負向量（null 契約）----
    check((await openRequestBlob(c.blob, seed, slot, ek, c.aad)) === c.plaintext, `${key} open restores the plaintext`);
    const negs = Object.entries(c.negatives ?? {});
    check(negs.length > 0, `${key} negative vectors present (got ${negs.length})`);
    for (const [name, blob] of negs) {
      const wrongDk = /wrong_dk/.test(name);
      check(
        (await openRequestBlob(blob, wrongDk ? otherSeed : seed, slot, ek, c.aad)) === null,
        `${key} negative vector ${name} rejected (null${wrongDk ? '; opened with another case seed_r' : ''})`,
      );
    }
  }

  // ---- 族牙＋正式入口隨機回圈（以 jr6e_kat 為錨）----
  const a = isJr6eCase(kat.jr6e_kat) ? kat.jr6e_kat : null;
  const e5 = kat.jr5e_kat as { blob?: string; a_priv_jwk?: JwkEC; aad?: string } | undefined;
  const aSlot = hexToBytes(a?.slot_id ?? '');
  const aEk = hexToBytes(a?.ek ?? '');
  const aSeed = hexToBytes(a?.seed_r ?? '');
  const aIv = hexToBytes(a?.iv_hex ?? '');
  const aEseed = hexToBytes(a?.eseed ?? '');
  const aAad = a?.aad ?? '';
  check(
    typeof e5?.blob === 'string' && e5.blob.startsWith(JR5E_PREFIX) && (await openRequestBlob(e5.blob, aSeed, aSlot, aEk, aAad)) === null,
    'jr6e open of a jr5e. blob = null (prefix family mix-up fails closed)',
  );
  check(
    a !== null && e5?.a_priv_jwk !== undefined && (await orNull(() => openEnvelope(a.blob, e5.a_priv_jwk as JwkEC, e5.aad ?? ''))) === null,
    'jr5e open of a jr6e. blob = null (prefix family mix-up fails closed)',
  );
  let emptyErr: unknown = null;
  try {
    await sealRequestBlobDerandom('', aEk, aSlot, aAad, aIv, aEseed);
  } catch (err) {
    emptyErr = err;
  }
  check(emptyErr instanceof TypeError, 'jr6e seal of an empty plaintext fails loud (TypeError; no blob)');

  const pair = generateRequestKeyPair();
  const re = await orNull(() => generateRequestKeyPairDerandom(pair.seed));
  check(
    pair.pk.length === JR6E_EK_BYTES && pair.seed.length === JR6E_SEED_BYTES && re !== null && bytesHex(re.pk) === bytesHex(pair.pk),
    `jr6e CSPRNG key pair sanity (pk ${JR6E_EK_BYTES}B, seed ${JR6E_SEED_BYTES}B; seed re-derives the same pk)`,
  );
  const rSlot = crypto.getRandomValues(new Uint8Array(JR6E_SLOT_BYTES));
  const rAad = JR6E_AAD_DOMAIN + bytesHex(rSlot);
  const random = `random-loop-${Date.now()}-${Math.random().toString(36).slice(2)}`;
  const s1 = await orNull(() => sealRequestBlob(random, pair.pk, rSlot, rAad, aIv));
  const s2 = await orNull(() => sealRequestBlob(random, pair.pk, rSlot, rAad, aIv));
  check(s1 !== null && (await openRequestBlob(s1, pair.seed, rSlot, pair.pk, rAad)) === random, 'jr6e public seal (internal random eseed, fixed iv) round trip');
  check(s1 !== null && s2 !== null && s1 !== s2, 'jr6e public seal is not reproducible (eseed stays internal; only the testing entry is derandomized)');
  check(s1 !== null && (await openRequestBlob(s1, pair.seed, rSlot, pair.pk, rAad + 'x')) === null, 'jr6e different AAD = rejected (null)');
  check(s1 !== null && (await openRequestBlob(s1, aSeed, rSlot, pair.pk, rAad)) === null, 'jr6e wrong decapsulation seed = rejected (null)');
}

/** jr6e 讀面群（只跑 jr6e；MCP 驗證閘與 CLI 閘重用同一斷言體）。 */
export async function runJr6eSelfTest(opts: SelfTestOptions = {}): Promise<SelfTestOutcome> {
  const failures: string[] = [];
  let assertions = 0;
  const check: Check = (cond, label) => {
    assertions++;
    if (!cond) failures.push(label);
  };
  await jr6eGroup(loadKat(opts), check);
  return { ok: failures.length === 0, assertions, failures };
}

export async function runSelfTest(opts: SelfTestOptions = {}): Promise<SelfTestOutcome> {
  const failures: string[] = [];
  let assertions = 0;
  const check: Check = (cond, label) => {
    assertions++;
    if (!cond) failures.push(label);
  };

  const kat = loadKat(opts) as Record<string, unknown> & {
    jr5e_kat: {
      a_pub_jwk: JwkEC;
      a_priv_jwk: JwkEC;
      eph_priv_jwk: JwkEC;
      iv_hex: string;
      aad: string;
      plaintext: string;
      blob: string;
      negatives: Record<string, string>;
    };
    jr5s_kat: {
      key_b64url: string;
      id: string;
      iv_hex: string;
      plaintext: string;
      wire: string;
      negatives: Record<string, string>;
    };
  };

  // ---- jr5e 正向（KAT 逐位元組）----
  const { jr5e_kat: k } = kat;
  const ivBytes = hexToBytes(k.iv_hex);
  check(ivBytes.length === JR5E_IV_BYTES, `jr5e KAT iv = ${JR5E_IV_BYTES}B`);
  const sealed = await sealEnvelope(k.plaintext, k.a_pub_jwk, k.eph_priv_jwk, ivBytes, k.aad);
  check(sealed === k.blob, `jr5e KAT sealed blob matches byte for byte (got ${sealed.slice(0, 24)}..., want ${k.blob.slice(0, 24)}...)`);
  check(sealed.startsWith(JR5E_PREFIX), 'jr5e KAT blob prefix jr5e.');
  const opened = await openEnvelope(k.blob, k.a_priv_jwk, k.aad);
  check(opened === k.plaintext, 'jr5e KAT open restores the plaintext');

  // ---- jr5e 負向量（n1-n4 必全拒）----
  const jr5eNegs = Object.entries(k.negatives);
  check(jr5eNegs.length === 4, `jr5e negative vectors present (n1-n4; got ${jr5eNegs.length})`);
  for (const [name, blob] of jr5eNegs) {
    const r = await openEnvelope(blob, k.a_priv_jwk, k.aad);
    check(r === null, `jr5e negative vector ${name} rejected (GCM AUTH)`);
  }

  // ---- jr5e 金鑰對 sanity＋隨機回圈＋AAD 敏感性 ----
  const pair = await generateEnvelopeKeyPair();
  const pubRaw = jwkPubRaw(pair.pubJwk);
  check(pubRaw?.length === 65, 'jr5e public key raw = 65B (0x04 prefix, uncompressed)');
  check(pubRaw?.[0] === 0x04, 'jr5e public key raw starts with 0x04 (uncompressed point)');
  const privPubRaw = jwkPubRaw(pair.privJwk);
  check(
    privPubRaw !== null && privPubRaw.length === 65 && Buffer.compare(Buffer.from(privPubRaw), Buffer.from(pubRaw!)) === 0,
    'jr5e key pair consistency (the public component of the private JWK equals the public JWK)',
  );
  const random = `random-loop-${Date.now()}-${Math.random().toString(36).slice(2)}`;
  const iv2 = crypto.getRandomValues(new Uint8Array(JR5E_IV_BYTES));
  const aad2 = JR5E_AAD_DOMAIN + 'selftest';
  const s2 = await sealEnvelope(random, pair.pubJwk, pair.privJwk, iv2, aad2);
  const o2 = await openEnvelope(s2, pair.privJwk, aad2);
  check(o2 === random, 'jr5e random ephemeral key and IV round trip');
  const o2bad = await openEnvelope(s2, pair.privJwk, aad2 + 'x');
  check(o2bad === null, 'jr5e different AAD = rejected');

  // ---- jr5s KAT（逐字元）＋負向量 ----
  const { jr5s_kat: s } = kat;
  const key = new Uint8Array(Buffer.from(s.key_b64url, 'base64url')); // key_b64url 欄即 b64url 字面
  check(key.length === 32, 'jr5s KAT key = 32B');
  const sIv = hexToBytes(s.iv_hex);
  check(sIv.length === JR5S_IV_BYTES, `jr5s KAT iv = ${JR5S_IV_BYTES}B`);
  const wire = await jr5sEncrypt(s.plaintext, key, s.id, sIv);
  check(wire === s.wire, 'jr5s KAT encrypt matches character for character');
  const d = await jr5sDecrypt(s.wire, key, s.id);
  check(d === s.plaintext, 'jr5s KAT decrypt restores the plaintext');
  check((await secretIdOfKey(s.key_b64url)) === s.id, 'jr5s secretIdOfKey = KAT id');
  const jr5sNegs = Object.entries(s.negatives);
  check(jr5sNegs.length === 7, `jr5s negative vectors present (n1-n7; got ${jr5sNegs.length})`);
  for (const [name, blob] of jr5sNegs) {
    const r = await jr5sDecrypt(blob, key, s.id);
    check(r === null, `jr5s negative vector ${name} rejected`);
  }

  // ---- jr6e 讀面（新群，附加於 jr5e/jr5s 之後；既有斷言集不變）----
  await jr6eGroup(kat, check);

  return { ok: failures.length === 0, assertions, failures };
}
