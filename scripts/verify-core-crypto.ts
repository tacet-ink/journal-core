/**
 * verify-core-crypto.ts — core 抽取的驗證閘（對真模組，禁鏡像——extractable 教訓）。
 * 執行：node --experimental-strip-types scripts/verify-core-crypto.ts
 * 全綠輸出 CORE-CRYPTO-VERIFY-OK(N assertions)（整行＝唯一消費錨——下游驗收條款禁前綴子字串
 * 比對，防段數漂移誤判；--only 態改 CORE-CRYPTO-VERIFY-OK(N assertions)(--ONLY 16-18) 顯形）；任何失敗 exit 1。
 * [24] 段級運行（2026-10-09）：`--only 16,17,18`／`--only 16-18`（或混形）＝只跑指定段；setup（頂層向量群＋段標記行）恆跑；
 * 段依賴常數由 setup 重生（無跨段狀態依賴——各段消費自己的區塊常數）。省時是這卡的真價值：審查輪重跑 [16]-[18] 不再等 KDF 群全套。
 *
 * 2026-10-09（0.2.4）：[23] loginRouteCore ladder 查表守衛段（外審 #8 幽靈帳）——真 node:sqlite
 * shim 直驅七情境（現值 hit／ladder hit 回舊帳／兩面 miss 建幽靈／未配置單查零變／fail-open）
 * ＋拷貝樹毒化 in-gate（接線摘除 → ladder hit 翻建幽靈）。POISON_GATE_INNER 內層跑份自我跳過。
 *
 * 2026-11-08（0.5.3 J4）：工具鏈＋文檔誠實面批——[21] CI 三齒（runs-on 分流鍵 actor→PR 作者／
 * dts-fixture 步落真／ci-subpath-probe 探針步；workflow 字串面毒化＝錨摘除→契約 regex 翻 false）、
 * [23] ⑧ 限流 429 帶 Retry-After（rateLimitedResponse；同樹二次毒化＝接線復原舊形→頭翻 null）、
 * [32] ⑦ keyRingGet runtime proto 面（Object.hasOwn；src/client 拷貝樹毒化＝復原 ?? null→__proto__ 翻非 null）。
 */

// 對真模組（禁鏡像重寫金鑰邏輯——鏡像驗證抓不到真模組 bug 的生產教訓）
import {
  makeHeldKey,
  PBKDF2_ITERATIONS,
  ph1Of,
  decryptNote,
  encryptNote,
  generateNoteKey,
  generateRecToken,
  storeLocalWrap,
  clearLocalWrap,
  buildBindPayload,
  buildBindPayload4,
  openNoteKey,
  unwrapNoteKey,
  unwrapNoteKeyWithRecToken,
  wrapNoteKey,
  wrapNoteKeyWithRecToken,
  wrapNoteKeyShare,
  unwrapNoteKeyShare,
  recTokenHash,
  wrapNoteKeyDual,
  unwrapNoteKeyDual,
  normalizePin,
  normalizePassphrase,
  encryptAttach,
  decryptAttach,
  encryptAttach2,
  decryptAttach2,
  encryptLocal,
  decryptLocal,
  encryptLocal2,
  decryptLocal2,
  encryptNote2,
  decryptNote2,
  generateKeyId,
  isValidKid,
  kidPrefixOf,
  hexToBytes,
  encryptWithKey,
  decryptWithKey,
  b64 as modB64,
  unb64 as unb64Mod,
  deriveGuestKey,
  sealNoteKey,
  importAesGcm,
  type HeldKeyMap,
} from '../src/client/note-crypto.ts';
import {
  KEYRING_LEGACY_KID,
  KEYRING_MAX_ENTRIES,
  initKeyRing,
  keyRingGet,
  keyRingIsRotated,
  keyRingAddEntry,
  keyRingRetire,
  keyRingRetiredKids,
  serializeKeyRing,
  parseKeyRing,
  type KeyRing,
  type WrappedForms,
  type RingMacConfig,
  generateRingMacKey,
  ringMacKeyHexOf,
  keyRingWrappedMacKey,
  keyRingMeetsHighWater,
  type RingHighWater,
} from '../src/client/keyring.ts';
import {
  verifyArgonKat,
  wrapNoteKey3,
  unwrapNoteKey3,
  wrapNoteKeyShare3,
  unwrapNoteKeyShare3,
  createShareEnvelope,
  wrapNoteKeyDual3,
  unwrapNoteKeyDual3,
  wrapNoteKey4,
  unwrapNoteKey4,
  wrapNoteKeyDual4,
  unwrapNoteKeyDual4,
  unwrapNoteKeyDual4WithSalt,
  ARGON_MEMORY_KIB,
  ARGON_ITERATIONS,
  ARGON_PARALLELISM,
  ARGON_TAG_LEN,
  derivePh1Argon,
  derivePh1ArgonV3,
  PH1_V2_SALT,
  PH1_V3_SALT,
  ARGON_RFC9106_EXPECTED,
  verifyArgonKatProd,
  ARGON_PROD_PARAMS,
  ARGON_PROD_EXPECTED,
  setArgonLoader,
  type Argon3Config,
} from '../src/client/argon2.ts';
import { makeKeyStore } from '../src/client/keys.ts';
import type { NoteCryptoConfig } from '../src/client/note-crypto.ts';
import {
  wrapNoteKeyPinLock,
  unwrapNoteKeyPinLock,
  wrapNoteKeyPinLock2,
  unwrapNoteKeyPinLock2,
  isPinLockWrap2,
  PINLOCK2_MEMORY_KIB,
  PINLOCK2_ITERATIONS,
  PINLOCK2_PARALLELISM,
  PINLOCK2_KAT,
  PINLOCK2_KAT_EXPECTED,
  verifyPinLock2KatProd,
  wrapNoteKeyPinLock3,
  unwrapNoteKeyPinLock3,
  isPinLockWrap3,
  PINLOCK3_MEMORY_KIB,
  PINLOCK3_KAT,
  verifyPinLock3KatProd,
  wrapNoteKeyPinLockPrf,
  unwrapNoteKeyPinLockPrf,
  isPinLockWrapPrf,
  wrapNoteKeyPinLockPrfSolo,
  unwrapNoteKeyPinLockPrfSolo,
  isPinLockWrapPrfSolo,
  PINLOCKPRF_KAT,
  PINLOCKPRFSOLO_KAT,
  verifyPinLockPrfKatProd,
  verifyPinLockPrfSoloKatProd,
  type PinLockConfig,
} from '../src/client/pinlock.ts';
import {
  makeInboundCipher,
  isCipherFor,
  validWrappedKey,
  validHash64,
  validSalt,
  pickKeyPackage,
  AUTH_RATE,
  recHashStoredOf,
  REC_HASH_MARK,
  type CipherFormats,
} from '../src/server/auth.ts';
import { checkRate, isRateAllowed, normalizeRateIp, normalizeRateIpCoarse, checkRateLadder, bumpRate, globalLoginBump, SQL_RATE_BUMP, rateKeyV1, rateKeyV1Salt, type RateWindow } from '../src/server/ratelimit.ts';
import { generateSessionToken, timingSafeEq, sha256Hex } from '../src/server/hash.ts';
import { CORS_HEADERS, corsResponse } from '../src/server/cors.ts';
import {
  PH2_LADDER_TABLE,
  PH2_LADDER_KIND_LEGACY,
  PH2_LADDER_KIND_V2,
  makePh2LadderStore,
} from '../src/server/ladder.ts';
import {
  createVault,
  unlockVault,
  recoverVault,
  deriveVaultPh1,
  resolveVaultConfig,
  VaultError,
  isVaultError,
  currentArgonCarrier,
  resetArgonCarrier,
  argonWorkerSource,
  type VaultOptions,
  type ArgonWorkerLike,
  type VaultRecoverySpec,
} from '../src/client/vault.ts';
import { hashWasmArgon2Factory, HASH_WASM_ARGON2_SHA256, HASH_WASM_VERSION } from '../src/client/vendor/hash-wasm-argon2.ts';

type Row19 = { account_id: string; ph2_kind: string };
type Env19 = { DB: { prepare(sql: string): { bind(...params: unknown[]): { first(): Promise<Row19 | null>; run(): Promise<void> } } } };

const enc = new TextEncoder();

function b64(bytes: Uint8Array): string {
  let bin = '';
  for (let i = 0; i < bytes.byteLength; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
}
function hex(bytes: Uint8Array): string {
  return Array.from(bytes).map(b => b.toString(16).padStart(2, '0')).join('');
}
async function sha(text: string): Promise<string> {
  return hex(new Uint8Array(await crypto.subtle.digest('SHA-256', enc.encode(text))));
}

// ── 日記應用前綴（jr1 家族）＋ 對照組（sn1 家族，驗證品牌參數化） ──────────────

const store = makeKeyStore({ brand: 'tacet' });

const TACET: NoteCryptoConfig = {
  guestKdfPrefix: 'tacet-note-u1',
  recSaltPrefix: 'tacet-note-rec1:',
  cipherGuest: 'jr1g.',
  cipherBound: 'jr1b.',
  wrap: 'jr1w.',
  store,
};


// ── [33] secret 家族凍結 KAT（R3a, core 0.11.0）──────────────────────────────
// 單一真相＝本字面（閘源碼）；產生器 scripts/generate-vectors.ts pick 同源抽取 →
// docs/vectors/kat.json jr5s_kat/jr5e_kat＋families.json 兩新入（[26] 同源對帳：
// kat.json 欄＝本字面逐欄）。
// jr5s 參照腿＝node:crypto 直算（定值、機器無關）；/secret 頁對拍帳＝真 secret.html
//   函式抽取探針（Node WebCrypto 同路徑）逐位元組一致（R3a 一手實證 2026-11-15）。
// jr5e＝R1 design-final 問 2 凍結 KAT（node v26.8.1 final-probe.mjs 全綠＋
//   本卡獨立複算 MATCH＋WebCrypto 兩步形位元組一致——三腿）。
const KAT_SR_S = {
  prefix: 'jr5s.',
  aad_domain: 'jr5s:',
  tag_byte_hex: '73',
  key_hex: '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f',
  key_b64url: 'AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8',
  id: 'ea866a757e4c38babfa8127cbe9a409d',
  aad: 'jr5s:ea866a757e4c38babfa8127cbe9a409d',
  iv_hex: '101112131415161718191a1b',
  plaintext: 'S3cr3t-JR5S-KAT-值-🔑',
  wire: 'jr5s.EBESExQVFhcYGRobDq2rdTv6Tp6AJz1OIjIoB_q1zrI2MsgldlVKjfR5Lk__tV0UpNT1AoQ',
  wire_chars: 76,
  blob_bytes: 53,
  ct_hex: '0eadab753bfa4e9e80273d4e22322807fab5ceb23632c82576',
  gcm_tag_hex: '554a8df4792e4fffb55d14a4d4f50284',
  negatives: {
    n1_tag_flip: 'jr5s.EBESExQVFhcYGRobDq2rdTv6Tp6AJz1OIjIoB_q1zrI2MsgldlVKjfR5Lk__tV0UpNT1AoU',
    n2_ct_flip: 'jr5s.EBESExQVFhcYGRobD62rdTv6Tp6AJz1OIjIoB_q1zrI2MsgldlVKjfR5Lk__tV0UpNT1AoQ',
    n3_cross_id_aad: 'jr5s.EBESExQVFhcYGRobDq2rdTv6Tp6AJz1OIjIoB_q1zrI2MsgldrxeMFr9kF5P8d3iM0P26nM',
    n4_wrong_key: 'jr5s.EBESExQVFhcYGRobA6HOjUo7Ac4wwjdHPPNpDj6eg1kbLArZIrGXRW7b532RScEXDVkJu0E',
    n5_stamp_mismatch: 'jr5s.EBESExQVFhcYGRobCa2rdTv6Tp6AJz1OIjIoB_q1zrI2MsgldpeeFcVUFxcTX9nDWcIYlU4',
    n6_padding: 'jr5s.EBESExQVFhcYGRobDq2rdTv6Tp6AJz1OIjIoB_q1zrI2MsgldlVKjfR5Lk__tV0UpNT1AoQ=',
    n7_below_min: 'jr5s.EBESExQVFhcYGRobDhgrawQdQJjAuU9ZHDbMDWc',
  },
};
const KAT_SR_E = {
  prefix: 'jr5e.',
  aad_domain: 'jr5e:',
  curve: 'P-256',
  slot_id: 'c3c4c5c6c7c8c9c0d1d2d3d4d5d6d7d8',
  aad: 'jr5e:c3c4c5c6c7c8c9c0d1d2d3d4d5d6d7d8',
  a_priv_jwk: { kty: 'EC', crv: 'P-256', x: '9fxY8As0AUCnzA2eVPj6e96LbX2cV0-4vXbMnqR3jiQ', y: 'Sx3TdtDXnCPG2RwMCNdxjsM8IS_-MTYcTECqtWwbsqA', d: 'mCKbuxbdljnaHlio_60H8hrr5-v2h6SILny8ilY5okw' },
  a_pub_jwk: { kty: 'EC', crv: 'P-256', x: '9fxY8As0AUCnzA2eVPj6e96LbX2cV0-4vXbMnqR3jiQ', y: 'Sx3TdtDXnCPG2RwMCNdxjsM8IS_-MTYcTECqtWwbsqA' },
  eph_priv_jwk: { kty: 'EC', crv: 'P-256', x: 'aKQiVDQRsFc7-nWy0T-zs5tW2I0legY_XIBVOxUUbvc', y: 'XvZO-rWY26CViYgpPUNCgt4CdQiLqETgUgltv1xMO4I', d: 'lnnFmvwhT7K_PRCH475i5U9xu7Fn-3w8CcQ74RhjLCM' },
  eph_pub_raw_hex: '0468a422543411b0573bfa75b2d13fb3b39b56d88d257a063f5c80553b15146ef75ef64efab598dba0958988293d434282de0275088ba844e052096dbf5c4c3b82',
  iv_hex: '000102030405060708090a0b',
  plaintext: 'S3cr3t-KAT-reference-value',
  ikm_hex: 'e6af72c0f94942f4a40cacc6c881c300d1ab842d7b3f10466748dbf3e0ba0503',
  aes_key_hex: 'aa6a413ecef5a84d2ee2f6cfbe80438a6568a55029807380518b705fcbf0db2f',
  ct_hex: '85bf64a5a206270034eca8f11f58502fc937c568fb49be60c54b',
  gcm_tag_hex: 'd82e29868cf4bd8360cae7b89caad260',
  blob: 'jr5e.BGikIlQ0EbBXO_p1stE_s7ObVtiNJXoGP1yAVTsVFG73XvZO-rWY26CViYgpPUNCgt4CdQiLqETgUgltv1xMO4IAAQIDBAUGBwgJCguFv2SlogYnADTsqPEfWFAvyTfFaPtJvmDFS9guKYaM9L2DYMrnuJyq0mA',
  blob_bytes: 119,
  wire_chars: 164,
  negatives: {
    n1_tag_byte_flip: 'jr5e.BGikIlQ0EbBXO_p1stE_s7ObVtiNJXoGP1yAVTsVFG73XvZO-rWY26CViYgpPUNCgt4CdQiLqETgUgltv1xMO4IAAQIDBAUGBwgJCguFv2SlogYnADTsqPEfWFAvyTfFaPtJvmDFS9guKYaM9L2DYcrnuJyq0mA',
    n2_cross_slot_aad: 'jr5e.BGikIlQ0EbBXO_p1stE_s7ObVtiNJXoGP1yAVTsVFG73XvZO-rWY26CViYgpPUNCgt4CdQiLqETgUgltv1xMO4IAAQIDBAUGBwgJCgv2QM4Njrj6zDWfRcUmGCfX2Jtyzx-Yd9v-prMGyUp6bqcS_e1Ufx8K9vA',
    n3_sealed_to_other_pub: 'jr5e.BGikIlQ0EbBXO_p1stE_s7ObVtiNJXoGP1yAVTsVFG73XvZO-rWY26CViYgpPUNCgt4CdQiLqETgUgltv1xMO4IAAQIDBAUGBwgJCgsIl8kBlyBsxdsSFCycdvxXVnR2T4OMpxXXlbzA-l2AuqLioRQAIQXfTRs',
    n4_corrupt_eph_pub: 'jr5e.BGikIlQ0EbBXO_t1stE_s7ObVtiNJXoGP1yAVTsVFG73XvZO-rWY26CViYgpPUNCgt4CdQiLqETgUgltv1xMO4IAAQIDBAUGBwgJCguFv2SlogYnADTsqPEfWFAvyTfFaPtJvmDFS9guKYaM9L2DYMrnuJyq0mA',
  },
};

let passed = 0;
const failures: string[] = [];
async function A(name: string, cond: boolean | Promise<boolean>, detail = ''): Promise<void> {
  const ok = cond instanceof Promise ? await cond : cond;
  if (ok) { passed++; secRan.set(secCur, (secRan.get(secCur) ?? 0) + 1); console.log(`  ✓ ${name}`); }
  else { failures.push(name); secRan.set(secCur, (secRan.get(secCur) ?? 0) + 1); console.error(`  ✗ ${name}${detail ? ' — ' + detail : ''}`); }
}

// ── [24] runner：段級 --only 運行（2026-10-09）——段號語法契約＋帳面誠實契約的主場 ──
// 語法契約（[24] parse 面自證）：--only <CSV>｜<a-b>｜<混形>；輸出單調遞增去重（16,17,18 ≡ 16-18）；
// 空值／非數字／未定段／倒序範圍＝ERR_ONLY_* fail-closed exit 1。--only 缺席＝預設恆全跑（CI/deploy 契約不動）。
// 帳面契約：--only 態總帳顯形「本輪 X/選段帳 N（N 案非本輪載）」＋OK 標記帶 (--ONLY …) 尾碼；skip 段帳面恆列「未跑非通過」；[24]/[25] runner 自證段隨每輪在場。
// 段標記 helper（secOpen）：全跑態輸出位元組恆等原 console.log('\n[N] …')；--only 態僅選中段輸出段頭。
// 毒化矩陣內層 rerun（execFileSync＋POISON_GATE_INNER=1）不傳遞 --only＝內層恆全帳（POISON_GATE_INNER 語意不變）。
// 段帳＝執行帳（healthy-repo 全跑 runtime 真值，2026-10-12 實測 522 起逐版累加——
// main book 578／真執行 582（book 578＋[16] 17/15、[2] 9/7 雙超額各 2；README@main 印 582 屬實
// ＝book 側才是舊帳；r3 MINOR-1 勘誤 r2 基線敘事——578+2+2 算術修正為 582）→
// 0.4.3 book 578→591（itemized [2]+2／[7]+1／[12]+3／[16]+6／[25]+1＝+13，其中 [2]+2 與 [16] 補帳
// 2 案＝補帳 4 案追平 main 已跑超額、其餘 9 案＝本卡新增斷言）；真執行 582→591（run-delta +9
// ≠ book-delta +13——分寫，把 +13 加到真執行會誤得 595；新增斷言 9 案，全段 ranN==帳無超額）；
// 0.5.0 book 591→618（輪替卡：[26]+1 pinlock2_kat 對帳＋[32] 新段 26 案＝+27）；
// 0.5.2 book 618→630（[32]+9 J1/J2＋[31]+3 P1-P3 毒化）；0.5.3 book 630→650（J4：
// [21]+9 CI 三齒各「契約在場／錨恰 1／毒化翻 false」＋[23]+5 Retry-After 三正碼＋錨＋毒化＋[32]+6 keyRingGet
// proto 三正碼＋拷貝樹在場&錨＋毒化＋還原；全段 ranN==帳無超額）；
// 0.8.0 book 678→691（ring macKey 承載＋N2：[32] 67→78＝KRM-p..v 新案群 7＋KRM 毒化 P5-P8 4——MAC 帳號域＋mk 欄＋requireMac＋變換即推進＋高水 helper；R1 修正輪 +2：KRM-w 換密語 re-emission 案＋毒化樹還原案——[32] 67→80）
// 0.8.0 低優先批 book 691→702（外審 2026-11-10：[32] 80→87＝PLT-h..m 六案（N3 保留命名空間安全網 client/server
// 兩面＋S1 v1 族收齊＋fixture 家族／負向控制）＋CORE_NS_RE 兩面同源靜態帳 1；[21] 19→21＝Install typescript --ignore-scripts
// 齒＋探針 root 具名 import 齒；[31] 12→14＝P6 安全網三用點摘除／P7 S1 兩用點摘除毒化兩向；P1/P3 針源同步（安全網在場時舊針單摘不翻面））
// 0.9.0 book 702→712（R7a jr2q.：[26] 9→10＝pinlockprf_kat 對帳（HKDF 合成凍結值＋kat.json 同源）；
// [32] 87→96＝jr2q. 合成面/包裹面/fail-closed/未配置面 4＋毒化三向直載形（拷貝樹＋pristine 照綠基準 1＋
// Q1 HKDF 鹽面/Q2 Argon 腿/Q3 pinLockPrf 判準 3＋還原 byte-exact 1——J4 母型無 gate 再執行）；[26] 欄位名
// 對規格擴 pinlockprf_kat 群；families.json 不動＝jr2q. 無 wire 家族向量（KAT 向量面））
// 0.10.0 book 712→722（jr2r. 單因子（2026-11-11 用戶裁定 (a)：PIN 恆可跳過）：[26]+1
// pinlockprfsolo_kat 對帳（純 PRF 凍結值＋kat.json 同源）；[32] 96→105＝jr2r. 單因子面/包裹面/fail-closed/
// 未配置面 4＋毒化三向直載形（拷貝樹＋pristine 照綠基準 1＋S1 solo HKDF 鹽面/S2 info 域/S3 pinLockPrfSolo
// 判準 3＋還原 byte-exact 1——直載形無 gate 再執行）；[26] 欄位名對規格擴 pinlockprfsolo_kat 群；
// families.json 不動＝jr2r. 無 wire 家族向量（KAT 向量面）；既有 jr1p./jr2p./jr2q. 原語零字動（卡禁））
// 0.10.0 book 722→723（清掃 G：[32] 105→106＝jr2r. change-pin-under-solo 行為案 1——
// solo wrap 態 changePin 零觸守衛：isPinLockWrapPrfSolo 恆真（守衛入口）／isPinLockWrapPrf 不咬
// （composite rewrap 不目標）／composite unwrap（新 PIN・空 PIN）null 不拋（不重封）／模式 byte
// 不變＋零 rewrap side-effect（solo unwrap 同 prfOutput 解回同鑰）；純測試面零 API 動——registry
// 0.10.0 恆任／tag 不動／不 publish）
// 0.11.0 book 723→738（R3a secret 家族 core 收編：[33] 新段 13 案＝jr5s/jr5e 凍結 KAT
// 位元組一致＋竄改負向量（GCM 認證/AAD 綁結/0x73 標記/形檢/off-curve）＋上限導出鏈＋JWK 形面＋
// 隨機 iv roundtrip＋AAD 參數化；[26] 11→13＝jr5s_kat/jr5e_kat 對帳（kat.json＝閘 KAT_SR 字面
// 同源＋shape）；[21] exports 鍵數 15→17＝./secret/jr5s＋./secret/jr5e 子路徑（斷言在位值變、非新增案）；
// families.json +2（jr5s./jr5e. wire 家族向量）；/secret 頁零動（L133）、CLI/MCP 只 import core（L132）、
// 不 publish（上架歸部署窗））
// 0.11.1 book 738→743（限流鍵雜湊化 rateKeyV1：[12] 69→74＝rateKeyV1 決定論凍結形／coarse≠fine
// 雜湊恆異／'global' passthrough／bumpRate salt 有無差異／stored 鍵形 tr1:＋unknown 照雜湊入表 5 案；既有
// [12]/[30] 查列鍵改 rateKeyV1 雜湊形（rework 淨 +0）；[12] in-gate 毒化樹補拷 hash.ts（ratelimit.ts 新 import））
// 0.12.0 book 743→750（jr3p. 降參檔 pinlock 家族（2026-12 參數重談 re-scope；§7.1 參數凍結律「改參數＝換新
// 前綴」實作面）：[26] 新 1＝pinlock3_kat 對帳（kat.json＝閘常數同源＋真原語重推導）＋欄位名檢查擴
// pinlock3_kat 群；[32] 新 6＝參數凍結／包裹面／fail-closed／前綴分派（jr3p./jr1p./jr2p. 三路）／rewrap
// 動線／pinLock3 未配置面；PINLOCK cfg 加 pinLock3（既有 jr1p./jr2p./jr2q./jr2r. 斷言面零變——router2
// 與 PRF 家族各自獨立）；families.json +1（jr3p. wire 家族向量）＋vectors 全量再生（package_version
// 0.12.0；隨機鹽家族 wire 刷新＝再生由產物，閘驗自我一致非可重現性）；docs 同步＝format-spec
// §7.1/§4.14.1/§7.2＋prefix-reference/README.zh-TW 普查算式＋operations/README.zh-TW 帳值＋CHANGELOG）
// 超額也 RED（J14b）＝帳面漂移任一面（過/欠）都紅，帳冊語意從「防欠」完整成「防漂移」。
// 帳面語意契約（逐段「案 X/帳」對 secRan 執行值顯形）：全跑態執行 ≠ 帳＝帳面漂移 RED（過/欠雙面）。
// 條件態未行使＝exemptUnder 逐段豁免面（非 skip 態、非帳面虛報；r2 MINOR-1 收窄——非整輪限定）：
// --only 態僅 skip 段 ranN=0 合法（選中段欠向照咬）；POISON_GATE_INNER 內層跑份僅 sentinel
// 自我跳過段 [16]/[18]/[20]/[23]/[28]/[29]/[30]/[31]/[32] 豁免（遞迴防線＝設計中的條件態；內層實跑
// 案數＜外層全帳——r2 實測欠面 16:1/19、18:32/39、20:37/47、23:15/18、30:20/21、31:6/7）；
// 內層非 sentinel 段欠向照咬（U2 teeth 記錄承載）。
// （MAJOR-1，J14b 完整形，2026-10-22 r1：0.4.3 首版只補超額齒＝半交付；卡前提「原先只咬執行<帳」錯
// ——雙向皆 display-only；斷言被刪/循環吃空/段未進入＝靜默驗證流失，欠額齒即段帳存在的全部意圖。）
// secEnter 跑行為脫鉤 secCases；secCases 鍵只承載段存在／帳面／--only 判準的登記義務
//（secOpen(22,…) 無段標記行＝慣例 skip 段）。缺帳防線（teeth）：secRan 實跑段必已登記——
// for (const [k] of secRan) if (!secCases[k] && k !== 22) FAIL（負向斷言本體在 [25] 段
//——secCases 全摘即 RED）；反向缺席段＝帳面誠實「案 0/N · skip」。
// secCases 載體三群：[24]/[25] self-account＋--only 段存在面＋teeth（段帳由 secRan 執行自記）。
const secCases: Record<number, number> = { 1: 3, 2: 9, 3: 9, 4: 4, 5: 3, 6: 20, 7: 28, 8: 8, 9: 22, 10: 5, 11: 41, 12: 74, 13: 39, 14: 18, 15: 59, 16: 21, 17: 14, 18: 39, 19: 17, 20: 47, 21: 21, 23: 23, 24: 5, 25: 5, 26: 14, 27: 23, 28: 11, 29: 8, 30: 21, 31: 14, 32: 112, 33: 13 };
// secOrder 上移＝[25] book 鍵雙向等值 teeth（第 5 案）在 [25] 段自承載——尾段帳面循環零動。
const secOrder = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33];
function parseOnly(spec: string): { err: string | null; set: number[] } {
  const set = new Set<number>();
  const specStr = spec.trim();
  if (specStr === '') return { err: 'ERR_ONLY_SPEC_EMPTY', set: [] };
  for (const rawPart of specStr.split(',')) {
    const part = rawPart.trim();
    if (part === '') return { err: 'ERR_ONLY_SPEC_EMPTY_TOKEN', set: [] };
    const span = part.match(/^([0-9]+)-([0-9]+)$/);
    if (span) {
      const lo = Number(span[1]); const hi = Number(span[2]);
      if (!(hi >= lo) || !secCases[lo] || !secCases[hi]) return { err: 'ERR_ONLY_SPEC_RANGE', set: [] };
      for (let s = lo; s <= hi; s++) if (secCases[s]) set.add(s);
      continue;
    }
    if (!/^[0-9]+$/.test(part)) return { err: 'ERR_ONLY_SPEC_TOKEN', set: [] };
    const num = Number(part);
    if (!secCases[num]) return { err: 'ERR_ONLY_SPEC_UNKNOWN_SEC', set: [] };
    set.add(num);
  }
  return { err: null, set: [...set].sort((a, b) => a - b) };
}
const argvArr = (globalThis as unknown as { process?: { argv?: string[] } }).process?.argv ?? [];
const argvOnlyIdx = argvArr.indexOf('--only');
const onlySpecRaw = argvOnlyIdx >= 0 ? argvArr[argvOnlyIdx + 1] ?? '' : null;
const onlyParsed = onlySpecRaw !== null ? parseOnly(onlySpecRaw) : null;
if (onlyParsed?.err) {
  console.error('FAIL: ' + onlyParsed.err + ' — --only 段號語法契約：--only 16,17,18（CSV）／--only 16-18（範圍）／混形 16,17-19；--only 缺席＝全跑。');
  process.exit(1);
}
const onlySet = new Set<number>(onlyParsed?.set ?? []);
const onlyMode = (): boolean => onlySet.size > 0;
// runner 自證段（24/25）隨每輪在場（毫秒級；only 態帳面顯形契約的行使面——非選段制）。
// 全跑態 secEnter 恆 true（n ≥1 且 n ≠ 22——secOpen 行在場即實段；secCases 人工帳冊退役＝
// 靜默不跑面收口：新段只加 secOpen 即跑，段帳由 secRan 自記）。22＝慣例 skip 段（bannerless
// 斷言群帳入 [13]的慣例面；[24] 契約明文在案）；n < 1＝非法（非段位）。--only 態照選段集＋自證段。
const secEnter = (n: number): boolean =>
  (!onlyMode() ? (n >= 1 && n !== 22) : (onlySet.has(n) || n === 24 || n === 25));
const onlySpecDisp = (): string => (onlyMode() ? (onlyParsed?.set ?? []).join(',') : '');
const rangeCompress = (nums: number[]): string => {
  const out: string[] = [];
  let i = 0;
  while (i < nums.length) {
    let j = i;
    while (j + 1 < nums.length && nums[j + 1] === nums[j] + 1) j++;
    out.push(nums[i] === nums[j] ? String(nums[i]) : nums[i] + '-' + nums[j]);
    i = j + 1;
  }
  return out.join(',');
};
const onlyTag = (): string => (onlyMode() ? '(--ONLY ' + rangeCompress(onlyParsed?.set ?? []) + ')' : '');
let secCur = 0;
const secRan = new Map<number, number>();
const secOpen = (n: number, text: string): void => {
  secCur = n;
  if (onlyMode() ? onlySet.has(n) : true) console.log(onlyMode() ? text : '\n' + text);
};

// ── setup 恆跑向量群（--only 態也重生——跨段消費常數上移；值與原段位逐位等值，僅求值時點上移）──
// 依賴帳（--only 分段的承載面——每行原段位標註）：note/identityA/held/noteKey/cipherGuest/cipherBound ←[2]；
// pass/recToken/wrapped/salt/wrappedRec/unwrapped/recUnwrapped/localIdentity ←[3]；origRaw ←[4]；
// TACET2/passD/pinD/dual ←[6]；TACET3/w3/dual3 ←[7]；ph1v2a ←[8]；bip ←[9]；
// TACET_ATTACH/attachAad/attachPayload/attachCt ←[10]；TACET4/pass4/passD4 ←[15]（[17]KAT17/[19] 跨段消費）。
const note = '今天寫了一點東西。';
const identityA = 'acct-aaaaaaaaaaaaaaaa';
const held = makeHeldKey();
const noteKey = await generateNoteKey();
const cipherGuest = await encryptNote(TACET, held, note, 'noteId:n1', { current: () => identityA }); // held 空態＝guest 時代（原 [2] 順序——guest 密文先於 held 設值）
held.set(noteKey);
const cipherBound = await encryptNote(TACET, held, note, 'noteId:n1', { current: () => identityA });
const pass = 'correct-horse-battery-staple-42';
const recToken = generateRecToken();
const { wrapped, salt } = await wrapNoteKey(TACET, noteKey, pass);
const wrappedRec = await (await import('../src/client/note-crypto.ts')).wrapNoteKeyWithRecToken(TACET, noteKey, recToken, identityA);
const unwrapped = await unwrapNoteKey(TACET, wrapped, pass, salt);
const recUnwrapped = await unwrapNoteKeyWithRecToken(TACET, wrappedRec, recToken, identityA);
const origRaw = hex(new Uint8Array(await crypto.subtle.exportKey('raw', noteKey)));
// 本機鎖定 cfg（原 [12] 段內宣告——[32] pinlock2 跨段消費＝setup 恆跑群；--only 16 內層跑份
// 不跑 [12] 但 [32] 段帳登記於 secCases 恆在＝POISON 內層 [16] 基準全綠前提需 PINLOCK 在場）。
const PINLOCK: PinLockConfig = { pinLock: 'jr1p.', pinLock2: 'jr2p.', pinLock3: 'jr3p.', pinLockSaltPrefix: 'tacet-pinlock-v1:', pinLockAad: 'notekey-pinlock' };
const localIdentity = 'acct-localwrap-test';
const TACET2: NoteCryptoConfig = { ...TACET, wrapDual: 'jr2w.', pinSaltPrefix: 'tacet-note-pin1:' };
const passD = 'dual-factor-passphrase-42';
const pinD = '2580ab';
const dual = await wrapNoteKeyDual(TACET2, noteKey, passD, pinD);
const TACET3: Argon3Config = { wrap3: 'jr3w.', wrapDual3: 'jr3d.', pinSalt3Prefix: 'tacet-note-pin3:' };
const w3 = await wrapNoteKey3(TACET3, noteKey, pass);
const dual3 = await wrapNoteKeyDual3(TACET3, noteKey, passD, pinD);
const ph1v2a = await derivePh1Argon('probe-determinism-pass-42');
const bip = await import('../src/client/bip39.ts');
const TACET_ATTACH: NoteCryptoConfig = { ...TACET, cipherAttach: 'jr1c.' };
const attachAad = 'jr1a:note-abc:att-001';
const attachPayload = JSON.stringify({ v: 1, kind: 'img', mime: 'image/jpeg', w: 2048, h: 1365, b64: b64(new Uint8Array(2048)) });
const attachCt = await encryptAttach(TACET_ATTACH, noteKey, attachPayload, attachAad);
const TACET4: Argon3Config = { wrap4: 'jr4w.', wrapDual4: 'jr4d.', pinSalt3Prefix: 'tacet-note-pin3:' };
const guest = await crypto.subtle.importKey('raw', enc.encode('seed').slice(0), 'PBKDF2', false, ['deriveKey']); // 型別哨兵：guest 非此路徑——跨段消費（[5]/[11]/[13]/[18]）
void guest;
const pass4 = 'v3-generation-passphrase-42';
const passD4 = 'ｄｕａｌ－ｆａｃｔｏｒ－ｐａｓｓｐｈｒａｓｅ－４２'; // NFKC → passD 的全形形
// srcOf：源碼窗讀取 helper（原 [13] 段內宣告——跨 [14]-[23] 消費＝setup 恆跑群；2026-10-09 段級化揚升）
async function srcOf(rel: string): Promise<string> {
  // node 內建模組動態存取（structured type，零 node types 依賴——argon2.ts getBuiltinModule 母型同構；
  // TS2591 types 帽下 import('node:fs') 靜態/動態皆炸＝此繞法）
  const fs = (globalThis as unknown as {
    process?: { getBuiltinModule?: (id: string) => { readFileSync?: (p: string | URL, enc: string) => string } | undefined };
  }).process?.getBuiltinModule?.('node:fs');
  if (!fs?.readFileSync) throw new Error('ERR_FS_UNAVAILABLE');
  return fs.readFileSync(new URL(rel, import.meta.url), 'utf8');
}

const TACET_GUESTOK: NoteCryptoConfig = { ...TACET }; // cipherGuest='jr1g.' 在場，專測 identity 面
const emptyIdp = { current: () => '' };
const dual4 = await wrapNoteKeyDual4(TACET4, noteKey, passD4, pinD); // 全形 wrap＝NFKC 載體（cp1=0xFF44——ASCII 化即本面 RED）
// ── 1. 基礎向量 ─────────────────────────────────────────────────────────────

secOpen(1, '[1] PH1 / PBKDF2 / hash-ladder 基礎'); if (secEnter(1)) {
await A('PH1 = SHA-256(pass) 穩定', (await ph1Of('test-pass-123')) === (await ph1Of('test-pass-123')));
await A('PH1 hex64 格式', /^[0-9a-f]{64}$/.test(await ph1Of('x')));
await A('PBKDF2_ITERATIONS = 600k', PBKDF2_ITERATIONS === 600_000);

// ── 2. roundtrip（guest 時代 + 綁定時代，AAD 由呼叫端） ───────────────────────

};
secOpen(2, '[2] roundtrip / AAD 防搬移'); if (secEnter(2)) {
await A('guest 時代前綴 jr1g.', cipherGuest.startsWith('jr1g.'));
await A('guest roundtrip', (await decryptNote(TACET, held, cipherGuest, 'noteId:n1', { current: () => identityA })) === note);

await A('綁定時代前綴 jr1b.', cipherBound.startsWith('jr1b.'));
await A('綁定 roundtrip', (await decryptNote(TACET, held, cipherBound, 'noteId:n1', { current: () => identityA })) === note);

// AAD 防搬移：AAD 不符 → null（不拋、不降級成別列內容）
await A('AAD 防搬移：跨 noteId 解密失敗回 null',
  (await decryptNote(TACET, held, cipherBound, 'noteId:n2', { current: () => identityA })) === null);
await A('AAD 防搬移：跨身份 guest 解密失敗回 null',
  (await decryptNote(TACET, held, cipherGuest, 'noteId:n1', { current: () => 'acct-bbbbbbbbbbbbbbbb' })) === null);

// 舊版明文相容層：無前綴 = 原樣返回
await A('舊明文原樣返回', (await decryptNote(TACET, held, '純舊明文', 'x', { current: () => identityA })) === '純舊明文');
// 空字串密文正規化（2026-10-18 面1）：trim 後空＝拒（null）——
// 既有相容層對 ''／純空白會原樣回傳＝空/空白密文畸形進解密面當舊明文。
// fail-closed 回 null（與本函式任何不符面同 null 契約）；非空字串零影響（上方舊明文案承載）。
await A('空字串密文 → null（truthiness 正規化；trim 後空＝拒）',
  (await decryptNote(TACET, held, '', 'x', { current: () => identityA })) === null);
await A('純空白密文 → null（trim 後空＝拒）',
  (await decryptNote(TACET, held, '   \t\n  ', 'x', { current: () => identityA })) === null);

// ── 3. 包裹三件套（pass / rec / 本機；2026-09-24 效能節——buildBindPayload 兩段
//      PBKDF2 600k 已收 Promise.all 並行，node 實測 133-152ms→68-84ms） ──

};
secOpen(3, '[3] 金鑰包裹（passphrase / 復原 / 本機）'); if (secEnter(3)) {
const recTokenHashValue = await recTokenHash(recToken);
await A('wrapped 前綴 jr1w.', wrapped.startsWith('jr1w.'));
await A('salt = 16B hex', /^[0-9a-f]{32}$/.test(salt));
await A('wrappedRec 前綴 jr1w.', wrappedRec.startsWith('jr1w.'));
await A('recTokenHash hex64', /^[0-9a-f]{64}$/.test(recTokenHashValue));

await A('pass unwrap 救回 noteKey（同 pass 同 salt）',
  unwrapped !== null && hex(new Uint8Array(await crypto.subtle.exportKey('raw', unwrapped))) ===
  hex(new Uint8Array(await crypto.subtle.exportKey('raw', noteKey))));
await A('錯誤 pass unwrap → null', (await unwrapNoteKey(TACET, wrapped, 'wrong-pass', salt)) === null);

await A('rec unwrap 救回 noteKey',
  recUnwrapped !== null && hex(new Uint8Array(await crypto.subtle.exportKey('raw', recUnwrapped))) ===
  hex(new Uint8Array(await crypto.subtle.exportKey('raw', noteKey))));
await A('錯誤 recToken unwrap → null',
  (await unwrapNoteKeyWithRecToken(TACET, wrappedRec, generateRecToken(), identityA)) === null);

// 改密語 O(1)：解開舊包裹 → 新密語重包裹；密文零重加密
const { wrapped: rewrapped, salt: newSalt } = await wrapNoteKey(TACET, noteKey, 'new-pass-99');
await A('改密語：新包裹解得回同 noteKey',
  (await unwrapNoteKey(TACET, rewrapped, 'new-pass-99', newSalt)) !== null &&
  hex(new Uint8Array(await crypto.subtle.exportKey('raw', (await unwrapNoteKey(TACET, rewrapped, 'new-pass-99', newSalt))!))) ===
  hex(new Uint8Array(await crypto.subtle.exportKey('raw', noteKey))));

// 本機包裹
const heldLocal = makeHeldKey();
heldLocal.set(noteKey);
await storeLocalWrap(TACET, localIdentity, noteKey);

// ── 4. extractable 鐵律（2026-09-06 iOS 實機炸點回歸） ────────────────────────

};
secOpen(4, '[4] noteKey extractable 鐵律'); if (secEnter(4)) {
const rawNote = crypto.getRandomValues(new Uint8Array(32));
const nonExtractable = await crypto.subtle.importKey('raw', rawNote, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
let threwNotExtractable = false;
try { await crypto.subtle.exportKey('raw', nonExtractable); } catch (e) {
  // 鐵律：錯誤名稱跨引擎不同（iOS Safari = InvalidAccessElement、Node 26 = InvalidAccessError），
  // 斷言「有擲且訊息指明 extractable」，不綁單一瀏覽器錯誤名——對真模組驗證抓的是契約不是品牌。
  const msg = (e as Error).message ?? '';
  threwNotExtractable = /extractable/i.test(msg) || /extractable/i.test((e as Error).name);
}
await A('病徵重現：nonextractable exportKey 拋 not-extractable 類錯誤', threwNotExtractable);
const extractable = await crypto.subtle.importKey('raw', rawNote, { name: 'AES-GCM' }, true, ['encrypt', 'decrypt']);
await A('修法機制：extractable key exportKey 等值 roundtrip',
  hex(new Uint8Array(await crypto.subtle.exportKey('raw', extractable))) === hex(rawNote));
// unwrap 出的 key（全部三路徑）都要能再包裹：與 noteKey 原值比對（非 rawNote——那是本段新建隨機值）
await A('unwrap 出的 noteKey 可再 exportKey（等值 noteKey）',
  hex(new Uint8Array(await crypto.subtle.exportKey('raw', unwrapped!))) === origRaw);
await A('rec unwrap 出的 noteKey 可再 exportKey（等值 noteKey）',
  hex(new Uint8Array(await crypto.subtle.exportKey('raw', recUnwrapped!))) === origRaw);

// ── 5. 時代隔離：guest 與 bound 前綴互不誤判 ─────────────────────────────────

};
secOpen(5, '[5] 時代隔離'); if (secEnter(5)) {
await A('guest cipher 不以 jr1b. 開頭', !cipherGuest.startsWith('jr1b.'));
await A('bound cipher 不以 jr1g. 開頭', !cipherBound.startsWith('jr1g.'));
await A('無 held key 的 bound 解密 → null',
  (await decryptNote(TACET, makeHeldKey(), cipherBound, 'noteId:n1', { current: () => identityA })) === null);

// ── 6. 雙因子合鑰（jr2w.，2026-09-09 PIN 第二因子） ─────────────────────────

};
secOpen(6, '[6] 雙因子合鑰 KEK2（jr2w.）'); if (secEnter(6)) {
await A('wrapped2 前綴 jr2w.', dual.wrapped.startsWith('jr2w.'));
await A('dual salt1 = 16B hex', /^[0-9a-f]{32}$/.test(dual.salt));
const unwrapped2 = await unwrapNoteKeyDual(TACET2, dual.wrapped, passD, pinD, dual.salt);
await A('dual unwrap 等值 noteKey（extractable 再 export）',
  unwrapped2 !== null && hex(new Uint8Array(await crypto.subtle.exportKey('raw', unwrapped2))) ===
  hex(new Uint8Array(await crypto.subtle.exportKey('raw', noteKey))));
await A('錯 PIN → null', (await unwrapNoteKeyDual(TACET2, dual.wrapped, passD, '999999', dual.salt)) === null);
await A('錯 pass → null', (await unwrapNoteKeyDual(TACET2, dual.wrapped, 'wrong-passphrase', pinD, dual.salt)) === null);
await A('缺 PIN → null', (await unwrapNoteKeyDual(TACET2, dual.wrapped, passD, '', dual.salt)) === null);
await A('錯 pass 與錯 PIN 回傳同形（皆 null 不拋）',
  (await unwrapNoteKeyDual(TACET2, dual.wrapped, 'wrong', 'bad!!', dual.salt)) === null);
await A('jr1w unwrapNoteKey 拒收 jr2w 字串', (await unwrapNoteKey(TACET2, dual.wrapped, passD, dual.salt)) === null);
await A('dual unwrapNoteKeyDual 拒收 jr1w 字串', (await unwrapNoteKeyDual(TACET2, wrapped, pass, pinD, dual.salt)) === null);
await A('既有 jr1w 包裹不受 dual 並存影響', (await unwrapNoteKey(TACET2, wrapped, pass, salt)) !== null);

// payload 竄改 → 一律 null（自描述完整性：pinSalt/hksalt/iv/ct 任一區）
// 收口：本地複製退場、直呼模組 unb64（單一真相；[14] 導入面；
// 轉手 wrapper 本身退場——呼叫端直用模組 unb64）。
const payload2 = unb64Mod(dual.wrapped.slice('jr2w.'.length));
const tamperedAt = async (idx: number): Promise<boolean> => {
  const copy = payload2.slice();
  copy[idx] ^= 0x01;
  let bin = '';
  for (let i = 0; i < copy.byteLength; i++) bin += String.fromCharCode(copy[i]);
  const tampered = 'jr2w.' + btoa(bin);
  return (await unwrapNoteKeyDual(TACET2, tampered, passD, pinD, dual.salt)) === null;
};
await A('payload 竄改 pinSalt 區 → null', await tamperedAt(3));
await A('payload 竄改 hksalt 區 → null', await tamperedAt(20));
await A('payload 竄改 iv 區 → null', await tamperedAt(36));
await A('payload 竄改 ct 尾 → null', await tamperedAt(payload2.length - 1));

// PIN 正規化（NFKC → trim → lowercase）：wrap/unwrap 同一正規化路徑
await A('PIN 大小寫不敏感', (await unwrapNoteKeyDual(TACET2, dual.wrapped, passD, '2580AB', dual.salt)) !== null);
await A('PIN 兩端空白容忍', (await unwrapNoteKeyDual(TACET2, dual.wrapped, passD, ' 2580ab ', dual.salt)) !== null);
await A('PIN 全形 NFKC 等價', (await unwrapNoteKeyDual(TACET2, dual.wrapped, passD, '２５８０ＡＢ', dual.salt)) !== null);
const dualNorm = await wrapNoteKeyDual(TACET2, noteKey, passD, ' ２５８０Ab ');
await A('wrap 端同一正規化（正規化後等價 unwrap）',
  (await unwrapNoteKeyDual(TACET2, dualNorm.wrapped, passD, '2580ab', dualNorm.salt)) !== null);
await A('normalizePin 契約', normalizePin(' ２５８０Ab ') === '2580ab');
await A('未配置 wrapDual 拒絕 dual 包裹', (await unwrapNoteKeyDual(TACET, dual.wrapped, passD, pinD, '')) === null);

// ── 7. Argon2id 包裹（jr3w./jr3d.，2026-09-14 安全路線第 2 步） ───────────────
//
// 離線 oracle 中和：login 回應的 wrapped+salt 是戰利品，PBKDF2 對 GPU 友善，
// Argon2id 記憶體困難（64MiB）使每猜成本上升 1-2 個數量級。遷移契約 = 成功 unwrap
// 後客戶端靜默 re-wrap，舊前綴照解（下面有並存斷言）。

};
secOpen(7, '[7] Argon2id 包裹（jr3w./jr3d.）'); if (secEnter(7)) {
await A('RFC 9106 無 secret/ad 標準向量（當前載體正確性）', await verifyArgonKat());
await A('正式參數 KAT（prod m=64MiB t=3 p=1，J14a：正式路載體正確性＋凍結向量對帳——僅 node 閘面）',
  await verifyArgonKatProd());
await A('Argon 參數契約 m=64MiB t=3 p=1 tag=32',
  ARGON_MEMORY_KIB === 65536 && ARGON_ITERATIONS === 3 && ARGON_PARALLELISM === 1 && ARGON_TAG_LEN === 32);

await A('wrapped 前綴 jr3w.', w3.wrapped.startsWith('jr3w.'));
await A('jr3w salt = 16B hex', /^[0-9a-f]{32}$/.test(w3.salt));
const unwrapped3 = await unwrapNoteKey3(TACET3, w3.wrapped, pass, w3.salt);
await A('jr3w unwrap 等值 noteKey（extractable 再 export）',
  unwrapped3 !== null && hex(new Uint8Array(await crypto.subtle.exportKey('raw', unwrapped3))) === origRaw);
await A('jr3w 錯 pass → null', (await unwrapNoteKey3(TACET3, w3.wrapped, 'wrong-passphrase', w3.salt)) === null);
await A('jr3w 錯 salt → null', (await unwrapNoteKey3(TACET3, w3.wrapped, pass, 'ab'.repeat(16))) === null);
await A('jr3w unwrap 拒收 jr1w 字串', (await unwrapNoteKey3(TACET3, wrapped, pass, salt)) === null);
await A('jr1w unwrapNoteKey 拒收 jr3w 字串', (await unwrapNoteKey(TACET2, w3.wrapped, pass, w3.salt)) === null);
await A('既有 jr1w 包裹照解（遷移契約：舊前綴不解散）', (await unwrapNoteKey(TACET2, wrapped, pass, salt)) !== null);
// jr3w payload 竄改 → GCM 驗證失敗 → null
const payload3 = unb64Mod(w3.wrapped.slice('jr3w.'.length));
const tampered3 = async (idx: number): Promise<boolean> => {
  const copy = payload3.slice();
  copy[idx] ^= 0x01;
  let bin = '';
  for (let i = 0; i < copy.byteLength; i++) bin += String.fromCharCode(copy[i]);
  return (await unwrapNoteKey3(TACET3, 'jr3w.' + btoa(bin), pass, w3.salt)) === null;
};
await A('jr3w payload 竄改 iv 區 → null', await tampered3(3));
await A('jr3w payload 竄改 ct 尾 → null', await tampered3(payload3.length - 1));

// jr3d 雙因子（PIN 第二因子，Argon2id 版）
await A('dual3 前綴 jr3d.', dual3.wrapped.startsWith('jr3d.'));
await A('dual3 salt1 = 16B hex', /^[0-9a-f]{32}$/.test(dual3.salt));
const unwrappedD3 = await unwrapNoteKeyDual3(TACET3, dual3.wrapped, passD, pinD, dual3.salt);
await A('dual3 unwrap 等值 noteKey（extractable 再 export）',
  unwrappedD3 !== null && hex(new Uint8Array(await crypto.subtle.exportKey('raw', unwrappedD3))) === origRaw);
await A('dual3 錯 PIN → null', (await unwrapNoteKeyDual3(TACET3, dual3.wrapped, passD, '999999', dual3.salt)) === null);
await A('dual3 缺 PIN → null', (await unwrapNoteKeyDual3(TACET3, dual3.wrapped, passD, '', dual3.salt)) === null);
await A('dual3 錯 pass → null', (await unwrapNoteKeyDual3(TACET3, dual3.wrapped, 'wrong-passphrase', pinD, dual3.salt)) === null);
await A('dual3 PIN 大小寫不敏感', (await unwrapNoteKeyDual3(TACET3, dual3.wrapped, passD, '2580AB', dual3.salt)) !== null);
await A('dual3 PIN 全形 NFKC 等價', (await unwrapNoteKeyDual3(TACET3, dual3.wrapped, passD, '２５８０ＡＢ', dual3.salt)) !== null);

// 跨家族隔離：jr3d payload 餵 jr2w 路徑、jr2w 餵 jr3d、jr3w 餵 jr1w、單因子交叉，全部 null
// （HKDF info 同名但 KDF bits 不同 → KEK2 值天然互斥；GCM tag 保證不會假成功）
await A('jr3d payload 餵 jr2w 路徑 → null（家族隔離）',
  (await unwrapNoteKeyDual(TACET2, dual3.wrapped, passD, pinD, dual3.salt)) === null);
await A('jr2w payload 餵 jr3d 路徑 → null（家族隔離）',
  (await unwrapNoteKeyDual3(TACET3, dual.wrapped, passD, pinD, dual.salt)) === null);
await A('jr3w unwrap 拒收 jr3d 字串', (await unwrapNoteKey3(TACET3, dual3.wrapped, passD, dual3.salt)) === null);
await A('jr3d unwrap 拒收 jr3w 字串', (await unwrapNoteKeyDual3(TACET3, w3.wrapped, pass, pinD, w3.salt)) === null);

// 未配置拒絕（兄弟 fork 行為不變）
const throwsJr3w = async (): Promise<boolean> => { try { await wrapNoteKey3({}, noteKey, pass); return false; } catch { return true; } };
const throwsJr3d = async (): Promise<boolean> => { try { await wrapNoteKeyDual3({}, noteKey, pass, pinD); return false; } catch { return true; } };
await A('未配置 wrap3 → wrapNoteKey3 拒絕', await throwsJr3w());
await A('未配置 wrapDual3 → wrapNoteKeyDual3 拒絕', await throwsJr3d());
await A('未配置 wrapDual3 → unwrap 拒收 jr3d',
  (await unwrapNoteKeyDual3({ wrap3: 'jr3w.' }, dual3.wrapped, passD, pinD, dual3.salt)) === null);

// ── 8. PH1 v2（登入憑證 Argon2id 派生，2026-09-10 安全路線）──────────────────
//
// 動機（安全路線第 4 步分析）：DB 全洩後 ph2 = sha256(ph1) 是離線爆破讀日記的最後一個
// 快雜湊面——攻擊者拿候選密語重算 sha256(sha256(g)) 對 ph2 命中即 g 就是密語，
// 再以 DB salt1 算 Argon2id(g, salt1) 解 wrapped＝日記全開。ph1 改 Argon2id 派生後
// 每猜成本從 ~ns（SHA-256×2）升到 ~0.1-0.18s CPU＝×10⁴-10⁶。
// 固定域鹽是被迫設計（per-user 鹽會摧毀 PH2 UNIQUE＝幽靈帳號機制基礎）；改參數 = 換鹽尾碼（v2/v3）重遷移。

};
secOpen(8, '[8] PH1 v2（登入憑證 Argon2id 派生）'); if (secEnter(8)) {
await A('RFC 9106 KAT 先行（載體正確性，本節所有 Argon 斷言的前提）', await verifyArgonKat());
await A('ph1v2 確定性（同 pass 兩跑逐位元同）', ph1v2a === (await derivePh1Argon('probe-determinism-pass-42')));
await A('ph1v2 hex64 形（validHash64 可收）', /^[0-9a-f]{64}$/.test(ph1v2a));
// 與 legacy ph1（SHA-256 形）必然不同值＝雙查表兩鍵語意成立
await A('ph1v2 ≠ legacy ph1（SHA-256 形）', ph1v2a !== (await ph1Of('probe-determinism-pass-42')));
// 鹽用途隔離：PH1_V2_SALT 不等於任何包裹鹽前綴（固定鹽專用域，與 jr3w. per-user 隨機鹽分流）
await A('PH1_V2_SALT = "tacet-ph1-v1"（12B 專用域，與包裹鹽前綴無重疊）',
  PH1_V2_SALT === 'tacet-ph1-v1' && !PH1_V2_SALT.startsWith('tacet-note') && !PH1_V2_SALT.startsWith('tacet-pinlock'));
// 不同 pass 零碰撞（抽 50 組，兩兩相異）
{
  const seen = new Set<string>();
  for (let i = 0; i < 50; i++) seen.add(await derivePh1Argon(`collision-probe-${i}-random-${crypto.randomUUID()}`));
  await A('不同 pass 零碰撞（50 組兩兩相異）', seen.size === 50, `unique=${seen.size}`);
}
// 參數常數同源（單一碼路：ph1 v2 沿 jr3w. 同一組 Argon 參數常數）
await A('ph1v2 參數與 jr3w. 家族常數同源（m=64MiB t=3 p=1）',
  ARGON_MEMORY_KIB === 65536 && ARGON_ITERATIONS === 3 && ARGON_PARALLELISM === 1 && ARGON_TAG_LEN === 32);
// 錯誤密語 ≠ 正確密語輸出（形狀面 sanity：非恆等映射）
await A('ph1v2 非恆等（pass ≠ 輸出）', ph1v2a !== 'probe-determinism-pass-42');

// ── 9. BIP39 復原套件契約（words↔hex64 轉寫層；線上契約 recToken hex64 不變） ──

};
secOpen(9, '[9] BIP39 復原套件（24 詞 ⇄ entropy 32B ⇄ hex64）'); if (secEnter(9)) {
const wl = await import('../src/client/wordlist.ts');

const kitWords = await bip.generateBip39Words();
await A('24 詞', kitWords.length === 24);
await A('全在詞表', kitWords.every(w => wl.wordlist.includes(w)));
await A('詞表 2048 詞', wl.wordlist.length === 2048);
await A('詞全小寫字母（轉寫容錯面）', wl.wordlist.every(w => /^[a-z]+$/.test(w)));

const kitHex64 = await bip.wordsToRecToken(kitWords);
await A('words→hex64 格式', kitHex64 !== null && /^[0-9a-f]{64}$/.test(kitHex64));
await A('words→hex64 roundtrip（同詞同值）', (await bip.wordsToRecToken(kitWords)) === kitHex64);
await A('不同套件不同 hex64', (await bip.wordsToRecToken(await bip.generateBip39Words())) !== kitHex64);

// hex64 舊套件 ⇄ 詞轉換雙向（相容層：舊紙本照走現行鏈）
const hexToWords = await bip.recTokenToWords(kitHex64!);
await A('hex64→24 詞 roundtrip', hexToWords !== null && (await bip.wordsToRecToken(hexToWords)) === kitHex64);
await A('舊 hex64（generateRecToken 產物）可轉詞',
  (await bip.recTokenToWords(generateRecToken())) !== null);

// normalize 容錯：大寫/全形空格/換行/多空白
const messy = kitWords.map((w, i) => (i % 2 ? w.toUpperCase() : w)).join('　');
await A('全形空格＋大寫容錯', (await bip.wordsToRecToken(messy)) === kitHex64);
await A('換行＋多空白容錯', (await bip.wordsToRecToken(kitWords.join('\n  '))) === kitHex64);

// 失敗面統一 null（不洩漏哪類錯）
await A('23 詞 → null', (await bip.wordsToRecToken(kitWords.slice(0, 23).join(' '))) === null);
await A('25 詞 → null', (await bip.wordsToRecToken([...kitWords, kitWords[0]].join(' '))) === null);
await A('詞表外 → null', (await bip.wordsToRecToken(kitWords.slice(0, 23).concat('notaword').join(' '))) === null);

// checksum 面：錯一詞（詞表內不同詞）→ 幾乎必被 checksum 抓；固定種子 64 樣本全抓。
// （真隨機取樣時 P(漏 ≥2)≈0.4%＝偶發 62/64 flake 實證——改 xorshift 常數
// 種子樣本集（bip39.seededSampleBytes），向量可重放、閘輸出逐輪恆定；種子窗 1..64
// 經五窗 320 樣本探針驗證全抓後採用，非挑窗）
const wlArr: readonly string[] = wl.wordlist;
let checksumCaught = 0;
for (let t = 0; t < 64; t++) {
  const ws = [...(await bip.generateBip39Words(bip.seededSampleBytes(1 + t)))];
  const idx = t % 24;
  let alt = wlArr[(wlArr.indexOf(ws[idx]) + 1 + t) % 2048];
  if (alt === ws[idx]) alt = wlArr[(wlArr.indexOf(ws[idx]) + 1) % 2048];
  ws[idx] = alt;
  if ((await bip.wordsToRecToken(ws.join(' '))) === null) checksumCaught++;
}
await A('錯一詞固定種子 64 樣本全抓（checksum 8-bit；flake 歸零）', checksumCaught === 64, `caught=${checksumCaught}/64`);
const detA = await bip.generateBip39Words(bip.seededSampleBytes(20260919));
const detB = await bip.generateBip39Words(bip.seededSampleBytes(20260919));
const detC = await bip.generateBip39Words(bip.seededSampleBytes(20260920));
await A('種子樣本確定性（同 seed 逐字同詞、異 seed 異詞；產品面無參數真隨機不變）',
  detA.join(' ') === detB.join(' ') && detA.join(' ') !== detC.join(' '));

// spot-check 抽驗索引
const picks = bip.spotCheckIndexes();
await A('抽驗 4 位置', picks.length === 4);
await A('位置 0-23 不重複', new Set(picks).size === 4 && picks.every(p => p >= 0 && p <= 23));
await A('抽驗索引排序（顯示穩定）', picks.every((p, i) => i === 0 || picks[i - 1] < p));

// 參照實作對照（@scure/bip39 devDependencies，僅本閘用；產品碼零依賴）
try {
  const scureMod = await import('@scure/bip39');
  const scureWl = (await import('@scure/bip39/wordlists/english.js')).wordlist;
  const { entropyToMnemonic, mnemonicToEntropy } = scureMod;
  let refOk = true;
  for (let t = 0; t < 200; t++) {
    const ent = crypto.getRandomValues(new Uint8Array(32));
    const refWords: string[] = entropyToMnemonic(ent, scureWl).split(' ');
    const ours = await bip.recTokenToWords(hex(new Uint8Array(ent)));
    if (!ours || ours.join(' ') !== refWords.join(' ')) { refOk = false; break; }
    if ((await bip.wordsToRecToken(refWords)) !== hex(new Uint8Array(mnemonicToEntropy(refWords.join(' '), scureWl)))) { refOk = false; break; }
  }
  await A('與 @scure/bip39 參照 200 組雙向一致', refOk);
} catch {
  // 斷鏈（symlink 落空）與真缺席要分流：裸 npm ci 環境的確定性病是「參照組斷鏈」——
  // 訊息指向 vendor 修復（prepare-core-pkg.cjs），不是泛化「未安裝」（對斷鏈態毫無作用＝誤導指示）。
  // 路徑錨定 repo root（NIT-1）：裸 '@scure/bip39' 是 CWD 相對——他 cwd 跑閘
  // （如 scripts/ 子目錄）會把斷鏈態誤報「未安裝」；錨 import.meta.url 起手＝CWD 無關恆真。
  const fsMod = (globalThis as unknown as { process?: { getBuiltinModule?: (id: string) => { lstatSync?: (p: string) => { isSymbolicLink(): boolean }; existsSync?: (p: string) => boolean } | undefined } }).process?.getBuiltinModule?.('node:fs');
  const repoRootRef = new URL('../node_modules/@scure/bip39', import.meta.url).pathname.replace(/\/$/, '');
  const isBrokenLink = !!fsMod?.lstatSync && !!fsMod.existsSync && (() => {
    try {
      return fsMod.lstatSync(repoRootRef).isSymbolicLink() && !fsMod.existsSync(repoRootRef);
    } catch { return false; } // ENOENT＝真缺席（未安裝），不是斷鏈
  })();
  await A('與 @scure/bip39 參照 200 組雙向一致', false,
    isBrokenLink
      ? '參照套件斷鏈（@scure/bip39 symlink realpath 不存在）——重跑 npm ci（plain）再跑 scripts/prepare-core-pkg.cjs vendor 修復'
      : '參照套件未安裝（devDependencies @scure/bip39）');
}

// 與現行包裹鏈相容：words 造的 hex64 走 recTokenHash/wrapNoteKeyWithRecToken 原樣
const kitHexAsToken = (await bip.wordsToRecToken(kitWords))!;
const kitWrapped = await wrapNoteKeyWithRecToken(TACET, noteKey, kitHexAsToken, identityA);
await A('words 派生 hex64 包裹前綴 jr1w.', kitWrapped.startsWith('jr1w.'));
await A('words 派生 hex64 unwrap 救回 noteKey',
  (await unwrapNoteKeyWithRecToken(TACET, kitWrapped, kitHexAsToken, identityA)) !== null);

// ── 10. 附件密文（jr1c.，image attachments；opt-in 未配置即拒） ───────────────

};
secOpen(10, '[10] 附件密文（jr1c. cipherAttach opt-in）'); if (secEnter(10)) {
const bareCfgAttach: NoteCryptoConfig = { ...TACET }; // 無 cipherAttach 欄
let attachCfgThrow = '';
try { await encryptAttach(bareCfgAttach, noteKey, '{"v":1}', 'jr1a:n1:a1'); } catch (e) { attachCfgThrow = (e as Error).message; }
await A('未配置 cipherAttach → encryptAttach throw', attachCfgThrow === 'ERR_ATTACH_NOT_CONFIGURED', attachCfgThrow);

await A('附件前綴 jr1c.', attachCt.startsWith('jr1c.'));
await A('附件 roundtrip（顯式 noteKey）',
  (await decryptAttach(TACET_ATTACH, noteKey, attachCt, attachAad)) === attachPayload);
await A('附件 AAD 防搬移：錯 attachment_id → null',
  (await decryptAttach(TACET_ATTACH, noteKey, attachCt, 'jr1a:note-abc:att-999')) === null);
await A('附件錯鑰匙 → null',
  (await decryptAttach(TACET_ATTACH, await generateNoteKey(), attachCt, attachAad)) === null);

// ── 11. 本機 IDB 密文（jr1d. cipherLocal opt-in）＋ guest 選配拒絕面 ──────────

};
secOpen(11, '[11] 本機 IDB 密文（jr1d. cipherLocal opt-in）＋ guest 選配拒絕面'); if (secEnter(11)) {
// 分享包裹（jrsw.，wrapShare 選配）＋ jr3s. roundtrip（閘本有 roundtrip 斷言缺席）
const TACET_SHARE: NoteCryptoConfig = { ...TACET, wrapShare: 'jrsw.' };
const shareWrapped = await wrapNoteKeyShare(TACET_SHARE, noteKey, 'share-pass-42');
await A('分享包裹前綴 jrsw.', shareWrapped.wrapped.startsWith('jrsw.'));
await A('分享 salt = 16B hex', /^[0-9a-f]{32}$/.test(shareWrapped.salt));
const shareUnwrapped = await unwrapNoteKeyShare(TACET_SHARE, shareWrapped.wrapped, 'share-pass-42', shareWrapped.salt);
await A('jrsw unwrap 等值 noteKey（extractable 再 export）',
  shareUnwrapped !== null && hex(new Uint8Array(await crypto.subtle.exportKey('raw', shareUnwrapped))) === origRaw);
await A('分享錯密語 → null', (await unwrapNoteKeyShare(TACET_SHARE, shareWrapped.wrapped, 'wrong-share-pass', shareWrapped.salt)) === null);
await A('分享錯 salt → null', (await unwrapNoteKeyShare(TACET_SHARE, shareWrapped.wrapped, 'share-pass-42', 'zz'.repeat(16))) === null);
await A('分享 malformed salt（zz 字元）→ null（salt1 hex 形檢查）',
  (await unwrapNoteKeyShare(TACET_SHARE, shareWrapped.wrapped, 'share-pass-42', '0'.repeat(31) + 'z')) === null);
await A('分享 payload 長度不符 → null',
  (await unwrapNoteKeyShare(TACET_SHARE, shareWrapped.wrapped.slice(0, -3) + 'abc', 'share-pass-42', shareWrapped.salt)) === null);
await A('未配置 wrapShare → 分享解包 null（opt-in 拒絕面）',
  (await unwrapNoteKeyShare(TACET, shareWrapped.wrapped, 'share-pass-42', shareWrapped.salt)) === null);
await A('本機包裹 roundtrip 經 loadLocalWrap 通路（clearLocalWrap 在場面）',
  (async () => { await storeLocalWrap(TACET, localIdentity, noteKey); return true; })());
await A('clearLocalWrap 摘除本機包裹', (() => { clearLocalWrap(TACET, localIdentity); return TACET.store.get(TACET.store.noteKeyWrap(localIdentity)) === null; })());
await A('buildBindPayload 四件套輸出面（wrapped/wrappedRec/recTokenHash 同 wrapNoteKey 直呼）',
  (async () => {
    const p = await buildBindPayload(TACET, noteKey, pass, recToken, identityA);
    return p.wrapped.startsWith('jr1w.') && p.wrappedRec.startsWith('jr1w.') &&
      /^[0-9a-f]{32}$/.test(p.salt) && /^[0-9a-f]{64}$/.test(p.recTokenHash);
  })());
await A('buildBindPayload unwrap 等值 noteKey（wrapped 面救得回）',
  (async () => {
    const p = await buildBindPayload(TACET, noteKey, pass, recToken, identityA);
    const k = await unwrapNoteKey(TACET, p.wrapped, pass, p.salt);
    return k !== null && hex(new Uint8Array(await crypto.subtle.exportKey('raw', k))) === origRaw;
  })());
const bindPayloadProbe = await buildBindPayload(TACET, noteKey, pass, recToken, identityA);
await A('[14] buildBindPayload wrappedRec 去重帳（p.wrappedRec ≠ p.wrapped＋rec 套件 unwrapNoteKeyWithRecToken 救回 origRaw）',
  (async () => {
    if (bindPayloadProbe.wrappedRec === bindPayloadProbe.wrapped) return false;
    const kRec = await unwrapNoteKeyWithRecToken(TACET, bindPayloadProbe.wrappedRec, recToken, identityA);
    return kRec !== null && hex(new Uint8Array(await crypto.subtle.exportKey('raw', kRec))) === origRaw;
  })());
await A('[14] buildBindPayload recTokenHash 去重帳（p.recTokenHash === recTokenHash(recToken) 恆等；錯綁 passphrase 即 RED）',
  bindPayloadProbe.recTokenHash === (await recTokenHash(recToken)) && bindPayloadProbe.recTokenHash !== (await recTokenHash(pass)));
const bareCfgLocal: NoteCryptoConfig = { ...TACET }; // 無 cipherLocal 欄
let localCfgThrow = '';
try { await encryptLocal(bareCfgLocal, noteKey, '{}', 'jr1:n1'); } catch (e) { localCfgThrow = (e as Error).message; }
await A('未配置 cipherLocal → encryptLocal throw', localCfgThrow === 'ERR_LOCAL_NOT_CONFIGURED', localCfgThrow);

const TACET_LOCAL: NoteCryptoConfig = { ...TACET, cipherLocal: 'jr1d.' };
const localAad = 'jr1:note-abc';
const localPayload = JSON.stringify({ v: 1, text: '今天寫了一點東西。', title: '標題' });
const localCt = await encryptLocal(TACET_LOCAL, noteKey, localPayload, localAad);
await A('本機前綴 jr1d.', localCt.startsWith('jr1d.'));
await A('本機 roundtrip（bound noteKey）', (await decryptLocal(TACET_LOCAL, noteKey, localCt, localAad)) === localPayload);
await A('本機 AAD 防搬移：錯 note_id → null', (await decryptLocal(TACET_LOCAL, noteKey, localCt, 'jr1:note-zzz')) === null);
await A('本機錯鑰匙 → null', (await decryptLocal(TACET_LOCAL, await generateNoteKey(), localCt, localAad)) === null);

// Era 0 形：guest key（呼叫端派生注入，與 IDB store 層同構）
const localGuest = await (async () => {
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', enc.encode('tacet-note-u1' + identityA)));
  return crypto.subtle.importKey('raw', digest, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
})();
const localCtGuest = await encryptLocal(TACET_LOCAL, localGuest, localPayload, localAad);
await A('本機 roundtrip（Era 0 guest key）', (await decryptLocal(TACET_LOCAL, localGuest, localCtGuest, localAad)) === localPayload);

// 跨前綴隔離：jr1d. 非 jr1c./jr1b./jr1u.；他家族入口不吃本機密文
await A('本機密文非附件/筆記前綴',
  !localCt.startsWith('jr1c.') && !localCt.startsWith('jr1b.') && !localCt.startsWith('jr1u.'));
await A('decryptAttach 拒收 jr1d.', (await decryptAttach(TACET_ATTACH, noteKey, localCt, localAad)) === null);
await A('decryptLocal 拒收 jr1c.', (await decryptLocal(TACET_LOCAL, noteKey, attachCt, attachAad)) === null);
// 外審 2026-11-10 N3 修法 2：舊語意「未知前綴相容層原樣（不誤判不誤解）」＝命名空間形被當明文回傳
//   的缺陷形（未配置 jr1d. 密文被舊客戶端當明文覆寫本地副本）——N3 保留命名空間安全網接管：^jr\d[a-z]\. 形一律 null
//   不落相容層（不誤解面保留：不盲試他族鑰；不誤判面改為 fail-closed）。[32] PLT-h 同面 jr3b./jr1c./jr1d. 三族帳。
await A('decryptNote 對未配置的 jr1d.＝命名空間形 → null（N3 安全網接管；修前相容層原樣回傳＝缺陷形）',
  (await decryptNote({ ...TACET }, makeHeldKey(), localCt, localAad, { current: () => identityA })) === null);

// payload 竄改 → GCM 驗證失敗 → null（iv 區 byte 3／ct 尾最後一位元組；索引以解碼後
// 位元組面計——b64 字串索引會越界靜默 no-op＝假紅，閘毒化同族教訓）
const tamperLocal = async (byteIdx: number): Promise<boolean> => {
  const bin = atob(localCt.slice('jr1d.'.length));
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  if (byteIdx < 0 || byteIdx >= bytes.length) return false; // 索引自守衛：越界即顯性失敗
  bytes[byteIdx] ^= 0x01;
  let out = '';
  for (let i = 0; i < bytes.byteLength; i++) out += String.fromCharCode(bytes[i]);
  return (await decryptLocal(TACET_LOCAL, noteKey, 'jr1d.' + btoa(out), localAad)) === null;
};
await A('本機 payload 竄改 iv 區 → null', await tamperLocal(3));
await A('篡改索引越界＝顯性失敗（runner 自檢：靜默 no-op 即假紅）', await tamperLocal(-1) === false);
await A('本機 payload 竄改 ct 尾 → null', await tamperLocal(59));

// guest 選配未配置拒絕面（2026-09-19 定案：cipherGuest 轉選配；未配置即拒鐵律）
const TACET_NOGUEST: NoteCryptoConfig = { ...TACET, cipherGuest: undefined };
const guestThrowsMsg = async (): Promise<string | null> => {
  try { await encryptNote(TACET_NOGUEST, makeHeldKey(), note, 'noteId:n1', { current: () => identityA }); return null; }
  catch (e) { return (e as Error).message; }
};
await A('未配置 cipherGuest → encryptNote guest 路徑 throw ERR_GUEST_NOT_CONFIGURED',
  (await guestThrowsMsg()) === 'ERR_GUEST_NOT_CONFIGURED');
const heldBound = makeHeldKey();
heldBound.set(noteKey);
await A('未配置 guest 的 bound 加密不受牽連',
  (await encryptNote(TACET_NOGUEST, heldBound, note, 'noteId:n1', { current: () => identityA })).startsWith('jr1b.'));
await A('未配置 guest → decryptNote guest 密文 null',
  (await decryptNote(TACET_NOGUEST, makeHeldKey(), cipherGuest, 'noteId:n1', { current: () => identityA })) === null);
await A('未配置 guest → decryptNote 不明字串 null（guest 家族整面拒絕、不當明文顯示）',
  (await decryptNote(TACET_NOGUEST, makeHeldKey(), 'jr9x.somestring', 'x', { current: () => identityA })) === null);
await A('配置 guest → decryptNote 舊明文相容層原樣（既有契約不變）',
  (await decryptNote(TACET, makeHeldKey(), '純舊明文', 'x', { current: () => identityA })) === '純舊明文');
await A('既有 guest 配置 roundtrip 不受選配化影響',
  (await decryptNote(TACET, makeHeldKey(), cipherGuest, 'noteId:n1', { current: () => identityA })) === note);

// guest 空 identity 拒絕面：K_u = SHA-256(prefix ‖ '') 靜默產出「空帳號金鑰」是誤配炸彈
let emptyIdMsg: string | null = null;
try { await encryptNote(TACET_GUESTOK, makeHeldKey(), note, 'noteId:n1', emptyIdp); } catch (e) { emptyIdMsg = (e as Error).message; }
await A("guest 加密面空 identity → throw ERR_NO_IDENTITY（falsy 一體：空字串/undefined/null）",
  emptyIdMsg === 'ERR_NO_IDENTITY');
// 空白 '  ' 是 truthy：K_u 照派生＝加密面照常（呼叫端責任面）；誠實界線＝「非 falsy 不擋」的行為證據
let wsCipher = '';
try { wsCipher = await encryptNote(TACET_GUESTOK, makeHeldKey(), note, 'noteId:n1', { current: () => '  ' }); } catch { /* 不該發生 */ }
await A('guest 空白 identity 是 truthy → 照派生不擋（非 falsy 不拒的誠實界線；行為面）', wsCipher.startsWith('jr1g.'));
await A('guest 解密面空 identity → null（對稱面 fail-closed）',
  (await decryptNote(TACET_GUESTOK, makeHeldKey(), cipherGuest, 'noteId:n1', emptyIdp)) === null);
await A('guest 空 identity 的既有 roundtrip 恆正常（identity 在場零新拒絕面）',
  (await decryptNote(TACET_GUESTOK, makeHeldKey(), cipherGuest, 'noteId:n1', { current: () => identityA })) === note);

// 畸形配置 ''（空字串）正規化面：空字串前綴＝startsWith('') 恆真，
// bound 列會被誤導 guest 分支回 null。正規化後：加密面與未配置同拒、解密面 bound 照解、
// guest 密文（他家族形）null——與「未配置」行為完全同構。
const TACET_EMPTYGUEST: NoteCryptoConfig = { ...TACET, cipherGuest: '' };
await A("畸形 guest 前綴 '' → encryptNote guest 路徑同 ERR_GUEST_NOT_CONFIGURED（truthiness 對稱）",
  (await (async () => { try { await encryptNote(TACET_EMPTYGUEST, makeHeldKey(), note, 'noteId:n1', { current: () => identityA }); return null; } catch (e) { return (e as Error).message; } })()) === 'ERR_GUEST_NOT_CONFIGURED');
await A("畸形 guest 前綴 '' → decryptNote bound 密文照解（不誤導 guest 分支回 null）",
  (await decryptNote(TACET_EMPTYGUEST, heldBound, cipherBound, 'noteId:n1', { current: () => identityA })) === note);
await A("畸形 guest 前綴 '' → decryptNote guest 密文 null（guest 家族整面拒絕）",
  (await decryptNote(TACET_EMPTYGUEST, makeHeldKey(), cipherGuest, 'noteId:n1', { current: () => identityA })) === null);
await A("畸形 guest 前綴 '' → decryptNote 舊明文相容層同「未配置」形（null，不當明文）",
  (await decryptNote(TACET_EMPTYGUEST, makeHeldKey(), '純舊明文', 'x', { current: () => identityA })) === null);

// ── 12. 伺服器端原語（makeInboundCipher/validWrappedKey/pickKeyPackage/
//         checkRate/timingSafeEq）＋ 本機鎖定全函式（pinlock jr1p.） ──────────

};
secOpen(12, '[12] 伺服器端原語（auth/ratelimit/hash）＋ 本機鎖定（pinlock）'); if (secEnter(12)) {
// ratelimit 行為面（UPSERT…RETURNING 單句設計收口）：真 node:sqlite 直載 UPSERT…RETURNING 單句，
// 行為斷言全數「真生產函式 checkRate 直驅」——D1 形 shim 包 node:sqlite 只做 D1 run() 的
// {results} 回帶形，無測試端 glue 副本。表名直插 SQL＝注入面驗證；放行判準 count<=max
// 單一真相。同 IP 真併發不 undercount 的 D1 活線證據由 wrangler dev 探針承載（
// UPSERT…RETURNING 於 wrangler 4.129.0 workerd 逐發回真值；併發首發兩發計數 1→2）。
type RateRow = { ip: string; window_start: number; count: number };
const RATE: RateWindow = { table: 'login_rate', windowMs: 60_000, max: 3 };
const makeRateDb = (cr: typeof checkRate = checkRate): {
  db: {
    exec: (s: string) => void;
    prepare: (s: string) => { all: (...p: unknown[]) => Array<Record<string, unknown>>; get: (...p: unknown[]) => Record<string, unknown> | undefined };
  };
  row: (ip: string) => Promise<RateRow | undefined>;
  runRaw: (sql: string) => void;
  check: (ip: string) => Promise<boolean>;
} => {
  const { DatabaseSync } = (globalThis as unknown as {
    process?: { getBuiltinModule?: (id: string) => { DatabaseSync?: unknown } };
  }).process?.getBuiltinModule?.('node:sqlite') ?? {};
  if (!DatabaseSync) throw new Error('ERR_SQLITE_UNAVAILABLE');
  const db = new (DatabaseSync as new (p: string) => {
    exec: (s: string) => void;
    prepare: (s: string) => { all: (...p: unknown[]) => Array<Record<string, unknown>>; get: (...p: unknown[]) => Record<string, unknown> | undefined };
  })(':memory:');
  db.exec('CREATE TABLE login_rate (ip TEXT PRIMARY KEY, window_start INTEGER, count INTEGER)');
  return {
    db,
    // 0.11.1：落表鍵＝bumpRate 內 rateKeyV1Salt 雜湊形（缺省 salt）——查列以同源 rateKeyV1 求鍵。
    row: async (ip: string) =>
      db.prepare('SELECT * FROM login_rate WHERE ip = ?').get(await rateKeyV1(ip)) as RateRow | undefined,
  runRaw: (sql) => db.exec(sql),
    // 真 checkRate 直驅：?1/?2/?3 有名參數語意在 node:sqlite 與 workerd 一致（端對端探針實證，見卡 comments）。
    check: (ip) =>
      cr(
        {
          DB: {
            prepare: (sql: string) => ({
              bind: (...p: unknown[]) => ({
                run: async () => ({ results: db.prepare(sql).all(...p), meta: {} }),
              }),
            }),
          },
        } as unknown as Parameters<typeof checkRate>[0],
        RATE,
        ip,
      ),
  };
};
await A('rate：真 checkRate 窗內首發 pass（D1-shim 直驅；RETURNING n=1）', await (async () => {
  const r = makeRateDb();
  return (await r.check('ip-1')) === true && JSON.stringify(await r.row('ip-1'))?.includes('"count":1');
})());
await A('rate：同 IP 連發衝突臂計數 1→2（UPSERT 單句原子——同鍵衝突逐發累計不 undercount；真併發面由 D1 活線探針承載見卡 comments）', await (async () => {
  const r = makeRateDb();
  return (await r.check('ip-c')) === true && (await r.check('ip-c')) === true && (await r.row('ip-c'))?.count === 2;
})());
await A('rate：同 IP 三發 pass、第四發 reject（真 checkRate；放行判準 count<=max）', await (async () => {
  const r = makeRateDb();
  const seq = [await r.check('ip-3'), await r.check('ip-3'), await r.check('ip-3'), await r.check('ip-3')];
  return seq[0] === true && seq[1] === true && seq[2] === true && seq[3] === false;
})());
await A('rate：真 checkRate 窗口過期整窗重置（舊窗 seed→重置發放行且 n=1 不吃 max 帽；window_start 換新至真時鐘）', await (async () => {
  const r = makeRateDb();
  r.runRaw("INSERT INTO login_rate (ip, window_start, count) VALUES ('" + await rateKeyV1('ip-w') + "', 1000, 99)");
  const ok = (await r.check('ip-w')) === true;
  const row = await r.row('ip-w');
  return ok && row?.count === 1 && (row?.window_start ?? 0) > 1_700_000_000_000;
})());
await A('rate：真 checkRate count 不封頂（超額發照實累計 6——審計可見非靜默吞）', await (async () => {
  const r = makeRateDb();
  for (let i = 0; i < 6; i++) await r.check('ip-m');
  return (await r.row('ip-m'))?.count === 6;
})());
await A('rate：真 checkRate 他 IP 隔離（計數互不干擾）', await (async () => {
  const r = makeRateDb();
  await r.check('ip-a');
  await r.check('ip-b'); await r.check('ip-b');
  return (await r.row('ip-a'))?.count === 1 && (await r.row('ip-b'))?.count === 2;
})());
await A('rate：checkRate 呼叫端形（env.DB.prepare→bind→run；餵 D1 的 SQL 直插面）＋fail-open', await (async () => {
  const calls: string[] = [];
  const env12 = { DB: {
    prepare: (sql: string) => ({
      bind: (..._p: unknown[]) => ({ run: async () => { calls.push(sql); throw new Error('D1_DOWN'); } }),
    }),
  } };
  const ok = await checkRate(env12 as unknown as Parameters<typeof checkRate>[0], RATE, 'ip-fail');
  // 0.11.1 雜湊化鹽讀取守衛：env 異形（undefined——TS 違約形）照 fail-open 放行（鹽讀取不許在 try 外炸出）。
  const okUndef = await checkRate(undefined as unknown as Parameters<typeof checkRate>[0], RATE, 'ip-env-undef');
  return ok === true && okUndef === true && calls.length === 1 && calls[0].startsWith('INSERT INTO') && calls[0].includes('RETURNING');
})());
await A('rate：表名注入拒絕（直插 SQL 面）', await (async () => {
  try { await checkRate({ DB: { prepare: () => { throw new Error('SHOULD_NOT_PREPARE'); } } } as unknown as Parameters<typeof checkRate>[0], { table: 'x; DROP TABLE users--', windowMs: 1000, max: 3 }, 'ip'); return false; }
  catch (e) { return String((e as Error).message).startsWith('ERR_RATE_TABLE_NAME'); }
})());
await A('rate：表名 \\w 合法（字母數字底線）', await (async () => {
  try { await checkRate({ DB: { prepare: () => { throw new Error('D1_DOWN_FAILOPEN'); } } } as unknown as Parameters<typeof checkRate>[0], { table: 'login_rate_2', windowMs: 1000, max: 3 }, 'ip'); return true; }
  catch (e) { return String((e as Error).message).startsWith('ERR_RATE_TABLE_NAME') === false && String((e as Error).message).includes('D1_DOWN_FAILOPEN'); }
})());
await A('rate：RETURNING 異形回應守衛 fail-open（results 空／alias 斷裂——與儲存故障同向，異形不反向 deny）', await (async () => {
  const mkEnv = (run: () => Promise<unknown>) =>
    ({ DB: { prepare: () => ({ bind: () => ({ run }) }) } } as unknown as Parameters<typeof checkRate>[0]);
  const empty = await checkRate(mkEnv(async () => ({ results: [] })), RATE, 'ip');
  const alias = await checkRate(mkEnv(async () => ({ results: [{ m: 1 }] })), RATE, 'ip');
  return empty === true && alias === true;
})());
await A('rate：SQL_RATE_BUMP 常數形（UPSERT…RETURNING…count AS n；{table} 佔位）',
  /^INSERT INTO \{table\} \(ip, window_start, count\) VALUES \(\?1, \?2, 1\)\n\s+ON CONFLICT\(ip\) DO UPDATE SET\n\s+count\s+= CASE WHEN window_start <= \?3 THEN 1 ELSE count \+ 1 END,\n\s+window_start = CASE WHEN window_start <= \?3 THEN \?2 ELSE window_start END\n\s+RETURNING count AS n$/.test(SQL_RATE_BUMP));
// 限流鍵正規化：checkRate 入口 normalizeRateIp——IPv6 聚合至 /64（尾段漂移不再每發新鍵）。
// v6 面謂詞以模組參數化：同一謂詞本體先對真模組（綠）、再對拷貝樹毒化模組（IPv6 聚合分支摘除）須逐案真翻紅。
type RateMod12 = { checkRate: typeof checkRate; normalizeRateIp: typeof normalizeRateIp };
const rateReal12: RateMod12 = { checkRate, normalizeRateIp };
const v6Cases12: Array<[string, (m: RateMod12) => Promise<boolean>]> = [
  ['rate：IPv6 同 /64 尾段漂移兩地址（2001:db8:5678::1／2001:db8:5678:0:ffff:ffff:ffff:9）經真 checkRate 共用鍵 2001:db8:5678::/64 計數 2（裸地址不入表）', async (m) => {
    const r = makeRateDb(m.checkRate);
    await r.check('2001:db8:5678::1'); await r.check('2001:db8:5678:0:ffff:ffff:ffff:9');
    return (await r.row('2001:db8:5678::/64'))?.count === 2 && (await r.row('2001:db8:5678::1')) === undefined;
  }],
  ['rate：IPv6 同 /64 輪換四個介面 ID → 三發 pass、第四發 reject（尾段漂移不再繞過 max）', async (m) => {
    const r = makeRateDb(m.checkRate);
    const seq: boolean[] = [];
    for (const ip of ['2001:db8:77::1', '2001:db8:77::2', '2001:db8:77:0:a:b:c:d', '2001:db8:77::ffff']) seq.push(await r.check(ip));
    return seq.join() === 'true,true,true,false';
  }],
  ['rate：IPv6 跨 /64 分鍵（2001:db8:5678::1／2001:db8:9999::1 → 兩 /64 鍵各計 1）', async (m) => {
    const r = makeRateDb(m.checkRate);
    await r.check('2001:db8:5678::1'); await r.check('2001:db8:9999::1');
    return (await r.row('2001:db8:5678::/64'))?.count === 1 && (await r.row('2001:db8:9999::/64'))?.count === 1;
  }],
  ['rate：IPv6 同 /48 異 /64 分鍵（第 4 hextet 屬前綴：2001:db8:5678::1 → 2001:db8:5678::/64、2001:db8:5678:ffff::9 → 2001:db8:5678:ffff::/64 各計 1——聚合粒度恰 /64 非 /48）', async (m) => {
    const r = makeRateDb(m.checkRate);
    await r.check('2001:db8:5678::1'); await r.check('2001:db8:5678:ffff::9');
    return (await r.row('2001:db8:5678::/64'))?.count === 1 && (await r.row('2001:db8:5678:ffff::/64'))?.count === 1;
  }],
  ['normalizeRateIp RFC 5952 形：2001:0DB8:0000:000A::1 → 2001:db8:0:a::/64（前導零摘、小寫、內部單零組不壓縮、尾零串 ::）；2001:db8:a::1 → 2001:db8:a::/64 異鍵（零組不吞＝前綴不碰撞）', async (m) =>
    m.normalizeRateIp('2001:0DB8:0000:000A::1') === '2001:db8:0:a::/64' && m.normalizeRateIp('2001:db8:a::1') === '2001:db8:a::/64'],
  ['normalizeRateIp 邊界：::1／0000:0000:0000:0000:1:2:3:4（全零前綴）／:: → 恆 ::/64（IPv4-mapped 位址另行回點分 IPv4，見下案）', async (m) =>
    ['::1', '0000:0000:0000:0000:1:2:3:4', '::'].every((ip) => m.normalizeRateIp(ip) === '::/64')],
  ['rate：normalizeRateIp IPv4-mapped 回點分 IPv4 鍵（/32 契約）：::ffff:192.0.2.1 → 192.0.2.1；hex 尾組同主機 twin ::ffff:c000:201 同鍵 192.0.2.1（mapped 裸形絕不入表）；兩台相異 mapped 主機經真 checkRate 各自鍵各計 1（不共 ::/64 桶）', async (m) => {
    const r = makeRateDb(m.checkRate);
    await r.check('::ffff:192.0.2.1'); await r.check('::ffff:c000:201'); await r.check('::ffff:192.0.2.2');
    return m.normalizeRateIp('::ffff:192.0.2.1') === '192.0.2.1'
      && m.normalizeRateIp('::ffff:c000:201') === '192.0.2.1'
      && (await r.row('192.0.2.1'))?.count === 2
      && (await r.row('192.0.2.2'))?.count === 1
      && (await r.row('::ffff:192.0.2.1')) === undefined && (await r.row('::ffff:c000:201')) === undefined
      && (await r.row('::/64')) === undefined;
  }],
  ['normalizeRateIp zone id 剝除＋輸出小寫＋嵌入 IPv4 末組：fe80::1%eth0 → fe80::/64；FE80::ABCD → fe80::/64；1:2:3:4:5:6:1.2.3.4 → 1:2:3:4::/64', async (m) =>
    m.normalizeRateIp('fe80::1%eth0') === 'fe80::/64' && m.normalizeRateIp('FE80::ABCD') === 'fe80::/64'
    && m.normalizeRateIp('1:2:3:4:5:6:1.2.3.4') === '1:2:3:4::/64'],
];
const plainCases12: Array<[string, (m: RateMod12) => Promise<boolean>]> = [
  ['rate：IPv4 原樣鍵（192.0.2.1 經真 checkRate 正規鍵面＝self、計數 1；落表＝rateKeyV1 雜湊形）', async (m) => {
    const r = makeRateDb(m.checkRate);
    await r.check('192.0.2.1');
    return m.normalizeRateIp('192.0.2.1') === '192.0.2.1' && (await r.row('192.0.2.1'))?.count === 1;
  }],
  ["rate：'unknown'／空串原樣鍵（正規化原樣；經真 checkRate 雜湊鍵照樣進表＝可見面，不靜默丟鍵）", async (m) => {
    const r = makeRateDb(m.checkRate);
    await r.check('unknown'); await r.check('');
    return m.normalizeRateIp('unknown') === 'unknown' && m.normalizeRateIp('') === ''
      && (await r.row('unknown'))?.count === 1 && (await r.row(''))?.count === 1;
  }],
  ['normalizeRateIp 無法解析形原樣且零 throw（IPv4 五段／IPv6 單段 2001／缺組／雙 ::／:::／非 hex／9 組／:: 外 8 組／嵌入 IPv4 越界／方括號／前導空白；nonstring 五型 undefined／null／NaN／object＋bad 字串面皆 Object.is 原樣回傳）', async (m) => {
    const bad = ['1.2.3.4.5', '2001', '2001:db8', '1::2::3', ':::', '2001:db8::g', '1:2:3:4:5:6:7:8:9', '1:2:3:4:5:6:7:8::', '::ffff:999.0.0.1', '[2001:db8::1]', ' 2001:db8::1'];
    const obj = { ip: '2001:db8::1' };
    try {
      return bad.every((ip) => Object.is(m.normalizeRateIp(ip), ip))
        && [undefined, null, NaN, obj].every((v) => Object.is(m.normalizeRateIp(v as unknown as string), v));
    } catch { return false; }
  }],
];
for (const [name, pred] of [...v6Cases12, ...plainCases12]) await A(name, await pred(rateReal12));
await A('index barrel 匯出 normalizeRateIp（＝ratelimit 子路徑同一函式——單一真相）',
  (await import('../src/index.ts')).normalizeRateIp === normalizeRateIp);
{
  const src = await srcOf('../src/server/ratelimit.ts');
  // 0.4.1 J7：checkRate 接線加 opts 透傳（fallbackInMemory 面）——wiring 靜態錨同步新形。
  // return 整行形＝checkRate 函式體單點（checkRateLadder 的細窗呼叫是 `const okFine = await`
  // 形、非同字面）——恰 1 契約照舊（摘 normalize 直通形翻紅面）。
  const needle = 'return bumpRate(env, w, normalizeRateIp(ip), opts);';
  const n = src.split(needle).length - 1;
  await A('checkRate 入口接線（單呼叫點）：bumpRate 收 normalizeRateIp 產物＋opts 透傳（wiring 靜態錨恰 1——摘 normalize 直通形翻紅面）', n === 1, 'n=' + n);
}
// 限流鍵雜湊化（0.11.1）：rateKeyV1＝'tr1:'+hex(SHA-256(salt‖'tacet-rate-v1:'‖normalized))；
// 凍結值＝node:crypto 預算（缺省 salt 態）——漂移即 RED。bumpRate 單點雜湊（落表鍵／記憶體退避鍵同形）。
const RK_FROZEN12: Record<string, string> = {
  '2001:db8:1234:5678::/64': 'tr1:1bc88ca970c2dded634f54e9effd794f2ea617f4339553bd3e57d95c8df8c75f',
  '2001:db8:1234::/48': 'tr1:df6e01dc00d18c259519d5aa9a94c266ecc41d8971910c0c0e8c118cec5976a6',
  '192.0.2.1': 'tr1:f65746fb582da13ab21adbdbe108f178733cf379e04f6358bdada8984b5379a3',
  '192.0.2.0/24': 'tr1:4fba34f82b6de9b55bb6a34231025ab96b77d2ff30067af9c1cf74489ef357a2',
  'unknown': 'tr1:560768f520d98738b22a41b6072d23ddc019bea622391b51f173dfdf966551f1',
};
// bumpRate 直驅 env（D1-shim 包 node:sqlite；salt 缺席＝不帶 RATE_KEY_SALT 欄）
const mkSaltEnv12 = (db: ReturnType<typeof makeRateDb>['db'], salt?: string): Parameters<typeof bumpRate>[0] => ({
  DB: { prepare: (sql: string) => ({ bind: (...p: unknown[]) => ({ run: async () => ({ results: db.prepare(sql).all(...p), meta: {} }) }) }) },
  ...(salt === undefined ? {} : { RATE_KEY_SALT: salt }),
} as unknown as Parameters<typeof bumpRate>[0]);
await A('rateKeyV1 決定論＋域分離凍結形（同入兩次 await 恆同值；/64 與 IPv4 鍵逐字等凍結值；tr1:+64 hex＝68 字元）', await (async () => {
  const a = await rateKeyV1('2001:db8:1234:5678::/64');
  const b = await rateKeyV1('2001:db8:1234:5678::/64');
  const v4 = await rateKeyV1('192.0.2.1');
  return a === b && a === RK_FROZEN12['2001:db8:1234:5678::/64'] && v4 === RK_FROZEN12['192.0.2.1']
    && a.length === 68 && v4.length === 68 && /^tr1:[0-9a-f]{64}$/.test(a);
})());
await A('rateKeyV1 coarse≠fine 兩形雜湊恆異（IPv4 /32 vs /24；IPv6 /64 vs 所屬 /48；異段 /64 vs /48——前兩對逐字等凍結值）', await (async () => {
  const f4 = await rateKeyV1('192.0.2.1'), c4 = await rateKeyV1('192.0.2.0/24');
  const f6 = await rateKeyV1('2001:db8:1234:5678::/64'), c6 = await rateKeyV1('2001:db8:1234::/48');
  const f6x = await rateKeyV1('2001:db8:5678::/64');
  return f4 !== c4 && f6 !== c6 && f6x !== c6
    && f4 === RK_FROZEN12['192.0.2.1'] && c4 === RK_FROZEN12['192.0.2.0/24']
    && f6 === RK_FROZEN12['2001:db8:1234:5678::/64'] && c6 === RK_FROZEN12['2001:db8:1234::/48'];
})());
await A("rateKeyV1 'global' literal passthrough（固定鍵非 IP 衍生——原樣回傳、非 tr1: 雜湊形）", await (async () => {
  const g = await rateKeyV1('global');
  return g === 'global' && !g.startsWith('tr1:');
})());
await A("bumpRate salt 有無同鍵差異（env.RATE_KEY_SALT 可選：帶 salt 與缺省落表鍵互異且各決定論——同 env 兩發同列累計；RATE_KEY_SALT:'' 回落缺省同鍵）", await (async () => {
  const r = makeRateDb();
  const salted = mkSaltEnv12(r.db, 'test-salt-1');
  await bumpRate(salted, RATE, '192.0.2.1'); await bumpRate(salted, RATE, '192.0.2.1');
  await bumpRate(mkSaltEnv12(r.db), RATE, '192.0.2.1');
  await bumpRate(mkSaltEnv12(r.db, ''), RATE, '192.0.2.1');
  const rows = r.db.prepare('SELECT ip, count FROM login_rate ORDER BY ip').all() as Array<{ ip: string; count: number }>;
  const kDef = await rateKeyV1('192.0.2.1');
  const kSalt = await rateKeyV1Salt('192.0.2.1', 'test-salt-1');
  const rSalt = rows.find((x) => x.ip === kSalt);
  const rDef = rows.find((x) => x.ip === kDef);
  return rows.length === 2 && kSalt !== kDef && rSalt?.count === 2 && rDef?.count === 2
    && rows.every((x) => /^tr1:[0-9a-f]{64}$/.test(x.ip));
})());
await A("bumpRate stored 鍵形＝tr1: 雜湊（'unknown' 照雜湊入表——查真欄位 WHERE ip = rateKeyV1('unknown') 命中＋逐字等凍結值；可讀 'unknown' 列零在場）", await (async () => {
  const r = makeRateDb();
  await bumpRate(mkSaltEnv12(r.db), RATE, 'unknown');
  const k = await rateKeyV1('unknown');
  const got = r.db.prepare('SELECT ip, count FROM login_rate WHERE ip = ?').all(k) as Array<{ ip: string; count: number }>;
  const raw = r.db.prepare('SELECT ip, count FROM login_rate WHERE ip = ?').all('unknown');
  const storedIp = got[0]?.ip ?? '';
  return got.length === 1 && got[0].count === 1 && storedIp.startsWith('tr1:') && storedIp !== 'unknown'
    && storedIp === k && storedIp === RK_FROZEN12['unknown'] && raw.length === 0;
})());
// 毒化（拷貝樹 in-gate，[23] 母型）：IPv6 聚合分支入口 `if (!g) return ip;` → `return ip;`（IPv6 一律原樣成鍵）
// → v6 面謂詞逐案真翻紅（false 非 crash）、非 v6 面照綠（毒面恰此面翻）。毒化跑在 /tmp 拷貝＝本 repo 樹零接觸、樹出生即棄。
{
  const gb12 = (id: string): unknown =>
    (globalThis as unknown as { process?: { getBuiltinModule?: (i: string) => unknown } }).process?.getBuiltinModule?.(id);
  const fs12 = gb12('node:fs') as {
    mkdtempSync: (p: string) => string;
    writeFileSync: (p: string, s: string, e: string) => void;
    rmSync: (p: string, o?: unknown) => void;
    existsSync: (p: string) => boolean;
  } | undefined;
  const os12 = gb12('node:os') as { tmpdir: () => string } | undefined;
  const path12 = gb12('node:path') as { join: (...p: string[]) => string } | undefined;
  const url12 = gb12('node:url') as { pathToFileURL: (p: string) => { href: string } } | undefined;
  const needle12 = '  if (!g) return ip;\n';
  const src12 = await srcOf('../src/server/ratelimit.ts');
  const cnt12 = src12.split(needle12).length - 1;
  await A('rate 毒化錨恰 1（IPv6 聚合分支入口單點承載）', cnt12 === 1, 'cnt=' + cnt12);
  if (!fs12 || !os12 || !path12 || !url12) {
    await A('rate 毒化面（原語缺席環境）＝顯性 RED 行，毒化證據缺席顯形非 silent true', false, 'node fs/os/path/url 原語缺席');
  } else if (cnt12 === 1) {
    const tree12 = fs12.mkdtempSync(path12.join(os12.tmpdir(), 't12-ratekey-'));
    const flipped12: string[] = [];
    const held12: string[] = [];
    let plainOk12 = false;
    try {
      fs12.writeFileSync(path12.join(tree12, 'ratelimit.ts'), src12.replace(needle12, '  return ip;\n'), 'utf8');
      fs12.writeFileSync(path12.join(tree12, 'env.ts'), await srcOf('../src/server/env.ts'), 'utf8');
      fs12.writeFileSync(path12.join(tree12, 'hash.ts'), await srcOf('../src/server/hash.ts'), 'utf8');
      const modP12 = (await import(url12.pathToFileURL(path12.join(tree12, 'ratelimit.ts')).href)) as RateMod12;
      for (const [name, pred] of v6Cases12) {
        let res: string;
        try { res = String(await pred(modP12)); } catch (e) { res = 'crash: ' + String((e as Error).message).slice(0, 80); }
        (res === 'false' ? flipped12 : held12).push(name.slice(0, 40) + ' → ' + res);
      }
      plainOk12 = (await Promise.all(plainCases12.map(([, pred]) => pred(modP12)))).every((x) => x);
    } catch (e) {
      held12.push('poison import crash: ' + String((e as Error).message).slice(0, 120));
    } finally {
      fs12.rmSync(tree12, { recursive: true, force: true });
    }
    await A('rate 毒化（IPv6 聚合分支摘除）→ v6 面謂詞逐案真翻紅（' + v6Cases12.length + ' 案全 false、零 crash）',
      held12.length === 0 && flipped12.length === v6Cases12.length,
      'flipped=' + flipped12.length + '/' + v6Cases12.length + (held12.length ? '；未翻：' + held12.join('｜') : ''));
    await A('rate 毒化面精準：非 v6 面照綠（IPv4／unknown／無效形——毒面恰 IPv6 聚合面翻）＋毒化樹出生即棄（本 repo 樹零接觸）',
      plainOk12 && !fs12.existsSync(tree12));
  }
}
await A('AUTH_RATE 契約（60s 窗 max 10）', AUTH_RATE.windowMs === 60_000 && AUTH_RATE.max === 10);
const sessA = generateSessionToken();
const sessB = generateSessionToken();
await A('generateSessionToken hex64', /^[0-9a-f]{64}$/.test(sessA));
await A('generateSessionToken 兩次相異', sessA !== sessB);
await A('timingSafeEq 等值 true', timingSafeEq(sessA, sessA));
await A('timingSafeEq 異值 false', timingSafeEq(sessA, sessB) === false);
await A('timingSafeEq 長度異 false', timingSafeEq(sessA, sessA.slice(0, 32)) === false);
await A('timingSafeEq 空串等值', timingSafeEq('', ''));
await A('timingSafeEq 空串異值 false', !timingSafeEq('', 'x'));
// recHashStoredOf 落庫形單一真相（J15）：rec_hash 欄＝標記＋sha256(wire 值)，server 禁原樣存。
// 對帳＝本層 sha256Hex 同源（非鏡像）；定值錨凍結（同 KAT 母型——漂移即 RED）。
await A('recHashStoredOf 形＝「v2:」+sha256Hex（64 hex，定值凍結——單一真相非鏡像）',
  REC_HASH_MARK === 'v2:' && (await recHashStoredOf('rec-proof-wire-42')) ===
    'v2:' + (await sha256Hex('rec-proof-wire-42')));
await A('recHashStoredOf 定值凍結（與本層 sha256Hex 逐位同——同源面）',
  (await recHashStoredOf('62ff0221e30b56740ec210cd36df2e9667841585c6d0fcd5200826b965aa36a5')) ===
    'v2:f700df2e385610d8295db7f69a6ac3481c456e6f88ec2dee8e44f8e8161f59bd');
await A('recHashStoredOf 不同 wire 值恆異（標記形 64-hex 與「v2:+64-hex」零重疊面）',
  (await recHashStoredOf('a')) !== (await recHashStoredOf('b')) &&
  /^[0-9a-f]{64}$/.test((await recHashStoredOf('x')).slice(REC_HASH_MARK.length)));

const formats: CipherFormats = { cipherPrefixes: ['jr1u.', 'jr1b.'], wrapPrefix: 'jr1w.', cipherMax: 5000 };
const inbound = makeInboundCipher(formats);
await A('inboundCipher：前綴密文原樣入庫', inbound('jr1b.' + b64(new Uint8Array(32))) === 'jr1b.' + b64(new Uint8Array(32)));
await A('inboundCipher：超限密文丟棄（截斷必壞）', inbound('jr1b.' + b64(new Uint8Array(4000))) === null);
await A('inboundCipher：超限明文截到上限照收', inbound('字'.repeat(7000))?.length === 5000);
await A('inboundCipher：b64 慣例照收', inbound(b64(new Uint8Array(64))) !== null);
await A('inboundCipher：控制字元垃圾丟棄', inbound('bad\x00junk') === null);
await A('inboundCipher：真明文照收', inbound('純明文') === '純明文');
await A('inboundCipher：非字串 null', inbound(42) === null);
await A('isCipherFor：家族前綴 true／非家族 false',
  isCipherFor('jr1b.abc', formats) && isCipherFor('jr1u.abc', formats) && !isCipherFor('jr2x.abc', formats));
await A('isCipherFor 空字首組態 → false（\x27\x27 態 startsWith(\x27\x27) 恆真 accept-all——cipherPrefixRe 守衛不覆蓋直讀 tuple 面，同向收口；非字串 false 契約照舊）',
  (() => {
    const emptyTuple: CipherFormats = { cipherPrefixes: ['', ''], wrapPrefix: 'jr1w.', cipherMax: 5000 };
    const mixed: CipherFormats = { cipherPrefixes: ['', 'jr1b.'], wrapPrefix: 'jr1w.', cipherMax: 5000 };
    return isCipherFor('jr1g.abc', emptyTuple) === false && isCipherFor('純明文', emptyTuple) === false &&
      isCipherFor('jr1g.abc', mixed) === false && // 混合形：空槽摘除、真前綴面承載
      isCipherFor('jr1b.abc', mixed) === true && // 真前綴面零誤傷
      isCipherFor(null, formats) === false; // 非字串 false 面（typed 形合法態；運行時 typeof 守衛承載 unknown 呼叫端）
  })());
await A('makeInboundCipher regex 跳脫全字面（辨別形重推——探針新舊碼輸出一手實測，兩向分歧各一）',
  (() => {
    // 舊碼 .replace('.','\\.') 只跳第一個點，前綴含 regex 符號（| ( )）時家族 regex 失真，
    // 兩方向輸出分歧（一手對照探針帳面：tmp probe-d1.cjs，main 舊碼 vs 分支新碼）：
    // ①完整前綴形『a.b|c()』+A*600（真家族密文標記）：正碼辨得前綴 → >max 密文丟棄 null；
    //   舊碼 regex 辨不出自家前綴 → 誤落明文截斷（>max 密文截半損毀＝舊碼 slice(0,500)）。
    // ②點前截形『a.b』+A*600：舊碼 a\.b 殘臂（從頭起 b64 全程）誤咬 → 丟棄 null；
    //   正碼前綴不完整非家族 → 明文截斷照收 slice(0,500)。兩形缺一即探針無齒。
    const f: CipherFormats = { cipherPrefixes: ['a.b|c()', 'jr1b.'], wrapPrefix: 'jr1w.', cipherMax: 500 };
    const m = makeInboundCipher(f);
    const full = 'a.b|c()' + 'A'.repeat(600);
    const dotHead = 'a.b' + 'A'.repeat(600);
    return m(full) === null && m(dotHead) === dotHead.slice(0, 500);
  })());
// 空字首組態毒形防線：cipherPrefixRe never-match 守衛的行為面。
// 校正（新舊碼組裝對照一手實測）：舊碼
// `[]` 與 `['']` 組裝出 byte-identical `^()[A-Za-z0-9+/]+={0,2}$`（join('|') 同為空串），
// `['','']` 僅多空首選交替 `^(|)…`＝同面——真洞＝無點純 b64 串（≤200）在舊碼
// validWrappedKey/pickKeyPackage 放行（NON-NULL）；帶點前綴向量（'jr1w.'+b64）舊碼本就 null
// （'.' 在 b64 charset 外）＝帳面無承載。初版敘事（charset 恆假自帶防線／空槽首選交替洞）經
// 一手實證俱誤——本段已按實測帳重寫（revert-poison 案為守衛還原面的直接承載）。
// 守衛後（usable 過濾＋never-match）：家族/re 面整面拒絕；inboundCipher 輸出面 zero delta
// （家族路摘除後長路徑 b64≤max 短路進 legacy 慣例層、超限丟棄、明文相容層照收——出口與舊碼
// RE 路徑恆等，probe 33 組合實證）；混合『['','jr1b.']』形只摘空槽、真前綴家族面照活（降級非全拒）。
await A('空字首真洞還原面：無點純 b64 ≤200 空字首組態 → null（cipherPrefixRe never-match——守衛摘除即翻紅；三組態）',
  (() => {
    const pureB64 = b64(new Uint8Array(32)); // 無點 b64（44 字符）——舊碼本就放行＝真洞載體（帶點向量舊碼本就 null，無承載）
    const emptyTuple = ['', ''];
    return validWrappedKey(pureB64, []) === null &&
      validWrappedKey(pureB64, emptyTuple) === null &&
      validWrappedKey(pureB64, '') === null; // string 形空前綴同面
  })());
await A('空字首組態 pickKeyPackage → 整組放棄（validWrappedKey never-match 傳播——wrapped/salt 同 null）',
  (() => {
    const p = pickKeyPackage({ wrapped: b64(new Uint8Array(32)), salt: 'a'.repeat(32) }, ['', '']);
    return p.wrapped === null && p.salt === null;
  })());
await A('inboundCipher 空字首組態：輸出面 zero delta（family RE 摘除後長路徑 b64≤max 落 legacy 慣例層、超限丟棄、明文相容層照收——probe 33 組合實證舊≡新，僅路徑歸層從家族 RE 移到 b64 慣例層）',
  (() => {
    const mEmpty = makeInboundCipher({ cipherPrefixes: ['', ''], wrapPrefix: 'jr1w.', cipherMax: 500 });
    const mOneEmpty = makeInboundCipher({ cipherPrefixes: ['', 'jr1b.'], wrapPrefix: 'jr1w.', cipherMax: 500 });
    const plain = '純明文日記內容';
    const pureB64 = b64(new Uint8Array(32)); // 44 字符 >40＝legacy b64 慣例面（家族路拒絕後的唯一去處）
    return mEmpty(plain) === plain.slice(0, 500) && // 明文相容層照收（家族守衛不誤傷 prefix 無關面）
      mEmpty(pureB64) === pureB64 && // 家族路摘除後 b64 落 legacy 慣例層（與舊碼 RE+慣例短路出口恆等）
      mOneEmpty('jr1b.' + b64(new Uint8Array(32))) === 'jr1b.' + b64(new Uint8Array(32)) && // 混合形只摘空槽——真前綴家族面照活
      mOneEmpty(plain) === plain.slice(0, 500);
  })()); // 真前綴放行面對照＝下兩案「validWrappedKey：合法包裹／pickKeyPackage：成對成立」（同體放行帳，不另立重複案）
await A('validWrappedKey：合法包裹 true／超長 null／非法前綴 null',
  validWrappedKey('jr1w.' + b64(new Uint8Array(32)), 'jr1w.') !== null &&
  validWrappedKey('jr1w.' + b64(new Uint8Array(300)), 'jr1w.') === null &&
  validWrappedKey('jr9x.' + b64(new Uint8Array(32)), 'jr1w.') === null);
await A('validHash64／validSalt 形狀', validHash64('a'.repeat(64)) !== null && validHash64('zz') === null && validSalt('a'.repeat(32)) !== null && validSalt('zz') === null);
const pkgOk = pickKeyPackage({ wrapped: 'jr1w.' + b64(new Uint8Array(32)), salt: 'a'.repeat(32) }, 'jr1w.');
await A('pickKeyPackage：成對成立', pkgOk.wrapped !== null && pkgOk.salt !== null);
await A('pickKeyPackage：缺 salt 整組放棄',
  (() => { const p = pickKeyPackage({ wrapped: 'jr1w.' + b64(new Uint8Array(32)) }, 'jr1w.'); return p.wrapped === null && p.salt === null; })());
await A('pickKeyPackage：缺 wrapped 整組放棄',
  (() => { const p = pickKeyPackage({ salt: 'a'.repeat(32) }, 'jr1w.'); return p.wrapped === null && p.salt === null; })());
await A('pickKeyPackage：錯前綴整組放棄',
  (() => { const p = pickKeyPackage({ wrapped: 'jr9x.' + b64(new Uint8Array(32)), salt: 'a'.repeat(32) }, 'jr1w.'); return p.wrapped === null; })());

// 本機鎖定（jr1p.）：全函式 roundtrip＋嚴格檢查面（閘本有斷言缺席）
//（PINLOCK cfg 已上移至 setup 恆跑群——[32] 跨段消費＋--only 16 內層跑份 [16] 基準全綠前提）
const pinWrapped = await wrapNoteKeyPinLock(PINLOCK, noteKey, '2580ab');
await A('jr1p 包裹前綴 jr1p.', pinWrapped.startsWith('jr1p.'));
const pinUnwrapped = await unwrapNoteKeyPinLock(PINLOCK, pinWrapped, '2580ab');
await A('jr1p unwrap 等值 noteKey（extractable 再 export）',
  pinUnwrapped !== null && hex(new Uint8Array(await crypto.subtle.exportKey('raw', pinUnwrapped))) === origRaw);
await A('jr1p 錯 PIN → null', (await unwrapNoteKeyPinLock(PINLOCK, pinWrapped, '999999')) === null);
await A('jr1p 空 PIN unwrap → null（解包面誠實拒絕）', (await unwrapNoteKeyPinLock(PINLOCK, pinWrapped, '  ')) === null);
await A('jr1p PIN 大小寫/空白正規化等價', (await unwrapNoteKeyPinLock(PINLOCK, pinWrapped, ' ２５８０ＡＢ ')) !== null);
await A('jr1p 空_PIN wrap 拒絕形', await (async () => {
  try { await wrapNoteKeyPinLock(PINLOCK, noteKey, ''); return false; } catch (e) { return (e as Error).message === 'ERR_PINLOCK_EMPTY'; }
})());
await A('jr1p 未配置 cfg → wrap 拒絕（opt-in 律）', await (async () => {
  try { await wrapNoteKeyPinLock({}, noteKey, '2580ab'); return false; } catch { return true; }
})());
await A('jr1p 未配置 cfg → unwrap null',
  (await unwrapNoteKeyPinLock({ pinLock: 'jr1p.' }, pinWrapped, '2580ab')) === null);
await A('jr1p payload 竄改 pinSalt 區 → null（自描述完整性）', await (async () => {
  const bytes = unb64Mod(pinWrapped.slice('jr1p.'.length)); bytes[3] ^= 0x01;
  return (await unwrapNoteKeyPinLock(PINLOCK, 'jr1p.' + b64(bytes), '2580ab')) === null;
})());
await A('jr1p payload 竄改 ct 尾 → null', await (async () => {
  const bytes = unb64Mod(pinWrapped.slice('jr1p.'.length)); bytes[bytes.length - 1] ^= 0x01;
  return (await unwrapNoteKeyPinLock(PINLOCK, 'jr1p.' + b64(bytes), '2580ab')) === null;
})());
await A('jr1p 跨家族：jr1w. 字串餵 pinlock → null',
  (await unwrapNoteKeyPinLock(PINLOCK, wrapped, '2580ab')) === null);
await A('jr1p 跨家族：jr1p. 字串餵 jr1w unwrap → null',
  (await unwrapNoteKey(TACET2, pinWrapped, pass, salt)) === null);

// ── 13. 新契約面（hex fail-closed／salt hex 形收口／PH1 鹽注入／錯誤碼語意分離） ──

};
secOpen(13, '[13] unwrap 驗證統一新契約（fail-closed ＋ 語意分離）'); if (secEnter(13)) {
// hexToBytes fail-closed（note-crypto 與 bip39 同步——bip39 面是 HEX64_RE 前置自守）
await A('hexToBytes 合法輸出不變（舊碼同值；新向量）', hexToBytes('00ff10').join(',') === '0,255,16');
await A('hexToBytes 大小寫正規化（新行為，舊碼同值）', (() => { const a = Array.from(hexToBytes('AB')); const b = Array.from(hexToBytes('ab')); return a.length === b.length && a.every((v, i) => v === b[i]); })());
await A("hexToBytes 非法字元 'zz' → throw ERR_BAD_HEX", await (async () => {
  try { hexToBytes('zz'); return false; } catch (e) { return (e as Error).message === 'ERR_BAD_HEX'; }
})());
await A('hexToBytes 奇數長度 → throw', await (async () => {
  try { hexToBytes('abc'); return false; } catch (e) { return (e as Error).message === 'ERR_BAD_HEX'; }
})());
await A('hexToBytes 空字串 → throw', await (async () => {
  try { hexToBytes(''); return false; } catch (e) { return (e as Error).message === 'ERR_BAD_HEX'; }
})());
await A(`hexToBytes 全形正規化（'${'ｆｆ'}'）→ Bytes [255] 等值`, (() => { try { return Array.from(hexToBytes('ｆｆ')).join(',') === '255'; } catch { return false; } })());
await A(`hexToBytes 全形數字（'２ｆ'）→ Bytes 等值（NFKC 窗殲滅——parse 原始串 NaN 歸零殘形）`, (() => { try { return Array.from(hexToBytes('２ｆ')).join(',') === '47'; } catch { return false; } })());
await A('bip39 hexToBytes 同步（HEX64_RE 自守前提下的舊向量不變）', (await bip.recTokenToWords('ab'.repeat(32)))?.length === 24);
await A('unwrap：鹽 hex 非法字元 → 假錯誤誘餌面 null（原碼靜默歸零會錯誤炸出成功路徑）',
  (await unwrapNoteKey(TACET2, dual.wrapped, passD, 'a'.repeat(31) + 'z')) === null);
// ── 13-2. 包裹前綴快檢上移（外審 #2）：錯前綴 junk 在 KDF 派生前即 null——
// 母型 unwrapNoteKey4 入口快檢（argon2.ts）；五入口（jr1w./jrsw./jr3w./jr3s.＋recToken 兩腿）
// 行為恆 null 不拋（快檢同向 null＝契約零變——錯前綴本就由 openNoteKey:417 拒）；
// 收益面＝錯前綴試探不再付 600k PBKDF2／64MiB Argon2id KDF 成本（計時面對真 KDF 斷言）。
{
  const junkPrefix = 'jr9w.' + wrapped.slice('jr1w.'.length); // 真形 payload 錯前綴（junk 前綴面）
  const t0Junk = performance.now();
  const junkRc = [
    await unwrapNoteKey(TACET, junkPrefix, pass, salt),
    await unwrapNoteKeyShare(TACET, junkPrefix, pass, salt),
    await unwrapNoteKey3(TACET3, junkPrefix, pass, salt),
    await unwrapNoteKey3(TACET3, junkPrefix, 'wrong-passphrase', salt),
    await unwrapNoteKeyShare3(TACET3, junkPrefix, pass, salt),
  ];
  const tJunkMs = performance.now() - t0Junk;
  await A('錯前綴 junk 試探（真 payload 錯前綴面）五入口恆 null 不拋（快檢同向 null＝契約零變）', junkRc.every(r => r === null), JSON.stringify(junkRc.map(r => r === null)));
  // 行為承載面（KDF 未走即 null）：PBKDF2 600k ≈ 60-150ms／Argon2id 64MiB ≈ 120-150ms——
  // 任一入口真付 KDF 即超帽；快檢落地後五次試探總計 ≪1ms（實測 <1ms；帽 30ms＝數量級餘裕）。
  // 結構面（真防線）＝下方源碼計數錨＋接線形——計時帽是行為輔助面（未來快機 PBKDF2 縮水時
  // 計數錨仍承載）；對照組只承載「正確前綴快檢後仍真 unwrap」＝零變更契約行為面（不計時——
  // 絕對時距對照在快慢機間是 flake 源，tacet-dev runner 母型）。
  await A('錯前綴 junk 試探五入口計時帽 ≪ KDF 成本（快檢在 deriveKek/deriveKekArgon 前——真付 KDF 即超帽）', tJunkMs < 30, 'junk5=' + tJunkMs.toFixed(2) + 'ms');
  const t2Legacy = performance.now();
  const legacyBack = await unwrapNoteKey(TACET, wrapped, pass, salt);
  await A('對照組：正確前綴 unwrap 真付 KDF 且救回 noteKey（快檢零變更契約——正確路徑行為面）',
    legacyBack !== null && hex(new Uint8Array(await crypto.subtle.exportKey('raw', legacyBack))) ===
    hex(new Uint8Array(await crypto.subtle.exportKey('raw', noteKey))), 'elapsed=' + (performance.now() - t2Legacy).toFixed(2) + 'ms');
  // 源碼計數錨（快檢五點＋recToken 雙腿接線＝tacet-dev「條款與接線分離」）：五入口 startsWith 快檢
  // 恰 5（摘任一＝計數變異）；recToken 雙腿錨——jr1r. 面在 deriveRecKek 前、cfg.wrap 面在
  // deriveRecLegacyKek 前的相鄰形（錯位接線——快檢搬進 KDF 之後＝形變異即 RED）。
  const ncSrc132 = await srcOf('../src/client/note-crypto.ts');
  const arSrc132 = await srcOf('../src/client/argon2.ts');
  const qcNc = (ncSrc132.match(/if \(!wrapped\.startsWith\(cfg\.(wrap|wrapShare|wrapRec|wrap)\)\) return null;/g) ?? []).length;
  const scNc = ncSrc132.split('wrapped.startsWith(cfg.wrapRec)').length - 1; // jr1r. 腿條件面（跳過形）
  const qcAr = (arSrc132.match(/if \(!wrapped\.startsWith\(cfg\.(wrap3|wrapShare3)\)\) return null;/g) ?? []).length;
  await A('源碼計數錨：startsWith 快檢恰 6 條（note-crypto 4＝jr1w./jrsw./舊腿終面/jr1r. 條件面＋argon2 2；錯前綴試探防線——摘任一條即計數變異 RED）',
    qcNc === 3 && scNc === 1 && qcAr === 2, 'nc=' + qcNc + ' sc=' + scNc + ' ar=' + qcAr);
  await A('源碼計數錨：recToken 雙腿快檢接線形（jr1r. 腿條件面在 deriveRecKek 前——禁 return null 短路雙試；舊面終面接線在 deriveRecLegacyKek 前）',
    /if \(cfg\.wrapRec && cfg\.recKekHkdf && wrapped\.startsWith\(cfg\.wrapRec\)\) \{\n {6}const recKek = await deriveRecKek\(/.test(ncSrc132)
    && /if \(!cfg\.wrap\) return null;\n {4}if \(!wrapped\.startsWith\(cfg\.wrap\)\) return null; \/\/ 快速前綴快檢：錯前綴 junk 免付 600k PBKDF2 成本\n {4}const legacyKek = await deriveRecLegacyKek\(/.test(ncSrc132));
  // 毒化錨前綴自檢（錨窗同字面點數——毒化矩陣 Q 案的錯位防線；jr1w./舊腿兩行同註解開頭——
  // 錨帶全註解頭消歧：『（jr1w. 面）』＝jr1w. 面、『：錯前綴』＝舊腿終面）
  await A('快檢錨前綴自檢：五錨各恰 1（split 計數帳）',
    ncSrc132.split('if (!wrapped.startsWith(cfg.wrap)) return null; // 快速前綴快檢（jr1w. 面）').length === 2
    && ncSrc132.split('if (!wrapped.startsWith(cfg.wrap)) return null; // 快速前綴快檢：').length === 2
    && ncSrc132.split('if (!wrapped.startsWith(cfg.wrapShare)) return null; // 快速前綴快檢').length === 2
    && ncSrc132.split('if (cfg.wrapRec && cfg.recKekHkdf && wrapped.startsWith(cfg.wrapRec)) {').length === 2
    && arSrc132.split('if (!wrapped.startsWith(cfg.wrap3)) return null;').length === 2
    && arSrc132.split('if (!wrapped.startsWith(cfg.wrapShare3)) return null;').length === 2);
}
await A('unwrapNoteKeyDual：salt1 hex 非法字元 ' + 'z' + ' → null（鹽內嵌族 own 檢查照舊——收口本體=鹽外置族）',
  (await unwrapNoteKeyDual(TACET2, dual.wrapped, passD, pinD, 'a'.repeat(31) + 'z')) === null);
await A('unwrapNoteKeyDual：salt1 hex 奇數長 → null', (await unwrapNoteKeyDual(TACET2, dual.wrapped, passD, pinD, 'a'.repeat(31))) === null);
await A('unwrapNoteKey3：salt hex 形檢查照舊（既有契約不變）',
  (await unwrapNoteKey3(TACET3, w3.wrapped, pass, 'a'.repeat(31) + 'z')) === null);
// 舊碼（無 rawHex 長度/形檢）下 32-hex 假 noteKey 與 'zz' 前綴零化 hex 皆 NON-NULL＝假金鑰生產器。
const craftKek = (async (): Promise<CryptoKey> => {
  // deriveKek 鏡像（未匯出）：PBKDF2-SHA256(pass, salt, 600k) → AES-GCM-256。
  const keyMat = await crypto.subtle.importKey('raw', enc.encode(pass), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'PBKDF2', salt: hexToBytes(salt) as BufferSource, iterations: PBKDF2_ITERATIONS, hash: 'SHA-256' }, keyMat, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
})();
// 鍛造面（格式嚴格契約的可觀察承載；毒化前提）：KEK 已知者可造任意形 payload——
// 舊碼（無 rawHex 長度/形檢）下 'zz' 前綴零化 hex 與 32-hex 假 noteKey 皆 NON-NULL＝假金鑰生產器。
// 鍛造校正：encrypt 必帶 additionalData('notekey')＝與 decryptWithKey
// 同 AAD——缺 AAD 的鍛造 GCM 層恆拒＝rawHex 形檢從未執行（斷言空轉）。
// craftKek 鏡像真 deriveKek（同 pass 同 salt 同 600k）＝鍛造鏈與真 unwrap 同 KEK：
// 有效形鍛造真解開（NON-NULL 自證鏈活）、畸形形由各檢查點拒——機制面直接可觀察。
// AAD 單一化：F_AAD 是四鍛造向量唯一 AAD 源（對 decryptWithKey 同 AAD 律的 helper 收口）。
const F_AAD: BufferSource = enc.encode('notekey');
await A('鍛造機制面：帶 AAD 鍛造 ct 可解回 rawHex（形檢層可達＝斷言活）', await (async () => {
  const kekC = await craftKek;
  const ivC = crypto.getRandomValues(new Uint8Array(12));
  const ctC = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv: ivC, additionalData: F_AAD }, kekC, enc.encode('zz' + 'a'.repeat(62)) as BufferSource));
  return (await decryptWithKey(kekC, new Uint8Array([...ivC, ...ctC]), 'notekey')) === 'zz' + 'a'.repeat(62);
})());
await A('鍛造空轉形：同 payload 無 AAD 鍛造 → decryptWithKey null（GCM 層恆拒＝空轉病理）', await (async () => {
  const kekC = await craftKek;
  const ivC = crypto.getRandomValues(new Uint8Array(12));
  const ctC = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv: ivC }, kekC, enc.encode('zz' + 'a'.repeat(62)) as BufferSource));
  return (await decryptWithKey(kekC, new Uint8Array([...ivC, ...ctC]), 'notekey')) === null;
})());
await A('鍛造有效形 92B payload（64-hex 假 noteKey）→ NON-NULL（鍛造鏈自證：真解到 importAesGcm＝假金鑰真產出）', await (async () => {
  const kekC = await craftKek;
  const ivC = crypto.getRandomValues(new Uint8Array(12));
  const ctC = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv: ivC, additionalData: F_AAD }, kekC, enc.encode('ab'.repeat(32)) as BufferSource));
  const p = new Uint8Array(12 + ctC.byteLength); p.set(ivC, 0); p.set(ctC, 12);
  const k = await unwrapNoteKey(TACET, 'jr1w.' + b64(p), pass, salt);
  if (k === null) return false;
  const raw = new Uint8Array(await crypto.subtle.exportKey('raw', k));
  return raw.length === 32 && raw.every((b: number) => b === 0xab);
})());
await A('鍛造 92B payload 的零化 hex rawHex（zz 前綴）→ null（rawHex HEX_RE 形檢＋hexToBytes fail-closed 雙層——單摘任一被次層接住，P2 同摘 6F 才翻；帶 AAD 真解後形檢拒）', await (async () => {
  const kekC = await craftKek;
  const ivC = crypto.getRandomValues(new Uint8Array(12));
  const ctC = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv: ivC, additionalData: F_AAD }, kekC, enc.encode('zz' + 'a'.repeat(62)) as BufferSource));
  const p = new Uint8Array(12 + ctC.byteLength); p.set(ivC, 0); p.set(ctC, 12);
  return (await unwrapNoteKey(TACET, 'jr1w.' + b64(p), pass, salt)) === null;
})());
// 短 payload 鍛造（60B：iv+ct(hex32假 noteKey)）→ null：openNoteKey 嚴格長度檢的可觀察承載
//（僅 hexToBytes fail-closed 擋不住「合法 hex 的假 32B 金鑰」——長度檢獨立承載）。
await A('鍛造 60B payload（合法 hex 32B 假 noteKey，帶 AAD）→ null（openNoteKey 嚴格 92B 長度檢＋rawHex 64B 長度雙層——P1b 同摘才翻）', await (async () => {
  const kekC = await craftKek;
  const ivC = crypto.getRandomValues(new Uint8Array(12));
  const ctC = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv: ivC, additionalData: F_AAD }, kekC, enc.encode('ab'.repeat(16)) as BufferSource));
  const p = new Uint8Array(12 + ctC.byteLength); p.set(ivC, 0); p.set(ctC, 12);
  return (await unwrapNoteKey(TACET, 'jr1w.' + b64(p), pass, salt)) === null;
})());
await A('encryptWithKey 產物餵 unwrap（長度恆不符 60B）→ null（短 payload 鍛造面對照）', await (async () => {
  const kekC = await craftKek;
  const short = await encryptWithKey(kekC, 'ab'.repeat(16), 'notekey'); // iv12+ct48 = 60B ≠ 92B
  return (await unwrapNoteKey(TACET, 'jr1w.' + short, pass, salt)) === null;
})());
// guest 空 identity 自洽密文面（P5 的行為承載）：手工以 K_u(prefix‖'') 造密文——
// 舊碼（守衛缺席）下 deriveGuestKey('')＝同一把「空帳號金鑰」→ 解開＝NON-NULL 假相；
// 新契約下解密面守衛先擋＝null。這是解密面守衛唯一真咬的行為向量。
await A('guest 空 identity 自洽密文 → decryptNote null（「空帳號金鑰」整族拒絕＝解密面守衛承載）', await (async () => {
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', enc.encode('tacet-note-u1')));
  const kuEmpty = await crypto.subtle.importKey('raw', digest, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
  const cipherEmpty = 'jr1g.' + await encryptWithKey(kuEmpty, note, 'noteId:n1');
  return (await decryptNote(TACET_GUESTOK, makeHeldKey(), cipherEmpty, 'noteId:n1', emptyIdp)) === null;
})());
// 錯誤碼語意分離：空 PIN ≠ 未配置；jr3d 兩 case 同碼分流
await A('wrapNoteKeyDual 空 PIN → ERR_PIN_EMPTY（非 NOT_CONFIGURED）', await (async () => {
  try { await wrapNoteKeyDual(TACET2, noteKey, passD, ''); return false; } catch (e) { return (e as Error).message === 'ERR_PIN_EMPTY'; }
})());
await A('wrapNoteKeyDual 空 PIN 全形空白正規化後 → ERR_PIN_EMPTY', await (async () => {
  try { await wrapNoteKeyDual(TACET2, noteKey, passD, '　'); return false; } catch (e) { return (e as Error).message === 'ERR_PIN_EMPTY'; }
})());
await A('wrapNoteKeyDual 未配置 wrapDual → ERR_DUAL_NOT_CONFIGURED（契約不變）', await (async () => {
  try { await wrapNoteKeyDual(TACET, noteKey, passD, pinD); return false; } catch (e) { return (e as Error).message === 'ERR_DUAL_NOT_CONFIGURED'; }
})());
await A('wrapNoteKeyDual3 空 PIN → ERR_PIN_EMPTY（兩 case 同碼分流）', await (async () => {
  try { await wrapNoteKeyDual3(TACET3, noteKey, passD, ''); return false; } catch (e) { return (e as Error).message === 'ERR_PIN_EMPTY'; }
})());
await A('wrapNoteKeyDual3 未配置 wrapDual3 → ERR_JR3W_NOT_CONFIGURED（契約不變）', await (async () => {
  try { await wrapNoteKeyDual3({}, noteKey, passD, pinD); return false; } catch (e) { return (e as Error).message === 'ERR_JR3W_NOT_CONFIGURED'; }
})());
// PH1 鹽注入：預設舊值零行為變更
await A('derivePh1Argon 預設鹽零行為變更（同 pass 同值）',
  (await derivePh1Argon('probe-determinism-pass-42')) === ph1v2a);
await A('derivePh1Argon 預設分支源碼面 = encode(PH1_V2_SALT)（鹽預設單一真相錨；同-pass 同值斷言對預設值漂移無承載力）',
  /saltArg \?\? new TextEncoder\(\)\.encode\(PH1_V2_SALT\)/.test(await srcOf('../src/client/argon2.ts')));
await A('derivePh1Argon 自選鹽 → 不同派生值', (await derivePh1Argon('probe-determinism-pass-42', new Uint8Array(12))) !== ph1v2a);
await A('derivePh1Argon 自選鹽 hex64 形', /^[0-9a-f]{64}$/.test(await derivePh1Argon('x', new Uint8Array(12))));
await A('PH1_V2_SALT re-export 在場（index barrel；其他產品可見可注入同源鹽）', PH1_V2_SALT === 'tacet-ph1-v1');
// index barrel 新匯出：clearLocalWrap/buildBindPayload（「缺匯出」條誤差已校正——以閘承載）
await A('index barrel 匯出 clearLocalWrap/buildBindPayload', await (async () => {
  const src = await import('../src/index.ts');
  return typeof src.clearLocalWrap === 'function' && typeof src.buildBindPayload === 'function';
})());
// PinLockConfig 死欄退場：型別面真齒＝excess-property 探針（
// 舊形 typeof cfg==='object' 恆真空轉——實測校正；行號帳由毒化 tsc 輸出承載
// 而非註解寫死——新增段推移行號＝註解行號帳漂移）：required 復活形＝TS2741（PINLOCK
// 常數面）＋TS2345（未配置兩案），optional 復活形＝舊形探針未帶該欄＝excess-property 檢照不到＝tsc 0 綠——robust 形＝pristine 就在探針字面量帶 `noteKeyExtractable:
// undefined as never`＋前置 @ts-expect-error：欄位復活任何形（required/optional/false 字面量）都多出待位錯誤＝TS2578 紅；
// pristine 態錯誤恰由 expect-error 吸收＝全 repo tsc 0 綠（探針字面量缺 false 形欄不另生錯＝零加值面除名）。
// 本面綠態＝core+tacet 摘欄後編譯綠。@ts-expect-error 常駐在場（robust 形，見上註）；pristine 態恰由其吸收。
// @ts-expect-error — 死欄退場待位錯誤面（pristine 恰此一待位錯由本指令吸收；欄位復活任何形＝本指令反噬 TS2578＝P12 案紅）
const _cfgProbe: PinLockConfig = { pinLock: 'jr1p.', pinLockSaltPrefix: 'p:', pinLockAad: 'notekey-pinlock', noteKeyExtractable: undefined as never };
void _cfgProbe;
// 壞 b64 面向量（openNoteKey 誠實契約「任何不符恆回 null 不拋」的可觀察承載）：
await A('鍛造壞 base64 面字符 → unwrapNoteKey null（openNoteKey unb64 拋點吞收＝不拋契約；家族面毒化形＝頂層 crash，本面包 try/catch 收乾淨 ✗）', await (async () => {
  try {
    return (await unwrapNoteKey(TACET, 'jr1w.' + '!!not-base64!!', pass, salt)) === null;
  } catch { return false; } // 吞收契約破形（本體或呼叫端漏 catch）＝本面 false 紅，非 runner crash
})());
await A('openNoteKey 直接呼叫：壞 base64 → null 不拋（本體吞收點）', await (async () => {
  const kekC = await craftKek;
  return (await openNoteKey('jr1w.' + '!!not-base64!!', kekC, 'notekey', 'jr1w.')) === null;
})());

//── 13-3. 發行 tarball 治理面（外審 #7 的封閉集承載——open-card-pr.sh 摘除的 tarball 面對位）──
//（pack 驗證讀 package.json files 白名單——npm 不可用環境 = 顯性 SKIP 形自守衛，非 silent true）
await A('[22] 發行 tarball 零 open-card-pr.sh＋scripts 摘除——dist-only 發行（治理掃蕩面——pack 白名單逐檔對帳：scripts/ 零在場，0.3.4 起閘與產生器恆 repo 樹面），pack 不可用 = SKIP 顯形', await (async () => {
  try {
    const cp132 = (globalThis as unknown as { process?: { getBuiltinModule?: (id: string) => { execFileSync?: (c: string, a: string[], o: Record<string, unknown>) => { toString(enc: string): string } } } }).process?.getBuiltinModule?.('node:child_process');
    if (!cp132?.execFileSync) return false; // 自守衛：缺席＝顯性 FAIL（非 silent true）
    const out132 = cp132.execFileSync('npm', ['pack', '--json', '--dry-run'], { cwd: new URL('..', import.meta.url).pathname, encoding: 'buffer', timeout: 120000 });
    const j132 = JSON.parse(out132.toString('utf8')) as { files?: { path: string }[] }[];
    const files132 = (j132[0]?.files ?? []).map((f) => f.path);
    const g132 = files132.filter((p) => p === 'scripts/open-card-pr.sh' || p.startsWith('scripts/'));
    return files132.length > 0 && !files132.includes('scripts/open-card-pr.sh') && g132.length === 0;
  } catch { return false; }
})());

// ── 14. 效能形契約（零行為變更——輸出 byte 等價是合約；錨面咬「形」） ──
//
// 效能批的閘承載物理：執行時間不能進閘（機器相依）——咬「並行形在場＋串行殘留歸零」
// 靜態錨＋「Argon 串行刻意保留」負向＋b64 輸出等價行為面＋Max-Age/sideEffects 字面＋
// ikm 組裝序行為向量（KAT14 凍結 blob）。執行帳（node 26.8.1 實測，2026-10-04）：
// buildBindPayload 串行 133-152ms→並行 68-84ms；dual 串行 234→並行 179ms median；
// b64 4MiB 132-181ms→18ms。瀏覽器實測 222ms→27ms。

};
secOpen(14, '[14] 效能形契約（buildBindPayload 並行／b64 分塊／argon 禁並行／CORS Max-Age／sideEffects）'); if (secEnter(14)) {

const noteCryptoSrc14 = await srcOf('../src/client/note-crypto.ts');
const argon2Src14 = await srcOf('../src/client/argon2.ts');
const corsSrc14 = await srcOf('../src/server/cors.ts');
await A('[14] buildBindPayload 兩段共用 Promise.all 並行錨（wrapNoteKey＋wrapNoteKeyWithRecToken）',
  /await Promise\.all\(\[\r?\n\s*wrapNoteKey\(cfg, noteKey, passphrase\),\r?\n\s*wrapNoteKeyWithRecToken\(cfg, noteKey, recToken, identity\)/.test(noteCryptoSrc14));
await A('[14] deriveKek2 輸入順序錨（pass 段 raw 收口形＋Promise.all 相鄰形——O2 毒形即本錨翻面）',
  /await Promise\.all\(\[\r?\n\s*derivePbkdf2Bits\(passphrase, salt1, PBKDF2_ITERATIONS\),\r?\n\s*derivePbkdf2Bits\(pin,/.test(noteCryptoSrc14));
await A('[14] deriveKek2Argon 正向串行錨（pass/pin 兩段 deriveArgon2id 串行在場）',
  /const passBits = await deriveArgon2id\(/.test(argon2Src14) && /const pinBits = await deriveArgon2id\(/.test(argon2Src14));
await A('[14] argon2 destructure 並行形歸零（舊串行面對稱收口——防逆向回歸）',
  argon2Src14.split('const [passBits, pinBits] = await Promise.all([').length === 1);
await A('[14] buildBindPayload 舊串行形歸零（await wrapNoteKeyWithRecToken 串行殘留）',
  !noteCryptoSrc14.includes('await wrapNoteKeyWithRecToken'));
await A('[14] deriveKek2 舊串行形歸零（串行 passBits 殘留）',
  !/const passBits = await derivePbkdf2Bits/.test(noteCryptoSrc14));
// 並行錨升左手側——destructure 與 Promise.all 相鄰形恰一，對調滑接（pin‖pass）
// 即 RED（RHS 指令序不變＝原本體並行錨不動，兩錨分工：RHS 面／組件序面）。
await A('[14] deriveKek2 destructure 左手側恰一（const [passBits, pinBits] ＋ Promise.all 相鄰形——swap 滑接即 RED）',
  noteCryptoSrc14.split('const [passBits, pinBits] = await Promise.all([').length === 2);
// 行為面：逐值凍結 jr2w. blob（手工 pristine 組裝＝passBits@0‖pinBits@32 序）——
// destructure 對調滑接產 pin‖pass ikm＝本 blob 不可解（pristine 自解
// true／互解 null 雙向一手實證）。凍結定值自足：
// salt1 'a1'×16／pinSalt 0xb2+i×16／iv 0x44+i×12／raw 'c3'×32／pass/pin 明寫——重放＝按定值
// 重建 KEK2（HKDF info 'journal-kek2-v1:jr2w.'、aad 'notekey2'）比對 unwrap=raw。
const KAT14 = {
  blob: 'jr2w.srO0tba3uLm6u7y9vr/AwURFRkdISUpLTE1OTy8+hmx+AhMYCgPVBH1Q1q1UnjPF9uvN/ie4DoYqh4LGkMTHvHDy/Sku/lMRvoRWfuqSuIlX0rEpVU8HfMajsaYtzaz1zHFQELEIuzTsM6+S',
  salt1: 'a1'.repeat(16),
  pass: 'correct-horse-battery-staple-42',
  pin: '482913',
  raw: 'c3'.repeat(32), // 計算式構造（手打對數面禁止——首跑 1 FAIL 即手打 raw 對數錯的實證）
};
await A('[14] jr2w. ikm 組裝序行為向量（凍結 blob unwrap=raw——destructure 對調滑接不可解）',
  (async () => {
    const k = await unwrapNoteKeyDual(TACET2, KAT14.blob, KAT14.pass, KAT14.pin, KAT14.salt1);
    if (k === null) return false;
    return hex(new Uint8Array(await crypto.subtle.exportKey('raw', k))) === KAT14.raw;
  })());
await A('[14] argon 側禁並行警示在場（deriveKek2Argon 串行刻意——hash-wasm 共享記憶體池）',
  /禁並行/.test(argon2Src14) && !argon2Src14.includes('await Promise.all'));
await A('[14] b64 分塊 apply 錨＋舊逐位元組形歸零（fromCharCode(bytes[i]) 殘留）',
  noteCryptoSrc14.includes('String.fromCharCode.apply(null, bytes.subarray(i, i + 8192)') &&
  !noteCryptoSrc14.includes('String.fromCharCode(bytes[i])'));
// b64 行為面：分塊後輸出必逐位元組等價（本閘起手 b64 是獨立複製＝黃金對照）；邊界尺寸
//（0/1/7/8191/8192/8193）咬窗緣、65539 非 8192 倍數咬長尾、4MiB 咬分塊多輪＋unb64 全往返。
const b64Ref14 = (bytes: Uint8Array): string => {
  let bin = '';
  for (let i = 0; i < bytes.byteLength; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
};
{
  let boundsEq = true;
  for (const size of [0, 1, 7, 8191, 8192, 8193]) {
    const buf = new Uint8Array(size);
    for (let i = 0; i < size; i++) buf[i] = (i * 7 + 3) & 0xff;
    if (modB64(buf) !== b64Ref14(buf)) boundsEq = false;
  }
  await A('[14] b64 輸出等價：邊界尺寸 0/1/7/8191/8192/8193 逐位元組對照', boundsEq);
}
await A('[14] b64 輸出等價：65539（非 8192 倍數長尾）逐位元組對照', (() => {
  const buf = new Uint8Array(65539);
  for (let i = 0; i < buf.length; i++) buf[i] = (i * 13 + 5) & 0xff;
  return modB64(buf) === b64Ref14(buf);
})());
await A('[14] b64 輸出等價：4MiB 多區塊＋unb64 roundtrip 逐位元組',
  (() => {
    const buf = new Uint8Array(4 * 1024 * 1024);
    for (let i = 0; i < buf.length; i++) buf[i] = i & 0xff;
    const s = modB64(buf);
    if (s !== b64Ref14(buf)) return false;
    const back = unb64Mod(s);
    if (back.byteLength !== buf.byteLength) return false;
    for (let i = 0; i < buf.length; i++) if (back[i] !== buf[i]) return false;
    return true;
  })());
await A('[14] CORS_HEADERS 帶 Access-Control-Max-Age（preflight 快取 86400）',
  CORS_HEADERS['Access-Control-Max-Age'] === '86400' && /'Access-Control-Max-Age': '86400'/.test(corsSrc14));
await A('[14] CORS 其餘三頭零變（ACAO *／Methods GET, POST, OPTIONS／Headers Content-Type, Authorization）',
  CORS_HEADERS['Access-Control-Allow-Origin'] === '*' &&
  CORS_HEADERS['Access-Control-Allow-Methods'] === 'GET, POST, OPTIONS' &&
  CORS_HEADERS['Access-Control-Allow-Headers'] === 'Content-Type, Authorization');
await A('[14] corsResponse 仍完整轉發四頭（corsResponse 面帶 Max-Age）',
  (() => {
    const h = new Headers({ 'x-probe': '1' });
    const out = corsResponse(new Response('ok', { headers: h }));
    return Object.entries(CORS_HEADERS).every(([k, v]) => out.headers.get(k) === v) && out.headers.get('x-probe') === '1';
  })());
{
  const fsPkg14 = (globalThis as unknown as {
    process?: { getBuiltinModule?: (id: string) => { readFileSync?: (p: string, enc: string) => string } | undefined };
  }).process?.getBuiltinModule?.('node:fs');
  const pkg14 = JSON.parse(fsPkg14!.readFileSync!(new URL('../package.json', import.meta.url).pathname, 'utf8')) as { sideEffects?: boolean; version: string };
  await A('[14] package.json sideEffects:false（tree-shake server 模組＋BIP39 詞表）', pkg14.sideEffects === false);
  // sideEffects 前提：src 標目 **遞迴** 枚舉（硬編碼清單退場——新模組
  // 自動入掃），頂層語句白名單化＋**宣告行初始化式呼叫面檢查**（const x = fn() 形＝執行點；
  // Object.freeze(...)/純常數結構白名單——wordlist.ts:7 即此形）。
  await A('[14] sideEffects 前提：src 頂層零副作用語句＋宣告行初始化式零裸呼叫（Object.freeze 白名單）',
    await (async () => {
      const fs14 = (globalThis as unknown as {
        process?: { getBuiltinModule?: (id: string) => { readFileSync?: (p: string, enc: string) => string; readdirSync?: (p: string) => string[] } | undefined };
      }).process?.getBuiltinModule?.('node:fs');
      if (!fs14?.readFileSync || !fs14?.readdirSync) return false;
      const urlOf = (p: string) => new URL(`../${p}`, import.meta.url).pathname;
      const listTs = (dir: string): string[] => fs14.readdirSync!(urlOf(dir)).flatMap((e: string) => {
        const full = `${dir}/${e}`;
        let isDir = false;
        try { fs14.readdirSync!(urlOf(full)); isDir = true; } catch { isDir = false; }
        if (isDir) return listTs(full);
        return e.endsWith('.ts') ? [full] : [];
      });
      const files = listTs('src');
      if (files.length < 12) return false; // 枚舉自守衛：src 樹不該少於既有 12 模組
      let offenders = 0;
      for (const f of files) {
        const lines = fs14.readFileSync!(urlOf(f), 'utf8').split('\n');
        for (const line of lines) {
          if (/^[a-zA-Z(/{\[]/.test(line)) {
            // 頂層語句白名單：import/export＋註解＋純宣告（const/let/var/function/async/
            // interface/type/enum/class/declare）——其餘字母開頭頂層＝執行面 side effect。
            if (/^(import\b|export\b|\/\*\*|\*|\/\/|const\b|let\b|var\b|function\b|async\b|interface\b|type\b|enum\b|class\b|declare\b)/.test(line)) {
              // 宣告行初始化面：const x = <呼叫形>()＝模組載入即執行（缺口面）。
              // 白名單：Object.freeze（純凍結常數）。其餘呼叫形初始化＝offender。
              if (/^(const\b|let\b|var\b|export const\b).*=.*\b[A-Za-z_$][\w$]*\(\s*[^)]/.test(line) &&
                  !/Object\.freeze\(/.test(line)) offenders++;
            } else offenders++;
          }
        }
      }
      return offenders === 0;
    })());
}

// ── 15. 密語正規化 v3 世代（normalizePassphrase＋jr4w./jr4d.＋PH1 v3） ──
//
// 帶內版本化母型實例：密語 KEK 輸入契約改變（raw → normalizePassphrase NFKC-only）＝新前綴。
// 命名兩軸分離：「v3 家族」＝PH1 規格代（derivePh1ArgonV3）；前綴數字軸 jr4w./jr4d.
// ＝KDF 世代代（jr1w→jr2w→jr3w→jr4w，README 家族表對照）。舊家族（jr1w./jr2w./jr3w./jr3d.）
// 函式體零改＝raw 契約永久不變——本節同字面雙家族對照向量（ＰＡＳＳ１２x／PASS12x）就是
// 「免換前綴合約證明」的承載面：同組字串在舊家族恆異 KEK（raw 直派生）、在 v3 家族恆同 KEK（NFKC 收容）。

};
secOpen(15, '[15] 密語正規化 v3 世代（normalizePassphrase／jr4w.／jr4d.／PH1 v3）'); if (secEnter(15)) {

const noteCryptoSrc15 = await srcOf('../src/client/note-crypto.ts');
const argon2Src15 = await srcOf('../src/client/argon2.ts');
const passD4_NFKC = normalizePassphrase(passD4); // 與 passD 恆等（NFKC 收容）——P2 毒化翻面本體（毒形即收口形計數錨翻＋毒翻 = NFKC-effective 帳面翻，雙承載）

// 函式契約面（單一真相本體：normalizePassphrase 與 normalizePin 並存不混）
await A('normalizePassphrase NFKC 契約：全形收容（ｐａｓｓ=pass）', normalizePassphrase('ｐａｓｓ') === 'pass');
await A('normalizePassphrase NFKC 契約：結合序列合成（カ+U+3099=ガ——NFD/NFC 裝置差收容）',
  normalizePassphrase('カ\u3099x') === 'ガx');
await A('normalizePassphrase 分離向量一：不 trim（首尾空白保留）', normalizePassphrase(' pass ') === ' pass ');
await A('normalizePassphrase 分離向量二：大小寫恆異（大小寫摺疊禁絕——大小寫差＝不同 KEK/ph2）',
  normalizePassphrase('PaSs') === 'PaSs' && normalizePassphrase('PaSs') !== normalizePassphrase('pass') && normalizePassphrase('PaSs') !== normalizePassphrase('PASS'));
await A('normalizePassphrase 與 normalizePin 契約並存不混（同輸入兩形＝兩輸出）',
  normalizePin(' Ｐｉｎ42 ') === 'pin42' && normalizePassphrase(' Ｐｉｎ42 ') === ' Pin42 ');

// jr4w. 單因子（v3 密語）roundtrip
const w4 = await wrapNoteKey4(TACET4, noteKey, pass4);
await A('wrapped 前綴 jr4w.', w4.wrapped.startsWith('jr4w.'));
await A('jr4w salt = 16B hex', /^[0-9a-f]{32}$/.test(w4.salt));
const unwrapped4 = await unwrapNoteKey4(TACET4, w4.wrapped, pass4, w4.salt);
await A('jr4w unwrap 等值 noteKey（extractable 再 export）',
  unwrapped4 !== null && hex(new Uint8Array(await crypto.subtle.exportKey('raw', unwrapped4))) === origRaw);
await A('jr4w 正規化等價：ASCII wrap → 全形 unwrap（unwrap 入口 NFKC 承載）', (await unwrapNoteKey4(TACET4, w4.wrapped, 'ｖ３－ｇｅｎｅｒａｔｉｏｎ－ｐａｓｓｐｈｒａｓｅ－４２', w4.salt)) !== null);
const w4Nfd = await wrapNoteKey4(TACET4, noteKey, 'カ\u3099ｘｙ');
await A('jr4w NFKC 等價：NFD 形 wrap → NFC 形 unwrap', (await unwrapNoteKey4(TACET4, w4Nfd.wrapped, 'ガxy', w4Nfd.salt)) !== null);
const w4Case = await wrapNoteKey4(TACET4, noteKey, 'V3-Generation-Pass-42');
await A('jr4w raw 大小寫不折疊（v3 契約只收容寫法差，不收大小寫差）',
  (await unwrapNoteKey4(TACET4, w4Case.wrapped, 'v3-generation-pass-42', w4Case.salt)) === null);
const w4Sp = await wrapNoteKey4(TACET4, noteKey, ' spaced pass ');
await A('jr4w raw 首尾空白為不同密語（不 trim 契約家族面）',
  (await unwrapNoteKey4(TACET4, w4Sp.wrapped, 'spaced pass', w4Sp.salt)) === null);
await A('jr4w 錯 pass → null', (await unwrapNoteKey4(TACET4, w4.wrapped, 'wrong-passphrase', w4.salt)) === null);
await A('jr4w 錯 salt → null', (await unwrapNoteKey4(TACET4, w4.wrapped, pass4, 'ab'.repeat(16))) === null);

// jr4d. 雙因子（v3 密語＋PIN 照舊）——wrap 端吃全形（NFKC 載體），unwrap 端兩向都咬
await A('dual4 前綴 jr4d.', dual4.wrapped.startsWith('jr4d.'));
await A('dual4 salt1 = 16B hex', /^[0-9a-f]{32}$/.test(dual4.salt));
const unwrappedD4 = await unwrapNoteKeyDual4(TACET4, dual4.wrapped, passD, pinD, dual4.salt);
const dual4NfkEq = unwrappedD4 !== null
  && hex(new Uint8Array(await crypto.subtle.exportKey('raw', unwrappedD4))) === origRaw; // 全形 wrap → NFKC 形：unwrap 真救回（null 恆 false＝normalize 摘除不可藏）
await A('dual4 unwrap 等值 noteKey（extractable 再 export；全形 wrap 面 NFKC 等價自證——not-null 恆 false 恆真盲區免疫）', dual4NfkEq);
const dual4a = await wrapNoteKeyDual4(TACET4, noteKey, passD, pinD); // ASCII NFKC 慣用形 wrap（passD＝passD4 的 NFKC 位——上式自證）
const dual4NfkRev = dual4a !== null && (await unwrapNoteKeyDual4(TACET4, dual4a.wrapped, passD4, pinD, dual4a.salt)) !== null; // ASCII 包 → 全形解（修真向：feed passD4；無 NFKC 即 null）
await A('dual4 pass 段 NFKC 反向等價（ASCII wrap → 全形 unwrap；PIN 段契約不動）', dual4NfkRev === true);
await A('dual4 PIN 大小寫不敏感（normalizePin 契約 v3 世代照舊）', (await unwrapNoteKeyDual4(TACET4, dual4.wrapped, passD, '2580AB', dual4.salt)) !== null);
await A('dual4 PIN 全形 NFKC 等價', (await unwrapNoteKeyDual4(TACET4, dual4.wrapped, passD, '２５８０ＡＢ', dual4.salt)) !== null);
await A('dual4 錯 PIN → null', (await unwrapNoteKeyDual4(TACET4, dual4.wrapped, passD, '999999', dual4.salt)) === null);
await A('dual4 空 PIN → null（unwrap 面）', (await unwrapNoteKeyDual4(TACET4, dual4.wrapped, passD, '', dual4.salt)) === null);
await A('wrapNoteKeyDual4 空 PIN → ERR_PIN_EMPTY（非 NOT_CONFIGURED——分流語意 v3 世代照舊）', await (async () => {
  try { await wrapNoteKeyDual4(TACET4, noteKey, passD, ''); return false; } catch (e) { return (e as Error).message === 'ERR_PIN_EMPTY'; }
})());
await A('dual4 payload 嚴格 108B（截短 → null——鹽內嵌族 own 檢查在場）', await (async () => {
  try {
    const short = new Uint8Array(107);
    crypto.getRandomValues(short);
    let bin = '';
    for (let i = 0; i < short.byteLength; i++) bin += String.fromCharCode(short[i]);
    return (await unwrapNoteKeyDual4(TACET4, 'jr4d.' + btoa(bin), passD, pinD, dual4.salt)) === null;
  } catch { return false; }
})());
await A('dual4 pass 段大小寫與空白恆異（不摺疊不 trim——v3 契約 unwrap 側真行為面）',
  (await unwrapNoteKeyDual4(TACET4, dual4.wrapped, 'DUAL-FACTOR-PASSPHRASE-42', pinD, dual4.salt)) === null
  && (await unwrapNoteKeyDual4(TACET4, dual4.wrapped, passD + ' ', pinD, dual4.salt)) === null);
await A('jr4d unwrap 配置面 {wrapDual4 有、pinSalt3Prefix 無} → null（家族守衛雙腿各自承載）',
  (await unwrapNoteKeyDual4({ wrapDual4: 'jr4d.' }, dual4.wrapped, passD, pinD, dual4.salt)) === null);

// 同字面兩家族對照（帶內版本化本質向量）：ＰＡＳＳ１２x／PASS12x
const fwPass15 = 'ＰＡＳＳ１２x';
const asciiPass15 = 'PASS12x';
await A('[15] NFKC 契約向量（fwPass15 ＝ asciiPass15 的 NFKC-effective 全形——self-proving 錨：字面漂移即本面 RED）',
  normalizePassphrase(fwPass15) === asciiPass15);
const w4fw = await wrapNoteKey4(TACET4, noteKey, fwPass15);
await A('jr4w 全形/ASCII 同密語（NFKC 收容）', (await unwrapNoteKey4(TACET4, w4fw.wrapped, asciiPass15, w4fw.salt)) !== null);
const w3fw = await wrapNoteKey3(TACET3, noteKey, fwPass15); // 舊家族 raw 對照組（同字面）
await A('jr3w 全形 wrap 照解（舊家族 raw 契約——全形字面恆可解）', (await unwrapNoteKey3(TACET3, w3fw.wrapped, fwPass15, w3fw.salt)) !== null);
await A('jr3w 拒收 normalized 慣用形（舊家族零正規化——帶內版本化「契約面永不變」承載）', (await unwrapNoteKey3(TACET3, w3fw.wrapped, asciiPass15, w3fw.salt)) === null);
await A('jr4w unwrap 拒收 jr3w 字串（家族隔離；wrap3 未配置面）', (await unwrapNoteKey4(TACET4, w3.wrapped, pass, w3.salt)) === null);
await A('jr3w unwrap 拒收 jr4w 字串（家族隔離——wrap3 在場、payload 前綴不符恆 null）',
  (await unwrapNoteKey3(TACET3, w4.wrapped, pass4, w4.salt)) === null);
await A('jr3d payload 餵 jr4d 路徑 → null（家族隔離）', (await unwrapNoteKeyDual4(TACET4, dual3.wrapped, passD, pinD, dual3.salt)) === null);
await A('jr4d payload 餵 jr3d 路徑 → null（家族隔離）', (await unwrapNoteKeyDual3(TACET3, dual4.wrapped, passD, pinD, dual4.salt)) === null);

// 跨前綴隔離：jr4w.↔jr1w. 双向（PBKDF2 族面——鹽外置同構家族跨世代隔離；jr3↔jr4 面在下方 jr3d/jr4d 兩案）
await A('jr4w unwrap 拒收 jr1w 字串（家族隔離——raw 世代 payload 餵 v3 路徑）',
  (await unwrapNoteKey4(TACET4, wrapped, pass, salt)) === null);
await A('jr1w unwrapNoteKey 拒收 jr4w 字串（家族隔離——v3 payload 餵 raw 世代路徑）',
  (await unwrapNoteKey(TACET2, w4.wrapped, pass4, w4.salt)) === null);

// 舊家族凍結向量（PBKDF2 族面）：jr1w./jr2w. 契約面永不變——全形字面 raw 恆解、normalized 慣用形恆拒
//（帶內版本化承載與 jr3w. 對照組同構；jr3 面雙案在上方 fwPass15 三案）
const old1fw = await wrapNoteKey(TACET, noteKey, fwPass15);
await A('jr1w 凍結（raw 契約）：全形 wrap 照解（raw 字面恆可解）',
  (await unwrapNoteKey(TACET, old1fw.wrapped, fwPass15, old1fw.salt)) !== null);
await A('jr1w 凍結：normalized 慣用形解 → null（不隨 v3 正規化——帶內版本化）',
  (await unwrapNoteKey(TACET, old1fw.wrapped, asciiPass15, old1fw.salt)) === null);
const old2fw = await wrapNoteKeyDual(TACET2, noteKey, fwPass15, pinD);
await A('jr2w 凍結（pass 段 raw 契約）：normalized 解 → null（pin 段 normalizePin 契約不動）',
  (await unwrapNoteKeyDual(TACET2, old2fw.wrapped, asciiPass15, pinD, old2fw.salt)) === null);
await A('jr2w 凍結：全形 wrap 照解（raw 字面恆可解）',
  (await unwrapNoteKeyDual(TACET2, old2fw.wrapped, fwPass15, pinD, old2fw.salt)) !== null);
// 未配置拒絕（opt-in 鐵律 v3 世代照舊）
await A('未配置 wrap4 → wrapNoteKey4 拒絕', await (async () => { try { await wrapNoteKey4({}, noteKey, pass4); return false; } catch (e) { return (e as Error).message === 'ERR_JR4W_NOT_CONFIGURED'; } })());
await A('未配置 wrapDual4 → wrapNoteKeyDual4 拒絕（ERR_JR4D_NOT_CONFIGURED——錯誤碼語意分離）', await (async () => { try { await wrapNoteKeyDual4({}, noteKey, passD, pinD); return false; } catch (e) { return (e as Error).message === 'ERR_JR4D_NOT_CONFIGURED'; } })());
await A('未配置 wrap4 → unwrap 拒收 jr4w', (await unwrapNoteKey4({ wrapDual4: 'jr4d.' }, w4.wrapped, pass4, w4.salt)) === null);

// PH1 v3（normalizePassphrase 派生＋新鹽域）
const ph1v3a = await derivePh1ArgonV3('probe-v3-pass-42');
await A('ph1v3 確定性（同 pass 兩跑逐位元同）', ph1v3a === (await derivePh1ArgonV3('probe-v3-pass-42')));
await A('ph1v3 hex64 形', /^[0-9a-f]{64}$/.test(ph1v3a));
await A('ph1v3 NFKC 等價（全形=NFKC 形同 ph2——PH2 UNIQUE 契約面）', (await derivePh1ArgonV3('ｐｒｏｂｅ－ｖ３－ｐａｓｓ－４２')) === ph1v3a);
await A('ph1v3 大小寫恆異（不分大小寫＝不同 ph2）', (await derivePh1ArgonV3('PROBE-V3-PASS-42')) !== ph1v3a);
await A('ph1v3 空白恆異（不 trim＝不同 ph2）', (await derivePh1ArgonV3(' probe-v3-pass-42 ')) !== ph1v3a);
await A('ph1v3 ≠ v2 形（同字面不同值——鹽域世代分離）', ph1v3a !== (await derivePh1Argon('probe-v3-pass-42')));
await A('PH1_V3_SALT = "tacet-ph1-v2"（鹽域值代沿 PH1_V2_SALT 先例；與 v2 鹽域及包裹鹽前綴零重疊）',
  PH1_V3_SALT === 'tacet-ph1-v2' && (PH1_V3_SALT as string) !== PH1_V2_SALT && !PH1_V3_SALT.startsWith('tacet-note') && !PH1_V3_SALT.startsWith('tacet-pinlock'));
await A('derivePh1ArgonV3 預設分支源碼面 = encode(PH1_V3_SALT)（鹽預設單一真相錨；同 v2 母型）',
  /saltArg \?\? new TextEncoder\(\)\.encode\(PH1_V3_SALT\)/.test(argon2Src15));
await A('derivePh1ArgonV3 自選鹽 → 不同派生值（saltArg 慣例）',
  (await derivePh1ArgonV3('probe-v3-pass-42', new Uint8Array(12))) !== ph1v3a);
await A('derivePh1Argon v2 預設零動（raw 契約——舊世代派生面零變更）', (await derivePh1Argon('probe-determinism-pass-42')) === ph1v2a);

// 源碼結構面（帶內版本化「舊家族零改」的錨）
await A('[15] normalizePassphrase 本體＝單行 NFKC（三面單一真相——函式體禁夾帶 trim/toLowerCase）',
  /export function normalizePassphrase\(passphrase: string\): string \{\r?\n  return passphrase\.normalize\('NFKC'\);\r?\n\}/.test(noteCryptoSrc15));
await A('[15] 舊家族 KEK 派生 raw 面守衛（deriveKekArgon(passphrase 恰 2＝jr3w wrap/unwrap；deriveInput 形恰 2＝jr4w 兩面）',
  argon2Src15.split('deriveKekArgon(passphrase, salt)').length === 3
  && argon2Src15.split('deriveKekArgon(deriveInput(passphrase)').length === 3);
await A('[15] deriveKek2Argon 零改（共用派生本體不吃 normalize——kekk2Argon 簽名與 body 兩錨在場）',
  /async function deriveKek2Argon\(/.test(argon2Src15) && /const passBits = await deriveArgon2id\(passphrase,/.test(argon2Src15));
await A('[15] jr4w/jr4d 入口 normalize 走 deriveInput 收口（兩面恰 2——normalize 形歸零非旁路；正規化禁進共用本體）',
  argon2Src15.split('deriveKek2Argon(cfg, deriveInput(passphrase)').length === 3
  && argon2Src15.split('deriveKekArgon(deriveInput(passphrase)').length === 3
  && argon2Src15.split('deriveArgon2id(\n    deriveInput(passphrase)').length === 2
  && !argon2Src15.includes('deriveKekArgon(normalizePassphrase(passphrase'));
await A('[15] deriveKek2Argon HKDF info 參數化（jr3d/jr4d 域由呼叫端帶入——本體 hardcoded info 域殘留=0）',
  /hkdfInfo: string,/.test(argon2Src15)
  && argon2Src15.split("deriveKek2Argon(cfg, passphrase, pinNorm, salt1, pinSalt, 'journal-kek2-v1:' + cfg.wrapDual3)").length === 3
  && argon2Src15.split("deriveKek2Argon(cfg, deriveInput(passphrase), pinNorm, salt1, pinSalt, 'journal-kek2-v1:' + cfg.wrapDual4)").length === 3
  && !argon2Src15.includes("encode('journal-kek2-v1:' + cfg.wrapDual3)"));

// barrel 匯出面
await A('index barrel 匯出 v3 世代七識別字（normalizePassphrase／jr4 家族四／derivePh1ArgonV3／PH1_V3_SALT）', await (async () => {
  const src = await import('../src/index.ts');
  return typeof src.normalizePassphrase === 'function' && typeof src.wrapNoteKey4 === 'function'
    && typeof src.unwrapNoteKey4 === 'function' && typeof src.wrapNoteKeyDual4 === 'function'
    && typeof src.unwrapNoteKeyDual4 === 'function' && typeof src.derivePh1ArgonV3 === 'function'
    && src.PH1_V3_SALT === 'tacet-ph1-v2';
})());

// ── 決議 ────────────────────────────────────────────────────────────────────

// ── 16. 常駐毒化矩陣（自帶——對真模組行為斷言的毒化證據隨每執行重建） ──
//
// 母型（閘常駐毒化面）：對 /tmp 拷貝樹做突變後重跑同一組行為斷言——
// 「毒化態恰翻面」meta 斷言承載外部 poison runner 的證據；毒化跑在拷貝樹＝本 repo 樹零接觸。
// 期望值每毒型真跑實測（/tmp 拷貝樹一手實測，見各案歸屬帳）；還原面由
// /tmp 樹的出生即棄承載（本 repo 樹 byte 不動）。每案還原後重跑回綠（還原正確性的行為帳）。
//
// 案期望值（修正後程式碼上 /tmp 毒化重測，本 run 一手帳——還原後重跑回綠帶）：
//   P1 摘 jr4w unwrap 入口 normalize → nfail=4 帳（正規化等價面＋KAT 慣用形帳面＋兩 [15] 錨跟隨）
//   P2 本體夾帶 lowercase → nfail=11 帳（NFKC-effective 帳面翻面集；P3/P4/P5 針毒形零匹配＝全格向量化）
//   P3 摘 derivePh1ArgonV3 入口 normalize → nfail=2 帳（ph1v3 NFKC 等價面＋[15] 收口形錨）
//   P4 摘 jr4w wrap 入口 normalize → nfail=4 帳（NFD 收容面＋全形/ASCII 同密語面＋兩 [15] 錨）
//   P5 摘 jr4d wrap 入口 normalize → nfail=5 帳（dual4 等值面＋PIN 兩面＋兩 [15] 錨）
//   O1 jr3w.wrap 入口接 normalize（禁手）→ nfail=4 帳（jr3w 凍結兩面＋兩 [15] 錨）
//   O2 deriveKek2 pass 段接 normalize（禁手）→ nfail=2 帳（[14] 輸入順序錨＋jr2w 凍結 normalized 面）
//   O3 normalizePin 摘 trim/lowercase → nfail=9 帳（>=帽——韌性；PIN 契約毒化真 RED）
//   O4 摘 jr4d unwrap 入口 normalize（反拉禁手）→ nfail=4 帳（NFKC 反向等價面＋KAT 慣用形帳面＋兩 [15] 錨）
//   O1-src/O2-src/O4-src 源碼計數錨（[15] 同形複寫——防單點誤删）：
//   v3 家族入口 normalize 收口形恰 3×3＋PBKDF2 raw 恰 1——毒化形即計數變異，本 repo 樹直接斷言。
// 每案結束後還原／清樹（出生即棄）；designated 面帳寫在案例名內。

};
secOpen(16, '[16] 常駐毒化矩陣（v3 家族語意毒＋舊家族不變毒）'); if (secEnter(16)) {
{
  const getBuiltin = (id: string): unknown =>
    (globalThis as unknown as { process?: { getBuiltinModule?: (i: string) => unknown } }).process?.getBuiltinModule?.(id);
  const cpMod = getBuiltin('node:child_process') as { execFileSync?: (cmd: string, args: string[], opts: { cwd: string; encoding: string; stdio: unknown[]; env?: Record<string, string>; timeout?: number }) => string } | undefined;
  const osMod = getBuiltin('node:os') as { tmpdir?: () => string } | undefined;
  const nodeEnvOk = !!cpMod?.execFileSync && !!osMod?.tmpdir && typeof (globalThis as unknown as { process?: { getBuiltinModule?: unknown } }).process?.getBuiltinModule === 'function';
  const processMod = (globalThis as unknown as { process?: { env?: Record<string, string | undefined> } }).process;
  const inner16 = processMod?.env?.POISON_GATE_INNER === '1';
  if (!nodeEnvOk || inner16) {
    await A('[16] 毒化矩陣載體就緒（node 內建模組在場；內層遞迴由 sentinel 跳過＝正常；缺席＝顯性 FAIL）', inner16, 'env unavailable AND not inner');
  } else {
    const exec16 = cpMod!.execFileSync!;
    const path16 = {
      join: (...parts: string[]): string => parts.join('/').replace(/\/{2,}/g, '/'),
      resolve: (...parts: string[]): string => parts.join('/').replace(/\/\.(?=\/|$)/g, '').replace(/\/{2,}/g, '/'),
    };
    const fs16 = getBuiltin('node:fs') as {
      rmSync?: (p: string, o?: { recursive: boolean; force: boolean }) => void;
      cpSync?: (a: string, b: string, o?: { recursive: boolean; dereference?: boolean; filter?: (src: string) => boolean }) => void;
      readFileSync?: (p: string, e?: string) => string;
      writeFileSync?: (p: string, c: string, e?: string) => void;
      mkdtempSync?: (p: string) => string;
      existsSync?: (p: string) => boolean;
    } | undefined;
    if (!fs16?.mkdtempSync || !fs16.cpSync || !fs16.readFileSync || !fs16.writeFileSync) {
      await A('[16] node:fs 原語在場（mkdtemp/cp/read/write）', false);
    } else {
      const treePaths16: string[] = []; // 殘留判準只看本 run 喚出的 tree16 路徑（跨執行/跨 host 零耦合）
      const tmpdir16 = osMod!.tmpdir!();
      const coreNM = path16.resolve(new URL('.', import.meta.url).pathname, '../node_modules');
      const repoRoot16 = path16.resolve(new URL('.', import.meta.url).pathname, '..'); // repo root 錨定（禁 cwd 依賴——自 repo 外呼叫 cp 樹也恆真）
      const gitIgnoreSkip = (src: string): boolean => src === '.git' || src.endsWith('/.git') || src.includes('/.git/') || src === 'node_modules' || src.endsWith('/node_modules') || src.includes('/node_modules/');
      let tree16 = '';
      const mkTree = (): void => {
        fs16!.rmSync!(tree16, { recursive: true, force: true });
        tree16 = fs16!.mkdtempSync!(path16.join(tmpdir16, 'core-poison-'));
        treePaths16.push(tree16); // 本 run 喚出記帳（收尾殘留判準的封閉集）
        fs16!.cpSync!(repoRoot16, tree16, { recursive: true, filter: (src: string) => !gitIgnoreSkip(src) }); // 零 .git/零 node_modules 實拷（repo root 錨定——非 cwd；CI 冷複製成本歸零——毒化樹 node_modules 走下方 symlink）
        fs16!.rmSync!(path16.join(tree16, 'node_modules'), { recursive: true, force: true });
        // node_modules 走 symlink（worktree 慣例 cp 語意不跟隨）：本閘執行樹一定有 node_modules
        //（@scure 對照組＋typescript）——毒化樹補 symlink 即可；缺席環境（bare npm ci 後無 install）
        // 本閘自己在主樹就跑不起來，不是毒化矩陣的責任面。
        // （[18] 毒化窗無此補線——r1 已知差異：拷貝樹環境缺 @scure 參照組時
        //   內層輸出恰帶 [2] 參照組 FAIL 1 面＝可預期環境面，非缺陷；本機常態在場照綠。）
        exec16('ln', ['-s', nodeEnvOk ? coreNM : '', path16.join(tree16, 'node_modules')], { cwd: tree16, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
      };
      const runGate16 = (): { rc: number; out: string } => {
        // 內層 gate 執行帶 POISON_GATE_INNER=1 sentinel——[16] 矩陣在內層自我跳過＝遞迴防線
        //（拷貝樹的閘檔含本節全文；無 sentinel 會自拷貝再自跑＝18+ 連鎖行程實證）。
        try { return { rc: 0, out: exec16('node', ['--experimental-strip-types', 'scripts/verify-core-crypto.ts'], { cwd: tree16, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], env: { ...(processMod?.env ?? {}), POISON_GATE_INNER: '1' }, timeout: 600000 }) }; }
        catch (e: unknown) {
          const err = e as { stdout?: string; stderr?: string; status?: number };
          return { rc: err.status ?? 1, out: (err.stdout ?? '') + (err.stderr ?? '') };
        }
      };
      const poison16 = (rel: string, needle: string, replacement: string): { applied: boolean; restore: () => void } => {
        const p = path16.join(tree16, rel);
        const before = fs16!.readFileSync!(p, 'utf8');
        const cnt = before.split(needle).length - 1;
        fs16!.writeFileSync!(p, before.split(needle).join(replacement), 'utf8');
        return { applied: cnt > 0 && !(fs16!.readFileSync!(p, 'utf8').includes(needle)), restore: (): void => fs16!.writeFileSync!(p, before, 'utf8') };
      };
      const realFails = (out: string): string[] => out.split('\n').filter((l: string) => l.trimStart().startsWith('✗')).map((l: string) => l.trim());
      const nfail = (out: string): number => realFails(out).length;
      mkTree();
      const pristine = runGate16();

      await A('[16] 基準：拷貝樹 pristine = 全綠（毒化矩陣前提；rc=1 即環境病非本節）', pristine.rc === 0, 'rc=' + pristine.rc + (pristine.rc === 0 ? '' : ' | stderr tail: ' + pristine.out.split('\n').filter((l: string) => l.trim()).slice(-3).join(' ;; ').slice(0, 220)));

      // P1 摘 jr4w unwrap 入口 normalize → 行為翻 4 面帳（本 run 毒化重測：jr4w 正規化等價面＋[15] raw
      // 守衛錨＋[15] 收口形錨＋[17] jr4w NFKC 慣用形帳面）——名單面 designated＝正規化等價面＋dual4 等值面（案內檢）。
      {
        mkTree();
        const mut = poison16('src/client/argon2.ts',
          "    const kek = await deriveKekArgon(deriveInput(passphrase), salt);\n    return await openNoteKey(wrapped, kek, 'notekey', cfg.wrap4);",
          "    const kek = await deriveKekArgon(passphrase, salt);\n    return await openNoteKey(wrapped, kek, 'notekey', cfg.wrap4);");
        const g = runGate16();
        // P1 名單面 designated（本 run 重測帳）：jr4w 正規化等價面＋[17] jr4w NFKC 慣用形
        // 帳面兩面真翻——摘除 unwrap 入口 normalize 時 normalized 形失去收容（dual4 等值面不翻＝wrap 端
        // normalize 仍承載，P1 針只咬 unwrap 面——P5 已咬 wrap 面；兩針分工面帳）。
        const p1eqRed = g.out.split('\n').some((l: string) => l.includes('jr4w 正規化等價') && l.trimStart().startsWith('✗'));
        const p1katRed = g.out.split('\n').some((l: string) => l.includes('NFKC-effective 全形 unwrap = 原始 noteKey（v3 契約收容自己——全形 wrap 的 KAT 慣用形）') && l.trimStart().startsWith('✗'));
        const red = mut.applied && g.rc === 1 && nfail(g.out) >= 2 && p1eqRed && p1katRed;
        await A('[16] P1 摘 jr4w unwrap 入口 normalize → 正規化等價面＋KAT 慣用形帳面真翻（nfail=4 帳——非錨影）', red, 'nfail=' + nfail(g.out));
        mut.restore();
        const g2 = runGate16();
        fs16!.rmSync!(tree16, { recursive: true, force: true });
        await A('[16] P1 還原回綠（出生即棄樹上還原；P2 共樹後不可達案由出生即棄承載）', g2.rc === 0, String(g2.rc));
      }
      // P2 本體夾帶 lowercase → NFKC-effective 行為翻面集（重測：nfail=11 帳——非 crash 形）
      {
        mkTree();
        const mut = poison16('src/client/note-crypto.ts',
          "export function normalizePassphrase(passphrase: string): string {\n  return passphrase.normalize('NFKC');\n}",
          "export function normalizePassphrase(passphrase: string): string {\n  return passphrase.normalize('NFKC').toLowerCase();\n}");
        const g = runGate16();
        // P2 名單面 designated（重測帳）：NFKC-effective 帳面翻面集（分離向量二＋並存不混＋jr4w
        // raw 大小寫不折疊＋dual4 case/space＋[15] NFKC 契約向量＋ph1v3 大小寫恆異＋[17] 大寫兩形 null 四面＋本體
        // 單行形錨）＝11 面帳；同 P3/P4/P5 毒形零匹配（全格向量化——毒化矩陣單點真值面）。
        const p2normRed = g.out.split('\n').some((l: string) => l.includes('分離向量二') && l.trimStart().startsWith('✗'));
        await A('[16] P2 本體夾帶 lowercase → NFKC-effective 帳面翻面集（nfail>=11 帳＋分離向量二名單面）', mut.applied && g.rc === 1 && nfail(g.out) >= 11 && p2normRed, 'rc=' + g.rc + ' nfail=' + nfail(g.out));
        fs16!.rmSync!(tree16, { recursive: true, force: true });
      }
      // P3 摘 derivePh1ArgonV3 入口 normalize → 行為翻 2 面帳（本 run 毒化重測：ph1v3 NFKC 等價面＋[15] 收口形
      // 錨跟隨）——名單面 designated＝ph1v3 NFKC 等價面（案內檢）；P3 毒形＝derivePh1Argon v2 名同型不匹配（全格向量化）。
      {
        mkTree();
        const mut = poison16('src/client/argon2.ts',
          "    deriveInput(passphrase),\n    saltArg ?? new TextEncoder().encode(PH1_V3_SALT),",
          "    passphrase,\n    saltArg ?? new TextEncoder().encode(PH1_V3_SALT),");
        const g = runGate16();
        // P3 名單面 designated：ph1v3 NFKC 等價面（全形 vs ASCII 同 ph2）真翻。
        const p3red = g.out.split('\n').some((l: string) => l.includes('ph1v3 NFKC 等價') && l.trimStart().startsWith('✗'));
        await A('[16] P3 摘 derivePh1ArgonV3 入口 normalize → ph1v3 NFKC 等價面真翻（名單級承載）', mut.applied && g.rc === 1 && nfail(g.out) >= 1 && p3red, 'nfail=' + nfail(g.out));
        fs16!.rmSync!(tree16, { recursive: true, force: true });
      }
      // P4 摘 jr4w wrap 入口 normalize → 行為翻 4 面帳（本 run 毒化重測：NFD wrap→NFC unwrap 面＋全形/ASCII 同
      // 密語面＋[15] raw 守衛錨＋[15] 收口形錨）——名單面 designated＝全形/ASCII 同密語面（案內檢）。
      {
        mkTree();
        const mut = poison16('src/client/argon2.ts',
          "  const kek = await deriveKekArgon(deriveInput(passphrase), salt);\n  const wrapped = await sealNoteKey(cfg.wrap4, noteKey, kek, 'notekey');",
          "  const kek = await deriveKekArgon(passphrase, salt);\n  const wrapped = await sealNoteKey(cfg.wrap4, noteKey, kek, 'notekey');");
        const g = runGate16();
        // P4 名單面 designated：jr4w 全形/ASCII 同密語面（全形 wrap 的 NFKC 收容）真翻。
        const p4red = g.out.split('\n').some((l: string) => l.includes('jr4w 全形/ASCII 同密語') && l.trimStart().startsWith('✗'));
        await A('[16] P4 摘 jr4w wrap 入口 normalize → 全形/ASCII 同密語面真翻（名單級承載）', mut.applied && g.rc === 1 && nfail(g.out) >= 1 && p4red, 'nfail=' + nfail(g.out));
        fs16!.rmSync!(tree16, { recursive: true, force: true });
      }
      // P5 摘 jr4d wrap 入口 normalize → 行為翻 5 面帳（本 run 毒化重測：dual4 等值面＋PIN 兩面＋[15] 收口形
      // 錨＋[15] HKDF info 錨）——名單面 designated＝dual4 等值面（dual4red 檈）；PIN 兩面翻＝毒化 wrap 端
      // normalize 摘除的帳面（wrap 端 NFKC-effective 面倒灌 PIN 段）。
      {
        mkTree();
        const mut = poison16('src/client/argon2.ts',
          "  const kek2 = await deriveKek2Argon(cfg, deriveInput(passphrase), pinNorm, salt1, pinSalt, 'journal-kek2-v1:' + cfg.wrapDual4);\n  const iv = crypto.getRandomValues(new Uint8Array(DUAL_IV_LEN));\n  const ct = new Uint8Array(await crypto.subtle.encrypt(",
          "  const kek2 = await deriveKek2Argon(cfg, passphrase, pinNorm, salt1, pinSalt, 'journal-kek2-v1:' + cfg.wrapDual4);\n  const iv = crypto.getRandomValues(new Uint8Array(DUAL_IV_LEN));\n  const ct = new Uint8Array(await crypto.subtle.encrypt(");
        const g = runGate16();
        const dual4red = g.out.split('\n').some((l: string) => l.includes('dual4 unwrap 等值') && l.trimStart().startsWith('✗'));
        await A('[16] P5 摘 jr4d wrap 入口 normalize → dual4 self-proving 面翻（帳面 ✗ 計數免疫——✓-line 內嵌 ✗ 標記不入計）', mut.applied && g.rc === 1 && dual4red, 'rc=' + g.rc);
        fs16!.rmSync!(tree16, { recursive: true, force: true });
      }
      // O3 normalizePin 本體摘 trim/lowercase → 行為翻 ≥9 面（外部探針帳實值）
      {
        mkTree();
        const mut = poison16('src/client/note-crypto.ts',
          '  return pin.normalize(\'NFKC\').trim().toLowerCase();',
          '  return pin.toLowerCase();');
        const g = runGate16();
        await A('[16] O3 normalizePin 本體摘 trim/lowercase → 行為翻 9 面（PIN 契約毒化承載）', mut.applied && g.rc === 1 && nfail(g.out) >= 9, 'nfail=' + nfail(g.out) + ' want >=9');
        fs16!.rmSync!(tree16, { recursive: true, force: true });
      }
      // O2 deriveKek2 pass 段接 normalize（禁手形）→ 真翻面案（名單級承載；本 run 重測帳＝
      // [14] 輸入順序錨翻＋jr2w 凍結 normalized 面翻，恰 2 面——兩面各自 designated，帳寫在案斷言內）。
      {
        mkTree();
        const mut = poison16('src/client/note-crypto.ts',
          "  const [passBits, pinBits] = await Promise.all([\n    derivePbkdf2Bits(passphrase, salt1, PBKDF2_ITERATIONS),",
          "  const [passBits, pinBits] = await Promise.all([\n    derivePbkdf2Bits(normalizePassphrase(passphrase), salt1, PBKDF2_ITERATIONS),");
        const g = runGate16();
        // O2 行為翻 2 面帳（本 run 毒化重測）：[14] 輸入順序錨（毒形不匹配 raw 收口形恰-1 形）＋jr2w 凍結
        // normalized 解翻面（毒化 wrap 也 normalize → ascii 形同 KEK）——名單級承載＝[14] 輸入順序錨面（案內檢）；
        // nfail 精確 2 帳＝P5/P1 形的錨翻面恰補位（新案新增 PIN/dual 覆蓋時 >= 帽韌性）。
        const o2rawRed = g.out.split('\n').some((l: string) => l.includes('[14] deriveKek2 輸入順序錨') && l.trimStart().startsWith('✗'));
        await A('[16] O2 deriveKek2 pass 段接 normalize（禁手形）→ raw 收口形錨翻＋jr2w 凍結面翻（nfail>=2；名單級承載）',
          mut.applied && g.rc === 1 && nfail(g.out) >= 2 && o2rawRed, 'rc=' + g.rc + ' nfail=' + nfail(g.out) + ' fails=' + realFails(g.out).map(s => s.slice(0, 44)).join(';;'));
        fs16!.rmSync!(tree16, { recursive: true, force: true });
      }
      // O1 jr3w.wrap 入口接 normalize（禁手形）→ 行為翻 4 面帳（本 run 毒化重測：jr3w 全形照解面翻＋normalized
      // 恆拒面翻＋[15] raw 守衛錨＋[15] 收口形錨）——行為 designated＝凍結兩面（raw 入口契約復活即翻）。
      {
        mkTree();
        const mut = poison16('src/client/argon2.ts',
          "  const kek = await deriveKekArgon(passphrase, salt);\n  const wrapped = await sealNoteKey(cfg.wrap3, noteKey, kek, 'notekey');",
          "  const kek = await deriveKekArgon(deriveInput(passphrase), salt);\n  const wrapped = await sealNoteKey(cfg.wrap3, noteKey, kek, 'notekey');");
        const g = runGate16();
        // O1 名單面 designated（本 run 重測帳）：jr3w 凍結兩面（全形照解面翻＋normalized 恆拒
        // 面翻）＝raw 入口契約復活的行為齒；4 面帳＝兩行為面＋兩 [15] 錨跟隨。
        const o1fwRed = g.out.split('\n').some((l: string) => l.includes('jr3w 全形 wrap 照解') && l.trimStart().startsWith('✗'));
        const o1normRed = g.out.split('\n').some((l: string) => l.includes('jr3w 拒收 normalized 慣用形') && l.trimStart().startsWith('✗'));
        await A('[16] O1 jr3w.wrap 入口接 normalize（禁手形）→ 凍結兩面真翻（nfail=4 帳；名單級承載）',
          mut.applied && g.rc === 1 && nfail(g.out) >= 2 && o1fwRed && o1normRed, 'rc=' + g.rc + ' nfail=' + nfail(g.out) + ' fails=' + realFails(g.out).map(s => s.slice(0, 44)).join(';;'));
        fs16!.rmSync!(tree16, { recursive: true, force: true });
      }
      // O4 unwrapNoteKeyDual4 入口接 raw（v3 反拉形）→ 「毒態」行為面翻轉樣本（修正後真有齒）
      {
        mkTree();
        const mut = poison16('src/client/argon2.ts',
          "    const kek2 = await deriveKek2Argon(cfg, deriveInput(passphrase), pinNorm, salt1, pinSalt, 'journal-kek2-v1:' + cfg.wrapDual4);\n    const rawHex = await decryptWithKey(kek2, ivPrefixedCt, 'notekey2');",
          "    const kek2 = await deriveKek2Argon(cfg, passphrase, pinNorm, salt1, pinSalt, 'journal-kek2-v1:' + cfg.wrapDual4);\n    const rawHex = await decryptWithKey(kek2, ivPrefixedCt, 'notekey2');");
        const g = runGate16();
        // O4 名單面 designated（本 run 重測帳）：dual4 pass 段 NFKC 反向等價面（修正後
        // unwrap 餵 passD4 的真反向）＋[17] jr4d NFKC 慣用形帳面——反拉 normalize 時 unwrap 餵 normalized 形
        // 失去收容 = 該面 null = 行為齒（非只 rc 計數）；行為翻 4 面帳＝反向等價面＋兩 [15] 錨＋[17] 帳面。
        const o4red = g.out.split('\n').some((l: string) => l.includes('dual4 pass 段 NFKC 反向等價') && l.trimStart().startsWith('✗'));
        const o4katRed = g.out.split('\n').some((l: string) => l.includes('NFKC-effective 全形 unwrap = 原始 noteKey（v3 契約收容自己；info=jr4d 域）') && l.trimStart().startsWith('✗'));
        await A('[16] O4 unwrapNoteKeyDual4 入口接 raw（反拉禁手形）→ NFKC 反向等價面＋KAT 慣用形帳面真翻（nfail=4 帳）',
          mut.applied && g.rc === 1 && nfail(g.out) >= 2 && o4red && o4katRed, 'rc=' + g.rc + ' nfail=' + nfail(g.out) + ' fails=' + realFails(g.out).map(s => s.slice(0, 44)).join(';;'));
        fs16!.rmSync!(tree16, { recursive: true, force: true });
      }
      // O1/O2/O4 的真防線＝源碼計數錨（normalize 收口形恰 3／raw 形恰 2——毒化形即計數變異，本 repo
      // 樹直接斷言＝毒化態「本節自身」翻而不是只翻拷貝樹）：
      {
        const argonSrcNow = await srcOf('../src/client/argon2.ts');
        const ncSrcNow = await srcOf('../src/client/note-crypto.ts');
        // 與 [15] 同形計數錨＝「複寫防單點誤删」（[16] 內層保留 O-案源碼錨——[15] 錨被未來誤删時本段仍咬）。
        await A('[16] O1-src 計數錨（[15] 同形複寫——防單點誤删）：argon2 normalize 收口入口形恰 3（禁手形任何復活＝計數變異即 RED）',
          argonSrcNow.split('deriveKekArgon(deriveInput(passphrase)').length === 3
            && argonSrcNow.split('deriveArgon2id(\n    deriveInput(passphrase)').length === 2
            && argonSrcNow.split('deriveKek2Argon(cfg, deriveInput(passphrase)').length === 3);
        await A('[16] O2-src 計數錨：note-crypto PBKDF2 家族 pass 段 raw 形恰 1 處（deriveKek2；接 normalize 即 RED——raw 錨 length 2）',
          ncSrcNow.split('derivePbkdf2Bits(passphrase, salt1, PBKDF2_ITERATIONS)').length === 2);
        await A('[16] O4-src 計數錨（[15] 同形複寫）：jr4d unwrap 入口 normalize 形恰 2（wrap/unwrap 對稱；摘除或反拉即變異）',
          argonSrcNow.split('deriveKek2Argon(cfg, deriveInput(passphrase), pinNorm').length === 3);
      }
      // P6 摘 decryptNote 空字串守衛（2026-10-18 面1）→ 空/空白密文翻回
      // 舊明文原樣返回＝[2] 兩新斷言真翻（designated＝空字串＋純空白兩面；非空面零影響）。
      // 毒形＝摘 guard 行留註解（removal-form 同族；anchor 帶前導縮排恰一＝no-op 自檢）。
      {
        mkTree();
        const mut = poison16('src/client/note-crypto.ts',
          "    if (cipher.trim() === '') return null;\n",
          "");
        const g = runGate16();
        const p6emptyRed = g.out.split('\n').some((l: string) => l.includes('空字串密文') && l.trimStart().startsWith('✗'));
        const p6wsRed = g.out.split('\n').some((l: string) => l.includes('純空白密文') && l.trimStart().startsWith('✗'));
        await A('[16] P6 摘 decryptNote 空字串守衛 → 空/空白密文翻回原樣返回（nfail>=2＋空字串/純空白名單面）',
          mut.applied && g.rc === 1 && nfail(g.out) >= 2 && p6emptyRed && p6wsRed,
          'applied=' + mut.applied + ' rc=' + g.rc + ' nfail=' + nfail(g.out));
        mut.restore();
        const g2 = runGate16();
        fs16!.rmSync!(tree16, { recursive: true, force: true });
        await A('[16] P6 還原回綠（出生即棄樹上還原）', g2.rc === 0, String(g2.rc));
      }
      // U1 超額補齒 teeth（MINOR-1，J14b 完整形——齒自身失效即咬）：gate 副本 [2] 帳面 9→8（−1）→
      // 內層（POISON_GATE_INNER 跑份）[2] 照跑 9 案＞帳 8＝尾段超額 RED＋designated 訊息；欠額齒在內層
      // 由 sentinel guard 豁免（[16]/[18]/[20]/[28] 毒化節自我跳過＝設計中的條件態，非 skip 態非帳面虛報）。
      // byte-exact 還原（poison16 母型——reviewer poison 自證同形）。
      {
        mkTree();
        const mutU1 = poison16('scripts/verify-core-crypto.ts', 'const secCases: Record<number, number> = { 1: 3, 2: 9,', 'const secCases: Record<number, number> = { 1: 3, 2: 8,');
        const gU1 = runGate16();
        const u1Designated = gU1.out.split('\n').some((l: string) => l.includes('[2] 案數超額 ranN=9 > 帳面 8') && l.includes('超額也 RED，J14b'));
        await A('[16] U1 超額補齒 teeth：帳面 9→8（−1）→ 內層 [2] 9/8 超額 RED＋designated（齒摘除＝本面翻）',
          mutU1.applied && gU1.rc === 1 && u1Designated, 'applied=' + mutU1.applied + ' rc=' + gU1.rc + ' designated=' + u1Designated);
        mutU1.restore();
        const gU1r = runGate16();
        fs16!.rmSync!(tree16, { recursive: true, force: true });
        await A('[16] U1 還原回綠（byte-exact 還原；本 repo 樹零接觸）', gU1r.rc === 0, 'rc=' + gU1r.rc);
      }
      // U2 欠額補齒 teeth（MINOR-2，J14b 完整形——欠向齒自身失效即咬；與 U1 同母型反向針）：
      // gate 副本 [2] 帳面 9→10（+1）→ 內層（POISON_GATE_INNER 跑份）[2] 照跑 9 案＜帳 10＝尾段
      // 欠額 RED＋designated 訊息——內層 [2] 非 sentinel 段，exemptUnder 不收＝欠向照咬（r2 MINOR-1
      // 逐段豁免面下的真記錄承載；r1 整輪 !poisonInner guard 下此面不可記＝齒摘除照綠）。
      // byte-exact 還原（poison16 母型）；還原後內層 rc=0＝還原面自證（欠向齒非恆咬假齒）。
      {
        mkTree();
        const mutU2 = poison16('scripts/verify-core-crypto.ts', 'const secCases: Record<number, number> = { 1: 3, 2: 9,', 'const secCases: Record<number, number> = { 1: 3, 2: 10,');
        const gU2 = runGate16();
        const u2Designated = gU2.out.split('\n').some((l: string) => l.includes('[2] 案數欠額 ranN=9 < 帳面 10') && l.includes('欠額也 RED，J14b'));
        await A('[16] U2 欠額補齒 teeth：帳面 9→10（+1）→ 內層 [2] 9/10 欠額 RED＋designated（欠向齒摘除＝本面翻）',
          mutU2.applied && gU2.rc === 1 && u2Designated, 'applied=' + mutU2.applied + ' rc=' + gU2.rc + ' designated=' + u2Designated);
        mutU2.restore();
        const gU2r = runGate16();
        fs16!.rmSync!(tree16, { recursive: true, force: true });
        await A('[16] U2 還原回綠（byte-exact 還原；本 repo 樹零接觸）', gU2r.rc === 0, 'rc=' + gU2r.rc);
      }
      // 收尾：毒化樹清理自證（封閉集——只核對本 run 喚出的 tree16 路徑；跨執行/
      // 並行/host 殘留零耦合——其他 core-poison-* 不入本判準）；每棵出生即棄 rmSync 強制在場。
      {
        const exists16 = fs16!.existsSync!;
        let residual = 0;
        for (const t of treePaths16) if (exists16(t)) residual++;
        // trees>=13＝r2 一手實測帳：基準 1＋P1/P2/P3/P4/P5/O3/O2/O1/O4 八案 8＋P6＋U1＋U2＝13 棵
        //（每案恰 1 棵出生樹——P1/P6/U1/U2 的還原回綠重跑走同一棵樹，不另喚樹）。
        await A('[16] 毒化樹零殘留（本 run 喚出 ' + treePaths16.length + ' 棵全清——封閉集判準）',
          treePaths16.length >= 13 && residual === 0, 'trees=' + treePaths16.length + ' residual=' + residual);
      }
    }
  }
}
};

// ── 17. KAT 凍結向量：HKDF info 域世代分離（修正承載面） ──────────────
//
// 凍結常數計算式構造（KAT 母型——raw 'c3'.repeat(32) 寫 c3x32 帳面）：
// jr3w./jr3d.＝舊 raw 族凍結 blob（全形字面 RAW 派生承載；normalized 慣用形恆拒）；
// jr4w./jr4d.＝v3 族凍結 blob（KEK 輸入契約＝normalizePassphrase：normalized 慣用形可解、
// raw 全形形恆拒）。KDF 派生輸入正規化收口（v3）：入口 deriveInput(pass)＝normalizePassphrase
// 本體同語意（NFKC-only：不 trim、不分大小寫——大小寫摺疊禁絕，大小寫差＝不同 KEK/ph2）；
// 正規化禁進共用派生本體（舊家族 raw 契約永不變）。
// jr4d. 的 KEK2 HKDF info 域＝'journal-kek2-v1:' + cfg.wrapDual4（呼叫端帶入）——
// NFKC-effective 密語下 jr3d/jr4d 兩入參數同輸入（bits 段同值），域分離由 info 承載：
// 兩 blob 互解 null（下方案）＋各自 ASCII/全形 unwrap=raw＝KDF 域世代的真行為承載。
// 凍結值：fixed rawKey 'c3'×32；jr3w/jr3d＝全形 RAW 樣本 blob（舊族 raw 承載）；jr4w/jr4d＝
// 全形 NFKC 載體 blob（v3 契約收容態）；pin '2580ab'；salt/pinSalt 逐值自 baked 資料（外探針實測入冊）。
// 大小寫摺疊禁絕帳：ASCII 大寫與全形大寫兩形 → null（全形面上限非 NFKC-only 帳面缺口——大小寫
// 摺疊是另一禁絕面，兩形各自承載）。凍結 blob 逐字面恆定（非動態重演）——驗證期重放＝以 unwrap 端
// KEK 派生（凍結參數）比對 blob 內 baked 密文；「重放」語意＝派生確定性重驗，blob 本體恆凍結。
const KAT17_PASS_NORM = pass4; // v3 段 ASCII 慣用形（NFKC-effective：normalizePassphrase(pass4)==pass4）
const KAT17 = {
  raw: 'c3'.repeat(32),
  // 舊族全形凍結樣本由 ASCII 源計算式派生（同 KAT14 母型「凍結常數計算式構造」——
  // 帶 confusable 字面直接入冊曾實證漂移：gate literal 與真全形一位點碼差＝KAT 靜默拒解）。
  pass3Raw: Array.from('PASS12x').map((c) => String.fromCodePoint(c.codePointAt(0)! + 0xfee0)).join(''),
  pass4fw: Array.from(pass4).map((c) => String.fromCodePoint(c.codePointAt(0)! + 0xfee0)).join(''),
  passDbRaw: Array.from(passD).map((c) => String.fromCodePoint(c.codePointAt(0)! + 0xfee0)).join(''),
  jr3w: 'jr3w.BeQ8F6s3DdJWY853l2jRv5dHtVEMd+tjJ3XuIisu2ymuK7IInuqIvxtwPD3WzhTkEtCRr+h7KOfWo5FM6ELGjPxwxHAp5LtM5zcEg8hmCqH3dMX9iHF7IOQl3Ak=',
  s3: 'f6a511fb29b131869d282d89f9eaa90a',
  jr3d: 'jr3d.nOB7P29euSEa+LM8qMSTRe6r32TbBX7nS2R/WyRJ7N1NO+mqXuW5u9HLiLzYObKHq3NURwiEaxD9qwli646qDoG4/5wlHD7UE9nBT485oUeEx/vYIkmOu4muJQ42avl8zX9M1PSgaP+Bk+R9',
  sd3: 'a06bd4b1f293b8c8ebff4b6a02f13a34',
  jr4w: 'jr4w.x6cZmk7UVUAf8abE3mLps22+BLTdWGTDOZpTs4DqHFUDUcz5p5VpdIqYub/9r+sE2/hYE1fPb68ABSCdDeEvJVXlGOsbDr9L//xsdFcZZYlRtrMO3APSwJQBrv0=',
  s4: '31a8d4ae616ccc0a6def28a9b0db4860',
  jr4d: 'jr4d.Dz8wgY5Lphif69Fh5fE+54J4YBlUJgfVLHBeM7RGr3HUmplys5FpcIK/AZT8zstvsUSpox2mwnpo4eQA9eqtbRK3kTowaWRyAEjTfx4kJS9eMoPQEWsr+GRRYgtdINlgAoVJxyi/NaCNqhDR',
  sd4: 'd6ebccb6c9bb3a0d13905183d2b2977d',
  pin: pinD,
};
  {
    const katRawUnlock = async (key: CryptoKey | null): Promise<boolean> =>
      key !== null && (await hex(new Uint8Array(await crypto.subtle.exportKey('raw', key)))) === KAT17.raw;
    secOpen(17, '[17] KAT 凍結向量：HKDF info 域世代分離＋v3/raw 入口契約（jr3w./jr3d./jr4w./jr4d. 四 blob）'); if (secEnter(17)) {
    await A('[17] jr3w 凍結 blob：全形 RAW unwrap = 原始 noteKey（舊家族 raw 契約——KAT 承載）',
      katRawUnlock(await unwrapNoteKey3(TACET3, KAT17.jr3w, KAT17.pass3Raw, KAT17.s3)));
    await A('[17] jr3w 凍結 blob：normalized 慣用形 → null（normalized 面恆拒——raw 族零正規化承載）',
      (await unwrapNoteKey3(TACET3, KAT17.jr3w, KAT17_PASS_NORM, KAT17.s3)) === null);
    await A('[17] jr3d 凍結 blob：全形 RAW unwrap = 原始 noteKey（舊家族 raw 契約——KAT 承載；info=jr3d 域）',
      katRawUnlock(await unwrapNoteKeyDual3(TACET3, KAT17.jr3d, KAT17.passDbRaw, KAT17.pin, KAT17.sd3)));
    await A('[17] jr3d 凍結 blob：normalized 慣用形 → null（normalized 面恆拒——鹽內嵌 raw 契約；info=jr3d 域）',
      (await unwrapNoteKeyDual3(TACET3, KAT17.jr3d, passD, KAT17.pin, KAT17.sd3)) === null);
    await A('[17] jr4w 凍結 blob：normalized 慣用形 unwrap = 原始 noteKey（v3 契約——KAT 承載）',
      katRawUnlock(await unwrapNoteKey4(TACET4, KAT17.jr4w, KAT17_PASS_NORM, KAT17.s4)));
    await A('[17] jr4w 凍結 blob：NFKC-effective 全形 unwrap = 原始 noteKey（v3 契約收容自己——全形 wrap 的 KAT 慣用形）',
      katRawUnlock(await unwrapNoteKey4(TACET4, KAT17.jr4w, KAT17.pass4fw, KAT17.s4)));
    await A('[17] jr4w 凍結 blob：fw 大寫形 → null（大小寫差＝不同 KEK——全形載體面上的摺疊禁絕）',
      (await unwrapNoteKey4(TACET4, KAT17.jr4w, KAT17.pass4fw.toUpperCase(), KAT17.s4)) === null);
    await A('[17] jr4w 凍結 blob：ASCII 大寫形 → null（大小寫差＝不同 KEK，v3 契約）',
      (await unwrapNoteKey4(TACET4, KAT17.jr4w, KAT17_PASS_NORM.toUpperCase(), KAT17.s4)) === null);
    await A('[17] jr4d 凍結 blob：normalized 慣用形 unwrap = 原始 noteKey（v3 契約；KEK2 info=jr4d 自有域）',
      katRawUnlock(await unwrapNoteKeyDual4(TACET4, KAT17.jr4d, passD, KAT17.pin, KAT17.sd4)));
    await A('[17] jr4d 凍結 blob：NFKC-effective 全形 unwrap = 原始 noteKey（v3 契約收容自己；info=jr4d 域）',
      katRawUnlock(await unwrapNoteKeyDual4(TACET4, KAT17.jr4d, KAT17.passDbRaw, KAT17.pin, KAT17.sd4)));
    await A('[17] jr4d 凍結 blob：fw 大寫形 → null（大小寫差＝不同 KEK——全形載體面上的摺疊禁絕）',
      (await unwrapNoteKeyDual4(TACET4, KAT17.jr4d, KAT17.passDbRaw.toUpperCase(), KAT17.pin, KAT17.sd4)) === null);
    await A('[17] jr4d 凍結 blob：ASCII 大寫形 → null（大小寫差＝不同 KEK，v3 契約）',
      (await unwrapNoteKeyDual4(TACET4, KAT17.jr4d, passD.toUpperCase(), KAT17.pin, KAT17.sd4)) === null);
    await A('[17] family isolation：jr4d blob 餵 jr3d 路徑 → null（HKDF info 域對不上——域世代分離）',
      (await unwrapNoteKeyDual3(TACET3, KAT17.jr4d, passD, KAT17.pin, KAT17.sd4)) === null);
    await A('[17] family isolation：jr3d blob 餵 jr4d 路徑 → null（KEK2 info 域分離對稱面）',
      (await unwrapNoteKeyDual4(TACET4, KAT17.jr3d, passD, KAT17.pin, KAT17.sd3)) === null);
    };
  }

// ── 18. 本機包裹專用前綴（wrapLocal opt-in＋讀舊寫新自癒；jr1l.） ──
//
// 舊實作借用 cfg.wrap（jr1w. passphrase 包裹前綴）寫本機包裹＝「一個前綴一份契約」的第二
// 違例（wrappedRec 專用前綴歸 v0.2.0 世代收口）。收口三面：
//   ①寫面專用前綴：storeLocalWrap 寫入恆 cfg.wrapLocal（jr1l.）；未配置＝退場無寫入
//     （cipherLocal opt-in 母型——未配置面零寫入零拋）。
//   ②讀舊寫新自癒：loadLocalWrap 先試新前綴（本體嚴格面）；命中舊形（借用期 jr1w. blob）
//     回落解密後重包 cfg.wrapLocal 回寫（自癒恰一次）；解不回（損壞/他機搬來）誠實 null
//     不硬遷移。
//   ③未配置態讀取面：照走舊形 cfg.wrap（行為不變），且不自癒重寫（heal 綁在新前綴面）。
// KEK 不動＝deriveGuestKey（identity 派生、passphrase-free——session 期免重打密語的機制
// 原樣）；本段只界「前綴」面（payload 布局的 KDF/prefix 契約由前綴界定——帶內版本化母型）。
secOpen(18, '[18] 本機包裹專用前綴（wrapLocal=jr1l. opt-in＋讀舊寫新自癒）'); if (secEnter(18)) {
{
  // section 專用 Map store：node 端 localStorage 死位（keys.ts try/catch 恆 null）——stored 面
  // 行為斷言要可觀察可重放，結構 KeyStore 注入（同 cfg 注入母型；TACET 基座 fixture 不動）。
  const mapS18 = (() => { const m = new Map<string, string>(); return {
    get: (k: string): string | null => (m.has(k) ? m.get(k)! : null),
    set: (k: string, v: string): void => { m.set(k, v); },
    remove: (k: string): void => { m.delete(k); },
    noteKeyWrap: (soul: string): string => 't18_notekey:' + soul,
  }; })();
  const TACET_L18 = { ...TACET, wrapLocal: 'jr1l.', store: mapS18 };
  const { wrapLocal: _omit18, ...restN18 } = TACET_L18;
  const TACET18_NOLOCAL: NoteCryptoConfig = restN18; // wrap 帶、wrapLocal 無（行為不變態）
  const { wrap: _omitw18, ...restW18 } = TACET_L18;
  const TACET18_NOWRAP = restW18 as unknown as NoteCryptoConfig; // wrapLocal 帶、wrap 無（回落守衛態）

  const RAW18 = hex(new Uint8Array(await crypto.subtle.exportKey('raw', noteKey)));
  const eqNoteKey18 = async (k: CryptoKey | null): Promise<boolean> =>
    k !== null && hex(new Uint8Array(await crypto.subtle.exportKey('raw', k))) === RAW18;
  const storedOf18 = (c: NoteCryptoConfig, id: string): string | null => c.store.get(c.store.noteKeyWrap(id));
  const guestOf18 = async (c: NoteCryptoConfig, id: string): Promise<CryptoKey> => deriveGuestKey(c, id);

  // 舊形向量＝借用期工件真本體：sealNoteKey(cfg.wrap, key, guest, 'notekey-local') 形直呼
  //（PRE 樹一對照實測：舊碼 storeLocalWrap 產出即此形——92B 嚴格面（hex64 字串 payload））。
  const guestL18 = await guestOf18(TACET_L18, 'acct-l2');
  const legacyL18 = await sealNoteKey(TACET.wrap, noteKey, guestL18, 'notekey-local');
  await A('[18] 舊形向量自洽錨：回落前直解 jr1w. blob = 原 noteKey（樣本可重放）',
    eqNoteKey18(await openNoteKey(legacyL18, guestL18, 'notekey-local', TACET.wrap)));

  // ── P1 寫面：寫入恆新前綴；未配置退場 ──
  await storeLocalWrap(TACET_L18, 'acct-l2', noteKey);
  const freshL18 = storedOf18(TACET_L18, 'acct-l2');
  await A('[18] 寫前綴 jr1l.（store 契約——借用 cfg.wrap 舊形＝反）', !!freshL18 && freshL18!.startsWith('jr1l.'));
  await A('[18] 寫入 payload unwrap = 原 noteKey（KEK=deriveGuestKey 原樣——本體 92B 嚴格面）',
    freshL18 !== null && eqNoteKey18(await openNoteKey(freshL18!, guestL18, 'notekey-local', TACET_L18.wrapLocal!)));
  await A('[18] 未配置 wrapLocal store 退場（noop——stored 殘留零，opt-in 母型）',
    (async () => { await storeLocalWrap(TACET18_NOLOCAL, 'acct-l1', noteKey); return storedOf18(TACET18_NOLOCAL, 'acct-l1') === null; })());

  // ── P1b 讀面通路（loadLocalWrap 唯一消費點：encryptNote/decryptNote 的 held 設值面） ──
  const heldB18 = makeHeldKey(); heldB18.set(noteKey);
  const ctB18 = await encryptNote(TACET_L18, heldB18, 'plain-read-18', 'aad-18b', { current: () => 'acct-l3' });
  await A('[18] 樣本自洽：bound 密文前綴 jr1b.（held 預置面）', ctB18.startsWith('jr1b.'));
  await storeLocalWrap(TACET_L18, 'acct-l3r', noteKey);
  await A('[18] 空-held decrypt 經本機包裹通路 = 原文（read 通路行為面）',
    (await decryptNote(TACET_L18, makeHeldKey(), ctB18, 'aad-18b', { current: () => 'acct-l3r' })) === 'plain-read-18');
  await A('[18] 該 identity 無 stored → null（通路不無中生有）',
    (await decryptNote(TACET_L18, makeHeldKey(), ctB18, 'aad-18b', { current: () => 'acct-l3x' })) === null);

  // ── P2 舊形回落＋自癒回寫（讀舊寫新） ──
  TACET_L18.store.set(TACET_L18.store.noteKeyWrap('acct-l2'), legacyL18);
  await A('[18] 舊形（借用期 jr1w. blob）讀回 = 解密成立（回落面行為）',
    (await decryptNote(TACET_L18, makeHeldKey(), ctB18, 'aad-18b', { current: () => 'acct-l2' })) === 'plain-read-18');
  const healedL18 = storedOf18(TACET_L18, 'acct-l2');
  await A('[18] 自癒回寫恆新前綴（stored 舊形摘除——v1 借用面行為翻轉）', !!healedL18 && healedL18!.startsWith(TACET_L18.wrapLocal!));
  await A('[18] 自癒 blob unwrap 等值（同一 guest KEK 重包）',
    healedL18 !== null && eqNoteKey18(await openNoteKey(healedL18!, guestL18, 'notekey-local', TACET_L18.wrapLocal!)));
  await A('[18] 自癒 blob 舊形恆拒（新形不落舊前綴——家族隔離）',
    (await openNoteKey(healedL18!, guestL18, 'notekey-local', TACET.wrap)) === null);
  const beforeRe18 = storedOf18(TACET_L18, 'acct-l2');
  await A('[18] 自癒後二次讀回（fresh face 通路承載）',
    (await decryptNote(TACET_L18, makeHeldKey(), ctB18, 'aad-18b', { current: () => 'acct-l2' })) === 'plain-read-18');
  await A('[18] 二次讀不自癒二次（byte-identical——自癒恰一次）', storedOf18(TACET_L18, 'acct-l2') === beforeRe18);

  // ── P2b/P3 垃圾面：回落解不回＝誠實 null 零回寫；他家族/明文殘留零 crash ──
  const guestB18 = await guestOf18(TACET_L18, 'acct-l2b');
  const brokenL18 = (await sealNoteKey(TACET.wrap, noteKey, guestB18, 'notekey-local')).slice(0, -8) + 'AAAABBBB';
  TACET_L18.store.set(TACET_L18.store.noteKeyWrap('acct-l2b'), brokenL18);
  const blobBeforeBf18 = storedOf18(TACET_L18, 'acct-l2b');
  const heldT18 = makeHeldKey(); heldT18.set(noteKey);
  const ctT18 = await encryptNote(TACET_L18, heldT18, 'plain-bf-18', 'aad-18t', { current: () => 'acct-l2t' });
  await A('[18] 壞舊形（ct 竄改）讀回 → null（誠實降級非拋）',
    (await decryptNote(TACET_L18, makeHeldKey(), ctT18, 'aad-18t', { current: () => 'acct-l2b' })) === null);
  await A('[18] 壞舊形零回寫（自癒條款面：解不回不遷移）', storedOf18(TACET_L18, 'acct-l2b') === blobBeforeBf18);
  const otherK18 = await importAesGcm(crypto.getRandomValues(new Uint8Array(32)), false);
  TACET_L18.store.set(TACET_L18.store.noteKeyWrap('acct-l2c'), 'jr3d.' + await encryptWithKey(otherK18, 'y'.repeat(50), 'x'));
  await A('[18] 他家族 blob（鹽內嵌形）讀回 → null（前綴路由不串家族）',
    (await decryptNote(TACET_L18, makeHeldKey(), ctT18, 'aad-18t', { current: () => 'acct-l2c' })) === null);
  TACET_L18.store.set(TACET_L18.store.noteKeyWrap('acct-l2p'), 'plain-leftover-18');
  await A('[18] 明文殘留讀回 → null（零 crash——舊資料層不進包裹通路）',
    (await decryptNote(TACET_L18, makeHeldKey(), ctT18, 'aad-18t', { current: () => 'acct-l2p' })) === null);

  // ── P3d cfg.wrap 缺席態（回落守衛面：無舊形可解，wrapLocal 帶著也不硬寫） ──
  const guestW18 = await guestOf18(TACET18_NOWRAP, 'acct-l2w');
  const legacyW18 = await sealNoteKey('jr1w.', noteKey, guestW18, 'notekey-local');
  TACET18_NOWRAP.store.set(TACET18_NOWRAP.store.noteKeyWrap('acct-l2w'), legacyW18);
  const blobBeforeW18 = storedOf18(TACET18_NOWRAP, 'acct-l2w');
  await A('[18] cfg.wrap 缺席讀舊形 → null（回落守衛面）',
    (await decryptNote(TACET18_NOWRAP, makeHeldKey(), ctB18, 'aad-18b', { current: () => 'acct-l2w' })) === null);
  await A('[18] 守衛面 stored 不變（零硬寫）', storedOf18(TACET18_NOWRAP, 'acct-l2w') === blobBeforeW18);

  // ── P5 未配置態讀取面（wrap 帶、wrapLocal 無——v1 行為不變且不自癒） ──
  const guestN18 = await guestOf18(TACET18_NOLOCAL, 'acct-l2n');
  const legacyN18 = await sealNoteKey(TACET18_NOLOCAL.wrap, noteKey, guestN18, 'notekey-local');
  TACET18_NOLOCAL.store.set(TACET18_NOLOCAL.store.noteKeyWrap('acct-l2n'), legacyN18);
  const blobBeforeN18 = storedOf18(TACET18_NOLOCAL, 'acct-l2n');
  await A('[18] 未配置態讀舊形 = 解密成立（v1 行為不變——讀取面回落照走）',
    (await decryptNote(TACET18_NOLOCAL, makeHeldKey(), ctB18, 'aad-18b', { current: () => 'acct-l2n' })) === 'plain-read-18');
  await A('[18] 未配置態讀取不自癒重寫（heal 綁在新前綴面）', storedOf18(TACET18_NOLOCAL, 'acct-l2n') === blobBeforeN18);

  // ── P6/P7 分離面＋fail-open（私隱模式） ──
  const gCt18 = await encryptNote(TACET_L18, makeHeldKey(), 'guest-note-18', 'aad-18g', { current: () => 'acct-l5' });
  await A('[18] guest 期零本機觸碰（stored 殘留零＋前綴 jr1g. 分離面）',
    storedOf18(TACET_L18, 'acct-l5') === null && gCt18.startsWith('jr1g.'));
  const FIXQ18 = { get: (): string | null => { throw new Error('LS_GET_DENIED'); }, set: (): void => { throw new Error('LS_SET_DENIED'); }, remove: (): void => { throw new Error('LS_RM_DENIED'); }, noteKeyWrap: (soul: string): string => 't18q_notekey:' + soul };
  const TACET_Q18: NoteCryptoConfig = { ...TACET_L18, store: FIXQ18 };
  await A('[18] 私隱模式 store 拋錯不外拋：empty-held encrypt 降級 guest 面（fail-open）',
    (await encryptNote(TACET_Q18, makeHeldKey(), 'plain-q-18', 'aad-18q', { current: () => 'acct-l4q' })).startsWith('jr1g.'));
  await A('[18] 私隱模式 get 拋錯 decrypt → null（誠實降級非外拋）',
    (await decryptNote(TACET_Q18, makeHeldKey(), ctB18, 'aad-18b', { current: () => 'acct-l4q' })) === null);
  await A('[18] guest 分支零 store 依賴（私隱模式 guest 密文照解）',
    (await decryptNote(TACET_Q18, makeHeldKey(), gCt18, 'aad-18g', { current: () => 'acct-l5' })) === 'guest-note-18');

  // ── clearLocalWrap 契約原樣 ──
  await A('[18] clearLocalWrap 摘除面（契約原樣）', (async () => {
    await storeLocalWrap(TACET_L18, 'acct-l6', noteKey);
    const had = storedOf18(TACET_L18, 'acct-l6') !== null;
    clearLocalWrap(TACET_L18, 'acct-l6');
    return had && storedOf18(TACET_L18, 'acct-l6') === null;
  })());

  // ── 源碼窗靜態錨（本地段結構——毒化形即計數/窗錨變異） ──
  const ncSrc18 = await srcOf('../src/client/note-crypto.ts');
  const localWin18 = ncSrc18.slice(ncSrc18.indexOf('── 本機包裹'), ncSrc18.indexOf('── 日記密文入口'));
  // floor 2150（輪替卡重校：era-2 原語族＋J9 @deprecated 註解落本窗後真窗 2228、
  // P18 毒化 shrink 2077——floor 須落 (毒化窗, 真窗]，舊 1910 隨窗長大失去咬力（P18 第三案不翻））。
  await A('[18] 源碼窗：窗尾 floor 插值帳（真窗 ' + localWin18.length + ' 字元當地量——floor 是帳漂移承重件，隨窗漂移即帳錯）', localWin18.length > 2150, 'win=' + localWin18.length);
  await A('[18] 源碼窗：本機段零 ERR_WRAP_NOT_CONFIGURED 禁令面（throw 復活即反——毒化咬復活）',
    !localWin18.includes('ERR_WRAP_NOT_CONFIGURED'));
  await A('[18] 源碼窗：寫面唯 cfg.wrapLocal seal＋舊借形零殘留（v1 借用面復活即反）',
    localWin18.split('sealNoteKey(cfg.wrapLocal').length === 2 && !localWin18.includes('sealNoteKey(cfg.wrap,'));
  await A('[18] 源碼窗：回落三元恰 1（收口形——自癒腿與未配置態同走單一 cfg.wrap 面；借用形復活即 2+）＋自癒接線（if legacy → storeLocalWrap identity legacy 恰 1）',
    localWin18.split('openNoteKey(stored, guest, \'notekey-local\', cfg.wrap)').length === 2
    && localWin18.split('await storeLocalWrap(cfg, identity, legacy)').length === 2
    && /if \(legacy\) \{\s*await storeLocalWrap\(cfg, identity, legacy\);/.test(localWin18));
  await A('[18] 界面欄：wrapLocal? 宣告恰 1（note-crypto 全檔——NoteCryptoConfig 選配欄）',
    ncSrc18.split('wrapLocal?: string;').length === 2);
  // ── [18] 常駐毒化矩陣（本機段結構毒三案——母型 [16] gate-rerun 形：/tmp 拷貝突變＋內層整組閘重跑＋出生即棄） ──
  {
    const getBuiltin18 = (id: string): unknown =>
      (globalThis as unknown as { process?: { getBuiltinModule?: (i: string) => unknown } }).process?.getBuiltinModule?.(id);
    const os18 = getBuiltin18('node:os') as { tmpdir?: () => string } | undefined;
    const fs18 = getBuiltin18('node:fs') as {
      rmSync?: (p: string, o?: { recursive: boolean; force: boolean }) => void;
      cpSync?: (a: string, b: string, o?: { recursive: boolean; filter?: (src: string) => boolean }) => void;
      readFileSync?: (p: string, e?: string) => string;
      writeFileSync?: (p: string, c: string, e?: string) => void;
      mkdtempSync?: (p: string) => string;
    } | undefined;
    const inner18 = (globalThis as unknown as { process?: { env?: Record<string, string | undefined> } }).process?.env?.POISON_GATE_INNER === '1';
    const ready18 = !!os18?.tmpdir && !!fs18?.mkdtempSync && !!fs18?.cpSync && !!fs18?.readFileSync && !!fs18?.writeFileSync && !!fs18?.rmSync;
    if (inner18 || !ready18) {
      await A('[18] 毒化矩陣載體就緒（node 內建模組在場；內層遞迴由 sentinel 跳過＝正常；缺席＝顯性 FAIL）', inner18 && !ready18 ? false : inner18, 'env unavailable AND not inner');
    } else {
      const repoRoot18 = new URL('..', import.meta.url).pathname;
      const skip18 = (s: string): boolean => s.endsWith('/.git') || s.includes('/.git/') || s.includes('/node_modules') || s.split('/').pop() === 'node_modules';
      const needlePA18 = "\n    const fresh = cfg.wrapLocal\n      ? await openNoteKey(stored, guest, 'notekey-local', cfg.wrapLocal) // 本體嚴格面（92B＋rawHex hex 形）\n      : null;\n    if (fresh) return fresh;";
      const needlePB18 = "      await storeLocalWrap(cfg, identity, legacy);\n      return legacy;";
      const needlePC18 = "sealNoteKey(cfg.wrapLocal,";
      const existsSync18 = (p: string): boolean => {
        const fsx18 = getBuiltin18('node:fs') as { existsSync?: (p: string) => boolean } | undefined;
        return typeof fsx18?.existsSync === 'function' ? fsx18.existsSync(p) : false;
      };
      const cp18 = getBuiltin18('node:child_process') as { execFileSync?: (cmd: string, args: string[], opts: { cwd: string; encoding: string; stdio: unknown[]; env?: Record<string, string>; timeout: number }) => string } | undefined;
      const runGate18 = (workDir: string): { rc: number; out: string } => {
        // 內層 gate 執行帶 POISON_GATE_INNER=1 sentinel——三毒化節在內層自我跳過＝遞迴防線
        //（[16] runGate16 同形；拷貝樹的閘檔含三節全文，無 sentinel 會自拷貝再自跑）。
        try {
          const out = cp18!.execFileSync!('node', ['--experimental-strip-types', 'scripts/verify-core-crypto.ts'], { cwd: workDir, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], env: { ...((globalThis as unknown as { process?: { env?: Record<string, string | undefined> } }).process?.env ?? {}), POISON_GATE_INNER: '1' }, timeout: 600000 });
          return { rc: 0, out };
        } catch (e: unknown) {
          const err = e as { stdout?: string; stderr?: string; status?: number };
          return { rc: err.status ?? 1, out: (err.stdout ?? '') + (err.stderr ?? '') };
        }
      };
      // 毒化窗（同字面點數律——needlePA18/PB18/PC18/P18d 毒化前點數自檢在 withPoisonRun18 內）。
      // byte-exact 帳：srcBefore sha256 毒前釘死；srcAfter 同值＝毒化零突變本樹。
      const sha18 = (s: string): string =>
        (getBuiltin18('node:crypto') as { createHash?: (a: string) => { update: (s: string) => { digest: (e: string) => string } } } | undefined)?.createHash?.('sha256')!.update(s)!.digest('hex')!;
      const srcBefore18 = await srcOf('../src/client/note-crypto.ts');
      const shaBefore18 = sha18(srcBefore18);
      const trees18: string[] = [];

      // 三案改 gate-rerun 形（改形照 [16] runGate16 母型）：
      // 拷貝樹突變 src/client/note-crypto.ts 後重跑內層整組閘（POISON_GATE_INNER=1 遞迴
      // 防線——內層三毒化節自我跳過），數 [18] 名單 ✗ 真紅：designated-FAIL 帳＝毒化不只
      // 翻面，更要咬「未來有人把 [18] 主斷言改弱」——弱化後毒化名單帳不齊即 RED。
      const withPoisonRun18 = async (label: string, needle: string, replacement: string, cases: string[], want: number): Promise<void> => {
        const dir = fs18!.mkdtempSync!(os18!.tmpdir!() + '/t18-lw-')!;
        trees18.push(dir);
        try {
          fs18!.cpSync!(repoRoot18, dir, { recursive: true, filter: (s: string) => !skip18(s) });
          const p = dir + '/src/client/note-crypto.ts';
          const s0 = fs18!.readFileSync!(p, 'utf8');
          const cnt = s0.split(needle).length - 1;
          if (cnt !== 1) { await A(label + '（毒化 needle 對位自檢——錨缺席＝runner 設計錯非閘病）', false, 'needle cnt=' + cnt); return; }
          // 本拷貝樹無 node_modules symlink（對照 [16] mkTree 補線形＝[18] 已知差異——
          // 缺 @scure 參照組環境的內層輸出帶 [2] 參照組 FAIL 1 面＝可預期環境面，非缺陷）。
          fs18!.writeFileSync!(p, s0.split(needle).join(replacement), 'utf8');
          const g = runGate18(dir);
          const failLines18 = g.out.split('\n').filter((l: string) => l.trimStart().startsWith('✗') && l.includes('[18]'));
          const others18 = g.out.split('\n').filter((l: string) => l.trimStart().startsWith('✗') && !l.includes('[18]'));
          const designated18 = cases.filter((kw) => failLines18.some((l: string) => l.includes(kw)));
          const account18 = failLines18.map((l: string) => l.replace(/^\s*✗\s*/, '').slice(0, 40)).join(';;');
          await A(label + '→ [18] 名單真紅 ' + want + '（designated-FAIL 帳：實測 ' + designated18.length + '/' + want +
            '；' + account18.slice(0, 110) + '；others=' + others18.length + (others18.length > 1 ? ' [' + others18.map((l: string) => l.trim().slice(0, 70)).join('‖') + ']' : '') + '）',
            g.rc === 1 && designated18.length === want && failLines18.length === want
            && others18.length === 1 && others18[0]!.includes('與 @scure/bip39 參照 200 組雙向一致')
            && cases.every((kw) => failLines18.filter((l: string) => l.includes(kw)).length === 1),
            'rc=' + g.rc + ' n18=' + failLines18.length + ' d=' + designated18.length + ' others=' + others18.length);
        } finally {
          fs18!.rmSync!(dir, { recursive: true, force: true });
        }
      };
      // P18 摘 fresh-face（三元→null）→ stored jr1l. blob 通路讀死＋源碼窗 floor 面翻（窗 shrink 1829<1910；throw 禁令面由 P18d 獨立承載）。floor 標籤插值當地量（窗長一變硬寫數字即靜默失真帳面——標籤插值即封口）
      await withPoisonRun18('[18] 毒化 P18 gate-rerun（P18：摘 fresh-face 三元→null）',
        needlePA18, '\n    const fresh = null;',
        ['空-held decrypt 經本機包裹通路', '自癒後二次讀回', '窗尾 floor 插值帳'], 3);
      // P18b 摘自癒回寫 → 讀面照解（通路讀面不依賴回寫線）＋回寫線計數窗錨翻面
      await withPoisonRun18('[18] 毒化 P18b gate-rerun（P18b：摘自癒回寫）',
        needlePB18, '      return legacy;',
        ['自癒回寫恆新前綴', '自癒 blob unwrap 等值', '自癒 blob 舊形恆拒', '回落三元恰 1'], 4);
      // P18c 寫面接回借用形（禁手）→ 寫面 fallback jr1w.（v1 借用面復活的行為翻轉）＋寫面唯一 seal 計數窗錨翻面
      await withPoisonRun18('[18] 毒化 P18c gate-rerun（P18c：寫面接回借用形）',
        needlePC18, 'sealNoteKey(cfg.wrap,',
        ['寫前綴 jr1l.', '寫入 payload unwrap', '自癒回寫恆新前綴', '自癒 blob unwrap 等值', '自癒 blob 舊形恆拒', '二次讀不自癒二次', '寫面唯 cfg.wrapLocal seal'], 7);
      // P18d 本機段禁令復活（ERR 半邊——長度中性＋36B）：storeLocalWrap 守衛 return→throw
      //（storeLocalWrap 自身 try/catch 吸收＝行為面零變；可觀察面＝本窗禁令錨，毒後窗 +36B）。
      await withPoisonRun18('[18] 毒化 P18d gate-rerun（P18d：storeLocalWrap 守衛復活 throw）',
        '    if (!cfg.wrapLocal) return;',
        "    if (!cfg.wrapLocal) throw new Error('ERR_WRAP_NOT_CONFIGURED');",
        ['本機段零 ERR_WRAP_NOT_CONFIGURED 禁令面'], 1);
      // 真樹 needle 對位錨＋byte-exact：毒化全程跑拷貝樹；真樹 sha256 毒前毒後恆等＝
      // 零突變帳——對照兩端帶 hex64 形狀條；hex64 形狀條帶 designated 毒化案（卡面指定）＝
      // 真守衛拒異形輸入（鍛造非 hex digest＋undefined——regex.test 恆 false；缺席＝斷言 RED 面，
      // shaOk18(undefined)=false）；恆真形毒化對異形輸入放行→designated 案 RED；守衛毒化不過 withPoisonRun18
      //（拷貝樹型）——in-process 毒殺＋還原一對帳，不動 tree18 封閉集。
      // needle 恰 1×4 計數防線＝誤改斷言窗本體（含守衛行）即 RED——名實一致帳。
      const shaOk18 = (x: string): boolean => /^[0-9a-f]{64}$/.test(x);
      const srcAfter18 = await srcOf('../src/client/note-crypto.ts');
      await A('[18] 還原 byte-exact 對照（真樹 sha256 毒前毒後恆且為 hex64——' + shaBefore18.slice(0, 12) + '…）',
        shaOk18(shaBefore18) && sha18(srcAfter18) === shaBefore18);
      await A('[18] 真樹 needle 對位錨（恰 1×4——真樹零突變的行程帶）',
        srcAfter18.split(needlePA18).length === 2 && srcAfter18.split(needlePB18).length === 2
        && srcAfter18.split(needlePC18).length === 2
        && srcAfter18.split('    if (!cfg.wrapLocal) return;').length === 2);
      await A('[18] 毒化樹零殘留（本 run 喚出 ' + trees18.length + ' 棵全清——封閉集判準）',
        trees18.length === 4 && trees18.every((t) => !fs18!.rmSync || !existsSync18(t)));
      // designated 毒化案（卡面指定——hex64 形狀條；in-process 毒殺即還原一對帳，不動 tree18 封閉集）：
      // 守衛恆真形 → byte-exact 主帳對毒化守衛判 RED 預期；還原後真守衛復活＝帳面復綠——
      // 「形條缺席咬不到」自我證明（卡面新增咬痕面＝真形 false／惡形 true 兩面都咬）。
      {
        const shaOk18Evil = (x: string): boolean => true;
        const fakeDigest = 'z'.repeat(64); // 非 hex64 鍛造 digest（守衛缺席時必放行的形）
        const greenWithReal = shaOk18(shaBefore18) && !shaOk18(fakeDigest)
          && !shaOk18(undefined as unknown as string);
        const redWithEvil = !shaOk18Evil(shaBefore18) || shaOk18Evil(fakeDigest)
          || shaOk18Evil(undefined as unknown as string);
        await A('[18] hex64 守衛 designated 毒化（恆真形 → 鍛造非 hex digest＋undefined 輸入放行；真守衛拒——形條缺席咬不到的形證）',
          greenWithReal && redWithEvil,
          'green=' + String(greenWithReal) + ' red=' + String(redWithEvil));
      }
    }
  }
}
};

// ── 19. ladder 表與重取鹽面（(a+) 案） ──────────────
//
// 驗證策略（真 SQLite，node:sqlite）：①ph2_ladder DDL（FK CASCADE／UNIQUE account_id）；
// ②重取鹽面 unwrapNoteKeyDual4WithSalt＝雙腿重試形為（ladder 遷移旋轉 salt1 後，呼叫端
// 以 login 回帶的新 salt 重試 jr4d 重包──新面 unwrap 必中、陳舊 salt 必 null 兩面承載）；
// ③ladder 表語意面（kinds 常數／表名單一真相）＋值主權威 upsert 行為面（真 node:sqlite
// 直驅 makePh2LadderStore：upsert 恰一列、同一舊值最新持有者勝、無 DELETE 語句面）。
// 表名/kind 常數的契約面（PH2_LADDER_TABLE='ph2_ladder'、KIND legacy/v2）由本段斷言直接咬住
//（fork migration 0011 與 core 原語同字面——漂移＝fork schema 與 core 原語脫鉤＝表缺席 fail-open 面）。
secOpen(19, '[19] ladder 表與重取鹽面（unwrapNoteKeyDual4WithSalt＋ph2_ladder）'); if (secEnter(19)) {
{
  const { DatabaseSync } = (globalThis as unknown as {
    process?: { getBuiltinModule?: (id: string) => { DatabaseSync?: unknown } };
  }).process?.getBuiltinModule?.('node:sqlite') ?? {};
  if (!DatabaseSync) throw new Error('ERR_SQLITE_UNAVAILABLE');
  await A('[19] ladder 表名契約：PH2_LADDER_TABLE = ph2_ladder（fork migration 同字面）', PH2_LADDER_TABLE === 'ph2_ladder');
  await A('[19] ladder kinds 契約：legacy/v2 兩形（常數面）', PH2_LADDER_KIND_LEGACY === 'legacy' && PH2_LADDER_KIND_V2 === 'v2');
  // 值主權威行為面（真 node:sqlite 直驅本體）：建表走 fork migration 同形（PK=ph2）。
  {
    const DatabaseSync19 = DatabaseSync as new (p: string) => { exec: (s: string) => void; prepare: (s: string) => { run: (...p: unknown[]) => { changes: number | bigint }; get: (...p: unknown[]) => unknown; all: (...p: unknown[]) => unknown[] } };
    const db19 = new DatabaseSync19(':memory:');
    db19.exec('CREATE TABLE users (account_id TEXT PRIMARY KEY, ph2 TEXT)');
    db19.exec("INSERT INTO users (account_id, ph2) VALUES ('acc19', 'ph2-new')");
    db19.exec("INSERT INTO users (account_id, ph2) VALUES ('ghost19', 'ph2-ghost')");
    const migSrc19 = await srcOf('../migrations/0011-ph2-ladder.sql');
    const ddlPos19 = migSrc19.indexOf('CREATE TABLE IF NOT EXISTS ph2_ladder');
    const ddl19 = migSrc19.slice(ddlPos19, migSrc19.indexOf(';', ddlPos19) + 1);
    db19.exec(ddl19.replace(/IF NOT EXISTS /g, ''));
    // 0012 對位面：0011 上線後的索引修正 migration——0011 帶冗餘
    // idx_ph2_ladder_ph2（PK=ph2 同鍵 duplicate）且 account_id 零索引；0012 DROP＋CREATE
    // 修正面在 fork 動線於 0011 之後執行（本段照序：建 0011 表＋0011 原索引 → 0012）。
    {
      const idxPos19 = migSrc19.indexOf('CREATE INDEX IF NOT EXISTS idx_ph2_ladder_ph2');
      if (idxPos19 >= 0) db19.exec(migSrc19.slice(idxPos19, migSrc19.indexOf(';', idxPos19) + 1)); // 0011 冗餘索引原樣（0012 要 DROP 的缺陷面）
      const src12 = await srcOf('../migrations/0012-fix-ph2-ladder-index.sql');
      await A('[19] 0011 對位錨：冗餘 idx_ph2_ladder_ph2 在場（0012 DROP 面＝0011 冗餘索引原樣）',
        idxPos19 >= 0 && src12.includes('DROP INDEX IF EXISTS idx_ph2_ladder_ph2'));
      const stmts12 = ['DROP INDEX IF EXISTS idx_ph2_ladder_ph2;', 'CREATE INDEX IF NOT EXISTS idx_ph2_ladder_account ON ph2_ladder(account_id);'];
      await A('[19] 0012 語句面：DROP 冗餘＋CREATE account_id 兩句（報告原樣；DROP 在前——殘留冗餘即 RED）',
        src12.split('DROP INDEX IF EXISTS idx_ph2_ladder_ph2;').length === 2
        && src12.split('CREATE INDEX IF NOT EXISTS idx_ph2_ladder_account ON ph2_ladder(account_id);').length === 2
        && src12.indexOf('DROP INDEX') < src12.indexOf('CREATE INDEX'));
      await A('[19] 0012 非 UNIQUE 契約（一帳多舊值設計——ladder 多歷列並存；UNIQUE 面殘留即 RED）',
        /CREATE (UNIQUE )?INDEX/.test(src12) && !src12.includes('UNIQUE INDEX'));
      for (const st12 of stmts12) db19.exec(st12);
      const idxAfter = db19.prepare('SELECT name FROM sqlite_master WHERE type = \'index\' AND tbl_name = \'ph2_ladder\'').all() as { name: string }[];
      const idxNames = idxAfter.map((r) => r.name).filter((n) => n !== 'sqlite_autoindex_ph2_ladder_1');
      await A('[19] 0012 pragma 動線：冗餘 ph2 index 摘除＋account_id index 在場（n 前後查——索引集恰 {idx_ph2_ladder_account}）',
        idxNames.length === 1 && idxNames[0] === 'idx_ph2_ladder_account', JSON.stringify(idxNames));
      await A('[19] 0012 冪等：0012 語句重跑零炸（IF EXISTS/IF NOT EXISTS 面——fork 重入動線）',
        await (async () => { try { db19.exec(stmts12.join('\n')); return true; } catch { return false; } })());
      // EXPLAIN QUERY PLAN：account_id 查詢走 SEARCH（非 SCAN——修復收益的直接承載面）；
      // ph2 查面走 autoindex（PK）＝冗餘索引摘除後照 SEARCH。
      const planAcc = String((db19.prepare('EXPLAIN QUERY PLAN SELECT * FROM ph2_ladder WHERE account_id = ?').get('acc19') as { detail?: string } | null)?.detail ?? '');
      const planPh2 = String((db19.prepare('EXPLAIN QUERY PLAN SELECT account_id FROM ph2_ladder WHERE ph2 = ?').get('old-19') as { detail?: string } | null)?.detail ?? '');
      await A('[19] 0012 EXPLAIN 動線：account_id 查詢 SEARCH ph2_ladder (idx_ph2_ladder_account)（非 SCAN）',
        planAcc.includes('SEARCH ph2_ladder USING INDEX idx_ph2_ladder_account') && !/(^|\s)SCAN\s/.test(planAcc), planAcc);
      await A('[19] 0012 EXPLAIN PK 面：ph2 查詢仍 SEARCH autoindex（冗餘索引摘除零傷——非 SCAN）',
        planPh2.includes('SEARCH') && !/(^|\s)SCAN\s/.test(planPh2), planPh2);
    }
    const env19 = {
      DB: {
        prepare(sql: string) {
          return {
            bind(...params: unknown[]) {
              return {
                async first() { return db19.prepare(sql).get(...params) as Row19 | null; },
                async run() { db19.prepare(sql).run(...params); return { changes: 1 }; },
              };
            },
          };
        },
      },
    } as unknown as Env19;
    const ladder19 = makePh2LadderStore(env19 as unknown as Parameters<typeof makePh2LadderStore>[0]);
    await ladder19.insert('acc19', 'old-19', PH2_LADDER_KIND_V2);
    await ladder19.insert('acc19', 'old-19b', PH2_LADDER_KIND_V2); // 同帳戶第二個舊值歷列
    await ladder19.insert('acc19', 'old-19', PH2_LADDER_KIND_LEGACY); // 同舊值 upsert（值主權威覆蓋）
    await ladder19.insert('ghost19', 'old-19', PH2_LADDER_KIND_V2); // 幽靈帳同舊值＝最新持有者勝
    const r19a = await ladder19.findByOldPh2('old-19');
    await A('[19] ladder upsert 值主權威：同一舊值恰一列（PK=ph2）且最新持有者勝',
      r19a !== null && r19a.accountId === 'ghost19' && r19a.ph2Kind === 'v2',
      JSON.stringify(r19a));
    const cnt19 = db19.prepare('SELECT COUNT(*) AS n FROM ph2_ladder').get() as { n: number };
    await A('[19] ladder upsert 恆一列（三案同表恰 2 列——值唯一＋多舊值歷列並存）', cnt19.n === 2, String(cnt19.n));
    const r19b = await ladder19.findByOldPh2('old-19b');
    await A('[19] ladder 多舊值歷列：第二舊值仍在場（同帳戶兩段遷移各存）', r19b !== null && r19b.accountId === 'acc19');
    await A('[19] ladder miss 面：查無列回 null', (await ladder19.findByOldPh2('nope-19')) === null);
  }

  // 重取鹽面：wrap 吃 passD4 全形（NFKC 載體）→ unwrap 以新 salt（ladder 遷移後重取）必中
  const rewrapD4 = await wrapNoteKeyDual4(TACET4, noteKey, passD4, pinD);
  const withSalt = await unwrapNoteKeyDual4WithSalt(TACET4, rewrapD4.wrapped, passD, pinD, rewrapD4.salt);
  await A('[19] WithSalt 重試面：重取 salt1（ladder 遷移後新值）→ unwrap = 原 noteKey',
    withSalt !== null && hex(new Uint8Array(await crypto.subtle.exportKey('raw', withSalt))) === origRaw);
  await A('[19] WithSalt 陳舊鹽面：wrap 期的 salt1（已旋轉面）→ null（鹽旋轉後舊鹽解不開）',
    (await unwrapNoteKeyDual4WithSalt(TACET4, rewrapD4.wrapped, passD, pinD, dual4.salt)) === null);
  await A('[19] WithSalt 錯 passphrase → null（同 unwrapNoteKeyDual4 本體契約）',
    (await unwrapNoteKeyDual4WithSalt(TACET4, rewrapD4.wrapped, 'wrong-passphrase', pinD, rewrapD4.salt)) === null);
  await A('[19] WithSalt 未配置 cfg（wrapDual4 缺）→ null（opt-in 鐵律同向）',
    (await unwrapNoteKeyDual4WithSalt({ pinSalt3Prefix: 'tacet-note-pin3:' }, rewrapD4.wrapped, passD, pinD, rewrapD4.salt)) === null);
}
};
// ── 20. 復原套件專用前綴＋HKDF 派生世代 ──
//
// 裁定：採搭車——wrappedRec 專用前綴＋KEK_rec 改
// HKDF-SHA256（jr3d KEK2 HKDF 為先例）；「一個前綴一份契約」第二違例（wrappedRec 共用
// cfg.wrap＋同 AAD）同步收口。收口五面（檢查對齊定案）：
//   ①專用前綴 cfg.wrapRec（jr1r.；命名＝語意後綴軸，沿 jr1l. 定案）＋專屬 AAD
//     'notekey-rec'（帶內版本化：payload 契約面綁派生世代）。
//   ②世代配對門（檢查對齊 C1/C2）：wrapRec＋recKekHkdf 兩欄一體（同缺同在）——
//     部分配置（XOR）＝ERR_REC_CFG_PARTIAL 拒寫（fail-closed 禁寫出「jr1r.×PBKDF2」
//     寫得出讀不回 blob 與「jr1w.×HKDF」借用 blob）；讀面部分配置照走舊面回落
//     （承諾面：配置形正確時舊 blob 永遠可解）。
//   ③KEK_rec 派生世代 cfg.recKekHkdf（HKDF 專責）：HKDF-SHA256( ikm = recToken（256-bit
//     實體因子——KDF 強度無意義，世代收的是派生域分離）, salt = recKekSalt？
//     16B hex（未配置＝零鹽）, info = 'journal-kek-rec-v1:' + recKekHkdf, L = 32 )。
//     info 合成名沿 argon2 家族慣例（HKDF info 呼叫端帶入定形）。
//     PBKDF2 舊派生＝deriveRecLegacyKek 單一本體（寫面未配置世代＋讀面回落同源）。
//   ④讀舊寫新雙試：兩欄齊備 unwrap＝jr1r. 面（HKDF）先行、未中→舊面（cfg.wrap＋
//     notekey＋PBKDF2）回落（救回動線順向雙試＝裁定過渡保護
//     涵蓋；摘雙試＝遷移率裁定非日曆）。兩欄皆缺席（舊 cfg）＝單試舊面（行為不變）。
//   ⑤四象限 write→read 矩陣（檢查對齊 M1）：每象限「自 wrap 可自 unwrap 或 wrap 拒絕」
//     ＋超集 cfg 可讀子集 blob（升級路徑保護）＋B01 歷史缺陷形恆拒（升 KDF＝換前綴）。
secOpen(20, '[20] 復原套件專用前綴（wrapRec=jr1r. opt-in）＋KEK_rec HKDF 世代（recKekHkdf opt-in，兩欄一體配對門）'); if (secEnter(20)) {
{
  const recSalt20 = 'a1b2c3d4e5f60718293a4b5c6d7e8f90';
  const TACET5: NoteCryptoConfig = { ...TACET, wrapRec: 'jr1r.', recKekHkdf: 'jr1r.', recKekSalt: recSalt20 };
  const raw20 = hex(new Uint8Array(await crypto.subtle.exportKey('raw', noteKey)));
  const eqNoteKey20 = async (k: CryptoKey | null): Promise<boolean> =>
    k !== null && hex(new Uint8Array(await crypto.subtle.exportKey('raw', k))) === raw20;
  const rawKat20 = '57c72afacd486194c41227f42311600e287a7d48baa7a3e9de32fa460c089699'; // KAT 凍結 noteKey（外探針實測入冊）
  const eqRawKat20 = async (k: CryptoKey | null): Promise<boolean> =>
    k !== null && hex(new Uint8Array(await crypto.subtle.exportKey('raw', k))) === rawKat20;
  const recToken20 = generateRecToken();
  const KAT_BLOB_R20 = 'jr1r.bkvBFdKjNVfidHcfn0WoyyRJLkajWhXF7WmPdc3Q9FCNNxDz+7PgN0x25BjuAZPFi1oP3t+8dblrnSQEltkieBh33xoyChcGKe1wEfaStQF6ITBNb6vBZKVXDEQ=';

  // P1 寫面：兩欄齊備＝jr1r.＋專屬 AAD；cfg.wrap 腿（passphrase 包裹）不受牽連
  const freshRec20 = await wrapNoteKeyWithRecToken(TACET5, noteKey, recToken20, identityA);
  await A('[20] 新世代 wrappedRec 前綴 jr1r.（寫面契約——借用期 cfg.wrap 形＝反）', freshRec20.startsWith('jr1r.'));
  await A('[20] KAT 自洽前置（live wrap 樣本可重放）：jr1r. blob＋同 identity → 原 noteKey',
    eqNoteKey20(await unwrapNoteKeyWithRecToken(TACET5, freshRec20, recToken20, identityA)));
  await A('[20] 寫面 jr1w. 腿不受牽連（passphrase 包裹照走本前綴）',
    (await wrapNoteKey(TACET5, noteKey, pass)).wrapped.startsWith('jr1w.'));

  // P2 舊契約面凍結：未配置世代 wrap/unwrap（byte 不變承載——函式體零改面）
  const legacyRec20 = await wrapNoteKeyWithRecToken(TACET, noteKey, recToken20, identityA);
  await A('[20] 未配置世代 wrappedRec 前綴 jr1w.（契約面永不變——借用面凍結）', legacyRec20.startsWith('jr1w.'));
  await A('[20] 未配置世代 unwrap = 原 noteKey（PBKDF2 舊派生契約原樣）',
    eqNoteKey20(await unwrapNoteKeyWithRecToken(TACET, legacyRec20, recToken20, identityA)));
  await A('[20] KAT 凍結 blob（舊 PBKDF2 契約面）：凍結 recToken＋凍結 identity 鹽域＋凍結 blob 逐位可解（凍結常數計算式構造——KAT 母型；對錨＝凍結 noteKey raw 非本段活金鑰）',
    eqRawKat20(await unwrapNoteKeyWithRecToken(TACET, 'jr1w.a4xchJ+EPui8iQy5dKpQyGjalu0nlJMsDd0LaLyRrY3mt+6112Se4NvaibymRFHsMg1LgOYsBVy15t0CiU1ipf9g8rniqBmdf1R5LzVXQdNJDCzbAfubPUKc/FE=', '62ff0221e30b56740ec210cd36df2e9667841585c6d0fcd5200826b965aa36a5', 'kat-id-0000000000000000')));
  await A('[20] seal 未配置守衛：cfg.wrap 缺席 legacy 路徑直呼 → ERR_WRAP_NOT_CONFIGURED（呼叫端亦可先行拒絕——雙防線外層）',
    (async () => {
      const noWrap20 = { ...TACET, wrap: undefined } as unknown as NoteCryptoConfig;
      try { await wrapNoteKeyWithRecToken(noWrap20, noteKey, recToken20, identityA); return false; }
      catch { return true; }
    })());
  await A('[20] 帳面 92B 錨（鹽內嵌面契約）：jr1r. payload 嚴格 92B（hex64 64B＋iv 12＋tag 16——HKDF 鹽屬「派生面內嵌 cfg、payload 零內嵌」，pinSalt 前綴不在 rec 鹽形契約內）',
    freshRec20.length > 'jr1r.'.length && unb64Mod(freshRec20.slice('jr1r.'.length)).length === 92);

  // P3 新世代讀舊寫新（雙試）＋家族互斥＋KAT 世代帶
  await A('[20] 新世代讀舊 blob（過渡保護）：舊 PBKDF2/AAD/前綴面回落雙試 → 原 noteKey',
    eqNoteKey20(await unwrapNoteKeyWithRecToken(TACET5, legacyRec20, recToken20, identityA)));
  await A('[20] 家族互斥：jr1r. blob 餵未配置世代 cfg → null（新面恆拒——家族隔離對稱面）',
    (await unwrapNoteKeyWithRecToken(TACET, freshRec20, recToken20, identityA)) === null);
  await A('[20] KAT 凍結 blob：jr1r. 逐位重放（凍結 recToken/salt/identity/blob 恆定——HKDF 世代派生確定性重驗；對錨＝凍結 noteKey raw 非本段活金鑰）',
    eqRawKat20(await unwrapNoteKeyWithRecToken(TACET5, KAT_BLOB_R20, '62ff0221e30b56740ec210cd36df2e9667841585c6d0fcd5200826b965aa36a5', 'kat-id-0000000000000000')));
  await A('[20] KAT 世代齒（鹽入派生正向翻面）：凍結 recToken/identity/blob 不變、鹽域換值 → null（鹽 A wrap→鹽 B unwrap 恆不重合——HKDF salt 有入派生）',
    (await unwrapNoteKeyWithRecToken({ ...TACET5, recKekSalt: 'ffeeddccbbaa99887766554433221100' }, KAT_BLOB_R20, '62ff0221e30b56740ec210cd36df2e9667841585c6d0fcd5200826b965aa36a5', 'kat-id-0000000000000000')) === null);
  await A('[20] KAT 世代齒（info 域帶毒化案同錨）：HKDF info 尾綴換值（鹽/identity/blob 恆定）→ null（info 有入派生——R2 毒化翻轉的 clean 鏡）',
    (await unwrapNoteKeyWithRecToken({ ...TACET5, recKekHkdf: 'jr1r-x' }, KAT_BLOB_R20, '62ff0221e30b56740ec210cd36df2e9667841585c6d0fcd5200826b965aa36a5', 'kat-id-0000000000000000')) === null);
  await A('[20] HKDF 世代正交面（配對門收口後契約）：僅 recKekHkdf（wrapRec 缺席）＝配對門拒寫，讀面 jr1r. blob 照舊面回落零接納（cfg.wrap 在場＝PBKDF2 腿零承載——HKDF 派生禁借 jr1w. 前綴）',
    (await unwrapNoteKeyWithRecToken({ ...TACET, recKekHkdf: 'jr1r.' }, freshRec20, recToken20, identityA)) === null);

  // identity 參數語意（HKDF 族零接觸面——docstring identity-free by design 承載）
  const freshB20 = await wrapNoteKeyWithRecToken(TACET5, noteKey, recToken20, 'acct-bbbbbbbbbbbbbbbb');
  await A('[20] identity HKDF 族零接觸（docstring identity-free 契約自證化——誤接線即 RED）',
    freshB20.startsWith('jr1r.') && eqNoteKey20(await unwrapNoteKeyWithRecToken(TACET5, freshB20, recToken20, 'acct-cccccccccccccccc')));
  await A('[20] identity 互斥面（舊契約面）：錯 identity unwrap → null（rec 鹽＝recSaltPrefix‖identity 定值——同 recToken 異 KEK）',
    (await unwrapNoteKeyWithRecToken(TACET, legacyRec20, recToken20, 'acct-bbbbbbbbbbbbbbbb')) === null);

  // P4 契約面守衛（形檢 fail-closed）
  await A('[20] 壞 recKekSalt fail-closed：unwrap → null（HKDF 腿 throw→catch，零 legacy 回落——cfg 誤配整面 fail-closed）',
    (await unwrapNoteKeyWithRecToken({ ...TACET5, recKekSalt: 'xyz123' }, freshRec20, recToken20, identityA)) === null);
  await A('[20] 壞 recKekSalt wrap 面拋 ERR_REC_KEK_SALT（fail-closed 拒寫——派生世代誤配即禁寫）',
    (async () => { try { await wrapNoteKeyWithRecToken({ ...TACET5, recKekSalt: 'xyz123' }, noteKey, recToken20, identityA); return false; } catch (e) { return (e as Error).message === 'ERR_REC_KEK_SALT'; } })());

  // P5 世代配對門（檢查對齊 C1/C2 收口——兩欄一體，fail-closed 拒寫）
  await A('[20] 配對門 wrapRec-only（C1 象限）：拋 ERR_REC_CFG_PARTIAL（禁寫「jr1r.×PBKDF2」寫得出讀不回 blob）',
    (async () => { try { await wrapNoteKeyWithRecToken({ ...TACET, wrapRec: 'jr1r.' }, noteKey, recToken20, identityA); return false; } catch (e) { return (e as Error).message === 'ERR_REC_CFG_PARTIAL'; } })());
  await A('[20] 配對門 recKekHkdf-only（C2 象限）：拋 ERR_REC_CFG_PARTIAL（禁借 jr1w. 前綴 carrying HKDF 派生）',
    (async () => { try { await wrapNoteKeyWithRecToken({ ...TACET, recKekHkdf: 'jr1r.' }, noteKey, recToken20, identityA); return false; } catch (e) { return (e as Error).message === 'ERR_REC_CFG_PARTIAL'; } })());
  // B01 歷史缺陷形向量（收口後零接納面）：HKDF-on-jr1w. 借形 blob——守衛形拒寫＝
  // 無構造源（升級探針缺陷形），凍結重放式對借形 blob 的恆拒承載（對錨＝null 非 noteKey）。
  const legacyB01_20 = 'jr1w.' + modB64(new Uint8Array(92).fill(7));
  await A('[20] 配對門錯誤序前於鹽形檢（部分配置形不驗鹽——門先收）',
    (async () => { try { await wrapNoteKeyWithRecToken({ ...TACET, recKekHkdf: 'jr1r.', recKekSalt: 'xyz123' }, noteKey, recToken20, identityA); return false; } catch (e) { return (e as Error).message === 'ERR_REC_CFG_PARTIAL'; } })());
  await A('[20] 配對門讀面寬容：wrapRec-only cfg 讀舊 jr1w. blob → 原 noteKey（部分配置禁寫不禁讀——舊 blob 永遠可解）',
    eqNoteKey20(await unwrapNoteKeyWithRecToken({ ...TACET, wrapRec: 'jr1r.' }, legacyRec20, recToken20, identityA)));
  await A('[20] 配對門讀面寬容（C1 歷史缺陷形救回面）：wrapRec-only cfg 逐位重放凍結舊 blob（PBKDF2 鹽域）→ 凍結 noteKey',
    eqRawKat20(await unwrapNoteKeyWithRecToken({ ...TACET, wrapRec: 'jr1r.' }, 'jr1w.a4xchJ+EPui8iQy5dKpQyGjalu0nlJMsDd0LaLyRrY3mt+6112Se4NvaibymRFHsMg1LgOYsBVy15t0CiU1ipf9g8rniqBmdf1R5LzVXQdNJDCzbAfubPUKc/FE=', '62ff0221e30b56740ec210cd36df2e9667841585c6d0fcd5200826b965aa36a5', 'kat-id-0000000000000000')));
  await A('[20] 配對門讀面恆拒（B01 歷史缺陷形）：recKekHkdf-only cfg 讀 HKDF-on-jr1w. 形 blob → null（借形缺陷 blob 零接納面；升 KDF＝換前綴）',
    (await unwrapNoteKeyWithRecToken({ ...TACET, recKekHkdf: 'jr1r.', recKekSalt: recSalt20 }, legacyB01_20, recToken20, identityA)) === null);

  // M1 四象限 write→read 矩陣（檢查對齊——四象限配置（wrapRec，recKekHkdf）逐格對帳面；
  // 每格「write：blob 前綴（或配對門拒）→ read：同 cfg 自解行為」＋超集 cfg 讀子集 blob）。
  {
    const qCfg10 = (): NoteCryptoConfig => ({ ...TACET, wrapRec: 'jr1r.' });
    const qCfg01 = (): NoteCryptoConfig => ({ ...TACET, recKekHkdf: 'jr1r.', recKekSalt: recSalt20 });
    const wrapQ = async (c: NoteCryptoConfig): Promise<string> => {
      try { return await wrapNoteKeyWithRecToken(c, noteKey, recToken20, identityA); }
      catch (e) { return (e as Error).message; }
    };
    const b00q = await wrapQ({ ...TACET });
    const b10q = await wrapQ(qCfg10());
    const b01q = await wrapQ(qCfg01());
    const b11q = await wrapQ({ ...TACET5 });
    await A('[20] M1 write 面四格：B00→jr1w.／B10→ERR_REC_CFG_PARTIAL／B01→ERR_REC_CFG_PARTIAL／B11→jr1r.（部分配置零寫出面——C1/C2 借形禁產）',
      b00q.startsWith('jr1w.') && b10q === 'ERR_REC_CFG_PARTIAL' && b01q === 'ERR_REC_CFG_PARTIAL' && b11q.startsWith('jr1r.'),
      b00q.slice(0, 5) + '/' + b10q + '/' + b01q + '/' + b11q.slice(0, 5));
    const r00q = await unwrapNoteKeyWithRecToken({ ...TACET }, b00q, recToken20, identityA);
    const r11q = await unwrapNoteKeyWithRecToken({ ...TACET5 }, b11q, recToken20, identityA);
    await A('[20] M1 read 面自解格：B00/B11 同 cfg 自 wrap 自 unwrap＝原 noteKey（B10/B01 無 blob＝write 面承載）',
      (await eqNoteKey20(r00q)) && (await eqNoteKey20(r11q)));
    await A('[20] M1 超集讀子集（升級路徑保護）：B10/B01 cfg 皆可讀 B00 舊 blob（舊面回落）',
      (await eqNoteKey20(await unwrapNoteKeyWithRecToken(qCfg10(), b00q, recToken20, identityA)))
      && (await eqNoteKey20(await unwrapNoteKeyWithRecToken(qCfg01(), b00q, recToken20, identityA))));
    await A('[20] M1 超集讀子集：B11 cfg 讀 B00 blob（雙試回落＝原 noteKey）、B00 cfg 讀 B11 blob（子集讀超集＝null——家族隔離對稱面）',
      (await eqNoteKey20(await unwrapNoteKeyWithRecToken({ ...TACET5 }, b00q, recToken20, identityA)))
      && ((await unwrapNoteKeyWithRecToken({ ...TACET }, b11q, recToken20, identityA)) === null));
  }

  // 源碼窗（計數錨——接線漂移即 RED；needle+1 式對照 [14][15][16] 母型；錨為敘述形且 docstring 零咬；
  // 檢查對齊 M1 後配對門落地——窗口全體重錨隨修正形；「HKDF 腿零借 cfg.wrap」的接線由 R2 贊毒化承載）
  const noteCryptoSrc20 = await srcOf('../src/client/note-crypto.ts');
  await A('[20] 源碼窗：專屬 AAD 接線恰 2（wrap seal 面與 unwrap open 面各恰 1——回收共用面復活/錯位接線即變異）',
    noteCryptoSrc20.split("kek, 'notekey-rec')").length === 2 && noteCryptoSrc20.split("'notekey-rec', cfg.wrapRec)").length === 2);
  await A('[20] 源碼窗：世代配對門恰 1（ERR_REC_CFG_PARTIAL 拋點，split 帳＝出現＋1——門摘除＝拒寫面失效即 RED）',
    noteCryptoSrc20.split("throw new Error('ERR_REC_CFG_PARTIAL')").length === 2);
  await A('[20] 源碼窗：配對門接線形恰 1（wrapRec 或 recKekHkdf 在場即入門——單欄短路復活即形變異）',
    noteCryptoSrc20.split('if (cfg.wrapRec || cfg.recKekHkdf) {').length === 2
    && noteCryptoSrc20.split("if (!cfg.wrapRec || !cfg.recKekHkdf) throw new Error('ERR_REC_CFG_PARTIAL');").length === 2);
  await A('[20] 源碼窗：HKDF 專責接線恰 1（兩欄齊備守衛＋快檢條件面——派生雙模/C2 借形復活/短路回歸即變異）',
    noteCryptoSrc20.split('if (cfg.wrapRec && cfg.recKekHkdf && wrapped.startsWith(cfg.wrapRec)) {').length === 2);
  await A('[20] 源碼窗：PBKDF2 fallback 殘留歸零＋deriveRecKek 呼叫面恰 3（非空洞計數：fallback 形歸零＋def＋兩呼叫端在場——C2 收口面）',
    noteCryptoSrc20.split('if (!cfg.recKekHkdf) return deriveKek').length === 1
    && noteCryptoSrc20.split('deriveRecKek(').length === 4);
  await A('[20] 源碼窗：deriveRecLegacyKek def＋呼叫恰 3（split 帳＝出現＋1；legacy 本體單一真相——寫面＋讀面同源）',
    noteCryptoSrc20.split('deriveRecLegacyKek(').length === 4);
  await A('[20] 源碼窗：cfg.wrapRec 敘述形恰 2（配對門 XOR 一對——借用面復活即計數變異；快檢面零咬：腿接線是 startsWith 閉括號形非 XOR 敘述形）',
    noteCryptoSrc20.split('cfg.wrapRec ||').length === 3
    && noteCryptoSrc20.split('!cfg.wrapRec ||').length === 2);

  // R 系毒化（自毒化驗齒——/tmp 拷貝樹 fresh import，出生即棄；期望值真跑後定值，帳面直覺禁沿；
  // 檢查對齊：R2 重錨＝info 字面→KAT 世代齒、R4 label 對齊、R5 新案＝配對門（C1/C2 唯一閘承載））
  const getBuiltin20 = (id: string): unknown =>
    (globalThis as unknown as { process?: { getBuiltinModule?: (i: string) => unknown } }).process?.getBuiltinModule?.(id);
  const fs20 = getBuiltin20('node:fs') as {
    rmSync?: (p: string, o?: { recursive: boolean; force?: boolean }) => void;
    cpSync?: (a: string, b: string, o?: { recursive: boolean; filter?: (s: string) => boolean }) => void;
    readFileSync?: (p: string, e?: string) => string;
    writeFileSync?: (p: string, c: string, e?: string) => void;
    mkdtempSync?: (p: string) => string;
    existsSync?: (p: string) => boolean;
  } | undefined;
  const os20 = getBuiltin20('node:os') as { tmpdir?: () => string } | undefined;
  const inner20 = (getBuiltin20('node:process') as { env?: Record<string, string | undefined> } | undefined)?.env?.POISON_GATE_INNER === '1';
  const ready20 = !!os20?.tmpdir && !!fs20?.mkdtempSync && !!fs20?.cpSync && !!fs20?.readFileSync && !!fs20?.writeFileSync && !!fs20?.rmSync;
  const needleR1 = "    return sealNoteKey(cfg.wrapRec, noteKey, kek, 'notekey-rec');";
  const needleR3 = "    const legacyKek = await deriveRecLegacyKek(cfg, recToken, identity);";
  const needleR5 = "if (!cfg.wrapRec || !cfg.recKekHkdf) throw new Error('ERR_REC_CFG_PARTIAL');";
  const srcNow20 = await srcOf('../src/client/note-crypto.ts');
  await A('[20] 毒化錨前綴自檢（毒化窗同字面點數先行；split 計數帳＝出現數＋1）',
    srcNow20.split(needleR1).length === 2 && srcNow20.split(needleR3).length === 2
    && srcNow20.split("const info = 'journal-kek-rec-v1:'").length === 2 && srcNow20.split(needleR5).length === 2);
  if (inner20 || !ready20) {
    await A('[20] 毒化矩陣載體就緒（node 內建模組在場；內層遞迴由 sentinel 跳過＝正常；缺席＝顯性 FAIL）',
      inner20 && !ready20 ? false : inner20, 'env unavailable AND not inner');
  } else {
    const repoRoot20 = new URL('..', import.meta.url).pathname;
    const skip20 = (s: string): boolean => s.endsWith('/.git') || s.includes('/.git/') || s.includes('/node_modules') || s.split('/').pop() === 'node_modules';
    const trees20: string[] = [];
    const withPoison20 = async (applyS: (s: string) => string, probe: (dir: string) => Promise<void>): Promise<void> => {
      const dir = fs20!.mkdtempSync!(os20!.tmpdir!() + '/t20-')!;
      trees20.push(dir);
      try {
        fs20!.cpSync!(repoRoot20, dir, { recursive: true, filter: (s: string) => !skip20(s) });
        const p = dir + '/src/client/note-crypto.ts';
        const s0 = fs20!.readFileSync!(p, 'utf8');
        fs20!.writeFileSync!(p, applyS(s0), 'utf8');
        await probe(dir);
      } finally {
        fs20!.rmSync!(dir, { recursive: true, force: true });
      }
    };
    const freshImport20 = async (dir: string): Promise<Record<string, unknown>> => await import('file://' + dir + '/src/client/note-crypto.ts') as Record<string, unknown>;
    const baseCfg20 = (): NoteCryptoConfig => ({ ...TACET, wrapRec: 'jr1r.', recKekHkdf: 'jr1r.', recKekSalt: recSalt20 });

    // R1 摘專屬 AAD（寫面接回共用 'notekey'）→ jr1r. 新面 unwrap 死＝單純換前綴假收口（designated）
    await withPoison20(
      (s: string) => s.replace(needleR1, "    return sealNoteKey(cfg.wrapRec, noteKey, kek, 'notekey');"),
      async (dir: string) => {
        const mod = (await freshImport20(dir)) as typeof import('../src/client/note-crypto.ts');
        const cfg = baseCfg20();
        const nk = await mod.generateNoteKey();
        const rt = mod.generateRecToken();
        const blob = await mod.wrapNoteKeyWithRecToken(cfg, nk, rt, identityA);
        const back = await mod.unwrapNoteKeyWithRecToken(cfg, blob, rt, identityA);
        await A('[20] 毒化 R1 摘專屬 AAD → 新面 unwrap 死（blob 內 AAD 舊契約形——designated）', back === null, String(back !== null));
      });
    // R2 HKDF info 域摘除（重錨：毒化打 info 字面——info 變數吃 recKekHkdf 值本身、
    // 家族成名域零在場→KAT 凍結 blob unwrap 死＝KAT 世代齒一次到位（designated））
    await withPoison20(
      (s: string) => s.replace("const info = 'journal-kek-rec-v1:' + hkdfTail;", 'const info = hkdfTail;'),
      async (dir: string) => {
        const mod = (await freshImport20(dir)) as typeof import('../src/client/note-crypto.ts');
        const back = await mod.unwrapNoteKeyWithRecToken(baseCfg20(), KAT_BLOB_R20, '62ff0221e30b56740ec210cd36df2e9667841585c6d0fcd5200826b965aa36a5', 'kat-id-0000000000000000');
        await A('[20] 毒化 R2 info 字面移除 → KAT blob unwrap 死（KAT 世代齒——info 有入派生的正向翻面——designated）', back === null, String(back !== null));
      });
    // R3 摘舊面雙試（legacy 派生錯鹽）→ 新世代讀舊 blob 死（過渡保護有齒）＋舊 cfg 面同死（同一本體）
    await withPoison20(
      (s: string) => s.replace(needleR3, "    const legacyKek = await deriveRecLegacyKek(cfg, recToken, identity + 'x');"),
      async (dir: string) => {
        const mod = (await freshImport20(dir)) as typeof import('../src/client/note-crypto.ts');
        const cfg = baseCfg20();
        const nk = await mod.generateNoteKey();
        const rt = mod.generateRecToken();
        const legacy = await mod.wrapNoteKeyWithRecToken(TACET, nk, rt, identityA);
        const back = await mod.unwrapNoteKeyWithRecToken(cfg, legacy, rt, identityA);
        await A('[20] 毒化 R3 摘舊面雙試 → 新世代讀舊 blob 死（designated——過渡保護有齒）', back === null, String(back !== null));
        const backOld = await mod.unwrapNoteKeyWithRecToken(TACET, legacy, rt, identityA);
        await A('[20] 毒化 R3 舊 cfg 面同死（legacy 派生本體單一真相——兩處呼叫同源）', backOld === null, String(backOld !== null));
      });
    // R4 前綴借用面復活（wrapRec 面接回 cfg.wrap）→ 寫面 fallback jr1w.（designated；契約翻轉齒由 P1 前綴斷言承載）
    await withPoison20(
      (s: string) => s.replace(needleR1, "    return sealNoteKey(cfg.wrap, noteKey, kek, 'notekey-rec');"),
      async (dir: string) => {
        const mod = (await freshImport20(dir)) as typeof import('../src/client/note-crypto.ts');
        const cfg = baseCfg20();
        const nk = await mod.generateNoteKey();
        const rt = mod.generateRecToken();
        const blob = await mod.wrapNoteKeyWithRecToken(cfg, nk, rt, identityA);
        await A('[20] 毒化 R4 前綴借用面復活 → 寫面 fallback jr1w.（毒化執行證——契約翻轉齒由 P1 前綴斷言承載）',
          typeof blob === 'string' && blob.startsWith('jr1w.'), String(blob ?? '').slice(0, 8));
      });
    // R5 忠實回退（檢查對齊新增案——C1/C2 拒寫面的唯一閘承載；designated）：
    // 門分支回寫生產形（wrapRec 面吃 legacy 派生＋notekey-rec 契約），尾端
    // cfg.wrap 腿原樣留任（wrapRec 缺席續走 cfg.wrap＋poisoned deriveRecKef HKDF）＝
    // 兩歷史缺陷象限（C1＝jr1r.×PBKDF2／C2＝jr1w.×HKDF）寫出面精確重現——毒化代碼照寫、
    // 兩缺陷形復活並自解 null 的行為翻面承載。
    const poisonR5 = (s: string): string => s.replace(
      "  if (cfg.wrapRec || cfg.recKekHkdf) {\n    if (!cfg.wrapRec || !cfg.recKekHkdf) throw new Error('ERR_REC_CFG_PARTIAL');\n    const kek = await deriveRecKek(cfg, recToken);\n    return sealNoteKey(cfg.wrapRec, noteKey, kek, 'notekey-rec');\n  }",
      '  if (cfg.wrapRec) {\n    const kek = await deriveRecLegacyKek(cfg, recToken, identity);\n    return sealNoteKey(cfg.wrapRec, noteKey, kek, "notekey-rec");\n  }',
    );
    await withPoison20(poisonR5, async (dir: string) => {
      const mod = (await freshImport20(dir)) as typeof import('../src/client/note-crypto.ts');
      const nk = await mod.generateNoteKey();
      const rt = mod.generateRecToken();
      const blobC1 = await mod.wrapNoteKeyWithRecToken({ ...TACET, wrapRec: 'jr1r.' }, nk, rt, identityA);
      const blobC2 = await mod.wrapNoteKeyWithRecToken({ ...TACET, recKekHkdf: 'jr1r.', recKekSalt: recSalt20 }, nk, rt, identityA);
      const backC1 = await mod.unwrapNoteKeyWithRecToken({ ...TACET, wrapRec: 'jr1r.' }, blobC1, rt, identityA);
      await A('[20] 毒化 R5 忠實回退 → C1 歷史缺陷形復活（jr1r.×PBKDF2 blob 寫出＋毒形讀面自解 null＝B10 象限寫得出讀不回——designated）',
        typeof blobC1 === 'string' && blobC1.startsWith('jr1r.') && backC1 === null,
        String(blobC1 ?? '').slice(0, 5) + '/' + String(backC1 !== null));
      await A('[20] 毒化 R5 忠實回退 → C2 歷史缺陷形復活（jr1w. 前綴 carrying 派生 HKDF blob 寫出——designated；借形契約面重現）',
        typeof blobC2 === 'string' && blobC2.startsWith('jr1w.'), String(blobC2 ?? '').slice(0, 5));
    });
    // 檢核：R5 毒化代碼（忠實回退形）寫出的 C1 形 blob，在守衛形（未毒化）讀面下不可救——配對門價值的直接行為證（缺口行為化）
    {
      const dirP = fs20!.mkdtempSync!(os20!.tmpdir!() + '/t20r5-')!;
      trees20.push(dirP);
      try {
        fs20!.cpSync!(repoRoot20, dirP, { recursive: true, filter: (s: string) => !skip20(s) });
        const pP = dirP + '/src/client/note-crypto.ts';
        const sP = fs20!.readFileSync!(pP, 'utf8');
        if (poisonR5(sP) === sP) throw new Error('R5 anchor missing');
        fs20!.writeFileSync!(pP, poisonR5(sP), 'utf8');
        const modP = (await import('file://' + dirP + '/src/client/note-crypto.ts')) as typeof import('../src/client/note-crypto.ts');
        const nkP = await modP.generateNoteKey();
        const rtP = (await modP.generateRecToken());
        const rawP = hex(new Uint8Array(await crypto.subtle.exportKey('raw', nkP)));
        const blobC1 = await modP.wrapNoteKeyWithRecToken({ ...TACET, wrapRec: 'jr1r.' }, nkP, rtP, identityA);
        const rawEqP = async (k: CryptoKey | null): Promise<boolean> => k !== null && hex(new Uint8Array(await crypto.subtle.exportKey('raw', k))) === rawP;
        const back = await unwrapNoteKeyWithRecToken({ ...TACET, wrapRec: 'jr1r.' }, blobC1, rtP, identityA);
        const backUp = await unwrapNoteKeyWithRecToken(TACET5, blobC1, rtP, identityA);
        await A('[20] 配對門價值行為證：R5 毒化代碼寫出 C1 形 blob → 守衛形讀面自解 null（B10 象限缺口的行為化翻面）',
          back === null, String(back === null));
        await A('[20] 配對門價值行為證：C1 形 blob 在完整新世代 cfg 下讀面亦 null（HKDF KEK≠PBKDF2 KEK——升級不救 B10）',
          backUp === null && !(await rawEqP(back)),
          String(backUp === null) + '/' + String(await rawEqP(back)));
      } finally {
        fs20!.rmSync!(dirP, { recursive: true, force: true });
      }
    }
    // 常駐自證：毒化樹零殘留（本 run 喚出 6 棵全清——封閉集判準；出生即棄拷貝樹＋真樹 needle 計數自證）
    // 錨名：真樹 needle 對位錨（命名同款）——樹出生即棄，非毒化還原動作。
    const srcAfter20 = (getBuiltin20('node:fs') as { readFileSync?: (p: string, e?: string) => string })!.readFileSync!(
      new URL('../src/client/note-crypto.ts', import.meta.url).pathname, 'utf8');
    await A('[20] 真樹 needle 對位錨（真樹零突變的行程帶）',
      srcAfter20.split(needleR1).length === 2 && srcAfter20.split(needleR3).length === 2
      && srcAfter20.split("const info = 'journal-kek-rec-v1:'").length === 2 && srcAfter20.split(needleR5).length === 2);
    const existsSync20 = (p: string): boolean =>
      typeof fs20!.existsSync === 'function' ? fs20!.existsSync!(p) : false;
    await A('[20] 毒化樹零殘留（本 run 喚出 ' + trees20.length + ' 棵全清——封閉集判準）',
      trees20.length === 6 && trees20.every((t) => !existsSync20(t)));
  }
}
};

// ── 21. CI 供應鏈面（npm ci --ignore-scripts＋Dependabot runner 分流）──
//
// 外審 #1 的落地裁定：public 密碼學套件 repo 的 CI 安裝不吃依賴腳本——
// --ignore-scripts 是安裝面防線（postinstall/preinstall/prepare 全免執行）；
// Dependabot PR 走 GitHub-hosted runner 隔離（self-hosted runner 不接機器人分支）。
// 靜態錨面：workflow YAML 本體的接線（job-if C1 母型＋actor 分流＋runs-on fromJSON 陣列形）。
secOpen(21, '[21] CI 供應鏈面（npm ci --ignore-scripts＋dependabot runner 分流）'); if (secEnter(21)) {
{
  // 環境鍵＝.github 目錄存在（存在性鍵非檔名硬讀——r1 MINOR-3）：.github 不入包
  //（0.3.4 dist-only——src/scripts/.github 全不在 tarball）——tarball 樹硬讀
  // workflows＝未守衛 ENOENT，rc=1 尾段全吞。
  // 目錄缺席＝顯性 SKIP 行（消費端常態；[16]/[18] 毒化樹 pristine 基準由此同保線）；
  // 目錄在場而檔案缺席＝srcOf 硬 FAIL（repo 面牙齒不退位——軟讀文件名會把 repo 內
  // 摘 workflow 校準成靜默綠＝掉牙）。
  const fs21 = (globalThis as unknown as {
    process?: { getBuiltinModule?: (id: string) => { existsSync?: (p: string | URL) => boolean } | undefined };
  }).process?.getBuiltinModule?.('node:fs');
  const ghDir21 = !!fs21?.existsSync && fs21.existsSync(new URL('../.github/', import.meta.url));
  if (ghDir21) {
    const srcVy21 = await srcOf('../.github/workflows/verify.yml');
    const srcPy21 = await srcOf('../.github/workflows/publish.yml');
    await A('[21] verify.yml：npm ci --ignore-scripts（安裝面防線——依賴腳本零在場）',
      srcVy21.includes('npm ci --ignore-scripts'));
    await A('[21] verify.yml：job-if 同 repo 保衛（C1 母型——fork／他 repo branch 不上 runner；dependabot 分支照跑不擋＝分流入 RUN 面——r1 MAJOR-1）',
      /if: github\.event_name != 'pull_request' \|\| github\.event\.pull_request\.head\.repo\.full_name == github\.repository/.test(srcVy21));
    // 0.5.3 J4：分流鍵 actor→PR 作者（github.event.pull_request.user.login）——regex 隨碼同步；
    // 新/舊兩形 regex 共用於下方 J4-CHG-3 毒化（毒後新形翻 false／舊形翻 true＝designated）。
    const reRunsOnNew21 = /runs-on: \$\{\{ fromJSON\(github\.event_name == 'pull_request' && github\.event\.pull_request\.user\.login == 'dependabot\[bot\]' && '\["ubuntu-latest"\]' \|\| '\["self-hosted","journal-core"\]'\) \}\}/;
    const reRunsOnOld21 = /runs-on: \$\{\{ fromJSON\(github\.event_name == 'pull_request' && github\.actor == 'dependabot\[bot\]' && '\["ubuntu-latest"\]' \|\| '\["self-hosted","journal-core"\]'\) \}\}/;
    await A('[21] verify.yml：runs-on dependabot 分流＝fromJSON 陣列形（PR 作者 user.login→["ubuntu-latest"]；fallback fromJSON 兩標籤組 ["self-hosted","journal-core"]——裸逗號字串 fallback＝StringToken 單一 literal 標籤缺陷形零承載，r2 MAJOR-1；0.5.3 J4 鍵 actor→PR 作者）',
      reRunsOnNew21.test(srcVy21));
    await A('[21] publish.yml：npm ci --ignore-scripts（tag 驅動無 actor 面；typecheck+verify 先行＝腳本面零在場）',
      srcPy21.includes('npm ci --ignore-scripts'));
    // ── 0.5.3 J4 CI 工具鏈三齒：字串面毒化（workflow＝宣告檔無行為可跑——「拷貝樹」＝srcVy21
    //    字串本身，錨摘除→契約 regex 翻 false＝designated；錨 split 計數恰 1＝錯位防線，照 [23] 毒化錨母型）。
    // J4-CHG-3：runs-on 分流鍵 actor→PR 作者。錨取 runs-on 行獨有形（含 `== 'dependabot[bot]'`——top comment
    //   同 literal 用全形「＝」，不與錨重疊）；毒化＝復原舊形 github.actor（actor＝事件觸發者，人為 synchronize/
    //   reopen 可把機器人分支推上 self-hosted＝分流鍵偽裝面）。
    {
      const needleActor21 = "github.event.pull_request.user.login == 'dependabot[bot]'";
      const cntActor21 = srcVy21.split(needleActor21).length - 1;
      await A('[21] J4 分流鍵毒化錨恰 1（split 計數——runs-on 單點承載；top comment 全形＝形不重疊）', cntActor21 === 1, 'cnt=' + cntActor21);
      const poisonedActor21 = srcVy21.split(needleActor21).join("github.actor == 'dependabot[bot]'");
      await A('[21] J4 毒化（分流鍵復原舊形 github.actor）→ 新形契約 regex 翻 false＋舊形 regex 翻 true（designated；正碼新形 true／舊形 false）',
        cntActor21 === 1 && !reRunsOnNew21.test(poisonedActor21) && reRunsOnOld21.test(poisonedActor21) && !reRunsOnOld21.test(srcVy21));
      await A('[21] J4 註解隨碼同步＋actor 殘留歸零：top comment「PR 作者（github.event.pull_request.user.login）＝dependabot[bot]」在場＋verify.yml 全檔 github.actor 字面零殘留',
        srcVy21.includes('PR 作者（github.event.pull_request.user.login）＝dependabot[bot]') && !srcVy21.includes('github.actor'));
    }
    // J4-CHG-4：dts-fixture 步落真（dts-fixture.cjs:2 註解宣稱「CI 等價步在 verify workflow」——補真步）。
    //   契約＝步在場（name＋run 形）＋序：npm ci --ignore-scripts → typescript 前置（lockfile 版釘）→ typecheck
    //   → build（npm pack 不觸發 prepublishOnly＝dist 須先建）→ dts-fixture → verify。
    {
      const idx21 = (needle: string): number => srcVy21.indexOf(needle);
      const reDts21 = /- name: dts-fixture \(\.d\.ts consumers, both moduleResolution\)\n\s+run: node scripts\/dts-fixture\.cjs/;
      const needleDts21 = 'node scripts/dts-fixture.cjs';
      const cntDts21 = srcVy21.split(needleDts21).length - 1;
      const tsStep21 = 'npm install --no-save --no-audit --no-fund --ignore-scripts "typescript@'; // 旗標在場後字面同步（與下方 --ignore-scripts 齒同源）
      const orderDts21 = idx21('run: npm ci --ignore-scripts') >= 0 && idx21('run: npm ci --ignore-scripts') < idx21(tsStep21)
        && idx21(tsStep21) < idx21('run: npm run typecheck') && idx21('run: npm run typecheck') < idx21('run: npm run build')
        && idx21('run: npm run build') < idx21(needleDts21) && idx21(needleDts21) < idx21('run: npm run verify');
      await A('[21] J4 dts-fixture 步落真：步在場（name＋run 形）＋序 npm ci → typescript 前置（lockfile 版釘）→ typecheck → build → dts-fixture → verify',
        reDts21.test(srcVy21) && orderDts21);
      await A('[21] J4 dts-fixture 毒化錨恰 1（split 計數——步單點承載）', cntDts21 === 1, 'cnt=' + cntDts21);
      await A('[21] J4 毒化（dts-fixture 步 run 字面摘除→占位 # REMOVED）→ 補步契約 regex 翻 false（designated；正碼 true）',
        cntDts21 === 1 && reDts21.test(srcVy21) && !reDts21.test(srcVy21.split(needleDts21).join('# REMOVED')));
    }
    // J4-CHG-5：子路徑 runtime import 探針步（scripts/ci-subpath-probe.cjs——0.5.0 漏 ./client/keyring exports
    //   subpath 型回歸網：dts-fixture 只證 types 條件，探針證 default 條件 runtime 解析）。檔在場＋不入 tarball
    //  （package.json files 白名單零 scripts——dist-only 母型保線）＋exports 鍵數 17（帳齒：exports 增減即咬；R3a +2＝./secret/jr5s＋./secret/jr5e）。
    {
      const reProbe21 = /- name: Subpath import probe \(package\.json exports, runtime ESM\)\n\s+run: node scripts\/ci-subpath-probe\.cjs/;
      const needleProbe21 = 'ci-subpath-probe';
      const cntProbe21 = srcVy21.split(needleProbe21).length - 1;
      const probeFile21 = !!fs21?.existsSync && fs21.existsSync(new URL('../scripts/ci-subpath-probe.cjs', import.meta.url));
      const pkg21 = JSON.parse(await srcOf('../package.json')) as { files?: string[]; exports?: Record<string, unknown> };
      await A('[21] J4 子路徑探針步落真：workflow 步在場（dts-fixture 之後、verify 之前）＋scripts/ci-subpath-probe.cjs 檔在場＋scripts 不入 files 白名單（dist-only 母型）＋exports 鍵數 17',
        reProbe21.test(srcVy21)
        && srcVy21.indexOf('node scripts/dts-fixture.cjs') < srcVy21.indexOf('node scripts/ci-subpath-probe.cjs')
        && srcVy21.indexOf('node scripts/ci-subpath-probe.cjs') < srcVy21.indexOf('run: npm run verify')
        && probeFile21 && Array.isArray(pkg21.files) && !pkg21.files.includes('scripts') && Object.keys(pkg21.exports ?? {}).length === 17);
      await A('[21] J4 探針毒化錨恰 1（split 計數——probe 檔名字面 workflow 內單點承載）', cntProbe21 === 1, 'cnt=' + cntProbe21);
      await A('[21] J4 毒化（探針步檔名字面摘除）→ 探針契約 regex 翻 false（designated；正碼 true）',
        cntProbe21 === 1 && reProbe21.test(srcVy21) && !reProbe21.test(srcVy21.split(needleProbe21).join('REMOVED')));
    }
    // 外審 2026-11-10：Install typescript 步 --ignore-scripts 旗標在場（in-file D4 保險面步保留——旗標＝
    //   「禁恢復 scripts」裁定同向；typescript 本無 install 腳本，旗標令此步腳本面防禦永不例外）＋舊「不帶 --ignore-scripts」
    //   註解字面摘除（註解同步帳）。字面與 J4-CHG-4 tsStep21 needle 同源（旗標摘除＝兩案同咬）。
    //   探針 root 具名 import 齒：動態 import 只證模組可解析、缺具名匯出不咬（K5 根入口滯後盲區）——靜態具名 import 清單
    //   （link 期即紅）＋型腿 .d.ts 字面在場為契約。
    {
      await A('[21] verify.yml：Install typescript 步 --ignore-scripts 在場（in-file D4 保險面保留——旗標禁恢復 scripts 同向）＋舊「不帶 --ignore-scripts」註解摘除（註解同步帳）',
        srcVy21.includes('npm install --no-save --no-audit --no-fund --ignore-scripts "typescript@') && !srcVy21.includes('不帶 --ignore-scripts'));
      const probeSrc21 = await srcOf('../scripts/ci-subpath-probe.cjs');
      await A('[21] J4 子路徑探針 root 具名 import 斷言在場（匯出缺口咬面——靜態具名 import 形字面＋keyRingBumpEpoch 值腿＋RingMacConfig/RingHighWater 型腿）',
        probeSrc21.includes('import { ${ROOT_NAMED.join(') && probeSrc21.includes("'keyRingBumpEpoch'") && probeSrc21.includes("'RingMacConfig'") && probeSrc21.includes("'RingHighWater'")
        && probeSrc21.includes('ROOT-NAMED-OK') && probeSrc21.includes("exports['.'].types"));
    }
  } else {
    // F-1：僵字面帳數摘除——舊形寫死『消費端計數帳 503』每版必過期；執行期插值
    // 不可行（tarball 全帳含 secCases 體系外段，secCases 求和≠帳總——插值即印錯數，比僵字面更糟）。
    // 0.3.4 dist-only 瘦身後本分支純防禦形：發行包零閘零 src 零 scripts＝可跑閘的樹必帶
    // .github（repo checkout）——SKIP 分支現實中不可達；語意只聲明 SKIP 顯形非 silent true。
    await A('[21] CI 源碼面：.github 缺席環境＝顯性 SKIP（非 silent true——0.3.4 dist-only 瘦身後發行包零閘零 workflows，此面為防禦分支；消費端帳數對照 README「CI 供應鏈面」行）',
      true, 'no .github dir — consumption tree face');
  }
  // 摘除自證（治理掃蕩補漏；fs 原語缺席環境＝顯性 FAIL 形自守衛——非 silent true）
  await A('[21] open-card-pr.sh 摘除（主機路徑＋GITHUB_TOKEN 線索面；fs 原語缺席＝顯性 FAIL 自守衛）',
    !!fs21?.existsSync && !fs21.existsSync(new URL('../scripts/open-card-pr.sh', import.meta.url)));
  // NIT-1 自證（isBrokenLink repo-root 錨定）：根錨路徑在場形（本 repo 常態 @scure 在場）
  // ＋CWD 無關面（probe 眼：lstat 走 import.meta.url 起手——cwd=任意時仍指 repo）。
  // 缺陷形（裸 '@scure/bip39' 殘留）＝源碼負向咬（regex 敘述形）。
  {
    const gateSrc21 = await srcOf('../scripts/verify-core-crypto.ts');
    await A('[21] NIT-1：isBrokenLink 路徑錨 = import.meta.url 起手（repo root 錨定——CWD 相對 lstat 誤報面收口）',
      /const repoRootRef = new URL\('\.\.\/node_modules\/@scure\/bip39', import\.meta\.url\)/.test(gateSrc21));
    await A('[21] NIT-1：裸 CWD 相對 lstat 殘留歸零（缺陷形負向——lstatSync\(\'@scure 直接形零殘留）',
      !/lstatSync\('@scure\/bip39'\)/.test(gateSrc21) && !/existsSync\('@scure\/bip39'\)/.test(gateSrc21));
    await A('[21] NIT-1：isBrokenLink 判準本體在場（lstat isSymbolicLink && !existsSync——斷鏈 vs 真缺席分流保線）',
      /isSymbolicLink\(\) && !fsMod\.existsSync\(repoRootRef\)/.test(gateSrc21));
    await A('[21] r2 MINOR-1：fs 直讀守衛＝URL 物件直傳（existsSync .github 在場面＋srcOf readFileSync rel 面——file: URL 原生接線，零 .pathname 中介）',
      /fs21\.existsSync\(new URL\('\.\.\/\.github\/', import\.meta\.url\)\)/.test(gateSrc21)
      && /fs\.readFileSync\(new URL\(rel, import\.meta\.url\), 'utf8'\)/.test(gateSrc21));
    await A('[21] r2 MINOR-1：fs 原語直讀 .pathname 形零殘留（缺陷形負向——URL %編碼失真→existsSync 恆 false→SKIP 分枝靜默退位面收口）',
      !/existsSync\(new URL\([^)]*\)\.pathname\)/.test(gateSrc21)
      && !/readFileSync\(new URL\([^)]*\)\.pathname/.test(gateSrc21));
  }
}
};

secOpen(23, '[23] loginRouteCore ladder 查表守衛（外審 #8 幽靈帳——現值 miss → ladder → 兩面 miss 才 createUser）'); if (secEnter(23)) {
{
  // getBuiltin23：node 內建模組動態存取（本段自備 helper——[19]/[21] 同構；structured type 零 node types 依賴）
  const getBuiltin23 = (id: string): unknown =>
    (globalThis as unknown as { process?: { getBuiltinModule?: (i: string) => unknown } }).process?.getBuiltinModule?.(id);
  const { DatabaseSync } = (getBuiltin23('node:sqlite') as { DatabaseSync?: unknown } | undefined) ?? {};
  if (!DatabaseSync) throw new Error('ERR_SQLITE_UNAVAILABLE');
  const { loginRouteCore } = await import('../src/server/auth.ts');
  const enc23 = new TextEncoder();
  const hex23 = (u8: Uint8Array): string => Array.from(u8).map((b) => b.toString(16).padStart(2, '0')).join('');
  const ncCrypto23 = (getBuiltin23('node:crypto') as { createHash?: (a: string) => { update: (s: string) => { digest: (e: string) => string } } } | undefined) ?? { createHash: () => { throw new Error('ERR_CRYPTO_UNAVAILABLE'); } };
  const sha256Sync23 = (s: string): string => ncCrypto23.createHash!('sha256').update(s).digest('hex');
  const sha23 = async (s: string): Promise<string> => hex23(new Uint8Array(await crypto.subtle.digest('SHA-256', enc23.encode(s))));
  // PH1 hex64 樣本（直入 login body）：loginRouteCore 對 body 做 sha256Hex＝ph2——fixture 種子
  // 必須種 sha256(ph1)（雜湊後落表）；種 ph1 本身進 ph2 欄＝miss by construction（種錯層）。
  const ph1a23 = sha256Sync23('jr23-current-ph1');
  const ph1b23 = sha256Sync23('jr23-old-ph1');
  const ph1c23 = sha256Sync23('jr23-ghost-ph1');
  const ph1d23 = sha256Sync23('jr23-nolad-ph1');
  const ph1e23 = sha256Sync23('jr23-failo-ph1');
  const ph1x23 = sha256Sync23('jr23-sessi-ph1');
  const rowA23 = sha256Sync23(ph1a23);
  const row23old = sha256Sync23('jr23-v3cur-ph1');
  const row23x = sha256Sync23(ph1x23);

  const mkDb23 = (): { db: { exec: (s: string) => void; prepare: (s: string) => { run: (...p: unknown[]) => { changes: number }; get: (...p: unknown[]) => unknown; all: (...p: unknown[]) => unknown[] } }; env23: unknown } => {
    const db = new (DatabaseSync as new (p: string) => { exec: (s: string) => void; prepare: (s: string) => { run: (...p: unknown[]) => { changes: number }; get: (...p: unknown[]) => unknown; all: (...p: unknown[]) => unknown[] } })(':memory:');
    db.exec('CREATE TABLE login_rate (ip TEXT PRIMARY KEY, window_start INTEGER, count INTEGER)');
    db.exec('CREATE TABLE users (account_id TEXT PRIMARY KEY, ph2 TEXT UNIQUE, salt TEXT, wrapped_key TEXT, wrapped_rec TEXT, rec_hash TEXT)');
    return {
      db,
      env23: {
        DB: {
          prepare: (sql: string) => ({
            bind: (...params: unknown[]) => ({
              run: async () => {
                let results: unknown[] = [];
                try { results = db.prepare(sql).all(...params) as unknown[]; }
                catch { try { db.prepare(sql).run(...params); } catch {} }
                return { results, meta: {} };
              },
            }),
          }),
        },
      } as unknown as never,
    };
  };
  const USER_COLS23 = 'account_id AS userKey, ph2, salt, wrapped_key AS wrapped, wrapped_rec AS wrappedRec, rec_hash AS recHash';

  // ① 現值 hit：單查命中，ladder 零呼叫零建號（現值 hit 短路在 findByIdentityQuery）
  {
    const t = mkDb23();
    const calls23 = { ladder: 0, create: 0 };
    const store23 = {
      findByIdentityQuery: async (ph2: string) => (t.db.prepare(`SELECT ${USER_COLS23} FROM users WHERE ph2 = ?`).get(ph2) as unknown) || null,
      createUser: async () => { calls23.create++; return 'acct-ghost-23'; },
      getByUserKey: async () => null,
      revokeAllSessions: async () => {},
      insertSession: async () => {},
      ladderLookup: async () => { calls23.ladder++; return null; },
    };
    t.db.prepare("INSERT INTO users (account_id, ph2, salt, wrapped_key) VALUES ('acct-23a', ?, 's23', 'wr23')").run(rowA23);
    const res23 = await loginRouteCore(t.env23 as never, store23 as never, 'ip-23-1', ph1a23);
    const j23 = JSON.parse(await res23.text()) as { userKey: string; status: string };
    await A('[23] 現值 hit 回 200 ready（userKey 恰 acct-23a——登入 body 相容現值契約）', res23.status === 200 && j23.status === 'ready' && j23.userKey === 'acct-23a');
    await A('[23] 現值 hit：ladderLookup 零呼叫（短路在 findByIdentityQuery）', calls23.ladder === 0);
    await A('[23] 現值 hit：createUser 零呼叫（零幽靈面）', calls23.create === 0);
  }

  // ② ladder hit（現值 miss）＝回舊帳不建幽靈；getByUserKey 讀現值（ph2Kind 語意照 ladder.ts）；
  //    session 歸宿舊帳 userKey
  {
    const t = mkDb23();
    const calls23 = { ladder: 0, create: 0, byKey: [] as string[] };
    let sess23: { tokenHash: string; userKey: string; expiresAt: number } | null = null;
    const store23 = {
      findByIdentityQuery: async (ph2: string) => (t.db.prepare(`SELECT ${USER_COLS23} FROM users WHERE ph2 = ?`).get(ph2) as unknown) || null,
      createUser: async () => { calls23.create++; return 'acct-ghost-23'; },
      getByUserKey: async (key: string) => { calls23.byKey.push(key); return (t.db.prepare(`SELECT ${USER_COLS23} FROM users WHERE account_id = ?`).get(key) as unknown) || null; },
      revokeAllSessions: async () => {},
      insertSession: async (tokenHash: string, userKey: string, expiresAt: number) => { sess23 = { tokenHash, userKey, expiresAt }; },
      ladderLookup: async () => { calls23.ladder++; return 'acct-23old'; },
    };
    t.db.prepare("INSERT INTO users (account_id, ph2, salt, wrapped_key) VALUES ('acct-23old', ?, 's23', 'wr23')").run(row23old);
    const res23 = await loginRouteCore(t.env23 as never, store23 as never, 'ip-23-2', ph1b23);
    const j23 = JSON.parse(await res23.text()) as { userKey: string; status: string };
    await A('[23] ladder hit → userKey=舊帳 acct-23old（不建幽靈）', j23.userKey === 'acct-23old' && calls23.create === 0);
    await A('[23] ladder hit：ladderLookup 恰 1 呼叫（守衛接線在場）', calls23.ladder === 1);
    await A('[23] ladder hit 語意照 ladder.ts：回帳走 getByUserKey（現值面承載——非表列直接回）', calls23.byKey.length === 1 && calls23.byKey[0] === 'acct-23old');
    await A('[23] ladder hit → ready 分流（帳戶 ph2 在場）', j23.status === 'ready');
    await A('[23] ladder hit → session 落在舊帳 userKey（tokenSha256＋30 天）', sess23 !== null && (sess23 as { userKey: string }).userKey === 'acct-23old'
      && /^[0-9a-f]{64}$/.test((sess23 as { tokenHash: string }).tokenHash)
      && (sess23 as { expiresAt: number }).expiresAt > Date.now() + 29 * 86400e3);
  }

  // ③ 兩面 miss → 建 1 幽靈（ph2 恆等＝sha256(登入 PH1)）
  {
    const t = mkDb23();
    let inserted23: string | null = null;
    const calls23 = { ladder: 0 };
    const store23 = {
      findByIdentityQuery: async (ph2: string) => (t.db.prepare(`SELECT ${USER_COLS23} FROM users WHERE ph2 = ?`).get(ph2) as unknown) || null,
      createUser: async (ph2: string) => { inserted23 = ph2; return 'acct-ghost-23'; },
      getByUserKey: async () => null,
      revokeAllSessions: async () => {},
      insertSession: async () => {},
      ladderLookup: async () => { calls23.ladder++; return null; },
    };
    const res23 = await loginRouteCore(t.env23 as never, store23 as never, 'ip-23-3', ph1c23);
    const j23 = JSON.parse(await res23.text()) as { userKey: string; status: string };
    await A('[23] 兩面 miss → 建 1 幽靈（createUser 恰 1——幽靈語意照舊）', j23.userKey === 'acct-ghost-23');
    await A('[23] 幽靈 ph2 = sha256Hex(登入 PH1)（subtle 交叉驗——種子層對帳）', inserted23 !== null && inserted23 === await sha23(ph1c23));
    await A('[23] 兩面 miss：ladderLookup 有呼叫（配置在場＝守衛有接線）＋require_binding 分流', calls23.ladder === 1 && j23.status === 'require_binding');
  }

  // ④ lookup 未配置（optional undefined）＝0.2.3 單查行為零變（ladder 零呼叫——向後相容鐵律）
  {
    const t = mkDb23();
    const calls23 = { create: 0 };
    const store23 = {
      findByIdentityQuery: async (ph2: string) => (t.db.prepare(`SELECT ${USER_COLS23} FROM users WHERE ph2 = ?`).get(ph2) as unknown) || null,
      createUser: async () => { calls23.create++; return 'acct-ghost-23'; },
      getByUserKey: async () => null,
      revokeAllSessions: async () => {},
      insertSession: async () => {},
    };
    const res23 = await loginRouteCore(t.env23 as never, store23 as never, 'ip-23-4', ph1d23);
    const j23 = JSON.parse(await res23.text()) as { userKey: string };
    await A('[23] ladderLookup 未配置 → 直接建幽靈（0.2.3 單查行為恆等——optional 退場鐵律）', j23.userKey === 'acct-ghost-23' && calls23.create === 1);
  }

  // ⑤ ladder store 拋錯（表缺席）＝fail-open 視同 miss，不炸登入
  {
    const t = mkDb23();
    let createCalls23 = 0;
    const store23 = {
      findByIdentityQuery: async (ph2: string) => (t.db.prepare(`SELECT ${USER_COLS23} FROM users WHERE ph2 = ?`).get(ph2) as unknown) || null,
      createUser: async () => { createCalls23++; return 'acct-ghost-23'; },
      getByUserKey: async () => null,
      revokeAllSessions: async () => {},
      insertSession: async () => {},
      ladderLookup: async () => { throw new Error('no such table: ph2_ladder'); },
    };
    const res23 = await loginRouteCore(t.env23 as never, store23 as never, 'ip-23-5', ph1e23);
    const j23 = JSON.parse(await res23.text()) as { userKey: string };
    await A('[23] ladder 拋錯 fail-open＝登入不炸、續建幽靈（tacet store.ts 母型上位）', res23.status === 200 && j23.userKey === 'acct-ghost-23' && createCalls23 === 1);
  }

  // ⑥ ladder hit：帳戶現值已旋轉（ph2 異值欄面）——status 分流照 user?.ph2 實值
  {
    const t = mkDb23();
    const store23 = {
      findByIdentityQuery: async (ph2: string) => (t.db.prepare(`SELECT ${USER_COLS23} FROM users WHERE ph2 = ?`).get(ph2) as unknown) || null,
      createUser: async () => 'acct-ghost-23',
      getByUserKey: async (key: string) => (t.db.prepare(`SELECT ${USER_COLS23} FROM users WHERE account_id = ?`).get(key) as unknown) || null,
      revokeAllSessions: async () => {},
      insertSession: async () => {},
      ladderLookup: async () => 'acct-23old',
    };
    t.db.prepare("INSERT INTO users (account_id, ph2, salt, wrapped_key) VALUES ('acct-23old', 'ph2-rotated-current-23', 's23', 'wr23')").run();
    const res23 = await loginRouteCore(t.env23 as never, store23 as never, 'ip-23-6', ph1b23);
    const j23 = JSON.parse(await res23.text()) as { userKey: string; status: string };
    await A('[23] ladder hit（現值已旋轉異值欄）→ userKey=舊帳、status=ready（user?.ph2 在場分流本體契約）', j23.userKey === 'acct-23old' && j23.status === 'ready');
  }

  // ⑧ J4-CHG-1（0.5.3）：限流 429 帶 Retry-After——rateLimitedResponse 接線面（真 node:sqlite
  //    login_rate 直驅：同 ip 連發 11 次，AUTH_RATE 10/min 第 11 發 429）。毒前值 '60' 留給 ⑦ J4 毒化對照。
  let retryAfterReal23: string | null = null;
  {
    const { rateLimitedResponse, errResponse } = await import('../src/server/auth.ts');
    const t = mkDb23();
    const store23 = {
      findByIdentityQuery: async (ph2: string) => (t.db.prepare(`SELECT ${USER_COLS23} FROM users WHERE ph2 = ?`).get(ph2) as unknown) || null,
      createUser: async () => 'acct-ghost-23',
      getByUserKey: async () => null,
      revokeAllSessions: async () => {},
      insertSession: async () => {},
    };
    t.db.prepare("INSERT INTO users (account_id, ph2, salt, wrapped_key) VALUES ('acct-23a', ?, 's23', 'wr23')").run(rowA23);
    const resps23: Response[] = [];
    for (let i = 0; i < 11; i++) resps23.push(await loginRouteCore(t.env23 as never, store23 as never, 'ip-23-rl', ph1a23));
    const last23 = resps23[10]!;
    retryAfterReal23 = last23.headers.get('Retry-After');
    await A('[23] J4 限流命中（AUTH_RATE 10/min 第 11 發）→ 429 ERR_RATE_LIMITED 帶 Retry-After: 60（＝windowMs 60_000 單窗設計窗長）＋CORS 頭在場（corsResponse 包裹面同 errResponse）',
      last23.status === 429 && retryAfterReal23 === '60' && (await last23.text()) === 'ERR_RATE_LIMITED' && last23.headers.get('Access-Control-Allow-Origin') === '*',
      'status=' + last23.status + ' retry=' + retryAfterReal23);
    await A('[23] J4 限流窗內前 10 發正常 200 登入照綠且零 Retry-After（未命中面零變——Retry-After 只隨 429 出現）',
      resps23.slice(0, 10).every((r) => r.status === 200 && r.headers.get('Retry-After') === null));
    const direct23 = rateLimitedResponse();
    const plain23 = errResponse('ERR_RATE_LIMITED', 429);
    const barrel23 = (await import('../src/index.ts')) as unknown as { rateLimitedResponse?: unknown };
    await A('[23] J4 rateLimitedResponse 直呼形＝errResponse(\'ERR_RATE_LIMITED\', 429) 同 status/body/CORS 面、唯一差＝Retry-After 頭（errResponse 本體零動）＋barrel 同一函式（單一真相）',
      direct23.status === plain23.status && (await direct23.text()) === (await plain23.text())
      && direct23.headers.get('Access-Control-Allow-Origin') === plain23.headers.get('Access-Control-Allow-Origin')
      && direct23.headers.get('Retry-After') === '60' && plain23.headers.get('Retry-After') === null
      && barrel23.rateLimitedResponse === rateLimitedResponse);
  }

  // ⑦ 毒化（拷貝樹 in-gate，母型）：ladderGuard 接線摘除 → ladder hit 案翻建幽靈。
  // 毒化跑在 /tmp 拷貝樹＝本 repo 樹 byte 不動；還原 byte-exact＋樹出生即棄。
  // POISON_GATE_INNER sentinel（[16]/[18]/[20] 遞迴防線母型）：內層跑份自我跳過毒化節。
  {
    const inner23 = (getBuiltin23('node:process') as { env?: Record<string, string | undefined> } | undefined)?.env?.POISON_GATE_INNER === '1';
    if (inner23) {
      await A('[23] 毒化證據：內層跑份自我跳過（POISON_GATE_INNER sentinel——遞迴防線母型）', true, 'POISON_GATE_INNER=1');
    } else {
      const fs23 = (getBuiltin23('node:fs') as {
        mkdtempSync?: (p: string) => string;
        mkdirSync?: (p: string, o?: unknown) => void;
        copyFileSync?: (a: string | URL, b: string) => void;
        readdirSync?: (p: string | URL) => string[];
        readFileSync?: (p: string | URL, e: string) => string;
        writeFileSync?: (p: string, s: string, e: string) => void;
        rmSync?: (p: string, o?: unknown) => void;
      } | undefined) ?? undefined;
      const path23x = (getBuiltin23('node:path') as { join?: (...p: string[]) => string } | undefined) ?? undefined;
      const os23 = (getBuiltin23('node:os') as { tmpdir?: () => string } | undefined) ?? undefined;
      const url23 = (getBuiltin23('node:url') as { pathToFileURL?: (p: string) => { href: string } } | undefined) ?? undefined;
      if (!fs23?.mkdtempSync || !path23x?.join || !os23?.tmpdir || !url23?.pathToFileURL) {
        // 原語缺席環境＝顯性 SKIP 行（非 silent true——環境鍵母型）
        await A('[23] 毒化面（原語缺席環境）＝顯性 SKIP 行，毒化證據缺席顯形非 silent true',
          false, 'node fs/path/os/url 原語缺席——毒化面 skip（消費端精簡 Node 形；repo 樹常態不見此行）');
      } else {
        // 拷貝樹源＝本閘的套件根（import.meta.url 起手——repo 樹與消費樹同構，零硬編碼路徑）
        const pkgRootUrl23 = new URL('../', import.meta.url);
        const srcDirUrl23 = new URL('src/server/', pkgRootUrl23);
        const tree23 = fs23.mkdtempSync!(path23x.join(os23.tmpdir(), 't23-ladder-'));
        fs23.mkdirSync!(path23x.join(tree23, 'src/server'), { recursive: true });
        const filesSer23 = fs23.readdirSync!(srcDirUrl23).filter((f) => f.endsWith('.ts'));
        for (const f of filesSer23) fs23.copyFileSync!(new URL('src/server/' + f, pkgRootUrl23), path23x.join(tree23, 'src/server', f));
        await A('[23] 毒化樹拷貝：src/server 全檔在場（auth.ts＋依賴鏈四檔≥5）', filesSer23.length >= 5 && filesSer23.includes('auth.ts'), 'n=' + filesSer23.length);
        // 毒化錨（唯一）：接線面 `?? (await ladderGuard(store, ph2))` 摘除 → 單查直路
        //（removal-form——毒面＝ladder hit 案翻建幽靈；未配置案照綠＝行為面恰此面翻）。
        const needle23 = '(await store.findByIdentityQuery(ph2)) ?? (await ladderGuard(store, ph2))';
        const srcAuth23 = fs23.readFileSync!(new URL('src/server/auth.ts', pkgRootUrl23), 'utf8');
        const cnt23 = srcAuth23.split(needle23).length - 1;
        await A('[23] 毒化錨恰 1（split 計數——接線形單點承載）', cnt23 === 1, 'cnt=' + cnt23);
        if (cnt23 === 1) {
          fs23.writeFileSync!(path23x.join(tree23, 'src/server/auth.ts'), srcAuth23.split(needle23).join('await store.findByIdentityQuery(ph2)'), 'utf8');
          try {
            const modP = (await import(url23.pathToFileURL(path23x.join(tree23, 'src/server/auth.ts')).href + '?poison23=1')) as unknown as { loginRouteCore: typeof loginRouteCore };
            const tP = mkDb23();
            const storeP = {
              findByIdentityQuery: async () => null,
              createUser: async () => 'acct-ghost-23',
              getByUserKey: async (key: string) => (tP.db.prepare(`SELECT ${USER_COLS23} FROM users WHERE account_id = ?`).get(key) as unknown) || null,
              revokeAllSessions: async () => {},
              insertSession: async () => {},
              ladderLookup: async () => 'acct-23old',
            };
            tP.db.prepare("INSERT INTO users (account_id, ph2, salt, wrapped_key) VALUES ('acct-23old', ?, 's23', 'wr23')").run(row23old);
            const resP = await modP.loginRouteCore(tP.env23 as never, storeP as never, 'ip-23-P', ph1b23);
            const jP = JSON.parse(await resP.text()) as { userKey: string; status: string };
            await A('[23] 毒化（ladderGuard 接線摘除）→ ladder hit 案翻建幽靈（行為面真翻——designated）',
              jP.userKey === 'acct-ghost-23', 'userKey=' + jP.userKey);
          } catch (e) {
            await A('[23] 毒化重演（行為面真翻）', false, 'crash: ' + String((e as Error).message).slice(0, 160));
          }
          fs23.writeFileSync!(path23x.join(tree23, 'src/server/auth.ts'), srcAuth23, 'utf8');
          // J4-CHG-1 齒（0.5.3）：同樹二次毒化（ladder 毒化已 byte-exact 還原後再動）——錨
          // `return rateLimitedResponse();` 摘除→復原舊形 errResponse('ERR_RATE_LIMITED', 429) → 第 11 發
          // status 照 429 但 Retry-After 翻 null（毒前 ⑧ 實測 '60'）＝恰頭面翻、status/body 零變。
          const needle23b = 'return rateLimitedResponse();';
          const cnt23b = srcAuth23.split(needle23b).length - 1;
          await A('[23] J4 Retry-After 毒化錨恰 1（split 計數——loginRouteCore 限流分支單點承載）', cnt23b === 1, 'cnt=' + cnt23b);
          if (cnt23b === 1) {
            fs23.writeFileSync!(path23x.join(tree23, 'src/server/auth.ts'), srcAuth23.split(needle23b).join("return errResponse('ERR_RATE_LIMITED', 429);"), 'utf8');
            try {
              const modP2 = (await import(url23.pathToFileURL(path23x.join(tree23, 'src/server/auth.ts')).href + '?poison23b=1')) as unknown as { loginRouteCore: typeof loginRouteCore };
              const tP2 = mkDb23();
              const storeP2 = {
                findByIdentityQuery: async (ph2: string) => (tP2.db.prepare(`SELECT ${USER_COLS23} FROM users WHERE ph2 = ?`).get(ph2) as unknown) || null,
                createUser: async () => 'acct-ghost-23',
                getByUserKey: async () => null,
                revokeAllSessions: async () => {},
                insertSession: async () => {},
              };
              tP2.db.prepare("INSERT INTO users (account_id, ph2, salt, wrapped_key) VALUES ('acct-23a', ?, 's23', 'wr23')").run(rowA23);
              let lastP2: Response | null = null;
              for (let i = 0; i < 11; i++) lastP2 = await modP2.loginRouteCore(tP2.env23 as never, storeP2 as never, 'ip-23-P2', ph1a23);
              const lp2 = lastP2 as Response | null;
              await A('[23] J4 毒化（rateLimitedResponse 接線復原舊形）→ 第 11 發 429 照舊但 Retry-After 翻 null（毒前 \'60\'——designated；status/body 零變＝恰頭面翻）',
                lp2 !== null && lp2.status === 429 && lp2.headers.get('Retry-After') === null && (await lp2.text()) === 'ERR_RATE_LIMITED' && retryAfterReal23 === '60',
                'status=' + lp2?.status + ' retry=' + lp2?.headers.get('Retry-After') + ' real=' + retryAfterReal23);
            } catch (e) {
              await A('[23] J4 毒化重演（Retry-After 頭面真翻）', false, 'crash: ' + String((e as Error).message).slice(0, 160));
            }
            fs23.writeFileSync!(path23x.join(tree23, 'src/server/auth.ts'), srcAuth23, 'utf8');
          }
          const restored23 = fs23.readFileSync!(path23x.join(tree23, 'src/server/auth.ts'), 'utf8') === srcAuth23;
          fs23.rmSync!(tree23, { recursive: true, force: true });
          await A('[23] 毒化還原 byte-exact＋樹出生即棄（本 repo 樹零接觸——零殘毒面）', restored23);
        } else {
          fs23.rmSync!(tree23, { recursive: true, force: true });
        }
      }
    }
  }
}

};
// ── 26. 格式規格＋測試向量（docs/format-spec.md＋docs/vectors/*.json） ──
//
// 單向契約：源碼 → scripts/generate-vectors.ts → JSON（凍結證據，commit 入 repo）→ 本段只檢存在＋shape。
// 本段不依賴產生器、不重算 KDF（向量含隨機 iv/鹽＝重算即漂移）；BIP39 是確定性轉寫，逐組對照現行原語。
// teeth：payload 位元組長度＝b64 解碼真值、fields 拼接＝payload 逐位元組、布局長度＝規格表列、
// 欄位名限定形逐一在規格對應節、凍結 blob 逐字＝本閘 KAT 字面（[14]/[17]/[20]）、RFC 9106 期望值＋參數＝argon2.ts 常數。
secOpen(26, '[26] 格式規格＋測試向量（docs/format-spec.md＋docs/vectors 存在性＋shape）'); if (secEnter(26)) {
{
  const readJson26 = async (rel: string): Promise<Record<string, unknown> | null> => {
    try { return JSON.parse(await srcOf(rel)) as Record<string, unknown>; } catch { return null; }
  };
  const spec26 = await srcOf('../docs/format-spec.md').catch(() => '');
  const fam26 = await readJson26('../docs/vectors/families.json');
  const kat26 = await readJson26('../docs/vectors/kat.json');
  const bip26 = await readJson26('../docs/vectors/bip39.json');
  const secretUtil26 = await import('../src/secret/util.ts'); // R3a: secret 家族 b64url 無 padding 正形解碼（真原語；[33] 同源）
  type Vec26 = { prefix: string; family: string; layout: string; kdf: string; aad: string; inputs: Record<string, unknown>; wire: string; payload_len: number; fields: { name: string; offset: number; len: number; hex: string }[] };
  const vecs26 = (Array.isArray(fam26?.vectors) ? fam26!.vectors : []) as Vec26[];
  const HEAD26 = ['format', 'package_version', 'spec', 'generator', 'note'];
  await A('[26] 規格檔＋三向量檔在場且 JSON parse；頂層共通欄齊（format=journal-core-vectors/1、spec/generator 路徑字面——產生器不被閘依賴，發行包不帶產生器）',
    spec26.length > 0 && !!fam26 && !!kat26 && !!bip26
    && [fam26, kat26, bip26].every((j) => HEAD26.every((k) => typeof j![k] === 'string') && j!.format === 'journal-core-vectors/1'
      && j!.spec === 'docs/format-spec.md' && j!.generator === 'scripts/generate-vectors.ts'));
  // 規格表前綴集（§1 家族逐條表：| `prefix` | 家族 | 布局 | payload | KDF | AAD |）
  const specRows26 = spec26.split('\n').filter((l) => /^\| `jr[0-9a-z]{2}\.`(（[^|]*）)? \|/.test(l) && /\| (content|content-stamp|salt-external|salt-embedded|ecdh-envelope) \|/.test(l));
  const specPrefixes26 = new Set(specRows26.map((l) => l.match(/^\| `(jr[0-9a-z]{2}\.)`/)![1]));
  const vecPrefixes26 = new Set(vecs26.map((v) => v.prefix));
  await A('[26] 家族覆蓋雙向：規格家族表 20 列前綴集＝families.json 前綴集（19 前綴；jr1w. 兩世代各一組；R3a +2＝jr5s./jr5e. secret 家族；2026-12 參數重談 +1＝jr3p. 降參 PIN 鎖）',
    specRows26.length === 20 && vecs26.length === 20 && specPrefixes26.size === 19
    && [...specPrefixes26].every((p) => vecPrefixes26.has(p)) && [...vecPrefixes26].every((p) => specPrefixes26.has(p)));
  const VKEYS26 = ['prefix', 'family', 'layout', 'kdf', 'aad', 'inputs', 'wire', 'payload_len', 'fields'];
  await A('[26] families 位元組 shape：payload_len＝wire b64 解碼真長；fields offset 連續、len 總和＝payload_len、hex 拼接＝payload 逐位元組',
    vecs26.length > 0 && vecs26.every((v) => {
      if (!VKEYS26.every((k) => k in v) || !v.wire.startsWith(v.prefix)) return false;
      let payload: Uint8Array;
      try {
        // R3a：secret 家族（content-stamp/ecdh-envelope）正形＝b64url 無 padding（/secret 線上契約）——
        // src/secret/util.ts 真原語解碼；舊家族＝b64 帶 padding（unb64Mod）。兩正形以 layout 分流（前綴字面零特判）。
        payload = (v.layout === 'content-stamp' || v.layout === 'ecdh-envelope')
          ? secretUtil26.b64urlDecode(v.wire.slice(v.prefix.length))
          : unb64Mod(v.wire.slice(v.prefix.length));
      } catch { return false; }
      let off = 0;
      for (const f of v.fields) { if (f.offset !== off || f.hex.length !== f.len * 2) return false; off += f.len; }
      return payload.length === v.payload_len && off === v.payload_len && v.fields.map((f) => f.hex).join('') === hex(payload);
    }));
  await A('[26] 布局長度＝規格：salt-external 92／salt-embedded 108（pinSalt 頭 16）／content 28+UTF8(plaintext)／content-stamp 29+UTF8(plaintext)（0x73 標記在 GCM 內）／ecdh-envelope 93+UTF8(plaintext)（eph_pub 65 頭）；且規格家族表該前綴列含同布局＋同長度',
    vecs26.length > 0 && vecs26.every((v) => {
      const want = v.layout === 'salt-external' ? 92 : v.layout === 'salt-embedded' ? 108 : v.layout === 'content' ? 28 + enc.encode(String(v.inputs.plaintext)).length : v.layout === 'content-stamp' ? 29 + enc.encode(String(v.inputs.plaintext)).length : v.layout === 'ecdh-envelope' ? 93 + enc.encode(String(v.inputs.plaintext)).length : -1;
      const lenCol = v.layout === 'content' ? '28+n' : v.layout === 'content-stamp' ? '29+n' : v.layout === 'ecdh-envelope' ? '93+n' : String(want);
      const head = v.layout === 'salt-embedded' ? v.fields[0]?.name === 'pinSalt' && v.fields[0]?.len === 16 : v.layout === 'ecdh-envelope' ? v.fields[0]?.name === 'eph_pub' && v.fields[0]?.len === 65 : v.fields[0]?.name === 'iv';
      return want === v.payload_len && head && specRows26.some((l) => l.startsWith('| `' + v.prefix + '`') && l.includes('| ' + v.layout + ' | ' + lenCol + ' |'));
    }));
  // 欄位名限定形（通用字 name/len/hex/source… 在規格檔隨處可見＝裸字檢查無咬力）：頂層欄＝§7 頭表／§7.1／§7.2 對應節
  // 的表列 `| \`欄\` |`；巢狀欄＝限定形 `父[].欄`／`rfc9106.欄` 逐字在規格檔。欄名集取自向量檔實際鍵（新增欄未入規格＝紅）。
  const sec26 = (from: string, to: string): string => { const i = spec26.indexOf(from); const j = to ? spec26.indexOf(to, i + 1) : spec26.length; return i < 0 || j < 0 ? '' : spec26.slice(i, j); };
  const s7h26 = sec26('## 7. ', '### 7.1 '), s71_26 = sec26('### 7.1 ', '### 7.2 '), s72_26 = sec26('### 7.2 ', '### 7.3 '), s73_26 = sec26('### 7.3 ', '');
  const row26 = (sec: string, k: string): boolean => sec.includes('\n| `' + k + '` |');
  const keysOf26 = (xs: unknown): string[] => [...new Set((Array.isArray(xs) ? xs : []).flatMap((x) => (x && typeof x === 'object' ? Object.keys(x) : [])))];
  const fieldKeys26 = keysOf26(vecs26.flatMap((v) => (Array.isArray(v.fields) ? v.fields : [])));
  const rfcKeys26 = Object.keys((kat26?.rfc9106 ?? {}) as object);
  const frozenKeys26 = keysOf26(kat26?.frozen_blobs), credKeys26 = keysOf26(kat26?.credentials), sampleKeys26 = keysOf26(bip26?.samples);
  const prodKeys26 = Object.keys((kat26?.argon_prod ?? {}) as object); // J14a：正式參數 KAT 向量
  const pl2Keys26 = Object.keys((kat26?.pinlock2_kat ?? {}) as object); // jr2p. fast 檔參數凍結 KAT（§7.1）
  const pl3Keys26 = Object.keys((kat26?.pinlock3_kat ?? {}) as object); // jr3p. 降參檔參數凍結 KAT（2026-12 參數重談；§7.1 凍結律新前綴面）
  const prfKeys26 = Object.keys((kat26?.pinlockprf_kat ?? {}) as object); // jr2q. HKDF 合成凍結 KAT（§7.3；R7a）
  const soloKeys26 = Object.keys((kat26?.pinlockprfsolo_kat ?? {}) as object); // jr2r. 純 PRF 凍結 KAT（2026-11-11 用戶裁定 (a)）
  const srSKeys26 = Object.keys((kat26?.jr5s_kat ?? {}) as object); // jr5s. 凍結 KAT（R3a core 收編）
  const srEKeys26 = Object.keys((kat26?.jr5e_kat ?? {}) as object); // jr5e. 凍結 KAT（R1 問 2 core 收編）
  // 反空轉下限：實際鍵集須涵蓋閘面讀取的欄（鍵集取自資料＝資料缺欄時下限擋住空集合真值）
  const floor26 = (ks: string[], need: string[]): boolean => need.every((k) => ks.includes(k));
  await A('[26] 欄位名對規格（限定形）：頂層欄＝§7 頭表／§7.1 vectors 表／§7.2 kat 表逐列；巢狀欄逐一以 `fields[].欄`／`rfc9106.欄`／`argon_prod.欄`／`frozen_blobs[].欄`／`credentials[].欄`／`samples[].欄` 出現在對應節（欄名集取自向量檔實鍵＋閘讀欄下限）',
    spec26.length > 0 && !!kat26 && !!bip26
    && HEAD26.every((k) => row26(s7h26, k)) && keysOf26(vecs26).every((k) => row26(s71_26, k)) && VKEYS26.every((k) => row26(s71_26, k))
    && ['rfc9106', 'argon_prod', 'pinlock2_kat', 'pinlock3_kat', 'pinlockprf_kat', 'pinlockprfsolo_kat', 'jr5s_kat', 'jr5e_kat', 'frozen_blobs', 'credentials'].every((k) => k in kat26! && row26(s72_26, k)) && 'samples' in bip26! && s73_26.includes('`samples`')
    && floor26(fieldKeys26, ['name', 'offset', 'len', 'hex']) && fieldKeys26.every((k) => s71_26.includes('`fields[].' + k + '`'))
    && floor26(rfcKeys26, ['memory_kib', 'iterations', 'parallelism', 'tag_len', 'password_hex', 'salt_hex', 'expected_tag_hex']) && rfcKeys26.every((k) => s72_26.includes('`rfc9106.' + k + '`'))
    && floor26(prodKeys26, ['memory_kib', 'iterations', 'parallelism', 'tag_len', 'password', 'salt_hex', 'expected_tag_hex']) && prodKeys26.every((k) => s72_26.includes('`argon_prod.' + k + '`'))
    && floor26(pl2Keys26, ['memory_kib', 'iterations', 'parallelism', 'password', 'salt', 'expected_kek_hex']) && pl2Keys26.every((k) => s72_26.includes('`pinlock2_kat.' + k + '`'))
    && floor26(pl3Keys26, ['memory_kib', 'iterations', 'parallelism', 'password', 'salt', 'expected_kek_hex']) && pl3Keys26.every((k) => s72_26.includes('`pinlock3_kat.' + k + '`'))
    && floor26(prfKeys26, ['algorithm', 'memory_kib', 'iterations', 'parallelism', 'password', 'prf_output_hex', 'pin_salt_prefix', 'pin_salt_hex', 'info_prefix', 'prefix', 'expected_kek_hex']) && prfKeys26.every((k) => s72_26.includes('`pinlockprf_kat.' + k + '`'))
    && floor26(soloKeys26, ['algorithm', 'prf_output_hex', 'pin_salt_hex', 'info_prefix', 'prefix', 'expected_kek_hex']) && soloKeys26.every((k) => s72_26.includes('`pinlockprfsolo_kat.' + k + '`'))
    && floor26(srSKeys26, ['algorithm', 'prefix', 'aad_domain', 'tag_byte_hex', 'key_hex', 'key_b64url', 'id', 'aad', 'iv_hex', 'plaintext', 'wire', 'wire_chars', 'blob_bytes', 'ct_hex', 'gcm_tag_hex', 'negatives']) && srSKeys26.every((k) => s72_26.includes('`jr5s_kat.' + k + '`'))
    && floor26(srEKeys26, ['algorithm', 'prefix', 'curve', 'slot_id', 'aad', 'a_priv_jwk', 'a_pub_jwk', 'eph_priv_jwk', 'eph_pub_raw_hex', 'iv_hex', 'plaintext', 'ikm_hex', 'aes_key_hex', 'ct_hex', 'gcm_tag_hex', 'blob', 'blob_bytes', 'wire_chars', 'negatives']) && srEKeys26.every((k) => s72_26.includes('`jr5e_kat.' + k + '`'))
    && floor26(frozenKeys26, ['prefix', 'wire', 'payload_len', 'expected_note_key_hex', 'source']) && frozenKeys26.every((k) => s72_26.includes('`frozen_blobs[].' + k + '`'))
    && floor26(credKeys26, ['kind', 'expected_hex']) && credKeys26.every((k) => s72_26.includes('`credentials[].' + k + '`'))
    && floor26(sampleKeys26, ['entropy_hex', 'checksum_hex', 'words', 'source']) && sampleKeys26.every((k) => s73_26.includes('`samples[].' + k + '`')));
  const gate26 = await srcOf('./verify-core-crypto.ts');
  const frozen26 = (Array.isArray(kat26?.frozen_blobs) ? kat26!.frozen_blobs : []) as { prefix: string; wire: string; payload_len: number; expected_note_key_hex: string; source: string }[];
  const rfc26 = (kat26?.rfc9106 ?? {}) as Record<string, unknown>;
  const prod26 = (kat26?.argon_prod ?? {}) as Record<string, unknown>;
  const creds26 = (Array.isArray(kat26?.credentials) ? kat26!.credentials : []) as { kind: string; expected_hex: string }[];
  const argon26 = await import('../src/client/argon2.ts');
  const kp26 = argon26.ARGON_RFC9106_PARAMS;
  const kpProd26 = argon26.ARGON_PROD_PARAMS;
  await A('[26] kat 對帳：RFC 9106 expected_tag_hex＝ARGON_RFC9106_EXPECTED、參數 m/t/p/tag/pwd/salt＝ARGON_RFC9106_PARAMS（argon2.ts 常數——verifyArgonKat／產生器同源）；正式參數 argon_prod expected_tag_hex＝ARGON_PROD_EXPECTED、m/t/p/tag/pwd/salt＝ARGON_PROD_PARAMS（verifyArgonKatProd／產生器同源）；凍結 blob 7 筆逐字＝本閘 KAT 字面（[14]/[17]/[20]）且 payload_len＝解碼真長；憑證樣本 5 筆 hex64',
    argon26.ARGON_RFC9106_EXPECTED === rfc26.expected_tag_hex
    && rfc26.memory_kib === kp26.memoryKib && rfc26.iterations === kp26.iterations && rfc26.parallelism === kp26.parallelism
    && rfc26.tag_len === kp26.tagLen && kp26.tagLen === argon26.ARGON_TAG_LEN
    && rfc26.password_hex === kp26.passwordByte.toString(16).padStart(2, '0').repeat(kp26.passwordLen) && rfc26.salt_hex === '00'.repeat(kp26.saltLen)
    && argon26.ARGON_PROD_EXPECTED === prod26.expected_tag_hex
    && prod26.memory_kib === kpProd26.memoryKib && prod26.iterations === kpProd26.iterations && prod26.parallelism === kpProd26.parallelism
    && prod26.tag_len === kpProd26.tagLen && prod26.tag_len === argon26.ARGON_TAG_LEN
    && prod26.password === kpProd26.password && prod26.salt_hex === '00'.repeat(kpProd26.saltLen)
    && frozen26.length === 7 && frozen26.every((b) => gate26.includes("'" + b.wire + "'") && b.wire.startsWith(b.prefix)
      && unb64Mod(b.wire.slice(b.prefix.length)).length === b.payload_len && /^[0-9a-f]{64}$/.test(b.expected_note_key_hex))
    && creds26.length === 5 && creds26.every((c) => /^[0-9a-f]{64}$/.test(c.expected_hex)));
  // jr2p. fast 檔參數凍結 KAT（§7.1 參數凍結律；J14 母型）：kat.json pinlock2_kat 對
  // pinlock.ts PINLOCK2_KAT／PINLOCK2_KAT_EXPECTED 同源（真原語重推導＝凍結值——載體正確性
  // 與參數凍結雙面；改參數＝換新前綴 jr3p.，本面翻紅）。
  const pl226 = (kat26?.pinlock2_kat ?? {}) as Record<string, unknown>;
  const pinlock26 = await import('../src/client/pinlock.ts');
  await A('[26] pinlock2_kat 對帳：expected_kek_hex＝PINLOCK2_KAT_EXPECTED、m/t/p/pwd/salt＝PINLOCK2_KAT（pinlock.ts 常數——verifyPinLock2KatProd／產生器同源）＋真原語重推導＝凍結值（載體正確性行為面）',
    pinlock26.PINLOCK2_KAT_EXPECTED === pl226.expected_kek_hex
    && pl226.memory_kib === pinlock26.PINLOCK2_KAT.memoryKib && pl226.iterations === pinlock26.PINLOCK2_KAT.iterations
    && pl226.parallelism === pinlock26.PINLOCK2_KAT.parallelism && pl226.password === pinlock26.PINLOCK2_KAT.password
    && pl226.salt === pinlock26.PINLOCK2_KAT.salt
    && pl226.memory_kib === PINLOCK2_MEMORY_KIB
    && (await verifyPinLock2KatProd()));
  // jr3p. 降參檔 KAT（2026-12 參數重談 re-scope；§7.1 參數凍結律「改參數＝換新前綴」實作面）：kat.json
  // pinlock3_kat 對 pinlock.ts PINLOCK3_KAT／PINLOCK3_KAT_EXPECTED 同源（真原語重推導＝凍結值）。
  const pl326 = (kat26?.pinlock3_kat ?? {}) as Record<string, unknown>;
  const pl3K = pinlock26.PINLOCK3_KAT;
  await A('[26] pinlock3_kat 對帳：expected_kek_hex＝PINLOCK3_KAT_EXPECTED、m/t/p/pwd/salt＝PINLOCK3_KAT（pinlock.ts 常數——verifyPinLock3KatProd／產生器同源）＋真原語重推導＝凍結值（載體正確性行為面）',
    pinlock26.PINLOCK3_KAT_EXPECTED === pl326.expected_kek_hex
    && pl326.memory_kib === pl3K.memoryKib && pl326.iterations === pl3K.iterations
    && pl326.parallelism === pl3K.parallelism && pl326.password === pl3K.password
    && pl326.salt === pl3K.salt
    && pl326.memory_kib === PINLOCK3_MEMORY_KIB
    && (await verifyPinLock3KatProd()));
  // jr2q.（rotation-design §7.3 定稿；R7a 併案）：kat.json pinlockprf_kat 對 pinlock.ts PINLOCKPRF_KAT／
  // PINLOCKPRF_KAT_EXPECTED 同源（真原語重推導＝凍結值——HKDF 合成面：ikm=prfOutput‖Argon2id 腿、
  // salt=hex(pinSalt) 裸鹽、info=journal-pinlock-prf-v1:<prefix>；改合成公式／鹽面／info 域＝換新前綴，本面翻紅）。
  const prf226 = (kat26?.pinlockprf_kat ?? {}) as Record<string, unknown>;
  await A('[26] pinlockprf_kat 對帳：expected_kek_hex＝PINLOCKPRF_KAT_EXPECTED、m/t/p/pwd/prf_output/pinSalt 面/info_prefix/prefix＝PINLOCKPRF_KAT（pinlock.ts 常數——verifyPinLockPrfKatProd／產生器同源）＋真原語重推導＝凍結值（HKDF 合成載體正確性行為面）',
    pinlock26.PINLOCKPRF_KAT_EXPECTED === prf226.expected_kek_hex
    && prf226.memory_kib === pinlock26.PINLOCKPRF_KAT.memoryKib && prf226.iterations === pinlock26.PINLOCKPRF_KAT.iterations
    && prf226.parallelism === pinlock26.PINLOCKPRF_KAT.parallelism && prf226.password === pinlock26.PINLOCKPRF_KAT.password
    && prf226.prf_output_hex === pinlock26.PINLOCKPRF_KAT.prfOutput
    && prf226.pin_salt_prefix === pinlock26.PINLOCKPRF_KAT.pinSaltPrefix && prf226.pin_salt_hex === pinlock26.PINLOCKPRF_KAT.pinSaltHex
    && prf226.info_prefix === pinlock26.PINLOCKPRF_KAT.infoPrefix && prf226.prefix === pinlock26.PINLOCKPRF_KAT.prefix
    && prf226.memory_kib === PINLOCK2_MEMORY_KIB
    && (await pinlock26.verifyPinLockPrfKatProd()));
  // jr2r.（2026-11-11 用戶裁定 (a) 單因子）：kat.json pinlockprfsolo_kat 對 pinlock.ts
  // PINLOCKPRFSOLO_KAT／PINLOCKPRFSOLO_KAT_EXPECTED 同源（真原語重推導＝凍結值——HKDF 純 PRF 面：
  // ikm=prfOutput[32]→KEK 32B（純 PRF 兩 32B 腿、Argon2id 腿移除）、salt=hex(pinSalt) 裸鹽（同 composite 形）、
  // info=journal-pinlock-prf-v1:jr2r.；改合成公式／鹽面／info 域＝換新前綴，本面翻紅）。
  const solo226 = (kat26?.pinlockprfsolo_kat ?? {}) as Record<string, unknown>;
  await A('[26] pinlockprfsolo_kat 對帳：expected_kek_hex＝PINLOCKPRFSOLO_KAT_EXPECTED、prf_output/pin_salt_hex/info_prefix/prefix＝PINLOCKPRFSOLO_KAT（pinlock.ts 常數——verifyPinLockPrfSoloKatProd／產生器同源）＋真原語重推導＝凍結值（HKDF 純 PRF 載體正確性行為面）',
    pinlock26.PINLOCKPRFSOLO_KAT_EXPECTED === solo226.expected_kek_hex
    && solo226.prf_output_hex === pinlock26.PINLOCKPRFSOLO_KAT.prfOutput
    && solo226.pin_salt_hex === pinlock26.PINLOCKPRFSOLO_KAT.pinSaltHex
    && solo226.info_prefix === pinlock26.PINLOCKPRFSOLO_KAT.infoPrefix
    && solo226.prefix === pinlock26.PINLOCKPRFSOLO_KAT.prefix
    && (await pinlock26.verifyPinLockPrfSoloKatProd()));
  // jr5s./jr5e.（R3a core 收編）：kat.json jr5s_kat/jr5e_kat 對本閘 KAT_SR_S/KAT_SR_E 字面
  // 同源（單一真相＝閘源碼；產生器 pick 抽取）＋shape（解碼長/前綴/negatives 數）。真原語重推導
  // 行為面居 [33]——本段承載向量檔同源帳面面（J14 母型：kat 對帳段）。
  const srS26 = (kat26?.jr5s_kat ?? {}) as Record<string, unknown>;
  const srE26 = (kat26?.jr5e_kat ?? {}) as Record<string, unknown>;
  const b64uLen26 = (s: string): number => { if (s.includes('=') || s.length % 4 === 1) return -1; return Math.floor((s.length * 3) / 4); };
  await A('[26] jr5s_kat 對帳：kat.json 欄＝本閘 KAT_SR_S 逐欄同源＋wire 解碼長＝blob_bytes（53B）＋wire_chars＝76＋negatives 7 條全 jr5s. 前綴（expect open null）',
    srS26.wire === KAT_SR_S.wire && srS26.key_hex === KAT_SR_S.key_hex && srS26.key_b64url === KAT_SR_S.key_b64url
    && srS26.id === KAT_SR_S.id && srS26.aad === KAT_SR_S.aad && srS26.iv_hex === KAT_SR_S.iv_hex
    && srS26.plaintext === KAT_SR_S.plaintext && srS26.ct_hex === KAT_SR_S.ct_hex
    && srS26.gcm_tag_hex === KAT_SR_S.gcm_tag_hex && srS26.blob_bytes === KAT_SR_S.blob_bytes
    && srS26.wire_chars === KAT_SR_S.wire_chars
    && b64uLen26(String(srS26.wire).slice(5)) === KAT_SR_S.blob_bytes
    && srS26.negatives !== null && typeof srS26.negatives === 'object' && Object.keys(srS26.negatives as object).length === 7
    && Object.values(srS26.negatives as Record<string, string>).every((w) => typeof w === 'string' && w.startsWith('jr5s.')));
  await A('[26] jr5e_kat 對帳：kat.json 欄＝本閘 KAT_SR_E 逐欄同源（R1 問 2 凍結）＋blob 解碼長＝blob_bytes（119B）＋wire_chars＝164＋negatives 4 條全 jr5e. 前綴（expect open null）',
    srE26.blob === KAT_SR_E.blob && srE26.ikm_hex === KAT_SR_E.ikm_hex && srE26.aes_key_hex === KAT_SR_E.aes_key_hex
    && srE26.ct_hex === KAT_SR_E.ct_hex && srE26.gcm_tag_hex === KAT_SR_E.gcm_tag_hex
    && srE26.slot_id === KAT_SR_E.slot_id && srE26.aad === KAT_SR_E.aad && srE26.iv_hex === KAT_SR_E.iv_hex
    && srE26.plaintext === KAT_SR_E.plaintext && srE26.eph_pub_raw_hex === KAT_SR_E.eph_pub_raw_hex
    && (srE26.a_priv_jwk as Record<string, unknown>)?.d === KAT_SR_E.a_priv_jwk.d
    && (srE26.eph_priv_jwk as Record<string, unknown>)?.x === KAT_SR_E.eph_priv_jwk.x
    && srE26.blob_bytes === KAT_SR_E.blob_bytes && srE26.wire_chars === KAT_SR_E.wire_chars
    && b64uLen26(String(srE26.blob).slice(5)) === KAT_SR_E.blob_bytes
    && srE26.negatives !== null && typeof srE26.negatives === 'object' && Object.keys(srE26.negatives as object).length === 4
    && Object.values(srE26.negatives as Record<string, string>).every((w) => typeof w === 'string' && w.startsWith('jr5e.')));
  const samples26 = (Array.isArray(bip26?.samples) ? bip26!.samples : []) as { entropy_hex: string; checksum_hex: string; words: string[]; source: string }[];
  await A('[26] bip39 抽樣 ≥32 組：entropy hex64＋24 詞＋checksum＝SHA-256(entropy)[0]；逐組對照現行轉寫原語（recTokenToWords 逐詞相等——確定性轉寫非 KDF 重算）',
    samples26.length >= 32 && (await (async () => {
      for (const s of samples26) {
        if (!/^[0-9a-f]{64}$/.test(s.entropy_hex) || s.words?.length !== 24) return false;
        const cs = new Uint8Array(await crypto.subtle.digest('SHA-256', hexToBytes(s.entropy_hex) as BufferSource))[0];
        if (cs.toString(16).padStart(2, '0') !== s.checksum_hex) return false;
        if ((await bip.recTokenToWords(s.entropy_hex))?.join(' ') !== s.words.join(' ')) return false;
      }
      return true;
    })()));
  const pkg26 = JSON.parse(await srcOf('../package.json')) as { files?: string[] };
  const fs26 = (globalThis as unknown as {
    process?: { getBuiltinModule?: (id: string) => { existsSync?: (p: string | URL) => boolean } | undefined };
  }).process?.getBuiltinModule?.('node:fs');
  await A('[26] 發行面：package.json files 含 docs（tarball 帶規格＋向量——消費端可對帳）＋dist-only（files 零 src／零 scripts——[22] scripts 零在場同窗）＋產生器樹面在場（scripts/generate-vectors.ts；fs 原語缺席＝顯性 FAIL 自守衛）',
    Array.isArray(pkg26.files) && pkg26.files.includes('docs')
    && !pkg26.files.some((f) => /^!?(\.\/)?(src|scripts)(\/|$)/.test(f))
    && !!fs26?.existsSync && fs26.existsSync(new URL('../scripts/generate-vectors.ts', import.meta.url)));
}
}

// ── 27. 高階 Vault API（src/client/vault.ts＋argon-auto.ts＋argon-worker.ts＋vendor hash-wasm） ──
//
// 行為面（對真模組）：create→encrypt→decrypt 三資料形 roundtrip、AAD＝`<app>:<recordId>` 以低階原語
// 手解對帳、unlockVault 新前綴（jr4w.）／舊前綴（jr3w. Argon、jr1w. PBKDF2）、upgrade 同鑰驗證重包、
// changePassphrase 週期（含 PIN jr4d. 進出）、復原套件（jr1r.）、VaultError 毒化（搬列 AAD／竄改／
// 形不符／配置缺欄）、載體覆寫顯形（setArgonLoader 注入優先＋錯值載體 KAT 拒用）、真 Worker 載體
//（node worker_threads 轉接層跑 argonWorkerSource 原文——瀏覽器 blob 形同源碼）、回退鏈（Worker 失效→
// inline＋onFallback；無回退鏈＝KDF_UNSUPPORTED；派生期載體失效歸因不誤報 WRAP_MISMATCH）、vendor 孿生
//（去縮排原文 sha256＝檔內常數＝閘釘選值）、零 runtime deps＋exports 子路徑＋分層單向。
// 零設定前綴推導（resolveVaultConfig：{app}→11 欄 app＋家族尾碼；三入口接線＋顯式路徑判別＋毒化齒）。
// 收尾恆 resetArgonCarrier()＋setArgonLoader(null)——後續段零載體殘留。
secOpen(27, '[27] 高階 Vault API（roundtrip 三資料形／新舊前綴解鎖／upgrade／換密語／復原／VaultError 毒化／載體覆寫＋Worker 回退鏈／vendor 孿生）'); if (secEnter(27)) {
{
  const codeOf27 = async (p: Promise<unknown>): Promise<string> => {
    try { await p; return 'OK'; } catch (e) { return e instanceof VaultError ? e.code : 'NON-VAULT:' + String((e as Error)?.message ?? e); }
  };
  const fam27 = (h: { family: unknown }): string | null => h.family as string | null; // getter 讀值（禁 TS 跨 await 窄化）
  const bytesEq27 = (a: unknown, b: Uint8Array): boolean =>
    a instanceof Uint8Array && a.length === b.length && a.every((x, i) => x === b[i]);
  // 同步（resolveVaultConfig throw 面＝thunk 內呼叫）與非同步（createVault/unlockVault）雙形探針共用：
  const zcErr27 = async (x: unknown): Promise<boolean> => {
    try { if (typeof x === 'function') { const r = (x as () => unknown)(); if (r instanceof Promise) { await r; } } else { await x; } return false; }
    catch (e) { return isVaultError(e, 'ERR_VAULT_CONFIG'); }
  };
  // ⑧g 零設定毒化齒（靜態接線錨——動態齒載 ⑧d-⑧f：接線摘除→端到端腿 RED、尾碼竄改→推導表腿 RED；resolverSrc27 與 vaultSrc27 同窗生命）
  const resolverSrc27 = await srcOf('../src/client/vault.ts');
  await A('[27] 零設定毒化齒（靜態接線錨）：vault.ts resolveVaultConfig 字面恰 10（頂 doc＋命名／docstring 語意名＋VaultConfigInput doc＋export 宣告＋三入口接線呼叫 `resolveVaultConfig(opts)`×3＋兩入口 doc）——另加入口直呼或撤接線即翻紅；app 契約 regex 錨 `const APP_RE = /^[A-Za-z0-9_-]+$/;` 在場；推導表尾碼錨在場（1v./4w./4d./3s:/1r./kek1；3w./3d./1w./2w./1s. 各 2——半顯式 legacy 槽缺欄推導殘部；竄改任一＝靜態齒翻紅）',
    (resolverSrc27.split('resolveVaultConfig').length - 1) === 10
    && (resolverSrc27.split('= resolveVaultConfig(opts)').length - 1) === 3
    && resolverSrc27.includes('const APP_RE = /^[A-Za-z0-9_-]+$/;')
    && resolverSrc27.includes("app + '1v.'") && resolverSrc27.includes("app + '4w.'")
    && resolverSrc27.includes("app + '4d.'") && resolverSrc27.includes("app + '3s:'")
    && (resolverSrc27.split("app + '3w.'").length - 1) === 2
    && (resolverSrc27.split("app + '3d.'").length - 1) === 2
    && (resolverSrc27.split("app + '1w.'").length - 1) === 2
    && (resolverSrc27.split("app + '2w.'").length - 1) === 2
    && (resolverSrc27.split("app + '1s.'").length - 1) === 2
    && resolverSrc27.includes("app + '1r.'")
    && resolverSrc27.includes("app + 'kek1'"));
  const CFG27: VaultOptions = {
    app: 'tacet-vault27',
    cipher: 'jr1v.',
    argon: { wrap4: 'jr4w.', wrap3: 'jr3w.', wrapDual4: 'jr4d.', wrapDual3: 'jr3d.', pinSalt3Prefix: 'tacet-note-pin3:' },
    legacy: { wrap: 'jr1w.', wrapDual: 'jr2w.', pinSaltPrefix: 'tacet-note-pin1:' },
    recovery: { wrapRec: 'jr1r.', recKekHkdf: 'tacet-vault27' },
  };
  const PASS27 = 'correct horse ｂａｔｔｅｒｙ 27';
  try {
    // ① roundtrip 三資料形
    const c27 = await createVault(PASS27, CFG27);
    const v27 = c27.vault;
    const str27 = '默·日記 — 🌙 line\nbreak';
    const obj27 = { title: '標題', tags: ['a', 'b'], n: 3, ok: true, nil: null, nested: { x: [1, { y: 'z' }] } };
    const bytes27 = new Uint8Array([0, 1, 2, 254, 255, 0, 128]);
    const bS27 = await v27.encrypt('rec-s', str27);
    const bJ27 = await v27.encrypt('rec-j', obj27);
    const bB27 = await v27.encrypt('rec-b', bytes27);
    const bE27 = await v27.encrypt('rec-e', new Uint8Array(0));
    const bES27 = await v27.encrypt('rec-es', '');
    await A('[27] create→encrypt→decrypt roundtrip 三資料形（字串含 Unicode／JSON 巢狀物件／Uint8Array 含 0x00＋空陣列＋空字串）還原同型；blob 前綴＝cfg.cipher；同明文兩次密文異（隨機 iv）',
      [bS27, bJ27, bB27, bE27, bES27].every((b) => b.startsWith('jr1v.'))
      && (await v27.decrypt('rec-s', bS27)) === str27
      && JSON.stringify(await v27.decrypt('rec-j', bJ27)) === JSON.stringify(obj27)
      && bytesEq27(await v27.decrypt('rec-b', bB27), bytes27)
      && bytesEq27(await v27.decrypt('rec-e', bE27), new Uint8Array(0))
      && (await v27.decrypt('rec-es', bES27)) === ''
      && (await v27.encrypt('rec-s', str27)) !== bS27);

    // ② 寫面形＋AAD 域（低階原語手解對帳）
    const rec27 = c27.serverRecord;
    const nk27 = await unwrapNoteKey4(CFG27.argon, rec27.wrapped, PASS27, rec27.salt);
    const openRaw27 = async (key: CryptoKey | null, blob: string, aad: string): Promise<Uint8Array | null> => {
      if (!key) return null;
      try {
        const p = unb64Mod(blob.slice(5));
        return new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: p.slice(0, 12) as BufferSource, additionalData: enc.encode(aad) as BufferSource }, key, p.slice(12) as BufferSource));
      } catch { return null; }
    };
    const rawS27 = await openRaw27(nk27, bS27, 'tacet-vault27:rec-s');
    const kit27 = c27.recovery;
    await A('[27] 寫面形：serverRecord jr4w.＋salt hex32、family wrap4、needsUpgrade false、carrier node；低階 unwrapNoteKey4 解得同鑰——AAD＝`<app>:<recordId>`（tag 0x73＋UTF-8 本體）、裸 recordId／他 app 域恆解不開；復原套件 recToken hex64＋wrappedRec jr1r.＋recTokenHash＝SHA-256(recToken)',
      rec27.wrapped.startsWith('jr4w.') && /^[0-9a-f]{32}$/.test(rec27.salt) && v27.family === 'wrap4' && v27.needsUpgrade() === false && v27.carrier === 'node'
      && !!rawS27 && rawS27[0] === 0x73 && new TextDecoder().decode(rawS27.subarray(1)) === str27
      && (await openRaw27(nk27, bS27, 'rec-s')) === null && (await openRaw27(nk27, bS27, 'other-app:rec-s')) === null
      && !!kit27 && /^[0-9a-f]{64}$/.test(kit27.recToken) && kit27.wrappedRec.startsWith('jr1r.') && kit27.recTokenHash === await sha(kit27.recToken));

    // ③ unlockVault 新前綴
    const u27 = await unlockVault(PASS27, rec27, CFG27);
    await A('[27] unlockVault 新前綴（jr4w.）：另一 handle 解前 handle 三資料形密文；family wrap4、needsUpgrade false',
      u27.family === 'wrap4' && !u27.needsUpgrade()
      && (await u27.decrypt('rec-s', bS27)) === str27 && JSON.stringify(await u27.decrypt('rec-j', bJ27)) === JSON.stringify(obj27)
      && bytesEq27(await u27.decrypt('rec-b', bB27), bytes27));

    // ④ unlockVault 舊前綴（jr3w. Argon／jr1w. PBKDF2）——同一 noteKey 兩包
    const OLD27 = 'old pass 27';
    const nkOld27 = await generateNoteKey();
    const r3_27 = await wrapNoteKey3(CFG27.argon, nkOld27, OLD27);
    const r1_27 = await wrapNoteKey(TACET, nkOld27, OLD27);
    const u3_27 = await unlockVault(OLD27, r3_27, CFG27);
    const u1_27 = await unlockVault(OLD27, r1_27, CFG27);
    const bOld27 = await u3_27.encrypt('rec-old', 'old-era');
    await A('[27] unlockVault 舊前綴各一：jr3w.（family wrap3）／jr1w.（family wrap，PBKDF2 舊世代讀面＝carrier null 不需 Argon）皆 needsUpgrade true；兩 handle 同鑰互解＋低階 noteKey 手解同 AAD 域',
      u3_27.family === 'wrap3' && u1_27.family === 'wrap' && u3_27.needsUpgrade() && u1_27.needsUpgrade() && u1_27.carrier === null && u3_27.carrier === 'node'
      && (await u1_27.decrypt('rec-old', bOld27)) === 'old-era'
      && new TextDecoder().decode((await openRaw27(nkOld27, bOld27, 'tacet-vault27:rec-old'))?.subarray(1)) === 'old-era');

    // ⑤ upgrade：錯密語拒（狀態不動）→ 正確密語重包 jr4w.；舊包裹仍可解（舊前綴語意不動）；雙因子 jr3d. → jr4d.
    const upWrong27 = await codeOf27(u3_27.upgrade('not the pass'));
    const stillOld27 = u3_27.family === 'wrap3' && u3_27.serverRecord?.wrapped === r3_27.wrapped;
    const up27 = await u3_27.upgrade(OLD27);
    const uUp27 = await unlockVault(OLD27, up27, CFG27);
    const uOld27b = await unlockVault(OLD27, r3_27, CFG27);
    const upIdem27 = await u3_27.upgrade('ignored when current');
    const r3d27 = await wrapNoteKeyDual3(CFG27.argon, nkOld27, OLD27, '2468');
    const uD27 = await unlockVault(OLD27, r3d27, { ...CFG27, pin: '2468' });
    const dualBefore27 = fam27(uD27) === 'wrapDual3' && uD27.needsUpgrade(); // 升級前快照（斷言式在全部動作後求值）
    const upDualNoPin27 = await codeOf27(uD27.upgrade(OLD27));
    const upD27 = await uD27.upgrade(OLD27, { pin: '2468' });
    await A('[27] needsUpgrade/upgrade 真值行：錯密語＝ERR_VAULT_WRAP_MISMATCH 且狀態不動；正確＝新前綴 jr4w. 包同一 noteKey（新包裹解舊密文）、needsUpgrade 翻 false、已最新再呼＝原包裹欄原樣；舊 jr3w. 包裹照解；jr3d. 缺 PIN＝ERR_VAULT_PIN_REQUIRED、帶 PIN → jr4d.（family wrapDual4）',
      upWrong27 === 'ERR_VAULT_WRAP_MISMATCH' && stillOld27
      && up27.wrapped.startsWith('jr4w.') && fam27(u3_27) === 'wrap4' && !u3_27.needsUpgrade()
      && (await uUp27.decrypt('rec-old', bOld27)) === 'old-era' && (await uOld27b.decrypt('rec-old', bOld27)) === 'old-era'
      && upIdem27.wrapped === up27.wrapped
      && dualBefore27 && upDualNoPin27 === 'ERR_VAULT_PIN_REQUIRED'
      && upD27.wrapped.startsWith('jr4d.') && fam27(uD27) === 'wrapDual4' && !uD27.needsUpgrade());

    // ⑥ changePassphrase 週期（含 PIN 進出）
    const NEW27 = 'new pass 27';
    const cp27 = await v27.changePassphrase(NEW27);
    const uNew27 = await unlockVault(NEW27, cp27, CFG27);
    const oldOnNew27 = await codeOf27(unlockVault(PASS27, cp27, CFG27));
    const oldRecStill27 = await unlockVault(PASS27, rec27, CFG27);
    const cpD27 = await v27.changePassphrase(NEW27, { pin: '1357' });
    const famD27 = v27.family;
    const noPin27 = await codeOf27(unlockVault(NEW27, cpD27, CFG27));
    const uPin27 = await unlockVault(NEW27, cpD27, { ...CFG27, pin: '1357' });
    const cpNoPin27 = await codeOf27(v27.changePassphrase(NEW27));
    const cpBack27 = await v27.changePassphrase(NEW27, { pin: null });
    await A('[27] changePassphrase 週期：同一 noteKey 重包 jr4w.（新密語解舊密文、舊密語對新包裹＝WRAP_MISMATCH、舊包裹欄不被本 API 觸及）；pin 字串→jr4d.（無 PIN 解鎖＝PIN_REQUIRED、帶 PIN 解）；雙因子省略 pin＝PIN_REQUIRED；pin:null 回 jr4w.；空密語＝BAD_PASSPHRASE、空白 PIN＝BAD_PIN',
      cp27.wrapped.startsWith('jr4w.') && cp27.wrapped !== rec27.wrapped && (await uNew27.decrypt('rec-s', bS27)) === str27
      && oldOnNew27 === 'ERR_VAULT_WRAP_MISMATCH' && (await oldRecStill27.decrypt('rec-s', bS27)) === str27
      && cpD27.wrapped.startsWith('jr4d.') && famD27 === 'wrapDual4' && noPin27 === 'ERR_VAULT_PIN_REQUIRED'
      && (await uPin27.decrypt('rec-j', bJ27) as { title?: string }).title === '標題'
      && cpNoPin27 === 'ERR_VAULT_PIN_REQUIRED' && cpBack27.wrapped.startsWith('jr4w.') && fam27(v27) === 'wrap4'
      && (await codeOf27(v27.changePassphrase(''))) === 'ERR_VAULT_BAD_PASSPHRASE'
      && (await codeOf27(v27.changePassphrase(NEW27, { pin: '   ' }))) === 'ERR_VAULT_BAD_PIN');

    // ⑦ VaultError 毒化（記錄密文面）
    const tamper27 = (() => { const p = unb64Mod(bS27.slice(5)); p[p.length - 1] ^= 0x01; return 'jr1v.' + modB64(p); })();
    const errObj27 = await (async () => { try { await v27.decrypt('rec-OTHER', bS27); return null; } catch (e) { return e; } })();
    const cyc27: Record<string, unknown> = {}; cyc27.self = cyc27;
    await A('[27] VaultError 毒化（記錄面）：錯 recordId（AAD 搬列）／末位元翻轉竄改／他 vault 金鑰＝ERR_VAULT_DECRYPT；他前綴／壞 base64／過短＝ERR_VAULT_BAD_BLOB；空 recordId＝BAD_RECORD_ID；undefined／ArrayBuffer／Uint16Array／BigInt／循環物件＝BAD_DATA；錯誤物件 instanceof VaultError＋name＋isVaultError 分流',
      errObj27 instanceof VaultError && (errObj27 as VaultError).name === 'VaultError' && isVaultError(errObj27, 'ERR_VAULT_DECRYPT') && !isVaultError(errObj27, 'ERR_VAULT_BAD_BLOB')
      && (await codeOf27(v27.decrypt('rec-s', tamper27))) === 'ERR_VAULT_DECRYPT'
      && (await codeOf27(u3_27.decrypt('rec-s', bS27))) === 'ERR_VAULT_DECRYPT'
      && (await codeOf27(v27.decrypt('rec-s', 'jr1b.' + bS27.slice(5)))) === 'ERR_VAULT_BAD_BLOB'
      && (await codeOf27(v27.decrypt('rec-s', 'jr1v.!!not-base64!!'))) === 'ERR_VAULT_BAD_BLOB'
      && (await codeOf27(v27.decrypt('rec-s', 'jr1v.' + modB64(new Uint8Array(20))))) === 'ERR_VAULT_BAD_BLOB'
      && (await codeOf27(v27.encrypt('', 'x'))) === 'ERR_VAULT_BAD_RECORD_ID'
      && (await codeOf27(v27.decrypt('', bS27))) === 'ERR_VAULT_BAD_RECORD_ID'
      && (await codeOf27(v27.encrypt('r', undefined as never))) === 'ERR_VAULT_BAD_DATA'
      && (await codeOf27(v27.encrypt('r', new ArrayBuffer(4) as never))) === 'ERR_VAULT_BAD_DATA'
      && (await codeOf27(v27.encrypt('r', new Uint16Array(2) as never))) === 'ERR_VAULT_BAD_DATA'
      && (await codeOf27(v27.encrypt('r', 10n as never))) === 'ERR_VAULT_BAD_DATA'
      && (await codeOf27(v27.encrypt('r', cyc27 as never))) === 'ERR_VAULT_BAD_DATA');

    // ⑧ 毒化齒（原十項鏈——顯式路徑回歸帳；recovery 半配置拒＝兩欄一體面零動）
    const noW4_27 = { ...CFG27, argon: { ...CFG27.argon, wrap4: undefined } };
    await A('[27] VaultError 拒（配置／包裹欄面）：serverRecord 缺 salt／缺 wrapped／salt 大寫／null＝BAD_RECORD；未知前綴＝WRAP_UNKNOWN；缺 argon.wrap4／缺 app／缺 cipher／前綴互為前綴／recovery 半配置／PIN 寫面未配置＝ERR_VAULT_CONFIG；空密語＝BAD_PASSPHRASE',
      (await codeOf27(unlockVault(PASS27, { wrapped: rec27.wrapped } as never, CFG27))) === 'ERR_VAULT_BAD_RECORD'
      && (await codeOf27(unlockVault(PASS27, { salt: rec27.salt } as never, CFG27))) === 'ERR_VAULT_BAD_RECORD'
      && (await codeOf27(unlockVault(PASS27, { wrapped: rec27.wrapped, salt: rec27.salt.toUpperCase() }, CFG27))) === 'ERR_VAULT_BAD_RECORD'
      && (await codeOf27(unlockVault(PASS27, null as never, CFG27))) === 'ERR_VAULT_BAD_RECORD'
      && (await codeOf27(unlockVault(PASS27, { wrapped: 'jr9w.' + rec27.wrapped.slice(5), salt: rec27.salt }, CFG27))) === 'ERR_VAULT_WRAP_UNKNOWN'
      && (await codeOf27(createVault(PASS27, noW4_27))) === 'ERR_VAULT_CONFIG'
      && (await codeOf27(createVault(PASS27, { ...CFG27, app: '' }))) === 'ERR_VAULT_CONFIG'
      && (await codeOf27(createVault(PASS27, { ...CFG27, cipher: '' }))) === 'ERR_VAULT_CONFIG'
      && (await codeOf27(createVault(PASS27, { ...CFG27, cipher: 'jr4' }))) === 'ERR_VAULT_CONFIG'
      && (await codeOf27(createVault(PASS27, { ...CFG27, recovery: { wrapRec: 'jr1r.', recKekHkdf: '' } }))) === 'ERR_VAULT_CONFIG'
      && (await codeOf27(createVault(PASS27, { ...CFG27, argon: { wrap4: 'jr4w.' }, pin: '1234' }))) === 'ERR_VAULT_CONFIG'
      && (await codeOf27(createVault(PASS27, { ...CFG27, legacy: { wrap: 'jr4w.bait' } }))) === 'ERR_VAULT_CONFIG'
      && (await codeOf27(createVault(PASS27, { ...CFG27, pin: '2468' }))) === 'OK'
      && (() => { try { resolveVaultConfig({ ...CFG27, recovery: { wrapRec: 'jr1r.', recKekHkdf: '' } }); return true; } catch { return false; } })()
      && (await codeOf27(createVault('', CFG27))) === 'ERR_VAULT_BAD_PASSPHRASE');
    // 前綴互為前綴毒化錨（⑴ 端到端——全顯式路徑直通帳：resolver 對顯式 CFG27 全量回歸 diff 0；歧義前綴拒
    // 在顯式 legacy 槽面與 ⑴ 十錨窗上承載：跨前綴家族隔離另載 [12]/[27] 跨域 legs）。

    // ⑧b deriveVaultPh1（PH1 v3 入口收口）
    const ph1Salt27 = new TextEncoder().encode('core-gate-ph1-v3-domain-a1');
    const ph1Gate27 = await deriveVaultPh1(PASS27, ph1Salt27);
    await A('[27] deriveVaultPh1(pass, ph1Salt)：hex64＋與 derivePh1ArgonV3 同 pass 同鹽逐位元一致（委派單一真相）；正規化面真承載——全形 pass（無首尾空白）派生＝NFKC 常態 pass 派生同值、大小寫仍分流、首尾空白仍分流；createVault/unlockVault arity 面不變（additive 鐵律——函式體形零動，arity 為本面所斷真值）',
      /^[0-9a-f]{64}$/.test(ph1Gate27)
      && ph1Gate27 === (await derivePh1ArgonV3(PASS27, ph1Salt27))
      && (await deriveVaultPh1('ＰＡＳＳ-ｗｉｄｅ-27', ph1Salt27)) === (await deriveVaultPh1('PASS-wide-27', ph1Salt27))
      && (await deriveVaultPh1('Pass-wide-27', ph1Salt27)) !== (await deriveVaultPh1('PASS-wide-27', ph1Salt27))
      && (await deriveVaultPh1(' PASS-wide-27 ', ph1Salt27)) !== (await deriveVaultPh1('PASS-wide-27', ph1Salt27))
      && ph1Salt27.length === 26 && new TextDecoder().decode(ph1Salt27).includes('core-gate-ph1-v3-domain')
      && createVault.length === 2 && unlockVault.length === 3);

    // ⑧c 錯密語拋出面：unlockVault/upgrade 恆 WRAP_MISMATCH；別名只在查詢面
    const wrCode27 = await codeOf27(unlockVault(OLD27, rec27, CFG27));
    const wrAliasErr27 = (await (async () => { try { await unlockVault(OLD27, rec27, CFG27); return null; } catch (e) { return e; } })()) as VaultError | null;
    await A('[27] 錯密語仍拋 ERR_VAULT_WRAP_MISMATCH（拋出面不變——別名只在查詢面、不產生新拋出碼）；isVaultError 查詢別名雙向命中：(err, WRONG_PASSPHRASE)／(err, WRAP_MISMATCH) 皆真、裸 isVaultError(err) 真值不變；別名查詢對其餘錯誤碼（DECRYPT／PIN_REQUIRED／WRAP_UNKNOWN／BAD_RECORD／BAD_PASSPHRASE）恆不命中——毒化面；別名查詢直接形：以 WRONG_PASSPHRASE 查五拋出碼實例（DECRYPT／PIN_REQUIRED／WRAP_UNKNOWN／BAD_RECORD／BAD_PASSPHRASE）與非 VaultError 值恆 false——over-broad 別名回歸即翻紅',
      wrCode27 === 'ERR_VAULT_WRAP_MISMATCH'
      && wrAliasErr27 !== null && wrAliasErr27.code === 'ERR_VAULT_WRAP_MISMATCH'
      && isVaultError(wrAliasErr27, 'ERR_VAULT_WRONG_PASSPHRASE')
      && isVaultError(wrAliasErr27, 'ERR_VAULT_WRAP_MISMATCH')
      && isVaultError(wrAliasErr27)
      && isVaultError(new VaultError('ERR_VAULT_WRONG_PASSPHRASE'), 'ERR_VAULT_WRAP_MISMATCH')
      && isVaultError(new VaultError('ERR_VAULT_WRONG_PASSPHRASE'), 'ERR_VAULT_WRONG_PASSPHRASE')
      && !isVaultError(wrAliasErr27, 'ERR_VAULT_DECRYPT') && !isVaultError(wrAliasErr27, 'ERR_VAULT_PIN_REQUIRED')
      && !isVaultError(wrAliasErr27, 'ERR_VAULT_WRAP_UNKNOWN') && !isVaultError(wrAliasErr27, 'ERR_VAULT_BAD_RECORD')
      && !isVaultError(wrAliasErr27, 'ERR_VAULT_BAD_PASSPHRASE')
      && !isVaultError(new VaultError('ERR_VAULT_DECRYPT'), 'ERR_VAULT_WRONG_PASSPHRASE')
      && !isVaultError(new VaultError('ERR_VAULT_PIN_REQUIRED'), 'ERR_VAULT_WRONG_PASSPHRASE')
      && !isVaultError(new VaultError('ERR_VAULT_WRAP_UNKNOWN'), 'ERR_VAULT_WRONG_PASSPHRASE')
      && !isVaultError(new VaultError('ERR_VAULT_BAD_RECORD'), 'ERR_VAULT_WRONG_PASSPHRASE')
      && !isVaultError(new VaultError('ERR_VAULT_BAD_PASSPHRASE'), 'ERR_VAULT_WRONG_PASSPHRASE')
      && !isVaultError('not-an-error', 'ERR_VAULT_WRONG_PASSPHRASE'));

  // ⑧d 零設定前綴推導（resolveVaultConfig ⑴）：推導表＋app 契約 fail-closed＋頂欄恰集
  const zc27 = resolveVaultConfig({ app: 'foo', recovery: true, legacy: true });
  const zcArgon27 = zc27.config.argon as Record<string, unknown>;
  await A('[27] 零設定推導表（resolveVaultConfig({app}) 全前綴決定性推導）：cipher foo1v.／wrap4 foo4w.／wrapDual4 foo4d.／pinSalt3Prefix foo3s:／wrap3 foo3w.／wrapDual3 foo3d.／legacy wrap foo1w.／wrapDual foo2w.／pinSaltPrefix foo1s.／recovery wrapRec foo1r.＋recKekHkdf fookek1（KEK info 域與 wrapRec 非前綴關係）；defaulted true；頂欄恰 app/argon/cipher/legacy/recovery；recovery 恰兩欄（零鹽契約——recKekSalt 不在場）；wrapShare3 不推導；app 契約 ^[A-Za-z0-9_-]+$＝零設定路徑專載（缺 app／含點／含空白＝ERR_VAULT_CONFIG fail-closed 不猜；顯式路徑 app 字面 0.3.3 契約零驗——放寬回歸帶載 ⑧f）；顯式欄位優先',
      zc27.defaulted === true
      && zc27.config.app === 'foo' && zc27.config.cipher === 'foo1v.'
      && zcArgon27['wrap4'] === 'foo4w.' && zcArgon27['wrapDual4'] === 'foo4d.'
      && zcArgon27['pinSalt3Prefix'] === 'foo3s:' && zcArgon27['wrap3'] === 'foo3w.'
      && zcArgon27['wrapDual3'] === 'foo3d.' && !('wrapShare3' in zcArgon27)
      && zc27.config.legacy?.wrap === 'foo1w.' && zc27.config.legacy?.wrapDual === 'foo2w.'
      && zc27.config.legacy?.pinSaltPrefix === 'foo1s.'
      && !!zc27.config.recovery && (zc27.config.recovery as VaultRecoverySpec).wrapRec === 'foo1r.' && (zc27.config.recovery as VaultRecoverySpec).recKekHkdf === 'fookek1'
      && !('recKekSalt' in (zc27.config.recovery as object))
      && JSON.stringify(Object.keys(zc27.config).sort()) === JSON.stringify(['app', 'argon', 'cipher', 'legacy', 'recovery'])
      && (await zcErr27(() => resolveVaultConfig({} as never)))
      && (await zcErr27(() => createVault(PASS27, { app: 'foo bar' })))
      && (await zcErr27(() => resolveVaultConfig({ app: '日記.app' }))));
    // app 契約閘面三錨＝零設定路徑形／入口形各錨——閘先於路徑判別（跨路徑加寬回歸）即翻紅。

    // ⑧e 零設定端到端（三入口全動線 ⑴⑶⑸）：createVault(pass, { app }) 最小設定三行實證
    const zcApp27 = 'gate-zero-config-w3';
    const zcIn27 = { app: zcApp27, recovery: true };
    const zcC27 = await createVault(PASS27, zcIn27);
    const zcRec27 = zcC27.serverRecord;
    const zcKit27 = zcC27.recovery!;
    const zcV27 = zcC27.vault;
    const zcBlob27 = await zcV27.encrypt('zc-s', str27);
    const zcU27 = await unlockVault(PASS27, zcRec27, zcIn27);
    const zcCp27 = await zcV27.changePassphrase(PASS27, { pin: '1357' });
    const zcFamD27 = fam27(zcV27);
    const zcPinU27 = await unlockVault(PASS27, zcCp27, { ...zcIn27, pin: '1357' });
    const zcNoPin27 = await codeOf27(unlockVault(PASS27, zcCp27, zcIn27));
    const zcRv27 = await recoverVault(zcKit27.recToken, zcKit27.wrappedRec, zcIn27);
    const zcRvCp27 = await zcRv27.changePassphrase('recovered zc 27');
    const zcRvU27 = await unlockVault('recovered zc 27', zcRvCp27, zcIn27);
    const zcRvBlob27 = await zcRvU27.encrypt('zc-rv', 'recovered-era');
    const zcXApp27 = await codeOf27(unlockVault(PASS27, zcRec27, { app: 'other-app-27' }));
    const zcCfg27 = await codeOf27(unlockVault(PASS27, zcRec27, CFG27));
    await A('[27] 零設定端到端（三入口）：createVault(PASS27, { app, recovery: true }) 三行跑通——serverRecord＝<app>4w.（鹽 hex32）、記錄密文前綴＝<app>1v.、wrappedRec＝<app>1r.、needsUpgrade false；unlock 全前綴推導解同密文；changePassphrase 帶 PIN＝同族尾碼推導 <app>4d.（PIN 寫面 opt-in 可裁定點——雙欄缺省不自拒）、帶 PIN 解通、省 PIN＝PIN_REQUIRED；recoverVault（recovery:true 推導 jr1r.＋零鹽 HKDF）→changePassphrase→unlock 解通；他 app 設定＝WRAP_UNKNOWN（app 即前綴契約域）；顯式 CFG27 不認零設定包裹＝WRAP_UNKNOWN（顯式/推導互斥——單向隔離）',
      zcRec27.wrapped.startsWith(zcApp27 + '4w.') && /^[0-9a-f]{32}$/.test(zcRec27.salt)
      && zcBlob27.startsWith(zcApp27 + '1v.') && zcKit27.wrappedRec.startsWith(zcApp27 + '1r.')
      && zcV27.needsUpgrade() === false
      && (await zcV27.decrypt('zc-s', zcBlob27)) === str27 && zcU27.family === 'wrap4'
      && zcCp27.wrapped.startsWith(zcApp27 + '4d.') && zcFamD27 === 'wrapDual4'
      && (await zcPinU27.decrypt('zc-s', zcBlob27)) === str27
      && zcNoPin27 === 'ERR_VAULT_PIN_REQUIRED'
      && (await zcRvU27.decrypt('zc-rv', zcRvBlob27)) === 'recovered-era'
      && zcXApp27 === 'ERR_VAULT_WRAP_UNKNOWN' && zcCfg27 === 'ERR_VAULT_WRAP_UNKNOWN'
      && (await codeOf27(unlockVault(PASS27, rec27, { app: 'tacet-vault27', recovery: true }))) === 'ERR_VAULT_WRAP_UNKNOWN');

    // ⑧f 零設定讀舊＋upgrade 沿帳戶家族形（⑸）＋顯式路徑判別（⑴：整組前綴缺省才推導——單欄在場＝顯式全配置舊路徑）
    const ZC1V27 = zcApp27 + '1v.', ZC1W27 = zcApp27 + '1w.';
    const zcOldIn27 = { app: zcApp27, legacy: { wrap: ZC1W27 } };
    const nkzc27 = await generateNoteKey();
    const zc3Rec27 = await wrapNoteKey3({ wrap3: zcApp27 + '3w.' }, nkzc27, OLD27);
    const zc1Rec27 = await wrapNoteKey({ guestKdfPrefix: '', recSaltPrefix: '', cipherBound: ZC1V27, wrap: ZC1W27, store }, nkzc27, OLD27);
    const zc3dRec27 = await wrapNoteKeyDual3({ wrapDual3: zcApp27 + '3d.', pinSalt3Prefix: zcApp27 + '3s:' }, nkzc27, OLD27, '2468');
    const zc3_27 = await unlockVault(OLD27, zc3Rec27, zcOldIn27);
    const zc1_27 = await unlockVault(OLD27, zc1Rec27, zcOldIn27);
    const zcUd3_27 = await unlockVault(OLD27, zc3dRec27, { ...zcOldIn27, pin: '2468' });
    // 升級前快照（斷言式在全部動作後求值——[27]⑤ dualBefore27 母型：upgrade 動 st.family）
    const zcFam3Before27 = fam27(zc3_27), zcFam1Before27 = fam27(zc1_27), zcFamD3Before27 = fam27(zcUd3_27);
    const zcOldBlob27 = await zc3_27.encrypt('zc-old', 'zc-old-era');
    const zcU3Up27 = await zc3_27.upgrade(OLD27);
    const zcUd3Up27 = await zcUd3_27.upgrade(OLD27, { pin: '2468' });
    const zcUpU27 = await unlockVault(OLD27, zcU3Up27, zcOldIn27);
    const zcUpdU27 = await unlockVault(OLD27, zcUd3Up27, { ...zcOldIn27, pin: '2468' });
    await A('[27] 零設定讀舊＋upgrade 沿帳戶家族形＋顯式路徑判別：{app}（legacy 槽半顯式——wrap 顯式、wrapDual/pinSaltPrefix 仍 app 推導；argon 組依舊推導）讀自造同 app 域 <app>3w./<app>1w./<app>3d. 三舊家族（app 族前綴同域解讀；legacy true 全推導同構）；upgrade 同鑰重包沿帳戶形（wrap3→<app>4w.／wrapDual3＋pin→<app>4d.，新 handle 解同密文、needsUpgrade 翻 false）；整組判別——argon 或 cipher 單欄在場＝顯式全配置路徑零推導（缺欄照 CONFIG 拒）、recovery 物件形同判、混合形（推導包裹×顯式設定；顯式包裹×零設定）單向隔離',
      zcFam3Before27 === 'wrap3' && zcFam1Before27 === 'wrap' && zcFamD3Before27 === 'wrapDual3'
      && zcOldBlob27.startsWith(ZC1V27) && (await zc3_27.decrypt('zc-old', zcOldBlob27)) === 'zc-old-era'
      && zcU3Up27.wrapped.startsWith(zcApp27 + '4w.') && zc3_27.needsUpgrade() === false
      && zcUd3Up27.wrapped.startsWith(zcApp27 + '4d.')
      && (await zcUpU27.decrypt('zc-old', zcOldBlob27)) === 'zc-old-era'
      && fam27(zcUpdU27) === 'wrapDual4'
      && (await zcErr27(() => createVault(PASS27, { app: zcApp27, argon: { wrap4: 'jr4w.' } })))
      && (await zcErr27(() => createVault(PASS27, { app: zcApp27, cipher: 'jr1v.' }))));
    // M-1 回歸帶（resolver 顯式全配置路徑 app 字面契約零驗——契約閘＝零設定路徑專載）：
    const zcWideApp27 = await codeOf27(unlockVault(OLD27, zcRec27, { app: 'a  b', cipher: ZC1V27, argon: { wrap4: zcApp27 + '4w.', wrap3: zcApp27 + '3w.', wrapDual4: zcApp27 + '4d.', wrapDual3: zcApp27 + '3d.', pinSalt3Prefix: zcApp27 + '3s:' }, legacy: { wrap: ZC1W27 } }));
    const zcDotApp27 = await codeOf27(unlockVault(OLD27, zcRec27, { app: 'foo.v2', cipher: ZC1V27, argon: { wrap4: zcApp27 + '4w.', wrap3: zcApp27 + '3w.', wrapDual4: zcApp27 + '4d.', wrapDual3: zcApp27 + '3d.', pinSalt3Prefix: zcApp27 + '3s:' }, legacy: { wrap: ZC1W27 } }));
    await A('[27] resolver 顯式全配置路徑 app 契約零驗（契約閘＝零設定路徑專載——M-1 修回歸帶）：顯式全配置 app 契約外字面（空白／帶點——0.3.3 舊帳混合形）直通＝KDF 家族面照常（錯密語＝WRAP_MISMATCH 面、非 CONFIG 拒；跨路徑加寬回歸即翻紅）',
      zcWideApp27 === 'ERR_VAULT_WRAP_MISMATCH' && zcDotApp27 === 'ERR_VAULT_WRAP_MISMATCH');

    // ⑨ 復原套件
    const rv27 = await recoverVault(kit27!.recToken, kit27!.wrappedRec, CFG27);
    const rvFamNull27 = rv27.family === null && rv27.serverRecord === null && rv27.carrier === null && !rv27.needsUpgrade();
    const rvUp27 = await codeOf27(rv27.upgrade(PASS27));
    const rvCp27 = await rv27.changePassphrase('recovered 27');
    const rvU27 = await unlockVault('recovered 27', rvCp27, CFG27);
    const wrongTok27 = (kit27!.recToken[0] === 'a' ? 'b' : 'a') + kit27!.recToken.slice(1);
    await A('[27] 復原套件：recoverVault(recToken, wrappedRec) 解舊密文；family／serverRecord／carrier 皆 null（HKDF 不需 Argon）、upgrade＝BAD_RECORD、changePassphrase 設新密語後 unlock 可解；錯 recToken／非 hex64／他前綴＝ERR_VAULT_RECOVERY；未配置 recovery＝ERR_VAULT_CONFIG',
      (await rv27.decrypt('rec-s', bS27)) === str27 && rvFamNull27 && rvUp27 === 'ERR_VAULT_BAD_RECORD'
      && rvCp27.wrapped.startsWith('jr4w.') && (await rvU27.decrypt('rec-b', bB27) as Uint8Array).length === bytes27.length
      && (await codeOf27(recoverVault(wrongTok27, kit27!.wrappedRec, CFG27))) === 'ERR_VAULT_RECOVERY'
      && (await codeOf27(recoverVault('xyz', kit27!.wrappedRec, CFG27))) === 'ERR_VAULT_RECOVERY'
      && (await codeOf27(recoverVault(kit27!.recToken, 'jr1w.' + kit27!.wrappedRec.slice(5), CFG27))) === 'ERR_VAULT_RECOVERY'
      && (await codeOf27(recoverVault(kit27!.recToken, kit27!.wrappedRec, { ...CFG27, recovery: undefined }))) === 'ERR_VAULT_CONFIG');

    // ⑨＋ 復原套件 24 詞形（W5）：words 欄＋recoverVault 三形入參（hex64／空格單字串／陣列）——詞形轉回 hex64 恆走原驗證路
    const rvWords27 = (await bip.recTokenToWords(kit27!.recToken)) as string[];
    const wvHex27 = await recoverVault(kit27!.recToken, kit27!.wrappedRec, CFG27);
    const wvStr27 = await recoverVault(rvWords27!.join(' '), kit27!.wrappedRec, CFG27);
    const wvArr27 = await recoverVault(rvWords27!, kit27!.wrappedRec, CFG27);
    const wvFamNull27 = wvStr27.family === null && wvStr27.serverRecord === null && wvStr27.carrier === null; // changePassphrase 前取值（handle 換密語後 family 轉 wrap4——同 ⑨ rvFamNull27）
    const wvCp27 = await wvStr27.changePassphrase('recovered-words 27');
    const wvU27 = await unlockVault('recovered-words 27', wvCp27, CFG27);
    const wvWrong27 = [...rvWords27]; wvWrong27[3] = wvWrong27[3] === 'abandon' ? 'ability' : 'abandon';
    await A('[27] 復原套件 24 詞形：createVault kit 恆帶 words（恰等 recTokenToWords(recToken)；wordsToRecToken roundtrip 恆同 recToken hex64——hex64 欄保留＝雙形相容）；recoverVault 入參三形（hex64 原樣／24 詞空格單字串／24 詞陣列——詞形內部轉回 hex64 走原驗證路）同解同密文、family／serverRecord／carrier 皆 null、upgrade＝BAD_RECORD、changePassphrase→unlock 解通；詞形非法三毒（錯詞 checksum 當場抓／23 詞錯數／詞表外非詞「not a word」）恆 ERR_VAULT_RECOVERY 不誤拋 WRAP_UNKNOWN',
      !!rvWords27 && rvWords27!.length === 24
      && !!kit27!.words && kit27!.words.length === 24 && kit27!.words.join(' ') === rvWords27!.join(' ')
      && (await bip.wordsToRecToken(rvWords27!)) === kit27!.recToken
      && (await wvHex27.decrypt('rec-s', bS27)) === str27 && (await wvStr27.decrypt('rec-s', bS27)) === str27
      && (await wvArr27.decrypt('rec-b', bB27) as Uint8Array).length === bytes27.length
      && wvFamNull27
      && (await codeOf27(wvHex27.upgrade(PASS27))) === 'ERR_VAULT_BAD_RECORD'
      && wvCp27.wrapped.startsWith('jr4w.')
      && (await wvU27.decrypt('rec-b', bB27) as Uint8Array).length === bytes27.length
      && (await codeOf27(recoverVault(wvWrong27, kit27!.wrappedRec, CFG27))) === 'ERR_VAULT_RECOVERY'
      && (await codeOf27(recoverVault(rvWords27!.slice(0, 23).join(' '), kit27!.wrappedRec, CFG27))) === 'ERR_VAULT_RECOVERY'
      && (await codeOf27(recoverVault(rvWords27!.slice(0, 23).concat('not a word'), kit27!.wrappedRec, CFG27))) === 'ERR_VAULT_RECOVERY');

    // ⑩ 載體覆寫顯形（setArgonLoader 注入恆優先；錯值載體 KAT 拒用）
    let cnt27 = 0;
    const fac27 = hashWasmArgon2Factory();
    const countLoader27 = () => { cnt27++; return Promise.resolve(fac27); };
    setArgonLoader(countLoader27);
    const cInj27 = await createVault(PASS27, { ...CFG27, recovery: undefined });
    const injKind27 = cInj27.vault.carrier;
    const injCur27 = currentArgonCarrier();
    const uFromNode27 = await unlockVault(PASS27, rec27, CFG27); // 注入載體解 node 載體所寫
    setArgonLoader(null);
    const uFromInj27 = await unlockVault(PASS27, cInj27.serverRecord, CFG27); // node 載體解注入載體所寫
    const zeroLoader27 = () => Promise.resolve({ argon2id: (async () => new Uint8Array(32)) as never });
    setArgonLoader(zeroLoader27);
    const badKat27 = await codeOf27(createVault(PASS27, CFG27));
    setArgonLoader(null);
    await A('[27] 載體覆寫顯形：setArgonLoader 注入＝carrier／currentArgonCarrier 皆 injected 且注入載體實被呼叫；注入↔node 互解（逐位元一致）；撤注入回 node；錯值載體（恆零輸出）＝RFC 9106 KAT 拒用 ERR_VAULT_KDF_UNSUPPORTED（zero-fallback：不降級）',
      injKind27 === 'injected' && injCur27 === 'injected' && cnt27 > 0
      && (await uFromNode27.decrypt('rec-s', bS27)) === str27 && uFromInj27.family === 'wrap4' && uFromInj27.carrier === 'node'
      && currentArgonCarrier() === 'node' && badKat27 === 'ERR_VAULT_KDF_UNSUPPORTED');

    // ⑪ 真 Worker 載體（node worker_threads 轉接層跑 argonWorkerSource 原文）
    const wt27 = (globalThis as unknown as { process?: { getBuiltinModule?: (id: string) => unknown } }).process?.getBuiltinModule?.('node:worker_threads') as
      { Worker?: new (src: string, o: { eval: boolean }) => { postMessage(m: unknown, t?: unknown): void; terminate(): Promise<number>; on(ev: string, f: (x: unknown) => void): void } } | undefined;
    if (!wt27?.Worker) {
      await A('[27] 真 Worker 載體（worker_threads 缺席環境）＝顯性 FAIL 行（非 silent true）', false, 'node:worker_threads 缺席');
    } else {
      const SHIM27 = "const { parentPort } = require('node:worker_threads'); globalThis.self = { postMessage: (m, t) => parentPort.postMessage(m, t), set onmessage(f) { parentPort.on('message', (d) => f({ data: d })); } };\n";
      let made27 = 0;
      const nodeWorker27 = (): ArgonWorkerLike => {
        made27++;
        const w = new wt27.Worker!(SHIM27 + argonWorkerSource(), { eval: true });
        const like: ArgonWorkerLike = { postMessage: (m, t) => w.postMessage(m, t), terminate: () => { void w.terminate(); }, onmessage: null, onerror: null };
        w.on('message', (d) => like.onmessage?.({ data: d }));
        w.on('error', (e) => like.onerror?.(e));
        return like;
      };
      const wOpts27 = { chain: ['worker', 'inline'] as const, createWorker: nodeWorker27 };
      const cW27 = await createVault(PASS27, { ...CFG27, recovery: undefined, carrier: wOpts27 });
      const wKind27 = cW27.vault.carrier;
      const wCur27 = currentArgonCarrier();
      const uW27 = await unlockVault(PASS27, rec27, { ...CFG27, carrier: wOpts27 }); // Worker 解 node 所寫
      resetArgonCarrier();
      const afterReset27 = currentArgonCarrier();
      const uWn27 = await unlockVault(PASS27, cW27.serverRecord, CFG27); // node 解 Worker 所寫
      await A('[27] 真 Worker 載體：chain [worker,inline]＋worker_threads 轉接 argonWorkerSource 原文＝carrier worker（單一 Worker 重用）；Worker↔node 互解逐位元一致；resetArgonCarrier 撤自裝載體回 node',
        wKind27 === 'worker' && wCur27 === 'worker' && made27 === 1 && uW27.carrier === 'worker'
        && (await uW27.decrypt('rec-s', bS27)) === str27 && uWn27.family === 'wrap4' && uWn27.carrier === 'node' && afterReset27 === 'node');
    }

    // ⑫ 回退鏈＋失效歸因
    const events27: { from: string; to: string }[] = [];
    const broken27 = (): ArgonWorkerLike => { throw new Error('CSP worker-src blocked (simulated)'); };
    const fb27 = await unlockVault(PASS27, rec27, { ...CFG27, carrier: { chain: ['worker', 'inline'], createWorker: broken27, onFallback: (e) => events27.push(e) } });
    const fbKind27 = fb27.carrier;
    const fbCur27 = currentArgonCarrier();
    resetArgonCarrier();
    const noFb27 = await codeOf27(unlockVault(PASS27, rec27, { ...CFG27, carrier: { chain: ['worker'], createWorker: broken27 } }));
    resetArgonCarrier();
    // 健康 KAT（32 KiB）、64 MiB 派生即 ok:false 的 flaky Worker：無回退＝KDF_UNSUPPORTED（非 WRAP_MISMATCH）；有回退＝成功＋事件
    const flaky27 = (): ArgonWorkerLike => {
      const fac = hashWasmArgon2Factory();
      const like: ArgonWorkerLike = {
        postMessage: (m) => {
          const q = m as { id: number; memorySize: number; password: string | Uint8Array; salt: Uint8Array; iterations: number; parallelism: number; hashLength: number };
          void (async () => {
            if (q.memorySize > 1024) { like.onmessage?.({ data: { id: q.id, ok: false, error: 'OOM (simulated)' } }); return; }
            const out = await fac.argon2id({ ...q, outputType: 'binary' }) as Uint8Array;
            like.onmessage?.({ data: { id: q.id, ok: true, out } });
          })();
        },
        terminate: () => {},
        onmessage: null,
        onerror: null,
      };
      return like;
    };
    const attrib27 = await codeOf27(unlockVault(PASS27, rec27, { ...CFG27, carrier: { chain: ['worker'], createWorker: flaky27 } }));
    resetArgonCarrier();
    const events27b: unknown[] = [];
    const fl27 = await unlockVault(PASS27, rec27, { ...CFG27, carrier: { chain: ['worker', 'inline'], createWorker: flaky27, onFallback: (e) => events27b.push(e) } });
    const flKind27 = fl27.carrier === 'worker' ? currentArgonCarrier() : fl27.carrier;
    resetArgonCarrier();
    const absent27 = await codeOf27(unlockVault(PASS27, rec27, { ...CFG27, carrier: { chain: ['worker'] } })); // node 無全域 Worker＝載體缺席
    const emptyChain27 = await codeOf27(createVault(PASS27, { ...CFG27, carrier: { chain: [] } }));
    resetArgonCarrier();
    await A('[27] 回退鏈顯形：Worker 建構失敗→inline（onFallback 1 次 worker→inline、carrier 翻 inline）；chain 無 inline＝ERR_VAULT_KDF_UNSUPPORTED；派生期 Worker 失效（KAT 過、64 MiB 失敗）無回退＝KDF_UNSUPPORTED 不誤報 WRAP_MISMATCH、有回退＝成功＋事件；載體缺席（node 無全域 Worker、chain [worker]）＝KDF_UNSUPPORTED；空 chain＝CONFIG',
      fbKind27 === 'inline' && fbCur27 === 'inline' && events27.length === 1 && events27[0].from === 'worker' && events27[0].to === 'inline'
      && noFb27 === 'ERR_VAULT_KDF_UNSUPPORTED'
      && attrib27 === 'ERR_VAULT_KDF_UNSUPPORTED'
      && (await fl27.decrypt('rec-s', bS27)) === str27 && flKind27 === 'inline' && events27b.length === 1
      && absent27 === 'ERR_VAULT_KDF_UNSUPPORTED' && emptyChain27 === 'ERR_VAULT_CONFIG');
  } catch (e) {
    await A('[27] 行為面未預期拋出（應全數經 VaultError 分流或斷言承載）', false, String((e as Error)?.stack ?? e).slice(0, 400));
  } finally {
    resetArgonCarrier();
    setArgonLoader(null);
  }

  // ⑬ vendor 孿生＋零 runtime deps
  const vendSrc27 = await srcOf('../src/client/vendor/hash-wasm-argon2.ts');
  const vb27 = vendSrc27.indexOf('  // VENDOR-BEGIN\n');
  const ve27 = vendSrc27.indexOf('  // VENDOR-END\n');
  const restored27 = vb27 > 0 && ve27 > vb27
    ? vendSrc27.slice(vb27 + '  // VENDOR-BEGIN\n'.length, ve27).split('\n').map((l) => (l.startsWith('  ') ? l.slice(2) : l)).join('\n')
    : '';
  const HASH_WASM_PIN27 = 'dcec617a2e1b700fa132d1583a186cb70611113395e869f2dd6cc82b415d3094'; // hash-wasm@4.12.0 dist/argon2.umd.min.js
  const kat27 = await hashWasmArgon2Factory().argon2id({ password: new Uint8Array(32).fill(1), salt: new Uint8Array(16), iterations: 3, parallelism: 4, memorySize: 32, hashLength: 32, outputType: 'hex' });
  const pkg27 = JSON.parse(await srcOf('../package.json')) as { dependencies?: unknown; devDependencies?: Record<string, string>; files?: string[]; exports?: Record<string, { types?: string; default?: string }> };
  const fs27 = (globalThis as unknown as {
    process?: { getBuiltinModule?: (id: string) => { existsSync?: (p: string | URL) => boolean } | undefined };
  }).process?.getBuiltinModule?.('node:fs');
  await A('[27] vendor 孿生：去兩格縮排原文 sha256＝HASH_WASM_ARGON2_SHA256＝閘釘選值（hash-wasm@4.12.0）；vendor inline 載體 RFC 9106 KAT 一致且零全域寫入；零 runtime deps（無 dependencies 欄）＋hash-wasm 僅 devDependencies＋產生器不隨包（files 零 scripts＝dist-only；scripts/vendor-hash-wasm.cjs 樹面在場）',
    restored27.length > 20000 && await sha(restored27) === HASH_WASM_ARGON2_SHA256 && HASH_WASM_ARGON2_SHA256 === HASH_WASM_PIN27 && HASH_WASM_VERSION === '4.12.0'
    && kat27 === ARGON_RFC9106_EXPECTED && (globalThis as unknown as { hashwasm?: unknown }).hashwasm === undefined
    && pkg27.dependencies === undefined && typeof pkg27.devDependencies?.['hash-wasm'] === 'string'
    && Array.isArray(pkg27.files) && !pkg27.files.some((f) => /^!?(\.\/)?scripts(\/|$)/.test(f))
    && !!fs27?.existsSync && fs27.existsSync(new URL('../scripts/vendor-hash-wasm.cjs', import.meta.url)));

  // ⑭ exports 子路徑＋分層單向＋靜態錨
  const vaultSrc27 = await srcOf('../src/client/vault.ts');
  const autoSrc27 = await srcOf('../src/client/argon-auto.ts');
  const lowSrcs27 = [await srcOf('../src/client/note-crypto.ts'), await srcOf('../src/client/argon2.ts')];
  await A('[27] exports `./client/vault` 指 dist（types .d.ts＋default .js 雙形）；分層單向（note-crypto.ts／argon2.ts 零 import vault／argon-auto／argon-worker）；AAD 構形錨 `app + \':\' + recordId` 恰 1；argon-auto 零 PBKDF2 碼面（無 \'PBKDF2\' 字面、無 note-crypto import——zero-fallback 錨）',
    pkg27.exports?.['./client/vault']?.types === './dist/client/vault.d.ts' && pkg27.exports?.['./client/vault']?.default === './dist/client/vault.js'
    && lowSrcs27.every((s) => !/from '\.\/(vault|argon-auto|argon-worker)/.test(s))
    && vaultSrc27.includes('new TextEncoder().encode(app + \':\' + recordId)')
    && vaultSrc27.split('TextEncoder().encode(app + \':\' + recordId)').length - 1 === 1
    && !/['"]PBKDF2['"]|from '\.\/note-crypto/.test(autoSrc27));

  // ⑮ deriveVaultPh1 獨立 export 靜態面＋WRAP_MISMATCH 拋出面別名（回傳形 contract 靜態對帳）
  const errSrc27 = await srcOf('../src/client/vault-error.ts');
  await A('[27] deriveVaultPh1 獨立 export：vault.ts 帶 export async function deriveVaultPh1 簽名行＋本體委派 return derivePh1ArgonV3(passphrase, ph1Salt)（派生語意單一真相同在 argon2.ts）；vault-error.ts canon 投影恰一組三處（type＋判準兩呼叫）＋別名字面恰 4（union 1＋docstring 2＋別名常數 1）；拋出面零轉拋——vault-error.ts 無別名碼建構面（新 VaultError 恆拋 WRAP_MISMATCH，細分＝oracle 契約不動）',
    vaultSrc27.includes('export async function deriveVaultPh1(passphrase: string, ph1Salt: Uint8Array): Promise<string> {')
    && vaultSrc27.includes('return derivePh1ArgonV3(passphrase, ph1Salt);')
    && (vaultSrc27.split('deriveVaultPh1').length - 1) === 2
    && (errSrc27.split('canonVaultErrorCode').length - 1) === 3
    && (errSrc27.split('ERR_VAULT_WRONG_PASSPHRASE').length - 1) === 4
    && !errSrc27.includes("new VaultError('ERR_VAULT_WRONG_PASSPHRASE'"));
}
}

// ── 28. 分享 envelope 高階 API（createShareEnvelope：J1 收口，core 單一真相） ──
//
// 外審 2026-10-18 J1 的 core 側契約面：分享建立＝一次性 shareKey＋該次快照密文＋jr3s.
// 包裹三件一組（tacet 親例已修，本段防再踩）。主鑰 vs shareKey 隔離＝毒化錨：envelope
// 每次新生成 shareKey（無狀態純函數）——若殘部快取/復用，兩連呼 unwrap 同鑰即翻紅。
// JSDoc 契約警告（wrapNoteKeyShare/3 shareKey 參數更名＋主鑰禁傳警告）與 ph1Of
// @deprecated 退場標＝文件面靜態錨（三面單一真相：本體＋README＋本段）。

secOpen(28, '[28] 分享 envelope 高階 API（createShareEnvelope：J1 收口）'); if (secEnter(28)) {
const ARGON_SHARE28: Argon3Config = { ...TACET3, wrapShare3: 'jr3s.' };
const idp28 = { current: () => identityA };
const env28 = await createShareEnvelope(TACET, ARGON_SHARE28, '今天寫了一點東西。', 'jr1:note-abc', 'share-pass-42', idp28);
await A('[28] 三件形：ciphertext 前綴 cfg.cipherBound（held 恆 set 走 bound 路徑）＋wrapped jr3s.＋salt 16B hex',
  env28.ciphertext.startsWith('jr1b.') && env28.wrapped.startsWith('jr3s.') && /^[0-9a-f]{32}$/.test(env28.salt));
const sk28 = await unwrapNoteKeyShare3(ARGON_SHARE28, env28.wrapped, 'share-pass-42', env28.salt);
await A('[28] roundtrip：unwrapNoteKeyShare3 救回 shareKey → decryptNote 恰等原文（AAD 綁 noteId 同律）＋AAD 跨 noteId → null',
  (async () => {
    const h28 = makeHeldKey(); h28.set(sk28!);
    return sk28 !== null
      && (await decryptNote(TACET, h28, env28.ciphertext, 'jr1:note-abc', idp28)) === '今天寫了一點東西。'
      && (await decryptNote(TACET, h28, env28.ciphertext, 'jr1:note-XYZ', idp28)) === null;
  })());
await A('[28] 錯 sharePass → null', (await unwrapNoteKeyShare3(ARGON_SHARE28, env28.wrapped, 'wrong-share-pass', env28.salt)) === null);
await A('[28] 錯 salt（zz 字元）→ null（salt hex 形檢查）', (await unwrapNoteKeyShare3(ARGON_SHARE28, env28.wrapped, 'share-pass-42', 'zz'.repeat(16))) === null);
const env28b = await createShareEnvelope(TACET, ARGON_SHARE28, '今天寫了一點東西。', 'jr1:note-abc', 'share-pass-42', idp28);
const sk28b = await unwrapNoteKeyShare3(ARGON_SHARE28, env28b.wrapped, 'share-pass-42', env28b.salt);
await A('[28] 每次呼叫新 shareKey（無狀態純函數）：同輸入兩連呼 unwrap 不同鑰（快取/復用殘形即翻紅）',
  sk28 !== null && sk28b !== null
  && hex(new Uint8Array(await crypto.subtle.exportKey('raw', sk28))) !== hex(new Uint8Array(await crypto.subtle.exportKey('raw', sk28b))));
const mainHeld28 = makeHeldKey(); mainHeld28.set(noteKey);
const mainCipher28 = await encryptNote(TACET, mainHeld28, '今天寫了一點東西。', 'jr1:note-abc', idp28);
await A('[28] 主鑰 vs shareKey 隔離：unwrap(envelope) 解主鑰面同 AAD 密文＝null（收分享者拿不到全帳）',
  (await decryptNote(TACET, makeHeldKey(), mainCipher28, 'jr1:note-abc', idp28)) === null);
await A('[28] 隔離對照：envelope 密文≠主鑰面同明文密文（隨機 shareKey 恆異）＋sk28 對主鑰面密文＝null',
  env28.ciphertext !== mainCipher28
  && sk28 !== null && (async () => { const h28b = makeHeldKey(); h28b.set(sk28); return (await decryptNote(TACET, h28b, mainCipher28, 'jr1:note-abc', idp28)) === null; })());
{
  // 毒化錨（envelope 無狀態面·「殘部快取 shareKey」形）：wrap 端改固定字串鑰（32B 零鑰＝
  // 快取/復用殘形——sealNoteKey 恰 32B 形檢通過）＝shareKey 恆定——snapshot 仍走隨機 shareKey：
  // roundtrip 紅（sk28 解不出快照）＋兩連呼同鑰紅（主鑰≠shareKey 面）＝2 面真翻；對照面
  // A6/A7（主鑰面隔離）不翻＝分離向量（毒咬的是 envelope 金鑰綁定面，非 unwrap/主鑰面）。
  // needle 在 src/client/argon2.ts 恰 1（閘檔內字面體不咬＝target 源碼非閘檔）；
  // POISON_GATE_INNER sentinel＝遞迴防線（[16]/[18] 母型——內層跑份自我跳過毒化節）。
  const getBuiltin28 = (id: string): unknown =>
    (globalThis as unknown as { process?: { getBuiltinModule?: (i: string) => unknown } }).process?.getBuiltinModule?.(id);
  const cpMod28 = getBuiltin28('node:child_process') as { execFileSync?: (cmd: string, args: string[], opts: { cwd: string; encoding: string; stdio: unknown[]; env?: Record<string, string>; timeout?: number }) => string } | undefined;
  const fsMod28 = getBuiltin28('node:fs') as { rmSync?: (p: string, o?: { recursive: boolean; force: boolean }) => void; cpSync?: (a: string, b: string, o?: { recursive: boolean; filter?: (src: string) => boolean }) => void; readFileSync?: (p: string, e?: string) => string; writeFileSync?: (p: string, c: string, e?: string) => void; mkdtempSync?: (p: string) => string } | undefined;
  const osMod28 = getBuiltin28('node:os') as { tmpdir?: () => string } | undefined;
  const processMod28 = (globalThis as unknown as { process?: { env?: Record<string, string | undefined> } }).process;
  const inner28 = processMod28?.env?.POISON_GATE_INNER === '1';
  const nodeEnvOk28 = !!cpMod28?.execFileSync && !!osMod28?.tmpdir && !!fsMod28?.mkdtempSync && !!fsMod28.cpSync && !!fsMod28.readFileSync && !!fsMod28.writeFileSync && !!fsMod28.rmSync;
  if (inner28 || !nodeEnvOk28) {
    await A('[28] 毒化矩陣載體就緒（node 內建模組在場；內層遞迴由 sentinel 跳過＝正常；缺席＝顯性 FAIL）', inner28 && !nodeEnvOk28 ? false : inner28, 'env unavailable AND not inner');
  } else {
    const repoRoot28 = new URL('..', import.meta.url).pathname;
    const nm28 = new URL('../node_modules', import.meta.url).pathname;
    const skip28 = (src: string): boolean => src.endsWith('/.git') || src.includes('/.git/') || src.includes('/node_modules') || src.split('/').pop() === 'node_modules';
    const tree28 = fsMod28.mkdtempSync!(osMod28.tmpdir!() + '/core-env28-')!;
    fsMod28.cpSync!(repoRoot28, tree28, { recursive: true, filter: (s: string) => !skip28(s) }); // 零 .git/零 node_modules 實拷
    fsMod28.rmSync!(tree28 + '/node_modules', { recursive: true, force: true });
    cpMod28.execFileSync!('ln', ['-s', nm28, tree28 + '/node_modules'], { cwd: tree28, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
    const srcP28 = tree28 + '/src/client/argon2.ts';
    const before28 = fsMod28.readFileSync!(srcP28, 'utf8');
    const needle28 = 'const share = await wrapNoteKeyShare3(argon, shareKey, sharePass);';
    const cnt28 = before28.split(needle28).length - 1;
    fsMod28.writeFileSync!(srcP28, before28.split(needle28).join("const share = await wrapNoteKeyShare3(argon, await importAesGcm(hexToBytes('0000000000000000000000000000000000000000000000000000000000000000'), true), sharePass);"), 'utf8');
    const applied28 = cnt28 === 1 && !fsMod28.readFileSync!(srcP28, 'utf8').includes(needle28);
    let rc28 = 0; let out28 = '';
    try { out28 = cpMod28.execFileSync!('node', ['--experimental-strip-types', 'scripts/verify-core-crypto.ts', '--only', '28'], { cwd: tree28, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], env: { ...(processMod28?.env ?? {}), POISON_GATE_INNER: '1' }, timeout: 600000 }); }
    catch (e: unknown) { const err28 = e as { status?: number; stdout?: string; stderr?: string }; rc28 = err28.status ?? 1; out28 = (err28.stdout ?? '') + (err28.stderr ?? ''); }
    fsMod28.writeFileSync!(srcP28, before28, 'utf8');
    fsMod28.rmSync!(tree28, { recursive: true, force: true });
    const nfail28 = out28.split('\n').filter((l: string) => l.trimStart().startsWith('✗')).length;
    const isoRed28 = out28.split('\n').some((l: string) => l.includes('每次呼叫新 shareKey') && l.trimStart().startsWith('✗'));
    const rtRed28 = out28.split('\n').some((l: string) => l.includes('roundtrip') && l.trimStart().startsWith('✗'));
    await A('[28] 毒化錨（envelope 無狀態面）：wrap 端改固定零鑰（快取/復用殘形）＝roundtrip＋兩連呼同鑰兩面真翻（nfail≥2；還原即棄樹回綠前提）',
      applied28 && rc28 === 1 && nfail28 >= 2 && isoRed28 && rtRed28, 'applied=' + applied28 + ' rc=' + rc28 + ' nfail=' + nfail28);
  }
}
await A('[28] JSDoc 契約錨（wrapNoteKeyShare/3 shareKey 參數名＋主鑰禁傳警告＋createShareEnvelope 本體 generateNoteKey 恰 1）',
  (async () => {
    const nc28 = await srcOf('../src/client/note-crypto.ts');
    const ar28 = await srcOf('../src/client/argon2.ts');
    return nc28.includes('export async function wrapNoteKeyShare(cfg: NoteCryptoConfig, shareKey: CryptoKey, sharePass: string)')
      && ar28.includes('export async function wrapNoteKeyShare3(cfg: Argon3Config, shareKey: CryptoKey, sharePass: string)')
      && (ar28.split('⚠️ 不可傳入帳戶主鑰（noteKey）——分享包裹的金鑰範圍＝該次分享；').length - 1) === 1
      && (nc28.split('⚠️ 不可傳入帳戶主鑰（noteKey）——分享包裹的金鑰範圍＝該次分享；').length - 1) === 1
      && (ar28.split('const shareKey = await generateNoteKey();').length - 1) === 1;
  })());
await A('[28] ph1Of @deprecated 退場標（本體零動：SHA-256 本體＋index 公開匯出在場）',
  (async () => {
    const nc28 = await srcOf('../src/client/note-crypto.ts');
    const idx28 = await srcOf('../src/index.ts');
    return nc28.includes('@deprecated 無塩 SHA-256(pass)')
      && nc28.includes('export function ph1Of(passphrase: string): Promise<string> {\n  return sha256Hex(passphrase);\n}')
      && idx28.includes('ph1Of,');
  })());
await A('[28] index 公開匯出面：createShareEnvelope 在 barrel argon2 組（與 wrapNoteKeyShare3 同窗）',
  (async () => {
    const idx28 = await srcOf('../src/index.ts');
    return idx28.includes('createShareEnvelope,') && (idx28.split('createShareEnvelope').length - 1) === 1;
  })());
}

secOpen(29, '[29] loginRouteCore ph2Of 注入（J2b pepper：未注入零變＋注入雙讀＋新形建帳＋ph2Of 拋錯 fail-closed＋拷貝樹毒化）'); if (secEnter(29)) {
{
  const getBuiltin29 = (id: string): unknown =>
    (globalThis as unknown as { process?: { getBuiltinModule?: (i: string) => unknown } }).process?.getBuiltinModule?.(id);
  const { DatabaseSync } = (getBuiltin29('node:sqlite') as { DatabaseSync?: unknown } | undefined) ?? {};
  if (!DatabaseSync) throw new Error('ERR_SQLITE_UNAVAILABLE');
  const { loginRouteCore } = await import('../src/server/auth.ts');
  const sha256Sync29 = (s: string): string => {
    const nc29 = (getBuiltin29('node:crypto') as { createHash?: (a: string) => { update: (s: string) => { digest: (e: string) => string } } } | undefined) ?? { createHash: () => { throw new Error('ERR_CRYPTO_UNAVAILABLE'); } };
    return nc29.createHash!('sha256').update(s).digest('hex');
  };
  // 落庫形測試 pepper（非真 HMAC——行為面只吃「異形確定純函數」語意；pepper 真值面歸 tacet 側）。
  const PEPPER29 = 't29-test-pepper';
  const ph2OfPeppered29 = async (ph1: string): Promise<string> => 'hmac-' + sha256Sync29(PEPPER29 + ph1);
  const mkDb29 = (): { db: { exec: (s: string) => void; prepare: (s: string) => { run: (...p: unknown[]) => { changes: number }; get: (...p: unknown[]) => unknown; all: (...p: unknown[]) => unknown[] } }; env29: unknown } => {
    const db = new (DatabaseSync as new (p: string) => { exec: (s: string) => void; prepare: (s: string) => { run: (...p: unknown[]) => { changes: number }; get: (...p: unknown[]) => unknown; all: (...p: unknown[]) => unknown[] } })(':memory:');
    db.exec('CREATE TABLE login_rate (ip TEXT PRIMARY KEY, window_start INTEGER, count INTEGER)');
    db.exec('CREATE TABLE users (account_id TEXT PRIMARY KEY, ph2 TEXT UNIQUE, salt TEXT, wrapped_key TEXT, wrapped_rec TEXT, rec_hash TEXT)');
    return {
      db,
      env29: {
        DB: {
          prepare: (sql: string) => ({
            bind: (...params: unknown[]) => ({
              run: async () => {
                let results: unknown[] = [];
                try { results = db.prepare(sql).all(...params) as unknown[]; }
                catch { try { db.prepare(sql).run(...params); } catch {} }
                return { results, meta: {} };
              },
            }),
          }),
        },
      } as unknown as never,
    };
  };
  const USER_COLS29 = 'account_id AS userKey, ph2, salt, wrapped_key AS wrapped, wrapped_rec AS wrappedRec, rec_hash AS recHash';
  // 計數 store 母型（查詢鍵序列斷言——雙讀面單一真相承載）
  const mkStore29 = (t: ReturnType<typeof mkDb29>, ph2Of?: (p: string) => Promise<string>) => {
    const calls29 = { q: [] as string[], create: null as string | null, ladder: 0 };
    const store29 = {
      findByIdentityQuery: async (ph2: string) => { calls29.q.push(ph2); return (t.db.prepare(`SELECT ${USER_COLS29} FROM users WHERE ph2 = ?`).get(ph2) as unknown) || null; },
      createUser: async (ph2: string) => { calls29.create = ph2; return 'acct-ghost-29'; },
      getByUserKey: async () => null,
      revokeAllSessions: async () => {},
      insertSession: async () => {},
      ...(ph2Of ? { ph2Of } : {}),
    };
    return { store29, calls29 };
  };
  const ph1a29 = sha256Sync29('jr29-current-ph1');
  const rawA29 = sha256Sync29(ph1a29);
  const newA29 = await ph2OfPeppered29(ph1a29);

  // ① 未注入零變：舊形列命中、單查一次、query 序恰 [raw]（0.3.x byte-identical 承載）
  {
    const t = mkDb29();
    const { store29, calls29 } = mkStore29(t);
    t.db.prepare("INSERT INTO users (account_id, ph2, salt, wrapped_key) VALUES ('acct-29a', ?, 's29', 'wr29')").run(rawA29);
    const res = await loginRouteCore(t.env29 as never, store29 as never, 'ip-29-1', ph1a29);
    const j = JSON.parse(await res.text()) as { userKey: string; status: string };
    await A('[29] 未注入＝現行單查零變（舊形 hit 回 ready；query 序恰 [raw] 單查——兄弟 fork 鐵律）',
      res.status === 200 && j.userKey === 'acct-29a' && j.status === 'ready' && JSON.stringify(calls29.q) === JSON.stringify([rawA29]) && calls29.ladder === 0 && calls29.create === null);
  }

  // ② 注入新形 hit：新形列命中、查表面恰一查 [new]（舊形面短路零觸）
  {
    const t = mkDb29();
    const { store29, calls29 } = mkStore29(t, ph2OfPeppered29);
    t.db.prepare("INSERT INTO users (account_id, ph2, salt, wrapped_key) VALUES ('acct-29b', ?, 's29', 'wr29')").run(newA29);
    const res = await loginRouteCore(t.env29 as never, store29 as never, 'ip-29-2', ph1a29);
    const j = JSON.parse(await res.text()) as { userKey: string; status: string };
    await A('[29] 注入新形 hit：新形列命中回 ready、查表面恰一查 [new]（舊形面短路零觸——雙讀序面）',
      res.status === 200 && j.userKey === 'acct-29b' && j.status === 'ready' && JSON.stringify(calls29.q) === JSON.stringify([newA29]));
  }

  // ③ 注入舊形 hit（遷移過渡）：新形 miss → 舊形 hit（查表面恰 [new, raw]）
  {
    const t = mkDb29();
    const { store29, calls29 } = mkStore29(t, ph2OfPeppered29);
    t.db.prepare("INSERT INTO users (account_id, ph2, salt, wrapped_key) VALUES ('acct-29c', ?, 's29', 'wr29')").run(rawA29);
    const res = await loginRouteCore(t.env29 as never, store29 as never, 'ip-29-3', ph1a29);
    const j = JSON.parse(await res.text()) as { userKey: string; status: string };
    await A('[29] 注入舊形 hit（雙讀過渡）：新形 miss → 舊形 hit 回 ready（查表面恰 [new, raw]）',
      res.status === 200 && j.userKey === 'acct-29c' && JSON.stringify(calls29.q) === JSON.stringify([newA29, rawA29]));
  }

  // ④ 注入兩面 miss：幽靈建帳吃**新形**（pepper 收口——新帳戶落庫即過 HMAC 面）
  {
    const t = mkDb29();
    const { store29, calls29 } = mkStore29(t, ph2OfPeppered29);
    const res = await loginRouteCore(t.env29 as never, store29 as never, 'ip-29-4', ph1a29);
    const j = JSON.parse(await res.text()) as { userKey: string; status: string };
    await A('[29] 注入兩面 miss：幽靈建帳吃新形（createUser(ph2Of(PH1))——pepper 收口載體）',
      res.status === 200 && j.userKey === 'acct-ghost-29' && j.status === 'require_binding' && calls29.create === newA29);
  }

  // ⑤ ph2Of 拋錯＝fail-closed 外拋（不 fail-open 回落舊形——靜默退回無 pepper 形＝整線降級面）
  {
    const t = mkDb29();
    const { store29 } = mkStore29(t, async () => { throw new Error('ERR_PEPPER_MISSING'); });
    t.db.prepare("INSERT INTO users (account_id, ph2, salt, wrapped_key) VALUES ('acct-29e', ?, 's29', 'wr29')").run(rawA29);
    let threw29: unknown = null;
    try { await loginRouteCore(t.env29 as never, store29 as never, 'ip-29-5', ph1a29); } catch (e) { threw29 = e; }
    await A('[29] ph2Of 拋錯＝外拋 fail-closed（不回落舊形單查——fail-open 即攻擊者降級面）',
      threw29 instanceof Error && threw29.message.includes('ERR_PEPPER_MISSING'));
  }

  // ⑥ 未注入＋舊形 miss＝ladder 守衛照舊（現行動線零變——ladderGuard 面不經 ph2Of）
  {
    const t = mkDb29();
    const { store29, calls29 } = mkStore29(t);
    const storeLad = { ...store29, ladderLookup: async () => { calls29.ladder++; return 'acct-29old'; }, getByUserKey: async (key: string) => (t.db.prepare(`SELECT ${USER_COLS29} FROM users WHERE account_id = ?`).get(key) as unknown) || null };
    t.db.prepare("INSERT INTO users (account_id, ph2, salt, wrapped_key) VALUES ('acct-29old', 'ph29-rot', 's29', 'wr29')").run();
    const res = await loginRouteCore(t.env29 as never, storeLad as never, 'ip-29-6', ph1a29);
    const j = JSON.parse(await res.text()) as { userKey: string; status: string };
    await A('[29] 未注入＋現值 miss → ladder hit 回舊帳（ladder 守衛動線零變）',
      res.status === 200 && j.userKey === 'acct-29old' && j.status === 'ready' && calls29.ladder === 1 && calls29.create === null);
  }

  // ⑦⑧ 毒化（拷貝樹 in-gate，[23] 母型）：ph2Of 雙讀接線摘除 → 新形 hit 案翻建幽靈。
  // 毒化跑在 /tmp 拷貝樹＝本 repo 樹 byte 不動；還原 byte-exact＋樹出生即棄。
  {
    const inner29 = (getBuiltin29('node:process') as { env?: Record<string, string | undefined> } | undefined)?.env?.POISON_GATE_INNER === '1';
    if (inner29) {
      await A('[29] 毒化證據：內層跑份自我跳過（POISON_GATE_INNER sentinel——遞迴防線母型）', true, 'POISON_GATE_INNER=1');
      await A('[29] 毒化證據（內層跑份）：拷貝樹面跳過計帳（遞迴防線零殘面）', true, 'inner skip');
    } else {
      const fs29 = (getBuiltin29('node:fs') as {
        mkdtempSync?: (p: string) => string;
        mkdirSync?: (p: string, o?: unknown) => void;
        copyFileSync?: (a: string | URL, b: string) => void;
        readdirSync?: (p: string | URL) => string[];
        readFileSync?: (p: string | URL, e: string) => string;
        writeFileSync?: (p: string, s: string, e: string) => void;
        rmSync?: (p: string, o?: unknown) => void;
      } | undefined) ?? undefined;
      const path29 = (getBuiltin29('node:path') as { join?: (...p: string[]) => string } | undefined) ?? undefined;
      const os29 = (getBuiltin29('node:os') as { tmpdir?: () => string } | undefined) ?? undefined;
      const url29 = (getBuiltin29('node:url') as { pathToFileURL?: (p: string) => { href: string } } | undefined) ?? undefined;
      if (!fs29?.mkdtempSync || !path29?.join || !os29?.tmpdir || !url29?.pathToFileURL) {
        await A('[29] 毒化面（原語缺席環境）＝顯性 SKIP 行，毒化證據缺席顯形非 silent true', false, 'node fs/path/os/url 原語缺席——毒化面 skip');
        await A('[29] 毒化面（原語缺席環境）：還原面同跳（skip 計帳雙案面）', false, 'skip twin');
      } else {
        const pkgRootUrl29 = new URL('../', import.meta.url);
        const srcDirUrl29 = new URL('src/server/', pkgRootUrl29);
        const tree29 = fs29.mkdtempSync!(path29.join(os29.tmpdir(), 't29-ph2of-'));
        fs29.mkdirSync!(path29.join(tree29, 'src/server'), { recursive: true });
        for (const f of fs29.readdirSync!(srcDirUrl29).filter((f) => f.endsWith('.ts'))) fs29.copyFileSync!(new URL('src/server/' + f, pkgRootUrl29), path29.join(tree29, 'src/server', f));
        // 毒化錨（唯一）：注入雙讀三元鏈摘除 → 單查舊形直路（removal-form：
        // 新形 hit 案翻建幽靈＝ph2Of 接線面零承載的行為翻面；未注入案照綠＝行為面恰此面翻）。
        const needle29 = 'user = (await store.findByIdentityQuery(ph2New))\n      ?? (await store.findByIdentityQuery(ph2))\n      ?? (await ladderGuard(store, ph2));';
        const srcAuth29 = fs29.readFileSync!(new URL('src/server/auth.ts', pkgRootUrl29), 'utf8');
        const cnt29 = srcAuth29.split(needle29).length - 1;
        if (cnt29 !== 1) throw new Error('ERR_POISON_ANCHOR_DRIFT: ' + cnt29);
        fs29.writeFileSync!(path29.join(tree29, 'src/server/auth.ts'), srcAuth29.split(needle29).join('user = await store.findByIdentityQuery(ph2);'), 'utf8');
        try {
          const modP = (await import(url29.pathToFileURL(path29.join(tree29, 'src/server/auth.ts')).href + '?poison29=1')) as unknown as { loginRouteCore: typeof loginRouteCore };
          const tP = mkDb29();
          const { store29: storeP, calls29: callsP } = mkStore29(tP, ph2OfPeppered29);
          tP.db.prepare("INSERT INTO users (account_id, ph2, salt, wrapped_key) VALUES ('acct-29b', ?, 's29', 'wr29')").run(newA29);
          const resP = await modP.loginRouteCore(tP.env29 as never, storeP as never, 'ip-29-P', ph1a29);
          const jP = JSON.parse(await resP.text()) as { userKey: string; status: string };
          await A('[29] 毒化（ph2Of 雙讀接線摘除）→ 新形 hit 案翻建幽靈（pepper 收口面零承載＝designated 真翻）',
            jP.userKey === 'acct-ghost-29' && callsP.create === newA29, 'userKey=' + jP.userKey + ' create=' + String(callsP.create).slice(0, 12));
        } catch (e) {
          await A('[29] 毒化重演（行為面真翻）', false, 'crash: ' + String((e as Error).message).slice(0, 160));
        }
        fs29.writeFileSync!(path29.join(tree29, 'src/server/auth.ts'), srcAuth29, 'utf8');
        const restored29 = fs29.readFileSync!(path29.join(tree29, 'src/server/auth.ts'), 'utf8') === srcAuth29;
        fs29.rmSync!(tree29, { recursive: true, force: true });
        await A('[29] 毒化還原 byte-exact＋樹出生即棄（本 repo 樹零接觸——零殘毒面）', restored29);
      }
    }
  }
}
}

secOpen(30, '[30] 限流粗桶第二層＋全站登入計數＋fail-open 記憶體退避（J7：coarse 純函式／ladder 雙窗／in-memory 退避／global 計數／index 匯出／拷貝樹毒化）'); if (secEnter(30)) {
{
  const getBuiltin30 = (id: string): unknown =>
    (globalThis as unknown as { process?: { getBuiltinModule?: (i: string) => unknown } }).process?.getBuiltinModule?.(id);
  const { AUTH_RATE_COARSE } = await import('../src/server/auth.ts');
  const { loginRouteCore: loginRouteCore30 } = await import('../src/server/auth.ts');
  const sha256Sync30 = (s: string): string => {
    const nc30 = (getBuiltin30('node:crypto') as { createHash?: (a: string) => { update: (s: string) => { digest: (e: string) => string } } } | undefined) ?? { createHash: () => { throw new Error('ERR_CRYPTO_UNAVAILABLE'); } };
    return nc30.createHash!('sha256').update(s).digest('hex');
  };
  // normalizeRateIpCoarse 純函式面（零 I/O；真模組直載）
  await A('[30] coarse 純函式：IPv6 →/48 前綴（RFC5952 小寫＋前導零摘＋零串壓縮；前 3 組 hextet）',
    normalizeRateIpCoarse('2001:db8:1234:5678::1') === '2001:db8:1234::/48'
    && normalizeRateIpCoarse('2001:0DB8:0001:0000:0000:0000:0000:0001') === '2001:db8:1::/48'
    && normalizeRateIpCoarse('::1') === '::/48' && normalizeRateIpCoarse('::') === '::/48');
  await A('[30] coarse 純函式：IPv4 →/24 前三組 octet（第 4 組歸零）',
    normalizeRateIpCoarse('192.0.2.33') === '192.0.2.0/24' && normalizeRateIpCoarse('10.0.0.1') === '10.0.0.0/24'
    && normalizeRateIpCoarse('255.255.255.255') === '255.255.255.0/24');
  await A('[30] coarse 純函式：無法解析／nonstring 原樣且零 throw（IPv4 五段／octet 越界／雙 ::／非 hex／IPv6 單段；nonstring 四型 Object.is）',
    ['1.2.3.4.5', '192.0.256.1', '1::2::3', '2001:db8::g', '2001'].every((ip) => normalizeRateIpCoarse(ip) === ip)
    && [undefined, null, NaN, { ip: 1 }].every((v) => Object.is(normalizeRateIpCoarse(v as unknown as string), v)));
  await A('[30] coarse 純函式：zone id 剝除＋IPv4-mapped 回 IPv4 /24（禁併 ::/48 全域桶——/64 層 §2.5.5.2 裁定同律）',
    normalizeRateIpCoarse('2001:db8:1234:5678::1%eth0') === '2001:db8:1234::/48'
    && normalizeRateIpCoarse('::ffff:192.0.2.1') === '192.0.2.0/24' && normalizeRateIpCoarse('::ffff:10.1.2.3') === '10.1.2.0/24');
  // 真模組直驅（D1-shim 包 node:sqlite；[12] 母型）
  const FINE30: RateWindow = { table: 't30_fine', windowMs: 60_000, max: 10 };
  const COARSE30: RateWindow = { table: 't30_coarse', windowMs: 60_000, max: 60 };
  let ladderDb30: { prepare: (s: string) => { all: (...p: unknown[]) => unknown[] } } | null = null;
  const dbAll30 = (sql: string, p: unknown[]): unknown[] =>
    ladderDb30 ? ladderDb30.prepare(sql).all(...p) : [];
  const mkLadder30 = (): { fineRow: (k: string) => number | undefined; coarseRows: () => Array<{ ip: string; count: number }>; env: Parameters<typeof checkRateLadder>[0] } => {
    const { DatabaseSync } = (getBuiltin30('node:sqlite') as { DatabaseSync?: unknown } | undefined) ?? {};
    if (!DatabaseSync) throw new Error('ERR_SQLITE_UNAVAILABLE');
    const db = new (DatabaseSync as new (p: string) => { exec: (s: string) => void; prepare: (s: string) => { all: (...p: unknown[]) => Array<Record<string, unknown>> } })(':memory:');
    db.exec('CREATE TABLE t30_fine (ip TEXT PRIMARY KEY, window_start INTEGER, count INTEGER)');
    db.exec('CREATE TABLE t30_coarse (ip TEXT PRIMARY KEY, window_start INTEGER, count INTEGER)');
    ladderDb30 = db;
    return {
      fineRow: (k) => (db.prepare('SELECT count AS c FROM t30_fine WHERE ip = ?').all(k) as Array<Record<string, unknown>>)[0]?.c as number | undefined,
      coarseRows: () => db.prepare('SELECT ip, count FROM t30_coarse ORDER BY ip').all() as unknown as Array<{ ip: string; count: number }>,
      env: {
        DB: {
          prepare: (sql: string) => ({
            bind: (...params: unknown[]) => ({ run: async () => ({ results: db.prepare(sql).all(...params), meta: {} }) }),
          }),
        },
      } as unknown as Parameters<typeof checkRateLadder>[0],
    };
  };
  await A('[30] ladder 雙窗：同 IP 兩窗各計（細窗 /64 鍵、粗窗 /48 鍵各入各表——第二層非取代；同鍵不同層）', await (async () => {
    const l = mkLadder30();
    const ip = '2001:db8:1234:5678::9';
    // 0.11.1：兩層各自雜湊（tr1: 形）——粗表列鍵恆異於細表列鍵（雙層各一雜湊面）。
    const fineK = await rateKeyV1('2001:db8:1234:5678::/64');
    const coarseK = await rateKeyV1('2001:db8:1234::/48');
    return (await checkRateLadder(l.env, FINE30, COARSE30, ip)) === true
      && l.fineRow(fineK) === 1 && l.coarseRows().length === 1
      && l.coarseRows()[0].ip === coarseK && l.coarseRows()[0].ip !== fineK && l.coarseRows()[0].count === 1;
  })());
  // loginRouteCore 接線面（[29] store 母型；真 node:sqlite＋D1-shim）
  const mkDb30 = (): { db: { exec: (s: string) => void; prepare: (s: string) => { run: (...p: unknown[]) => { changes: number }; get: (...p: unknown[]) => unknown; all: (...p: unknown[]) => unknown[] } }; env30: unknown } => {
    const { DatabaseSync } = (getBuiltin30('node:sqlite') as { DatabaseSync?: unknown } | undefined) ?? {};
    if (!DatabaseSync) throw new Error('ERR_SQLITE_UNAVAILABLE');
    const db = new (DatabaseSync as new (p: string) => { exec: (s: string) => void; prepare: (s: string) => { run: (...p: unknown[]) => { changes: number }; get: (...p: unknown[]) => unknown; all: (...p: unknown[]) => unknown[] } })(':memory:');
    db.exec('CREATE TABLE login_rate (ip TEXT PRIMARY KEY, window_start INTEGER, count INTEGER)');
    db.exec('CREATE TABLE coarse_login_rate (ip TEXT PRIMARY KEY, window_start INTEGER, count INTEGER)');
    return {
      db,
      env30: {
        DB: {
          prepare: (sql: string) => ({
            bind: (...params: unknown[]) => ({
              run: async () => {
                let results: unknown[] = [];
                try { results = db.prepare(sql).all(...params) as unknown[]; }
                catch { try { db.prepare(sql).run(...params); } catch {} }
                return { results, meta: {} };
              },
            }),
          }),
        },
      } as unknown as never,
    };
  };
  const mkStore30 = () => ({
    findByIdentityQuery: async () => null,
    createUser: async () => 'acct-ghost-30',
    getByUserKey: async () => null,
    getByRecHash: async () => null,
    setWrapped: async () => {},
    revokeAllSessions: async () => {},
    insertSession: async () => {},
  });
  await A('[30] loginRouteCore 未接粗窗＝單窗零行為變（additive 參數——未傳＝0.3.x 動線；身份面照走 createUser；粗窗表零觸）', await (async () => {
    const t = mkDb30();
    const res = await loginRouteCore30(t.env30 as never, mkStore30() as never, 'ip-30-1', sha256Sync30('ph1-30'));
    const j = JSON.parse(await res.text()) as { userKey: string; status: string };
    const coarseRows = t.db.prepare('SELECT count(*) AS c FROM coarse_login_rate').all() as Array<Record<string, unknown>>;
    return res.status === 200 && j.userKey === 'acct-ghost-30' && (coarseRows[0]?.c ?? 0) === 0;
  })());
  await A('[30] ladder 細窗帽：同 /64 第 11 發＝429（/64 帽 10/min 照舊——PoC F 單 IP 面；createUser 零動斷言：429 於身份面之前早退）', await (async () => {
    const t = mkDb30();
    let last = 0;
    for (let i = 0; i < 11; i++) last = (await loginRouteCore30(t.env30 as never, mkStore30() as never, '198.51.100.7', sha256Sync30('ph1-30'))).status;
    return last === 429 && (await (await loginRouteCore30(t.env30 as never, mkStore30() as never, '198.51.100.7', sha256Sync30('ph1-30'))).text()) === 'ERR_RATE_LIMITED';
  })());
  await A('[30] ladder 粗窗帽：同 /48 輪換 60 個不同 /64 → 第 61 發 429（PoC F 分散攻擊收斂面——細窗各 /64 各 1 發不觸細帽、粗鍵合一 60/min 先咬；500/500 放行翻 60 放行/拒）', await (async () => {
    const t = mkDb30();
    const coarseW = { table: 'coarse_login_rate', windowMs: 60_000, max: 60 };
    let last = 0;
    for (let i = 0; i < 61; i++) last = (await loginRouteCore30(t.env30 as never, mkStore30() as never, '2001:db8:aa:' + i + '::1', sha256Sync30('ph1-30'), coarseW)).status;
    const coarse = t.db.prepare('SELECT * FROM coarse_login_rate').all() as Array<Record<string, unknown>>;
    const fineRows = t.db.prepare('SELECT count(*) AS c, count(DISTINCT count) AS d FROM login_rate').all() as Array<Record<string, unknown>>;
    return last === 429 && coarse.length === 1 && coarse[0].ip === await rateKeyV1('2001:db8:aa::/48') && coarse[0].count === 61
      && fineRows[0].c === 61 && fineRows[0].d === 1;
  })());
  await A('[30] 兩窗互不干擾（同 IP 兩窗各自獨立累計——細窗計數不借粗窗帽、粗窗計數不借細窗帽；同 /48 雙 IP 粗鍵合一、細鍵分離）', await (async () => {
    const l = mkLadder30();
    const a = '192.0.2.10', b = '192.0.2.11';
    for (let i = 0; i < 15; i++) await checkRateLadder(l.env, FINE30, COARSE30, a);
    for (let i = 0; i < 15; i++) await checkRateLadder(l.env, FINE30, COARSE30, b);
    const coarse = l.coarseRows();
    return l.fineRow(await rateKeyV1('192.0.2.10')) === 15 && l.fineRow(await rateKeyV1('192.0.2.11')) === 15
      && coarse.length === 1 && coarse[0].ip === await rateKeyV1('192.0.2.0/24') && coarse[0].count === 30;
  })());
  await A('[30] AUTH_RATE_COARSE 契約（60s 窗 max 60——報告建議值、卡面裁定）',
    AUTH_RATE_COARSE.table === 'coarse_login_rate' && AUTH_RATE_COARSE.windowMs === 60_000 && AUTH_RATE_COARSE.max === 60);
  await A('[30] index barrel 匯出 J7 面（coarse/ladder/fallback/global＋AUTH_RATE_COARSE＝ratelimit 子路徑同一函式——單一真相）',
    (async () => {
      const idx = await import('../src/index.ts');
      const sub = await import('../src/server/ratelimit.ts');
      const { AUTH_RATE_COARSE: arcIdx } = await import('../src/server/auth.ts');
      return idx.normalizeRateIpCoarse === sub.normalizeRateIpCoarse && idx.checkRateLadder === sub.checkRateLadder
        && idx.globalLoginBump === sub.globalLoginBump && idx.bumpRate === sub.bumpRate && idx.AUTH_RATE_COARSE === arcIdx
        && idx.checkRate === sub.checkRate;
    })());
  await A('[30] wiring 靜態錨：checkRateLadder 粗窗 bump 收 normalizeRateIpCoarse 產物（恰 1——摘 coarse 正規化直通形翻紅面）',
    (async () => ((await srcOf('../src/server/ratelimit.ts')).split('await bumpRate(env, w2, normalizeRateIpCoarse(ip), opts)').length - 1) === 1)());
  await A('[30] wiring 靜態錨：loginRouteCore coarseRate 分流接線在場（ladder 分支恰 1＋fallbackInMemory auth 面 opt-in 雙窗在場）',
    (async () => {
      const s = await srcOf('../src/server/auth.ts');
      return s.split('await checkRateLadder(env, AUTH_RATE, coarseRate, ip, { fallbackInMemory: true })').length - 1 === 1
        && s.split('await checkRate(env, AUTH_RATE, ip, { fallbackInMemory: true })').length - 1 === 1;
    })());
  // fail-open → in-memory 退避面（D1 mock 故障→計數仍有效；isolate 邊界＝module-scope Map，跨 isolate 失效＝攻擊者換 isolate 也重置的誠實面）
  const memWin: RateWindow = { table: 't30_mem', windowMs: 60_000, max: 5 };
  const downEnv30 = {
    DB: { prepare: () => ({ bind: () => ({ run: async () => { throw new Error('ERR_D1_DOWN_30'); } }) }) },
  } as unknown as Parameters<typeof checkRate>[0];
  await A('[30] 無 opts＝原 fail-open 完全放行（其他端點零行為變鐵律——D1 故障照放行；fallbackInMemory 缺席面）',
    (async () => (await checkRate(downEnv30, memWin, '99.1.1.1')) === true)());
  await A('[30] fallbackInMemory：D1 故障退 per-isolate 記憶體計數（非全站 429 亦非全放行——6 發起擋、計數跨故障發真累計）',
    (async () => {
      const seq: boolean[] = [];
      for (let i = 0; i < 7; i++) seq.push(await checkRate(downEnv30, memWin, '99.1.1.1', { fallbackInMemory: true }));
      return seq[0] === true && seq[4] === true && seq[5] === false && seq[6] === false;
    })());
  await A('[30] fallbackInMemory：RETURNING 異形回應同退記憶體計數（異形＝本窗判準不可信——同故障向；非異形不反向 deny）',
    (async () => {
      const weird: Parameters<typeof checkRate>[0] = {
        DB: { prepare: () => ({ bind: () => ({ run: async () => ({ results: [{ m: 1 }] }) }) }) },
      } as never;
      const seq: boolean[] = [];
      for (let i = 0; i < 6; i++) seq.push(await checkRate(weird, { table: 't30_mem2', windowMs: 60_000, max: 5 }, '99.1.1.2', { fallbackInMemory: true }));
      return seq[0] === true && seq[5] === false;
    })());
  await A('[30] ladder 單窗故障：故障窗退記憶體、健康窗真 DB 照計（D1 故障僅打細窗——總判準 false 僅因細窗 mem 超額；粗窗真值照累計＝非整 ladder 429 亦非整 ladder 放行）', await (async () => {
    const l = mkLadder30();
    const ip = '77.7.7.7';
    // 健康面先跑 5 發（兩窗真 DB 照計）
    for (let i = 0; i < 5; i++) await checkRateLadder(l.env, FINE30, COARSE30, ip);
    const fineDown: Parameters<typeof checkRateLadder>[0] = {
      DB: { prepare: (sql: string) => ({
        bind: (...p: unknown[]) => ({ run: async () => {
          if (sql.includes('t30_coarse')) return { results: dbAll30(sql, p) };
          throw new Error('ERR_D1_DOWN_FINE');
        } }),
      }) },
    } as never;
    // 細窗 D1 故障 → 細窗退記憶體（max 10，已有 5 發在 DB 但 mem 從 0 起算）：mem 1..10 pass、11 fail
    //（fallbackInMemory 必傳——無 opts＝fail-open 全放行，細窗永不擋＝毒化盲區母型）
    const seq2: boolean[] = [];
    for (let i = 0; i < 11; i++) seq2.push(await checkRateLadder(fineDown, FINE30, COARSE30, ip, { fallbackInMemory: true }));
    // 粗窗（健康真 DB）已累計 5+11＝16
    const coarseRow = (l.coarseRows()[0]);
    return seq2[9] === true && seq2[10] === false && l.fineRow(await rateKeyV1('77.7.7.7')) === 5 && coarseRow?.count === 16;
  })());
  // 全站登入計數（觀測面）
  const gWin: RateWindow = { table: 't30_global', windowMs: 300_000, max: 1_000 };
  await A('[30] globalLoginBump：固定鍵 global 單列＋每呼叫 +1 回窗內真值（計數不封頂——超 max 照實累計＝審計面；呼叫端 IP 不進計數鍵）', await (async () => {
    const { DatabaseSync } = (getBuiltin30('node:sqlite') as { DatabaseSync?: unknown } | undefined) ?? {};
    const db = new (DatabaseSync as new (p: string) => { exec: (s: string) => void; prepare: (s: string) => { all: (...p: unknown[]) => Array<Record<string, unknown>> } })(':memory:');
    db.exec('CREATE TABLE t30_global (ip TEXT PRIMARY KEY, window_start INTEGER, count INTEGER)');
    const envG = {
      DB: { prepare: (sql: string) => ({ bind: (...p: unknown[]) => ({ run: async () => ({ results: db.prepare(sql).all(...p), meta: {} }) }) }) },
    } as unknown as Parameters<typeof globalLoginBump>[0];
    const r1 = await globalLoginBump(envG, gWin);
    const r2 = await globalLoginBump(envG, gWin);
    const rows = db.prepare('SELECT * FROM t30_global').all() as Array<Record<string, unknown>>;
    return r1 === 1 && r2 === 2 && rows.length === 1 && rows[0].ip === 'global' && rows[0].count === 2;
  })());
  await A('[30] globalLoginBump 故障 fail-open 回 null（計數面故障不反噬登入主功能——呼叫端跳過告警判斷；表名注入同 throw 不觸 DB）',
    (async () => {
      const n = await globalLoginBump(downEnv30, gWin);
      let threw = false;
      try { await globalLoginBump(downEnv30, { table: 'x; DROP TABLE users--', windowMs: 1000, max: 5 }); } catch { threw = true; }
      return n === null && threw;
    })());
  // 毒化（拷貝樹 in-gate，[23]/[29] 母型）：粗窗正規化摘除 → /48 分散攻擊翻 500 放行（PoC F 缺陷形復現）
  {
    const inner30 = (getBuiltin30('node:process') as { env?: Record<string, string | undefined> } | undefined)?.env?.POISON_GATE_INNER === '1';
    if (inner30) {
      await A('[30] 毒化證據：內層跑份自我跳過（POISON_GATE_INNER sentinel——遞迴防線母型）', true, 'POISON_GATE_INNER=1');
    } else {
      const fs30 = (getBuiltin30('node:fs') as {
        mkdtempSync?: (p: string) => string;
        mkdirSync?: (p: string, o?: unknown) => void;
        copyFileSync?: (a: string | URL, b: string) => void;
        readdirSync?: (p: string | URL) => string[];
        readFileSync?: (p: string | URL, e: string) => string;
        writeFileSync?: (p: string, s: string, e: string) => void;
        rmSync?: (p: string, o?: unknown) => void;
      } | undefined) ?? undefined;
      const path30 = (getBuiltin30('node:path') as { join?: (...p: string[]) => string } | undefined) ?? undefined;
      const os30 = (getBuiltin30('node:os') as { tmpdir?: () => string } | undefined) ?? undefined;
      const url30 = (getBuiltin30('node:url') as { pathToFileURL?: (p: string) => { href: string } } | undefined) ?? undefined;
      if (!fs30?.mkdtempSync || !path30?.join || !os30?.tmpdir || !url30?.pathToFileURL) {
        await A('[30] 毒化面（原語缺席環境）＝顯性 SKIP 行，毒化證據缺席顯形非 silent true', false, 'node fs/path/os/url 原語缺席——毒化面 skip');
      } else {
        const pkgRoot30 = new URL('../', import.meta.url);
        const srcDir30 = new URL('src/server/', pkgRoot30);
        const tree30 = fs30.mkdtempSync!(path30.join(os30.tmpdir(), 't30-coarse-'));
        fs30.mkdirSync!(path30.join(tree30, 'src/server'), { recursive: true });
        for (const f of fs30.readdirSync!(srcDir30).filter((f) => f.endsWith('.ts'))) fs30.copyFileSync!(new URL('src/server/' + f, pkgRoot30), path30.join(tree30, 'src/server', f));
        // 毒化錨（唯一）：checkRateLadder 粗窗正規化摘除 → 完整地址成粗鍵
        //（removal-form：同 /48 輪換 50 個 /64 各成獨立粗鍵 → 粗窗 60/min 帽失效＝PoC F 缺陷形復現；
        //  單 IP 細窗帽案照綠＝行為面恰粗層面翻）。
        const needle30 = 'await bumpRate(env, w2, normalizeRateIpCoarse(ip), opts)';
        const srcRl30 = fs30.readFileSync!(new URL('src/server/ratelimit.ts', pkgRoot30), 'utf8');
        const cnt30 = srcRl30.split(needle30).length - 1;
        if (cnt30 !== 1) throw new Error('ERR_POISON_ANCHOR_DRIFT_30: ' + cnt30);
        fs30.writeFileSync!(path30.join(tree30, 'src/server/ratelimit.ts'), srcRl30.split(needle30).join('await bumpRate(env, w2, ip, opts)'), 'utf8');
        try {
          const modP = (await import(url30.pathToFileURL(path30.join(tree30, 'src/server/ratelimit.ts')).href + '?poison30=1')) as unknown as { checkRateLadder: typeof checkRateLadder };
          const envP: Parameters<typeof checkRateLadder>[0] = {
            DB: { prepare: () => ({ bind: () => ({ run: async () => { throw new Error('ERR_D1_DOWN_POISON_30'); } }) }) },
          } as never;
          // 全 D1-down＝兩窗皆走記憶體面（key 各異）——毒化後粗鍵＝完整地址（50 個 /64 各獨立 mem 鍵）
          // ＝500 發放行（PoC F 缺陷形）；正碼粗鍵＝同 /48 合一 → 第 61 發擋。
          let passP = 0;
          for (let i = 0; i < 50; i++) for (let j = 0; j < 10; j++) {
            if (await modP.checkRateLadder(envP, FINE30, COARSE30, '2001:db8:aa:' + i + '::' + (j + 1), { fallbackInMemory: true })) passP++;
          }
          await A('[30] 毒化（粗窗正規化摘除）→ /48 分散 50×10 發全放行（PoC F 缺陷形復現＝designated 真翻；正碼此面 60 放行/440 拒）',
            passP === 500, 'pass=' + passP);
        } catch (e) {
          await A('[30] 毒化重演（行為面真翻）', false, 'crash: ' + String((e as Error).message).slice(0, 160));
        }
        fs30.writeFileSync!(path30.join(tree30, 'src/server/ratelimit.ts'), srcRl30, 'utf8');
        const restored30 = fs30.readFileSync!(path30.join(tree30, 'src/server/ratelimit.ts'), 'utf8') === srcRl30;
        fs30.rmSync!(tree30, { recursive: true, force: true });
        await A('[30] 毒化還原 byte-exact＋樹出生即棄（本 repo 樹零接觸——零殘毒面）', restored30);
      }
    }
  }
}
}

// ── 31. buildBindPayload4（jr4w. Argon 世代綁定四件套：J8 外審收口） ─────────
//
// 動機（J8）：舊形 buildBindPayload 的 wrapped 走 jr1w.（PBKDF2-SHA256 600k——
// 對 GPU 離線 oracle 友善）；綁定/匯出建檔面升 Argon2id＝每猜成本升一至兩個
// 數量級。rec 腿契約零動（recToken 256-bit 實體因子——套件強度本無意義）。
// 雙配置面：pass 段吃 Argon3Config（wrap4 守衛）、rec 段吃 NoteCryptoConfig。

secOpen(31, '[31] buildBindPayload4（jr4w. Argon 世代綁定四件套：J8——前綴/roundtrip/毒化/家族面）'); if (secEnter(31)) {
const TACET4_31: Argon3Config = { wrap4: 'jr4w.' };
const bind4 = await buildBindPayload4(TACET, TACET4_31, noteKey, pass, recToken, identityA);
// ① 四件套形面＋pass 段 Argon 前綴（jr4w. 只 carrying Argon 派生——PBKDF2 面零接觸）
await A('[31] bind4 四件套形面：wrapped 前綴 jr4w.＋salt hex32（pass 段隨機鹽）＋recTokenHash=sha256(recToken) 恆等',
  bind4.wrapped.startsWith('jr4w.')
  && /^[0-9a-f]{32}$/.test(bind4.salt)
  && bind4.wrappedRec.length > 0
  && bind4.recTokenHash === (await recTokenHash(recToken)));
// ② pass 段 roundtrip：unwrapNoteKey4 救回 origRaw（Argon KDF 行為面——PBKDF2 解同 blob 恆 null）
await A('[31] bind4 pass 段 roundtrip：unwrapNoteKey4(jr4w. blob, pass, salt) = 原始 noteKey',
  (async () => {
    const k = await unwrapNoteKey4(TACET4_31, bind4.wrapped, pass, bind4.salt);
    if (k === null) return false;
    return hex(new Uint8Array(await crypto.subtle.exportKey('raw', k))) === origRaw;
  })());
// ③ rec 段 roundtrip：rec 腿契約零動——unwrapNoteKeyWithRecToken 救回 origRaw
await A('[31] bind4 rec 段 roundtrip：unwrapNoteKeyWithRecToken(wrappedRec, recToken, identity) = 原始 noteKey（rec 腿零動承載）',
  (async () => {
    const k = await unwrapNoteKeyWithRecToken(TACET, bind4.wrappedRec, recToken, identityA);
    if (k === null) return false;
    return hex(new Uint8Array(await crypto.subtle.exportKey('raw', k))) === origRaw;
  })());
// ④ 兩段 salt 同源帳：回傳 salt＝pass 段（wrapNoteKey4）隨機鹽 hex 形（rec 腿 salt 定值不回傳）
await A('[31] bind4 salt 面＝pass 段隨機鹽（hex32；rec 腿定值鹽不回傳）',
  /^[0-9a-f]{32}$/.test(bind4.salt) && bind4.salt.length === 32);
// ⑤ 拷貝樹毒化：pass 段 KDF 對調 swap（wrapNoteKey4→wrapNoteKey 直呼＝PBKDF2 回歸）
// ——designated 真翻＝roundtrip（jr1w. blob 經 unwrapNoteKey4 前綴守衛 null）＋前綴形面；
// 還原回綠＝出生即棄樹上 byte-exact 還原（零殘毒）。
{
  const getBuiltin31 = (id: string): unknown =>
    (globalThis as unknown as { process?: { getBuiltinModule?: (i: string) => unknown } }).process?.getBuiltinModule?.(id);
  const cp31 = getBuiltin31('node:child_process') as { execFileSync?: (cmd: string, args: string[], opts: { cwd: string; encoding: string; stdio: unknown[]; env?: Record<string, string>; timeout?: number }) => string } | undefined;
  const os31 = getBuiltin31('node:os') as { tmpdir?: () => string } | undefined;
  const fs31 = getBuiltin31('node:fs') as {
    rmSync?: (p: string, o?: { recursive: boolean; force: boolean }) => void;
    cpSync?: (a: string, b: string, o?: { recursive: boolean; filter?: (src: string) => boolean }) => void;
    readFileSync?: (p: string, e?: string) => string; writeFileSync?: (p: string, c: string, e?: string) => void;
    mkdtempSync?: (p: string) => string;
  } | undefined;
  const inner31 = (globalThis as unknown as { process?: { env?: Record<string, string | undefined> } }).process?.env?.POISON_GATE_INNER === '1';
  if (!cp31?.execFileSync || !fs31?.mkdtempSync || !fs31.cpSync || !os31?.tmpdir || inner31) {
    await A('[31] 毒化矩陣載體就緒（node 內建模組在場；內層遞迴由 sentinel 跳過＝正常；缺席＝顯性 FAIL）', inner31, 'env unavailable AND not inner');
  } else {
    // 路徑 helper 與 [16] 同形（resolve＝literal 正規化：'scripts/..' 由 OS 解析——
    // cpSync 對目錄源＋新目錄 dest 合併內容入 dest 根；禁自造 resolve 語意）。
    const path31 = {
      join: (...parts: string[]): string => parts.join('/').replace(/\/{2,}/g, '/'),
      resolve: (...parts: string[]): string => parts.join('/').replace(/\/\.(?=\/|$)/g, '').replace(/\/{2,}/g, '/'),
    };
    const repoRoot31 = path31.resolve(new URL('.', import.meta.url).pathname, '..'); // repo root 錨定（禁 cwd 依賴）
    const coreNM31 = path31.resolve(new URL('.', import.meta.url).pathname, '../node_modules');
    const gitNMSkip31 = (src: string): boolean => src === '.git' || src.endsWith('/.git') || src.includes('/.git/') || src === 'node_modules' || src.endsWith('/node_modules') || src.includes('/node_modules/');
    const tree31 = fs31.mkdtempSync!(path31.join(os31.tmpdir!(), 'core-poison31-'));
    fs31.cpSync!(repoRoot31, tree31, { recursive: true, filter: (src: string) => !gitNMSkip31(src) });
    fs31.rmSync!(path31.join(tree31, 'node_modules'), { recursive: true, force: true });
    cp31.execFileSync('ln', ['-s', coreNM31, path31.join(tree31, 'node_modules')], { cwd: tree31, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
    const runGate31 = (only = '31'): { rc: number; out: string } => {
      // 內層 --only 31＝本段快跑（P1-P3 毒化案傳 '31,32'＝連 [32] J1/J2 閘案）；POISON_GATE_INNER sentinel＝[16]/[18]/[31] 遞迴防線
      try { return { rc: 0, out: cp31.execFileSync!('node', ['--experimental-strip-types', 'scripts/verify-core-crypto.ts', '--only', only], { cwd: tree31, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], env: { ...(process as unknown as { env: Record<string, string> }).env, POISON_GATE_INNER: '1' }, timeout: 600000 }) }; }
      catch (e: unknown) { const err = e as { stdout?: string; stderr?: string; status?: number }; return { rc: err.status ?? 1, out: (err.stdout ?? '') + (err.stderr ?? '') }; }
    };
    const p31 = path31.join(tree31, 'src/client/note-crypto.ts');
    const src31 = fs31.readFileSync!(p31, 'utf8');
    const needle31 = "  const [w4, wrappedRec] = await Promise.all([\n    wrapNoteKey4(cfg4, noteKey, passphrase),\n    wrapNoteKeyWithRecToken(cfg, noteKey, recToken, identity),\n  ]);";
    const mut31 = src31.split(needle31).length - 1;
    fs31.writeFileSync!(p31, src31.split(needle31).join("  const [w4, wrappedRec] = await Promise.all([\n    wrapNoteKey(cfg, noteKey, passphrase),\n    wrapNoteKeyWithRecToken(cfg, noteKey, recToken, identity),\n  ]);"), 'utf8');
    const g31 = runGate31();
    const red31 = mut31 === 1 && g31.rc === 1
      && g31.out.split('\n').some((l: string) => l.includes('[31] bind4 pass 段 roundtrip') && l.trimStart().startsWith('✗'))
      && g31.out.split('\n').some((l: string) => l.includes('[31] bind4 四件套形面') && l.trimStart().startsWith('✗'));
    await A('[31] 毒化（pass 段 KDF swap→PBKDF2）→ 前綴形面＋roundtrip 真翻（designated；正碼此面全綠）', red31, 'mut=' + mut31 + ' rc=' + g31.rc);
    fs31.writeFileSync!(p31, src31, 'utf8');
    // ⑤b J1/J2 毒化三案（外審 #1/#2 閘案之齒）：摘對應碼面 → 內層 --only 31,32 翻紅 →
    //   byte-exact 還原。錨行缺席/多重＝ERR_POISON_ANCHOR_DRIFT_31_P* fail-closed throw（照 [30] 慣例）。
    const redLine31 = (out: string, tag: string): boolean => out.split('\n').some((l: string) => l.includes(tag) && l.trimStart().startsWith('✗'));
    const greenLine31 = (out: string, tag: string): boolean => out.split('\n').some((l: string) => l.includes(tag) && l.trimStart().startsWith('✓'));
    // P1：摘 decryptNote 三族判定（note-crypto.ts）→ jr2b. 字串落相容層原樣回傳＝[32] J1-a 翻紅
    //   針源同步：N3 安全網（CORE_NS_RE 相容層臂行）在場時三族判定摘除被安全網接住＝舊針單摘不翻面；
    //   本毒化同樹連摘安全網整行為第二針（原兩行針字面零動；needleP1b 與 P6 client 針同字面）。
    const needleP1 = "    const bound2s = [cfg.cipherBound2, cfg.cipherAttach2, cfg.cipherLocal2];\n    if (bound2s.some(b => !!b && cipher.startsWith(b))) return null;\n";
    const mutP1 = src31.split(needleP1).length - 1;
    if (mutP1 !== 1) throw new Error('ERR_POISON_ANCHOR_DRIFT_31_P1: ' + mutP1);
    const needleP1b = "      if (CORE_NS_RE.test(cipher)) return null;\n";
    const mutP1b = src31.split(needleP1b).length - 1;
    if (mutP1b !== 1) throw new Error('ERR_POISON_ANCHOR_DRIFT_31_P1b: ' + mutP1b);
    fs31.writeFileSync!(p31, src31.split(needleP1).join('').split(needleP1b).join(''), 'utf8');
    const gP1 = runGate31('31,32');
    fs31.writeFileSync!(p31, src31, 'utf8');
    await A('[31] P1 毒化（decryptNote 三族判定＋N3 安全網摘除）→ [32] J1-a 翻紅（jr2b. 落相容層原樣回傳＝外審 #1 缺陷形復現；正碼此面全綠）',
      mutP1 === 1 && mutP1b === 1 && gP1.rc === 1 && redLine31(gP1.out, '[32] J1-a'), 'mut=' + mutP1 + '/' + mutP1b + ' rc=' + gP1.rc);
    // P2：摘帽內 kidFamilyHit 分派行（auth.ts）→ 帽內完整形落尾段防禦行 null＝[32] J2-a 翻紅；
    //   junk/kid 欄形廢由尾段 `if (kidFamilyHit(text)) return null;` 承載＝J2-b 照綠（尾段承載案例之齒面證）。
    const pAuth31 = path31.join(tree31, 'src/server/auth.ts');
    const srcAuth31 = fs31.readFileSync!(pAuth31, 'utf8');
    const needleP2 = "    if (kidFamilyHit(text)) { if (!RE2?.test(text)) return null; return text; }";
    const mutP2 = srcAuth31.split(needleP2).length - 1;
    if (mutP2 !== 1) throw new Error('ERR_POISON_ANCHOR_DRIFT_31_P2: ' + mutP2);
    fs31.writeFileSync!(pAuth31, srcAuth31.split(needleP2).join(''), 'utf8');
    const gP2 = runGate31('31,32');
    fs31.writeFileSync!(pAuth31, srcAuth31, 'utf8');
    await A('[31] P2 毒化（帽內 kidFamilyHit 分派摘除）→ [32] J2-a 翻紅（完整形落尾段防禦 null＝原樣入庫面失）＋J2-b 照綠（junk 由尾段防禦行承載）',
      mutP2 === 1 && gP2.rc === 1 && redLine31(gP2.out, '[32] J2-a') && greenLine31(gP2.out, '[32] J2-b'), 'mut=' + mutP2 + ' rc=' + gP2.rc);
    // P3：摘超帽腿 `|| kidFamilyHit(text)` 子句（auth.ts）→ 超帽 kid 族回截斷＝[32] J2-c 翻紅（外審 #2 截斷面復現）
    //   針源同步：N3 安全網超帽子句（` || CORE_NS_RE.test(text)`，ternary 前一行）在場時 jr2b. 超帽形被
    //   安全網接住＝舊針單摘不翻面；本毒化同樹連摘該子句為第二針（原針字面零動；needleNsOver 與 P6 同源）。
    const needleNsOver = ' || CORE_NS_RE.test(text)';
    const mutNsOver = srcAuth31.split(needleNsOver).length - 1;
    if (mutNsOver !== 1) throw new Error('ERR_POISON_ANCHOR_DRIFT_31_NSOVER: ' + mutNsOver);
    const needleP3 = ' || kidFamilyHit(text)\n        ? null';
    const mutP3 = srcAuth31.split(needleP3).length - 1;
    if (mutP3 !== 1) throw new Error('ERR_POISON_ANCHOR_DRIFT_31_P3: ' + mutP3);
    fs31.writeFileSync!(pAuth31, srcAuth31.split(needleP3).join('\n        ? null').split(needleNsOver).join(''), 'utf8');
    const gP3 = runGate31('31,32');
    fs31.writeFileSync!(pAuth31, srcAuth31, 'utf8');
    await A('[31] P3 毒化（超帽腿 kidFamilyHit 子句＋N3 安全網超帽子句同樹摘除）→ [32] J2-c 翻紅（超帽 kid 族回截斷＝40054→20480 截斷面復現；正碼此面 null）',
      mutP3 === 1 && mutNsOver === 1 && gP3.rc === 1 && redLine31(gP3.out, '[32] J2-c'), 'mut=' + mutP3 + '/' + mutNsOver + ' rc=' + gP3.rc);
    // P4/P5：明文相容層 opt-out 閘齒（外審 #4）。P4＝client 閘行；P5＝server 三面。
    //   錨行缺席/多重＝ERR_POISON_ANCHOR_DRIFT_31_P* fail-closed throw（P1-P3 母型同形）。
    // P4：摘 client 關閉態返回閘（note-crypto.ts decryptNote 相容層）→ 關閉態無前綴字串落相容層
    //   原樣回傳＝[32] PLT-a 翻紅；guest/bound 軌（PLT-b）與未配置態（PLT-c）不受牽連＝照綠。
    const needleP4 = "    if (cfg.allowPlaintext === false) return null; // 關閉態：明文相容層摘除（不拋不降級）\n";
    const mutP4 = src31.split(needleP4).length - 1;
    if (mutP4 !== 1) throw new Error('ERR_POISON_ANCHOR_DRIFT_31_P4: ' + mutP4);
    fs31.writeFileSync!(p31, src31.split(needleP4).join(''), 'utf8');
    const gP4 = runGate31('31,32');
    fs31.writeFileSync!(p31, src31, 'utf8');
    await A('[31] P4 毒化（client 明文相容層閘摘除）→ [32] PLT-a 翻紅（關閉態落相容層原樣回傳＝外審 #4「Forged by the server」缺陷形復現）＋PLT-b/c 照綠（guest/bound 軌與未配置態不受牽連＝毒化面恰斷關閉態）',
      mutP4 === 1 && gP4.rc === 1 && redLine31(gP4.out, '[32] PLT-a') && greenLine31(gP4.out, '[32] PLT-b') && greenLine31(gP4.out, '[32] PLT-c'), 'mut=' + mutP4 + ' rc=' + gP4.rc);
    // P5：摘 server 關閉態閘三件（auth.ts）→ 關閉態明文形照收＝[32] PLT-d/PLT-f 翻紅；家族密文
    //   與禁截各軌（PLT-e）照綠。三面合一跑份：超帽截斷門回舊形／pltOk 常數翻 true（b64 慣例
    //   軌重開＋關閉態 b64 閘行恆假自滅）／尾段真明文行回舊形。
    const needleP5a = "        : c.allowPlaintext === false ? null : text.slice(0, c.cipherMax); // 純明文（舊版客戶端）：截到上限照收／關閉態→null（無截斷面＝不折半收假密文）";
    const mutP5a = srcAuth31.split(needleP5a).length - 1;
    if (mutP5a !== 1) throw new Error('ERR_POISON_ANCHOR_DRIFT_31_P5a: ' + mutP5a);
    const needleP5b = "    const pltOk = c.allowPlaintext !== false;";
    const mutP5b = srcAuth31.split(needleP5b).length - 1;
    if (mutP5b !== 1) throw new Error('ERR_POISON_ANCHOR_DRIFT_31_P5b: ' + mutP5b);
    const needleP5c = "    return c.allowPlaintext === false ? null : text; // 真明文：照收（舊版相容）／關閉態→null（相容層摘除）";
    const mutP5c = srcAuth31.split(needleP5c).length - 1;
    if (mutP5c !== 1) throw new Error('ERR_POISON_ANCHOR_DRIFT_31_P5c: ' + mutP5c);
    const srcP5a = srcAuth31.split(needleP5a).join("        : text.slice(0, c.cipherMax); // 純明文（舊版客戶端）：截到上限照收");
    const srcP5b = srcP5a.split(needleP5b).join("    const pltOk = true;");
    const srcP5c = srcP5b.split(needleP5c).join("    return text; // 真明文：照收（舊版相容）");
    fs31.writeFileSync!(pAuth31, srcP5c, 'utf8');
    const gP5 = runGate31('31,32');
    fs31.writeFileSync!(pAuth31, srcAuth31, 'utf8');
    await A('[31] P5 毒化（server 關閉態閘三面摘除）→ [32] PLT-d 翻紅（關閉態落帽/超帽明文照收＝截斷面復現）＋PLT-f 翻紅（關閉態 b64 軌重開）＋PLT-e 照綠（家族密文/禁截/junk 軌與 isCipherFor 零動＝毒化恰斷明文門）',
      mutP5a === 1 && mutP5b === 1 && mutP5c === 1 && gP5.rc === 1
      && redLine31(gP5.out, '[32] PLT-d') && redLine31(gP5.out, '[32] PLT-f')
      && greenLine31(gP5.out, '[32] PLT-e'), 'mut=' + mutP5a + '/' + mutP5b + '/' + mutP5c + ' rc=' + gP5.rc);
    // P6/P7（外審 2026-11-10 N3 修法 2＋S1）：保留命名空間安全網／S1 v1 族分派毒化兩向——紅綠互斥自證
    //   （P6 摘安全網：S1 腿自接 jr1b.!!!／aa1a. junk＝PLT-k/l 照綠；P7 摘 S1：安全網恆在＝PLT-h/k/m 照綠、唯非 jr 形
    //   PLT-l 翻紅）。錨缺席/多重＝ERR_POISON_ANCHOR_DRIFT_31_P6*/P7* fail-closed throw（P1-P5 母型同形）。
    // P6：摘 CORE_NS_RE 三用點（auth.ts 超帽子句 needleNsOver＋帽內行；note-crypto.ts 相容層臂行 needleP1b）→
    //   [32] PLT-h/i/j/m 翻紅（client 相容層原樣回傳／server 帽內照收／超帽截斷收＝修前缺陷形復現）＋PLT-k/l 照綠。
    //   超帽面只摘 ` || CORE_NS_RE.test(text)` 子句——S1 超帽腿保留（全行摘除會連 S1 腿一起走＝PLT-k/l 非 b64 超帽
    //   junk 翻紅，與「v1FamilyHit 未動」designated 矛盾；子句形與 P7 對稱）。
    const needleP6b = "    if (CORE_NS_RE.test(text)) return null;\n";
    const mutP6b = srcAuth31.split(needleP6b).length - 1;
    if (mutP6b !== 1) throw new Error('ERR_POISON_ANCHOR_DRIFT_31_P6b: ' + mutP6b);
    fs31.writeFileSync!(pAuth31, srcAuth31.split(needleNsOver).join('').split(needleP6b).join(''), 'utf8');
    fs31.writeFileSync!(p31, src31.split(needleP1b).join(''), 'utf8');
    const gP6 = runGate31('31,32');
    fs31.writeFileSync!(pAuth31, srcAuth31, 'utf8');
    fs31.writeFileSync!(p31, src31, 'utf8');
    await A('[31] P6 毒化（N3 安全網三用點摘除——auth.ts 超帽子句＋帽內行／note-crypto.ts 相容層臂）→ [32] PLT-h/i/j/m 翻紅（相容層原樣回傳／帽內照收／超帽截斷收＝修前缺陷形復現）＋PLT-k/l 照綠（S1 腿自接 jr1b.!!!／aa1a. junk＝紅綠互斥自證）',
      mutNsOver === 1 && mutP6b === 1 && mutP1b === 1 && gP6.rc === 1
      && redLine31(gP6.out, '[32] PLT-h') && redLine31(gP6.out, '[32] PLT-i') && redLine31(gP6.out, '[32] PLT-j') && redLine31(gP6.out, '[32] PLT-m')
      && greenLine31(gP6.out, '[32] PLT-k') && greenLine31(gP6.out, '[32] PLT-l'), 'mut=' + mutNsOver + '/' + mutP6b + '/' + mutP1b + ' rc=' + gP6.rc);
    // P7：摘 S1 v1FamilyHit 兩用點（auth.ts 超帽 `v1FamilyHit(text) || ` 子句＋帽內行）→ [32] PLT-l 翻紅（aa1a. 非 jr 形
    //   junk 帽內照收／超帽截斷＝S1 缺陷形復現；安全網不接非 jr 形＝S1 唯一承載）＋PLT-h/k/m 照綠（jr 命名空間形由
    //   安全網承載——S1 摘除不影響）。
    const needleP7a = 'v1FamilyHit(text) || ';
    const mutP7a = srcAuth31.split(needleP7a).length - 1;
    if (mutP7a !== 1) throw new Error('ERR_POISON_ANCHOR_DRIFT_31_P7a: ' + mutP7a);
    const needleP7b = "    if (v1FamilyHit(text)) return null;\n";
    const mutP7b = srcAuth31.split(needleP7b).length - 1;
    if (mutP7b !== 1) throw new Error('ERR_POISON_ANCHOR_DRIFT_31_P7b: ' + mutP7b);
    fs31.writeFileSync!(pAuth31, srcAuth31.split(needleP7a).join('').split(needleP7b).join(''), 'utf8');
    const gP7 = runGate31('31,32');
    fs31.writeFileSync!(pAuth31, srcAuth31, 'utf8');
    await A('[31] P7 毒化（S1 v1FamilyHit 兩用點摘除——超帽子句＋帽內行）→ [32] PLT-l 翻紅（aa1a. junk 帽內照收／超帽截斷＝S1 缺陷形復現；非 jr 形安全網不接＝S1 唯一承載）＋PLT-h/k/m 照綠（jr 命名空間形由安全網承載——紅綠互斥自證）',
      mutP7a === 1 && mutP7b === 1 && gP7.rc === 1 && redLine31(gP7.out, '[32] PLT-l')
      && greenLine31(gP7.out, '[32] PLT-h') && greenLine31(gP7.out, '[32] PLT-k') && greenLine31(gP7.out, '[32] PLT-m'), 'mut=' + mutP7a + '/' + mutP7b + ' rc=' + gP7.rc);
    const g32 = runGate31('31,32'); // 還原回綠連 [32]（P1-P7 毒化檔 note-crypto.ts/auth.ts 的消費段）
    fs31.rmSync!(tree31, { recursive: true, force: true });
    await A('[31] 毒化還原回綠＋樹出生即棄（byte-exact 還原；本 repo 樹零接觸）', g32.rc === 0, 'rc=' + g32.rc);
  }
}
// ⑥ 家族表／barrel 面：buildBindPayload4 公開匯出（barrel＝子路徑同一函式——單一真相）
await A('[31] index barrel 匯出 buildBindPayload4（＝note-crypto 子路徑同一函式；舊形 buildBindPayload 照留＝舊檔案兼容面）', await (async () => {
  const src = (await import('../src/index.ts')) as unknown as { buildBindPayload4?: unknown; buildBindPayload?: unknown };
  return typeof src.buildBindPayload4 === 'function' && typeof src.buildBindPayload === 'function' && src.buildBindPayload4 === buildBindPayload4;
})());
}

// ── 32. 主鑰輪替原語族（rotation-design §3/§7.1；J3 併案 jr2p.） ──────────────
//
// 行為面（對真模組）：kid 契約（§3.1）／jr2b.<kid>. 族＋decrypt 路由收口（§3.2：
// jr2b. 直查 held[kid] 缺席＝null 不降級不盲試；jr1b. 全鑰試解＝GCM oracle；
// 過渡期新寫 jr1b.-newKey 由試解面救回）／KeyRing 資料模型（§3.3：legacy 保留位、
// 兩 entry 上限、冪等 add/retire、serialize/parse fail-closed）／jr2p. pinlock2
//（§7.1：fast 檔 256MiB t=1 p=1、嚴格 108B、前綴分派 unwrap 非 KDF 失敗重試、
// upgraded 回傳面＝rewrap 觸發、參數凍結 KAT）。
secOpen(32, '[32] 主鑰輪替原語族（kid 契約／jr2b. 族＋路由收口／KeyRing／jr2p. pinlock2）'); if (secEnter(32)) {
{
  const CFG32: NoteCryptoConfig = { ...TACET, cipherBound2: 'jr2b.', cipherAttach2: 'jr2c.', cipherLocal2: 'jr2d.', cipherAttach: 'jr1c.', cipherLocal: 'jr1d.' };
  const heldKey = noteKey; // setup 群 noteKey（extractable）＝legacy 鑰
  const rotKid32 = generateKeyId();
  const rotKey32 = await generateNoteKey();
  const raw32 = async (k: CryptoKey | null): Promise<string | null> => (k ? hex(new Uint8Array(await crypto.subtle.exportKey('raw', k))) : null);
  // ① kid 契約（§3.1）
  // 大寫負向面用定值 'ABCDEF01'（rotKid32 全数字形（10/16）^8≈2.3% 時 toUpperCase≡原值＝假負向
  // ——2026-11-12 實炸收口；本段三處同收，帳面案數零變）。
  await A('[32] kid 形契約：generateKeyId＝8 位小寫 hex（4B 熵）＋isValidKid 正/負向（7 位/大寫/非 hex/legacy 皆拒）',
    /^[0-9a-f]{8}$/.test(rotKid32) && isValidKid(rotKid32)
    && !isValidKid(rotKid32.slice(0, 7)) && !isValidKid('ABCDEF01')
    && !isValidKid('zzzzzzzz') && !isValidKid('legacy'));
  await A('[32] 雙輪 kid 獨立（generateKeyId 兩次≠；碰撞概率 2^-32——ring 碰撞面由 generateKeyId 重試承載，不設 collision 欄）',
    generateKeyId() !== rotKid32);
  // ② jr2b. 族寫入面（§3.2 前綴組裝單一真相＝base+kid+'.'；呼叫端不手拼）
  const aad32 = 'jr1:note-rot-32';
  const plain32 = '輪替後密文——帶 kid 標記。🌙';
  const ct2 = await encryptNote2(CFG32, rotKey32, plain32, aad32, rotKid32);
  await A('[32] encryptNote2 前綴形＝jr2b.<kid>.＋kidPrefixOf 抽出同 kid/body（前綴組裝＝base+kid+`.` 單一真相）',
    ct2.startsWith('jr2b.' + rotKid32 + '.')
    && kidPrefixOf(CFG32.cipherBound2, ct2)?.kid === rotKid32
    && kidPrefixOf(CFG32.cipherBound2, ct2)?.body === ct2.slice(('jr2b.' + rotKid32 + '.').length));
  await A('[32] kidPrefixOf fail-closed：kid 欄畸形（7 位/大寫/無點）＝null（不回落盲試＝防 junk 前綴面）',
    kidPrefixOf('jr2b.', 'jr2b.' + rotKid32.slice(0, 7) + '.AAAA') === null
    && kidPrefixOf('jr2b.', 'jr2b.ABCDEF01.AAAA') === null
    && kidPrefixOf('jr2b.', 'jr2b.AAAA') === null
    && kidPrefixOf('jr2b.', 'jr1b.AAAA') === null);
  await A('[32] encryptNote2 未配置 cipherBound2 → ERR_BOUND2_NOT_CONFIGURED（兄弟 fork 選配律；attach/local 同律）',
    await (async () => {
      const bare = { ...TACET };
      let e1 = ''; try { await encryptNote2(bare, rotKey32, plain32, aad32, rotKid32); } catch (e) { e1 = (e as Error).message; }
      let e2 = ''; try { await encryptAttach2(bare, rotKey32, plain32, aad32, rotKid32); } catch (e) { e2 = (e as Error).message; }
      let e3 = ''; try { await encryptLocal2(bare, rotKey32, plain32, aad32, rotKid32); } catch (e) { e3 = (e as Error).message; }
      return e1 === 'ERR_BOUND2_NOT_CONFIGURED' && e2 === 'ERR_ATTACH2_NOT_CONFIGURED' && e3 === 'ERR_LOCAL2_NOT_CONFIGURED';
    })());
  await A('[32] encryptNote2 畸形 kid → ERR_KID_BAD（fail-closed 禁靜默組出畸形前綴——呼叫端恆先過 isValidKid）',
    await (async () => { try { await encryptNote2(CFG32, rotKey32, plain32, aad32, 'XYZ'); return false; } catch (e) { return (e as Error).message === 'ERR_KID_BAD'; } })());
  // ③ decrypt 路由收口（§3.2：jr2b.<kid>. 直查 → jr1b. 全鑰試解 → 他前綴 null）
  const held32: HeldKeyMap = { [KEYRING_LEGACY_KID]: heldKey, [rotKid32]: rotKey32 };
  await A('[32] decryptNote2 jr2b.<kid>. 直查解得（active 鑰）＋wrong AAD → null（AAD 域零動＝跨列搬移守衛）',
    (await decryptNote2(CFG32, held32, ct2, aad32)) === plain32
    && (await decryptNote2(CFG32, held32, ct2, 'jr1:note-other')) === null);
  await A('[32] decryptNote2 jr1b. 全鑰試解（GCM tag＝oracle）：legacy 鑰寫 jr1b. → 命中（≤2 次試解；held 序不敏感）',
    (async () => {
      const legacyHeld = { set(k: CryptoKey) { this._k = k; }, get() { return this._k ?? null; }, _k: heldKey };
      const ctLegacy = await encryptNote(CFG32, legacyHeld, plain32, aad32, { current: () => identityA });
      if (!ctLegacy.startsWith('jr1b.')) return false;
      const hitLegacy = await decryptNote2(CFG32, held32, ctLegacy, aad32);
      const swapped: HeldKeyMap = { [rotKid32]: rotKey32, [KEYRING_LEGACY_KID]: heldKey };
      return hitLegacy === plain32 && (await decryptNote2(CFG32, swapped, ctLegacy, aad32)) === plain32;
    })());
  await A('[32] decryptNote2 過渡期新寫面（§4.2）：jr1b. 以**新鑰**加密（舊 App 過渡期寫入）→ 試解面命中＝不阻塞收斂',
    (async () => {
      const newHeld = { set(k: CryptoKey) { this._k = k; }, get() { return this._k ?? null; }, _k: rotKey32 };
      const ctLegacyNewKey = await encryptNote(CFG32, newHeld, plain32, aad32, { current: () => identityA });
      return ctLegacyNewKey.startsWith('jr1b.') && (await decryptNote2(CFG32, held32, ctLegacyNewKey, aad32)) === plain32;
    })());
  await A('[32] decryptNote2 fail-closed：retired kid 缺席＝null（不降級不盲試）／空字串＝null／guest/舊前綴＝null（bound 族面不混 guest 層）',
    (await decryptNote2(CFG32, { [KEYRING_LEGACY_KID]: heldKey }, ct2, aad32)) === null
    && (await decryptNote2(CFG32, held32, '', aad32)) === null
    && (await decryptNote2(CFG32, held32, 'jr1g.' + modB64(new Uint8Array(16)), aad32)) === null);
  await A('[32] decryptAttach2／decryptLocal2 同構（jr2c.<kid>.／jr2d.<kid>. 直查＋jr1c./jr1d. 試解；AAD `jr1a:<noteId>:<attachId>`／note_id 零動）',
    (async () => {
      const atPlain = JSON.stringify({ v: 1, kind: 'img', mime: 'image/png', w: 1, h: 1, b64: 'AA==' });
      const at2 = await encryptAttach2(CFG32, rotKey32, atPlain, attachAad, rotKid32);
      const loc2 = await encryptLocal2(CFG32, rotKey32, JSON.stringify({ v: 1, body: plain32 }), 'note-rot-32', rotKid32);
      const atLegacy = await encryptAttach(CFG32, heldKey, atPlain, attachAad);
      const locLegacy = await encryptLocal(CFG32, heldKey, JSON.stringify({ v: 1, body: plain32 }), 'note-rot-32');
      return at2.startsWith('jr2c.' + rotKid32 + '.') && loc2.startsWith('jr2d.' + rotKid32 + '.')
        && (await decryptAttach2(CFG32, held32, at2, attachAad)) === atPlain
        && (await decryptAttach2(CFG32, held32, atLegacy, attachAad)) === atPlain
        && (await decryptLocal2(CFG32, held32, loc2, 'note-rot-32')) === JSON.stringify({ v: 1, body: plain32 })
        && (await decryptLocal2(CFG32, held32, locLegacy, 'note-rot-32')) === JSON.stringify({ v: 1, body: plain32 });
    })());
  // ③b J1/J2（外審 2026-11-07 高優先 #1/#2）：decryptNote 本面對 jr2 族恆 null（§3.2 路由序
  //   miss 面＝不落 guest/舊明文相容層——相容層原樣回傳＝伺服器不需金鑰即可毀本地副本）＋
  //   makeInboundCipher kid 前綴族驗形（CipherFormats.cipherPrefixes2 opt-in；超帽禁截——修前 40054→20480 截斷）。
  {
    const heldOf = (k: CryptoKey | null): { get(): CryptoKey | null; set(k: CryptoKey | null): void } => ({ get: () => k, set() {} });
    const idp32 = { current: () => identityA };
    const body2 = ct2.slice(('jr2b.' + rotKid32 + '.').length);
    const tampered = 'jr2b.' + rotKid32 + '.' + (body2[0] === 'A' ? 'B' : 'A') + body2.slice(1); // 竄改 body 首字
    const moved = 'jr2b.' + 'a'.repeat(8) + '.' + body2; // 搬列：kid 欄改他 kid（well-formed）
    const forgedKid = 'jr2b.' + 'aaaaaaaa' + '.' + modB64(new Uint8Array(32)); // 偽 kid＋偽 body
    await A('[32] J1-a decryptNote jr2b.<kid>. 族整面 null（§3.2 miss 不降級；外審 #1 相容層串漏封）：正常鑰（held=rot）／舊鑰（held=legacy）／空 held／竄改 body／搬列 kid／偽 kid 六面全 null',
      (await decryptNote(CFG32, heldOf(rotKey32), ct2, aad32, idp32)) === null
      && (await decryptNote(CFG32, heldOf(heldKey), ct2, aad32, idp32)) === null
      && (await decryptNote(CFG32, makeHeldKey(), ct2, aad32, idp32)) === null
      && (await decryptNote(CFG32, heldOf(rotKey32), tampered, aad32, idp32)) === null
      && (await decryptNote(CFG32, heldOf(rotKey32), moved, aad32, idp32)) === null
      && (await decryptNote(CFG32, heldOf(rotKey32), forgedKid, aad32, idp32)) === null);
    await A('[32] J1-b decryptNote 對 jr2c./jr2d. 同構（cipherAttach2/cipherLocal2 基前綴＋8hex kid 欄）→ null（三族判定同一 some()）',
      (await decryptNote(CFG32, heldOf(rotKey32), 'jr2c.' + rotKid32 + '.' + body2, aad32, idp32)) === null
      && (await decryptNote(CFG32, heldOf(rotKey32), 'jr2d.' + rotKid32 + '.' + body2, aad32, idp32)) === null);
    await A('[32] J1-c decryptNote kid 欄畸形（gggggggg／大寫／7 位）→ null（基前綴字面在場即族 claim——不落相容層、不回落盲試）',
      (await decryptNote(CFG32, heldOf(rotKey32), 'jr2b.' + 'g'.repeat(8) + '.' + body2, aad32, idp32)) === null
      && (await decryptNote(CFG32, heldOf(rotKey32), 'jr2b.ABCDEF01.' + body2, aad32, idp32)) === null
      && (await decryptNote(CFG32, heldOf(rotKey32), 'jr2b.' + rotKid32.slice(0, 7) + '.' + body2, aad32, idp32)) === null);
    await A('[32] J1-d opt-in 零變→N3 安全網接管（0.5.1 缺陷形終結）：TACET 裸形（無 cipherX2 配置）decryptNote(jr2b. 字串) → null（修前相容層原樣回傳＝伺服器不需金鑰即可毀本地副本；cipherX2 配置態同值 J1-a）',
      (await decryptNote(TACET, heldOf(rotKey32), ct2, aad32, idp32)) === null
      && (await decryptNote(TACET, makeHeldKey(), forgedKid, aad32, idp32)) === null);
    // server 面（帳算：b64(N bytes)=⌈N/3⌉×4 字符——b64(16B)=24、b64(600B)=800；'jr2b.0596ea50.'=14）
    const kid2 = '0596ea50';
    const b16 = modB64(new Uint8Array(16));
    const b600 = modB64(new Uint8Array(600));
    const fullIn = 'jr2b.' + kid2 + '.' + b16; // 38 ≤ 500 帽內完整形
    const fullOver = 'jr2b.' + kid2 + '.' + b600; // 814 > 500 超帽完整形
    const junkIn = 'jr2b.' + kid2 + '.!!!'; // kid 欄過、身體 junk（'!' 在 b64 charset 外）
    const badKidIn = 'jr2b.XXXXXXXX.' + b16; // kid 欄形廢
    const junkOver = 'jr2b.' + kid2 + '.' + 'x'.repeat(600); // 614 > 500
    const badKidOver = 'jr2b.XXXXXXXX.' + b600; // 814 > 500
    const f1: CipherFormats = { cipherPrefixes: ['jr1b.', 'jr1u.'], wrapPrefix: 'jr1w.', cipherMax: 500 };
    const f2: CipherFormats = { ...f1, cipherPrefixes2: ['jr2b.'] };
    const in1 = makeInboundCipher(f1);
    const in2 = makeInboundCipher(f2);
    await A('[32] J2-a makeInboundCipher kid 族（cipherPrefixes2 opt-in；外審 #2）：帽內完整形 jr2b.<kid>.<b64>（38）原樣入庫；超帽完整形（814>500）→ null（修前截 500＝40054→20480 截斷面）',
      fullIn.length === 38 && fullOver.length === 814 && in2(fullIn) === fullIn && in2(fullOver) === null);
    await A('[32] J2-b 帽內形廢 → null（不落明文層）：junk jr2b.0596ea50.!!!／kid 欄形廢 jr2b.XXXXXXXX.<b64>（基前綴字面在場＝族 claim；RE2 不過＝拒）',
      in2(junkIn) === null && in2(badKidIn) === null);
    await A('[32] J2-c 超帽 kid 族絕不截斷：超帽 junk（614）／超帽 kid 欄形廢（814）／超帽完整形（814）全 null（修前三者皆截 500）',
      in2(junkOver) === null && in2(badKidOver) === null && in2(fullOver) === null);
    await A('[32] J2-d 未配置面→N3 安全網接管：無 cipherPrefixes2 之 formats 對 jr2b.* 三樣（完整形／形廢／超帽）全 null（修前明文照收／照收／截 500＝缺陷帳；超帽非 truncation 以 null 承載）',
      in1(fullIn) === null && in1(junkIn) === null && in1(fullOver) === null);
    await A('[32] J2-e isCipherFor kid 族：真形 true（帽外同 true＝分類器非帽）／junk false／kid 欄形廢 false／未配置 false；既存 formats（無 2 欄）jr1b.abc 維持 true＋2 欄在場 jr1b. 面零誤傷',
      isCipherFor(fullIn, f2) && isCipherFor(fullOver, f2) && !isCipherFor(junkIn, f2) && !isCipherFor(badKidIn, f2) && !isCipherFor(fullIn, f1)
      && isCipherFor('jr1b.abc', f1) && isCipherFor('jr1b.abc', f2));
    // ③c PLT（外審 2026-11-07 #4）：明文相容層 opt-out——allowPlaintext
    //   未配置＝現行態（byte-identical 帳面零變）；false＝關閉態（client 相容層返回→null／
    //   server 明文照收→null：落帽真明文＋超帽無截斷＋b64 慣例軌）。
    {
      const pltTxt = 'Forged by the server'; // 外審 #4 實測串（空格非 b64 charset＝不落 b64 慣例軌；≤500 帽）
      const CFG32plt: NoteCryptoConfig = { ...CFG32, allowPlaintext: false };
      const guestCt32 = await encryptNote(CFG32, makeHeldKey(), plain32, aad32, idp32);
      const boundHeld32 = makeHeldKey();
      boundHeld32.set(heldKey);
      const boundCt32 = await encryptNote(CFG32, boundHeld32, plain32, aad32, idp32);
      await A('[32] PLT-a decryptNote 關閉態（allowPlaintext:false）：無前綴字串（外審 #4 實測串）→ null 不落相容層（伺服器偽造筆記內容面收口）',
        (await decryptNote(CFG32plt, heldOf(rotKey32), pltTxt, aad32, idp32)) === null);
      await A('[32] PLT-b 關閉態 guest/bound 軌不受牽連：guest 解密面（無 held 依賴）＋bound 解密面（held 鑰）＝關閉面只封相容層',
        (await decryptNote(CFG32plt, makeHeldKey(), guestCt32, aad32, idp32)) === plain32
        && (await decryptNote(CFG32plt, heldOf(heldKey), boundCt32, aad32, idp32)) === plain32);
      await A('[32] PLT-c 未配置 byte-identical：CFG32（guest 在場）明文原樣回傳＝現行契約零變（毒化樣本自洽——同串在關閉態 null＝PLT-a、開放態原樣＝本面）',
        (await decryptNote(CFG32, heldOf(rotKey32), pltTxt, aad32, idp32)) === pltTxt);
      // server 面（明文樣本避 b64 charset：空格／'-'／'.'——BINARY_RE 只咬控制字元）
      const f2c: CipherFormats = { ...f1, cipherPrefixes2: ['jr2b.'], allowPlaintext: false };
      const in2c = makeInboundCipher(f2c);
      const pltIn = 'server-forged note body---plain.';
      const pltOver = (pltTxt + ' ').repeat(30); // 630 > 500 帽、空格非 b64＝超帽真明文（未配置態截 500 入庫）
      const b64In = 'A'.repeat(400); // 純 b64 charset 帽內＝舊客戶端 b64 慣例軌（非前綴不可驗證內容）
      const b64Over = 'A'.repeat(600); // b64 超帽＝編碼丟棄軌（未配置態即 null——byte-identical 帳）
      await A('[32] PLT-d server 關閉態（allowPlaintext:false）：真明文落帽 → null／超帽真明文 → null 無截斷面（修前截 500 入庫）',
        in2c(pltIn) === null && in2c(pltOver) === null);
      await A('[32] PLT-e server 關閉態非明文軌道：前綴密文原樣／超帽完整形 null（截斷必壞）／kid 族 junk null／isCipherFor 分類零動',
        in2c(fullIn) === fullIn && in2c(fullOver) === null && in2c(junkIn) === null
        && isCipherFor(fullIn, f2c) && !isCipherFor(pltIn, f2c));
      await A('[32] PLT-f server 關閉態 b64 慣例軌：帽內純 b64 明文（400）→ null（無前綴不可驗證內容同明文相容層面——關閉態只收家族密文）',
        in2c(b64In) === null && in2c(b64Over) === null);
      await A('[32] PLT-g server 未配置 byte-identical：真明文照收／超帽明文截 500／帽內 b64 照收／超帽 b64 null＝現行契約零變（與 J2-d 對配）',
        in1(pltIn) === pltIn && in1(pltOver) === pltOver.slice(0, 500) && in1(b64In) === b64In && in1(b64Over) === null);
      // 外審 2026-11-10 N3 修法 2＋S1：保留命名空間安全網（core 預設開啟——^jr\d[a-z]\. 形一律不當明文；
      //   client 相容層＋server 明文軌兩面）＋S1 v1 族字面在場非完整形 → null（kid 族同律）。
      //   D1e 界線（前導空白 " jr2b.…"）不在本網——界線案照舊值（毒化不動此值）。非 jr 形負向控制＝網是命名空間限定非 dot 限定。
      const nsBody4 = modB64(new Uint8Array(4)); // 帽內 body（8 字符）
      const nsBody600 = modB64(new Uint8Array(600)); // 超帽 body（800 字符）
      const nsNull = async (cfg: NoteCryptoConfig, str: string): Promise<boolean> => (await decryptNote(cfg, makeHeldKey(), str, aad32, idp32)) === null;
      await A('[32] PLT-h client 安全網（CFG32 allowPlaintext 未配置）：jr3b./jr1c./jr1d. 命名空間形（帽內 body／超帽 body）→ null 不落相容層（修前原樣回傳＝未配置/家族外密文被舊客戶端當明文覆寫本地副本）＋allowPlaintext:false 同輸入 null（零動）',
        await nsNull(CFG32, 'jr3b.' + nsBody4) && await nsNull(CFG32, 'jr1c.' + nsBody4) && await nsNull(CFG32, 'jr1d.' + nsBody4)
        && await nsNull(CFG32, 'jr3b.' + nsBody600) && await nsNull(CFG32, 'jr1c.' + nsBody600) && await nsNull(CFG32, 'jr1d.' + nsBody600)
        && await nsNull(CFG32plt, 'jr3b.' + nsBody4) && await nsNull(CFG32plt, 'jr1c.' + nsBody600));
      const nsLead = ' jr2b.' + kid2 + '.' + b16; // D1e 前導空白面（raw 未 trim、起始錨不咬）
      await A('[32] PLT-i client 安全網 kid 未配置面（TACET 裸形）＋D1e 界線：jr2b.0596ea50.<b64>／jr2b.0596ea50.!!! → null（修前原樣回傳——安全網接管 J1-d 缺陷形）；前導空白 " jr2b.0596ea50.<b64>" === 原串（D1e 界線案照舊——起始錨不咬未 trim raw；根治＝allowPlaintext:false，消費端接線另卡）',
        await nsNull(TACET, 'jr2b.' + kid2 + '.' + b16) && await nsNull(TACET, 'jr2b.' + kid2 + '.!!!')
        && (await decryptNote(TACET, makeHeldKey(), nsLead, aad32, idp32)) === nsLead
        && (await decryptNote(CFG32, makeHeldKey(), nsLead, aad32, idp32)) === nsLead);
      await A('[32] PLT-j server 安全網：in1/in2 帽內 jr3b.!!!／jr1c.junk → null（修前 fallback 照收）；超帽 jr3b.+x×600 → null（修前截 500 收下）；in2c 同輸入全 null（closed 零動）',
        in1('jr3b.!!!') === null && in2('jr3b.!!!') === null && in1('jr1c.junk') === null && in2('jr1c.junk') === null
        && in1('jr3b.' + 'x'.repeat(600)) === null && in2('jr3b.' + 'x'.repeat(600)) === null
        && in2c('jr3b.!!!') === null && in2c('jr1c.junk') === null && in2c('jr3b.' + 'x'.repeat(600)) === null);
      const jr1bFull = 'jr1b.' + b16; // 完整 b64 形（29 ≤ 500）
      await A('[32] PLT-k S1 v1 族收齊（kid 族同律）：in1/in2 jr1b.!!!／jr1u.!!! → null（修前 fallback 照收）；超帽 jr1b.+x×600／jr1b.+!×600 → null 非 truncation（修前 !×600 截 500）；pristine 完整形 jr1b.<b64> in1/in2 原樣（零誤傷）；in2c(jr1b.!!!) null（closed 零動）；無前綴真明文對照組 in1(pltTxt) 照收',
        in1('jr1b.!!!') === null && in2('jr1b.!!!') === null && in1('jr1u.!!!') === null && in2('jr1u.!!!') === null
        && in1('jr1b.' + 'x'.repeat(600)) === null && in1('jr1b.' + '!'.repeat(600)) === null
        && in1(jr1bFull) === jr1bFull && in2(jr1bFull) === jr1bFull
        && in2c('jr1b.!!!') === null && in1(pltTxt) === pltTxt);
      const f3: CipherFormats = { cipherPrefixes: ['aa1a.', 'bb1b.'], wrapPrefix: 'jr1w.', cipherMax: 500 };
      const in3 = makeInboundCipher(f3);
      const aaFull = 'aa1a.' + b16;
      await A('[32] PLT-l S1 fixture 家族（非 jr 形＝安全網不接、v1FamilyHit 唯一承載——毒化 P7 designated）：in3(aa1a.!!!／bb1b.!!!) → null（修前 fallback 照收）；超帽 aa1a.+x×600／aa1a.+!×600 → null 禁截（修前 !×600 截 500）；完整形 aa1a.<b64> 原樣（零誤傷）；isCipherFor(aa1a.!!!, f3) === true（分類面零動帳——分類≠入庫閘）',
        in3('aa1a.!!!') === null && in3('bb1b.!!!') === null
        && in3('aa1a.' + 'x'.repeat(600)) === null && in3('aa1a.' + '!'.repeat(600)) === null
        && in3(aaFull) === aaFull && isCipherFor('aa1a.!!!', f3) === true && isCipherFor(aaFull, f3) === true);
      await A('[32] PLT-m 安全網 config 獨立＋非 jr 負向控制：in3(jr3b.<b64>／jr3b.+x×600) → null（f3 無 jr 族配置仍攔＝網是命名空間限定不依 config；修前完整形照收／超帽截 500）；in3(xx1b.junk) === 原串＋in3(xx1b.+x×600) 截 500（非 jr 形不在此網＝網非 dot 限定——明文軌照 allowPlaintext 語意）',
        in3('jr3b.' + b16) === null && in3('jr3b.' + 'x'.repeat(600)) === null
        && in3('xx1b.junk') === 'xx1b.junk' && in3('xx1b.' + 'x'.repeat(600)) === ('xx1b.' + 'x'.repeat(600)).slice(0, 500));
      // 兩面同源靜態帳：auth.ts／note-crypto.ts 的 CORE_NS_RE 常數同字面各恰 1（regex 字面 split 計數——兩面漂移即咬）
      const nsConstLine = 'const CORE_NS_RE = /^jr\\d[a-z]\\./;';
      const authSrcNs = await srcOf('../src/server/auth.ts');
      const ncSrcNs = await srcOf('../src/client/note-crypto.ts');
      const cntAuthNs = authSrcNs.split('/^jr\\d[a-z]\\./').length - 1;
      const cntNcNs = ncSrcNs.split('/^jr\\d[a-z]\\./').length - 1;
      await A('[32] N3 兩面同源靜態帳：auth.ts／note-crypto.ts 各恰 1 個 regex 字面 /^jr\\d[a-z]\\./ 且同一 const CORE_NS_RE 宣告行（兩面漂移即咬）',
        cntAuthNs === 1 && cntNcNs === 1 && authSrcNs.includes(nsConstLine) && ncSrcNs.includes(nsConstLine), 'auth=' + cntAuthNs + ' nc=' + cntNcNs);
    }
  }
  // ④ KeyRing 資料模型（§3.3）
  const wfLegacy32: WrappedForms = { wrapped: 'jr4w.' + modB64(new Uint8Array(92)), salt: 'ab'.repeat(16), wrappedRec: 'jr1r.' + modB64(new Uint8Array(92)) };
  const wfNew32: WrappedForms = { wrapped: 'jr4w.' + modB64(new Uint8Array(92)), salt: 'cd'.repeat(16) };
  const ring32 = initKeyRing(wfLegacy32.wrapped, wfLegacy32.salt, wfLegacy32.wrappedRec);
  await A('[32] ring 初值（§3.3）：activeKid=legacy＋單 entry＋wrappedRec 保留＋未輪替',
    ring32.activeKid === KEYRING_LEGACY_KID && Object.keys(ring32.entries).length === 1
    && !keyRingIsRotated(ring32)
    && ring32.entries[KEYRING_LEGACY_KID].wrappedForms.wrappedRec === wfLegacy32.wrappedRec);
  await A('[32] ring addEntry（階段 A）：新 kid 加入＋active 切換＋legacy 保留＋isRotated；冪等＝同 kid 重發同值覆寫（serialize 恆同字面）',
    (async () => {
      const r2 = keyRingAddEntry(ring32, rotKid32, wfNew32);
      const r2b = keyRingAddEntry(r2, rotKid32, wfNew32);
      return r2.activeKid === rotKid32 && keyRingIsRotated(r2) && Object.keys(r2.entries).length === 2
        && !!r2.entries[KEYRING_LEGACY_KID] && (await serializeKeyRing(r2)) === (await serializeKeyRing(r2b));
    })());
  await A('[32] ring 超限 fail-closed：2 entry＋新 kid 缺席 → ERR_RING_FULL（先退場再加——輪替串行動作、並行輪替禁）',
    (async () => {
      const r2 = keyRingAddEntry(ring32, rotKid32, wfNew32);
      let e = ''; try { keyRingAddEntry(r2, 'f'.repeat(8), { wrapped: 'jr4w.x', salt: 'aa'.repeat(16) }); } catch (x) { e = (x as Error).message; }
      return e === 'ERR_RING_FULL';
    })());
  await A('[32] ring addEntry 畸形 kid → ERR_KID_BAD（8 位小寫 hex 門；legacy 保留位不經 add）',
    (() => { let e = ''; try { keyRingAddEntry(ring32, 'XYZ', { wrapped: 'w', salt: 's' }); } catch (x) { e = (x as Error).message; } return e === 'ERR_KID_BAD'; })());
  await A('[32] ring retire（階段 B）：legacy 退場→單 entry 收斂；冪等＝已缺席原样；retiredKids＝非 active 位排序',
    (async () => {
      const r2 = keyRingAddEntry(ring32, rotKid32, wfNew32);
      if (JSON.stringify(keyRingRetiredKids(r2)) !== JSON.stringify([KEYRING_LEGACY_KID])) return false;
      const r3 = keyRingRetire(r2, KEYRING_LEGACY_KID);
      return !r3.entries[KEYRING_LEGACY_KID] && r3.activeKid === rotKid32 && Object.keys(r3.entries).length === 1
        && (await serializeKeyRing(keyRingRetire(r3, KEYRING_LEGACY_KID))) === (await serializeKeyRing(r3));
    })());
  const ringBlob32 = await (async () => { const r2 = keyRingAddEntry(ring32, rotKid32, wfNew32); return serializeKeyRing(r2); })();
  await A('[32] serializeKeyRing 定長序（§3.3 server blob 形）：entry 順序打亂 → 同字面（冪等覆寫「同值」面；b64(JSON) 定長序）',
    (async () => {
      const r2 = keyRingAddEntry(ring32, rotKid32, wfNew32);
      const reordered: KeyRing = { activeKid: r2.activeKid, entries: { [rotKid32]: r2.entries[rotKid32], [KEYRING_LEGACY_KID]: r2.entries[KEYRING_LEGACY_KID] } };
      return (await serializeKeyRing(reordered)) === ringBlob32;
    })());
  await A('[32] parseKeyRing 往返：blob → 同形（activeKid/兩 entry/wrappedForms/wrappedRec 逐欄）',
    (async () => {
      const p = await parseKeyRing(ringBlob32);
      return !!p && p.activeKid === rotKid32 && p.entries[rotKid32].wrappedForms.salt === wfNew32.salt
        && p.entries[KEYRING_LEGACY_KID].wrappedForms.wrapped === wfLegacy32.wrapped
        && p.entries[KEYRING_LEGACY_KID].wrappedForms.wrappedRec === wfLegacy32.wrappedRec;
    })());
  const badRing32 = async (o: unknown): Promise<boolean> => (await parseKeyRing(modB64(new Uint8Array(enc.encode(JSON.stringify(o)))))) === null;
  await A('[32] parseKeyRing fail-closed 十案（§3.3 形狀門）：非 b64／壞 JSON／entries 空／3 entries／畸形 kid key／flat 形（無 wrappedForms）／wrappedRec 非字串／active 位缺席／空 salt／空 wrapped 皆 → null（ring 是解鑰索引，畸形禁靜默降級）',
    (async () => {
      const badB64 = await (async () => { try { await parseKeyRing('!!!'); return true; } catch { return false; } })();
      const badJson = (await parseKeyRing(modB64(new Uint8Array(enc.encode('{"activeKid":"legacy"'))))) === null;
      return badB64 && badJson && (await badRing32({ activeKid: 'legacy', entries: {} }))
        && (await badRing32({ activeKid: rotKid32, entries: { [rotKid32]: { wrappedForms: { wrapped: 'w', salt: 's' } }, ['a'.repeat(8)]: { wrappedForms: { wrapped: 'w', salt: 's' } }, ['b'.repeat(8)]: { wrappedForms: { wrapped: 'w', salt: 's' } } } }))
        && (await badRing32({ activeKid: rotKid32, entries: { ZZZ: { wrappedForms: { wrapped: 'w', salt: 's' } } } }))
        && (await badRing32({ activeKid: 'legacy', entries: { legacy: { wrapped: 'w', salt: 's' } } }))
        && (await badRing32({ activeKid: 'legacy', entries: { legacy: { wrappedForms: { wrapped: 'w', salt: 's', wrappedRec: 42 } } } }))
        && (await badRing32({ activeKid: rotKid32, entries: { legacy: { wrappedForms: { wrapped: 'w', salt: 's' } } } }))
        && (await badRing32({ activeKid: 'legacy', entries: { legacy: { wrappedForms: { wrapped: 'w', salt: '' } } } }))
        && (await badRing32({ activeKid: 'legacy', entries: { legacy: { wrappedForms: { wrapped: '', salt: 's' } } } }));
    })());
  // ④b KRM（外審 2026-11-07 #3 ring 回滾面）：ring blob 帶內版本化——RingMacConfig 選配 MAC＋單調 epoch。
  //   未配置＝v1 形 byte-identical（serialize/parse 現行契約零變）；配置＝v2 形（v1 兩欄原樣＋頂層 epoch/mac 兩欄；
  //   mac＝HMAC-SHA256(HKDF-SHA256(macKey, salt=∅, info=macAad), `ep<epoch>:<v1 canonical JSON>`)）。
  //   parse 配置態：mac 在場＝必驗（key 缺/錯/竄改→null）／雙欄缺席＝legacy 照讀 epoch=0／epoch 形檢
  //   fail-closed／epoch floor（≥1——r2 MAJOR-1「epoch ≥ 1 ⇔ MAC 已驗」不變式：v2 面 epoch-0 恆 null）。
  {
    // keyRingBumpEpoch 動態取（原語缺席＝KRM-k 案級紅，非模組連結失敗）
    const kr32 = (await import('../src/client/keyring.ts')) as unknown as { keyRingBumpEpoch?: (r: KeyRing) => KeyRing };
    type RingJson32 = { activeKid?: unknown; entries: Record<string, { wrappedForms: Record<string, unknown> }>; epoch?: unknown; mac?: unknown; mk?: unknown };
    const MAC32: RingMacConfig = { macAad: 'tacet-keyring-mac', accountId: 'acct-tacet-gate' };
    const MAC32b: RingMacConfig = { macAad: 'sennight-keyring-mac', accountId: 'acct-sennight-gate' };
    const mk32 = crypto.getRandomValues(new Uint8Array(32));
    mk32[0] = 0xab; // 首位定字母 hex＝大寫變體恆異字面（KRM-j 形檢樣本確定性）
    const macKey32 = hex(mk32); // B 面同形：crypto.getRandomValues 32B → hex（client 持有、不入 blob）
    const macKey32b = hex(crypto.getRandomValues(new Uint8Array(32)));
    const krm = async (f: () => Promise<boolean>): Promise<boolean> => { try { return await f(); } catch { return false; } }; // 拋＝紅（fail-closed 案形）
    const blobJson32 = (b: string): RingJson32 => JSON.parse(new TextDecoder().decode(unb64Mod(b))) as RingJson32;
    const tamper32 = (b: string, f: (o: RingJson32) => void): string => { const o = blobJson32(b); f(o); return modB64(new Uint8Array(enc.encode(JSON.stringify(o)))); };
    const flip32 = (s: string): string => s.slice(0, -1) + (s.endsWith('A') ? 'B' : 'A');
    const r2fix32 = keyRingAddEntry(ring32, '0596ea50', wfNew32); // 定 kid 雙 entry＝pre-change 凍結錨樣本
    const r2ep32: KeyRing = { ...keyRingAddEntry(ring32, rotKid32, wfNew32), epoch: 3 };
    const v2blob32 = await (async () => { try { return await serializeKeyRing(r2ep32, MAC32, macKey32); } catch { return ''; } })();
    const okV2 = async (b: string): Promise<boolean> => (await parseKeyRing(b, MAC32, macKey32)) !== null;
    const nullV2 = async (b: string, cfg: RingMacConfig = MAC32, k: string | undefined = macKey32): Promise<boolean> => (await parseKeyRing(b, cfg, k)) === null;
    /** KRM-a：opt-in 鐵律——未配置 serialize＝pre-change 字面（凍結錨＝d7c40c9 serializeKeyRing(r2fix32) 之 SHA-256）。 */
    await A('[32] KRM-a serialize 未配置 byte-identical（opt-in 鐵律）：定 kid 雙 entry 樣本＝pre-change（d7c40c9）凍結錨 SHA-256 字面＋JSON 頂層恰 activeKid/entries 兩欄；ring 帶 epoch／傳 macKey 不帶 cfg 皆同字面（v1 不寫 epoch、key 無 cfg 不生效）',
      krm(async () => {
        const v1 = await serializeKeyRing(r2fix32);
        return (await sha(v1)) === '21c906def34429776c70e300cfee413e594eeac5747019270f07b81c3ddb232d'
          && JSON.stringify(Object.keys(blobJson32(v1))) === JSON.stringify(['activeKid', 'entries'])
          && (await serializeKeyRing({ ...r2fix32, epoch: 7 })) === v1
          && (await serializeKeyRing(r2fix32, undefined, macKey32)) === v1;
      }));
    /** KRM-b：v2 形＝v1 兩欄原樣＋epoch/mac；parse→serialize 往返同字面（HMAC 確定性＝定長序契約延伸）。 */
    await A('[32] KRM-b v2 blob 形（配置態）：JSON 頂層＝activeKid/entries/epoch/mac 四欄（v1 兩欄逐字同＋epoch=ring.epoch＋mac hex64）＋parse 往返逐欄同＋epoch 帶回＋parse→serialize 同字面（同 ring/key 恆同 blob）',
      krm(async () => {
        const o = blobJson32(v2blob32);
        const v1o = blobJson32(await serializeKeyRing(r2ep32));
        const p = await parseKeyRing(v2blob32, MAC32, macKey32);
        return JSON.stringify(Object.keys(o)) === JSON.stringify(['activeKid', 'entries', 'epoch', 'mac'])
          && JSON.stringify({ activeKid: o.activeKid, entries: o.entries }) === JSON.stringify(v1o)
          && o.epoch === 3 && typeof o.mac === 'string' && /^[0-9a-f]{64}$/.test(o.mac)
          && !!p && p.activeKid === rotKid32 && p.epoch === 3
          && p.entries[rotKid32].wrappedForms.salt === wfNew32.salt
          && p.entries[KEYRING_LEGACY_KID].wrappedForms.wrappedRec === wfLegacy32.wrappedRec
          && (await serializeKeyRing(p, MAC32, macKey32)) === v2blob32;
      }));
    /** KRM-c：外審 #3——server 改 blob 內容（包裹字面／entry 集）→ MAC 攔截。 */
    await A('[32] KRM-c MAC 攔 entries 竄改（外審 #3：入侵 server 改 blob）：wrapped 改一字元／salt 抽換／wrappedRec 摘除／legacy entry 摘除／兩 entry 包裹對調 → null（正確 key；基準未竄改照過＝防全 null 假綠）',
      krm(async () => {
        const wf = (o: RingJson32, k: string): Record<string, unknown> => o.entries[k].wrappedForms;
        return (await okV2(v2blob32))
          && (await nullV2(tamper32(v2blob32, o => { wf(o, rotKid32).wrapped = flip32(wf(o, rotKid32).wrapped as string); })))
          && (await nullV2(tamper32(v2blob32, o => { wf(o, KEYRING_LEGACY_KID).salt = 'ef'.repeat(16); })))
          && (await nullV2(tamper32(v2blob32, o => { delete wf(o, KEYRING_LEGACY_KID).wrappedRec; })))
          && (await nullV2(tamper32(v2blob32, o => { delete o.entries[KEYRING_LEGACY_KID]; })))
          && (await nullV2(tamper32(v2blob32, o => { const t = o.entries[rotKid32]; o.entries[rotKid32] = o.entries[KEYRING_LEGACY_KID]; o.entries[KEYRING_LEGACY_KID] = t; })));
      }));
    /** KRM-d：activeKid／epoch 皆入 MAC——回切單鑰態與 epoch 改值（前推/回推）同攔。
     *  （floor 化（r2 MAJOR-1）後 3→0 arm 由 parse floor 形檢先攔（epoch<1 恆 null、MAC 未及算），
     *  4/2 arms 恆 MAC 攔——案照綠，機制歸屬隨 floor 收口。） */
    await A('[32] KRM-d MAC 攔 activeKid／epoch 竄改：activeKid rotKid→legacy（回切單鑰態）／epoch 3→4（前推）／3→2（回推）／3→0 → null（epoch 入 MAC 輸入 `ep<epoch>:`＝非可自由改寫的旁註；3→0 arm floor 化後由 epoch<1 形檢先攔——r2 MAJOR-1）',
      krm(async () => (await okV2(v2blob32))
        && (await nullV2(tamper32(v2blob32, o => { o.activeKid = KEYRING_LEGACY_KID; })))
        && (await nullV2(tamper32(v2blob32, o => { o.epoch = 4; })))
        && (await nullV2(tamper32(v2blob32, o => { o.epoch = 2; })))
        && (await nullV2(tamper32(v2blob32, o => { o.epoch = 0; })))));
    /** KRM-e：key 不對齊＝讀不到（同 blob 換 key 攔截；異 key serialize 異 mac）。 */
    await A('[32] KRM-e MAC key 錯 → null（同 blob 換 key＝攔截；key 不對齊者連形都拿不到）＋異 key serialize mac 異值、key 對齊照過',
      krm(async () => (await nullV2(v2blob32, MAC32, macKey32b)) && (await okV2(v2blob32))
        && blobJson32(await serializeKeyRing(r2ep32, MAC32, macKey32b)).mac !== blobJson32(v2blob32).mac));
    /** KRM-f：macAad＝HKDF info 混域——同 key 異域＝異 MAC 鑰（兄弟 fork 域分離）。 */
    await A('[32] KRM-f macAad 異域 → null（HKDF info 混域確定面：同 key 異 info＝異 MAC 鑰）：tacet 域 blob 以 sennight 域讀／反向皆 null；異域 mac 異值、v1 兩欄同字面',
      krm(async () => {
        const v2b = await serializeKeyRing(r2ep32, MAC32b, macKey32);
        const o = blobJson32(v2blob32); const ob = blobJson32(v2b);
        return (await nullV2(v2blob32, MAC32b)) && (await nullV2(v2b, MAC32))
          && (await parseKeyRing(v2b, MAC32b, macKey32)) !== null
          && o.mac !== ob.mac && JSON.stringify(o.entries) === JSON.stringify(ob.entries) && o.activeKid === ob.activeKid;
      }));
    /** KRM-g：epoch 形檢＝型別混淆唯一防線（"3"／[3] 字串化同 `ep3:`——MAC 照過）。 */
    await A('[32] KRM-g epoch 形檢 fail-closed（配置態）：字串 "3"／陣列 [3]（字串化同 `ep3:`＝MAC 照過——形檢是唯一防線）／負數／小數／2^53／null／true → null；mac 在場 epoch 缺席 → null（v2 形必帶 epoch）',
      krm(async () => {
        const bad = async (ep: unknown): Promise<boolean> => nullV2(tamper32(v2blob32, o => { o.epoch = ep; }));
        return (await okV2(v2blob32)) && (await bad('3')) && (await bad([3])) && (await bad(-1)) && (await bad(1.5))
          && (await bad(2 ** 53)) && (await bad(null)) && (await bad(true))
          && (await nullV2(tamper32(v2blob32, o => { delete o.epoch; })));
      }));
    /** KRM-h：legacy blob 恆可讀（epoch=0）；半 v2 形（剝 mac 留 epoch）禁採信未認證 epoch。 */
    await A('[32] KRM-h legacy blob（v1 形雙欄缺席）＋cfg 在場 → 照 parse＋epoch=0（帶內兼容：舊 blob 恆可讀；key 缺席亦照讀＝無 mac 無需 key）；半 v2 形（mac 剝除、epoch 留存）→ null（未認證 epoch 禁採信——剝 mac 抬 epoch＝單調面繞道）',
      krm(async () => {
        const v1 = await serializeKeyRing(r2ep32);
        const p = await parseKeyRing(v1, MAC32, macKey32);
        const pNoKey = await parseKeyRing(v1, MAC32);
        return !!p && p.epoch === 0 && p.activeKid === rotKid32 && !!pNoKey && pNoKey.epoch === 0
          && (await serializeKeyRing(p)) === v1
          && (await nullV2(tamper32(v2blob32, o => { delete o.mac; })))
          && (await nullV2(tamper32(v2blob32, o => { delete o.mac; o.epoch = 99; })));
      }));
    /** KRM-i：升級兼容窗——未配置 reader 讀 v2 blob 照 parse（欄位不審；拒多餘欄＝鏡像清空事故）。 */
    await A('[32] KRM-i 未配置 reader＋v2 blob → 照 parse（升級兼容窗：多餘 mac/epoch 欄不審、不拒）＋回傳形＝同 ring v1 blob 現行 parse 同字面（無 epoch 鍵）；欄值畸形（mac:42／epoch:"x"）照 parse',
      krm(async () => {
        const pv2 = await parseKeyRing(v2blob32);
        const pv1 = await parseKeyRing(await serializeKeyRing(r2ep32));
        return typeof blobJson32(v2blob32).mac === 'string' // 前提：v2 形在場（案非空轉）
          && !!pv2 && !!pv1 && JSON.stringify(pv2) === JSON.stringify(pv1) && !('epoch' in pv2)
          && (await parseKeyRing(tamper32(v2blob32, o => { o.mac = 42; o.epoch = 'x'; }))) !== null;
      }));
    /** KRM-j：聲明了驗證就禁跳過——mac 在場而 key/cfg 不可用＝null，不降級成 legacy 讀。 */
    await A('[32] KRM-j 聲明驗證禁跳過（cfg 在場＋mac 欄在場）：macKey 缺席／62 位／大寫 hex／非 hex → null；macAad 空 → null；mac 欄 null／數字／空字串 → null（key 缺＝讀不到，不降級 legacy 讀）',
      krm(async () => {
        const nm = async (m: unknown): Promise<boolean> => nullV2(tamper32(v2blob32, o => { o.mac = m; }));
        return (await okV2(v2blob32)) && (await parseKeyRing(v2blob32, MAC32)) === null && (await nullV2(v2blob32, MAC32, macKey32.slice(2)))
          && (await nullV2(v2blob32, MAC32, macKey32.toUpperCase())) && (await nullV2(v2blob32, MAC32, 'z'.repeat(64)))
          && (await nullV2(v2blob32, { ...MAC32, macAad: '' })) && (await nm(null)) && (await nm(42)) && (await nm(''));
      }));
    /** KRM-k：keyRingBumpEpoch＝epoch+1 純函式（缺席/非法視 0、禁拋）；v2 序列化帶 bump 值。 */
    await A('[32] KRM-k keyRingBumpEpoch：缺席視 0→1→2（純函式：輸入不變、activeKid/entries 同值；同輸入恆同輸出）＋非法 epoch（NaN／負數）同缺席視 0 不拋＋v2 序列化 epoch 欄＝bump 值、mac 隨 epoch 異值＋parse 帶回',
      krm(async () => {
        const bump = kr32.keyRingBumpEpoch;
        if (typeof bump !== 'function') return false;
        const r0 = keyRingAddEntry(ring32, rotKid32, wfNew32);
        const r1 = bump(r0); const r1b = bump(r0); const r2 = bump(r1);
        const s1 = await serializeKeyRing(r1, MAC32, macKey32); const s2 = await serializeKeyRing(r2, MAC32, macKey32);
        return !('epoch' in r0) && r1.epoch === 1 && r1b.epoch === 1 && r2.epoch === 2
          && r1.activeKid === r0.activeKid && JSON.stringify(r1.entries) === JSON.stringify(r0.entries)
          && bump({ ...r0, epoch: Number.NaN }).epoch === 1 && bump({ ...r0, epoch: -5 }).epoch === 1
          && blobJson32(s1).epoch === 1 && blobJson32(s2).epoch === 2 && blobJson32(s1).mac !== blobJson32(s2).mac
          && (await parseKeyRing(s2, MAC32, macKey32))?.epoch === 2;
      }));
    /** KRM-l：常數時間比對形（禁 `===` 咬 hex）——不等長／末位異值皆 null 不拋＋源碼窗錨。 */
    await A('[32] KRM-l MAC 比對常數時間形（禁 `===` 咬 hex）：mac 不等長（63／65／128 位）→ null 不拋；末位異值（前 63 位同）→ null（全長 fold 非前綴比對）；源碼窗：比對走 ringMacEqual（XOR fold）恰一處、mac/expected 無 `===`／`!==` 直咬',
      krm(async () => {
        const m = blobJson32(v2blob32).mac as string;
        const nm = async (x: string): Promise<boolean> => nullV2(tamper32(v2blob32, o => { o.mac = x; }));
        const src = await srcOf('../src/client/keyring.ts');
        return (await okV2(v2blob32)) && (await nm(m.slice(0, 63))) && (await nm(m + '0')) && (await nm(m + m))
          && (await nm(m.slice(0, 63) + (m[63] === '0' ? '1' : '0')))
          && src.split('ringMacEqual(o.mac, ').length - 1 === 1 && src.includes('diff |= got.charCodeAt(i) ^ expected.charCodeAt(i)')
          && !/(o\.mac|expected)\s*[!=]==\s*(o\.mac|expected)/.test(src);
      }));
    /** KRM-m：ring 變換攜帶 epoch（0.8.0 變換即推進語意——帶 epoch ring 變換自動 +1；冪等已缺席面原样零推進）；無 epoch ring 變換後仍無 epoch 鍵（v1 形零漂移）。 */
    await A('[32] KRM-m ring 變換攜 epoch：帶 epoch(4) ring addEntry（新 kid）/同 kid 冪等覆寫/retire 恆自動 +1（4→5/5→6/6→7——變換即推進 0.8.0 N2）、retire 已缺席冪等原样零推進；無 epoch ring 經變換仍無 epoch 鍵（v1 形零漂移——0.6.x 態 byte-identical 契約不變）',
      krm(async () => {
        const a = keyRingAddEntry({ ...ring32, epoch: 4 }, rotKid32, wfNew32);
        const a2 = keyRingAddEntry(a, rotKid32, wfNew32);
        const t = keyRingRetire(a, KEYRING_LEGACY_KID);
        const t2 = keyRingRetire(t, KEYRING_LEGACY_KID);
        const plainA = keyRingAddEntry(ring32, rotKid32, wfNew32);
        return a.epoch === 5 && a2.epoch === 6 && t.epoch === 6 && t2.epoch === 6
          && !('epoch' in plainA) && !('epoch' in keyRingRetire(plainA, KEYRING_LEGACY_KID));
      }));
    /** KRM-n：寫面 fail-closed——配置態 key/epoch/macAad 畸形即拋（自寫不可讀 blob 禁出廠）；未配置態不讀 epoch。
     *  epoch arms 含 floor 反向臂（0／負數——`<1` 判準兩側皆咬）。 */
    await A('[32] KRM-n serialize 配置態 fail-closed（寫面先擋——自寫不可讀 blob 禁出廠）：macKey 缺席／畸形 → ERR_RING_MAC_KEY_BAD；epoch 0（floor 反向臂）/負數／小數／NaN → ERR_RING_EPOCH_BAD；macAad 空 → ERR_RING_MAC_AAD_BAD；未配置態 epoch 畸形照 v1 字面（v1 不讀 epoch）',
      krm(async () => {
        const err = async (f: () => Promise<string>): Promise<string> => { try { await f(); return ''; } catch (x) { return (x as Error).message; } };
        return (await err(() => serializeKeyRing(r2ep32, MAC32))) === 'ERR_RING_MAC_KEY_BAD'
          && (await err(() => serializeKeyRing(r2ep32, MAC32, macKey32.slice(2)))) === 'ERR_RING_MAC_KEY_BAD'
          && (await err(() => serializeKeyRing({ ...r2ep32, epoch: -1 }, MAC32, macKey32))) === 'ERR_RING_EPOCH_BAD'
          && (await err(() => serializeKeyRing({ ...r2ep32, epoch: 1.5 }, MAC32, macKey32))) === 'ERR_RING_EPOCH_BAD'
          && (await err(() => serializeKeyRing({ ...r2ep32, epoch: Number.NaN }, MAC32, macKey32))) === 'ERR_RING_EPOCH_BAD'
          && (await err(() => serializeKeyRing(r2ep32, { ...MAC32, macAad: '' }, macKey32))) === 'ERR_RING_MAC_AAD_BAD'
          && (await err(() => serializeKeyRing({ ...r2ep32, epoch: 0 }, MAC32, macKey32))) === 'ERR_RING_EPOCH_BAD' // floor 反向臂（epoch=0 恆拋——mutant `epoch<0` 存活面封口；r2 MAJOR-1 鐵律完整形）
          && (await serializeKeyRing({ ...r2ep32, epoch: -1 })) === (await serializeKeyRing(r2ep32));
      }));
    /** KRM-o：epoch floor 不變式「epoch ≥ 1 ⇔ MAC 已驗」（r2 MAJOR-1）——(a) strip-both
     *  （mac+epoch 兩欄同摘＋entries/activeKid 回改＝降回輪替前態；mac 欄單獨回插時原 mac 對
     *  回改後 canonical 必破、epoch 缺席時 floor/形檢攔）→ null；(b) 配置態 serialize 無 bump
     *  → throw；(c) 真簽 epoch-0 v2 blob（gate 側以**真解密路徑同構** HKDF(info=macAad)→HMAC
     *  重簽 `ep0:`——MAC 有效、floor 是唯一防線）→ null。載體面＝同 helper ep3 重簽照過（案非空轉）。 */
    await A('[32] KRM-o epoch floor（r2 MAJOR-1「epoch ≥ 1 ⇔ MAC 已驗」）：(a) strip-both（mac+epoch 同摘＋entries/activeKid 回改；mac 單獨回插亦 null——原 mac 對回改 canonical 必破、epoch 缺席形檢攔）→ null；(b) 配置態 serialize 無 bump（epoch 缺席）→ ERR_RING_EPOCH_BAD；(c) 真簽 epoch-0 v2 blob（gate 側 HKDF(info=macAad)→HMAC 重簽 ep0: 認可 MAC——floor 為唯一防線）→ null；載體＝同 helper ep3 重簽照過；(b) 語意 0.8.0 校正＝v1 緣起（epoch 缺席）首配置態恆拋、v2 緣起 serialize 恆可出（KRM-p 承載）',
      krm(async () => {
        // KRM-o-c 載體：gate 側真簽 helper——與 serializeKeyRing 同構（同 key/域 MAC32＝MAC 認可必真、
        // 非 stub 非 null）——P4 毒化摘 floor 後 ep0 臂照翻紅的唯一形（MAC 與 floor 兩防線分離）。
        // 0.8.0：MAC 輸入帶帳號域＝serialize 端同形重簽（KRM-s 同源）。
        const resignBlob32 = async (b: string, ep: number): Promise<string> => {
          const o = blobJson32(b);
          const mkRaw = new Uint8Array(32);
          for (let i = 0; i < 32; i++) mkRaw[i] = parseInt(macKey32.slice(i * 2, i * 2 + 2), 16);
          const kb = await crypto.subtle.importKey('raw', mkRaw as BufferSource, 'HKDF', false, ['deriveBits']);
          const bits = await crypto.subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(0) as BufferSource, info: enc.encode(MAC32.macAad) as BufferSource }, kb, 256);
          const kek = await crypto.subtle.importKey('raw', bits, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
          // canonical 與 parse 同真相：stableRing 同形（entries 排序）——blob JSON 本体的 entry 順序
          // （插入序）不作數；MAC 認可面＝parse 端 recompose 的定長序字面。
          const canon = JSON.stringify({ activeKid: o.activeKid, entries: Object.fromEntries(Object.keys(o.entries).sort().map(k => [k, o.entries[k]])) });
          const sig = new Uint8Array(await crypto.subtle.sign('HMAC', kek, enc.encode('ep' + ep + ':' + MAC32.accountId + ':' + canon) as BufferSource));
          const macHex = Array.from(sig).map(x => x.toString(16).padStart(2, '0')).join('');
          return modB64(new Uint8Array(enc.encode(JSON.stringify({ activeKid: o.activeKid, entries: Object.fromEntries(Object.keys(o.entries).sort().map(k => [k, o.entries[k]])), epoch: ep, mac: macHex }))));
        };
        // (a) strip-both：v2blob 摘 mac+epoch 兩欄（legacy face 字面）＋entries/activeKid 回改（rotKid entry 摘除、activeKid 回 legacy）→ MAC 無從驗（legacy face 語意）→ 照 parse epoch=0
        //     ＝攻擊面：此形 parse「成功」＝降回輪替前態——但 KRM-o-a 的判準不是 parse null：parse 對 legacy face **恆**照讀（KRM-h 契約）。
        //     floor 的抓法＝單調訊號：同 ring 在配置態 serialize 出的 v2 blob（epoch=3）對原 blob parse 帶回 epoch=3＞0——攻擊者兩欄同摘後 client 重放 v1 形 → parse 照過＝
        //     epoch 回 0。floor 讓「配置態寫面」恆產 epoch≥1——兩欄同摘的 legacy face 與真 legacy blob 不可分辨（誠實面），但**配置態 reader 對 epoch-0 v2 claim 恆 null**
        //     ＝replay 舊 v1 blob 在單調面上不再有 MAC 認可的 epoch-0 面可達（KRM-o-c 承載）。KRM-o-a 的正面案＝兩欄同摘後**加回 mac 欄認可 MAC**仍 null（僅 epoch 0 缺席）。
        const stripBoth = tamper32(v2blob32, o => { delete o.mac; delete o.epoch; });
        const stripBothReMac = tamper32(stripBoth, o => { o.mac = blobJson32(v2blob32).mac as string; }); // 兩欄同摘後僅回插 mac（epoch 仍缺）→ floor 前形＝null（mac 在場必驗＋epoch 形檢）
        // (a2) 帶 entries/activeKid 回改的 strip-both（claude 案形：降回輪替前態）——回插 mac 欄（原 mac 對回改後 canonical 必破＝MAC 攔）
        const stripBothLegacy = tamper32(stripBoth, o => { delete o.entries[rotKid32]; o.activeKid = KEYRING_LEGACY_KID; o.mac = blobJson32(v2blob32).mac as string; });
        // (b) 配置態 serialize 無 bump → throw（KRM-n 遺漏面：epoch 缺席恆拋）——v1 緣起首配置態首寫面（0.8.0 N2 校正後語意：v2 緣起 serialize 恆可出——變換即推進）
        const errO = async (f: () => Promise<string>): Promise<string> => { try { await f(); return ''; } catch (x) { return (x as Error).message; } };
        const noBumpRing32 = keyRingAddEntry(ring32, rotKid32, wfNew32); // 無 epoch ring
        const noBumpMsg = await errO(() => serializeKeyRing(noBumpRing32, MAC32, macKey32));
        // (c) 真簽 epoch-0：v2blob 對稱重簽 ep0:（MAC 認可、floor 唯一防線）→ null；同 helper ep3 重簽照過（載體非空轉）。
        //     （epoch ≥1 的重簽降級——如 3→2 同容重簽——parse 照收＝MAC 只綁內容不測降級；該餘窗＝消費端
        //     LS 高水 book 承載（§12 殘餘界線），floor 只殲 <1。3→0/兩欄同摘才是 floor 的齒面。）
        const ep0Sig = await resignBlob32(v2blob32, 0);
        const ep3Sig = await resignBlob32(v2blob32, 3);
        return (await nullV2(stripBothReMac)) && (await nullV2(stripBothLegacy))
          && noBumpMsg === 'ERR_RING_EPOCH_BAD'
          && (await nullV2(ep0Sig)) // floor 唯一防線案（MAC 認可——P4 毒化摘 floor 後本臂翻紅）
          && (await okV2(ep3Sig)); // 載體面：同 helper ep3 重簽照過（案非空轉）
      }));
    // ⑥ 0.8.0 KRM-p..w：macKey 多裝置承載（外審 2026-11-10 N1）＋變換即推進（N2）＋帳號域＋requireMac＋高水 helper
    const kbHex32 = hexToBytes(macKey32);
    const mkKeyObj32 = await importAesGcm(kbHex32, true); // extractable（wrap 族承載；ringMacKeyHexOf 反向面）
    const mkPass32 = 'gate-ring-mac-pass';
    const mkRec32 = generateRecToken();
    const mkIdent32 = 'gate-ring-mac-identity';
    const mkForms32: WrappedForms = {
      ...await wrapNoteKey(TACET, mkKeyObj32, mkPass32),
      wrappedRec: await wrapNoteKeyWithRecToken(TACET, mkKeyObj32, mkRec32, mkIdent32),
    };
    const mkMkCfg32: RingMacConfig = { ...MAC32, macKeyWrapped: mkForms32 };
    const blobMk32 = await serializeKeyRing(r2ep32, mkMkCfg32, macKey32); // 5 欄 v2 blob（mk 承載）
    /** KRM-p：變換即推進（0.8.0 N2 同 epoch 改寫收口——K2a/K2c 殲）。 */
    await A('[32] KRM-p 變換即推進（0.8.0 N2 同 epoch 改寫收口）：帶 epoch(3) ring 經 retire→addEntry（新 kid）→同 kid 冪等覆寫恆自動 +1（3→4→5→6）、serialize 無 bump 恆可出恆帶推進後 epoch＋mac 恆異值（K2a 同 epoch serialize 殲）、parse 帶回推進面；keyRingBumpEpoch 顯式 +1 保留相容（4→5）',
      krm(async () => {
        const bump32 = kr32.keyRingBumpEpoch;
        const t1 = keyRingRetire(r2ep32, KEYRING_LEGACY_KID);
        const t2 = keyRingAddEntry(t1, '0596ea50', wfNew32);
        const t3 = keyRingAddEntry(t2, '0596ea50', { wrapped: wfNew32.wrapped, salt: wfNew32.salt });
        const bA = blobJson32(await serializeKeyRing(t2, MAC32, macKey32));
        const bB = blobJson32(await serializeKeyRing(t3, MAC32, macKey32));
        const pB = await parseKeyRing(await serializeKeyRing(t3, MAC32, macKey32), MAC32, macKey32);
        return typeof bump32 === 'function' && t1.epoch === 4 && t2.epoch === 5 && t3.epoch === 6
          && bA.epoch === 5 && bB.epoch === 6 && bA.mac !== bB.mac
          && !!pB && pB.epoch === 6 && bump32(t1).epoch === 5;
      }));
    /** KRM-q：高水比對 helper（0.8.0 N2 案 2——K2b 重放殲）。 */
    await A('[32] KRM-q 高水比對 helper keyRingMeetsHighWater：incoming null→false（parse 失敗恆拒）；seen null/undefined→首見即信 true（§12 殘餘界線誠實面——非驗證面；undefined＝strict 帳書型別/runtime 態差，R1 MINOR-3）；epoch 較低→拒；同 epoch 異 mac→拒（K2b 重放/對調面殲——高水紀錄需同存 epoch+mac）；同 epoch 同 mac→true（冪等重見）；epoch 較高→true；epoch 形廢（NaN／負數）→false fail-closed；組合面＝parseKeyRing v2 輸出（epoch+mac 帶回）直餵 helper 自洽',
      krm(async () => {
        const p = await parseKeyRing(v2blob32, MAC32, macKey32);
        const m3 = blobJson32(v2blob32).mac as string;
        const seen: RingHighWater = { epoch: 3, mac: m3 };
        return !!p && p.epoch === 3 && typeof p.mac === 'string' && p.mac === m3
          && keyRingMeetsHighWater(null, null) === false && keyRingMeetsHighWater(null, seen) === true
          && keyRingMeetsHighWater(undefined as unknown as RingHighWater | null, seen) === true // R1 MINOR-3：seen undefined 態（strict book[id] 型別非 undefined、runtime 首見恰 undefined——同 null 首見即信）
          && keyRingMeetsHighWater(seen, { epoch: 2, mac: m3 }) === false
          && keyRingMeetsHighWater(seen, { epoch: 3, mac: 'f'.repeat(64) }) === false
          && keyRingMeetsHighWater(seen, { epoch: 3 }) === false
          && keyRingMeetsHighWater(seen, { epoch: 3, mac: m3 }) === true
          && keyRingMeetsHighWater(seen, { epoch: 4, mac: 'f'.repeat(64) }) === true
          && keyRingMeetsHighWater(seen, null) === false
          && keyRingMeetsHighWater({ ...seen, epoch: Number.NaN }, seen) === false
          && keyRingMeetsHighWater(seen, { epoch: Number.NaN, mac: m3 }) === false
          && keyRingMeetsHighWater(seen, { epoch: -1, mac: m3 }) === false
          && keyRingMeetsHighWater({ epoch: p.epoch ?? Number.NaN, mac: p.mac }, seen) === true;
      }));
    /** KRM-r：requireMac（0.8.0 選配——K1e 剝欄降 legacy 面殲）。 */
    await A('[32] KRM-r requireMac（0.8.0 選配；K1e 剝欄回滾殲）：requireMac:true＋legacy blob（無 mac 欄）→ null（降 legacy 面關閉——K1e 殲、key 有無恆同）＋requireMac:true＋v2 blob 照 parse（正常面非空轉）＋未設/false＝0.7.0 行為零變（legacy 照讀 epoch 0——遷移兼容窗契約保留；開啟時機＝消費端遷移裁定）',
      krm(async () => {
        const v1 = await serializeKeyRing(r2ep32);
        const reqCfg: RingMacConfig = { ...MAC32, requireMac: true };
        return (await parseKeyRing(v1, reqCfg)) === null
          && (await parseKeyRing(v1, reqCfg, macKey32)) === null
          && (await parseKeyRing(v2blob32, reqCfg, macKey32)) !== null
          && (await parseKeyRing(v1, MAC32, macKey32))?.epoch === 0
          && (await parseKeyRing(v1, { ...MAC32, requireMac: false }, macKey32))?.epoch === 0;
      }));
    /** KRM-s：帳號域入 MAC 輸入（0.8.0；N1 修法 4——可共享 macKey 後 server 對調兩帳 ring 面收口）。 */
    await A('[32] KRM-s 帳號域入 MAC 輸入（0.8.0）：同 key 同 blob 異帳 → null（對調面收口）；同 ring 同 key 異帳 serialize mac 異值＋v1 兩欄同字面（帳域僅 MAC 輸入域）；帳域形檢：missing／空串／含 \':\'／超 256 字元 → serialize ERR_RING_MAC_ACC_BAD、parse null',
      krm(async () => {
        const accB: RingMacConfig = { ...MAC32, accountId: 'acct-other-gate' };
        const bB64 = await serializeKeyRing(r2ep32, accB, macKey32);
        const oA = blobJson32(v2blob32);
        const oB = blobJson32(bB64);
        const errS = async (cfg: RingMacConfig): Promise<string> => { try { await serializeKeyRing(r2ep32, cfg, macKey32); return ''; } catch (x) { return (x as Error).message; } };
        return (await nullV2(v2blob32, accB)) && (await parseKeyRing(bB64, accB, macKey32)) !== null && (await nullV2(bB64))
          && oA.mac !== oB.mac && JSON.stringify(oA.entries) === JSON.stringify(oB.entries)
          && oA.activeKid === oB.activeKid && oA.epoch === oB.epoch
          && (await errS({ macAad: MAC32.macAad, accountId: undefined as unknown as string })) === 'ERR_RING_MAC_ACC_BAD'
          && (await errS({ ...MAC32, accountId: '' })) === 'ERR_RING_MAC_ACC_BAD'
          && (await errS({ ...MAC32, accountId: 'a:b' })) === 'ERR_RING_MAC_ACC_BAD'
          && (await errS({ ...MAC32, accountId: 'x'.repeat(257) })) === 'ERR_RING_MAC_ACC_BAD'
          && (await serializeKeyRing(r2ep32, { ...MAC32, accountId: 'x'.repeat(256) }, macKey32)).length > 0
          && (await nullV2(v2blob32, { ...MAC32, accountId: 'a:b' }));
      }));
    /** KRM-t：macKey 包裹 mk 欄（0.8.0 N1 方案(1)——雙包面隨 blob 上 server、受 MAC 覆蓋）。 */
    await A('[32] KRM-t macKey 包裹 mk 欄（0.8.0 N1 方案(1)）：serialize 提供 macKeyWrapped（WrappedForms 同構雙包）→ v2 blob 頂層恰 5 欄（v1 兩欄逐字前＋epoch/mac 恆位＋mk 尾欄）＋裝置 A 本地 key 照 parse（mk 欄對讀面為 MAC 覆蓋域）＋mk 入 MAC 承載（同 ring 同 key 異 mk 包裹→mac 異、無 mk 四欄形.mac 又異於兩者）＋同 cfg 恆同字面＋mk 形檢（wrapped/salt 空、wrappedRec 非字串→serialize ERR_RING_MAC_KEY_WRAP_BAD）＋blob mk 形廢→parse null（MAC 前 fail-closed）＋tamper mk 一字元→null',
      krm(async () => {
        const o5 = blobJson32(blobMk32);
        const mk5 = o5.mk as Record<string, unknown>;
        const bAgain = await serializeKeyRing(r2ep32, mkMkCfg32, macKey32);
        const formsAlt = { ...await wrapNoteKey(TACET, mkKeyObj32, 'gate-ring-mac-alt-pass') };
        const bAlt = await serializeKeyRing(r2ep32, { ...MAC32, macKeyWrapped: formsAlt }, macKey32);
        const oNoMk = blobJson32(v2blob32);
        const errS = async (cfg: RingMacConfig): Promise<string> => { try { await serializeKeyRing(r2ep32, cfg, macKey32); return ''; } catch (x) { return (x as Error).message; } };
        return JSON.stringify(Object.keys(o5)) === JSON.stringify(['activeKid', 'entries', 'epoch', 'mac', 'mk'])
          && typeof mk5.wrapped === 'string' && mk5.salt === mkForms32.salt && mk5.wrappedRec === mkForms32.wrappedRec
          && bAgain === blobMk32
          && o5.mac !== blobJson32(bAlt).mac && blobJson32(bAlt).mac !== oNoMk.mac && o5.mac !== oNoMk.mac
          && (await okV2(blobMk32))
          && (await errS({ ...mkMkCfg32, macKeyWrapped: { wrapped: '', salt: 'ff' } })) === 'ERR_RING_MAC_KEY_WRAP_BAD'
          && (await errS({ ...mkMkCfg32, macKeyWrapped: { wrapped: 'jr1w.x', salt: '' } })) === 'ERR_RING_MAC_KEY_WRAP_BAD'
          && (await errS({ ...mkMkCfg32, macKeyWrapped: { wrapped: 'jr1w.x', salt: 'ff', wrappedRec: 42 } as unknown as WrappedForms })) === 'ERR_RING_MAC_KEY_WRAP_BAD'
          && (await nullV2(tamper32(blobMk32, o => { (o.mk as Record<string, unknown>).wrappedRec = 42; })))
          && (await nullV2(tamper32(blobMk32, o => { o.mk = 'not-an-object'; })))
          && (await nullV2(tamper32(blobMk32, o => { delete (o.mk as Record<string, unknown>).wrappedRec; })))
          && (await nullV2(tamper32(blobMk32, o => { const mk = o.mk as Record<string, unknown>; mk.wrapped = String(mk.wrapped).slice(0, -1) + (String(mk.wrapped).endsWith('A') ? 'B' : 'A'); })));
      }));
    /** KRM-u：裝置 B 零本地態解包面（0.8.0「寫出即全裝置可驗」）。 */
    await A('[32] KRM-u 裝置 B 零本地態解包面（0.8.0 寫出即全裝置可驗）：keyRingWrappedMacKey(blob) 讀 mk 欄（形檢 fail-closed、免 cfg）→ 密語腿 unwrapNoteKey→ringMacKeyHexOf→hex64 恆同 macKey 本體→parseKeyRing MAC 驗證成功（本機零 key 態、mac 欄帶回）＋復原腿 unwrapNoteKeyWithRecToken→同 hex64（雙包面恆同本體）＋錯密語→unwrap null→parse（key 缺）→null（KRM-j 面承接）＋keyRingWrappedMacKey 對無 mk v2 blob／非法 b64 → null',
      krm(async () => {
        const wb = keyRingWrappedMacKey(blobMk32);
        if (!wb || wb.wrappedRec === undefined) return false;
        const kPass = await unwrapNoteKey(TACET, wb.wrapped, mkPass32, wb.salt);
        const hexB = kPass ? await ringMacKeyHexOf(kPass) : null;
        const kRec = await unwrapNoteKeyWithRecToken(TACET, wb.wrappedRec, mkRec32, mkIdent32);
        const hexRec = kRec ? await ringMacKeyHexOf(kRec) : null;
        const wrongK = await unwrapNoteKey(TACET, wb.wrapped, 'gate-ring-mac-wrong-pass', wb.salt);
        const pB = hexB ? await parseKeyRing(blobMk32, MAC32, hexB) : null;
        return wb.wrappedRec === mkForms32.wrappedRec && wb.wrapped === mkForms32.wrapped && wb.salt === mkForms32.salt
          && hexB === macKey32 && hexRec === macKey32
          && wrongK === null && (await parseKeyRing(blobMk32, MAC32, undefined)) === null
          && !!pB && pB.epoch === 3 && pB.mac === blobJson32(blobMk32).mac
          && keyRingWrappedMacKey(v2blob32) === null
          && keyRingWrappedMacKey('not-valid-b64!!') === null;
      }));
    /** KRM-v：macKey 原語形（0.8.0——恆 32B getRandomValues；CryptoKey→hex64 轉出）。 */
    await A('[32] KRM-v macKey 原語形（0.8.0）：generateRingMacKey＝32B crypto.getRandomValues hex64（MAC_KEY_RE 同形、兩次≠——單一生成真相）＋ringMacKeyHexOf（extractable AES-GCM 32B→hex64 恆同本體）＋非 32B raw→null＋non-extractable key→null（fail-closed 不拋）＋HKDF importKey throw 態＝hk16.threw 旗獨立記錄（R1 NIT）',
      krm(async () => {
        const g1 = generateRingMacKey();
        const g2 = generateRingMacKey();
        const kb16 = new Uint8Array(16); kb16.fill(7);
        const k16 = await importAesGcm(kb16, true);
        const hk16 = { ok: false, threw: false, nullRes: false }; // throw 態獨立旗（R1 NIT——vacuous-on-throw 消：catch 恆以 hk16.threw 顯形，不再與 null 面併一旗）
        try {
          const hkBase = await crypto.subtle.importKey('raw', kb16 as BufferSource, 'HKDF', false, ['deriveBits']);
          hk16.ok = true;
          hk16.nullRes = (await ringMacKeyHexOf(hkBase)) === null;
        } catch { hk16.threw = true; }
        const neAes = await importAesGcm(kbHex32, false);
        return /^[0-9a-f]{64}$/.test(g1) && /^[0-9a-f]{64}$/.test(g2) && g1 !== g2
          && (await ringMacKeyHexOf(mkKeyObj32)) === macKey32
          && (await ringMacKeyHexOf(k16)) === null
          && (await ringMacKeyHexOf(neAes)) === null
          && (hk16.threw || (hk16.ok && hk16.nullRes));
      }));
    /** KRM-w：換密語重包 re-emission 面（R1 MAJOR-1——同 epoch 重出＝高水恆拒鎖死；修法＝re-emission 必先 keyRingBumpEpoch）。 */
    await A('[32] KRM-w 換密語重包 re-emission 面（R1 MAJOR-1 收口）：真換密語重包（wrapNoteKey 新密語重包 macKeyWrapped 密語包、復原包原樣、macKey 本體不變＝不重簽）→ 未 bump serialize＝同 epoch（3）新 mac blob（canonical 隨 mk 包裹面變、字面恆異既有 blob）＋裝置 B 高水 {3, 既有 mac} 對該 blob＝parse 合法但 keyRingMeetsHighWater 恆 false（首手復現按舊文檔流程的鎖死缺陷形）＋修法面 keyRingBumpEpoch→4→serialize→parse 非 null 且 helper true（推進收口）＋不重簽雙腿（新密語 unwrap→ringMacKeyHexOf 恆同 macKey 本體 hex64；舊密語對新包裹→null）',
      krm(async () => {
        const bumpW = kr32.keyRingBumpEpoch;
        if (typeof bumpW !== 'function') return false;
        const seen32: RingHighWater = { epoch: 3, mac: blobJson32(blobMk32).mac as string }; // 裝置 B 高水紀錄＝既有 mk blob 的 {epoch, mac}
        const rePass = 'gate-ring-mac-repass';
        const rewrap = await wrapNoteKey(TACET, mkKeyObj32, rePass); // 真換密語：macKey 本體同、密語包重包（新 salt/新密文）
        const reCfg: RingMacConfig = { ...mkMkCfg32, macKeyWrapped: { ...rewrap, wrappedRec: mkForms32.wrappedRec } };
        const noBump = await serializeKeyRing(r2ep32, reCfg, macKey32); // 未 bump：同 epoch 3、新 mac（鎖死缺陷形）
        const oNo = blobJson32(noBump);
        const pNo = await parseKeyRing(noBump, MAC32, macKey32);
        const locked = !!pNo && pNo.epoch === 3 && typeof pNo.mac === 'string' && pNo.mac === oNo.mac && oNo.mac !== seen32.mac
          && keyRingMeetsHighWater(seen32, { epoch: pNo.epoch ?? Number.NaN, mac: pNo.mac }) === false; // 同 epoch 異 mac＝裝置 B 恆拒（MAJOR-1 缺陷形 first-hand）
        const bumped = await serializeKeyRing(bumpW(r2ep32), reCfg, macKey32); // 修法面：re-emission 先 bump（3→4）再 serialize
        const oUp = blobJson32(bumped);
        const pUp = await parseKeyRing(bumped, MAC32, macKey32);
        const advanced = !!pUp && pUp.epoch === 4 && oUp.epoch === 4 && typeof pUp.mac === 'string' && pUp.mac === oUp.mac
          && keyRingMeetsHighWater(seen32, { epoch: pUp.epoch ?? Number.NaN, mac: pUp.mac }) === true; // 推進後 book 推得動
        const kNew = await unwrapNoteKey(TACET, rewrap.wrapped, rePass, rewrap.salt);
        const hexNew = kNew ? await ringMacKeyHexOf(kNew) : null; // 不重簽：新密語解包→本體恆同 macKey32
        const oldGone = (await unwrapNoteKey(TACET, rewrap.wrapped, mkPass32, rewrap.salt)) === null; // 換密語後舊密語對新包裹失效
        return oNo.epoch === 3 && noBump !== blobMk32 && locked && advanced && hexNew === macKey32 && oldGone;
      }));
    // ⑤ KRM 毒化（拷貝樹 in-gate，[31] 母型）：外審 #3 四向齒——P1 摘 MAC 驗證呼叫（parseKeyRing 內
    //   `ringMacEqual(o.mac, …)` 唯一行）→ server 竄改 blob 照收＝KRM-c/d/e/f/l 翻紅、KRM-g 照綠
    //   （形檢與 MAC 異面）；P2 摘 epoch 形檢行 → `"3"`/[3] 型別混淆（MAC 照過＝唯一防線）＝KRM-g
    //   翻紅、KRM-c..f/l 照綠（MAC 案群不受形檢針影響＝紅面互斥）；P3 摘 serialize floor 行 →
    //   無 bump 配置態 serialize 照產 epoch-0 blob（KRM-o-b 翻紅、讀面 floor 照綠）；P4 摘 parse
    //   floor 行 → 真簽 epoch-0 v2 blob 照 parse（KRM-o-c 翻紅、MAC/形檢照綠）——floor 雙面齒
    //   （寫/讀分離）；0.8.0 四齒——P5 摘變換即推進（withEpochOf 復原攜帶舊形）→ KRM-p/m 翻紅、P6 摘 MAC 輸入
    //   帳號域 → KRM-s 翻紅、P7 摘 requireMac 臂 → KRM-r 翻紅、P8 摘高水 mac 比對臂 → KRM-q 翻紅（各自異面案照綠
    //   ＝紅綠互斥自證）。錨窗同形嚴格：needle 以「字面唯一」自證（split count ≠ 1＝
    //   ERR_POISON_ANCHOR_DRIFT_32_P* fail-closed throw）。
    //   內層 `--only 32`（秒級——禁全跑內層再撞 600s 帽，[16] 前例）＋POISON_GATE_INNER sentinel
    //   自跳（毒化矩陣載體就緒案照 [31] 形在 inner 態真跑）＋byte-exact 還原（出生即棄樹零殘毒）。
    //   P1..P8 全腿包 try/finally：樹 rmSync 出生即棄（映同檔 J4 毒化還原案形，R1 MINOR-5——copy-tree 殘留面收口）。
    {
      const getBuiltin32 = (id: string): unknown =>
        (globalThis as unknown as { process?: { getBuiltinModule?: (i: string) => unknown } }).process?.getBuiltinModule?.(id);
      const cp32 = getBuiltin32('node:child_process') as { execFileSync?: (cmd: string, args: string[], opts: { cwd: string; encoding: string; stdio: unknown[]; env?: Record<string, string>; timeout?: number }) => string } | undefined;
      const os32 = getBuiltin32('node:os') as { tmpdir?: () => string } | undefined;
      const fs32 = getBuiltin32('node:fs') as {
        rmSync?: (p: string, o?: { recursive: boolean; force: boolean }) => void;
        cpSync?: (a: string, b: string, o?: { recursive: boolean; filter?: (src: string) => boolean }) => void;
        readFileSync?: (p: string, e?: string) => string; writeFileSync?: (p: string, c: string, e?: string) => void;
        mkdtempSync?: (p: string) => string; existsSync?: (p: string) => boolean;
      } | undefined;
      const inner32 = (globalThis as unknown as { process?: { env?: Record<string, string | undefined> } }).process?.env?.POISON_GATE_INNER === '1';
      if (!cp32?.execFileSync || !fs32?.mkdtempSync || !fs32.cpSync || !os32?.tmpdir || inner32) {
        await A('[32] KRM 毒化矩陣載體就緒（node 內建模組在場；內層遞迴由 sentinel 跳過＝正常；缺席＝顯性 FAIL）', inner32, 'env unavailable AND not inner');
      } else {
        const path32 = {
          join: (...parts: string[]): string => parts.join('/').replace(/\/{2,}/g, '/'),
          resolve: (...parts: string[]): string => parts.join('/').replace(/\/\.(?=\/|$)/g, '').replace(/\/{2,}/g, '/'),
        };
        const repoRoot32 = path32.resolve(new URL('.', import.meta.url).pathname, '..'); // repo root 錨定（禁 cwd 依賴）
        const coreNM32 = path32.resolve(new URL('.', import.meta.url).pathname, '../node_modules');
        const gitNMSkip32 = (src: string): boolean => src === '.git' || src.endsWith('/.git') || src.includes('/.git/') || src === 'node_modules' || src.endsWith('/node_modules') || src.includes('/node_modules/');
        const tree32 = fs32.mkdtempSync!(path32.join(os32.tmpdir!(), 'core-poison32-'));
        try {
          fs32.cpSync!(repoRoot32, tree32, { recursive: true, filter: (src: string) => !gitNMSkip32(src) });
          fs32.rmSync!(path32.join(tree32, 'node_modules'), { recursive: true, force: true });
          cp32.execFileSync('ln', ['-s', coreNM32, path32.join(tree32, 'node_modules')], { cwd: tree32, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
          const runGate32 = (only = '32'): { rc: number; out: string } => {
            // 內層 --only 32＝本段快跑（秒級）；POISON_GATE_INNER sentinel＝[16]/[18]/[31]/[32] 遞迴防線
            try { return { rc: 0, out: cp32.execFileSync!('node', ['--experimental-strip-types', 'scripts/verify-core-crypto.ts', '--only', only], { cwd: tree32, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], env: { ...(process as unknown as { env: Record<string, string> }).env, POISON_GATE_INNER: '1' }, timeout: 600000 }) }; }
            catch (e: unknown) { const err = e as { stdout?: string; stderr?: string; status?: number }; return { rc: err.status ?? 1, out: (err.stdout ?? '') + (err.stderr ?? '') }; }
          };
          const pKrm32 = path32.join(tree32, 'src/client/keyring.ts');
          const srcKrm32 = fs32.readFileSync!(pKrm32, 'utf8');
          const redLine32 = (out: string, tag: string): boolean => out.split('\n').some((l: string) => l.includes(tag) && l.trimStart().startsWith('✗'));
          const greenLine32 = (out: string, tag: string): boolean => out.split('\n').some((l: string) => l.includes(tag) && l.trimStart().startsWith('✓'));
          // P1：摘 MAC 驗證呼叫（keyring.ts parseKeyRing 內唯一一行）→ 竄改 blob MAC 攔截消失＝
          //   KRM-c（entries 竄改）/d（activeKid/epoch 竄改）/e（key 錯→本應 null）/f（異域→本應 null）/
          //   l（比對形案——呼叫點本體消失）翻紅；KRM-g 照綠（epoch 形檢不經 ringMacEqual＝異面）。
          const needleP1 = "    if (!ringMacEqual(o.mac, expected)) return null; // MAC 驗證（常數時間形）\n";
          const mutP1 = srcKrm32.split(needleP1).length - 1;
          if (mutP1 !== 1) throw new Error('ERR_POISON_ANCHOR_DRIFT_32_P1: ' + mutP1);
          fs32.writeFileSync!(pKrm32, srcKrm32.split(needleP1).join(''), 'utf8');
          const gP1 = runGate32();
          fs32.writeFileSync!(pKrm32, srcKrm32, 'utf8');
          await A('[32] KRM P1 毒化（MAC 驗證呼叫摘除）→ KRM-c/d/e/f/l 翻紅（竄改攔截消失＝外審 #3 ring 回滾/竄改缺陷形復現；正碼此面全綠）＋KRM-g 照綠（epoch 形檢＝異面）',
            mutP1 === 1 && gP1.rc === 1 && redLine32(gP1.out, '[32] KRM-c') && redLine32(gP1.out, '[32] KRM-d')
            && redLine32(gP1.out, '[32] KRM-e') && redLine32(gP1.out, '[32] KRM-f') && redLine32(gP1.out, '[32] KRM-l')
            && greenLine32(gP1.out, '[32] KRM-g'), 'mut=' + mutP1 + ' rc=' + gP1.rc);
          // P2：摘 epoch 形檢行 → `"3"`/[3] 字串化同 `ep3:`、MAC 照過＝型別混淆唯一防線消失＝KRM-g 翻紅；
          //   MAC 案群（c..f/l——全以 tamper32 改 v2 blob，epoch 值恆合法整數）照綠＝紅面互斥。
          const needleP2 = '    if (!isRingEpoch(o.epoch)) return null; // epoch 形檢（安全非負整數——"3"/[3] 字串化同 `ep3:` 的型別混淆面唯一防線）\n';
          const mutP2 = srcKrm32.split(needleP2).length - 1;
          if (mutP2 !== 1) throw new Error('ERR_POISON_ANCHOR_DRIFT_32_P2: ' + mutP2);
          fs32.writeFileSync!(pKrm32, srcKrm32.split(needleP2).join(''), 'utf8');
          const gP2 = runGate32();
          fs32.writeFileSync!(pKrm32, srcKrm32, 'utf8');
          await A('[32] KRM P2 毒化（epoch 形檢摘除）→ KRM-g 翻紅（"3"/[3] 型別混淆唯一防線消失＝外審 #3 欺騙讀端面復現）＋KRM-c 照綠（MAC 案群不受形檢針影響——紅面互斥自證）',
            mutP2 === 1 && gP2.rc === 1 && redLine32(gP2.out, '[32] KRM-g') && greenLine32(gP2.out, '[32] KRM-c'), 'mut=' + mutP2 + ' rc=' + gP2.rc);
          // P3：摘 serialize floor（`epoch < 1` 判準行 elide）→ 配置態無 bump serialize 照產 epoch-0/負值 blob
          //   ＝KRM-o-b 翻紅（throw 面消失）；KRM-o-a/c/d 照綠（讀面 floor 恆在＝異面——紅綠互斥自證：寫面齒不遮讀面齒）。
          const needleP3 = "    if (!isRingEpoch(epoch) || epoch < 1) throw new Error('ERR_RING_EPOCH_BAD'); // epoch floor（r2 MAJOR-1：配置態 epoch 缺席/<1 恆拋——「epoch ≥ 1 ⇔ MAC 已驗」不變式；遞增＝變換即推進/keyRingBumpEpoch、腐敗值攜原值恆拋＝禁靜默代值，R1 NIT）\n";
          const mutP3 = srcKrm32.split(needleP3).length - 1;
          if (mutP3 !== 1) throw new Error('ERR_POISON_ANCHOR_DRIFT_32_P3: ' + mutP3);
          fs32.writeFileSync!(pKrm32, srcKrm32.split(needleP3).join(''), 'utf8');
          const gP3 = runGate32();
          fs32.writeFileSync!(pKrm32, srcKrm32, 'utf8');
          await A('[32] KRM P3 毒化（serialize floor 摘除）→ KRM-o-b 翻紅（無 bump serialize 照產 epoch-0 blob＝寫面 floor 消失）＋KRM-o-a/c 照綠（讀面 floor 恆在——寫/讀齒分離互證）',
            mutP3 === 1 && gP3.rc === 1 && redLine32(gP3.out, '[32] KRM-o') && greenLine32(gP3.out, '[32] KRM-g') && greenLine32(gP3.out, '[32] KRM-c'), 'mut=' + mutP3 + ' rc=' + gP3.rc);
          // P4：摘 parse floor（`o.epoch < 1` 判準行 elide）→ 真簽 epoch-0 v2 blob（KRM-o-c gate 側 HKDF→HMAC 重簽、
          //   MAC 認可）照 parse ＝r2 MAJOR-1 indistinguishable 面復現（KRM-o 翻紅）；KRM-c 照綠＋KRM-g 照綠（MAC/形檢異面）。
          const needleP4 = '    if (o.epoch < 1) return null; // epoch floor（r2 MAJOR-1：v2 面 epoch ≥ 1 ⇔ MAC 已驗——epoch-0 恆 null，與 legacy face（恆 epoch 0）自然可分辨）\n';
          const mutP4 = srcKrm32.split(needleP4).length - 1;
          if (mutP4 !== 1) throw new Error('ERR_POISON_ANCHOR_DRIFT_32_P4: ' + mutP4);
          fs32.writeFileSync!(pKrm32, srcKrm32.split(needleP4).join(''), 'utf8');
          const gP4 = runGate32();
          fs32.writeFileSync!(pKrm32, srcKrm32, 'utf8');
          await A('[32] KRM P4 毒化（parse floor 摘除）→ KRM-o 翻紅（真簽 epoch-0 v2 blob 照 parse＝r2 MAJOR-1 indistinguishable 面復現；floor 為唯一防線——非 stub 重簽載體）＋KRM-c 照綠＋KRM-g 照綠（MAC/形檢異面——紅綠互斥自證）',
            mutP4 === 1 && gP4.rc === 1 && redLine32(gP4.out, '[32] KRM-o') && greenLine32(gP4.out, '[32] KRM-c') && greenLine32(gP4.out, '[32] KRM-g'), 'mut=' + mutP4 + ' rc=' + gP4.rc);
          // P5：摘變換即推進（withEpochOf 自增段復原 0.7.0 攜帶舊形）→ 帶 epoch ring 變換恆同 epoch
          //   ＝KRM-p／KRM-m 翻紅（語意反轉——N2 缺陷形復現）；v1 face（KRM-a）零動＝照綠（紅綠互斥）。
          const needleP5 = "  if (src.epoch === undefined) return out; // v1 形零漂移（epoch 缺席變換後仍無 epoch 鍵）\n  out.epoch = isRingEpoch(src.epoch) ? src.epoch + 1 : src.epoch; // 變換即推進（0.8.0 N2）：K2a/K2c 同 epoch serialize 殲；腐敗 epoch 攜原值＝serialize floor 恆拋（R1 MINOR-2——「禁靜默代值」）";
          const mutP5 = srcKrm32.split(needleP5).length - 1;
          if (mutP5 !== 1) throw new Error('ERR_POISON_ANCHOR_DRIFT_32_P5: ' + mutP5);
          fs32.writeFileSync!(pKrm32, srcKrm32.split(needleP5).join("  if (src.epoch !== undefined) out.epoch = src.epoch; // 攜帶不自增（0.7.0 舊形）"), 'utf8');
          const gP5 = runGate32();
          fs32.writeFileSync!(pKrm32, srcKrm32, 'utf8');
          await A('[32] KRM P5 毒化（變換即推進摘除→0.7.0 攜帶舊形）→ KRM-p／KRM-m 翻紅（同 epoch 改寫面復活＝外審 N2 缺陷形復現；正碼此面全綠）＋KRM-a 照綠（v1 face 不讀 epoch＝毒化恰斷 v2 語意）',
            mutP5 === 1 && gP5.rc === 1 && redLine32(gP5.out, '[32] KRM-p') && redLine32(gP5.out, '[32] KRM-m')
            && greenLine32(gP5.out, '[32] KRM-a'), 'mut=' + mutP5 + ' rc=' + gP5.rc);
          // P6：摘帳號域拼接（MAC 輸入 acc 段回舊形）→ 同 key 異帳 MAC 恆同值＝KRM-s 翻紅（N1 修法 4 齒）；
          //   MAC 案群（c——兩側同步重算）照綠＝自洽毒化（serialize/parse 同失去 acc 段＝互斥自證）。
          const needleP6 = "te.encode('ep' + epoch + ':' + macCfg.accountId + ':' + canonical) as BufferSource";
          const mutP6 = srcKrm32.split(needleP6).length - 1;
          if (mutP6 !== 1) throw new Error('ERR_POISON_ANCHOR_DRIFT_32_P6: ' + mutP6);
          fs32.writeFileSync!(pKrm32, srcKrm32.split(needleP6).join("te.encode('ep' + epoch + ':' + canonical) as BufferSource"), 'utf8');
          const gP6 = runGate32();
          fs32.writeFileSync!(pKrm32, srcKrm32, 'utf8');
          await A('[32] KRM P6 毒化（MAC 輸入帳號域摘除）→ KRM-s 翻紅（同 key 異帳 MAC 恆異值面失＝外審 N1 修法 4 齒；正碼此面全綠）＋KRM-c 照綠（entries 竄改攔截恆在＝MAC 案群照綠——紅綠互斥自證）',
            mutP6 === 1 && gP6.rc === 1 && redLine32(gP6.out, '[32] KRM-s') && greenLine32(gP6.out, '[32] KRM-c'), 'mut=' + mutP6 + ' rc=' + gP6.rc);
          // P7：摘 requireMac 臂（parse legacy face 恆照讀）→ requireMac:true＋legacy blob 復活照收＝KRM-r 翻紅（K1e 面復活）。
          const needleP7 = "      if (macCfg.requireMac === true) return null; // requireMac（0.8.0）：legacy blob（無 mac 欄）恆拒——K1e 剝欄回滾殲（開啟時機＝消費端遷移完成裁定）";
          const mutP7 = srcKrm32.split(needleP7).length - 1;
          if (mutP7 !== 1) throw new Error('ERR_POISON_ANCHOR_DRIFT_32_P7: ' + mutP7);
          fs32.writeFileSync!(pKrm32, srcKrm32.split(needleP7).join(''), 'utf8');
          const gP7 = runGate32();
          fs32.writeFileSync!(pKrm32, srcKrm32, 'utf8');
          await A('[32] KRM P7 毒化（requireMac 臂摘除）→ KRM-r 翻紅（legacy face 復活照收＝K1e 剝欄回滾面復活；正碼此面全綠）＋KRM-s 照綠（帳號域面恆在——紅綠互斥自證）',
            mutP7 === 1 && gP7.rc === 1 && redLine32(gP7.out, '[32] KRM-r') && greenLine32(gP7.out, '[32] KRM-s'), 'mut=' + mutP7 + ' rc=' + gP7.rc);
          // P8：摘高水 mac 比對臂（同 epoch 異 mac 放行）→ KRM-q 翻紅（K2b 重放殲齒失）；
          //   requireMac 面恆在＝KRM-r 照綠（異面互斥）。
          const needleP8 = "  if (incoming.epoch === seen.epoch && incoming.mac !== seen.mac) return false; // 同 epoch 異 mac＝分叉/改寫（K2b 殲——高水紀錄需同存 mac）";
          const mutP8 = srcKrm32.split(needleP8).length - 1;
          if (mutP8 !== 1) throw new Error('ERR_POISON_ANCHOR_DRIFT_32_P8: ' + mutP8);
          fs32.writeFileSync!(pKrm32, srcKrm32.split(needleP8).join(''), 'utf8');
          const gP8 = runGate32();
          fs32.writeFileSync!(pKrm32, srcKrm32, 'utf8');
          await A('[32] KRM P8 毒化（高水 mac 比對臂摘除）→ KRM-q 翻紅（同 epoch 異 mac 放行＝K2b 重放面復活；正碼此面全綠）＋KRM-r 照綠（requireMac 面恆在——紅綠互斥自證）',
            mutP8 === 1 && gP8.rc === 1 && redLine32(gP8.out, '[32] KRM-q') && greenLine32(gP8.out, '[32] KRM-r'), 'mut=' + mutP8 + ' rc=' + gP8.rc);
          const restoredK32 = fs32.readFileSync!(pKrm32, 'utf8') === srcKrm32;
          fs32.rmSync!(tree32, { recursive: true, force: true });
          await A('[32] KRM 毒化還原 byte-exact＋樹出生即棄（P1–P8 腿 try/finally 補齊——J4 毒化還原案同形：每棵出生即棄、殘毒樹零留存，R1 MINOR-5）',
            restoredK32 && !fs32.existsSync!(tree32));
        } finally {
          fs32.rmSync!(tree32, { recursive: true, force: true }); // 幂等兜底：任一腿 ANCHOR_DRIFT throw／閘 rc 異常路徑也清樹（R1 MINOR-5）
        }
      }
    }
  }
  // ⑤ jr2p. pinlock2（§7.1 J3 併案）
  await A('[32] pinlock2 參數凍結（§7.1 fast 檔）：PINLOCK2_MEMORY_KIB=262144（256MiB）/t=1/p=1＝PINLOCK2_KAT 同源＋verifyPinLock2KatProd 真原語重推導＝凍結值',
    PINLOCK2_MEMORY_KIB === 262144 && PINLOCK2_KAT.memoryKib === 262144 && PINLOCK2_KAT.iterations === 1 && PINLOCK2_KAT.parallelism === 1
    && (await verifyPinLock2KatProd()));
  const p2blob = await wrapNoteKeyPinLock2(PINLOCK, heldKey, pinD);
  await A('[32] jr2p. 包裹面：前綴 jr2p.＋payload 嚴格 108B（salt-embedded 同 jr1p.）＋unwrap 同 PIN 解回同鑰（extractable 鐵律 1）',
    p2blob.startsWith('jr2p.') && modB64.length > 0 && unb64Mod(p2blob.slice(5)).length === 108
    && (await (async () => { const u = await unwrapNoteKeyPinLock2(PINLOCK, p2blob, pinD); return u.upgraded === false && (await raw32(u.key)) === origRaw; })()));
  await A('[32] jr2p. 解鎖 fail-closed：錯 PIN → null／空 PIN → null／PIN 正規化等價（全形＋大小寫）',
    (await unwrapNoteKeyPinLock2(PINLOCK, p2blob, '999999')).key === null
    && (await unwrapNoteKeyPinLock2(PINLOCK, p2blob, '  ')).key === null
    && (await unwrapNoteKeyPinLock2(PINLOCK, p2blob, ' ２５８０ＡＢ ')).key !== null);
  await A('[32] 前綴分派（§7.1 讀舊寫新）：jr1p. blob → 回落路徑＋upgraded=true（rewrap 觸發面；同 PIN）；jr2p. blob GCM 失敗不試 jr1p.（junk 截斷 → null）',
    (async () => {
      const p1 = await wrapNoteKeyPinLock(PINLOCK, heldKey, pinD);
      const u1 = await unwrapNoteKeyPinLock2(PINLOCK, p1, pinD);
      const junkP2 = p2blob.slice(0, 8) + 'AAAAAAAAAAAAAAAA';
      return u1.upgraded === true && (await raw32(u1.key)) === origRaw
        && (await unwrapNoteKeyPinLock2(PINLOCK, junkP2, pinD)).key === null;
    })());
  await A('[32] rewrap 動線（§7.1 r4）：jr1p. 命中 → 同 PIN 重包 jr2p. → 新 blob 解回同鑰＋二次解鎖 upgraded=false（重包成功即止——冪等面自足）',
    (async () => {
      const p1 = await wrapNoteKeyPinLock(PINLOCK, heldKey, pinD);
      const hit = await unwrapNoteKeyPinLock2(PINLOCK, p1, pinD);
      if (hit.key === null || !hit.upgraded) return false;
      const rewrap = await wrapNoteKeyPinLock2(PINLOCK, hit.key, pinD);
      const u2 = await unwrapNoteKeyPinLock2(PINLOCK, rewrap, pinD);
      return rewrap.startsWith('jr2p.') && u2.upgraded === false && (await raw32(u2.key)) === origRaw;
    })());
  await A('[32] pinLock2 未配置面（兄弟 fork 選配律）：wrap → ERR_PINLOCK2_NOT_CONFIGURED；jr1p. blob unwrap 照走但 upgraded=false（無升級路徑不給會 throw 的觸發面）；isPinLockWrap2 恆 false',
    (async () => {
      const bare = { pinLock: 'jr1p.', pinLockSaltPrefix: PINLOCK.pinLockSaltPrefix, pinLockAad: PINLOCK.pinLockAad };
      let e = ''; try { await wrapNoteKeyPinLock2(bare, heldKey, pinD); } catch (x) { e = (x as Error).message; }
      const p1 = await wrapNoteKeyPinLock(PINLOCK, heldKey, pinD);
      const u1 = await unwrapNoteKeyPinLock2(bare, p1, pinD);
      return e === 'ERR_PINLOCK2_NOT_CONFIGURED' && u1.key !== null && u1.upgraded === false
        && isPinLockWrap2(p2blob, bare) === false && isPinLockWrap2(p2blob, PINLOCK) === true;
    })());
  // ⑤b jr3p. 降參檔 pinlock（2026-12 參數重談 re-scope；§7.1 參數凍結律「改參數＝換新前綴」實作面——
  //     降參動機＝jr2p. 256MiB 實測 CPU 6x 解鎖中位 4862ms＞2s 帽；64MiB/t=1/p=1 實測 1201/1261ms）
  await A('[32] pinlock3 參數凍結（2026-12 參數重談 降參檔）：PINLOCK3_MEMORY_KIB=65536（64MiB）/t=1/p=1＝PINLOCK3_KAT 同源＋verifyPinLock3KatProd 真原語重推導＝凍結值',
    PINLOCK3_MEMORY_KIB === 65536 && PINLOCK3_KAT.memoryKib === 65536 && PINLOCK3_KAT.iterations === 1 && PINLOCK3_KAT.parallelism === 1
    && (await verifyPinLock3KatProd()));
  const p3blob = await wrapNoteKeyPinLock3(PINLOCK, heldKey, pinD);
  await A('[32] jr3p. 包裹面：前綴 jr3p.＋payload 嚴格 108B（salt-embedded 同 jr1p.）＋unwrap 同 PIN 解回同鑰（extractable 鐵律 1）＋upgraded=false',
    p3blob.startsWith('jr3p.') && unb64Mod(p3blob.slice(5)).length === 108
    && (await (async () => { const u = await unwrapNoteKeyPinLock3(PINLOCK, p3blob, pinD); return u.upgraded === false && (await raw32(u.key)) === origRaw; })()));
  await A('[32] jr3p. 解鎖 fail-closed：錯 PIN → null／空 PIN → null／PIN 正規化等價（全形＋大小寫）',
    (await unwrapNoteKeyPinLock3(PINLOCK, p3blob, '999999')).key === null
    && (await unwrapNoteKeyPinLock3(PINLOCK, p3blob, '  ')).key === null
    && (await unwrapNoteKeyPinLock3(PINLOCK, p3blob, ' ２５８０ＡＢ ')).key !== null);
  await A('[32] jr3p. 前綴分派（讀舊寫新）：jr1p. blob → upgraded=true（rewrap 觸發面）；jr2p. blob → 舊檔讀取（key 非 null、upgraded=false 不觸發二段跳——零存量 defensive 面）；junk → null',
    (async () => {
      const p1 = await wrapNoteKeyPinLock(PINLOCK, heldKey, pinD);
      const u1 = await unwrapNoteKeyPinLock3(PINLOCK, p1, pinD);
      const p2 = await wrapNoteKeyPinLock2(PINLOCK, heldKey, pinD);
      const u2 = await unwrapNoteKeyPinLock3(PINLOCK, p2, pinD);
      const junkP3 = p3blob.slice(0, 8) + 'AAAAAAAAAAAAAAAA';
      return u1.upgraded === true && (await raw32(u1.key)) === origRaw
        && u2.key !== null && u2.upgraded === false
        && (await unwrapNoteKeyPinLock3(PINLOCK, junkP3, pinD)).key === null;
    })());
  await A('[32] jr3p. rewrap 動線：jr1p. 命中 → 同 PIN 重包 jr3p. → 新 blob 解回同鑰＋二次解鎖 upgraded=false（重包成功即止）',
    (async () => {
      const p1 = await wrapNoteKeyPinLock(PINLOCK, heldKey, pinD);
      const hit = await unwrapNoteKeyPinLock3(PINLOCK, p1, pinD);
      if (hit.key === null || !hit.upgraded) return false;
      const rewrap = await wrapNoteKeyPinLock3(PINLOCK, hit.key, pinD);
      const u2 = await unwrapNoteKeyPinLock3(PINLOCK, rewrap, pinD);
      return rewrap.startsWith('jr3p.') && u2.upgraded === false && (await raw32(u2.key)) === origRaw;
    })());
  await A('[32] pinLock3 未配置面（兄弟 fork 選配律）：wrap → ERR_PINLOCK3_NOT_CONFIGURED；jr1p. blob unwrap 照走但 upgraded=false；isPinLockWrap3 恆 false',
    (async () => {
      const bare = { pinLock: 'jr1p.', pinLockSaltPrefix: PINLOCK.pinLockSaltPrefix, pinLockAad: PINLOCK.pinLockAad };
      let e = ''; try { await wrapNoteKeyPinLock3(bare, heldKey, pinD); } catch (x) { e = (x as Error).message; }
      const p1 = await wrapNoteKeyPinLock(PINLOCK, heldKey, pinD);
      const u1 = await unwrapNoteKeyPinLock3(bare, p1, pinD);
      return e === 'ERR_PINLOCK3_NOT_CONFIGURED' && u1.key !== null && u1.upgraded === false
        && isPinLockWrap3(p3blob, bare) === false && isPinLockWrap3(p3blob, PINLOCK) === true;
    })());
  // ⑥ jr2q.（WebAuthn PRF 形 pinlock，rotation-design §7.3 定稿；R7a 併案）——原語簽名吃 prfOutput 參數（32B）；
  //    WebAuthn glue 不進 node KAT（R7b 接線卡）——合成面以注入 prfOutput 釘 KAT。opt-in 鐵律＝pinLockPrf
  //    未配置整面退場（未配置也拒 jr2q. blob）。毒化三向 Q1–Q3＝直載形（拷貝樹 import＋cache-buster；
  //    無 gate 再執行＝無遞迴面——J4/23 母型）。
  const PINLOCKPRF: PinLockConfig = { pinLock: 'jr1p.', pinLock2: 'jr2p.', pinLockSaltPrefix: PINLOCK.pinLockSaltPrefix, pinLockAad: PINLOCK.pinLockAad, pinLockPrf: 'jr2q.' };
  const prfOutQ = hexToBytes(PINLOCKPRF_KAT.prfOutput);
  await A('[32] jr2q. 合成面（§7.3 :247 定稿＝KEK 兩腿合成）：PINLOCKPRF_KAT 參數案（prfOutput \'11\'×32＋pinSalt 面＝PINLOCK2_KAT 同形 \'tacet-pinlock-v1:\'+16B 0x00＋Argon 腿承襲 PINLOCK2_* 檔位 262144/1/1）＋verifyPinLockPrfKatProd 真原語重推導＝凍結值',
    PINLOCKPRF_KAT.memoryKib === PINLOCK2_MEMORY_KIB && PINLOCKPRF_KAT.iterations === PINLOCK2_ITERATIONS && PINLOCKPRF_KAT.parallelism === PINLOCK2_PARALLELISM
    && PINLOCKPRF_KAT.prfOutput === '11'.repeat(32) && PINLOCKPRF_KAT.pinSaltPrefix + PINLOCKPRF_KAT.pinSaltHex === PINLOCK2_KAT.salt
    && PINLOCKPRF_KAT.prefix === 'jr2q.' && (await verifyPinLockPrfKatProd()));
  const blobPrf = await wrapNoteKeyPinLockPrf(PINLOCKPRF, prfOutQ, heldKey, pinD);
  await A('[32] jr2q. 包裹面：前綴 jr2q.＋payload 嚴格 108B（salt-embedded 同 jr2p.）＋wrap→unwrap 同 PIN/同 prfOutput 解回同鑰（extractable 鐵律 1）',
    blobPrf.startsWith('jr2q.') && unb64Mod(blobPrf.slice(5)).length === 108
    && (await (async () => { const u = await unwrapNoteKeyPinLockPrf(PINLOCKPRF, blobPrf, prfOutQ, pinD); return u !== null && (await raw32(u)) === origRaw; })()));
  await A('[32] jr2q. fail-closed：prfOutput 33B wrap 拒（ERR_PINLOCKPRF_OUTPUT_BAD）/33B unwrap null／prfOutput 異 → null／他人 PIN → null／junk 截斷 → null',
    (async () => {
      const prfBad = new Uint8Array(33).fill(0x11);
      let e = ''; try { await wrapNoteKeyPinLockPrf(PINLOCKPRF, prfBad, heldKey, pinD); } catch (x) { e = (x as Error).message; }
      return e === 'ERR_PINLOCKPRF_OUTPUT_BAD'
        && (await unwrapNoteKeyPinLockPrf(PINLOCKPRF, blobPrf, prfBad, pinD)) === null
        && (await unwrapNoteKeyPinLockPrf(PINLOCKPRF, blobPrf, new Uint8Array(32).fill(0x22), pinD)) === null
        && (await unwrapNoteKeyPinLockPrf(PINLOCKPRF, blobPrf, prfOutQ, '999999')) === null
        && (await unwrapNoteKeyPinLockPrf(PINLOCKPRF, blobPrf.slice(0, 8) + 'AAAAAAAAAAAAAAAA', prfOutQ, pinD)) === null;
    })());
  await A('[32] pinLockPrf 未配置面（opt-in 鐵律 §7.3 :252）：wrap → ERR_PINLOCKPRF_NOT_CONFIGURED；unwrap → null；isPinLockWrapPrf 恆 false（未配置也拒 jr2q. blob＝帶內版本化律同源）',
    (async () => {
      const barePrf = { pinLock: 'jr1p.', pinLockSaltPrefix: PINLOCK.pinLockSaltPrefix, pinLockAad: PINLOCK.pinLockAad };
      let e = ''; try { await wrapNoteKeyPinLockPrf(barePrf, prfOutQ, heldKey, pinD); } catch (x) { e = (x as Error).message; }
      return e === 'ERR_PINLOCKPRF_NOT_CONFIGURED' && (await unwrapNoteKeyPinLockPrf(barePrf, blobPrf, prfOutQ, pinD)) === null
        && isPinLockWrapPrf(blobPrf, barePrf) === false && isPinLockWrapPrf(blobPrf, PINLOCKPRF) === true;
    })());
  // 毒化三向（直載形）：拷貝樹 src/client 全樹＋cache-buster import——無 gate 再執行（J4 母型）；還原 byte-exact＋出生即棄。
  {
    const getBuiltinPrf = (id: string): unknown =>
      (globalThis as unknown as { process?: { getBuiltinModule?: (i: string) => unknown } }).process?.getBuiltinModule?.(id);
    const fsPrf = getBuiltinPrf('node:fs') as {
      mkdtempSync?: (p: string) => string;
      cpSync?: (a: string | URL, b: string, o?: { recursive: boolean }) => void;
      existsSync?: (p: string) => boolean;
      readFileSync?: (p: string | URL, e: string) => string;
      writeFileSync?: (p: string, s: string, e: string) => void;
      rmSync?: (p: string, o?: unknown) => void;
    } | undefined;
    const pathPrf = getBuiltinPrf('node:path') as { join?: (...p: string[]) => string } | undefined;
    const osPrf = getBuiltinPrf('node:os') as { tmpdir?: () => string } | undefined;
    const urlPrf = getBuiltinPrf('node:url') as { pathToFileURL?: (p: string) => { href: string } } | undefined;
    if (!fsPrf?.mkdtempSync || !fsPrf.cpSync || !fsPrf.existsSync || !fsPrf.readFileSync || !fsPrf.writeFileSync || !fsPrf.rmSync || !pathPrf?.join || !osPrf?.tmpdir || !urlPrf?.pathToFileURL) {
      // 原語缺席環境＝顯性 FAIL 行（非 silent true——[32] J4 同形）
      await A('[32] jr2q. 毒化面（原語缺席環境）＝顯性 FAIL 行，毒化證據缺席顯形非 silent true', false, 'node fs/path/os/url 原語缺席');
    } else {
      const pkgRootPrf = new URL('../', import.meta.url);
      const treePrf = fsPrf.mkdtempSync(pathPrf.join(osPrf.tmpdir(), 't32-pinlockprf-'));
      let restoredPrf = false;
      try {
        fsPrf.cpSync(new URL('src/client/', pkgRootPrf), pathPrf.join(treePrf, 'src/client'), { recursive: true });
        const pPinPrf = pathPrf.join(treePrf, 'src/client/pinlock.ts');
        const srcPinPrf = fsPrf.readFileSync(new URL('src/client/pinlock.ts', pkgRootPrf), 'utf8');
        const pristinePrf = (await import(urlPrf.pathToFileURL(pPinPrf).href + '?prf0')) as unknown as { verifyPinLockPrfKatProd: typeof verifyPinLockPrfKatProd };
        await A('[32] jr2q. 毒化樹拷貝：src/client 全樹在場（pinlock.ts＋Argon 腿依賴鏈 note-crypto.ts／argon2.ts／vendor）byte-exact＋pristine KAT 照綠（紅綠互斥自證基準）',
          fsPrf.existsSync(pPinPrf) && fsPrf.existsSync(pathPrf.join(treePrf, 'src/client/note-crypto.ts')) && fsPrf.existsSync(pathPrf.join(treePrf, 'src/client/argon2.ts'))
          && fsPrf.readFileSync(pPinPrf, 'utf8') === srcPinPrf && (await pristinePrf.verifyPinLockPrfKatProd()));
        // Q1：HKDF 合成中段鹽面摘除（hex(pinSalt)→''）→ KAT 翻紅（roundtrip 毒後自洽面不在此跑＝KAT 恆獨立承載）。
        const needleQ1 = "      salt: new TextEncoder().encode(toHex(pinSalt)) as BufferSource,";
        const mutQ1 = srcPinPrf.split(needleQ1).length - 1;
        if (mutQ1 !== 1) throw new Error('ERR_POISON_ANCHOR_DRIFT_32_Q1: ' + mutQ1);
        fsPrf.writeFileSync(pPinPrf, srcPinPrf.split(needleQ1).join("      salt: new TextEncoder().encode('') as BufferSource,"), 'utf8');
        const modQ1 = (await import(urlPrf.pathToFileURL(pPinPrf).href + '?prf1')) as unknown as { verifyPinLockPrfKatProd: typeof verifyPinLockPrfKatProd };
        fsPrf.writeFileSync(pPinPrf, srcPinPrf, 'utf8');
        await A('[32] jr2q. 毒化 Q1（HKDF 鹽面摘除）→ KAT 翻紅（designated；pristine 照綠互證）', (await modQ1.verifyPinLockPrfKatProd()) === false);
        // Q2：Argon2id 腿常數化摘除（合成腿直接歸零）→ KAT 翻紅（兩腿各自獨立承載於 KAT）。
        const needleQ2 = '  const argonRaw = await deriveArgon2id(pinNorm, new TextEncoder().encode(pinLockSaltPrefix + toHex(pinSalt)), PINLOCK2_MEMORY_KIB, PINLOCK2_ITERATIONS, PINLOCK2_PARALLELISM);';
        const mutQ2 = srcPinPrf.split(needleQ2).length - 1;
        if (mutQ2 !== 1) throw new Error('ERR_POISON_ANCHOR_DRIFT_32_Q2: ' + mutQ2);
        fsPrf.writeFileSync(pPinPrf, srcPinPrf.split(needleQ2).join('  const argonRaw = new Uint8Array(32); void pinNorm;'), 'utf8');
        const modQ2 = (await import(urlPrf.pathToFileURL(pPinPrf).href + '?prf2')) as unknown as { verifyPinLockPrfKatProd: typeof verifyPinLockPrfKatProd };
        fsPrf.writeFileSync(pPinPrf, srcPinPrf, 'utf8');
        await A('[32] jr2q. 毒化 Q2（Argon2id 腿常數化摘除）→ KAT 翻紅（designated；pristine 照綠互證）', (await modQ2.verifyPinLockPrfKatProd()) === false);
        // Q3：pinLockPrf 選配欄判準摘除（wrap 守衛首臂）→ 未配置面真 flip（毒後 wrap 成功產 jr2q. blob）。
        const needleQ3 = "  if (!cfg.pinLockPrf || !cfg.pinLockSaltPrefix || !cfg.pinLockAad) throw new Error('ERR_PINLOCKPRF_NOT_CONFIGURED');";
        const mutQ3 = srcPinPrf.split(needleQ3).length - 1;
        if (mutQ3 !== 1) throw new Error('ERR_POISON_ANCHOR_DRIFT_32_Q3: ' + mutQ3);
        fsPrf.writeFileSync(pPinPrf, srcPinPrf.split(needleQ3).join("  if (!cfg.pinLockSaltPrefix || !cfg.pinLockAad) throw new Error('ERR_PINLOCKPRF_NOT_CONFIGURED');"), 'utf8');
        const modQ3 = (await import(urlPrf.pathToFileURL(pPinPrf).href + '?prf3')) as unknown as { wrapNoteKeyPinLockPrf: typeof wrapNoteKeyPinLockPrf };
        const barePrfQ = { pinLock: 'jr1p.', pinLockSaltPrefix: PINLOCK.pinLockSaltPrefix, pinLockAad: PINLOCK.pinLockAad };
        let threwQ3 = ''; let flippedPrf = '';
        try { flippedPrf = await modQ3.wrapNoteKeyPinLockPrf(barePrfQ, prfOutQ, heldKey, pinD); } catch (x) { threwQ3 = (x as Error).message; }
        await A('[32] jr2q. 毒化 Q3（pinLockPrf 判準摘除）→ 未配置面翻紅（designated：毒後 wrap 拋面消失＝blob 產出面非空——毒後前綴欄為字面 undefined 嫁接、非 jr2q. 字面，wrap 成功本身即翻面；pristine 同參數拋 ERR_PINLOCKPRF_NOT_CONFIGURED——正碼拋面互證）',
          threwQ3 === '' && flippedPrf.length > 0);
        fsPrf.writeFileSync(pPinPrf, srcPinPrf, 'utf8');
        restoredPrf = fsPrf.readFileSync(pPinPrf, 'utf8') === srcPinPrf;
      } finally {
        fsPrf.rmSync(treePrf, { recursive: true, force: true }); // 幂等兜底：任一腿 ANCHOR_DRIFT throw 路徑也清樹（R1 MINOR-5）
      }
      await A('[32] jr2q. 毒化還原 byte-exact＋樹出生即棄（Q1–Q3 腿 try/finally 補齊——J4 毒化還原案同形：殘毒樹零留存）',
        restoredPrf && !fsPrf.existsSync(treePrf));
    }
  }
  // ⑧ jr2r.（單因子 PRF 形 pinlock；2026-11-11 用戶裁定 (a)：PIN 恆可跳過）——純 PRF 兩 32B 腿
  //    （ikm=prfOutput[32]→KEK 32B；無 pin 參數）；同家族 payload 108B（鹽內嵌）。安全降級為用戶明示裁定
  //    （誠實降級由 app i18n 承載）；PIN 鏈（jr1p./jr2p.）恆在後備＝glue 層回落，本原語不承載。
  //    毒化三向 S1–S3＝直載形（拷貝樹 import＋cache-buster；無 gate 再執行＝無遞迴面——J4 母型）。
  const PINLOCKPRS: PinLockConfig = { pinLock: 'jr1p.', pinLock2: 'jr2p.', pinLockSaltPrefix: PINLOCK.pinLockSaltPrefix, pinLockAad: PINLOCK.pinLockAad, pinLockPrf: 'jr2q.', pinLockPrfSolo: 'jr2r.' };
  const prfOutSolo = hexToBytes(PINLOCKPRFSOLO_KAT.prfOutput);
  await A('[32] jr2r. 單因子面（用戶裁定 (a)＝PIN 恆可跳過；純 PRF 兩 32B 腿）：PINLOCKPRFSOLO_KAT 參數案（prfOutput \'11\'×32＋pinSalt 面 16B 0x00＋info 域 journal-pinlock-prf-v1:jr2r.＋prefix jr2r.）＋verifyPinLockPrfSoloKatProd 真原語重推導＝凍結值',
    PINLOCKPRFSOLO_KAT.prfOutput === '11'.repeat(32) && PINLOCKPRFSOLO_KAT.pinSaltHex === '00'.repeat(16)
    && PINLOCKPRFSOLO_KAT.infoPrefix === 'journal-pinlock-prf-v1:' && PINLOCKPRFSOLO_KAT.prefix === 'jr2r.'
    && (await verifyPinLockPrfSoloKatProd()));
  const blobPrfSolo = await wrapNoteKeyPinLockPrfSolo(PINLOCKPRS, prfOutSolo, heldKey);
  await A('[32] jr2r. 包裹面：前綴 jr2r.＋payload 嚴格 108B（鹽內嵌同 jr2q./jr2p.）＋wrap→unwrap 同 prfOutput 解回同鑰（無 PIN 參數；extractable 鐵律 1）',
    blobPrfSolo.startsWith('jr2r.') && unb64Mod(blobPrfSolo.slice(5)).length === 108
    && (await (async () => { const u = await unwrapNoteKeyPinLockPrfSolo(PINLOCKPRS, blobPrfSolo, prfOutSolo); return u !== null && (await raw32(u)) === origRaw; })()));
  await A('[32] jr2r. fail-closed：prfOutput 33B wrap 拒（ERR_PINLOCKPRFSOLO_OUTPUT_BAD）/33B unwrap null／prfOutput 異 → null（不拋——同 unwrapNoteKeyPinLockPrf 任何不符回 null 契約）／junk 截斷 → null',
    (async () => {
      const prfBadSolo = new Uint8Array(33).fill(0x11);
      let e = ''; try { await wrapNoteKeyPinLockPrfSolo(PINLOCKPRS, prfBadSolo, heldKey); } catch (x) { e = (x as Error).message; }
      return e === 'ERR_PINLOCKPRFSOLO_OUTPUT_BAD'
        && (await unwrapNoteKeyPinLockPrfSolo(PINLOCKPRS, blobPrfSolo, prfBadSolo)) === null
        && (await unwrapNoteKeyPinLockPrfSolo(PINLOCKPRS, blobPrfSolo, new Uint8Array(32).fill(0x44))) === null
        && (await unwrapNoteKeyPinLockPrfSolo(PINLOCKPRS, blobPrfSolo.slice(0, 8) + 'AAAAAAAAAAAAAAAA', prfOutSolo)) === null;
    })());
  await A('[32] pinLockPrfSolo 未配置面（opt-in 鐵律——與 pinLockPrf 各自獨立判準）：wrap → ERR_PINLOCKPRFSOLO_NOT_CONFIGURED；unwrap → null；isPinLockWrapPrfSolo 恆 false（未配置也拒 jr2r. blob＝帶內版本化律同源）',
    (async () => {
      const barePrfSolo = { pinLock: 'jr1p.', pinLockSaltPrefix: PINLOCK.pinLockSaltPrefix, pinLockAad: PINLOCK.pinLockAad, pinLockPrf: 'jr2q.' };
      let e = ''; try { await wrapNoteKeyPinLockPrfSolo(barePrfSolo, prfOutSolo, heldKey); } catch (x) { e = (x as Error).message; }
      return e === 'ERR_PINLOCKPRFSOLO_NOT_CONFIGURED' && (await unwrapNoteKeyPinLockPrfSolo(barePrfSolo, blobPrfSolo, prfOutSolo)) === null
        && isPinLockWrapPrfSolo(blobPrfSolo, barePrfSolo) === false && isPinLockWrapPrfSolo(blobPrfSolo, PINLOCKPRS) === true;
    })());
  // ⑧a change-pin-under-solo 行為面（清掃 G；池 11-12 NIT-4 帶）：solo wrap 態下 changePin
  //    走零觸守衛——模式（jr2r. 前綴）＝解鎖模式單一真相（裁定 a）；solo KEK 無 PIN 腿，PIN 變更時
  //    solo blob 必不被 composite rewrap 守衛識別、不被 composite 路徑消費；未來 reorder/revert 把
  //    跨族判定/重封形靜默換掉（isPinLockWrapPrf 咬 jr2r.、composite unwrap 落 solo 形）即在此翻紅。
  await A('[32] jr2r. change-pin-under-solo（solo wrap 態 changePin 零觸守衛）：isPinLockWrapPrfSolo 恆真（守衛入口）／isPinLockWrapPrf 不咬（composite rewrap 不目標）／composite unwrap 新 PIN＋空 PIN 皆 null 不拋（不重封——同「任何不符回 null」契約）／模式 byte 不變（jr2r. 前綴＋108B payload）＋零 rewrap side-effect（solo unwrap 同 prfOutput 解回同鑰＝PIN 變更對 solo 形零作用）',
    (async () => {
      const newPin = '135790'; // PIN 變更後值（6 位形；具體值不相關——solo KEK 無 PIN 腿）
      return isPinLockWrapPrfSolo(blobPrfSolo, PINLOCKPRS) === true
        && isPinLockWrapPrf(blobPrfSolo, PINLOCKPRS) === false
        && (await unwrapNoteKeyPinLockPrf(PINLOCKPRS, blobPrfSolo, prfOutSolo, newPin)) === null
        && (await unwrapNoteKeyPinLockPrf(PINLOCKPRS, blobPrfSolo, prfOutSolo, '')) === null
        && blobPrfSolo.startsWith('jr2r.') && unb64Mod(blobPrfSolo.slice(5)).length === 108
        && (await (async () => { const u = await unwrapNoteKeyPinLockPrfSolo(PINLOCKPRS, blobPrfSolo, prfOutSolo); return u !== null && (await raw32(u)) === origRaw; })());
    })());
  // 毒化三向（直載形）：拷貝樹 src/client 全樹＋cache-buster import——無 gate 再執行（J4 母型）；還原 byte-exact＋出生即棄。
  {
    const getBuiltinSolo = (id: string): unknown =>
      (globalThis as unknown as { process?: { getBuiltinModule?: (i: string) => unknown } }).process?.getBuiltinModule?.(id);
    const fsSolo = getBuiltinSolo('node:fs') as {
      mkdtempSync?: (p: string) => string;
      cpSync?: (a: string | URL, b: string, o?: { recursive: boolean }) => void;
      existsSync?: (p: string) => boolean;
      readFileSync?: (p: string | URL, e: string) => string;
      writeFileSync?: (p: string, s: string, e: string) => void;
      rmSync?: (p: string, o?: unknown) => void;
    } | undefined;
    const pathSolo = getBuiltinSolo('node:path') as { join?: (...p: string[]) => string } | undefined;
    const osSolo = getBuiltinSolo('node:os') as { tmpdir?: () => string } | undefined;
    const urlSolo = getBuiltinSolo('node:url') as { pathToFileURL?: (p: string) => { href: string } } | undefined;
    if (!fsSolo?.mkdtempSync || !fsSolo.cpSync || !fsSolo.existsSync || !fsSolo.readFileSync || !fsSolo.writeFileSync || !fsSolo.rmSync || !pathSolo?.join || !osSolo?.tmpdir || !urlSolo?.pathToFileURL) {
      // 原語缺席環境＝顯性 FAIL 行（非 silent true——[32] J4 同形）
      await A('[32] jr2r. 毒化面（原語缺席環境）＝顯性 FAIL 行，毒化證據缺席顯形非 silent true', false, 'node fs/path/os/url 原語缺席');
    } else {
      const pkgRootSolo = new URL('../', import.meta.url);
      const treeSolo = fsSolo.mkdtempSync(pathSolo.join(osSolo.tmpdir(), 't32-pinlockprfsolo-'));
      let restoredSolo = false;
      try {
        fsSolo.cpSync(new URL('src/client/', pkgRootSolo), pathSolo.join(treeSolo, 'src/client'), { recursive: true });
        const pPinSolo = pathSolo.join(treeSolo, 'src/client/pinlock.ts');
        const srcPinSolo = fsSolo.readFileSync(new URL('src/client/pinlock.ts', pkgRootSolo), 'utf8');
        const pristineSolo = (await import(urlSolo.pathToFileURL(pPinSolo).href + '?solo0')) as unknown as { verifyPinLockPrfSoloKatProd: typeof verifyPinLockPrfSoloKatProd };
        await A('[32] jr2r. 毒化樹拷貝：src/client 全樹在場（pinlock.ts＋依賴鏈 note-crypto.ts／argon2.ts／vendor）byte-exact＋pristine KAT 照綠（紅綠互斥自證基準）',
          fsSolo.existsSync(pPinSolo) && fsSolo.existsSync(pathSolo.join(treeSolo, 'src/client/note-crypto.ts')) && fsSolo.existsSync(pathSolo.join(treeSolo, 'src/client/argon2.ts'))
          && fsSolo.readFileSync(pPinSolo, 'utf8') === srcPinSolo && (await pristineSolo.verifyPinLockPrfSoloKatProd()));
        // S1：solo HKDF 鹽面摘除（hex(pinSalt)→''）→ KAT 翻紅（roundtrip 毒後自洽面不在此跑＝KAT 恆獨立承載）。
        const needleS1 = "  const soloSalt = new TextEncoder().encode(toHex(pinSalt));";
        const mutS1 = srcPinSolo.split(needleS1).length - 1;
        if (mutS1 !== 1) throw new Error('ERR_POISON_ANCHOR_DRIFT_32_S1: ' + mutS1);
        fsSolo.writeFileSync(pPinSolo, srcPinSolo.split(needleS1).join("  const soloSalt = new TextEncoder().encode('');"), 'utf8');
        const modS1 = (await import(urlSolo.pathToFileURL(pPinSolo).href + '?solo1')) as unknown as { verifyPinLockPrfSoloKatProd: typeof verifyPinLockPrfSoloKatProd };
        fsSolo.writeFileSync(pPinSolo, srcPinSolo, 'utf8');
        await A('[32] jr2r. 毒化 S1（HKDF 鹽面摘除）→ KAT 翻紅（designated；pristine 照綠互證）', (await modS1.verifyPinLockPrfSoloKatProd()) === false);
        // S2：info 域摘除（'journal-pinlock-prf-v1:'+'jr2r.'→''）→ KAT 翻紅（info 域獨立承載於 KAT）。
        const needleS2 = "      info: new TextEncoder().encode('journal-pinlock-prf-v1:' + pinLockPrfSolo) as BufferSource,";
        const mutS2 = srcPinSolo.split(needleS2).length - 1;
        if (mutS2 !== 1) throw new Error('ERR_POISON_ANCHOR_DRIFT_32_S2: ' + mutS2);
        fsSolo.writeFileSync(pPinSolo, srcPinSolo.split(needleS2).join("      info: new TextEncoder().encode('') as BufferSource,"), 'utf8');
        const modS2 = (await import(urlSolo.pathToFileURL(pPinSolo).href + '?solo2')) as unknown as { verifyPinLockPrfSoloKatProd: typeof verifyPinLockPrfSoloKatProd };
        fsSolo.writeFileSync(pPinSolo, srcPinSolo, 'utf8');
        await A('[32] jr2r. 毒化 S2（info 域摘除）→ KAT 翻紅（designated；pristine 照綠互證）', (await modS2.verifyPinLockPrfSoloKatProd()) === false);
        // S3：pinLockPrfSolo 選配欄判準摘除（wrap 守衛首臂）→ 未配置面真 flip（毒後 wrap 成功產 blob）。
        const needleS3 = "  if (!cfg.pinLockPrfSolo || !cfg.pinLockAad) throw new Error('ERR_PINLOCKPRFSOLO_NOT_CONFIGURED');";
        const mutS3 = srcPinSolo.split(needleS3).length - 1;
        if (mutS3 !== 1) throw new Error('ERR_POISON_ANCHOR_DRIFT_32_S3: ' + mutS3);
        fsSolo.writeFileSync(pPinSolo, srcPinSolo.split(needleS3).join("  if (!cfg.pinLockAad) throw new Error('ERR_PINLOCKPRFSOLO_NOT_CONFIGURED');"), 'utf8');
        const modS3 = (await import(urlSolo.pathToFileURL(pPinSolo).href + '?solo3')) as unknown as { wrapNoteKeyPinLockPrfSolo: typeof wrapNoteKeyPinLockPrfSolo };
        const barePrfSoloQ = { pinLock: 'jr1p.', pinLockSaltPrefix: PINLOCK.pinLockSaltPrefix, pinLockAad: PINLOCK.pinLockAad };
        let threwS3 = ''; let flippedSolo = '';
        try { flippedSolo = await modS3.wrapNoteKeyPinLockPrfSolo(barePrfSoloQ, prfOutSolo, heldKey); } catch (x) { threwS3 = (x as Error).message; }
        await A('[32] jr2r. 毒化 S3（pinLockPrfSolo 判準摘除）→ 未配置面翻紅（designated：毒後 wrap 拋面消失＝blob 產出面非空——毒後前綴欄為字面 undefined 嫁接、非 jr2r. 字面，wrap 成功本身即翻面；pristine 同參數拋 ERR_PINLOCKPRFSOLO_NOT_CONFIGURED——正碼拋面互證）',
          threwS3 === '' && flippedSolo.length > 0);
        fsSolo.writeFileSync(pPinSolo, srcPinSolo, 'utf8');
        restoredSolo = fsSolo.readFileSync(pPinSolo, 'utf8') === srcPinSolo;
      } finally {
        fsSolo.rmSync(treeSolo, { recursive: true, force: true }); // 幂等兜底：任一腿 ANCHOR_DRIFT throw 路徑也清樹（R1 MINOR-5 同形）
      }
      await A('[32] jr2r. 毒化還原 byte-exact＋樹出生即棄（S1–S3 腿 try/finally 補齊——J4 毒化還原案同形：殘毒樹零留存）',
        restoredSolo && !fsSolo.existsSync(treeSolo));
    }
  }
  // ⑦ J4-CHG-2（0.5.3）：keyRingGet runtime proto 面（Object.hasOwn 取值）——正碼 3 案＋拷貝樹毒化 3 案
  //    （[23] 母型：mkdtemp＋src/client 全樹 cpSync（keyring.ts 依賴鏈 note-crypto.ts→argon2.ts→vendor/）＋byte-exact
  //    還原＋樹出生即棄；本 repo 樹零接觸。無 gate 再執行＝無遞迴面，不需 POISON_GATE_INNER sentinel）。
  {
    const ringJ4 = keyRingAddEntry(initKeyRing(wrapped, salt), rotKid32, { wrapped, salt, wrappedRec });
    const otherKid32 = rotKid32 === '00000000' ? '00000001' : '00000000';
    await A('[32] J4 keyRingGet runtime proto 面：__proto__／constructor／toString／hasOwnProperty／valueOf 皆 null（非 ring 自有鍵不回原型鏈值——舊形 ?? null 回 Object.prototype／函式物件）',
      ['__proto__', 'constructor', 'toString', 'hasOwnProperty', 'valueOf'].every((k) => keyRingGet(ringJ4, k) === null));
    await A('[32] J4 keyRingGet 自有鍵面零變：legacy／kid 命中＝同參照 entry、缺席 kid＝null；parseKeyRing(serializeKeyRing) 往返後同判（純 object 入口）',
      keyRingGet(ringJ4, KEYRING_LEGACY_KID) === ringJ4.entries[KEYRING_LEGACY_KID] && keyRingGet(ringJ4, rotKid32) === ringJ4.entries[rotKid32]
      && keyRingGet(ringJ4, otherKid32) === null
      && (async () => { const rt = await parseKeyRing(await serializeKeyRing(ringJ4)); return rt !== null && keyRingGet(rt, rotKid32)?.wrappedForms.salt === salt && keyRingGet(rt, '__proto__') === null && keyRingGet(rt, otherKid32) === null; })());
    await A('[32] J4 序列化入口已拒原型鏈鍵（parseKeyRing fail-closed：entries 鍵 __proto__／constructor 非 legacy/8-hex＝null）——runtime 面與入口面兩層各自收口',
      (async () => {
        const mk = (k: string): string => btoa(JSON.stringify({ activeKid: KEYRING_LEGACY_KID, entries: { [KEYRING_LEGACY_KID]: { wrappedForms: { wrapped, salt } }, [k]: { wrappedForms: { wrapped, salt } } } }));
        return (await parseKeyRing(mk('__proto__'))) === null && (await parseKeyRing(mk('constructor'))) === null;
      })());
    const getBuiltin32 = (id: string): unknown =>
      (globalThis as unknown as { process?: { getBuiltinModule?: (i: string) => unknown } }).process?.getBuiltinModule?.(id);
    const fs32 = getBuiltin32('node:fs') as {
      mkdtempSync?: (p: string) => string;
      cpSync?: (a: string | URL, b: string, o?: { recursive: boolean }) => void;
      existsSync?: (p: string) => boolean;
      readFileSync?: (p: string | URL, e: string) => string;
      writeFileSync?: (p: string, s: string, e: string) => void;
      rmSync?: (p: string, o?: unknown) => void;
    } | undefined;
    const path32 = getBuiltin32('node:path') as { join?: (...p: string[]) => string } | undefined;
    const os32 = getBuiltin32('node:os') as { tmpdir?: () => string } | undefined;
    const url32 = getBuiltin32('node:url') as { pathToFileURL?: (p: string) => { href: string } } | undefined;
    if (!fs32?.mkdtempSync || !fs32.cpSync || !fs32.existsSync || !fs32.readFileSync || !fs32.writeFileSync || !fs32.rmSync || !path32?.join || !os32?.tmpdir || !url32?.pathToFileURL) {
      // 原語缺席環境＝顯性 FAIL 行（非 silent true——[23] 母型；repo 樹常態不見此行）
      await A('[32] J4 毒化面（原語缺席環境）＝顯性 FAIL 行，毒化證據缺席顯形非 silent true', false, 'node fs/path/os/url 原語缺席');
    } else {
      const pkgRootUrl32 = new URL('../', import.meta.url);
      const tree32 = fs32.mkdtempSync(path32.join(os32.tmpdir(), 't32-keyring-'));
      fs32.cpSync(new URL('src/client/', pkgRootUrl32), path32.join(tree32, 'src/client'), { recursive: true });
      const pKr32 = path32.join(tree32, 'src/client/keyring.ts');
      const srcKr32 = fs32.readFileSync(new URL('src/client/keyring.ts', pkgRootUrl32), 'utf8');
      const needle32 = 'Object.hasOwn(ring.entries, kid) ? ring.entries[kid] : null';
      const cnt32 = srcKr32.split(needle32).length - 1;
      await A('[32] J4 毒化樹拷貝：src/client 全樹在場（keyring.ts＋依賴鏈 note-crypto.ts／vendor）byte-exact＋毒化錨恰 1（split 計數——Object.hasOwn 取值單點承載）',
        fs32.existsSync(pKr32) && fs32.existsSync(path32.join(tree32, 'src/client/note-crypto.ts')) && fs32.existsSync(path32.join(tree32, 'src/client/vendor/hash-wasm-argon2.ts'))
        && fs32.readFileSync(pKr32, 'utf8') === srcKr32 && cnt32 === 1, 'cnt=' + cnt32);
      if (cnt32 === 1) {
        fs32.writeFileSync(pKr32, srcKr32.split(needle32).join('ring.entries[kid] ?? null'), 'utf8');
        try {
          const modP32 = (await import(url32.pathToFileURL(pKr32).href + '?poison32=1')) as unknown as { keyRingGet: typeof keyRingGet };
          const hitProto = modP32.keyRingGet(ringJ4, '__proto__') as unknown;
          const hitCtor = modP32.keyRingGet(ringJ4, 'constructor') as unknown;
          await A('[32] J4 毒化（Object.hasOwn 取值復原舊形 ?? null）→ keyRingGet(ring, \'__proto__\') 翻非 null（＝Object.prototype）＋\'constructor\' 翻函式（designated；正碼兩面 null；自有鍵面毒後仍同＝恰原型鏈面翻）',
            hitProto !== null && hitProto === Object.prototype && typeof hitCtor === 'function'
            && modP32.keyRingGet(ringJ4, rotKid32) === ringJ4.entries[rotKid32] && modP32.keyRingGet(ringJ4, otherKid32) === null,
            'proto=' + String(hitProto !== null) + ' ctor=' + typeof hitCtor);
        } catch (e) {
          await A('[32] J4 毒化重演（proto 面真翻）', false, 'crash: ' + String((e as Error).message).slice(0, 160));
        }
        fs32.writeFileSync(pKr32, srcKr32, 'utf8');
        const restored32 = fs32.readFileSync(pKr32, 'utf8') === srcKr32;
        fs32.rmSync(tree32, { recursive: true, force: true });
        await A('[32] J4 毒化還原 byte-exact＋樹出生即棄（本 repo 樹零接觸——零殘毒面）', restored32 && !fs32.existsSync(tree32));
      } else {
        fs32.rmSync(tree32, { recursive: true, force: true });
      }
    }
  }
  await A('[32] barrel 面：keyring/pinlock2/2 族原語公開匯出（＝子路徑同一函式——單一真相；kid 契約 keyring re-export＝note-crypto 同源）＋K5 root 匯出收齊（keyRingBumpEpoch／keyRingMeetsHighWater／generateRingMacKey／ringMacKeyHexOf／keyRingWrappedMacKey——type 匯出 RingMacConfig/RingHighWater 由 ci-subpath-probe 型腿承載）',
    (async () => {
      const m = await import('../src/index.ts');
      const kr = await import('../src/client/keyring.ts');
      const pl = await import('../src/client/pinlock.ts');
      const nc = await import('../src/client/note-crypto.ts');
      return typeof m.serializeKeyRing === 'function' && typeof m.parseKeyRing === 'function' && typeof m.keyRingAddEntry === 'function'
        && typeof m.keyRingBumpEpoch === 'function' && typeof m.keyRingMeetsHighWater === 'function' && typeof m.generateRingMacKey === 'function'
        && typeof m.ringMacKeyHexOf === 'function' && typeof m.keyRingWrappedMacKey === 'function'
        && m.keyRingBumpEpoch === kr.keyRingBumpEpoch && m.keyRingMeetsHighWater === kr.keyRingMeetsHighWater
        && typeof m.encryptNote2 === 'function' && typeof m.decryptNote2 === 'function'
        && typeof m.wrapNoteKeyPinLock2 === 'function' && typeof m.unwrapNoteKeyPinLock2 === 'function'
        && m.KEYRING_LEGACY_KID === KEYRING_LEGACY_KID && m.KEYRING_MAX_ENTRIES === 2
        && m.generateKeyId === kr.generateKeyId && kr.generateKeyId === nc.generateKeyId
        && m.isValidKid === nc.isValidKid && m.PINLOCK2_MEMORY_KIB === pl.PINLOCK2_MEMORY_KIB;
    })());
}
}

secOpen(24, '[24] runner 契約自證（--only 解析契約 fail-closed＋段級帳面顯形）'); if (secEnter(24)) {
  await A('[24] --only 解析契約（全跑態）：spec 缺席＝onlySet 空集＝secEnter 恆真（CI 形契約不變——npm run verify 全帳；--only 態本面恆真跳過＝帳面由次面承載）',
    !onlyMode() ? (onlySpecRaw === null && parseOnly('').err === 'ERR_ONLY_SPEC_EMPTY' && secEnter(1) && secEnter(23)) : true);
  await A('[24] --only 解析契約（CSV／範圍／混形三形同集合）：16,17,18 ≡ 16-18（同集合）；16,17-19 展開 16..19；單調遞增去重 18,16-17,16 → [16,17,18]',
    JSON.stringify(parseOnly('16,17,18').set) === JSON.stringify([16, 17, 18])
    && JSON.stringify(parseOnly('16-18').set) === JSON.stringify([16, 17, 18])
    && JSON.stringify(parseOnly('16,17-19').set) === JSON.stringify([16, 17, 18, 19])
    && JSON.stringify(parseOnly('18,16-17,16').set) === JSON.stringify([16, 17, 18]));
  await A('[24] --only 解析契約（fail-closed 分流）：空值／非數字 token／慣例 skip 段 22／未定段（0／99）／倒序範圍＝ERR_ONLY_*（exit 1 由頂層守衛承載——parse 面證 err 分流真值）',
    parseOnly('').err === 'ERR_ONLY_SPEC_EMPTY' && parseOnly('abc').err === 'ERR_ONLY_SPEC_TOKEN'
    && parseOnly('0').err === 'ERR_ONLY_SPEC_UNKNOWN_SEC' && parseOnly('22').err === 'ERR_ONLY_SPEC_UNKNOWN_SEC'
    && parseOnly('99').err === 'ERR_ONLY_SPEC_UNKNOWN_SEC' && parseOnly('2-1').err === 'ERR_ONLY_SPEC_RANGE'
    && parseOnly('16,,17').err === 'ERR_ONLY_SPEC_EMPTY_TOKEN');
  await A('[24] 段級帳面顯形契約：全跑態 onlySpecDisp 空＋onlyTag 光禿；--only 態 spec CSV 遞增＋(--ONLY …) 尾碼形＋secRan 本段已入帳',
    onlyMode() ? ((secRan.get(24) ?? 0) >= 3 && onlySpecDisp() === (onlyParsed?.set ?? []).join(',') && onlyTag().startsWith('(--ONLY ')) : (onlySpecDisp() === '' && onlyTag() === ''));
  await A('[24] skip 慣例面：secEnter(22)＝false（22 慣例 skip 段——secOpen 行缺席＋bannerless 斷言群帳入 [13] 的慣例面；secEnter 全跑態 n≥1 且 n≠22 即真＝段落帳冊退役）',
    secEnter(22) === false);
}

secOpen(25, '[25] 段級運行樣本：secEnter 真值表＋tag 形帳＋secCases 段帳'); if (secEnter(25)) {
  await A('[25] secEnter 真值表：bannerless 段全跑態行為（99 非段位＝不在 secOrder 段帳＝secRan 零位面——帳面逐段只列 secOrder；n=0 恆 false；原哨兵 27 隨 A3 [27] 實段落地改 99）；全跑態實段 1/15/23 全真',
    !onlyMode() ? (secEnter(0) === false && (secRan.get(99) ?? 0) === 0 && secEnter(1) && secEnter(15) && secEnter(23)) : true);
  await A('[25] tag/spec 形帳：--only 態 (--ONLY …) 括形＋spec 遞增 CSV 非空；全跑態 spec 空＋tag 裸',
    onlyMode() ? (onlyTag().startsWith('(--ONLY ') && onlyTag().endsWith(')') && onlySpecDisp().length > 0)
      : (onlySpecDisp() === '' && onlyTag() === ''));
  await A('[25] secCases 段帳登記義務（負向斷言——teeth）：secRan 實跑段（本機樹 [23]⑤ fail-open 表缺席異常面照行）必已登記；secCases 缺鍵且非 22 段＝RED（secCases 全摘禁令的行為面承載）',
    (() => { for (const [k25] of secRan) if (!secCases[k25] && k25 !== 22) return false; return true; })());
  await A('[25] book 鍵雙向等值 teeth（r2 NIT-2：缺 book 鍵面收口）——secOrder 段號集合＝secCases 鍵集合（正反向雙面）。缺鍵段欠額/超額兩 tooth 皆 ?? 0 不咬＝靜默流失面；本面即「缺鍵必紅」的記錄承載（本面被刪＝本段 ranN=4 < 帳 5 自咬）',
    JSON.stringify(Object.keys(secCases).map(Number).sort((a, b) => a - b)) === JSON.stringify(secOrder));
  await A('[25] self-account：secCases[25] = 5 恰此五案（段帳面 self-proving——帳漂移即本面 RED；r2 第 4 案＝book 鍵雙向等值 teeth；本案恆居末＝ranN 斷言對本段執行值 self-proving；secCases 載體面：[24]/[25] 自證段＋--only 段存在面＋teeth 三載體）',
    secCases[25] === 5 && (secRan.get(25) ?? 0) === 4);
}

// ── 33. secret 家族（jr5s./jr5e. core 收編；R3a，core 0.11.0）──
//
// 行為面（對真模組）：凍結 KAT 位元組一致（jr5s 參照腿＝node:crypto 直算；jr5e＝R1 design-final
// 問 2 凍結值＋WebCrypto 兩步形同源）、竄改負向量（GCM 認證/AAD 綁結/0x73 標記/形檢/off-curve 面）、
// 上限導出鏈（常數為導出值非魔數）、JWK 形面、隨機 iv roundtrip、AAD 參數化（brief L126：
// 域常數＝部署形、函式面參數化——換域零 core 改動）。值面：模組不回明文以外任何面（R3 §2-2）——
// 本段只斷 seal/open 回值契約（純函式零 store，無副作用面）。
secOpen(33, '[33] secret 家族（jr5s./jr5e. core 收編）：凍結 KAT＋竄改負向量＋形/帽＋JWK 面＋AAD 參數化'); if (secEnter(33)) {
{
  const srS = await import('../src/secret/jr5s.ts');
  const srE = await import('../src/secret/jr5e.ts');
  const srU = await import('../src/secret/util.ts');
  const u8hex33 = (h: string): Uint8Array => new Uint8Array(h.match(/../g)!.map((x) => parseInt(x, 16)));
  const hex33 = (b: Uint8Array): string => Array.from(b).map((x) => x.toString(16).padStart(2, '0')).join('');
  const ivS33 = u8hex33(KAT_SR_S.iv_hex);
  const keyS33 = u8hex33(KAT_SR_S.key_hex);
  // 1. jr5s KAT 正例（位元組一致＋open＋locator 推導）
  await A('[33] jr5s KAT 正例：jr5sEncrypt(凍結 key/iv/pt/id) === 凍結 wire 位元組一致（76 字元/53B）＋jr5sDecrypt(凍結 wire) === 明文＋secretIdOfKey(凍結 key_b64url) === 凍結 id（locator key 推導）', (async () => {
    const wire = await srS.jr5sEncrypt(KAT_SR_S.plaintext, keyS33, KAT_SR_S.id, ivS33);
    if (wire !== KAT_SR_S.wire || wire.length !== KAT_SR_S.wire_chars) return false;
    if ((await srS.jr5sDecrypt(KAT_SR_S.wire, keyS33, KAT_SR_S.id)) !== KAT_SR_S.plaintext) return false;
    // 凍結 wire 解碼面對帳（ct/tag 字面齒：非對帳同值自證——凍結 blob 的 ct[25B]‖tag[16B] 切分＝字面）
    const rawW = srU.b64urlDecode(KAT_SR_S.wire.slice(5));
    if (rawW.length !== KAT_SR_S.blob_bytes) return false;
    if (hex33(rawW.subarray(12, rawW.length - 16)) !== KAT_SR_S.ct_hex || hex33(rawW.subarray(rawW.length - 16)) !== KAT_SR_S.gcm_tag_hex) return false;
    return (await srS.secretIdOfKey(KAT_SR_S.key_b64url)) === KAT_SR_S.id;
  })());
  // 2. jr5s 竄改負向量（GCM auth 域＋AAD locator 綁結）
  await A('[33] jr5s KAT 負例（竄改）：N1 tag 翻/N2 ct 翻/N3 跨 id AAD 重封/N4 錯 key → 全 null 不拋（GCM 認證域＋AAD locator 綁結）', (async () => {
    for (const w of [KAT_SR_S.negatives.n1_tag_flip, KAT_SR_S.negatives.n2_ct_flip, KAT_SR_S.negatives.n3_cross_id_aad, KAT_SR_S.negatives.n4_wrong_key]) {
      try { if ((await srS.jr5sDecrypt(w, keyS33, KAT_SR_S.id)) !== null) return false; } catch { return false; }
    }
    return true;
  })());
  // 3. jr5s 契約面負向量（標記/padding/下限/形）
  await A('[33] jr5s KAT 負例（契約面）：N5 標記錯（GCM 認證過、0x73 標記拒）/N6 "=" padding 拒（正形無 padding）/N7 29B 下限拒（tag-only 空明文）/N8 形面（錯前綴/非字串/空字串）→ 全 null 不拋', (async () => {
    const bads: unknown[] = [KAT_SR_S.negatives.n5_stamp_mismatch, KAT_SR_S.negatives.n6_padding, KAT_SR_S.negatives.n7_below_min, 'jr5x.' + 'A'.repeat(68), 42, ''];
    for (const w of bads) {
      try { if ((await srS.jr5sDecrypt(w, keyS33, KAT_SR_S.id)) !== null) return false; } catch { return false; }
    }
    return true;
  })());
  // 4. jr5s 隨機 iv roundtrip＋UTF-8 面＋空明文 fail-loud
  await A('[33] jr5s 隨機 iv roundtrip：同明文兩封 wire 異（隨機 iv）且皆解回；CJK＋emoji 混排 UTF-8 面；空明文封裝面 throw TypeError（fail-loud、與 30B 下限一致）', (async () => {
    const g = await srS.generateSecretKey();
    const pt = 'CJK-混排-roundtrip-📝-日本語-한국어';
    const w1 = await srS.jr5sEncrypt(pt, g.key, g.id);
    const w2 = await srS.jr5sEncrypt(pt, g.key, g.id);
    if (w1 === w2) return false;
    if ((await srS.jr5sDecrypt(w1, g.key, g.id)) !== pt || (await srS.jr5sDecrypt(w2, g.key, g.id)) !== pt) return false;
    try { await srS.jr5sEncrypt('', g.key, g.id); return false; } catch (e) { if (!(e instanceof TypeError)) return false; }
    return true;
  })());
  // 5. jr5s 上限導出鏈（常數導出自名件、無魔數）
  await A('[33] jr5s 上限導出鏈自洽：常數＝名件導出（BLOB_MAX=12+1+512*3+16=1565、WIRE_MAX=5+ceil(1565*4/3)=2092，無魔數）；形檢收 512-unit CJK wire（1536B UTF-8＝緊界 2092 字元）＋513-unit 封裝面 throw（2096 字元越界）', (async () => {
    if (srS.JR5S_BLOB_MAX_BYTES !== 12 + 1 + 512 * 3 + 16) return false;
    if (srS.JR5S_WIRE_MAX_CHARS !== 5 + Math.ceil((12 + 1 + 512 * 3 + 16) * 4 / 3)) return false;
    const g = await srS.generateSecretKey();
    const p512 = '字'.repeat(512);
    const w512 = await srS.jr5sEncrypt(p512, g.key, g.id);
    if (w512.length !== srS.JR5S_WIRE_MAX_CHARS || !srS.jr5sWireShapeOk(w512)) return false;
    if ((await srS.jr5sDecrypt(w512, g.key, g.id)) !== p512) return false;
    try { await srS.jr5sEncrypt('字'.repeat(513), g.key, g.id); return false; } catch (e) { if (!(e instanceof TypeError)) return false; }
    return !srS.jr5sWireShapeOk(w512 + 'A');
  })());
  // 6. generateSecretKey 面
  await A('[33] generateSecretKey：keyB64url 43 字元 b64url 字母表＋id 32hex 小寫＝sha256Hex(keyB64url) 前 32（locator 推導）＋key 32B＋兩次呼叫異（CSPRNG）', (async () => {
    const g1 = await srS.generateSecretKey();
    const g2 = await srS.generateSecretKey();
    if (!/^[A-Za-z0-9_-]{43}$/.test(g1.keyB64url) || !/^[0-9a-f]{32}$/.test(g1.id)) return false;
    if (g1.keyB64url === g2.keyB64url || g1.id === g2.id) return false;
    if (g1.key.length !== 32) return false;
    return (await srS.secretIdOfKey(g2.keyB64url)) === g2.id;
  })());
  // 7. jr5e KAT 正例（位元組一致＋open＋JWK 公鑰點）
  await A('[33] jr5e KAT 正例：sealEnvelope(凍結 a_pub/eph_priv/iv/aad) === 凍結 blob 位元組一致（164 字元/119B）＋openEnvelope(凍結 blob, a_priv) === 明文＋jwkPubRaw(eph_priv) === eph_pub_raw_hex（65B 0x04 頭）', (async () => {
    const blob = await srE.sealEnvelope(KAT_SR_E.plaintext, KAT_SR_E.a_pub_jwk, KAT_SR_E.eph_priv_jwk, u8hex33(KAT_SR_E.iv_hex), KAT_SR_E.aad);
    if (blob !== KAT_SR_E.blob || blob.length !== KAT_SR_E.wire_chars) return false;
    if ((await srE.openEnvelope(KAT_SR_E.blob, KAT_SR_E.a_priv_jwk, KAT_SR_E.aad)) !== KAT_SR_E.plaintext) return false;
    const ephRaw = srE.jwkPubRaw(KAT_SR_E.eph_priv_jwk);
    if (ephRaw === null || hex33(ephRaw) !== KAT_SR_E.eph_pub_raw_hex || ephRaw[0] !== 0x04) return false;
    // 凍結 blob 解碼面對帳（eph_pub/ct/tag 字面齒：blob 切分 65‖12‖ct‖16＝字面）
    const rawB = srU.b64urlDecode(KAT_SR_E.blob.slice(5));
    if (rawB.length !== KAT_SR_E.blob_bytes) return false;
    if (hex33(rawB.subarray(0, 65)) !== KAT_SR_E.eph_pub_raw_hex) return false;
    if (hex33(rawB.subarray(77, rawB.length - 16)) !== KAT_SR_E.ct_hex || hex33(rawB.subarray(rawB.length - 16)) !== KAT_SR_E.gcm_tag_hex) return false;
    return true;
  })());
  // 8. jr5e 同鍵跨腿（M-3 對位形：deriveBits 腿 vs 兩步形）＋中間值
  await A('[33] jr5e 同鍵跨腿（M-3 對位形）：閘腿 deriveBits 形（ECDH usages[deriveKey,deriveBits]→HKDF usages[deriveBits]→deriveBits 256→importKey raw）seal === core 兩步形輸出 === 凍結 blob；中間值 ikm===ikm_hex、HKDF bits===aes_key_hex（凍結）', (async () => {
    const enc33 = new TextEncoder();
    const aadB = enc33.encode(KAT_SR_E.aad);
    const ephPub = u8hex33(KAT_SR_E.eph_pub_raw_hex);
    const aPubRaw = srE.jwkPubRaw(KAT_SR_E.a_pub_jwk);
    if (aPubRaw === null) return false;
    const aPubKey = await crypto.subtle.importKey('raw', aPubRaw as BufferSource, { name: 'ECDH', namedCurve: 'P-256' }, false, []);
    const ephPrivKey = await crypto.subtle.importKey('jwk', KAT_SR_E.eph_priv_jwk as JsonWebKey, { name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveKey', 'deriveBits']);
    const ikm = new Uint8Array(await crypto.subtle.deriveBits({ name: 'ECDH', public: aPubKey }, ephPrivKey, 256));
    if (hex33(ikm) !== KAT_SR_E.ikm_hex) return false;
    const hk = await crypto.subtle.deriveKey({ name: 'ECDH', public: aPubKey }, ephPrivKey, { name: 'HKDF', hash: 'SHA-256', salt: ephPub as BufferSource, info: aadB as BufferSource }, false, ['deriveBits']);
    const bits = new Uint8Array(await crypto.subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt: ephPub as BufferSource, info: aadB as BufferSource }, hk, 256));
    if (hex33(bits) !== KAT_SR_E.aes_key_hex) return false;
    const aesKey = await crypto.subtle.importKey('raw', bits as BufferSource, { name: 'AES-GCM' }, false, ['encrypt']);
    const ivE33 = u8hex33(KAT_SR_E.iv_hex);
    const ctTag = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv: ivE33 as BufferSource, additionalData: aadB as BufferSource }, aesKey, enc33.encode(KAT_SR_E.plaintext) as BufferSource));
    const blobBits = new Uint8Array(65 + 12 + ctTag.length);
    blobBits.set(ephPub, 0); blobBits.set(ivE33, 65); blobBits.set(ctTag, 77);
    const b64u33 = (b: Uint8Array): string => btoa(String.fromCharCode(...(b as unknown as number[]))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
    if ('jr5e.' + b64u33(blobBits) !== KAT_SR_E.blob) return false;
    const coreBlob = await srE.sealEnvelope(KAT_SR_E.plaintext, KAT_SR_E.a_pub_jwk, KAT_SR_E.eph_priv_jwk, ivE33, KAT_SR_E.aad);
    return coreBlob === KAT_SR_E.blob;
  })());
  // 9. jr5e 竄改負向量（R1 設計凍結 N1-N4）
  await A('[33] jr5e KAT 負例（竄改，R1 設計凍結）：N1 tag 翻/N2 跨 slot AAD 封/N3 封對他 pub/N4 eph_pub 損毀（off-curve）→ 全 null 不拋（off-curve＝importKey DataError 面）', (async () => {
    for (const w of [KAT_SR_E.negatives.n1_tag_byte_flip, KAT_SR_E.negatives.n2_cross_slot_aad, KAT_SR_E.negatives.n3_sealed_to_other_pub, KAT_SR_E.negatives.n4_corrupt_eph_pub]) {
      try { if ((await srE.openEnvelope(w, KAT_SR_E.a_priv_jwk, KAT_SR_E.aad)) !== null) return false; } catch { return false; }
    }
    return true;
  })());
  // 10. jr5e 面負向量（aad/私鑰/前綴/b64/截斷/空）
  await A('[33] jr5e KAT 負例（面）：錯 aad 解（同 blob 換 slot 域）/錯 a_priv（他隨機對）/前綴毀/b64 壞字元/截斷 <94B/空串 → 全 null 不拋', (async () => {
    const other = await srE.generateEnvelopeKeyPair();
    const cases: Array<[string, string, boolean]> = [
      [KAT_SR_E.blob, 'jr5e:eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee', false],
      [KAT_SR_E.blob, KAT_SR_E.aad, true],
      ['jr5x.' + KAT_SR_E.blob.slice(5), KAT_SR_E.aad, false],
      ['jr5e.!' + KAT_SR_E.blob.slice(6), KAT_SR_E.aad, false],
      ['jr5e.' + KAT_SR_E.blob.slice(5, 80), KAT_SR_E.aad, false],
      ['jr5e.', KAT_SR_E.aad, false],
    ];
    for (const [w, aad, useOther] of cases) {
      const priv = useOther ? other.privJwk : KAT_SR_E.a_priv_jwk;
      try { if ((await srE.openEnvelope(w, priv, aad)) !== null) return false; } catch { return false; }
    }
    return true;
  })());
  // 11. JWK 形面
  await A('[33] jr5e JWK 形面：jwkPubRaw 正形＝65B 0x04 頭（a_pub 與 eph_pub 皆 x/y 推導同值）＋pub（無 d）合法；負形（crv P-384/x 短形/b64url 壞/kty RS/非物件）→ null', (() => {
    const aPubRaw = srE.jwkPubRaw(KAT_SR_E.a_pub_jwk);
    const ephPubRaw = srE.jwkPubRaw(KAT_SR_E.eph_priv_jwk);
    if (aPubRaw === null || ephPubRaw === null) return false;
    if (aPubRaw.length !== 65 || aPubRaw[0] !== 0x04 || ephPubRaw[0] !== 0x04) return false;
    if (hex33(ephPubRaw) !== KAT_SR_E.eph_pub_raw_hex) return false;
    const bad33: unknown[] = [
      { kty: 'EC', crv: 'P-384', x: KAT_SR_E.a_pub_jwk.x, y: KAT_SR_E.a_pub_jwk.y },
      { kty: 'EC', crv: 'P-256', x: KAT_SR_E.a_pub_jwk.x.slice(0, 41), y: KAT_SR_E.a_pub_jwk.y },
      { kty: 'EC', crv: 'P-256', x: '!!!not-b64url!!!', y: KAT_SR_E.a_pub_jwk.y },
      { kty: 'RSA', crv: 'P-256', x: KAT_SR_E.a_pub_jwk.x, y: KAT_SR_E.a_pub_jwk.y },
      'not-an-object',
    ];
    return bad33.every((b) => srE.jwkPubRaw(b) === null);
  })());
  // 12. generateEnvelopeKeyPair roundtrip
  await A('[33] generateEnvelopeKeyPair：priv 有 d、pub 無 d；隨機對 seal→open roundtrip（己對解回、他隨機對 null）；隨機 iv（兩封 wire 異）', (async () => {
    const p1 = await srE.generateEnvelopeKeyPair();
    const p2 = await srE.generateEnvelopeKeyPair();
    if (!p1.privJwk.d || p1.pubJwk.d !== undefined) return false;
    const ivA = new Uint8Array(12); crypto.getRandomValues(ivA);
    const ivB = new Uint8Array(12); crypto.getRandomValues(ivB);
    const pt = 'R3a-random-pair-roundtrip-值';
    const bA = await srE.sealEnvelope(pt, p1.pubJwk, p2.privJwk, ivA, 'jr5x:test-slot');
    const bB = await srE.sealEnvelope(pt, p1.pubJwk, p2.privJwk, ivB, 'jr5x:test-slot');
    if (bA === bB) return false;
    if ((await srE.openEnvelope(bA, p1.privJwk, 'jr5x:test-slot')) !== pt) return false;
    return (await srE.openEnvelope(bB, p2.privJwk, 'jr5x:test-slot')) === null;
  })());
  // 13. AAD 參數化（brief L126：域常數＝部署形，換域零 core 改動）
  await A('[33] AAD 參數化（brief L126）：非預設域 aad（I 線 inbox 域例）seal→open roundtrip 成立（同 aad）＋跨 aad null——函式體未硬編 "jr5e:" 域（域常數僅部署形例，換域零 core 改動）', (async () => {
    const p = await srE.generateEnvelopeKeyPair();
    const iv = new Uint8Array(12); crypto.getRandomValues(iv);
    const aadX = 'jr5x:inbox-slot-demo';
    const pt = 'I-line-domain-demo-值';
    const blob = await srE.sealEnvelope(pt, p.pubJwk, p.privJwk, iv, aadX);
    if ((await srE.openEnvelope(blob, p.privJwk, aadX)) !== pt) return false;
    return (await srE.openEnvelope(blob, p.privJwk, 'jr5e:inbox-slot-demo')) === null;
  })());
}
}

// ── 段級帳面（誠實帳——skip 段恆列帳「未跑非通過」；全跑態逐段案數對 secCases 帳面）──
const secTotal = secOrder.reduce((a, n) => a + (secCases[n] ?? 0), 0);
const ranSecs = secOrder.filter((n) => (secRan.get(n) ?? 0) > 0);
const selTotal = secOrder.filter((n) => !onlyMode() || onlySet.has(n) || n === 24 || n === 25).reduce((a, n) => a + (secCases[n] ?? 0), 0);
const skipSecs = secOrder.filter((n) => !ranSecs.includes(n));
console.log('\n──── 段級帳面 ────');
for (const nSec of secOrder) {
  const ranN = secRan.get(nSec) ?? 0;
  const rowLabel = ranSecs.includes(nSec)
    ? (failures.length === 0 ? 'ok' : '見 ✗（失敗 ' + failures.length + '——詳上）')
    : 'skip（--only 態未選段——本輪未跑非通過）';
  console.log('[' + nSec + '] 案 ' + ranN + '/' + (secCases[nSec] ?? 0) + ' · ' + rowLabel);
  if (ranN > (secCases[nSec] ?? 0)) failures.push('[' + nSec + '] 案數超額 ranN=' + ranN + ' > 帳面 ' + (secCases[nSec] ?? 0) + '（段帳=執行帳契約——超額也 RED，J14b）');
  // 欠額也 RED（MAJOR-1，J14b 完整形，2026-10-22 r1；r2 MINOR-1：豁免面逐段收窄）：斷言被刪／
  // 循環吃空／段未進入＝靜默驗證流失，照舊全綠——段帳存在的全部意圖即抓這類流失。條件態豁免
  // （非 skip 態、非帳面虛報；逐段限定，非整輪）：--only 態僅 skip 段 ranN=0 合法（選中段照咬——
  // r1 整輪 `!onlyMode()` 過寬面已收）；POISON_GATE_INNER 內層跑份僅 sentinel 自我跳過段
  // [16]/[18]/[20]/[23]/[28]/[29]/[30]/[31]/[32] 豁免（內層實跑案數＜外層全帳＝設計中的條件態）；
  // 內層非 sentinel 段欠向照咬（U2 teeth 記錄承載；無此區分內層必 RED＝guard 必要）。
  // （sentinel 段實測面＝r2 一手實測：內層全跑 548 案，欠面＝16:1/19、18:32/39、20:37/47、
  // 23:15/18、30:20/21、31:6/7——毒化節內層跳過；28/29 內層不欠＝exemptUnder 收緊面。）
  const poisonInner = (globalThis as unknown as { process?: { env?: Record<string, string | undefined> } }).process?.env?.POISON_GATE_INNER === '1';
  const exemptUnder = (onlyMode() && !onlySet.has(nSec)) || (poisonInner && (nSec === 16 || nSec === 18 || nSec === 20 || nSec === 23 || nSec === 28 || nSec === 29 || nSec === 30 || nSec === 31 || nSec === 32));
  if (!exemptUnder && ranN < (secCases[nSec] ?? 0)) failures.push('[' + nSec + '] 案數欠額 ranN=' + ranN + ' < 帳面 ' + (secCases[nSec] ?? 0) + '（段帳=執行帳契約——欠額也 RED，J14b）');
}

console.log(`\n${passed} 斷言全綠` + (failures.length ? `；${failures.length} 失敗` : ''));
if (onlyMode()) {
  console.log('--only 態：段 ' + onlySpecDisp() + ' 運行，本輪 ' + passed + '/' + selTotal + '（含 runner 自證段 ' + ((secCases[24] ?? 0) + (secCases[25] ?? 0)) + '；總帳 ' + secTotal + ' 案非本輪載；skip ' + skipSecs.length + ' 段——本輪未跑非通過）');
}
if (failures.length) {
  console.error('失敗項：', failures);
  process.exit(1);
}

console.log('CORE-CRYPTO-VERIFY-OK(' + passed + ' assertions)' + onlyTag());