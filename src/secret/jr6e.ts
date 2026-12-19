/**
 * jr6e.ts — X-Wing 單向索取封裝原語（jr6e.，request-secret v2 正式入口）。
 *
 * 位元組規格＝X-Wing draft-connolly-cfrg-xwing-kem-11 §5（ML-KEM-768＋X25519；
 * 組合器照上游 `ml_kem768_x25519` 原樣——vendored @noble/post-quantum 為單一來源、
 * 零自寫組合器）；HKDF-SHA256（RFC 5869）＋AES-256-GCM 為 AEAD 層。格式文件
 * `docs/format-spec.md` §4.17；向量 `docs/vectors/kat.json` `jr6e_kat`（閘 [34]/[35] 守門）。
 *
 * 版本契約：payload 佈局與 KDF 由 `jr6e.` 前綴界定；升級＝換新前綴；既有 `jr5e.` 原語
 * 契約不動（舊前綴照常可解——前綴族鐵律），本檔不更動其任何凍結語義。
 *
 * 入口切割（derandom 隔離）：本檔＝正式入口——keygen 只走 CSPRNG、封裝 eseed 內部隨機
 * （零注入面）；seed 固定 keygen／eseed 封裝＝向量／閘專用，只經 `jr6e/testing` 子路徑
 * 提供且不從本入口匯出（正式入口對注入面封閉——鐵則「正式禁止注入」）。
 *
 * 單向語意（v1 同構）：A（索取端）seed_R 即解封鑰（dk_R，32B，進領取連結 fragment ＝43 字）；
 * B（填表端）以槽公鑰 ek_R 封裝、用完即棄一次性 eseed；B 端無解還路。ek_R（1216B）由
 * 伺服器暫存、填寫頁經 `h= ＝ b64url(ekh)` 承諾（43 字）對比——替換必被承諾揭穿（頁面面）。
 *
 * 解封裝語意（ML-KEM implicit rejection）：竄改密文不解拋 → AEAD 認證層統一呈現 null；
 * 錯 dk 同形（null 不拋）。HKDF salt＝th（對話摘要綁 slot/ek/ct）；info ＝ AAD 字面
 * `'jr6e:<slot_id>'`（與 GCM AAD 同字面）；展開私鑰（SHAKE256 96B）零 API 面不外流。
 *
 * 失敗契約：openRequestBlob 對前綴/形/b64/長度/封裝/GCM/UTF-8 任何一環回 null 不拋；
 * sealRequestBlob 壞輸入 fail-loud（TypeError）；畸形 ek（含 ML-KEM 係數 ≥ q）於封裝時
 * 由底層 pk modulus 檢查拋錯（fail-loud——S1 公鑰形檢承載）。
 */

import { openCore, requestKeyPairOf, sealCore } from './jr6e-core.ts';

export {
  JR6E_PREFIX,
  JR6E_AAD_DOMAIN,
  JR6E_EK_DOMAIN,
  JR6E_TH_DOMAIN,
  JR6E_FP_DOMAIN,
  JR6E_EK_BYTES,
  JR6E_CT_XWING_BYTES,
  JR6E_SEED_BYTES,
  JR6E_ESEED_BYTES,
  JR6E_SLOT_BYTES,
  JR6E_IV_BYTES,
  JR6E_GCM_TAG_BYTES,
  JR6E_BLOB_MIN_BYTES,
  JR6E_BLOB_MAX_FREE_BYTES,
  JR6E_BLOB_MAX_BYTES,
  JR6E_CIPHER_MIN_CHARS,
  JR6E_CIPHER_MAX_FREE_CHARS,
  JR6E_CIPHER_MAX_CHARS,
  ekHashOf,
  dialogHashOf,
  aeadKeyOf,
  fingerprintOf,
} from './jr6e-core.ts';

/**
 * 生索取金鑰對（CSPRNG）：seed_R 32B（dk_R，進領取連結 fragment）→ ek_R 1216B。
 * 回 { pk, seed }——回 root seed（dk_R），不回展開私鑰（96B 展開面零 API 面）。
 */
export function generateRequestKeyPair(): { pk: Uint8Array; seed: Uint8Array } {
  return requestKeyPairOf(crypto.getRandomValues(new Uint8Array(32)));
}

/**
 * 封裝（B 端寫面）：明文 → 對 ek_R 的單向封裝 wire。
 * 隨機面：內部 64B eseed（CSPRNG）——無注入參數（注入面＝`jr6e/testing` 專屬）。
 * iv 必顯式傳 12B（KAT 可重放）；壞輸入 fail-loud（TypeError）；畸形 ek 由底層拋錯（S1）。
 */
export async function sealRequestBlob(plaintext: string, ek: Uint8Array, slotId: Uint8Array, aad: string, iv: Uint8Array): Promise<string> {
  return sealCore(plaintext, ek, slotId, aad, iv, null);
}

/**
 * 解封（A 端讀面，null 契約）：wire ＋ dk_R（seed_R 32B）＋ slot_id_raw（16B）＋ ek_R（承諾對應
 * 公鑰）＋ AAD → 明文。slot/ek 為 th 重算必要輸入（th 綁 slot‖ek‖ct——線形不攜帶者由呼叫端
 * 提供；伺服器領取路線持有兩者）。任何一環失敗即 null（§1.6 牙；`jr5e.` 字丟入＝null）。
 */
export async function openRequestBlob(blob: unknown, seed: unknown, slotId: unknown, ek: unknown, aad: unknown): Promise<string | null> {
  return openCore(blob, seed, slotId, ek, aad);
}
