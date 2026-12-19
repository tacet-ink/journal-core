/**
 * jr6e/testing.ts — jr6e. derandom 入口（向量／閘專用；derandom 隔離子路徑）。
 *
 * 底層 X-Wing 形（draft-connolly-cfrg-xwing-kem-11 §5.2/§5.4.1）在 keygen(seed) /
 * encapsulate(pk, eseed) 兩處皆可全量注入（確定論）；本子路徑把該注入面收斂成唯二
 * 顯式函式——正式入口（`jr6e.` 主入口）不匯出本面（正式封裝 eseed 恆內部隨機、keygen
 * 恆 CSPRNG；「正式禁止注入」的 API 層承載）。
 *
 * 消費面：凍結向量再生（scripts/generate-vectors.ts）與 verify 閘 [34]（KAT 重放＋
 * 負例牙）。應用程式碼零合法使用面：隨機 keygen／封裝一律走正式入口 `./secret/jr6e`；
 * 以本子路徑替代隨機入口＝繞過注入禁令（測試外禁用）。
 */

export { JR6E_PREFIX } from '../jr6e-core.ts';
import { requestKeyPairOf, sealCore } from '../jr6e-core.ts';

/**
 * seed 固定 keygen（derandom）：seed_R[32] → { pk[1216], seed }（確定論）。
 * 回 root seed（dk_R）；展開私鑰（SHAKE256 96B）不回傳（紀律面）。
 */
export function generateRequestKeyPairDerandom(seed: Uint8Array): { pk: Uint8Array; seed: Uint8Array } {
  return requestKeyPairOf(seed);
}

/**
 * eseed 固定封裝（derandom）：明文 → wire（確定論）。
 * eseed[64]＝ML-KEM m[32] ‖ X25519 一次性私鑰[32]（draft-11 §5.4.1 同語意）。
 * 其餘參數契約與正式 sealRequestBlob 同形（fail-loud、S1 底層 pk 檢）。
 */
export async function sealRequestBlobDerandom(plaintext: string, ek: Uint8Array, slotId: Uint8Array, aad: string, iv: Uint8Array, eseed: Uint8Array): Promise<string> {
  return sealCore(plaintext, ek, slotId, aad, iv, eseed);
}
