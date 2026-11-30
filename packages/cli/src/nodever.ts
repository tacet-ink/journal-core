/**
 * nodever.ts — `tacet-secret` 執行時 Node 版本閘的純函式面（JC2：journal-cli 0.12.1）。
 *
 * 背景：0.12.1 起 package.json 摘除 `engines`（舊 Node 上 npm 會改挑「符合的最高版」＝
 * 0.0.0 stub）；版本下限改由 bin 入口（src/bin.ts → dist/bin.js）在執行時強制。
 *
 * 本檔零 import——bin.ts 在版本檢查前只載入本檔，任何 Node 版本都必須能解析並執行它。
 *
 * 比較語義：解析成 [major, minor, patch] 數字三元組逐位比較（禁字串 compare——
 * '24.10.0' 對 '24.7.0' 字串比會錯）。每段取數字前綴（容忍 `24.7.0-nightly20250415abc`
 * 之類尾巴）；缺段或無數字前綴補 0。
 */

export const MIN_NODE_VERSION = '24.7.0';

function parseTriple(v: string): [number, number, number] {
  const parts = String(v).trim().replace(/^v/i, '').split('.');
  const out: [number, number, number] = [0, 0, 0];
  for (let i = 0; i < 3; i++) {
    const m = /^\d+/.exec(parts[i] ?? '');
    out[i] = m ? Number(m[0]) : 0;
  }
  return out;
}

/** current ≥ minimum（數字三元組逐位比較）。 */
export function nodeMeets(current: string, minimum: string): boolean {
  const a = parseTriple(current);
  const b = parseTriple(minimum);
  for (let i = 0; i < 3; i++) {
    if (a[i] !== b[i]) return a[i] > b[i];
  }
  return true;
}
