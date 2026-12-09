/**
 * refs.ts — env:/file: 參照解析＋白名單（request-secret brief §四 L128-129 設計原則：
 * 值永不回模型上下文——輸入以參照（env 變數名／檔案路徑）進 CLI，參照路徑採白名單
 * （外洩通道風險面）；參照值只進 CLI 程序記憶體、永不上 stdout）。
 *
 * 白名單來源（合併，全數 realpath 後比對）：
 *   1. 內建：<home>/.tacet-secret（工具狀態目錄——取件連結包落檔預設位；file: 參照對其內一律拒讀＝deny 優先）
 *   2. env：TACET_SECRET_WHITELIST（':' 分隔路徑；目錄＝前綴匹配、檔案＝精確匹配）
 *   3. 檔：<home>/.tacet-secret/whitelist（每行一路徑；'#' 註解；空白行跳過）
 *
 * file: 參照：resolve＋realpath 後必落在白名單目錄內（分隔符界）或恰等白名單檔案；
 *   目錄／設備／缺席一律拒（/dev/stdin 等管道形被 realpath 界線天然擋下）。
 *   拒絕優先：realpath 落於工具狀態目錄或取件包檔名族（isReservedRealPath；檔名族不分大小寫）＝拒
 *   （ref-file-reserved），先於白名單判定——白名單即使涵蓋該路徑亦不讀；realpath 前另有詞法預拒
 *   （字面同族／stateDir 字面前綴：存在與否同 code 同訊息，訊息不回顯引用字面）。
 * env: 參照：變數名必在白名單內——TACET_SECRET_ENV_WHITELIST（',' 分隔，在場即為唯一
 *   真相）；未設時預設規則＝名字以 TACET_SECRET_ 開頭。值缺席或空串＝拒。
 *
 * 誠實界線：白名單由操作者在 agent 啟動環境／狀態檔預設——agent 能自設 env 就能自讀
 *   該 env（同信任域）；白名單的紀律面＝把「參照路徑」收進可稽核的有限集，模型上下文
 *   永遠只出現參照字面、不出現值。
 */

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

export const ENV_WHITELIST_VAR = 'TACET_SECRET_WHITELIST';
export const ENV_NAME_WHITELIST_VAR = 'TACET_SECRET_ENV_WHITELIST';
/** env: 參照預設前綴規則（未設 TACET_SECRET_ENV_WHITELIST 時生效） */
export const ENV_NAME_DEFAULT_PREFIX = 'TACET_SECRET_';

export type RefKind = 'env' | 'file';

export interface Ref {
  kind: RefKind;
  /** env: 變數名；file: 原始路徑（未 resolve） */
  value: string;
}

export class RefError extends Error {
  readonly code:
    | 'ref-invalid-form'
    | 'ref-file-not-whitelisted'
    | 'ref-file-missing'
    | 'ref-file-not-regular'
    | 'ref-env-not-whitelisted'
    | 'ref-env-missing'
    | 'ref-file-reserved';
  constructor(
    code:
      | 'ref-invalid-form'
      | 'ref-file-not-whitelisted'
      | 'ref-file-missing'
      | 'ref-file-not-regular'
      | 'ref-env-not-whitelisted'
      | 'ref-env-missing'
      | 'ref-file-reserved',
    message: string,
  ) {
    super(message);
    this.name = 'RefError';
    this.code = code;
  }
}

/** 解析 'env:NAME'／'file:PATH'；其餘字面＝null（呼叫端報用法錯） */
export function parseRef(s: string): Ref | null {
  if (s.startsWith('env:')) {
    const name = s.slice('env:'.length);
    if (name.length === 0 || /[:/\s]/.test(name)) return null;
    return { kind: 'env', value: name };
  }
  if (s.startsWith('file:')) {
    const p = s.slice('file:'.length);
    if (p.length === 0) return null;
    return { kind: 'file', value: p };
  }
  return null;
}

export function stateDir(): string {
  return path.join(os.homedir(), '.tacet-secret');
}

interface WhitelistSets {
  dirs: string[]; // realpath 目錄
  files: string[]; // realpath 檔案
}

function readWhitelistFile(dir: string): string[] {
  const f = path.join(dir, 'whitelist');
  let raw: string;
  try {
    raw = fs.readFileSync(f, 'utf8');
  } catch {
    return []; // 檔缺席＝零條（非錯）
  }
  const out: string[] = [];
  for (const line of raw.split('\n')) {
    const t = line.trim();
    if (t.length === 0 || t.startsWith('#')) continue;
    out.push(t);
  }
  return out;
}

/** 組白名單（realpath 後；不存在的路徑靜默略過＝不構成界線）。 */
export function loadWhitelist(homeDir: string = os.homedir()): WhitelistSets {
  const entries: string[] = [path.join(homeDir, '.tacet-secret')];
  const envWl = process.env[ENV_WHITELIST_VAR];
  if (envWl) {
    for (const p of envWl.split(':')) {
      const t = p.trim();
      if (t.length > 0) entries.push(t);
    }
  }
  entries.push(...readWhitelistFile(path.join(homeDir, '.tacet-secret')));
  const sets: WhitelistSets = { dirs: [], files: [] };
  for (const e of entries) {
    let real: string;
    try {
      real = fs.realpathSync(path.resolve(homeDir, e));
    } catch {
      continue; // 路徑不存在＝不構成界線（誠實：缺席的白名單項不擋任何事）
    }
    const st = fs.statSync(real);
    if (st.isDirectory()) {
      if (!sets.dirs.includes(real)) sets.dirs.push(real);
    } else if (st.isFile()) {
      if (!sets.files.includes(real)) sets.files.push(real);
    }
  }
  return sets;
}

/**
 * 取件包檔名尾（writeRetrieveBundle 預設 <slot_id>.retrieve.json；--out 可落任何白名單路徑）。
 * 小寫字面；檔名族比對不分大小寫（basename 先 toLowerCase 再比——realpath 不摺疊大小寫）。
 */
const RETRIEVE_BUNDLE_SUFFIX = '.retrieve.json';

/** 拒讀面恆定訊息（不插值引用字面——存在與否、詞法或 realpath 判拒一律全等） */
const RESERVED_REF_MSG = 'file reference rejected: the path is inside the tool state directory or matches the retrieve bundle file family; it is never read as a reference';

/**
 * 拒讀面判定：工具狀態目錄子樹＋取件包檔名族（file: 參照；拒絕優先於白名單——白名單語意不變）。
 * 入參＝已 realpath 的路徑（symlink 以終點判，原始字面不可繞）。涵蓋：
 *   - stateDir 本身及其下一切：<slot_id>.retrieve.json（取件包：retrieve_link 含取件 token
 *     與 A 端私鑰）、mcp-state.key（MCP requestState 32B HMAC 金鑰）、whitelist（白名單設定）
 *   - 任意位置 basename *.retrieve.json（--out 自訂白名單路徑落包＝同一自管家族）；
 *     檔名族比對不分大小寫（*.RETRIEVE.json 等變體同族）
 * stateDir 兩形皆比（字面 resolve 形＋realpath 形）：home 路徑含 symlink 時 real 恆為解析形。
 */
function isReservedRealPath(real: string): boolean {
  const sd = path.resolve(stateDir());
  const forms = [sd];
  try {
    const sdReal = fs.realpathSync.native(sd);
    if (sdReal !== sd) forms.push(sdReal);
  } catch {
    /* stateDir 缺席＝僅字面形（其下無檔可被 realpath 解出） */
  }
  for (const d of forms) {
    if (real === d || real.startsWith(d + path.sep)) return true;
  }
  return path.basename(real).toLowerCase().endsWith(RETRIEVE_BUNDLE_SUFFIX);
}

export function withinWhitelist(real: string, sets: WhitelistSets): boolean {
  if (sets.files.includes(real)) return true;
  for (const d of sets.dirs) {
    if (real === d) return false; // 目錄本身不是「目錄內的檔案」
    if (real.startsWith(d + path.sep)) return true;
  }
  return false;
}

/**
 * 解析參照→值（白名單守衛；拒＝RefError，永不外洩值）。
 * file: 讀 UTF-8 fatal（非法編碼＝拒，不送半解值）；內容按位元組原樣（零 trim）。
 */
export function resolveRefValue(ref: Ref, sets?: WhitelistSets): string {
  const wl = sets ?? loadWhitelist();
  if (ref.kind === 'env') {
    let allowed: boolean;
    const nameWl = process.env[ENV_NAME_WHITELIST_VAR];
    if (nameWl !== undefined) {
      const names = nameWl.split(',').map((s) => s.trim()).filter((s) => s.length > 0);
      allowed = names.includes(ref.value);
    } else {
      allowed = ref.value.startsWith(ENV_NAME_DEFAULT_PREFIX);
    }
    if (!allowed) {
      throw new RefError(
        'ref-env-not-whitelisted',
        `env reference rejected: the variable name ${ref.value} is not whitelisted (default rule: names starting with ${ENV_NAME_DEFAULT_PREFIX}; or list it in ${ENV_NAME_WHITELIST_VAR})`,
      );
    }
    const v = process.env[ref.value];
    if (v === undefined || v.length === 0) {
      throw new RefError('ref-env-missing', `env reference rejected: the variable ${ref.value} is missing or empty`);
    }
    return v;
  }
  // file:
  const abs = path.resolve(ref.value);
  // 詞法預拒（realpath 前；存在與否一律同形）：取件包檔名族不分大小寫＋stateDir 字面前綴——
  // 訊息恆定不回顯引用字面；stateDir 內 symlink 終點面仍由後段 realpath 判拒
  const nameLower = path.basename(abs).toLowerCase();
  const sdLit = path.resolve(stateDir());
  if (nameLower.endsWith(RETRIEVE_BUNDLE_SUFFIX) || abs === sdLit || abs.startsWith(sdLit + path.sep)) {
    throw new RefError('ref-file-reserved', RESERVED_REF_MSG);
  }
  let real: string;
  try {
    real = fs.realpathSync(abs); // 白名單比對與讀檔＝既有 JS 版 realpath 語意（零動）
  } catch {
    throw new RefError('ref-file-missing', `file reference rejected: the path does not exist (${ref.value})`);
  }
  let realNative: string | null = null;
  try {
    realNative = fs.realpathSync.native(abs); // 拒讀面第二形（大小寫不敏感檔案系統還原真名）
  } catch {
    /* native 解析失敗＝僅以 JS 版形判拒 */
  }
  // 拒絕優先：狀態目錄子樹／取件包檔名族（兩形 realpath 對比）——先於 stat 與白名單判定，不讀、不回顯內容
  if (isReservedRealPath(real) || (realNative !== null && isReservedRealPath(realNative))) {
    throw new RefError('ref-file-reserved', RESERVED_REF_MSG);
  }
  let st: fs.Stats;
  try {
    st = fs.statSync(real);
  } catch {
    throw new RefError('ref-file-missing', `file reference rejected: the path does not exist (${ref.value})`);
  }
  if (!st.isFile()) {
    throw new RefError('ref-file-not-regular', `file reference rejected: not a regular file (${ref.value})`);
  }
  if (!withinWhitelist(real, wl)) {
    throw new RefError(
      'ref-file-not-whitelisted',
      `file reference rejected: ${ref.value} is not whitelisted (${ENV_WHITELIST_VAR}; ${stateDir()}/whitelist)`,
    );
  }
  const buf = fs.readFileSync(real);
  let text: string;
  try {
    text = new TextDecoder('utf-8', { fatal: true }).decode(buf);
  } catch {
    throw new RefError('ref-file-not-regular', `file reference rejected: content is not valid UTF-8 (${ref.value})`);
  }
  return text;
}
