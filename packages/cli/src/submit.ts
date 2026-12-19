/**
 * submit.ts — `tacet-secret submit`（預設關＋人確認才動；R1 問 5/L129）。
 *
 * 動線：
 *   1. 填寫連結形檢（?s=32hex＋p=<b64url JWK>：query p= 優先（M2 形），舊形 fragment #p= 相容；
 *      公鑰過 core jwkPubRaw）
 *   2. 內容參照（env:/file:，白名單守衛）→ 值進程序記憶體（永不上 stdout）
 *   3. **人確認閘（在一切 API 呼叫之前）**：非 TTY＝直接拒（exit 3，零 API）；
 *      TTY＝印摘要（slot id／目的／來源參照／內容長度——零內容）＋要求輸入 slot id
 *   4. ephemeral 一用一換＋iv 隨機＋sealEnvelope（core；AAD＝jr5e:<slot_id>）
 *   5. POST /api/sreq/fill?s=（write-once；404 三因不可區分直轉；零重試）
 *   6. 成功面＝「已寫入：conf_code=xxxx」（conf_code＝同一性指紋非授權，R1 問 10）
 *
 * 誠實界線：投遞前，內容已從白名單參照進 CLI 程序記憶體；本工具不改變內容此前
 * 已進 agent/模型上下文的事實（I 線界線）。
 */

import {
  JR5E_AAD_DOMAIN,
  JR5E_IV_BYTES,
  generateEnvelopeKeyPair,
  jwkPubRaw,
  openEnvelope,
  sealEnvelope,
  type JwkEC,
} from '@tacet-ink/journal-core/secret/jr5e';
import { RefError, parseRef, resolveRefValue } from './refs.ts';
import { V2_SUBMIT_REFUSAL, isV2FillLink } from './request.ts';

export interface FillLinkParts {
  slotId: string;
  pubJwk: JwkEC;
  origin: string; // protocol + host（摘要展示用）
  fillUrl: URL;
}

/** 填寫連結形檢；失敗＝null（呼叫端報用法錯，零 API）。 */
export function parseFillLink(s: string): FillLinkParts | null {
  let u: URL;
  try {
    u = new URL(s);
  } catch {
    return null;
  }
  if (u.protocol !== 'http:' && u.protocol !== 'https:') return null;
  if (u.pathname !== '/sreq' && u.pathname !== '/sreq/') return null;
  const slotId = u.searchParams.get('s');
  if (!slotId || !/^[0-9a-f]{32}$/.test(slotId)) return null;
  // M2 形＝query p=；舊形 fragment #p= 相容；兩形並存必須同值，異值並存＝明示拒收（null→呼叫端用法錯）。
  const q = u.searchParams.get('p');
  const pFrag = u.hash.startsWith('#p=') ? u.hash.slice('#p='.length) : null;
  if (q !== null && pFrag !== null && q !== pFrag) return null;
  const p = q ?? pFrag;
  if (!p) return null;
  let jwk: unknown;
  try {
    jwk = JSON.parse(Buffer.from(p, 'base64url').toString('utf8'));
  } catch {
    return null;
  }
  if (!jwkPubRaw(jwk as JwkEC)) return null;
  return { slotId, pubJwk: jwk as JwkEC, origin: u.origin, fillUrl: u };
}

export interface SubmitOpts {
  base: string;
  /** 填寫連結（第一參數） */
  fillLink: string;
  /** 內容來源參照（env:NAME｜file:PATH；白名單） */
  sourceRef: string;
  /** 確認輸入（--confirm-input 測試/CI 面；預設走 stdin TTY） */
  confirmInput: string | null;
  /** 非互動測試面：跳過 TTY 要求（仍須 --confirm-input 提供確認值） */
  allowNonTty: boolean;
}

export interface SubmitOutcome {
  exit: number;
  lines: string[];
  stderr?: string[];
}

/** 確認閘判定（獨立可測）：非 TTY 且非 allowNonTty＝'no-tty'；其餘＝'tty'。 */
export function confirmGateState(allowNonTty: boolean): 'no-tty' | 'tty' {
  const tty =
    (typeof process.stdin.isTTY === 'boolean' && process.stdin.isTTY) ||
    (typeof process.stdout.isTTY === 'boolean' && process.stdout.isTTY);
  return tty || allowNonTty ? 'tty' : 'no-tty';
}

/**
 * 讀一行 stdin（data 事件面；不用 for-await——for-await break 會 return() 迭代器、
 * destroy 掉 process.stdin，同程序第二次確認會吃 AbortError；e2e S2 實證）。
 */
function readLineFromStdin(): Promise<string> {
  return new Promise((resolve, reject) => {
    let buf = '';
    const timer = setTimeout(() => {
      cleanup();
      reject(new Error('Confirmation input timed out (no input within 30s)'));
    }, 30_000);
    timer.unref();
    const onData = (chunk: Buffer | string): void => {
      buf += chunk.toString('utf8');
      const i = buf.indexOf('\n');
      if (i !== -1) {
        cleanup();
        resolve(buf.slice(0, i).trim());
      }
    };
    const onErr = (e: Error): void => {
      cleanup();
      reject(e);
    };
    const cleanup = (): void => {
      clearTimeout(timer);
      process.stdin.removeListener('data', onData);
      process.stdin.removeListener('error', onErr);
      process.stdin.pause();
    };
    process.stdin.resume();
    process.stdin.on('data', onData);
    process.stdin.once('error', onErr);
  });
}

export async function runSubmit(o: SubmitOpts): Promise<SubmitOutcome> {
  const lines: string[] = [];
  const stderr: string[] = [];
  // 1. 填寫連結形檢（零 API）；v2 (h=) form is refused first with its own stable sentence
  //    (parseFillLink and the v1 p= rules stay unchanged)
  if (isV2FillLink(o.fillLink)) {
    return { exit: 2, lines: [], stderr: [V2_SUBMIT_REFUSAL] };
  }
  const parts = parseFillLink(o.fillLink);
  if (!parts) {
    return { exit: 2, lines: [], stderr: ['submit rejected: the fill-in link has an invalid form (it must point at /sreq?s=<32 hex> and carry p=<b64url public key JWK>; query p= is preferred; the old #p= fragment form is still accepted; when both are present, they must carry the same value)'] };
  }
  // 2. 內容參照（白名單；值只進程序記憶體）
  const ref = parseRef(o.sourceRef);
  if (!ref) {
    return {
      exit: 2,
      lines: [],
      stderr: ['submit rejected: the content source must be a reference of the form env:NAME or file:PATH (the value never goes on the command line)'],
    };
  }
  let content: string;
  try {
    content = resolveRefValue(ref);
  } catch (e) {
    if (e instanceof RefError) {
      return { exit: 4, lines: [], stderr: [e.message] };
    }
    throw e;
  }
  // 3. 人確認閘（一切 API 之前）
  const gate = confirmGateState(o.allowNonTty);
  if (gate === 'no-tty') {
    stderr.push(
      'submit is off by default: this run has no interactive TTY, so no person can confirm. Nothing was sent. To deliver: run this command by hand at a terminal, or in CI pass --allow-non-tty --confirm-input <slot_id> explicitly.',
    );
    return { exit: 3, lines: [], stderr };
  }
  const byteLen = Buffer.byteLength(content, 'utf8');
  const srcLabel = ref.kind === 'env' ? `env reference (variable ${ref.value})` : `file reference (whitelisted path)`;
  lines.push(`About to deliver content to ${parts.origin}/sreq (slot ${parts.slotId}):`);
  lines.push(`  source: ${srcLabel}, ${byteLen} bytes (UTF-8; the content itself is never shown)`);
  let answer: string;
  if (o.confirmInput !== null) {
    answer = o.confirmInput;
  } else {
    process.stdout.write('Type the slot id to confirm delivery (anything else aborts): ');
    answer = await readLineFromStdin();
  }
  if (answer !== parts.slotId) {
    lines.push('Aborted. Nothing was sent.');
    return { exit: 5, lines };
  }
  // 4. 封包（core sealEnvelope；eph 一用一換；iv 隨機 12B；AAD 含 slot 防跨 slot 重放）
  const base0 = o.base.replace(/\/+$/, '');
  const eph = await generateEnvelopeKeyPair();
  const iv = crypto.getRandomValues(new Uint8Array(JR5E_IV_BYTES));
  const aad = JR5E_AAD_DOMAIN + parts.slotId;
  let blob: string;
  try {
    blob = await sealEnvelope(content, parts.pubJwk, eph.privJwk, iv, aad);
  } finally {
    delete (eph.privJwk as Partial<JwkEC>).d; // 私鑰用完即銷（記憶體面）
  }
  // 5. 投遞（write-once；零重試）
  let res: Response;
  try {
    res = await fetch(`${base0}/api/sreq/fill?s=${parts.slotId}`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ ciphertext: blob }),
    });
  } catch (e) {
    lines.push('Delivery failed (network): nothing was written. ' + String(e));
    return { exit: 1, lines };
  }
  const text = await res.text();
  let j: any = null;
  try {
    j = JSON.parse(text);
  } catch {
    /* 非 JSON＝錯面原文 */
  }
  if (res.status === 200 && j && j.ok) {
    lines.push(`Written: slot ${parts.slotId} is filled. Fill fingerprint conf_code=${j.conf_code} (the receiver uses it to check which copy arrived; it is a matching fingerprint, not an authorization).`);
    return { exit: 0, lines };
  }
  if (res.status === 404) {
    lines.push('This slot can no longer be filled (already filled, expired, or missing; the three cases cannot be told apart). Nothing was written.');
    return { exit: 1, lines };
  }
  if (res.status === 400) {
    lines.push(`Server rejected it (shape or size cap): ${j && typeof j.error === 'string' ? j.error : text.slice(0, 300)}. Nothing was written.`);
    return { exit: 1, lines };
  }
  if (res.status === 429) {
    lines.push('Rate limited (429). Nothing was written. submit does not retry automatically: with write-once slots a retry only causes confusion.');
    return { exit: 1, lines };
  }
  lines.push(`Delivery failed: HTTP ${res.status}. Nothing was written.`);
  return { exit: 1, lines };
}
