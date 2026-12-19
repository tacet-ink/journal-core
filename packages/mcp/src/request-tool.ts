/**
 * request-tool.ts — request 工具（貼連結主路徑＋2026-07-28 MRTR 增強面）。
 *
 * 語義與 R3b CLI request 一致（import 同一批原語：n3Gate/refs/state/request）；
 * MCP 只加兩層：協議面（session.ts）＋交付決策（本檔 chooseDelivery）：
 *   - MRTR 增強面（2026-07-28）：modern era＋client 宣稱 elicitation.url（spec 形
 *     JSONObject：{} 即支援／寬鬆 true 兩吃，存在式判定）→ 回 InputRequiredResult
 *     （inputRequests.fill＝elicitation/create url mode＋requestState）；client 帶
 *     inputResponses＋requestState 重試 → accept/decline 各自收口（decline 降級貼連結；
 *     本 server 無 submit——accept 也只交連結＋bundle 路徑）。
 *   - 貼連結主路徑（降級／legacy）：直接回 CallToolResult（fill 連結＋bundle 已寫入）。
 *
 * 完成通知面已退場（2026-07-28 規格移除 R1 問 13 第 3 項）——本檔零殘字面（閘 [4] census）。
 */
import os from 'node:os';
import path from 'node:path';
import { generateEnvelopeKeyPair } from '@tacet-ink/journal-core/secret/jr5e';
import { DEFAULT_BASE_URL, DEFAULT_SUMS_URL, n3Gate, type N3Result } from '@tacet-ink/journal-cli/dist/n3.js';
import { RefError, parseRef, resolveRefValue, stateDir } from '@tacet-ink/journal-cli/dist/refs.js';
import { resolveOutPath, writeRetrieveBundle, type RetrieveBundle } from '@tacet-ink/journal-cli/dist/state.js';
import {
  ANNUAL_TOKEN_SHAPE_REJECT,
  TTL_CHOICES,
  isAnnualTokenShape,
  isV2FillLink,
  resolveTtlMs,
  verifySreqSlotLinks,
  type SreqSlotLike,
  type TtlChoice,
} from '@tacet-ink/journal-cli/dist/request.js';
import {
  canonicalDigest,
  signState,
  verifyState,
  STATE_TTL_MS,
  type StatePayload,
} from './requeststate.ts';
import type { ClientCapabilities, ElicitResult, InputRequests } from './protocol.ts';

export type Era = 'modern' | 'legacy';

export type DeliveryChoice = 'mrtr' | 'paste-link';

/**
 * 交付決策：MRTR 增強面僅在 modern era＋client 宣稱 elicitation.url 時成立；其餘全降級貼連結（主路徑）。
 * url 能力判定＝存在式：spec 形 JSONObject（{} 即支援；schema 2026-07-28:769-773）與寬鬆
 * true 兩吃；false／缺席／非物件不觸發（review r1 R1：舊形 url===true 對 spec 形客戶端恆 false）。
 */
export function chooseDelivery(
  era: Era,
  caps: ClientCapabilities | null | undefined,
): DeliveryChoice {
  const u = caps?.elicitation?.url;
  const urlDeclared = u === true || (typeof u === 'object' && u !== null && !Array.isArray(u));
  return era === 'modern' && urlDeclared ? 'mrtr' : 'paste-link';
}

export interface RetryInfo {
  inputResponses?: Record<string, ElicitResult>;
  requestState?: string;
}

export type RequestOutcome =
  | { kind: 'result'; isError: boolean; text: string }
  | { kind: 'input_required'; inputRequests: InputRequests; requestState: string };

type RawArgs = Record<string, unknown> | undefined;

function fail(text: string): RequestOutcome {
  return { kind: 'result', isError: true, text };
}

function baseFrom(args: Record<string, unknown>): string {
  const b = typeof args.base === 'string' && args.base.length > 0 ? args.base : DEFAULT_BASE_URL;
  try {
    const u = new URL(b);
    if (u.protocol !== 'https:' && u.protocol !== 'http:') throw new Error('proto');
    return b;
  } catch {
    throw new Error(`malformed base: ${b} (expected an http/https URL)`);
  }
}

/** 交付文本共用的 tail（fill 連結＋bundle 路徑＋R1 邊界提醒） */
function deliveryTail(st: StatePayload): string {
  return [
    'Fill-in link (it carries only the slot id and a public key, so it is safe to send to the person who will fill it in):',
    st.fill_link,
    `Retrieve link written to ${st.out_path} (chmod 600; it carries the private key and the retrieve token, so never paste it into the chat)`,
    'Reminder: whoever has the fill-in link can fill it in first, so send it only to the person who should fill it in.',
  ].join('\n');
}

export async function handleRequestTool(
  rawArgs: RawArgs,
  era: Era,
  caps: ClientCapabilities | null | undefined,
  retry?: RetryInfo | null,
): Promise<RequestOutcome> {
  const args = rawArgs ?? {};
  if (retry && (retry.inputResponses !== undefined || retry.requestState !== undefined)) {
    return handleRetry(args, retry);
  }
  return handleFresh(args, era, caps);
}

/** MRTR 重試（頂層 inputResponses＋requestState；spec 2026-07-28 basic/patterns/mrtr） */
async function handleRetry(
  args: Record<string, unknown>,
  retry: RetryInfo,
): Promise<RequestOutcome> {
  if (!retry.requestState) {
    return fail('retry is missing requestState. This server only continues a request it can identify; send a new request.');
  }
  let expected: string;
  try {
    expected = await canonicalDigest({ name: 'request', arguments: args });
  } catch {
    return fail('retry arguments could not be processed (malformed); send a new request.');
  }
  const v = await verifyState(retry.requestState, expected);
  if (!v.ok) {
    const labels: Record<string, string> = {
      format: 'malformed',
      mac: 'integrity check (HMAC) failed',
      expired: `expired (valid for ${Math.round(STATE_TTL_MS / 60000)} minutes)`,
      principal: 'principal mismatch',
      digest: 'retry arguments differ from the original request (digest mismatch)',
    };
    return fail(
      `requestState verification failed (${labels[v.reason] ?? v.reason}). This server only continues a request it can verify; send a new request.`,
    );
  }
  const st = v.payload;
  const resp = retry.inputResponses ? retry.inputResponses['fill'] : undefined;
  if (!resp || typeof resp.action !== 'string') {
    return fail('retry is missing inputResponses.fill (the client\'s elicitation response)');
  }
  if (resp.action === 'decline' || resp.action === 'cancel') {
    const word = resp.action === 'decline' ? 'declined' : 'cancelled';
    return {
      kind: 'result',
      isError: false,
      text:
        `The client did not open the fill-in page (the user ${word}). Send the fill-in link below to the other person yourself:\n` +
        `slot ${st.slot_id} (tier ${st.tier}, expires ${new Date(st.exp).toISOString()})\n` +
        deliveryTail(st),
    };
  }
  if (resp.action === 'accept') {
    return {
      kind: 'result',
      isError: false,
      text:
        'The client opened the fill-in page (the user accepted). Next steps:\n' +
        `1. Send the fill-in link to the person who should fill it in (it carries only the slot id and a public key, so ordinary chat is fine):\n${st.fill_link}\n` +
        `2. When they are done, retrieve the secret with the retrieve link written to ${st.out_path} (chmod 600; it carries the private key and the retrieve token, so never paste it into the chat)\n` +
        '3. To check the site, use the verify tool (it compares the live pages with the public SHA256SUMS)',
    };
  }
  return fail(`unrecognized response action: ${String(resp.action)} (expected accept, decline or cancel)`);
}

async function handleFresh(
  args: Record<string, unknown>,
  era: Era,
  caps: ClientCapabilities | null | undefined,
): Promise<RequestOutcome> {
  let base: string;
  try {
    base = baseFrom(args);
  } catch (e) {
    return fail(e instanceof Error ? e.message : String(e));
  }
  const sums = typeof args.sums === 'string' && args.sums.length > 0 ? args.sums : DEFAULT_SUMS_URL;
  const tier: 'free' | 'annual' = args.annual === true ? 'annual' : 'free';

  // 1. annual token 參照（白名單；值永不進對話）
  let annualToken: string | null = null;
  if (tier === 'annual') {
    if (typeof args.annual_token_ref !== 'string' || args.annual_token_ref.length === 0) {
      return fail('the annual tier requires annual_token_ref (an env:NAME or file:PATH reference; the token value never enters this chat)');
    }
    const ref = parseRef(args.annual_token_ref);
    if (!ref) {
      return fail(
        'annual_token_ref must be an env:NAME or file:PATH reference. The value passed is not shown here; never put the token itself in this field.',
      );
    }
    try {
      annualToken = resolveRefValue(ref);
    } catch (e) {
      if (e instanceof RefError) return fail(e.message);
      throw e;
    }
    // 驗形（N3 之前＝不合形零網路；值不回顯；與 CLI 共用同一判定與訊息）
    if (!isAnnualTokenShape(annualToken)) {
      return fail(ANNUAL_TOKEN_SHAPE_REJECT);
    }
  }

  // 2. N3 閘（交付前必跑；失敗＝不開 slot、不交連結——零 API）
  const n3: N3Result = await n3Gate(base, sums);
  if (!n3.match) {
    const lines = [
      'Page check stopped: the live /sreq page does not match the public repo\'s SHA256SUMS (or could not be fetched). No link was handed out and no slot was opened.',
      `  live:   ${n3.url}`,
    ];
    if (n3.liveSha) lines.push(`  live sha256:   ${n3.liveSha}`);
    if (n3.sumsSha) lines.push(`  sums sha256:   ${n3.sumsSha}`);
    lines.push(`  reason: ${n3.reason} (${n3.detail})`);
    lines.push('  Trust anchor: the public repo on GitHub. This stop means the page check is working as designed.');
    return fail(lines.join('\n'));
  }
  const n3Line = n3.liveSha
    ? `Page check ok: /sreq sha256 matches SHA256SUMS (${n3.liveSha.slice(0, 12)}…)`
    : 'Page check ok: /sreq sha256 matches SHA256SUMS';

  // ttl（同 CLI 語義：14d 需 annual）
  const ttl = (typeof args.ttl === 'string' && args.ttl.length > 0 ? args.ttl : '7d') as TtlChoice;
  if (!(TTL_CHOICES as readonly string[]).includes(ttl)) {
    return fail(`ttl must be one of ${TTL_CHOICES.join('/')} (got ${ttl})`);
  }
  let ttlMs: number;
  try {
    ttlMs = resolveTtlMs(ttl, tier);
  } catch (e) {
    if (e instanceof RefError) return fail(e.message);
    throw e;
  }

  // 3. 交付前預先核對 out（fail-early：越界/已存在＝零 slot 消耗）
  let preOutPath: string | null = null;
  if (args.out !== undefined) {
    if (typeof args.out !== 'string' || args.out.length === 0) {
      return fail('out must be a path (PATH or file:PATH)');
    }
    try {
      preOutPath = resolveOutPath(args.out, null);
    } catch (e) {
      if (e instanceof RefError) return fail(e.message);
      throw e;
    }
  }

  // 4. 金鑰對（core generateEnvelopeKeyPair；P-256）
  const pair = await generateEnvelopeKeyPair();
  const { privJwk, pubJwk } = pair;

  // 5. 開 slot（canonical 相對 URL 核驗；連結用 N3 實取 origin 組裝）
  const base0 = base.replace(/\/+$/, '');
  const body: Record<string, unknown> = { a_pub_jwk: pubJwk, ttl_ms: ttlMs };
  if (annualToken !== null) body.annual_token = annualToken;
  let slot: Record<string, unknown>;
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
        const j = JSON.parse(text) as { error?: unknown };
        if (j && typeof j.error === 'string') msg = j.error;
      } catch {
        /* 非 JSON 錯誤體＝原樣 */
      }
      return fail(`slot open failed: HTTP ${res.status}; ${msg.slice(0, 300)}`);
    }
    slot = JSON.parse(text) as Record<string, unknown>;
  } catch (e) {
    return fail(`slot open failed (network): ${e instanceof Error ? e.message : String(e)}`);
  }
  const need: Array<[string, (v: unknown) => boolean]> = [
    ['slot_id', (v) => typeof v === 'string' && /^[0-9a-f]{32}$/.test(v)],
    ['token', (v) => typeof v === 'string' && v.length > 0],
    ['exp', (v) => typeof v === 'number' && v > Date.now()],
    ['slot_nonce', (v) => typeof v === 'string' && v.length > 0],
    ['fill_url', (v) => typeof v === 'string'],
    ['retrieve_url', (v) => typeof v === 'string'],
  ];
  for (const [k, f] of need) {
    if (!f(slot[k])) {
      return fail(`server response shape mismatch (${k} missing or invalid); stopped without building a link.`);
    }
  }
  // 連結核驗＋組裝（cli verifySreqSlotLinks 單一真源）：origin＝N3 實抓 origin；
  // server URL 欄只收相對 canonical 形（M2 fill_url 帶 query p=，解碼後逐欄比對本機公鑰）
  const origin = new URL(n3.url).origin;
  // v2 (h=) fill_url from the server: tool error with a stable sentence, nothing handed out
  if (isV2FillLink(slot.fill_url, origin)) {
    return fail('request failed: the server returned a fill-in link in the v2 (h=) form; this tool version creates v1 (p=) requests only');
  }
  const chk = verifySreqSlotLinks(origin, slot as unknown as SreqSlotLike, pubJwk, privJwk);
  if (!chk.ok) {
    return fail(`server response URL field is not in canonical form (${chk.reason}); stopped without building a link.`);
  }
  const fillLink = chk.fillLink;
  const retrieveLink = chk.retrieveLink;

  // 6. 取回 bundle 落盤（白名單＋600）
  const slotId = slot.slot_id as string;
  const exp = slot.exp as number;
  const slotNonce = slot.slot_nonce as string;
  const bundle: RetrieveBundle = {
    v: 1,
    slot_id: slotId,
    tier,
    exp,
    opened_at: Date.now(),
    slot_nonce: slotNonce,
    retrieve_link: retrieveLink,
    note: 'retrieve_link carries your private key (fragment #k=) and the retrieve token (&t=). Use it only for local retrieval; never paste it into the chat.',
  };
  let outPath: string;
  try {
    const target = preOutPath ?? path.join(stateDir(), `${slot.slot_id}.retrieve.json`);
    outPath = writeRetrieveBundle(target, bundle);
  } catch (e) {
    if (e instanceof RefError) return fail(e.message);
    throw e;
  }

  // 7. 交付決策
  if (chooseDelivery(era, caps) === 'mrtr') {
    const reqDigest = await canonicalDigest({ name: 'request', arguments: args });
    const payload: StatePayload = {
      v: 1,
      tool: 'request',
      slot_id: slotId,
      tier,
      exp,
      origin,
      out_path: outPath,
      fill_link: fillLink,
      req_digest: reqDigest,
      principal: os.userInfo().username,
      iat: Date.now(),
    };
    const requestState = await signState(payload);
    return {
      kind: 'input_required',
      inputRequests: {
        fill: {
          method: 'elicitation/create',
          params: {
            mode: 'url',
            message:
              'Open this fill-in link to enter the secret. The link carries only the slot id and a public key; what you type there does not pass through this chat or this MCP server. ' +
              'You can close the page once you have filled it in; the agent retrieves the secret only after you confirm.',
            url: fillLink,
          },
        },
      },
      requestState,
    };
  }
  return {
    kind: 'result',
    isError: false,
    text:
      `${n3Line}\nslot ${slotId} (tier ${tier}, expires ${new Date(exp).toISOString()})\n` +
      deliveryTail({
        v: 1,
        tool: 'request',
        slot_id: slotId,
        tier,
        exp,
        origin,
        out_path: outPath,
        fill_link: fillLink,
        req_digest: '',
        principal: os.userInfo().username,
        iat: Date.now(),
      }),
  };
}
