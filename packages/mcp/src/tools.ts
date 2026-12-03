/**
 * tools.ts — 兩工具定義（request／verify）。
 *
 * 零 submit 工具＝送出預設關的缺席面（R1 問 13：本 server 不送任何內容；
 * 投遞＝持祕密者經 CLI，預設關＋TTY 確認——MCP 面沒有 submit 可調）。
 * 文案不點名律（10-28 報告 §四-②）：差異化表述用「先驗後交付」類功能詞，
 * 不點任何競品名（單測 [7d] 對帳）。
 */
import type { Tool } from './protocol.ts';

const TTL_ENUM: readonly string[] = ['10m', '1h', '3d', '7d', '14d'];

export const TOOL_REQUEST: Tool = {
  name: 'request',
  description:
    'Use when you need someone to hand you a password, API key, or token — the value is never pasted into chat. ' +
    'The tool checks the live request page against the public repo\'s SHA256SUMS before handing out a link; ' +
    'on a mismatch it stops and hands out nothing. ' +
    'It creates a one-time fill-in slot and returns the fill-in link, which contains no secret — ' +
    'send it only to the intended person. ' +
    'The retrieve bundle (private key + token) is written only to a whitelisted local path (mode 600) ' +
    'and never enters the conversation. ' +
    'On clients that support MCP URL elicitation the user is asked to open the fill-in page with consent; ' +
    'if declined it falls back to the plain link. ' +
    'The tool never sends any content: the person holding the value delivers it through the CLI ' +
    '(off by default, with TTY confirmation).',
  inputSchema: {
    type: 'object',
    properties: {
      ttl: {
        type: 'string',
        enum: TTL_ENUM,
        description: 'slot 時效（免費：10m/1h/3d/7d，預設 7d；14d 需 annual）',
      },
      annual: { type: 'boolean', description: 'annual 層（14d 必填；需 annual_token_ref）' },
      annual_token_ref: {
        type: 'string',
        description: 'annual token 參照 env:NAME 或 file:PATH（白名單；自管狀態檔拒讀；權杖形不符先拒；值不入本對話）',
      },
      out: {
        type: 'string',
        description: '取回 bundle 寫入 PATH 或 file:PATH（白名單；預設＝工具狀態目錄）',
      },
      base: { type: 'string', description: '站點 base（預設 https://tacet.ink）' },
      sums: {
        type: 'string',
        description: 'SHA256SUMS 來源（URL 或本地路徑；預設＝公開 repo main/SHA256SUMS）',
      },
    },
    additionalProperties: false,
  },
};

export const TOOL_VERIFY: Tool = {
  name: 'verify',
  description:
    'Checks the live site\'s /secret and /sreq pages against the public repo\'s SHA256SUMS — ' +
    'comparing the live page hashes with the published checksums and reporting a MATCH/MISMATCH verdict ' +
    'for both pages. ' +
    'Run it before handing out a fill-in link, to confirm the site has not been swapped. ' +
    'The verdict is a result, not an error: on MISMATCH, isError stays false ' +
    '(fail-closed semantics — read the returned text).',
  inputSchema: {
    type: 'object',
    properties: {
      base: { type: 'string', description: '站點 base（預設 https://tacet.ink）' },
      sums: {
        type: 'string',
        description: 'SHA256SUMS 來源（URL 或本地路徑；預設＝公開 repo main/SHA256SUMS）',
      },
    },
    additionalProperties: false,
  },
};

export const TOOLS: readonly Tool[] = [TOOL_REQUEST, TOOL_VERIFY];
