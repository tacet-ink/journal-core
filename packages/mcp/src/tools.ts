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
    'Use when you need someone to give you a password, API key, or token. Do not ask for the value in the chat. ' +
    'Before handing out a link, the tool checks the live /sreq page against SHA256SUMS in the public repo; ' +
    'on a mismatch it stops and hands out nothing. ' +
    'It then opens a one-time fill-in slot and returns the fill-in link, which carries only the slot id ' +
    'and a public key, nothing that can decrypt. Send it only to the person who should fill it in. ' +
    'The retrieve link (private key and token) is written to a whitelisted local file (mode 600); ' +
    'only the file path is returned, never its contents. ' +
    'On clients that declare MCP URL elicitation support, the client may also offer to open the fill-in page, ' +
    'with the user\'s consent; either way the fill-in link is returned. ' +
    'This tool never sends a secret itself: the person holding the value fills it in on the fill-in page, ' +
    'or sends it with the CLI\'s submit command (off by default, needs confirmation in a terminal).',
  inputSchema: {
    type: 'object',
    properties: {
      ttl: {
        type: 'string',
        enum: TTL_ENUM,
        description: 'Slot lifetime (free: 10m/1h/3d/7d, default 7d; 14d requires the annual tier)',
      },
      annual: { type: 'boolean', description: 'Annual tier (required for 14d; needs annual_token_ref)' },
      annual_token_ref: {
        type: 'string',
        description: 'Annual token reference: env:NAME or file:PATH (whitelisted; refuses to read key/state files the tool manages itself; a wrong-shaped token is rejected up front; the value never enters this chat)',
      },
      out: {
        type: 'string',
        description: 'Where to write the retrieve bundle: PATH or file:PATH (whitelisted; default: the tool state directory)',
      },
      base: { type: 'string', description: 'Site base (default https://tacet.ink)' },
      sums: {
        type: 'string',
        description: 'SHA256SUMS source (URL or local path; default = public repo main/SHA256SUMS)',
      },
    },
    additionalProperties: false,
  },
};

export const TOOL_VERIFY: Tool = {
  name: 'verify',
  description:
    'Checks the /secret and /sreq pages on the live site (default https://tacet.ink) against SHA256SUMS ' +
    'in the public repo github.com/tacet-ink/one-time-secret, and reports MATCH or MISMATCH for each page ' +
    'with both hashes. Run it before handing out a fill-in link, to confirm those pages have not been replaced. ' +
    'A MISMATCH is a result, not a tool error: isError stays false, so read the returned text. ' +
    'Anything other than MATCH for both pages means: do not hand out the link.',
  inputSchema: {
    type: 'object',
    properties: {
      base: { type: 'string', description: 'Site base (default https://tacet.ink)' },
      sums: {
        type: 'string',
        description: 'SHA256SUMS source (URL or local path; default = public repo main/SHA256SUMS)',
      },
    },
    additionalProperties: false,
  },
};

export const TOOLS: readonly Tool[] = [TOOL_REQUEST, TOOL_VERIFY];
