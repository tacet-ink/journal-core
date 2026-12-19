#!/usr/bin/env node
/**
 * cli.ts — `tacet-secret` 入口（R3b）。
 *
 * 子命令：
 *   request  — 主路徑：開 slot＋N3 先驗證＋把填寫連結交給人（取件連結只落檔）
 *   verify   — 人可自跑：/secret＋/sreq 對公開 repo SHA256SUMS（四方帳）
 *   submit   — 預設關：人在 TTY 確認才投遞（非 TTY 零 API）
 *   send     — 本機明文→一次性祕密連結：stdin/--file/--env 三輸入（argv 明文一律拒）、
 *              jr5s 本機加密上傳（金鑰只在 fragment）；--copy/--out 模式 stdout 零連結
 *   verify-site — 任何人可自跑：公開部署紀錄最新一筆 manifest 對 live 站逐檔 sha256＋CSP
 *   --self-test — core 向量自檢（jr5e/jr5s/jr6e；可選）
 *
 * exit code：0 ok；1 執行失敗（N3 不符／API 錯／verify MISMATCH）；2 用法錯；
 *            3 非 TTY 拒（submit/send）；4 參照／白名單拒；5 確認中止（submit/send）。
 *   verify-site 例外（自訂面）：0 全符；1 不符（含帳鏈破／更正紀錄／帳面形不合法）；
 *            2 網路／取得錯——用法錯沿用全域 2。
 *
 * 值紀律：命令行只進參照（env:NAME／file:PATH）與公開連結；stdout 永不含 token
 * 原值／私鑰 JWK／明文內容——輸出面只「已寫入 <path>」。
 */

import { DEFAULT_BASE_URL, DEFAULT_SUMS_URL } from './n3.ts';
import { TTL_CHOICES, runRequest, type TtlChoice } from './request.ts';
import { runSelfTest } from './selftest.ts';
import { checkSendInvocation, runSend, SEND_TTL_DAYS, SEND_TTL_DEFAULT } from './send.ts';
import { runSubmit } from './submit.ts';
import { runVerify } from './verify.ts';
import { DEFAULT_LOG_URL, runVerifySite } from './site.ts';

export const EXIT_OK = 0;
export const EXIT_RUNTIME = 1;
export const EXIT_USAGE = 2;
export const EXIT_NON_TTY = 3;
export const EXIT_REF = 4;
export const EXIT_ABORT = 5;

const USAGE = `tacet-secret: local CLI for requesting and sending passwords, API keys and tokens through tacet.ink (all cryptography comes from journal-core; with request, the secret value never enters the model context)

Usage:
  tacet-secret request [--ttl 10m|1h|3d|7d|14d] [--annual] [--annual-token env:NAME|file:PATH]
                       [--out file:PATH|PATH] [--base URL] [--sums URL|PATH] [--json]
      Main path: page-checks /sreq against SHA256SUMS first, then creates a slot; stdout
      shows the fill-in link (slot id and public key only). The retrieve link (private
      key + token) is written to a whitelisted path only (chmod 600). Page check
      failure = stop, report, hand out nothing.

  tacet-secret verify [--base URL] [--sums URL|PATH] [--json]
      Checks /secret and /sreq together and prints the per-page report (live sha / sums
      sha / verdict).

  tacet-secret submit <fill-link> <env:NAME|file:PATH>
                       [--base URL] [--confirm-input <slot_id>] [--allow-non-tty]
      Off by default: not a TTY = refused (exit 3, zero API calls); on a TTY a person
      must type the slot id to confirm.

  tacet-secret send [--ttl 1|3|7] [--file PATH] [--env NAME] [--copy] [--out PATH]
                    [--base URL] [--yes]
      Turns local plaintext into a one-time secret link (same format as the /secret
      page). Input comes only from a stdin pipe or a --file/--env whitelist reference
      (plaintext on argv is always refused). It is encrypted locally (jr5s) before
      upload: the key stays only in the link fragment (#k=), and the server receives
      only the ciphertext and the locator. By default stdout prints the link (for a
      person, e.g. | pbcopy); --copy writes it to the system clipboard and --out to a
      whitelisted file (chmod 600), and then stdout shows only a summary with no link.
      Without /dev/tty you need --yes (otherwise exit 3). More than 512 characters =
      refused with the count, nothing sent; 429 = rate limit note (2 per IP per
      minute, 20 per day). --ttl is in days: 1, 3 or 7 (default 1; the web page
      defaults to 7). If a short link (s.tacet.ink) cannot be made, the full link is
      used instead.

  tacet-secret verify-site [--url URL] [--log URL] [--json]
      Compares every file the live site serves against the manifest of the latest entry
      of the public deployment log (per-file sha256 plus the /privacy CSP header);
      redirects are not followed and nothing is retried (running the command again is
      the retry); zero writes.
      exit: 0 all match | 1 mismatch (files / CSP / broken chain / correction record /
      malformed log) | 2 network or fetch error (log, manifest or live site unreachable;
      CSP probe failed); usage errors are also 2.

  tacet-secret --self-test
      Self-check against the core test vectors (jr5e/jr5s/jr6e KAT + negative vectors;
      runs the real modules, no mirrors).

Defaults: --base https://tacet.ink; --sums = the public repo main/SHA256SUMS
(raw.githubusercontent.com); verify-site --url https://tacet.ink; --log = the public
deploy-log repo main/deploy-log.jsonl (raw).
exit codes: 0 ok | 1 execution failure | 2 usage error | 3 non-TTY refusal | 4 reference
or whitelist refusal | 5 confirmation declined (verify-site has its own 0/1/2 codes).`;

interface ParsedOpts {
  base?: string;
  sums?: string;
  ttl?: string;
  annual?: boolean;
  annualToken?: string;
  out?: string;
  json?: boolean;
  confirmInput?: string;
  allowNonTty?: boolean;
  url?: string;
  log?: string;
  file?: string;
  env?: string;
  copy?: boolean;
  yes?: boolean;
  positional: string[];
}

/** 極小參數解析（零依賴）；未知旗標／缺值＝null（呼叫端 usage 錯）。
 *  注意：for-loop 的 i++ 會再進一步，故取值分支必設 i = t[1] - 1（下一枚＝值之後的旗標；
 *  審查 r1 M-2 補實測：舊形 i = t[1] 會吃掉下一枚——`--base X --help` 的 --help 被吞、
 *  `--base X --ttl 9x` 的 9x 被當位置參數＝strict parse 破洞）。 */
export function parseArgs(args: string[]): ParsedOpts | null {
  const o: ParsedOpts = { positional: [] };
  const take = (i: number, flag: string): [string, number] | null => {
    if (i + 1 >= args.length) return null;
    return [args[i + 1], i + 2];
  };
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === '--base') {
      const t = take(i, a);
      if (!t) return null;
      o.base = t[0];
      i = t[1] - 1;
    } else if (a === '--sums') {
      const t = take(i, a);
      if (!t) return null;
      o.sums = t[0];
      i = t[1] - 1;
    } else if (a === '--ttl') {
      const t = take(i, a);
      if (!t) return null;
      o.ttl = t[0];
      i = t[1] - 1;
    } else if (a === '--annual-token') {
      const t = take(i, a);
      if (!t) return null;
      o.annualToken = t[0];
      i = t[1] - 1;
    } else if (a === '--out') {
      const t = take(i, a);
      if (!t) return null;
      o.out = t[0];
      i = t[1] - 1;
    } else if (a === '--file') {
      const t = take(i, a);
      if (!t) return null;
      o.file = t[0];
      i = t[1] - 1;
    } else if (a === '--env') {
      const t = take(i, a);
      if (!t) return null;
      o.env = t[0];
      i = t[1] - 1;
    } else if (a === '--copy') {
      o.copy = true;
    } else if (a === '--yes') {
      o.yes = true;
    } else if (a === '--confirm-input') {
      const t = take(i, a);
      if (!t) return null;
      o.confirmInput = t[0];
      i = t[1] - 1;
    } else if (a === '--url') {
      const t = take(i, a);
      if (!t) return null;
      o.url = t[0];
      i = t[1] - 1;
    } else if (a === '--log') {
      const t = take(i, a);
      if (!t) return null;
      o.log = t[0];
      i = t[1] - 1;
    } else if (a === '--annual') {
      o.annual = true;
    } else if (a === '--json') {
      o.json = true;
    } else if (a === '--allow-non-tty') {
      o.allowNonTty = true;
    } else if (a === '--help' || a === '-h') {
      o.positional.push('--help');
    } else if (a.startsWith('--')) {
      return null; // 未知旗標
    } else {
      o.positional.push(a);
    }
  }
  return o;
}

function checkBase(base: string | undefined): string {
  const b = base ?? DEFAULT_BASE_URL;
  try {
    const u = new URL(b);
    if (u.protocol !== 'https:' && u.protocol !== 'http:') throw new Error('proto');
    return b;
  } catch {
    process.stderr.write(`--base has an invalid form: ${b}\n`);
    process.exit(EXIT_USAGE);
  }
}

/** verify-site 的 --url/--log 形檢（http/https；--url 不收 query/fragment——候選路徑接在其後）。 */
function checkSiteUrl(flag: string, v: string, pathBase: boolean): string | null {
  try {
    const u = new URL(v);
    if (u.protocol !== 'https:' && u.protocol !== 'http:') throw new Error('proto');
    if (pathBase && (u.search !== '' || u.hash !== '')) throw new Error('query');
    return v;
  } catch {
    process.stderr.write(`${flag} has an invalid form (needs http/https${pathBase ? ', no ?query or #fragment' : ''}): ${v}\n`);
    return null;
  }
}

async function main(): Promise<number> {
  const args = process.argv.slice(2);
  if (args.length === 0 || args[0] === '--help') {
    process.stdout.write(USAGE + '\n');
    return args.length === 0 ? EXIT_USAGE : EXIT_OK;
  }
  if (args[0] === '--self-test') {
    const r = await runSelfTest();
    if (r.ok) {
      process.stdout.write(`SELF-TEST-OK (${r.assertions} assertions; jr5e/jr5s/jr6e KAT + negative vectors all passed)\n`);
      return EXIT_OK;
    }
    for (const f of r.failures) process.stderr.write(`  ✗ ${f}\n`);
    process.stderr.write(`SELF-TEST-FAIL (${r.failures.length}/${r.assertions} failed)\n`);
    return EXIT_RUNTIME;
  }
  const o = parseArgs(args.slice(1));
  if (!o) {
    process.stderr.write('Bad arguments (unknown flag or missing value). Try: tacet-secret --help\n');
    return EXIT_USAGE;
  }
  // --help/-h 在一切網路之前攔截（任何子命令）——零網路、零 slot、零副作用
  if (o.positional.includes('--help')) {
    process.stdout.write(USAGE + '\n');
    return EXIT_OK;
  }
  // strict parse：request/verify/verify-site 不收位置參數（submit 的兩位置參數在其分支內驗）——零網路前拒
  if ((args[0] === 'request' || args[0] === 'verify' || args[0] === 'verify-site') && o.positional.length !== 0) {
    process.stderr.write(`${args[0]} takes no positional arguments (tacet-secret --help)\n`);
    return EXIT_USAGE;
  }
  // 旗標適用面：--url/--log 只屬 verify-site（其餘子命令維持「未知旗標」舊面 rc2）；
  // verify-site 只收 --url/--log/--json——零網路前拒
  if (args[0] !== 'verify-site' && (o.url !== undefined || o.log !== undefined)) {
    process.stderr.write('--url/--log apply only to verify-site (tacet-secret --help)\n');
    return EXIT_USAGE;
  }
  if (args[0] === 'verify-site') {
    const foreign =
      o.base !== undefined || o.sums !== undefined || o.ttl !== undefined || o.annual || o.annualToken !== undefined ||
      o.out !== undefined || o.confirmInput !== undefined || o.allowNonTty;
    if (foreign) {
      process.stderr.write('verify-site accepts only --url/--log/--json (tacet-secret --help)\n');
      return EXIT_USAGE;
    }
    const url = checkSiteUrl('--url', o.url ?? DEFAULT_BASE_URL, true);
    const log = checkSiteUrl('--log', o.log ?? DEFAULT_LOG_URL, false);
    if (url === null || log === null) return EXIT_USAGE;
    const r = await runVerifySite({ url, log, json: !!o.json });
    for (const line of r.lines) process.stdout.write(line + '\n');
    if (o.json) process.stdout.write(JSON.stringify(r.jsonOut, null, 2) + '\n');
    return r.exit;
  }
  const base = checkBase(o.base);
  const sums = o.sums ?? DEFAULT_SUMS_URL;

  if (args[0] === 'send') {
    // send：argv 明文一律拒（位置參數＝用法錯）；只收 send 自家旗標（外來旗標＝rc2）
    const invErr = checkSendInvocation(o.positional);
    if (invErr) {
      process.stderr.write(invErr + '\n');
      return EXIT_USAGE;
    }
    const foreign =
      o.sums !== undefined || o.annual || o.annualToken !== undefined ||
      o.confirmInput !== undefined || o.allowNonTty || o.json;
    if (foreign) {
      process.stderr.write('send accepts only --base/--ttl/--file/--env/--copy/--out/--yes (tacet-secret --help)\n');
      return EXIT_USAGE;
    }
    const ttlRaw = o.ttl ?? String(SEND_TTL_DEFAULT);
    if (!SEND_TTL_DAYS.includes(Number(ttlRaw))) {
      process.stderr.write(`--ttl must be one of ${SEND_TTL_DAYS.join('/')} (got ${ttlRaw})\n`);
      return EXIT_USAGE;
    }
    const r = await runSend({
      base,
      ttlDays: Number(ttlRaw),
      fileArg: o.file ?? null,
      envArg: o.env ?? null,
      copy: !!o.copy,
      out: o.out ?? null,
      yes: !!o.yes,
    });
    for (const line of r.stderr ?? []) process.stderr.write(line + '\n');
    for (const line of r.lines) process.stdout.write(line + '\n');
    return r.exit;
  }

  if (args[0] === 'request') {
    const ttl = (o.ttl ?? '7d') as TtlChoice;
    if (!(TTL_CHOICES as readonly string[]).includes(ttl)) {
      process.stderr.write(`--ttl must be one of ${TTL_CHOICES.join('/')} (got ${ttl})\n`);
      return EXIT_USAGE;
    }
    if (o.ttl === '14d' && !o.annual) {
      process.stderr.write('--ttl 14d requires --annual (the free tier offers 10m/1h/3d/7d)\n');
      return EXIT_USAGE;
    }
    const r = await runRequest({
      base,
      sums,
      ttl,
      tier: o.annual ? 'annual' : 'free',
      annualTokenRef: o.annualToken ?? null,
      out: o.out ?? null,
      json: !!o.json,
    });
    for (const line of r.lines) process.stdout.write(line + '\n');
    if (r.exit === 0 && o.json && r.jsonOut) process.stdout.write(JSON.stringify(r.jsonOut, null, 2) + '\n');
    return r.exit;
  }

  if (args[0] === 'verify') {
    const r = await runVerify({ base, sums, json: !!o.json });
    for (const line of r.lines) process.stdout.write(line + '\n');
    if (o.json && r.jsonOut) process.stdout.write(JSON.stringify(r.jsonOut, null, 2) + '\n');
    return r.exit;
  }

  if (args[0] === 'submit') {
    if (o.positional.length !== 2) {
      process.stderr.write('submit needs two arguments: <fill-link> <env:NAME|file:PATH>\n');
      return EXIT_USAGE;
    }
    const r = await runSubmit({
      base,
      fillLink: o.positional[0],
      sourceRef: o.positional[1],
      confirmInput: o.confirmInput ?? null,
      allowNonTty: !!o.allowNonTty,
    });
    for (const line of r.stderr ?? []) process.stderr.write(line + '\n');
    for (const line of r.lines) process.stdout.write(line + '\n');
    return r.exit;
  }

  process.stderr.write(`Unknown subcommand: ${args[0]} (tacet-secret --help)\n`);
  return EXIT_USAGE;
}

main()
  .then((code) => {
    process.exitCode = code;
  })
  .catch((e) => {
    process.stderr.write(`Unexpected error: ${e instanceof Error ? (e.stack ?? e.message) : String(e)}\n`);
    process.exitCode = EXIT_RUNTIME;
  });
