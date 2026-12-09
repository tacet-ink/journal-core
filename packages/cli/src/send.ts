/**
 * send.ts — `tacet-secret send`（本機明文 → /secret 一次性連結；2026-12-09 用戶裁定：
 * 值永不進 argv、永不進模型上下文；連結本身就是鑰匙（#k=），不得當成無害輸出）。
 *
 * 動線（拒絕面全數零網路、零灼燒——先於 POST 拒）：
 *   1. 輸入只收參照不收值：--file PATH／--env NAME（refs.ts 白名單守衛）優先；
 *      皆無＝讀 stdin 管線（fd 0；恰剔一個尾換行——外殼管線習性面）。
 *      argv 明文一律拒：位置參數＝用法錯（checkSendInvocation；ps/history 可見面）。
 *   2. 預檢：空輸入＝拒；>512 UTF-16 code units（伺服器帽）＝報錯附字數；
 *      --out 白名單／已存在 pre-check（fail-early）；--copy 剪貼簿工具探測（都無＝拒、不退回印出）。
 *   3. 人確認閘（一切 API 之前）：無 /dev/tty 且無 --yes＝直接拒（exit 3，零 API）；
 *      TTY＝顯示字數＋效期（零內容）要求輸入 yes（其餘中止，exit 5）。
 *   4. 本機加密（core jr5s——與網頁 /secret 頁同構）：32B 隨機 S、id＝sha256(S) 前 32 hex、
 *      jr5sEncrypt——S 只進連結 fragment（#k=），永不進任何請求（伺服器只收 locator id 與密文）。
 *   5. POST /api/secrets?s=<id>（ttl_days 1/3/7、預設 1——工具型、同事當天收；網頁預設 7）。
 *      429＝限流說明（每 IP 每分鐘 2、每日 20）；零重試。
 *   6. 輸出紀律：預設＝stdout 連結單行（人用，例如 | pbcopy；摘要走 stderr）；
 *      --copy＝系統剪貼簿（pbcopy/wl-copy/xclip/clip.exe），stdout 只摘要零連結；
 *      --out＝白名單檔（600），stdout 只摘要零連結。短連結 s.tacet.ink（僅正典 base）
 *      任何失敗＝靜默退回正典連結；金鑰片段只在本機接上、恆不過線。
 *
 * 值紀律：明文／S／連結永不進錯誤訊息、stderr、暫存檔——連結唯一的出現面＝預設模式
 * stdout（人接手）與 --copy／--out 目的地。加密全部來自 core（本檔零原語）。
 */

import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import {
  JR5S_PLAIN_MAX_UNITS,
  generateSecretKey,
  jr5sEncrypt,
  jr5sWireShapeOk,
} from '@tacet-ink/journal-core/secret/jr5s';
import {
  RefError,
  loadWhitelist,
  parseRef,
  resolveRefValue,
  stateDir,
  withinWhitelist,
} from './refs.ts';
import { resolveOutPath } from './state.ts';

/** send 效期白名單（天）：1/3/7、預設 1（網頁版預設 7；README 寫明）。 */
export const SEND_TTL_DAYS: readonly number[] = [1, 3, 7];
export const SEND_TTL_DEFAULT = 1;

/** stdin 讀硬停：512 UTF-16 code units ⇒ UTF-8 ≤1536B——讀滿 8192B 未盡＝必超限。 */
const STDIN_READ_CAP_BYTES = 8192;

/** argv 明文一律拒：send 零位置參數（值永不進命令行——ps/history 可見面）。 */
export function checkSendInvocation(positional: string[]): string | null {
  if (positional.length > 0) {
    return 'send takes no positional arguments: plaintext never goes on argv (ps and shell history can see it). Use a stdin pipe or --file/--env references (tacet-secret --help)';
  }
  return null;
}

/** 本機加密面（與網頁建立流同構）：S 32B 隨機 → id → jr5s wire；形不符＝throw（零 POST 面）。 */
export async function prepareSecret(plaintext: string): Promise<{
  key: Uint8Array;
  keyB64url: string;
  id: string;
  wire: string;
}> {
  const { key, keyB64url, id } = await generateSecretKey();
  const wire = await jr5sEncrypt(plaintext, key, id);
  if (!jr5sWireShapeOk(wire)) throw new Error('send: the jr5s wire shape is invalid (local encryption error)');
  return { key, keyB64url, id, wire };
}

/**
 * 短連結（s.tacet.ink）：s、ttl 走 query、零 body（帶 body 恆 400）；只收短碼形
 * （^https://s\.tacet\.ink/[0-9a-z]{5}$），其餘（429/4xx/5xx/網路/逾時/形不符）＝null
 * ＝靜默退回正典連結。5s 逾時；金鑰片段由呼叫端在本機接上、恆不過線。
 */
export async function tryShortLink(id: string, ttlDays: number, fetchImpl: typeof fetch = fetch): Promise<string | null> {
  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(), 5000);
  try {
    const res = await fetchImpl(`https://s.tacet.ink/api/shorten?s=${id}&ttl=${ttlDays}`, {
      method: 'POST',
      signal: ctl.signal,
    });
    if (!res.ok) return null;
    const data = (await res.json()) as { short?: unknown };
    const short = data && typeof data.short === 'string' ? data.short : '';
    return /^https:\/\/s\.tacet\.ink\/[0-9a-z]{5}$/.test(short) ? short : null;
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

/** 剪貼簿工具面：pbcopy/wl-copy/xclip/clip.exe（探測序＝該序；零第三方套件）。 */
const CLIPBOARD_TOOLS: ReadonlyArray<{ cmd: string; args: string[] }> = [
  { cmd: 'pbcopy', args: [] },
  { cmd: 'wl-copy', args: [] },
  { cmd: 'xclip', args: ['-selection', 'clipboard'] },
  { cmd: 'clip.exe', args: [] },
];

/** PATH 探測（存在＋可執行）：回第一個命中工具；都無＝null（呼叫端拒——不退回印出）。 */
export function findClipboardTool(env: NodeJS.ProcessEnv = process.env): { cmd: string; args: string[] } | null {
  const dirs = (env.PATH ?? '')
    .split(path.delimiter)
    .filter((d) => d.length > 0);
  for (const tool of CLIPBOARD_TOOLS) {
    for (const d of dirs) {
      const full = path.join(d, tool.cmd);
      try {
        const st = fs.statSync(full);
        if (!st.isFile()) continue;
        fs.accessSync(full, fs.constants.X_OK);
        return tool;
      } catch {
        /* 缺席／非檔／不可執行＝續探 */
      }
    }
  }
  return null;
}

/** 寫剪貼簿（stdin 管線喂入；10s 上限）；成敗＝bool（失敗面呼叫端誠實報、零連結回顯）。 */
export function writeClipboard(link: string, tool: { cmd: string; args: string[] }): boolean {
  try {
    const r = spawnSync(tool.cmd, tool.args, { input: link, encoding: 'utf8', timeout: 10_000 });
    return r.status === 0;
  } catch {
    return false;
  }
}

/** 確認閘 IO 面（測試縫可注入；真實現＝/dev/tty）。 */
export interface TtyConfirmIO {
  write(s: string): void;
  /** 讀一行；逾時／EOF／不可讀＝null（呼叫端中止）。 */
  readLine(): string | null;
  close(): void;
}

const TTY_READ_TIMEOUT_MS = 60_000;

/** 開 /dev/tty 回確認 IO 面；失敗（無控制終端機）＝null（呼叫端 exit 3 拒）。 */
export function openTtyConfirm(): TtyConfirmIO | null {
  let fd: number;
  try {
    fd = fs.openSync('/dev/tty', fs.constants.O_RDWR | fs.constants.O_NONBLOCK);
  } catch {
    return null;
  }
  const scratch = Buffer.alloc(256);
  return {
    write(s: string): void {
      try {
        fs.writeSync(fd, s);
      } catch {
        /* tty 寫失敗面——readLine 自會撞 EIO/EOF 中止 */
      }
    },
    readLine(): string | null {
      const deadline = Date.now() + TTY_READ_TIMEOUT_MS;
      const chunks: Buffer[] = [];
      for (;;) {
        if (Date.now() > deadline) return null;
        let n: number;
        try {
          n = fs.readSync(fd, scratch, 0, scratch.length, null);
        } catch (e) {
          const code = (e as NodeJS.ErrnoException).code;
          if (code === 'EAGAIN') {
            Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 25);
            continue;
          }
          return null; // EIO/EBADF 等＝tty 已閉
        }
        if (n === 0) return null; // EOF（Ctrl-D）＝無答
        chunks.push(Buffer.from(scratch.subarray(0, n)));
        const all = Buffer.concat(chunks);
        const nl = all.indexOf(0x0a);
        if (nl !== -1) return all.subarray(0, nl).toString('utf8').trim();
        if (all.length > 4096) return null; // 輸入爆量＝不等換行
      }
    },
    close(): void {
      try {
        fs.closeSync(fd);
      } catch {
        /* 已閉 */
      }
    },
  };
}

/** 讀 stdin（fd 0 阻塞面；EAGAIN＝非阻塞 fd 輪詢、EIO/EOF＝收尾）。回傳 text=null＝非 UTF-8。 */
function readStdinAll(): { text: string | null; truncated: boolean } {
  const chunks: Buffer[] = [];
  const scratch = Buffer.alloc(65536);
  let total = 0;
  for (;;) {
    let n: number;
    try {
      n = fs.readSync(0, scratch, 0, scratch.length, null);
    } catch (e) {
      const code = (e as NodeJS.ErrnoException).code;
      if (code === 'EAGAIN') {
        Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 25);
        continue;
      }
      break; // EIO/EBADF 等——已讀面收尾
    }
    if (n === 0) break;
    chunks.push(Buffer.from(scratch.subarray(0, n)));
    total += n;
    if (total >= STDIN_READ_CAP_BYTES) break;
  }
  if (total === 0) return { text: '', truncated: false };
  const all = Buffer.concat(chunks);
  try {
    return { text: new TextDecoder('utf-8', { fatal: true }).decode(all), truncated: total >= STDIN_READ_CAP_BYTES };
  } catch {
    return { text: null, truncated: false };
  }
}

/** stdin 面恰剔一個尾換行（LF/CRLF；外殼管線習性 echo/cat）——file/env 面零 trim（refs 紀律）。 */
function stripOneTrailingNewline(s: string): string {
  if (s.endsWith('\r\n')) return s.slice(0, -2);
  if (s.endsWith('\n')) return s.slice(0, -1);
  return s;
}

export interface SendOpts {
  base: string;
  /** 效期（天）——只收 1/3/7；壞形＝rc2（零網路）。 */
  ttlDays: number;
  /** --file PATH（白名單參照優先；file: 前綴相容） */
  fileArg?: string | null;
  /** --env NAME（白名單參照優先；env: 前綴相容） */
  envArg?: string | null;
  /** stdin 預讀面（單元測試縫）；absent＝stdin 非 TTY 時讀 fd 0。 */
  stdinText?: string;
  copy: boolean;
  out: string | null;
  yes: boolean;
  /** 確認閘縫：absent＝真 /dev/tty 探測；null＝模擬無 tty（rc3 面）；物件＝注入答面。 */
  ttyIO?: TtyConfirmIO | null;
}

export interface SendOutcome {
  exit: number;
  lines: string[];
  stderr?: string[];
}

/**
 * --out 寫入面（writeRetrieveBundle 同款第二線守衛鏡像）：realpath＋白名單複核＋
 * 已存在拒＋600。內容＝連結＋單一尾換行（文字檔面）。
 */
function writeSecretLinkFile(p: string, link: string): string {
  const abs = path.resolve(p);
  const parent = path.dirname(abs);
  fs.mkdirSync(parent, { recursive: true, mode: 0o700 });
  if (parent === stateDir()) {
    try {
      fs.chmodSync(parent, 0o700);
    } catch {
      /* 既有目錄權限面——不強改 */
    }
  }
  const wl = loadWhitelist();
  let real: string;
  try {
    real = fs.realpathSync(abs);
  } catch {
    real = path.join(fs.realpathSync(parent), path.basename(abs));
  }
  if (!withinWhitelist(real, wl)) {
    throw new RefError(
      'ref-file-not-whitelisted',
      `--out rejected: ${p} is not whitelisted (built-in: ${stateDir()}/; TACET_SECRET_WHITELIST; ${stateDir()}/whitelist)`,
    );
  }
  if (fs.existsSync(real)) {
    throw new RefError('ref-file-missing', `--out rejected: the path already exists (it is never overwritten): ${p}`);
  }
  fs.writeFileSync(real, link + '\n', { mode: 0o600 });
  fs.chmodSync(real, 0o600); // mode 受 umask 影響——顯式補齊
  return real;
}

export async function runSend(o: SendOpts): Promise<SendOutcome> {
  const lines: string[] = [];
  const stderr: string[] = [];
  // 0. ttl 形檢（零網路）
  if (!SEND_TTL_DAYS.includes(o.ttlDays)) {
    return { exit: 2, lines, stderr: [`--ttl must be one of ${SEND_TTL_DAYS.join('/')} (got ${o.ttlDays})`] };
  }
  // 1. 輸入源（--file/--env 參照優先＞stdin 管線；argv 明文已由 checkSendInvocation 拒）
  if (o.fileArg && o.envArg) {
    return { exit: 2, lines, stderr: ['--file and --env cannot be combined (one input source; the value never goes on argv)'] };
  }
  let content: string;
  if (o.fileArg) {
    const ref = parseRef(o.fileArg.startsWith('file:') ? o.fileArg : `file:${o.fileArg}`);
    if (!ref) return { exit: 2, lines, stderr: ['--file has an invalid form (tacet-secret --help)'] };
    try {
      content = resolveRefValue(ref); // 白名單＋拒讀面（stateDir／取件包檔名族）守衛
    } catch (e) {
      if (e instanceof RefError) return { exit: 4, lines, stderr: [e.message] };
      throw e;
    }
  } else if (o.envArg) {
    const ref = parseRef(o.envArg.startsWith('env:') ? o.envArg : `env:${o.envArg}`);
    if (!ref) return { exit: 2, lines, stderr: ['--env has an invalid form (tacet-secret --help)'] };
    try {
      content = resolveRefValue(ref);
    } catch (e) {
      if (e instanceof RefError) return { exit: 4, lines, stderr: [e.message] };
      throw e;
    }
  } else if (o.stdinText !== undefined) {
    content = stripOneTrailingNewline(o.stdinText);
  } else if (process.stdin.isTTY) {
    return {
      exit: 2,
      lines,
      stderr: ['Input required: pipe it into stdin (for example pbpaste | tacet-secret send) or use a --file/--env reference (plaintext never goes on argv)'],
    };
  } else {
    const r = readStdinAll();
    if (r.truncated) {
      return {
        exit: 2,
        lines,
        stderr: [`Input exceeds the server cap (read ${STDIN_READ_CAP_BYTES} bytes and the input is still not finished; the limit is ${JR5S_PLAIN_MAX_UNITS} characters). Nothing was sent.`],
      };
    }
    if (r.text === null) {
      return { exit: 2, lines, stderr: ['stdin is not valid UTF-8. Nothing was sent.'] };
    }
    content = stripOneTrailingNewline(r.text);
  }
  // 2. 空輸入＋上限 pre-check（零網路、零加密）
  if (content.length === 0) {
    return { exit: 2, lines, stderr: ['The input is empty. Nothing was sent.'] };
  }
  if (content.length > JR5S_PLAIN_MAX_UNITS) {
    return {
      exit: 2,
      lines,
      stderr: [`Input exceeds the server limit: ${content.length} characters (the limit is ${JR5S_PLAIN_MAX_UNITS} UTF-16 code units). Nothing was sent and nothing was encrypted.`],
    };
  }
  // 3. 目的地 pre-check（fail-early＝零灼燒：--out 白名單／已存在；--copy 工具在場）
  let outPath: string | null = null;
  if (o.out !== null) {
    try {
      outPath = resolveOutPath(o.out, null); // 白名單＋已存在拒（RefError→rc4）
    } catch (e) {
      if (e instanceof RefError) return { exit: 4, lines, stderr: [e.message] };
      throw e;
    }
  }
  let clipTool: { cmd: string; args: string[] } | null = null;
  if (o.copy) {
    clipTool = findClipboardTool();
    if (clipTool === null) {
      return {
        exit: 1,
        lines,
        stderr: ['--copy rejected: no clipboard tool on this system (pbcopy/wl-copy/xclip/clip.exe). Nothing was sent (send never falls back to printing the link).'],
      };
    }
  }
  // 4. 人確認閘（一切 API 之前；顯示字數＋效期、零內容）
  if (!o.yes) {
    const io = o.ttyIO === undefined ? openTtyConfirm() : o.ttyIO;
    if (io === null) {
      return {
        exit: 3,
        lines,
        stderr: ['send is off by default: this run has no /dev/tty for a person to confirm at, and no --yes was given. Nothing was sent. To deliver: run this command by hand at a terminal, or pass --yes explicitly in a script.'],
      };
    }
    io.write(`Send this one-time secret? ${content.length} characters, lifetime ${o.ttlDays} day${o.ttlDays === 1 ? '' : 's'}, destroyed on first open. Type yes to send (anything else aborts): `);
    const answer = io.readLine();
    io.close();
    if (answer === null) {
      return { exit: 5, lines, stderr: ['Confirmation timed out or got no input. Aborted. Nothing was sent.'] };
    }
    const a = answer.toLowerCase();
    if (a !== 'y' && a !== 'yes') {
      return { exit: 5, lines, stderr: ['Aborted. Nothing was sent.'] };
    }
  }
  // 5. 本機加密（core jr5s；fail-loud 面＝拒、零 POST）
  let sealErr: string | null = null;
  const sealed = await prepareSecret(content).catch((e: unknown) => {
    sealErr = e instanceof Error ? e.message : String(e);
    return null;
  });
  if (sealed === null) {
    return { exit: 1, lines, stderr: [`Local encryption failed (${sealErr ?? 'unknown'}). Nothing was created.`] };
  }
  // 6. 上傳（金鑰 S 只進連結 fragment、恆不過線；伺服器只收 locator id 與密文）
  const base0 = o.base.replace(/\/+$/, '');
  let res: Response;
  try {
    res = await fetch(`${base0}/api/secrets?s=${sealed.id}`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ ciphertext: sealed.wire, ttl_days: o.ttlDays }),
    });
  } catch (e) {
    return { exit: 1, lines, stderr: ['Upload failed (network): nothing was created. ' + String(e)] };
  }
  const text = await res.text();
  let j: any = null;
  try {
    j = JSON.parse(text);
  } catch {
    /* 非 JSON＝錯面原文 */
  }
  if (res.status === 200 && j && j.ok === true && j.id === sealed.id) {
    // 成功面——往下組連結
  } else if (res.status === 429) {
    return {
      exit: 1,
      lines,
      stderr: ['Rate limited (429): nothing was created. The limit is 2 per IP per minute and 20 per day (plus a site-wide daily cap). Try again later; send does not retry automatically.'],
    };
  } else if (res.status === 409) {
    return { exit: 1, lines, stderr: ['The locator already exists (409; collisions are extremely unlikely). Nothing was created.'] };
  } else if (res.status === 400) {
    return {
      exit: 1,
      lines,
      stderr: [`Server rejected it (shape or size cap): ${j && typeof j.error === 'string' ? j.error : text.slice(0, 300)}. Nothing was created.`],
    };
  } else if (res.status === 200) {
    return { exit: 1, lines, stderr: ['The server response has an unexpected shape: the creation result is unknown (do not retry blindly; please check by hand).'] };
  } else {
    return { exit: 1, lines, stderr: [`Upload failed: HTTP ${res.status}. Nothing was created.`] };
  }
  // 7. 連結組裝：正典恆在；短連結僅正典 base 試（s.tacet.ink 轉址目標＝正典站——dev/stub
  //    base 短化無義）；任何失敗＝靜默退回。金鑰片段本機接上。
  const canonical = `${base0}/secret/?s=${sealed.id}#k=${sealed.keyB64url}`;
  let link = canonical;
  let isProd = false;
  try {
    isProd = new URL(base0).origin === 'https://tacet.ink';
  } catch {
    /* base 形錯面——上游 checkBase 已驗 */
  }
  if (isProd) {
    const short = await tryShortLink(sealed.id, o.ttlDays);
    if (short !== null) link = `${short}#k=${sealed.keyB64url}`;
  }
  // 8. 交付面（--copy/--out：stdout 只摘要零連結；預設：stdout 連結單行、摘要走 stderr）
  const summary = `Created: ${content.length} characters, lifetime ${o.ttlDays} day${o.ttlDays === 1 ? '' : 's'}, one-time (destroyed on first open).`;
  const notes: string[] = [];
  if (o.copy) {
    const ok = writeClipboard(link, clipTool as { cmd: string; args: string[] });
    if (!ok) {
      return {
        exit: 1,
        lines,
        stderr: [`Clipboard write failed: the link was not printed. The secret was created but the link is lost; it expires automatically after ${o.ttlDays} day${o.ttlDays === 1 ? '' : 's'} (send never falls back to printing the link).`],
      };
    }
    notes.push('Copied to the clipboard (the link never goes through stdout).');
  }
  if (outPath !== null) {
    try {
      const real = writeSecretLinkFile(outPath, link);
      notes.push(`Written to ${real} (chmod 600).`);
    } catch (e) {
      if (e instanceof RefError) {
        const pre = o.copy ? 'The link is already on the clipboard. ' : '';
        return { exit: 4, lines, stderr: [pre + e.message] };
      }
      return {
        exit: 1,
        lines,
        stderr: [`--out write failed: ${e instanceof Error ? e.message : String(e)}. ${o.copy ? 'The link is already on the clipboard. ' : 'Use --copy instead, or try again.'}`],
      };
    }
  }
  if (o.copy || o.out) {
    lines.push(summary);
    for (const n of notes) lines.push(n);
    return { exit: 0, lines, stderr };
  }
  lines.push(link);
  stderr.push(summary);
  return { exit: 0, lines, stderr };
}