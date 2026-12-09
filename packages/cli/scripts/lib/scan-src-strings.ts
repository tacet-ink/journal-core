/**
 * scan-src-strings.ts — [14] 掃描閘工具：src/*.ts 字串常值（排除註解）零中日文字元＋零 em dash。
 *
 * 剝註解採 quote-aware 狀態機（單引號／雙引號／模板／regex／${} 巢層），註解區逐字元 blank
 * （換行保留＝行號對位原檔）。執行緒：verify-cli.ts 段 [14] 直呼（14a/14b）＋毒化齒 S
 * 子程序（同一 import，零鏡像）。毒化定義＝塞回一句中文→掃描轉 RED（卡面 §4）。
 */
import fs from 'node:fs';
import path from 'node:path';

export type ScanViolation = { file: string; line: number; kind: 'CJK' | 'EMDASH'; text: string };

const CJK_RE = /[\u3000-\u303F\u3400-\u4DBF\u4E00-\u9FFF\uF900-\uFAFF\uFF00-\uFFEF\u3040-\u309F\u30A0-\u30FF]/;
const EMDASH_RE = /\u2014/;

const REGEX_PREV_OK = new Set(['', '(', ',', '=', ':', '[', '!', '&', '|', '?', '{', ';', '+', '-', '*', '%', '<', '>', '~', '^']);
const REGEX_KEYWORDS = new Set(['return', 'typeof', 'case', 'in', 'of', 'new', 'delete', 'void', 'do', 'else', 'yield', 'await']);

/** 回傳與 src 同數行的字串：註解區段以空格 blank（換行保留＝行號對位）。 */
export function stripCommentsForScan(src: string): string {
  const out = src.split('');
  const n = src.length;
  let i = 0;
  let state: 'code' | 'sq' | 'dq' | 'tpl' | 'regex' | 'subst' = 'code';
  const stack: { depth: number }[] = [];
  let prevSig = '';
  let lastWord = '';

  function blank(from: number, to: number): void {
    for (let k = from; k < to && k < n; k++) if (out[k] !== '\n') out[k] = ' ';
  }
  function regexAllowed(): boolean {
    if (REGEX_PREV_OK.has(prevSig)) return true;
    if (/[\w$]/.test(prevSig)) return REGEX_KEYWORDS.has(lastWord);
    return false; // ) ] etc -> division
  }

  while (i < n) {
    const c = src[i];
    const d = src[i + 1];
    if (state === 'code' || state === 'subst') {
      if (c === '/' && d === '/') {
        let j = i;
        while (j < n && src[j] !== '\n') j++;
        blank(i, j);
        i = j;
        continue;
      }
      if (c === '/' && d === '*') {
        let j = i + 2;
        while (j < n && !(src[j] === '*' && src[j + 1] === '/')) j++;
        j = Math.min(j + 2, n);
        blank(i, j);
        i = j;
        continue;
      }
      if (c === "'") { state = 'sq'; i++; continue; }
      if (c === '"') { state = 'dq'; i++; continue; }
      if (c === '`') { state = 'tpl'; i++; continue; }
      if (c === '/' && regexAllowed()) { state = 'regex'; i++; continue; }
      if (c === '$' && d === '{') { stack.push({ depth: 0 }); state = 'subst'; i += 2; continue; }
      if (c === '{') { if (state === 'subst') stack[stack.length - 1].depth++; i++; continue; }
      if (c === '}') {
        if (state === 'subst') {
          if (stack.length > 0 && stack[stack.length - 1].depth === 0) { stack.pop(); state = 'tpl'; i++; continue; }
          if (stack.length > 0) stack[stack.length - 1].depth--;
        }
        i++;
        continue;
      }
      if (/\s/.test(c)) { i++; continue; }
      if (/[\w$.]/.test(c)) {
        lastWord = '';
        let j = i;
        while (j < n && /[\w$]/.test(src[j])) { lastWord += src[j]; j++; }
        if (j > i) { i = j; prevSig = lastWord.slice(-1); continue; }
      }
      prevSig = c;
      i++;
      continue;
    }
    if (state === 'sq' || state === 'dq') {
      const q = state === 'sq' ? "'" : '"';
      if (c === '\\') { i += 2; continue; }
      if (c === q) { state = stack.length > 0 ? 'subst' : 'code'; i++; continue; }
      if (c === '\n') { state = stack.length > 0 ? 'subst' : 'code'; i++; continue; } // safety
      i++;
      continue;
    }
    if (state === 'tpl') {
      if (c === '\\') { i += 2; continue; }
      if (c === '`') { state = stack.length > 0 ? 'subst' : 'code'; i++; continue; }
      if (c === '$' && d === '{') { stack.push({ depth: 0 }); state = 'subst'; i += 2; continue; }
      i++;
      continue;
    }
    if (state === 'regex') {
      if (c === '\\') { i += 2; continue; }
      if (c === '[') {
        // character class: / can appear inside
        let j = i + 1;
        while (j < n && src[j] !== ']') { if (src[j] === '\\') j++; j++; }
        i = j + 1;
        continue;
      }
      if (c === '/') { state = 'code'; prevSig = '/'; i++; continue; }
      if (c === '\n') { state = 'code'; i++; continue; } // safety: not a real regex
      i++;
      continue;
    }
  }
  return out.join('');
}

/** 掃 srcDir 下全部 *.ts：字串常值區（排除註解）任何 CJK／em dash＝一筆违规。 */
export function scanSrcStrings(srcDir: string): ScanViolation[] {
  const violations: ScanViolation[] = [];
  const files = fs.readdirSync(srcDir).filter((f) => f.endsWith('.ts')).sort();
  for (const f of files) {
    const src = fs.readFileSync(path.join(srcDir, f), 'utf8');
    const codeLines = stripCommentsForScan(src).split('\n');
    const origLines = src.split('\n');
    codeLines.forEach((ln, idx) => {
      if (CJK_RE.test(ln)) violations.push({ file: f, line: idx + 1, kind: 'CJK', text: origLines[idx].trim().slice(0, 90) });
      else if (EMDASH_RE.test(ln)) violations.push({ file: f, line: idx + 1, kind: 'EMDASH', text: origLines[idx].trim().slice(0, 90) });
    });
  }
  return violations;
}