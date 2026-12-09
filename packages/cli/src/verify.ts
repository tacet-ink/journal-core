/**
 * verify.ts — `tacet-secret verify`（人可自跑：同時驗 /secret 與 /sreq）。
 *
 * N3 的「自驗」面：request 主路徑只驗 /sreq（人將填寫的那一頁）；verify 子命令把
 * 兩頁都驗、印出四方帳（live sha / sums sha / 判定）——exit 0＝全 MATCH，1＝任一
 * 不符或抓取失敗（fail-closed：抓不到也視為不過）。
 */

import { checkAll, DEFAULT_BASE_URL, DEFAULT_SUMS_URL, type N3Result } from './n3.ts';

export interface VerifyOpts {
  base: string;
  sums: string;
  json: boolean;
}

export interface VerifyOutcome {
  exit: number;
  lines: string[];
  jsonOut?: Record<string, unknown>;
}

const REASON_EN: Record<string, string> = {
  ok: 'OK',
  mismatch: 'mismatch',
  'missing-entry': 'SHA256SUMS has no entry for this page',
  'live-fetch-fail': 'failed to fetch the live page',
  'sums-fetch-fail': 'failed to fetch SHA256SUMS',
  'invalid-utf8': 'live page is not valid UTF-8',
};

export function formatVerify(r: N3Result): string[] {
  const rows: string[] = [];
  rows.push(`Page ${r.page} (${r.url})`);
  rows.push(`  live sha256: ${r.liveSha ?? '(not fetched)'}`);
  rows.push(`  sums sha256: ${r.sumsSha ?? '(not fetched)'}`);
  rows.push(`  verdict: ${r.match ? 'MATCH' : 'MISMATCH'} (${REASON_EN[r.reason] ?? r.reason}${r.detail ? `: ${r.detail}` : ''})`);
  return rows;
}

export async function runVerify(o: VerifyOpts): Promise<VerifyOutcome> {
  const results = await checkAll(o.base, o.sums);
  const lines: string[] = [];
  for (const r of results) {
    lines.push(...formatVerify(r));
  }
  const allOk = results.every((r) => r.match);
  lines.push(
    allOk
      ? 'Verdict: both pages MATCH the public repo\'s SHA256SUMS. The tool only verifies the copies it fetched itself; this catches site-wide replacement, not targeted attacks. Trust anchor: GitHub.'
      : 'Verdict: at least one page does not match the public repo\'s SHA256SUMS or could not be fetched. Treat that page as unverified until this is resolved.',
  );
  return {
    exit: allOk ? 0 : 1,
    lines,
    jsonOut: {
      ok: allOk,
      base: o.base,
      sums: o.sums,
      results: results.map((r) => ({
        page: r.page,
        url: r.url,
        live_sha256: r.liveSha,
        sums_sha256: r.sumsSha,
        match: r.match,
        reason: r.reason,
      })),
    },
  };
}

export { DEFAULT_BASE_URL, DEFAULT_SUMS_URL };
