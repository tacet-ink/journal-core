/**
 * doc-sync-check.ts: documentation consistency check for the repo tree.
 *
 * Usage:
 *   node --experimental-strip-types scripts/doc-sync-check.ts [rootDir]
 *
 * rootDir defaults to the parent directory of scripts/. The check reads the repo tree only;
 * scripts/ is not part of the npm package, so this file never ships.
 *
 * Dependencies: node:fs and node:path only, loaded through process.getBuiltinModule so the
 * root typecheck (tsc -p .) needs no node type package. No network, no writes.
 *
 * Output: one line per check family (OK / FAIL plus a short summary), indented detail lines
 * under it, and a final line:
 *   DOC-SYNC RESULT: ALL-GREEN                      exit code 0
 *   DOC-SYNC RESULT: RESIDUE-FOUND (<families>)     exit code 1
 *
 * Check families:
 *   inputs               every scanned file exists
 *   entity-parity        frozen technical entities: present in the doc set, and anything the
 *                        English docs mention is also in README.zh-TW.md (or an accepted face)
 *   glyph-scan           no Japanese kana, no Japanese-only simplified forms, no Simplified
 *                        Chinese-only forms, and no dash faces outside the frozen per-file ledger
 *                        (em/en/horizontal/fullwidth minus) in the 14 markdown files
 *   family-table         format-spec family table row arithmetic (19 rows, 18 prefixes, 17
 *                        deployed rows) and the matching sentences in the prefix reference docs
 *   format-spec-anchors  self path, vector file headers, section headings used for slicing
 *   stale-version        outdated release wording stays absent
 *   non-main-url         repo GitHub links point at main only
 *   release-anchors      release procedure sentences are still present in docs/RELEASE.md
 */

type FsLike = {
  readFileSync: (p: string, enc: 'utf8') => string;
  existsSync: (p: string) => boolean;
};
type PathLike = {
  join: (...parts: string[]) => string;
  resolve: (...parts: string[]) => string;
};
type ProcLike = {
  argv: string[];
  platform?: string;
  exitCode?: number;
  getBuiltinModule?: (id: string) => unknown;
};

const proc = (globalThis as unknown as { process?: ProcLike }).process;
const fs = proc?.getBuiltinModule?.('node:fs') as FsLike | undefined;
const path = proc?.getBuiltinModule?.('node:path') as PathLike | undefined;
if (!proc || !fs || !path) {
  console.log('DOC-SYNC RESULT: RESIDUE-FOUND (runtime: node:fs / node:path not available; needs node >= 24.7)');
  throw new Error('doc-sync-check: node builtins unavailable');
}

// ---------------------------------------------------------------------------------------------
// Root and file sets

function defaultRoot(): string {
  let p = decodeURIComponent(new URL('..', import.meta.url).pathname);
  if (proc!.platform === 'win32' && /^\/[A-Za-z]:/.test(p)) p = p.slice(1);
  return p;
}

const ROOT = path.resolve(proc.argv[2] ?? defaultRoot());

/** The 14 markdown files used for URL and glyph scans. */
const MD_FILES: string[] = [
  'README.md',
  'docs/README.zh-TW.md',
  'docs/security-design.md',
  'docs/prefix-reference.md',
  'docs/api-reference.md',
  'docs/error-codes.md',
  'docs/operations.md',
  'docs/RELEASE.md',
  'docs/format-spec.md',
  'docs/rotation-design.md',
  'packages/cli/README.md',
  'packages/mcp/README.md',
  'packages/cli/docs/README.zh-TW.md',
  'packages/mcp/docs/README.zh-TW.md',
];

/** The first 10 entries: the entity parity set. */
const PARITY_FILES: string[] = MD_FILES.slice(0, 10);

/** One-letter labels for the parity distribution string (same order as PARITY_FILES). */
const PARITY_LABELS = 'RZSPAEOLFT';

/** English-side files: a face found here must also be found in README.zh-TW.md. */
const EN_SIDE: string[] = [
  'README.md',
  'docs/security-design.md',
  'docs/prefix-reference.md',
  'docs/api-reference.md',
  'docs/error-codes.md',
  'docs/operations.md',
];
const ZH_README = 'docs/README.zh-TW.md';

const VECTOR_FILES: string[] = ['docs/vectors/families.json', 'docs/vectors/kat.json', 'docs/vectors/bip39.json'];

const texts = new Map<string, string>();
const missing: string[] = [];
for (const rel of [...MD_FILES, ...VECTOR_FILES]) {
  const abs = path.join(ROOT, rel);
  if (fs.existsSync(abs)) texts.set(rel, fs.readFileSync(abs, 'utf8'));
  else missing.push(rel);
}
const textOf = (rel: string): string => texts.get(rel) ?? '';

// ---------------------------------------------------------------------------------------------
// Reporting

type Family = { name: string; ok: boolean; summary: string; details: string[] };
const families: Family[] = [];
function report(name: string, ok: boolean, summary: string, details: string[] = []): void {
  families.push({ name, ok, summary, details });
}

/** Count non-overlapping-start occurrences of a plain substring. */
function countPlain(text: string, needle: string): number {
  if (needle.length === 0) return 0;
  let n = 0;
  for (let i = text.indexOf(needle); i >= 0; i = text.indexOf(needle, i + 1)) n++;
  return n;
}

// ---------------------------------------------------------------------------------------------
// Family: inputs

report(
  'inputs',
  missing.length === 0,
  missing.length === 0 ? `${MD_FILES.length} markdown + ${VECTOR_FILES.length} vector files present` : `${missing.length} file(s) missing`,
  missing.map((m) => `missing: ${m}`),
);

// ---------------------------------------------------------------------------------------------
// Family: entity-parity
//
// A face matches only on token edges, so `normalizeRateIp` does not match inside
// `normalizeRateIpCoarse` and `92` does not match inside `1092`:
//   - a face that starts with a letter needs a non-word character (or start of text) before it;
//   - a face that starts with a digit needs no digit, dot or letter before it (a leading `v`
//     is allowed so `v0.11.1` counts as `0.11.1`);
//   - a face that ends with a letter needs a non-word character after it;
//   - a face that ends with a digit needs no digit (and no `.digit`) after it, so unit suffixes
//     such as `108B` still count;
//   - a face that ends with punctuation (`jr1u.`, `tr1:`) has no right-edge rule.

const isWord = (c: string): boolean => /^[A-Za-z0-9_]$/.test(c);
const isDigit = (c: string): boolean => /^[0-9]$/.test(c);
const isLetter = (c: string): boolean => /^[A-Za-z_]$/.test(c);

function countFace(text: string, face: string): number {
  const first = face[0] ?? '';
  const last = face[face.length - 1] ?? '';
  let n = 0;
  for (let i = text.indexOf(face); i >= 0; i = text.indexOf(face, i + 1)) {
    const before = i > 0 ? text[i - 1] : '';
    const after = text[i + face.length] ?? '';
    const after2 = text[i + face.length + 1] ?? '';
    let leftOk = true;
    if (isDigit(first)) leftOk = !isDigit(before) && before !== '.' && (!isLetter(before) || before === 'v');
    else if (isWord(first)) leftOk = !isWord(before);
    let rightOk = true;
    if (isDigit(last)) rightOk = !isDigit(after) && !(after === '.' && isDigit(after2));
    else if (isWord(last)) rightOk = !isWord(after);
    if (leftOk && rightOk) n++;
  }
  return n;
}

/** Frozen entity list (82 literal faces). The ratio face is handled separately below. */
const ENTITIES: string[] = [
  // error codes and API names
  'ERR_VAULT_WRAP_MISMATCH', 'ERR_VAULT_DECRYPT', 'ERR_VAULT_WRONG_PASSPHRASE', 'VaultError', 'isVaultError',
  'createVault', 'unlockVault', 'createShareEnvelope', 'normalizePassphrase', 'recKekHkdf', 'wrapLocal', 'wrapRec',
  'loginRouteCore', 'ph2_ladder', 'unwrapNoteKeyDual4WithSalt', 'normalizeRateIp', 'normalizeRateIpCoarse',
  'rateKeyV1', 'RATE_KEY_SALT', 'tr1:', 'checkRate', 'pickKeyPackage', 'inboundCipher', 'validWrappedKey',
  'timingSafeEq', 'ph2Of', 'noteKey', 'serverRecord',
  // wire prefixes
  'jr1u.', 'jr1b.', 'jr1c.', 'jr1d.', 'jr1l.', 'jr1r.', 'jr1w.', 'jr2w.', 'jr3w.', 'jr3d.', 'jr4w.', 'jr4d.',
  'jrsw.', 'jr3s.', 'jr1p.', 'jr5s.', 'jr5e.', 'jr1g.',
  // primitives, parameters and constants
  'Argon2id', 'PBKDF2', 'HKDF', 'GCM', 'AAD', 'PH1', 'PH2', 'K_u', 'KDF', '64MiB', 't=3', 'p=1', '600k', '2M',
  '600000', '2000000', '5\u00d710\u2074', '743', '108', '92', '0011', 'BIP39', 'RFC 9106', 'extractable',
  'allowPlaintext', 'guestKdfPrefix', 'notekey', 'notekey2', 'notekey-share', 'notekey-rec', 'notekey-local',
  'notekey-pinlock', '0.11.1', '0.3.4', '0.7.0', 'migration',
];

/** Accepted standalone faces: the entity also counts as present when one of these is present. */
const EQUIVALENT_FACES: Record<string, string[]> = {
  '600000': ['600k'],
  '2000000': ['2M'],
};

/** Structural claim for `92`: the format-spec layout row for `salt-external` states 92 bytes. */
function saltExternalClaim(): boolean {
  const row = textOf('docs/format-spec.md').split('\n').find((l) => l.startsWith('| `salt-external` |'));
  return row !== undefined && countFace(row, '92') > 0;
}

function presentIn(rel: string, entity: string): boolean {
  const t = textOf(rel);
  if (countFace(t, entity) > 0) return true;
  return (EQUIVALENT_FACES[entity] ?? []).some((f) => countFace(t, f) > 0);
}

{
  const details: string[] = [`legend: ${PARITY_LABELS.split('').map((c, i) => `${c}=${PARITY_FILES[i]}`).join(' ')}`];
  const failing: string[] = [];
  const claim92 = saltExternalClaim();
  for (const entity of ENTITIES) {
    const hits = PARITY_FILES.map((rel) => presentIn(rel, entity));
    const dist = hits.map((h, i) => (h ? PARITY_LABELS[i] : '-')).join('');
    const total = hits.filter(Boolean).length;
    const enHit = EN_SIDE.some((rel) => presentIn(rel, entity));
    let zhHit = presentIn(ZH_README, entity);
    let present = total > 0;
    let note = '';
    if (entity === '92') {
      present = present || claim92;
      zhHit = zhHit || claim92;
      note = claim92 ? ' (salt-external row claim holds)' : ' (salt-external row claim BROKEN)';
    }
    const ok = present && (!enHit || zhHit);
    if (!ok) failing.push(entity);
    const why = !present ? ' absent from all 10 files' : enHit && !zhHit ? ' English side has it, README.zh-TW.md does not' : '';
    details.push(`${ok ? 'ok  ' : 'FAIL'} ${dist} ${total}/10 ${entity}${note}${why}`);
  }
  // Ratio face (Argon2id vs PBKDF2 cost): any accepted spelling in the 10 files, and the
  // Chinese spelling in README.zh-TW.md. Faces, in order: Chinese "10 to 20", English
  // "10 to 20", ASCII hyphen range, en dash range.
  const ratioFaces = ['10 \u5230 20', '10 to 20', '10-20', '10\u201320'];
  const ratioHits = PARITY_FILES.map((rel) => ratioFaces.some((f) => countFace(textOf(rel), f) > 0));
  const ratioDist = ratioHits.map((h, i) => (h ? PARITY_LABELS[i] : '-')).join('');
  const ratioZh = countPlain(textOf(ZH_README), '10 \u5230 20') > 0;
  const ratioOk = ratioHits.some(Boolean) && ratioZh;
  if (!ratioOk) failing.push('ratio 10..20');
  details.push(`${ratioOk ? 'ok  ' : 'FAIL'} ${ratioDist} ${ratioHits.filter(Boolean).length}/10 ratio 10..20 (zh face in README.zh-TW.md: ${ratioZh ? 'yes' : 'no'})`);
  const count = ENTITIES.length + 1;
  report(
    'entity-parity',
    failing.length === 0,
    failing.length === 0 ? `${count}/${count} entities pass` : `${failing.length}/${count} entities fail: ${failing.join(', ')}`,
    details,
  );
}

// ---------------------------------------------------------------------------------------------
// Family: glyph-scan (code point scan over the 14 markdown files)

const KANA_RE = /[\u3040-\u30ff]/gu;
// Japanese-only simplified forms (shinjitai) that have a different Traditional Chinese form.
const SHINJITAI = '\u5bfe\u5fdc\u95a2\u5909\u767a\u4eee\u5358\u8aad\u7d9a\u7d4c\u6e08\u55b6\u770c\u56f3\u6b6f\u5199\u51e6\u5b9f';
// Simplified Chinese-only forms.
const SIMPLIFIED = '\u4eec\u8fd9\u8bf4\u4e3a\u5bf9\u65f6\u4e66\u70b9\u4e1c\u8bb0\u8ba4\u8bc1\u8d44\u8bbe\u8bed\u4e60\u5c14\u89c1\u8d1d\u8f66\u957f\u95e8\u9a6c\u9e1f\u9875\u98ce\u98de\u9c7c\u9f7f\u9f99\u590d';

// Dash faces (em, en, horizontal bar, fullwidth minus). The census contract is zero-dash in the
// prose this repo controls; the only permitted faces are the per-file ledger below (all inside code comments), frozen
// as exact per-file counts so any addition or removal trips the check.
const DASH_FACES: Record<string, string> = {
  em: '\u2014',
  en: '\u2013',
  horizontal: '\u2015',
  'fw-minus': '\uff0d',
};
const DASH_LEDGER: Record<string, Record<string, number>> = {
  'docs/README.zh-TW.md': { em: 8 },
  'docs/api-reference.md': { em: 4 },
};

function scanSet(text: string, set: string): { line: number; ch: string }[] {
  const out: { line: number; ch: string }[] = [];
  const lines = text.split('\n');
  lines.forEach((l, i) => {
    for (const ch of l) if (set.includes(ch)) out.push({ line: i + 1, ch });
  });
  return out;
}

{
  const details: string[] = [];
  let kana = 0;
  let shin = 0;
  let simp = 0;
  let dash = 0;
  const hex = (ch: string): string => 'U+' + (ch.codePointAt(0) ?? 0).toString(16).toUpperCase().padStart(4, '0');
  for (const rel of MD_FILES) {
    const t = textOf(rel);
    t.split('\n').forEach((l, i) => {
      for (const m of l.matchAll(KANA_RE)) {
        kana++;
        details.push(`kana ${rel}:${i + 1} ${hex(m[0])}`);
      }
    });
    for (const h of scanSet(t, SHINJITAI)) {
      shin++;
      details.push(`japanese-form ${rel}:${h.line} ${hex(h.ch)}`);
    }
    for (const h of scanSet(t, SIMPLIFIED)) {
      simp++;
      details.push(`simplified-form ${rel}:${h.line} ${hex(h.ch)}`);
    }
    for (const [fam, ch] of Object.entries(DASH_FACES)) {
      const found = t.split(ch).length - 1;
      const expected = DASH_LEDGER[rel]?.[fam] ?? 0;
      if (found !== expected) {
        dash++;
        details.push(`dash ${fam} ${rel}: found ${found}, expected (ledgered) ${expected}`);
      }
    }
  }
  report(
    'glyph-scan',
    kana + shin + simp + dash === 0,
    `kana=${kana} japanese-form=${shin} simplified-form=${simp} dash-out-of-ledger=${dash} over ${MD_FILES.length} files`,
    details,
  );
}

// ---------------------------------------------------------------------------------------------
// Family: family-table (table-aware; no line numbers)

{
  const details: string[] = [];
  const problems: string[] = [];
  // Header row of the format-spec family table: prefix | family | layout | payload bytes | KDF | AAD.
  const HEADER = '| \u524d\u7db4 | \u5bb6\u65cf | \u5e03\u5c40 | payload \u4f4d\u5143\u7d44 | KDF | AAD |';
  const lines = textOf('docs/format-spec.md').split('\n');
  const headerIdx = lines.findIndex((l) => l.trim() === HEADER);
  let rows: string[] = [];
  if (headerIdx < 0) {
    problems.push('family table header row not found in docs/format-spec.md');
  } else {
    const sep = lines[headerIdx + 1] ?? '';
    if (!/^\|( *:?-+:? *\|)+\s*$/.test(sep)) problems.push('family table separator row missing');
    for (let i = headerIdx + 2; i < lines.length && lines[i].startsWith('|'); i++) rows.push(lines[i]);
  }
  // A body row starts with a backticked jrXX. prefix, optionally followed by a fullwidth-parenthesised note.
  const ROW_RE = /^\| `(jr[0-9a-z]{2}\.)`(?:\uff08[^|]*\uff09)? \|/;
  const prefixes = rows.map((r) => {
    const m = ROW_RE.exec(r);
    return m ? m[1] : null;
  });
  const bad = rows.filter((_, i) => prefixes[i] === null);
  const distinct = new Set(prefixes.filter((p): p is string => p !== null));
  const jr1w = prefixes.filter((p) => p === 'jr1w.').length;
  const jr2p = prefixes.filter((p) => p === 'jr2p.').length;
  const deployed = rows.length - jr2p - (jr1w - 1);
  details.push(`body rows=${rows.length} distinct prefixes=${distinct.size} jr1w.=${jr1w} jr2p.=${jr2p} deployed=${rows.length}-${jr2p}-(${jr1w}-1)=${deployed}`);
  if (rows.length !== 19) problems.push(`expected 19 body rows, found ${rows.length}`);
  if (bad.length > 0) problems.push(`${bad.length} row(s) do not start with a jrXX. prefix cell`);
  if (distinct.size !== 18) problems.push(`expected 18 distinct prefixes, found ${distinct.size}`);
  if (jr1w !== 2) problems.push(`expected 2 jr1w. rows, found ${jr1w}`);
  if (jr2p !== 1) problems.push(`expected 1 jr2p. row, found ${jr2p}`);
  if (deployed !== 17) problems.push(`expected deployed count 17, computed ${deployed}`);
  const enSentence = countPlain(textOf('docs/prefix-reference.md'), '17 = 19');
  const zhSentence = countPlain(textOf(ZH_README), '17\uff1d19'); // fullwidth equals sign
  details.push(`docs/prefix-reference.md "17 = 19" x${enSentence}; README.zh-TW.md "17(fullwidth =)19" x${zhSentence}`);
  if (enSentence !== 1) problems.push(`docs/prefix-reference.md must contain "17 = 19" exactly once (found ${enSentence})`);
  if (zhSentence !== 1) problems.push(`README.zh-TW.md must contain the fullwidth "17=19" sentence exactly once (found ${zhSentence})`);
  report('family-table', problems.length === 0, problems.length === 0 ? '19 rows / 18 prefixes / 17 deployed; both docs agree' : problems.join('; '), details);
}

// ---------------------------------------------------------------------------------------------
// Family: format-spec-anchors

{
  const problems: string[] = [];
  const details: string[] = [];
  const spec = textOf('docs/format-spec.md');
  if (!spec.includes('`docs/format-spec.md`')) problems.push('format-spec self path field missing');
  for (const rel of VECTOR_FILES) {
    let j: Record<string, unknown> | null = null;
    try {
      j = JSON.parse(textOf(rel)) as Record<string, unknown>;
    } catch {
      j = null;
    }
    const ok = j !== null
      && j.spec === 'docs/format-spec.md'
      && j.generator === 'scripts/generate-vectors.ts'
      && j.format === 'journal-core-vectors/1';
    details.push(`${ok ? 'ok  ' : 'FAIL'} ${rel}`);
    if (!ok) problems.push(`${rel}: JSON parse or header fields (spec/generator/format) wrong`);
  }
  const withNl = '\n' + spec;
  const heads = ['\n## 7. ', '\n### 7.1 ', '\n### 7.2 ', '\n### 7.3 '];
  const pos = heads.map((h) => withNl.indexOf(h));
  heads.forEach((h, i) => {
    if (pos[i] < 0) problems.push(`heading "${h.trim()}" missing`);
  });
  if (pos.every((p) => p >= 0) && !(pos[0] < pos[1] && pos[1] < pos[2] && pos[2] < pos[3])) {
    problems.push('section 7 headings out of order');
  }
  if (!spec.includes('\n| `frozen_blobs` |')) problems.push('row start "| `frozen_blobs` |" missing');
  report('format-spec-anchors', problems.length === 0, problems.length === 0 ? 'self path, 3 vector headers, 7/7.1/7.2/7.3 headings, frozen_blobs row' : problems.join('; '), details);
}

// ---------------------------------------------------------------------------------------------
// Family: stale-version (outdated release wording must stay absent)

{
  // Tag-shaped faces are assembled at run time so this source file holds no tag-shaped literal.
  const stale = [
    'gh run rerun',
    'Add a package',
    'tactet-secret',
    ['journal-cli', 'v0.11.0'].join('-'),
    ['journal-mcp', 'v0.11.0'].join('-'),
    '@tacet-ink/journal-mcp@0.11.0',
  ];
  const targets = ['docs/RELEASE.md', 'packages/mcp/README.md'];
  const hits: string[] = [];
  for (const rel of targets) {
    for (const s of stale) {
      const n = countPlain(textOf(rel), s);
      if (n > 0) hits.push(`${rel}: "${s}" x${n}`);
    }
  }
  report('stale-version', hits.length === 0, hits.length === 0 ? `${stale.length} faces absent from ${targets.length} files` : `${hits.length} hit(s)`, hits);
}

// ---------------------------------------------------------------------------------------------
// Family: non-main-url

{
  const re = new RegExp('https://github\\.com/tacet-ink/journal-core/(blob|tree)/(?!main\\b)[^\\s)]*', 'g');
  const hits: string[] = [];
  for (const rel of MD_FILES) {
    textOf(rel).split('\n').forEach((l, i) => {
      for (const m of l.matchAll(re)) hits.push(`${rel}:${i + 1} ${m[0]}`);
    });
  }
  report('non-main-url', hits.length === 0, `${hits.length} non-main blob/tree link(s) over ${MD_FILES.length} files`, hits);
}

// ---------------------------------------------------------------------------------------------
// Family: release-anchors (presence only)

{
  // Escaped so this source stays ASCII; at run time the strings equal the sentences in
  // docs/RELEASE.md. In order: the release flow (push the new tag after PR merge), the
  // suggested tag ordering (merge the PR first, then push the tag to the main commit),
  // and the two 11-16 runs must not be rerun.
  const anchors = [
    'PR merge \u5f8c\u63a8\u65b0 tag',
    'tag \u8207 merge \u7684\u9806\u5e8f\uff1a\u5efa\u8b70\u5148 merge PR',
    '\u518d\u5c0d main \u4e0a\u7684 commit \u63a8 tag',
    '\u7981 rerun 11-16 \u5169\u689d\u820a run',
  ];
  const release = textOf('docs/RELEASE.md');
  const details = anchors.map((a, i) => `anchor ${i + 1}: x${countPlain(release, a)}`);
  const missingAnchors = anchors.filter((a) => countPlain(release, a) < 1);
  report(
    'release-anchors',
    missingAnchors.length === 0,
    missingAnchors.length === 0 ? `${anchors.length}/${anchors.length} present in docs/RELEASE.md` : `${missingAnchors.length} anchor(s) missing`,
    details,
  );
}

// ---------------------------------------------------------------------------------------------
// Output

console.log(`doc-sync-check root: ${ROOT}`);
for (const f of families) {
  console.log(`${f.ok ? 'OK  ' : 'FAIL'} ${f.name}: ${f.summary}`);
  for (const d of f.details) console.log(`     ${d}`);
}
const failed = families.filter((f) => !f.ok).map((f) => f.name);
if (failed.length === 0) {
  console.log('DOC-SYNC RESULT: ALL-GREEN');
  proc.exitCode = 0;
} else {
  console.log(`DOC-SYNC RESULT: RESIDUE-FOUND (${failed.join(', ')})`);
  proc.exitCode = 1;
}
