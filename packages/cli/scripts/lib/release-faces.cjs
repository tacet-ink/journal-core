/**
 * release-faces.cjs — shared gate helpers for the published faces of packages/cli and packages/mcp
 * (used by verify-cli.ts and verify-mcp.ts; never shipped: scripts/ is outside the package files list).
 *
 *   sumsCheck(root)              repo-root SHA256SUMS through GNU `sha256sum -c` (rc 0 = every pin matches)
 *   sumsPins(root)               pinned paths listed in SHA256SUMS (comment lines skipped)
 *   sumsPoisonTooth(root, rel)   scratch copy of every pinned file, `rel` gets one trailing newline, then
 *                                `sha256sum -c` in the scratch dir (designated RED: rc must be non-zero)
 *   packFileList(pkgDir)         `npm pack --dry-run --json --ignore-scripts` file list (paths only)
 *   INTERNAL_RE / CJK_RE         zero-hit patterns for the pack file list (bracket form: no self-match)
 */

'use strict';

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const INTERNAL_RE = /tacet-wo[r]ker|kanba[n]|herme[s]|buildbo[x]|t_[0-9a-f]{8}/i;
const CJK_RE = /[一-鿿㐀-䶿]/;
const SUMS_LINE_RE = /^([0-9a-f]{64}) {2}(\S.*)$/;

function sumsCheck(root) {
  const r = spawnSync('sha256sum', ['-c', path.join(root, 'SHA256SUMS')], { cwd: root, encoding: 'utf8', timeout: 60_000 });
  return { status: r.status, out: `${r.stdout || ''}${r.stderr || ''}` };
}

function sumsPins(root) {
  const file = path.join(root, 'SHA256SUMS');
  if (!fs.existsSync(file)) return { pins: [], malformed: -1 };
  const lines = fs.readFileSync(file, 'utf8').split('\n').filter((l) => l.length > 0 && !l.startsWith('#'));
  const pins = [];
  let malformed = 0;
  for (const l of lines) {
    const m = SUMS_LINE_RE.exec(l);
    if (m) pins.push(m[2]);
    else malformed++;
  }
  return { pins, malformed };
}

function sumsPoisonTooth(root, rel) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sums-poison-'));
  try {
    fs.copyFileSync(path.join(root, 'SHA256SUMS'), path.join(dir, 'SHA256SUMS'));
    for (const p of sumsPins(root).pins) {
      fs.mkdirSync(path.dirname(path.join(dir, p)), { recursive: true });
      fs.copyFileSync(path.join(root, p), path.join(dir, p));
    }
    const pristine = spawnSync('sha256sum', ['-c', 'SHA256SUMS'], { cwd: dir, encoding: 'utf8', timeout: 60_000 }).status;
    fs.appendFileSync(path.join(dir, rel), '\n');
    const poisoned = spawnSync('sha256sum', ['-c', 'SHA256SUMS'], { cwd: dir, encoding: 'utf8', timeout: 60_000 });
    return { pristine, poisoned: poisoned.status, out: `${poisoned.stdout || ''}${poisoned.stderr || ''}` };
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

function packFileList(pkgDir) {
  const r = spawnSync('npm', ['pack', '--dry-run', '--json', '--ignore-scripts'], { cwd: pkgDir, encoding: 'utf8', timeout: 120_000 });
  if (r.status !== 0) return { status: r.status, files: [] };
  try {
    const j = JSON.parse(r.stdout);
    const files = (Array.isArray(j) && j[0] && Array.isArray(j[0].files) ? j[0].files : []).map((f) => String(f.path));
    return { status: 0, files };
  } catch {
    return { status: -1, files: [] };
  }
}

/**
 * installPrevious(spec, home): registry install of a published version into a fresh scratch dir
 * (`npm install --prefix <tmp> <spec> --no-save --ignore-scripts`; zero writes to the repo).
 * npm_* variables from the parent `npm run` are dropped (no workspace flags leak into the scratch
 * install); HOME = the caller's original HOME so the user npm cache and config apply.
 */
function installPrevious(spec, home) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'tacet-prev-'));
  const env = {};
  for (const [k, v] of Object.entries(process.env)) if (!/^npm_/i.test(k)) env[k] = v;
  if (home) env.HOME = home;
  const r = spawnSync('npm', ['install', '--prefix', dir, spec, '--no-save', '--ignore-scripts', '--no-audit', '--no-fund', '--loglevel=error'], {
    cwd: dir,
    encoding: 'utf8',
    timeout: 300_000,
    env,
  });
  return { dir, status: r.status, err: String(r.stderr || '').slice(-300) };
}

module.exports = { INTERNAL_RE, CJK_RE, sumsCheck, sumsPins, sumsPoisonTooth, packFileList, installPrevious };
