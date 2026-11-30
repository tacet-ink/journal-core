#!/usr/bin/env node

/**
 * bin.ts — `tacet-secret` 的 bin 入口（編譯後＝dist/bin.js；JC2：journal-cli 0.12.1）。
 *
 * 執行時 Node 版本閘：0.12.1 起 package.json 不再寫 `engines`（舊 Node 上 npm 會改挑
 * 0.0.0 stub），改由本入口在載入 CLI 之前檢查 `process.versions.node ≥ MIN_NODE_VERSION`；
 * 不符＝stderr 中英兩行錯誤＋exit 1，CLI 本體（cli.js／journal-core）完全不載入。
 *
 * 入口語法＝Node 18 可跑：版本檢查前只用 process.versions.node／process.stderr.write／
 * process.exit（皆 Node 18 面），除 ./nodever（零 import 純函式）外不 import 任何模組；
 * top-level await 於 ESM 合法（Node 14.8+）。
 */

import { MIN_NODE_VERSION, nodeMeets } from './nodever.ts';

const current = process.versions.node;
if (!nodeMeets(current, MIN_NODE_VERSION)) {
  process.stderr.write(`tacet-secret 需要 Node.js ≥ ${MIN_NODE_VERSION}（目前 v${current}）\n`);
  process.stderr.write(`tacet-secret requires Node.js >= ${MIN_NODE_VERSION} (current v${current})\n`);
  process.exit(1);
}

// 動態 import 是刻意的：ESM 靜態 import 會在本模組任何程式碼執行前先載入 cli／journal-core
// 整棵依賴圖——舊 Node 上會在版本檢查前就壞掉（語法／API 缺席），使用者看不到上面的錯誤。
await import('./cli.ts');
