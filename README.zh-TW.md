# @tacet-ink/journal-core

[![npm](https://img.shields.io/npm/v/@tacet-ink/journal-core.svg)](https://www.npmjs.com/package/@tacet-ink/journal-core)
[![license](https://img.shields.io/badge/license-MIT-blue.svg)](https://github.com/tacet-ink/journal-core/blob/main/LICENSE)
[![node](https://img.shields.io/node/v/%40tacet-ink%2Fjournal-core.svg)](https://github.com/tacet-ink/journal-core/blob/main/package.json)
[![verify](https://img.shields.io/github/actions/workflow/status/tacet-ink/journal-core/verify.yml?branch=main&label=verify)](https://github.com/tacet-ink/journal-core/actions/workflows/verify.yml)

English：[README.md](https://github.com/tacet-ink/journal-core/blob/main/README.md)

**零知識日記核心：端對端加密的筆記、用密語當身分的登入、傳輸與限流的基本元件。**
伺服器看不到任何一個字：密語從不送上網路，金鑰包裹和加密全部在使用者這端完成。
這是 [默·Tacet（tacet.ink）](https://tacet.ink) 的客戶端／伺服器端核心層，從幾個姊妹產品共用的密碼學核心抽出來，用品牌前綴參數化。
線上示範：[tacet.ink/secret](https://tacet.ink/secret)，一次性讀取、不用帳號、端對端加密的祕密分享頁，就是用這些元件做的。

## 套件

| Package | What it is | npm |
| --- | --- | --- |
| `@tacet-ink/journal-core` | The zero-knowledge journaling core itself: E2E encryption, passphrase-as-identity auth, transport and rate-limiting primitives. | [npm](https://www.npmjs.com/package/@tacet-ink/journal-core) |
| `@tacet-ink/journal-cli` | The `tacet-secret` CLI: ask AI agents for secrets without pasting values into chat (request, verify, submit). | [npm](https://www.npmjs.com/package/@tacet-ink/journal-cli) |
| `@tacet-ink/journal-mcp` | The `tacet-mcp` stdio MCP server (MCP name `tacet-secret`) for the same zero-knowledge flow. | [npm](https://www.npmjs.com/package/@tacet-ink/journal-mcp) |

## 快速開始

1. **安裝。** 需要 Node ≥ 24.7（內建的 `node:crypto` 就能跑 Argon2id，不用另外注入載入器）。套件附的是編譯好的 ESM（`dist/`），程式可以直接跑，不需要打包工具，也不需要 strip-types 旗標。

   ```sh
   npm install @tacet-ink/journal-core
   ```

2. **建立 vault，加密、解密紀錄。** 存成 `example.mts`，用 `node example.mts` 執行。

   ```ts
   import { createVault, unlockVault, isVaultError } from '@tacet-ink/journal-core/client/vault';

   const PASS = 'correct horse battery staple';
   const cfg = { app: 'myapp' };  // 零設定：所有前綴都由 app 推導（myapp1v./myapp4w./…）

   // 隨機 noteKey，用 Argon2id 包起來；serverRecord＝要上傳到伺服器的包裹欄位
   const { vault, serverRecord } = await createVault(PASS, cfg);

   // AAD 綁定 app＋recordId：密文搬到別的 recordId 會得到 ERR_VAULT_DECRYPT
   const blob = await vault.encrypt('note-1', { title: '今天', body: '寫了一點東西。' });
   console.log(blob.slice(0, 8));                     // 'myapp1v.'
   console.log(await vault.decrypt('note-1', blob));  // { title: '今天', body: '寫了一點東西。' }
   ```

3. **換一台裝置打開**：密語＋伺服器傳回來的 `serverRecord`（同一份 `cfg`）。

   ```ts
   const unlocked = await unlockVault(PASS, serverRecord, cfg);
   console.log(await unlocked.decrypt('note-1', blob));  // 同上

   try { await unlockVault('wrong passphrase', serverRecord, cfg); }
   catch (e) { console.log(isVaultError(e, 'ERR_VAULT_WRONG_PASSPHRASE')); }  // true（實際拋出的碼一律是 ERR_VAULT_WRAP_MISMATCH）
   ```

   24 詞復原套件要自己開：`{ app: 'myapp', recovery: true }`；密語打錯會拋 `VaultError`，不會吐出亂碼明文。

完整流程（建立 → 加密 → 解鎖 → 復原 → 登入憑證 → 伺服器接線）和底層元件：[docs/api-reference.md](https://github.com/tacet-ink/journal-core/blob/main/docs/api-reference.md)。設計理由：[docs/security-design.md](https://github.com/tacet-ink/journal-core/blob/main/docs/security-design.md)。

## 安全重點

- **兩個金鑰時代。** 帳號綁定前，筆記用客戶端推導的金鑰 `K_u = SHA-256(guestKdfPrefix ‖ identity)`（只算混淆等級）；綁定後改用隨機 256-bit noteKey，再由密語 KEK 和復原 KEK 各包一次。端對端加密從綁定那一刻開始。
- **密語從不上網路。** 只送客戶端算好的雜湊形 PH1；伺服器只存 `PH2 = SHA-256(PH1)`。
- **版本寫在資料裡。** 資料佈局和 KDF 由可設定的版本前綴決定。升級一律加新前綴，舊前綴永遠解得開；拿錯前綴去呼叫只會回 `null`，不會丟例外、也不會降級。
- **防竄改。** 每次 AES-GCM 都綁 AAD（例如密文綁它的紀錄 id），紀錄沒辦法在筆記之間搬來搬去。
- **extractable 規則。** 要被包裹的金鑰匯入時一定要 `extractable=true`；KEK 和 guest 金鑰永遠不可匯出。
- **選配元件。** 沒設定就拒絕，絕不用猜的；沒用到某個元件的產品，行為完全不受影響。
- **明文相容通道。** `allowPlaintext` 目前預設仍開著（沒有前綴的舊明文會原樣通過，屬於未經驗證的內容）；設成 `false` 就關閉。這條通道已排定移除。
- **限流鍵有雜湊**（0.11.1 起），鹽 `RATE_KEY_SALT` 可選；沒給鹽的話只有域分離的效果。
- **老實說的界限。** 還沒有第三方正式稽核；密語弄丟就救不回來，這是伺服器零知識的代價。

完整模型、界限和實測數字：[docs/security-design.md](https://github.com/tacet-ink/journal-core/blob/main/docs/security-design.md)。

## 文件索引

深入主題（安全設計、前綴規格、API、錯誤碼、發佈與驗證）目前僅提供英文。

| 主題 | 文件 |
| --- | --- |
| 安全設計 | [docs/security-design.md](https://github.com/tacet-ink/journal-core/blob/main/docs/security-design.md) |
| 版本前綴對照 | [docs/prefix-reference.md](https://github.com/tacet-ink/journal-core/blob/main/docs/prefix-reference.md) |
| 用法與 API 導覽 | [docs/api-reference.md](https://github.com/tacet-ink/journal-core/blob/main/docs/api-reference.md) |
| 錯誤碼 | [docs/error-codes.md](https://github.com/tacet-ink/journal-core/blob/main/docs/error-codes.md) |
| 發佈、維運與驗證 | [docs/operations.md](https://github.com/tacet-ink/journal-core/blob/main/docs/operations.md) |
| 逐位元組格式規格 | [docs/format-spec.md](https://github.com/tacet-ink/journal-core/blob/main/docs/format-spec.md) |
| 凍結測試向量 | [docs/vectors/](https://github.com/tacet-ink/journal-core/tree/main/docs/vectors) |
| 安全政策 | [SECURITY.md](https://github.com/tacet-ink/journal-core/blob/main/SECURITY.md) |
| 版本紀錄 | [CHANGELOG.md](https://github.com/tacet-ink/journal-core/blob/main/CHANGELOG.md) |
| 發佈說明 | [docs/RELEASE.md](https://github.com/tacet-ink/journal-core/blob/main/docs/RELEASE.md) |
| English | [README.md](https://github.com/tacet-ink/journal-core/blob/main/README.md) |

## 授權

MIT，見 [LICENSE](https://github.com/tacet-ink/journal-core/blob/main/LICENSE)。安全問題請寄 security@tacet.ink，回報流程見 [SECURITY.md](https://github.com/tacet-ink/journal-core/blob/main/SECURITY.md)。版本紀錄見 [CHANGELOG.md](https://github.com/tacet-ink/journal-core/blob/main/CHANGELOG.md)。

## 商標

「默·Tacet」以及 Tacet 的名稱與標誌不在 MIT 授權範圍內；分支和衍生作品不得以 Tacet 的名義對外呈現。
