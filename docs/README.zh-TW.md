# @tacet-ink/journal-core

[![npm](https://img.shields.io/npm/v/@tacet-ink/journal-core.svg)](https://www.npmjs.com/package/@tacet-ink/journal-core)
[![license](https://img.shields.io/badge/license-MIT-blue.svg)](https://github.com/tacet-ink/journal-core/blob/main/LICENSE)
[![node](https://img.shields.io/node/v/%40tacet-ink%2Fjournal-core.svg)](https://github.com/tacet-ink/journal-core/blob/main/package.json)
[![verify](https://img.shields.io/github/actions/workflow/status/tacet-ink/journal-core/verify.yml?branch=main&label=verify)](https://github.com/tacet-ink/journal-core/actions/workflows/verify.yml)

English：[README.md](https://github.com/tacet-ink/journal-core/blob/main/README.md)

**零知識日記核心：端對端加密的筆記、用密語當身分的登入、傳輸與限流的基本元件。**
綁定帳號之後，伺服器看不到任何一個字：密語從不送上網路，金鑰包裹和加密全部在使用者這端完成。
這是 [默·Tacet（tacet.ink）](https://tacet.ink) 的客戶端／伺服器端核心層，從幾個姊妹產品共用的密碼學核心抽出來，用品牌前綴參數化。
線上示範：[tacet.ink/secret](https://tacet.ink/secret)，一次性讀取、不用帳號、端對端加密的祕密分享頁，就是用這些元件做的。

## 套件

| 套件 | 用途 | npm |
| --- | --- | --- |
| `@tacet-ink/journal-core` | 零知識日記核心本身：端對端加密、用密語當身分的登入、傳輸與限流的基本元件。 | [npm](https://www.npmjs.com/package/@tacet-ink/journal-core) |
| `@tacet-ink/journal-cli` | `tacet-secret` CLI：讓 agent 透過一次性連結向人索取密碼、API 金鑰或 token，不必在對話裡要（request、verify、verify-site、submit、send）。 | [npm](https://www.npmjs.com/package/@tacet-ink/journal-cli) |
| `@tacet-ink/journal-mcp` | `tacet-mcp` stdio MCP 伺服器（MCP 名稱 `tacet-secret`），走同一套零知識流程。 | [npm](https://www.npmjs.com/package/@tacet-ink/journal-mcp) |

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
   catch (e) { console.log(isVaultError(e, 'ERR_VAULT_WRONG_PASSPHRASE')); }  // true：WRONG_PASSPHRASE 是查詢別名，實際拋出的碼是 ERR_VAULT_WRAP_MISMATCH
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
- **老實說的界限。** 還沒有第三方正式稽核；沒有復原套件時，密語弄丟就救不回來，這是伺服器零知識的代價。

完整模型、界限和實測數字：[docs/security-design.md](https://github.com/tacet-ink/journal-core/blob/main/docs/security-design.md)。

## 安全設計

`@tacet-ink/journal-core` 是 [默·Tacet（tacet.ink）](https://tacet.ink) 這個零知識日記背後的密碼學與伺服器元件層：綁定帳號之後，伺服器只存密文和雜湊，永遠不知道你的密語，也看不到任何一篇筆記的內容。

本節講設計模型和它的界限。逐位元組的格式在[格式規格](https://github.com/tacet-ink/journal-core/blob/main/docs/format-spec.md)；前綴家族整理在下方「前綴契約」節；實際的呼叫方式在下方「使用與 API」節。

### 兩個金鑰時代

- **guest 時代（尚未綁定）。** 筆記用純粹在客戶端推導的金鑰 `K_u = SHA-256(guestKdfPrefix ‖ identity)` 加密。這只算混淆等級，不是真正的端對端加密：知道 identity 的人都能推出 `K_u`。
- **綁定時代。** 帳號綁定之後，筆記改用隨機 256-bit noteKey 加密。noteKey 再包兩次：一次用密語推導的 KEK，一次用復原套件推導的 KEK_rec；上傳到伺服器的只有包好的形式。端對端加密的承諾從這裡開始。
- **綁定之後，密語就不再上網路。** 線上只送 PH1（客戶端算好的雜湊形），伺服器只存 `PH2 = SHA-256(PH1)`。

### 版本寫在資料裡

- payload 的佈局和 KDF 由密文前綴決定（例如 `jr1b.` 是綁定時代的密文、`jr3w.` 是用 Argon2id 包裹的 noteKey）。每個前綴都可以自己設定；AAD（防止密文被搬移的綁定）由呼叫端傳入。
- 調整 KDF 參數一律換新前綴。舊前綴永遠解得開；在原地改變既有前綴的意義是禁止的。
- 拿錯前綴去呼叫一律回 `null`（前綴檢查＋AAD＋長度檢查），不丟例外，也不會退回舊做法。
- 密語正規化世代也照同一條規則：`jr4w.`／`jr4d.` 包裹前先經過 `normalizePassphrase`（只做 NFKC：不去頭尾空白、不摺疊大小寫），比較舊的前綴繼續用原始密語推導，所以每一筆舊資料都照樣解得開。

### 防竄改

每次 AES-GCM 運算都綁定附加驗證資料（AAD）。例如密文綁定它所屬的筆記 id，紀錄就沒辦法在筆記之間調換；被搬走的密文會解密失敗。

### extractable 規則

- 任何需要經過 `exportKey`／包裹的金鑰（所有產生 noteKey 的路徑），匯入當下就必須是 `extractable=true`。
- KEK 和 guest 金鑰永遠不可匯出。
- `PinLockConfig` 也不例外：它解包出來的 noteKey 一律是 `extractable=true`；這是固定規則，不是可以調整的選項。

### 選配元件

選配契約包括 `cipherGuest`／`wrapDual`／`wrapShare`／`pinLock`／`cipherAttach`／`cipherLocal`／`wrap4`／`wrapDual4`／`wrapLocal`／`wrapRec`＋`recKekHkdf`／`recKekSalt`。

- **沒設定就走退路語意，絕不用猜的。** `wrapRec` 家族沒設定時繼續沿用舊契約；其他元件一律拒絕，或停用寫入路徑。
- **`wrapRec` 和 `recKekHkdf` 是一組。** 要嘛兩個都設定，要嘛都不設；只設一半會在寫入時被拒（`ERR_REC_CFG_PARTIAL`）。兩個都沒設時，舊做法（`jr1w.`＋PBKDF2＋AAD `notekey`）照常有效，舊資料永遠解得開。
- **沒用到某個元件的整合，完全不受影響。** 沒設定 `cipherGuest` 時，綁定時代的路徑不受牽連；解密時整個 guest 家族一律拒絕；不認得的字串、或設成空字串這類畸形設定，都不會被當成明文顯示。
- **`wrapLocal` 是選配，沒設定就停用寫入。** v1 時代在部署過渡期仰賴本機包裹的部署，升級後必須設定 `wrapLocal` 才能繼續寫入本機包裹。讀取路徑仍會退回去讀舊格式，所以資料不會遺失。

### 明文相容通道（`allowPlaintext`，0.7.0 起）

這是「預設開著、可以關掉」的設計，而不是「預設關著、要自己打開」：**沒設定或設成 `true`，現行契約完全不變**（沒設定時的輸出逐位元組相同；要不要關閉，是整合產品自己明確做的選擇）。

- **開著（預設）。** `decryptNote` 遇到沒有前綴的舊明文會原樣傳回；`makeInboundCipher` 會收下明文，超過上限（`cipherMax`）的部分截斷後再入庫。
- **這條通道傳回的是未經驗證的內容。** 伺服器或任何傳輸層不需要任何金鑰就能寫入這條通道；它是舊版客戶端明文筆記唯一的通道。
- **關閉（`allowPlaintext: false`，客戶端設定和伺服器端的 `CipherFormats` 都有這個欄位）。** 客戶端 `decryptNote` 對任何沒有前綴的字串一律傳回 `null`，絕不吐出明文。伺服器端 `makeInboundCipher` 對上限內的明文傳回 `null`、對超過上限的明文也傳回 `null`（截斷上限不會把假密文砍掉一半就收下；截斷一定會讓密文壞掉），對上限內純 base64 的慣例格式同樣傳回 `null`（沒有前綴＝無法驗證的內容）。關閉狀態下絕不傳回未驗證的內容。
- **退場。** 原定在 0.7.0 之後兩個 minor 週期內、完成遷移後移除這條通道；到 0.11.1 為止它仍在，而且預設開啟。移除時，整合產品必須二選一：明確設定 `allowPlaintext: true`（接受未驗證內容），或接受移除（舊明文讀出來是 `null`）。
- **對還沒遷移的產品來說，移除是無聲的**：通道直接消失，舊的明文筆記變得讀不到。升級之前請先盤點自己的明文存量。另見[金鑰輪替設計](https://github.com/tacet-ink/journal-core/blob/main/docs/rotation-design.md)第 12 節。

### 限流鍵雜湊（0.11.1 起）

- 限流鍵先經 `normalizeRateIp`／`normalizeRateIpCoarse` 正規化，再由 `rateKeyV1` 雜湊成 `tr1:` 開頭的形式後入庫；唯一的例外是 `'global'` 這個字面值。
- 鹽是選用的 `RATE_KEY_SALT`。**只有設了 `RATE_KEY_SALT` 才有 pepper 的效果；沒設的話，雜湊只做到域分離，擋不住暴力字典攻擊。**
- 升級不需要 migration，行為也不變（429 門檻與時間窗照舊）；資料庫裡既有的時間窗紀錄會由既有的垃圾回收自然汰換。
- 更換鹽等於換一個鍵空間：跨時間窗的計數會被遺忘一次，這是可以接受的。

### KDF 與實測數字

- 密語包裹與分享連結包裹（`jr3w.`／`jr4w.`／`jr3s.`）用 Argon2id，參數 m=64MiB t=3 p=1、tag 32 bytes；較舊的世代（`jr1w.`／`jrsw.`）用 PBKDF2-SHA256 600k；PBKDF2 版的 PIN 第二因子（`jr2w.`）是密語 PBKDF2 600k 加上 PIN PBKDF2 2M，再經 HKDF-SHA256 合成。
- Argon2id（m=64MiB t=3 p=1）讓 GPU 離線攻擊者付出的成本約是 PBKDF2-SHA256 600k 的 10 到 20 倍（受記憶體頻寬限制；CPU 上 SHA-256d 對 Argon2id 的實測比約為 5×10⁴）。這個保護只涵蓋 Argon2id 推導的密語指紋，範圍見下方「誠實界限」節。
- 本機 PIN 鎖（`jr1p.`）刻意用 PBKDF2-SHA256 600k 而不是 Argon2id：解鎖必須即時。PIN 類保護的強度估算見下方「誠實界限」節。

### 界限

這套設計的界限（guest 時代只是混淆等級、PIN 類保護是門檻不是牆、分享金鑰的範圍、主金鑰輪替尚未端對端、key ring 回滾、Argon2id 的涵蓋範圍、尚無第三方稽核）完整列在下方「誠實界限」節。

深入全文（英文）：[docs/security-design.md](https://github.com/tacet-ink/journal-core/blob/main/docs/security-design.md)。

## 模組

| 模組 | 內容 |
| --- | --- |
| `src/client/note-crypto.ts` | 兩個時代的加解密；三條包裹路徑（密語／復原套件／本機）；PIN 第二因子合鑰（`jr2w.`） |
| `src/client/argon2.ts` | Argon2id 包裹元件（`jr3w.`／`jr3d.`／`jr3s.`，以及密語正規化 v3 世代 `jr4w.`／`jr4d.`）、PH1 v2/v3 推導、RFC 9106 已知答案測試（KAT）、雙載體（`node:crypto`＋hash-wasm） |
| `src/client/pinlock.ts` | 本機 PIN 鎖包裹（`jr1p.`，開啟時上鎖） |
| `src/client/bip39.ts` | 復原套件 24 個詞 ⇄ hex64 的轉寫層（BIP39，零依賴、自行實作） |
| `src/client/keys.ts` | 加上品牌前綴的 localStorage 命名空間 |
| `src/server/auth.ts` | 零知識登入核心：PH1→PH2 登入流程、入庫格式驗證、包裹欄位配對檢查（`pickKeyPackage`）。PH2 UNIQUE 衝突與 session 撤銷由呼叫端負責。PH2 入庫形式的推導 `AuthStore.ph2Of?`（選用，0.4.0）是注入 pepper 的位置（沒注入＝維持單次 `sha256Hex(PH1)` 查詢，行為不變） |
| `src/server/ladder.ts` | 密語正規化 v3 世代的 ladder 表元件（`ph2_ladder`：用舊 ph2 查列／遷移時以 upsert 寫入，以寫入的值為準），加上已經內建在 `loginRouteCore` 裡的防幽靈帳號查表；整合產品只需要設定 `ladderLookup` store＋套用 migration 0011（沒設定＝單次查詢，行為不變） |
| `src/server/ratelimit.ts` | 以 IP 為單位的固定時間窗限流（單一 `UPSERT…RETURNING` 敘述；D1 計數，跨 isolate 有效；IPv6 鍵經 `normalizeRateIp` 聚合到 /64；IPv4-mapped 位址轉回點分 IPv4 鍵，也就是和原生 IPv4 相同的 /32 鍵）。0.4.1 加入第二層粗桶 `normalizeRateIpCoarse`（/48 或 /24）＋`checkRateLadder` 雙時間窗＋`bumpRate` 的 `opts.fallbackInMemory` 記憶體退路＋`globalLoginBump` 全站計數；粗桶和全站計數的資料表由呼叫端自己建立、自己做垃圾回收（Tacet 的維護排程是維護中的參考實作），core 不代建。0.11.1 起限流鍵先經 `normalizeRateIp`／`normalizeRateIpCoarse` 正規化，再由 `rateKeyV1` 雜湊成 `tr1:` 形式後入庫（鹽＝選用的 `RATE_KEY_SALT`；**沒設＝只有域分離，擋不住暴力字典攻擊**；`'global'` 字面值例外） |
| `src/server/cors.ts`／`hash.ts` | 共用的 CORS／雜湊工具（`src/server/env.ts` 是內部的 Env 介面，不對外匯出） |
| `src/secret/jr5s.ts`／`jr5e.ts` | secret 家族元件（0.11.0 起）：`jr5s.` 一次性祕密密文（/secret 頁的方案 B；金鑰＝外部提供的 32 bytes 原始值 S，加上 `0x73` 標記，AAD 綁定 locator；標準形是不帶 padding 的 b64url），以及 `jr5e.` ECDH 單向封裝（P-256 臨時金鑰用完即丟＋HKDF(salt＝eph_pub, info＝AAD)→AES-256-GCM）。子路徑 `./secret/jr5s`／`./secret/jr5e`（`src/secret/util.ts` 是內部的 b64url 工具，不對外匯出） |

### 發行形式

- **0.3.0 起：** `dist/` 放 tsc 產出的 ESM `.js`＋`.d.ts`，`exports` 的每個子路徑都指向 `dist/`。
- **0.3.4 起套件只含 dist：** `files` 白名單恰好是 `dist`／`docs`／`migrations`／README／LICENSE。`src/` 和 `scripts/` 不再隨套件發佈；驗證閘和向量產生器都在 repo 樹裡，要從原始碼 clone 執行。
- **稽核／閱讀原始碼：** 在 GitHub 上瀏覽 `src/`，搭配[格式規格](https://github.com/tacet-ink/journal-core/blob/main/docs/format-spec.md)和[測試向量](https://github.com/tacet-ink/journal-core/tree/main/docs/vectors)（`docs/` 仍隨套件發佈，包括這些文件）。
- **產品程式碼零執行期依賴**（只用 WebCrypto 元件）；devDependencies 只給驗證閘用（typescript、@scure/bip39 對照、workers types）。

### Monorepo 套件（0.11.0 起）

npm workspaces `packages/*`：

- **`packages/cli`**（在本機索取祕密的 CLI）：`tacet-secret request／verify／verify-site／submit`。CLI 先驗證再交付；參照一律走白名單；送出功能預設關閉；祕密的值絕不回到模型的上下文。
- **`packages/mcp`**（stdio MCP 伺服器）：`request` 以貼出連結為主要路徑，URL elicitation 是加強功能；`verify` 對照公開的 `SHA256SUMS` 檢查線上 `/secret` 與 `/sreq` 頁面；不提供遠端 MCP。它的 `mcpName` 是 `io.github.tacet-ink/tacet-secret`，也就是官方 MCP Registry 上的名稱（`server.json` 裡的 `name` 永遠與它一致）。另外附帶一份 Claude plugin bundle（`.claude-plugin/`＋`skills/`）。
- **兩個套件都已上架公開 npm**（首發版本：cli 0.12.0／mcp 0.11.1；骨架階段曾是 `private: true`）。
- **加密一律 import 本套件**；CLI 和 MCP 套件絕不自帶加密實作。

發佈流程、tag 對帳、維護者步驟和多套件 tag 的命名規則，一律以 [docs/RELEASE.md](https://github.com/tacet-ink/journal-core/blob/main/docs/RELEASE.md) 為準，本文不重述。

深入全文（英文）：[docs/api-reference.md](https://github.com/tacet-ink/journal-core/blob/main/docs/api-reference.md)（模組地圖）、[docs/operations.md](https://github.com/tacet-ink/journal-core/blob/main/docs/operations.md)（發行形式與 monorepo）。

## 前綴契約

前綴就是版本契約：payload 的佈局和 KDF 由前綴決定，升級就是換新前綴。所有前綴都可以設定（透過 config 傳入）；舊前綴永遠解得開，既有前綴的意義絕不在原地改變。

下表列出 Tacet 部署實例的 17 列前綴。權威的已出貨清單是[格式規格](https://github.com/tacet-ink/journal-core/blob/main/docs/format-spec.md)裡的家族表：20 列表格列，涵蓋 19 個不同的資料前綴（`jr1w.` 密語包裹佔兩個世代列；第二列是復原套件未設定時的形式，已併入下表 `jr1r.` 列的註記）。部署算式：17＝20 − `jr2p.` 一列（Argon2id 快速 PIN 鎖，0.5.0 起以選用函式庫元件提供，附凍結 KAT 向量）− `jr3p.` 一列（Argon2id 降參 PIN 鎖，0.12.0 起以選用函式庫元件提供，附凍結 KAT 向量）− `jr1w.` 第二世代一列。閘對照前綴 `jr1g.` 不佔任何一張表的列（閘自造的前綴，用來驗證品牌參數化本身）；設計中的金鑰輪替家族（`jr2b.<kid>.`／`jr2c.<kid>.`／`jr2d.<kid>.`，三個前綴）規格在[金鑰輪替設計](https://github.com/tacet-ink/journal-core/blob/main/docs/rotation-design.md)、不屬於任何已出貨的世代表。測試向量在 [docs/vectors/](https://github.com/tacet-ink/journal-core/tree/main/docs/vectors)（真原語產生的凍結證據；驗證閘檢查其存在性與字形）。

### 前綴家族（Tacet 部署實例）

| 前綴 | 語意 | KDF | payload |
| --- | --- | --- | --- |
| `jr1u.` | guest 時代密文 | K_u = SHA-256(guestKdfPrefix ‖ identity) | AES-GCM |
| `jr1b.` | 綁定時代密文 | 隨機 256-bit noteKey | AES-GCM，AAD 綁定 noteId |
| `jr1c.` | 附件密文（圖片附件；選配） | 與筆記金鑰相同（noteKey 或 guest 金鑰，由呼叫端決定） | AES-GCM，AAD `jr1a:<noteId>:<attachId>` |
| `jr1d.` | 本機 IndexedDB 儲存的密文（notes store；選配） | 與筆記金鑰相同（由呼叫端注入） | AES-GCM，AAD 綁定 note_id，payload 自帶 `v` 欄位 |
| `jr1l.` | 本機包裹（PWA session 期間免重打密語；選配；**已棄用**：只算混淆等級；由開啟時上鎖的 `jr1p.`／`jr2p.`（0.5.0 起提供）取代；讀取路徑照常運作，新整合不要設定 `wrapLocal`） | deriveGuestKey = K_u，與 guest 路徑相同（由 identity 推導、不需密語） | 與 `jr1w.` 同形，AAD `notekey-local` |
| `jr1r.` | 復原套件包裹（只用於 `wrappedRec`；v0.2.0 世代；選配；與 `recKekHkdf` 是一組） | HKDF-SHA256(ikm=recToken, salt=recKekSalt（選用）, info=`journal-kek-rec-v1:`+recKekHkdf)；兩個欄位都設定才會寫 `jr1r.` | 與 `jr1w.` 同形，AAD `notekey-rec`（只設一半會在寫入時被拒；舊做法 `jr1w.`＋PBKDF2＋AAD `notekey` 永不改變，新世代讀舊、寫新，兩種都試） |
| `jr1w.` | 密語包裹＋復原套件包裹（未設定世代） | PBKDF2-SHA256 600k（復原套件 KEK = PBKDF2(recToken, recSaltPrefix‖identity)） | b64(iv[12] ‖ GCM(hex(noteKey)))，AAD `notekey`（復原套件和密語包裹用同一個 AAD，未設定世代共用這個格式） |
| `jr2w.` | PIN 第二因子合鑰（PBKDF2 版） | PBKDF2 600k(pass) + 2M(pin) → HKDF-SHA256 | pinSalt[16] ‖ iv[12] ‖ GCM，108B，AAD `notekey2` |
| `jr3w.` | 密語包裹（Argon2id 版） | Argon2id m=64MiB t=3 p=1 tag=32B | 與 `jr1w.` 同形，AAD `notekey` |
| `jr3d.` | PIN 第二因子合鑰（Argon2id 版） | Argon2id(pass) + Argon2id(pin) → HKDF-SHA256 | 與 `jr2w.` 同形，108B，AAD `notekey2` |
| `jr4w.` | 密語包裹（密語正規化 v3 世代） | Argon2id(normalizePassphrase(pass), NFKC-only)，參數同上 | 與 `jr1w.`／`jr3w.` 同形，AAD `notekey` |
| `jr4d.` | PIN 第二因子合鑰（密語正規化 v3 世代） | Argon2id(normalizePassphrase(pass)) + Argon2id(pin) → HKDF-SHA256 | 與 `jr2w.`／`jr3d.` 同形，108B，AAD `notekey2` |
| `jrsw.` | 分享包裹 V1（PBKDF2 版；已停止建立，讀取路徑與較新的世代並存保留） | PBKDF2-SHA256 600k | 與 `jr1w.` 同形，AAD `notekey-share`（⚠️ 絕不可傳入帳號主金鑰 noteKey：分享包裹的金鑰範圍只限該次分享；包入主金鑰會讓收到分享的人解開整個帳號，過去曾發生過這起事故） |
| `jr3s.` | 單篇分享連結包裹（Argon2id 版；由高階 `createShareEnvelope` 產出） | Argon2id（參數同上） | 與 `jr1w.` 同形，AAD `notekey-share`（⚠️ 絕不可傳入帳號主金鑰 noteKey：分享包裹的金鑰範圍只限該次分享；包入主金鑰會讓收到分享的人解開整個帳號，過去曾發生過這起事故） |
| `jr1p.` | 本機 PIN 鎖（開啟時上鎖） | PBKDF2-SHA256 600k（刻意不用 Argon2id：解鎖必須即時） | 與 `jr2w.` 同形，AAD `notekey-pinlock` |
| `jr5s.` | 一次性祕密密文（/secret 頁的方案 B；0.11.0 起） | 無（金鑰＝外部提供的 32 bytes 原始值 S） | b64url(iv[12] ‖ GCM(0x73 ‖ UTF8(明文)))，AAD `jr5s:<id>`（id＝sha256Hex(b64url(S)) 的前 32 個 hex；編碼例外＝不帶 padding 的 b64url） |
| `jr5e.` | ECDH 單向封裝（request-secret；0.11.0 起） | ECDH P-256 shared ‖ HKDF-SHA256(salt = eph_pub raw 65B, info = AAD) | b64url(eph_pub[65] ‖ iv[12] ‖ GCM(明文))；臨時金鑰用完即丟；AAD 由呼叫端傳入（部署形式 `jr5e:<slot_id>`） |

**guest 對照前綴。** 驗證閘另外用 `jr1g.` 檢查 guest 密文，這是驗證閘自己造的前綴，用來證明品牌參數化本身可行。Tacet 部署實例的 guest 密文用 `jr1u.`。

**跨前綴保證。** 拿錯前綴去呼叫一律傳回 `null`（前綴檢查＋AAD＋長度檢查），不丟例外，也不降級。

### 世代命名的兩條軸（`jr4w.`／`jr4d.` 起）

- **前綴數字＝KDF 世代**（`jr1w` → `jr2w` → `jr3w` → `jr4w`）：KEK 的輸入契約一改變，就換一個世代。
- **「v3 家族」這個說法＝PH1 規格的世代**（PH1 v3 用 `derivePh1ArgonV3`）。
- **密語正規化 v3 世代：** KEK 的輸入先經過 `normalizePassphrase`（只做 NFKC：不去頭尾空白、不忽略大小寫；刻意不做大小寫摺疊，所以大小寫不同永遠得到不同的 KEK／ph2）。
- **舊前綴家族永不改變**（`jr1w.`／`jr3w.`／`jr2w.`／`jr3d.` 用原始密語推導；版本寫在資料裡，禁止在原地改變語意）。跨前綴呼叫一律傳回 `null`（家族之間互相隔離）。
- **v3 收容的範圍：** 同一個密語的不同寫法（全形／NFD／NFC）在 v3 世代會得到同一把 KEK、同一個 PH2；頭尾空白和大小寫則刻意分開處理（v3 契約只收容寫法上的差異）。
- **`jr4d.` 有自己的 KEK2 HKDF info 域：** `'journal-kek2-v1:' + wrapDual4`。對 NFKC 之後不變的密語，`jr3d.` 和 `jr4d.` 的輸入完全相同，所以域分離由 info 字串承擔；兩份凍結 KAT blob 互相解密都得到 `null`，就是證據。

### 逐位元組規格與凍結向量

- **格式規格：** [docs/format-spec.md](https://github.com/tacet-ink/journal-core/blob/main/docs/format-spec.md) 規定每個前綴家族逐位元組的線上格式：payload 佈局與欄位長度、KDF 參數、AAD 字串，以及「版本寫在資料裡」的契約。它以中文撰寫、從原始碼轉錄而來，不是新的契約。
- **測試向量：** [docs/vectors/](https://github.com/tacet-ink/journal-core/tree/main/docs/vectors) 放 JSON 向量：每個前綴家族一份包裹／加密樣本（`families.json`）、已知答案向量（RFC 9106 Argon2id、驗證閘凍結的 `jr2w.`/`jr3w.`/`jr3d.`/`jr4w.`/`jr4d.`/`jr1r.`/`jr1w.` blob，以及 `kat.json` 裡的 PH1/PH2 憑證樣本），還有 34 組 BIP39 樣本（`bip39.json`）。它們由 `scripts/generate-vectors.ts` 對真正的元件產生一次，以凍結證據的形式提交；驗證閘只檢查它們是否存在、形狀是否正確，不會重新產生。

深入全文（英文）：[docs/prefix-reference.md](https://github.com/tacet-ink/journal-core/blob/main/docs/prefix-reference.md)。

## 驗證

### 從原始碼 clone 執行

```sh
git clone https://github.com/tacet-ink/journal-core.git && cd journal-core
npm ci --ignore-scripts
npm run verify   # 完整斷言套件（撰寫當下 750 條），全綠，直接對真正的模組執行（不用 mock）
```

驗證閘需要這個 repo 的 checkout；0.3.4 起發佈的套件只含 dist（沒有驗證閘、沒有 `src/`、沒有 `scripts/`）。原始碼 checkout 也可以用 `node --experimental-strip-types` 直接執行 `src/`。

### 涵蓋範圍

`npm run verify` 對真正的模組執行完整斷言套件（撰寫當下 750 條），不用鏡像也不用 mock；限流器那一句 `UPSERT…RETURNING` 直接在真的 SQLite 上執行。涵蓋：

- **核心密碼學：** 加解密往返、AAD 防搬移、可匯出性、時代隔離、跨前綴家族隔離、payload 竄改、RFC 9106 KAT，以及與 @scure/bip39 對照 200 組向量的 BIP39 比對。
- **伺服器端：** `inboundCipher`／`validWrappedKey`／`pickKeyPackage`／`checkRate`／`timingSafeEq`，加上 pinlock 的每一個函式。
- **前綴世代：** 密語正規化 v3（`normalizePassphrase`／`jr4w.`／`jr4d.`／PH1 v3 鹽域分離＋舊契約向量）；本機包裹專用前綴（`wrapLocal` = `jr1l.` 選配＋讀舊寫新的自我修復）；復原套件專用前綴與 HKDF 世代（`wrapRec` = `jr1r.`＋`recKekHkdf` 選配＋讀舊寫新、兩種都試＋KAT）。
- **登入：** `loginRouteCore` 的 ladder 查表防護（外部審查第 8 項，幽靈帳號：現值查不到 → 查 ladder → 兩邊都查不到才建立幽靈帳號；在真的 `node:sqlite` 上驅動七種情境，外加一個在拷貝樹上拿掉接線的毒化案例）；ladder 表與重新取鹽（`ph2_ladder` 元件／以寫入值為準的 upsert 行為／`unwrapNoteKeyDual4WithSalt`）。
- **毒化測試與凍結證據：** 常駐毒化矩陣（在 `/tmp` 下對拷貝的樹做突變後重跑，所以每次執行都會重建毒化證據）；凍結 KAT 向量（HKDF info 域的世代分離＋四個 v3/raw 入口契約 blob）；包裹前綴快速檢查（錯前綴的試探不必付 KDF 成本：五個入口＋計時上限＋計數錨點）。
- **供應鏈與打包：** CI 供應鏈管控（`npm ci --ignore-scripts`＋用 `fromJSON` 分流 dependabot runner＋移除安裝腳本＋審查發現的錨點＋直接傳遞 URL；workflow 錨點放在 `.github`，repo 樹裡一定存在，所以四項檢查都會跑；套件內的 SKIP 對照段已隨 0.3.4 只含 dist 的瘦身退役，因為發佈的套件不帶驗證閘）；發行 tarball 治理（pack 白名單不包含任何內部輔助腳本）。
- **文件與高階 API：** 格式規格＋測試向量（存在性／位元組形狀／欄位名稱對照規格／凍結 KAT 與驗證閘逐字比對）；高階 Vault API（三種往返形式／用新舊前綴解鎖／upgrade／換密語／復原／`VaultError` 毒化／載體覆寫＋Worker 退路鏈／vendor 副本）；分享信封 API（`createShareEnvelope`：一次性 `shareKey` 與主金鑰隔離＋`jr3s.` 包裹三件組＋無狀態純函式的毒化錨點）。

### 補充說明

- **node_modules 的出廠狀態。** 這個 repo 的 `@scure/bip39`／`@noble/hashes` 由驗證閘的 vendor 修復步驟（`scripts/prepare-core-pkg.cjs`，在一般的 `npm ci` 之後執行）補齊（symlink 加上 vendored 副本）。結果與 devDependencies 的安裝狀態等價。來源說明：工作樹裡看到的非原始安裝形態來自這個機制，不是人工竄改；要重現的話，先跑一般的 `npm ci` 再跑 prepare 步驟，樹就會收斂。
- **Argon2id 雙載體。** Node 用 `node:crypto`（Node 24.7 起原生支援）；瀏覽器用 hash-wasm（wasm 內嵌）。兩者都與 RFC 9106 標準向量逐位元一致。沒有載體時呼叫直接丟例外，絕不退回其他做法。
- **BIP39** 自行實作、零依賴，並與 @scure/bip39 在 200 組向量上雙向對照（只對照 entropy ↔ 詞的轉寫層；不使用它的 seed 推導）。
- **本機 commit 衛生 hook。** clone 之後在工作樹執行 `git config core.hooksPath githooks`。pre-commit hook 會擋下引入內部追蹤編號或本機路徑的 commit（設定步驟：[docs/RELEASE.md](https://github.com/tacet-ink/journal-core/blob/main/docs/RELEASE.md) 第 7 節）。

深入全文（英文）：[docs/operations.md](https://github.com/tacet-ink/journal-core/blob/main/docs/operations.md)。

## 使用與 API

完整流程：安裝與執行環境、高階 Vault API（建立 → 加密 → 解鎖 → 復原 → 登入憑證 → 伺服器接線）、低階元件，以及分享信封。錯誤碼在下方「錯誤碼語意」節；這些呼叫背後的設計在上方「安全設計」節。

### 線上示範

[https://tacet.ink/secret](https://tacet.ink/secret) 是 Tacet 的一次性分享站，也是本函式庫元件的線上示範：讀一次就失效、不用帳號、不用安裝。伺服器從不存明文；加密和解密都在瀏覽器裡完成（端對端）。密文是 AES-GCM-256，連結 id 是截斷的 SHA-256，兩者都用和本函式庫相同的 WebCrypto 元件與呼叫方式。它是單一頁面、沒有框架；原始碼目前未公開（由 Tacet 另行維護），頁尾有[驗證頁](https://tacet.ink/verify)的入口。正式產品：[https://tacet.ink](https://tacet.ink)。

### 安裝與執行環境

- `npm install @tacet-ink/journal-core`，然後直接執行你的程式，例如 `node example.mts`（0.3.4 起）。需要 Node ≥ 24.7：dist 的 ESM 可以直接載入，不需要 strip-types 旗標；`.mts` 檔不受 package.json 的 `type` 欄位影響；Argon2id 走內建的 `node:crypto`，不需要注入載入器。
- 0.3.0 起套件發佈 `dist/`（tsc 產出的 ESM `.js`＋`.d.ts`），瀏覽器、Node、Deno、Bun、Workers 都能直接 import，不需要打包工具，也不需要 strip-types（0.2.x 時「npm 安裝一定要經過打包工具」的限制已經退役）。原始碼 checkout 仍然可以用 `node --experimental-strip-types` 直接跑 `src/`。
- 在瀏覽器裡要另外安裝 hash-wasm，並用 `setArgonLoader()` 注入當作 Argon2id 載體（細節見 `src/client/argon2.ts` 的檔頭說明）。

### 高階 Vault API（`client/vault`，0.3.4 起）

一個子路徑走完整個流程：`createVault(pass, { app })` 零設定建立 vault → 用包好的金鑰加解密紀錄 → 在另一台裝置解鎖，或用 24 個詞復原 → 推導 PH1 登入憑證。

- `createVault(passphrase, { app: 'myapp', recovery: true })` 從 `app` 推導所有前綴，用 Argon2id 包裹一把隨機的筆記金鑰，傳回要上傳的 `serverRecord`，以及選用的 24 詞復原套件。
- `vault.encrypt(recordId, data)`／`vault.decrypt(recordId, blob)` 把每筆紀錄綁定到 `app:recordId` 當作 AAD，所以密文搬到別筆紀錄就會解密失敗。
- `unlockVault(passphrase, serverRecord, cfg)` 在另一台裝置重新打開 vault；`recoverVault(words, wrappedRec, cfg)` 用復原套件打開。
- `deriveVaultPh1(passphrase, salt)` 產生 hex64 登入憑證，你的伺服器把它交給 `loginRouteCore(env, store, ip, ph1)`。
- 失敗時丟出帶有穩定 `code` 的 `VaultError`；密語錯誤和包裹被竄改刻意共用同一個碼，因為區分兩者等於製造一個 oracle。

```ts
// example.mts
import { createVault, unlockVault, recoverVault, deriveVaultPh1, isVaultError }
  from '@tacet-ink/journal-core/client/vault';

const PASS = 'correct horse battery staple';
const cfg = { app: 'myapp', recovery: true };  // 零設定：所有前綴由 app 推導（myapp1v./myapp4w./myapp1r.…）；recovery＝選用的復原套件

// 1. 建立 vault：隨機 noteKey＋Argon2id 密語包裹。serverRecord＝要上傳的包裹欄位；kit＝復原套件（只顯示一次）
const { vault, serverRecord, recovery: kit } = await createVault(PASS, cfg);

// 2. 紀錄加解密：AAD 綁定 app＋recordId——密文搬到別的 recordId 會得到 ERR_VAULT_DECRYPT
const blob = await vault.encrypt('note-1', { title: '今天', body: '寫了一點東西。' });
console.log(blob.slice(0, 8));                         // 'myapp1v.'
console.log(await vault.decrypt('note-1', blob));      // { title: '今天', body: '寫了一點東西。' }

// 3. 換裝置解鎖：密語＋伺服器傳回的 serverRecord（同一份 cfg）
const unlocked = await unlockVault(PASS, serverRecord, cfg);
console.log(await unlocked.decrypt('note-1', blob));   // 同上
try { await unlockVault('wrong passphrase', serverRecord, cfg); }
catch (e) { console.log(isVaultError(e, 'ERR_VAULT_WRONG_PASSPHRASE')); }  // true：WRONG_PASSPHRASE 是查詢別名，實際拋出的碼是 ERR_VAULT_WRAP_MISMATCH

// 4. 忘記密語：用 24 個詞復原（伺服器存 kit.wrappedRec＋kit.recTokenHash；詞只交給使用者抄寫）
if (!kit) throw new Error('recovery kit missing');    // cfg 沒開 recovery 時為 null
console.log(kit.words.length);                         // 24
const recovered = await recoverVault(kit.words, kit.wrappedRec, cfg);
console.log(await recovered.decrypt('note-1', blob));  // 同上
const newRecord = await recovered.changePassphrase('a new passphrase');  // 設定新密語 → 覆寫伺服器上的 serverRecord

// 5. 登入憑證：PH1（hex64）上網路，密語本身不上；鹽＝每個產品固定的域鹽（⚠️ 見下方「登入憑證（PH1）」的鹽域警告）
const ph1 = await deriveVaultPh1(PASS, new TextEncoder().encode('myapp-ph1-v1'));
console.log(ph1.length);                               // 64
// 各整合產品的伺服器端（'@tacet-ink/journal-core/server/auth'）：return loginRouteCore(env, store, ip, ph1);
```

錯誤碼見下方「錯誤碼語意」節（`VaultError` 表）。

### 零設定前綴推導（`resolveVaultConfig`，0.3.4）

- **最小設定。** 用 `createVault(pass, { app })` 時，所有前綴都由 `app` 確定性地推導：紀錄密文 `<app>1v.`、寫入用前綴 `<app>4w.`／PIN `<app>4d.`、鹽域 `<app>3s:`、舊世代的讀取前綴 `<app>3w.`/`<app>3d.`/`<app>1w.`/`<app>2w.`/`<app>1s.`。
- **復原套件要自己開。** `recovery: true` 會加上復原套件 `<app>1r.`＋HKDF info 域 `<app>kek1`。沒指定 `recKekSalt` 時照舊適用零鹽契約，**沒指定的 `recKekSalt` 永遠不會被推導**（鹽的選擇絕不默默代勞）。
- **app 契約 `^[A-Za-z0-9_-]+$`**（前綴字面是線上的 ASCII 契約）**只適用於零設定路徑**：不符合契約的 `app` 走零設定路徑時，會以 `ERR_VAULT_CONFIG` 直接拒絕，不會用猜的。**在明確的全設定路徑上，`app` 字面沿用 0.3.3 的契約，不檢查格式**（非 ASCII 或帶點的 app 名稱照舊走明確的全設定；契約檢查不跨路徑放寬，明確路徑的回歸 diff 維持 0）。
- **怎麼判斷是明確路徑。** 只要 `argon` 或 `cipher` 任一個存在，就是明確的全設定路徑：resolver 完全不推導，既有手填五個值的用法照舊（明確設定的回歸 diff 維持 0）。半明確狀態（argon 組由推導產生＋`legacy` 物件槽裡有明確欄位）下，推導值和明確值一起做前綴互斥檢查，例如 `legacy: { wrap: '<app>4w.bait' }` 和推導出的 `<app>4w.` 互為前綴，會被拒絕；有歧義的設定絕不用猜的。
- **不同設定形式之間的前綴隔離照舊。** 推導設定寫出的包裹，用明確設定打不開，反之亦然（`ERR_VAULT_WRAP_UNKNOWN`）；`app` 就是前綴契約的範圍。

### 登入憑證（PH1）

- **`derivePh1Argon(pass, saltArg?)`** 預設鹽是 `PH1_V2_SALT`（`'tacet-ph1-v1'`，Tacet 實例，原始密語）。
- ⚠️ **固定域鹽。** 其他產品可以自己選一個**固定域鹽**，用 `saltArg` 傳入。鹽一旦選定，就要對該產品永遠固定（PH2 UNIQUE 限制：同一個密語必須永遠產生同一個 PH2；每個使用者各用一把鹽會毀掉幽靈帳號機制）。更換鹽要照「版本寫在資料裡」的做法：換新的鹽尾碼再重新遷移；絕不在原地改變語意。
- **PH1 v3（密語正規化世代）：`derivePh1ArgonV3(pass, saltArg?)`** 預設鹽是 `PH1_V3_SALT`（`'tacet-ph1-v2'`）。新的鹽域把各世代的 ph2 命名空間分開；如果用同一個鹽域，v3 的 `'ＰＡＳＳ'` 和 v2 世代原始的 `'PASS'` 會撞到同一個 ph2。輸入先經過 `normalizePassphrase`（只做 NFKC；禁止大小寫摺疊，所以大小寫不同永遠得到不同的 ph2）。v2／legacy 的推導完全不變（既有帳號憑證的原始密語契約）。兩個世代的 ph2 可以並存查詢；那是 Tacet 遷移層的工作（已在 v0.2.0 世代完成）。
- ⚠️ **鹽撞位警告。** 絕不可把 `PH1_V3_SALT` 當作 `derivePh1Argon` 的 `saltArg` 傳入（反過來也不行）。把 v3 鹽域的值餵給 v2 推導（或者整合產品把同一個 `saltArg` 同時用在兩邊）會讓 NFKC 後的密語和 v2 的原始密語撞到同一個 ph2，跨世代混用帳號空間。v3 的 `saltArg` 必須和該產品 v2 的鹽域值不同。
- **`ph1Of`（legacy，`SHA-256(pass)`）已標為 `@deprecated`。** 沒加鹽的 SHA-256 會經過登入線路，資料庫外洩後，離線暴力破解 ph2 只是重算一個快速雜湊；它不可以和 Argon2id PH1 同時被接受為線上證明。新的整合一律改用 `derivePh1ArgonV3`／`deriveVaultPh1`（Argon2id、固定域鹽）。函式本體不變（legacy 平台的登入和 deleteAccount 證明仍在用）；會在日後的退場窗口移除。

### 伺服器登入接線

- **`loginRouteCore(env, store, ip, ph1)` 內建 ladder 查表防護**（v0.2.4，外部審查第 8 項「幽靈帳號」的修正）。現值（PH2）查不到時，它透過選用的 `AuthStore.ladderLookup` 查 `ph2_ladder` 表：ladder 命中就傳回既有帳號（不建立幽靈帳號）；兩邊都查不到才呼叫 `createUser`。ladder 查不到、沒設定查表、或 ladder store 出錯（fail-open，當作查不到），都會退回 ≤0.2.3 的單次查詢行為，沒設定時與 0.2.3 完全相同。
- **接法。** 在你的 store 實作 `ladderLookup`（Tacet 的參考實作：`d1AuthStore`，用 `SQL_FIND_PH2_LADDER_BY_OLD`，出錯時 fail-open catch），並套用 `migrations/0011-ph2-ladder.sql`（加上 0012 的索引修正）。查表本身不寫入：新增留在 `rekeyWithLadder` 遷移路徑，刪除留在整合產品的刪除帳號流程。
- **PH2 pepper 注入（0.4.0）。** PH2 入庫值的推導可以透過選用的 `AuthStore.ph2Of?(ph1Hex) → Promise<string>` 注入。產品注入加了 pepper 的形式時（Tacet：`HMAC-SHA256(PH2_PEPPER, sha256Hex(PH1))`），`loginRouteCore` 會進入雙讀的遷移窗口：先查現值 `ph2Of(PH1)`（有 pepper 保護），查不到再查 legacy 的 `sha256(PH1)` 形式＋ladder 防護。建立幽靈帳號一律用新形式 `createUser(ph2Of(PH1))`，所以新帳號在資料庫裡一開始就有 pepper 保護。
- **沒注入（`undefined`）時，與 0.3.x 的單次 `sha256Hex(PH1)` 查詢逐位元組相同**（姊妹整合在設計上不受影響；這個欄位是選用的，所以固定在 0.3.5 的產品照樣能編譯）。
- 把命中的 legacy 形式順手改寫成新形式，是整合產品的工作（本層不寫入）。`ph2Of` 丟出錯誤時會直接往上拋，fail-closed 而不是 fail-open：pepper 讀不到或失敗，就是明確的 5xx，絕不默默降級成沒有 pepper 的形式。

### 低階元件

從根路徑 import（或用子路徑 `'@tacet-ink/journal-core/client/note-crypto'`）：

```ts
import { makeKeyStore, makeHeldKey, generateNoteKey, encryptNote, decryptNote } from '@tacet-ink/journal-core';
```

從原始碼 checkout 做最小往返（import `./src/*`）：

```ts
// example.ts
import { makeHeldKey, generateNoteKey, encryptNote, decryptNote } from './src/index.ts';
import { makeKeyStore } from './src/client/keys.ts';

const cfg = {
  guestKdfPrefix: 'myapp-note-u1',
  recSaltPrefix: 'myapp-note-rec1:',
  cipherGuest: 'jr1g.',      // 你自己的品牌前綴家族（guest 時代，選配）
  cipherBound: 'jr1b.',
  wrap: 'jr1w.',
  store: makeKeyStore({ brand: 'myapp' }),
};

const held = makeHeldKey();
held.set(await generateNoteKey());             // 綁定時代：隨機 256-bit noteKey
const identity = { current: () => 'acct-xxxxxxxxxxxxxxxx' };

const cipher = await encryptNote(cfg, held, '今天寫了一點東西。', 'noteId:n1', identity);
console.log(cipher.slice(0, 5));  // 'jr1b.'——密文；沒有金鑰誰都讀不了
console.log(await decryptNote(cfg, held, cipher, 'noteId:n1', identity));  // '今天寫了一點東西。'——往返成功
```

執行：`node --experimental-strip-types example.ts`

npm 安裝後的形式，附完整 `cfg` 欄位：

```ts
import { generateNoteKey, encryptNote, decryptNote, makeHeldKey,
         wrapNoteKey, unwrapNoteKey } from '@tacet-ink/journal-core/client/note-crypto';
import { makeKeyStore } from '@tacet-ink/journal-core/client/keys';
import { derivePh1Argon } from '@tacet-ink/journal-core/client/argon2';

const cfg = {
  guestKdfPrefix: 'myapp-note-u1',
  recSaltPrefix: 'myapp-note-rec1:',
  cipherGuest: 'jr1g.',      // 換成你自己的品牌前綴家族
  cipherBound: 'jr1b.',
  wrap: 'jr1w.',
  wrapLocal: 'jr1l.',       // 選配：本機包裹專用前綴（沒設定＝讀取退回舊格式、停用寫入）
  // 復原套件 v0.2.0 世代（選配）：wrapRec 專用前綴 jr1r.＋recKekHkdf HKDF 推導
  // （info='journal-kek-rec-v1:'+recKekHkdf；recKekSalt＝16 bytes hex 鹽域）。兩個欄位是一組：
  // 要開就一起設定（只設一半會在寫入時以 ERR_REC_CFG_PARTIAL 拒絕）。兩個都沒設時
  // 行為不變（舊做法 jr1w.＋PBKDF2＋AAD 'notekey' 照常有效，舊資料永遠解得開）。
  store: makeKeyStore({ brand: 'myapp' }),
  // cipherGuest / wrapDual / wrapShare / pinLock / cipherAttach / cipherLocal：選配，沒設定就拒絕
};

const held = makeHeldKey();
const identity = { current: () => 'acct-xxxxxxxxxxxxxxxx' };
const cipher = await encryptNote(cfg, held, '今天寫了一點東西。', 'noteId:n1', identity);
```

### 分享信封（`client/argon2`，0.3.6）

`createShareEnvelope` 產出三件一組：一次性的 `shareKey`、該次快照的密文，以及一份 `jr3s.` 包裹。⚠️ `shareKey` 與帳號主金鑰隔離：把主金鑰包進分享，會讓收到分享的人解開整個帳號（Tacet 產品過去發生過的事故，已修正）。它是無狀態的純函式：`shareKey` 每次都重新產生，模組層沒有任何快取殘留。

```ts
import { createShareEnvelope, unwrapNoteKeyShare3 } from '@tacet-ink/journal-core/client/argon2';
// createShareEnvelope 也從根 barrel 對外匯出（'@tacet-ink/journal-core'）

const argon = { wrapShare3: 'jr3s.' };   // Argon3Config：wrapShare3 是選配（沒設定＝分享 API 拒絕）
const env = await createShareEnvelope(cfg, argon, '今天寫了一點東西。', 'noteId:n1', 'share-pass', identity);
// env = { ciphertext, wrapped, salt }——存進 shares 表（salt 另外以 hex 保存）；密文前綴用 cfg.cipherBound（這條路徑上 held 一定有鑰）
const shareKey = await unwrapNoteKeyShare3(argon, env.wrapped, 'share-pass', env.salt); // 收到分享的一端
```

深入全文（英文）：[docs/api-reference.md](https://github.com/tacet-ink/journal-core/blob/main/docs/api-reference.md)。

## 錯誤碼語意

三層會丟出錯誤碼：低階客戶端元件（`client/`）、高階 Vault API（`client/vault`），以及伺服器端元件加上驗證閘（`server/`）。用法見上方「使用與 API」節。

### 客戶端（`client/`）

| 錯誤碼 | 什麼時候丟出 |
| --- | --- |
| `ERR_NO_IDENTITY` | guest 加密時 identity 為空（同樣情況下解密會傳回 `null`） |
| `ERR_GUEST_NOT_CONFIGURED` | 呼叫 `encryptNote` 但沒設定 `cipherGuest` |
| `ERR_BAD_HEX` | `hexToBytes` 收到不合法的 hex（奇數長度／非 hex 字元／空字串） |
| `ERR_WRAP_NOT_CONFIGURED` | 沒設定包裹（`sealNoteKey` 本體和 `wrapNoteKey` 入口都會檢查） |
| `ERR_WRAPTAMPER_LEN32` | `sealNoteKey` 收到的 noteKey 不是 32 bytes（內部契約） |
| `ERR_DUAL_NOT_CONFIGURED` | 呼叫 `wrapNoteKeyDual` 但沒設定 `wrapDual`／`pinSaltPrefix` |
| `ERR_SHARE_NOT_CONFIGURED` | 呼叫 `wrapNoteKeyShare` 但沒設定 `wrapShare` |
| `ERR_LOCAL_NOT_CONFIGURED` | 呼叫 `encryptLocal` 但沒設定 `cipherLocal` |
| `ERR_ATTACH_NOT_CONFIGURED` | 呼叫 `encryptAttach` 但沒設定 `cipherAttach` |
| `ERR_PIN_EMPTY` | `wrapNoteKeyDual/3/4` 收到空的 PIN（≠ 沒設定；兩者是不同的意思） |
| `ERR_PINLOCK_NOT_CONFIGURED` | pinlock 的三個欄位缺任何一個 |
| `ERR_PINLOCK_EMPTY` | pinlock 收到空的 PIN |
| `ERR_REC_CFG_PARTIAL` | `wrapRec`／`recKekHkdf` 只設定了一半（配對檢查拒絕寫入） |
| `ERR_REC_KEK_SALT` | `recKekSalt` 不是 16 bytes 的 hex（HKDF 世代的鹽域直接拒絕） |
| `ERR_JR3W_NOT_CONFIGURED` | `wrapNoteKey3`／`wrapNoteKeyDual3`（以及分享路徑）沒設定 |
| `ERR_JR3S_NOT_CONFIGURED` | 呼叫 `wrapNoteKeyShare3` 但沒設定 `wrapShare3` |
| `ERR_JR4W_NOT_CONFIGURED` | 呼叫 `wrapNoteKey4` 但沒設定 `wrap4` |
| `ERR_JR4D_NOT_CONFIGURED` | 呼叫 `wrapNoteKeyDual4` 但沒設定 `wrapDual4` |
| `ERR_ARGON2_TAGLEN` | Argon2id 載體傳回的 tag 不是 32 bytes（載體契約） |
| `ERR_ARGON2_UNAVAILABLE` | 沒有 Argon2id 載體（Node < 24.7 且沒注入 hash-wasm，不提供任何退路） |

### 高階 Vault API（`client/vault`）

低階元件維持原樣（丟出 `'ERR_*'` 字串錯誤，unwrap 類呼叫一律傳回 `null`；這種混合行為照舊）。轉譯只發生在 `vault.ts`／`argon-auto.ts` 的邊界：高階 API 一律丟出 `VaultError`，呼叫端依 `code` 分流，絕不比對錯誤訊息。

失敗時刻意不區分「密語錯」和「密文被竄改」（兩者是同一種 GCM 失敗）。同一個碼不細分＝防側通道（side-channel）：分開回報，就等於給攻擊者一個 oracle。

`VaultError`（`e.code`）加上型別守衛 `isVaultError(e, code?)`：14 個會丟出的碼＋1 個查詢別名。

| 錯誤碼 | 什麼時候丟出 |
| --- | --- |
| `ERR_VAULT_CONFIG` | 設定欄位缺漏或畸形（`app`、`cipher`、`argon.wrap4`、成組的兩個復原欄位…）；選配項目沒設定就拒絕 |
| `ERR_VAULT_BAD_RECORD` | `serverRecord` 缺少 `wrapped`／`salt` 欄位，或形狀不對（不用猜的） |
| `ERR_VAULT_WRAP_UNKNOWN` | `wrapped` 的前綴不屬於任何已設定的家族（未知世代／其他產品的前綴） |
| `ERR_VAULT_WRAP_MISMATCH` | 認得家族但解包失敗：密語／PIN 錯誤，或包裹被竄改（刻意不區分） |
| `ERR_VAULT_WRONG_PASSPHRASE` | 查詢別名（實際丟出的碼一律是 `WRAP_MISMATCH`）：`isVaultError(e, 'ERR_VAULT_WRONG_PASSPHRASE')` 和檢查 `ERR_VAULT_WRAP_MISMATCH` 雙向等價；本 API 從不丟出這個碼 |
| `ERR_VAULT_PIN_REQUIRED` | 雙因子家族（`jr2w.`／`jr3d.`／`jr4d.` 形）缺少 PIN |
| `ERR_VAULT_BAD_PASSPHRASE` | 密語為空或不是字串 |
| `ERR_VAULT_BAD_PIN` | PIN 正規化之後為空 |
| `ERR_VAULT_KDF_UNSUPPORTED` | Argon2id 載體缺席或失效（不提供任何退路：不會用 PBKDF2 或填零的替代品頂上） |
| `ERR_VAULT_BAD_RECORD_ID` | `recordId` 不是字串或為空 |
| `ERR_VAULT_BAD_DATA` | encrypt 收到不支援的資料形狀（`undefined`、BigInt、循環的 JSON、`Uint8Array` 以外的 ArrayBuffer 家族值…） |
| `ERR_VAULT_BAD_BLOB` | 密文 blob 形狀不對（前綴／base64／長度／型別標記） |
| `ERR_VAULT_DECRYPT` | 密文解密失敗：`recordId`（AAD）不符、金鑰不符或密文被竄改（刻意不區分） |
| `ERR_VAULT_RECOVERY` | 復原套件形狀不對（recToken 不是 hex64／24 個詞對不上／`wrappedRec` 前綴不符）或解包失敗 |
| `ERR_VAULT_INTERNAL` | 未預期的低階錯誤（`cause` 帶著原始錯誤） |

### 伺服器端（`server/`）與驗證閘

| 錯誤碼 | 什麼時候丟出 |
| --- | --- |
| `ERR_BAD_REQUEST` | 登入流程缺少 PH1 等必要欄位（回應 400） |
| `ERR_RATE_LIMITED` | 觸發限流（回應 429） |
| `ERR_RATE_TABLE_NAME` | 限流表名含有不合法字元（SQL 層直接拒絕） |
| `ERR_SQLITE_UNAVAILABLE` | 驗證閘環境裡沒有 `node:sqlite` |
| `ERR_FS_UNAVAILABLE` | 驗證閘環境裡沒有 `node:fs` |

### 補充

- `PinLockConfig`：解包輸出的 noteKey 一律是 `extractable=true`（固定規則，不是可調整的選項）。設定只帶三個前綴欄位（`pinLock`／`pinLockSaltPrefix`／`pinLockAad`），缺任何一個就拒絕。
- 瀏覽器的 Argon2id 載體需要另外安裝 hash-wasm，並用 `setArgonLoader()` 注入（細節見 `src/client/argon2.ts` 的檔頭說明）。Node ≥ 24.7 用內建的 `node:crypto`，不需要注入。

深入全文（英文）：[docs/error-codes.md](https://github.com/tacet-ink/journal-core/blob/main/docs/error-codes.md)。

## 誠實界限

- **guest 時代只是混淆等級，不是端對端加密**（`K_u` 可以由 identity 推導出來）。端對端加密的承諾從綁定（隨機 noteKey）開始。
- **明文相容通道傳回的是未驗證內容**（`allowPlaintext`，0.7.0 起）。沒設定或設成 `true` 時，`decryptNote` 對沒有前綴的舊明文原樣傳回，`makeInboundCipher` 照收明文並截斷後入庫，這些傳回值與入庫值都是**未驗證內容**（伺服器或傳輸層不需要金鑰就能寫入；這是舊版客戶端明文筆記唯一的通道）。設成 `false` 就關閉（沒有前綴的明文一律 `null`，截斷路徑一併關閉，上限內的 base64 慣例格式也是 `null`）。**退場條件**：原定 0.7.0 之後兩個 minor 週期內完成遷移就移除，到 0.11.1 為止仍在、預設開啟；屆時整合產品必須明確設定 `allowPlaintext: true`（接受未驗證內容），或接受移除（舊明文讀出來是 `null`）；還沒遷移的整合產品不會收到任何通知（通道無聲消失＝舊明文筆記讀不到），升級前請先盤點自己的明文存量。
- **PIN 類保護是門檻，不是牆。** 本機鎖定和雙因子包裹的 PIN 那一段用 PBKDF2-SHA256 600k。以公開的 RTX 4090 基準（約 8.8e9 iter/s；**這是速率外推，不是實測**）估算：6 位純數字 PIN 約 68 秒（外推）、8 位數字約 1.9 小時（外推）、6 碼小寫英數約 41 小時（外推）。實測底線：在 16 核 CPU 主機上，4 位數 PIN 28.7 秒就被找出來。鎖定關卡選擇的是即時性，它不是登入 oracle 的攻防主戰場。
- **分享金鑰的範圍。** 從 v0.3.6 起，`createShareEnvelope` 對每篇分享的筆記使用**一次性**的 `shareKey`，而且絕不可傳入帳號主金鑰。在那之前，分享包的是帳號歷來的主金鑰。這是過去的一起事故：分享時包入了帳號主金鑰，收到分享的人就能解開整個帳號。那個舊形式已經補上；舊的 blob 仍然解得開。
- **`jr1l.` 本機包裹只是混淆等級，不是端對端加密。** `storeLocalWrap`／`loadLocalWrap`（選配的 `wrapLocal`）的 KEK 由 identity 推導、不需要密語，和 guest 時代同一個等級。它已經棄用，由開啟時上鎖（`jr1p.`／`jr2p.`，0.5.0 起提供）取代。讀取路徑照常運作（舊 blob 解得開的承諾不破）；新整合不要設定 `wrapLocal`，寫入路徑自然就會停用。
- **主金鑰輪替還不是端對端。** `rotateNoteKey` 的設計在[金鑰輪替設計](https://github.com/tacet-ink/journal-core/blob/main/docs/rotation-design.md)（第一階段設計已定稿；原第 9 節的待決事項已全數定案；第二階段實作另行進行）。0.5.1 起，元件家族（`KeyRing`、kid 契約、`jr2b.` `jr2c.` `jr2d.` 前綴，以及 `jr2p.` pinlock2）已在 npm 上（`./client/keyring` 子路徑＋barrel）。端對端的 `rotateNoteKey` 流程（伺服器兩階段＋客戶端重寫）還沒落地：`changePassphrase`／`upgrade` 仍然只是把同一把 noteKey 重新包裹（資料沒有換鑰），所以在輪替流程落地之前，主金鑰外流沒有補救辦法。輪替**只對未來有效**（輪替後，舊金鑰的副本不能再用於新的寫入）；它收不回已經外流的密文副本。
- **key ring 回滾只在元件層補上**（`RingMacConfig`＋單調遞增的 epoch，0.7.0 起；0.8.0 進一步補強；外部審查 2026-11-07 第 3 項與 2026-11-10）：
  - 沒設定 MAC 時（legacy ring blob），被入侵的伺服器仍然可以把舊 blob 推回去（讓已輪替的金鑰復活），或把它設成 `null`（拿掉鏡像）。
  - core 這一層的補救：blob 內帶 MAC（客戶端 HMAC-SHA256，輸入是 `ep<epoch>:<accountId>:<canonical>`；帳號域必帶，所以同一把金鑰在不同帳號上得到不同的 MAC，堵住對調兩個帳號 ring 的攻擊）；解析時一律 fail-closed（宣告要驗證卻沒有金鑰、MAC 不符、帳號域格式錯誤或 `mk` 格式錯誤 → `null`）；以及 **epoch 下限**（設定狀態下 epoch 缺席或小於 1，寫入時丟例外、讀取時得到 `null`；不變式「epoch ≥ 1 ⇔ MAC 已驗證」；epoch 為 0 的 v2 blob 一律是 `null`，因此能和 legacy 形式明確區分）。
  - legacy blob 仍然讀得到（epoch = 0），直到使用端選擇 `requireMac: true`，之後一律是 `null`；什麼時候切換，由使用該元件的產品在遷移時決定。
  - **多裝置 MAC 金鑰（0.8.0）。** macKey 一律是 `getRandomValues` 產生的 32 bytes（`generateRingMacKey`），用密語 KEK 和復原 KEK 各包一次（`macKeyWrapped`，形狀與 `WrappedForms` 相同），嵌在 blob 尾端的 `mk` 欄位，受 MAC 保護，並隨 blob 上傳；伺服器仍然是零知識（它只看得到密文）。第二台裝置只靠密語就能解開（`keyRingWrappedMacKey` → 既有的 unwrap 家族 → `ringMacKeyHexOf` → `parseKeyRing`），所以寫出去的東西在每台裝置上都能驗證。換密語只重新包裹，不重新簽章。
  - **凡是不經過 `addEntry`／`retire` 的重新輸出**（換密語後的重新包裹、重新發行復原套件），序列化前都必須先呼叫 `keyRingBumpEpoch`；否則另一台已記下同一個 epoch、但 MAC 不同的裝置會永遠拒絕它。
  - **每次變換都推進 epoch（0.8.0）。** 帶 epoch 的 ring 在 `addEntry`／`retire` 時會自動加 1，所以序列化一定輸出推進後的 epoch，同一個 epoch 的改寫就不會再出現（`keyRingBumpEpoch` 為相容而保留）。`keyRingMeetsHighWater` 與高水位紀錄比對（epoch 較低 → 拒絕；epoch 相同但 MAC 不同 → 拒絕）；`parseKeyRing` 對 v2 blob 會一併傳回 MAC，所以高水位紀錄能同時保存 epoch 和 MAC。
  - **殘餘界限**（單調 epoch 本身的限制）：沒有本機高水位紀錄的新裝置，第一次看到什麼就信什麼；沒有 `mk` 欄位的 v2 blob（主機沒提供 `macKeyWrapped`）其他裝置讀不到（fail-closed；這是部署問題，不是攻擊面）；已經設定、但從沒寫出 epoch ≥ 1 的 v2 blob 的帳號（高水位紀錄仍是 0），在這段期間仍會接受被同時拿掉 MAC 與 epoch、或被重放的 legacy 狀態 blob（0 ≥ 0）。
  - 不在本函式庫範圍、留給產品層的後續工作：拒絕 `users.keyring: null` 的同步、localStorage 高水位紀錄（每個帳號的 epoch＋MAC）、v2 寫入端的接線，以及替 PinLock 攜帶 macKey。本層只交付元件和它們的形狀。
- **Argon2id 只涵蓋 Argon2id 推導的密語指紋。** Argon2id（m=64MiB t=3 p=1）讓 GPU 離線攻擊者付出的成本約是 PBKDF2-SHA256 600k 的 10 到 20 倍（受記憶體頻寬限制；CPU 上 SHA-256d 對 Argon2id 的實測比約為 5×10⁴）。legacy PH1 的線上形式 `SHA-256(pass)`（`ph1Of`，已標 `@deprecated`；版本寫在資料裡的規則禁止在原地移除它）不受這個保護。產品的登入已經改以 Argon2id 推導的 PH1 為主要形式（先用 Argon2id PH1、記錄 legacy 命中次數、刪除舊的 ladder 列）；core 裡的 `loginRouteCore` 仍接受 legacy 的 hex64 PH1，供姊妹整合和較舊的平台使用（版本寫在資料裡）。
- **PH1 的推導方式由各產品自行定義**（快速雜湊或 Argon2id 都可以）；本層只驗證 hex64 的格式。
- **這裡沒有產品層。** 路由、配額、訂閱、垃圾回收和 webhook 都在各個整合產品裡。
- **還沒有第三方正式稽核。** 沒有復原套件時，密語遺失就救不回來；這是伺服器零知識的代價。

深入全文（英文）：[docs/security-design.md](https://github.com/tacet-ink/journal-core/blob/main/docs/security-design.md)（Limits 一節）。

## 文件索引

深入主題（安全設計、前綴規格、API、錯誤碼、發佈與驗證）已在本文收錄完整中文版；下方同時指路英文原文與既有規格文件。個別細節如有出入，以對應英文文件為準。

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
