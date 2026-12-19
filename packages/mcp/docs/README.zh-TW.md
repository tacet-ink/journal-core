# @tacet-ink/journal-mcp (tacet-secret)

索取密碼、API 金鑰或 token，而不必把值貼進對話。零知識，只走 stdio。

[English](https://github.com/tacet-ink/journal-core/blob/main/packages/mcp/README.md)

一個 MCP stdio server，提供兩個工具：

- `request`：在 [tacet.ink](https://tacet.ink) 建立一次性的填寫欄位（slot），並回傳填寫連結。
  連結只帶公鑰。對方在頁面上輸入值，瀏覽器加密後才上傳。
- `verify`：對照公開的 `SHA256SUMS` 檢查線上 `/secret` 與 `/sreq` 頁面。

它與 CLI（[`@tacet-ink/journal-cli`](https://www.npmjs.com/package/@tacet-ink/journal-cli)）
使用同一批元件：頁面檢查、參照與白名單、取件包、request 邏輯。所有加密都來自
[`@tacet-ink/journal-core`](https://github.com/tacet-ink/journal-core)（MIT，開源）。

沒有 `submit` 工具：這個 server 永遠不送出值。持有者在瀏覽器的填寫頁輸入值即可；
也可以改用 CLI 的 `submit`（預設關閉；需要在終端機確認）。

- 填寫頁如何運作：https://tacet.ink/sreq/guide/
- 搭配 AI agent 使用 tacet.ink：https://tacet.ink/agents

## 快速上手

1. 把 server 加進你的用戶端（見下方「用戶端設定」）。
2. 請 agent 提出取得祕密的需求。它會呼叫 `request`：先檢查線上頁面，回傳填寫連結。
   把連結傳給持有那個值的人；對方在瀏覽器輸入值。
3. 對方填好後，在你自己的瀏覽器打開取件包檔案（路徑會列在工具結果中）裡的 `retrieve_link`。
   值會在你的裝置上解密。這個連結只能用一次。

## 用戶端設定

需要 Node.js ≥ 24.7.0。server 以 `npx` 啟動，不需要另外安裝。

### 任何 MCP 用戶端（JSON 設定）

```json
{
  "mcpServers": {
    "tacet-secret": {
      "command": "npx",
      "args": ["-y", "@tacet-ink/journal-mcp@0.11.8"]
    }
  }
}
```

### Claude Code

```sh
claude mcp add tacet-secret -- npx -y @tacet-ink/journal-mcp@0.11.8
```

### Cursor

把上面同一段 `mcpServers` 設定放進 `~/.cursor/mcp.json`（所有專案）或專案根目錄的
`.cursor/mcp.json`（僅此專案）。Cursor 啟動時會以 `npx` 啟動 server。

### Claude Code plugin

這個套件同時也是 Claude Code plugin：

```
.claude-plugin/plugin.json    plugin manifest（name、version、description）
.mcp.json                     MCP server 設定：npx 固定到本套件的確切版本（0.11.8）
skills/tacet-secret/SKILL.md  給模型的使用指引
```

plugin 一律透過 `npx` 啟動已發佈、固定版本的套件；repo 中沒有 `dist/`。
檢查 plugin 格式：`claude plugin validate --strict packages/mcp`。

### 直接執行

```sh
npx -y @tacet-ink/journal-mcp@0.11.8
# stdin/stdout：以換行分隔的 JSON-RPC；stderr：日誌
```

## 工具

### `request`

建立填寫 slot 並回傳填寫連結。行為與 CLI 的 `tacet-secret request` 相同。

| 參數 | 說明 |
| --- | --- |
| `ttl` | slot 效期：`10m`、`1h`、`3d`、`7d`（預設）或 `14d`（僅限 annual）。 |
| `annual` | annual 方案（`14d` 必須；需要 `annual_token_ref`）。 |
| `annual_token_ref` | annual 權杖的參照：`env:NAME` 或 `file:PATH`。 |
| `out` | 取件包寫入位置：`PATH` 或 `file:PATH`（經白名單檢查；預設為狀態目錄）。 |
| `base` | 網站 base（預設 `https://tacet.ink`）。 |
| `sums` | `SHA256SUMS` 來源，URL 或本機路徑（預設：公開 repo `main` 上的 `SHA256SUMS`）。 |

依序執行：

1. 僅 annual 方案：解析 `annual_token_ref`（`env:` 或 `file:` 參照，經白名單檢查；工具自己的狀態檔
   一律拒讀，即使在白名單內；值不會進入對話）。權杖不是 43 字元 base64url 時，在這一步就拒絕，
   不發出任何網路請求。
2. 頁面檢查：抓取線上 `/sreq` 頁面與公開的 `SHA256SUMS` 並比對。不符就停止：不給連結、不建 slot、
   零 API 呼叫。
3. 在建立任何東西之前，先以白名單檢查 `out` 路徑（不會白白用掉 slot）。
4. 建立 slot。
5. 把取件包（解密金鑰與取件 token）寫入本機路徑，權限 600。它永遠不會進入對話。
6. 交付：

| 用戶端 | 交付方式 |
| --- | --- |
| 宣告支援 MCP URL elicitation（新版協定） | 用戶端請對方同意開啟填寫頁。同意：在用戶端開啟頁面，同時也回傳連結。拒絕或取消：改為回傳填寫連結。 |
| 其他所有情況 | 回傳填寫連結與取件包路徑。把連結貼給對方。 |

填寫連結是預設做法；URL elicitation 是選用的加強功能。

### `verify`

與 CLI 的 `tacet-secret verify` 相同：對照 `SHA256SUMS` 檢查 `/secret` 與 `/sreq`，逐頁回報
線上 sha256、公開 sha256 與判定。參數：`base`、`sums`。

MISMATCH 是判定結果，不是工具錯誤（`isError` 一律為 false）。

### v2（h=）填寫連結

journal-mcp 0.12.0 起支援 jr6e. 讀取（驗證閘透過 journal-cli 的自我檢查重放 jr6e KAT）。
`request` 工具只建立 v1（p=）請求：伺服器若回傳 v2（h=）形式的填寫連結，工具會以錯誤停止，不交出任何連結。
較舊版本同樣只建立 v1（p=）請求。

## 為什麼只走 stdio

沒有遠端傳輸。遠端 server 必須在伺服器端經手金鑰或值，就不再是零知識。走 stdio 時，
身分就是啟動這個程序的本機使用者。

## 協定

只走 stdio：stdin/stdout 上以換行分隔的 JSON-RPC；stderr 只用於日誌。server 支援兩個協定世代：
新版流程（spec 2026-07-28）與舊版 `initialize` 流程（2025-11-25）。細節見
[docs/protocol.md](https://github.com/tacet-ink/journal-core/blob/main/packages/mcp/docs/protocol.md)（英文）。

## 誠實界線

1. **工具只驗證它自己抓到的那一份。** 頁面檢查涵蓋的是這個 server 在本機抓到的位元組。伺服器若對
   特定瀏覽器送出不同內容（針對性的中間人攻擊、DNS 投毒），本工具無法察覺。它擋的是全站替換，
   不是針對性的偽裝。
2. **頂層頁面沒有 SRI。** `/sreq` 與 `/secret` 的頂層 HTML 沒有可用的子資源完整性（SRI）鏈。
   頁面內載入的 script 不在頁面雜湊的涵蓋範圍內。
3. **信任的根基是公開的 GitHub repo。** 頁面檢查比對的是公開 repo 的 `SHA256SUMS`。
   如果該 repo 本身被改動（例如 `SHA256SUMS` 被修改），本工具無法察覺。
4. **拿到填寫連結的人都能填。** 連結本身不含祕密，但任何拿到它的人都能把值填進 slot，而且只有第一次填寫有效。
   只傳給你要找的人，收到後也請確認內容。
5. **取件包是本機檔案。** 權限 600、不會印出來，但以你的使用者身分執行的任何程式（包括 agent 本身）都讀得到。

另外：**URL elicitation 是否可用取決於用戶端。** 目前支援的用戶端不多。不支援時，預設就是
填寫連結，功能不受影響；開啟頁面只是比較方便。

## 開發

在 repo 根目錄：

```sh
npm ci
npm run build                                 # core dist
npm run build -w @tacet-ink/journal-cli       # server 會 import CLI 的元件
npm run typecheck -w @tacet-ink/journal-mcp   # tsc，零錯誤
npm run build -w @tacet-ink/journal-mcp
npm run verify -w @tacet-ink/journal-mcp      # 單元測試
npm run e2e -w @tacet-ink/journal-mcp         # stdio 端到端測試
node packages/mcp/dist/server.js              # 從原始碼執行
```

本 repo 內各套件的發佈 tag 格式為 `<name>-v<version>`（例如 `journal-mcp-v0.1.0`）。
套件名稱不得以 `v` 開頭，以免 tag 撞名。根套件（journal-core）維持單套件的 `v*` 格式。

## 授權

MIT
