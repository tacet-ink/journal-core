# R5 上架——chris 親行清單

本卡（R5）已完成的機械面：npm 三包 tag 已推（對帳＝docs/RELEASE.md §3）、
`server.json` 實落＋`mcp-publisher validate` 綠（official v1.8.1，2026-11-29 勘誤重驗）、plugin bundle 終檢、PR／topics 材料備齊（下方附錄）。
以下各項需帳號／憑證／互動親行；逐項列材料與動線。

## §0. 首發 publish（Trusted Publisher 已設；動線＝merge 後推新 tag）

**狀態：已完成（2026-11-29）**——PR merge 後照下方動線推 `journal-cli-v0.12.0`／`journal-mcp-v0.11.1`；
npm 已發布、provenance 在：cli 0.12.0（11:45Z）／mcp 0.11.1（11:48Z）（npm registry 讀回核對）。
Pending validation 已滿足（首發成功早於 12-01 08:52 UTC 期限）。以下＝當時裁定記錄（保留供查）。

已設事實：2026-11-29 16:53 chris 設兩包（`@tacet-ink/journal-cli`／`@tacet-ink/journal-mcp`）
**Trusted Publisher**——repository `tacet-ink/journal-core`、workflow `publish.yml`、environment `npm`
（與 journal-core 既有設法同形；兩包同日先以 placeholder 0.0.0 建包，`latest`＝0.0.0 至首發）。
**Pending validation 至 2026-12-01 08:52 UTC（台北 16:52）**：首發 run 成功即驗證；逾期失效需重設。

首發動線（**順序鐵律：tag 先於 PR merge＝紅**——tag 一律在 PR merge 後推）：

1. PR merge 後推 tag `journal-cli-v0.12.0` → publish run 綠 →
   `npm view @tacet-ink/journal-cli@0.12.0` 回版本＋provenance 在。
2. 推 `journal-mcp-v0.11.1`（mcp dep `^0.12.0` 必先可解析＝cli 先行）→ 同驗
   （`npm view @tacet-ink/journal-mcp@0.11.1`＋provenance 在）。
3. **禁 rerun 11-16 兩條舊 run（43823740044／43823740006）**——會推出無 verify-site 的 0.11.0。
4. **OIDC 步紅＝不得反覆重推**：回報錯誤原文給維護者（chris）核對 npm 端欄位。

## §1. 官方 MCP Registry（mcp-publisher；login＝chris 親行）

**狀態：已完成（2026-11-30）**——registry 已登記 `io.github.tacet-ink/tacet-secret` v0.11.1
（publishedAt 2026-11-30T16:17:01Z；status active、isLatest；`?search=tacet` 回 1 筆）。
login＝chris device-code（tacet-ink org）；publish＝官方 mcp-publisher CLI
（server.json 取自 main、`mcp-publisher validate` 先綠）。以下＝當時裁定記錄（保留供查）。

**順序鐵律：等 `@tacet-ink/journal-mcp@0.11.1` 已上 npm（§0 完成）再發 registry。**（✓ 已滿足）

1. 安裝（**官方通路＝modelcontextprotocol/registry 的 GitHub Releases；版本以官方 docs `MCP_PUBLISHER_VERSION` 為準，2026-11-29 時點例＝v1.8.1**；npm 名 `mcp-publisher`＝**非官方搶註包，禁裝**——JCM1 2026-11-29 實查：npm `mcp-publisher@0.4.2` 為無關的俄文描述瀏覽器自動發文 MCP server，且官方 CLI 無 `--dry-run`）：`curl -LO "https://github.com/modelcontextprotocol/registry/releases/download/v1.8.1/mcp-publisher_linux_amd64.tar.gz"` → tar 解壓取得 binary（可 cosign verify-blob，見官方 publishing docs）。
2. `cd packages/mcp`（`server.json` 已落 repo，無需再 init；改 metadata 才需重跑）。
3. `mcp-publisher login`——GitHub OAuth 互動，**以 tacet-ink 身分登入**
   （io.github.tacet-ink 命名空間經 GitHub org 核對；login 身分須對該 org 有權）。
4. `mcp-publisher publish`（本地驗證閘＝`mcp-publisher validate`：JCM1 卡以官方 v1.8.1 於 2026-11-29 驗綠「✅ server.json is valid」；官方 CLI v1.8.1 無 `--dry-run`，11-16 時記錄的「dry-run 綠」作廢——係 npm 同名搶註包 EOF rc0 假綠）。
5. 驗證（免憑證）：
   `curl "https://registry.modelcontextprotocol.io/v0.1/servers?search=io.github.tacet-ink/tacet-secret"`
   回 JSON 含 `"name":"io.github.tacet-ink/tacet-secret"` 即成。
6. 版本狀態管理（日後）：`mcp-publisher status`（deprioritize／restore／deprecate）。

## §2. Claude plugin directory（提交＝chris 親行）

入口：**developer portal `claude.ai/directory/manage`**（舊 Console form 已遷；
官方文檔 https://claude.com/docs/plugins/submit）。

1. 前置：
   - 提交帳號所在 Claude 組織＝**可提交 plan**（付費；plan/role 見官方
     「who can submit to the directory」節）。
   - 該組織的 **GitHub 帳號連上 claude.ai**，且該帳號對
     `tacet-ink/journal-core` **有 push 權**（portal 硬查；repo 已公開✓）。
   - **plugin bundle 提交前置（2026-11-29 JCM1 定案）**：`.mcp.json` 已改
     `npx -y @tacet-ink/journal-mcp@0.11.1`（repo 樹無 dist，舊 node 形從 repo 安裝必啟動失敗）；
     npx 形 publish 綠後才可解析＝**提交必待 journal-mcp-v0.11.1 首發上線**（✓ 11-29 已上 npm；乾淨目錄 stdio
     initialize 握手驗證＝docs/RELEASE.md §6）。
2. 提交流程（portal 逐 step）：
   - **Submit new → Plugin bundle**。
   - **Source**：Repository＝`tacet-ink/journal-core`；**Plugin path＝`packages/mcp`**
     （含 `.claude-plugin/plugin.json` 的資料夾）；Branch or tag＝留空
     （跟 default branch main）或釘 `v*` tag。
   - **Validate**（portal 校驗；本地等價＝`claude plugin validate --strict packages/mcp`，
     e2e [C1] 已綠）。
   - **Listing details**：讀自 `plugin.json`＋`packages/mcp/README.md`（要改先改 repo 再
     重 Validate）。
   - **Data handling**（逐題答案，文案照抄）：
     - 讀/存個人資料？—「是。祕密明文只在持祕密者本地：CLI 寫入使用者白名單路徑；
       取回 bundle（私鑰＋token）落本地 state 目錄（0600）。本 plugin 不存雲端。」
     - 送往 declared connectors 以外的服務？—「僅送往 **tacet.ink**（使用者的 Tacet
       服務）：明文在使用者瀏覽器本地 AES-256-GCM 加密後才過線，server 只存密文、
       永不見明文；plugin 的 MCP server 本機 stdio 運行，不向任何第三方傳內容。」
     - 資料保存多久？—「祕密一次讀取即燒毀（read-once）；server 端密文自動 purge；
       本地 bundle 由使用者刪除。」
     - 18 歲以下？—「否。」
   - **Compliance**：contact email＋四項 acknowledgements。
   - **Review and submit**：選 GitHub push webhook（repo admin 設定）或 scheduled check。
3. 提交後：自動安全掃描＋人工審查；上線後 **Usage 分頁安裝數＝第一個量測點**
   （研究 §C2；非本卡 KPI）。
4. 不另提 MCP connector：本 server＝本機 stdio（零遠端 MCP 裁定）——官方只要求
   「你運行的 remote MCP server」才需 connector 提交。

## §3. skills.sh／agentskills（投遞清單＋提交文檔）

同一份 SKILL.md（`packages/mcp/skills/tacet-secret/SKILL.md`；frontmatter 已帶
`name`＋`description`——skills.sh 分佈形要求，本卡補）。

- **skills.sh**（vercel-labs/skills CLI；無 submit 按鈕＝community 目錄）：
  - 直接安裝（repo 已公開即生效，零動作）：
    `npx skills add https://github.com/tacet-ink/journal-core/tree/main/packages/mcp/skills/tacet-secret`
  - 進 leaderboard 索引：照 `vercel-labs/skills` repo 的 contribution 指引登記
    （issue/PR 形式以該 repo 現況為準）；未登記也能被 `npx skills find` 收錄。
  - 注意：`npx skills add <owner>/<repo>`（repo 根）形要求 SKILL.md 在 repo 根＝
    本 repo 不適用（monorepo）——用上面的 direct-path 形。
- **agentskill.sh**（提交頁 https://agentskill.sh/submit）：
  - 「Import from a GitHub repository or paste a direct link to any SKILL.md file」：
    貼 `https://raw.githubusercontent.com/tacet-ink/journal-core/main/packages/mcp/skills/tacet-secret/SKILL.md`
    （或 repo 路徑）。
  - 所有權標記＝Settings 連 GitHub（tacet-ink org 或 chris 帳號）→ auto-claim；daily sync
    自動跟（可加 webhook `https://agentskill.sh/api/webhooks/github` push 事件＝即時）。
- 描述面紀律（研究 B3）：SKILL.md `description` 已寫觸發時機（「需要某人提供密碼、
  API 金鑰或 token 時使用——不要讓值貼進對話」）＝agent 選它的決定面，勿稀釋。

## §4. awesome-mcp-servers（表單提交；不點名律照）

wong2/awesome-mcp-servers **不收 PR**（repo README 第 4 行：submit on https://mcpservers.org/submit ）。
動線（chris 或指定操作人）：

1. 開表單 https://mcpservers.org/submit 。
2. entry 材料照附錄 A（不點名律；插入位／字母序等欄位照表單）。
3. 提交後在站上（mcpservers.org）查 entry 在位。

## §5. tacet-ink/one-time-secret topics（dashboard 手動；API 無憑證車道）

- 本卡 GitHub 憑證車道＝SSH alias（git push 用），無 API token／gh／vault 登入＝
  API 面不可達（卡 §3.6 備案：轉 chris dashboard 手動）。
- 動線：`github.com/tacet-ink/one-time-secret` → Settings → About → **Topics**。
- 清單（10 個、類別描述形；現在 0 個→做完 10 個對帳）——逐個輸入：

  ```
  one-time-secret
  secret-sharing
  zero-knowledge
  end-to-end-encryption
  ephemeral
  webcrypto
  sha256
  static-site
  single-file
  privacy
  ```

  （GitHub topics 只收 lowercase／連字號；上表即正形。）

---

## 附錄 A. awesome-mcp-servers entry 行（單行，插 Community Servers 段）

```
- **[tacet-secret](https://github.com/tacet-ink/journal-core/tree/main/packages/mcp)** - Ask someone for a password, API key, or token without pasting the value into the chat: `request` opens a zero-knowledge fill-in link (public key only; the page is verified against a public SHA256SUMS before delivery), `verify` cross-checks the site's two pages. Stdio only — no remote MCP.
```

## 附錄 B. PR 標題／本文

> 本附錄＝PR 慣例時備查文（現行動線＝表單，見 §4）。

**標題**：Add tacet-secret (zero-knowledge secret request, stdio MCP)

**本文**：

```
Adds `tacet-secret` (tacet.ink) to Community Servers.

A stdio MCP server for requesting passwords / API keys / tokens from another
person without pasting values into the chat: `request` produces a
zero-knowledge fill-in link (public key only) after verifying the /sreq page
against a public SHA256SUMS; `verify` cross-checks the site's pages against
the manifest. Stdio only — no remote MCP (secrets never transit a third
party).

- Repo: https://github.com/tacet-ink/journal-core (packages/mcp)
- npm: @tacet-ink/journal-mcp
```
