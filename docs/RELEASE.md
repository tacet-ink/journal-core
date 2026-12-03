# Release / 上架動線（RELEASE）

適用範圍：`@tacet-ink/journal-core` monorepo（root＋`packages/cli`＋`packages/mcp`）。
R5 上架（0.11.0）定稿；自本版起所有 release 走本文動線。

## 1. 發佈通道：tag → GitHub OIDC CI（唯一）

- 唯一 publish 通路＝`.github/workflows/publish.yml`（OIDC trusted publishing；repo 零長效
  npm 憑證）：tag push → 該 arm 跑 typecheck/build/verify → `npm publish --provenance`
  （Actions OIDC 換短效 token）。
- 任何卡／任何人不於 repo 外持 npm 憑證直發——無此通路且禁（R5 否決案）。
- 0.7.0 實證 run 42480772813（root arm）；0.10.0 同通道（11-12）。

### tag 規約（2026-10-24 裁定；README「發佈 tag 規約」同源）

| tag 形 | 目標包 | 例 |
| --- | --- | --- |
| `v<version>` | `@tacet-ink/journal-core`（root） | `v0.11.0` |
| `journal-cli-v<version>` | `@tacet-ink/journal-cli` | `journal-cli-v0.12.0` |
| `journal-mcp-v<version>` | `@tacet-ink/journal-mcp` | `journal-mcp-v0.11.1` |

- 多包形 `<名>-v<version>`；包名禁 `v` 開頭（防 tag 撞名）。
- tag 尾段（`v`／`-v` 後）＝對應 workspace `package.json` `version`——publish.yml 機械對帳，
  不符即 fail（不發）。
- 一 tag 一 run；推 tag 前該 arm 的本地等價步（typecheck/build/verify）須在 commit tip 綠
  （見 §6 驗證基準）。

## 2. 每包 npmjs.com 前置（Trusted Publisher）

每包各需一組 **Trusted Publisher**（package settings → Trusted Publisher → GitHub
Actions）：repository `tacet-ink/journal-core`、workflow `publish.yml`、environment `npm`。

- `@tacet-ink/journal-core`：已設（0.7.0 起）。
- `@tacet-ink/journal-cli`／`@tacet-ink/journal-mcp`：**已設（2026-11-29 tacet；placeholder 0.0.0
  建包後即設——Pending validation ✓ 已滿足：11-29 首發 run 綠，早於期限）**。動線＝PR merge 後推新 tag（§3 表；
  cli 先、mcp 後），run 綠＋provenance＝發布完成。11-16 兩條 publish run（43823740044／
  43823740006）＝舊動線殘值禁 rerun；OIDC 步紅＝停手回報原文不反覆重推。

## 3. tag 檢對帳（2026-12-01 更新）

| 包 | version | tag | npm 狀態 | 備註 |
| --- | --- | --- | --- | --- |
| `@tacet-ink/journal-core` | 0.11.1 | `v0.11.1` | latest 0.11.1（11-22） | rateKeyV1 載具輪已出車 |
| `@tacet-ink/journal-cli` | 0.12.0 | `journal-cli-v0.12.0` | 已上架（11-29 11:45Z；provenance 在） | **首發完成**（mcp dep 對位 ^0.12.0 可解析；cli 先行 ✓） |
| `@tacet-ink/journal-cli` | 0.12.1 | `journal-cli-v0.12.1` | latest 0.12.1（11-30 18:29Z；provenance 在） | `engines` 摘除＋bin 執行時 Node ≥ 24.7.0 閘（PR#43）；mcp ^0.12.0 自動取用 |
| `@tacet-ink/journal-mcp` | 0.11.1 | `journal-mcp-v0.11.1` | 已上架 latest 0.11.1（11-29 11:48Z；provenance 在） | **首發完成**（cli 先綠 ✓；§4 registry 11-30 已登記） |
| `@tacet-ink/journal-cli` | 0.12.2 | `journal-cli-v0.12.2` | 已上架（12-01 02:43Z；provenance 在） | request 填寫連結對齊 server M2（fill_url query p=＋公鑰逐欄比對）；mcp dep ^0.12.2 必先可解析＝cli 先行 |
| `@tacet-ink/journal-mcp` | 0.11.2 | `journal-mcp-v0.11.2` | 已上架 latest 0.11.2（12-01 09:23Z；provenance 在） | 同輪 request 對齊（共用函式）＋server.json/.mcp.json 同步 |
| `@tacet-ink/journal-cli` | 0.12.3 | `journal-cli-v0.12.3` | 已上架（12-01 13:49Z；provenance 在） | writeRetrieveBundle 乾淨 HOME 首跑順序修正（mkdir 0700 先於 loadWhitelist＝MCP 預設路徑不再於 slot 已建後被白名單拒）；fresh e2e 兩條 |
| `@tacet-ink/journal-cli` | 0.12.4 | `journal-cli-v0.12.4` | 已上架（12-02 13:19Z；provenance 在） | request 參照面拒讀工具自管金鑰/狀態檔（拒絕優先於白名單）；submit 內容參照同面拒（舊手冊例把內容檔放 `~/.tacet-secret/` 者，升級後 rc4＝遷到一般路徑並入白名單）；annual token 送出前驗形（不合形於任何網路請求前拒）；兩面負向/正向測試補全 |
| `@tacet-ink/journal-mcp` | 0.11.3 | `journal-mcp-v0.11.3` | 已上架 latest 0.11.3（12-02 13:22Z；provenance 在） | 同輪 request 參照拒讀＋token 驗形（與 cli 共用同構函式）；server.json/.mcp.json/plugin.json 同步。註：已上架 0.11.2 依賴下限 ^0.12.2，新裝即解析至 cli 0.12.4，同一拒讀面自動生效 |
| `@tacet-ink/journal-cli` | 0.12.5 | `journal-cli-v0.12.5` | 已上架（12-03 01:09Z；run 47009190270；provenance 在） | 對外文案面（README EN/zh-TW 重寫＋desc/keywords＋plugin/SKILL）；copy review 對 5fff7a2 判 OK；Registry 不登記（跳版）＝npm-only |
| `@tacet-ink/journal-mcp` | 0.11.4 | `journal-mcp-v0.11.4` | 已上架（12-03 01:09Z；run 47009190920；provenance 在） | 同輪 copy 面；SERVER_INFO 一行版鏡像（0.11.4，8j lockstep）；Registry 不登記（跳版） |
| `@tacet-ink/journal-cli` | 0.12.6 | `journal-cli-v0.12.6` | 已上架（12-03 04:03Z；run 47032319128；provenance 在） | zh README 移 packages/{cli,mcp}/docs/（npm 頁只留英文頁）＋英文頁 zh 連結改 docs/＋版鎖 bump；copy review 對 bb7a72cf 判 OK（round-3/4） |
| `@tacet-ink/journal-mcp` | 0.11.5 | `journal-mcp-v0.11.5` | 已上架 latest 0.11.5（12-03 04:03Z；run 47032319990；provenance 在；**Registry isLatest=true 04:44Z**） | 同輪 README 釘版 8 行 0.11.5＋SERVER_INFO 版鏡像；Registry publish 一次（跳 0.11.3/0.11.4 條目） |

cli 的 placeholder 0.0.0-stage／0.0.0 仍在 npm：journal-mcp 依賴 journal-cli，npm 以 E405（has dependent packages）拒 unpublish；0.12.1 起無 `engines`，任何 Node 版本裸裝都解析到 0.12.1，不再落入 placeholder（mcp 兩支 placeholder 已於 11-30 unpublish）。

0.11.0 時點（R5 11-16）兩新包 tag 已推但 run OIDC 紅＝**舊 run 禁 rerun**，首發走本表新 tag。

- tag 順序鐵律：tag 先於 PR merge＝紅；tag 一律在 PR merge 後推；禁 rerun 11-16 兩條舊 run（43823740044／43823740006）。

歷史 0.1.0–0.10.0：`git tag` 與 `npm view @tacet-ink/journal-core versions` 對帳
（0.1.0–0.1.2 無 tag＝publish-on-tag 慣例 0.1.3 才確立；npm 0.4.1 無對應 tag＝舊手動
通道殘值，不回填）。

## 4. 官方 MCP Registry（io.github.tacet-ink/*）

- `packages/mcp/server.json`（name `io.github.tacet-ink/tacet-secret`；packages[0]＝npm
  `@tacet-ink/journal-mcp` 0.11.1；stdio only——零遠端 MCP 裁定，無 remotes 欄）。
- **名恆等三點**：`package.json` `mcpName` ≡ `server.json` `name` ≡ registry server 名；
  registry 拉 npm 包核 `mcpName`，缺／不符＝publish 拒。
- 順序鐵律：**先 npm（`journal-mcp-v0.11.1` tag run 綠、npm 可查
  `@tacet-ink/journal-mcp@0.11.1`），再 `mcp-publisher publish`**。
- 動線（tacet 親行）：`mcp-publisher init`（模板已落＝本卡）→
  `login`（GitHub OAuth，tacet-ink 身分——io.github.tacet-ink 命名空間經 GitHub org 核）→
  `publish`（本地驗證閘＝`mcp-publisher validate` 綠：JCM1 卡 official v1.8.1 2026-11-29 驗綠；官方 CLI 無 `--dry-run`）。
- 發表後驗證（免憑證讀）：
  `curl "https://registry.modelcontextprotocol.io/v0.1/servers?search=io.github.tacet-ink/tacet-secret"`
- **狀態：已登記（2026-11-30T16:17:01Z）**——`io.github.tacet-ink/tacet-secret` v0.11.1（status active、
  isLatest）。login＝tacet device-code（tacet-ink org）；publish＝官方 mcp-publisher CLI（server.json 取自 main、
  `mcp-publisher validate` 先綠）。

## 5. 其他上架面（材料皆在本 repo）

- **Claude plugin directory**：bundle＝`packages/mcp`（`.claude-plugin/`＋`skills/`＋
  `.mcp.json`）。提交＝developer portal `claude.ai/directory/manage`（Plugin bundle；
  plugin path＝`packages/mcp`；repo 已公開）——tacet 親行；
  Data handling 答案＝「送往 tacet.ink」（逐題文案同節）。本地驗證＝
  `claude plugin validate --strict packages/mcp`（e2e [C1] 同形）。
- **skills.sh／agentskills**：同一份 `packages/mcp/skills/tacet-secret/SKILL.md`
  （frontmatter `name`＋`description`）。
- **awesome-mcp-servers**：不收 PR——以 mcpservers.org/submit 表單提交（wong2 repo README
  第 4 行）；entry 行採不點名律、類別描述形。
- **one-time-secret topics**：清單（10 個、類別描述形、0→10 對帳）；本卡無 API 憑證車道＝tacet dashboard 手動。

## 6. 驗證基準（本卡執行面）

- `npm pack --dry-run`（cli／mcp 兩包）零錯＋檔案清單含 LICENSE／dist 骨架。
- `mcp-publisher validate` 綠（official GitHub-Releases CLI，JCM1 卡 v1.8.1；npm 同名包＝非官方搶註包**禁裝**——2026-11-29 實查勘誤；server.json 合 schema 2025-12-11）。
- `claude plugin validate --strict packages/mcp` 綠（R3c 3bis 閘 [C1]）。
- 全閘（root typecheck/verify/build＋dts-fixture＋subpath probe＋cli/mcp typecheck/
  build/verify/e2e）於 commit tip 綠——pass 數記入 handoff。
- `.mcp.json` 安裝面（0.11.1 起 npx 釘版形）：乾淨目錄 `npx -y @tacet-ink/journal-mcp@<published>`
  stdio initialize 握手綠（publish 後驗證；閘 verify-mcp [8]＋e2e [C1] 承靜態面）。

## 7. 本地 commit 衛生守衛（githooks/pre-commit）

- clone 後於本工作樹執行 `git config core.hooksPath githooks` 啟用：pre-commit 對 staged
  新增行掃卡號／機器/agent 字樣（pattern 集與 verify.yml 開放面守衛同集；bracket 形防自咬），
  命中＝rc1 拒 commit。`core.hooksPath` 屬工作樹設定，不入 repo。
