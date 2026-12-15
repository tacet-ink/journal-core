# Release / 發布流程（RELEASE）

適用範圍：`@tacet-ink/journal-core` monorepo（root＋`packages/cli`＋`packages/mcp`）。
本文件在 0.11.0 發布時定稿；從該版起，所有 release 都照本文件的流程。

## 1. 發佈通道：tag → GitHub OIDC CI（唯一）

- 唯一 publish 通路＝`.github/workflows/publish.yml`（OIDC trusted publishing；repo 零長效
  npm 憑證）：tag push → 該 arm 跑 typecheck/build/verify → `npm publish --provenance`
  （Actions OIDC 換短效 token）。
- 任何人都不在 repo 外持 npm 憑證直接發布：不設此通路，也禁止這樣做。
- 0.7.0 起以此通道實際發布（root arm）；0.10.0 同通道（11-12）。

### tag 規約（README「發佈 tag 規約」同源）

| tag 形 | 目標包 | 例 |
| --- | --- | --- |
| `v<version>` | `@tacet-ink/journal-core`（root） | `v0.11.0` |
| `journal-cli-v<version>` | `@tacet-ink/journal-cli` | `journal-cli-v0.12.0` |
| `journal-mcp-v<version>` | `@tacet-ink/journal-mcp` | `journal-mcp-v0.11.1` |

- 多包形 `<名>-v<version>`；包名禁 `v` 開頭（防 tag 撞名）。
- tag 尾段（`v`／`-v` 後）＝對應 workspace `package.json` `version`；publish.yml 自動比對，
  不符即 fail（不發）。
- 一 tag 一 run；推 tag 前該 arm 的本地等價步（typecheck/build/verify）須在 commit tip 綠
  （見 §6 驗證基準）。

## 2. 每包 npmjs.com 前置（Trusted Publisher）

每包各需一組 **Trusted Publisher**（package settings → Trusted Publisher → GitHub
Actions）：repository `tacet-ink/journal-core`、workflow `publish.yml`、environment `npm`。

- `@tacet-ink/journal-core`：已設（0.7.0 起）。
- `@tacet-ink/journal-cli`／`@tacet-ink/journal-mcp`：**已設（2026-11-29；placeholder 0.0.0
  建包後即設，Pending validation 已滿足：11-29 首發 run 綠，早於期限）**。流程：PR merge 後推新 tag（§3 表；cli 先、mcp 後）；run 成功且有 provenance，就算發布完成。11-16 的兩條 publish run 是舊流程留下的，不要重跑；OIDC 步驟失敗時就停下來，回報原始錯誤，不要反覆重推。

## 3. tag 與 npm 版本對照（2026-12-03 更新）

| 包 | version | tag | npm 狀態 | 備註 |
| --- | --- | --- | --- | --- |
| `@tacet-ink/journal-core` | 0.11.1 | `v0.11.1` | latest 0.11.1（11-22） | 含 rateKeyV1（已發布） |
| `@tacet-ink/journal-cli` | 0.12.0 | `journal-cli-v0.12.0` | 已上架（11-29 11:45Z；provenance 在） | **首發完成**（mcp dep 對位 ^0.12.0 可解析；cli 先行 ✓） |
| `@tacet-ink/journal-cli` | 0.12.1 | `journal-cli-v0.12.1` | latest 0.12.1（11-30 18:29Z；provenance 在） | `engines` 摘除＋bin 執行時 Node ≥ 24.7.0 閘（PR#43）；mcp ^0.12.0 自動取用 |
| `@tacet-ink/journal-mcp` | 0.11.1 | `journal-mcp-v0.11.1` | 已上架 latest 0.11.1（11-29 11:48Z；provenance 在） | **首發完成**（cli 先綠 ✓；§4 registry 11-30 已登記） |
| `@tacet-ink/journal-cli` | 0.12.2 | `journal-cli-v0.12.2` | 已上架（12-01 02:43Z；provenance 在） | request 填寫連結對齊伺服器端格式（fill_url query p=＋公鑰逐欄比對）；mcp dep ^0.12.2 必先可解析＝cli 先行 |
| `@tacet-ink/journal-mcp` | 0.11.2 | `journal-mcp-v0.11.2` | 已上架 latest 0.11.2（12-01 09:23Z；provenance 在） | 同輪 request 對齊（共用函式）＋server.json/.mcp.json 同步 |
| `@tacet-ink/journal-cli` | 0.12.3 | `journal-cli-v0.12.3` | 已上架（12-01 13:49Z；provenance 在） | writeRetrieveBundle 乾淨 HOME 首跑順序修正（mkdir 0700 先於 loadWhitelist＝MCP 預設路徑不再於 slot 已建後被白名單拒）；fresh e2e 兩條。註：本版語意釘＝白名單項父目錄缺席時直呼 library 會自建後接受；產品動線（CLI/MCP 入口）恆拒，不受影響。 |
| `@tacet-ink/journal-cli` | 0.12.4 | `journal-cli-v0.12.4` | 已上架（12-02 13:19Z；provenance 在） | request 參照面拒讀工具自管金鑰/狀態檔（拒絕優先於白名單）；submit 內容參照同面拒（舊手冊例把內容檔放 `~/.tacet-secret/` 者，升級後 rc4＝遷到一般路徑並入白名單）；annual token 送出前驗形（不合形於任何網路請求前拒）；兩面負向/正向測試補全 |
| `@tacet-ink/journal-mcp` | 0.11.3 | `journal-mcp-v0.11.3` | 已上架 latest 0.11.3（12-02 13:22Z；provenance 在） | 與 cli 0.12.4 同一輪：request 拒讀工具自己管理的金鑰和狀態檔，送出前先檢查 token 格式（與 cli 共用同一組函式）；server.json/.mcp.json/plugin.json 同步。註：已上架的 0.11.2 依賴 ^0.12.2，新安裝會解析到 cli 0.12.4，所以同樣的拒讀保護會自動生效 |
| `@tacet-ink/journal-cli` | 0.12.5 | `journal-cli-v0.12.5` | 已上架（12-03 01:09Z；provenance 在） | 對外文案面（README EN/zh-TW 重寫＋desc/keywords＋plugin/SKILL）；文案審查通過；這一版只發 npm，沒有登記到 MCP Registry |
| `@tacet-ink/journal-mcp` | 0.11.4 | `journal-mcp-v0.11.4` | 已上架（12-03 01:09Z；provenance 在） | 同輪文案面；SERVER_INFO 版本字串同步為 0.11.4（與 package.json 一致）；這一版只發 npm，沒有登記到 MCP Registry |
| `@tacet-ink/journal-cli` | 0.12.6 | `journal-cli-v0.12.6` | 已上架（12-03 04:03Z；provenance 在） | zh README 移 packages/{cli,mcp}/docs/（npm 頁只留英文頁）＋英文頁 zh 連結改 docs/＋版鎖 bump；文案審查通過 |
| `@tacet-ink/journal-mcp` | 0.11.5 | `journal-mcp-v0.11.5` | 已上架 latest 0.11.5（12-03 04:03Z；provenance 在；**Registry isLatest=true 04:44Z**） | 同一輪：README 的 8 處版本號改為 0.11.5，SERVER_INFO 版本字串同步；Registry 只登記這一版（0.11.3／0.11.4 沒有登記） |
| `@tacet-ink/journal-mcp` | 0.11.6 | `journal-mcp-v0.11.6` | 已上架 latest 0.11.6（12-08 23:34Z；provenance 在） | 描述英文化：inputSchema 各欄改英文（頂層描述已於 main 英文化，隨本版首次發布）；SKILL.md 補一行中日觸發詞；server.json 描述對齊 plugin.json 首句；零行為改動；版號 lockstep 全點同步 |
| `@tacet-ink/journal-cli` | 0.13.0 | `journal-cli-v0.13.0` | 已上架（12-09 04:31:20Z） | **新增 `send`**：本機文字→/secret 一次性連結：stdin／--file／--env 三輸入（argv 明文一律拒：ps/history 可見面）；jr5s 本機加密（伺服器只收密文）、金鑰只在 fragment（#k=）永不進任何請求；短連結失敗靜默退回正典；--copy／--out 模式 stdout 零連結（剪貼簿工具全無＝報錯、不退回印出）；TTY 確認閘（只顯示字數＋效期、不顯示內容）＋--yes 腳本面；512 字上限與 429 限流說明（零重試）；mcp dep ^0.12.x 解析不到 0.13.0＝預期行為（MCP 面不含 send，README 已寫明） |
| `@tacet-ink/journal-mcp` | 0.11.7 | `journal-mcp-v0.11.7` | 已上架 latest 0.11.7（12-09 07:33Z；provenance 在；Registry isLatest 08:36Z；main==tag==d2048ea） | 工具結果字串英文化：request 結果文本、錯誤與邊界訊息、MRTR elicitation message、頁面核對停止行（Page check）與交付文本、retrieve bundle note 全英文化（語意不變、零新增能力宣稱；錯誤碼、isError 與 fail-closed 判定序全不動）；測試釘字串同步改英文錨（verify-mcp 6a／tooth1；e2e A3／A4／A5／A7／A15／B10）；版號 lockstep 全點同步 |
| `@tacet-ink/journal-cli` | 0.13.1 | `journal-cli-v0.13.1` | 已上架 latest 0.13.1（12-09 10:39Z；provenance 在；main==tag==3112c2d） | CLI 執行訊息全英文化：src 字串常值零中日文字元（新增掃描閘段 [14]＋毒化齒 S：塞回一句中文→轉紅）；exit code／機器可讀碼值／旗標名／JSON 鍵名零變動；Node 版本 guard 單行英文；README en/zh 引用輸出原文同步 |
| `@tacet-ink/journal-mcp` | 0.11.8 | `journal-mcp-v0.11.8` | 已上架 latest 0.11.8（12-09 12:26:54Z；provenance 在，sigstore logIndex 4309299831；Registry 12:46Z；main==tag==8011604） | dep 升 `journal-cli` ^0.13.1（npm latest），鎖檔移除巢狀 cli 0.12.6；結果字串續收尾：四組測試錨由已退役中文串改英文現行串（verify-mcp :433 not whitelisted／:655 never read as a reference／:728+:752 wrong shape；e2e :309/:327/:463 public key），新增 [10] 全量 zero-CJK 檢查（英文錨逐條必現、空串不過）；session.ts／requeststate.ts 與 copy-review 終稿逐位元對齊；user-facing key-format 錯誤訊息移除 em dash；版號 lockstep 全點同步（package/plugin/.mcp/server.json 兩處/SERVER_INFO/兩份 README） |
| `@tacet-ink/journal-core` | 0.12.0 | `v0.12.0` | 已上架 latest 0.12.0（12-12 12:55Z；provenance 在；main==tag==0cd3f236） | jr3p. 降參檔 PIN 鎖家族（64MiB/t=1/p=1；常態解鎖實測中位 1201ms@CPU6x、max 1261ms）；首次 publish run 被 root package-lock 未同步的 npm ci EUSAGE 硬擋（publish 步未跑、registry 零落塵），補同步 root workspace 版本參照後重釘同版 tag 重跑 |

cli 的 placeholder 0.0.0-stage／0.0.0 仍在 npm：journal-mcp 依賴 journal-cli，npm 以 E405（has dependent packages）拒 unpublish；0.12.1 起無 `engines`，任何 Node 版本裸裝都解析到 0.12.1，不再落入 placeholder（mcp 兩支 placeholder 已於 11-30 unpublish）。

0.11.0 時點（11-16）兩個新包的 tag 已推，但 run 在 OIDC 步驟紅；**舊 run 禁 rerun**，首發改走本表的新 tag。

- tag 與 merge 的順序：建議先 merge PR，再對 main 上的 commit 推 tag。先推 tag 也能正常發布，但 PR 若之後用 squash 併入，tag 指向的 commit 不會出現在 main 的歷史裡。禁 rerun 11-16 兩條舊 run。

歷史版本 0.1.0-0.10.0：以 `git tag` 和 `npm view @tacet-ink/journal-core versions` 對照（0.1.0-0.1.2 沒有 tag，因為「推 tag 才發布」的做法從 0.1.3 才開始；npm 上的 0.4.1 沒有對應 tag，是早期手動發布留下的，不補 tag）。

## 4. 官方 MCP Registry（io.github.tacet-ink/*）

- `packages/mcp/server.json`（name `io.github.tacet-ink/tacet-secret`；packages[0]＝npm
  `@tacet-ink/journal-mcp` 0.11.1；stdio only；不提供遠端 MCP，因此無 remotes 欄）。
- **名恆等三點**：`package.json` `mcpName` ≡ `server.json` `name` ≡ registry server 名；
  registry 拉 npm 包核 `mcpName`，缺／不符＝publish 拒。
- 順序：**先 npm（對應 tag 的 run 綠、npm 可查
  `@tacet-ink/journal-mcp@<version>`），再 `mcp-publisher publish`**。
- 流程（由維護者執行）：`mcp-publisher init`（模板已在 repo 內）→
  `login`（GitHub OAuth，以 tacet-ink 身分；io.github.tacet-ink 命名空間由 GitHub org 驗證）→
  `publish`（本地先跑 `mcp-publisher validate` 須綠：官方 v1.8.1 於 2026-11-29 驗證通過；官方 CLI 無 `--dry-run`）。
- 發表後驗證（免憑證讀）：
  `curl "https://registry.modelcontextprotocol.io/v0.1/servers?search=io.github.tacet-ink/tacet-secret"`
- **狀態：已登記（2026-11-30T16:17:01Z）**：`io.github.tacet-ink/tacet-secret` v0.11.1（status active、
  isLatest）。login 走 GitHub device code 流程（tacet-ink org 身分）；publish 使用官方 mcp-publisher CLI
  （server.json 取自 main，`mcp-publisher validate` 先綠）。

## 5. 其他上架面（材料皆在本 repo）

- **Claude plugin directory**：bundle＝`packages/mcp`（`.claude-plugin/`＋`skills/`＋
  `.mcp.json`）。提交＝developer portal `claude.ai/directory/manage`（Plugin bundle；
  plugin path＝`packages/mcp`；repo 已公開），由維護者提交；
  Data handling 一題回答「送往 tacet.ink」。本地驗證：
  `claude plugin validate --strict packages/mcp`（與 mcp 包 e2e 測試中的檢查同形）。
- **skills.sh／agentskills**：同一份 `packages/mcp/skills/tacet-secret/SKILL.md`
  （frontmatter `name`＋`description`）。
- **awesome-mcp-servers**：不收 PR，改以 mcpservers.org/submit 表單提交（依該清單 repo README
  的說明）；清單上那一行只寫類別，不點名其他產品。
- **one-time-secret topics**：共 10 個，都用類別名稱；不使用 API 憑證，由維護者在 GitHub 網頁介面手動設定。

## 6. 驗證基準

- 文件同步檢查：`node --experimental-strip-types scripts/doc-sync-check.ts` 須回報
  `DOC-SYNC RESULT: ALL-GREEN`（只在 repo 樹上跑，不隨 npm 包發布）。檢查面：英文文件與 zh-TW 文件的技術實體
  對齊（錯誤碼、API 名、前綴、參數常數）、字形（日文假名、日本新字體、簡體字皆須為零）、format-spec 家族表的
  列數算術（19 列、18 個不同前綴、部署實例 17 列）、已過時的版本字樣不得再出現。
- `npm pack --dry-run`（cli／mcp 兩包）零錯＋檔案清單含 LICENSE／dist 骨架。
- `mcp-publisher validate` 綠（官方 GitHub Releases 發行的 CLI，v1.8.1；npm 上的同名包是非官方搶註包，**禁裝**（2026-11-29 實查更正）；server.json 符合 schema 2025-12-11）。
- `claude plugin validate --strict packages/mcp` 綠（mcp 包 e2e 測試亦跑同一檢查）。
- 全閘（root typecheck/verify/build＋dts-fixture＋subpath probe＋cli/mcp typecheck/
  build/verify/e2e）於 commit tip 綠，並記錄各閘的 pass 數。
- `.mcp.json` 安裝面（0.11.1 起 npx 釘版形）：乾淨目錄 `npx -y @tacet-ink/journal-mcp@<published>`
  stdio initialize 握手綠（publish 後驗證；靜態面由 mcp 包的 verify 與 e2e 檢查承擔）。

## 7. 本地 commit 衛生守衛（githooks/pre-commit）

- clone 後於工作樹執行 `git config core.hooksPath githooks` 啟用：pre-commit 掃描 staged 的
  新增行，攔下內部追蹤編號與本機路徑等字樣（pattern 集與 verify.yml 的公開面守衛相同；pattern 以
  bracket 形書寫，避免掃到 hook 自身），命中＝rc1 拒絕 commit。`core.hooksPath` 屬工作樹設定，不入 repo。
