# @tacet-ink/journal-cli (tacet-secret)

向別人索取密碼、API 金鑰或 token，而不必把值貼進對話。

[English](https://github.com/tacet-ink/journal-core/blob/main/packages/cli/README.md)

`tacet-secret request` 會在 [tacet.ink](https://tacet.ink) 建立一個一次性的填寫欄位（slot）。
填寫連結只帶公鑰。對方在瀏覽器打開連結、在頁面上輸入值；值在瀏覽器內加密後才上傳。
伺服器只經手密文。

取件包（解密金鑰與取件 token）寫入本機檔案
（`~/.tacet-secret/<slot_id>.retrieve.json`，權限 600），永遠不會印出來。

所有加密都來自 [`@tacet-ink/journal-core`](https://github.com/tacet-ink/journal-core)
（MIT，開源）。本套件不自帶任何加密實作。

- 填寫頁如何運作：https://tacet.ink/sreq/guide/
- 搭配 AI agent 使用 tacet.ink：https://tacet.ink/agents

## 快速上手

1. 執行 `tacet-secret request`。它先檢查線上頁面，再印出填寫連結。
2. 把填寫連結傳給持有那個值的人。對方在瀏覽器打開、輸入值；值在瀏覽器內加密後才上傳。
3. 對方填好後，在你自己的瀏覽器打開取件包檔案（`~/.tacet-secret/<slot_id>.retrieve.json`）裡的 `retrieve_link`。
   值會在你的裝置上解密。這個連結只能用一次。

## 安裝

```sh
npm i -g @tacet-ink/journal-cli
tacet-secret --help
```

或不安裝直接執行：

```sh
npx -y @tacet-ink/journal-cli --help
```

### Node 版本需求

需要 Node.js ≥ 24.7.0（使用 `node:crypto` WebCrypto 與 `fetch`），由執行時版本檢查強制
（0.12.1 起）。

`package.json` 已移除 `engines`：舊版 Node 上 `npm install` 不會被擋，npm 也不會改挑其他版本。
改由 `dist/bin.js` 入口在載入 CLI 之前檢查 `process.versions.node`；低於 24.7.0 時，
在 stderr 印出中英兩行錯誤（例如 `tacet-secret 需要 Node.js ≥ 24.7.0（目前 v…）`）並以 exit 1 結束。

### 第一次執行

不需要自己建立 `~/.tacet-secret`。第一次執行 `request` 會建立狀態目錄（700）與取件包檔案（600），
在 `umask 077` 下也一樣。

CLI 不會展開 `file:` 參照裡的 `~`。請寫完整路徑；`$HOME/…` 可以用，因為 shell 會先展開。
本文件中的 `~/.tacet-secret` 指的是狀態目錄的位置，不是要你輸入的參照。

## 指令

| 指令 | 做什麼 | 誰執行 |
| --- | --- | --- |
| `request` | 主要用法。先檢查線上頁面、建立 slot、印出填寫連結（連結本身不含祕密；只傳給持有那個值的人）。取件包只寫入本機檔案。 | agent |
| `verify` | 對照公開 repo 的 `SHA256SUMS` 檢查線上 `/secret` 與 `/sreq` 頁面。逐頁印出線上 sha256、公開 sha256 與判定。 | 任何人 |
| `submit` | 把檔案內容送進 slot。預設關閉：必須有人在終端機（TTY）輸入 slot id 確認。 | 人（或明確設定的 CI） |
| `send` | 反向：把本機文字變成一次性 /secret 連結。文字來自 stdin、白名單檔案或白名單環境變數；永遠不從命令列來。連結本身就是鑰匙（`#k=` fragment）：像密碼一樣轉交。 | 人（agent 請見下文「send：連結就是金鑰」節） |
| `verify-site` | 把線上網站送出的每個檔案，與公開部署紀錄的最新一筆比對。 | 任何人 |

值永遠不會回到模型的上下文：

- 輸入是參照，不是值：`env:NAME` 或 `file:PATH`。命令列與上下文裡只出現參照文字。
- 輸出是「Retrieve link written to \<path\>」（英文原文；取件連結已寫入該路徑）。stdout 永遠不含 token、解密金鑰或明文。
- 參照會經過白名單檢查（見〈[參照與白名單](#參照與白名單)〉）。

## 使用

```sh
# 主要用法：檢查頁面後開 slot（預設 7d）。stdout 顯示填寫連結。
tacet-secret request

# annual 方案（解鎖 14d 效期）。權杖以參照傳入，不出現在命令列。
# 權杖格式：43 字元 base64url，無 padding。格式不符會在任何網路請求前拒絕（exit 4）。
# file: 參照讀檔時不做任何 trim，請用 printf '%s' 寫入權杖檔（不要有結尾換行）。
tacet-secret request --annual --annual-token env:TACET_SECRET_ANNUAL_TOKEN --ttl 14d

# 自己檢查網站（對線上；--base/--sums 可指向本機副本或鏡像）
tacet-secret verify

# 投遞（預設關閉）：由人在終端機執行，CLI 會要求輸入 slot id。
# 內容檔必須在白名單內，且不能位於 ~/.tacet-secret 底下。
tacet-secret submit '<填寫連結>' file:$HOME/secrets/payload.txt

# 一次性祕密（反向）。值永遠不進命令列：stdin、--file PATH（白名單）或
# --env NAME（白名單；預設前綴 TACET_SECRET_）。
pbpaste | tacet-secret send                     # 預設效期 1 天（--ttl 1|3|7）
tacet-secret send --file "$HOME/secrets/payload.txt"
tacet-secret send --env TACET_SECRET_TOKEN

# 連結就是金鑰。預設印到 stdout；管線接上只有你看得到的地方。
# --copy 寫系統剪貼簿、stdout 只印摘要（無連結）；--out 寫白名單檔案（600）、
# stdout 只印摘要。腳本（無 TTY）加 --yes；無 TTY 又無 --yes 時 send 拒絕（exit 3）。
pbpaste | tacet-secret send | pbcopy
pbpaste | tacet-secret send --copy
tacet-secret send --env TACET_SECRET_TOKEN --yes

# 部署驗證：線上網站對公開部署紀錄最新一筆（exit code 見下文）
tacet-secret verify-site

# 選用的自我檢查：執行 core 的已知答案與負向測試向量
tacet-secret --self-test
```

### 參數

| 旗標 | 適用 | 說明 |
| --- | --- | --- |
| `--ttl 10m\|1h\|3d\|7d\|14d` | request | slot 效期。預設 7d。14d 僅限 annual。 |
| `--annual` | request | annual 方案（解鎖 14d；需要 `--annual-token`）。 |
| `--annual-token env:NAME\|file:PATH` | request | annual 權杖的參照（經白名單檢查）。43 字元 base64url；格式在任何網路請求前檢查。`file:` 參照讀檔不做 trim。 |
| `--out file:PATH\|PATH` | request | 取件包路徑（經白名單檢查）。預設 `~/.tacet-secret/<slot_id>.retrieve.json`。不覆蓋既有檔案。 |
| `--base URL` | request、verify、submit、send | 網站 base。預設 `https://tacet.ink`。可指向本機 stub。 |
| `--sums URL\|PATH` | request、verify | `SHA256SUMS` 的依據來源。預設：公開 [one-time-secret](https://github.com/tacet-ink/one-time-secret) repo `main` 上的 raw `SHA256SUMS`。也接受本機路徑。 |
| `--json` | request、verify、verify-site | 在 stdout 附加機器可讀 JSON（只有中繼資料，不含任何祕密值）。 |
| `--url URL` | verify-site | 線上網站 base。預設 `https://tacet.ink`。 |
| `--log URL` | verify-site | 部署紀錄的 raw URL。預設：公開 deploy-log repo `main` 上的 `deploy-log.jsonl`。 |
| `--confirm-input <slot_id>` | submit | CI／測試用：以參數提供確認值。必須搭配 `--allow-non-tty`。 |
| `--allow-non-tty` | submit | 略過 TTY 要求。仍需明確的 `--confirm-input`。 |
| `--file PATH` | send | 從白名單檔案讀取祕密（見〈[參照與白名單](#參照與白名單)〉）。值不會出現在命令列。 |
| `--env NAME` | send | 從白名單環境變數讀取祕密。預設白名單：`TACET_SECRET_` 前綴名稱；`TACET_SECRET_ENV_WHITELIST`（冒號分隔）取代預設。 |
| `--ttl 1\|3\|7` | send | 連結效期（天）。預設 1（網頁版 tacet.ink/secret 預設 7）。其他值在任何網路請求前拒絕。 |
| `--copy` | send | 把連結寫入系統剪貼簿（pbcopy／wl-copy／xclip／clip.exe），stdout 只印摘要；連結永不進 stdout。找不到剪貼簿工具＝報錯，不退回印出。 |
| `--out PATH` | send | 把連結寫入白名單檔案（權限 600、不覆蓋既有檔案），stdout 只印摘要。 |
| `--yes` | send | 略過 TTY 確認（腳本用）。無 TTY 時，沒有 `--yes` 的 send 拒絕執行（exit 3）。 |

### exit code

| 代碼 | 意義 |
| --- | --- |
| 0 | 成功 |
| 1 | 執行失敗（頁面檢查不符／API 錯誤／verify MISMATCH／404 無法填寫／逾時） |
| 2 | 用法錯誤（參數格式／未知旗標／TTL 不合法） |
| 3 | `submit` 因 stdin 不是 TTY 而拒絕；`send` 因無 TTY 可確認、又無 `--yes` 而拒絕（兩者都沒有送出任何東西） |
| 4 | 參照或白名單拒絕（值不會外洩；包含 `--out` 超出白名單或檔案已存在） |
| 5 | 確認被拒：`submit`（輸入的不是 slot id）或 `send`（回答的不是 `yes`） |

`verify-site` 有自己的 0/1/2 代碼（見〈[部署驗證（verify-site）](#部署驗證verify-site)〉）；該指令的用法錯誤同樣是 2。

### v2（h=）填寫連結

journal-cli 0.14.0 起支援 jr6e. 讀取：`--self-test` 以真正的 core 模組重放 jr6e KAT 與負向向量。
`submit` 會以明確訊息拒絕 v2（h=）形式的填寫連結（exit 2）；請改在瀏覽器的 /sreq 頁面填寫。
較舊版本在 h= 不帶 p= 時，以 v1 的格式檢查拒收該連結；同時帶 p= 與 h= 的連結在較舊版本會按 v1 請求解析，第二層防線是 slot 線上的 jr6e. 請求格式檢查。

## 安全設計

### 交出連結前先檢查頁面

在任何 API 呼叫之前，`request` 會做三件事：

1. 抓取線上 `/sreq` 頁面（`verify` 另外也抓 `/secret`）。
2. 計算 sha256（使用 `@tacet-ink/journal-core`）。
3. 與公開 repo 的 `SHA256SUMS` 比對。

只要不符、頁面抓不到或缺少對應項目，就停止、回報，而且什麼都不交出
（exit 1；零 API 呼叫；不建立 slot）。`verify` 是同一套檢查，給人自己執行。

### 參照與白名單

`env:`、`file:` 參照與 `--out` 都要經過白名單。拒絕時是 exit 4，值不會顯示。

- `file:`：經 `realpath` 後，路徑必須位於白名單目錄內（以路徑分隔符為界），或恰好等於白名單中的檔案。
  目錄、裝置、不存在的檔案、非 UTF-8 內容一律拒絕。
- 保留檔案即使在白名單內也拒絕讀取：`~/.tacet-secret/`（狀態目錄）底下的任何檔案，
  以及檔名以 `.retrieve.json` 結尾的檔案（不分大小寫）。不論路徑是否存在，錯誤訊息都相同。
  這條規則的界線：不以 `.retrieve.json` 結尾的自訂 `--out` 檔名不在範圍內；硬連結不會經
  `realpath` 解析；symlink 以實際指向的目標判斷。能在其他路徑放檔案的人，本來就在同一個信任範圍內。
- `env:`：變數名稱必須在白名單內。若有設定 `TACET_SECRET_ENV_WHITELIST`（逗號分隔），
  就只以它為準；沒有設定時，預設允許以 `TACET_SECRET_` 開頭的名稱。值不存在或為空一律拒絕。
- 白名單來源（合併）：內建的 `~/.tacet-secret/`（狀態目錄；讀取其中檔案會被拒，見上）；
  `TACET_SECRET_WHITELIST`（以 `:` 分隔的路徑）；`~/.tacet-secret/whitelist`（每行一個路徑，`#` 為註解）。
- 老實說：白名單由操作者在 agent 的啟動環境或狀態檔中設定，CLI 無法拿它來限制操作者本人：
  agent 能設定的環境變數，它也能讀取。白名單的作用是把參照收斂成一個小而可稽核的集合，
  讓模型上下文裡只出現參照文字，不出現值。

### submit 預設關閉

`submit` 在任何 API 呼叫之前，先要求人工確認：

- 不是 TTY（agent 子程序、沒有明確設定的 CI）：直接拒絕（exit 3；零 API 呼叫；不重試）。
- 是 TTY：印出摘要（slot id、用途、來源參照、位元組數；不含內容），並要求輸入 slot id。
  不符就中止（exit 5）。
- CI 用法：`--allow-non-tty --confirm-input <slot_id>`。確認寫在 pipeline 定義裡，而不是工具預設。
- 投遞只能寫入一次。已填寫、已過期或不存在的 slot 都回傳 404，三者無法區分。
  不會重試；在只能寫一次的前提下，重試只會造成混淆。

### send：連結就是金鑰

`send` 是 `request` 的反方向：你持有值，別人需要它。它建立一則一次性的
[tacet.ink/secret](https://tacet.ink/secret) 連結。三個性質重要：

- **連結就是金鑰。**解密金鑰在 `#k=` fragment 裡；伺服器只存密文，永遠看不到
  金鑰或明文。把整條連結像密碼一樣轉交：誰拿到連結，誰就持有這則祕密，
  直到它被開啟或到期。
- **值永不進命令列。**輸入只來自 stdin（`pbpaste | tacet-secret send`）、白名單
  檔案（`--file`）或白名單環境變數（`--env`）。位置參數一律拒絕（exit 2）：
  `ps` 與 shell history 不是祕密該出現的地方。
- **stdout 紀律。**TTY 確認只顯示字數與效期，不顯示內容。`--copy` 與 `--out`
  只印摘要、完全沒有連結；agent 代跑 `send` 時應該用這兩種模式，金鑰就不會
  進 agent 的上下文。預設模式把連結印到 stdout，那是給在終端機前的人用的。

界線誠實說：伺服器明文上限 512 字元（超過即於送出前拒絕，並附字數）；
建立連結有限流：每 IP 每分鐘 2 次、每日 20 次，另有同網段與全站的每日上限；429 會附說明、絕不重試；連結開啟一次
即銷毀，效期到期也銷毀，兩者取先到。

版本註記：MCP server（`@tacet-ink/journal-mcp`）刻意將
`@tacet-ink/journal-cli` 釘在 `^0.12.x`：MCP 面不含 `send`，所以 cli 0.13.0+
不是（也不應是）它的依賴。要用 `send` 可直接執行 `npx -y @tacet-ink/journal-cli@0.13.0 send`，或先以 `npm i -g @tacet-ink/journal-cli@0.13.0` 全域安裝。

### 取件包

`request` 成功後，取件連結（`#k=` fragment 中的解密金鑰與 `&t=` 中的取件 token）只寫入
白名單內的 JSON 檔（`~/.tacet-secret/<slot_id>.retrieve.json`，權限 600；狀態目錄 700；
不覆蓋既有檔案）。stdout 只顯示「已寫入 \<path\>」，連結與 token 永遠不會印出。

## 部署驗證（verify-site）

`tacet-secret verify-site` 讓任何人自己確認：線上網站此刻送出的每個檔案，是否就是營運者在公開
部署紀錄中記下的最新版本。它只發 GET 請求，不寫任何檔案。

```sh
tacet-secret verify-site                                        # 預設：https://tacet.ink＋公開紀錄
tacet-secret verify-site --url https://tacet.ink --json         # 附加機器可讀 JSON
tacet-secret verify-site --log https://<鏡像>/deploy-log.jsonl   # 紀錄鏡像（manifest 相對它解析）
```

| 旗標 | 說明 |
| --- | --- |
| `--url URL` | 線上網站 base（預設 `https://tacet.ink`；http/https，不含 query 或 fragment）。 |
| `--log URL` | 紀錄的 raw URL（預設 `https://raw.githubusercontent.com/tacet-ink/deploy-log/main/deploy-log.jsonl`；http/https）。 |
| `--json` | 在 stdout 附加機器可讀 JSON（verdict、mismatches、redirect_skip、network_errors、chain_errors）。 |

它做的事：

1. 抓取 `deploy-log.jsonl`（schema `tacet-deploy-log/v1`，只能附加；每次部署先記錄再上線）。
   檢查整條紀錄（`seq` 從 1 到 n 連續不中斷、schema、type、manifest 路徑格式）。最後一行就是最新一筆。
2. 最新一筆若是 `type=correction`，代表營運者已自行記錄了不符。印出更正內容
   （observed_at、references_seq、mismatches），不探測線上網站，exit 1：已知的最新狀態就是不符。
3. `deploy` 與 `baseline`：抓取該筆的 `manifest`（相對紀錄 URL 解析）。manifest 的位元組 sha256
   必須等於該筆的 `manifest_sha256`；該筆中的快速核對值（`rb_hash`、`index_html`、`csp_header` 等）
   必須與 manifest 一致。
4. 逐檔：取 `manifest.files`，略過 `_headers` 與 `_redirects`。候選網址依序為：原路徑、去掉 `.html`、
   去掉 `index.html`（保留結尾斜線）、再去掉結尾斜線。每個候選只抓一次、不跟隨轉址；
   第一個「200 且 sha256 相符」即通過。
5. CSP：GET `<url>/privacy`，取最後一個 `content-security-policy` 值、trim 後算 sha256，
   與 manifest 的 `csp_header.value_sha256` 比對。manifest 記錄沒有 CSP 時，線上也必須沒有。

輸出的最後一行一定是以下四種標記之一：
`VERIFY-SITE-OK (<n> compared / <k> redirect-skip / seq <s>)`（計數包含 CSP 這一項）、
`VERIFY-SITE-MISMATCH (…)`（前面逐檔列出 `✗`）、`VERIFY-SITE-CORRECTION (…)`、
`VERIFY-SITE-NETWORK (…)`。

這個指令的 exit code：

| 代碼 | 意義 |
| --- | --- |
| 0 | 全部相符：紀錄鏈完整，線上每個檔案與 CSP 都與最新 manifest 相符 |
| 1 | 不符：檔案或 CSP 不同／紀錄鏈斷裂／最新一筆是更正紀錄／紀錄格式不合法（紀錄或 manifest 回 200 但無法解析、schema 不符、空紀錄） |
| 2 | 網路或抓取錯誤：紀錄或 manifest 抓不到、線上回 401/403/5xx、逾時、連線被拒、CSP 探測（`/privacy`）失敗。用法錯誤（未知旗標、位置參數、網址格式錯）也是 2 |

不符與抓取錯誤同時出現時，結果為 1。不符是已確認的發現；抓取錯誤仍會列出。

### 誠實界線（verify-site）

- 紀錄由營運者寫入。這個指令證明的是「線上網站等於營運者公開記錄的版本」，不證明該版本本身無害。
  紀錄與網站屬於同一個營運者，所以它能抓到紀錄之外的替換（主機或 CDN 遭竄改、未記錄的部署），
  抓不到營運者自己記錄並部署的版本。後者屬於原始碼審查與可重現建置的範圍。
- 工具只判斷它自己抓到的副本。伺服器若只對特定使用者送出不同內容，這個指令看不到。
- 不重試。每個候選網址只抓一次；CDN 暫時性錯誤會得到 exit 2。重跑一次指令就是重試。
- 轉址以 3xx 探測發現，不跟隨轉址。某個檔案若沒有任何候選回 200，且有候選以 3xx 轉往該檔候選集合之外
  （例如 `/landing.html` → `/`），就列為 `redirect-skip`，不判為紅。部署端的檢查只略過
  `_redirects` 中列出的來源；這個指令讀不到 `_redirects`（平台檔案不會對外提供），所以規則較寬。
  skip 數量看起來異常時，請人工檢查。轉往同一檔案另一個候選的 3xx（平台把 `x.html` 正規化成 `x`）
  不算轉址來源：該檔仍必須在某個候選回 200；漂亮網址回 404 算不符，回 5xx 算抓取錯誤。
- 不比對 `_headers` 與 `_redirects`：它們不以檔案形式對外提供。`_headers` 中的 CSP 改由下一條涵蓋。
- CSP 只經由 `/privacy` 檢查：只比 `/privacy` 回應的最後一個 `content-security-policy` 標頭，
  其他路徑的標頭不比對。

## 誠實界線（請讀）

1. **工具只驗證它自己抓到的那一份。** 頁面檢查涵蓋的是 CLI 在本機抓到的位元組。伺服器若對特定瀏覽器
   送出不同內容（針對性的中間人攻擊、DNS 投毒），本工具無法察覺。它擋的是全站替換
   （整個網站或整個 repo 被換掉），不是針對性的偽裝。
2. **頂層頁面沒有 SRI。** `/sreq` 與 `/secret` 的頂層 HTML 沒有可用的子資源完整性（SRI）鏈。
   頁面內載入的 script 不在頁面雜湊的涵蓋範圍內；雜湊只涵蓋頂層檔案本身的位元組。
3. **信任的根基是公開的 GitHub repo。** 頁面檢查比對的是 `github.com/tacet-ink/one-time-secret`
   中的 `SHA256SUMS`。信任鏈的終點是該 repo 與其平台帳號的安全；CLI 無法判斷 repo 本身是否遭入侵。
4. **確認碼是比對用的指紋，不是授權。** `submit` 成功時會印出 `conf_code`：
   取 sha256(暫時公鑰 ‖ slot nonce) 開頭的 4 個十六進位字元。它讓收件方確認收到的是哪一份，
   但不證明內容合法，也不是取件憑證（取件憑證是只能用一次的 token）。
5. **值確實會經過 CLI 程序記憶體。** `submit` 從白名單參照讀入值後，值在投遞前會留在 CLI 程序記憶體中。
   CLI 無法改變「值可能早已進過 agent 或模型上下文」這件事。
6. **每次執行都用新的暫時金鑰。** 每次 `submit` 都會產生新的暫時金鑰對，用完即從記憶體丟棄，
   並重新隨機產生 IV。slot id 以附加驗證資料（AAD）綁進加密，送出的內容無法被重放到別的 slot。
7. **拿到填寫連結的人都能填。** 連結本身不含祕密，但任何拿到它的人都能把值填進 slot，而且只有第一次填寫有效。
   只傳給你要找的人，收到後也請確認內容。
8. **取件包是本機檔案。** 權限 600、不會印出來，但以你的使用者身分執行的任何程式（包括 agent 本身）都讀得到。

## 與同類工具的差別

這個 CLI 在交出連結之前，先拿線上頁面與公開的 `SHA256SUMS` 比對（先驗證、再交付）；
不符就停止，什麼都不交出。同類的一次性連結工具通常先交出連結，再由使用者自行確認頁面或 repo
是否被換掉。

## 開發

在 repo 根目錄：

```sh
npm ci                                       # workspaces 會連結 packages/*
npm run build                                # core dist（CLI 會 import）
npm run build -w @tacet-ink/journal-cli
node packages/cli/dist/bin.js --help         # 或：node_modules/.bin/tacet-secret --help
```

測試：

```sh
npm run typecheck -w @tacet-ink/journal-cli   # tsc，零錯誤
npm run build -w @tacet-ink/journal-cli
npm run verify -w @tacet-ink/journal-cli      # 單元測試
npm run e2e -w @tacet-ink/journal-cli         # 封閉式端到端測試（本機 stub＋真實 PTY；不連外網）
```

e2e 是封閉式的：本機 `/sreq` stub（`scripts/lib/devstack-stub.cjs`）、暫時的 HOME，並在真實 PTY 下
重新執行（`scripts/lib/pty-run.py`），所以 submit 的確認會經過真正的 TTY stdin。有些沙箱會攔截
子程序連往本機回環埠的流量，因此需要網路的案例在同一程序內執行（同程序 fetch 到 stub），離線案例
以子程序執行，兩者合起來才是完整覆蓋。對線上網站的檢查（`tacet-secret verify` 對 `https://tacet.ink`）
不在封閉式 e2e 內，因為結果會隨時間變化。

本 repo 內各套件的發佈 tag 格式為 `<name>-v<version>`（例如 `journal-cli-v0.1.0`）。
套件名稱不得以 `v` 開頭，以免 tag 撞名。根套件（journal-core）維持單套件的 `v*` 格式。

### 檔案結構

```
src/bin.ts      入口：執行時 Node 版本檢查，通過後載入 CLI
src/nodever.ts  版本檢查用的 Node 版本比較
src/cli.ts      參數解析與 exit code
src/n3.ts       頁面檢查（抓取、sha256、比對）與 SHA256SUMS 解析
src/net.ts      fetch 輔助（逾時與大小上限；不重試、不快取）
src/refs.ts     env:/file: 參照與白名單
src/request.ts  request 指令（主要用法）
src/verify.ts   verify 指令（逐頁報告）
src/site.ts     verify-site 指令（部署紀錄 → 線上逐檔比對＋CSP）
src/submit.ts   submit 指令（人工確認＋投遞）
src/state.ts    取件包（600/700；不覆蓋）
src/selftest.ts --self-test（core 測試向量）
scripts/verify-cli.ts          單元測試
scripts/e2e-cli.cjs            封閉式端到端測試
scripts/lib/devstack-stub.cjs  /sreq 網站 stub
scripts/lib/site-fixture.ts    verify-site 封閉式測試資料（紀錄 root 與線上 root 分開）
scripts/lib/pty-run.py         真實 PTY 驅動
```

## 授權

MIT
