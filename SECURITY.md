# 安全政策（Security Policy）

## 適用範圍

本政策適用於本 repo 的加密核心原語（`@tacet-ink/journal-core` npm 套件與其源碼）。

tacet.ink 網站本身（部署實例）的漏洞由產品端負責，請透過 tacet.ink 網站公布的安全聯絡管道回報；本 repo 只收核心原語（加解密、包裹、auth 原語、限流）的回報。

## 回報管道

聯絡信箱：[security@tacet.ink](mailto:security@tacet.ink)
（email 標題建議前綴 `[security]`）

- 72 小時內確認收到。
- 修復時程與公開揭露安排，依個案嚴重度評估後告知你。

## 支援版本

| 版本 | 支援狀態 |
| --- | --- |
| 0.11.x 的最新版 | 支援中 |
| 更早的版本 | 不再支援，請升級到最新版 |

## 誠實界線

- 本 repo 未經第三方正式稽核。
- 沒有復原套件時，密語遺失就救不回來：伺服器零知識，手上沒有你的鑰匙，也就無從幫你找回。復原套件（24 個詞，需自行開啟）是唯一的復原途徑，請離線妥善保存。
- guest 時代（未綁定帳戶）的加密是混淆級，不是端對端加密；
  綁定時代（隨機 noteKey）起即為可對外公開宣稱的端對端加密。
- PH2 pepper（0.4.0 起，注入點 `AuthStore.ph2Of?`）：整合的產品可以把存進資料庫的 PH2 改成 `HMAC-SHA256(PH2_PEPPER, sha256(PH1))`，並把 pepper 和資料庫分開存放；這樣資料庫外洩時，攻擊者也無法離線暴力破解 PH2。pepper 一旦遺失，整個平台的帳號都無法登入，而且無法復原，所以備份 pepper 是產品端的責任。沒有注入 pepper 的產品，資料庫存的仍是 0.3.x 起的 `sha256(PH1)`。本 repo 不強制使用 pepper，也不代管 pepper 的值。

## 我們不承諾的東西

- 沒有賞金（bounty）計畫。
- 沒有 PGP key，因此不提供 PGP 加密回報管道；請透過上述信箱回報。

## English Summary

This policy covers the cryptographic core primitives of this repository
(`@tacet-ink/journal-core`); vulnerabilities in the tacet.ink product instance belong to the
product fork; report those via the security contact published on tacet.ink. Reports go to
[security@tacet.ink](mailto:security@tacet.ink) with a subject prefixed `[security]`;
we acknowledge within 72 hours and agree on fix timelines case-by-case. Supported: the latest
0.11.x release. Honest limits: no third-party audit yet; without the recovery kit (24 words,
opt-in), a lost passphrase cannot be recovered, so keep the kit safe; guest-era encryption is
obfuscation-grade, not E2E;
end-to-end encryption holds from the bound era (random noteKey). No bug-bounty program and no PGP
reporting channel; please use the email above.
