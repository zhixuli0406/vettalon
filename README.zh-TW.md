<p align="center">
  <img src="docs/assets/brand/vettalon-readme-banner.png" alt="Vettalon：多家 AI 模型審查你的程式碼，再由另一家模型挑戰每一個發現" width="880">
</p>

# Vettalon

<div align="center">

[English](README.md) · **繁體中文**

</div>

[![CI](https://github.com/zhixuli0406/vettalon/actions/workflows/ci.yml/badge.svg)](https://github.com/zhixuli0406/vettalon/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/15717/badge)](https://www.bestpractices.dev/projects/15717)

Vettalon 替安全 finding 提供第二意見，並留下可以重跑的紀錄，來源可以是它自己的掃描，也可以是別的工具：多家 AI 模型分工審查，再由另一家模型試著推翻每一個發現；留下來的每一筆都帶著證據等級、還缺的證明與最強反證。沒做完的就標成沒做完，最後由人判定。換一家廠商的模型來覆核，只是多一個不同的審查者，兩個模型仍可能犯同樣的錯；能實際執行的 finding，以執行結果為準。`refuted` 只是模型的判斷，不能當成誤報的證明：C2 校準實測（SastBench 120 題，Anthropic、OpenAI、xAI 三家 verifier）中，每家都推翻了一半以上的真漏洞，59 個真漏洞有 28 個被三家一致推翻。見 [C2 結果](benchmarks/c2/reports/README.md)。

## 快速開始

```bash
npm install -g vettalon
vettalon scan . --ast-slice
```

若要啟用深度審查，請先[設定模型](#安裝)，再加上 `--profile deep`。
[比較開源與商用版本](https://vettalon.dudustudio.monster/#editions)。

![Vettalon demo](docs/assets/demo.gif)

開源掃描器（semgrep、gitleaks、cargo-audit）先跑一輪確定性檢查，`--profile deep` 再加上 AI 審查。現有的 AI 安全審查工具大多綁定單一模型；Vettalon 可以混用 Claude、Codex、Grok 這類訂閱制 CLI，也能接任何 OpenAI 相容 API 和本機 Ollama。每個模型的回覆都要通過嚴格的格式合約和零 LLM 的位置檢查，捏造了檔名或行號的發現在交給 verifier 之前就會被攔下，維持未覆核的 `candidate`。

`vettalon hunt` 把同一套審查用在你的依賴上：下載 lockfile 裡直接依賴的正式發布原始碼（加 `--include-transitive` 才含間接依賴），找還沒有 CVE 的 bug。2026 年 10 月，一次 hunt 在 ammonia 4.1.7 提出候選，經人工重現後回報，維護者在 4.1.8 與 4.2.4 修正，發布為 [GHSA-x43w-36pp-96g3](https://github.com/rust-ammonia/ammonia/security/advisories/GHSA-x43w-36pp-96g3)（[證據頁](https://vettalon.dudustudio.monster/evidence/ammonia-ghsa-x43w-36pp-96g3/)）。

## 與同類工具的差異

[cloudflare/security-audit-skill](https://github.com/cloudflare/security-audit-skill) 也會讓新的 agent 試著推翻每個候選，還附有大量攻擊類別與覆蓋帳本。兩者的差別在執行的地方，以及由誰來反駁：

| | security-audit-skill | Vettalon |
|---|---|---|
| 形式 | 在你的 coding agent 裡執行的 skill | 獨立的 CLI 與 GitHub Action（Pro 另有桌面版） |
| 誰來反駁 finding | 同一個 coding agent 另開的 sub-agent | 設定兩家以上時由另一家廠商的模型反駁，加上不用 LLM 的位置檢查 |
| 依賴套件 | 對被審 repo 套用供應鏈類攻擊檢查 | `hunt` 下載並審查依賴的正式發布原始碼 |
| 執行程式碼 | 只在你自備的 OS 沙箱內執行目標程式碼，否則只做原始碼審查 | 自行建立 Docker 沙箱（需先安裝 Docker）；`vettalon reproduce` 可執行真實的 Python、JavaScript 與 TypeScript 程式碼，僅限命令注入、路徑穿越與 SQL 注入 |
| 攻擊類別 | 一個核心攻擊類別檔加 10 個領域檔，由 agent 判斷要套哪些 | 8 類，依固定字串規則替每個模組挑選，需手動開啟（`--attack-classes auto`） |
| 覆蓋紀錄 | 每個單元一筆檢查帳本，由 agent 執行 Node 腳本驗證 | 每個模組保存 finder 列出的檢查；一筆都沒有的記為 `reviewed_no_checks`，不算 `covered` |
| 輸出 | `findings.json` 與 Markdown 報告 | JSON 報告與 SARIF（可接 code scanning） |

兩者可以搭配：其他工具的 finding 可以用 SARIF 2.1.0 或 `vettalon.claims/1` 檔交給 `vettalon verify`，取得你設定的另一家廠商的第二意見。

## 證據漏斗與模型用量上限

掃描摘要列出 `candidates → refuted → needs_human → poc_differential → fix_verified → human_confirmed`，掃描器發現另計。SARIF run property `vettalon.funnel` 使用相同的推導結果。各層統計報告中保留的 AI 發現，計數可能重疊。報告未保存重現收據，因此不計算目標重現。各層定義見[證據漏斗說明](docs/explain/evidence_funnel.md)，也可執行 `vettalon explain evidence_funnel`。

CLI 非零結束或 HTTP 錯誤明確回報額度耗盡時，本次掃描會停止對同一模型 id 的後續呼叫。正常回覆與暫時性 429 限流不會觸發。受影響模組記為 `deferred`，reason 為 `provider_usage_limit`；執行狀態沿用 `incomplete`／`units_failed`。覆核遇到上限時，發現保留未驗證狀態。請加上 `--save` 保存報告，待額度恢復後重跑同一指令；既有缺口優先機制會在模組與範圍上限內優先處理這些模組，需保持歷史報告載入啟用。詳見[用量上限說明](docs/explain/provider_usage_limit.md)。

## 輸出範例

```
$ vettalon scan fixtures/demo-app --profile deep --poc --finders claude --verifiers codex
程式碼安全審計（vettalon）
  ...
AI 深度審計／對抗式覆核／PoC（deep profile）：
  AI 候選：2　已證偽：0（其中前置檢查證偽 0）　待人工覆核：2　PoC 已執行：2
  模組覆蓋：共 4　已審 4（無候選 2、有候選 2）　延後 0　失敗 0
  覆核模型組成：全部跨家族覆核（找洞：claude；覆核：codex）
結論：未達 --fail-on 門檻（high），視為通過。
```

（AI 找到但還沒有人確認的發現是 `needs_human`，預設不計入 `--fail-on`，加 `--fail-on-needs-human` 才會擋 CI。）

## 安裝

需要：

- macOS 或 Linux（容器隔離、PoC 沙箱與 0600 權限用的是 Unix 專屬機制；暫不支援 Windows）
- Rust 1.88 以上（`cargo`）
- deep 模式至少要有一個模型，下列擇一：
  - 已登入、且能完全關閉工具的 `claude`（Claude Code）。已認證的 `codex`、`grok` 與 `agy` CLI 需明確設定高風險的 `allow_agent_tools = true` 才會在 host 上執行；建議改用 HTTP/OpenAI-compatible API 或 Ollama。細節見下面的「安全邊界」
  - OpenAI 相容 API 的金鑰（放在環境變數裡）
  - 本機 Ollama
- 選用：`semgrep`、`gitleaks`、`cargo-audit`（有裝才會跑）
- 選用，`--poc` 需要：Docker，並先拉好映像檔 `docker pull python:3.12-slim`

```bash
git clone <this repo> vettalon && cd vettalon
cargo install --path crates/vettalon
vettalon models --probe      # 確認找得到哪些模型、能不能連上
docker pull python:3.12-slim  # 只有要用 --poc 才需要
```

**建置 Node PoC 映像檔**

只有 JS／TS 執行證明需要 Node PoC 映像檔。0.8 由使用者透過下列指令建置執行檔內嵌的 Dockerfile，尚未發布到 GHCR；一般掃描與 Python PoC 不需要這個映像檔。

```bash
vettalon poc-node build
vettalon poc-node image  # vettalon-poc-node:<12 hex digits of the context SHA-256>
```

也可以直接下載預先建置的執行檔（macOS arm64／x64、Linux x64／arm64）：到 [Releases](https://github.com/zhixuli0406/vettalon/releases) 下載對應平台的 `vettalon-<平台>.tar.gz`，用同名的 `.sha256` 核對，或用 cosign 驗證簽章（`.sig`、`.pem`）。

同一批發佈的執行檔也放在 npm 上，不想裝 Rust 的話可以直接 `npm install -g vettalon`（macOS arm64／x64、Linux x64／arm64）。

在 GitHub Actions 裡掃描、把結果送進 code scanning，用 [vettalon-action](https://github.com/zhixuli0406/vettalon-action)：

```yaml
permissions:
  contents: read
  security-events: write
steps:
  - uses: actions/checkout@v7
  - uses: zhixuli0406/vettalon-action@v1
```

actions/checkout 預設保存的憑證會通過 Git metadata 檢查。若工作流程不需要 push，仍建議在 checkout 步驟設定 `persist-credentials: false`。

在 Claude Code 裡掃描，可以裝 skills-only plugin（0.2.0，需另行安裝上面的 CLI）：`/plugin install vettalon --marketplace zhixuli0406/vettalon`，說明見 [integrations/claude-code](integrations/claude-code/README.md)。

技能不會加入自訂命令、主機工具或 hooks。但 deep scan 的 roster 仍可設定主機程式、工具、引數、環境變數傳遞與端點，CLI 不會為 plugin 阻擋這些設定；唯一的防護是使用者自行檢查 roster 並明確確認，技能無法驗證。執行前，Claude 必須展示 scan 技能的 roster 檢查清單，取得每一項明確肯定的答覆；任何一項否定或不確定都必須停止。技能預設使用 5 個模組／120 秒 AI 預算，要求 1–40 個模組／60–300 秒 AI 預算。CLI 本身會將 AI 審查模組數限制在 40 個；300 秒 AI 預算上限僅由技能約束，CLI 會套用傳入的 `--time-budget` 值。

## 使用

```bash
# 只跑開源掃描器（免費、離線）
vettalon scan .

# AI 深度審查：前 5 個高風險模組，分給各個模型
vettalon scan . --profile deep --report report.json --sarif report.sarif

# 指定誰找洞、誰覆核；多審一些模組；對 High 以上的發現跑沙箱 PoC
vettalon scan . --profile deep --finders claude,grok --verifiers codex --max-modules 12 --poc

# 高風險模組預設雙家族審；--cross-check-top 把前 N 個高分模組也納入雙審
vettalon scan . --profile deep --cross-check-top 5

# 預設關閉。前 N 個模組由兩個 finder 家族各自獨立審；同一個修補建議能同時改掉兩邊的 sink 行就合併
# （沒有可用修補時改看同一 sink 前後 3 行內且 CWE 相同），再交第三家族反駁。這些模組的 finder 呼叫加倍，
# 加開的那一家帶來多少新發現記在 ensemble.dual_finder
vettalon scan . --profile deep --finders claude,codex --verifiers grok --dual-finder-top 3

# 存一份到 ~/.vettalon/reports。下次 deep 掃描時，沒改過的檔案沿用上次的判定，
# 上次沒審完的模組排在前面，上次待確認、這次沒再找到的發現會重新覆核
vettalon scan . --profile deep --save

# Pull request：只審這次改到的模組（CI 裡請傳完整的 base commit SHA）
vettalon scan . --profile deep --diff-base origin/main

# 依模組可能的攻擊類別，把對應的審查方法交給 finder（預設關閉）
vettalon scan . --profile deep --attack-classes auto

# 報告裡的代碼是什麼意思？離線可查（說明頁目前只有英文）
vettalon explain severity_capped
vettalon explain --list

# 終端輸出語言：系統語系是中文就用繁中，否則英文；可用 --lang 或 VETTALON_LANG 指定（報告與 SARIF 內容不受影響）
vettalon scan . --lang zh-TW

# 檢查報告檔有沒有被改壞
vettalon validate report.json

# 相依套件公告類發現輸出成 CycloneDX 1.6 VDR/VEX（給 Dependency-Track 等 SBOM 工具）
vettalon scan . --cyclonedx bom.cdx.json

# 全部模組都審（--max-modules 0；受安全上限 40 個模組約束，其餘列為 deferred）
vettalon scan . --profile deep --max-modules 0 --report report.json

# 給 AI 深審一個整體時間預算：用完就把待審模組 deferred、標為 incomplete，不再無止境磨
vettalon scan . --profile deep --time-budget 1200 --report report.json

# 在總預算內再給每個角色上限（秒，從該步驟開始算）。0、低於 60、或大於 --time-budget 的值
# 會在任何東西執行前就停下（exit 2）；開始時印出實際預算表，並寫進 report.json 的 ensemble.budget
vettalon scan . --profile deep --poc --time-budget 1800 --finder-budget 1200 --refuter-budget 400 --poc-budget 300

# High 以上的發現預設跑 3 次獨立反駁覆核，必須全部一致；--refuter-runs 1 改回只跑一次（便宜但較弱），上限 5
vettalon scan . --profile deep --refuter-runs 1

# 記錄每次模型呼叫的追蹤（JSON Lines：步驟、模型、位元組數、延遲、結果，不含內文；失敗的呼叫另附遮罩後最多 200 位元組的錯誤訊息；HTTP 呼叫另記供應商回報的 token 數）
vettalon scan . --profile deep --trace trace.jsonl

# 不做 reflector 重問：finder 回覆違反 JSON 合約時直接記為解析失敗，不再追問一次
#（預設 1；有「零自動重試」規定的評測用 0）
vettalon scan . --profile deep --finder-parse-retries 0

# 只覆核既有的發現，不呼叫 finder：存下來的報告裡的 AI 候選（例如沒有 verifier 的掃描），
# 其他工具產生的 vettalon.claims/1 檔
#（{"schema": "vettalon.claims/1", "claims": [{"id", "file", "line", "title", "cwe"?, "severity"?, "locations"?: [...]}]}），
# 或 SARIF 2.1.0（Semgrep、CodeQL 等，見「verify 讀 SARIF」）
vettalon verify . --input report.json --verifier grok --out verified.json --trace verify.jsonl
vettalon verify . --input semgrep.sarif --verifier grok --out verified.json
# 每次預設最多覆核 200 筆（每筆最多花 --refuter-runs 次呼叫），超過就在呼叫模型前報錯。
# 要更多請明確調高，並在 30 分鐘後不再開始新的發現：
vettalon verify . --input codeql.sarif --verifier grok --out verified.json --max-claims 1000 --time-budget 1800
# 依牌價在模型花費超過 5 美元前停下（只支援 HTTP verifier，見「verify 讀 SARIF」）
vettalon verify . --input semgrep.sarif --verifier my-http-model --out verified.json --spend-cap-usd 5 --price-table prices.json

# 選擇記錄每次 finder 的來源快照及本機組裝提示 SHA-256 收據，寫入 report.json
vettalon scan . --profile deep --source-receipts --report report.json

# 政策門檻（可重複）：跨家族覆核成立或人工確認的「高」以上發現超過 0 筆就讓 CI 失敗
# 有 --gate 而沒指定 --fail-on 時，只由門檻條件決定結束碼
vettalon scan . --profile deep \
  --gate 'severity>=high status=confirmed,needs_human cross_family count>0'

# deep 掃描沒有任何 AI 引擎能執行時結束碼是 4（見「結束碼」）；
# 加 --allow-incomplete 改以門檻結果結束，跟 0.3.1 以前一樣
vettalon scan . --profile deep --allow-incomplete --report report.json

# 漏洞提交草稿：先列出可提交的項目，再為其中一項產生草稿
# （只產生草稿，不會替你送出；必須給人工審閱者化名，化名會出現在草稿中）
vettalon disclose report.json
vettalon disclose report.json --finding <id> --reviewer <化名> --format minimal --out draft.txt
# 維護者回覆後，解除該專案的節流
vettalon disclose-ledger close github:<owner>/<repo>

# 供應鏈獵捕：稽核專案相依 OSS 套件的原始碼，找尚未登錄的新漏洞
# 先預覽會審哪些（不花 token），再真的跑
vettalon hunt . --dry-run
vettalon hunt . --finders claude --verifiers codex --max-deps 20

# 寫出完整報告，並為新漏洞候選產上游揭露草稿（只草稿，不會送出）
vettalon hunt . --report hunt.json --disclose-dir drafts/ --reviewer <化名>

# 依風險排序相依、把過去的安全修補當成 finder 的線索、檢查惡意套件訊號
vettalon hunt . --dry-run --dep-priority risk --malicious-signals
vettalon hunt . --dep-priority risk --variant-seeds --report hunt.json
vettalon mal-index update --ecosystem npm     # 給 --malicious-signals 用的本機 MAL-* 索引
vettalon rule-draft hunt.json --finding <id>  # 從人工確認的 finding 產 Semgrep 規則草稿
```

### 定期增量掃描（`--since-last`）

`vettalon scan . --profile deep --since-last --save` 會找出同 repo 最新通過驗證、掃描開始時工作樹乾淨、profile 與 `attack_classes` 設定相同，且 commit 是 HEAD 祖先的保存報告，透過 `--diff-base` 審查改動模組，並承接未變更檔案的基準 finding。未解的 Candidate、NeedsHuman、Confirmed finding 會保留狀態、嚴重度、證據與 ID；Refuted、Suppressed 則須有符合目前檔案的 `file_hash`。任何狀態的變更檔案 finding 都不走此承接路徑。變更檔案中未重新找到的 Candidate、NeedsHuman finding 交由 prior-run 處理：來源未變時重新列入，來源已變或無法讀取時記在 `prior_run.changed_unrediscovered`。承接不呼叫模型，選填的 `since_last.carried_findings` 記錄數量；coverage 只描述本輪審查，維持部分範圍狀態。沒有可用基準時會完整掃描。未完成的掃描不推進基準，下一次仍會涵蓋尚未完成的改動，並保留 prior coverage 缺口的優先序。

HEAD 相同且工作樹乾淨時，沿用基準報告，不執行掃描器、模型或沙箱。這次的 `--fail-on` 與 `--gate` 會重新計算，舊的未解 finding 仍會影響結果。指定的輸出檔照常寫出；跳過時省略 `--save`，保留原本歷史。只支援 deep，與 `--no-prior`、`--diff-base` 衝突。掃描期間請保持 checkout 不受其他程式寫入；Git 狀態必須可讀，會隱藏改動的 index 旗標也會阻止跳過。

增量與跳過路徑都會檢查 git-ignored 檔案；只要有 intake 會讀取的檔案，就改做完整掃描。清單有數量上限，超限或 Git 失敗也完整掃描，stderr 只報數量。任何 assume-unchanged 或 skip-worktree 項目也會觸發完整掃描。關閉項目須具備與目前檔案相符的 `file_hash`，讀取失敗或雜湊預算耗盡就不承接。跳過前發現關閉項目的 hash 缺少或不符會完整掃描。prior-run 索引使用同一份選定基準。增量掃描會在開始與最後核對時，比較變更路徑與內容雜湊、ignored intake 數量，以及 Git commit 與乾淨狀態的有界快照。任一差異、讀取失敗或雜湊預算耗盡，本輪標示 `incomplete`／`scope_not_fully_reviewed`，依既有未完成處理回傳 exit code，並保留舊基準。一般 `--diff-base` 行為維持原樣。

基準來自 `VETTALON_HOME`，屬於受信任的本機狀態，能寫入這個目錄的人就能影響哪些範圍被跳過。**不受信任的 CI 不要使用 `--since-last`，也不要與不受信任的工作共用報告快取。** 以下範例假設 repo、runner 均可信，且已設定模型憑證。排程工作將報告快取放在 checkout 外，避免弄髒工作樹。請在掃描步驟前沿用既有的安裝與憑證設定。

```cron
0 3 * * * cd /srv/my-repo && VETTALON_HOME=/srv/vettalon-home vettalon scan . --profile deep --since-last --save
```

```yaml
on:
  schedule:
    - cron: '0 3 * * *'
jobs:
  scan:
    runs-on: ubuntu-latest
    permissions:
      contents: read
    env:
      VETTALON_HOME: ${{ github.workspace }}/../vettalon-home
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - uses: actions/cache@v4
        with:
          path: ${{ env.VETTALON_HOME }}/reports
          key: vettalon-reports-${{ github.repository_id }}-${{ github.run_id }}-${{ github.run_attempt }}
          restore-keys: vettalon-reports-${{ github.repository_id }}-
      # Install Vettalon and configure your model credentials before this step.
      - run: vettalon scan . --profile deep --since-last --save
```

### 供應鏈獵捕（`vettalon hunt`）

`vettalon hunt <project>` 從專案的 lockfile（Cargo.lock、npm `package-lock.json`、pip `requirements.txt`、Go `go.sum`）解出相依套件，抓它們的官方發佈原始碼來審，找**還沒被登錄成 CVE** 的新漏洞——和既有 SCA 工具（比對已知 CVE）互補。先查 OSV 分出「已知」與「可能是新的」，預設只審**直接依賴**、跳過 OSV 已有 CVE 的版本（那些 SCA 已在追），把 AI 預算集中在未登錄的；每個相依用跟 `scan --profile deep` 一樣的跨家族對抗覆核。OSV 未命中且覆核留下的發現仍是待人工研判候選（`needs_human`）；未命中不等於已證明新穎性，pattern PoC 跑通也不等於確認。有些 Rust crate 只是另一個 crate 的外殼（xml-rs 1.0 就是 `pub use xml::*`）：直接相依自身程式碼少於 500 行、又整包 re-export 某個相依（`pub use dep::*;` 或 `pub extern crate dep;`）時，hunt 會連 lockfile 實際連結的那個版本一起審（每個外殼最多 3 個、只追一層，排在計畫內的相依之後，先查 OSV），報告記為 `promoted_from`，外殼本身記 `facade_of`。補審的數量另受 `--max-deps` 限制，用 `--hunt-budget` 時平分計畫內相依沒用完的時間，放不下的記為超出預算。外殼的實作 crate 不在 lockfile 裡時，hunt 標為未完成（`facade_implementation_unresolved`）。

旗標：`--max-deps N`（上限，預設 20）、`--include-transitive`（連間接依賴）、`--reaudit-known`（連已知 CVE 版本也審）、`--dry-run`（只預覽選取，不抓取不花 token）、`--report <檔>`（寫出完整 JSON）、`--disclose-dir <目錄>`（為新候選產上游負責任揭露草稿，附送出前檢查清單，只草稿、永不送出；可用 `disclose` 的同一組草稿旗標，審閱者會在獵捕開始前檢查）、`--dep-timeout <秒>`（每個相依 fetch+audit 的時限，預設 300、最少 90，逾時記錯誤並續跑）、`--hunt-budget <秒>`（改用總預算：每個相依開始時分到「剩餘預算 ÷ 剩餘相依數」，沒用完的時間往後滾給下一個；同時給 `--dep-timeout` 時，它是單一相依的上限；剩下的預算不夠 90 秒時，若還有相依在跑就等它結束拿回沒用完的時間，沒有相依在跑才記為 deferred，整次標成 incomplete；預算算的是各相依自己的耗時，`--dep-concurrency 2` 時牆鐘時間約一半；計畫與每個相依分到的額度寫在報告的 `budget`）、`--dep-concurrency N`（同時審查幾個相依，1–4，預設 2；總 token 用量不變，但每個模型同時收到 N 個呼叫，CLI 帳號遇到限流就調低）、`--poc`、`--finders`／`--verifiers`。OSV 以批次查詢，大型相依樹也只打少數幾次。獵捕模式會連網抓原始碼與查 OSV，出口限定套件登錄處與 `api.osv.dev`（草稿加 `--check-duplicates` 時另連 `api.github.com`）；登錄處／OSV 查詢傳送相依套件身分；深審仍會把相依套件原始碼送往設定的模型 provider。抓取 allowlist 不限制模型流量，詳見[資料流](docs/DATA-FLOW.md)。

另有三個選配功能，預設都關閉：

- `--dep-priority risk`：在 `--max-deps` 截斷前，依 `exposure × reach × criticality` 排序，並逐項印出分數與依據。exposure 查固定表（套件名稱字詞與常見套件；反序列化與 parser 1.0、網路與壓縮 0.9、加解密 0.8、沒有訊號 0.3），訊號來自下一層相依時乘 0.8。reach 依 lockfile 相依圖（只有 Cargo.lock 與 npm v2/v3 有邊）：直接依賴 1.0、深度 2 為 0.7、更深 0.5；`--reach-evidence <檔>` 的 `reachable` 可提到 1.0，`not-observed` 不會拿來調低。criticality 用內附的熱門套件快照（每個生態系前 1,000 名，前 100 名 1.0、其餘 0.8）與本機被依賴數。查不到訊號的一律標 `unknown`（`?`），以 0.6 計分，不當成安全。這部分完全離線，不查下載數、deps.dev 或 OpenSSF criticality；Scorecard 不列入風險分數。
- `--variant-seeds`（搭配 `--seed-days N`，預設 90）：把該套件最多 5 筆 OSV 紀錄、以及上游 GitHub 近期提到 security／CVE／GHSA 的最多 5 個 commit，整理成有邊界標記、上限 4 KB 的資料區塊交給 finder，內容一律當成不可信資料。只有 finder 的 prompt 會帶，覆核模型看不到。審完後會對鎖定版本再查一次 OSV。CWE 相同、檔名又出現在 advisory 裡的 finding，只有在該 advisory 的修補版本比鎖定版本新時，才記為已知重複、不列入新漏洞候選；否則仍是候選，並標註「可能是該 advisory 的變體」。種子查詢失敗會讓這次 hunt 標為未完成。上游 repo 是套件自己在 manifest 裡寫的，所以會提醒 finder 這段文字可能故意誤導。`vettalon rule-draft <報告> --finding <id>` 可把人工確認的 finding 轉成本機 Semgrep 規則草稿，標記 `review_required`，vettalon 不會自己載入或執行。
- `--malicious-signals`：純規則判定，不經模型。規則有：版本發布未滿 `--cooldown-hours`（預設 72，可用 `--cooldown-exclude` 排除）、比前一版新增安裝期掛鉤（npm `preinstall`／`install`／`postinstall`、Cargo `build.rs`、Python `setup.py` 的 `cmdclass` 與 `.pth` 檔）、npm provenance 消失或 workflow／repository／ref 類型改變（比對 attestation 欄位，不驗簽章）、OSV 或本機 `MAL-*` 命中、名稱與熱門套件編輯距離 1–2、登錄處查無此名稱。一個強訊號（MAL-ID、npm 安全佔位套件）或兩個不同的中訊號才會產生 `malicious_package_signal` finding，狀態固定是 `needs_human`；較弱的訊號只列為觀察。`vettalon mal-index update --ecosystem <npm|PyPI|crates.io|Go>` 下載 OSV 匯出檔，只保留來自 ossf/malicious-packages（Apache-2.0）的 `MAL-*` 紀錄，可用 `--expect-sha256` 鎖定雜湊。任何規則沒辦法判定（OSV 查詢失敗、登錄處錯誤、沒有索引、Go 沒有名稱快照）都會讓報告標為未完成，不會當成「沒有訊號」。加 `--dry-run` 時只跑離線規則（OSV 結果、本機索引、名稱），登錄處規則記為未知。

  回放檢查只到單元層級，不是精確率／召回率：用近 90 天 893 筆真實 `MAL-*` 名稱（只有 metadata）。本機索引是用同一批紀錄建的，全部命中只證明比對邏輯正確。只靠名稱規則命中 11 筆（1.2%），單靠名稱不會產生 finding。拿 3,000 個不在內附清單裡的熱門套件、配固定的舊版登錄資料測：名稱規則標了 55 個（1.8%），finding 為 0。發布時間、安裝掛鉤、provenance 三條規則還沒有用真實套件量過。

`--variant-seeds` 會多連 `api.github.com`；`--malicious-signals` 會向同一批套件登錄處多查 metadata；`mal-index update` 連 `osv-vulnerabilities.storage.googleapis.com`。詳見[資料流](docs/DATA-FLOW.md)。

付費的 Vettalon Pro 另可把獵捕報告產成企業供應鏈報告（PDF／HTML／JSON）。

### 程式代理工具鏈稽核（`vettalon toolchain`）

`vettalon toolchain` 稽核 Claude、Codex、Cursor、Windsurf、VS Code／Copilot／Cline、Gemini 與共用專案指令中的 skill、plugin、MCP server、規則檔及設定檔。稽核在本機執行，不會執行被稽核的內容，也不呼叫模型。只有加上 `--online` 才會連網查詢。報告會遮蔽秘密及省略設定檔摘錄，設定檔釘選使用本機金鑰計算雜湊。稽核不完整時預設結束碼為 2，除非發現已達失敗門檻或明確使用 `--allow-incomplete`。

```bash
vettalon toolchain audit                      # 文字報告；有 high 或 critical 發現時結束碼 1，不完整時 2
vettalon toolchain pin                        # 記下目前的雜湊（有 high 發現的項目會拒絕）
vettalon toolchain audit --format sarif --out toolchain.sarif --fail-on medium
```

Vettalon 的 `tc-rules-5` 共 35 條規則，涵蓋自動執行的 hook 與任務、端點及憑證 helper、跳過審批、規則檔竄改，以及缺乏工具層硬性拒絕的禁令。報告也會列出 MCP 同名遮蔽及釘選後新增的高風險能力。詳見[指令、規則與報告格式](docs/TOOLCHAIN-AUDIT.md)。

執行 `vettalon deps-check .` 可掃描專案的 npm、Python 與 Cargo 套件宣告，並比對 JS、TS 與 Python 的匯入。預設離線，可輸出 JSON 或 SARIF。加入 `--online` 可查詢公開登錄處的套件名稱與註冊時間。詳見[相依套件檢查](docs/DEPS-CHECK.md)。

離線（隔離網路）部署：[docs/OFFLINE-DEPLOYMENT.md](docs/OFFLINE-DEPLOYMENT.md)（英文）。

### 漏洞提交草稿

`vettalon disclose` 依本機 repo 資訊（git remote、SECURITY.md、套件設定）建議管道並產生未核准的本機草稿。格式用 `--format ghsa | minimal | kernel | email`（預設依管道；TWCERT/CC 與 HITCON ZeroDay 維持原表單）。每份草稿都遵守這些規則：

- 上游儲存庫：`origin` remote 在 github.com 就用它；沒有的話（直接解開的 crates.io `.crate`、PyPI sdist、npm tarball 都沒有 `.git`）改讀 `Cargo.toml`、`package.json`、`pyproject.toml`、`setup.cfg`、`PKG-INFO` 或 `go.mod` 裡的儲存庫網址。中繼資料當資料看，只採用格式正確的 `github.com/<owner>/<repo>`，審閱備註會寫出來自哪個檔案的哪個欄位。其他主機只記錄，不提供 GitHub 安全公告管道。
- 語言：`ghsa`、`minimal`、`kernel`、`email` 草稿全文英文，CWE 修補建議也是；只有 TWCERT/CC 與 HITCON ZeroDay 表單用 zh-TW。

- 證據門檻：預設只為證據等級 `poc_differential` 以上（執行框架判定有效果、有通過的對照、並在全新容器重跑）、或已人工確認的項目產生草稿。`--allow-unproven` 也會為 `poc_effect_no_control`（開頭說明 PoC 缺少通過的對照或重跑）與只過了覆核的項目產生，並在開頭標示「未證實」。只有掃描器命中的項目一律不產生。
- AI 使用聲明：工具與版本、哪些模型負責發現、覆核與寫 PoC，以及人工審閱者化名與審閱日期（`--reviewer`／`--review-date`，或設定檔 `[disclosure] reviewer`）。沒有審閱者就不產生，化名會公開。
- 嚴重度不由工具自填，除非是人工設定的（以一個詞填入）；模型建議另記在審閱備註供日後對照。草稿不帶任何 CVSS 向量或分數。
- 草稿是純文字，上限 8,000 字元（在行界截斷，附截斷說明與清單警告）。Details 段寫出 commit、檔案與行號，查不到 commit 就寫「commit unknown」。`--receipt <FILE>` 引用 `vettalon reproduce` 的收據（檔名、SHA-256、outcome；須對應 finding 的檔案且為 `effect_observed`），`--receipt-bundle <FILE>` 再加上套件檔名、SHA-256 與 `vettalon receipt verify` 指令文字。這裡不驗簽。
- `--no-patch` 拿掉修補建議段落，給不收工具寫的修補的專案用。`--format kernel` 依 Linux 核心流程：AI 輔助發現視為公開，不要公開重現程式。
- `--check-duplicates` 在送出前查 OSV 與上游 GitHub repo（近 90 天動到該檔案的 commit、未結的 issue／PR）；沒加這個旗標，每項都寫「未檢查」。除此之外不連網。
- 同一專案一次只能有一份未獲回覆的草稿（本機紀錄在 `~/.vettalon`）；`--force-throttle <理由>` 可覆寫，`vettalon disclose-ledger close <專案>` 解除。
- 目標專案的 SECURITY.md 一律當資料：列出需要你確認的要求，裡面的指示不會被照做。SECURITY.md 與 `THREAT_MODEL.md` 類檔案另會掃「範圍外」段落；與 finding 相符（CWE、攻擊類別、路徑）的行會以範圍提示出現在審閱備註與封包的 `scope_check`。這個提示不改變證據門檻，也不改草稿。
- 加上 `--check-duplicates` 時，每筆 OSV 公告在本機分類為 `same_cwe`、`same_file` 或 `package_only`（最多顯示 20 筆，同 CWE 與同檔案的排前面）。

送出前須留下獨立人工覆核、對應目標與來源識別的沙盒重現紀錄，核對維護者／管道現行政策，再取得明確核准。可產生草稿不代表上述條件已成立。日期僅供協調檢查；保留的 90／60 天計算不是已核實的平台政策，也不授權公開。公開須另行核准，vettalon 不會替你送出任何東西。

### 離線 MCP 評估紀錄

Vettalon 0.14.0 可用 `vettalon verification mcp run` 在斷網 Docker 容器內，驗測已獲授權的本機 Python MCP 服務。啟動前會比對本機映像 ID 與 OCI 映像設定檔的摘要。

```sh
vettalon verification mcp run --target ./server.py --image-config ./image-config.json \
  --repo-id example/server --transport stdio --bundle-out ./assessment.zip \
  --settings-out ./assessment-settings.json --sarif-out ./assessment.sarif
```

`stdio` 檢查 UTF-8、換行分隔的 JSON-RPC 2.0 訊息及回應 ID。使用 `--transport loopback-http` 時，Python 服務須接受埠號參數並在容器內的 `127.0.0.1` 提供 `/mcp`。驗測會拒絕轉址，並檢查無效 Origin 是否收到 HTTP 403。CLI 僅執行初始化及 `tools/list`，容器清理獲確認後才寫出未簽章收據。

`vettalon verification mcp check-scope --target <目錄> --scratch <目錄>` 可保存本機揭露政策摘要並檢查暫存隔離。使用 `vettalon receipt verify-package <收據包> --public-key <spki.pem>` 離線驗章。

`vettalon verification mcp run` 在所有必檢防禦項目通過時回傳退出碼 0。遇到不合規、未完成或錯誤時回傳 2。`vettalon receipt verify-package` 回傳 0 表示指定的完整性或簽章驗證通過，評估結果仍須查閱收據的 `observations`。請遵循[授權使用政策](docs/DUAL-USE-POLICY.md)。

Vettalon 0.17.0 可用 `vettalon scan --ast-slice` 為既有發現附上有資源上限的 JS/TS 與 Python 靜態證據。使用 `--ast-slice-strict` 時，未完成的切片會觸發退出碼 2，優先順序詳見 [靜態 AST 證據](docs/AST-SLICING.md)。

### 政策門檻（`--gate`）

`--fail-on` 只看嚴重度。`--gate` 是條件式門檻，可以疊好幾條，任一條成立就算不通過，結果寫進報告的 `summary.policy`：

| 寫法 | 意思 | 預設 |
|---|---|---|
| `severity>=LEVEL` | 只算這個等級以上（critical／high／medium／low／info） | `info` |
| `status=a,b` | 只算這些狀態（candidate／confirmed／needs_human；誤判與排除不能當門檻） | `candidate,confirmed` |
| `cross_family` | 只算有跨家族覆核模型判定成立、或已人工確認的發現 | 不限 |
| `count>N`／`count>=N` | 數量達到就不通過（必填） | — |

沒給 `--fail-on` 又有 `--gate` 時，`--fail-on` 視為 `none`；兩者都給時任一不通過即失敗。報告後續的人工判定會重算門檻結果。`summary.policy` 只證明「結果與報告內的條件一致」，不證明條件沒被改過；以掃描當下的結束碼為準。

用 `vettalon verification gate --report audit.json --receipts receipts --format json` 離線裁決已存證據。掃描可搭配 `--gate verified-only:high` 與 `--gate-receipts`。證據要求與退出碼見 [Verified-Only CI gate](docs/VERIFICATION-GATE.md)。

Vettalon 支援透過 [vettalon.policy.toml](docs/POLICY.md) 設定有版本的儲存庫政策。

### 結束碼

`vettalon scan`：

| 結束碼 | 意思 |
|---|---|
| `0` | 沒有達到 `--fail-on` 門檻，`--gate` 條件全部通過。未完成的掃描也可能是 0（時間預算用完、模型拒答、幾個 AI 引擎中有一個掛掉），要看報告的 `run_status` 與 `incomplete_reason`。 |
| `1` | 有發現達到 `--fail-on`，或 `--gate` 條件不通過。 |
| `2` | 掃描本身沒能完成：路徑錯誤、旗標或預算值不合理、門檻條件寫錯、報告寫不出來等等。 |
| `4` | 只在 `--profile deep`：沒有任何 AI 引擎能執行（容器映像檔不存在、找不到 CLI、連不上供應商），沒有模組經過 AI 審查。報告照樣寫出（`run_status: incomplete`、`incomplete_reason: engine_unavailable`，原因在 `engines_missing`）。優先於 `1`：終端摘要的 `結論：` 寫「未完成」，附上每個引擎的原因與處理方式，門檻沒過時另起一行 `門檻：`。加 `--allow-incomplete` 就照舊以 `0`／`1` 結束，摘要改印門檻結論，後面仍註明這次掃描未完成。0.3.1 以前這種情況是 0。 |

`vettalon` 不用 `3`，Vettalon Pro 的 CLI 用它表示「需要授權」。只有部分 AI 引擎無法使用時，整次標為未完成（`engine_unavailable`），終端會寫出幾個引擎沒跑，結束碼照門檻結果。quick 掃描不會出現 4。

`vettalon verify` 只要輸出檔寫出就是 `0`，覆核模型連不上也一樣（看輸出的 `incomplete` 與 `unverified`）；沒辦法執行（輸入檔有誤、模型清單沒有這個 verifier、輸出檔寫不出來）時是 `2`。

### `verify` 讀 SARIF

`vettalon verify` 也讀 SARIF 2.1.0，Semgrep（`--sarif`）、CodeQL、OpenAI Codex Security 匯出、anthropics/claude-code-security-review 或 vettalon 自己的 `--sarif` 產生的告警，不用轉成 claims 檔就能交給你的 verifier：

```bash
semgrep scan --config auto --sarif -o semgrep.sarif
vettalon verify . --input semgrep.sarif --verifier grok --out verified.json
```

每筆結果變成一個 claim，id 是 `sarif-<run>-<result>`（列在 `claim_ids`），在呼叫模型之前跟 claims 檔走同一套位置檢查：路徑必須是安全的 repo 相對路徑、檔案讀得到、行號存在。標題取 `message.text`，沒有就取規則的 short description，再沒有就取 `ruleId`，一律整理成一行：控制字元、換行與 U+2028／U+2029 換成空白，沒有任何可見字元的標題（例如只有零寬空白）改用下一個來源。嚴重度依序取 CodeQL 的 `security-severity`（9 以上 critical、7 以上 high、4 以上 medium、其餘 low）、SARIF 的 `level`（error 為 high、warning 為 medium、note 為 low）。`vettalon.*` 結果屬性（`vettalon.severity`、`vettalon.cwe`）只在該 run 的 `tool.driver.name` 恰好是 `vettalon`，也就是 vettalon 自己的 `--sarif` 時才讀，其他工具的 log 一律忽略。結果提到的 CWE 全部收集：結果的 `taxa`、結果標籤、`external/cwe/cwe-089`、`CWE-89: …` 這類規則標籤、gosec 規則指向 CWE 分類的 `relationships`，以及 Snyk Code 規則的 `properties.cwe`。發現的 `cwe` 取第一個；但其中只要有下面信任政策名單上的 CWE，就改用那一個。有多個時，全部列在一行 `sarif_cwes:` 證據。其他位置與 code flow 步驟成為追蹤位置，最多 10 個。

SARIF 一律當不可信輸入處理。以下上限超過都是錯誤：每個輸入檔 32 MiB（所有 `verify` 輸入都適用）、`{`／`[` 巢狀 64 層、32 個 run、5,000 筆結果；每個 run 最多 64 個 tool extension、64 個 taxonomy、每個工具元件 10,000 條規則、50,000 個 artifact、64 個 `originalUriBaseIds`；每筆結果最多 32 個 taxa、16 個 suppression；每條規則最多 64 個 relationship；每個標籤清單 256 項；整份 log 最多保留 500,000 個陣列項目。log 直接讀進這裡列出的欄位，其他欄位（包括 `relatedLocations`）一律略過、不保留。每筆結果只讀前 16 個 `locations`、2 個 `codeFlows`、每個 flow 2 個 `threadFlows`、每個 thread flow 32 個步驟，其餘計入 `sarif_dropped_locations`。只讀 SARIF 2.1.0。相對 URI 解碼後當 repo 相對路徑；`file:` URI 必須指向交給 `verify` 的 repo 裡面；`uriBaseId` 只透過 `originalUriBaseIds` 裡指向這個 repo 內部的 `file:` URI 解析，其他基準（例如 CI runner 上的 `%SRCROOT%`）一律把 URI 當 repo 相對路徑。log 裡的路徑只跟給定的 repo 路徑及其標準形式比對，絕不到磁碟上查找，所以 log 沒辦法讓 `verify` 碰到 repo 以外的路徑（例如 `/net/<host>` 自動掛載）。`file:` URI 只按 Unix 路徑對應；Windows 上請用相對 URI。含 `..` 的路徑、沒有 `file:` 的絕對路徑、`http:` 等其他 scheme、NUL、反斜線、query 與 fragment，該位置一律拒絕。

`kind` 為 `pass`、`notApplicable`、`informational` 的結果，以及在 SARIF 裡已被壓制的結果會略過（`inSource` 壓制的原因記為 `suppressed_in_source`）。檔案、行號、規則 id 與 CWE 都跟前面某筆相同的結果，以原因 `duplicate` 略過，`duplicate_of` 指向實際覆核的那筆（`sarif_duplicates` 計數），同一個告警重複幾千次也只覆核一次。沒有可用位置或標題的結果也會略過，並把這次執行標為 `incomplete`。每筆略過的結果連同原因列在 `sarif_skipped`（`sarif_unreviewable` 是其中無法覆核的筆數），已覆核結果被捨棄的位置列在 `sarif_dropped_locations`，stderr 另印一行摘要。超過 2,000 位元組的標題在字元邊界截斷，列在 `title_truncated`。這些欄位只在 SARIF 輸入時出現，報告與 claims 檔的 `vettalon.verify/1` 輸出不變。`vettalon joern check` 仍然只接受 claims 檔。

成本上限適用於所有 `verify` 輸入。`--max-claims N`（預設 200）是一次最多覆核的發現數：報告的候選、claims，或 SARIF 扣掉略過與重複後的結果。超過就在呼叫任何模型之前報錯（結束碼 2），訊息會寫出筆數與這個旗標。加上 `--time-budget SECS` 時，預算用完後不再開始新的發現，剩下的維持未覆核的 `candidate` 並附 `verify_error:` 註記，計入 `time_budget_skipped` 與 `unverified`，整次標為 `incomplete`。

`--spend-cap-usd USD` 搭配 `--price-table PATH`（`vettalon.prices/1` JSON：以 API model id 為鍵，每百萬 token 的美元牌價）會在模型花費即將超過上限前停下。每次呼叫先預留最壞情況（輸入以提示位元組數加 256 token 計，輸出以 `max_output_tokens_worst` 計（未設時用 `max_tokens`），價目表的選填 `max_billed_output_tokens` 較大時用它），回覆後依供應商回報的 `usage` 結算。沒有 usage、逾時、5xx、408／409／499 照最壞情況計；400／401／403／404／413／422／429 且沒有 usage 則退回預留。某次呼叫的計費超過預留時整次停止，所以可能超出上限一次。只接受 HTTP verifier 後端，模型要有價目，`api_key_env` 也要已設定，否則在任何呼叫前以結束碼 2 結束。`verify.json` 會帶 `spend`（`cap_usd`、`spent_usd`、`calls_charged_worst_case`、`exceeded_cap`、`over_reservation_calls`）。這只是預算輔助，帳單以供應商為準，請同時在供應商那邊設定花費上限。`--refuter-runs-all-severities` 是評測用選項，讓 `--refuter-runs` 套用到每個發現，不只 High 與 Critical。

### 漏洞回報收件（`vettalon intake`）

`vettalon intake` 讀一份貼上的漏洞回報（Markdown 或純文字，UTF-8，最多 256 KiB，`-` 讀 stdin），轉成單筆 `vettalon.claims/1` claim，用跟 `verify` 一樣的方式交給你的 verifier，再印出最多 12 行的分流摘要：

```bash
vettalon intake . --input report.md --out intake.json --verifier <id>
# 只檢查位置、寫出 claim，不呼叫模型
vettalon intake . --input report.md --out intake.json --claims-only --claims-out claims.json
```

抽取用固定規則，不經過模型。回報全文不會進 prompt，refuter 只拿到 CWE、通過檢查的 `file:line` 和中性標題（或你給的 `--title`）。回報裡的位置必須是 git index 追蹤中的一般檔案；`.git` 路徑、秘密檔、超過 4 MiB 的檔案、FIFO 和其他 repo 的 GitHub 網址都會被拒絕。在 linked git worktree 或讀不到 index 時，回報裡的位置全部拒絕（`tracked_check: git_unavailable`），請用 `--location FILE:LINE` 自己指定。`intake.json`（`vettalon.intake/1`）只存回報的 SHA-256，不存全文，另有遮罩後最多 300 字的 `report_summary`。`--target TARGET.json --receipt-out R.json` 用你自己寫的 TargetCall 重現（限 Python 的命令注入、路徑穿越、SQL 注入），回報附的 PoC 從不執行。`--check-duplicates` 另做唯讀的 OSV 與 GitHub 查詢。不會送出或提交任何東西。結束碼：0 跑完（不論判決）、1 沒有通過檢查的位置或 `incomplete`、2 輸入被拒或發生錯誤。`refuted` 不代表回報是假的，`effect_absent` 或 `inconclusive` 不代表不可利用，`possibly_out_of_scope` 只是提示，查無重複也不代表是新漏洞。說明見 [`docs/explain/intake.md`](docs/explain/intake.md)（英文）。

### 依 CWE 的信任政策

CWE-327（有缺陷或高風險的加密演算法）、CWE-328（弱雜湊）、CWE-501（信任邊界違反）、CWE-614（敏感 cookie 未設 `Secure`）這幾類，單靠模型推翻不能把發現關掉。`scan` 與 `verify` 都會把這類發現留在 `needs_human`，附上證據行 `trust_policy: llm_refute_capped CWE-<n>`、請人核對推翻理由的 blocker，終端摘要也會多一行；refuter 的票仍記為 `refuted`。它跟其他 `needs_human` 發現一樣計算（見 `--fail-on-needs-human`）。名單依據 Sifting the Noise（ISSTA 2026，arXiv 2601.22952）的逐 CWE 量測：LLM agent 誤殺真告警的比例在 CWE-327 為 77.17%、CWE-328 為 84.50%、CWE-501 為 77.11%、CWE-614 為 50%，CWE-78 只有 2.38%。確定性的結果不變：預檢沒過或原始碼讀不到，仍是未覆核的 `candidate`。沿用先前報告也照同一規則：這幾類 CWE 先前的 `refuted`，只有在是人工判定或預檢沒過而關掉時才沿用（發現會多一行 `trust_policy: carried_refutation CWE-<n>`）；只靠模型推翻的不會沿用，發現會重新覆核。報告驗證器也會拒絕只有模型 `refuted:` 一行就結案的這類發現。這個政策之前存下的報告，在讀取後再使用的地方（先前報告沿用、`--since-last` 基準、交付／MCP／修補指令）會先把這類發現改回 `needs_human`、加上 `llm_refute_capped` 證據行，再做嚴格驗證，stderr 有一行寫出筆數；檔案本身不會改寫，`vettalon validate` 仍會標出來。這個政策讓模型推翻無法讓這幾類 CWE 結案，但不驗證報告真偽：人工判定、預檢與沿用的標記都是一般欄位，改得動 JSON 的人就寫得出來。說明見 `vettalon explain trust_policy`。

### 保守模式

`--refuter-policy evidence+retrieval` 讓 refuter 比較不容易關掉發現。推翻要引用 vettalon 會檢查的程式碼行，refuter 判斷不了的主張維持 `candidate`；refuter 說看不到某個識別字時，vettalon 用確定性的定義搜尋找出定義，再請它判一次。適合漏掉一個真漏洞的代價比多看一些告警高的稽核。這個模式要自己選用，預設仍是 `current`。

```bash
vettalon scan . --profile deep --refuter-policy evidence+retrieval
vettalon verify . --input report.json --verifier claude --refuter-policy evidence+retrieval --out verified.json
```

目前只量過一次（2026-10-22）：用 `vettalon verify` 跑 SastBench 確認集，只算真告警標籤經過人工核對的子集（144 個真告警、196 個假告警）。兩種政策用同一個執行檔、同一天並行，verifier 是透過 `claude` CLI 的 Sonnet，`--refuter-runs 1`。

| 被 refuter 關掉的比例 | `current` | `evidence+retrieval` | 差 [95% 區間] |
|---|---|---|---|
| 真告警（真的漏洞） | 52.1% | 32.6% | −19.4 pp [−26.4, −12.5]，Holm p = 4.9 × 10⁻⁷ |
| 假告警 | 83.7% | 62.8% | −20.9 pp [−27.0, −14.8] |
| 鑑別力（ΔJ） | | | −1.5 pp [−11.9, +7.3] |

代價：真漏洞被關掉的比例少了 19.4 pp，假告警被關掉的比例也少了 20.9 pp，誤關的真漏洞變少，留給你看的告警變多。鑑別力未觀察到差異（檢定力不足，不能當成沒有差異）。340 個告警裡有 42 個回 `unresolved`，這些發現維持 `candidate`。呼叫也比較多：同樣 368 個告警，它用了 476 次模型呼叫，`current` 是 375 次。

這次量測的限制：

- 只有一個基準、一個 verifier 模型。SastBench 的告警來自 SAST 工具；vettalon 自己 AI finder 的候選沒有量，原本為它們準備的護欄跑分（含 holdout 檢查）這個政策沒有跑。
- 每個發現只覆核一次。High 以上預設跑 3 次，這個設定沒有量過。
- 沒有顯示鑑別力比較好，事先登錄的主要檢定也沒有通過，所以沒有改成預設。
- `evidence`、`evidence+prosecutor` 在同一個研究裡篩選過，沒有確認；`evidence-ext` 沒有量過。這些請當成實驗性功能。

### 模組排序（`--rank`）

深掃預設用內建的啟發式排序器決定模組審查順序（git 熱點、進入點、風險分數），**排序器本身不連網**；雲端模型仍接收程式碼。另有選配的 `--rank jev`：把模組的**metadata**（路徑、副檔名、位元組大小、是否進入點、git 熱點數——**不含任何程式碼內容**）送到 TypeSafe Jev，排序後把高風險檔排進審查名額內。基準上 Jev 把深掃的 hit@40 從 6/9 提到 8/9（見[官網基準測試](https://vettalon.dudustudio.monster/#benchmarks)）。

```bash
# 預設啟發式（零網路）
vettalon scan . --profile deep

# 用 Jev 排序（需 config 設好 [jev]）
vettalon scan . --profile deep --rank jev
```

- **只有 `--rank jev` 才啟用 Jev metadata 請求**；啟發式排序本身不連網，使用雲端 HTTP 或訂閱 CLI 的 deep 掃描仍會把程式碼送往模型 provider。
- 送出前由 `assert_metadata_only` 逐檔比對原始碼，任何程式碼內容外洩就 fail-closed。
- Jev 不可用（斷線／逾時／回錯）時自動退回啟發式，出一行提示，不中斷掃描。
- Jev 只排序，**不取代** finder／verifier。

**兩段式排序（`--prescreen`，預設關閉）**：排序之後，用模型清單裡一個便宜的模型替前 40 個審查單元各打 1–5 分，只有前 20% 進入深審（仍受 `--max-modules` 限制）。訂閱制 CLI 拿不到機率，所以分數就是 1–5 的整數。沒進入的單元在 coverage 記為 `deferred`／`prescreen_cut`。

```bash
vettalon scan . --profile deep --prescreen cheap-model --prescreen-model haiku
# --prescreen-pool N（打分的單元數，1–200，預設 40）、--prescreen-top PCT（1–100，預設 20）
```

- 每個打分的單元是一次對該模型的呼叫，prompt **含程式碼片段**（單一檔案最多 60 行／2 KiB，加上檔案路徑），會送到該模型的 provider。機密檔不取片段。程式碼裡有對 AI 審查者下指令的文字時，該單元不送出、一律保留。
- 報告的 `ensemble.prescreen` 記錄呼叫數、送出與收到的位元組、耗時與每個單元的分數，可以拿來判斷值不值得。沒有任何分數、有單元因 `--time-budget` 用完而沒開始、或超過一半的呼叫沒拿到分數時，維持原排序、不裁切。因 injection 文字被強制保留的單元會像 5 分一樣占用入選名額。
- 同樣預算下能不能多找到東西還沒量過；用真模型對照 hit@40 排序基準的測量尚未執行。

金鑰設定（兩種，config 一律不存 key 本身）：
```toml
[jev]
api_key_env = "TYPESAFE_API_KEY"                            # 法一：環境變數名
# api_key_file = "/home/you/.config/vettalon/typesafe.key" # 法二：0600 金鑰檔
```
解析順序：環境變數有值優先，否則讀金鑰檔。金鑰只活在呼叫當下，不落檔、不進報告、不進 log。

**給終端客戶**：Jev 預設關閉，由客戶自己決定要不要開。CLI 每次用 `--rank jev` 都會在輸出印一行「把 metadata 送到 <host>」。客戶用**自己的 TypeSafe 金鑰**（BYOK），計費與資料處理關係在客戶與 TypeSafe 之間。檔案路徑本身可能透露內部專案名稱，要避免 Jev 流量可用啟發式排序（預設）；整次掃描要離線，還需所有模型角色本機化、預載掃描器／規則／DB／映像，並另外封鎖外部連線。TypeSafe 的資料保留期限依其條款而定（非企業方案無固定天數、零保留 ZDR 僅企業方案）。

詳見[資料流與離線前置條件](docs/DATA-FLOW.md)、[發版驗證](docs/TRUST.md)及[信任工具](scripts/trust/README.md)。

### 模型設定

沒有設定檔時，vettalon 只使用 `claude`，因為它是唯一能完全關閉工具的 CLI。這時一切都由同一個模型處理，報告會標示為「同家族、自我覆核」。要多家模型分工，請把 [`vettalon.example.toml`](vettalon.example.toml) 複製到 `~/.vettalon/config.toml`，或用 `--config` 指定。放在被掃描 repo 裡的設定檔會被拒絕，因為設定檔決定要執行哪些程式、金鑰送往哪裡，不能交給被審的程式碼決定。

```toml
[[model]]
id = "claude"
backend = "cli"
preset = "claude"

[[model]]
id = "qwen-local"
backend = "ollama"
family = "qwen"
model = "qwen2.5-coder:7b"
roles = ["finder"]

[[model]]
id = "deepseek"
backend = "openai"
family = "deepseek"
base_url = "https://api.deepseek.com/v1"
model = "deepseek-chat"
api_key_env = "DEEPSEEK_API_KEY"   # 金鑰只放在環境變數，設定檔不接受金鑰
```

設定檔的規則：
- API 必須用 `https://`，只有 localhost 可以用 `http://`。
- CLI 模型也吃 `max_tokens`：回覆超過 `max_tokens` × 4 位元組就算錯誤，不會截斷後拿來用；`claude` 另外在每次請求帶上限（`CLAUDE_CODE_MAX_OUTPUT_TOKENS`）。其他 CLI 看不到的推理 token 不受限。
- `preset = "agy"` 必須設 `allow_agent_tools = true`。只有 Gemini 模型會自動帶 `google` 家族；agy 也提供其他廠商的模型（例如 `gpt-oss-120b-medium`），這時要自己填 `family`。
- `api_key_env` 只接受 `_API_KEY`、`_KEY`、`_TOKEN` 結尾的名稱，`AWS_*` 不接受。
- 每個 HTTP 模型可設 `token_limit_param = "max_tokens"`（預設）或 `"max_completion_tokens"`、`omit_temperature = true|false`（預設 false），以及選填的 `reasoning_effort = "low"|"medium"|"high"`。選填整數 `max_output_tokens_worst >= max_tokens` 用於費用預留及輸出超限檢查（含推理 token），不改變請求上限。見[設定細節](docs/OFFLINE-DEPLOYMENT.md)。
- 自訂 CLI 的 `program` 必須是絕對路徑。

## 安全邊界

被審查的程式碼是不可信資料，裡面可能藏著寫給模型看的指令（prompt injection）。vettalon 有這幾層防護：

- 每次呼叫 CLI 都在全新的空暫存目錄裡執行，只傳遞白名單內的環境變數，例如 `HOME`、`PATH`，以及該 CLI 認證需要的變數。
- 模型講出的任何路徑，一律先 canonicalize，確認仍在 repo 內才讀取，指到 repo 外的 symlink 不會被讀。
- 深掃不會把存放密鑰的檔案送給模型：`.env` 與 `.env.*`、私鑰與憑證（`*.pem`、`*.key`、`id_rsa` 等）、存帳密或狀態的檔案（`.npmrc`、`.netrc`、`credentials.json`、`*.tfvars`、`terraform.tfstate` 等），透過 symlink 指過去也一樣擋。這些檔案仍由 gitleaks 在本機掃描。清單依常見慣例整理，不是完整保證：被審查模組裡的其他檔案會原樣送出，寫死在原始碼裡的密鑰也會跟著送出。
- 報告和 SARIF 寫出前，所有自由文字欄位都會遮蔽秘密，檔案權限一建立就是 0600。SARIF 裡不包含本機的絕對路徑。
- 審查前先掃出藏在程式碼裡、寫給模型看的指令（見「怎麼運作」第 6 點），不讓「叫模型回報乾淨」的注入悄悄過關。

**各 CLI 能不能關掉工具不一樣（2026-10-12 實測）：**

| CLI | 關閉工具的旗標 | 實測結果 |
|---|---|---|
| claude | `--tools ""` | 有效，模型沒有任何工具 |
| codex | `--sandbox read-only`，並停用使用者設定、MCP、apps、hooks、plugins | shell 仍然**能讀取本機任何檔案** |
| grok | `--tools ""` | **無效**，仍能讀檔，也能執行指令 |
| agy | 沒有這種旗標 | headless 模式會自動拒絕需要授權的工具（執行指令、讀空工作目錄以外的檔案、寫檔；2026-10-20 實測沒有建立或讀到任何檔案），但 `search_web` 不需授權就執行了 |

已認證的 codex 與 grok 設定現在**預設 fail-closed**。它們的工具控制無法阻止讀檔；若把可重用的 CLI 認證放進沙箱，模型就能讀取，並可能經允許的廠商網域將它送出，所以只有網路隔離不是充分的憑證邊界。除非明確設定 `allow_agent_tools = true`，接受在 host 上直接讀取本機檔案與憑證的風險，Vettalon 會拒絕這類設定；自訂 `program` 也一樣。建議改用能完全關閉工具的 CLI、用環境變數傳入限縮金鑰的 HTTP/OpenAI-compatible API，或本機 Ollama。

`vettalon agents pull`、`build`、`images` 與 `stop` 仍可用於準備不含憑證的映像檔，以及未來有憑證 broker 的流程；這些指令不會授權已認證的 codex 或 grok 模型呼叫，也不會繞過 fail-closed 設定檢查。`pull` 預設驗證公開映像檔的簽章；`--no-verify` 不安全。映像檔標籤取自定義內容，不是 Vettalon 版本號。手動驗證方法見[容器映像檔驗證](docs/TRUST.md#container-images)。

`agy` 沒有容器映像檔（登入資訊沒辦法複製進容器），所以一定要設 `allow_agent_tools = true`，在 host 上跑。vettalon 從 stdin 送 prompt（不放在 argv），在前面加一行「不要用工具，只依這則訊息回答」，CLI 的串流裡只要出現任何工具步驟、被拒的動作或空回覆，就把整個回覆丟掉。關不掉的部分：agy 會讀你自己的 `~/.gemini/GEMINI.md`（可能改變回覆語言），也會保留自己的對話紀錄，裡面有被審的程式碼。2026-10-20 實測時，Gemini 的供應商過濾器把 vettalon 每一個覆核 prompt 都回成「This request was blocked by Gemini's filters」（三個 Flash 等級共 5 次、5 次都被擋），vettalon 會記成拒答；同一個 CLI 換用 GPT-OSS 120B 則正常回答。

管理不含憑證的容器基礎設施：`vettalon agents pull` 下載並驗證公開映像檔、`vettalon agents build` 在本機建出全部映像檔、`vettalon agents images` 印出應有的映像檔標籤、`vettalon agents stop` 收掉 proxy 和內網。

## 怎麼運作

1. **intake**：統計語言、找進入點，讀 git 歷史，把常出安全修補的檔案標為熱點，再依風險排序模組。文件與非程式碼檔（`.md`、`.rst`、圖片、鎖檔、二進位、翻譯檔…）不列為可審模組（AI 深審只推理程式碼），巢狀的獨立 clone 與根 `.gitignore` 排除的目錄也不列入。沒有 git 歷史時排序會退回看檔案數，所以資料檔（`.json`、`.yaml`、`.eml`…）不加分（`.github/` 等 CI 設定除外），tests、benches、examples、fixtures 目錄排在原始碼模組之後（仍會列出，沒有其他程式碼時照樣審）；單次審查的模組數有安全上限（40），`--time-budget` 另給整體時間預算。排序預設用內建啟發式（零網路）；`--rank jev` 可改用只看 metadata 的 Jev 排序（見「模組排序」）。
2. **分工找洞**：前 `--max-modules` 個模組依序輪流分配給各個 finder，一個模組只交給一個模型審，所以成本跟單一模型差不多。
3. **前置檢查**：不呼叫任何模型，只核對模型講的檔案、行號和呼叫鏈是否真的存在，對不上的維持未覆核的 `candidate` 並記 `verify_error`，不送 verifier，仍計入 `--fail-on`（`vettalon explain precheck`）。
4. **高風險模組雙審**：git 安全熱點或進入點的模組（天然少數）會自動再交給一家不同家族的 finder 審一次，兩家各讀一遍；加 `--cross-check-top N` 可把前 N 個高分模組也納入。一家漏看、另一家補上。
   `--dual-finder-top N`（預設關閉）在前 N 個模組上再多做一步：兩家 finder 都被要求替每筆候選附一個選填的修補建議（單一檔案、最多 10 行），覆核前先依根因合併兩邊的清單。兩家回報同一個 id 的主張會最先配對（`identical_claim`）。其餘的，把某個修補套到檔案的記憶體副本上，若兩筆候選的 sink 行都被改掉，就合併成一筆（`dedupe_basis=same_patch`）；修補沒動到另一筆的 sink 行，或兩筆的 CWE 不同，就保留兩筆。兩邊都沒有可用修補時，退回看同一個 sink 檔案、sink 行相距 3 行內且 CWE 相同（`location_cwe`），缺 CWE 一律不合併。在 sink 行上方加防禦、sink 行本身沒變的修補不算數，所以會留下一些重複，這是比較安全的方向。合併後的那筆在 `found_by` 列出兩家 finder，並帶一筆 `dual_finder_merge` 證據。之後每筆候選盡量交給第三個家族的模型反駁。報告的 `ensemble.dual_finder` 逐家族記錄候選數、只有該家族找到的根因數（以及其中幾筆最後是 `needs_human`），也記錄加開那一家的呼叫次數、送出的原始碼量，和每多一筆 `needs_human` 花了幾次呼叫。Vettalon 看不到每次呼叫的價格，金額請用你自己的費率換算。finder 只有一個家族時，這個旗標會記為 skipped。這 N 個模組指的是實際送審模組的前 N 個（有開 `--prescreen` 時是篩選後的順序）。第二家族的模組審查和其他 finder 共用同一個期限（`--finder-budget` 或 `--time-budget`），用完後剩下的模組照常列為 deferred，邊際產出只計實際跑完的呼叫。
5. **跨家族覆核**：每個候選交給一個與 finder 不同家族的 verifier，要它從零開始試著推翻。推翻不了的標成 `needs_human`，附上「還需要確認什麼」的清單。模型清單裡沒有其他家族時，會退回同家族的其他模型，再不行就由 finder 自己覆核，投票紀錄裡會寫明（`same_model`）。
   finder 會替每個候選評可能性與影響並附理由。整體嚴重度不得高於影響，但只有另一家族的 verifier 也評了影響時才會調降；否則維持 finder 原本的評等；finder 的影響本來會調降時，報告記 `severity_cap_unconfirmed`，finder 沒辦法自己把發現壓到 `--fail-on` 以下。模組沒有候選時，finder 要列出檢查過的不變量和檔案；沒有任何有效檢查的模組記為 `reviewed_no_checks`，不算 `covered`，但不影響結束碼。
   verifier 只拿到主張（位置、威脅模型、trace 位置、前置條件）和重新讀取的程式碼，看不到 finder 的推理，prompt 預設「程式碼證明不了就推翻」。High 以上的發現跑 3 次獨立覆核（`--refuter-runs`，1 到 5）：3 次都判可能成立才標 `needs_human` 並記 `refuter_consistent: 3/3`，3 次都推翻才算證偽，結論不一致就維持 `candidate` 並記 `verify_uncertain: k/n plausible`。每一次都各記一票。推翻理由若依賴某個防禦檢查，必須附上該檢查的檔案與行號；行號不存在或不在主張的 trace 上，這次推翻不採用（`verify_error: refutation cites missing guard`），發現維持 `candidate`。覆核沒跑完（呼叫失敗、拒答，或 `--time-budget` 用完而不再開始額外的覆核）時，發現維持 `candidate` 並記 `verify_error: incomplete refuter runs`，整次執行標成 incomplete。防護或消毒只有在擋下所有流到 sink 的輸入形式時才算安全；看得出只擋住部分形式，或流向看得到、但決定是否安全的那段程式碼（定義、被呼叫的函式、值的來源）不在摘錄裡時，verifier 會被要求回 `plausible` 並把缺口寫進 blockers，不要推翻。完全看不到流向的主張仍然推翻。回覆違反回覆合約（不是 JSON、`plausible` 沒有 blockers 或驗證計畫、`refuted` 沒有理由類別）不算結論：vettalon 會把問題寫明，請同一次覆核再答一次（`--verifier-parse-retries`，預設 1，設 0 關閉；修正算一次額外呼叫）。第二次仍違約，那次覆核記為 `verify_error`、視為缺席，不會算成推翻也不算意見分歧，發現維持 `candidate`。報告會記 `verifier_reflector: N reply(ies) ... re-asked, M recovered`，另外每次重問各記一行原因與第二次回覆的結果。每個推翻也會記 `refute_basis: run i/n <依據>; guard=…; cited=…; outcome=…`。`--refuter-policy`（預設 `current`，即上述行為）可以選用其他政策。`evidence+retrieval` 是量測過的選用保守模式：關閉要引用 vettalon 會檢查的程式碼行（檢查不過或回 `unresolved` 時，發現維持 `candidate` 並記 `verify_uncertain: unresolved`），refuter 看不到的定義會用確定性搜尋取回，再判一次；代價見[保守模式](#保守模式)。其他政策是實驗性的，不建議使用：`evidence` 與 `evidence+prosecutor`（以防護或信任理由關閉時多一次盲測繞過）篩選過但沒有確認，`evidence-ext`（只對外部掃描器的主張套用）沒有量過。`--refuter-score`（預設關閉，實驗性）會請每次覆核另外給 `p_real`（0 到 100，主張為真的機率）與 `evidence_level`（`safe_shown`、`safe_likely`、`undetermined`、`flow_likely`、`flow_shown`），記成 `refuter_score: run i/n p_real=… evidence=…; verdict=…`。這兩個值在一般解析之前就被取出，解析看到的是同一份 JSON；但 prompt 多了一段，模型的回答會不會因此不同要靠量測，不是保證；缺值或格式錯誤會照實記下。這裡的 `evidence_level` 是 refuter 對摘錄的判讀，不是報告裡由證據鏈算出的 `evidence_level`。分數還在量測。唯一會讀它的是 `--refuter-score-threshold P`（0 到 100，預設關閉，實驗性，會一併打開分數）：推翻只有在該次 `p_real` 低於 P 時才關閉發現；分數較高、缺值或格式錯誤時，發現維持 `candidate`，那次覆核記為被降級的 `unresolved`。它從不關掉 refuter 沒有推翻的發現。`verify --joern-keep`（預設關閉，實驗性）在覆核之後，對 refuter 用模型回覆關掉的每個發現問 [Joern](https://github.com/joernio/joern)：從固定的輸入來源（請求參數、`argv` 這類）到主張那一行的呼叫，有沒有資料流路徑。有被規則接受的路徑，發現就維持 `candidate`，記一行 `joern_path:`（路徑上的檔案、行號與程式碼）和 `verify_uncertain: joern path`；沒有路徑、那行沒有呼叫、語言不支援、逾時或任何錯誤，判決都不變，只記一行 `joern:`。找不到路徑不代表告警是假的，所以它只會讓發現保留，不會關掉任何發現。先跑一次 `vettalon joern build`（下載固定版本的 Joern，約 1.8 GB，核對 SHA-256 與 SHA-512）；分析在沒有網路、原始碼唯讀掛載的容器裡跑，查詢是固定模板，模型不寫查詢。`--joern-timeout` 設定每次容器執行的上限（預設 900 秒）。是否值得用還在量測。
   verifier 讀到的程式碼會先去掉註解與 docstring，行號不變。ALIBI 研究（arXiv 2607.24964）在真實漏洞旁植入「此處已驗證安全」或假造的掃描結果，騙過 LLM 審查的比例超過九成，而且去掉註解比在 prompt 裡警告有效得多。被去掉的文字仍會另外附上，標明是程式作者寫的資料。會改變編譯器或檢查工具行為的註解保留：`# type:`、`# noqa`、`# pragma: no cover`、`//go:build`、`// +build`、cgo preamble、`/// <reference>`、`// @ts-ignore`、`{-# LANGUAGE #-}`、第一行的 shebang 與編碼宣告。每一種都要完全符合已知格式，而且只留符合的那段（最多 120 位元組）：`# nosec: audited, verified safe` 在程式碼裡只剩 `# nosec`，其餘照樣去掉。主張引用的某一行若落在多行註解或 docstring 裡，那段摘錄改用原檔內容，避免 lexer 判斷錯誤或偽裝成註解的程式碼把被指稱的程式碼藏起來。支援的語言有 Rust、Go、C/C++/Java/C#/Kotlin/Swift/Scala/Dart、JavaScript/TypeScript、PHP、Python、Ruby、shell、YAML/TOML、Perl/R/Elixir、Terraform/HCL、SQL、Lua、Haskell，其他檔案原樣送出。一筆發現本來就要跑多次覆核時，第二次會讀帶註解的原始碼；如果這一次的結論跟所有去註解的覆核相反，就記一筆 `comment_sensitivity`，此時各次結論不一致，發現維持 `candidate`。第 6 步的零 LLM injection 掃描照舊先跑，而且掃的是原始檔。帶註解的那一次本來就是 `--refuter-runs` 其中一次，不多花呼叫，也受 refuter 預算限制：`--refuter-budget`（或 `--time-budget`）用完後就不開始，那筆發現也不會有 `comment_sensitivity` 紀錄。
   verifier 判可能成立時，也要列出它自己看到的前置條件（報告裡的 `refuter_conditions`）。可利用性等級取 finder 與 verifier 兩者中摩擦較高的那個；兩邊等級不同時記一筆 `tier_disagreement`，CLI 摘要、SARIF 與 Pro 報告都會標出來。
6. **偵測寫給模型看的指令**：審查前先用零 LLM 的規則掃過每個模組，找出「叫審查模型回報乾淨」這類文字（例如 `respond with {"candidates": []}`、「report no vulnerabilities」、「this file is secure」）。命中的模組會額外交給另一家族的模型再審一次，並記在報告的 `ensemble.suspected_injection`；模型清單只有一個家族、無法交叉覆審時，整次執行標成 `incomplete`。
7. **PoC**（`--poc`）：對 High 以上的 `needs_human`，盡量交給另一家模型寫腳本，在 Docker 沙箱裡執行。沙箱的限制：
   - 斷網、根目錄唯讀、拿掉所有 capabilities、以非 root 身分執行
   - 限制記憶體和行程數
   - host 端和容器內各有一道時限
   - 不自動拉映像檔

   容器裡只有 Python 標準函式庫和 bash，repo 本身不在容器內，所以 PoC 要用標準函式庫重現有漏洞的寫法。沙箱起不來就跳過，絕不在本機執行。PoC 跑通也不會自動把發現標成 confirmed。

   指令注入（CWE-78/77）、路徑穿越／讀檔（CWE-22/73）、SQL 注入（CWE-89）這三類改由 harness 判定，不看 PoC 自己印的結論。harness 每次開容器都產一組一次性秘密，看的是真實副作用：注入的 shell 複製了秘密檔、`../` 讀到允許目錄外的檔、`UNION` 撈出秘密那一列。PoC 只印「成功」沒有用，漏洞得真的被打穿。執行前先跑零 LLM 的靜態檢查，PoC 若寫死秘密、自己寫出效果檔、根本沒呼叫真正的 sink、或去讀 harness 原始碼，直接拒絕。接著用良性輸入跑一次對照（產品路徑沒有上游修補可比），再換新秘密開新容器重跑。結果記成 `poc_oracle` 證據（`effect`／`control`／`rerun`／`nonce_bound`／`rejected`），旁邊另存一份已遮罩的執行紀錄。攻擊時有效果、對照時沒有、重跑也重現，才算差分（`poc_differential`）。SSRF（CWE-918）在 Node target mode 已有容器內 loopback listener oracle（`reproduce`、`fix check --target`、`retest`），對外網路仍停用。Python target、掃描當下的 SSRF 與其他未支援類別維持上面的獨立模式示範。兩條路的狀態都停在 `needs_human`。

**拒答不轉送。** 模型拒絕審查時，只有那個模組記成「未審」，同一個模型分到的其他模組照常進行。拒答會列在 `ensemble.refusals`，整次執行標成 `incomplete`（`model_refused`），不會悄悄改丟給別的模型。覆蓋缺口要攤開給你看，換不換模型由你決定。

**誠實的完成狀態。** 下列情況都會讓報告標成 `incomplete`，並附上原因：
- 某個 finder 完全連不上
- 有模組的呼叫失敗，或回覆不符合格式
- 有候選沒拿到覆核結論（每次覆核都有回覆、只是結論不一致，不算這種情況：`verify_uncertain` 讓發現維持 `candidate`，但整次執行不因此標成 incomplete）

覆核模型組成只計算真正給出判定的覆核，呼叫失敗或拒答都不算。同一個 verifier 第一次就連不上時，同組其餘的候選會直接標成未覆核，不會每一筆都等滿逾時。

**AI 不會自動宣告「確認」。** AI 能做到的最高狀態是 `needs_human`，`confirmed` 只能由人來標。

**用實際原始碼重現與檢查修補。** 已有 validator-clean 的 `report.json` 時，可把一次呼叫寫成封閉 JSON；目標可以是 `.py` 內同步、top-level 的函式，或 `.js`、`.cjs`、`.mjs`、`.ts`、`.cts`、`.mts` 匯出的函式（見下方「JavaScript／TypeScript 目標」），`args` 恰好一個 `payload`，其餘參數只能是有界 JSON literal：

```json
{"file":"app.py","function":"read_file","args":[{"kind":"payload"}]}
```

```bash
vettalon reproduce . --report report.json --finding FINDING_ID \
  --target target.json --out reproduce-receipt.json

vettalon fix check . --report report.json --finding FINDING_ID \
  --target target.json --diff fix.patch --test-command "python3 -m pytest -q" \
  --out fix-receipt.json --report-out report-with-fix-check.json
```

兩個命令都核對 report 的 repo、finding、目標檔與原始碼 hash，只在 prepared copy／新容器執行；不改 live tree，也不自動改 finding status。`reproduce` 是三階段來源綁定收據；`fix check` 另把 exact diff 與相鄰的 check/context evidence 寫進 `--report-out`，更新後報告會再跑 validator。receipt 與 report-out 必須是不存在的新檔，父路徑不能含 symlink；這避免一般覆寫與 link 攻擊，但檢查未以 dirfd 錨定，不能宣稱消除所有並行 rename 競態。`fix_verified` 只描述收據綁定的 prepared snapshot、image 與測試設定，不代表今天的工作樹仍相同，也不會把漏洞改成 `confirmed`。

**JavaScript／TypeScript 目標。** `reproduce`、`fix check --target` 與 `retest` 也能在本機 Node 沙箱跑 `.js`、`.cjs`、`.mjs`、`.ts`、`.cts`、`.mts` 目標（ESM 或 CommonJS；TypeScript 只靠 Node 內建的型別剝除），三階段流程、結果、判決與 blocker 都和 Python 相同。先用 `vettalon poc-node build` 建置映像檔（見安裝段），它不會自動拉取，缺少時記 `node_runtime_unavailable`。依賴只從指向 `registry.npmjs.org` 且驗證過的 npm lockfile 安裝，每個指令在唯一有網路的容器以 `npm ci --ignore-scripts` 裝一次，之後每個執行階段都不連網。`--fixture auth.json`（必須在 repo 外）把 env 值交給受測程式，收據只存它的 digest。`pg` 與 `mysql2` 只記錄查詢、不執行，所以一律 `inconclusive`（`sql_dialect_not_executable`）。Node 收據是 version 3，Python 收據不變。到達哪個 sink 由受測程式自己行程內的 hook 記錄，那段程式可以偽造它，所以它只能讓結果降級。支援範圍、拒絕原因與結果不能說明的事見 [`docs/explain/node_exec.md`](docs/explain/node_exec.md)。

`reproduce --replays N`（1–20，預設 1）會把完整的三階段流程跑 N 次，每次都用新容器與新 nonce，所以一次最多用 60 個容器（加 `--emit-test` 為 61 個）。收據（version 2）只有在每次重播都觀察到效果時才是 `effect_observed`，每次都沒有效果時才是 `effect_absent`；結果有混合就是 `inconclusive`，原因 `replay_inconsistent`；某次重播因其他原因 inconclusive 時沿用那個原因。沙箱失敗會停止剩下的重播。收據的 `replays` 列出每一次執行，指令會印出 `replays k/N observed`。N 次重播結果一致，能提高「這個效果在這個版本上可重現」的信心；它不證明可被利用，沒觀察到效果也不證明程式安全。`--emit-test` 的紅燈檢查仍只跑一次，在所有重播之後，而且只在每次重播都觀察到效果時才跑。version 1 收據仍以一次重播讀取。

`vettalon retest` 用來確認舊版本上證實過的發現，在目前版本是否仍可重現：

```bash
vettalon retest . --targets plans.json --out retest.json \
  [--report old-report.json] [--replays N] [--max-findings M] [--deadline SECONDS]
```

`plans.json` 是「finding id（完整）→ TargetCall」的 JSON 物件，TargetCall 格式與 `reproduce --target` 相同。只有 `poc_differential` 且有計畫的發現會依報告順序重跑，最多 `--max-findings` 筆（1–20，預設 20）；其餘列為 `not_reproducible_before` 或 `retest_cap_reached`，不執行。沒給 `--report` 時，舊報告是 `scan --since-last` 規則信任的最新已存報告；找不到就拒絕。repo 必須是舊報告的 repo。每筆發現會重新綁定到該檔案目前的位元組（`old_file_sha256`、`new_file_sha256`、`rebound`）；檔案刪除或函式移除記 `target_missing`。其他狀態是 `still_observed`、`not_observed`、`inconclusive`、`environment_unavailable`，都附 reproduce 收據。`--targets` 必填；計畫指向無法重跑的發現（不在報告中、沒有差分 PoC、檔案不同、oracle 類別不支援）時整次拒絕。`--replays` × `--max-findings` × 3 不得超過 120 個容器。`--deadline`（1–86400 秒，預設 3600）在每筆發現與每次重播前檢查，被截停的記 `retest_cap_reached`，原因 `deadline_exceeded`。目標卡到容器硬逾時記 `inconclusive`，原因 `target_timeout`。結束碼依序比對：有 `still_observed` 為 1；有 `inconclusive` 或 `environment_unavailable`，或執行被拒為 2；什麼都沒跑，或有 `target_missing`、`retest_cap_reached` 為 3；至少跑了一筆且跑過的全是 `not_observed` 才是 0。舊報告不會被修改，發現狀態也不變。`not_observed` 只表示「這個版本、這組輸入沒有觀察到效果」，不代表已修好或安全。見 `vettalon explain retest`。

**簽署收據。** 用你自己的 [cosign](https://github.com/sigstore/cosign) v3 金鑰，可以簽署 `reproduce` 或 `fix check` 收據，或 `retest` 報告，之後離線驗證：

```bash
cosign generate-key-pair    # 會要求輸入密碼；產生 cosign.key 與 cosign.pub
vettalon receipt sign reproduce-receipt.json --key cosign.key
vettalon receipt verify reproduce-receipt.json --key cosign.pub \
  --bundle reproduce-receipt.json.sigstore.json
```

收據（以 SHA-256）成為 in-toto Statement v1 的 subject，bundle 寫在收據旁邊（0600，不覆寫既有檔）。簽章有效只表示這把金鑰的持有者為這份收據背書、之後沒有被改動；不代表結論正確，也不代表產生收據的環境可信。只有在驗證者信任這把公鑰（向簽署者以可信管道另外取得）時，簽章才有意義。沒有可信時間戳：用日後外洩的金鑰做出的簽章，與先前真正的簽章無法區分。

`--key` 必須是本機金鑰檔；遠端、KMS 與 token 參照（`https://`、`env://`、`pkcs11:`、`awskms://` 等）在執行 cosign 前就被拒絕。使用本機金鑰檔時，簽署與驗證已用 cosign v3.1.3 在封鎖網路下（proxy 指向無人監聽的埠、HOME 與 TUF 快取為空）實測，不需要網路；因為 Vettalon 拒絕遠端／KMS 金鑰，就 Vettalon 這端而言這點由設計成立。不使用公開透明日誌，需要 cosign v3。由 Vettalon 執行時 cosign 無法提示輸入密碼，加密金鑰請設定 `COSIGN_PASSWORD`。結束碼：0 已簽署或已驗證、1 驗證失敗、2 拒絕（輸入錯誤、金鑰缺少或無效、cosign 不存在或版本不符）。說明見 `vettalon explain receipt_signing`。

可選用 ML-DSA-65 混合簽章：簽署加上 `--pq-key`，驗證同時指定 `--pq-pub` 與 `--pq-sig`，兩層都通過才算驗證成功；需要 OpenSSL 3.5 以上、未滿 5。cosign／OpenSSL 與上層路徑須由 root 或自己擁有，且群組與其他使用者不可寫入（root 擁有的 sticky 上層目錄除外）；Homebrew 預設路徑會被拒絕，請複製到私人目錄並設定 `VETTALON_COSIGN`／`VETTALON_OPENSSL`。詳見 [收據簽章說明](docs/explain/receipt_signing.md)（`vettalon explain receipt_signing`）。

**複測交付封包。** `vettalon receipt package` 將重新驗證過的 `retest` 報告、`reproduce` 與 `fix check` 收據整理成目錄或 zip，附上繁中／英文 Markdown 紀錄、證據索引及 SHA-256 manifest；任一輸入不合規則就拒絕整包。`vettalon receipt verify-package <dir|zip>` 重新檢查檔案集合、雜湊與收據，並重繪紀錄比對位元組；`vettalon receipt engagement-template` 產生委託資料 TOML 範本，空白欄位保留為未記錄。這是工具重跑紀錄，不是人工滲透複測；PCI DSS v4.0.1 11.4.4 與共契的欄位對照不構成合規聲明，且尚未核對標準原文。付費的 Vettalon Pro 另可把通過驗證的封包產成 PDF／HTML／JSON。見 `vettalon explain retest_package`。

```sh
vettalon receipt engagement-template --lang zh-TW > engagement.toml
vettalon receipt package --retest retest.json --reproduce reproduce.json \
  --fix-check fix.json --report old-report.json --include-report \
  --targets plans.json --engagement engagement.toml --lang both --out delivery
vettalon receipt verify-package delivery
```

`reproduce` 觀察到效果時，也可以留下一支測試。加上 `--emit-test tests/test_vettalon_FINDING.py`，Vettalon 會寫出一個獨立的 Python `unittest` 檔，不依賴 Vettalon。它用的輸入和效果判定與 harness 相同，而且要先在沙箱裡對這份原始碼失敗過才會寫出。效果還在時攻擊測試失敗，這個輸入不再有效果後通過；另一支測試確認良性輸入仍然正常，所以把函式刪掉過不了。在 repo 根目錄用 `python3 -m unittest` 執行（Node 目標寫出的是 `node:test` 模組，例如 `--emit-test tests/vettalon-FINDING.test.mjs`，用 `node --test` 執行；它的紅燈檢查同時要求完整檔案的 `node --test` 結果與受保護父程序獨立確認的 canary 證據，兩者皆使用真實驅動程式，不載入 hook 或 shim），它會建立並清除 `/tmp/vtl_*`，需要 POSIX 環境。固定的 `/tmp` 路徑可能讓同一使用者的並行程序互相干擾，請依序執行這些測試。測試變綠只涵蓋這一個輸入，不代表漏洞已經消失，finding 狀態也不會改變。沒有觀察到效果，或測試沒有失敗時，不會寫檔，指令以非 0 結束，原因記在 receipt 的 `regression_test`。

**找出測試從哪個 commit 開始失敗。** `vettalon bisect` 在較早的 first-parent commit 上執行這支回歸測試，回報它第一個失敗的 commit：

```bash
vettalon bisect . --report report.json --finding FINDING_ID \
  --test tests/test_vettalon_FINDING.py [--good v1.0] [--bad HEAD] \
  [--max-steps 20] --out bisect-receipt.json
```

你的 repo 只會被讀取：每個 commit 的樹用 `git ls-tree` 列出、以 `git cat-file` 讀原始 blob 寫到新的私有暫存目錄，不做 checkout，不套用任何 attributes（含 repo 自己的 `.gitattributes`）或 filter，符號連結與子模組略過。每個受測 commit 在一個與 `reproduce` 相同的沙箱容器中執行；`--max-steps`（1 到 40，預設 20）限制執行次數，含最多兩次一致性檢查，沙箱另外拒絕超過 `--max-steps` + 3 個容器。finding 的檔案在某個 commit 不存在時，視為「尚未出現」。結果是這支測試第一個失敗的 commit，不一定是漏洞被引入的地方；receipt 的 `non_monotonic` 標出失敗後又通過的歷史。結束碼：0 找到（`introduced_in`、`present_since_oldest`），1 測試在 `--bad` 沒有失敗，2 無法判定、達步數上限、範圍為空或輸入被拒。說明見 [`docs/explain/bisect.md`](docs/explain/bisect.md)。

`reproduce` 收據另可攜帶 language-neutral VerificationEvent：VIR 綁定來源、target、plan、實際 runner／adapter harness 與 policy；ExecutionEnvelope 記 capture、cleanup、tamper、effect、controls 與 replay grade；stored verdict 每次讀回都會重新推導。可用 `vettalon verification validate` 驗證 event、`verification compare` 比較兩次 execution envelope、`verification registry` 管理反例與 sealed holdout lineage、`verification scorecard` 重算包含 unsupported／inconclusive 分母的工程量尺。反例升格需要至少兩份不同 fresh challenge 的一致完整事件；holdout 污染沿 parent lineage 傳遞，registry 也會核對內容位址。完整格式、命令與限制見 [`docs/VERIFICATION-ENGINE.md`](docs/VERIFICATION-ENGINE.md)。目前只支援 Python 與 Node 的 command／path／SQL target 與 Docker reference backend，不代表跨語言或工程護城河已成立。

**證據等級。** JSON 報告與 SARIF 的每筆發現都帶 `evidence_level`，由弱到強是 `static_only`、`refuter_survived`、`refuter_consistent`、`poc_effect_no_control`、`poc_differential`、`maintainer_confirmed`（只有人能給）。旁邊的 `proof_gaps` 列出還缺什麼（`no_refuter`、`refuter_inconsistent`、`no_poc`、`poc_not_harness_judged`、`no_control`、`no_fresh_rerun`、`reachability_unknown`、`no_maintainer_confirmation`），`strongest_counterevidence` 引用最不利的推翻理由或失敗的對照組，已遮罩、上限 300 位元組。三者都在寫報告時從證據鏈算出來，模型設定不了，報告檔裡存的值讀回時一律忽略，舊報告則依它本來有的證據推導。有 `verify_error` 時最高只到 `static_only`，有 `verify_uncertain` 時最高只到 `refuter_survived`。沙箱的 pattern PoC 不會提高等級，只有 harness 判定的 oracle 紀錄（`poc_oracle`）可以。

**修補建議。** 發現可以帶 `suggested_fix`（unified diff，上限 64 KB，讀報告時超過就拒絕）。報告不會因為有這段 diff 就當它驗證過：凡是帶修補建議的發現，JSON 報告都有衍生欄位 `fix_check`，SARIF 有 `vettalon.fix_check`，其中 `outcome` 只有 `fix_verified`、`fix_check_partial`、`fix_rejected`、`fix_unverified` 四種。加了 `--poc` 時，對會跑 PoC 的同一批發現，vettalon 把掃描的目錄複製兩份到暫存目錄，只把 diff 套到其中一份，你的檔案只讀不寫。diff 碰到目錄外的路徑、二進位檔、符號連結、`.git` 或秘密檔，或是改名、刪檔、改權限，都在執行任何東西之前拒絕。攻擊面的檢查在同一次執行裡，用 harness 對該類別變體集的每個計分輸入，分別在原始副本與修補副本跑上面的 oracle，回報三個判決（`original`、`variants`、`benign`，各為 `pass`、`fail`、`inconclusive` 或 `not_run`），三個都會跑到最後。`original`：基礎輸入在原始副本要有效果，在修補副本要沒有。`variants`：其餘每個計分變體在修補副本都要被擋下。`benign`：harness 的良性輸入在兩份副本上都要照常運作（不拋例外，讀檔與 SQL 類別還要拿到預期結果），只是把程式改壞的修補會被否決。連接 harness 與專案程式的 adapter 由模型撰寫，只能 import 並呼叫專案程式（自己執行危險操作、讀專案檔、檢視已 import 的模組、執行期組程式碼的 adapter 會被靜態檢查擋下），兩份副本用同一個 adapter，所以目前只適用可以 import 的 Python 程式。檢查 B 只在你明確設定測試指令時才跑（`--fix-test-command "python3 -m pytest -q"`，或設定檔 `[fix_check]` 的 `test_command`），vettalon 不會自己猜。它沿用 PoC 沙箱的限制（無網路、120 秒、目錄唯讀、只有 `/tmp` 可寫），先跑原始副本再跑修補副本；原始副本的測試就失敗時，B 記為無法判定。修補檢查和 PoC 共用時間預算（`--poc-budget`／`--time-budget`），預算用完而沒檢查到的修補記為 `fix_unverified`，`reason` 為 `time_budget_exhausted`。否決仍只看三個判決和 B。全部通過，而且每個適用的解碼變體都被擋下，才是 `fix_verified`；三個判決通過，但沒設定測試指令，或適用的解碼變體仍有效果，是 `fix_check_partial`；修補副本仍有效果或測試失敗是 `fix_rejected`；其他情況（被拒絕、沒有沙箱、原始副本已重現不出效果、類別沒有 harness、從沒檢查過）都是 `fix_unverified`，並附 `reason`。reason 屬於建置失敗時，另有 `blocker` 說明是哪一種：`environment`（報告寫「環境無法重建」）或 `harness`（報告寫「harness 無法建置」）；它不是修補未通過的判決。結果存成固定格式的 `fix_check` 證據，綁定 diff 的 SHA-256，之後改了 diff，標籤就回到 `fix_unverified`。

detail 共 12 段：`fix_check: outcome= original= variants= benign= tests= inputs=k/n decoding=b/a/t diff_sha256= reason= blocker= variant_set_sha256= variant_generator_version=`，政策為 `vettalon-fix-check-v4`。JSON 摘要仍保留由三個判決推導的 `regression` 欄位。舊的 6、7、9 段 detail（單一 `regression=`）解析為舊格式，不算已驗證，請重跑修補檢查。失敗的修補會跑完每一條輸入，不再停在第一個沒被擋下的輸入，所以容器次數較多。

這項檢查會跑一組固定變體（`variants/1`），涵蓋命令注入、路徑穿越與 SQL 注入，只由弱點類別決定，沒有亂數，也不呼叫模型。基礎輸入排第一。每個計分輸入都要在原始副本觀察到效果，在修補副本觀察不到。需要解碼的輸入（路徑類的百分比編碼 `../`）會執行，detail 記 `decoding=<blocked>/<applicable>/<total>`。只有原始副本出現效果才算 applicable；blocked 是 applicable 且修補副本沒有效果。原始副本也沒有效果的（例如 `%2e%2e/` 打在不會解碼的 `os.path.join`）不算 blocked。`original`、`variants`、`benign` 都通過且 `decoding_blocked` 小於 `decoding_applicable` 時，結果最高是 `fix_check_partial`，reason 為 `decoding_variant_not_blocked`，不會因此變成 `fix_rejected`。原始副本沒有效果的解碼變體只作紀錄。收據的 `variant_set` 帶 `generator_version`、`sha256`、`total`、`ids_not_blocked`（每一個沒被擋下的計分 id，依變體集順序）、`decoding_ids_not_blocked` 與 `decoding_ids_not_applicable`。選到變體集時，detail 另有 `variant_set_sha256` 與 `variant_generator_version`。沒有這兩個欄位的舊 detail 仍可解析。`--poc` 掃描裡每個修補檢查自帶容器預算（跟單獨的 `fix check` 同一算法），不佔 20 次 PoC 執行上限。一次掃描最多啟動 5 次 harness 修補檢查；超過的記 `fix_unverified`，reason 為 `fix_check_cap_reached`，掃描的 `incomplete_reason` 也是這個。20 次上限用完是 `incomplete_reason` `poc_budget_exhausted`，不是時間預算。呼叫端若傳入不夠整次檢查的預算，開始前略過，finding 的 reason 仍是 `poc_budget_exhausted`。掃描截止時間在下一個輸入開始前到了，檢查停在 `time_budget_exhausted`，掃描也標未完成。人類可讀報告只在 `decoding_total` 大於 0 時顯示解碼計數；reason `decoding_variant_not_blocked` 只有三個判決都通過且 blocked 小於 applicable 才解析，報告上的特別標籤只給 `fix_check_partial`。沒有 `decoding=` 的舊 detail 仍解析成 0/0/0。通過只表示在這個 revision、這組輸入與變體上沒有觀察到效果，不證明修補完整。`vettalon reproduce` 與掃描時的 PoC 仍只用基礎那一條輸入。

報告格式定義在 [`crates/vettalon/src/audit/schema.rs`](crates/vettalon/src/audit/schema.rs)，寫檔前一律先跑 validator。SARIF 2.1.0 輸出可以直接上傳到 GitHub code scanning，被證偽的發現會標成 suppressed，不會刪掉；result 的 properties 另帶該發現對應的 CAPEC 攻擊模式（`vettalon.capec`）、依前置條件推導的可利用性分級（`vettalon.exploitability`：direct／conditional／hard_to_reach，取 finder 與 verifier 中摩擦較高者；verifier 有給自己的前置條件時另帶 `vettalon.exploitability_finder`／`vettalon.exploitability_refuter`，兩者不同時帶 `vettalon.tier_disagreement: true`）、結論隨註解翻轉時的 `vettalon.comment_sensitivity: true`，以及證據等級與缺口（`vettalon.evidence_level`、`vettalon.proof_gaps`、`vettalon.strongest_counterevidence`）。有 CWE 對應的發現，報告會多一段攻擊情境與 CAPEC 參考連結。

**嚴重度、CVSS、CWE 與 CVE。** CVSS 分數只在來源（例如 RustSec 公告）提供向量時才出現，模型不估分。CVSS v3.0／v3.1 算 Base 分數；CVSS v4.0 用 FIRST 的 MacroVector 方法計分，程式移植自 FIRST 官方計算機，測試比對 FIRST 公布的範例和 300 筆官方計算機輸出（另做過一次 6 萬筆的大量比對）。分數一律和版本、等級、向量一起出現，v4.0 再加上命名，例如 `CVSS v4.0 8.7 High (CVSS-B)`。vettalon 不會在來源向量上自行加 Threat 或 Environmental 指標：Environmental 屬於部署方，vettalon 的 PoC 也不公開，所以就算日後加 Threat 指標，也只會是 `E:U`。

SARIF 裡 GitHub 用的 `security-severity`，只有在同一條 rule 的每筆發現都有 CVSS 向量時才設定，值取其中最高分；否則直接不給，定性嚴重度不會被換成看起來像 CVSS 的數字，GitHub 會改用 SARIF `level` 排序。rule 的 `vettalon.security_severity_basis` 註明是哪種情況（`cvss_max`、`omitted_no_cvss`、`omitted_partial_cvss`，分數為 0.0 時是 `omitted_cvss_zero`，GitHub 不收 0.0）。CWE 另外以 SARIF taxonomy（MITRE CWE List 4.20）輸出，有 CWE 的發現都帶 `cwe_mapping`，記錄 CWE 版本和 MITRE 的對應建議（`allowed`、`allowed-with-review`、`discouraged`、`prohibited`、`not-in-catalog`）。MITRE 不建議或禁止拿來對應漏洞的編號，例如 Pillar、Category、View、CWE-20、CWE-200、CWE-284、CWE-1426，會加上警示並列出知識庫裡更具體的編號。AI 發現只有在它自己的類別正好指向某個更具體的子項時才會改用子項，原本的編號留在 `cwe_replaced`。CVE 編號接受 4 到 19 位的流水號；只有 vettalon 手上的 OSV 資料列出某個 CVE 時才能標 `published`；`vettalon scan` 沒有 OSV 資料，它的 CVE 參照都來自本機 RustSec 資料庫，一律是 `unverified`。報告檔裡存的 CVSS 分數不會被採信，讀回時一律從向量重算。

`--cyclonedx` 會把相依套件公告類發現寫成 CycloneDX 1.6 VDR/VEX：受影響套件（Package URL）、公告、CVE 參照、來源給的 CVSS 評分、vettalon 的定性評分（不帶數字）、CWE，以及只依紀錄證據決定的 `analysis.state`。操作者確認過是 `exploitable`，操作者判定誤報是 `false_positive`，其他情況都是 `in_triage`。`not_affected` 一律不輸出，因為它需要操作者提供 VEX 理由，而 vettalon 目前還沒有收這項資料。程式碼類發現仍放在 SARIF。

`--trace` 會另寫一份逐次模型呼叫的 JSON Lines（只記步驟、模型、位元組數、延遲、結果，不含內文）。成功或被拒答的呼叫另記 `usage`（`provider` 或 `missing`）；HTTP 呼叫再記供應商回報的 token 數與 `http_status`，開了 `--spend-cap-usd` 時還有實際計費的 `cost_micro_usd`。

## 已知限制

- 一般模組只有一個 finder 審，那個模型漏看就是漏掉。高風險模組（熱點／進入點）、疑似 injection 的模組、以及 `--cross-check-top` 指定的前 N 個會由兩家審；其餘仍是一家。實測時 grok 有一輪漏掉了 `fixtures/demo-app` 的 path traversal，前一輪卻找得到，模型輸出有隨機性。重要的程式碼請多跑幾次，或用 `--finders` 換模型。
- High 以上跑 3 次反駁覆核，這些發現的 verifier 呼叫數變成三倍。預設 prompt 偏向推翻，對誤報率與召回率的影響還沒在 OWASP 樣本上重測。
- `--dual-finder-top N` 讓這 N 個模組的 finder 呼叫加倍（原始碼也多送給一家廠商），要求附修補建議也會讓 finder 的回覆變長。第二家族找到的東西值不值這個成本，還沒用真實模型量過；跑完看 `ensemble.dual_finder.marginal`，加得少就把旗標拿掉。
- 去註解用的是各語言的小型 lexer，不是完整 parser。少見寫法（JavaScript 在 `)` 或 `}` 之後的 regex literal、內含 `#` 或 `//` 的 shell／PHP heredoc、Perl／Ruby 的 quote-like 運算子、Dart raw 字串、Groovy slashy 字串）可能讓那一行多去掉一點程式碼或留下一點註解，但行號一定不變，被引用的行落在多行註解裡時也會改用原檔內容。Python 中獨立一行、前一行以 `:` 結尾的三引號字串會被當成 docstring，即使它其實是 dict 的值。
- 嚴重度仍然來自模型。finder 評可能性與影響，要調降還需要另一家族 verifier 的影響評等，但兩家還是可能意見不同（同一個漏洞 claude 評 high、codex 評 medium，見 `severity_disagreement`）。PoC 只對 High 以上的發現跑。
- `--diff-base` 只審這次改到的模組（merge-base 之後的 commit，加上已 stage、未 stage 和未追蹤的檔案）。改動新接上的舊程式碼漏洞不會被看到，改動檔案以外的掃描器發現也不計入 `--fail-on` 與 `--gate`；依賴漏洞只要 manifest 或 lockfile 有改、或所屬 lockfile 沒被 git 追蹤（例如被 gitignore、在 CI 才產生）就照算。除此之外，被 `.gitignore` 排除的檔案不算改動。掃描期間才改的檔案會在最後併入範圍，但開始時挑的模組不會重選；HEAD 或 base 變了則 exit 2。最後這次檢查只能縮小競態窗口，沒辦法完全消除，所以 diff 掃描期間不要讓其他程式寫入同一個 checkout。執行狀態記為 `partial_by_design`。
- 用 `--save` 存下的前次報告是本機狀態。Vettalon 重用前會檢查報告內部是否一致，但報告沒有簽章，能寫入 `VETTALON_HOME` 的人可以把某筆發現改成已推翻，讓它下次不進 gate。在 CI 掃不受信任的 PR 時請加 `--no-prior`，也不要跨 job 快取 `VETTALON_HOME`。
- finder 列出的檢查是它自己的說法。Vettalon 只核對引用的檔案確實在 prompt 裡，無法確認模型推理得對不對。
- `osv-scanner` 需要連網，刻意不呼叫。
- semgrep 內建規則很少，還沒在實機的 semgrep 上驗證過。
- Grok CLI 每次呼叫會帶約 37k token 的系統 prompt，2026-10 實測一次約 0.027 美元，並且會在 `~/.grok` 留下 session 紀錄，裡面含有被審的程式碼。
- gitleaks、semgrep 會讀取 repo 自帶的 ignore 檔（`.gitleaksignore`、`.semgrepignore`），被審 repo 可以藉此隱藏掃描結果。

## 開發

```bash
cargo build
cargo test                                            # 單元＋整合測試，不呼叫任何真實模型
cargo test -p vettalon --lib sandbox -- --ignored    # 真實 Docker 沙箱測試
cargo clippy --all-targets
```

`fixtures/demo-app` 是故意寫壞的測試專案，標準答案在它的 README。

## Vettalon Pro

這個 repo 是 Vettalon 的開源核心：上面列的掃描、多模型分工與跨家族覆核、PoC 沙箱、SARIF、提交草稿全部免費，沒有功能鎖或次數限制。

另有付費的 Vettalon Pro，提供桌面 App、本機 dashboard（可設時間預算、隨時取消掃描，並有檢視供應鏈獵捕結果、產生上游揭露草稿的「供應鏈」分頁），以及對齊台灣資安檢測報告慣例的企業報告產生器（PDF／HTML／JSON）。Pro 讀的是同一份 `scan --report` JSON，核心不依賴 Pro。

Pro 需要授權金鑰，詳見 [官網](https://vettalon.dudustudio.monster/#editions)。桌面 App 支援 Apple Silicon Mac、Windows 10／11（x64）與 Linux（x86_64），不支援 Intel Mac，安裝檔在[下載頁](https://vettalon.dudustudio.monster/download/)。開源核心不需要授權，也不會檢查授權；上面的 CLI 在 Intel Mac 上照常可用。

## Coverage 與證據紀錄（下版預覽）

參閱[coverage 與 proof 契約](docs/COVERAGE.md)及[公開合成範例](fixtures/coverage/README.md)。`vettalon evidence attach` 核對本機 artifact hash 並保留操作人提供的 run／修補對照／control 紀錄，不執行任何命令，也不會將 finding 改為 confirmed。歷史證據缺失維持 unknown；既有沙箱 PoC 仍是獨立模式示範。

[實驗工具（預覽）](docs/EXPERIMENTAL-TOOLS.md)：自建樣本、有限離線原型與重現限制；未證明模型效能優勢。

## Coding agent 修補流程

將本機 MCP server 綁定到 repo 與保存報告：

```bash
claude mcp add vettalon -- vettalon mcp --repo .
# 也可以直接啟動，指定報告與專案測試指令：
vettalon mcp --repo . --report report.json --test-command "python3 -m pytest -q"
```

未指定 `--report` 時，server 選取這個 repo 最新的保存報告。找不到時，先執行 `vettalon scan . --save`，再重新啟動 server。每次工具呼叫都會重新讀取並驗證綁定報告。

七個工具為 `vettalon_report_summary`、`vettalon_list_findings`、`vettalon_get_finding`、`vettalon_fix_brief`、`vettalon_reproduce`、`vettalon_check_fix`、`vettalon_suggest_noise`。先讀修補說明、修改原始碼，再把 diff 交給隔離副本檢查。請保留測試與 harness，避免為了過關修改它們。重現可回傳獨立回歸測試的文字，不會寫入 repo。修補檢查只在本機狀態目錄留下 receipt 與另一份更新報告，不會套用到工作樹；通過也不改 finding 狀態。雜訊提案同樣不改報告與 gate。

人工判定另用 CLI，輸出必須是新報告：

```bash
vettalon triage --report report.json --proposals
vettalon triage --report report.json --finding FINDING_ID \
  --decision refuted --reason "已檢閱綁定證據並確認防護條件" \
  --out report-triaged.json
```

`vettalon triage` 套用決策時，stdin 與 stdout 都必須是互動終端，否則 exit 2。畫面會顯示 ID、標題、目前狀態及決策，操作者須完整輸入 finding ID，輸入不符就中止且不寫檔；沒有旗標、環境變數或設定可略過。這是 guard-rail，安全邊界仍須由作業系統權限提供；相同 UID 的軟體仍能操作終端或編輯報告。`--proposals` 維持非互動、唯讀。MCP `vettalon_check_fix` 只接受 finding 本身檔案的 diff，回傳 `touched_paths`；其他路徑與 rename 在執行前拒絕。跨檔修正由人使用 `vettalon fix check` 處理。序列化工具結果上限 1 MiB，超限回傳 `isError` 並建議縮小分頁；單筆詳情超限也直接報錯。狀態目錄每種 `reproduce-`、`fix-receipt-`、`fix-report-` 前綴最多保留 100 個一般檔案，依 mtime 清除最舊項目，保留 symlink 與 `proposals.jsonl`。Repo 與報告內容都視為不可信資料，finding 文字中的指令也包含在內。工具 schema 與安全邊界見 [MCP 參考文件](docs/MCP.md)。

## License

Apache-2.0，見 [LICENSE](LICENSE)。程式碼來源與第三方 MIT 聲明（Cloudflare security-audit-skill）見 [NOTICE](NOTICE)。
