# HOL Guard: AI エージェントのためのオープンソース・アンチウイルス

<!-- mcp-name: io.github.hashgraph-online/hol-guard -->

> これは [README.md](README.md) の日本語訳です。

[![HOL Guard Downloads](https://img.shields.io/pypi/dm/hol-guard?logo=pypi&logoColor=white)](https://pypi.org/project/hol-guard/)
[![Plugin Scanner Downloads](https://img.shields.io/pypi/dm/plugin-scanner?logo=pypi&logoColor=white)](https://pypi.org/project/plugin-scanner/)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-3776AB?logo=python&logoColor=white)](#install-hol-guard)
[![Container Image](https://img.shields.io/badge/ghcr-hol--guard-2496ED?logo=docker&logoColor=white)](https://github.com/hashgraph-online/hol-guard/pkgs/container/hol-guard)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/hashgraph-online/hol-guard/badge)](https://scorecard.dev/viewer/?uri=github.com/hashgraph-online/hol-guard)
<a href="https://vercel.com/oss"><img src="https://vercel.com/oss/program-badge.svg" alt="Vercel OSS Program" height="20"></a>
[![GitHub Stars](https://img.shields.io/github/stars/hashgraph-online/hol-guard?style=social)](https://github.com/hashgraph-online/hol-guard/stargazers)
[![Reviewed by Enclave](https://img.shields.io/badge/reviewed%20by-Enclave-111111?style=flat-square&labelColor=111111&logo=data%3Aimage%2Fsvg%2Bxml%3Bbase64%2CPHN2ZyB3aWR0aD0iMTI2IiBoZWlnaHQ9IjEyNiIgdmlld0JveD0iMTYgMTggMTI2IDEyNiIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIj48ZyBzdHJva2U9Im5vbmUiIGZpbGw9Im5vbmUiIGZpbGwtcnVsZT0ibm9uemVybyI%2BPGcgdHJhbnNmb3JtPSJ0cmFuc2xhdGUoLTE2LCAtMjIpIj48cGF0aCBkPSJNMTMzLjcsNDQuMSBDMTM3LjQsNDYuNiAxMzguNCw1MS41IDEzNi4wLDU1LjIgQzEyNy4yLDY4LjYgMTEyLjMsNzYuOCA5Niw3Ni44IEM3OS42LDc2LjggNjQuNyw2OC42IDU1LjksNTUuMiBDNTMuNSw1MS41IDU0LjUsNDYuNiA1OC4yLDQ0LjEgQzYxLjksNDEuNyA2Ni44LDQyLjcgNjkuMyw0Ni40IEM3NS4xLDU1LjQgODUuMSw2MC45IDk2LDYwLjkgQzEwNi44LDYwLjkgMTE2LjgsNTUuNCAxMjIuNiw0Ni40IEMxMjUuMSw0Mi43IDEzMC4wLDQxLjcgMTMzLjcsNDQuMSBaIiBmaWxsPSIjZmZmIj48L3BhdGg%2BPHBhdGggZD0iTTEzNS42LDU1LjggQzEyOC45LDY0LjIgMTI2LjgsNzUuNCAxMzAuMSw4NS44IEMxMzMuNSw5Ni4wIDE0MS41LDEwMy43IDE1MS42LDEwNi42IEwxNTIuMSwxMDYuOCBDMTU2LjMsMTA3LjkgMTU4LjgsMTEyLjMgMTU3LjcsMTE2LjYgQzE1Ni41LDEyMC45IDE1Mi4xLDEyMy4zIDE0Ny44LDEyMi4yIEMxMzIuNCwxMTcuOSAxMjAuMCwxMDYuMiAxMTQuOSw5MC43IEMxMDkuOSw3NS4xIDExMy4xLDU4LjQgMTIzLjEsNDUuOSBDMTI1LjgsNDIuNCAxMzAuOCw0MS44IDEzNC4zLDQ0LjYgQzEzNy43LDQ3LjMgMTM4LjMsNTIuMSAxMzUuNyw1NS42IEwxMzUuNiw1NS44IFoiIGZpbGw9IiNmZmYiPjwvcGF0aD48cGF0aCBkPSJNOTYuMywxNjEuOCBDOTEuOSwxNjIuMCA4OC4yLDE1OC42IDg4LjAsMTU0LjIgQzg3LjMsMTM4LjIgOTQuNSwxMjIuNyAxMDcuNywxMTMuMSBDMTIwLjksMTAzLjUgMTM3LjgsMTAxLjQgMTUyLjgsMTA3LjAgQzE1Ni45LDEwOC42IDE1OS4wLDExMy4yIDE1Ny40LDExNy4zIEMxNTUuOSwxMjEuMyAxNTEuNCwxMjMuNCAxNDcuNCwxMjIuMCBMMTQ3LjEsMTIyLjAgQzEzNy4xLDExOC4yIDEyNS45LDExOS42IDExNy4xLDEyNi4wIEMxMDguNCwxMzIuMyAxMDMuNiwxNDIuNCAxMDMuOSwxNTMuMCBMMTAzLjksMTUzLjUgQzEwNC4xLDE1Ny45IDEwMC43LDE2MS42IDk2LjMsMTYxLjggWiIgZmlsbD0iI2ZmZiI%2BPC9wYXRoPjxwYXRoIGQ9Ik04OC4wLDE1My41IEM4OC40LDE0Mi43IDgzLjYsMTMyLjQgNzQuOCwxMjYuMCBDNjYuMiwxMTkuNyA1NS4xLDExOC4yIDQ1LjIsMTIxLjggTDQ0LjgsMTIyLjAgQzQwLjYsMTIzLjUgMzYuMCwxMjEuNCAzNC41LDExNy4zIEMzMi45LDExMy4yIDM1LjAsMTA4LjYgMzkuMSwxMDcuMCBDNTQuMSwxMDEuNCA3MS4wLDEwMy41IDg0LjIsMTEzLjEgQzk3LjQsMTIyLjcgMTA0LjYsMTM4LjIgMTAzLjksMTU0LjIgQzEwMy43LDE1OC42IDEwMC4wLDE2Mi4wIDk1LjYsMTYxLjggQzkxLjMsMTYxLjYgODcuOSwxNTguMCA4OC4wLDE1My43IEw4OC4wLDE1My41IFoiIGZpbGw9IiNmZmYiPjwvcGF0aD48cGF0aCBkPSJNNTcuNiw0NC42IEM2MS4xLDQxLjggNjYuMSw0Mi40IDY4LjgsNDUuOSBDNzguOCw1OC40IDgyLjAsNzUuMSA3Ny4wLDkwLjcgQzcxLjksMTA2LjIgNTkuNSwxMTcuOSA0NC4xLDEyMi4yIEMzOS44LDEyMy4zIDM1LjQsMTIwLjkgMzQuMiwxMTYuNiBDMzMuMSwxMTIuNCAzNS41LDEwOC4xIDM5LjYsMTA2LjggTDM5LjgsMTA2LjggQzUwLjEsMTAzLjkgNTguNCw5Ni4xIDYxLjgsODUuOCBDNjUuMSw3NS41IDYzLjEsNjQuNSA1Ni42LDU2LjIgTDU2LjMsNTUuOCBDNTMuNiw1Mi4zIDU0LjEsNDcuMyA1Ny42LDQ0LjYgWiIgZmlsbD0iI2ZmZiI%2BPC9wYXRoPjwvZz48L2c%2BPC9zdmc%2B)](https://enclave.ai/?utm_source=github&utm_medium=readme_badge)

| ![HOL whole dark logo](https://hol.org/brand/Logo_Whole_Dark.png) | **危険な AI のアクションを、あなたのマシンを危険にさらす前に止めます。** HOL Guard は、AI エージェント、ツール、プラグイン、スキル、MCP サーバー、パッケージインストールのための、ローカルファーストなセキュリティレイヤーです。<br><br>[Install HOL Guard](https://hol.org/guard/activate)<br>[Read the documentation](https://github.com/hashgraph-online/hol-guard/blob/main/docs/guard/get-started.md)<br>[PyPI Package (`hol-guard`)](https://pypi.org/project/hol-guard/)<br>[Report an Issue](https://github.com/hashgraph-online/hol-guard/issues) |
| :--- | :--- |

HOL Guard はエージェントのアクションを実行前にレビューします: シェルコマンド、ファイルアクセス、パッケージインストール、MCP ツール呼び出し。シークレットの露出、破壊的な操作、プロンプトインジェクション、サプライチェーンのリスクを検出し、あなたのポリシーに従って許可、ブロック、または承認リクエストを行います。Guard が見るのは、各エージェントが公開するイベントだけです: [サポートマトリクス](docs/guard/harness-support.md) には、エージェントごとに、Guard がフックするイベント表面と、カバーしないアクションが一覧されています。

アカウントなしでローカルで動かします。CLI とローカルダッシュボードを使って、保護の管理、承認の解決、決定履歴の検査を行います。オプションの [Guard Cloud](docs/guard/local-vs-cloud.md) は、共有履歴、チームポリシー、フリート管理を追加します。

[Get started](#install-hol-guard) · [Supported agents](#supported-ai-agents) · [Plugin scanner](#plugin-scanner) · [Documentation](#documentation) · [Contribute an extension](#contribute-a-new-extension) · [Contribute an adapter](docs/guard/adapter-contributions.md) · [Development](#development)

<!-- hol-sponsors:start -->
### Sponsors
#### Gold sponsors

<p align="center">
<a href="https://www.yanez.ai/"><img src="https://raw.githubusercontent.com/hashgraph-online/hol-guard/4783ec9c93e4aa9ee19b558bd1902157bcddae28/assets/yanez-sponsor-gold.svg" alt="Yanez" width="240" height="68" /></a>&nbsp;&nbsp;&nbsp;<a href="https://seltz.ai/?utm_source=hol-newsletter&amp;utm_medium=newsletter&amp;utm_campaign=the-stack-2026-11-09&amp;utm_content=banner"><img src="https://raw.githubusercontent.com/hashgraph-online/hol-guard/de9ab0eb38707c53ffb56ab7d8bf41a115584488/assets/seltz-sponsor-gold.svg" alt="Seltz" width="240" height="72" /></a>
</p>

#### Bronze sponsors

<p align="center">
<a href="https://synthetic.new/?referral=FTVR2kb0"><img src="https://raw.githubusercontent.com/hashgraph-online/hol-guard/451f3fee55db9fe86c42f545606a25af8ae8b66f/assets/synthetic-sponsor-bronze.png" alt="Synthetic" width="160" height="48" /></a>
&nbsp;&nbsp;&nbsp;
<a href="https://www.firecrawl.dev/referral?rid=SLPLSKAU"><img src="https://raw.githubusercontent.com/hashgraph-online/hol-guard/451f3fee55db9fe86c42f545606a25af8ae8b66f/assets/firecrawl-sponsor-bronze.png" alt="Firecrawl" width="160" height="48" /></a>
</p>

<p align="center"><sub>HOL Guard を支援してくださるスポンサーの皆様に感謝します。一部のスポンサーリンクはリファラルリンクです。<br>スポンサーシップが Guard の決定やカバレッジを変えることは決してありません。Guard 内のスポンサー付きリスティングが何かを有効化したり接続したりすることは決してなく、<br>あなたが接続したインテグレーションは、スポンサーであるかどうかを問わず、すべてのプロバイダーに同じルールで証拠を追加します。</sub></p>
<p align="center">
<a href="https://hol.org/advertise"><img src="https://img.shields.io/badge/Become_a_sponsor-hol.org%2Fadvertise-1e3970?style=flat" alt="Become a sponsor" height="22"></a>
</p>
<!-- hol-sponsors:end -->

## HOL Guard をインストール

Python 3.10 以降、[pipx](https://pipx.pypa.io/stable/how-to/install-pipx.html)、そして対応するネイティブランタイムが必要です。インストール前に [プラットフォームサポートと Windows ARM64 のセットアップ注記](docs/guard/get-started.md#platform-support) を確認してください。

```bash
pipx install hol-guard
hol-guard init
```

初回実行ウィザードは、サポートされているエージェントを発見し、保護のセットアップを順に案内します。ダッシュボードを開くこと、エージェントインテグレーションのインストール、オプションのクラウドサービスへの接続を含め、各セットアップ変更の前に確認します。

**Python の推奨事項:** 上記の `pipx` インストールには Python 3.11 以降を使ってください。[pipx の現在のインストールガイド](https://pipx.pypa.io/stable/how-to/install-pipx.html) に沿ったものです。HOL Guard 自体は Python 3.10+ をサポートしているため、これはセットアップの推奨事項であり、パッケージの最小サポート Python バージョンの変更ではありません。

インストールを確認します:

```bash
hol-guard --version
hol-guard status
```

既存のインストールを更新するには:

```bash
hol-guard update
```

手動セットアップについては [インストールガイド](docs/guard/get-started.md) を参照してください。アップグレードの文脈を含む注釈付きリリースノートは [hol.org/guard/releases](https://hol.org/guard/releases) にあり、生のリリースとプレリリースは [GitHub リリースページ](https://github.com/hashgraph-online/hol-guard/releases) にあります。

## HOL Guard が守るもの

| Surface | Protection |
| :--- | :--- |
| **Shell commands and file access** | Reviews destructive operations, sensitive file access, credential exposure, and suspicious outbound commands. |
| **Package installs** | Evaluates supported package-manager operations against supply-chain intelligence before installation. |
| **Plugins, skills, and agent configuration** | Inventories local artifacts and reviews new or changed tools before launch. |
| **MCP servers and tools** | Inspects server configuration and reviews tool calls through supported hooks and managed proxies. |
| **Browser actions** | Reviews browser MCP tool calls by action, site, and browser profile. A routine task costs at most one card per site; cookies, scripts, file transfers, and password or payment fields are reviewed every time. Optional site-reputation providers can only make Guard more careful. Browser calls that reach a harness hook without the browser relay are reviewed as ordinary MCP tool calls. |
| **Prompts and tool results** | Screens supported events for prompt injection and sensitive content. |
| **Approvals and evidence** | Routes decisions to native prompts or the approval center, and records local receipts for review. |

Guard は、ネイティブのエージェントフック、マネージド MCP プロキシ、起動インテグレーションを通じて接続します。カバレッジは各エージェントが公開するイベントに依存します。[サポートマトリクス](docs/guard/harness-support.md) には、インテグレーションごとの強制、承認の配信、失敗時の挙動が文書化されています。

## サポートされている AI エージェント

Codex、Claude Code、GitHub Copilot CLI、Cursor、Cline、Gemini CLI、Grok、Hermes、Kimi Code、Pi、oh-my-pi、OpenClaw、OpenCode、Antigravity、ZCode、Devin、Qoder。[Paseo](docs/guard/paseo.md) はこれらのネイティブプロバイダインテグレーションを通じてサポートされ、プロバイダーごとのカバレッジがあります。

たとえば、Codex を明示的にセットアップするには:

```bash
hol-guard install codex
hol-guard run codex --dry-run
hol-guard run codex
```

ドライランは、起動前に現在の成果物の状態を記録します。Codex については、Guard はネイティブの pre-tool フックをインストールし、それらのフックが欠けていたり無効だったりする場合はマネージド起動を拒否します。

[Agent support matrix](docs/guard/harness-support.md) · [Troubleshooting](docs/guard/troubleshooting.md)

<a id="guard-operations"></a>

## 日常の使い方

| Task | Command |
| :--- | :--- |
| Check protection status | `hol-guard status` |
| Diagnose an agent integration | `hol-guard doctor codex` |
| Inspect changes before launch | `hol-guard diff codex` |
| Review pending approvals | `hol-guard approvals` |
| Approve or deny a request | `hol-guard approvals approve <request-id>` / `hol-guard approvals deny <request-id>` |
| Read decision history | `hol-guard receipts` |
| List tracked artifacts | `hol-guard inventory` |
| Export an AI bill of materials | `hol-guard abom --format json` |
| Scan workspace dependencies | `hol-guard supply-chain scan` |
| Connect optional cloud sync | `hol-guard connect` |

<a id="guard-troubleshooting"></a>
<a id="inspect-command-protection-without-running-it"></a>

### 停止されたコマンドを理解する

コマンドの分類とマッチしたルールを検査します:

```bash
hol-guard command test 'rm -rf ./build'
hol-guard command explain 'git clean -ndx'
hol-guard command extensions command.git --json
```

`command test` と `command explain` は、コマンドを実行したり承認を作成したりすることなく検査します。保留中のリクエストを解決するには `hol-guard approvals` を、記録された決定をレビューするには `hol-guard receipts` を使ってください。

[Extension directory](docs/guard/extensions/README.md) には、Rust でコンパイルされたカタログから生成されたコマンドカバレッジが一覧されています。外部コントリビューションには明示的なオプトインが必要です。必須のコア保護は有効なままです。カバレッジを追加するには、[Extension contribution guide](docs/guard/extensions/contributing.md) に従ってください。

### パッケージをチェックする

```bash
hol-guard supply-chain sync
hol-guard supply-chain scan
hol-guard supply-chain explain minimist@1.2.5 --ecosystem npm
```

パッケージの判定には、利用可能なアドバイザリ証拠とエコシステムのカバレッジが含まれます。パッケージマネージャーの傍受については [get-started ガイド](docs/guard/get-started.md) を、誤検知の扱いについては [remediation ガイド](docs/guard/remediation.md) を参照してください。

<a id="scanner-quickstart"></a>
<a id="choose-the-right-package"></a>

## プラグインスキャナー

このリポジトリは `plugin-scanner` も同梱しています。エージェントプラグイン、スキル、MCP インテグレーションを公開する前に、セキュリティと品質のチェックを行いたいメンテナー向けの CLI です。

```bash
pipx install plugin-scanner
plugin-scanner scan .
plugin-scanner lint .
plugin-scanner verify .
```

| Command | Purpose |
| :--- | :--- |
| `scan` | Security findings and a quality report across detected package surfaces. |
| `lint` | Rule-level authoring feedback. |
| `verify` | Install-surface and runtime readiness checks. |
| `submit` | A submission artifact for one plugin package. |
| `doctor` | Component diagnostics and troubleshooting bundles. |

スキャナーは Codex、Claude Code、DeepSeek Harness、Gemini CLI、Kimi Code、OpenCode のパッケージ形式を検出します。一覧するには `plugin-scanner --list-ecosystems` を、選択するには `--ecosystem` を使ってください。Codex マーケットプレイスのルートでは、ローカルのプラグインエントリを自動的に発見します。

チェックは、マニフェスト、シークレット、MCP トランスポートとコマンド設定、承認の既定、スキル、依存関係ロックファイル、GitHub Actions の権限をカバーします。オプションの Cisco インテグレーションは、スキルと MCP の分析を追加します。レポートは text、JSON、Markdown、SARIF に対応します。

スキャナーがスキル、コマンド、フック、MCP サーバーなどのランタイムを持つ表面を検出すると、text、Markdown、JSON、GitHub Action のサマリーには、レポート専用の **Guard coverage context** セクションが含まれます。これは、検出された表面をチェックインされた Guard ハーネスの主張に結び付け、静的スキャンがローカルの Guard インストールやライブの強制結果を証明するものではないことを説明します。マッピングされたランタイム表面が存在しない場合はこのセクションは省略され、ネットワークリクエストは行いません。JSON の形と境界については [coverage context contract](docs/guard/scanner-coverage-bridge.md) を参照してください。

```bash
plugin-scanner scan . --format sarif --output plugin-scanner.sarif
plugin-scanner scan . --fail-on-severity high
```

品質グレードは、各パッケージに適用可能なチェックを使います。信頼スコアリングには別個の来歴と重みがあります。[skill](docs/trust/skill-trust-local.md)、[MCP](docs/trust/mcp-trust-draft.md)、[plugin](docs/trust/plugin-trust-draft.md) のスコアリングリファレンスを参照してください。

<a id="ci-and-automation"></a>

### すべてのランタイム向けにプラグインをパッケージする

`hol-guard plugin` は Plugin Kit です。Claude Code プラグイン、Codex プラグイン、Gemini CLI 拡張、MCP Registry の `server.json`、スキルのフォルダなど、1つのプラグインソースを指定すると、ソースをチェックし、それを使える各エージェントランタイム向けに、読み込み可能なコピーを書き出します。ローカルで動作し、あなたが名指したフォルダだけを読み、ネットワーク呼び出しは行いません。

```bash
hol-guard plugin check            # what marketplaces and runtime loaders would reject
hol-guard plugin package          # writes dist/hol-plugin/<runtime>/ for each runtime
hol-guard plugin convert --to agent-plugins   # Agent Plugins 1.0 package, checked against the spec
hol-guard plugin links            # install commands per runtime, plus listing links
hol-guard plugin card             # draft .well-known plugin card as JSON
hol-guard plugin init --name my-plugin   # scaffold a new plugin in an empty folder
```

ランタイム: `claude-code`、`codex`、`gemini-cli`、`cursor`、`vscode`、`opencode`、`mcp-registry`、`agent-skills`、`agent-plugins`。 [Plugin Kit ガイド](docs/guard/plugin-kit.md) を参照してください。

### GitHub Actions

スキャナーをプラグインリポジトリに追加します:

```yaml
name: Plugin security
on: [push, pull_request]

permissions:
  contents: read

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@df4cb1c069e1874edd31b4311f1884172cec0e10 # v6
      - uses: hashgraph-online/ai-plugin-scanner-action@fdb49f9d85321a2ced2933301b395dd3c1ce9c8f # v1.2.631
        with:
          plugin_dir: "."
          min_score: 80
          fail_on_severity: high
```

SARIF アップロード、提出ワークフロー、機械可読出力については [アクションのドキュメント](https://github.com/hashgraph-online/ai-plugin-scanner-action) を参照してください。アクションのソースは [`action/`](action/) で管理されています。

<a id="install-the-package-you-need"></a>
<a id="resolver-safe-cisco-extra"></a>

### オプションの Cisco 分析

ベースラインのパッケージは Cisco の依存関係なしで動作します。Cisco スキルスキャンを追加するには、Python 3.11 から 3.14 を使い、分離された環境に extra をインストールします:

```bash
pipx install 'plugin-scanner[cisco]'
```

Cisco MCP 分析には、リポジトリの [Docker イメージ](Dockerfile) か、`cisco-mcp` 依存関係グループを使います:

```bash
uv sync --extra dev --extra cisco --group cisco-mcp --python 3.13
uv run plugin-scanner scan . --cisco-skill-scan on --cisco-mcp-scan on
```

公開されている `cisco` extra はスキルスキャンを提供し、別個の `cisco-mcp` グループが MCP スキャナーを提供します。依存関係のバージョンと Python の制約は [`pyproject.toml`](pyproject.toml) で管理されています。

## エコシステムサポート

| Ecosystem | Detection surfaces |
| :--- | :--- |
| Codex | `.codex-plugin/plugin.json`, `marketplace.json`, `.agents/plugins/marketplace.json` |
| Claude Code | `.claude-plugin/plugin.json`, `.claude-plugin/marketplace.json` |
| DeepSeek Harness | `package.json` with `dsh.bundle`, declared patches, and Cordis `apply(ctx)` exports, or `dsh.bundle.mode` set to `"patch"` for patch-only bundles |
| Gemini CLI | `gemini-extension.json`, `commands/**/*.toml` |
| Kimi Code | `kimi.plugin.json`, `.kimi-plugin/plugin.json`, declared skills, agents, commands, prompts, and MCP servers |
| OpenCode | `opencode.json`, `opencode.jsonc`, `.opencode/commands`, `.opencode/plugins` |

リポジトリ内のサポート対象パッケージを検出するには `--ecosystem auto` を、エコシステムを明示的に選択するには次のようにします:

```bash
plugin-scanner scan ./plugins-repo --ecosystem claude
plugin-scanner scan ./dsh-plugin --ecosystem deepseek-harness
```

## スキャナーがチェックするもの

| Category | Coverage |
| :--- | :--- |
| Manifest validation | Required fields, versions, declared paths, interface metadata, links, and assets. |
| Security | Hardcoded secrets, unsafe MCP commands and transports, and risky approval defaults. |
| Operational security | GitHub Actions permissions and pinned dependencies, privileged checkout patterns, Dependabot, and lockfiles. |
| Plugin packaging | README and license files, skill frontmatter, ignore rules, and accidentally committed environment files. |
| Marketplace | Manifest validity, local package discovery, and safe source paths. |
| Skill and MCP analysis | Analyzer availability, findings, and analyzability from optional Cisco integrations. |
| Code quality | Dynamic code execution and shell-injection patterns. |

## 信頼スコアリングの仕組み

Plugin Scanner は、信頼の来歴と並べて品質グレードを報告します。品質スコアは適用可能なチェック全体で正規化されるため、オプションの表面がパッケージのグレードを膨らませることはありません。

スキルの信頼は HCS-28 のベースラインアダプター ID、重み、分母のルールを使います。MCP と Codex プラグインの信頼は、ローカルの仕様に文書化された明示的なアダプター、重み、コントリビューションモードを使います:

- [Skill Trust Local Draft](docs/trust/skill-trust-local.md)
- [MCP Trust Draft](docs/trust/mcp-trust-draft.md)
- [Codex Plugin Trust Draft](docs/trust/plugin-trust-draft.md)

<a id="quality-suite-commands"></a>

## CLI の使い方

```bash
# Structured security report
plugin-scanner scan ./my-plugin --format json --profile public-marketplace

# Inspect authoring rules
plugin-scanner lint ./my-plugin --list-rules
plugin-scanner lint ./my-plugin --explain README_MISSING

# Apply supported mechanical fixes
plugin-scanner lint ./my-plugin --fix --profile strict-security

# Verify package readiness; --online permits live probes
plugin-scanner verify ./my-plugin --format json
plugin-scanner verify ./my-plugin --online --format text

# Generate a submission artifact for one plugin
plugin-scanner submit ./my-plugin --profile public-marketplace --attest dist/plugin-quality.json

# Collect component diagnostics
plugin-scanner doctor ./my-plugin --component mcp --bundle dist/doctor.zip
```

リポジトリのマーケットプレイスについては、`scan`、`lint`、`verify`、`doctor` はルートを対象にできます。`submit` は1つのプラグインパッケージを対象にします。

## Codex 仕様との整合

スキャナーは Codex プラグインのマニフェスト、インターフェースメタデータ、宣言された資産、マーケットプレイスパッケージを認識します:

- ローカルのマニフェストパスは `./` プレフィックスを使います。`lint --fix` はそれらを保持または追加します。
- `.agents/plugins/marketplace.json` が推奨されるマーケットプレイスの場所で、互換性のためルートの `marketplace.json` もサポートされます。
- インターフェースの検証は、文書化されていない `type` フィールドを要求することなく、宣言されたリンクと資産をチェックします。
- `verify --online` は HTTP リモートの到達可能性をチェックします。Stdio サーバーの実行は、手動レビューのためスキップされます。

上流の形式については、[Codex プラグインドキュメント](https://developers.openai.com/codex/plugins) と [Model Context Protocol 仕様](https://modelcontextprotocol.io) を参照してください。

## 設定＋ベースラインの例

スキャナーを `.plugin-scanner.toml` で設定します:

```toml
[scanner]
profile = "public-marketplace"
baseline_file = "baseline.txt"
ignore_paths = ["tests/*", "fixtures/*"]

[rules]
disabled = ["README_MISSING"]
severity_overrides = { CODEXIGNORE_MISSING = "low" }
```

GitHub Action では、リポジトリ所有の設定とベースラインが判定を変えられるようにする前に、`trust_repository_policy: true` が必要です。そのオプションは、ワークフローに信頼させるつもりのポリシーについてのみ有効にしてください。

## レポート形式

| Format | Use |
| :--- | :--- |
| `text` | Terminal summaries with category totals and findings. |
| `json` | Structured reports for scripts and integrations. |
| `markdown` | Review-ready reports for pull requests and issues. |
| `sarif` | GitHub code scanning and security automation. |

## GitHub Action

[AI Plugin Scanner Action](https://github.com/hashgraph-online/ai-plugin-scanner-action) は、セキュリティゲート、SARIF アップロード、提出の受け付け、レジストリペイロードに対応します。そのソースは [`action/`](action/) にあり、[公開ワークフロー](.github/workflows/publish-action-repo.yml) がアクションバンドルを配布します。

レガシーの [HOL Codex Plugin Scanner Action](https://github.com/hashgraph-online/hol-codex-plugin-scanner-action) は、既存のワークフロー向けに引き続き利用できます。

### プラグイン作者の提出フロー

`submission_enabled: true` を使うと、プラグインが設定されたしきい値を満たしたときに、提出 Issue を開くか再利用します。`submission_token` は、対象の提出リポジトリで Issue を作成する権限を持たなければなりません。アクションは、提出ステータスと Issue URL を出力として発行します。

`submission_score_threshold`、`submission_token`、対象リポジトリのオプションについては、[アクションの入力リファレンス](action/action.yml) を参照してください。

### プラグインエコシステム自動化のためのレジストリペイロード

`registry_payload_output` を設定すると、レジストリやバッジパイプライン向けの機械可読ペイロードを書き出します。アクションは `score`、`grade`、`grade_label`、`max_severity`、`findings_total` の出力も公開し、ジョブサマリーを書くこともできます。

[HOL Registry Broker プラグイン](https://github.com/hashgraph-online/registry-broker-codex-plugin) は、[HOL Plugin Registry](https://hol.org/registry/plugins) におけるエージェントプラグインの例です。その [レジストリリスティング](https://hol.org/registry/plugins/hol%2Fregistry-broker-codex-plugin) は現在の信頼情報を提供します。

## なぜ HOL Guard か

AI エージェントは、1つのセッションの中でコマンドの実行、依存関係のインストール、ファイルの読み取り、外部ツールの呼び出しができます。HOL Guard は、サポートされている実行ポイントでそれらのアクションをレビューし、ポリシー決定、承認リクエスト、領収書を一緒に保持します。

開発者マシン上の AI エージェントセキュリティ、接続されたツールをめぐる MCP セキュリティ、パッケージとプラグインのサプライチェーンチェックに使ってください。チームは Guard Cloud を追加して、ローカル保護を保ちながら共有承認とポリシー管理を行えます。

## よくある質問

### HOL Guard とは何ですか？

HOL Guard は、AI エージェントのためのオープンソースのアンチウイルスであり、ランタイム保護です。シークレットの露出、プロンプトインジェクション、破壊的なアクション、悪意のある依存関係などのリスクについて、サポートされているツール呼び出し、シェルコマンド、ファイルアクセス、パッケージ操作をレビューします。エンドポイントアンチウイルスとは異なり、マシン全体はスキャンしません: サポートされているエージェントがそのフックを通じて送るアクションだけを見て、一部のイベントはフェイルオープンするか、観察されるだけです。[サポートマトリクス](docs/guard/harness-support.md) が、エージェントごとにそれらの制限を名指しています。

### HOL Guard はクラウドアカウントなしで動作しますか？

はい。ローカル保護、CLI コマンド、承認、領収書はサインインなしで動作します。Guard Cloud はオプションで、同期された証拠、チームコントロール、フリートの可視性を追加します。機能の境界については [Local Guard vs. Guard Cloud](docs/guard/local-vs-cloud.md) を参照してください。

### HOL Guard はどの AI エージェントをサポートしますか？

Guard には、Codex、Claude Code、GitHub Copilot CLI、Cursor、Cline、Gemini CLI、Grok、Hermes、Kimi Code、Pi、oh-my-pi、OpenClaw、OpenCode、Antigravity、ZCode、Devin、Qoder 向けのアダプターが含まれています。[Paseo](docs/guard/paseo.md) はこれらのネイティブプロバイダインテグレーションを通じてサポートされ、プロバイダーごとのカバレッジがあります。[サポートマトリクス](docs/guard/harness-support.md) は、各アダプターがどのイベントと強制パスをサポートするかを説明しています。

### HOL Guard と Plugin Scanner の違いは何ですか？

あなたのマシン上のエージェント活動を保護するには `hol-guard` をインストールします。プラグインパッケージを検査し、CI でセキュリティと品質のチェックを強制するには `plugin-scanner` をインストールします。このリポジトリは両方のディストリビューションをビルドして公開します。

### HOL Guard は MCP サーバーをどのように保護しますか？

Guard は MCP サーバーの設定を検査し、エージェントフックとマネージドプロキシを通じて、サポートされている MCP ツール呼び出しをレビューします。Plugin Scanner は MCP 設定と HTTP リモートの到達可能性をチェックします。オプションの Cisco MCP 分析は静的なセキュリティ所見を追加します。

### Guard が私のコマンドを停止させたのはなぜですか？

そのアクションは、有効なポリシーの下で承認を必要とするか、そのツールや成果物が変更された可能性があります。まず `hol-guard approvals` を使い、`hol-guard command explain '<command>'` でコマンドを検査し、`hol-guard receipts` で記録された決定をレビューしてください。

## ドキュメント

登録や古いネイティブ権限のエラーについては、[extension-control recovery](docs/guard/extension-control-recovery.md) を参照してください。

| Guide | Contents |
| :--- | :--- |
| [Get started](docs/guard/get-started.md) | Installation, manual setup, package protection, and common commands. |
| [Agent support](docs/guard/harness-support.md) | Integration coverage and approval behavior. |
| [Architecture](docs/guard/architecture.md) | Runtime components and decision flow. |
| [Browser protection](docs/guard/browser-protection.md) | Browser reviews, site grants, the Browser area, and how to report a prompt. |
| [Provider integrations](docs/guard/provider-integrations.md) | Site-reputation providers: settings, signals, effect levels, and failure modes. |
| [Policy specification](spec/guard-policy/v1alpha1/README.md) | GuardPolicy document format. |
| [Policy recipes](docs/guard/policy-recipes.md) | Configuration examples for common workflows. |
| [Extensions](docs/guard/extensions/README.md) | Built-in command rules and contribution guidance. |
| [Native extension authoring](docs/guard/extension-builder/README.md) | Canonical JSON sources, the Rust compiler, portable fixtures, and review kits. |
| [Contribute an extension](#contribute-a-new-extension) | Generate, review, integrate, and test a new extension with the CLI. |
| [Local vs. cloud](docs/guard/local-vs-cloud.md) | Local capabilities and optional cloud services. |
| [Troubleshooting](docs/guard/troubleshooting.md) | Diagnosis and recovery. |
| [Security](SECURITY.md) | Vulnerability reporting and disclosure policy. |

## 新しい拡張機能をコントリビュートする

新しい AI コーディングエージェントや IDE を統合するには、別個の [harness adapter contribution guide](docs/guard/adapter-contributions.md) を使ってください。ハーネスアダプターは、発見、マネージドセットアップ、イベント統合を提供します。以下のコマンド拡張は CLI ツールのポリシーカバレッジを追加するもので、エージェントフックはインストールしません。

コマンド拡張は、**Rust によってコンパイルされ評価される宣言的 JSON** として作成されます。メタデータ、権限、マッチャーツリー、安全なバリアントを `contributions/command-sources/command.<name>.json` に追加し、その後、ポータブルな JSON フィクスチャで挙動を検証します。ほとんどの拡張は既存のネイティブ操作を組み合わせます。新しい Rust 操作が必要なのは、既存のマッチャー契約でその挙動を表現できない場合だけです。

| Contribution | Authoring input | Verification |
| :--- | :--- | :--- |
| Command coverage | `contributions/command-sources/command.<name>.json` | Portable fixtures evaluated by `guard-command-source test`. |
| MCP server knowledge | `contributions/mcp-servers/<id>.json` | MCP contribution tests and native catalog validation. |
| New matcher semantics | Reviewed Rust changes in `rust/crates/guard-command/` | Native contract, admission, evaluation, and regression tests. |

Rust コンパイラは、コマンド記述子、カタログ、ネイティブマッチャープログラムを生成します。Python は CLI、ビルドオーケストレーション、テストの一部であり続けます。新しいコマンドカバレッジには Python の検出器やレジストリ登録は不要です。直接のソース作成については [authoring guide](docs/guard/extension-builder/README.md) を、ランタイムの境界については [architecture](docs/guard/command-extension-architecture.md) を参照してください。

**Extension Builder CLI** は、エクスポートされたコマンドメタデータから、それらのコマンドソースとポータブルなフィクスチャを作成できます。MCP インベントリにも対応します。オフラインで動作し、対象ツールをインポートしたり実行したりすることなくエクスポートを読みます。

Builder の plan-and-apply フローを使って、正規のソースとフィクスチャを作成します。範囲のレビューのため、早めにドラフト
PR を開いてください。その PR をレビュー可能とマークする前に、
`scripts/prepare_extension_contribution.py --source ... --fixture ...` を実行して決定的な
プロジェクションを同期し、その後 `hol-guard extensions handoff --repo . --source ... --fixture ...` を実行します。ハンドオフ
チェックは、最終レビューの前に、不足している生成記述子、カタログエントリ、ソースバインディングを捕捉します。

**1. PR でカバレッジを定義する。** 既存または重複するカバレッジについて、[Extension directory](docs/guard/extensions/README.md) と現在の [open pull requests](https://github.com/hashgraph-online/hol-guard/pulls) を確認してください。新しい機能については、**Command extension** テンプレートでドラフト PR を開き、提案する `command.<name>` ID、サポートされる操作、破壊的な例、安全な対応物、上流のリファレンスを含めます。範囲のレビューは PR で行われます。別個の Issue は不要です。既存の拡張がすでにその操作を所有している場合は、それを拡張してください。

[development setup](#development) に従い、その後、あなたの HOL Guard チェックアウトから以下の例を実行してください。`uv run --no-sync` は、そのチェックアウトにインストールされた開発バージョンを使います。

**2. コントリビューションキットを生成する。** この例は、チェックインされた合成の `samplectl` インベントリを使います。あなた自身のコントリビューションについては、入力とメタデータを、あなたのツールのエクスポートと公開のパブリッシャー詳細に置き換えてください。

```bash
uv run --no-sync hol-guard extensions generate --from cli \
  --input docs/guard/extension-builder/examples/cli-surface.json \
  --slug samplectl --executable samplectl --name 'Sample CLI' \
  --publisher community.example --publisher-name 'Example Maintainer' \
  --homepage https://example.test/samplectl \
  --upstream-version 1.0.0 --output samplectl-kit

uv run --no-sync hol-guard extensions validate samplectl-kit
```

出力ディレクトリは新しいもので、既存の親ディレクトリが必要です。コマンドキットには `discovery.json`、`review.json`、`report.json`、正規の JSON ソース、ポータブルなネイティブフィクスチャ、生成された記述子、ファイルマニフェストが含まれます。MCP キットには、そのコントリビューション用メタデータと生成された Python テストが含まれます。

その他の入力: `--from help` は保存されたコマンドヘルプを読みます。`--from click` は Click の `Context.to_info_dict()` エクスポートを読みます。`--from oclif` は `oclif.manifest.json` を読みます。`--from mcp` はエクスポートされた完全な `tools/list` 結果を読みます。`--from snapshot` は `discovery.json` を再生します。上記の `cli` の例は、正規化された `guard.cli-surface.v1` JSON を使います。

MCP コントリビューションについては、ジェネレーターは `--executable` の代わりに `--launcher` と `--package` を使います。完全なコマンドとページネーションの要件については [MCP kit example](docs/guard/extension-builder/README.md#generate-an-mcp-kit) を参照してください。

**3. 操作をレビューして再生成する。** `report.json` を読み、発見された操作を上流の実装と比較します。編集する前にレビューファイルをコピーしてください:

```bash
cp samplectl-kit/review.json samplectl-review.json
```

`samplectl-review.json` を編集し、その discovery バインディングと操作 ID をそのまま保ちます。CLI 操作は `review` または `block` を使います。ルート操作は `review` のままです。評価したエントリには、根拠と公開 HTTPS 証拠リファレンスとともに `reviewed: true` を設定します。`safeArgv` は、正確で検証済みの安全な呼び出しについてのみ追加します。[review format](docs/guard/extension-builder/README.md#review-and-recompile) には、完全なエントリ例が含まれています。

レビュー後、保存されたスナップショットを再コンパイルします:

```bash
uv run --no-sync hol-guard extensions generate --from snapshot \
  --input samplectl-kit/discovery.json \
  --review samplectl-review.json --output samplectl-reviewed

uv run --no-sync hol-guard extensions validate samplectl-reviewed
uv run --no-sync hol-guard extensions diff samplectl-kit samplectl-reviewed

"$HOL_GUARD_NATIVE_SOURCE_COMPILER" test \
  < samplectl-reviewed/artifacts/tests/fixtures/command-source-samplectl.v1.json
```

`diff` は、等しいキットでは `0` を、妥当なキットが異なる場合は `1` を返します。Rust フィクスチャランナーは、コマンドテキストを実行することなく評価します。上流のエクスポートが変更されたら、新しいスナップショットを生成してレビューしてください。

**4. 統合をプレビューして適用する。** あなたのコントリビューションブランチで、現在のチェックアウトへの変更をプレビューします:

```bash
uv run --no-sync hol-guard extensions apply samplectl-reviewed --repo .
```

一覧されたパスと生成されたファイルを検査します。表示されたプランダイジェストを、実行する前に次のコマンドへコピーしてください:

```bash
uv run --no-sync hol-guard extensions apply samplectl-reviewed --repo . \
  --expected-plan THE_PRINTED_PLAN_DIGEST \
  --write
```

書き込みは、正規のソース、フィクスチャ、生成されたコントリビューション記述子、外部信頼マップ、パッケージング、作成所有権レコードを統合します。完全なプログラムとカタログの再生成は次のステップで行います。既存の ID や競合するファイルは、レビューのために統合を止めます。

**5. テストしてプルリクエストを提出する。** [native validation sequence](docs/guard/extension-builder/VALIDATION.md) に従って、完全なカタログを再生成し、そのプログラムに対してコンパイラとランタイムをリビルドし、統合されたソースに対してコントリビューションのフィクスチャを実行します。これは既存の拡張の更新もカバーします。パッケージされたベースラインへの追加が既存の ID と競合する場合です。その後、コントリビューションチェックを実行し、公開ディレクトリを再生成します:

```bash
uv run --no-sync python scripts/release/stage_guard_cloud_review_artifacts.py
uv run --no-sync pytest -q \
  tests/test_guard_extension_contribution.py \
  tests/test_guard_extension_trust.py \
  tests/test_native_source_program.py \
  tests/test_guard_command_extension_registry.py
uv run --no-sync python scripts/export_extension_directory.py
uv run --no-sync python scripts/export_extension_directory.py --check
uv run --no-sync python scripts/render_command_extension_directory.py
uv run --no-sync python scripts/render_command_extension_directory.py --check
git diff --check
```

破壊的な操作、安全なプレビュー、エイリアス、並べ替えられたフラグ、クォーティング、不正な入力、複合コマンドのフィクスチャケースを追加してください。ネイティブのセマンティクスを変更するときは Rust チェックを、ツーリングを変更するときは関連する Python チェックを実行します。最終的な diff を検査し、正規の入力、生成されたプロジェクション、フィクスチャ、作成レコードをコミットし、テスト結果とともに `main` に対する既存のドラフト PR を更新します。ハンドオフチェックが通った後に、レビュー可能とマークしてください。スクラッチのキットディレクトリと生の上流エクスポートは PR に含めないでください。

**コミュニティコントリビューションは External のままで、既定ではオフです。** テストは、ローカルの管理者が有効にするまでそれらが不活性であることを証明しなければなりません。コントリビューションを生成、適用、またはマージしても、それは有効化されませんし、そのルールが Guard の必須の保護を弱めることもできません。

[Full builder reference](docs/guard/extension-builder/README.md) · [Contribution review requirements](docs/guard/extensions/contributing.md) · [External extension contract](docs/guard/extension-contributions.md) · [Builder validation](docs/guard/extension-builder/VALIDATION.md)

<a id="quick-start-for-contributors"></a>

## 開発

開発ツールチェーンには、Python 3.10 以降、[uv](https://docs.astral.sh/uv/)、そして [`rust/rust-toolchain.toml`](rust/rust-toolchain.toml) にピン留めされた Rust 1.89.0 が含まれます。Rust はネイティブランタイムと拡張コンパイラをビルドし、Python は CLI と開発ツーリングを提供します。以下のコマンドは、リポジトリのルートからの POSIX シェルを使います。Windows のセットアップと、変更の種類ごとのチェックについては [CONTRIBUTING.md](CONTRIBUTING.md) を参照してください。

```bash
git clone https://github.com/hashgraph-online/hol-guard.git
cd hol-guard
uv sync --frozen --extra dev
rustup toolchain install 1.89.0 --profile minimal --component rustfmt --component clippy
cargo +1.89.0 build --locked --release --manifest-path rust/Cargo.toml \
  -p guard-command --bin guard-command-source
cargo +1.89.0 build --locked --release --manifest-path rust/Cargo.toml \
  -p hol-guard-runtime

export HOL_GUARD_NATIVE_SOURCE_COMPILER="$PWD/rust/target/release/guard-command-source"
export HOL_GUARD_NATIVE_TEST_SOURCE_COMPILER="$HOL_GUARD_NATIVE_SOURCE_COMPILER"
export HOL_GUARD_NATIVE_BINARY="$PWD/rust/target/release/hol-guard-runtime"

uv run --no-sync python scripts/build_native_command_program.py \
  --compiler "$HOL_GUARD_NATIVE_SOURCE_COMPILER" --check
uv run --no-sync pytest tests/test_guard_extension_builder_public_docs.py \
  tests/test_native_source_program.py --tb=short
```

それらのコンパイラ上書きは、編集可能なチェックアウトのためのものです。インストールされたネイティブホイールは、同梱のコンパイラを使い、そのマニフェストを検証します。正規のソースや Rust のセマンティクスを変更した後は、[validation guide](docs/guard/extension-builder/VALIDATION.md) の説明に従ってプロジェクションを再生成し、リビルドしてください。

Python ツーリングとパッケージの変更については:

```bash
uv run --no-sync ruff check src tests
uv run --no-sync ruff format --check src tests
uv build
```

オプションの Cisco カバレッジについては、上記の依存関係グループコマンドを使ってください。コントリビューションの要件については [CONTRIBUTING.md](CONTRIBUTING.md) を、統合テストについては [testing matrix](docs/guard/testing-matrix.md) を参照してください。

## リソース

- [HOL Plugin Registry](https://hol.org/registry/plugins)
- [HOL Plugin Security dataset on Hugging Face](https://huggingface.co/datasets/HashgraphOnline/hol-plugin-security)
- [HOL Standards Documentation](https://hol.org/docs/standards)
- [OpenAI Codex Plugin Documentation](https://developers.openai.com/codex/plugins)
- [Model Context Protocol Documentation](https://modelcontextprotocol.io)
- [Cisco AI Skill Scanner](https://pypi.org/project/cisco-ai-skill-scanner/)
- [Cisco AI MCP Scanner](https://pypi.org/project/cisco-ai-mcp-scanner/)
- [HOL GitHub Organization](https://github.com/hashgraph-online)

## コミュニティ

[HOL](https://github.com/hashgraph-online) によって管理されています。

- [Report a bug or request a feature](https://github.com/hashgraph-online/hol-guard/issues)
- [Browse release notes](https://hol.org/guard/releases)
- [See who builds Guard](https://hol.org/guard/contributors)
- [Browse raw GitHub releases](https://github.com/hashgraph-online/hol-guard/releases)
- [Explore the plugin security dataset](https://huggingface.co/datasets/HashgraphOnline/hol-plugin-security)

## ライセンス

[Apache-2.0](LICENSE) の下でライセンスされています。

[![Ask DeepWiki](https://deepwiki.com/badge.svg)](https://deepwiki.com/hashgraph-online/hol-guard)
