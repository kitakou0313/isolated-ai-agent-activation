# isolated-ai-agent-activation

`iaa` は、AIエージェントをDockerコンテナ内で起動するコマンドである。CodexとClaude Codeに対応する。用途はブラウザ操作である。LLM、ツール、接続先は、許可した対象に限定される。

## 使用方法

必要な環境:

- Docker Desktop
- Go 1.26以上
- エージェントのAPIに対応するLLMサーバー（LM Studioは両方に対応）
  - Codex: Responses API
  - Claude Code: Anthropic Messages API

```sh
go build -o bin/iaa ./cmd/iaa
./bin/iaa check example.toml   # 設定の検査、許可内容の表示
./bin/iaa run example.toml     # 起動（初回はイメージの作成に数分）
./bin/iaa view                 # ブラウザ画面の表示（別のターミナルで実行）
./bin/iaa clean                # 異常終了後に残存したコンテナの削除
```

設定の記述例は [example.toml](example.toml) にある。設定ファイルは用途ごとに分割できる。

- **エージェント**: `[agent]` の `name` で指定する。値は `codex` または `claude` である。省略はエラーとなる。許可できる組み込みツールと確認モードは、エージェントごとに異なる。一覧は [docs/spec.md](docs/spec.md) にある。
- **LLMの認証**: APIキーには対応しない。認証が必要なLLMサーバーは使用できない。Anthropic APIも対象外である。
- **コンテキスト長**: LM Studioでは、32768以上でモデルを読み込む。初期値では、ページ内容が上限を超える場合がある。Claude Codeでは、Claudeのモデル名を含むモデル名に注意する。この場合、コンテキスト長の指定が無効となる可能性がある。
- **起動直後の入力**: Claude Codeでは、画面の表示から数秒後に最初の指示を入力する。ブラウザ操作用のMCPサーバーへの接続前の指示では、LLMはブラウザを操作できない。この場合は、同じ指示を再度入力する。
- **ブラウザ画面**: 起動時に `Browser view` のURLが表示される。このURLでコンテナ内のChromeを閲覧できる。エージェントは、Enterの入力後に起動する。起動後は、エージェントの画面がURLの表示を覆う。別のターミナルでの `iaa view` の実行により、同じ画面が開く。複数のセッションの起動中は `iaa view <セッション名>` とする。Chromeは最初のブラウザ操作で起動する。それまでの画面は空である。
- **ログイン**: ログインが必要なサイトでのみ行う。最初に、利用者がエージェントに対象ページの表示を指示する。次に、利用者がブラウザ画面で手動ログインを行う。
- **プロファイル**: 起動ごとに新規作成される。ログイン状態は終了時に消滅する。
- **外部認証**: 認証側のドメインも `allowed_urls` に必要である。

## 構成

```
agentコンテナ（外部への直接接続は不可）   gatewayコンテナ
  Codex または Claude Code ────→ LLMの中継 ──→ 指定したLLM
  chrome-devtools-mcp + Chrome ─→ プロキシ ───→ 許可したドメイン
  noVNC ←─────────────────────── 127.0.0.1 ←── このMacのブラウザ
```

| 保証 | 実現方法 |
|---|---|
| 指定したLLMのみの使用 | 中継による接続先とモデル名の固定 |
| 許可したツールのみの使用 | エージェントの設定。中継によるツール一覧と呼び出しの検査。`iaa-guard browser` によるMCPツールの限定。`/etc` の管理設定によるMCPサーバーの限定 |
| 許可したURLのみの閲覧 | ChromeによるURL単位の制限。プロキシによるドメイン単位の制限 |
| JavaScriptの任意実行の禁止 | MCPサーバーの設定による無効化。中継による `initScript` と `javascript:` などのURLの拒否 |
| ホストのファイルの隔離 | agentコンテナへのマウントなし |

`iaa` は、起動のたびに隔離の簡易チェックを行う。チェックでは、コンテナ内から実際に脱出を試行する。1項目の失敗でも起動を中止する。

詳細な要件は [docs/spec.md](docs/spec.md) にある。

### パッケージ

| パッケージ | 責務 | エージェントごとの部分 |
|---|---|---|
| `internal/policy` | ホストとコンテナで共有する規則 | `agents.go` |
| `internal/config` | 設定ファイルの読み取りと検査 | なし |
| `internal/agent` | エージェントの起動コマンドと設定の生成 | `codex.go`、`claude.go` |
| `internal/session` | コンテナとネットワークの作成と削除 | なし |
| `internal/relay` | LLMとの通信の検査 | `codex.go`、`claude.go` |
| `internal/proxy` | ブラウザの接続先の検査 | なし |
| `internal/browser` | ブラウザ操作用MCPサーバーのツールの限定 | なし |
| `internal/guard` | コンテナ内で動作するコマンド | なし |

エージェントの追加箇所は次の5つである。不足は `go test ./...` またはe2eテストの失敗原因となる。

- `internal/policy/agents.go` の表
- `internal/relay` の `dialect`
- `internal/agent` の起動設定
- `image/Dockerfile` の `agent-<名前>` ステージ
- `e2e/agents_test.go` の表

### 保証の対象外

- カーネルの脆弱性などを利用した、コンテナからの脱出
- 許可したサイトへの情報の送信。ログイン中は、そのアカウントの全操作が対象となる。
- プロキシでのパス単位の制限。HTTPSのパスはプロキシから不可視である。この制限はChromeのみが担当する。

## ログ

保存先は `~/.local/state/iaa/logs/` である。許可と遮断を起動ごとに記録する。会話、ツールの引数、URLのパス、ページの内容は記録しない。

ページの表示が崩れた場合は、`"component":"browser","action":"block"` の行を確認する。この行は、読み込みに失敗したドメインを示す。次の記録の発生源は、通常はページではない。

- `iaa-selfcheck` を含む行: 起動時のチェック
- `*.google.com` などへの遮断: Chrome自身の通信

## テスト

保証の内容は、番号付きの要件として [docs/spec.md](docs/spec.md) に定義している。

```sh
go test ./...                                      # 単体テスト、プロパティベーステスト、仕様との対応の検査
go test ./internal/... -count=1 -rapid.checks=20000 # プロパティごとのケース数の増加（初期値は100）
go test -tags e2e -count=1 -parallel 4 ./e2e       # 実際のコンテナに対する制限突破の試行
```

- **要件の追加**: 対応するテストの直前に `// spec: <番号>` を記載する。テストのない要件は `go test .` の失敗原因となる。
- **不具合の修正**: 次の順序とする。
  1. 違反した要件を特定する。該当がない場合は、要件を追加する。
  2. 不具合を再現するテストを追加する。修正前のテストの失敗を確認する。
  3. 製品を修正する。テストの成功を確認する。
- **表示または操作の変更**: 「利用者の操作」（UI）の要件とテストを同時に更新する。UIのテストは `e2e/user_test.go` に置く。このテストは、実際の `iaa` を仮想端末で操作する。判定の対象は、その時点で見える画面のみである。`internal/session` の直接の使用とサブコマンドのテスト漏れは、`go test .` の失敗原因となる。仕様に記載のない問題は、この検査では検出できない。
- **バージョンの更新**: `image/Dockerfile` は、Codex、Claude Code、Chrome、MCPサーバーのバージョンを固定している。更新時はe2eテストの実行を必須とする。
