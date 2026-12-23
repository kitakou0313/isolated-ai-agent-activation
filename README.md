# isolated-ai-agent-activation

Codexを、許可したLLM、ツール、接続先だけに制限して、Dockerコンテナの中で起動するコマンド `iaa` です。用途はブラウザ操作です。

## 使い方

必要なもの: Docker Desktop、Go 1.26以上、LM StudioなどResponses API対応のLLMサーバー

```sh
go build -o bin/iaa ./cmd/iaa
./bin/iaa check example.toml   # 設定の検査と、許可内容の表示
./bin/iaa run example.toml     # 起動（初回はイメージの作成に数分）
./bin/iaa clean                # 異常終了で残ったコンテナの削除
```

設定の書き方は [example.toml](example.toml) を参照してください。用途ごとにファイルを分けられます。

- LM Studioでは、モデルのコンテキスト長を32768以上にして読み込んでください。初期値のままだと、ページの内容が収まらないことがあります。
- 起動時に表示される `Browser view` のURLを開くと、コンテナ内のChromeが見えます。ログインが必要なサイトでは、Codexにページを開かせてから、この画面で自分でログインします。
- プロファイルは毎回使い捨てです。ログイン状態は終了時に消えます。
- 外部認証を使うサイトでは、認証側のドメインも `allowed_urls` に必要です。

## 仕組み

```
agentコンテナ（外部へ直接出られない）     gatewayコンテナ
  Codex ──────────────────────→ LLMの中継 ──→ 指定したLLM
  chrome-devtools-mcp + Chrome ─→ プロキシ ───→ 許可したドメイン
  noVNC ←─────────────────────── 127.0.0.1 ←── このMacのブラウザ
```

| 保証 | 実現方法 |
|---|---|
| 指定したLLMだけを使う | 中継が接続先とモデル名を固定する |
| 許可したツールだけを使う | Codexの設定に加え、中継がリクエスト内のツール一覧と、LLMからの呼び出しを検査する。CodexのMCPサーバーは `/etc/codex/requirements.toml` でも限定する |
| 許可したURLだけを開く | Chrome側でURL単位、プロキシ側でドメイン単位に制限する |
| JavaScriptを任意に実行しない | MCPサーバーの設定で無効にし、中継でも `initScript` と `javascript:` などのURLを止める |
| ホストのファイルに触れない | agentコンテナには何もマウントしない |

起動のたびに、コンテナの中から実際に抜け出そうとする簡易チェックを行い、1つでも失敗すれば起動しません。

詳しい要件は [docs/spec.md](docs/spec.md) を参照してください。

### 保証しないこと

- カーネルの脆弱性などを使った、コンテナからの脱出
- 許可したサイトへの情報の送信。ログイン中は、そのアカウントでできることはすべて起こりえます
- プロキシでのパス単位の制限（HTTPSではパスが見えないため、Chrome側だけで行います）

## ログ

`~/.local/state/iaa/logs/` に、許可と遮断の記録を起動ごとに残します。会話、ツールの引数、URLのパス、ページの内容は記録しません。

ページの表示が崩れるときは、`"component":"browser","action":"block"` の行を見ると、読み込めなかったドメインが分かります。`iaa-selfcheck` を含む行は起動時のチェック、`*.google.com` などへの遮断はChrome自身の通信です。

## テスト

保証する内容は [docs/spec.md](docs/spec.md) に、番号付きの要件として書いてあります。

```sh
go test ./...                                      # 単体テスト、プロパティベーステスト、仕様との対応の検査
go test ./internal/... -count=1 -rapid.checks=20000 # プロパティごとのケース数を増やす（初期値は100）
go test -tags e2e -count=1 -parallel 4 ./e2e       # 実際のコンテナで制限を破ろうとするテスト
```

- 要件を追加したら、それを確かめるテストの直前に `// spec: <番号>` と書きます。対応するテストのない要件があると `go test .` が失敗します。
- `image/Dockerfile` のCodex、Chrome、MCPサーバーのバージョンは固定しています。上げるときは必ずe2eテストを実行してください。
