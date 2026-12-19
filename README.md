# imap-connector

Muse などの MCP クライアントから、Tailscale 経由で IMAP メールボックスを読むためのコネクタです。単一の Go バイナリで、MCP サーバ (`/mcp`) と管理画面 (`/admin`) を提供します。

- `/mcp` は `Authorization: Bearer` のみを受け付けます。
- `/admin` は管理画面用のセッション認証のみを受け付けます。ログインには Passkey (WebAuthn) と Argon2id パスワードを使えます。
- IMAP 接続設定は、Muse 用 Bearer から導出した鍵で暗号化して SQLite に保存します。Bearer 自体は SHA-256 ハッシュだけを保存します。
- メールの本文やヘッダーは、設定したルールでリダクションしてから MCP の応答に含めます。添付ファイルのバイト列は応答に含めません。

設計判断と却下した案は [docs/decisions.md](docs/decisions.md) にあります。

## 必要なもの

- Go 1.27 以上（ローカルビルドする場合）
- Docker と Docker Compose
- Tailscale（tailnet 内から HTTPS でアクセスする場合）
- `Authorization: Bearer` を付けられる Streamable HTTP 対応の MCP クライアント

## セットアップ

### 1. 管理パスワードのハッシュを作る

```sh
go run ./cmd/imap-connector hash-password
```

パスワードは 12 文字以上必要です。表示された `$argon2id$...` の文字列を `.env` に書きます。Docker Compose が `$` を展開しないよう、単一引用符で囲んでください。

```sh
cp .env.example .env
```

`.env` の主な項目:

| 変数 | 説明 |
| --- | --- |
| `APP_ADMIN_USER` | 管理画面のユーザー名（既定 `admin`） |
| `APP_ADMIN_PASSWORD_HASH` | 初回起動時の管理パスワードハッシュ。DB に管理者ができた後は DB を優先 |
| `APP_PUBLIC_URL` | 管理画面の公開 HTTPS オリジン（例: `https://host.tailnet.ts.net`）。Passkey に必要。パスや末尾スラッシュは付けない |
| `APP_COOKIE_SECURE` | クッキーに `Secure` を付けるか。本番は `true`。ローカルの `http://` 開発時だけ `false` |
| `APP_LISTEN_ADDR` | 待ち受けアドレス。ローカルは `127.0.0.1:8080`。Compose では `0.0.0.0:8080` に上書き |
| `APP_DB_PATH` | SQLite のパス。Compose では `/data/imap-connector.db` に上書き |

`APP_PUBLIC_URL` を空にすると Passkey は無効になり、パスワードログインだけを使います。

### 2. 起動する

```sh
docker compose up -d --build
```

Compose はコンテナ内の `8080` をホストの `127.0.0.1:18080` にだけ公開します。LAN やインターネットには直接公開されません。

### 3. Tailscale で HTTPS 公開する

```sh
tailscale serve --bg --https=443 http://127.0.0.1:18080
```

表示された `https://<host>.<tailnet>.ts.net/` を `APP_PUBLIC_URL` に設定してコンテナを再起動してください。`tailscale serve` が TLS を終端し、tailnet 内だけに公開します。

### 4. 管理画面から設定する

1. `https://<host>.<tailnet>.ts.net/admin/` を開き、ユーザー名とパスワードでログインします。
2. 「パスキー」で Passkey を登録します。以降はログイン画面の「パスキーでログイン」を使えます。パスワードは緊急用のフォールバックとして残ります。
3. 「IMAP と Bearer」で IMAP ホスト・ポート・ユーザー名・パスワードを入力します。保存時に接続テストを行い、成功すると Bearer が一度だけ表示されます。
4. Bearer を Muse 側の設定に貼り付けます。MCP の URL は `https://<host>.<tailnet>.ts.net/mcp` です。

Bearer は再表示できません。再発行すると古い Bearer は無効になり、IMAP パスワードの再入力が必要です。

### 5. MCP クライアントから使う

Muse 側の MCP 設定例:

```json
{
  "mcpServers": {
    "imap-connector": {
      "type": "http",
      "url": "https://<host>.<tailnet>.ts.net/mcp",
      "headers": {
        "Authorization": "Bearer mcp_..."
      }
    }
  }
}
```

提供するツール:

| ツール | 主な引数 | 動作 |
| --- | --- | --- |
| `list_mailboxes` | なし | IMAP フォルダー一覧を返す |
| `search_emails` | `mailbox`, `unread_only`, `from_address`, `subject`, `since`, `before`, `query`, `limit`, `offset` | 新しい順に要約を返す。`limit` は 1〜100、既定 20 |
| `get_email` | `uid`, `mailbox` | メタデータと plain-text 本文を返す。添付はファイル名・種類・サイズだけ |
| `mark_email_read` | `uid`, `mailbox` | 指定メールに `\Seen` を付ける。ユーザーが明示的に求めたときだけ呼ぶ |

`/mcp` は stateless な Streamable HTTP で、JSON レスポンスを返します。GET には 405 を返します（SSE ストリームを提供しないサーバとしての仕様どおりの挙動です）。

## 認証と秘密情報の扱い

- **管理パスワード**: Argon2id の PHC 文字列。`.env` に置くのは初期ブートストラップ用で、DB に管理者ができた後は DB のハッシュを使います。管理画面から変更すると全セッションを削除します。
- **MCP Bearer**: `mcp_` + 32 バイト乱数。平文は発行時に一度だけ表示し、DB には SHA-256 ハッシュだけを保存します。
- **IMAP 設定**: `HKDF-SHA256(Bearer, salt)` で導出した鍵で AES-256-GCM 暗号化し、host / port / username を AAD に含めます。`/mcp` の各リクエストで Bearer を検証した後、そのリクエスト内だけで復号します。ホスト名だけを書き換えても復号に失敗します。
- **Passkey**: WebAuthn。RP ID とオリジンは `APP_PUBLIC_URL` から作ります。

### パスワードを忘れた・パスキーを失った

```sh
docker compose run --rm imap-connector set-password
```

新しいパスワードを入力すると、DB の管理パスワードを更新して全セッションを削除します。ログイン後、管理画面から不要なパスキーを削除して登録し直せます。

標準入力から渡す場合:

```sh
printf '%s\n' 'new-admin-password-123' | docker compose run --rm -T imap-connector set-password
```

## リダクション

MCP の応答から、次の情報を伏せます。

- 対象: 件名、差出人・宛先の表示名、スニペット、本文、添付ファイル名
- 組み込みルール: メールアドレス、電話番号（日本の固定・携帯・フリーダイヤルと国際番号）、秘密情報パターン（`Bearer ...`、`password=...`、JWT、PEM 秘密鍵）
- 追加ルール: 名前辞書（大文字小文字を無視したリテラル）、カスタム RE2、許可リスト（マッチした範囲は伏せない）
- 置換形式: `[REDACTED:NAME]`、`[REDACTED:EMAIL]`、`[REDACTED:PHONE]`、`[REDACTED:SECRET]`、カスタムは `[REDACTED:<ラベル>]`

既定ではメールアドレス・電話番号・秘密情報パターンが有効で、`From` / `To` / `Cc` のメールアドレス自体は残します。表示名は伏せます。アドレス自体も伏せたい場合は管理画面の「取得とリダクション」で切り替えてください。

置換は元のテキスト上のスパンに対して 1 回だけ行い、置換後の文字列に別ルールを再適用しません。本文の切り詰めはリダクション後に行います。HTML だけのメールはタグを除いたテキストに変換して返します。

## ローカル開発

```sh
go run ./cmd/imap-connector
```

`APP_PUBLIC_URL` を空にするか `http://localhost:8080` にし、`APP_COOKIE_SECURE=false` にすると HTTP で動作を確認できます。テストは次のコマンドで実行します。

```sh
go vet ./...
go test ./...
CGO_ENABLED=0 go build ./cmd/imap-connector
```

管理画面の見た目は白・ベージュ基調のフラットデザインで、外部 CDN やフロントエンドのビルド工程を使いません。

## 制約

- IMAP アカウントは 1 件、Muse 用 Bearer は 1 本です。
- IMAP の取得はツール呼び出しごとに接続・ログイン・ログアウトします。
- `get_email` はメッセージ全体を IMAP から取得して解析しますが、添付のバイト列は応答に含めません。
- メールの送信、添付のダウンロード、フォルダーの作成・削除は対象外です。
