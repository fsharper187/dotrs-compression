# dotrs-compression

`dotrs` 基盤上の **外部クレート依存ゼロ・`#![no_std]` + `alloc`・Pure Safe Rust (`#![forbid(unsafe_code)]`)・Panic-Free** 圧縮・アーカイブライブラリです。
`.NET 11` の `System.IO.Compression` / `System.Formats.Tar` / `System.Net.Http` 互換の名前空間設計に準拠しつつ、Windows (MSVC) および Linux (`glibc` / `musl`) の 3 環境で実機検証されています。

## 設計原則と主な特長

* **外部クレート依存ゼロ (`crates.io` 不使用):** `core` + `alloc` + `dotrs`（`core` / `io` / `fs` / `encoding` / `net`）のみで構築。
* **`#![forbid(unsafe_code)]` 完全徹底:** クレート本体およびテストスイート全体に `unsafe` を一切含みません。OS 固有 API 呼び出し・OS 別 `#[cfg]` もゼロです。
* **Panic-Free・直接添字ゼロ:** 本番クレート内で `unwrap` / `expect` / `panic!` / 境界未検査の `[i]` 添字 / スライス範囲指定 / `split_at` を排除し、破損データ入力時もパニックせず `CompressionError` として安全に失敗します。
* **対応フォーマット（Pure Safe Rust スクラッチ実装）:**
  * **Deflate (RFC 1951) / ZLib (RFC 1950):** `DeflateDecoder`, `DeflateEncoder`, `ZLibDecoder`, `ZLibEncoder`, `DeflateStream`, `ZLibStream`（同期・非同期対応）
  * **GZip (RFC 1952):** `GZipHeader`, `GZipDecoder`, `GZipEncoder`, `GZipStream`（複数メンバー連結・同期/非同期対応）
  * **Zstandard (RFC 8878):** FSE・Huffman・Lv 1〜22 全 9 戦略（Fast / DoubleFast / Greedy / Lazy / Lazy2 / BtLazy2 / BtOpt / BtUltra）・Formatted/Raw 辞書・Pure Safe Rust FastCover 辞書学習・`ZstandardStream`
  * **ZIP (PKWARE APPNOTE / ZIP64 / Info-ZIP `0x7075`):** `ZipArchive` (Read/Create/Update), `ZipFile`（5 段階文字化け防止・単一パス ZIP64 自動昇格・Zip Slip / シンボリックリンク踏み台 / 展開爆弾防御・macOS NFD 3 モード正規化）
  * **TAR (POSIX USTAR / PAX / GNU tar 拡張読取):** `TarReader`, `TarWriter`, `TarFile`（`.tar` / `.tar.gz` / `.tar.zst` 自動判別・非同期・キャンセル・PAX 自動昇格）
  * **HTTP 連携 (`feature = "http"`, opt-in):** `GZipContentDecoder`, `DeflateContentDecoder`（ZLib / Raw 自動判別）, `ZLibContentDecoder`, `ZstandardContentDecoder`, `HttpClientBuilderCompressionExt`

## Cargo Features 一覧

| Feature | 既定 | 説明 |
| :--- | :---: | :--- |
| `deflate` | ON | Deflate (RFC 1951) / ZLib (RFC 1950) / Adler-32 |
| `gzip` | ON | GZip (RFC 1952) マルチメンバー展開・圧縮（`deflate` を有効化） |
| `zstd` | ON | Zstandard (RFC 8878) 展開・圧縮・辞書・FastCover 学習 |
| `zip` | ON | `ZipArchive` / `ZipFile`（`deflate`, `dotrs/fs` を有効化） |
| `tar` | ON | `TarReader` / `TarWriter` / `TarFile`（`dotrs/fs` を有効化） |
| `encoding` | ON | ZIP/TAR ファイル名・コメント向けの CP932 / EUC-JP 自動判別・`LegacyJapaneseDual`（`dotrs/encoding` を有効化） |
| `http` | OFF | `HttpClient` 連携用 `ContentDecoder` 群（`dotrs/net` を有効化。未有効時は通信・TLS ライブラリを一切リンクしません） |

### 利用例

```rust
use dotrs_compression::prelude::*;

let compressed = zstd_compress(b"hello dotrs-compression", CompressionLevel::Optimal)?;
let restored = zstd_decompress(&compressed)?;
```

`http` Feature を有効化した場合の `HttpClient` 連携例：

```rust
use dotrs::System::Net::Http::HttpClient;
use dotrs_compression::prelude::*;

let client = HttpClient::builder()
    .register_compression_decoders()?
    .build();
```

## ビルド・テスト実行方法

本リポジトリ直下で以下のコマンドを実行すると、Windows (MSVC) および WSL2 上の 2 種類の Linux 環境（`dotrs-debian` [glibc] / `dotrs-alpine` [musl]）の計 3 環境でライブラリビルド・統合テストスイートを一括実行します。

```cmd
cargo test-all
```

個別 Feature 構成のビルド検証例：

```cmd
cargo check -p dotrs-compression --no-default-features
cargo check -p dotrs-compression --no-default-features --features "zstd"
cargo check -p dotrs-compression --all-features
```

## 開発体制（AI 駆動開発について）

本プロジェクトは、オーナー自身によるアーキテクチャ方針・機能取捨選択・厳格な設計規約および実機テストゲートの統制のもと、以下の AI ツールを用いて構築しています。

* **要件整理・仕様策定・詳細チャンク設計：** Gemini チャット (Carbon High)
* **ソースコード生成・テスト実装：** Antigravity

## ライセンスと権利帰属方針

* **本リポジトリ：** ソースコードおよび文書は [MIT License](./LICENSE) の下で提供しています。準拠した公開標準仕様および設計参照に関する帰属表示は [`THIRD-PARTY-NOTICES.md`](./THIRD-PARTY-NOTICES.md) を参照してください。
* 本ライブラリは外部コードからの単純移植を行わない独自クリーンルーム実装であり、GPL / LGPL / AGPL / MPL 等のコピーレフト系ライセンスに由来するコードおよびテーブルは一切含まれていません。

## コントリビューション・権利保持に関する方針

本プロジェクトは開発者自身の用途および `dotrs` エコシステムのために構築しているライブラリであり、サプライチェーン安全性の維持および著作権の単一性（オーナー単独での完全な権利保持、ならびに将来の商用ライセンス提供・権利帰属に関する契約柔軟性）を確保するため、**外部からの Pull Request（コードおよび文書の提供）は受け付けておりません**。

## 免責事項・商標について

* 本プロジェクトは個人の独立した研究開発プロジェクトであり、Microsoft Corporation とは一切関係ありません（提携、承認、後援、支援等を受けたものではありません）。記載されている `.NET`、`C#`、`Windows` 等の名称は、米国 Microsoft Corporation の米国およびその他の国における登録商標または商標です。
* 本プロジェクトは Google LLC とも提携・承認等の関係にはありません。記載されている `Gemini` および関連ツール名称は Google LLC の商標です。
