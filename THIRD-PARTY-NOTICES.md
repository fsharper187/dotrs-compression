# Third-Party Notices and Attributions

`dotrs-compression` は外部クレート（crates.io 等）への依存ゼロ、`#![no_std]` + `core` / `alloc` および `dotrs` 基盤のみで構築された Pure Safe Rust 圧縮・アーカイブライブラリです。
本リポジトリに含まれるアルゴリズム・状態遷移・定数テーブルはすべて公開標準仕様および MIT 互換ライセンスに厳格限定して独自設計・スクラッチ実装されており、**GPL / LGPL / AGPL / MPL 等のコピーレフト系ライセンスに由来するコードおよびテーブルは 0 件（一切含まれません）**です。

---

## 1. 準拠公開標準仕様 (Open Standards)

`crates/dotrs-compression` の各フォーマット実装は、以下の公開標準仕様に準拠しています。

* **IETF RFC 1950:** *ZLIB Compressed Data Format Specification version 3.3*（ZLib ヘッダ検証、Adler-32 チェックサム、`FDICT` 事前辞書）
* **IETF RFC 1951:** *DEFLATE Compressed Data Format Specification version 1.3*（Stored / Fixed / Dynamic Huffman、15bit 深さ制限、LZ77 符号化・復号）
* **IETF RFC 1952:** *GZIP file format specification version 4.3*（`GZipHeader` フラグ群、CRC-32 / ISIZE 検証、複数メンバー連結）
* **IETF RFC 8878:** *Zstandard Compression and the `'application/zstd'` Media Type*（フレーム/ブロック構造、FSE・Huffman テーブル、Repeated Offsets 遷移規則、Formatted/Raw 辞書形式）
* **IETF RFC 9110:** *HTTP Semantics*（`Content-Encoding`：`gzip` / `deflate` / `zstd` デコード契約）
* **PKWARE `.ZIP` File Format Specification (`APPNOTE.TXT`):** Stored (Method 0) / Deflate (Method 8) / Zstandard (Method 93)、EOCD / EOCD64、ZIP64 Extended Information Extra Field (`0x0001`)、Extended Timestamp (`0x5455`)、NTFS Timestamp (`0x000A`)
* **Info-ZIP Application Note Extra Fields:** Info-ZIP Unicode Path Extra Field (`0x7075`) および Info-ZIP Unicode Comment Extra Field (`0x6375`)
* **IEEE Std 1003.1 (POSIX.1-2001) USTAR / PAX (`pax` Interchange Format) ＆ GNU tar 拡張読取仕様:** USTAR ヘッダ、PAX `'x'` / `'g'` 拡張属性、互換参照としての GNU tar `'L'` / `'K'` 長大パスおよび base-256 数値表現の読取仕様
* **Unicode Character Database (UCD) ＆ IBM Code Page 437:** 結合濁点 (`U+3099`)・結合半濁点 (`U+309A`) 合成規則（Unicode License v3 に準拠し `dotrs-compression` 内で最小テーブルとして独自構築）および IBM Code Page 437 256 文字変換表

---

## 2. 設計参照 OSS (MIT License 限定)

### dotnet/runtime (`https://github.com/dotnet/runtime`)

公開名前空間・公開型およびオプション構成（`System::IO::Compression` / `System::Formats::Tar` / `System::Net::Http`）の API 設計整合にあたり、MIT License の下で公開されている `dotnet/runtime` の公開 API 構造を参照しました。
なお、実装コードは外部ソースコードの移植を行わない完全な独自クリーンルーム Pure Safe Rust 実装です。

* **著作権表示:** `Copyright (c) .NET Foundation and Contributors`
* **ライセンス (MIT License):**

```text
The MIT License (MIT)

Copyright (c) .NET Foundation and Contributors

All rights reserved.

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```
