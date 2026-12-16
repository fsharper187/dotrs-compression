use alloc::string::String;

#[cfg(feature = "encoding")]
use dotrs::System::Text::GlyphStyle;
use dotrs::System::UtcDateTime;

use crate::archive_common::compose_japanese_voiced_marks;
use crate::common::{CompressionLevel, FilenameEncoding, ZipTextEncoding};

/// ZIP アーカイブのオープン・作成・更新動作モード
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ZipArchiveMode {
    /// 既存アーカイブを読み取り専用で開きます。
    Read,
    /// 新規アーカイブを作成します（既存ファイル上書き時は呼び出し側制御）。
    Create,
    /// 既存アーカイブの読み込み・追記・削除を行います。
    Update,
}

/// ZIP エントリの圧縮方式識別子
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ZipCompressionMethod {
    /// 無圧縮格納 (Method 0)
    Stored = 0,
    /// Deflate 圧縮 (Method 8)
    #[default]
    Deflate = 8,
    /// Zstandard 圧縮 (Method 93)
    #[cfg(feature = "zstd")]
    Zstandard = 93,
}

impl ZipCompressionMethod {
    /// ZIP ヘッダに記録する 16 ビット圧縮方式コードを返します。
    pub const fn as_u16(self) -> u16 {
        match self {
            Self::Stored => 0,
            Self::Deflate => 8,
            #[cfg(feature = "zstd")]
            Self::Zstandard => 93,
        }
    }
}

/// `ZipArchive` を開く際のエンコーディング・ストリーム制御オプション
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ZipOpenOptions {
    /// ファイル名・コメントの文字コード解釈方針
    pub filename_encoding: FilenameEncoding,
    /// Shift_JIS / EUC-JP デコード時の記号・異体字スタイル方針
    #[cfg(feature = "encoding")]
    pub glyph_style: GlyphStyle,
    /// 作成・更新時のファイル名出力エンコーディング方針
    pub text_encoding: ZipTextEncoding,
    /// アーカイブ破棄時に下位ストリームを閉じず保持するかどうか
    pub leave_open: bool,
}

impl Default for ZipOpenOptions {
    fn default() -> Self {
        Self::new()
    }
}

impl ZipOpenOptions {
    /// 既定値（自動判別・UTF-8 出力・`leave_open = false`）のオプションを生成します。
    pub const fn new() -> Self {
        Self {
            filename_encoding: FilenameEncoding::Auto,
            #[cfg(feature = "encoding")]
            glyph_style: GlyphStyle::Standard,
            text_encoding: ZipTextEncoding::ModernUtf8,
            leave_open: false,
        }
    }

    /// ファイル名・コメントのデコード方式を設定します。
    pub const fn with_filename_encoding(mut self, encoding: FilenameEncoding) -> Self {
        self.filename_encoding = encoding;
        self
    }

    /// Shift_JIS / EUC-JP デコード時の記号・異体字スタイルを設定します。
    #[cfg(feature = "encoding")]
    pub const fn with_glyph_style(mut self, style: GlyphStyle) -> Self {
        self.glyph_style = style;
        self
    }

    /// 作成・更新時のファイル名出力エンコーディング方針を設定します。
    pub const fn with_text_encoding(mut self, text_encoding: ZipTextEncoding) -> Self {
        self.text_encoding = text_encoding;
        self
    }

    /// アーカイブ破棄時に下位ストリームを保持するかどうかを設定します。
    pub const fn with_leave_open(mut self, leave_open: bool) -> Self {
        self.leave_open = leave_open;
        self
    }
}

/// ZIP エントリ追加時の圧縮方式・圧縮レベル・属性オプション
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ZipEntryOptions {
    /// 圧縮方式（既定: `Deflate`）
    pub method: ZipCompressionMethod,
    /// 圧縮レベル（既定: `Optimal`）
    pub level: CompressionLevel,
    /// 最終更新時刻（UTC、`None` の場合は現在時刻または既定値）
    pub modified_time: Option<UtcDateTime>,
    /// 外部ファイル属性（MS-DOS / Unix パーミッション）
    pub external_attributes: u32,
    pub(crate) force_zip64: bool,
}

impl Default for ZipEntryOptions {
    fn default() -> Self {
        Self::new()
    }
}

impl ZipEntryOptions {
    /// 既定値（Deflate・`Optimal`・更新時刻未指定・属性 0）で生成します。
    pub const fn new() -> Self {
        Self {
            method: ZipCompressionMethod::Deflate,
            level: CompressionLevel::Optimal,
            modified_time: None,
            external_attributes: 0,
            force_zip64: false,
        }
    }

    /// 圧縮方式を設定します。
    pub const fn with_method(mut self, method: ZipCompressionMethod) -> Self {
        self.method = method;
        self
    }

    /// 圧縮レベルを設定します。
    pub const fn with_level(mut self, level: CompressionLevel) -> Self {
        self.level = level;
        self
    }

    /// 最終更新時刻（UTC）を設定します。
    pub const fn with_modified_time(mut self, modified_time: Option<UtcDateTime>) -> Self {
        self.modified_time = modified_time;
        self
    }

    /// 外部ファイル属性を設定します。
    pub const fn with_external_attributes(mut self, external_attributes: u32) -> Self {
        self.external_attributes = external_attributes;
        self
    }

    /// テスト用: 4 GiB 未満のエントリでも強制的に単一パス ZIP64 昇格を行います。
    #[doc(hidden)]
    pub const fn with_force_zip64(mut self, force: bool) -> Self {
        self.force_zip64 = force;
        self
    }
}

/// ZIP Central Directory から読み取られたエントリメタデータ
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ZipArchiveEntryMeta {
    pub(crate) name: String,
    pub(crate) comment: String,
    pub(crate) compressed_length: u64,
    pub(crate) length: u64,
    pub(crate) crc32: u32,
    pub(crate) compression_method: u16,
    pub(crate) last_write_time: Option<UtcDateTime>,
    pub(crate) external_attributes: u32,
    pub(crate) host_os: u8,
    pub(crate) gp_flag: u16,
    pub(crate) is_dir: bool,
    pub(crate) local_header_offset: u64,
}

impl ZipArchiveEntryMeta {
    /// エントリ名（アーカイブ内相対パス）を無変換 (`Preserve`) のまま返します。
    pub fn name(&self) -> &str {
        &self.name
    }

    /// 結合濁点 (`U+3099`)・結合半濁点 (`U+309A`) を NFC 合成したエントリ名を返します。
    ///
    /// 単独濁点 `゛`/`゜` や半角カナ濁点 `ﾞ`/`ﾟ` は変換せずそのまま保持します。
    pub fn composed_name(&self) -> String {
        compose_japanese_voiced_marks(&self.name)
    }

    /// アーカイブ内の完全パス文字列を返します（`name()` と同一）。
    pub fn full_name(&self) -> &str {
        &self.name
    }

    /// エントリに付随するコメント文字列を返します。
    pub fn comment(&self) -> &str {
        &self.comment
    }

    /// 圧縮後のバイトサイズを返します。
    pub const fn compressed_length(&self) -> u64 {
        self.compressed_length
    }

    /// 展開後の非圧縮バイトサイズを返します。
    pub const fn length(&self) -> u64 {
        self.length
    }

    /// 非圧縮データの CRC-32 チェックサム値を返します。
    pub const fn crc32(&self) -> u32 {
        self.crc32
    }

    /// 16 ビット圧縮方式コード（`0` = Stored, `8` = Deflate, `93` = Zstandard）を返します。
    pub const fn compression_method(&self) -> u16 {
        self.compression_method
    }

    /// 最終更新時刻（UTC）を返します（有効な日時情報がない場合は `None`）。
    pub const fn last_write_time(&self) -> Option<UtcDateTime> {
        self.last_write_time
    }

    /// 外部ファイル属性（下位 16bit MS-DOS / 上位 16bit Unix モード等）を返します。
    pub const fn external_attributes(&self) -> u32 {
        self.external_attributes
    }

    /// このエントリがディレクトリエントリかどうかを返します。
    pub const fn is_directory(&self) -> bool {
        self.is_dir
    }

    /// このエントリが暗号化フラグ（Bit 0 / Bit 6 / AES Method 99）を持つかを返します。
    pub const fn is_encrypted(&self) -> bool {
        (self.gp_flag & 0x0001) != 0
            || (self.gp_flag & 0x0040) != 0
            || self.compression_method == 99
    }

    /// 作成元ホスト OS 識別子（`version_made_by >> 8`、`19` = Darwin/macOS, `3` = Unix 等）を返します。
    pub const fn host_os(&self) -> u8 {
        self.host_os
    }
}
