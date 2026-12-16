#[cfg(feature = "encoding")]
use dotrs::System::Text::GlyphStyle;

/// ストリームの動作モード（圧縮または展開）
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CompressionMode {
    /// 圧縮データを元のデータへ展開（解凍）します。
    #[default]
    Decompress,
    /// 入力データを圧縮します。
    Compress,
}

/// 圧縮レベルの指定
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CompressionLevel {
    /// 無圧縮（格納のみ、または最小オーバーヘッド）
    NoCompression,
    /// 速度優先の最速圧縮
    Fastest,
    /// 速度と圧縮率のバランスを取った標準設定
    #[default]
    Optimal,
    /// 圧縮率優先の最大圧縮
    SmallestSize,
    /// コーデック固有の数値レベル直接指定
    Level(i32),
}

impl CompressionLevel {
    /// Deflate / ZLib / GZip 用の圧縮レベル（`0..=9`）へ変換します。
    pub const fn to_deflate_level(self) -> u8 {
        match self {
            Self::NoCompression => 0,
            Self::Fastest => 1,
            Self::Optimal => 6,
            Self::SmallestSize => 9,
            Self::Level(n) => {
                if n <= 0 {
                    0
                } else if n >= 9 {
                    9
                } else {
                    n as u8
                }
            }
        }
    }

    /// Zstandard 用の圧縮レベル（`1..=22`）へ変換します。
    pub const fn to_zstd_level(self) -> i32 {
        match self {
            Self::NoCompression => 1,
            Self::Fastest => 1,
            Self::Optimal => 3,
            Self::SmallestSize => 19,
            Self::Level(n) => {
                if n <= 1 {
                    1
                } else if n >= 22 {
                    22
                } else {
                    n
                }
            }
        }
    }
}

/// Sans-I/O エンコーダにおけるフラッシュ制御モード
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum FlushMode {
    /// 通常の継続入力（必要に応じて内部バッファへ蓄積）
    #[default]
    None,
    /// これまで入力されたデータをバイト境界までフラッシュ出力します。
    Sync,
    /// 入力の終端を通知し、ストリームの終端ヘッダ・フッタを確定します。
    Finish,
}

/// アーカイブ展開時の結合濁点・半濁点（NFD）正規化方針
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum UnicodeNameNormalization {
    /// 環境およびアーカイブ由来（macOS シグネチャ等）に応じて自動判定します。
    #[default]
    Auto,
    /// 基底文字 + `U+3099` / `U+309A` を常に NFC 合成文字へ変換します。
    ComposeVoicedMarks,
    /// ファイル名文字列を変換せずそのまま保持します。
    Preserve,
}

/// アーカイブのファイル名文字コード判別方針
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum FilenameEncoding {
    /// Info-ZIP 拡張・UTF-8 フラグ・CP932 / EUC-JP / CP437 の 5 段階で自動判別します。
    #[default]
    Auto,
    /// UTF-8 として解釈します。
    Utf8,
    /// Shift_JIS (CP932) として解釈します。
    ShiftJis,
    /// EUC-JP として解釈します。
    EucJp,
    /// IBM Code Page 437 として解釈します。
    Cp437,
}

/// ZIP アーカイブ作成時のファイル名出力エンコーディング方針
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ZipTextEncoding {
    /// 標準 UTF-8（非 ASCII 時は Bit 11 + `0x7075` 拡張を出力）
    #[default]
    ModernUtf8,
    /// 旧国内アーカイバ互換（メインヘッダ CP932 + `0x7075` UTF-8 拡張併記）
    LegacyJapaneseDual,
}

/// アーカイブ展開時のシンボリックリンク処理方針
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SymlinkPolicy {
    /// シンボリックリンク検出時は安全のためエラーとして拒否します。
    #[default]
    Reject,
    /// シンボリックリンクエントリを作成せずスキップします。
    Ignore,
}

/// 展開爆弾（アーカイブボム）防御用のリソース上限定義
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ArchiveQuota {
    /// 展開を許可する最大エントリ数
    pub max_entries: Option<usize>,
    /// 1 エントリあたりの最大展開バイト数
    pub max_entry_size: Option<u64>,
    /// アーカイブ全体の合計最大展開バイト数
    pub max_total_size: Option<u64>,
    /// 許容する最大圧縮率（展開サイズ / 圧縮サイズ）
    pub max_compression_ratio: Option<u32>,
}

impl ArchiveQuota {
    /// 既定の安全上限（最大 100,000 件・単体 4 GiB・合計 16 GiB・圧縮率 1000 倍）を返します。
    pub const fn new() -> Self {
        Self {
            max_entries: Some(100_000),
            max_entry_size: Some(4 * 1024 * 1024 * 1024),
            max_total_size: Some(16 * 1024 * 1024 * 1024),
            max_compression_ratio: Some(1000),
        }
    }

    /// すべてのクォータ上限を無制限にした設定を返します。
    pub const fn unlimited() -> Self {
        Self {
            max_entries: None,
            max_entry_size: None,
            max_total_size: None,
            max_compression_ratio: None,
        }
    }

    /// 最大エントリ数を設定します。
    pub const fn with_max_entries(mut self, max: Option<usize>) -> Self {
        self.max_entries = max;
        self
    }

    /// 1 エントリあたりの最大展開サイズを設定します。
    pub const fn with_max_entry_size(mut self, max: Option<u64>) -> Self {
        self.max_entry_size = max;
        self
    }

    /// アーカイブ全体の合計最大展開サイズを設定します。
    pub const fn with_max_total_size(mut self, max: Option<u64>) -> Self {
        self.max_total_size = max;
        self
    }

    /// 許容する最大圧縮率を設定します。
    pub const fn with_max_compression_ratio(mut self, ratio: Option<u32>) -> Self {
        self.max_compression_ratio = ratio;
        self
    }
}

impl Default for ArchiveQuota {
    fn default() -> Self {
        Self::new()
    }
}

/// アーカイブのディレクトリ展開オプション
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExtractOptions {
    /// 既存ファイルが存在する場合に上書きするかどうか
    pub overwrite: bool,
    /// 結合濁点・半濁点（NFD）の正規化方針
    pub unicode_normalization: UnicodeNameNormalization,
    /// ファイル名の文字コード解釈方針
    pub filename_encoding: FilenameEncoding,
    /// Shift_JIS / EUC-JP デコード時の異体字スタイル方針
    #[cfg(feature = "encoding")]
    pub glyph_style: GlyphStyle,
    /// アーカイブ内シンボリックリンクの処理方針
    pub symlink_policy: SymlinkPolicy,
    /// 更新日時（Modified Time）の復元を行うかどうか
    pub preserve_modified_time: bool,
    /// 読み取り専用属性の復元を行うかどうか
    pub preserve_readonly: bool,
    /// 展開爆弾防御クォータ設定
    pub quota: ArchiveQuota,
}

impl ExtractOptions {
    /// 安全な既定値で `ExtractOptions` を生成します。
    pub const fn new() -> Self {
        Self {
            overwrite: false,
            unicode_normalization: UnicodeNameNormalization::Auto,
            filename_encoding: FilenameEncoding::Auto,
            #[cfg(feature = "encoding")]
            glyph_style: GlyphStyle::Standard,
            symlink_policy: SymlinkPolicy::Reject,
            preserve_modified_time: true,
            preserve_readonly: false,
            quota: ArchiveQuota::new(),
        }
    }

    /// 既存ファイルの上書き可否を設定します。
    pub const fn with_overwrite(mut self, overwrite: bool) -> Self {
        self.overwrite = overwrite;
        self
    }

    /// 結合濁点・半濁点の正規化方針を設定します。
    pub const fn with_unicode_normalization(mut self, mode: UnicodeNameNormalization) -> Self {
        self.unicode_normalization = mode;
        self
    }

    /// ファイル名文字コードの解釈方針を設定します。
    pub const fn with_filename_encoding(mut self, enc: FilenameEncoding) -> Self {
        self.filename_encoding = enc;
        self
    }

    /// Shift_JIS / EUC-JP デコード時の記号・異体字スタイルを設定します。
    #[cfg(feature = "encoding")]
    pub const fn with_glyph_style(mut self, style: GlyphStyle) -> Self {
        self.glyph_style = style;
        self
    }

    /// シンボリックリンクの扱い方針を設定します。
    pub const fn with_symlink_policy(mut self, policy: SymlinkPolicy) -> Self {
        self.symlink_policy = policy;
        self
    }

    /// 更新日時の復元有無を設定します。
    pub const fn with_preserve_modified_time(mut self, preserve: bool) -> Self {
        self.preserve_modified_time = preserve;
        self
    }

    /// 読み取り専用属性の復元有無を設定します。
    pub const fn with_preserve_readonly(mut self, preserve: bool) -> Self {
        self.preserve_readonly = preserve;
        self
    }

    /// 展開クォータ設定を置き換えます。
    pub const fn with_quota(mut self, quota: ArchiveQuota) -> Self {
        self.quota = quota;
        self
    }
}

impl Default for ExtractOptions {
    fn default() -> Self {
        Self::new()
    }
}
