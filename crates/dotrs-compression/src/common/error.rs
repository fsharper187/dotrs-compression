use core::fmt;
use dotrs::System::IO::{IoError, IoErrorKind};
use dotrs::System::Threading::OperationCanceledError;

/// 圧縮・解凍・アーカイブ処理におけるエラー分類
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CompressionErrorKind {
    /// データ形式の破損または仕様違反を検出しました。
    CorruptData,
    /// チェックサム（CRC-32 / Adler-32 / xxHash64）が一致しません。
    ChecksumMismatch,
    /// データの途中で予期しない入力終端 (EOF) に達しました。
    UnexpectedEof,
    /// 指定された引数やオプションが無効です。
    InvalidParameter,
    /// 未対応の圧縮方式が指定されました。
    UnsupportedMethod,
    /// 未対応の機能またはフラグが検出されました。
    UnsupportedFeature,
    /// 辞書 ID または辞書データが一致しません。
    DictionaryMismatch,
    /// 展開ウィンドウサイズの上限を超過しました。
    WindowLimitExceeded,
    /// アーカイブ展開クォータ（件数・サイズ・圧縮率）の上限を超過しました。
    QuotaExceeded,
    /// パストラバーサル・予約デバイス名・危険なシンボリックリンクなど安全でないパスです。
    UnsafePath,
    /// ファイル名・コメントの文字コード変換に失敗しました。
    EncodingFailed,
    /// 下位の入出力 (I/O) またはキャンセルによるエラーです。
    Io,
}

/// 圧縮・アーカイブ操作で発生する共通エラー型
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompressionError {
    kind: CompressionErrorKind,
    message: &'static str,
    io_kind: Option<IoErrorKind>,
    os_code: Option<u32>,
}

/// `CompressionError` をエラー型とする結果エイリアス
pub type CompressionResult<T> = Result<T, CompressionError>;

impl CompressionError {
    /// 指定したエラー分類と固定日本語メッセージから `CompressionError` を生成します。
    pub const fn new(kind: CompressionErrorKind, message: &'static str) -> Self {
        Self {
            kind,
            message,
            io_kind: None,
            os_code: None,
        }
    }

    /// `dotrs::System::IO::IoError` から `CompressionError` へ変換します。
    pub const fn from_io(err: IoError) -> Self {
        let io_kind = err.kind();
        let os_code = err.raw_os_error();
        let (kind, fallback_msg) = match io_kind {
            IoErrorKind::UnexpectedEof => (
                CompressionErrorKind::UnexpectedEof,
                "予期しない入力終端 (EOF) に達しました",
            ),
            IoErrorKind::InvalidData | IoErrorKind::InvalidUtf8 => (
                CompressionErrorKind::CorruptData,
                "破損したデータまたは不正な文字シーケンスを検出しました",
            ),
            IoErrorKind::InvalidInput => (
                CompressionErrorKind::InvalidParameter,
                "無効な引数が指定されました",
            ),
            _ => (CompressionErrorKind::Io, "入出力エラーが発生しました"),
        };
        let message = match err.message() {
            Some(msg) => msg,
            None => fallback_msg,
        };
        Self {
            kind,
            message,
            io_kind: Some(io_kind),
            os_code,
        }
    }

    /// エラー分類を返します。
    pub const fn kind(&self) -> CompressionErrorKind {
        self.kind
    }

    /// 固定日本語メッセージを返します。
    pub const fn message(&self) -> &'static str {
        self.message
    }

    /// 下位 I/O エラー由来の場合は元の `IoErrorKind` を返します。
    pub const fn io_error_kind(&self) -> Option<IoErrorKind> {
        self.io_kind
    }

    /// OS エラーコードが付随している場合はその数値を返します。
    pub const fn raw_os_error(&self) -> Option<u32> {
        self.os_code
    }
}

const fn kind_label(kind: CompressionErrorKind) -> &'static str {
    match kind {
        CompressionErrorKind::CorruptData => "破損データ",
        CompressionErrorKind::ChecksumMismatch => "チェックサム不一致",
        CompressionErrorKind::UnexpectedEof => "予期しないEOF",
        CompressionErrorKind::InvalidParameter => "無効なパラメータ",
        CompressionErrorKind::UnsupportedMethod => "未対応の圧縮方式",
        CompressionErrorKind::UnsupportedFeature => "未対応の機能",
        CompressionErrorKind::DictionaryMismatch => "辞書不一致",
        CompressionErrorKind::WindowLimitExceeded => "ウィンドウ上限超過",
        CompressionErrorKind::QuotaExceeded => "展開クォータ超過",
        CompressionErrorKind::UnsafePath => "安全でないパス",
        CompressionErrorKind::EncodingFailed => "文字コード変換失敗",
        CompressionErrorKind::Io => "入出力エラー",
    }
}

impl fmt::Display for CompressionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let label = kind_label(self.kind);
        match (self.io_kind, self.os_code) {
            (Some(io_kind), Some(code)) => write!(
                f,
                "圧縮エラー [{label} / {io_kind:?} (OS error {code})]: {}",
                self.message
            ),
            (Some(io_kind), None) => {
                write!(f, "圧縮エラー [{label} / {io_kind:?}]: {}", self.message)
            }
            (None, Some(code)) => {
                write!(f, "圧縮エラー [{label} (OS error {code})]: {}", self.message)
            }
            (None, None) => write!(f, "圧縮エラー [{label}]: {}", self.message),
        }
    }
}

impl core::error::Error for CompressionError {}

impl From<IoError> for CompressionError {
    fn from(err: IoError) -> Self {
        Self::from_io(err)
    }
}

impl From<OperationCanceledError> for CompressionError {
    fn from(err: OperationCanceledError) -> Self {
        Self::from_io(IoError::from(err))
    }
}

impl From<CompressionError> for IoError {
    fn from(err: CompressionError) -> Self {
        match err.kind {
            CompressionErrorKind::UnexpectedEof => {
                IoError::new(IoErrorKind::UnexpectedEof, err.message)
            }
            CompressionErrorKind::InvalidParameter => {
                IoError::new(IoErrorKind::InvalidInput, err.message)
            }
            CompressionErrorKind::Io => {
                if let Some(code) = err.os_code {
                    IoError::from_os_error(code)
                } else if let Some(io_kind) = err.io_kind {
                    IoError::new(io_kind, err.message)
                } else {
                    IoError::new(IoErrorKind::Other, err.message)
                }
            }
            _ => IoError::new(IoErrorKind::InvalidData, err.message),
        }
    }
}
