use alloc::string::String;
use alloc::vec::Vec;
use dotrs::System::IO::{Directory, File, IoErrorKind, Path, PathBuf};

use crate::common::{ArchiveQuota, CompressionError, CompressionErrorKind, CompressionResult};

const MIN_COMPRESSION_RATIO_THRESHOLD_BYTES: u64 = 64 * 1024;

fn is_windows_reserved_device_name(segment: &str) -> bool {
    let trimmed = segment.trim_end_matches([' ', '.']);
    let base = match trimmed.find('.') {
        Some(idx) => trimmed.get(..idx).unwrap_or(trimmed),
        None => trimmed,
    };
    let base_trimmed = base.trim_end_matches(' ');
    if base_trimmed.eq_ignore_ascii_case("CON")
        || base_trimmed.eq_ignore_ascii_case("PRN")
        || base_trimmed.eq_ignore_ascii_case("AUX")
        || base_trimmed.eq_ignore_ascii_case("NUL")
    {
        return true;
    }

    let bytes = base_trimmed.as_bytes();
    if let [c0, c1, c2, digit] = *bytes {
        let prefix = [c0, c1, c2];
        let is_com_or_lpt =
            prefix.eq_ignore_ascii_case(b"COM") || prefix.eq_ignore_ascii_case(b"LPT");
        return is_com_or_lpt && (b'1'..=b'9').contains(&digit);
    }

    false
}

/// Zip Slip・絶対パス・UNC・ドライブレター・Windows 予約デバイス名を排除した検証済み相対パス
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SafeRelativePath {
    normalized: String,
    segments: Vec<String>,
}

impl SafeRelativePath {
    /// 復号済みのアーカイブエントリパス文字列を検証し、安全な相対パスへ正規化します。
    pub fn parse(raw: &str) -> CompressionResult<Self> {
        if raw.is_empty() {
            return Err(CompressionError::new(
                CompressionErrorKind::UnsafePath,
                "空のエントリパスは許可されていません",
            ));
        }

        if raw.chars().any(|ch| ch == '\0' || ch.is_control()) {
            return Err(CompressionError::new(
                CompressionErrorKind::UnsafePath,
                "制御文字または NUL 文字を含むエントリパスは安全ではありません",
            ));
        }

        let bytes = raw.as_bytes();
        if matches!(bytes.first().copied(), Some(b'/' | b'\\')) {
            return Err(CompressionError::new(
                CompressionErrorKind::UnsafePath,
                "ルート始まりまたは UNC 形式のエントリパスは展開できません",
            ));
        }

        if matches!(bytes, [drive, b':', ..] if drive.is_ascii_alphabetic()) {
            return Err(CompressionError::new(
                CompressionErrorKind::UnsafePath,
                "ドライブレター付きのエントリパスは展開できません",
            ));
        }

        let mut segments = Vec::new();
        for seg in raw.split(['/', '\\']) {
            if seg.is_empty() || seg == "." {
                continue;
            }
            if seg == ".." {
                return Err(CompressionError::new(
                    CompressionErrorKind::UnsafePath,
                    "親ディレクトリ参照 (..) を含むエントリパスは許可されていません",
                ));
            }
            if is_windows_reserved_device_name(seg) {
                return Err(CompressionError::new(
                    CompressionErrorKind::UnsafePath,
                    "Windows 予約デバイス名を含むエントリパスは許可されていません",
                ));
            }
            segments.push(String::from(seg));
        }

        if segments.is_empty() {
            return Err(CompressionError::new(
                CompressionErrorKind::UnsafePath,
                "有効なセグメントを含まないエントリパスは許可されていません",
            ));
        }

        let normalized = segments.join("/");
        Ok(Self {
            normalized,
            segments,
        })
    }

    /// `'/'` 区切りに正規化された相対パス文字列を返します。
    pub fn as_str(&self) -> &str {
        &self.normalized
    }

    /// 検証済み通常セグメント列を返します。
    pub fn segments(&self) -> &[String] {
        &self.segments
    }

    /// 展開先ルートパスへ検証済みセグメントを結合したディスク上のパスを返します。
    pub fn join_onto_disk(&self, dest_root: Path<'_>) -> PathBuf {
        let mut out = dest_root.to_path_buf();
        for seg in &self.segments {
            out.push(seg.as_str());
        }
        out
    }
}

/// アーカイブ展開時のエントリ数・サイズ・圧縮率を追跡する展開爆弾ガード
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QuotaTracker {
    quota: ArchiveQuota,
    entries: usize,
    total_uncompressed: u64,
    entry_written: u64,
}

impl QuotaTracker {
    /// 指定したクォータ上限設定で `QuotaTracker` を初期化します。
    pub const fn new(quota: ArchiveQuota) -> Self {
        Self {
            quota,
            entries: 0,
            total_uncompressed: 0,
            entry_written: 0,
        }
    }

    /// 処理済みエントリ数を返します。
    pub const fn entries(&self) -> usize {
        self.entries
    }

    /// 累計展開済みバイト数を返します。
    pub const fn total_uncompressed(&self) -> u64 {
        self.total_uncompressed
    }

    /// 現在エントリの展開済みバイト数を返します。
    pub const fn entry_written(&self) -> u64 {
        self.entry_written
    }

    /// 新しいエントリの展開開始を登録し、エントリ数および申告サイズを検証します。
    pub fn begin_entry(&mut self, declared_size: Option<u64>) -> CompressionResult<()> {
        let next_entries = self.entries.checked_add(1).ok_or_else(|| {
            CompressionError::new(
                CompressionErrorKind::QuotaExceeded,
                "アーカイブ内のエントリ数が上限を超過しました",
            )
        })?;
        if let Some(max_entries) = self.quota.max_entries
            && next_entries > max_entries
        {
            return Err(CompressionError::new(
                CompressionErrorKind::QuotaExceeded,
                "アーカイブ内のエントリ数がクォータ上限を超過しました",
            ));
        }

        if let Some(declared) = declared_size {
            if let Some(max_entry) = self.quota.max_entry_size
                && declared > max_entry
            {
                return Err(CompressionError::new(
                    CompressionErrorKind::QuotaExceeded,
                    "単一エントリの申告サイズがクォータ上限を超過しました",
                ));
            }
            if let Some(max_total) = self.quota.max_total_size {
                let projected = self.total_uncompressed.checked_add(declared).ok_or_else(|| {
                    CompressionError::new(
                        CompressionErrorKind::QuotaExceeded,
                        "合計展開サイズが 64 ビット上限を超過しました",
                    )
                })?;
                if projected > max_total {
                    return Err(CompressionError::new(
                        CompressionErrorKind::QuotaExceeded,
                        "合計展開見込みサイズがクォータ上限を超過しました",
                    ));
                }
            }
        }

        self.entries = next_entries;
        self.entry_written = 0;
        Ok(())
    }

    /// 展開書き出しバイト数を加算し、単体サイズ・合計サイズ・圧縮率の上限を検証します。
    pub fn record_written(&mut self, delta: u64, compressed_so_far: u64) -> CompressionResult<()> {
        let next_entry = self.entry_written.checked_add(delta).ok_or_else(|| {
            CompressionError::new(
                CompressionErrorKind::QuotaExceeded,
                "エントリ展開サイズが上限を超過しました",
            )
        })?;
        if let Some(max_entry) = self.quota.max_entry_size
            && next_entry > max_entry
        {
            return Err(CompressionError::new(
                CompressionErrorKind::QuotaExceeded,
                "単一エントリの展開サイズがクォータ上限を超過しました",
            ));
        }

        let next_total = self.total_uncompressed.checked_add(delta).ok_or_else(|| {
            CompressionError::new(
                CompressionErrorKind::QuotaExceeded,
                "アーカイブ合計展開サイズが上限を超過しました",
            )
        })?;
        if let Some(max_total) = self.quota.max_total_size
            && next_total > max_total
        {
            return Err(CompressionError::new(
                CompressionErrorKind::QuotaExceeded,
                "アーカイブ合計展開サイズがクォータ上限を超過しました",
            ));
        }

        if let Some(ratio) = self.quota.max_compression_ratio
            && next_entry > MIN_COMPRESSION_RATIO_THRESHOLD_BYTES
            && compressed_so_far > 0
        {
            let allowed = compressed_so_far.saturating_mul(u64::from(ratio));
            if next_entry > allowed {
                return Err(CompressionError::new(
                    CompressionErrorKind::QuotaExceeded,
                    "展開データの圧縮率が許容上限を超過しました（展開爆弾の疑い）",
                ));
            }
        }

        self.entry_written = next_entry;
        self.total_uncompressed = next_total;
        Ok(())
    }
}

/// 展開先ルートとすべての親中間ディレクトリ（および既存末尾要素）がシンボリックリンクでないことを 1 段ずつ検証します。
///
/// `create_parents` が `true` の場合は、存在しない中間ディレクトリおよび未作成の `dest_root` を作成します。
pub fn ensure_no_symlink_ancestors(
    dest_root: Path<'_>,
    rel: &SafeRelativePath,
    create_parents: bool,
) -> CompressionResult<PathBuf> {
    if dest_root.as_str().is_empty() {
        return Err(CompressionError::new(
            CompressionErrorKind::InvalidParameter,
            "展開先ルートディレクトリが空です",
        ));
    }

    match File::symlink_metadata(dest_root) {
        Ok(meta) => {
            if meta.is_symlink() {
                return Err(CompressionError::new(
                    CompressionErrorKind::UnsafePath,
                    "展開先ルートディレクトリがシンボリックリンクです",
                ));
            }
            if !meta.is_dir() {
                return Err(CompressionError::new(
                    CompressionErrorKind::UnsafePath,
                    "展開先ルートパスがディレクトリではありません",
                ));
            }
        }
        Err(err) if err.kind() == IoErrorKind::NotFound => {
            if create_parents {
                Directory::create_all(dest_root).map_err(CompressionError::from_io)?;
            }
        }
        Err(err) => return Err(CompressionError::from_io(err)),
    }

    let seg_count = rel.segments().len();
    let mut cur = dest_root.to_path_buf();

    for (idx, seg) in rel.segments().iter().enumerate() {
        cur.push(seg.as_str());
        let is_last = idx.saturating_add(1) == seg_count;

        match File::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.is_symlink() {
                    return Err(CompressionError::new(
                        CompressionErrorKind::UnsafePath,
                        "展開先パスまたは中間ディレクトリにシンボリックリンクが含まれています",
                    ));
                }
                if !is_last && !meta.is_dir() {
                    return Err(CompressionError::new(
                        CompressionErrorKind::UnsafePath,
                        "展開経路の中間パスがディレクトリではないため安全に展開できません",
                    ));
                }
            }
            Err(err) if err.kind() == IoErrorKind::NotFound => {
                if !is_last && create_parents {
                    Directory::create(&cur).map_err(CompressionError::from_io)?;
                }
            }
            Err(err) => return Err(CompressionError::from_io(err)),
        }
    }

    Ok(cur)
}
