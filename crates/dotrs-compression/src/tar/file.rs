use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use dotrs::System::Environment;
use dotrs::System::IO::{
    AsPath, Directory, File, FileMetadata, IoError, IoErrorKind, IoResult, Path, PathBuf,
    PathComponent, Read, Seek, SeekFrom, WalkEntry, WalkOptions, Write,
};
use dotrs::System::Threading::{CancellationToken, Task};

use crate::archive_common::{
    QuotaTracker, SafeRelativePath, compose_japanese_voiced_marks, ensure_no_symlink_ancestors,
    should_compose_for_extract,
};
#[cfg(any(feature = "gzip", feature = "zstd"))]
use crate::common::CompressionMode;
use crate::common::{
    CompressionError, CompressionErrorKind, CompressionLevel, CompressionResult, ExtractOptions,
    SymlinkPolicy, UnicodeNameNormalization,
};
#[cfg(feature = "gzip")]
use crate::gzip::GZipStream;
#[cfg(feature = "zstd")]
use crate::zstd::ZstandardStream;

use super::header::TarEntryType;
use super::reader::{TarEntry, TarReadOptions, TarReader};
use super::writer::{TarFormat, TarWriter};

const FILE_IO_BUF_SIZE: usize = 16 * 1024;
const ZSTD_FRAME_MAGIC: u32 = 0xFD2F_B528;
const ZSTD_SKIPPABLE_MIN: u32 = 0x184D_2A50;
const ZSTD_SKIPPABLE_MAX: u32 = 0x184D_2A5F;

#[inline]
const fn invalid_param(msg: &'static str) -> CompressionError {
    CompressionError::new(CompressionErrorKind::InvalidParameter, msg)
}

#[inline]
const fn unsafe_path(msg: &'static str) -> CompressionError {
    CompressionError::new(CompressionErrorKind::UnsafePath, msg)
}

#[inline]
const fn unsupported(msg: &'static str) -> CompressionError {
    CompressionError::new(CompressionErrorKind::UnsupportedFeature, msg)
}

/// `TarFile` で作成するアーカイブの圧縮形式指定
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum TarCompression {
    /// 出力ファイル名の拡張子（`.tar.gz` / `.tgz` / `.tar.zst` / `.tzst` / `.tar`）から自動判定します。
    #[default]
    Auto,
    /// 無圧縮の素 TAR 形式
    None,
    /// GZip 圧縮 TAR（`.tar.gz` / `.tgz`）
    #[cfg(feature = "gzip")]
    GZip,
    /// Zstandard 圧縮 TAR（`.tar.zst` / `.tzst`）
    #[cfg(feature = "zstd")]
    Zstandard,
}

/// `TarFile::create_from_directory_with_options` 用の作成オプション
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TarCreateOptions {
    /// 出力圧縮形式
    pub compression: TarCompression,
    /// 圧縮レベル（`GZip` / `Zstandard` 圧縮時に適用）
    pub level: CompressionLevel,
    /// TAR ヘッダフォーマット（既定: `TarFormat::Pax`）
    pub format: TarFormat,
    /// アーカイブ直下に基準ディレクトリ名を含めるかどうか
    pub include_base_dir: bool,
    /// 走査時にシンボリックリンク先を辿って格納するかどうか（既定: `false` で除外）
    pub follow_symlinks: bool,
}

impl TarCreateOptions {
    /// 既定値（自動圧縮判定・標準レベル・PAX 形式・ベースディレクトリ除外・Symlink 非追従）で生成します。
    pub const fn new() -> Self {
        Self {
            compression: TarCompression::Auto,
            level: CompressionLevel::Optimal,
            format: TarFormat::Pax,
            include_base_dir: false,
            follow_symlinks: false,
        }
    }

    /// 出力圧縮形式を設定します。
    pub const fn with_compression(mut self, compression: TarCompression) -> Self {
        self.compression = compression;
        self
    }

    /// 圧縮レベルを設定します。
    pub const fn with_level(mut self, level: CompressionLevel) -> Self {
        self.level = level;
        self
    }

    /// TAR 出力フォーマットを設定します。
    pub const fn with_format(mut self, format: TarFormat) -> Self {
        self.format = format;
        self
    }

    /// アーカイブ内に基準ディレクトリ名を含めるかどうかを設定します。
    pub const fn with_include_base_dir(mut self, include: bool) -> Self {
        self.include_base_dir = include;
        self
    }

    /// シンボリックリンクを辿って実体を格納するかどうかを設定します。
    pub const fn with_follow_symlinks(mut self, follow: bool) -> Self {
        self.follow_symlinks = follow;
        self
    }
}

impl Default for TarCreateOptions {
    fn default() -> Self {
        Self::new()
    }
}

/// ディスク上のディレクトリと TAR / `.tar.gz` / `.tar.zst` アーカイブを相互変換する高水準ユーティリティ
pub struct TarFile;

impl TarFile {
    /// 指定ディレクトリ配下から TAR 系アーカイブを作成します（拡張子から圧縮形式を自動判定）。
    pub fn create_from_directory(source_dir: impl AsPath, destination_archive: impl AsPath) -> CompressionResult<()> {
        Self::create_from_directory_with_options(source_dir, destination_archive, TarCreateOptions::new())
    }

    /// オプションを指定してディレクトリから TAR 系アーカイブを作成します。
    pub fn create_from_directory_with_options(
        source_dir: impl AsPath,
        destination_archive: impl AsPath,
        options: TarCreateOptions,
    ) -> CompressionResult<()> {
        create_from_directory_impl(source_dir.as_path().as_str(), destination_archive.as_path().as_str(), options, None)
    }

    /// 安全既定オプションおよびマジックナンバー自動判別で TAR 系アーカイブを指定ディレクトリへ展開します。
    pub fn extract_to_directory(source_archive: impl AsPath, destination_dir: impl AsPath) -> CompressionResult<()> {
        Self::extract_to_directory_with_options(source_archive, destination_dir, ExtractOptions::new())
    }

    /// 展開オプションを指定して TAR 系アーカイブを指定ディレクトリへ展開します。
    pub fn extract_to_directory_with_options(
        source_archive: impl AsPath,
        destination_dir: impl AsPath,
        options: ExtractOptions,
    ) -> CompressionResult<()> {
        extract_to_directory_impl(source_archive.as_path().as_str(), destination_dir.as_path().as_str(), options, None)
    }

    /// 指定ディレクトリ配下を非同期で TAR 系アーカイブへまとめます。
    pub async fn create_from_directory_async(source_dir: impl AsPath, destination_archive: impl AsPath) -> CompressionResult<()> {
        let token = CancellationToken::none();
        Self::create_from_directory_with_token_async(source_dir, destination_archive, TarCreateOptions::new(), &token).await
    }

    /// キャンセルトークンおよびオプション付きでディレクトリを非同期 TAR 作成します。
    pub async fn create_from_directory_with_token_async(
        source_dir: impl AsPath,
        destination_archive: impl AsPath,
        options: TarCreateOptions,
        token: &CancellationToken,
    ) -> CompressionResult<()> {
        let (src, dst, tok) = (String::from(source_dir.as_path().as_str()), String::from(destination_archive.as_path().as_str()), token.clone());
        Task::run(move || create_from_directory_impl(&src, &dst, options, Some(&tok))).await
    }

    /// 安全既定オプションで TAR 系アーカイブを非同期展開します。
    pub async fn extract_to_directory_async(source_archive: impl AsPath, destination_dir: impl AsPath) -> CompressionResult<()> {
        let token = CancellationToken::none();
        Self::extract_to_directory_with_token_async(source_archive, destination_dir, ExtractOptions::new(), &token).await
    }

    /// キャンセルトークンおよび展開オプション付きで TAR 系アーカイブを非同期展開します。
    pub async fn extract_to_directory_with_token_async(
        source_archive: impl AsPath,
        destination_dir: impl AsPath,
        options: ExtractOptions,
        token: &CancellationToken,
    ) -> CompressionResult<()> {
        let (src, dst, tok) = (String::from(source_archive.as_path().as_str()), String::from(destination_dir.as_path().as_str()), token.clone());
        Task::run(move || extract_to_directory_impl(&src, &dst, options, Some(&tok))).await
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ResolvedCompression {
    None,
    #[cfg(feature = "gzip")]
    GZip,
    #[cfg(feature = "zstd")]
    Zstandard,
}

fn check_token(token: Option<&CancellationToken>) -> CompressionResult<()> {
    if let Some(tok) = token {
        tok.check()?;
    }
    Ok(())
}

fn ends_with_ignore_ascii_case(haystack: &str, suffix: &str) -> bool {
    let (h_len, s_len) = (haystack.len(), suffix.len());
    h_len >= s_len
        && haystack
            .get(h_len - s_len..)
            .is_some_and(|tail| tail.eq_ignore_ascii_case(suffix))
}

fn resolve_create_compression(
    mode: TarCompression,
    dst: &str,
) -> CompressionResult<ResolvedCompression> {
    match mode {
        TarCompression::None => Ok(ResolvedCompression::None),
        #[cfg(feature = "gzip")]
        TarCompression::GZip => Ok(ResolvedCompression::GZip),
        #[cfg(feature = "zstd")]
        TarCompression::Zstandard => Ok(ResolvedCompression::Zstandard),
        TarCompression::Auto => {
            if ends_with_ignore_ascii_case(dst, ".tar.gz") || ends_with_ignore_ascii_case(dst, ".tgz") {
                #[cfg(feature = "gzip")]
                return Ok(ResolvedCompression::GZip);
                #[cfg(not(feature = "gzip"))]
                return Err(unsupported("gzip フィーチャが無効なため .tar.gz / .tgz を作成できません"));
            }
            if ends_with_ignore_ascii_case(dst, ".tar.zst") || ends_with_ignore_ascii_case(dst, ".tzst") {
                #[cfg(feature = "zstd")]
                return Ok(ResolvedCompression::Zstandard);
                #[cfg(not(feature = "zstd"))]
                return Err(unsupported("zstd フィーチャが無効なため .tar.zst / .tzst を作成できません"));
            }
            Ok(ResolvedCompression::None)
        }
    }
}

fn detect_archive_compression(file: &mut File) -> CompressionResult<ResolvedCompression> {
    let mut magic = [0u8; 4];
    let mut filled = 0usize;
    while filled < 4 {
        let Some(dst) = magic.get_mut(filled..) else { break; };
        match file.read(dst) {
            Ok(0) => break,
            Ok(n) => filled = filled.saturating_add(n),
            Err(err) if err.kind() == IoErrorKind::Interrupted => continue,
            Err(err) => return Err(CompressionError::from_io(err)),
        }
    }
    file.seek(SeekFrom::Start(0)).map_err(CompressionError::from_io)?;

    if filled >= 2 && matches!(magic, [0x1F, 0x8B, ..]) {
        #[cfg(feature = "gzip")]
        return Ok(ResolvedCompression::GZip);
        #[cfg(not(feature = "gzip"))]
        return Err(unsupported("gzip フィーチャが無効なため GZip 圧縮 TAR アーカイブを展開できません"));
    }
    if filled == 4 {
        let [b0, b1, b2, b3] = magic;
        let magic_u32 = u32::from_le_bytes([b0, b1, b2, b3]);
        if magic_u32 == ZSTD_FRAME_MAGIC || (ZSTD_SKIPPABLE_MIN..=ZSTD_SKIPPABLE_MAX).contains(&magic_u32) {
            #[cfg(feature = "zstd")]
            return Ok(ResolvedCompression::Zstandard);
            #[cfg(not(feature = "zstd"))]
            return Err(unsupported("zstd フィーチャが無効なため Zstandard 圧縮 TAR アーカイブを展開できません"));
        }
    }
    Ok(ResolvedCompression::None)
}

fn build_archive_rel_path(
    entry_path: Path<'_>,
    source_root: Path<'_>,
    base_dir_name: Option<&str>,
) -> Option<String> {
    let rel_buf;
    let rel_path = match entry_path.strip_prefix(source_root) {
        Some(rel) => rel,
        None => {
            rel_buf = entry_path.relative_to(source_root)?;
            rel_buf.as_path()
        }
    };
    let mut segments: Vec<&str> = Vec::new();
    if let Some(base) = base_dir_name && !base.is_empty() {
        segments.push(base);
    }
    for comp in rel_path.components() {
        if let PathComponent::Normal(seg) = comp && !seg.is_empty() {
            segments.push(seg);
        }
    }
    if segments.is_empty() { None } else { Some(segments.join("/")) }
}

struct CancelCheckReader<'a> {
    inner: File,
    token: Option<&'a CancellationToken>,
}

impl Read for CancelCheckReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> IoResult<usize> {
        check_token(self.token).map_err(IoError::from)?;
        loop {
            match self.inner.read(buf) {
                Ok(n) => return Ok(n),
                Err(err) if err.kind() == IoErrorKind::Interrupted => continue,
                Err(err) => return Err(err),
            }
        }
    }
}

fn create_from_directory_impl(
    source_dir: &str,
    destination_archive: &str,
    options: TarCreateOptions,
    token: Option<&CancellationToken>,
) -> CompressionResult<()> {
    check_token(token)?;
    if source_dir.is_empty() || destination_archive.is_empty() {
        return Err(invalid_param("圧縮元ディレクトリまたは出力 TAR ファイルパスが空です"));
    }

    let compression = resolve_create_compression(options.compression, destination_archive)?;
    let src_meta = if options.follow_symlinks { File::metadata(source_dir) } else { File::symlink_metadata(source_dir) }
        .map_err(CompressionError::from_io)?;
    if (!options.follow_symlinks && src_meta.is_symlink()) || !src_meta.is_dir() {
        return Err(invalid_param("圧縮元パスが通常ディレクトリではありません"));
    }
    let base_dir_name = options.include_base_dir.then(|| Path::new(source_dir).file_name()).flatten();
    if let Some(parent) = Path::new(destination_archive).parent() && !parent.as_str().is_empty() {
        Directory::create_all(parent).map_err(CompressionError::from_io)?;
    }

    let res = create_from_directory_inner(source_dir, destination_archive, options, compression, token, base_dir_name, &src_meta);
    if res.is_err() { let _ = File::delete(destination_archive); }
    res
}

fn create_from_directory_inner(
    source_dir: &str,
    destination_archive: &str,
    options: TarCreateOptions,
    compression: ResolvedCompression,
    token: Option<&CancellationToken>,
    base_dir_name: Option<&str>,
    root_meta: &FileMetadata,
) -> CompressionResult<()> {
    let walk_entries = if options.follow_symlinks {
        let mut walk_opts = WalkOptions::new();
        walk_opts.follow_symlinks = true;
        Directory::walk_dir_with_options(source_dir, walk_opts)
    } else {
        Directory::walk_dir(source_dir)
    }.map_err(CompressionError::from_io)?;
    check_token(token)?;

    let out_file = File::create(destination_archive).map_err(CompressionError::from_io)?;
    match compression {
        ResolvedCompression::None => {
            let mut sink = out_file;
            write_tar_entries_dyn(&mut sink, source_dir, options, token, base_dir_name, root_meta, &walk_entries)?;
            sink.sync_all().map_err(CompressionError::from_io)
        }
        #[cfg(feature = "gzip")]
        ResolvedCompression::GZip => {
            let mut gz = GZipStream::with_level(out_file, options.level);
            write_tar_entries_dyn(&mut gz, source_dir, options, token, base_dir_name, root_meta, &walk_entries)?;
            gz.finish()?.sync_all().map_err(CompressionError::from_io)
        }
        #[cfg(feature = "zstd")]
        ResolvedCompression::Zstandard => {
            let mut zst = ZstandardStream::with_level(out_file, options.level);
            write_tar_entries_dyn(&mut zst, source_dir, options, token, base_dir_name, root_meta, &walk_entries)?;
            zst.finish()?.sync_all().map_err(CompressionError::from_io)
        }
    }
}

fn write_tar_entries_dyn(
    sink: &mut dyn Write,
    source_dir: &str,
    options: TarCreateOptions,
    token: Option<&CancellationToken>,
    base_dir_name: Option<&str>,
    root_meta: &FileMetadata,
    walk_entries: &[WalkEntry],
) -> CompressionResult<()> {
    let mut writer = TarWriter::with_format(sink, options.format);
    if let Some(base) = base_dir_name && !base.is_empty() {
        let mut dir_entry = TarEntry::new(TarEntryType::Directory, format!("{base}/"))?;
        dir_entry.set_mode(0o755);
        dir_entry.set_modified_time(root_meta.modified());
        writer.write_entry(&dir_entry)?;
    }

    let src_root = Path::new(source_dir);
    for walked in walk_entries {
        check_token(token)?;
        let meta = if options.follow_symlinks {
            walked.entry.metadata().map_err(CompressionError::from_io)?
        } else {
            if walked.entry.is_symlink() { continue; }
            let m = walked.entry.symlink_metadata().map_err(CompressionError::from_io)?;
            if m.is_symlink() { continue; }
            m
        };
        let Some(rel_name) = build_archive_rel_path(walked.entry.path(), src_root, base_dir_name) else {
            continue;
        };

        if meta.is_dir() {
            let mut dir_entry = TarEntry::new(TarEntryType::Directory, format!("{rel_name}/"))?;
            dir_entry.set_mode(0o755);
            dir_entry.set_modified_time(meta.modified());
            writer.write_entry(&dir_entry)?;
        } else if meta.is_file() {
            let src_file = File::open(walked.entry.path()).map_err(CompressionError::from_io)?;
            let file_len = src_file.len().map_err(CompressionError::from_io)?;
            let mut file_entry = TarEntry::new(TarEntryType::RegularFile, rel_name)?;
            file_entry.set_mode(if meta.is_readonly() { 0o444 } else { 0o644 });
            file_entry.set_modified_time(meta.modified());
            file_entry.set_length(file_len);
            let mut cancel_reader = CancelCheckReader { inner: src_file, token };
            writer.write_entry_from_reader(&file_entry, &mut cancel_reader)?;
        }
        check_token(token)?;
    }

    let _ = writer.finish()?;
    Ok(())
}

fn ensure_destination_root_safe(destination_dir: &str) -> CompressionResult<()> {
    match File::symlink_metadata(destination_dir) {
        Ok(meta) => {
            if meta.is_symlink() {
                return Err(unsafe_path("展開先ルートディレクトリがシンボリックリンクです"));
            }
            if !meta.is_dir() {
                return Err(unsafe_path("展開先ルートパスがディレクトリではありません"));
            }
            Ok(())
        }
        Err(err) if err.kind() == IoErrorKind::NotFound => {
            Directory::create_all(destination_dir).map_err(CompressionError::from_io)
        }
        Err(err) => Err(CompressionError::from_io(err)),
    }
}

fn cleanup_extracted_files(files: &[PathBuf]) {
    for path in files.iter().rev() {
        let _ = File::set_readonly(path, false);
        let _ = File::delete(path);
    }
}

fn extract_to_directory_impl(
    source_archive: &str,
    destination_dir: &str,
    options: ExtractOptions,
    token: Option<&CancellationToken>,
) -> CompressionResult<()> {
    check_token(token)?;
    if source_archive.is_empty() || destination_dir.is_empty() {
        return Err(invalid_param("展開元 TAR ファイルパスまたは展開先ディレクトリが空です"));
    }

    ensure_destination_root_safe(destination_dir)?;
    let mut src_file = File::open(source_archive).map_err(CompressionError::from_io)?;
    let compression = detect_archive_compression(&mut src_file)?;
    let mut quota = QuotaTracker::new(options.quota);
    let mut created_files: Vec<PathBuf> = Vec::new();

    let res = match compression {
        ResolvedCompression::None => extract_entries_from_reader(&mut src_file, 0, destination_dir, options, token, &mut quota, &mut created_files),
        #[cfg(feature = "gzip")]
        ResolvedCompression::GZip => {
            let archive_len = src_file.len().map_err(CompressionError::from_io)?;
            let mut gz = GZipStream::new(src_file, CompressionMode::Decompress);
            extract_entries_from_reader(&mut gz, archive_len, destination_dir, options, token, &mut quota, &mut created_files)
        }
        #[cfg(feature = "zstd")]
        ResolvedCompression::Zstandard => {
            let archive_len = src_file.len().map_err(CompressionError::from_io)?;
            let mut zst = ZstandardStream::new(src_file, CompressionMode::Decompress);
            extract_entries_from_reader(&mut zst, archive_len, destination_dir, options, token, &mut quota, &mut created_files)
        }
    };
    if res.is_err() { cleanup_extracted_files(&created_files); }
    res
}

fn build_path_from_segments(dest_root: Path<'_>, segments: &[String]) -> PathBuf {
    let mut out = dest_root.to_path_buf();
    for seg in segments {
        out.push(seg.as_str());
    }
    out
}

fn update_created_paths_after_rename(
    created_files: &mut [PathBuf],
    from_path: &PathBuf,
    to_path: &PathBuf,
    is_dir: bool,
) {
    for path in created_files.iter_mut() {
        if *path == *from_path {
            *path = to_path.clone();
        } else if is_dir && let Some(tail) = path.as_path().strip_prefix(from_path.as_path()) {
            *path = to_path.as_path().join(tail);
        }
    }
}

fn retroactive_compose_created(
    dest_root: Path<'_>,
    pending: &[(SafeRelativePath, bool)],
    created_files: &mut [PathBuf],
    overwrite: bool,
) -> CompressionResult<()> {
    if pending.is_empty() {
        return Ok(());
    }
    let mut tasks: Vec<(Vec<String>, bool)> = Vec::new();
    for (rel, is_dir) in pending {
        let segs = rel.segments();
        for depth in 1..=segs.len() {
            let Some(prefix) = segs.get(..depth) else { continue; };
            let Some(last) = prefix.last() else { continue; };
            if compose_japanese_voiced_marks(last) == *last { continue; }
            let item_is_dir = depth < segs.len() || *is_dir;
            if let Some((_, existing_dir)) = tasks.iter_mut().find(|(p, _)| p.as_slice() == prefix) {
                *existing_dir = *existing_dir || item_is_dir;
            } else {
                tasks.push((prefix.to_vec(), item_is_dir));
            }
        }
    }
    tasks.sort_by(|a, b| b.0.len().cmp(&a.0.len()));

    for (prefix, item_is_dir) in tasks {
        let Some(last) = prefix.last() else { continue; };
        let mut to_segs = prefix.clone();
        if let Some(slot) = to_segs.last_mut() {
            *slot = compose_japanese_voiced_marks(last);
        }
        let safe_to = SafeRelativePath::parse(&to_segs.join("/"))?;
        let to_path = ensure_no_symlink_ancestors(dest_root, &safe_to, false)?;
        let from_path = build_path_from_segments(dest_root, &prefix);

        let from_meta = match File::symlink_metadata(&from_path) {
            Ok(m) if m.is_symlink() => return Err(unsafe_path("NFD 正規化リネーム元パスがシンボリックリンクです")),
            Ok(m) => m,
            Err(err) if err.kind() == IoErrorKind::NotFound => continue,
            Err(err) => return Err(CompressionError::from_io(err)),
        };

        match File::symlink_metadata(&to_path) {
            Ok(existing) => {
                if existing.is_symlink() {
                    return Err(unsafe_path("NFD 正規化リネーム先パスがシンボリックリンクです"));
                }
                if item_is_dir {
                    if !existing.is_dir() {
                        return Err(unsafe_path("NFD 正規化リネーム先がディレクトリではありません"));
                    }
                    let _ = Directory::delete(&from_path);
                    update_created_paths_after_rename(created_files, &from_path, &to_path, true);
                    continue;
                }
                if !overwrite {
                    return Err(CompressionError::new(
                        CompressionErrorKind::Io,
                        "NFD 正規化先の展開先ファイルが既に存在するため上書きできません",
                    ));
                }
                let _ = File::set_readonly(&to_path, false);
                let _ = File::delete(&to_path);
            }
            Err(err) if err.kind() == IoErrorKind::NotFound => {}
            Err(err) => return Err(CompressionError::from_io(err)),
        }

        let was_readonly = !item_is_dir && from_meta.is_readonly();
        if was_readonly {
            let _ = File::set_readonly(&from_path, false);
        }
        File::rename(&from_path, &to_path).map_err(CompressionError::from_io)?;
        if was_readonly {
            File::set_readonly(&to_path, true).map_err(CompressionError::from_io)?;
        }
        update_created_paths_after_rename(created_files, &from_path, &to_path, item_is_dir);
    }
    Ok(())
}

fn prepare_extract_target(target_path: &PathBuf, is_dir: bool, overwrite: bool) -> CompressionResult<()> {
    match File::symlink_metadata(target_path) {
        Ok(existing) => {
            if is_dir {
                if existing.is_symlink() || !existing.is_dir() {
                    return Err(unsafe_path("展開先ディレクトリパスにシンボリックリンクまたは非ディレクトリが存在します"));
                }
            } else {
                if existing.is_symlink() || existing.is_dir() {
                    return Err(unsafe_path("展開先ファイルパスにシンボリックリンクまたはディレクトリが存在します"));
                }
                if !overwrite {
                    return Err(CompressionError::new(
                        CompressionErrorKind::Io,
                        "展開先ファイルが既に存在するため上書きできません",
                    ));
                }
                let _ = File::set_readonly(target_path, false);
            }
            Ok(())
        }
        Err(err) if err.kind() == IoErrorKind::NotFound => {
            if is_dir {
                Directory::create_all(target_path).map_err(CompressionError::from_io)?;
            }
            Ok(())
        }
        Err(err) => Err(CompressionError::from_io(err)),
    }
}

fn extract_entries_from_reader(
    src_reader: &mut dyn Read,
    compressed_hint: u64,
    destination_dir: &str,
    options: ExtractOptions,
    token: Option<&CancellationToken>,
    quota: &mut QuotaTracker,
    created_files: &mut Vec<PathBuf>,
) -> CompressionResult<()> {
    let read_opts = TarReadOptions::new()
        .with_filename_encoding(options.filename_encoding)
        .with_max_entry_bytes(options.quota.max_entry_size);
    #[cfg(feature = "encoding")]
    let read_opts = read_opts.with_glyph_style(options.glyph_style);

    let mut reader = TarReader::with_options(src_reader, read_opts);
    let dest_root = Path::new(destination_dir);
    let need_nfd_tracking =
        !Environment::is_windows() && options.unicode_normalization == UnicodeNameNormalization::Auto;
    let mut macos_retro_done = false;
    let mut pending_nfd_paths: Vec<(SafeRelativePath, bool)> = Vec::new();

    while let Some(entry) = reader.get_next_entry()? {
        check_token(token)?;
        if need_nfd_tracking && !macos_retro_done && reader.is_macos_origin() {
            macos_retro_done = true;
            retroactive_compose_created(dest_root, &pending_nfd_paths, created_files, options.overwrite)?;
            pending_nfd_paths.clear();
        }

        match entry.entry_type() {
            TarEntryType::SymbolicLink | TarEntryType::HardLink => match options.symlink_policy {
                SymlinkPolicy::Reject => {
                    return Err(unsafe_path("TAR アーカイブ内のシンボリックリンクまたはハードリンクエントリは許可されていません"));
                }
                SymlinkPolicy::Ignore => continue,
            },
            TarEntryType::Directory | TarEntryType::RegularFile => {}
            TarEntryType::Fifo | TarEntryType::CharacterDevice | TarEntryType::BlockDevice | TarEntryType::Other(_) => {
                return Err(unsupported("通常ファイルおよびディレクトリ以外の特殊 TAR エントリは展開できません"));
            }
        }

        let compose_now =
            should_compose_for_extract(options.unicode_normalization, reader.is_macos_origin());
        let normalized_name = if compose_now {
            compose_japanese_voiced_marks(entry.name())
        } else {
            String::from(entry.name())
        };
        let safe_rel = SafeRelativePath::parse(&normalized_name)?;
        let target_path = ensure_no_symlink_ancestors(dest_root, &safe_rel, true)?;
        quota.begin_entry(Some(entry.length()))?;

        let is_dir = entry.entry_type() == TarEntryType::Directory;
        prepare_extract_target(&target_path, is_dir, options.overwrite)?;
        if !is_dir {
            write_extracted_file(&entry, &target_path, compressed_hint, token, quota, created_files)?;
            if options.preserve_modified_time && let Some(mtime) = entry.modified_time() {
                File::set_modified(&target_path, mtime).map_err(CompressionError::from_io)?;
            }
            if options.preserve_readonly && (entry.mode() & 0o222) == 0 {
                File::set_readonly(&target_path, true).map_err(CompressionError::from_io)?;
            }
        }

        if need_nfd_tracking
            && !macos_retro_done
            && compose_japanese_voiced_marks(safe_rel.as_str()) != safe_rel.as_str()
        {
            pending_nfd_paths.push((safe_rel, is_dir));
        }
        check_token(token)?;
    }

    Ok(())
}

fn write_extracted_file(
    entry: &TarEntry,
    target_path: &PathBuf,
    compressed_hint: u64,
    token: Option<&CancellationToken>,
    quota: &mut QuotaTracker,
    created_files: &mut Vec<PathBuf>,
) -> CompressionResult<()> {
    let mut out_file = File::create(target_path).map_err(CompressionError::from_io)?;
    created_files.push(target_path.clone());

    let data = entry.data();
    let mut offset = 0usize;
    while offset < data.len() {
        check_token(token)?;
        let end = offset.saturating_add(FILE_IO_BUF_SIZE).min(data.len());
        let Some(chunk) = data.get(offset..end) else { break; };
        quota.record_written(chunk.len() as u64, compressed_hint)?;
        out_file.write_all(chunk).map_err(CompressionError::from_io)?;
        offset = end;
    }

    out_file.sync_all().map_err(CompressionError::from_io)?;
    Ok(())
}
