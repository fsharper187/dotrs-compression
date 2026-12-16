use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use dotrs::System::IO::{
    AsPath, Directory, File, IoErrorKind, Path, PathBuf, PathComponent, Read, Write,
};
use dotrs::System::Threading::{CancellationToken, Task};

use crate::archive_common::{
    QuotaTracker, SafeRelativePath, ensure_no_symlink_ancestors, normalize_name_for_extract,
};
use crate::common::{
    CompressionError, CompressionErrorKind, CompressionResult, ExtractOptions, SymlinkPolicy,
    ZipTextEncoding,
};

use super::archive_read::ZipArchive;
use super::entry::{ZipArchiveEntryMeta, ZipCompressionMethod, ZipEntryOptions, ZipOpenOptions};

const FILE_IO_BUF_SIZE: usize = 16 * 1024;

/// ディスク上のディレクトリと ZIP アーカイブを相互変換する高水準ユーティリティ
pub struct ZipFile;

impl ZipFile {
    /// 指定ディレクトリ配下の全ファイル・サブディレクトリから ZIP アーカイブを作成します。
    pub fn create_from_directory(
        source_dir: impl AsPath,
        destination_zip: impl AsPath,
    ) -> CompressionResult<()> {
        Self::create_from_directory_with_options(
            source_dir,
            destination_zip,
            ZipEntryOptions::new(),
            ZipTextEncoding::ModernUtf8,
            false,
        )
    }

    /// 圧縮・文字コード・ベースディレクトリ包含オプションを指定して ZIP アーカイブを作成します。
    pub fn create_from_directory_with_options(
        source_dir: impl AsPath,
        destination_zip: impl AsPath,
        entry_options: ZipEntryOptions,
        text_encoding: ZipTextEncoding,
        include_base_dir: bool,
    ) -> CompressionResult<()> {
        create_from_directory_impl(
            source_dir.as_path().as_str(),
            destination_zip.as_path().as_str(),
            entry_options,
            text_encoding,
            None,
            include_base_dir,
        )
    }

    /// 安全既定オプションで ZIP アーカイブを指定ディレクトリへ展開します。
    pub fn extract_to_directory(
        source_zip: impl AsPath,
        destination_dir: impl AsPath,
    ) -> CompressionResult<()> {
        Self::extract_to_directory_with_options(source_zip, destination_dir, ExtractOptions::new())
    }

    /// 展開オプション（NFD 正規化・クォータ・シンボリックリンク方針等）を指定して ZIP アーカイブを展開します。
    pub fn extract_to_directory_with_options(
        source_zip: impl AsPath,
        destination_dir: impl AsPath,
        options: ExtractOptions,
    ) -> CompressionResult<()> {
        extract_to_directory_impl(
            source_zip.as_path().as_str(),
            destination_dir.as_path().as_str(),
            options,
            None,
        )
    }

    /// 指定ディレクトリ配下を非同期で ZIP アーカイブへ圧縮します。
    pub async fn create_from_directory_async(
        source_dir: impl AsPath,
        destination_zip: impl AsPath,
    ) -> CompressionResult<()> {
        let token = CancellationToken::none();
        Self::create_from_directory_with_token_async(
            source_dir,
            destination_zip,
            ZipEntryOptions::new(),
            ZipTextEncoding::ModernUtf8,
            false,
            &token,
        )
        .await
    }

    /// キャンセルトークンおよび詳細オプション付きでディレクトリを非同期 ZIP 圧縮します。
    pub async fn create_from_directory_with_token_async(
        source_dir: impl AsPath,
        destination_zip: impl AsPath,
        entry_options: ZipEntryOptions,
        text_encoding: ZipTextEncoding,
        include_base_dir: bool,
        token: &CancellationToken,
    ) -> CompressionResult<()> {
        let src = String::from(source_dir.as_path().as_str());
        let dst = String::from(destination_zip.as_path().as_str());
        let tok = token.clone();
        Task::run(move || {
            create_from_directory_impl(
                &src,
                &dst,
                entry_options,
                text_encoding,
                Some(&tok),
                include_base_dir,
            )
        })
        .await
    }

    /// 安全既定オプションで ZIP アーカイブを非同期展開します。
    pub async fn extract_to_directory_async(
        source_zip: impl AsPath,
        destination_dir: impl AsPath,
    ) -> CompressionResult<()> {
        let token = CancellationToken::none();
        Self::extract_to_directory_with_token_async(
            source_zip,
            destination_dir,
            ExtractOptions::new(),
            &token,
        )
        .await
    }

    /// キャンセルトークンおよび展開オプション付きで ZIP アーカイブを非同期展開します。
    pub async fn extract_to_directory_with_token_async(
        source_zip: impl AsPath,
        destination_dir: impl AsPath,
        options: ExtractOptions,
        token: &CancellationToken,
    ) -> CompressionResult<()> {
        let src = String::from(source_zip.as_path().as_str());
        let dst = String::from(destination_dir.as_path().as_str());
        let tok = token.clone();
        Task::run(move || extract_to_directory_impl(&src, &dst, options, Some(&tok))).await
    }
}

fn check_token(token: Option<&CancellationToken>) -> CompressionResult<()> {
    if let Some(tok) = token {
        tok.check()?;
    }
    Ok(())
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
    if let Some(base) = base_dir_name
        && !base.is_empty()
    {
        segments.push(base);
    }
    for comp in rel_path.components() {
        if let PathComponent::Normal(seg) = comp
            && !seg.is_empty()
        {
            segments.push(seg);
        }
    }
    if segments.is_empty() {
        None
    } else {
        Some(segments.join("/"))
    }
}

fn create_from_directory_impl(
    source_dir: &str,
    destination_zip: &str,
    entry_options: ZipEntryOptions,
    text_encoding: ZipTextEncoding,
    token: Option<&CancellationToken>,
    include_base_dir: bool,
) -> CompressionResult<()> {
    check_token(token)?;
    if source_dir.is_empty() || destination_zip.is_empty() {
        return Err(CompressionError::new(
            CompressionErrorKind::InvalidParameter,
            "圧縮元ディレクトリまたは出力 ZIP ファイルパスが空です",
        ));
    }

    let src_meta = File::symlink_metadata(source_dir).map_err(CompressionError::from_io)?;
    if src_meta.is_symlink() || !src_meta.is_dir() {
        return Err(CompressionError::new(
            CompressionErrorKind::InvalidParameter,
            "圧縮元パスが通常ディレクトリではありません",
        ));
    }

    let src_path = Path::new(source_dir);
    let base_dir_name = if include_base_dir {
        src_path.file_name()
    } else {
        None
    };

    if let Some(parent) = Path::new(destination_zip).parent()
        && !parent.as_str().is_empty()
    {
        Directory::create_all(parent).map_err(CompressionError::from_io)?;
    }

    let res = create_from_directory_inner(
        source_dir,
        destination_zip,
        entry_options,
        text_encoding,
        token,
        base_dir_name,
        &src_meta,
    );
    if res.is_err() {
        let _ = File::delete(destination_zip);
    }
    res
}

fn create_from_directory_inner(
    source_dir: &str,
    destination_zip: &str,
    entry_options: ZipEntryOptions,
    text_encoding: ZipTextEncoding,
    token: Option<&CancellationToken>,
    base_dir_name: Option<&str>,
    root_meta: &dotrs::System::IO::FileMetadata,
) -> CompressionResult<()> {
    let walk_entries = Directory::walk_dir(source_dir).map_err(CompressionError::from_io)?;
    check_token(token)?;

    let out_file = File::create(destination_zip).map_err(CompressionError::from_io)?;
    let open_opts = ZipOpenOptions::new().with_text_encoding(text_encoding);
    let mut archive = ZipArchive::create_with_options(out_file, open_opts)?;

    if let Some(base) = base_dir_name
        && !base.is_empty()
    {
        let root_entry = format!("{base}/");
        let dir_opts = ZipEntryOptions::new()
            .with_method(ZipCompressionMethod::Stored)
            .with_modified_time(entry_options.modified_time.or(root_meta.modified()))
            .with_external_attributes((0o040755u32 << 16) | 0x10);
        let w = archive.create_entry(&root_entry, dir_opts)?;
        w.finish()?;
    }

    let src_root = Path::new(source_dir);
    let mut io_buf = [0u8; FILE_IO_BUF_SIZE];

    for walked in &walk_entries {
        check_token(token)?;
        if walked.entry.is_symlink() {
            continue;
        }
        let meta = walked
            .entry
            .symlink_metadata()
            .map_err(CompressionError::from_io)?;
        if meta.is_symlink() {
            continue;
        }

        let Some(rel_name) = build_archive_rel_path(walked.entry.path(), src_root, base_dir_name)
        else {
            continue;
        };

        if meta.is_dir() {
            let dir_name = format!("{rel_name}/");
            let dir_opts = ZipEntryOptions::new()
                .with_method(ZipCompressionMethod::Stored)
                .with_modified_time(entry_options.modified_time.or(meta.modified()))
                .with_external_attributes((0o040755u32 << 16) | 0x10);
            let w = archive.create_entry(&dir_name, dir_opts)?;
            w.finish()?;
        } else if meta.is_file() {
            let ext_attr = if meta.is_readonly() {
                (0o100444u32 << 16) | 0x01
            } else {
                (0o100644u32 << 16) | 0x20
            };
            let file_opts = ZipEntryOptions::new()
                .with_method(entry_options.method)
                .with_level(entry_options.level)
                .with_modified_time(entry_options.modified_time.or(meta.modified()))
                .with_external_attributes(ext_attr);

            let mut writer = archive.create_entry(&rel_name, file_opts)?;
            let mut src_file =
                File::open(walked.entry.path()).map_err(CompressionError::from_io)?;
            loop {
                check_token(token)?;
                let n = loop {
                    match src_file.read(&mut io_buf) {
                        Ok(n) => break n,
                        Err(err) if err.kind() == IoErrorKind::Interrupted => continue,
                        Err(err) => return Err(CompressionError::from_io(err)),
                    }
                };
                if n == 0 {
                    break;
                }
                if let Some(chunk) = io_buf.get(..n) {
                    writer.write_all(chunk).map_err(CompressionError::from_io)?;
                }
            }
            writer.finish()?;
        }
        check_token(token)?;
    }

    let finished_file = archive.finish()?;
    finished_file.sync_all().map_err(CompressionError::from_io)?;
    Ok(())
}

fn ensure_destination_root_safe(destination_dir: &str) -> CompressionResult<()> {
    match File::symlink_metadata(destination_dir) {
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
            Ok(())
        }
        Err(err) if err.kind() == IoErrorKind::NotFound => {
            Directory::create_all(destination_dir).map_err(CompressionError::from_io)
        }
        Err(err) => Err(CompressionError::from_io(err)),
    }
}

fn is_symlink_zip_entry(meta: &ZipArchiveEntryMeta) -> bool {
    let unix_mode = meta.external_attributes() >> 16;
    (meta.host_os() == 3 || meta.host_os() == 19) && ((unix_mode & 0xF000) == 0xA000)
}

fn is_readonly_zip_entry(meta: &ZipArchiveEntryMeta) -> bool {
    let unix_mode = meta.external_attributes() >> 16;
    let unix_ro = unix_mode != 0 && (unix_mode & 0o222) == 0;
    let dos_ro = (meta.external_attributes() & 0x01) != 0;
    unix_ro || dos_ro
}

fn cleanup_extracted_files(files: &[PathBuf]) {
    for path in files.iter().rev() {
        let _ = File::set_readonly(path, false);
        let _ = File::delete(path);
    }
}

fn extract_to_directory_impl(
    source_zip: &str,
    destination_dir: &str,
    options: ExtractOptions,
    token: Option<&CancellationToken>,
) -> CompressionResult<()> {
    check_token(token)?;
    if source_zip.is_empty() || destination_dir.is_empty() {
        return Err(CompressionError::new(
            CompressionErrorKind::InvalidParameter,
            "展開元 ZIP ファイルパスまたは展開先ディレクトリが空です",
        ));
    }

    ensure_destination_root_safe(destination_dir)?;

    let zip_file = File::open(source_zip).map_err(CompressionError::from_io)?;
    let open_opts = ZipOpenOptions::new().with_filename_encoding(options.filename_encoding);
    #[cfg(feature = "encoding")]
    let open_opts = open_opts.with_glyph_style(options.glyph_style);

    let mut archive = ZipArchive::open_with_options(zip_file, open_opts)?;
    let mut quota = QuotaTracker::new(options.quota);
    let mut created_files: Vec<PathBuf> = Vec::new();

    let res = extract_entries_loop(
        &mut archive,
        destination_dir,
        options,
        token,
        &mut quota,
        &mut created_files,
    );
    drop(archive);
    if res.is_err() {
        cleanup_extracted_files(&created_files);
    }
    res
}

fn extract_entries_loop(
    archive: &mut ZipArchive<File>,
    destination_dir: &str,
    options: ExtractOptions,
    token: Option<&CancellationToken>,
    quota: &mut QuotaTracker,
    created_files: &mut Vec<PathBuf>,
) -> CompressionResult<()> {
    let is_macos = archive.is_macos_origin();
    let dest_root = Path::new(destination_dir);
    let total = archive.entry_count();
    let mut io_buf = [0u8; FILE_IO_BUF_SIZE];

    for idx in 0..total {
        check_token(token)?;
        let Some(meta) = archive.entries().get(idx).cloned() else {
            break;
        };

        if is_symlink_zip_entry(&meta) {
            match options.symlink_policy {
                SymlinkPolicy::Reject => {
                    return Err(CompressionError::new(
                        CompressionErrorKind::UnsafePath,
                        "ZIP アーカイブ内のシンボリックリンクエントリは許可されていません",
                    ));
                }
                SymlinkPolicy::Ignore => continue,
            }
        }

        let normalized =
            normalize_name_for_extract(meta.name(), options.unicode_normalization, is_macos);
        let safe_rel = SafeRelativePath::parse(&normalized)?;
        let target_path = ensure_no_symlink_ancestors(dest_root, &safe_rel, true)?;

        quota.begin_entry(Some(meta.length()))?;

        if meta.is_directory() {
            match File::symlink_metadata(&target_path) {
                Ok(existing) => {
                    if existing.is_symlink() || !existing.is_dir() {
                        return Err(CompressionError::new(
                            CompressionErrorKind::UnsafePath,
                            "展開先ディレクトリパスにシンボリックリンクまたは非ディレクトリが存在します",
                        ));
                    }
                }
                Err(err) if err.kind() == IoErrorKind::NotFound => {
                    Directory::create_all(&target_path).map_err(CompressionError::from_io)?;
                }
                Err(err) => return Err(CompressionError::from_io(err)),
            }
            continue;
        }

        match File::symlink_metadata(&target_path) {
            Ok(existing) => {
                if existing.is_symlink() || existing.is_dir() {
                    return Err(CompressionError::new(
                        CompressionErrorKind::UnsafePath,
                        "展開先ファイルパスにシンボリックリンクまたはディレクトリが存在します",
                    ));
                }
                if !options.overwrite {
                    return Err(CompressionError::new(
                        CompressionErrorKind::Io,
                        "展開先ファイルが既に存在するため上書きできません",
                    ));
                }
                let _ = File::set_readonly(&target_path, false);
            }
            Err(err) if err.kind() == IoErrorKind::NotFound => {}
            Err(err) => return Err(CompressionError::from_io(err)),
        }

        extract_single_file(
            archive,
            idx,
            &meta,
            &target_path,
            token,
            quota,
            created_files,
            &mut io_buf,
        )?;

        if options.preserve_modified_time
            && let Some(mtime) = meta.last_write_time()
        {
            File::set_modified(&target_path, mtime).map_err(CompressionError::from_io)?;
        }
        if options.preserve_readonly && is_readonly_zip_entry(&meta) {
            File::set_readonly(&target_path, true).map_err(CompressionError::from_io)?;
        }
        check_token(token)?;
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn extract_single_file(
    archive: &mut ZipArchive<File>,
    index: usize,
    meta: &ZipArchiveEntryMeta,
    target_path: &PathBuf,
    token: Option<&CancellationToken>,
    quota: &mut QuotaTracker,
    created_files: &mut Vec<PathBuf>,
    io_buf: &mut [u8],
) -> CompressionResult<()> {
    let mut reader = archive.open_entry(index)?;
    let mut out_file = File::create(target_path).map_err(CompressionError::from_io)?;
    created_files.push(target_path.clone());

    loop {
        check_token(token)?;
        let n = loop {
            match reader.read(io_buf) {
                Ok(n) => break n,
                Err(err) if err.kind() == IoErrorKind::Interrupted => continue,
                Err(err) => return Err(CompressionError::from_io(err)),
            }
        };
        if n == 0 {
            break;
        }
        quota.record_written(n as u64, meta.compressed_length())?;
        check_token(token)?;
        if let Some(chunk) = io_buf.get(..n) {
            out_file.write_all(chunk).map_err(CompressionError::from_io)?;
        }
    }

    out_file.sync_all().map_err(CompressionError::from_io)?;
    Ok(())
}
