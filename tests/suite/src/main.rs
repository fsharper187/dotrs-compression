#![no_std]
#![no_main]
#![forbid(unsafe_code)]
#![windows_subsystem = "console"]

extern crate alloc;

use alloc::format;
use dotrs::System::Console;
use dotrs::System::Environment;
use dotrs::System::IO::{IoError, IoErrorKind};
use dotrs::System::Text::GlyphStyle;
use dotrs::System::Threading::OperationCanceledError;
use dotrs_compression::prelude::*;

mod common_test;
mod deflate_zlib_test;
mod gzip_test;
mod http_test;
mod tar_test;
mod zip_test;
mod zstd_decode_test;
mod zstd_encode_dict_test;

dotrs::entry!(suite_main);

pub(crate) fn assert_true(condition: bool, name: &str) {
    if !condition {
        Console::write("FAIL: ");
        Console::write_line(name);
        dotrs::runtime::exit_process(1);
    }
    Console::write("PASS: ");
    Console::write_line(name);
}

fn test_error_and_io_conversion() {
    let err = CompressionError::new(
        CompressionErrorKind::CorruptData,
        "テスト用破損データエラー",
    );
    let display_str = format!("{err}");
    let display_ok = err.kind() == CompressionErrorKind::CorruptData
        && err.message() == "テスト用破損データエラー"
        && err.io_error_kind().is_none()
        && err.raw_os_error().is_none()
        && display_str.contains("破損データ")
        && display_str.contains("テスト用破損データエラー");

    let eof_io = IoError::new(IoErrorKind::UnexpectedEof, "EOF 到達");
    let eof_comp = CompressionError::from(eof_io);
    let eof_back: IoError = eof_comp.clone().into();
    let eof_ok = eof_comp.kind() == CompressionErrorKind::UnexpectedEof
        && eof_comp.io_error_kind() == Some(IoErrorKind::UnexpectedEof)
        && eof_back.kind() == IoErrorKind::UnexpectedEof;

    let input_io = IoError::new(IoErrorKind::InvalidInput, "不正引数");
    let input_comp = CompressionError::from(input_io);
    let input_back: IoError = input_comp.clone().into();
    let input_ok = input_comp.kind() == CompressionErrorKind::InvalidParameter
        && input_back.kind() == IoErrorKind::InvalidInput;

    let cancel_comp: CompressionError = OperationCanceledError.into();
    let cancel_io: IoError = cancel_comp.clone().into();
    let cancel_display = format!("{cancel_comp}");
    let cancel_ok = cancel_comp.kind() == CompressionErrorKind::Io
        && cancel_comp.io_error_kind() == Some(IoErrorKind::OperationCanceled)
        && cancel_io.kind() == IoErrorKind::OperationCanceled
        && cancel_display.contains("入出力エラー");

    let other_comp = CompressionError::new(
        CompressionErrorKind::ChecksumMismatch,
        "チェックサムが一致しません",
    );
    let other_io: IoError = other_comp.into();
    let other_ok = other_io.kind() == IoErrorKind::InvalidData;

    assert_true(
        display_ok && eof_ok && input_ok && cancel_ok && other_ok,
        "CompressionError 生成・Display 日本語出力・IoError/OperationCanceledError 双方向変換",
    );
}

fn test_compression_level_clamping() {
    let deflate_ok = CompressionLevel::NoCompression.to_deflate_level() == 0
        && CompressionLevel::Fastest.to_deflate_level() == 1
        && CompressionLevel::Optimal.to_deflate_level() == 6
        && CompressionLevel::SmallestSize.to_deflate_level() == 9
        && CompressionLevel::Level(-10).to_deflate_level() == 0
        && CompressionLevel::Level(0).to_deflate_level() == 0
        && CompressionLevel::Level(5).to_deflate_level() == 5
        && CompressionLevel::Level(100).to_deflate_level() == 9;

    let zstd_ok = CompressionLevel::NoCompression.to_zstd_level() == 1
        && CompressionLevel::Fastest.to_zstd_level() == 1
        && CompressionLevel::Optimal.to_zstd_level() == 3
        && CompressionLevel::SmallestSize.to_zstd_level() == 19
        && CompressionLevel::Level(-10).to_zstd_level() == 1
        && CompressionLevel::Level(0).to_zstd_level() == 1
        && CompressionLevel::Level(11).to_zstd_level() == 11
        && CompressionLevel::Level(100).to_zstd_level() == 22;

    assert_true(
        deflate_ok && zstd_ok,
        "CompressionLevel::to_deflate_level / to_zstd_level 境界クランプ",
    );
}

fn test_quota_and_extract_options_defaults() {
    let quota = ArchiveQuota::new();
    let quota_defaults_ok = quota.max_entries == Some(100_000)
        && quota.max_entry_size == Some(4 * 1024 * 1024 * 1024)
        && quota.max_total_size == Some(16 * 1024 * 1024 * 1024)
        && quota.max_compression_ratio == Some(1000);

    let unlimited = ArchiveQuota::unlimited();
    let unlimited_ok = unlimited.max_entries.is_none()
        && unlimited.max_entry_size.is_none()
        && unlimited.max_total_size.is_none()
        && unlimited.max_compression_ratio.is_none();

    let custom_quota = quota
        .with_max_entries(Some(10))
        .with_max_entry_size(Some(2048))
        .with_max_total_size(Some(4096))
        .with_max_compression_ratio(Some(50));
    let custom_quota_ok = custom_quota.max_entries == Some(10)
        && custom_quota.max_entry_size == Some(2048)
        && custom_quota.max_total_size == Some(4096)
        && custom_quota.max_compression_ratio == Some(50);

    let opts = ExtractOptions::new();
    let opts_defaults_ok = !opts.overwrite
        && opts.unicode_normalization == UnicodeNameNormalization::Auto
        && opts.filename_encoding == FilenameEncoding::Auto
        && opts.glyph_style == GlyphStyle::Standard
        && opts.symlink_policy == SymlinkPolicy::Reject
        && opts.preserve_modified_time
        && !opts.preserve_readonly
        && opts.quota == ArchiveQuota::new();

    let custom_opts = opts
        .with_overwrite(true)
        .with_unicode_normalization(UnicodeNameNormalization::ComposeVoicedMarks)
        .with_filename_encoding(FilenameEncoding::ShiftJis)
        .with_glyph_style(GlyphStyle::PreferWindows31J)
        .with_symlink_policy(SymlinkPolicy::Ignore)
        .with_preserve_modified_time(false)
        .with_preserve_readonly(true)
        .with_quota(custom_quota);
    let custom_opts_ok = custom_opts.overwrite
        && custom_opts.unicode_normalization == UnicodeNameNormalization::ComposeVoicedMarks
        && custom_opts.filename_encoding == FilenameEncoding::ShiftJis
        && custom_opts.glyph_style == GlyphStyle::PreferWindows31J
        && custom_opts.symlink_policy == SymlinkPolicy::Ignore
        && !custom_opts.preserve_modified_time
        && custom_opts.preserve_readonly
        && custom_opts.quota == custom_quota;

    assert_true(
        quota_defaults_ok && unlimited_ok && custom_quota_ok && opts_defaults_ok && custom_opts_ok,
        "ArchiveQuota::new / unlimited および ExtractOptions::new 既定値・ビルダー",
    );
}

fn test_environment_detection() {
    let is_win = Environment::is_windows();
    let is_lin = Environment::is_linux();
    let os_name = Environment::os_name();
    let arch_name = Environment::arch_name();
    let info = format!(
        "実行環境確認: os={os_name}, arch={arch_name}, is_windows={is_win}, is_linux={is_lin}"
    );
    Console::write_line(&info);

    let os_consistent = (is_win && !is_lin && os_name == "windows")
        || (!is_win && is_lin && os_name == "linux");
    assert_true(
        os_consistent,
        "dotrs::System::Environment::is_windows / is_linux 動作表示",
    );
}

mod prelude_smoke_test {
    use alloc::vec::Vec;
    use dotrs::System::IO::{Directory, File, TempDirectory};
    use dotrs::System::Net::Http::HttpClient;
    use dotrs_compression::prelude::*;

    pub(crate) fn run() {
        let sample = b"dotrs-compression prelude smoke test payload: Deflate/ZLib/GZip/Zstd/ZIP/TAR/HTTP";

        // 1. Deflate & ZLib & GZip
        let def_ok = deflate_compress(sample, CompressionLevel::Optimal)
            .and_then(|c| deflate_decompress(&c))
            .map(|d| d == sample)
            .unwrap_or(false);
        let zlib_ok = zlib_compress(sample, CompressionLevel::Optimal)
            .and_then(|c| zlib_decompress(&c))
            .map(|d| d == sample)
            .unwrap_or(false);
        let gzip_ok = gzip_compress(sample, CompressionLevel::Fastest)
            .and_then(|c| gzip_decompress(&c))
            .map(|d| d == sample)
            .unwrap_or(false);

        // 2. Zstd + Dictionary
        let zstd_ok = ZstdDictionary::from_raw(b"dotrs-compression prelude smoke test payload:", 101)
            .and_then(|dict| {
                let comp = zstd_compress_with_dict(sample, CompressionLevel::Optimal, &dict)?;
                let dec = zstd_decompress_with_dict(&comp, &dict)?;
                Ok(dec == sample)
            })
            .unwrap_or(false);

        // 3. ZipFile & TarFile
        let archive_ok = if let Ok(tmp) = TempDirectory::create() {
            let zip_in = tmp.path().join("zip_in");
            let zip_out = tmp.path().join("zip_out");
            let zip_path = tmp.path().join("bundle.zip");
            let tar_in = tmp.path().join("tar_in");
            let tar_out = tmp.path().join("tar_out");
            let tar_path = tmp.path().join("bundle.tar.gz");

            let created = Directory::create_all(&zip_in).is_ok()
                && Directory::create_all(&tar_in).is_ok()
                && File::write_all_bytes(&zip_in.join("hello.txt"), sample).is_ok()
                && File::write_all_bytes(&tar_in.join("world.txt"), sample).is_ok()
                && ZipFile::create_from_directory(&zip_in, &zip_path).is_ok()
                && ZipFile::extract_to_directory(&zip_path, &zip_out).is_ok()
                && TarFile::create_from_directory_with_options(
                    &tar_in,
                    &tar_path,
                    TarCreateOptions::new().with_compression(TarCompression::GZip),
                )
                .is_ok()
                && TarFile::extract_to_directory_with_options(
                    &tar_path,
                    &tar_out,
                    ExtractOptions::default(),
                )
                .is_ok();

            let zbytes = File::read_all_bytes(&zip_out.join("hello.txt")).unwrap_or_else(|_| Vec::new());
            let tbytes = File::read_all_bytes(&tar_out.join("world.txt")).unwrap_or_else(|_| Vec::new());
            created && zbytes == sample && tbytes == sample
        } else {
            false
        };

        // 4. HttpClientBuilderCompressionExt
        let http_ok = HttpClient::builder()
            .register_compression_decoders()
            .map(|b| {
                let _client = b.build();
                true
            })
            .unwrap_or(false);

        crate::assert_true(
            def_ok && zlib_ok && gzip_ok && zstd_ok && archive_ok && http_ok,
            "prelude::* 単一インポートによる Deflate/ZLib/GZip/Zstd(辞書)/ZipFile/TarFile/HTTP 横断連携",
        );
    }
}

fn suite_main() -> u32 {
    Console::write_line("dotrs-compression 統合テストスイートを開始します...");
    test_error_and_io_conversion();
    test_compression_level_clamping();
    test_quota_and_extract_options_defaults();
    test_environment_detection();
    common_test::run();
    deflate_zlib_test::run();
    gzip_test::run();
    http_test::run();
    tar_test::run();
    zip_test::run();
    zstd_decode_test::run();
    zstd_encode_dict_test::run();
    prelude_smoke_test::run();
    Console::write_line("全テスト項目の検証が正常に完了しました。");
    0
}
