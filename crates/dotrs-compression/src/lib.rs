#![no_std]
#![forbid(unsafe_code)]
#![allow(non_snake_case)]

extern crate alloc;

#[cfg(any(feature = "zip", feature = "tar"))]
mod archive_common;
mod common;
#[cfg(feature = "deflate")]
mod deflate;
#[cfg(feature = "gzip")]
mod gzip;
#[cfg(feature = "http")]
mod http;
#[cfg(feature = "tar")]
mod tar;
#[cfg(feature = "zip")]
mod zip;
#[cfg(feature = "zstd")]
mod zstd;

/// `.NET` 互換の名前空間階層
pub mod System {
    /// アーカイブフォーマット（TAR 等）を提供する名前空間
    #[cfg(feature = "tar")]
    pub mod Formats {
        /// POSIX TAR / USTAR / PAX アーカイブの読み書き型を提供します。
        pub mod Tar {
            pub use crate::tar::{
                TarCompression, TarCreateOptions, TarEntry, TarEntryType, TarFile, TarFormat,
                TarReadOptions, TarReader, TarWriter,
            };
        }
    }

    /// 入出力および圧縮機能を提供する名前空間
    pub mod IO {
        /// Deflate / ZLib / GZip / Zstandard / ZIP 圧縮・展開型を提供します。
        pub mod Compression {
            pub use crate::common::{
                ArchiveQuota, CompressionError, CompressionErrorKind, CompressionLevel,
                CompressionMode, CompressionResult, ExtractOptions, FilenameEncoding, FlushMode,
                SymlinkPolicy, UnicodeNameNormalization, ZipTextEncoding,
            };
            #[cfg(feature = "deflate")]
            pub use crate::deflate::{
                Adler32, DeflateDecoder, DeflateEncoder, DeflateStream, ZLibDecoder, ZLibEncoder,
                ZLibStream, deflate_compress, deflate_decompress, zlib_compress, zlib_decompress,
            };
            #[cfg(feature = "gzip")]
            pub use crate::gzip::{
                GZipDecoder, GZipEncoder, GZipHeader, GZipStream, gzip_compress, gzip_decompress,
            };
            #[cfg(feature = "zip")]
            pub use crate::zip::{
                ZipArchive, ZipArchiveEntryMeta, ZipArchiveMode, ZipCompressionMethod,
                ZipEntryOptions, ZipEntryReader, ZipEntryWriter, ZipFile, ZipOpenOptions,
            };
            #[cfg(feature = "zstd")]
            pub use crate::zstd::{
                ZSTD_DICT_MAGIC, ZstdDecoder, ZstdDecoderOptions, ZstdDictTrainOptions,
                ZstdDictionary, ZstdEncoder, ZstdEncoderOptions, ZstandardStream, zstd_compress,
                zstd_compress_with_dict, zstd_decompress, zstd_decompress_with_dict,
            };
        }
    }

    /// ネットワーク通信連携（HTTP 圧縮デコーダ等）を提供する名前空間
    #[cfg(feature = "http")]
    pub mod Net {
        /// `HttpClient` 向けの `ContentDecoder` 実装およびビルダー拡張を提供します。
        pub mod Http {
            #[cfg(feature = "deflate")]
            pub use crate::http::{DeflateContentDecoder, ZLibContentDecoder};
            #[cfg(feature = "gzip")]
            pub use crate::http::GZipContentDecoder;
            pub use crate::http::{HttpClientBuilderCompressionExt, register_all_decoders};
            #[cfg(feature = "zstd")]
            pub use crate::http::ZstandardContentDecoder;
        }
    }
}

/// 単体テストおよび内部検証向けの非公開再公開モジュール
#[doc(hidden)]
pub mod __internal {
    #[cfg(any(feature = "zip", feature = "tar"))]
    pub use crate::archive_common::{
        CP437_TABLE, DecodedBy, NameDecodeInput, QuotaTracker, SafeRelativePath,
        compose_japanese_voiced_marks, decode_archive_name, decode_cp437, encode_cp437_strict,
        encode_zip_cp932_bytes, ensure_no_symlink_ancestors, is_apple_double_or_macos_meta,
        normalize_name_for_extract, should_compose_for_extract,
    };
    pub use crate::common::{
        BackwardBitReader, BackwardBitWriter, BitReader, BitWriter, DecodeDriver, EncodeDriver,
        RingWindow, SansIoDecoder, SansIoEncoder,
    };
    #[cfg(feature = "zstd")]
    pub use crate::zstd::{
        FseDecodeEntry, FseDecodeTable, FseEncodeTable, LL_BASE, LL_DEFAULT_DIST, LL_EXTRA_BITS,
        ML_BASE, ML_DEFAULT_DIST, ML_EXTRA_BITS, OF_DEFAULT_DIST, ZSTD_HUFF_MAX_BITS,
        ZstdHuffDecoder, ZstdHuffEncoder, encode_ll_code, encode_ml_code, encode_of_code,
    };
}

/// よく利用される基本型・オプション・エラー型の一括再公開モジュール
pub mod prelude {
    #[cfg(feature = "tar")]
    pub use crate::System::Formats::Tar::{
        TarCompression, TarCreateOptions, TarEntry, TarEntryType, TarFile, TarFormat,
        TarReadOptions, TarReader, TarWriter,
    };
    pub use crate::System::IO::Compression::{
        ArchiveQuota, CompressionError, CompressionErrorKind, CompressionLevel, CompressionMode,
        CompressionResult, ExtractOptions, FilenameEncoding, FlushMode, SymlinkPolicy,
        UnicodeNameNormalization, ZipTextEncoding,
    };
    #[cfg(feature = "deflate")]
    pub use crate::System::IO::Compression::{
        Adler32, DeflateDecoder, DeflateEncoder, DeflateStream, ZLibDecoder, ZLibEncoder,
        ZLibStream, deflate_compress, deflate_decompress, zlib_compress, zlib_decompress,
    };
    #[cfg(feature = "gzip")]
    pub use crate::System::IO::Compression::{
        GZipDecoder, GZipEncoder, GZipHeader, GZipStream, gzip_compress, gzip_decompress,
    };
    #[cfg(feature = "zip")]
    pub use crate::System::IO::Compression::{
        ZipArchive, ZipArchiveEntryMeta, ZipArchiveMode, ZipCompressionMethod, ZipEntryOptions,
        ZipEntryReader, ZipEntryWriter, ZipFile, ZipOpenOptions,
    };
    #[cfg(feature = "zstd")]
    pub use crate::System::IO::Compression::{
        ZSTD_DICT_MAGIC, ZstdDecoder, ZstdDecoderOptions, ZstdDictTrainOptions, ZstdDictionary,
        ZstdEncoder, ZstdEncoderOptions, ZstandardStream, zstd_compress, zstd_compress_with_dict,
        zstd_decompress, zstd_decompress_with_dict,
    };
    #[cfg(feature = "http")]
    pub use crate::System::Net::Http::{
        HttpClientBuilderCompressionExt, register_all_decoders,
    };
    #[cfg(all(feature = "http", feature = "deflate"))]
    pub use crate::System::Net::Http::{DeflateContentDecoder, ZLibContentDecoder};
    #[cfg(all(feature = "http", feature = "gzip"))]
    pub use crate::System::Net::Http::GZipContentDecoder;
    #[cfg(all(feature = "http", feature = "zstd"))]
    pub use crate::System::Net::Http::ZstandardContentDecoder;
}
