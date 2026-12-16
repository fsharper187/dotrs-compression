use alloc::string::String;
use alloc::vec::Vec;

use dotrs::System::IO::Hashing::Crc32;
#[cfg(feature = "encoding")]
use dotrs::System::Text::{Encoding, EncodingOptions, GlyphStyle};

use super::cp437::decode_cp437;
use crate::common::{CompressionError, CompressionErrorKind, CompressionResult, FilenameEncoding};

/// ファイル名・コメントデコード時に採用された文字コード段階の識別子
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DecodedBy {
    /// 第 1 段階: Info-ZIP Unicode Extra Field（`0x7075` / `0x6375`）の CRC-32 一致 UTF-8
    InfoZipUnicodeExtra,
    /// 第 2 段階: 明示 UTF-8 フラグ（ZIP Bit 11 / PAX `path`）に基づく厳格 UTF-8
    Utf8Flag,
    /// 第 3 段階: ASCII または自動判別による妥当 UTF-8
    AsciiOrUtf8,
    /// 第 3 段階: Shift_JIS (CP932)
    ShiftJis,
    /// 第 3 段階: EUC-JP
    EucJp,
    /// 第 3 段階: IBM Code Page 437 フォールバック
    Cp437,
}

/// 5 段階ファイル名デコードへの入力パラメータ
#[derive(Clone, Copy, Debug)]
pub struct NameDecodeInput<'a> {
    /// メインヘッダ等に格納されている生バイト列
    pub raw_bytes: &'a [u8],
    /// Info-ZIP Unicode 拡張フィールド `(NameCRC32, UnicodeName bytes)`
    pub unicode_extra_utf8: Option<(u32, &'a [u8])>,
    /// 明示 UTF-8 フラグ（ZIP Bit 11 等）が立っているかどうか
    pub has_utf8_flag: bool,
    /// 呼び出し側指定の文字コード解釈方針
    pub mode: FilenameEncoding,
    /// Shift_JIS / EUC-JP デコード時の記号・異体字スタイル方針
    #[cfg(feature = "encoding")]
    pub glyph_style: GlyphStyle,
}

#[cfg(feature = "encoding")]
fn decode_shift_jis_strict(raw: &[u8], glyph_style: GlyphStyle) -> Option<String> {
    let opts = EncodingOptions::new().with_decode_glyph_style(glyph_style);
    Encoding::ShiftJis.decode_with_options(raw, opts).ok()
}

#[cfg(feature = "encoding")]
fn decode_euc_jp_strict(raw: &[u8], glyph_style: GlyphStyle) -> Option<String> {
    let opts = EncodingOptions::new().with_decode_glyph_style(glyph_style);
    Encoding::EucJp.decode_with_options(raw, opts).ok()
}

fn decode_auto_stage3(input: &NameDecodeInput<'_>) -> (String, DecodedBy) {
    if input.raw_bytes.is_ascii() {
        if let Ok(text) = core::str::from_utf8(input.raw_bytes) {
            return (String::from(text), DecodedBy::AsciiOrUtf8);
        }
    } else if let Ok(text) = core::str::from_utf8(input.raw_bytes) {
        return (String::from(text), DecodedBy::AsciiOrUtf8);
    }

    #[cfg(feature = "encoding")]
    {
        let sjis = decode_shift_jis_strict(input.raw_bytes, input.glyph_style);
        let euc = decode_euc_jp_strict(input.raw_bytes, input.glyph_style);
        match (sjis, euc) {
            (Some(s), None) => return (s, DecodedBy::ShiftJis),
            (None, Some(e)) => return (e, DecodedBy::EucJp),
            (Some(s), Some(e)) => {
                if Encoding::detect_detailed(input.raw_bytes).encoding == Encoding::EucJp {
                    return (e, DecodedBy::EucJp);
                }
                return (s, DecodedBy::ShiftJis);
            }
            (None, None) => {}
        }
    }

    (decode_cp437(input.raw_bytes), DecodedBy::Cp437)
}

/// 5 段階文字化け防止パイプライン（第 1〜3 段階）でアーカイブのエントリ名・コメントを復号します。
pub fn decode_archive_name(input: NameDecodeInput<'_>) -> CompressionResult<(String, DecodedBy)> {
    // 第 1 段階: Info-ZIP 拡張 (0x7075 / 0x6375) の NameCRC32 完全一致かつ妥当 UTF-8
    if let Some((expected_crc, extra_bytes)) = input.unicode_extra_utf8 {
        let actual_crc = Crc32::hash_to_u32(input.raw_bytes);
        if actual_crc == expected_crc
            && let Ok(extra_text) = core::str::from_utf8(extra_bytes)
        {
            return Ok((String::from(extra_text), DecodedBy::InfoZipUnicodeExtra));
        }
    }

    // 第 2 段階: 明示 UTF-8 フラグの厳格検査（不正時は U+FFFD にせず第 3 段階へフォールバック）
    if input.has_utf8_flag
        && let Ok(utf8_text) = core::str::from_utf8(input.raw_bytes)
    {
        return Ok((String::from(utf8_text), DecodedBy::Utf8Flag));
    }

    // 第 3 段階: 明示固定または自動判別
    match input.mode {
        FilenameEncoding::Auto => Ok(decode_auto_stage3(&input)),
        FilenameEncoding::Utf8 => match core::str::from_utf8(input.raw_bytes) {
            Ok(text) => Ok((String::from(text), DecodedBy::AsciiOrUtf8)),
            Err(_) => Err(CompressionError::new(
                CompressionErrorKind::EncodingFailed,
                "ファイル名が有効な UTF-8 バイト列ではありません",
            )),
        },
        FilenameEncoding::Cp437 => Ok((decode_cp437(input.raw_bytes), DecodedBy::Cp437)),
        FilenameEncoding::ShiftJis => {
            #[cfg(feature = "encoding")]
            {
                match decode_shift_jis_strict(input.raw_bytes, input.glyph_style) {
                    Some(text) => Ok((text, DecodedBy::ShiftJis)),
                    None => Err(CompressionError::new(
                        CompressionErrorKind::EncodingFailed,
                        "ファイル名を Shift_JIS (CP932) としてデコードできませんでした",
                    )),
                }
            }
            #[cfg(not(feature = "encoding"))]
            {
                Err(CompressionError::new(
                    CompressionErrorKind::UnsupportedFeature,
                    "encoding 機能が有効でないため Shift_JIS (CP932) デコードを実行できません",
                ))
            }
        }
        FilenameEncoding::EucJp => {
            #[cfg(feature = "encoding")]
            {
                match decode_euc_jp_strict(input.raw_bytes, input.glyph_style) {
                    Some(text) => Ok((text, DecodedBy::EucJp)),
                    None => Err(CompressionError::new(
                        CompressionErrorKind::EncodingFailed,
                        "ファイル名を EUC-JP としてデコードできませんでした",
                    )),
                }
            }
            #[cfg(not(feature = "encoding"))]
            {
                Err(CompressionError::new(
                    CompressionErrorKind::UnsupportedFeature,
                    "encoding 機能が有効でないため EUC-JP デコードを実行できません",
                ))
            }
        }
    }
}

/// ZIP `LegacyJapaneseDual` 出力向けに文字列を Shift_JIS (CP932) バイト列へ厳格変換します。
pub fn encode_zip_cp932_bytes(text: &str) -> CompressionResult<Vec<u8>> {
    #[cfg(feature = "encoding")]
    {
        Encoding::ShiftJis.encode_strict(text).map_err(|_| {
            CompressionError::new(
                CompressionErrorKind::EncodingFailed,
                "文字列を Shift_JIS (CP932) バイト列へ変換できませんでした",
            )
        })
    }
    #[cfg(not(feature = "encoding"))]
    {
        if text.is_ascii() {
            Ok(text.as_bytes().to_vec())
        } else {
            Err(CompressionError::new(
                CompressionErrorKind::UnsupportedFeature,
                "encoding 機能が有効でないため非 ASCII 文字列を CP932 へ変換できません",
            ))
        }
    }
}
