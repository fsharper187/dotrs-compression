use alloc::vec::Vec;

use crate::common::{
    CompressionError, CompressionErrorKind, CompressionLevel, CompressionResult, FlushMode,
};

use super::dec_frame::{ZstdDecoder, ZstdDecoderOptions};
use super::dict_train::{ZstdDictTrainOptions, train_fastcover};
use super::enc_block::ZstdEncoder;
use super::fse::{FseDecodeTable, FseEncodeTable};
use super::huff::ZstdHuffDecoder;
use super::huff::ZstdHuffEncoder;
use super::params::ZstdEncoderOptions;

/// RFC 8878 §5 フォーマット済み Zstandard 辞書のマジックナンバー（LE: `0xEC30A437`）
pub const ZSTD_DICT_MAGIC: u32 = 0xEC30_A437;

const MAX_OF_SYMBOL: usize = 31;
const MAX_ML_SYMBOL: usize = 52;
const MAX_LL_SYMBOL: usize = 35;
const MAX_OF_LOG: u8 = 8;
const MAX_ML_LOG: u8 = 9;
const MAX_LL_LOG: u8 = 9;

#[inline]
const fn corrupt(msg: &'static str) -> CompressionError {
    CompressionError::new(CompressionErrorKind::CorruptData, msg)
}

#[inline]
const fn invalid(msg: &'static str) -> CompressionError {
    CompressionError::new(CompressionErrorKind::InvalidParameter, msg)
}

fn read_u32_le(bytes: &[u8], offset: usize, msg: &'static str) -> CompressionResult<u32> {
    let end = offset
        .checked_add(4)
        .ok_or_else(|| corrupt(msg))?;
    let slice = bytes.get(offset..end).ok_or_else(|| corrupt(msg))?;
    let &[b0, b1, b2, b3] = slice else {
        return Err(corrupt(msg));
    };
    Ok(u32::from_le_bytes([b0, b1, b2, b3]))
}

/// RFC 8878 §5 準拠の Zstandard 辞書（フォーマット済み辞書および Raw 辞書）
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ZstdDictionary {
    dictionary_id: u32,
    is_formatted: bool,
    content: Vec<u8>,
    huff_weights: Option<Vec<u8>>,
    of_norm: Option<(Vec<i16>, u8)>,
    ml_norm: Option<(Vec<i16>, u8)>,
    ll_norm: Option<(Vec<i16>, u8)>,
    initial_rep: [u32; 3],
}

impl ZstdDictionary {
    /// バイト列から Zstandard 辞書を解析します（マジック `0xEC30A437` 時はフォーマット済み辞書、それ以外は Raw 辞書）。
    pub fn parse(bytes: &[u8]) -> CompressionResult<Self> {
        if bytes.is_empty() {
            return Err(corrupt("Zstandard 辞書データが空です"));
        }

        let is_magic = match bytes.get(0..4) {
            Some(&[b0, b1, b2, b3]) => u32::from_le_bytes([b0, b1, b2, b3]) == ZSTD_DICT_MAGIC,
            _ => false,
        };
        if !is_magic {
            return Self::from_raw(bytes, 0);
        }

        let dict_id = read_u32_le(
            bytes,
            4,
            "フォーマット済み Zstandard 辞書の Dictionary_ID が不足しています",
        )?;
        if dict_id == 0 {
            return Err(corrupt(
                "フォーマット済み Zstandard 辞書の Dictionary_ID は非ゼロである必要があります",
            ));
        }

        let mut cursor = 8usize;
        let huff_input = bytes
            .get(cursor..)
            .ok_or_else(|| corrupt("フォーマット済み辞書の Huffman ヘッダが欠落しています"))?;
        let (huff_weights, huff_len) = ZstdHuffDecoder::parse_header_weights(huff_input)?;
        let _ = ZstdHuffDecoder::from_weights(&huff_weights)?;
        cursor = cursor.saturating_add(huff_len);

        // RFC 8878 §5.1 順: Offset -> Match_Length -> Literal_Length
        let of_input = bytes
            .get(cursor..)
            .ok_or_else(|| corrupt("フォーマット済み辞書の Offset FSE テーブルが欠落しています"))?;
        let (of_tbl, of_norm, of_len) =
            FseDecodeTable::parse_ncount_with_norm(of_input, MAX_OF_SYMBOL, MAX_OF_LOG)?;
        cursor = cursor.saturating_add(of_len);

        let ml_input = bytes
            .get(cursor..)
            .ok_or_else(|| corrupt("フォーマット済み辞書の Match_Length FSE テーブルが欠落しています"))?;
        let (ml_tbl, ml_norm, ml_len) =
            FseDecodeTable::parse_ncount_with_norm(ml_input, MAX_ML_SYMBOL, MAX_ML_LOG)?;
        cursor = cursor.saturating_add(ml_len);

        let ll_input = bytes
            .get(cursor..)
            .ok_or_else(|| corrupt("フォーマット済み辞書の Literal_Length FSE テーブルが欠落しています"))?;
        let (ll_tbl, ll_norm, ll_len) =
            FseDecodeTable::parse_ncount_with_norm(ll_input, MAX_LL_SYMBOL, MAX_LL_LOG)?;
        cursor = cursor.saturating_add(ll_len);

        let r0 = read_u32_le(
            bytes,
            cursor,
            "フォーマット済み辞書の初期 Repeated_Offset[0] が不足しています",
        )?;
        let r1 = read_u32_le(
            bytes,
            cursor.saturating_add(4),
            "フォーマット済み辞書の初期 Repeated_Offset[1] が不足しています",
        )?;
        let r2 = read_u32_le(
            bytes,
            cursor.saturating_add(8),
            "フォーマット済み辞書の初期 Repeated_Offset[2] が不足しています",
        )?;
        cursor = cursor.saturating_add(12);

        let content = bytes
            .get(cursor..)
            .ok_or_else(|| corrupt("フォーマット済み辞書のコンテンツ領域が欠落しています"))?;
        if content.is_empty() {
            return Err(corrupt(
                "フォーマット済み Zstandard 辞書のコンテンツは 1 バイト以上である必要があります",
            ));
        }

        let initial_rep = [r0, r1, r2];
        for r in initial_rep {
            if r == 0 || (r as usize) > content.len() {
                return Err(corrupt(
                    "フォーマット済み Zstandard 辞書の初期 Repeated_Offset がコンテンツ長範囲外です",
                ));
            }
        }

        Ok(Self {
            dictionary_id: dict_id,
            is_formatted: true,
            content: content.to_vec(),
            huff_weights: Some(huff_weights),
            of_norm: Some((of_norm, of_tbl.accuracy_log())),
            ml_norm: Some((ml_norm, ml_tbl.accuracy_log())),
            ll_norm: Some((ll_norm, ll_tbl.accuracy_log())),
            initial_rep,
        })
    }

    /// 生バイト列から Raw Zstandard 辞書を生成します（マジックバイトで始まっても Raw として保持）。
    pub fn from_raw(content: &[u8], dictionary_id: u32) -> CompressionResult<Self> {
        if content.is_empty() {
            return Err(invalid("Raw Zstandard 辞書のコンテンツが空です"));
        }
        Ok(Self {
            dictionary_id,
            is_formatted: false,
            content: content.to_vec(),
            huff_weights: None,
            of_norm: None,
            ml_norm: None,
            ll_norm: None,
            initial_rep: [1, 4, 8],
        })
    }

    /// サンプル群から規定オプションの FastCover アルゴリズムでフォーマット済み辞書を学習します。
    pub fn train(samples: &[&[u8]], max_dict_size: usize) -> CompressionResult<Self> {
        train_fastcover(samples, max_dict_size, ZstdDictTrainOptions::new())
    }

    /// サンプル群と指定オプションから FastCover アルゴリズムでフォーマット済み辞書を学習します。
    pub fn train_with_options(
        samples: &[&[u8]],
        max_dict_size: usize,
        options: ZstdDictTrainOptions,
    ) -> CompressionResult<Self> {
        train_fastcover(samples, max_dict_size, options)
    }

    /// 辞書 ID（Raw 辞書で未指定時は `0`）を返します。
    pub const fn dictionary_id(&self) -> u32 {
        self.dictionary_id
    }

    /// RFC 8878 §5 フォーマット済み辞書かどうかを返します。
    pub const fn is_formatted(&self) -> bool {
        self.is_formatted
    }

    /// 辞書のプレフィックスコンテンツバイト列への参照を返します。
    pub fn content(&self) -> &[u8] {
        &self.content
    }

    /// 辞書をバイト列へ直列化します（フォーマット済み辞書は `0xEC30A437` 形式、Raw 辞書は生コンテンツ）。
    pub fn to_bytes(&self) -> CompressionResult<Vec<u8>> {
        if !self.is_formatted {
            return Ok(self.content.clone());
        }
        if self.dictionary_id == 0 {
            return Err(invalid(
                "フォーマット済み辞書の dictionary_id が 0 のため直列化できません",
            ));
        }

        let weights = self
            .huff_weights
            .as_deref()
            .ok_or_else(|| invalid("フォーマット済み辞書の Huffman 重み表が欠落しています"))?;
        let (of_norm, of_log) = self
            .of_norm
            .as_ref()
            .ok_or_else(|| invalid("フォーマット済み辞書の Offset FSE 表が欠落しています"))?;
        let (ml_norm, ml_log) = self
            .ml_norm
            .as_ref()
            .ok_or_else(|| invalid("フォーマット済み辞書の Match_Length FSE 表が欠落しています"))?;
        let (ll_norm, ll_log) = self
            .ll_norm
            .as_ref()
            .ok_or_else(|| invalid("フォーマット済み辞書の Literal_Length FSE 表が欠落しています"))?;

        let huff_enc = ZstdHuffEncoder::from_weights(weights)?;
        let of_enc = FseEncodeTable::from_normalized(of_norm, *of_log)?;
        let ml_enc = FseEncodeTable::from_normalized(ml_norm, *ml_log)?;
        let ll_enc = FseEncodeTable::from_normalized(ll_norm, *ll_log)?;

        let mut out = Vec::with_capacity(self.content.len().saturating_add(160));
        out.extend_from_slice(&ZSTD_DICT_MAGIC.to_le_bytes());
        out.extend_from_slice(&self.dictionary_id.to_le_bytes());
        huff_enc.serialize_header(&mut out)?;
        of_enc.write_ncount(&mut out)?;
        ml_enc.write_ncount(&mut out)?;
        ll_enc.write_ncount(&mut out)?;
        for &r in &self.initial_rep {
            out.extend_from_slice(&r.to_le_bytes());
        }
        out.extend_from_slice(&self.content);
        Ok(out)
    }

    /// フォーマット済み辞書の初期復号用エントロピーテーブルと `Repeated_Offsets` を構築します。
    pub(crate) fn build_decode_tables(
        &self,
    ) -> Option<(
        ZstdHuffDecoder,
        (FseDecodeTable, FseDecodeTable, FseDecodeTable),
        [u32; 3],
    )> {
        if !self.is_formatted {
            return None;
        }
        let weights = self.huff_weights.as_deref()?;
        let (of_norm, of_log) = self.of_norm.as_ref()?;
        let (ml_norm, ml_log) = self.ml_norm.as_ref()?;
        let (ll_norm, ll_log) = self.ll_norm.as_ref()?;

        let huff = ZstdHuffDecoder::from_weights(weights).ok()?;
        let ll_tbl = FseDecodeTable::from_normalized(ll_norm, *ll_log).ok()?;
        let of_tbl = FseDecodeTable::from_normalized(of_norm, *of_log).ok()?;
        let ml_tbl = FseDecodeTable::from_normalized(ml_norm, *ml_log).ok()?;
        Some((huff, (ll_tbl, of_tbl, ml_tbl), self.initial_rep))
    }

    /// フォーマット済み辞書の初期符号化用エントロピーテーブルと `Repeated_Offsets` を構築します。
    pub(crate) fn build_encode_tables(
        &self,
    ) -> Option<(
        ZstdHuffEncoder,
        FseEncodeTable,
        FseEncodeTable,
        FseEncodeTable,
        [u32; 3],
    )> {
        if !self.is_formatted {
            return None;
        }
        let weights = self.huff_weights.as_deref()?;
        let (of_norm, of_log) = self.of_norm.as_ref()?;
        let (ml_norm, ml_log) = self.ml_norm.as_ref()?;
        let (ll_norm, ll_log) = self.ll_norm.as_ref()?;

        let huff = ZstdHuffEncoder::from_weights(weights).ok()?;
        let ll_enc = FseEncodeTable::from_normalized(ll_norm, *ll_log).ok()?;
        let of_enc = FseEncodeTable::from_normalized(of_norm, *of_log).ok()?;
        let ml_enc = FseEncodeTable::from_normalized(ml_norm, *ml_log).ok()?;
        Some((huff, ll_enc, of_enc, ml_enc, self.initial_rep))
    }
}

/// 指定した Zstandard 辞書を使用してバイト列を一括圧縮します。
pub fn zstd_compress_with_dict(
    data: &[u8],
    level: CompressionLevel,
    dict: &ZstdDictionary,
) -> CompressionResult<Vec<u8>> {
    let opts = ZstdEncoderOptions::new()
        .with_level(level)
        .with_pledged_size(Some(data.len() as u64));
    let mut encoder = ZstdEncoder::with_dictionary(opts, dict.clone());
    let mut out = Vec::with_capacity((data.len() / 2).saturating_add(32));
    let (consumed, finished) = encoder.encode_step(data, &mut out, FlushMode::Finish)?;
    if !finished || consumed != data.len() {
        return Err(corrupt(
            "Zstandard 辞書付き一括圧縮が入力末尾まで完了しませんでした",
        ));
    }
    Ok(out)
}

/// 指定した Zstandard 辞書を使用して圧縮バイト列を一括展開します。
pub fn zstd_decompress_with_dict(
    data: &[u8],
    dict: &ZstdDictionary,
) -> CompressionResult<Vec<u8>> {
    let mut decoder = ZstdDecoder::with_dictionary(ZstdDecoderOptions::new(), dict.clone());
    let mut out = Vec::new();
    let mut offset = 0usize;
    loop {
        let remaining = data.get(offset..).unwrap_or(&[]);
        let (consumed, finished) = decoder.decode_step(remaining, &mut out, true)?;
        offset = offset.saturating_add(consumed);
        if finished {
            return Ok(out);
        }
        if consumed == 0 {
            return Err(CompressionError::new(
                CompressionErrorKind::UnexpectedEof,
                "Zstandard 辞書付きストリームの終端に到達する前にデータが終わりました",
            ));
        }
    }
}
