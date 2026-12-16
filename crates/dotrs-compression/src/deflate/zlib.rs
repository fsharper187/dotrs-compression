use alloc::vec::Vec;

use crate::common::{
    CompressionError, CompressionErrorKind, CompressionLevel, CompressionResult, FlushMode,
    SansIoDecoder, SansIoEncoder,
};

use super::adler32::Adler32;
use super::deflate_enc::DeflateEncoder;
use super::inflate::DeflateDecoder;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ZLibDecState {
    Header,
    DictId,
    Deflate,
    Trailer,
    Finished,
}

const fn build_zlib_header(level: u8) -> [u8; 2] {
    let cmf: u8 = 0x78; // CM=8 (Deflate), CINFO=7 (32 KiB window)
    let flevel: u8 = match level {
        0..=2 => 0,
        3..=5 => 1,
        6 => 2,
        _ => 3,
    };
    let flg_base = flevel << 6;
    let rem = (((cmf as u16) << 8) | (flg_base as u16)) % 31;
    let fcheck = ((31 - rem) % 31) as u8;
    [cmf, flg_base | fcheck]
}

fn fill_fixed_bytes<const N: usize>(
    buf: &mut [u8; N],
    len: &mut u8,
    input: &[u8],
    pos: &mut usize,
    eof: bool,
    eof_msg: &'static str,
) -> CompressionResult<bool> {
    while usize::from(*len) < N {
        let Some(&byte) = input.get(*pos) else {
            return if eof {
                Err(CompressionError::new(
                    CompressionErrorKind::UnexpectedEof,
                    eof_msg,
                ))
            } else {
                Ok(false)
            };
        };
        if let Some(slot) = buf.get_mut(usize::from(*len)) {
            *slot = byte;
        }
        *len = len.saturating_add(1);
        *pos = pos.saturating_add(1);
    }
    Ok(true)
}

/// RFC 1950 準拠の Sans-I/O ZLib デコーダ
#[derive(Clone, Debug)]
pub struct ZLibDecoder {
    state: ZLibDecState,
    header_buf: [u8; 2],
    header_len: u8,
    dict_id_buf: [u8; 4],
    dict_id_len: u8,
    trailer_buf: [u8; 4],
    trailer_len: u8,
    expected_dict: Option<Vec<u8>>,
    deflate: DeflateDecoder,
    adler32: Adler32,
}

impl Default for ZLibDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl ZLibDecoder {
    /// 辞書なしの標準 `ZLibDecoder` を生成します。
    pub fn new() -> Self {
        Self {
            state: ZLibDecState::Header,
            header_buf: [0u8; 2],
            header_len: 0,
            dict_id_buf: [0u8; 4],
            dict_id_len: 0,
            trailer_buf: [0u8; 4],
            trailer_len: 0,
            expected_dict: None,
            deflate: DeflateDecoder::new(),
            adler32: Adler32::new(),
        }
    }

    /// 事前定義辞書（RFC 1950 `FDICT`）付きの `ZLibDecoder` を生成します。
    pub fn with_dictionary(dict: &[u8]) -> Self {
        let mut dec = Self::new();
        dec.expected_dict = Some(dict.to_vec());
        dec
    }

    /// デコーダの状態を初期状態へ戻します（設定済みの辞書は保持されます）。
    pub fn reset(&mut self) {
        self.state = ZLibDecState::Header;
        self.header_buf = [0u8; 2];
        self.header_len = 0;
        self.dict_id_buf = [0u8; 4];
        self.dict_id_len = 0;
        self.trailer_buf = [0u8; 4];
        self.trailer_len = 0;
        self.deflate.reset();
        self.adler32.reset();
    }

    /// ZLib ストリーム全体の復号と Adler-32 検証が完了したかを返します。
    pub fn is_finished(&self) -> bool {
        self.state == ZLibDecState::Finished
    }

    /// これまでに展開されたデータの累計 Adler-32 値を返します。
    pub fn adler32(&self) -> u32 {
        self.adler32.current_hash_u32()
    }

    /// 入力チャンクを復号して `output` へ追記し、`(消費バイト数, 完了フラグ)` を返します。
    pub fn decode_step(
        &mut self,
        input: &[u8],
        output: &mut Vec<u8>,
        eof: bool,
    ) -> CompressionResult<(usize, bool)> {
        if self.state == ZLibDecState::Finished {
            return Ok((0, true));
        }

        let mut pos = 0usize;
        loop {
            match self.state {
                ZLibDecState::Header => {
                    if !fill_fixed_bytes(
                        &mut self.header_buf,
                        &mut self.header_len,
                        input,
                        &mut pos,
                        eof,
                        "ZLib ヘッダの途中で予期しない入力終端に達しました",
                    )? {
                        return Ok((pos, false));
                    }

                    let [cmf, flg] = self.header_buf;
                    let cm = cmf & 0x0F;
                    let cinfo = cmf >> 4;
                    if cm != 8 || cinfo > 7 {
                        return Err(CompressionError::new(
                            CompressionErrorKind::CorruptData,
                            "ZLib ヘッダの CM または CINFO が仕様範囲外です",
                        ));
                    }
                    let check = (u16::from(cmf) << 8) | u16::from(flg);
                    if check % 31 != 0 {
                        return Err(CompressionError::new(
                            CompressionErrorKind::CorruptData,
                            "ZLib ヘッダの FCHECK (mod 31) 検証に失敗しました",
                        ));
                    }

                    if (flg & 0x20) != 0 {
                        if self.expected_dict.is_none() {
                            return Err(CompressionError::new(
                                CompressionErrorKind::DictionaryMismatch,
                                "ZLib ストリームが辞書 (FDICT) を要求していますが辞書が未設定です",
                            ));
                        }
                        self.dict_id_len = 0;
                        self.state = ZLibDecState::DictId;
                    } else {
                        self.state = ZLibDecState::Deflate;
                    }
                }

                ZLibDecState::DictId => {
                    if !fill_fixed_bytes(
                        &mut self.dict_id_buf,
                        &mut self.dict_id_len,
                        input,
                        &mut pos,
                        eof,
                        "ZLib 辞書識別子 (DICTID) の途中で予期しない入力終端に達しました",
                    )? {
                        return Ok((pos, false));
                    }

                    let actual_id = u32::from_be_bytes(self.dict_id_buf);
                    let Some(ref dict_bytes) = self.expected_dict else {
                        return Err(CompressionError::new(
                            CompressionErrorKind::DictionaryMismatch,
                            "ZLib 辞書が設定されていません",
                        ));
                    };
                    let expected_id = Adler32::hash_to_u32(dict_bytes);
                    if actual_id != expected_id {
                        return Err(CompressionError::new(
                            CompressionErrorKind::DictionaryMismatch,
                            "ZLib 辞書識別子 (DICTID) が指定辞書と一致しません",
                        ));
                    }
                    self.deflate.set_dictionary(dict_bytes)?;
                    self.state = ZLibDecState::Deflate;
                }

                ZLibDecState::Deflate => {
                    let remaining = input.get(pos..).unwrap_or(&[]);
                    let out_start = output.len();
                    let (consumed, deflate_done) =
                        self.deflate.decode_step(remaining, output, eof)?;
                    pos = pos.saturating_add(consumed);
                    if let Some(produced) = output.get(out_start..) {
                        self.adler32.update(produced);
                    }
                    if deflate_done {
                        self.trailer_len = 0;
                        self.state = ZLibDecState::Trailer;
                    } else {
                        return Ok((pos, false));
                    }
                }

                ZLibDecState::Trailer => {
                    if !fill_fixed_bytes(
                        &mut self.trailer_buf,
                        &mut self.trailer_len,
                        input,
                        &mut pos,
                        eof,
                        "ZLib Adler-32 トレーラーの途中で予期しない入力終端に達しました",
                    )? {
                        return Ok((pos, false));
                    }

                    let expected = u32::from_be_bytes(self.trailer_buf);
                    let actual = self.adler32.current_hash_u32();
                    if expected != actual {
                        return Err(CompressionError::new(
                            CompressionErrorKind::ChecksumMismatch,
                            "ZLib データの Adler-32 チェックサムが一致しません",
                        ));
                    }
                    self.state = ZLibDecState::Finished;
                    return Ok((pos, true));
                }

                ZLibDecState::Finished => {
                    return Ok((pos, true));
                }
            }
        }
    }
}

impl SansIoDecoder for ZLibDecoder {
    fn decode_chunk(
        &mut self,
        input: &[u8],
        output: &mut Vec<u8>,
        eof: bool,
    ) -> CompressionResult<(usize, bool)> {
        self.decode_step(input, output, eof)
    }
}

/// RFC 1950 準拠の Sans-I/O ZLib エンコーダ
#[derive(Clone, Debug)]
pub struct ZLibEncoder {
    level: u8,
    deflate: DeflateEncoder,
    adler32: Adler32,
    header_written: bool,
    finished: bool,
}

impl Default for ZLibEncoder {
    fn default() -> Self {
        Self::new(CompressionLevel::Optimal)
    }
}

impl ZLibEncoder {
    /// 指定した圧縮レベルで `ZLibEncoder` を生成します。
    pub fn new(level: CompressionLevel) -> Self {
        Self {
            level: level.to_deflate_level(),
            deflate: DeflateEncoder::new(level),
            adler32: Adler32::new(),
            header_written: false,
            finished: false,
        }
    }

    /// エンコーダの状態を初期状態へリセットします。
    pub fn reset(&mut self) {
        self.deflate.reset();
        self.adler32.reset();
        self.header_written = false;
        self.finished = false;
    }

    /// 終端ブロックと Adler-32 トレーラーの書き出しが完了したかを返します。
    pub fn is_finished(&self) -> bool {
        self.finished
    }

    /// これまでに供給された入力データの累計 Adler-32 値を返します。
    pub fn adler32(&self) -> u32 {
        self.adler32.current_hash_u32()
    }

    /// 入力チャンクを ZLib 形式で圧縮して `output` へ追記し、`(消費バイト数, 完了フラグ)` を返します。
    pub fn encode_step(
        &mut self,
        input: &[u8],
        output: &mut Vec<u8>,
        flush: FlushMode,
    ) -> CompressionResult<(usize, bool)> {
        if self.finished {
            return Ok((0, true));
        }

        if !self.header_written {
            let header = build_zlib_header(self.level);
            output.extend_from_slice(&header);
            self.header_written = true;
        }

        let (consumed, deflate_done) = self.deflate.encode_step(input, output, flush)?;
        if let Some(used_in) = input.get(..consumed) {
            self.adler32.update(used_in);
        }

        if deflate_done {
            let checksum = self.adler32.current_hash_u32().to_be_bytes();
            output.extend_from_slice(&checksum);
            self.finished = true;
        }

        Ok((consumed, self.finished))
    }
}

impl SansIoEncoder for ZLibEncoder {
    fn encode_chunk(
        &mut self,
        input: &[u8],
        output: &mut Vec<u8>,
        flush: FlushMode,
    ) -> CompressionResult<(usize, bool)> {
        self.encode_step(input, output, flush)
    }
}

/// バイト列全体を ZLib (RFC 1950) 形式で一括圧縮します。
pub fn zlib_compress(data: &[u8], level: CompressionLevel) -> CompressionResult<Vec<u8>> {
    let mut encoder = ZLibEncoder::new(level);
    let mut out = Vec::with_capacity(data.len() / 2 + 24);
    let (consumed, finished) = encoder.encode_step(data, &mut out, FlushMode::Finish)?;
    if !finished || consumed != data.len() {
        return Err(CompressionError::new(
            CompressionErrorKind::CorruptData,
            "ZLib 一括圧縮が入力末尾まで完了しませんでした",
        ));
    }
    Ok(out)
}

/// ZLib (RFC 1950) バイト列を一括展開し、Adler-32 チェックサムを検証します。
pub fn zlib_decompress(data: &[u8]) -> CompressionResult<Vec<u8>> {
    let mut decoder = ZLibDecoder::new();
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
                "ZLib ストリームの終端に到達する前にデータが終わりました",
            ));
        }
    }
}
