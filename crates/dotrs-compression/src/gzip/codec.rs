use alloc::vec::Vec;
use dotrs::System::IO::Hashing::Crc32;

use crate::common::{
    CompressionError, CompressionErrorKind, CompressionLevel, CompressionResult, FlushMode,
    SansIoDecoder, SansIoEncoder,
};
use crate::deflate::{DeflateDecoder, DeflateEncoder};

use super::header::{GZIP_ID1, GZIP_ID2, GZipHeader, GZipHeaderParser};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum GZipDecodeState {
    Header,
    Deflate,
    Trailer,
    BetweenMembers,
    Finished,
}

/// RFC 1952 準拠・連結マルチメンバー対応の Sans-I/O GZip デコーダ
#[derive(Clone, Debug)]
pub struct GZipDecoder {
    state: GZipDecodeState,
    header_parser: GZipHeaderParser,
    current_header: Option<GZipHeader>,
    deflate: DeflateDecoder,
    crc: Crc32,
    isize_acc: u32,
    trailer_buf: [u8; 8],
    trailer_pos: usize,
    member_count: usize,
}

impl Default for GZipDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl GZipDecoder {
    /// 初期状態の `GZipDecoder` を生成します。
    pub fn new() -> Self {
        Self {
            state: GZipDecodeState::Header,
            header_parser: GZipHeaderParser::new(),
            current_header: None,
            deflate: DeflateDecoder::new(),
            crc: Crc32::new(),
            isize_acc: 0,
            trailer_buf: [0u8; 8],
            trailer_pos: 0,
            member_count: 0,
        }
    }

    /// デコーダの状態を初期状態へリセットします。
    pub fn reset(&mut self) {
        self.state = GZipDecodeState::Header;
        self.header_parser.reset();
        self.current_header = None;
        self.deflate.reset();
        self.crc.reset();
        self.isize_acc = 0;
        self.trailer_buf = [0u8; 8];
        self.trailer_pos = 0;
        self.member_count = 0;
    }

    /// 最後に解析完了した GZip メンバーのヘッダ情報を返します。
    pub fn header(&self) -> Option<&GZipHeader> {
        self.current_header.as_ref()
    }

    /// これまでに検証・完了した GZip メンバー数を返します。
    pub const fn member_count(&self) -> usize {
        self.member_count
    }

    /// すべてのメンバーの復号と EOF 終端確認が完了したかを返します。
    pub fn is_finished(&self) -> bool {
        self.state == GZipDecodeState::Finished
    }

    /// 入力チャンクを復号して `output` へ追記し、`(消費バイト数, 完了フラグ)` を返します。
    pub fn decode_step(
        &mut self,
        input: &[u8],
        output: &mut Vec<u8>,
        eof: bool,
    ) -> CompressionResult<(usize, bool)> {
        if self.state == GZipDecodeState::Finished {
            return Ok((0, true));
        }

        let mut pos = 0usize;
        loop {
            match self.state {
                GZipDecodeState::Header => {
                    let remaining = input.get(pos..).unwrap_or(&[]);
                    let (consumed, parsed_header) =
                        self.header_parser.parse_incremental(remaining, eof)?;
                    pos = pos.saturating_add(consumed);
                    if let Some(header) = parsed_header {
                        self.current_header = Some(header);
                        self.deflate.reset();
                        self.crc.reset();
                        self.isize_acc = 0;
                        self.trailer_pos = 0;
                        self.state = GZipDecodeState::Deflate;
                    } else {
                        return Ok((pos, false));
                    }
                }

                GZipDecodeState::Deflate => {
                    let remaining = input.get(pos..).unwrap_or(&[]);
                    let out_start = output.len();
                    let (consumed, deflate_done) =
                        self.deflate.decode_step(remaining, output, eof)?;
                    pos = pos.saturating_add(consumed);
                    if let Some(produced) = output.get(out_start..) {
                        self.crc.update(produced);
                        self.isize_acc = self.isize_acc.wrapping_add(produced.len() as u32);
                    }
                    if deflate_done {
                        self.trailer_pos = 0;
                        self.state = GZipDecodeState::Trailer;
                    } else {
                        return Ok((pos, false));
                    }
                }

                GZipDecodeState::Trailer => {
                    while self.trailer_pos < 8 {
                        let Some(&byte) = input.get(pos) else {
                            if eof {
                                return Err(CompressionError::new(
                                    CompressionErrorKind::UnexpectedEof,
                                    "GZip トレーラー (CRC32 / ISIZE) の途中で予期しない入力終端に達しました",
                                ));
                            }
                            return Ok((pos, false));
                        };
                        if let Some(slot) = self.trailer_buf.get_mut(self.trailer_pos) {
                            *slot = byte;
                        }
                        self.trailer_pos = self.trailer_pos.saturating_add(1);
                        pos = pos.saturating_add(1);
                    }

                    let [c0, c1, c2, c3, s0, s1, s2, s3] = self.trailer_buf;
                    let expected_crc = u32::from_le_bytes([c0, c1, c2, c3]);
                    let expected_isize = u32::from_le_bytes([s0, s1, s2, s3]);
                    let actual_crc = self.crc.current_hash_u32();
                    if expected_crc != actual_crc {
                        return Err(CompressionError::new(
                            CompressionErrorKind::ChecksumMismatch,
                            "GZip データの CRC-32 チェックサムが一致しません",
                        ));
                    }
                    if expected_isize != self.isize_acc {
                        return Err(CompressionError::new(
                            CompressionErrorKind::CorruptData,
                            "GZip トレーラーの ISIZE (非圧縮長 mod 2^32) が一致しません",
                        ));
                    }

                    self.member_count = self.member_count.saturating_add(1);
                    self.deflate.reset();
                    self.crc.reset();
                    self.isize_acc = 0;
                    self.trailer_pos = 0;
                    self.header_parser.reset();
                    self.state = GZipDecodeState::BetweenMembers;
                }

                GZipDecodeState::BetweenMembers => {
                    let remaining = input.get(pos..).unwrap_or(&[]);
                    if remaining.is_empty() {
                        if eof {
                            self.state = GZipDecodeState::Finished;
                            return Ok((pos, true));
                        }
                        return Ok((pos, false));
                    }
                    if remaining.len() == 1 {
                        if remaining.first().copied() == Some(GZIP_ID1) {
                            self.header_parser.reset();
                            self.state = GZipDecodeState::Header;
                        } else {
                            return Err(CompressionError::new(
                                CompressionErrorKind::CorruptData,
                                "GZip メンバー終端後に不正な後続バイトを検出しました",
                            ));
                        }
                    } else if remaining.first().copied() == Some(GZIP_ID1)
                        && remaining.get(1).copied() == Some(GZIP_ID2)
                    {
                        self.header_parser.reset();
                        self.state = GZipDecodeState::Header;
                    } else {
                        return Err(CompressionError::new(
                            CompressionErrorKind::CorruptData,
                            "GZip メンバー終端後に非 GZip 形式の後続データを検出しました",
                        ));
                    }
                }

                GZipDecodeState::Finished => {
                    return Ok((pos, true));
                }
            }
        }
    }
}

impl SansIoDecoder for GZipDecoder {
    fn decode_chunk(
        &mut self,
        input: &[u8],
        output: &mut Vec<u8>,
        eof: bool,
    ) -> CompressionResult<(usize, bool)> {
        self.decode_step(input, output, eof)
    }
}

/// RFC 1952 準拠の Sans-I/O GZip エンコーダ
#[derive(Clone, Debug)]
pub struct GZipEncoder {
    header: GZipHeader,
    deflate: DeflateEncoder,
    crc: Crc32,
    isize_acc: u32,
    header_written: bool,
    finished: bool,
}

impl Default for GZipEncoder {
    fn default() -> Self {
        Self::new(CompressionLevel::Optimal)
    }
}

impl GZipEncoder {
    /// 既定ヘッダおよび指定した圧縮レベルで `GZipEncoder` を生成します。
    pub fn new(level: CompressionLevel) -> Self {
        let mut header = GZipHeader::new();
        header.extra_flags = match level.to_deflate_level() {
            9 => 2,
            1 => 4,
            _ => 0,
        };
        Self::with_header(level, header)
    }

    /// 明示的な `GZipHeader` と圧縮レベルを指定して `GZipEncoder` を生成します。
    pub fn with_header(level: CompressionLevel, header: GZipHeader) -> Self {
        Self {
            header,
            deflate: DeflateEncoder::new(level),
            crc: Crc32::new(),
            isize_acc: 0,
            header_written: false,
            finished: false,
        }
    }

    /// エンコーダに設定されている `GZipHeader` を返します。
    pub const fn header(&self) -> &GZipHeader {
        &self.header
    }

    /// エンコーダの状態を初期状態へリセットします。
    pub fn reset(&mut self) {
        self.deflate.reset();
        self.crc.reset();
        self.isize_acc = 0;
        self.header_written = false;
        self.finished = false;
    }

    /// 終端ブロックと GZip トレーラー（CRC32 + ISIZE）の書き出しが完了したかを返します。
    pub fn is_finished(&self) -> bool {
        self.finished
    }

    /// 入力チャンクを GZip 形式で圧縮して `output` へ追記し、`(消費バイト数, 完了フラグ)` を返します。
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
            self.header.encode_to_vec(output)?;
            self.header_written = true;
        }

        let (consumed, deflate_done) = self.deflate.encode_step(input, output, flush)?;
        if let Some(used_in) = input.get(..consumed) {
            self.crc.update(used_in);
            self.isize_acc = self.isize_acc.wrapping_add(used_in.len() as u32);
        }

        if deflate_done {
            output.extend_from_slice(&self.crc.current_hash_u32().to_le_bytes());
            output.extend_from_slice(&self.isize_acc.to_le_bytes());
            self.finished = true;
        }

        Ok((consumed, self.finished))
    }
}

impl SansIoEncoder for GZipEncoder {
    fn encode_chunk(
        &mut self,
        input: &[u8],
        output: &mut Vec<u8>,
        flush: FlushMode,
    ) -> CompressionResult<(usize, bool)> {
        self.encode_step(input, output, flush)
    }
}
