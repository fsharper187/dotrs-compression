use alloc::string::String;
use alloc::vec::Vec;
use dotrs::System::IO::Hashing::Crc32;
use dotrs::System::UtcDateTime;

use crate::common::{CompressionError, CompressionErrorKind, CompressionResult};

pub(crate) const GZIP_ID1: u8 = 0x1F;
pub(crate) const GZIP_ID2: u8 = 0x8B;
const GZIP_METHOD_DEFLATE: u8 = 8;
const FLG_FHCRC: u8 = 0x02;
const FLG_FEXTRA: u8 = 0x04;
const FLG_FNAME: u8 = 0x08;
const FLG_FCOMMENT: u8 = 0x10;
const FLG_RESERVED_MASK: u8 = 0xE0;
const MAX_GZIP_TEXT_LEN: usize = 65_536;

/// RFC 1952 準拠の GZip メンバーヘッダ情報
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GZipHeader {
    /// 最終更新時刻（`MTIME == 0` の場合は `None`）
    pub modified_time: Option<UtcDateTime>,
    /// 圧縮方式固有の追加フラグ（`XFL`）
    pub extra_flags: u8,
    /// 作成元 OS 識別子（`OS`、既定値は `255` = 不明）
    pub os: u8,
    /// オプションの拡張フィールド（`FEXTRA`）
    pub extra: Option<Vec<u8>>,
    /// オプションの元ファイル名（`FNAME`）
    pub file_name: Option<String>,
    /// オプションのコメント文字列（`FCOMMENT`）
    pub comment: Option<String>,
    /// ヘッダチェックサム（`FHCRC`）が付加されているかどうか
    pub has_header_crc: bool,
}

impl Default for GZipHeader {
    fn default() -> Self {
        Self::new()
    }
}

impl GZipHeader {
    /// 既定値（`os = 255`・全オプション無効）の `GZipHeader` を生成します。
    pub const fn new() -> Self {
        Self {
            modified_time: None,
            extra_flags: 0,
            os: 255,
            extra: None,
            file_name: None,
            comment: None,
            has_header_crc: false,
        }
    }

    /// 元ファイル名（`FNAME`）を設定します。
    pub fn with_file_name(mut self, name: impl Into<String>) -> Self {
        self.file_name = Some(name.into());
        self
    }

    /// コメント文字列（`FCOMMENT`）を設定します。
    pub fn with_comment(mut self, comment: impl Into<String>) -> Self {
        self.comment = Some(comment.into());
        self
    }

    /// 更新時刻（`MTIME`）を設定します。
    pub const fn with_modified_time(mut self, mtime: Option<UtcDateTime>) -> Self {
        self.modified_time = mtime;
        self
    }

    /// 拡張フィールド（`FEXTRA`）を設定します。
    pub fn with_extra(mut self, extra: Vec<u8>) -> Self {
        self.extra = Some(extra);
        self
    }

    /// ヘッダ CRC-16（`FHCRC`）出力の有無を設定します。
    pub const fn with_header_crc(mut self, enabled: bool) -> Self {
        self.has_header_crc = enabled;
        self
    }

    /// ヘッダ全体を RFC 1952 バイト列へシリアライズして `out` へ追記します。
    pub(crate) fn encode_to_vec(&self, out: &mut Vec<u8>) -> CompressionResult<()> {
        let start_len = out.len();
        let mut flg = 0u8;
        if self.extra.is_some() {
            flg |= FLG_FEXTRA;
        }
        if self.file_name.is_some() {
            flg |= FLG_FNAME;
        }
        if self.comment.is_some() {
            flg |= FLG_FCOMMENT;
        }
        if self.has_header_crc {
            flg |= FLG_FHCRC;
        }

        let mtime_u32 = match self.modified_time {
            Some(dt) => {
                let secs = dt.unix_secs();
                if secs >= 0 && secs <= i64::from(u32::MAX) {
                    secs as u32
                } else {
                    0
                }
            }
            None => 0,
        };
        let [m0, m1, m2, m3] = mtime_u32.to_le_bytes();
        out.extend_from_slice(&[
            GZIP_ID1,
            GZIP_ID2,
            GZIP_METHOD_DEFLATE,
            flg,
            m0,
            m1,
            m2,
            m3,
            self.extra_flags,
            self.os,
        ]);

        if let Some(ref extra) = self.extra {
            let Ok(xlen) = u16::try_from(extra.len()) else {
                return Err(CompressionError::new(
                    CompressionErrorKind::InvalidParameter,
                    "GZip FEXTRA フィールドが 65535 バイトを超過しています",
                ));
            };
            out.extend_from_slice(&xlen.to_le_bytes());
            out.extend_from_slice(extra);
        }

        if let Some(ref name) = self.file_name {
            write_nul_text(out, name.as_bytes(), "GZip FNAME")?;
        }
        if let Some(ref comment) = self.comment {
            write_nul_text(out, comment.as_bytes(), "GZip FCOMMENT")?;
        }

        if self.has_header_crc {
            let header_raw = out.get(start_len..).unwrap_or(&[]);
            let crc16 = (Crc32::hash_to_u32(header_raw) & 0xFFFF) as u16;
            out.extend_from_slice(&crc16.to_le_bytes());
        }
        Ok(())
    }
}

fn write_nul_text(out: &mut Vec<u8>, bytes: &[u8], label: &'static str) -> CompressionResult<()> {
    if bytes.len() > MAX_GZIP_TEXT_LEN {
        return Err(CompressionError::new(
            CompressionErrorKind::InvalidParameter,
            if label == "GZip FNAME" {
                "GZip FNAME が上限 (64 KiB) を超過しています"
            } else {
                "GZip FCOMMENT が上限 (64 KiB) を超過しています"
            },
        ));
    }
    if bytes.contains(&0) {
        return Err(CompressionError::new(
            CompressionErrorKind::InvalidParameter,
            "GZip ヘッダ文字列に NUL (0x00) バイトを含めることはできません",
        ));
    }
    out.extend_from_slice(bytes);
    out.push(0);
    Ok(())
}

fn decode_gzip_text(bytes: &[u8]) -> String {
    if let Ok(s) = core::str::from_utf8(bytes) {
        return String::from(s);
    }
    let mut out = String::with_capacity(bytes.len());
    for &b in bytes {
        out.push(char::from(b));
    }
    out
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HeaderParseState {
    Fixed,
    ExtraLen,
    ExtraBody,
    FileName,
    Comment,
    HeaderCrc,
    Done,
}

#[derive(Clone, Debug)]
pub(crate) struct GZipHeaderParser {
    state: HeaderParseState,
    header_raw: Vec<u8>,
    flags: u8,
    building: GZipHeader,
    extra_len_buf: [u8; 2],
    extra_len_pos: usize,
    extra_buf: Vec<u8>,
    extra_remaining: usize,
    text_buf: Vec<u8>,
    hcrc_buf: [u8; 2],
    hcrc_pos: usize,
}

impl GZipHeaderParser {
    pub(crate) fn new() -> Self {
        Self {
            state: HeaderParseState::Fixed,
            header_raw: Vec::with_capacity(16),
            flags: 0,
            building: GZipHeader::new(),
            extra_len_buf: [0u8; 2],
            extra_len_pos: 0,
            extra_buf: Vec::new(),
            extra_remaining: 0,
            text_buf: Vec::new(),
            hcrc_buf: [0u8; 2],
            hcrc_pos: 0,
        }
    }

    pub(crate) fn reset(&mut self) {
        self.state = HeaderParseState::Fixed;
        self.header_raw.clear();
        self.flags = 0;
        self.building = GZipHeader::new();
        self.extra_len_buf = [0u8; 2];
        self.extra_len_pos = 0;
        self.extra_buf.clear();
        self.extra_remaining = 0;
        self.text_buf.clear();
        self.hcrc_buf = [0u8; 2];
        self.hcrc_pos = 0;
    }

    fn next_state_after_fixed(&self) -> HeaderParseState {
        if (self.flags & FLG_FEXTRA) != 0 {
            HeaderParseState::ExtraLen
        } else if (self.flags & FLG_FNAME) != 0 {
            HeaderParseState::FileName
        } else if (self.flags & FLG_FCOMMENT) != 0 {
            HeaderParseState::Comment
        } else if (self.flags & FLG_FHCRC) != 0 {
            HeaderParseState::HeaderCrc
        } else {
            HeaderParseState::Done
        }
    }

    fn next_state_after_extra(&self) -> HeaderParseState {
        if (self.flags & FLG_FNAME) != 0 {
            HeaderParseState::FileName
        } else if (self.flags & FLG_FCOMMENT) != 0 {
            HeaderParseState::Comment
        } else if (self.flags & FLG_FHCRC) != 0 {
            HeaderParseState::HeaderCrc
        } else {
            HeaderParseState::Done
        }
    }

    fn next_state_after_fname(&self) -> HeaderParseState {
        if (self.flags & FLG_FCOMMENT) != 0 {
            HeaderParseState::Comment
        } else if (self.flags & FLG_FHCRC) != 0 {
            HeaderParseState::HeaderCrc
        } else {
            HeaderParseState::Done
        }
    }

    fn next_state_after_comment(&self) -> HeaderParseState {
        if (self.flags & FLG_FHCRC) != 0 {
            HeaderParseState::HeaderCrc
        } else {
            HeaderParseState::Done
        }
    }

    fn step_nul_text(
        &mut self,
        input: &[u8],
        pos: &mut usize,
        eof: bool,
    ) -> CompressionResult<Option<String>> {
        let remaining = input.get(*pos..).unwrap_or(&[]);
        if let Some(nul_idx) = remaining.iter().position(|&b| b == 0) {
            if self.text_buf.len().saturating_add(nul_idx) > MAX_GZIP_TEXT_LEN {
                return Err(CompressionError::new(
                    CompressionErrorKind::CorruptData,
                    "GZip ヘッダ文字列が上限 (64 KiB) を超過しました",
                ));
            }
            if let Some(part) = remaining.get(..nul_idx) {
                self.text_buf.extend_from_slice(part);
            }
            let end_rel = nul_idx.saturating_add(1);
            if let Some(with_nul) = remaining.get(..end_rel) {
                self.header_raw.extend_from_slice(with_nul);
            }
            *pos = pos.saturating_add(end_rel);
            let decoded = decode_gzip_text(&self.text_buf);
            self.text_buf.clear();
            return Ok(Some(decoded));
        }

        if self.text_buf.len().saturating_add(remaining.len()) > MAX_GZIP_TEXT_LEN {
            return Err(CompressionError::new(
                CompressionErrorKind::CorruptData,
                "GZip ヘッダ文字列が上限 (64 KiB) を超過しました",
            ));
        }
        self.text_buf.extend_from_slice(remaining);
        self.header_raw.extend_from_slice(remaining);
        *pos = input.len();
        if eof {
            return Err(CompressionError::new(
                CompressionErrorKind::UnexpectedEof,
                "GZip ヘッダ文字列の終端 NUL に到達する前にデータが終わりました",
            ));
        }
        Ok(None)
    }

    /// 1 バイト分割投入にも対応するインクリメンタル GZip ヘッダ解析を行います。
    pub(crate) fn parse_incremental(
        &mut self,
        input: &[u8],
        eof: bool,
    ) -> CompressionResult<(usize, Option<GZipHeader>)> {
        let mut pos = 0usize;
        loop {
            match self.state {
                HeaderParseState::Fixed => {
                    let need = 10usize.saturating_sub(self.header_raw.len());
                    let avail = input.len().saturating_sub(pos);
                    let take = avail.min(need);
                    if take > 0 {
                        let next_pos = pos.saturating_add(take);
                        if let Some(slice) = input.get(pos..next_pos) {
                            self.header_raw.extend_from_slice(slice);
                        }
                        pos = next_pos;
                    }
                    if let Some(&id1) = self.header_raw.first()
                        && id1 != GZIP_ID1
                    {
                        return Err(CompressionError::new(
                            CompressionErrorKind::CorruptData,
                            "GZip マジックヘッダ (0x1F 0x8B) が一致しません",
                        ));
                    }
                    if let Some(&id2) = self.header_raw.get(1)
                        && id2 != GZIP_ID2
                    {
                        return Err(CompressionError::new(
                            CompressionErrorKind::CorruptData,
                            "GZip マジックヘッダ (0x1F 0x8B) が一致しません",
                        ));
                    }
                    if let Some(&cm) = self.header_raw.get(2)
                        && cm != GZIP_METHOD_DEFLATE
                    {
                        return Err(CompressionError::new(
                            CompressionErrorKind::UnsupportedMethod,
                            "未対応の GZip 圧縮方式です (CM=8 のみ対応)",
                        ));
                    }
                    if let Some(&flg) = self.header_raw.get(3)
                        && (flg & FLG_RESERVED_MASK) != 0
                    {
                        return Err(CompressionError::new(
                            CompressionErrorKind::CorruptData,
                            "GZip ヘッダの予約フラグビットが設定されています",
                        ));
                    }
                    if self.header_raw.len() < 10 {
                        if eof {
                            return Err(CompressionError::new(
                                CompressionErrorKind::UnexpectedEof,
                                "GZip 固定ヘッダ (10 バイト) の途中で予期しない入力終端に達しました",
                            ));
                        }
                        return Ok((pos, None));
                    }

                    let Some(fixed_slice) = self.header_raw.get(..10) else {
                        return Err(CompressionError::new(
                            CompressionErrorKind::CorruptData,
                            "GZip 固定ヘッダの参照に失敗しました",
                        ));
                    };
                    let Ok([id1, id2, cm, flg, m0, m1, m2, m3, xfl, os]) =
                        <[u8; 10]>::try_from(fixed_slice)
                    else {
                        return Err(CompressionError::new(
                            CompressionErrorKind::CorruptData,
                            "GZip 固定ヘッダ長の変換に失敗しました",
                        ));
                    };

                    if id1 != GZIP_ID1 || id2 != GZIP_ID2 {
                        return Err(CompressionError::new(
                            CompressionErrorKind::CorruptData,
                            "GZip マジックヘッダ (0x1F 0x8B) が一致しません",
                        ));
                    }
                    if cm != GZIP_METHOD_DEFLATE {
                        return Err(CompressionError::new(
                            CompressionErrorKind::UnsupportedMethod,
                            "未対応の GZip 圧縮方式です (CM=8 のみ対応)",
                        ));
                    }
                    if (flg & FLG_RESERVED_MASK) != 0 {
                        return Err(CompressionError::new(
                            CompressionErrorKind::CorruptData,
                            "GZip ヘッダの予約フラグビットが設定されています",
                        ));
                    }

                    let mtime = u32::from_le_bytes([m0, m1, m2, m3]);
                    self.flags = flg;
                    self.building.modified_time = if mtime == 0 {
                        None
                    } else {
                        Some(UtcDateTime::from_unix_secs(i64::from(mtime)))
                    };
                    self.building.extra_flags = xfl;
                    self.building.os = os;
                    self.building.has_header_crc = (flg & FLG_FHCRC) != 0;
                    self.extra_len_pos = 0;
                    self.hcrc_pos = 0;
                    self.state = self.next_state_after_fixed();
                }

                HeaderParseState::ExtraLen => {
                    while self.extra_len_pos < 2 {
                        let Some(&byte) = input.get(pos) else {
                            if eof {
                                return Err(CompressionError::new(
                                    CompressionErrorKind::UnexpectedEof,
                                    "GZip FEXTRA 長の途中で予期しない入力終端に達しました",
                                ));
                            }
                            return Ok((pos, None));
                        };
                        if let Some(slot) = self.extra_len_buf.get_mut(self.extra_len_pos) {
                            *slot = byte;
                        }
                        self.header_raw.push(byte);
                        self.extra_len_pos = self.extra_len_pos.saturating_add(1);
                        pos = pos.saturating_add(1);
                    }
                    let xlen = usize::from(u16::from_le_bytes(self.extra_len_buf));
                    self.extra_buf.clear();
                    self.extra_remaining = xlen;
                    if xlen == 0 {
                        self.building.extra = Some(Vec::new());
                        self.state = self.next_state_after_extra();
                    } else {
                        self.extra_buf.reserve(xlen);
                        self.state = HeaderParseState::ExtraBody;
                    }
                }

                HeaderParseState::ExtraBody => {
                    let avail = input.len().saturating_sub(pos);
                    let take = avail.min(self.extra_remaining);
                    if take > 0 {
                        let next_pos = pos.saturating_add(take);
                        if let Some(slice) = input.get(pos..next_pos) {
                            self.header_raw.extend_from_slice(slice);
                            self.extra_buf.extend_from_slice(slice);
                        }
                        pos = next_pos;
                        self.extra_remaining = self.extra_remaining.saturating_sub(take);
                    }
                    if self.extra_remaining > 0 {
                        if eof {
                            return Err(CompressionError::new(
                                CompressionErrorKind::UnexpectedEof,
                                "GZip FEXTRA 本体の途中で予期しない入力終端に達しました",
                            ));
                        }
                        return Ok((pos, None));
                    }
                    self.building.extra = Some(core::mem::take(&mut self.extra_buf));
                    self.state = self.next_state_after_extra();
                }

                HeaderParseState::FileName => {
                    let Some(name) = self.step_nul_text(input, &mut pos, eof)? else {
                        return Ok((pos, None));
                    };
                    self.building.file_name = Some(name);
                    self.state = self.next_state_after_fname();
                }

                HeaderParseState::Comment => {
                    let Some(comment) = self.step_nul_text(input, &mut pos, eof)? else {
                        return Ok((pos, None));
                    };
                    self.building.comment = Some(comment);
                    self.state = self.next_state_after_comment();
                }

                HeaderParseState::HeaderCrc => {
                    while self.hcrc_pos < 2 {
                        let Some(&byte) = input.get(pos) else {
                            if eof {
                                return Err(CompressionError::new(
                                    CompressionErrorKind::UnexpectedEof,
                                    "GZip FHCRC の途中で予期しない入力終端に達しました",
                                ));
                            }
                            return Ok((pos, None));
                        };
                        if let Some(slot) = self.hcrc_buf.get_mut(self.hcrc_pos) {
                            *slot = byte;
                        }
                        self.hcrc_pos = self.hcrc_pos.saturating_add(1);
                        pos = pos.saturating_add(1);
                    }
                    let expected = (Crc32::hash_to_u32(&self.header_raw) & 0xFFFF) as u16;
                    let actual = u16::from_le_bytes(self.hcrc_buf);
                    if actual != expected {
                        return Err(CompressionError::new(
                            CompressionErrorKind::ChecksumMismatch,
                            "GZip ヘッダチェックサム (FHCRC) が一致しません",
                        ));
                    }
                    self.state = HeaderParseState::Done;
                }

                HeaderParseState::Done => {
                    let header = core::mem::replace(&mut self.building, GZipHeader::new());
                    return Ok((pos, Some(header)));
                }
            }
        }
    }
}
