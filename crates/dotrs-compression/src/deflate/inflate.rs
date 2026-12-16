use alloc::vec::Vec;

use crate::common::{
    CompressionError, CompressionErrorKind, CompressionResult, RingWindow, SansIoDecoder,
};

use super::huffman::{DecodeSym, HuffTable};
use super::tables::{
    CL_ORDER, DIST_BASE, DIST_EXTRA, FIXED_DIST_LENGTHS, FIXED_LIT_LENGTHS, LENGTH_BASE,
    LENGTH_EXTRA,
};

const DEFLATE_WINDOW_LOG: u8 = 15;
const DEFLATE_INITIAL_WIN_CAP: usize = 64;
const MAX_HLIT: usize = 286;
const MAX_HDIST: usize = 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum InflateState {
    BlockHeader,
    StoredHeader,
    StoredBody,
    DynamicHeader,
    DynamicCodeLengths,
    DynamicTreeLengths,
    DynamicTreeExtra,
    DecodeSymbol,
    DecodeLengthExtra,
    DecodeDistSymbol,
    DecodeDistExtra,
    CopyMatch,
    Finished,
}

/// RFC 1951 準拠の Sans-I/O Deflate デコーダ
#[derive(Clone, Debug)]
pub struct DeflateDecoder {
    state: InflateState,
    bfinal: bool,
    bit_acc: u64,
    bit_count: u8,
    window: Option<RingWindow>,
    lit_table: HuffTable,
    dist_table: HuffTable,
    cl_table: HuffTable,
    fixed_cache: Option<(HuffTable, HuffTable)>,
    hlit: usize,
    hdist: usize,
    hclen: usize,
    code_lengths: [u8; 320],
    cl_lengths: [u8; 19],
    cl_index: usize,
    pending_cl_sym: u8,
    pending_len: usize,
    pending_dist: usize,
    pending_extra_bits: u8,
    stored_header_buf: [u8; 4],
    stored_header_len: u8,
    stored_remaining: usize,
}

impl Default for DeflateDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl DeflateDecoder {
    /// 初期状態の `DeflateDecoder` を生成します。
    pub fn new() -> Self {
        Self {
            state: InflateState::BlockHeader,
            bfinal: false,
            bit_acc: 0,
            bit_count: 0,
            window: None,
            lit_table: HuffTable::new_empty(),
            dist_table: HuffTable::new_empty(),
            cl_table: HuffTable::new_empty(),
            fixed_cache: None,
            hlit: 0,
            hdist: 0,
            hclen: 0,
            code_lengths: [0u8; 320],
            cl_lengths: [0u8; 19],
            cl_index: 0,
            pending_cl_sym: 0,
            pending_len: 0,
            pending_dist: 0,
            pending_extra_bits: 0,
            stored_header_buf: [0u8; 4],
            stored_header_len: 0,
            stored_remaining: 0,
        }
    }

    /// デコーダの状態を初期状態へリセットします（新しいストリームの再利用用）。
    pub fn reset(&mut self) {
        self.state = InflateState::BlockHeader;
        self.bfinal = false;
        self.bit_acc = 0;
        self.bit_count = 0;
        if let Some(win) = self.window.as_mut() {
            win.reset();
        }
        self.hlit = 0;
        self.hdist = 0;
        self.hclen = 0;
        self.code_lengths.fill(0);
        self.cl_lengths.fill(0);
        self.cl_index = 0;
        self.pending_cl_sym = 0;
        self.pending_len = 0;
        self.pending_dist = 0;
        self.pending_extra_bits = 0;
        self.stored_header_buf = [0u8; 4];
        self.stored_header_len = 0;
        self.stored_remaining = 0;
    }

    /// 終端ブロック（`BFINAL=1`）の復号が完了したかを返します。
    pub fn is_finished(&self) -> bool {
        self.state == InflateState::Finished
    }

    /// ZLib 事前定義辞書（RFC 1950 FDICT）のバイト列をウィンドウ仮想履歴へ設定します。
    pub(crate) fn set_dictionary(&mut self, dict: &[u8]) -> CompressionResult<()> {
        let win = self.ensure_window()?;
        win.set_prefix(dict);
        Ok(())
    }

    fn ensure_window(&mut self) -> CompressionResult<&mut RingWindow> {
        if self.window.is_none() {
            self.window = Some(RingWindow::create(
                DEFLATE_WINDOW_LOG,
                DEFLATE_INITIAL_WIN_CAP,
            )?);
        }
        match self.window.as_mut() {
            Some(win) => Ok(win),
            None => Err(CompressionError::new(
                CompressionErrorKind::InvalidParameter,
                "Deflate ウィンドウの初期化に失敗しました",
            )),
        }
    }

    fn load_fixed_tables(&mut self) -> CompressionResult<()> {
        if self.fixed_cache.is_none() {
            let lit = HuffTable::from_code_lengths(&FIXED_LIT_LENGTHS, 15)?;
            let dist = HuffTable::from_dist_code_lengths(&FIXED_DIST_LENGTHS, 15)?;
            self.fixed_cache = Some((lit, dist));
        }
        if let Some((ref lit, ref dist)) = self.fixed_cache {
            self.lit_table = lit.clone();
            self.dist_table = dist.clone();
        }
        Ok(())
    }

    /// 入力チャンクを可能な限り復号して `output` へ追記し、`(消費バイト数, 完了フラグ)` を返します。
    pub fn decode_step(
        &mut self,
        input: &[u8],
        output: &mut Vec<u8>,
        eof: bool,
    ) -> CompressionResult<(usize, bool)> {
        if self.state == InflateState::Finished {
            return Ok((0, true));
        }

        let _ = self.ensure_window()?;
        let mut pos = 0usize;

        loop {
            match self.state {
                InflateState::BlockHeader => {
                    let Some(bits) =
                        read_bits_from(&mut self.bit_acc, &mut self.bit_count, input, &mut pos, 3, eof)?
                    else {
                        return Ok((pos, false));
                    };
                    self.bfinal = (bits & 1) != 0;
                    let btype = (bits >> 1) & 3;
                    match btype {
                        0 => {
                            align_to_byte(&mut self.bit_acc, &mut self.bit_count, &mut pos);
                            self.stored_header_len = 0;
                            self.state = InflateState::StoredHeader;
                        }
                        1 => {
                            self.load_fixed_tables()?;
                            self.state = InflateState::DecodeSymbol;
                        }
                        2 => {
                            self.state = InflateState::DynamicHeader;
                        }
                        _ => {
                            return Err(CompressionError::new(
                                CompressionErrorKind::CorruptData,
                                "RFC 1951 で予約されたブロック種別 (BTYPE=11) を検出しました",
                            ));
                        }
                    }
                }

                InflateState::StoredHeader => {
                    while self.stored_header_len < 4 {
                        let Some(&byte) = input.get(pos) else {
                            return if eof {
                                Err(CompressionError::new(
                                    CompressionErrorKind::UnexpectedEof,
                                    "非圧縮ブロックヘッダの途中で予期しない入力終端に達しました",
                                ))
                            } else {
                                Ok((pos, false))
                            };
                        };
                        if let Some(slot) = self
                            .stored_header_buf
                            .get_mut(usize::from(self.stored_header_len))
                        {
                            *slot = byte;
                        }
                        self.stored_header_len = self.stored_header_len.saturating_add(1);
                        pos = pos.saturating_add(1);
                    }
                    let [l0, l1, n0, n1] = self.stored_header_buf;
                    let len = u16::from_le_bytes([l0, l1]);
                    let nlen = u16::from_le_bytes([n0, n1]);
                    if len != !nlen {
                        return Err(CompressionError::new(
                            CompressionErrorKind::CorruptData,
                            "非圧縮ブロックの LEN と NLEN の補数検査が一致しません",
                        ));
                    }
                    self.stored_remaining = usize::from(len);
                    if self.stored_remaining == 0 {
                        if self.bfinal {
                            self.state = InflateState::Finished;
                            return Ok((pos, true));
                        }
                        self.state = InflateState::BlockHeader;
                    } else {
                        self.state = InflateState::StoredBody;
                    }
                }

                InflateState::StoredBody => {
                    let avail = input.len().saturating_sub(pos);
                    if avail == 0 {
                        return if eof {
                            Err(CompressionError::new(
                                CompressionErrorKind::UnexpectedEof,
                                "非圧縮ブロック本体の途中で予期しない入力終端に達しました",
                            ))
                        } else {
                            Ok((pos, false))
                        };
                    }
                    let take = avail.min(self.stored_remaining);
                    let end = pos.saturating_add(take);
                    let Some(slice) = input.get(pos..end) else {
                        return Err(CompressionError::new(
                            CompressionErrorKind::CorruptData,
                            "非圧縮ブロックの入力範囲取得に失敗しました",
                        ));
                    };
                    output.extend_from_slice(slice);
                    if let Some(win) = self.window.as_mut() {
                        win.push_slice(slice);
                    }
                    pos = end;
                    self.stored_remaining = self.stored_remaining.saturating_sub(take);
                    if self.stored_remaining == 0 {
                        if self.bfinal {
                            self.state = InflateState::Finished;
                            return Ok((pos, true));
                        }
                        self.state = InflateState::BlockHeader;
                    }
                }

                InflateState::DynamicHeader => {
                    let Some(bits) = read_bits_from(
                        &mut self.bit_acc,
                        &mut self.bit_count,
                        input,
                        &mut pos,
                        14,
                        eof,
                    )?
                    else {
                        return Ok((pos, false));
                    };
                    let hlit = ((bits & 0x1F) as usize).saturating_add(257);
                    let hdist = (((bits >> 5) & 0x1F) as usize).saturating_add(1);
                    let hclen = (((bits >> 10) & 0x0F) as usize).saturating_add(4);
                    if hlit > MAX_HLIT || hdist > MAX_HDIST {
                        return Err(CompressionError::new(
                            CompressionErrorKind::CorruptData,
                            "動的ハフマンブロックの HLIT または HDIST が仕様上限を超過しています",
                        ));
                    }
                    self.hlit = hlit;
                    self.hdist = hdist;
                    self.hclen = hclen;
                    self.cl_lengths.fill(0);
                    self.cl_index = 0;
                    self.state = InflateState::DynamicCodeLengths;
                }

                InflateState::DynamicCodeLengths => {
                    while self.cl_index < self.hclen {
                        let Some(bits) = read_bits_from(
                            &mut self.bit_acc,
                            &mut self.bit_count,
                            input,
                            &mut pos,
                            3,
                            eof,
                        )?
                        else {
                            return Ok((pos, false));
                        };
                        let Some(&target_idx) = CL_ORDER.get(self.cl_index) else {
                            return Err(CompressionError::new(
                                CompressionErrorKind::CorruptData,
                                "コード長アルファベット順序の参照が範囲外です",
                            ));
                        };
                        if let Some(slot) = self.cl_lengths.get_mut(target_idx) {
                            *slot = bits as u8;
                        }
                        self.cl_index = self.cl_index.saturating_add(1);
                    }
                    self.cl_table = HuffTable::from_code_lengths(&self.cl_lengths, 7)?;
                    self.code_lengths.fill(0);
                    self.cl_index = 0;
                    self.state = InflateState::DynamicTreeLengths;
                }

                InflateState::DynamicTreeLengths => {
                    let total_codes = self.hlit.saturating_add(self.hdist);
                    while self.cl_index < total_codes {
                        let sym = match self.cl_table.decode_symbol(
                            &mut self.bit_acc,
                            &mut self.bit_count,
                            input,
                            &mut pos,
                            eof,
                        )? {
                            DecodeSym::Symbol(s) => s,
                            DecodeSym::NeedMore => return Ok((pos, false)),
                        };
                        if sym <= 15 {
                            if let Some(slot) = self.code_lengths.get_mut(self.cl_index) {
                                *slot = sym as u8;
                            }
                            self.cl_index = self.cl_index.saturating_add(1);
                        } else if sym <= 18 {
                            self.pending_cl_sym = sym as u8;
                            self.state = InflateState::DynamicTreeExtra;
                            break;
                        } else {
                            return Err(CompressionError::new(
                                CompressionErrorKind::CorruptData,
                                "コード長ハフマン木に無効なシンボルが出現しました",
                            ));
                        }
                    }

                    if self.state == InflateState::DynamicTreeLengths && self.cl_index >= total_codes
                    {
                        self.finalize_dynamic_tables(total_codes)?;
                        self.state = InflateState::DecodeSymbol;
                    }
                }

                InflateState::DynamicTreeExtra => {
                    let (extra_bits, base_repeat, repeat_val) = match self.pending_cl_sym {
                        16 => {
                            if self.cl_index == 0 {
                                return Err(CompressionError::new(
                                    CompressionErrorKind::CorruptData,
                                    "直前の符号長が存在しない先頭位置で反復コード 16 が使用されました",
                                ));
                            }
                            let prev = match self.code_lengths.get(self.cl_index.saturating_sub(1))
                            {
                                Some(&v) => v,
                                None => 0,
                            };
                            (2u8, 3usize, prev)
                        }
                        17 => (3u8, 3usize, 0u8),
                        18 => (7u8, 11usize, 0u8),
                        _ => {
                            return Err(CompressionError::new(
                                CompressionErrorKind::CorruptData,
                                "無効なコード長反復シンボルが設定されています",
                            ));
                        }
                    };

                    let Some(extra_val) = read_bits_from(
                        &mut self.bit_acc,
                        &mut self.bit_count,
                        input,
                        &mut pos,
                        extra_bits,
                        eof,
                    )?
                    else {
                        return Ok((pos, false));
                    };

                    let repeat = base_repeat.saturating_add(extra_val as usize);
                    let total_codes = self.hlit.saturating_add(self.hdist);
                    let end = self.cl_index.saturating_add(repeat);
                    if end > total_codes {
                        return Err(CompressionError::new(
                            CompressionErrorKind::CorruptData,
                            "動的ハフマン符号長定義が HLIT + HDIST の範囲を超過しました",
                        ));
                    }
                    if let Some(slice) = self.code_lengths.get_mut(self.cl_index..end) {
                        slice.fill(repeat_val);
                    }
                    self.cl_index = end;
                    self.state = InflateState::DynamicTreeLengths;
                }

                InflateState::DecodeSymbol => loop {
                    let sym = match self.lit_table.decode_symbol(
                        &mut self.bit_acc,
                        &mut self.bit_count,
                        input,
                        &mut pos,
                        eof,
                    )? {
                        DecodeSym::Symbol(s) => s,
                        DecodeSym::NeedMore => return Ok((pos, false)),
                    };

                    if sym < 256 {
                        let byte = sym as u8;
                        output.push(byte);
                        if let Some(win) = self.window.as_mut() {
                            win.push_literal(byte);
                        }
                    } else if sym == 256 {
                        if self.bfinal {
                            align_to_byte(&mut self.bit_acc, &mut self.bit_count, &mut pos);
                            self.state = InflateState::Finished;
                            return Ok((pos, true));
                        }
                        self.state = InflateState::BlockHeader;
                        break;
                    } else if sym <= 285 {
                        let idx = usize::from(sym.saturating_sub(257));
                        let (Some(&base), Some(&extra)) =
                            (LENGTH_BASE.get(idx), LENGTH_EXTRA.get(idx))
                        else {
                            return Err(CompressionError::new(
                                CompressionErrorKind::CorruptData,
                                "長さコードの参照に失敗しました",
                            ));
                        };
                        self.pending_len = usize::from(base);
                        self.pending_extra_bits = extra;
                        if extra == 0 {
                            self.state = InflateState::DecodeDistSymbol;
                        } else {
                            self.state = InflateState::DecodeLengthExtra;
                        }
                        break;
                    } else {
                        return Err(CompressionError::new(
                            CompressionErrorKind::CorruptData,
                            "RFC 1951 で予約された無効なリテラル/長さシンボル (286/287) を検出しました",
                        ));
                    }
                },

                InflateState::DecodeLengthExtra => {
                    let Some(extra_val) = read_bits_from(
                        &mut self.bit_acc,
                        &mut self.bit_count,
                        input,
                        &mut pos,
                        self.pending_extra_bits,
                        eof,
                    )?
                    else {
                        return Ok((pos, false));
                    };
                    self.pending_len = self.pending_len.saturating_add(extra_val as usize);
                    self.state = InflateState::DecodeDistSymbol;
                }

                InflateState::DecodeDistSymbol => {
                    let dist_sym = match self.dist_table.decode_symbol(
                        &mut self.bit_acc,
                        &mut self.bit_count,
                        input,
                        &mut pos,
                        eof,
                    )? {
                        DecodeSym::Symbol(s) => s,
                        DecodeSym::NeedMore => return Ok((pos, false)),
                    };

                    if dist_sym >= 30 {
                        return Err(CompressionError::new(
                            CompressionErrorKind::CorruptData,
                            "RFC 1951 で予約された無効な距離コード (30/31) を検出しました",
                        ));
                    }
                    let idx = usize::from(dist_sym);
                    let (Some(&base), Some(&extra)) = (DIST_BASE.get(idx), DIST_EXTRA.get(idx))
                    else {
                        return Err(CompressionError::new(
                            CompressionErrorKind::CorruptData,
                            "距離コードの参照に失敗しました",
                        ));
                    };
                    self.pending_dist = usize::from(base);
                    self.pending_extra_bits = extra;
                    if extra == 0 {
                        self.state = InflateState::CopyMatch;
                    } else {
                        self.state = InflateState::DecodeDistExtra;
                    }
                }

                InflateState::DecodeDistExtra => {
                    let Some(extra_val) = read_bits_from(
                        &mut self.bit_acc,
                        &mut self.bit_count,
                        input,
                        &mut pos,
                        self.pending_extra_bits,
                        eof,
                    )?
                    else {
                        return Ok((pos, false));
                    };
                    self.pending_dist = self.pending_dist.saturating_add(extra_val as usize);
                    self.state = InflateState::CopyMatch;
                }

                InflateState::CopyMatch => {
                    if let Some(win) = self.window.as_mut() {
                        win.copy_match(self.pending_dist, self.pending_len, output)?;
                    }
                    self.state = InflateState::DecodeSymbol;
                }

                InflateState::Finished => {
                    return Ok((pos, true));
                }
            }
        }
    }

    fn finalize_dynamic_tables(&mut self, total_codes: usize) -> CompressionResult<()> {
        let (Some(lit_lengths), Some(dist_lengths)) = (
            self.code_lengths.get(..self.hlit),
            self.code_lengths.get(self.hlit..total_codes),
        ) else {
            return Err(CompressionError::new(
                CompressionErrorKind::CorruptData,
                "動的ハフマン符号長配列の範囲取得に失敗しました",
            ));
        };
        if matches!(lit_lengths.get(256), Some(&0) | None) {
            return Err(CompressionError::new(
                CompressionErrorKind::CorruptData,
                "動的ハフマンテーブルにブロック終端シンボル (256) の符号が定義されていません",
            ));
        }
        self.lit_table = HuffTable::from_code_lengths(lit_lengths, 15)?;
        self.dist_table = HuffTable::from_dist_code_lengths(dist_lengths, 15)?;
        Ok(())
    }
}

impl SansIoDecoder for DeflateDecoder {
    fn decode_chunk(
        &mut self,
        input: &[u8],
        output: &mut Vec<u8>,
        eof: bool,
    ) -> CompressionResult<(usize, bool)> {
        self.decode_step(input, output, eof)
    }
}

/// 生 Deflate (RFC 1951) バイト列を一括で展開します。
pub fn deflate_decompress(data: &[u8]) -> CompressionResult<Vec<u8>> {
    let mut decoder = DeflateDecoder::new();
    let mut output = Vec::new();
    let mut offset = 0usize;
    loop {
        let remaining = match data.get(offset..) {
            Some(slice) => slice,
            None => &[],
        };
        let (consumed, finished) = decoder.decode_step(remaining, &mut output, true)?;
        offset = offset.saturating_add(consumed);
        if finished {
            return Ok(output);
        }
        if consumed == 0 {
            return Err(CompressionError::new(
                CompressionErrorKind::UnexpectedEof,
                "Deflate ストリームの終端ブロックに到達する前にデータが終わりました",
            ));
        }
    }
}

#[inline]
fn read_bits_from(
    acc: &mut u64,
    bit_count: &mut u8,
    input: &[u8],
    pos: &mut usize,
    n: u8,
    eof: bool,
) -> CompressionResult<Option<u32>> {
    if n == 0 {
        return Ok(Some(0));
    }
    while *bit_count < n {
        let Some(&byte) = input.get(*pos) else {
            return if eof {
                Err(CompressionError::new(
                    CompressionErrorKind::UnexpectedEof,
                    "Deflate ビットストリームの途中で予期しない入力終端に達しました",
                ))
            } else {
                Ok(None)
            };
        };
        *acc |= u64::from(byte) << *bit_count;
        *bit_count = bit_count.saturating_add(8);
        *pos = pos.saturating_add(1);
    }
    let mask = (1u64 << n) - 1;
    let val = (*acc & mask) as u32;
    *acc >>= n;
    *bit_count = bit_count.saturating_sub(n);
    Ok(Some(val))
}

#[inline]
fn align_to_byte(acc: &mut u64, bit_count: &mut u8, pos: &mut usize) {
    let discard = *bit_count & 7;
    if discard > 0 {
        *acc >>= discard;
        *bit_count = bit_count.saturating_sub(discard);
    }
    let whole = usize::from(*bit_count / 8);
    *pos = pos.saturating_sub(whole);
    *acc = 0;
    *bit_count = 0;
}
