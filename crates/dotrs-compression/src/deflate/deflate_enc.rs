use alloc::vec::Vec;

use crate::common::{
    BitWriter, CompressionError, CompressionErrorKind, CompressionLevel, CompressionResult,
    FlushMode, SansIoEncoder,
};

use super::huffman::{build_code_lengths, canonical_deflate_codes, encode_code_lengths_rle};
use super::lz77::{Lz77Finder, Lz77Token};
use super::tables::{
    CL_ORDER, DIST_BASE, DIST_EXTRA, FIXED_DIST_LENGTHS, FIXED_LIT_LENGTHS, LENGTH_BASE,
    LENGTH_EXTRA,
};

const MAX_BLOCK_RAW: usize = 32_768;
const NUM_LIT_SYMS: usize = 286;
const NUM_DIST_SYMS: usize = 30;
const NUM_BL_SYMS: usize = 19;

fn encode_length_sym(len: u16) -> CompressionResult<(usize, u32, u8)> {
    if !(3..=258).contains(&len) {
        return Err(CompressionError::new(
            CompressionErrorKind::InvalidParameter,
            "Deflate 一致長が有効範囲 (3..=258) 外です",
        ));
    }
    if len == 258 {
        return Ok((285, 0, 0));
    }
    let Some(base_prefix) = LENGTH_BASE.get(..28) else {
        return Err(CompressionError::new(
            CompressionErrorKind::CorruptData,
            "長さ基底テーブルの範囲取得に失敗しました",
        ));
    };
    let idx = base_prefix
        .partition_point(|&base| base <= len)
        .saturating_sub(1);
    let (Some(&base), Some(&extra_bits)) = (LENGTH_BASE.get(idx), LENGTH_EXTRA.get(idx)) else {
        return Err(CompressionError::new(
            CompressionErrorKind::CorruptData,
            "長さコードの参照に失敗しました",
        ));
    };
    Ok((
        257usize.saturating_add(idx),
        u32::from(len.saturating_sub(base)),
        extra_bits,
    ))
}

fn encode_dist_sym(dist: u16) -> CompressionResult<(usize, u32, u8)> {
    if !(1..=32_768).contains(&dist) {
        return Err(CompressionError::new(
            CompressionErrorKind::InvalidParameter,
            "Deflate 一致距離が有効範囲 (1..=32768) 外です",
        ));
    }
    let idx = DIST_BASE
        .partition_point(|&base| base <= dist)
        .saturating_sub(1);
    let (Some(&base), Some(&extra_bits)) = (DIST_BASE.get(idx), DIST_EXTRA.get(idx)) else {
        return Err(CompressionError::new(
            CompressionErrorKind::CorruptData,
            "距離コードの参照に失敗しました",
        ));
    };
    Ok((idx, u32::from(dist.saturating_sub(base)), extra_bits))
}

fn trimmed_len(lengths: &[u8], min_len: usize) -> usize {
    let mut len = lengths.len();
    while len > min_len {
        let prev = len.saturating_sub(1);
        if lengths.get(prev).copied().unwrap_or(0) != 0 {
            break;
        }
        len = prev;
    }
    len
}

fn trimmed_bl_hclen(bl_lengths: &[u8]) -> usize {
    let mut hclen = NUM_BL_SYMS;
    while hclen > 4 {
        let prev = hclen.saturating_sub(1);
        let sym = CL_ORDER.get(prev).copied().unwrap_or(0);
        if bl_lengths.get(sym).copied().unwrap_or(0) != 0 {
            break;
        }
        hclen = prev;
    }
    hclen
}

fn write_code_sym(writer: &mut BitWriter, codes: &[(u16, u8)], sym: usize) -> CompressionResult<()> {
    let Some(&(code, len)) = codes.get(sym) else {
        return Err(CompressionError::new(
            CompressionErrorKind::CorruptData,
            "ハフマン符号表のシンボル参照が範囲外です",
        ));
    };
    if len == 0 {
        return Err(CompressionError::new(
            CompressionErrorKind::CorruptData,
            "符号長 0 のハフマンシンボルを出力しようとしました",
        ));
    }
    writer.write_bits(u32::from(code), len);
    Ok(())
}

/// RFC 1951 準拠の Sans-I/O Deflate エンコーダ（Lv 0..=9）
#[derive(Clone, Debug)]
pub struct DeflateEncoder {
    level: u8,
    lz77: Lz77Finder,
    pending_input: Vec<u8>,
    tokens: Vec<Lz77Token>,
    bit_writer: BitWriter,
    fixed_codes: Option<(Vec<(u16, u8)>, Vec<(u16, u8)>)>,
    finished: bool,
}

impl Default for DeflateEncoder {
    fn default() -> Self {
        Self::new(CompressionLevel::Optimal)
    }
}

impl DeflateEncoder {
    /// 指定した圧縮レベル（Lv 0..=9）で `DeflateEncoder` を生成します。
    pub fn new(level: CompressionLevel) -> Self {
        let lv = level.to_deflate_level();
        Self {
            level: lv,
            lz77: Lz77Finder::new(lv),
            pending_input: Vec::new(),
            tokens: Vec::new(),
            bit_writer: BitWriter::with_capacity(1024),
            fixed_codes: None,
            finished: false,
        }
    }

    /// 内部状態を初期化して新しい Deflate ストリームの圧縮に再利用可能にします。
    pub fn reset(&mut self) {
        self.lz77.reset();
        self.pending_input.clear();
        self.tokens.clear();
        self.bit_writer = BitWriter::with_capacity(1024);
        self.finished = false;
    }

    /// 終端ブロック（`BFINAL=1`）の出力が完了したかを返します。
    pub fn is_finished(&self) -> bool {
        self.finished
    }

    fn ensure_fixed_codes(&mut self) -> CompressionResult<()> {
        if self.fixed_codes.is_none() {
            let lit = canonical_deflate_codes(&FIXED_LIT_LENGTHS, 15)?;
            let dist = canonical_deflate_codes(&FIXED_DIST_LENGTHS, 15)?;
            self.fixed_codes = Some((lit, dist));
        }
        Ok(())
    }

    fn stored_block_bits(&self, raw_len: usize) -> usize {
        let cur_mod = self.bit_writer.bit_len() & 7;
        let pad = 8usize.saturating_sub(cur_mod.saturating_add(3) & 7) & 7;
        3usize
            .saturating_add(pad)
            .saturating_add(32)
            .saturating_add(raw_len.saturating_mul(8))
    }

    fn write_stored_block(&mut self, raw: &[u8], bfinal: bool) -> CompressionResult<()> {
        let len_u16 = u16::try_from(raw.len()).map_err(|_| {
            CompressionError::new(
                CompressionErrorKind::InvalidParameter,
                "Stored ブロック長が 65535 バイトを超過しています",
            )
        })?;
        self.bit_writer.write_bits(u32::from(bfinal), 1);
        self.bit_writer.write_bits(0, 2);
        self.bit_writer.align_to_byte();
        let len_bytes = len_u16.to_le_bytes();
        let nlen_bytes = (!len_u16).to_le_bytes();
        self.bit_writer.write_aligned_bytes(&len_bytes);
        self.bit_writer.write_aligned_bytes(&nlen_bytes);
        self.bit_writer.write_aligned_bytes(raw);
        Ok(())
    }

    fn write_tokens_with_tables(
        &mut self,
        lit_codes: &[(u16, u8)],
        dist_codes: &[(u16, u8)],
    ) -> CompressionResult<()> {
        for &token in &self.tokens {
            match token {
                Lz77Token::Literal(byte) => {
                    write_code_sym(&mut self.bit_writer, lit_codes, usize::from(byte))?;
                }
                Lz77Token::Match { length, distance } => {
                    let (lsym, lextra_val, lextra_bits) = encode_length_sym(length)?;
                    let (dsym, dextra_val, dextra_bits) = encode_dist_sym(distance)?;
                    write_code_sym(&mut self.bit_writer, lit_codes, lsym)?;
                    self.bit_writer.write_bits(lextra_val, lextra_bits);
                    write_code_sym(&mut self.bit_writer, dist_codes, dsym)?;
                    self.bit_writer.write_bits(dextra_val, dextra_bits);
                }
            }
        }
        write_code_sym(&mut self.bit_writer, lit_codes, 256)?;
        Ok(())
    }

    fn flush_pending_block(&mut self, bfinal: bool) -> CompressionResult<()> {
        let raw = core::mem::take(&mut self.pending_input);
        let res = self.emit_block(&raw, bfinal);
        self.pending_input = raw;
        self.pending_input.clear();
        res
    }

    fn emit_block(&mut self, raw: &[u8], bfinal: bool) -> CompressionResult<()> {
        if self.level == 0 {
            return self.write_stored_block(raw, bfinal);
        }

        if raw.is_empty() {
            self.ensure_fixed_codes()?;
            self.bit_writer.write_bits(u32::from(bfinal), 1);
            self.bit_writer.write_bits(1, 2);
            if let Some((ref lit_codes, _)) = self.fixed_codes {
                write_code_sym(&mut self.bit_writer, lit_codes, 256)?;
            }
            return Ok(());
        }

        self.lz77.compress_block(raw, &mut self.tokens);

        let mut lit_freq = [0u32; NUM_LIT_SYMS];
        let mut dist_freq = [0u32; NUM_DIST_SYMS];
        if let Some(eob_slot) = lit_freq.get_mut(256) {
            *eob_slot = 1;
        }
        let mut extra_bits_total = 0usize;

        for &token in &self.tokens {
            match token {
                Lz77Token::Literal(b) => {
                    if let Some(slot) = lit_freq.get_mut(usize::from(b)) {
                        *slot = slot.saturating_add(1);
                    }
                }
                Lz77Token::Match { length, distance } => {
                    let (lsym, _, lextra) = encode_length_sym(length)?;
                    let (dsym, _, dextra) = encode_dist_sym(distance)?;
                    if let Some(slot) = lit_freq.get_mut(lsym) {
                        *slot = slot.saturating_add(1);
                    }
                    if let Some(slot) = dist_freq.get_mut(dsym) {
                        *slot = slot.saturating_add(1);
                    }
                    extra_bits_total = extra_bits_total
                        .saturating_add(usize::from(lextra))
                        .saturating_add(usize::from(dextra));
                }
            }
        }

        let stored_bits = self.stored_block_bits(raw.len());

        let mut fixed_bits = 3usize.saturating_add(extra_bits_total);
        for (sym, &freq) in lit_freq.iter().enumerate() {
            if freq > 0 {
                let len = FIXED_LIT_LENGTHS.get(sym).copied().unwrap_or(9);
                fixed_bits =
                    fixed_bits.saturating_add((freq as usize).saturating_mul(usize::from(len)));
            }
        }
        for &freq in &dist_freq {
            if freq > 0 {
                fixed_bits = fixed_bits.saturating_add((freq as usize).saturating_mul(5));
            }
        }

        let lit_lengths = build_code_lengths(&lit_freq, 15)?;
        let dist_lengths = build_code_lengths(&dist_freq, 15)?;
        let hlit = trimmed_len(&lit_lengths, 257);
        let hdist = trimmed_len(&dist_lengths, 1);

        let mut combined_lengths = Vec::with_capacity(hlit.saturating_add(hdist));
        if let Some(lit_slice) = lit_lengths.get(..hlit) {
            combined_lengths.extend_from_slice(lit_slice);
        }
        if let Some(dist_slice) = dist_lengths.get(..hdist) {
            combined_lengths.extend_from_slice(dist_slice);
        }

        let bl_tokens = encode_code_lengths_rle(&combined_lengths);
        let mut bl_freq = [0u32; NUM_BL_SYMS];
        let mut bl_extra_bits = 0usize;
        for tok in &bl_tokens {
            if let Some(slot) = bl_freq.get_mut(usize::from(tok.sym)) {
                *slot = slot.saturating_add(1);
            }
            bl_extra_bits = bl_extra_bits.saturating_add(usize::from(tok.extra_bits));
        }

        let bl_lengths = build_code_lengths(&bl_freq, 7)?;
        let hclen = trimmed_bl_hclen(&bl_lengths);

        let mut dyn_bits = 3usize
            .saturating_add(14)
            .saturating_add(hclen.saturating_mul(3))
            .saturating_add(bl_extra_bits)
            .saturating_add(extra_bits_total);
        for (sym, &freq) in bl_freq.iter().enumerate() {
            if freq > 0 {
                let len = bl_lengths.get(sym).copied().unwrap_or(7);
                dyn_bits =
                    dyn_bits.saturating_add((freq as usize).saturating_mul(usize::from(len)));
            }
        }
        for (sym, &freq) in lit_freq.iter().enumerate() {
            if freq > 0 {
                let len = lit_lengths.get(sym).copied().unwrap_or(15);
                dyn_bits =
                    dyn_bits.saturating_add((freq as usize).saturating_mul(usize::from(len)));
            }
        }
        for (sym, &freq) in dist_freq.iter().enumerate() {
            if freq > 0 {
                let len = dist_lengths.get(sym).copied().unwrap_or(15);
                dyn_bits =
                    dyn_bits.saturating_add((freq as usize).saturating_mul(usize::from(len)));
            }
        }

        if stored_bits <= fixed_bits && stored_bits <= dyn_bits {
            return self.write_stored_block(raw, bfinal);
        }

        if fixed_bits <= dyn_bits {
            self.ensure_fixed_codes()?;
            self.bit_writer.write_bits(u32::from(bfinal), 1);
            self.bit_writer.write_bits(1, 2);
            let Some((lit_codes, dist_codes)) = self.fixed_codes.clone() else {
                return Err(CompressionError::new(
                    CompressionErrorKind::CorruptData,
                    "固定ハフマン符号表の取得に失敗しました",
                ));
            };
            return self.write_tokens_with_tables(&lit_codes, &dist_codes);
        }

        let bl_codes = canonical_deflate_codes(&bl_lengths, 7)?;
        let lit_codes = canonical_deflate_codes(&lit_lengths, 15)?;
        let dist_codes = canonical_deflate_codes(&dist_lengths, 15)?;

        self.bit_writer.write_bits(u32::from(bfinal), 1);
        self.bit_writer.write_bits(2, 2);
        self.bit_writer.write_bits((hlit.saturating_sub(257)) as u32, 5);
        self.bit_writer.write_bits((hdist.saturating_sub(1)) as u32, 5);
        self.bit_writer.write_bits((hclen.saturating_sub(4)) as u32, 4);

        for idx in 0..hclen {
            let sym = CL_ORDER.get(idx).copied().unwrap_or(0);
            let len = bl_lengths.get(sym).copied().unwrap_or(0);
            self.bit_writer.write_bits(u32::from(len), 3);
        }

        for tok in &bl_tokens {
            write_code_sym(&mut self.bit_writer, &bl_codes, usize::from(tok.sym))?;
            if tok.extra_bits > 0 {
                self.bit_writer
                    .write_bits(u32::from(tok.extra), tok.extra_bits);
            }
        }

        self.write_tokens_with_tables(&lit_codes, &dist_codes)
    }

    /// 入力チャンクを圧縮し、生成された出力バイトを `output` へ追記して `(消費バイト数, 完了フラグ)` を返します。
    pub fn encode_step(
        &mut self,
        input: &[u8],
        output: &mut Vec<u8>,
        flush: FlushMode,
    ) -> CompressionResult<(usize, bool)> {
        if self.finished {
            return Ok((0, true));
        }

        let mut offset = 0usize;
        while offset < input.len() {
            let avail_cap = MAX_BLOCK_RAW.saturating_sub(self.pending_input.len());
            let take = input.len().saturating_sub(offset).min(avail_cap);
            if take > 0 {
                let next_offset = offset.saturating_add(take);
                if let Some(slice) = input.get(offset..next_offset) {
                    self.pending_input.extend_from_slice(slice);
                }
                offset = next_offset;
            }
            if self.pending_input.len() >= MAX_BLOCK_RAW
                && (offset < input.len() || flush != FlushMode::Finish)
            {
                self.flush_pending_block(false)?;
            }
        }

        match flush {
            FlushMode::None => {}
            FlushMode::Sync => {
                if !self.pending_input.is_empty() {
                    self.flush_pending_block(false)?;
                }
                self.write_stored_block(&[], false)?;
            }
            FlushMode::Finish => {
                self.flush_pending_block(true)?;
                self.bit_writer.align_to_byte();
                self.finished = true;
            }
        }

        let bytes = self.bit_writer.take_bytes();
        output.extend_from_slice(&bytes);
        Ok((offset, self.finished))
    }
}

impl SansIoEncoder for DeflateEncoder {
    fn encode_chunk(
        &mut self,
        input: &[u8],
        output: &mut Vec<u8>,
        flush: FlushMode,
    ) -> CompressionResult<(usize, bool)> {
        self.encode_step(input, output, flush)
    }
}

/// バイト列全体を生 Deflate (RFC 1951) 形式で一括圧縮します。
pub fn deflate_compress(data: &[u8], level: CompressionLevel) -> CompressionResult<Vec<u8>> {
    let mut encoder = DeflateEncoder::new(level);
    let mut out = Vec::with_capacity(data.len() / 2 + 16);
    let (consumed, finished) = encoder.encode_step(data, &mut out, FlushMode::Finish)?;
    if !finished || consumed != data.len() {
        return Err(CompressionError::new(
            CompressionErrorKind::CorruptData,
            "Deflate 一括圧縮が入力末尾まで完了しませんでした",
        ));
    }
    Ok(out)
}
