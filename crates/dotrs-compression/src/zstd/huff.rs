use alloc::vec;
use alloc::vec::Vec;

use crate::common::{
    BackwardBitWriter, CompressionError, CompressionErrorKind, CompressionResult,
};

use super::fse::{FseDecodeTable, FseEncodeTable};

/// Zstandard Huffman 符号の最大ビット長（RFC 8878 §4.2）
pub const ZSTD_HUFF_MAX_BITS: u8 = 11;

#[inline]
const fn corrupt(msg: &'static str) -> CompressionError {
    CompressionError::new(CompressionErrorKind::CorruptData, msg)
}

#[inline]
const fn eof(msg: &'static str) -> CompressionError {
    CompressionError::new(CompressionErrorKind::UnexpectedEof, msg)
}

#[inline]
const fn invalid(msg: &'static str) -> CompressionError {
    CompressionError::new(CompressionErrorKind::InvalidParameter, msg)
}

/// Zstandard Huffman および FSE ヘッダ復号用の逆方向ビットストリーム補助器
#[derive(Clone, Debug)]
struct HuffBackwardStream<'a> {
    bytes: &'a [u8],
    cursor: usize,
    acc: u64,
    bits: u8,
    overflow: bool,
}

impl<'a> HuffBackwardStream<'a> {
    fn create(bytes: &'a [u8]) -> CompressionResult<Self> {
        let Some(&last) = bytes.last() else {
            return Err(corrupt("逆方向ビットストリームが空です"));
        };
        if last == 0 {
            return Err(corrupt("逆方向ビットストリームの終端バイトが 0x00 です"));
        }
        let top = 7u8.saturating_sub(last.leading_zeros() as u8);
        let init_bits = last & (1u8 << top).wrapping_sub(1);
        let acc = if top == 0 {
            0u64
        } else {
            u64::from(init_bits) << 64u8.saturating_sub(top)
        };
        let mut stream = Self {
            bytes,
            cursor: bytes.len().saturating_sub(1),
            acc,
            bits: top,
            overflow: false,
        };
        stream.reload();
        Ok(stream)
    }

    fn reload(&mut self) {
        while self.bits <= 56 && self.cursor > 0 {
            let next_idx = self.cursor.saturating_sub(1);
            let Some(&b) = self.bytes.get(next_idx) else {
                break;
            };
            self.cursor = next_idx;
            self.acc |= u64::from(b) << 56u8.saturating_sub(self.bits);
            self.bits = self.bits.saturating_add(8);
        }
    }

    fn peek_bits(&mut self, n: u8) -> u32 {
        if n == 0 {
            return 0;
        }
        if self.bits < n && self.cursor > 0 {
            self.reload();
        }
        (self.acc >> 64u8.saturating_sub(n)) as u32
    }

    fn drop_bits(&mut self, n: u8) {
        if n == 0 {
            return;
        }
        if self.bits < n && self.cursor > 0 {
            self.reload();
        }
        if self.bits >= n {
            self.acc <<= n;
            self.bits = self.bits.saturating_sub(n);
        } else {
            self.acc = 0;
            self.bits = 0;
            self.overflow = true;
        }
    }

    fn read_bits(&mut self, n: u8) -> (u32, bool) {
        let val = self.peek_bits(n);
        self.drop_bits(n);
        (val, self.overflow)
    }

    fn is_exhausted_clean(&self) -> bool {
        self.cursor == 0 && self.bits == 0 && !self.overflow
    }
}

fn sum_valid_weights(weights: &[u8]) -> CompressionResult<u32> {
    let mut weight_sum = 0u32;
    for &w in weights {
        if w > ZSTD_HUFF_MAX_BITS {
            return Err(corrupt("Huffman 重みが最大値 11 を超過しています"));
        }
        if w > 0 {
            weight_sum = weight_sum.saturating_add(1u32 << w.saturating_sub(1));
        }
    }
    Ok(weight_sum)
}

/// 最終シンボルの重みを残余重み和から導出します。
fn finalize_weights(weights: &mut Vec<u8>) -> CompressionResult<()> {
    if weights.is_empty() || weights.len() > 255 {
        return Err(corrupt("Huffman ヘッダの重み数が仕様範囲外です"));
    }
    let weight_sum = sum_valid_weights(weights)?;
    if weight_sum == 0 {
        return Err(corrupt("Huffman 重みの合計がゼロです"));
    }
    let max_bits = 32u32.saturating_sub(weight_sum.leading_zeros()) as u8;
    if max_bits == 0 || max_bits > ZSTD_HUFF_MAX_BITS {
        return Err(corrupt("Huffman 最大ビット長が 1..=11 の範囲外です"));
    }
    let rem = (1u32 << max_bits)
        .checked_sub(weight_sum)
        .ok_or_else(|| corrupt("Huffman 重み和が 2 の冪を超過しています"))?;
    if rem == 0 || !rem.is_power_of_two() {
        return Err(corrupt("Huffman 残余重みが 2 の冪ではありません"));
    }
    let last_weight = (rem.trailing_zeros() as u8).saturating_add(1);
    if last_weight > ZSTD_HUFF_MAX_BITS {
        return Err(corrupt("導出された最終 Huffman 重みが 11 を超過しています"));
    }
    weights.push(last_weight);
    Ok(())
}

/// 重み配列（最終シンボル含む）を検証し、`max_bits` を返します。
fn validate_full_weights(weights: &[u8]) -> CompressionResult<u8> {
    if weights.is_empty() || weights.len() > 256 {
        return Err(corrupt("Huffman 重み配列の長さが 1..=256 の範囲外です"));
    }
    let weight_sum = sum_valid_weights(weights)?;
    if weight_sum < 2 || !weight_sum.is_power_of_two() {
        return Err(corrupt("Huffman 重み合計が有効な 2 の冪（>= 2）ではありません"));
    }
    let max_bits = weight_sum.trailing_zeros() as u8;
    if max_bits == 0 || max_bits > ZSTD_HUFF_MAX_BITS {
        return Err(corrupt("Huffman 最大ビット長が仕様範囲外です"));
    }
    Ok(max_bits)
}

fn push_fse_weight(
    fse_table: &FseDecodeTable,
    state: u16,
    weights: &mut Vec<u8>,
) -> CompressionResult<(u8, u16)> {
    let e = fse_table.entry(state)?;
    if e.symbol > ZSTD_HUFF_MAX_BITS || weights.len() >= 255 {
        return Err(corrupt("Huffman FSE 重み値が不正またはシンボル数超過です"));
    }
    weights.push(e.symbol);
    Ok((e.num_bits, e.new_state_base))
}

/// FSE 圧縮された Huffman 重みヘッダを復号します（RFC 8878 §4.2.1.2）。
fn decode_fse_weights(payload: &[u8]) -> CompressionResult<Vec<u8>> {
    let (fse_table, ncount_len) = FseDecodeTable::parse_ncount(payload, 12, 6)?;
    let fse_stream = payload
        .get(ncount_len..)
        .ok_or_else(|| corrupt("Huffman FSE 重みビットストリームが欠落しています"))?;
    if fse_stream.is_empty() {
        return Err(corrupt("Huffman FSE 重みビットストリームが空です"));
    }

    let mut stream = HuffBackwardStream::create(fse_stream)?;
    let acc_log = fse_table.accuracy_log();
    let (s1_init, ov1) = stream.read_bits(acc_log);
    let (s2_init, ov2) = stream.read_bits(acc_log);
    if ov1 || ov2 {
        return Err(corrupt("Huffman FSE ヘッダの初期状態読み取りに失敗しました"));
    }

    let mut state1 = s1_init as u16;
    let mut state2 = s2_init as u16;
    let mut weights = Vec::with_capacity(256);

    loop {
        let (nb1, base1) = push_fse_weight(&fse_table, state1, &mut weights)?;
        let (low1, ov1) = stream.read_bits(nb1);
        if ov1 {
            let _ = push_fse_weight(&fse_table, state2, &mut weights)?;
            break;
        }
        state1 = base1.saturating_add(low1 as u16);

        let (nb2, base2) = push_fse_weight(&fse_table, state2, &mut weights)?;
        let (low2, ov2) = stream.read_bits(nb2);
        if ov2 {
            let _ = push_fse_weight(&fse_table, state1, &mut weights)?;
            break;
        }
        state2 = base2.saturating_add(low2 as u16);
    }

    Ok(weights)
}

/// Zstandard Huffman 復号器（最大 11bit ルックアップテーブル）
#[derive(Clone, Debug)]
pub struct ZstdHuffDecoder {
    max_bits: u8,
    symbols: Vec<u8>,
    num_bits: Vec<u8>,
}

impl ZstdHuffDecoder {
    /// RFC 8878 §4.2.1 準拠の Huffman ツリーヘッダを解析し、`(完全重み配列, 消費バイト数)` を返します。
    pub(crate) fn parse_header_weights(input: &[u8]) -> CompressionResult<(Vec<u8>, usize)> {
        let &header_byte = input
            .first()
            .ok_or_else(|| eof("Huffman ヘッダバイトの読み取り中に EOF に達しました"))?;

        let (mut weights, consumed) = if header_byte < 128 {
            let comp_size = usize::from(header_byte);
            if comp_size == 0 {
                return Err(corrupt("Huffman FSE ヘッダサイズがゼロです"));
            }
            let end = 1usize.saturating_add(comp_size);
            let payload = input
                .get(1..end)
                .ok_or_else(|| eof("Huffman FSE ヘッダの途中で入力終端に達しました"))?;
            (decode_fse_weights(payload)?, end)
        } else {
            let num_weights = usize::from(header_byte).saturating_sub(127);
            let end = 1usize.saturating_add(num_weights.saturating_add(1) / 2);
            let payload = input
                .get(1..end)
                .ok_or_else(|| eof("Huffman 4bit 直接重みヘッダの途中で入力終端に達しました"))?;
            let mut direct = Vec::with_capacity(num_weights.saturating_add(1));
            for &b in payload {
                for w in [b >> 4, b & 0x0F] {
                    if w > ZSTD_HUFF_MAX_BITS {
                        return Err(corrupt("Huffman 4bit 直接重みが 11 を超過しています"));
                    }
                    direct.push(w);
                    if direct.len() == num_weights {
                        break;
                    }
                }
                if direct.len() == num_weights {
                    break;
                }
            }
            (direct, end)
        };

        finalize_weights(&mut weights)?;
        Ok((weights, consumed))
    }

    /// RFC 8878 §4.2.1 準拠の Huffman ツリーヘッダを解析し、`(復号器, 消費バイト数)` を返します。
    pub fn parse_header(input: &[u8]) -> CompressionResult<(Self, usize)> {
        let (weights, consumed) = Self::parse_header_weights(input)?;
        let decoder = Self::from_weights(&weights)?;
        Ok((decoder, consumed))
    }

    /// 完全な重み列から `ZstdHuffDecoder` を構築します。
    pub fn from_weights(weights: &[u8]) -> CompressionResult<Self> {
        let max_bits = validate_full_weights(weights)?;
        let table_size = 1usize << max_bits;
        let mut symbols = vec![0u8; table_size];
        let mut num_bits = vec![0u8; table_size];
        let mut pos = 0usize;

        for w in 1..=max_bits {
            let repeat = 1usize << w.saturating_sub(1);
            let code_len = max_bits.saturating_add(1).saturating_sub(w);
            for (sym_idx, &sym_w) in weights.iter().enumerate() {
                if sym_w != w {
                    continue;
                }
                let sym = sym_idx as u8;
                for _ in 0..repeat {
                    let s_slot = symbols
                        .get_mut(pos)
                        .ok_or_else(|| corrupt("Huffman 復号テーブル構築位置が範囲外です"))?;
                    let b_slot = num_bits
                        .get_mut(pos)
                        .ok_or_else(|| corrupt("Huffman ビット長テーブル構築位置が範囲外です"))?;
                    *s_slot = sym;
                    *b_slot = code_len;
                    pos = pos.saturating_add(1);
                }
            }
        }

        if pos != table_size {
            return Err(corrupt("Huffman 復号テーブルの構築スロット数が一致しません"));
        }
        Ok(Self {
            max_bits,
            symbols,
            num_bits,
        })
    }

    /// 1 ストリーム Huffman 圧縮データを `expected_len` バイト復号して `out` へ追記します。
    pub fn decode_1stream(
        &self,
        src: &[u8],
        expected_len: usize,
        out: &mut Vec<u8>,
    ) -> CompressionResult<()> {
        let mut stream = HuffBackwardStream::create(src)?;
        out.reserve(expected_len);

        for _ in 0..expected_len {
            let look = stream.peek_bits(self.max_bits) as usize;
            let &sym = self
                .symbols
                .get(look)
                .ok_or_else(|| corrupt("Huffman ルックアップインデックスが範囲外です"))?;
            let &nb = self
                .num_bits
                .get(look)
                .ok_or_else(|| corrupt("Huffman ビット長ルックアップが範囲外です"))?;
            stream.drop_bits(nb);
            if stream.overflow {
                return Err(eof("Huffman ストリームの途中で有効ビットが尽きました"));
            }
            out.push(sym);
        }

        if !stream.is_exhausted_clean() {
            return Err(corrupt("Huffman 1 ストリーム復号後に余剰ビットが残存しています"));
        }
        Ok(())
    }

    /// 6 バイトジャンプテーブル付き 4 ストリーム Huffman データを復号して `out` へ追記します。
    pub fn decode_4streams(
        &self,
        src: &[u8],
        expected_len: usize,
        out: &mut Vec<u8>,
    ) -> CompressionResult<()> {
        if expected_len < 4 {
            return Err(corrupt("4 ストリーム Huffman の展開長が 4 未満です"));
        }
        let jump = src
            .get(0..6)
            .ok_or_else(|| eof("4 ストリーム Huffman の 6 バイトジャンプテーブルが不足しています"))?;
        let [b0, b1, b2, b3, b4, b5] = jump else {
            return Err(corrupt("4 ストリーム Huffman ジャンプテーブル解析に失敗しました"));
        };

        let s1 = usize::from(u16::from_le_bytes([*b0, *b1]));
        let s2 = usize::from(u16::from_le_bytes([*b2, *b3]));
        let s3 = usize::from(u16::from_le_bytes([*b4, *b5]));
        let body = src
            .get(6..)
            .ok_or_else(|| corrupt("4 ストリーム Huffman 本体スライスが存在しません"))?;

        let off2 = s1;
        let off3 = off2
            .checked_add(s2)
            .ok_or_else(|| corrupt("4 ストリームジャンプサイズがオーバーフローしました"))?;
        let off4 = off3
            .checked_add(s3)
            .ok_or_else(|| corrupt("4 ストリームジャンプサイズがオーバーフローしました"))?;
        if off4 >= body.len() {
            return Err(corrupt("4 ストリームジャンプ合計が圧縮データ長を超過しています"));
        }

        let seg_len = expected_len.saturating_add(3) / 4;
        let seg4_len = expected_len
            .checked_sub(seg_len.saturating_mul(3))
            .ok_or_else(|| corrupt("第 4 セグメント長計算に失敗しました"))?;

        let segs_meta = [
            (0usize, off2, seg_len),
            (off2, off3, seg_len),
            (off3, off4, seg_len),
        ];
        for &(start, end, len) in &segs_meta {
            let seg = body
                .get(start..end)
                .ok_or_else(|| corrupt("4 ストリームセグメント範囲が無効です"))?;
            self.decode_1stream(seg, len, out)?;
        }
        let seg4 = body
            .get(off4..)
            .ok_or_else(|| corrupt("第 4 ストリーム範囲が無効です"))?;
        self.decode_1stream(seg4, seg4_len, out)
    }
}

fn pop_min_huff_node(
    active: &[(u64, usize)],
    leaf_idx: &mut usize,
    int_freqs: &[u64],
    int_read: &mut usize,
) -> Option<(u64, usize)> {
    let k = active.len();
    match (
        active.get(*leaf_idx).map(|&(f, _)| (f, *leaf_idx)),
        int_freqs.get(*int_read).map(|&f| (f, k.saturating_add(*int_read))),
    ) {
        (Some((lf, lid)), Some((inf, _iid))) if lf <= inf => {
            *leaf_idx = leaf_idx.saturating_add(1);
            Some((lf, lid))
        }
        (Some(_), Some((inf, iid))) => {
            *int_read = int_read.saturating_add(1);
            Some((inf, iid))
        }
        (Some(l), None) => {
            *leaf_idx = leaf_idx.saturating_add(1);
            Some(l)
        }
        (None, Some(i)) => {
            *int_read = int_read.saturating_add(1);
            Some(i)
        }
        (None, None) => None,
    }
}

/// 頻度配列から深さ制限 (`<= max_bits`) 付き符号長配列を生成します。
fn build_limited_code_lengths(counts: &[u32; 256], max_bits: u8) -> CompressionResult<[u8; 256]> {
    if max_bits == 0 || max_bits > ZSTD_HUFF_MAX_BITS {
        return Err(invalid("Zstandard Huffman 最大ビット長は 1..=11 の範囲である必要があります"));
    }

    let mut lengths = [0u8; 256];
    let mut active: Vec<(u64, usize)> = counts
        .iter()
        .enumerate()
        .filter_map(|(sym, &c)| if c > 0 { Some((u64::from(c), sym)) } else { None })
        .collect();

    if active.is_empty() {
        return Err(invalid("Huffman 木の構築対象シンボルが空です"));
    }
    if active.len() == 1 {
        if let Some(&(_, only_sym)) = active.first() {
            let dummy = if only_sym == 0 { 1usize } else { 0usize };
            if let Some(slot) = lengths.get_mut(only_sym) {
                *slot = 1;
            }
            if let Some(slot) = lengths.get_mut(dummy) {
                *slot = 1;
            }
        }
        return Ok(lengths);
    }
    if active.len() > (1usize << max_bits) {
        return Err(invalid("非ゼロシンボル数が指定された最大ビット長上限を超過しています"));
    }

    active.sort_unstable_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    let k = active.len();
    let total_nodes = k.saturating_mul(2).saturating_sub(1);
    let mut parent = vec![usize::MAX; total_nodes];
    let mut int_freqs: Vec<u64> = Vec::with_capacity(k.saturating_sub(1));
    let mut leaf_idx = 0usize;
    let mut int_read = 0usize;

    for _ in 0..k.saturating_sub(1) {
        let Some((f1, id1)) = pop_min_huff_node(&active, &mut leaf_idx, &int_freqs, &mut int_read)
        else {
            break;
        };
        let Some((f2, id2)) = pop_min_huff_node(&active, &mut leaf_idx, &int_freqs, &mut int_read)
        else {
            break;
        };
        let new_id = k.saturating_add(int_freqs.len());
        if let Some(slot) = parent.get_mut(id1) {
            *slot = new_id;
        }
        if let Some(slot) = parent.get_mut(id2) {
            *slot = new_id;
        }
        int_freqs.push(f1.saturating_add(f2));
    }

    let mut depths = vec![0u8; total_nodes];
    for id in (0..total_nodes.saturating_sub(1)).rev() {
        let p_depth = parent.get(id).and_then(|&p| depths.get(p).copied());
        if let (Some(pd), Some(slot)) = (p_depth, depths.get_mut(id)) {
            *slot = pd.saturating_add(1);
        }
    }

    let mut sym_lens: Vec<(u8, u64, usize)> = active
        .iter()
        .enumerate()
        .map(|(i, &(f, s))| (depths.get(i).copied().unwrap_or(1).clamp(1, max_bits), f, s))
        .collect();

    let target = 1u32 << max_bits;
    let mut kraft: u32 = sym_lens.iter().map(|&(l, _, _)| 1u32 << max_bits.saturating_sub(l)).sum();

    while kraft > target {
        let Some((pos, _)) = sym_lens
            .iter()
            .enumerate()
            .filter(|&(_, &(l, _, _))| l < max_bits)
            .max_by(|a, b| a.1.0.cmp(&b.1.0).then_with(|| b.1.1.cmp(&a.1.1)))
        else {
            break;
        };
        if let Some(slot) = sym_lens.get_mut(pos) {
            slot.0 = slot.0.saturating_add(1);
            kraft = kraft.saturating_sub(1u32 << max_bits.saturating_sub(slot.0));
        }
    }

    while kraft < target {
        let deficit = target.saturating_sub(kraft);
        let Some((pos, _)) = sym_lens
            .iter()
            .enumerate()
            .filter(|&(_, &(l, _, _))| l > 1 && (1u32 << max_bits.saturating_sub(l)) <= deficit)
            .min_by(|a, b| a.1.0.cmp(&b.1.0).then_with(|| b.1.1.cmp(&a.1.1)))
        else {
            break;
        };
        if let Some(slot) = sym_lens.get_mut(pos) {
            let old_len = slot.0;
            slot.0 = old_len.saturating_sub(1);
            kraft = kraft.saturating_add(1u32 << max_bits.saturating_sub(old_len));
        }
    }

    for &(len, _, sym) in &sym_lens {
        if let Some(slot) = lengths.get_mut(sym) {
            *slot = len;
        }
    }
    Ok(lengths)
}

/// FSE 2 状態インターリーブで Huffman 重みヘッダを符号化します（符号化不可時は `None`）。
fn try_encode_fse_weights(header_weights: &[u8]) -> CompressionResult<Option<Vec<u8>>> {
    let k = header_weights.len();
    if k < 2 {
        return Ok(None);
    }

    let mut counts = [0u32; 13];
    for &w in header_weights {
        if w > ZSTD_HUFF_MAX_BITS {
            return Ok(None);
        }
        if let Some(slot) = counts.get_mut(usize::from(w)) {
            *slot = slot.saturating_add(1);
        }
    }
    if counts.iter().filter(|&&c| c > 0).count() < 2 {
        return Ok(None);
    }

    let (norm, acc_log) = FseEncodeTable::normalize_counts(&counts, 12, 6)?;
    let fse_enc = FseEncodeTable::from_normalized(&norm, acc_log)?;

    let mut out = Vec::with_capacity(64);
    fse_enc.write_ncount(&mut out)?;
    let mut bw = BackwardBitWriter::with_capacity(64);
    let get_w = |idx: usize| header_weights.get(idx).copied().unwrap_or(0);

    let m = k / 2;
    let (mut s1, mut s2) = if k % 2 == 0 {
        (
            fse_enc.init_state_for_first(get_w(m.saturating_mul(2).saturating_sub(2))),
            fse_enc.init_state_for_first(get_w(m.saturating_mul(2).saturating_sub(1))),
        )
    } else {
        let mut s1 = fse_enc.init_state_for_first(get_w(m.saturating_mul(2)));
        let s2 = fse_enc.init_state_for_first(get_w(m.saturating_mul(2).saturating_sub(1)));
        fse_enc.encode_symbol(&mut s1, get_w(m.saturating_mul(2).saturating_sub(2)), &mut bw)?;
        (s1, s2)
    };

    for i in (0..m.saturating_sub(1)).rev() {
        fse_enc.encode_symbol(&mut s2, get_w(i.saturating_mul(2).saturating_add(1)), &mut bw)?;
        fse_enc.encode_symbol(&mut s1, get_w(i.saturating_mul(2)), &mut bw)?;
    }
    fse_enc.flush_state(s2, &mut bw);
    fse_enc.flush_state(s1, &mut bw);

    out.extend_from_slice(&bw.finish());
    if out.len() >= 128 {
        return Ok(None);
    }
    Ok(Some(out))
}

/// Zstandard Huffman 符号化器（1 / 4 ストリームおよびヘッダ直列化対応）
#[derive(Clone, Debug)]
pub struct ZstdHuffEncoder {
    max_bits: u8,
    weights: Vec<u8>,
    codes: Vec<u16>,
    bits: Vec<u8>,
}

impl ZstdHuffEncoder {
    /// リテラル頻度配列（256 要素）から深さ制限付き `ZstdHuffEncoder` を構築します。
    pub fn from_counts(counts: &[u32; 256], max_bits: u8) -> CompressionResult<Self> {
        let lengths = build_limited_code_lengths(counts, max_bits)?;
        let actual_max = lengths.iter().copied().max().unwrap_or(0);
        if actual_max == 0 || actual_max > max_bits {
            return Err(invalid("有効な Huffman 符号長が構築できませんでした"));
        }

        let mut weights = vec![0u8; 256];
        for (sym_idx, &len) in lengths.iter().enumerate() {
            if len > 0 {
                if let Some(slot) = weights.get_mut(sym_idx) {
                    *slot = actual_max.saturating_add(1).saturating_sub(len);
                }
            }
        }
        Self::from_weights(&weights)
    }

    /// 重み列から `ZstdHuffEncoder` を構築します（256 要素未満は 0 パディング）。
    pub fn from_weights(weights: &[u8]) -> CompressionResult<Self> {
        let max_bits = validate_full_weights(weights)?;
        let mut full_weights = vec![0u8; 256];
        for (idx, &w) in weights.iter().enumerate() {
            if let Some(slot) = full_weights.get_mut(idx) {
                *slot = w;
            }
        }

        let mut codes = vec![0u16; 256];
        let mut bits = vec![0u8; 256];
        let mut pos = 0usize;

        for w in 1..=max_bits {
            let span = 1usize << w.saturating_sub(1);
            let code_len = max_bits.saturating_add(1).saturating_sub(w);
            for (sym_idx, &sym_w) in full_weights.iter().enumerate() {
                if sym_w != w {
                    continue;
                }
                if let Some(c_slot) = codes.get_mut(sym_idx) {
                    *c_slot = (pos >> w.saturating_sub(1)) as u16;
                }
                if let Some(b_slot) = bits.get_mut(sym_idx) {
                    *b_slot = code_len;
                }
                pos = pos.saturating_add(span);
            }
        }

        Ok(Self {
            max_bits,
            weights: full_weights,
            codes,
            bits,
        })
    }

    /// 256 要素の重みテーブル参照を返します。
    pub fn weights(&self) -> &[u8] {
        &self.weights
    }

    /// Huffman ツリーヘッダを FSE 圧縮または 4bit 直接表現の最小形式で `out` へ出力します。
    pub fn serialize_header(&self, out: &mut Vec<u8>) -> CompressionResult<()> {
        let last_nonzero = self
            .weights
            .iter()
            .rposition(|&w| w > 0)
            .ok_or_else(|| invalid("有効な Huffman 重みが存在しません"))?;
        if last_nonzero == 0 {
            return Err(invalid("Huffman ヘッダの構築には 2 つ以上の非ゼロシンボルが必要です"));
        }

        let header_weights = self
            .weights
            .get(..last_nonzero)
            .ok_or_else(|| invalid("Huffman ヘッダ重みスライスの取得に失敗しました"))?;

        let (fse_bytes, dir_len) = (
            try_encode_fse_weights(header_weights)?,
            (header_weights.len() <= 128)
                .then(|| 1usize.saturating_add(header_weights.len().saturating_add(1) / 2)),
        );
        if let Some(bytes) = fse_bytes {
            if dir_len.is_none_or(|d| 1usize.saturating_add(bytes.len()) < d) {
                out.push(bytes.len() as u8);
                out.extend_from_slice(&bytes);
                return Ok(());
            }
        }
        if dir_len.is_some() {
            out.push(header_weights.len().saturating_add(127) as u8);
            for pair in header_weights.chunks(2) {
                let hi = pair.first().copied().unwrap_or(0);
                let lo = pair.get(1).copied().unwrap_or(0);
                out.push((hi << 4) | (lo & 0x0F));
            }
            return Ok(());
        }
        Err(invalid("Huffman 重みヘッダを仕様上限サイズ内で直列化できませんでした"))
    }

    /// リテラル列を 1 ストリーム Huffman 形式へ符号化します。
    pub fn encode_1stream(&self, literals: &[u8]) -> CompressionResult<Vec<u8>> {
        let mut bw = BackwardBitWriter::with_capacity(literals.len().max(4));
        for &sym in literals.iter().rev() {
            let idx = usize::from(sym);
            let len = self.bits.get(idx).copied().unwrap_or(0);
            if len == 0 || len > self.max_bits {
                return Err(invalid("Huffman テーブルに未登録のリテラルシンボルが含まれています"));
            }
            let code = self.codes.get(idx).copied().unwrap_or(0);
            bw.write_bits(u32::from(code), len);
        }
        Ok(bw.finish())
    }

    /// リテラル列を 6 バイトジャンプテーブル付き 4 ストリーム Huffman 形式へ符号化します。
    pub fn encode_4streams(&self, literals: &[u8]) -> CompressionResult<Vec<u8>> {
        if literals.len() < 4 || literals.len() == 5 {
            return Err(invalid("4 ストリーム Huffman 符号化は 4 バイトまたは 6 バイト以上の入力が必要です"));
        }

        let seg_len = literals.len().saturating_add(3) / 4;
        let off2 = seg_len;
        let off3 = seg_len.saturating_mul(2);
        let off4 = seg_len.saturating_mul(3);
        let segs = [
            self.encode_1stream(literals.get(0..off2).ok_or_else(|| invalid("分割範囲が不正です"))?)?,
            self.encode_1stream(literals.get(off2..off3).ok_or_else(|| invalid("分割範囲が不正です"))?)?,
            self.encode_1stream(literals.get(off3..off4).ok_or_else(|| invalid("分割範囲が不正です"))?)?,
            self.encode_1stream(literals.get(off4..).ok_or_else(|| invalid("分割範囲が不正です"))?)?,
        ];

        let mut out = Vec::with_capacity(
            6usize.saturating_add(segs.iter().map(Vec::len).sum()),
        );
        for seg in segs.iter().take(3) {
            let sz = u16::try_from(seg.len())
                .map_err(|_| invalid("4 ストリームセグメントが 64 KiB を超過しました"))?;
            out.extend_from_slice(&sz.to_le_bytes());
        }
        for seg in &segs {
            out.extend_from_slice(seg);
        }
        Ok(out)
    }

    /// 頻度配列 `counts` を符号化した場合の出力バイト数（ジャンプテーブル含む）を見積もります。
    pub fn estimate_encoded_bytes(&self, counts: &[u32; 256], four_streams: bool) -> usize {
        let mut total_bits = 0usize;
        for (sym_idx, &count) in counts.iter().enumerate() {
            if count == 0 {
                continue;
            }
            let len = self.bits.get(sym_idx).copied().unwrap_or(0);
            if len == 0 {
                return usize::MAX / 2;
            }
            total_bits = total_bits.saturating_add((count as usize).saturating_mul(usize::from(len)));
        }
        if four_streams {
            6usize.saturating_add(total_bits.saturating_add(31) / 8).saturating_add(4)
        } else {
            (total_bits.saturating_add(8) / 8).max(1)
        }
    }
}
