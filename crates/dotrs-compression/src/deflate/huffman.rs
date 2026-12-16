use alloc::vec;
use alloc::vec::Vec;

use crate::common::{CompressionError, CompressionErrorKind, CompressionResult};

const ROOT_BITS: u8 = 9;
const ROOT_SIZE: usize = 1 << ROOT_BITS;
const ROOT_MASK: usize = ROOT_SIZE - 1;
const MAX_HUFF_BITS: u8 = 15;

const KIND_SHIFT: u32 = 4;
const KIND_MASK: u32 = 0x03;
const KIND_DIRECT: u32 = 0;
const KIND_SUBTABLE: u32 = 1;
const KIND_INVALID: u32 = 2;

const VALUE_SHIFT: u32 = 16;
const BITS_MASK: u32 = 0x0F;

#[inline]
const fn make_direct_entry(symbol: u16, bits: u8) -> u32 {
    ((symbol as u32) << VALUE_SHIFT) | (KIND_DIRECT << KIND_SHIFT) | ((bits as u32) & BITS_MASK)
}

#[inline]
const fn make_subtable_entry(sub_offset: u16, sub_bits: u8) -> u32 {
    ((sub_offset as u32) << VALUE_SHIFT)
        | (KIND_SUBTABLE << KIND_SHIFT)
        | ((sub_bits as u32) & BITS_MASK)
}

#[inline]
const fn make_invalid_entry(bits: u8) -> u32 {
    (KIND_INVALID << KIND_SHIFT) | ((bits as u32) & BITS_MASK)
}

#[inline]
const fn entry_kind(entry: u32) -> u32 {
    (entry >> KIND_SHIFT) & KIND_MASK
}

#[inline]
const fn entry_bits(entry: u32) -> u8 {
    (entry & BITS_MASK) as u8
}

#[inline]
const fn entry_value(entry: u32) -> u16 {
    (entry >> VALUE_SHIFT) as u16
}

#[inline]
pub(crate) const fn reverse_bits(code: u16, len: u8) -> u16 {
    if len == 0 {
        return 0;
    }
    code.reverse_bits() >> (16u8.saturating_sub(len))
}

/// ハフマン 1 シンボル復号の結果
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DecodeSym {
    /// 復号されたシンボル値
    Symbol(u16),
    /// トークン確定のための追加入力待ち
    NeedMore,
}

/// 9 ビット一次表＋二次表による 2 段カノニカルハフマン復号テーブル
#[derive(Clone, Debug)]
pub(crate) struct HuffTable {
    table: Vec<u32>,
}

impl HuffTable {
    /// 空のダミーテーブルを生成します（すべて無効エントリ）。
    pub(crate) fn new_empty() -> Self {
        Self {
            table: vec![make_invalid_entry(0); ROOT_SIZE],
        }
    }

    /// リテラル/長さ木およびコード長木用の厳格なハフマンテーブルを構築します。
    pub(crate) fn from_code_lengths(lengths: &[u8], max_bits: u8) -> CompressionResult<Self> {
        Self::build_table(lengths, max_bits, false)
    }

    /// 距離木用（全符号長 0 および 1 シンボル符号長 1 の特例許容）のハフマンテーブルを構築します。
    pub(crate) fn from_dist_code_lengths(lengths: &[u8], max_bits: u8) -> CompressionResult<Self> {
        Self::build_table(lengths, max_bits, true)
    }

    fn build_table(
        lengths: &[u8],
        max_bits: u8,
        allow_empty_dist: bool,
    ) -> CompressionResult<Self> {
        if max_bits == 0 || max_bits > MAX_HUFF_BITS {
            return Err(CompressionError::new(
                CompressionErrorKind::InvalidParameter,
                "ハフマン最大符号長は 1..=15 の範囲である必要があります",
            ));
        }

        let mut bl_count = [0u16; 16];
        let mut non_zero_count = 0usize;
        let mut single_sym = 0u16;

        for (sym_idx, &len) in lengths.iter().enumerate() {
            if len == 0 {
                continue;
            }
            if len > max_bits {
                return Err(CompressionError::new(
                    CompressionErrorKind::CorruptData,
                    "ハフマン符号長が許容最大ビット数を超過しています",
                ));
            }
            let Some(cnt_slot) = bl_count.get_mut(usize::from(len)) else {
                return Err(CompressionError::new(
                    CompressionErrorKind::CorruptData,
                    "ハフマン符号長カウントのインデックスが範囲外です",
                ));
            };
            *cnt_slot = cnt_slot.saturating_add(1);
            non_zero_count = non_zero_count.saturating_add(1);
            if non_zero_count == 1 {
                let Ok(sym_u16) = u16::try_from(sym_idx) else {
                    return Err(CompressionError::new(
                        CompressionErrorKind::CorruptData,
                        "ハフマンシンボル番号が 16 ビット範囲を超えています",
                    ));
                };
                single_sym = sym_u16;
            }
        }

        if non_zero_count == 0 {
            if allow_empty_dist {
                return Ok(Self::new_empty());
            }
            return Err(CompressionError::new(
                CompressionErrorKind::CorruptData,
                "有効なハフマン符号が 1 つも定義されていません",
            ));
        }

        // Kraft 不等式検証: left < 0 で過大購読、left > 0 で不完全木
        let mut left: i32 = 1;
        for bit_len in 1..=usize::from(max_bits) {
            let count = match bl_count.get(bit_len) {
                Some(&c) => c,
                None => 0,
            };
            left = match left.checked_shl(1) {
                Some(shifted) => shifted - i32::from(count),
                None => {
                    return Err(CompressionError::new(
                        CompressionErrorKind::CorruptData,
                        "ハフマン Kraft 不等式の計算中にオーバーフローが発生しました",
                    ));
                }
            };
            if left < 0 {
                return Err(CompressionError::new(
                    CompressionErrorKind::CorruptData,
                    "ハフマン木が過大購読 (Kraft 不等式超過) です",
                ));
            }
        }

        let count_len1 = match bl_count.get(1) {
            Some(&c) => c,
            None => 0,
        };
        if left > 0 {
            // RFC 1951 許容特例: 符号長 1 のシンボルが 1 個だけの場合のみ受理
            if non_zero_count == 1 && count_len1 == 1 {
                let mut table = vec![make_invalid_entry(1); ROOT_SIZE];
                let direct = make_direct_entry(single_sym, 1);
                let mut idx = 0usize;
                while idx < ROOT_SIZE {
                    if let Some(slot) = table.get_mut(idx) {
                        *slot = direct;
                    }
                    idx = idx.saturating_add(2);
                }
                return Ok(Self { table });
            }
            return Err(CompressionError::new(
                CompressionErrorKind::CorruptData,
                "不正な不完全ハフマン木を検出しました",
            ));
        }

        // RFC 1951 §3.2.2 カノニカル符号の開始コード算出
        let mut next_code = [0u16; 16];
        let mut code = 0u16;
        for bit_len in 1..=usize::from(max_bits) {
            let prev_count = match bl_count.get(bit_len.saturating_sub(1)) {
                Some(&c) => c,
                None => 0,
            };
            code = code.wrapping_add(prev_count) << 1;
            if let Some(slot) = next_code.get_mut(bit_len) {
                *slot = code;
            }
        }

        let mut table = vec![make_invalid_entry(1); ROOT_SIZE];
        let mut root_max_bits = [0u8; ROOT_SIZE];
        let mut sym_codes: Vec<(u16, u8, u16)> = Vec::with_capacity(non_zero_count);

        for (sym_idx, &len) in lengths.iter().enumerate() {
            if len == 0 {
                continue;
            }
            let Ok(sym) = u16::try_from(sym_idx) else {
                return Err(CompressionError::new(
                    CompressionErrorKind::CorruptData,
                    "ハフマンシンボル番号が 16 ビット範囲を超えています",
                ));
            };
            let Some(code_slot) = next_code.get_mut(usize::from(len)) else {
                return Err(CompressionError::new(
                    CompressionErrorKind::CorruptData,
                    "ハフマン符号長テーブルの参照に失敗しました",
                ));
            };
            let sym_code = *code_slot;
            *code_slot = sym_code.wrapping_add(1);
            let rev = reverse_bits(sym_code, len);

            if len <= ROOT_BITS {
                let entry = make_direct_entry(sym, len);
                let step = 1usize << len;
                let mut idx = usize::from(rev);
                while idx < ROOT_SIZE {
                    if let Some(slot) = table.get_mut(idx) {
                        *slot = entry;
                    }
                    idx = idx.saturating_add(step);
                }
            } else {
                let root_idx = usize::from(rev) & ROOT_MASK;
                if let Some(max_slot) = root_max_bits.get_mut(root_idx) {
                    if len > *max_slot {
                        *max_slot = len;
                    }
                }
                sym_codes.push((sym, len, rev));
            }
        }

        // 超過ビット長用の二次テーブルを確保して一次テーブルへ登録
        for (root_idx, &bucket_max) in root_max_bits.iter().enumerate() {
            if bucket_max <= ROOT_BITS {
                continue;
            }
            let sub_bits = bucket_max.saturating_sub(ROOT_BITS);
            let sub_size = 1usize << sub_bits;
            let sub_offset = table.len();
            let Ok(sub_offset_u16) = u16::try_from(sub_offset) else {
                return Err(CompressionError::new(
                    CompressionErrorKind::CorruptData,
                    "二次ハフマンテーブルのオフセットが上限を超過しました",
                ));
            };
            table.resize(
                sub_offset.saturating_add(sub_size),
                make_invalid_entry(bucket_max),
            );
            if let Some(root_slot) = table.get_mut(root_idx) {
                *root_slot = make_subtable_entry(sub_offset_u16, sub_bits);
            }
        }

        // 9 ビット超の符号を二次テーブルへ展開
        for (sym, len, rev) in sym_codes {
            let root_idx = usize::from(rev) & ROOT_MASK;
            let Some(&root_entry) = table.get(root_idx) else {
                return Err(CompressionError::new(
                    CompressionErrorKind::CorruptData,
                    "一次ハフマンテーブルの参照に失敗しました",
                ));
            };
            if entry_kind(root_entry) != KIND_SUBTABLE {
                return Err(CompressionError::new(
                    CompressionErrorKind::CorruptData,
                    "二次ハフマンテーブルへの分岐先が不正です",
                ));
            }
            let sub_offset = usize::from(entry_value(root_entry));
            let sub_bits = entry_bits(root_entry);
            let sub_size = 1usize << sub_bits;
            let sub_len = len.saturating_sub(ROOT_BITS);
            let sub_code = usize::from(rev >> ROOT_BITS);
            let step = 1usize << sub_len;
            let entry = make_direct_entry(sym, len);

            let mut j = sub_code;
            while j < sub_size {
                if let Some(slot) = table.get_mut(sub_offset.saturating_add(j)) {
                    *slot = entry;
                }
                j = j.saturating_add(step);
            }
        }

        Ok(Self { table })
    }

    /// ビットアキュムレータから 1 シンボルを復号します。
    ///
    /// ビット不足時に `eof == false` なら消費せず `DecodeSym::NeedMore` を返し、
    /// `eof == true` なら `CompressionErrorKind::UnexpectedEof` を返します。
    pub(crate) fn decode_symbol(
        &self,
        acc: &mut u64,
        bit_count: &mut u8,
        input: &[u8],
        pos: &mut usize,
        eof: bool,
    ) -> CompressionResult<DecodeSym> {
        while *bit_count < ROOT_BITS {
            let Some(&byte) = input.get(*pos) else {
                break;
            };
            *acc |= u64::from(byte) << *bit_count;
            *bit_count = bit_count.saturating_add(8);
            *pos = pos.saturating_add(1);
        }

        let root_idx = (*acc as usize) & ROOT_MASK;
        let Some(&entry) = self.table.get(root_idx) else {
            return Err(CompressionError::new(
                CompressionErrorKind::CorruptData,
                "一次ハフマンテーブルの範囲外を参照しました",
            ));
        };

        match entry_kind(entry) {
            KIND_DIRECT => {
                let bits = entry_bits(entry);
                if bits <= *bit_count {
                    *acc >>= bits;
                    *bit_count = bit_count.saturating_sub(bits);
                    Ok(DecodeSym::Symbol(entry_value(entry)))
                } else if eof {
                    Err(CompressionError::new(
                        CompressionErrorKind::UnexpectedEof,
                        "ハフマン符号の途中で予期しない入力終端に達しました",
                    ))
                } else {
                    Ok(DecodeSym::NeedMore)
                }
            }
            KIND_SUBTABLE => {
                let sub_bits = entry_bits(entry);
                let sub_offset = usize::from(entry_value(entry));
                let need = ROOT_BITS.saturating_add(sub_bits);
                while *bit_count < need {
                    let Some(&byte) = input.get(*pos) else {
                        break;
                    };
                    *acc |= u64::from(byte) << *bit_count;
                    *bit_count = bit_count.saturating_add(8);
                    *pos = pos.saturating_add(1);
                }

                if *bit_count < ROOT_BITS {
                    return if eof {
                        Err(CompressionError::new(
                            CompressionErrorKind::UnexpectedEof,
                            "二次ハフマン符号の途中で予期しない入力終端に達しました",
                        ))
                    } else {
                        Ok(DecodeSym::NeedMore)
                    };
                }

                let sub_mask = (1u64 << sub_bits) - 1;
                let sub_idx = ((*acc >> ROOT_BITS) & sub_mask) as usize;
                let Some(&sub_entry) = self.table.get(sub_offset.saturating_add(sub_idx)) else {
                    return Err(CompressionError::new(
                        CompressionErrorKind::CorruptData,
                        "二次ハフマンテーブルの範囲外を参照しました",
                    ));
                };

                match entry_kind(sub_entry) {
                    KIND_DIRECT => {
                        let bits = entry_bits(sub_entry);
                        if bits <= *bit_count {
                            *acc >>= bits;
                            *bit_count = bit_count.saturating_sub(bits);
                            Ok(DecodeSym::Symbol(entry_value(sub_entry)))
                        } else if eof {
                            Err(CompressionError::new(
                                CompressionErrorKind::UnexpectedEof,
                                "二次ハフマン符号の途中で予期しない入力終端に達しました",
                            ))
                        } else {
                            Ok(DecodeSym::NeedMore)
                        }
                    }
                    _ => {
                        let bits = entry_bits(sub_entry);
                        if bits <= *bit_count {
                            Err(CompressionError::new(
                                CompressionErrorKind::CorruptData,
                                "未定義のハフマン符号を検出しました",
                            ))
                        } else if eof {
                            Err(CompressionError::new(
                                CompressionErrorKind::UnexpectedEof,
                                "ハフマン符号の途中で予期しない入力終端に達しました",
                            ))
                        } else {
                            Ok(DecodeSym::NeedMore)
                        }
                    }
                }
            }
            _ => {
                let bits = entry_bits(entry);
                if bits == 0 || bits <= *bit_count {
                    Err(CompressionError::new(
                        CompressionErrorKind::CorruptData,
                        "未定義または空のハフマン符号を検出しました",
                    ))
                } else if eof {
                    Err(CompressionError::new(
                        CompressionErrorKind::UnexpectedEof,
                        "ハフマン符号の途中で予期しない入力終端に達しました",
                    ))
                } else {
                    Ok(DecodeSym::NeedMore)
                }
            }
        }
    }
}

/// 動的ハフマンコード長列の RLE 圧縮トークン（シンボル `0..=18`）
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct BlRleToken {
    pub(crate) sym: u8,
    pub(crate) extra: u8,
    pub(crate) extra_bits: u8,
}

fn pop_min_node(
    active: &[(u64, usize)],
    leaf_idx: &mut usize,
    int_freqs: &[u64],
    int_read: &mut usize,
    leaf_count: usize,
) -> Option<(u64, usize)> {
    let leaf_opt = active.get(*leaf_idx).map(|&(f, _)| (f, *leaf_idx));
    let int_opt = int_freqs
        .get(*int_read)
        .map(|&f| (f, leaf_count.saturating_add(*int_read)));
    match (leaf_opt, int_opt) {
        (Some((lf, lid)), Some((inf, iid))) => {
            if lf <= inf {
                *leaf_idx = leaf_idx.saturating_add(1);
                Some((lf, lid))
            } else {
                *int_read = int_read.saturating_add(1);
                Some((inf, iid))
            }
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

/// シンボル頻度配列から最大 `max_bits`（`1..=15`）の深さ制限カノニカルハフマン符号長配列を生成します。
pub(crate) fn build_code_lengths(freqs: &[u32], max_bits: u8) -> CompressionResult<Vec<u8>> {
    if max_bits == 0 || max_bits > MAX_HUFF_BITS {
        return Err(CompressionError::new(
            CompressionErrorKind::InvalidParameter,
            "ハフマン最大符号長は 1..=15 の範囲である必要があります",
        ));
    }

    let mut lengths = vec![0u8; freqs.len()];
    let mut active: Vec<(u64, usize)> = Vec::new();
    for (sym, &freq) in freqs.iter().enumerate() {
        if freq > 0 {
            active.push((u64::from(freq), sym));
        }
    }

    if active.is_empty() {
        return Ok(lengths);
    }
    if active.len() == 1 {
        if let Some(&(_, sym)) = active.first() {
            if let Some(slot) = lengths.get_mut(sym) {
                *slot = 1;
            }
        }
        return Ok(lengths);
    }

    let max_syms = 1usize << max_bits;
    if active.len() > max_syms {
        return Err(CompressionError::new(
            CompressionErrorKind::InvalidParameter,
            "非ゼロ頻度シンボル数がハフマン最大符号長で表現可能な上限を超過しています",
        ));
    }

    active.sort_unstable_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    let k = active.len();
    let total_nodes = k.saturating_mul(2).saturating_sub(1);
    let mut parent = vec![usize::MAX; total_nodes];
    let mut int_freqs: Vec<u64> = Vec::with_capacity(k.saturating_sub(1));
    let mut leaf_idx = 0usize;
    let mut int_read = 0usize;

    for _ in 0..k.saturating_sub(1) {
        let Some((f1, id1)) =
            pop_min_node(&active, &mut leaf_idx, &int_freqs, &mut int_read, k)
        else {
            break;
        };
        let Some((f2, id2)) =
            pop_min_node(&active, &mut leaf_idx, &int_freqs, &mut int_read, k)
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
        if let Some(&p_id) = parent.get(id) {
            if let Some(&p_depth) = depths.get(p_id) {
                if let Some(d_slot) = depths.get_mut(id) {
                    *d_slot = p_depth.saturating_add(1);
                }
            }
        }
    }

    let mut sym_lens: Vec<(u8, u64, usize)> = Vec::with_capacity(k);
    for (idx, &(freq, sym)) in active.iter().enumerate() {
        let raw_depth = depths.get(idx).copied().unwrap_or(1);
        let clamped = raw_depth.max(1).min(max_bits);
        sym_lens.push((clamped, freq, sym));
    }

    let target = 1u32 << max_bits;
    let mut kraft: u32 = sym_lens
        .iter()
        .map(|&(len, _, _)| 1u32 << max_bits.saturating_sub(len))
        .sum();

    // 過大購読時は深い符号からさらに 1 ビット延長して Kraft 和を縮小
    while kraft > target {
        let mut best_pos: Option<usize> = None;
        let mut best_len = 0u8;
        let mut best_freq = u64::MAX;
        for (pos, &(len, freq, _)) in sym_lens.iter().enumerate() {
            if len < max_bits && (len > best_len || (len == best_len && freq < best_freq)) {
                best_pos = Some(pos);
                best_len = len;
                best_freq = freq;
            }
        }
        let Some(pos) = best_pos else {
            break;
        };
        if let Some(slot) = sym_lens.get_mut(pos) {
            let next_len = slot.0.saturating_add(1);
            slot.0 = next_len;
            kraft = kraft.saturating_sub(1u32 << max_bits.saturating_sub(next_len));
        }
    }

    // 不足時は不足分に収まる範囲で最も浅い符号を 1 ビット短縮して完全木へ収束
    while kraft < target {
        let deficit = target.saturating_sub(kraft);
        let mut best_pos: Option<usize> = None;
        let mut best_len = u8::MAX;
        let mut best_freq = 0u64;
        for (pos, &(len, freq, _)) in sym_lens.iter().enumerate() {
            if len > 1 {
                let gain = 1u32 << max_bits.saturating_sub(len);
                if gain <= deficit
                    && (len < best_len || (len == best_len && freq > best_freq))
                {
                    best_pos = Some(pos);
                    best_len = len;
                    best_freq = freq;
                }
            }
        }
        let Some(pos) = best_pos else {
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

/// 符号長配列から Deflate ビットストリーム書き込み用の `(反転済符号語, 符号長)` 列を生成します。
pub(crate) fn canonical_deflate_codes(
    lengths: &[u8],
    max_bits: u8,
) -> CompressionResult<Vec<(u16, u8)>> {
    if max_bits == 0 || max_bits > MAX_HUFF_BITS {
        return Err(CompressionError::new(
            CompressionErrorKind::InvalidParameter,
            "ハフマン最大符号長は 1..=15 の範囲である必要があります",
        ));
    }

    let mut bl_count = [0u16; 16];
    for &len in lengths {
        if len == 0 {
            continue;
        }
        if len > max_bits {
            return Err(CompressionError::new(
                CompressionErrorKind::CorruptData,
                "ハフマン符号長が最大ビット数を超過しています",
            ));
        }
        if let Some(slot) = bl_count.get_mut(usize::from(len)) {
            *slot = slot.saturating_add(1);
        }
    }

    let mut next_code = [0u16; 16];
    let mut code = 0u16;
    for bit_len in 1..=usize::from(max_bits) {
        let prev_count = bl_count.get(bit_len.saturating_sub(1)).copied().unwrap_or(0);
        code = code.wrapping_add(prev_count) << 1;
        if let Some(slot) = next_code.get_mut(bit_len) {
            *slot = code;
        }
    }

    let mut out = Vec::with_capacity(lengths.len());
    for &len in lengths {
        if len == 0 {
            out.push((0, 0));
            continue;
        }
        let sym_code = match next_code.get_mut(usize::from(len)) {
            Some(slot) => {
                let c = *slot;
                *slot = c.wrapping_add(1);
                c
            }
            None => 0,
        };
        out.push((reverse_bits(sym_code, len), len));
    }
    Ok(out)
}

/// 連結済みのリテラル/長さ・距離符号長配列を RFC 1951 §3.2.7 の RLE トークン列（0..=18）へ符号化します。
pub(crate) fn encode_code_lengths_rle(lengths: &[u8]) -> Vec<BlRleToken> {
    let mut out = Vec::with_capacity(lengths.len());
    let mut idx = 0usize;
    while let Some(&val) = lengths.get(idx) {
        let mut run = 1usize;
        while lengths.get(idx.saturating_add(run)) == Some(&val) {
            run = run.saturating_add(1);
        }

        if val == 0 {
            let mut rem = run;
            while rem > 0 {
                if rem >= 11 {
                    let take = rem.min(138);
                    out.push(BlRleToken {
                        sym: 18,
                        extra: take.saturating_sub(11) as u8,
                        extra_bits: 7,
                    });
                    rem = rem.saturating_sub(take);
                } else if rem >= 3 {
                    let take = rem.min(10);
                    out.push(BlRleToken {
                        sym: 17,
                        extra: take.saturating_sub(3) as u8,
                        extra_bits: 3,
                    });
                    rem = rem.saturating_sub(take);
                } else {
                    out.push(BlRleToken {
                        sym: 0,
                        extra: 0,
                        extra_bits: 0,
                    });
                    rem = rem.saturating_sub(1);
                }
            }
        } else {
            out.push(BlRleToken {
                sym: val,
                extra: 0,
                extra_bits: 0,
            });
            let mut rem = run.saturating_sub(1);
            while rem > 0 {
                if rem >= 3 {
                    let take = rem.min(6);
                    out.push(BlRleToken {
                        sym: 16,
                        extra: take.saturating_sub(3) as u8,
                        extra_bits: 2,
                    });
                    rem = rem.saturating_sub(take);
                } else {
                    out.push(BlRleToken {
                        sym: val,
                        extra: 0,
                        extra_bits: 0,
                    });
                    rem = rem.saturating_sub(1);
                }
            }
        }
        idx = idx.saturating_add(run);
    }
    out
}
