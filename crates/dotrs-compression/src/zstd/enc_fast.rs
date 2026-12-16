use alloc::vec;
use alloc::vec::Vec;

use super::params::{ZstdParams, ZstdStrategy};

const PRIME4BYTES: u32 = 2_654_435_761;
const PRIME5BYTES: u64 = 889_523_592_379;
const PRIME6BYTES: u64 = 227_718_039_650_203;
const REBASE_THRESHOLD: usize = (u32::MAX as usize) / 2;

/// ブロック内の未エンコード 1 シーケンス（`offset_code` は RFC 8878 変換済み）
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct RawSequence {
    pub(crate) lit_len: u32,
    pub(crate) offset_code: u32,
    pub(crate) match_len: u32,
}

/// 実距離 `offset` を RFC 8878 `offset_code` へ変換し、`rep` をデコーダの `ll == 0` 規則と完全対称に更新します。
pub(crate) fn encode_offset_and_update_rep(
    offset: u32,
    lit_len: u32,
    rep: &mut [u32; 3],
) -> u32 {
    let [r0, r1, r2] = *rep;
    if lit_len > 0 {
        if offset == r0 {
            1
        } else if offset == r1 {
            *rep = [r1, r0, r2];
            2
        } else if offset == r2 {
            *rep = [r2, r0, r1];
            3
        } else {
            *rep = [offset, r0, r1];
            offset.saturating_add(3)
        }
    } else if offset == r1 {
        *rep = [r1, r0, r2];
        1
    } else if offset == r2 {
        *rep = [r2, r0, r1];
        2
    } else if r0 > 1 && offset.saturating_add(1) == r0 {
        *rep = [offset, r0, r1];
        3
    } else {
        *rep = [offset, r0, r1];
        offset.saturating_add(3)
    }
}

/// 境界安全な 8 バイト単位比較により、位置 `a` 以降と位置 `b` 以降の一致長（最大 `limit - b`）を返します。
pub(crate) fn match_length(data: &[u8], a: usize, b: usize, limit: usize) -> usize {
    let end = limit.min(data.len());
    if b >= end || a >= b {
        return 0;
    }
    let max_len = end.saturating_sub(b);
    let (Some(sa), Some(sb)) = (data.get(a..a.saturating_add(max_len)), data.get(b..end)) else {
        return 0;
    };
    let mut len = 0usize;
    let mut ca = sa.chunks_exact(8);
    let mut cb = sb.chunks_exact(8);
    for (pa, pb) in ca.by_ref().zip(cb.by_ref()) {
        if pa == pb {
            len = len.saturating_add(8);
        } else {
            for (&xa, &xb) in pa.iter().zip(pb.iter()) {
                if xa != xb {
                    return len;
                }
                len = len.saturating_add(1);
            }
        }
    }
    for (&xa, &xb) in ca.remainder().iter().zip(cb.remainder().iter()) {
        if xa != xb {
            break;
        }
        len = len.saturating_add(1);
    }
    len
}

/// `pos` における繰り返しオフセット候補の中から最長の一致 `(offset, len)` を探索します。
pub(crate) fn find_rep_match(
    data: &[u8],
    pos: usize,
    lit_len_nonzero: bool,
    min_len: usize,
    max_dist: usize,
    rep: &[u32; 3],
    block_end: usize,
) -> Option<(usize, usize)> {
    let [r0, r1, r2] = *rep;
    let candidates: [u32; 3] = if lit_len_nonzero {
        [r0, r1, r2]
    } else {
        let r0_minus_1 = if r0 > 1 { r0.saturating_sub(1) } else { 0 };
        [r1, r2, r0_minus_1]
    };

    let mut best: Option<(usize, usize)> = None;
    for off_u32 in candidates {
        let off = off_u32 as usize;
        if off == 0 || off > max_dist || off > pos {
            continue;
        }
        let cand_idx = pos.saturating_sub(off);
        let len = match_length(data, cand_idx, pos, block_end);
        if len >= min_len && best.is_none_or(|(_, bl)| len > bl) {
            best = Some((off, len));
        }
    }
    best
}

#[inline]
pub(crate) fn read_u32_le_opt(data: &[u8], pos: usize) -> Option<u32> {
    let slice = data.get(pos..pos.saturating_add(4))?;
    let &[b0, b1, b2, b3] = slice else {
        return None;
    };
    Some(u32::from_le_bytes([b0, b1, b2, b3]))
}

#[inline]
pub(crate) fn hash_4bytes(data: &[u8], pos: usize, hash_log: u8) -> Option<usize> {
    let v = read_u32_le_opt(data, pos)?;
    let shift = 32u8.saturating_sub(hash_log.clamp(1, 30));
    Some((v.wrapping_mul(PRIME4BYTES) >> shift) as usize)
}

#[inline]
pub(crate) fn hash_5bytes(data: &[u8], pos: usize, hash_log: u8) -> Option<usize> {
    let v4 = u64::from(read_u32_le_opt(data, pos)?);
    let b4 = u64::from(*data.get(pos.saturating_add(4))?);
    let v = v4 | (b4 << 32);
    let shift = 64u8.saturating_sub(hash_log.clamp(1, 30));
    Some((v.wrapping_mul(PRIME5BYTES) >> shift) as usize)
}

#[inline]
pub(crate) fn hash_6bytes(data: &[u8], pos: usize, hash_log: u8) -> Option<usize> {
    let v4 = u64::from(read_u32_le_opt(data, pos)?);
    let b4 = u64::from(*data.get(pos.saturating_add(4))?);
    let b5 = u64::from(*data.get(pos.saturating_add(5))?);
    let v = v4 | (b4 << 32) | (b5 << 40);
    let shift = 64u8.saturating_sub(hash_log.clamp(1, 30));
    Some((v.wrapping_mul(PRIME6BYTES) >> shift) as usize)
}

pub(crate) fn rebase_u32_table(table: &mut [u32], delta: u32) {
    for slot in table.iter_mut() {
        *slot = if *slot > delta {
            slot.saturating_sub(delta)
        } else {
            0
        };
    }
}

/// Lv 1〜4 (`Fast` / `DoubleFast`) 向けの高速ハッシュ一致探索エンジン
#[derive(Clone, Debug)]
pub(crate) struct FastMatchEngine {
    hash_table: Vec<u32>,
    long_table: Vec<u32>,
    hash_log: u8,
    long_log: u8,
    min_match: u8,
    double_fast: bool,
    base_offset: usize,
}

impl FastMatchEngine {
    /// 指定された `ZstdParams` に基づき `FastMatchEngine` を生成します。
    pub(crate) fn new(params: &ZstdParams) -> Self {
        let hash_log = params.hash_log.clamp(10, 22);
        let double_fast = params.strategy == ZstdStrategy::DoubleFast;
        let long_log = if double_fast {
            params.chain_log.clamp(10, 22)
        } else {
            0
        };
        let hash_size = 1usize << hash_log;
        let long_size = if double_fast { 1usize << long_log } else { 0 };
        Self {
            hash_table: vec![0u32; hash_size],
            long_table: vec![0u32; long_size],
            hash_log,
            long_log,
            min_match: params.min_match.clamp(4, 6),
            double_fast,
            base_offset: 1,
        }
    }

    /// テーブルと仮想座標オフセットを初期状態へリセットします。
    pub(crate) fn reset(&mut self) {
        self.hash_table.fill(0);
        self.long_table.fill(0);
        self.base_offset = 1;
    }

    /// 辞書プレフィックス先頭 `0..up_to` の位置をハッシュテーブルへ事前登録します。
    pub(crate) fn warm_up(&mut self, data: &[u8], up_to: usize) {
        let limit = up_to.min(data.len());
        for pos in 0..limit {
            self.insert_pos(data, pos);
        }
    }

    /// 履歴先頭から `drop_len` バイト破棄した際に仮想ベース座標を更新します。
    pub(crate) fn advance_base(&mut self, drop_len: usize) {
        self.base_offset = self.base_offset.saturating_add(drop_len);
        if self.base_offset >= REBASE_THRESHOLD {
            let delta = self.base_offset.saturating_sub(1) as u32;
            rebase_u32_table(&mut self.hash_table, delta);
            rebase_u32_table(&mut self.long_table, delta);
            self.base_offset = 1;
        }
    }

    #[inline]
    fn compute_short_hash(&self, data: &[u8], pos: usize) -> Option<usize> {
        if self.min_match >= 5 {
            hash_5bytes(data, pos, self.hash_log)
        } else {
            hash_4bytes(data, pos, self.hash_log)
        }
    }

    fn probe_table(
        table: &mut [u32],
        hash_opt: Option<usize>,
        cur_vpos: usize,
        min_vpos: usize,
        base_offset: usize,
    ) -> Option<usize> {
        let h = hash_opt?;
        let slot = table.get_mut(h)?;
        let prev = *slot as usize;
        *slot = cur_vpos as u32;
        if prev >= min_vpos && prev < cur_vpos {
            Some(prev.saturating_sub(base_offset))
        } else {
            None
        }
    }

    fn insert_pos(&mut self, data: &[u8], pos: usize) {
        let cur_vpos = self.base_offset.saturating_add(pos) as u32;
        if let Some(h) = self.compute_short_hash(data, pos) {
            if let Some(slot) = self.hash_table.get_mut(h) {
                *slot = cur_vpos;
            }
        }
        if self.double_fast {
            if let Some(lh) = hash_6bytes(data, pos, self.long_log) {
                if let Some(slot) = self.long_table.get_mut(lh) {
                    *slot = cur_vpos;
                }
            }
        }
    }

    /// `block_start` 以降の入力データを走査し、`literals_out` と `sequences_out` を生成します。
    pub(crate) fn find_matches(
        &mut self,
        data: &[u8],
        block_start: usize,
        window_size: usize,
        rep: &mut [u32; 3],
        literals_out: &mut Vec<u8>,
        sequences_out: &mut Vec<RawSequence>,
    ) {
        literals_out.clear();
        sequences_out.clear();
        let block_end = data.len();
        if block_end.saturating_sub(block_start) < 8 {
            if let Some(tail) = data.get(block_start..block_end) {
                literals_out.extend_from_slice(tail);
            }
            return;
        }

        let mut pos = block_start;
        let mut anchor = block_start;
        let min_m = usize::from(self.min_match);
        let search_limit = block_end.saturating_sub(6);

        while pos <= search_limit {
            let cur_vpos = self.base_offset.saturating_add(pos);
            let min_vpos = cur_vpos.saturating_sub(window_size).max(self.base_offset);
            let max_dist = pos.min(window_size);

            let mut best_cand: Option<(usize, usize)> = find_rep_match(
                data,
                pos,
                pos > anchor,
                4,
                max_dist,
                rep,
                block_end,
            );

            let short_h = self.compute_short_hash(data, pos);
            if let Some(cand_idx) = Self::probe_table(
                &mut self.hash_table,
                short_h,
                cur_vpos,
                min_vpos,
                self.base_offset,
            ) {
                let len = match_length(data, cand_idx, pos, block_end);
                if len >= min_m && best_cand.is_none_or(|(_, bl)| len > bl) {
                    best_cand = Some((pos.saturating_sub(cand_idx), len));
                }
            }

            if self.double_fast {
                let long_h = hash_6bytes(data, pos, self.long_log);
                if let Some(long_idx) = Self::probe_table(
                    &mut self.long_table,
                    long_h,
                    cur_vpos,
                    min_vpos,
                    self.base_offset,
                ) {
                    let len = match_length(data, long_idx, pos, block_end);
                    if len >= 4 && best_cand.is_none_or(|(_, bl)| len >= bl) {
                        best_cand = Some((pos.saturating_sub(long_idx), len));
                    }
                }
            }

            let Some((mut match_off, mut match_len)) = best_cand else {
                let next_pos = pos.saturating_add(1);
                if next_pos <= search_limit {
                    let next_max_dist = next_pos.min(window_size);
                    if let Some((rep_off, rep_len)) = find_rep_match(
                        data,
                        next_pos,
                        true,
                        4,
                        next_max_dist,
                        rep,
                        block_end,
                    ) {
                        pos = next_pos;
                        let lit_len = pos.saturating_sub(anchor);
                        if let Some(lits) = data.get(anchor..pos) {
                            literals_out.extend_from_slice(lits);
                        }
                        let off_code = encode_offset_and_update_rep(rep_off as u32, lit_len as u32, rep);
                        sequences_out.push(RawSequence {
                            lit_len: lit_len as u32,
                            offset_code: off_code,
                            match_len: rep_len as u32,
                        });
                        pos = pos.saturating_add(rep_len);
                        anchor = pos;
                        if pos > 2 && pos <= search_limit {
                            self.insert_pos(data, pos.saturating_sub(2));
                            self.insert_pos(data, pos.saturating_sub(1));
                        }
                        continue;
                    }
                }
                let step = 1usize.saturating_add(pos.saturating_sub(anchor) >> 6);
                pos = pos.saturating_add(step);
                continue;
            };

            // DoubleFast 時は pos + 1 でより長い一致があるか簡易先読みする
            if self.double_fast && match_len < 32 && pos.saturating_add(1) <= search_limit {
                let next_pos = pos.saturating_add(1);
                let next_vpos = self.base_offset.saturating_add(next_pos);
                let next_min_vpos = next_vpos.saturating_sub(window_size).max(self.base_offset);
                let next_lh = hash_6bytes(data, next_pos, self.long_log);
                if let Some(next_idx) = Self::probe_table(
                    &mut self.long_table,
                    next_lh,
                    next_vpos,
                    next_min_vpos,
                    self.base_offset,
                ) {
                    let next_len = match_length(data, next_idx, next_pos, block_end);
                    if next_len > match_len.saturating_add(1) {
                        pos = next_pos;
                        match_off = next_pos.saturating_sub(next_idx);
                        match_len = next_len;
                    }
                }
            }

            // 前方（anchor 方向）への後方延長
            let mut cand_idx = pos.saturating_sub(match_off);
            while pos > anchor && cand_idx > 0 {
                let p_prev = pos.saturating_sub(1);
                let c_prev = cand_idx.saturating_sub(1);
                if data.get(p_prev) != data.get(c_prev) {
                    break;
                }
                pos = p_prev;
                cand_idx = c_prev;
                match_len = match_len.saturating_add(1);
            }

            let lit_len = pos.saturating_sub(anchor);
            if let Some(lits) = data.get(anchor..pos) {
                literals_out.extend_from_slice(lits);
            }
            let off_code = encode_offset_and_update_rep(match_off as u32, lit_len as u32, rep);
            sequences_out.push(RawSequence {
                lit_len: lit_len as u32,
                offset_code: off_code,
                match_len: match_len as u32,
            });

            let match_end = pos.saturating_add(match_len);
            if match_end > 2 {
                let tail_start = match_end.saturating_sub(2).max(pos.saturating_add(1));
                for ins in tail_start..match_end.min(search_limit.saturating_add(1)) {
                    self.insert_pos(data, ins);
                }
            }
            pos = match_end;
            anchor = pos;
        }

        if anchor < block_end {
            if let Some(tail) = data.get(anchor..block_end) {
                literals_out.extend_from_slice(tail);
            }
        }
    }
}
