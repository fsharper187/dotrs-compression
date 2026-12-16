use alloc::vec;
use alloc::vec::Vec;

use super::enc_fast::{
    RawSequence, encode_offset_and_update_rep, find_rep_match, hash_4bytes, match_length,
    rebase_u32_table,
};

const PRIME3BYTES: u32 = 506_832_829;
const REBASE_THRESHOLD: usize = (u32::MAX as usize) / 2;
const BT_SUFFICIENT_LEN: usize = 256;
const GOOD_ENOUGH_LEN: usize = 256;

/// 二分木マッチファインダが返す一致候補（オフセット・一致長）
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct BtMatch {
    pub(crate) offset: u32,
    pub(crate) length: u32,
}

#[inline]
fn hash_3bytes(data: &[u8], pos: usize, hash_log: u8) -> Option<usize> {
    let slice = data.get(pos..pos.saturating_add(3))?;
    let &[b0, b1, b2] = slice else {
        return None;
    };
    let v = u32::from(b0) | (u32::from(b1) << 8) | (u32::from(b2) << 16);
    let shift = 32u8.saturating_sub(hash_log.clamp(1, 30));
    Some((v.wrapping_mul(PRIME3BYTES) >> shift) as usize)
}

#[inline]
fn calc_bt_score(len: usize, offset: usize, is_rep: bool) -> i32 {
    let off_bits = if is_rep {
        1i32
    } else {
        let code = 31u32.saturating_sub((offset as u32).saturating_add(3).leading_zeros());
        (code as i32).saturating_add(2)
    };
    (len as i32).saturating_mul(6).saturating_sub(off_bits)
}

/// Lv 10〜22 向けの有界深さ非再帰二分探索木マッチファインダ
#[derive(Clone, Debug)]
pub(crate) struct BinaryTreeFinder {
    hash_table: Vec<u32>,
    bt_left: Vec<u32>,
    bt_right: Vec<u32>,
    bt_mask: usize,
    hash_log: u8,
    window_size: usize,
    max_depth: u32,
    min_match: usize,
    base_offset: usize,
    next_update_vpos: usize,
}

impl BinaryTreeFinder {
    /// 指定パラメータで `BinaryTreeFinder` を構築します。
    pub(crate) fn create(
        window_log: u8,
        hash_log: u8,
        chain_log: u8,
        search_depth: u32,
        min_match: usize,
    ) -> Self {
        let wlog = window_log.clamp(10, 30);
        let hlog = hash_log.clamp(10, 22);
        let clog = chain_log.clamp(10, 22);
        let window_size = 1usize.checked_shl(u32::from(wlog)).unwrap_or(1 << 23);
        let hash_size = 1usize << hlog;
        let bt_size = 1usize << clog;
        Self {
            hash_table: vec![0u32; hash_size],
            bt_left: vec![0u32; bt_size],
            bt_right: vec![0u32; bt_size],
            bt_mask: bt_size.saturating_sub(1),
            hash_log: hlog,
            window_size,
            max_depth: search_depth.max(1),
            min_match: min_match.clamp(3, 6),
            base_offset: 1,
            next_update_vpos: 1,
        }
    }

    /// 内部のハッシュテーブル・二分木ノードおよび仮想座標を初期状態へリセットします。
    pub(crate) fn reset(&mut self) {
        self.hash_table.fill(0);
        self.bt_left.fill(0);
        self.bt_right.fill(0);
        self.base_offset = 1;
        self.next_update_vpos = 1;
    }

    /// 履歴先頭から `drop_len` バイト破棄した際に仮想ベース座標を更新・リベースします。
    pub(crate) fn advance_base(&mut self, drop_len: usize) {
        self.base_offset = self.base_offset.saturating_add(drop_len);
        self.next_update_vpos = self.next_update_vpos.max(self.base_offset);
        if self.base_offset >= REBASE_THRESHOLD {
            let delta = self.base_offset.saturating_sub(1) as u32;
            rebase_u32_table(&mut self.hash_table, delta);
            rebase_u32_table(&mut self.bt_left, delta);
            rebase_u32_table(&mut self.bt_right, delta);
            self.next_update_vpos = self.next_update_vpos.saturating_sub(delta as usize).max(1);
            self.base_offset = 1;
        }
    }

    /// 設定されている最大ウィンドウサイズを返します。
    pub(crate) const fn window_size(&self) -> usize {
        self.window_size
    }

    #[inline]
    fn compute_hash(&self, src: &[u8], pos: usize) -> Option<usize> {
        if self.min_match <= 3 {
            hash_3bytes(src, pos, self.hash_log)
        } else {
            hash_4bytes(src, pos, self.hash_log)
        }
    }

    #[inline]
    fn write_bt_link(&mut self, link: (usize, bool), value: u32) {
        let (slot, is_right) = link;
        let target = if is_right {
            self.bt_right.get_mut(slot)
        } else {
            self.bt_left.get_mut(slot)
        };
        if let Some(cell) = target {
            *cell = value;
        }
    }

    /// `target_idx` まで未挿入のすべての位置を二分木へ順に登録します。
    pub(crate) fn insert_up_to(&mut self, src: &[u8], target_idx: usize) {
        let target_vpos = self.base_offset.saturating_add(target_idx);
        while self.next_update_vpos <= target_vpos {
            let idx = self.next_update_vpos.saturating_sub(self.base_offset);
            self.insert_only(src, idx);
        }
    }

    /// 位置 `pos` を二分木へ登録のみ行い、一致探索結果は収集しません。
    pub(crate) fn insert_only(&mut self, src: &[u8], pos: usize) {
        self.insert_internal(src, pos, None);
    }

    /// 位置 `pos` を二分木へ登録しつつ、`min_match` 以上かつ最長更新ごとの一致を `matches_out` へ昇順格納します。
    pub(crate) fn insert_and_find_matches(
        &mut self,
        src: &[u8],
        pos: usize,
        matches_out: &mut Vec<BtMatch>,
    ) {
        matches_out.clear();
        self.insert_internal(src, pos, Some(matches_out));
    }

    fn insert_internal(
        &mut self,
        src: &[u8],
        pos: usize,
        mut matches_out: Option<&mut Vec<BtMatch>>,
    ) {
        let cur_vpos = self.base_offset.saturating_add(pos);
        if cur_vpos < self.next_update_vpos {
            return;
        }
        self.next_update_vpos = cur_vpos.saturating_add(1);

        let Some(h) = self.compute_hash(src, pos) else {
            return;
        };
        let Some(h_slot) = self.hash_table.get_mut(h) else {
            return;
        };
        let mut cand_vpos = *h_slot as usize;
        *h_slot = cur_vpos as u32;

        let cur_slot = cur_vpos & self.bt_mask;
        let bt_size = self.bt_mask.saturating_add(1);
        let min_vpos = cur_vpos.saturating_sub(self.window_size).max(self.base_offset);

        let mut smaller_link = (cur_slot, false);
        let mut larger_link = (cur_slot, true);
        let mut common_smaller = 0usize;
        let mut common_larger = 0usize;
        let mut best_len = 0usize;
        let mut prev_cand_vpos = cur_vpos;
        let src_end = src.len();

        let depth_limit = if matches_out.is_some() {
            self.max_depth
        } else {
            self.max_depth.min(16)
        };

        for _ in 0..depth_limit {
            if cand_vpos == 0
                || cand_vpos < min_vpos
                || cand_vpos >= cur_vpos
                || cur_vpos.saturating_sub(cand_vpos) >= bt_size
                || cand_vpos >= prev_cand_vpos
            {
                break;
            }
            let cand_slot = cand_vpos & self.bt_mask;
            if cand_slot == cur_slot {
                break;
            }
            prev_cand_vpos = cand_vpos;

            let cand_idx = cand_vpos.saturating_sub(self.base_offset);
            let base_common = common_smaller.min(common_larger);
            let match_len = if src.get(cand_idx.saturating_add(base_common))
                == src.get(pos.saturating_add(base_common))
            {
                let extra = match_length(
                    src,
                    cand_idx.saturating_add(base_common),
                    pos.saturating_add(base_common),
                    src_end,
                );
                base_common.saturating_add(extra)
            } else {
                base_common
            };

            if match_len >= self.min_match && match_len > best_len {
                best_len = match_len;
                if let Some(out) = matches_out.as_deref_mut() {
                    out.push(BtMatch {
                        offset: cur_vpos.saturating_sub(cand_vpos) as u32,
                        length: match_len as u32,
                    });
                }
                if pos.saturating_add(match_len) >= src_end || match_len >= BT_SUFFICIENT_LEN {
                    let c_left = self.bt_left.get(cand_slot).copied().unwrap_or(0);
                    let c_right = self.bt_right.get(cand_slot).copied().unwrap_or(0);
                    self.write_bt_link(smaller_link, c_left);
                    self.write_bt_link(larger_link, c_right);
                    return;
                }
            }

            let c_byte = src
                .get(cand_idx.saturating_add(match_len))
                .copied()
                .unwrap_or(0);
            let p_byte = src.get(pos.saturating_add(match_len)).copied().unwrap_or(0);
            if c_byte < p_byte {
                self.write_bt_link(smaller_link, cand_vpos as u32);
                smaller_link = (cand_slot, true);
                common_smaller = match_len;
                cand_vpos = self.bt_right.get(cand_slot).copied().unwrap_or(0) as usize;
            } else {
                self.write_bt_link(larger_link, cand_vpos as u32);
                larger_link = (cand_slot, false);
                common_larger = match_len;
                cand_vpos = self.bt_left.get(cand_slot).copied().unwrap_or(0) as usize;
            }
        }

        self.write_bt_link(smaller_link, 0);
        self.write_bt_link(larger_link, 0);
    }
}

#[allow(clippy::too_many_arguments)]
fn search_best_bt_at(
    finder: &mut BinaryTreeFinder,
    src: &[u8],
    pos: usize,
    lit_len_nonzero: bool,
    window_size: usize,
    rep: &[u32; 3],
    block_end: usize,
    matches_buf: &mut Vec<BtMatch>,
) -> Option<(usize, usize, i32)> {
    if pos > 0 {
        finder.insert_up_to(src, pos.saturating_sub(1));
    }
    finder.insert_and_find_matches(src, pos, matches_buf);

    let max_dist = pos.min(window_size);
    let mut best: Option<(usize, usize, i32)> = None;
    if let Some((rep_off, rep_len)) = find_rep_match(
        src,
        pos,
        lit_len_nonzero,
        finder.min_match,
        max_dist,
        rep,
        block_end,
    ) {
        let score = calc_bt_score(rep_len, rep_off, true);
        if score > 0 {
            best = Some((rep_off, rep_len, score));
        }
    }

    for m in matches_buf.iter() {
        let off = m.offset as usize;
        let len = m.length as usize;
        let score = calc_bt_score(len, off, false);
        if score > 0 && best.is_none_or(|(_, _, bs)| score > bs) {
            best = Some((off, len, score));
        }
    }

    best
}

/// Lv 10〜12 (`BtLazy2`) 向けに二分木＋2 段遅延評価で 1 ブロック分の一致列を生成します。
pub(crate) fn compress_block_bt_lazy2(
    finder: &mut BinaryTreeFinder,
    src: &[u8],
    block_start: usize,
    rep: &mut [u32; 3],
    literals_out: &mut Vec<u8>,
    seq_out: &mut Vec<RawSequence>,
) {
    literals_out.clear();
    seq_out.clear();
    let block_end = src.len();
    if block_end.saturating_sub(block_start) < 8 {
        if let Some(tail) = src.get(block_start..block_end) {
            literals_out.extend_from_slice(tail);
        }
        return;
    }

    let window_size = finder.window_size();
    let search_limit = block_end.saturating_sub(finder.min_match);
    let mut matches_buf = Vec::with_capacity(64);
    let mut pos = block_start;
    let mut anchor = block_start;

    while pos <= search_limit {
        let Some((mut best_off, mut best_len, mut best_score)) = search_best_bt_at(
            finder,
            src,
            pos,
            pos > anchor,
            window_size,
            rep,
            block_end,
            &mut matches_buf,
        ) else {
            pos = pos.saturating_add(1);
            continue;
        };

        if best_len < GOOD_ENOUGH_LEN {
            loop {
                let next_pos = pos.saturating_add(1);
                if next_pos > search_limit {
                    break;
                }
                if let Some((off1, len1, sc1)) = search_best_bt_at(
                    finder,
                    src,
                    next_pos,
                    true,
                    window_size,
                    rep,
                    block_end,
                    &mut matches_buf,
                ) {
                    if sc1 > best_score.saturating_add(6) {
                        pos = next_pos;
                        best_off = off1;
                        best_len = len1;
                        best_score = sc1;
                        if best_len >= GOOD_ENOUGH_LEN {
                            break;
                        }
                        continue;
                    }
                }

                let next2_pos = pos.saturating_add(2);
                if next2_pos <= search_limit {
                    if let Some((off2, len2, sc2)) = search_best_bt_at(
                        finder,
                        src,
                        next2_pos,
                        true,
                        window_size,
                        rep,
                        block_end,
                        &mut matches_buf,
                    ) {
                        if sc2 > best_score.saturating_add(12) {
                            pos = next2_pos;
                            best_off = off2;
                            best_len = len2;
                            best_score = sc2;
                            if best_len >= GOOD_ENOUGH_LEN {
                                break;
                            }
                            continue;
                        }
                    }
                }
                break;
            }
        }

        let mut cand_idx = pos.saturating_sub(best_off);
        while pos > anchor && cand_idx > 0 {
            let p_prev = pos.saturating_sub(1);
            let c_prev = cand_idx.saturating_sub(1);
            if src.get(p_prev) != src.get(c_prev) {
                break;
            }
            pos = p_prev;
            cand_idx = c_prev;
            best_len = best_len.saturating_add(1);
        }

        let lit_len = pos.saturating_sub(anchor);
        if let Some(lits) = src.get(anchor..pos) {
            literals_out.extend_from_slice(lits);
        }
        let off_code = encode_offset_and_update_rep(best_off as u32, lit_len as u32, rep);
        seq_out.push(RawSequence {
            lit_len: lit_len as u32,
            offset_code: off_code,
            match_len: best_len as u32,
        });

        let match_end = pos.saturating_add(best_len);
        let insert_end = match_end.saturating_sub(1).min(search_limit);
        if insert_end > pos {
            finder.insert_up_to(src, insert_end);
        }
        pos = match_end;
        anchor = pos;
    }

    if anchor < block_end {
        if let Some(tail) = src.get(anchor..block_end) {
            literals_out.extend_from_slice(tail);
        }
    }
}
