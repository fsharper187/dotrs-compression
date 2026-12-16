use alloc::vec;
use alloc::vec::Vec;

use super::enc_fast::{
    RawSequence, encode_offset_and_update_rep, find_rep_match, hash_4bytes, match_length,
    rebase_u32_table,
};
use super::params::{ZstdParams, ZstdStrategy};

const REBASE_THRESHOLD: usize = (u32::MAX as usize) / 2;

#[derive(Clone, Copy, Debug)]
struct MatchCandidate {
    offset: usize,
    len: usize,
    score: i32,
}

#[inline]
fn calc_match_score(len: usize, offset: usize, is_rep: bool) -> i32 {
    let off_bits = if is_rep {
        1i32
    } else {
        let code = 31u32.saturating_sub((offset as u32).saturating_add(3).leading_zeros());
        (code as i32).saturating_add(2)
    };
    (len as i32).saturating_mul(6).saturating_sub(off_bits)
}

/// Lv 5〜9 (`Greedy` / `Lazy` / `Lazy2`) 向けハッシュチェイン・遅延一致探索エンジン
#[derive(Clone, Debug)]
pub(crate) struct LazyMatchEngine {
    hash_table: Vec<u32>,
    chain_table: Vec<u32>,
    hash_log: u8,
    chain_mask: usize,
    search_depth: usize,
    min_match: u8,
    lazy_depth: u8,
    good_enough_len: usize,
    base_offset: usize,
    next_update_vpos: usize,
}

impl LazyMatchEngine {
    /// 指定された `ZstdParams` に基づき `LazyMatchEngine` を生成します。
    pub(crate) fn new(params: &ZstdParams) -> Self {
        let hash_log = params.hash_log.clamp(10, 22);
        let chain_log = params.chain_log.clamp(10, 22);
        let lazy_depth = match params.strategy {
            ZstdStrategy::Greedy => 0,
            ZstdStrategy::Lazy => 1,
            ZstdStrategy::Lazy2
            | ZstdStrategy::BtLazy2
            | ZstdStrategy::BtOpt
            | ZstdStrategy::BtUltra => 2,
            ZstdStrategy::Fast | ZstdStrategy::DoubleFast => 0,
        };
        let good_enough_len = if params.target_len > 0 {
            usize::from(params.target_len).clamp(64, 512)
        } else {
            128
        };
        let hash_size = 1usize << hash_log;
        let chain_size = 1usize << chain_log;
        Self {
            hash_table: vec![0u32; hash_size],
            chain_table: vec![0u32; chain_size],
            hash_log,
            chain_mask: chain_size.saturating_sub(1),
            search_depth: 1usize << params.search_log.clamp(1, 10),
            min_match: params.min_match.clamp(3, 6),
            lazy_depth,
            good_enough_len,
            base_offset: 1,
            next_update_vpos: 1,
        }
    }

    /// テーブルと仮想座標オフセットを初期状態へリセットします。
    pub(crate) fn reset(&mut self) {
        self.hash_table.fill(0);
        self.chain_table.fill(0);
        self.base_offset = 1;
        self.next_update_vpos = 1;
    }

    /// 履歴先頭から `drop_len` バイト破棄した際に仮想ベース座標を更新します。
    pub(crate) fn advance_base(&mut self, drop_len: usize) {
        self.base_offset = self.base_offset.saturating_add(drop_len);
        self.next_update_vpos = self.next_update_vpos.max(self.base_offset);
        if self.base_offset >= REBASE_THRESHOLD {
            let delta = self.base_offset.saturating_sub(1) as u32;
            rebase_u32_table(&mut self.hash_table, delta);
            rebase_u32_table(&mut self.chain_table, delta);
            self.next_update_vpos = self.next_update_vpos.saturating_sub(delta as usize).max(1);
            self.base_offset = 1;
        }
    }

    fn insert_up_to(&mut self, data: &[u8], target_idx: usize) {
        let target_vpos = self.base_offset.saturating_add(target_idx);
        while self.next_update_vpos <= target_vpos {
            let idx = self.next_update_vpos.saturating_sub(self.base_offset);
            if let Some(h) = hash_4bytes(data, idx, self.hash_log) {
                let prev = if let Some(slot) = self.hash_table.get_mut(h) {
                    let old = *slot;
                    *slot = self.next_update_vpos as u32;
                    old
                } else {
                    0
                };
                if let Some(cslot) = self.chain_table.get_mut(self.next_update_vpos & self.chain_mask)
                {
                    *cslot = prev;
                }
            }
            self.next_update_vpos = self.next_update_vpos.saturating_add(1);
        }
    }

    fn search_best_at(
        &mut self,
        data: &[u8],
        pos: usize,
        lit_len_nonzero: bool,
        window_size: usize,
        rep: &[u32; 3],
        block_end: usize,
    ) -> Option<MatchCandidate> {
        self.insert_up_to(data, pos);
        let cur_vpos = self.base_offset.saturating_add(pos);
        let min_vpos = cur_vpos.saturating_sub(window_size).max(self.base_offset);
        let max_dist = pos.min(window_size);
        let rep_min = if self.min_match <= 3 { 3 } else { 4 };

        let mut best: Option<MatchCandidate> = None;
        if let Some((rep_off, rep_len)) =
            find_rep_match(data, pos, lit_len_nonzero, rep_min, max_dist, rep, block_end)
        {
            best = Some(MatchCandidate {
                offset: rep_off,
                len: rep_len,
                score: calc_match_score(rep_len, rep_off, true),
            });
        }

        let Some(h) = hash_4bytes(data, pos, self.hash_log) else {
            return best;
        };
        let first_vpos = self.hash_table.get(h).copied().unwrap_or(0) as usize;
        // 自分自身の位置が先頭に入っているので 1 段進める
        let mut cand_vpos = if first_vpos == cur_vpos {
            self.chain_table
                .get(cur_vpos & self.chain_mask)
                .copied()
                .unwrap_or(0) as usize
        } else {
            first_vpos
        };

        let min_chain_len = usize::from(self.min_match).max(4);
        let mut steps = 0usize;
        while cand_vpos >= min_vpos && cand_vpos < cur_vpos && steps < self.search_depth {
            let cand_idx = cand_vpos.saturating_sub(self.base_offset);
            let cur_best_len = best.map_or(0, |b| b.len);
            // 先読み1バイトで短い一致を高速枝刈り
            let skip_probe = cur_best_len >= min_chain_len
                && pos.saturating_add(cur_best_len) < block_end
                && data.get(cand_idx.saturating_add(cur_best_len))
                    != data.get(pos.saturating_add(cur_best_len));

            if !skip_probe {
                let len = match_length(data, cand_idx, pos, block_end);
                if len >= min_chain_len {
                    let off = pos.saturating_sub(cand_idx);
                    let score = calc_match_score(len, off, false);
                    if best.is_none_or(|b| score > b.score) {
                        best = Some(MatchCandidate {
                            offset: off,
                            len,
                            score,
                        });
                        if len >= self.good_enough_len {
                            break;
                        }
                    }
                }
            }

            let next_vpos = self
                .chain_table
                .get(cand_vpos & self.chain_mask)
                .copied()
                .unwrap_or(0) as usize;
            if next_vpos >= cand_vpos {
                break;
            }
            cand_vpos = next_vpos;
            steps = steps.saturating_add(1);
        }

        best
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
        let search_limit = block_end.saturating_sub(4);

        while pos <= search_limit {
            let Some(mut chosen) =
                self.search_best_at(data, pos, pos > anchor, window_size, rep, block_end)
            else {
                pos = pos.saturating_add(1);
                continue;
            };

            // Lazy / Lazy2 遅延評価ループ
            if self.lazy_depth >= 1 && chosen.len < self.good_enough_len {
                loop {
                    let next_pos = pos.saturating_add(1);
                    if next_pos > search_limit {
                        break;
                    }
                    if let Some(cand1) =
                        self.search_best_at(data, next_pos, true, window_size, rep, block_end)
                    {
                        if cand1.score > chosen.score.saturating_add(6) {
                            pos = next_pos;
                            chosen = cand1;
                            if chosen.len >= self.good_enough_len {
                                break;
                            }
                            continue;
                        }
                    }

                    if self.lazy_depth >= 2 {
                        let next2_pos = pos.saturating_add(2);
                        if next2_pos <= search_limit {
                            if let Some(cand2) = self.search_best_at(
                                data,
                                next2_pos,
                                true,
                                window_size,
                                rep,
                                block_end,
                            ) {
                                if cand2.score > chosen.score.saturating_add(12) {
                                    pos = next2_pos;
                                    chosen = cand2;
                                    if chosen.len >= self.good_enough_len {
                                        break;
                                    }
                                    continue;
                                }
                            }
                        }
                    }
                    break;
                }
            }

            // 前方（anchor 方向）への後方延長
            let mut match_len = chosen.len;
            let mut cand_idx = pos.saturating_sub(chosen.offset);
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
            let off_code = encode_offset_and_update_rep(chosen.offset as u32, lit_len as u32, rep);
            sequences_out.push(RawSequence {
                lit_len: lit_len as u32,
                offset_code: off_code,
                match_len: match_len as u32,
            });

            let match_end = pos.saturating_add(match_len);
            let insert_end = match_end.saturating_sub(1).min(search_limit);
            if insert_end > pos {
                self.insert_up_to(data, insert_end);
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
