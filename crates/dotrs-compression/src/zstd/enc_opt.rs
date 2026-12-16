use alloc::vec::Vec;

use super::enc_bt::{BinaryTreeFinder, BtMatch, compress_block_bt_lazy2};
use super::enc_fast::{
    FastMatchEngine, RawSequence, encode_offset_and_update_rep, match_length,
};
use super::enc_lazy::LazyMatchEngine;
use super::params::{ZstdParams, ZstdStrategy};
use super::tables::{
    LL_DEFAULT_DIST, ML_DEFAULT_DIST, OF_DEFAULT_DIST, encode_ll_code, encode_ml_code,
    encode_of_code,
};

const PRICE_ONE: u32 = 256;
const OPT_CHUNK_BT_OPT: usize = 4096;
const OPT_CHUNK_BT_ULTRA: usize = 8192;
const BT_OPT_SUFFICIENT_LEN: usize = 128;

const LOG2_LUT: [u16; 17] = [
    0, 22, 44, 63, 82, 100, 118, 134, 150, 165, 179, 193, 207, 220, 232, 244, 256,
];

#[inline]
fn log2_fp256(x: u32) -> u32 {
    if x <= 1 {
        return 0;
    }
    let msb = 31u32.saturating_sub(x.leading_zeros());
    let frac8 = if msb >= 8 {
        (x >> msb.saturating_sub(8)) & 0xFF
    } else {
        (x << 8u32.saturating_sub(msb)) & 0xFF
    };
    let idx = (frac8 >> 4) as usize;
    let rem = frac8 & 15;
    let v0 = u32::from(LOG2_LUT.get(idx).copied().unwrap_or(0));
    let v1 = u32::from(LOG2_LUT.get(idx.saturating_add(1)).copied().unwrap_or(256));
    let interp = v0.saturating_add((v1.saturating_sub(v0).saturating_mul(rem)) >> 4);
    (msb << 8).saturating_add(interp)
}

#[derive(Clone, Copy, Debug)]
struct OptNode {
    price: u32,
    mlen: u32,
    off_code: u32,
    rep: [u32; 3],
    lit_run: u32,
}

impl OptNode {
    const INF: Self = Self {
        price: u32::MAX,
        mlen: 0,
        off_code: 0,
        rep: [1, 4, 8],
        lit_run: 0,
    };
}

/// 1/256 bit 固定小数点単位でリテラル・シーケンスの符号化コストを評価する価格モデル
#[derive(Clone, Debug)]
pub(crate) struct PriceModel {
    lit_cost: [u32; 256],
    ll_cost: [u32; 36],
    of_cost: [u32; 32],
    ml_cost: [u32; 53],
    base_lit_bits: u32,
}

fn fill_default_cost<const N: usize>(dist: &[i16], log_bits: u32) -> [u32; N] {
    let mut out = [log_bits.saturating_mul(PRICE_ONE); N];
    let base = log_bits.saturating_mul(PRICE_ONE);
    for (dst, &w) in out.iter_mut().zip(dist.iter()) {
        let count = if w <= 0 { 1u32 } else { w as u32 };
        *dst = base.saturating_sub(log2_fp256(count)).max(PRICE_ONE / 2);
    }
    out
}

fn build_freq_cost<const N: usize>(
    freq: &[u32; N],
    fallback: &[u32; N],
    min_unseen: u32,
) -> ([u32; N], u32) {
    let mut raw_sum = 0u64;
    let mut non_zero = 0u32;
    for &c in freq.iter() {
        if c > 0 {
            raw_sum = raw_sum.saturating_add(u64::from(c));
            non_zero = non_zero.saturating_add(1);
        }
    }
    if raw_sum == 0 {
        return (*fallback, 8 * PRICE_ONE);
    }
    let mut out = *fallback;
    if non_zero == 1 {
        for (dst, &c) in out.iter_mut().zip(freq.iter()) {
            *dst = if c > 0 { PRICE_ONE / 4 } else { 10 * PRICE_ONE };
        }
        return (out, PRICE_ONE / 2);
    }
    let total = raw_sum
        .saturating_add(u64::from(non_zero))
        .min(u64::from(u32::MAX)) as u32;
    let total_log = log2_fp256(total.max(1));
    for (dst, &c) in out.iter_mut().zip(freq.iter()) {
        *dst = if c > 0 {
            total_log
                .saturating_sub(log2_fp256(c.saturating_add(1)))
                .clamp(PRICE_ONE / 2, 12 * PRICE_ONE)
        } else {
            total_log.clamp(min_unseen, 12 * PRICE_ONE)
        };
    }
    (out, total_log.clamp(6 * PRICE_ONE, 10 * PRICE_ONE))
}

impl PriceModel {
    /// RFC 8878 Predefined 分布に基づく初期価格モデルを構築します。
    pub(crate) fn default_model() -> Self {
        Self {
            lit_cost: [8 * PRICE_ONE; 256],
            ll_cost: fill_default_cost(&LL_DEFAULT_DIST, 6),
            of_cost: fill_default_cost(&OF_DEFAULT_DIST, 5),
            ml_cost: fill_default_cost(&ML_DEFAULT_DIST, 6),
            base_lit_bits: 8 * PRICE_ONE,
        }
    }

    /// 観測されたブロック内シンボル頻度から Shannon エントロピー近似の価格モデルを構築します。
    pub(crate) fn from_frequencies(
        lit_freq: &[u32; 256],
        ll_freq: &[u32; 36],
        of_freq: &[u32; 32],
        ml_freq: &[u32; 53],
    ) -> Self {
        let defaults = Self::default_model();
        let (lit_cost, base_lit_bits) =
            build_freq_cost(lit_freq, &defaults.lit_cost, 8 * PRICE_ONE);
        let (ll_cost, _) = build_freq_cost(ll_freq, &defaults.ll_cost, 6 * PRICE_ONE);
        let (of_cost, _) = build_freq_cost(of_freq, &defaults.of_cost, 6 * PRICE_ONE);
        let (ml_cost, _) = build_freq_cost(ml_freq, &defaults.ml_cost, 6 * PRICE_ONE);
        Self {
            lit_cost,
            ll_cost,
            of_cost,
            ml_cost,
            base_lit_bits,
        }
    }

    /// 1 バイトのリテラル符号化推定コスト（1/256 bit 単位）を返します。
    #[inline]
    pub(crate) fn literal_price(&self, byte: u8) -> u32 {
        self.lit_cost
            .get(usize::from(byte))
            .copied()
            .unwrap_or(self.base_lit_bits)
    }

    /// `ml` に依存しないシーケンス固定コスト（`ll` と `offset_code` 及び追加ビット）を返します。
    #[inline]
    pub(crate) fn fixed_seq_cost(&self, ll: u32, offset_code: u32) -> u32 {
        let (ll_code, _, ll_extra) = encode_ll_code(ll);
        let (of_code, _, of_extra) = encode_of_code(offset_code);
        let ll_c = self.ll_cost.get(usize::from(ll_code)).copied().unwrap_or(8 * PRICE_ONE);
        let of_c = self.of_cost.get(usize::from(of_code)).copied().unwrap_or(8 * PRICE_ONE);
        let extra = u32::from(ll_extra).saturating_add(u32::from(of_extra));
        ll_c.saturating_add(of_c).saturating_add(extra.saturating_mul(PRICE_ONE))
    }

    /// 一致長 `ml`（`>= 3`）に対応する符号化コスト（1/256 bit 単位）を返します。
    #[inline]
    pub(crate) fn ml_price(&self, ml: usize) -> u32 {
        let (ml_code, ml_extra) = if ml < 35 {
            (ml.saturating_sub(3) as u8, 0u8)
        } else {
            let (c, _, e) = encode_ml_code(ml as u32);
            (c, e)
        };
        let ml_c = self.ml_cost.get(usize::from(ml_code)).copied().unwrap_or(8 * PRICE_ONE);
        ml_c.saturating_add(u32::from(ml_extra).saturating_mul(PRICE_ONE))
    }
}

enum TraceSink<'a> {
    Emit {
        literals_out: &'a mut Vec<u8>,
        seq_out: &'a mut Vec<RawSequence>,
    },
    Stats {
        lit_freq: &'a mut [u32; 256],
        ll_freq: &'a mut [u32; 36],
        of_freq: &'a mut [u32; 32],
        ml_freq: &'a mut [u32; 53],
    },
}

/// Lv 13〜22 (`BtOpt` / `BtUltra`) 向けのチャンク単位前進・後退 DP 最適パーサ
#[derive(Clone, Debug)]
pub(crate) struct OptimalParser {
    nodes: Vec<OptNode>,
    matches_buf: Vec<BtMatch>,
    cached_matches: Vec<BtMatch>,
    cached_ranges: Vec<(u32, u16)>,
    rev_seqs_buf: Vec<(usize, u32, u32, u32)>,
    price_model: PriceModel,
    chunk_limit: usize,
    passes: u8,
}

impl OptimalParser {
    /// `BtOpt`（`ultra = false`、1 パス・4 KiB チャンク）または `BtUltra`（`ultra = true`、2 パス・8 KiB チャンク）を生成します。
    pub(crate) fn new(ultra: bool) -> Self {
        let chunk_limit = if ultra {
            OPT_CHUNK_BT_ULTRA
        } else {
            OPT_CHUNK_BT_OPT
        };
        Self {
            nodes: Vec::with_capacity(chunk_limit.saturating_add(1)),
            matches_buf: Vec::with_capacity(64),
            cached_matches: Vec::new(),
            cached_ranges: Vec::new(),
            rev_seqs_buf: Vec::with_capacity(256),
            price_model: PriceModel::default_model(),
            chunk_limit,
            passes: if ultra { 2 } else { 1 },
        }
    }

    fn relax_match_range(
        &mut self,
        cur: usize,
        cur_node: &OptNode,
        start_ml: usize,
        max_ml: usize,
        raw_offset: u32,
    ) {
        let mut trial_rep = cur_node.rep;
        let off_code = encode_offset_and_update_rep(raw_offset, cur_node.lit_run, &mut trial_rep);
        let base_price = cur_node
            .price
            .saturating_add(self.price_model.fixed_seq_cost(cur_node.lit_run, off_code));
        let mut ml = start_ml;
        while ml <= max_ml {
            let new_price = base_price.saturating_add(self.price_model.ml_price(ml));
            if let Some(target) = self.nodes.get_mut(cur.saturating_add(ml)) {
                if new_price < target.price {
                    *target = OptNode {
                        price: new_price,
                        mlen: ml as u32,
                        off_code,
                        rep: trial_rep,
                        lit_run: 0,
                    };
                }
            }
            let step = if ml < 6 { 1 } else if ml < 24 { 3 } else if ml < 96 { 8 } else { 32 };
            let next_ml = ml.saturating_add(step);
            ml = if ml < max_ml && next_ml > max_ml { max_ml } else { next_ml };
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn run_chunk_dp(
        &mut self,
        finder: &mut BinaryTreeFinder,
        src: &[u8],
        block_start: usize,
        chunk_start: usize,
        chunk_end: usize,
        rep: &mut [u32; 3],
        carry_lit: &mut u32,
        record_cache: bool,
        use_cache: bool,
        sink: &mut TraceSink<'_>,
    ) {
        let chunk_len = chunk_end.saturating_sub(chunk_start);
        if chunk_len == 0 {
            return;
        }
        let min_match = 3usize;
        let window_size = finder.window_size();

        self.nodes.clear();
        self.nodes.resize(chunk_len.saturating_add(1), OptNode::INF);
        if let Some(n0) = self.nodes.get_mut(0) {
            n0.price = 0;
            n0.rep = *rep;
            n0.lit_run = *carry_lit;
        }

        let mut cur = 0usize;
        while cur < chunk_len {
            let Some(&cur_node) = self.nodes.get(cur) else {
                break;
            };
            if cur_node.price == u32::MAX {
                cur = cur.saturating_add(1);
                continue;
            }

            let abs_pos = chunk_start.saturating_add(cur);
            if let Some(&lit_b) = src.get(abs_pos) {
                let lit_price = cur_node.price.saturating_add(self.price_model.literal_price(lit_b));
                if let Some(next_node) = self.nodes.get_mut(cur.saturating_add(1)) {
                    if lit_price < next_node.price {
                        *next_node = OptNode {
                            price: lit_price,
                            mlen: 0,
                            off_code: 0,
                            rep: cur_node.rep,
                            lit_run: cur_node.lit_run.saturating_add(1),
                        };
                    }
                }
            }

            let rem_chunk = chunk_len.saturating_sub(cur);
            if rem_chunk < min_match {
                if !use_cache {
                    finder.insert_only(src, abs_pos);
                }
                cur = cur.saturating_add(1);
                continue;
            }

            let mut long_jump: Option<(u32, usize)> = None;
            let max_dist = abs_pos.min(window_size);
            let [r0, r1, r2] = cur_node.rep;
            let rep_cands = if cur_node.lit_run > 0 {
                [r0, r1, r2]
            } else {
                let r0_m1 = if r0 > 1 { r0.saturating_sub(1) } else { 0 };
                [r1, r2, r0_m1]
            };

            for off_u32 in rep_cands {
                let off = off_u32 as usize;
                if off == 0 || off > max_dist || off > abs_pos {
                    continue;
                }
                let cand_idx = abs_pos.saturating_sub(off);
                let max_ml = match_length(src, cand_idx, abs_pos, chunk_end).min(rem_chunk);
                if max_ml >= min_match {
                    if max_ml >= BT_OPT_SUFFICIENT_LEN
                        && long_jump.is_none_or(|(_, jl)| max_ml > jl)
                    {
                        long_jump = Some((off_u32, max_ml));
                    }
                    self.relax_match_range(cur, &cur_node, min_match, max_ml, off_u32);
                }
            }

            if use_cache {
                let rel = abs_pos.saturating_sub(block_start);
                let (c_start, c_len) = self.cached_ranges.get(rel).copied().unwrap_or((0, 0));
                let s = c_start as usize;
                let e = s.saturating_add(usize::from(c_len));
                self.matches_buf.clear();
                if let Some(slice) = self.cached_matches.get(s..e) {
                    self.matches_buf.extend_from_slice(slice);
                }
            } else {
                finder.insert_and_find_matches(src, abs_pos, &mut self.matches_buf);
                if record_cache {
                    let rel = abs_pos.saturating_sub(block_start);
                    let start = self.cached_matches.len() as u32;
                    let take = self.matches_buf.len().min(usize::from(u16::MAX));
                    if let Some(slice) = self.matches_buf.get(..take) {
                        self.cached_matches.extend_from_slice(slice);
                    }
                    if let Some(slot) = self.cached_ranges.get_mut(rel) {
                        *slot = (start, take as u16);
                    }
                }
            }

            let mut prev_len = 0usize;
            let mut prev_off = u32::MAX;
            let match_count = self.matches_buf.len();
            for idx in 0..match_count {
                let Some(&m) = self.matches_buf.get(idx) else {
                    break;
                };
                let max_ml = (m.length as usize).min(rem_chunk);
                if max_ml < min_match {
                    continue;
                }
                if max_ml >= BT_OPT_SUFFICIENT_LEN
                    && long_jump.is_none_or(|(_, jl)| max_ml > jl)
                {
                    long_jump = Some((m.offset, max_ml));
                }
                let start_ml = if m.offset < prev_off {
                    min_match
                } else {
                    prev_len.saturating_add(1).max(min_match)
                };
                if start_ml <= max_ml {
                    self.relax_match_range(cur, &cur_node, start_ml, max_ml, m.offset);
                }
                prev_len = prev_len.max(max_ml);
                prev_off = prev_off.min(m.offset);
            }

            if let Some((_, jump_len)) = long_jump {
                if !use_cache && jump_len > 1 {
                    let end_ins = abs_pos.saturating_add(jump_len.saturating_sub(1));
                    finder.insert_up_to(src, end_ins);
                }
                cur = cur.saturating_add(jump_len);
            } else {
                cur = cur.saturating_add(1);
            }
        }

        self.trace_chunk(src, chunk_start, chunk_len, rep, carry_lit, sink);
    }

    fn trace_chunk(
        &mut self,
        src: &[u8],
        chunk_start: usize,
        chunk_len: usize,
        rep: &mut [u32; 3],
        carry_lit: &mut u32,
        sink: &mut TraceSink<'_>,
    ) {
        self.rev_seqs_buf.clear();
        let mut pos = chunk_len;
        while pos > 0 {
            let Some(&node) = self.nodes.get(pos) else {
                break;
            };
            if node.mlen == 0 {
                pos = pos.saturating_sub(1);
            } else {
                let mlen = node.mlen as usize;
                let seq_start = pos.saturating_sub(mlen);
                let lit_len = self.nodes.get(seq_start).map_or(0, |n| n.lit_run);
                self.rev_seqs_buf
                    .push((seq_start, lit_len, node.off_code, node.mlen));
                pos = seq_start;
            }
        }

        let mut local_anchor = 0usize;
        for &(seq_start, lit_len, off_code, mlen) in self.rev_seqs_buf.iter().rev() {
            let abs_a = chunk_start.saturating_add(local_anchor);
            let abs_b = chunk_start.saturating_add(seq_start);
            match sink {
                TraceSink::Emit {
                    literals_out,
                    seq_out,
                } => {
                    if abs_b > abs_a {
                        if let Some(s) = src.get(abs_a..abs_b) {
                            literals_out.extend_from_slice(s);
                        }
                    }
                    seq_out.push(RawSequence {
                        lit_len,
                        offset_code: off_code,
                        match_len: mlen,
                    });
                }
                TraceSink::Stats {
                    lit_freq,
                    ll_freq,
                    of_freq,
                    ml_freq,
                } => {
                    if abs_b > abs_a {
                        if let Some(s) = src.get(abs_a..abs_b) {
                            for &b in s {
                                if let Some(slot) = lit_freq.get_mut(usize::from(b)) {
                                    *slot = slot.saturating_add(1);
                                }
                            }
                        }
                    }
                    let (ll_c, _, _) = encode_ll_code(lit_len);
                    let (of_c, _, _) = encode_of_code(off_code);
                    let (ml_c, _, _) = encode_ml_code(mlen);
                    if let Some(slot) = ll_freq.get_mut(usize::from(ll_c)) {
                        *slot = slot.saturating_add(1);
                    }
                    if let Some(slot) = of_freq.get_mut(usize::from(of_c)) {
                        *slot = slot.saturating_add(1);
                    }
                    if let Some(slot) = ml_freq.get_mut(usize::from(ml_c)) {
                        *slot = slot.saturating_add(1);
                    }
                }
            }
            local_anchor = seq_start.saturating_add(mlen as usize);
        }

        if local_anchor < chunk_len {
            let abs_a = chunk_start.saturating_add(local_anchor);
            let abs_b = chunk_start.saturating_add(chunk_len);
            if let Some(tail) = src.get(abs_a..abs_b) {
                match sink {
                    TraceSink::Emit { literals_out, .. } => {
                        literals_out.extend_from_slice(tail);
                    }
                    TraceSink::Stats { lit_freq, .. } => {
                        for &b in tail {
                            if let Some(slot) = lit_freq.get_mut(usize::from(b)) {
                                *slot = slot.saturating_add(1);
                            }
                        }
                    }
                }
            }
        }

        let end_node = self
            .nodes
            .get(chunk_len)
            .copied()
            .unwrap_or(OptNode::INF);
        *rep = end_node.rep;
        *carry_lit = end_node.lit_run;
    }

    #[allow(clippy::too_many_arguments)]
    fn run_emit_pass(
        &mut self,
        finder: &mut BinaryTreeFinder,
        src: &[u8],
        block_start: usize,
        block_end: usize,
        rep: &mut [u32; 3],
        use_cache: bool,
        literals_out: &mut Vec<u8>,
        seq_out: &mut Vec<RawSequence>,
    ) {
        let mut carry_lit = 0u32;
        let mut chunk_start = block_start;
        while chunk_start < block_end {
            let chunk_end = chunk_start.saturating_add(self.chunk_limit).min(block_end);
            let mut sink = TraceSink::Emit {
                literals_out,
                seq_out,
            };
            self.run_chunk_dp(
                finder,
                src,
                block_start,
                chunk_start,
                chunk_end,
                rep,
                &mut carry_lit,
                false,
                use_cache,
                &mut sink,
            );
            chunk_start = chunk_end;
        }
    }

    /// Lv 13〜22 (`BtOpt` / `BtUltra`) 向けに最適 DP パースを実行し、リテラル列とシーケンス列を生成します。
    pub(crate) fn compress_block_optimal(
        &mut self,
        finder: &mut BinaryTreeFinder,
        src: &[u8],
        block_start: usize,
        block_end: usize,
        rep: &mut [u32; 3],
        literals_out: &mut Vec<u8>,
        seq_out: &mut Vec<RawSequence>,
    ) {
        literals_out.clear();
        seq_out.clear();
        let block_len = block_end.saturating_sub(block_start);
        if block_start > 0 {
            finder.insert_up_to(src, block_start.saturating_sub(1));
        }
        if block_len < 8 {
            if let Some(tail) = src.get(block_start..block_end) {
                literals_out.extend_from_slice(tail);
            }
            if block_end > 0 {
                finder.insert_up_to(src, block_end.saturating_sub(1));
            }
            return;
        }

        self.price_model = PriceModel::default_model();

        if self.passes >= 2 {
            let saved_rep = *rep;
            self.cached_matches.clear();
            self.cached_ranges.clear();
            self.cached_ranges.resize(block_len, (0, 0));

            let mut lit_freq = [0u32; 256];
            let mut ll_freq = [0u32; 36];
            let mut of_freq = [0u32; 32];
            let mut ml_freq = [0u32; 53];
            let mut carry_lit = 0u32;
            let mut chunk_start = block_start;
            while chunk_start < block_end {
                let chunk_end = chunk_start.saturating_add(self.chunk_limit).min(block_end);
                let mut sink = TraceSink::Stats {
                    lit_freq: &mut lit_freq,
                    ll_freq: &mut ll_freq,
                    of_freq: &mut of_freq,
                    ml_freq: &mut ml_freq,
                };
                self.run_chunk_dp(
                    finder,
                    src,
                    block_start,
                    chunk_start,
                    chunk_end,
                    rep,
                    &mut carry_lit,
                    true,
                    false,
                    &mut sink,
                );
                chunk_start = chunk_end;
            }

            *rep = saved_rep;
            self.price_model =
                PriceModel::from_frequencies(&lit_freq, &ll_freq, &of_freq, &ml_freq);
            self.run_emit_pass(finder, src, block_start, block_end, rep, true, literals_out, seq_out);
        } else {
            self.run_emit_pass(finder, src, block_start, block_end, rep, false, literals_out, seq_out);
        }
    }
}

/// 圧縮レベルに応じた全 Zstandard 一致探索エンジンの統合ディスパッチャ
#[derive(Clone, Debug)]
pub(crate) enum MatchEngine {
    Fast(FastMatchEngine),
    Lazy(LazyMatchEngine),
    BtLazy2(BinaryTreeFinder),
    BtOpt {
        finder: BinaryTreeFinder,
        parser: OptimalParser,
    },
}

impl MatchEngine {
    /// 指定された `ZstdParams` と任意の入力サイズヒントに基づく一致探索エンジンを構築します。
    pub(crate) fn from_params(params: &ZstdParams, size_hint: Option<u64>) -> Self {
        let cap_log = size_hint.map_or(22u8, |sz| {
            let needed = 64u32.saturating_sub(sz.max(1024).leading_zeros()) as u8;
            needed.clamp(10, 22)
        });
        let eff_hlog = params.hash_log.min(cap_log);
        let eff_clog = params.chain_log.min(cap_log);
        match params.strategy {
            ZstdStrategy::Fast | ZstdStrategy::DoubleFast => Self::Fast(FastMatchEngine::new(params)),
            ZstdStrategy::Greedy | ZstdStrategy::Lazy | ZstdStrategy::Lazy2 => {
                Self::Lazy(LazyMatchEngine::new(params))
            }
            ZstdStrategy::BtLazy2 => {
                let depth = (1u32 << params.search_log.clamp(1, 10)).min(64);
                Self::BtLazy2(BinaryTreeFinder::create(
                    params.window_log,
                    eff_hlog,
                    eff_clog,
                    depth,
                    usize::from(params.min_match),
                ))
            }
            ZstdStrategy::BtOpt | ZstdStrategy::BtUltra => {
                let ultra = params.strategy == ZstdStrategy::BtUltra;
                let max_d = if ultra { 32 } else { 24 };
                let depth = (1u32 << params.search_log.clamp(1, 10)).min(max_d);
                let finder = BinaryTreeFinder::create(
                    params.window_log,
                    eff_hlog,
                    eff_clog,
                    depth,
                    usize::from(params.min_match),
                );
                let parser = OptimalParser::new(ultra);
                Self::BtOpt { finder, parser }
            }
        }
    }

    /// 内部探索テーブルと仮想ベース座標をリセットします。
    pub(crate) fn reset(&mut self) {
        match self {
            Self::Fast(e) => e.reset(),
            Self::Lazy(e) => e.reset(),
            Self::BtLazy2(f) => f.reset(),
            Self::BtOpt { finder, .. } => finder.reset(),
        }
    }

    /// 辞書プレフィックス先頭 `0..up_to` を一致探索テーブルへ事前登録します。
    pub(crate) fn warm_up(&mut self, data: &[u8], up_to: usize) {
        match self {
            Self::Fast(e) => e.warm_up(data, up_to),
            Self::Lazy(_) => {}
            Self::BtLazy2(f) | Self::BtOpt { finder: f, .. } => {
                if up_to > 4 {
                    f.insert_up_to(data, up_to.saturating_sub(4));
                }
            }
        }
    }

    /// 履歴先頭から `drop_len` バイト破棄した際に仮想ベース座標を更新・リベースします。
    pub(crate) fn advance_base(&mut self, drop_len: usize) {
        match self {
            Self::Fast(e) => e.advance_base(drop_len),
            Self::Lazy(e) => e.advance_base(drop_len),
            Self::BtLazy2(f) => f.advance_base(drop_len),
            Self::BtOpt { finder, .. } => finder.advance_base(drop_len),
        }
    }

    /// 1 ブロック分の入力を解析し、リテラル列とシーケンス列を生成します。
    pub(crate) fn find_matches(
        &mut self,
        data: &[u8],
        block_start: usize,
        window_size: usize,
        rep: &mut [u32; 3],
        literals_out: &mut Vec<u8>,
        sequences_out: &mut Vec<RawSequence>,
    ) {
        match self {
            Self::Fast(e) => {
                e.find_matches(data, block_start, window_size, rep, literals_out, sequences_out)
            }
            Self::Lazy(e) => {
                e.find_matches(data, block_start, window_size, rep, literals_out, sequences_out)
            }
            Self::BtLazy2(f) => {
                compress_block_bt_lazy2(f, data, block_start, rep, literals_out, sequences_out)
            }
            Self::BtOpt { finder, parser } => parser.compress_block_optimal(
                finder,
                data,
                block_start,
                data.len(),
                rep,
                literals_out,
                sequences_out,
            ),
        }
    }
}
