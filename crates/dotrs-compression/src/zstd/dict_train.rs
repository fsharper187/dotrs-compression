use alloc::vec;
use alloc::vec::Vec;
use dotrs::System::IO::Hashing::XxHash64;

use crate::common::{CompressionError, CompressionErrorKind, CompressionResult};

use super::dict::{ZSTD_DICT_MAGIC, ZstdDictionary};
use super::enc_fast::{FastMatchEngine, RawSequence};
use super::fse::FseEncodeTable;
use super::huff::{ZSTD_HUFF_MAX_BITS, ZstdHuffEncoder};
use super::params::ZstdParams;
use super::tables::{
    LL_DEFAULT_DIST, ML_DEFAULT_DIST, OF_DEFAULT_DIST, encode_ll_code, encode_ml_code,
    encode_of_code,
};

const SCORE_BUCKETS: usize = 65_536;
const MAX_SCAN_BYTES: usize = 512 * 1024;
const MAX_STATS_BYTES: usize = 64 * 1024;
const MAX_LL_SYMBOL: usize = 35;
const MAX_OF_SYMBOL: usize = 31;
const MAX_ML_SYMBOL: usize = 52;
const MAX_LL_LOG: u8 = 9;
const MAX_OF_LOG: u8 = 8;
const MAX_ML_LOG: u8 = 9;

#[inline]
const fn invalid(msg: &'static str) -> CompressionError {
    CompressionError::new(CompressionErrorKind::InvalidParameter, msg)
}

/// Pure Safe Rust FastCover 辞書トレーナーの学習オプション
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ZstdDictTrainOptions {
    /// 共通フレーズ探索に使用する k-mer 長（既定 `8`、`6..=16` にクランプ）
    pub kmer_len: usize,
    /// 辞書へ切り出す候補セグメント幅（既定 `2048`、`64..=8192` にクランプ）
    pub segment_size: usize,
    /// 生成する辞書へ付与する明示的 `Dictionary_ID`（`None` 時はコンテンツ由来ハッシュ）
    pub notification_id: Option<u32>,
}

impl Default for ZstdDictTrainOptions {
    fn default() -> Self {
        Self::new()
    }
}

impl ZstdDictTrainOptions {
    /// 既定値（`kmer_len = 8`, `segment_size = 2048`, `notification_id = None`）で生成します。
    pub const fn new() -> Self {
        Self {
            kmer_len: 8,
            segment_size: 2048,
            notification_id: None,
        }
    }

    /// k-mer 長を設定します。
    pub const fn with_kmer_len(mut self, d: usize) -> Self {
        self.kmer_len = d;
        self
    }

    /// セグメント幅を設定します。
    pub const fn with_segment_size(mut self, size: usize) -> Self {
        self.segment_size = size;
        self
    }

    /// 付与する辞書 ID を設定します。
    pub const fn with_dictionary_id(mut self, id: Option<u32>) -> Self {
        self.notification_id = id;
        self
    }
}

#[inline]
fn hash_kmer_bucket(slice: &[u8]) -> usize {
    let mut h = 0x9E37_79B9_7F4A_7C15u64;
    for &b in slice {
        h ^= u64::from(b);
        h = h.wrapping_mul(0xBF58_476D_1CE4_E5B9);
        h ^= h >> 31;
    }
    ((h >> 48) as usize) & (SCORE_BUCKETS - 1)
}

#[derive(Clone, Copy, Debug)]
struct SegmentCand {
    score: u64,
    sample_idx: usize,
    start: usize,
    end: usize,
    sig: u64,
}

fn segment_signature(slice: &[u8]) -> u64 {
    let mut hasher = XxHash64::with_seed(0x517C_C1B7_2722_0A95);
    hasher.update(slice);
    hasher.current_hash_u64()
}

fn collect_kmer_scores(samples: &[&[u8]], kmer_len: usize) -> Vec<u32> {
    let mut scores = vec![0u32; SCORE_BUCKETS];
    let mut last_sample = vec![u32::MAX; SCORE_BUCKETS];
    let mut scanned = 0usize;

    for (s_idx, &sample) in samples.iter().enumerate() {
        if scanned >= MAX_SCAN_BYTES {
            break;
        }
        scanned = scanned.saturating_add(sample.len());
        if sample.len() < kmer_len {
            continue;
        }
        let sid = s_idx as u32;
        let limit = sample.len().saturating_sub(kmer_len);
        for pos in 0..=limit {
            let Some(kslice) = sample.get(pos..pos.saturating_add(kmer_len)) else {
                break;
            };
            let bucket = hash_kmer_bucket(kslice);
            if last_sample.get(bucket).copied() != Some(sid) {
                if let Some(ls) = last_sample.get_mut(bucket) {
                    *ls = sid;
                }
                if let Some(sc) = scores.get_mut(bucket) {
                    *sc = sc.saturating_add(1);
                }
            }
        }
    }
    scores
}

fn build_dict_content(
    samples: &[&[u8]],
    content_cap: usize,
    kmer_len: usize,
    seg_size: usize,
    dmer_scores: &[u32],
) -> Vec<u8> {
    let mut candidates: Vec<SegmentCand> = Vec::new();
    let step = (seg_size / 2).max(16);
    let mut scanned = 0usize;

    for (s_idx, &sample) in samples.iter().enumerate() {
        if scanned >= MAX_SCAN_BYTES {
            break;
        }
        scanned = scanned.saturating_add(sample.len());
        if sample.len() < kmer_len {
            continue;
        }

        let win_len = seg_size.min(sample.len());
        let mut pos = 0usize;
        loop {
            let end = pos.saturating_add(win_len).min(sample.len());
            let start = end.saturating_sub(win_len);
            let mut win_score = 0u64;
            if end.saturating_sub(start) >= kmer_len {
                let k_limit = end.saturating_sub(kmer_len);
                let mut kp = start;
                while kp <= k_limit {
                    if let Some(kslice) = sample.get(kp..kp.saturating_add(kmer_len)) {
                        let b = hash_kmer_bucket(kslice);
                        let freq = dmer_scores.get(b).copied().unwrap_or(0);
                        // 2 サンプル以上に出現した k-mer のみを共通利得として評価する
                        win_score = win_score.saturating_add(u64::from(freq.saturating_sub(1)));
                    }
                    kp = kp.saturating_add(1);
                }
            }
            if win_score > 0 {
                if let Some(seg_slice) = sample.get(start..end) {
                    candidates.push(SegmentCand {
                        score: win_score,
                        sample_idx: s_idx,
                        start,
                        end,
                        sig: segment_signature(seg_slice),
                    });
                }
            }
            if end >= sample.len() {
                break;
            }
            pos = pos.saturating_add(step);
        }
    }

    candidates.sort_unstable_by(|a, b| {
        b.score
            .cmp(&a.score)
            .then_with(|| a.sample_idx.cmp(&b.sample_idx))
            .then_with(|| a.start.cmp(&b.start))
    });

    let mut chosen: Vec<SegmentCand> = Vec::new();
    let mut seen_sigs: Vec<u64> = Vec::new();
    let mut chosen_total = 0usize;

    for cand in candidates {
        if chosen_total >= content_cap {
            break;
        }
        if seen_sigs.contains(&cand.sig) {
            continue;
        }
        let overlaps = chosen.iter().any(|c| {
            c.sample_idx == cand.sample_idx && cand.start < c.end && c.start < cand.end
        });
        if overlaps {
            continue;
        }
        let seg_len = cand.end.saturating_sub(cand.start);
        if seg_len == 0 {
            continue;
        }
        seen_sigs.push(cand.sig);
        chosen.push(cand);
        chosen_total = chosen_total.saturating_add(seg_len);
    }

    // 低スコア → 高スコア順へ並べ替え、最高スコアの重要フレーズを content 末尾（最小オフセット位置）へ配置する
    chosen.sort_unstable_by(|a, b| {
        a.score
            .cmp(&b.score)
            .then_with(|| a.sample_idx.cmp(&b.sample_idx))
            .then_with(|| a.start.cmp(&b.start))
    });

    let mut content = Vec::with_capacity(content_cap);
    for cand in &chosen {
        if let Some(slice) = samples
            .get(cand.sample_idx)
            .and_then(|s| s.get(cand.start..cand.end))
        {
            content.extend_from_slice(slice);
        }
    }

    if content.len() < 64.min(content_cap) {
        for &sample in samples {
            if content.len() >= content_cap {
                break;
            }
            let take = sample.len().min(content_cap.saturating_sub(content.len()));
            if let Some(s) = sample.get(..take) {
                content.extend_from_slice(s);
            }
        }
    }

    if content.len() > content_cap {
        let excess = content.len().saturating_sub(content_cap);
        content.drain(..excess);
    }
    content
}

fn seed_default_seq_counts(counts: &mut [u32], default_dist: &[i16]) {
    for (dst, &prob) in counts.iter_mut().zip(default_dist.iter()) {
        if prob != 0 {
            let w = if prob < 0 { 1u32 } else { prob as u32 };
            *dst = dst.saturating_add(w.max(1));
        }
    }
}

fn collect_entropy_stats(
    samples: &[&[u8]],
    content: &[u8],
    lit_counts: &mut [u32; 256],
    ll_counts: &mut [u32; MAX_LL_SYMBOL + 1],
    of_counts: &mut [u32; MAX_OF_SYMBOL + 1],
    ml_counts: &mut [u32; MAX_ML_SYMBOL + 1],
) {
    for &b in content {
        if let Some(slot) = lit_counts.get_mut(usize::from(b)) {
            *slot = slot.saturating_add(1);
        }
    }

    seed_default_seq_counts(ll_counts, &LL_DEFAULT_DIST);
    seed_default_seq_counts(of_counts, &OF_DEFAULT_DIST);
    seed_default_seq_counts(ml_counts, &ML_DEFAULT_DIST);

    let mut engine = FastMatchEngine::new(&ZstdParams::for_level(3));
    let mut work_buf = Vec::with_capacity(content.len().saturating_add(4096));
    let mut lits = Vec::new();
    let mut seqs: Vec<RawSequence> = Vec::new();
    let window_size = content.len().max(65_536);
    let mut processed = 0usize;

    for &sample in samples {
        if processed >= MAX_STATS_BYTES {
            break;
        }
        processed = processed.saturating_add(sample.len());
        for &b in sample {
            if let Some(slot) = lit_counts.get_mut(usize::from(b)) {
                *slot = slot.saturating_add(1);
            }
        }

        work_buf.clear();
        work_buf.extend_from_slice(content);
        let dict_len = content.len();
        work_buf.extend_from_slice(sample);

        engine.reset();
        engine.warm_up(&work_buf, dict_len);
        let mut rep = [1u32, 4, 8];
        engine.find_matches(
            &work_buf,
            dict_len,
            window_size,
            &mut rep,
            &mut lits,
            &mut seqs,
        );

        for &b in &lits {
            if let Some(slot) = lit_counts.get_mut(usize::from(b)) {
                *slot = slot.saturating_add(4);
            }
        }
        for seq in &seqs {
            let (ll_c, _, _) = encode_ll_code(seq.lit_len);
            let (of_c, _, _) = encode_of_code(seq.offset_code);
            let (ml_c, _, _) = encode_ml_code(seq.match_len);
            if let Some(slot) = ll_counts.get_mut(usize::from(ll_c)) {
                *slot = slot.saturating_add(8);
            }
            if let Some(slot) = of_counts.get_mut(usize::from(of_c)) {
                *slot = slot.saturating_add(8);
            }
            if let Some(slot) = ml_counts.get_mut(usize::from(ml_c)) {
                *slot = slot.saturating_add(8);
            }
        }
    }

    let non_zero_lits = lit_counts.iter().filter(|&&c| c > 0).count();
    if non_zero_lits < 2 {
        if let Some(slot) = lit_counts.get_mut(0) {
            *slot = slot.saturating_add(1);
        }
        if let Some(slot) = lit_counts.get_mut(1) {
            *slot = slot.saturating_add(1);
        }
    }
}

fn build_huff_encoder_safe(lit_counts: &[u32; 256]) -> CompressionResult<ZstdHuffEncoder> {
    if let Ok(enc) = ZstdHuffEncoder::from_counts(lit_counts, ZSTD_HUFF_MAX_BITS) {
        let mut probe = Vec::new();
        if enc.serialize_header(&mut probe).is_ok() {
            return Ok(enc);
        }
    }
    for bits in [8u8, 6u8, 4u8] {
        if let Ok(enc) = ZstdHuffEncoder::from_counts(lit_counts, bits) {
            let mut probe = Vec::new();
            if enc.serialize_header(&mut probe).is_ok() {
                return Ok(enc);
            }
        }
    }
    let mut fallback = [0u32; 256];
    if let Some(slot) = fallback.get_mut(0) {
        *slot = 1;
    }
    if let Some(slot) = fallback.get_mut(1) {
        *slot = 1;
    }
    ZstdHuffEncoder::from_counts(&fallback, ZSTD_HUFF_MAX_BITS)
}

fn build_fse_table(
    counts: &[u32],
    max_symbol: usize,
    max_log: u8,
) -> CompressionResult<FseEncodeTable> {
    let (norm, acc_log) = FseEncodeTable::normalize_counts(counts, max_symbol, max_log)?;
    FseEncodeTable::from_normalized(&norm, acc_log)
}

/// Pure Safe Rust FastCover 辞書トレーナー本体
pub(crate) fn train_fastcover(
    samples: &[&[u8]],
    max_dict_size: usize,
    options: ZstdDictTrainOptions,
) -> CompressionResult<ZstdDictionary> {
    if samples.is_empty() {
        return Err(invalid("辞書学習用のサンプル配列が空です"));
    }
    let total_len = samples
        .iter()
        .map(|s| s.len())
        .fold(0usize, usize::saturating_add);
    if total_len < 64 {
        return Err(invalid(
            "辞書学習用の全サンプル合計長は 64 バイト以上である必要があります",
        ));
    }
    if max_dict_size < 256 {
        return Err(invalid(
            "辞書最大サイズは 256 バイト以上である必要があります",
        ));
    }
    if options.notification_id == Some(0) {
        return Err(invalid(
            "フォーマット済み辞書の dictionary_id に 0 は指定できません",
        ));
    }

    let kmer_len = options.kmer_len.clamp(6, 16);
    let header_reserve = 256usize.min(max_dict_size / 2);
    let content_cap = max_dict_size.saturating_sub(header_reserve).max(1);
    let seg_size = options.segment_size.clamp(64, 8192).min(content_cap);

    let dmer_scores = collect_kmer_scores(samples, kmer_len);
    let mut content = build_dict_content(samples, content_cap, kmer_len, seg_size, &dmer_scores);
    if content.is_empty() {
        return Err(invalid("サンプルから有効な辞書コンテンツを抽出できませんでした"));
    }

    let mut lit_counts = [0u32; 256];
    let mut ll_counts = [0u32; MAX_LL_SYMBOL + 1];
    let mut of_counts = [0u32; MAX_OF_SYMBOL + 1];
    let mut ml_counts = [0u32; MAX_ML_SYMBOL + 1];
    collect_entropy_stats(
        samples,
        &content,
        &mut lit_counts,
        &mut ll_counts,
        &mut of_counts,
        &mut ml_counts,
    );

    let huff_enc = build_huff_encoder_safe(&lit_counts)?;
    let of_enc = build_fse_table(&of_counts, MAX_OF_SYMBOL, MAX_OF_LOG)?;
    let ml_enc = build_fse_table(&ml_counts, MAX_ML_SYMBOL, MAX_ML_LOG)?;
    let ll_enc = build_fse_table(&ll_counts, MAX_LL_SYMBOL, MAX_LL_LOG)?;

    let dict_id = match options.notification_id {
        Some(id) => id,
        None => {
            let mut hasher = XxHash64::with_seed(0);
            hasher.update(&content);
            let h = hasher.current_hash_u64();
            let mixed = ((h ^ (h >> 32)) as u32) & 0xFFFF_FFFF;
            if mixed == 0 { 0x4449_4354 } else { mixed }
        }
    };

    let mut header_bytes = Vec::with_capacity(192);
    header_bytes.extend_from_slice(&ZSTD_DICT_MAGIC.to_le_bytes());
    header_bytes.extend_from_slice(&dict_id.to_le_bytes());
    huff_enc.serialize_header(&mut header_bytes)?;
    of_enc.write_ncount(&mut header_bytes)?;
    ml_enc.write_ncount(&mut header_bytes)?;
    ll_enc.write_ncount(&mut header_bytes)?;

    let total_prefix = header_bytes.len().saturating_add(12);
    if total_prefix.saturating_add(content.len()) > max_dict_size {
        let max_content = max_dict_size.saturating_sub(total_prefix).max(1);
        if content.len() > max_content {
            let excess = content.len().saturating_sub(max_content);
            content.drain(..excess);
        }
    }

    let max_rep = content.len() as u32;
    let initial_rep = [1u32.min(max_rep), 4u32.min(max_rep).max(1), 8u32.min(max_rep).max(1)];
    for r in initial_rep {
        header_bytes.extend_from_slice(&r.to_le_bytes());
    }
    header_bytes.extend_from_slice(&content);

    ZstdDictionary::parse(&header_bytes)
}
