use alloc::vec::Vec;
use dotrs::System::IO::Hashing::XxHash64;

use crate::common::{
    BackwardBitWriter, CompressionError, CompressionErrorKind, CompressionLevel, CompressionResult,
    FlushMode, SansIoEncoder,
};

use super::dict::ZstdDictionary;
use super::enc_fast::RawSequence;
use super::enc_opt::MatchEngine;
use super::fse::FseEncodeTable;
use super::huff::{ZSTD_HUFF_MAX_BITS, ZstdHuffEncoder};
use super::params::{ZstdEncoderOptions, ZstdParams};
use super::tables::{
    LL_DEFAULT_DIST, ML_DEFAULT_DIST, OF_DEFAULT_DIST, encode_ll_code, encode_ml_code,
    encode_of_code,
};

const ZSTD_MAGIC: u32 = 0xFD2F_B528;
const MAX_BLOCK_SIZE_LIMIT: usize = 128 * 1024;
const MAX_LL_SYMBOL: usize = 35;
const MAX_OF_SYMBOL: usize = 31;
const MAX_ML_SYMBOL: usize = 52;
const MAX_LL_LOG: u8 = 9;
const MAX_OF_LOG: u8 = 8;
const MAX_ML_LOG: u8 = 9;
const PREDEFINED_LL_LOG: u8 = 6;
const PREDEFINED_OF_LOG: u8 = 5;
const PREDEFINED_ML_LOG: u8 = 6;

#[inline]
const fn invalid(msg: &'static str) -> CompressionError {
    CompressionError::new(CompressionErrorKind::InvalidParameter, msg)
}

/// ブロック間で引き継がれるエントロピー符号化テーブルおよび繰り返しオフセット状態
#[derive(Clone, Debug)]
pub(crate) struct BlockEncodeState {
    pub(crate) rep: [u32; 3],
    pub(crate) prev_huff: Option<ZstdHuffEncoder>,
    pub(crate) prev_ll: Option<FseEncodeTable>,
    pub(crate) prev_of: Option<FseEncodeTable>,
    pub(crate) prev_ml: Option<FseEncodeTable>,
    pub(crate) prev_ll_rle: Option<u8>,
    pub(crate) prev_of_rle: Option<u8>,
    pub(crate) prev_ml_rle: Option<u8>,
}

impl BlockEncodeState {
    pub(crate) fn new() -> Self {
        Self {
            rep: [1, 4, 8],
            prev_huff: None,
            prev_ll: None,
            prev_of: None,
            prev_ml: None,
            prev_ll_rle: None,
            prev_of_rle: None,
            prev_ml_rle: None,
        }
    }

    pub(crate) fn reset(&mut self) {
        *self = Self::new();
    }
}

fn write_block_header(is_last: bool, block_type: u8, block_size: usize, out: &mut Vec<u8>) {
    let raw = ((block_size as u32) << 3) | (u32::from(block_type) << 1) | u32::from(is_last);
    let [b0, b1, b2, _] = raw.to_le_bytes();
    out.extend_from_slice(&[b0, b1, b2]);
}

fn build_raw_rle_lit_header(lbt: u8, len: usize) -> ([u8; 3], usize) {
    if len < 32 {
        ([lbt | ((len as u8) << 3), 0, 0], 1)
    } else if len < 4096 {
        let [b0, b1] = (u16::from(lbt) | (1u16 << 2) | ((len as u16) << 4)).to_le_bytes();
        ([b0, b1, 0], 2)
    } else {
        let [b0, b1, b2, _] = (u32::from(lbt) | (3u32 << 2) | ((len as u32) << 4)).to_le_bytes();
        ([b0, b1, b2], 3)
    }
}

fn write_raw_rle_lit_header(lbt: u8, len: usize, out: &mut Vec<u8>) {
    let (hdr, hlen) = build_raw_rle_lit_header(lbt, len);
    if let Some(s) = hdr.get(..hlen) {
        out.extend_from_slice(s);
    }
}

fn build_huff_lit_header(
    lbt: u8,
    four: bool,
    regen: usize,
    comp: usize,
) -> Option<([u8; 5], usize)> {
    if !four {
        if regen >= 1024 || comp >= 1024 {
            return None;
        }
        let v = u32::from(lbt) | ((regen as u32) << 4) | ((comp as u32) << 14);
        let [b0, b1, b2, _] = v.to_le_bytes();
        Some(([b0, b1, b2, 0, 0], 3))
    } else if regen < 1024 && comp < 1024 {
        let v = u32::from(lbt) | (1u32 << 2) | ((regen as u32) << 4) | ((comp as u32) << 14);
        let [b0, b1, b2, _] = v.to_le_bytes();
        Some(([b0, b1, b2, 0, 0], 3))
    } else if regen < 16_384 && comp < 16_384 {
        let v = u32::from(lbt) | (2u32 << 2) | ((regen as u32) << 4) | ((comp as u32) << 18);
        let [b0, b1, b2, b3] = v.to_le_bytes();
        Some(([b0, b1, b2, b3, 0], 4))
    } else if regen < 262_144 && comp < 262_144 {
        let v = u64::from(lbt) | (3u64 << 2) | ((regen as u64) << 4) | ((comp as u64) << 22);
        let [b0, b1, b2, b3, b4, _, _, _] = v.to_le_bytes();
        Some(([b0, b1, b2, b3, b4], 5))
    } else {
        None
    }
}

fn encode_huff_candidate(
    enc: &ZstdHuffEncoder,
    literals: &[u8],
    lbt: u8,
    treeless: bool,
    four: bool,
) -> Option<(usize, ([u8; 5], usize), Vec<u8>)> {
    let mut payload = Vec::new();
    if !treeless && enc.serialize_header(&mut payload).is_err() {
        return None;
    }
    let stream_bytes = if four {
        enc.encode_4streams(literals).ok()?
    } else {
        enc.encode_1stream(literals).ok()?
    };
    payload.extend_from_slice(&stream_bytes);
    let hdr = build_huff_lit_header(lbt, four, literals.len(), payload.len())?;
    Some((hdr.1.saturating_add(payload.len()), hdr, payload))
}

fn encode_literals_section(
    literals: &[u8],
    prev_huff: &mut Option<ZstdHuffEncoder>,
    out: &mut Vec<u8>,
) -> CompressionResult<()> {
    let len = literals.len();
    if len == 0 {
        write_raw_rle_lit_header(0, 0, out);
        return Ok(());
    }

    let mut counts = [0u32; 256];
    let mut non_zero = 0usize;
    let mut only_sym = 0u8;
    for &b in literals {
        if let Some(slot) = counts.get_mut(usize::from(b)) {
            if *slot == 0 {
                non_zero = non_zero.saturating_add(1);
                only_sym = b;
            }
            *slot = slot.saturating_add(1);
        }
    }

    let raw_hlen = build_raw_rle_lit_header(0, len).1;
    let raw_sz = raw_hlen.saturating_add(len);
    if non_zero <= 1 {
        if raw_hlen.saturating_add(1) <= raw_sz {
            write_raw_rle_lit_header(1, len, out);
            out.push(only_sym);
        } else {
            write_raw_rle_lit_header(0, len, out);
            out.extend_from_slice(literals);
        }
        return Ok(());
    }

    let mut best_sz = raw_sz;
    let mut best_choice: Option<(([u8; 5], usize), Vec<u8>, Option<ZstdHuffEncoder>)> = None;
    let allow_one = len < 1024;
    let allow_four = len == 4 || len >= 6;

    if let Some(prev) = prev_huff.as_ref() {
        for four in [false, true] {
            if (four && !allow_four) || (!four && !allow_one) {
                continue;
            }
            if prev.estimate_encoded_bytes(&counts, four) <= best_sz.saturating_add(4) {
                if let Some((total_sz, hdr, payload)) =
                    encode_huff_candidate(prev, literals, 3, true, four)
                {
                    if total_sz < best_sz {
                        best_sz = total_sz;
                        best_choice = Some((hdr, payload, None));
                    }
                }
            }
        }
    }

    if len >= 16 {
        if let Ok(new_huff) = ZstdHuffEncoder::from_counts(&counts, ZSTD_HUFF_MAX_BITS) {
            for four in [false, true] {
                if (four && !allow_four) || (!four && !allow_one) {
                    continue;
                }
                if new_huff.estimate_encoded_bytes(&counts, four) <= best_sz.saturating_add(4) {
                    if let Some((total_sz, hdr, payload)) =
                        encode_huff_candidate(&new_huff, literals, 2, false, four)
                    {
                        if total_sz < best_sz {
                            best_sz = total_sz;
                            best_choice = Some((hdr, payload, Some(new_huff.clone())));
                        }
                    }
                }
            }
        }
    }

    if let Some(((hdr_bytes, hlen), payload, maybe_new_huff)) = best_choice {
        if let Some(s) = hdr_bytes.get(..hlen) {
            out.extend_from_slice(s);
        }
        out.extend_from_slice(&payload);
        if let Some(h) = maybe_new_huff {
            *prev_huff = Some(h);
        }
    } else {
        write_raw_rle_lit_header(0, len, out);
        out.extend_from_slice(literals);
    }
    Ok(())
}

#[derive(Clone)]
enum ChosenSeqMode {
    Predefined(FseEncodeTable),
    Rle(u8),
    Fse(FseEncodeTable, Vec<u8>),
    RepeatTable(FseEncodeTable),
    RepeatRle,
}

impl ChosenSeqMode {
    const fn mode_bits(&self) -> u8 {
        match self {
            Self::Predefined(_) => 0,
            Self::Rle(_) => 1,
            Self::Fse(_, _) => 2,
            Self::RepeatTable(_) | Self::RepeatRle => 3,
        }
    }

    fn write_header(&self, out: &mut Vec<u8>) {
        match self {
            Self::Rle(sym) => out.push(*sym),
            Self::Fse(_, hdr) => out.extend_from_slice(hdr),
            Self::Predefined(_) | Self::RepeatTable(_) | Self::RepeatRle => {}
        }
    }

    fn init_state(&self, sym: u8) -> u16 {
        match self {
            Self::Predefined(t) | Self::Fse(t, _) | Self::RepeatTable(t) => {
                t.init_state_for_first(sym)
            }
            Self::Rle(_) | Self::RepeatRle => 0,
        }
    }

    fn encode_sym(&self, st: &mut u16, sym: u8, bw: &mut BackwardBitWriter) -> CompressionResult<()> {
        match self {
            Self::Predefined(t) | Self::Fse(t, _) | Self::RepeatTable(t) => {
                t.encode_symbol(st, sym, bw)
            }
            Self::Rle(_) | Self::RepeatRle => Ok(()),
        }
    }

    fn flush_state(&self, st: u16, bw: &mut BackwardBitWriter) {
        match self {
            Self::Predefined(t) | Self::Fse(t, _) | Self::RepeatTable(t) => t.flush_state(st, bw),
            Self::Rle(_) | Self::RepeatRle => {}
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn choose_seq_mode(
    counts: &[u32],
    predefined_dist: &[i16],
    predefined_log: u8,
    max_sym: usize,
    max_log: u8,
    prev_table: &mut Option<FseEncodeTable>,
    prev_rle: &mut Option<u8>,
) -> CompressionResult<ChosenSeqMode> {
    let mut non_zero = 0usize;
    let mut only_sym = 0u8;
    for (idx, &c) in counts.iter().enumerate() {
        if c > 0 {
            non_zero = non_zero.saturating_add(1);
            only_sym = idx as u8;
        }
    }
    if let Some(rle_sym) = *prev_rle {
        if non_zero == 1 && only_sym == rle_sym {
            return Ok(ChosenSeqMode::RepeatRle);
        }
    }

    let mut best_cost = u32::MAX;
    let mut best_mode: Option<ChosenSeqMode> = None;

    if let Some(prev) = prev_table.as_ref() {
        let est = prev.estimate_bits(counts);
        if est < u32::MAX / 2 && est < best_cost {
            best_cost = est;
            best_mode = Some(ChosenSeqMode::RepeatTable(prev.clone()));
        }
    }
    if non_zero == 1 && 2048 < best_cost {
        best_cost = 2048;
        best_mode = Some(ChosenSeqMode::Rle(only_sym));
    }
    if let Ok(pre) = FseEncodeTable::from_normalized(predefined_dist, predefined_log) {
        let est = pre.estimate_bits(counts);
        if est < u32::MAX / 2 && est < best_cost {
            best_cost = est;
            best_mode = Some(ChosenSeqMode::Predefined(pre));
        }
    }
    if non_zero >= 2 {
        if let Ok((norm, acc_log)) = FseEncodeTable::normalize_counts(counts, max_sym, max_log) {
            if let Ok(fse) = FseEncodeTable::from_normalized(&norm, acc_log) {
                let mut hdr = Vec::with_capacity(32);
                if fse.write_ncount(&mut hdr).is_ok() {
                    let est = fse.estimate_bits(counts);
                    let fse_cost = (hdr.len() as u32).saturating_mul(2048).saturating_add(est);
                    if est < u32::MAX / 2 && fse_cost < best_cost {
                        best_mode = Some(ChosenSeqMode::Fse(fse, hdr));
                    }
                }
            }
        }
    }

    let chosen = best_mode
        .ok_or_else(|| invalid("シーケンステーブルの符号化モードを決定できませんでした"))?;
    match &chosen {
        ChosenSeqMode::Predefined(t) | ChosenSeqMode::Fse(t, _) => {
            *prev_table = Some(t.clone());
            *prev_rle = None;
        }
        ChosenSeqMode::Rle(sym) => {
            *prev_table = None;
            *prev_rle = Some(*sym);
        }
        ChosenSeqMode::RepeatTable(_) | ChosenSeqMode::RepeatRle => {}
    }
    Ok(chosen)
}

fn write_num_sequences(n: usize, out: &mut Vec<u8>) -> CompressionResult<()> {
    if n < 128 {
        out.push(n as u8);
    } else if n < 0x7F00 {
        out.push(((n >> 8) as u8).saturating_add(128));
        out.push((n & 0xFF) as u8);
    } else {
        let rem_u16 = u16::try_from(n.saturating_sub(0x7F00))
            .map_err(|_| invalid("シーケンス数が 3 バイト上限を超過しました"))?;
        out.push(255);
        out.extend_from_slice(&rem_u16.to_le_bytes());
    }
    Ok(())
}

#[inline]
fn write_offset_extra(bw: &mut BackwardBitWriter, ofe: u32, ofb: u8) {
    if ofb <= 25 {
        bw.write_bits(ofe, ofb);
    } else {
        bw.write_bits(ofe & 0xFFFF, 16);
        bw.write_bits(ofe >> 16, ofb.saturating_sub(16));
    }
}

type SeqTriple = ((u8, u32, u8), (u8, u32, u8), (u8, u32, u8));

fn encode_sequences_section(
    sequences: &[RawSequence],
    state: &mut BlockEncodeState,
    out: &mut Vec<u8>,
) -> CompressionResult<()> {
    if sequences.is_empty() {
        out.push(0);
        return Ok(());
    }
    write_num_sequences(sequences.len(), out)?;

    let mut ll_counts = [0u32; MAX_LL_SYMBOL + 1];
    let mut of_counts = [0u32; MAX_OF_SYMBOL + 1];
    let mut ml_counts = [0u32; MAX_ML_SYMBOL + 1];
    let mut encoded: Vec<SeqTriple> = Vec::with_capacity(sequences.len());

    for seq in sequences {
        let ll = encode_ll_code(seq.lit_len);
        let of = encode_of_code(seq.offset_code);
        let ml = encode_ml_code(seq.match_len);
        if let Some(s) = ll_counts.get_mut(usize::from(ll.0)) {
            *s = s.saturating_add(1);
        }
        if let Some(s) = of_counts.get_mut(usize::from(of.0)) {
            *s = s.saturating_add(1);
        }
        if let Some(s) = ml_counts.get_mut(usize::from(ml.0)) {
            *s = s.saturating_add(1);
        }
        encoded.push((ll, of, ml));
    }

    let ll_m = choose_seq_mode(
        &ll_counts, &LL_DEFAULT_DIST, PREDEFINED_LL_LOG, MAX_LL_SYMBOL, MAX_LL_LOG,
        &mut state.prev_ll, &mut state.prev_ll_rle,
    )?;
    let of_m = choose_seq_mode(
        &of_counts, &OF_DEFAULT_DIST, PREDEFINED_OF_LOG, MAX_OF_SYMBOL, MAX_OF_LOG,
        &mut state.prev_of, &mut state.prev_of_rle,
    )?;
    let ml_m = choose_seq_mode(
        &ml_counts, &ML_DEFAULT_DIST, PREDEFINED_ML_LOG, MAX_ML_SYMBOL, MAX_ML_LOG,
        &mut state.prev_ml, &mut state.prev_ml_rle,
    )?;

    out.push((ll_m.mode_bits() << 6) | (of_m.mode_bits() << 4) | (ml_m.mode_bits() << 2));
    ll_m.write_header(out);
    of_m.write_header(out);
    ml_m.write_header(out);

    let Some(&(last_ll, last_of, last_ml)) = encoded.last() else {
        return Ok(());
    };
    let mut ll_s = ll_m.init_state(last_ll.0);
    let mut of_s = of_m.init_state(last_of.0);
    let mut ml_s = ml_m.init_state(last_ml.0);

    let mut bw = BackwardBitWriter::with_capacity(encoded.len().saturating_mul(4).max(16));
    bw.write_bits(last_ll.1, last_ll.2);
    bw.write_bits(last_ml.1, last_ml.2);
    write_offset_extra(&mut bw, last_of.1, last_of.2);

    for &(ll, of, ml) in encoded.iter().rev().skip(1) {
        of_m.encode_sym(&mut of_s, of.0, &mut bw)?;
        ml_m.encode_sym(&mut ml_s, ml.0, &mut bw)?;
        ll_m.encode_sym(&mut ll_s, ll.0, &mut bw)?;
        bw.write_bits(ll.1, ll.2);
        bw.write_bits(ml.1, ml.2);
        write_offset_extra(&mut bw, of.1, of.2);
    }

    ml_m.flush_state(ml_s, &mut bw);
    of_m.flush_state(of_s, &mut bw);
    ll_m.flush_state(ll_s, &mut bw);
    out.extend_from_slice(&bw.finish());
    Ok(())
}

/// 1 ブロック分の圧縮出力を試み、非圧縮（Raw）または RLE より大きい場合は自動退避します。
pub(crate) fn encode_compressed_or_fallback_block(
    block_src: &[u8],
    literals: &[u8],
    sequences: &[RawSequence],
    state: &mut BlockEncodeState,
    is_last: bool,
    out: &mut Vec<u8>,
) -> CompressionResult<()> {
    if block_src.is_empty() {
        write_block_header(is_last, 0, 0, out);
        return Ok(());
    }
    if let Some(&first_byte) = block_src.first() {
        if block_src.iter().all(|&b| b == first_byte) {
            write_block_header(is_last, 1, block_src.len(), out);
            out.push(first_byte);
            return Ok(());
        }
    }

    let mut trial = state.clone();
    let mut comp_payload = Vec::with_capacity(block_src.len());
    encode_literals_section(literals, &mut trial.prev_huff, &mut comp_payload)?;
    encode_sequences_section(sequences, &mut trial, &mut comp_payload)?;

    if comp_payload.len() < block_src.len() {
        *state = trial;
        write_block_header(is_last, 2, comp_payload.len(), out);
        out.extend_from_slice(&comp_payload);
    } else {
        write_block_header(is_last, 0, block_src.len(), out);
        out.extend_from_slice(block_src);
    }
    Ok(())
}

/// RFC 8878 準拠の Sans-I/O Zstandard エンコーダ
#[derive(Clone, Debug)]
pub struct ZstdEncoder {
    options: ZstdEncoderOptions,
    params: ZstdParams,
    window_size: usize,
    matcher: MatchEngine,
    block_state: BlockEncodeState,
    history_buf: Vec<u8>,
    pending_start: usize,
    xxh64: XxHash64,
    header_written: bool,
    finished: bool,
    dict_id: u32,
    literals_scratch: Vec<u8>,
    seq_scratch: Vec<RawSequence>,
}

impl ZstdEncoder {
    /// 指定した圧縮レベルで `ZstdEncoder` を生成します。
    pub fn new(level: CompressionLevel) -> Self {
        Self::with_options(ZstdEncoderOptions::new().with_level(level))
    }

    fn build_with_hint(options: ZstdEncoderOptions, size_hint: Option<u64>) -> Self {
        let params = options.effective_params();
        let window_size = 1usize.checked_shl(u32::from(params.window_log)).unwrap_or(1 << 23);
        let matcher = MatchEngine::from_params(&params, size_hint);
        Self {
            options,
            params,
            window_size,
            matcher,
            block_state: BlockEncodeState::new(),
            history_buf: Vec::new(),
            pending_start: 0,
            xxh64: XxHash64::with_seed(0),
            header_written: false,
            finished: false,
            dict_id: 0,
            literals_scratch: Vec::new(),
            seq_scratch: Vec::new(),
        }
    }

    /// 指定した `ZstdEncoderOptions` で `ZstdEncoder` を生成します。
    pub fn with_options(options: ZstdEncoderOptions) -> Self {
        Self::build_with_hint(options, options.pledged_size)
    }

    /// 指定した `ZstdEncoderOptions` と辞書を用いて `ZstdEncoder` を生成します。
    pub fn with_dictionary(options: ZstdEncoderOptions, dict: ZstdDictionary) -> Self {
        let hint = options.pledged_size.map(|p| p.saturating_add(dict.content().len() as u64));
        let mut enc = Self::build_with_hint(options, hint);
        enc.dict_id = dict.dictionary_id();
        let content = dict.content();
        let dict_slice = content.get(content.len().saturating_sub(enc.window_size)..).unwrap_or(&[]);
        if !dict_slice.is_empty() {
            enc.history_buf.extend_from_slice(dict_slice);
            enc.pending_start = dict_slice.len();
            enc.matcher.warm_up(&enc.history_buf, dict_slice.len());
        }
        if let Some((huff, ll, of, ml, rep)) = dict.build_encode_tables() {
            enc.block_state.rep = rep;
            enc.block_state.prev_huff = Some(huff);
            enc.block_state.prev_ll = Some(ll);
            enc.block_state.prev_of = Some(of);
            enc.block_state.prev_ml = Some(ml);
        }
        enc
    }

    /// エンコーダの内部状態を初期状態へリセットし、新規フレームを圧縮可能にします。
    pub fn reset(&mut self) {
        self.matcher.reset();
        self.block_state.reset();
        self.history_buf.clear();
        self.pending_start = 0;
        self.xxh64.reset();
        self.header_written = false;
        self.finished = false;
        self.dict_id = 0;
        self.literals_scratch.clear();
        self.seq_scratch.clear();
    }

    fn write_frame_header(&mut self, oneshot_total: Option<u64>, out: &mut Vec<u8>) {
        out.extend_from_slice(&ZSTD_MAGIC.to_le_bytes());
        let pledged = self.options.pledged_size.or(oneshot_total);
        let single_segment = pledged.is_some_and(|sz| sz <= self.window_size as u64);
        let fcs_flag = match (pledged, single_segment) {
            (None, _) => 0u8,
            (Some(sz), true) if sz <= 255 => 0u8,
            (Some(sz), _) if (256..=65_791).contains(&sz) => 1u8,
            (Some(sz), _) if sz <= u64::from(u32::MAX) => 2u8,
            (Some(_), _) => 3u8,
        };
        let dict_id_flag = match self.dict_id {
            0 => 0u8,
            1..=255 => 1u8,
            256..=65_535 => 2u8,
            _ => 3u8,
        };
        let fhd = (fcs_flag << 6)
            | (u8::from(single_segment) << 5)
            | (u8::from(self.options.checksum) << 2)
            | dict_id_flag;
        out.push(fhd);
        if !single_segment {
            out.push(self.params.window_log.saturating_sub(10) << 3);
        }
        match dict_id_flag {
            0 => {}
            1 => out.push(self.dict_id as u8),
            2 => out.extend_from_slice(&(self.dict_id as u16).to_le_bytes()),
            _ => out.extend_from_slice(&self.dict_id.to_le_bytes()),
        }
        if let Some(sz) = pledged {
            match fcs_flag {
                0 => out.push(sz as u8),
                1 => out.extend_from_slice(&(sz.saturating_sub(256) as u16).to_le_bytes()),
                2 => out.extend_from_slice(&(sz as u32).to_le_bytes()),
                _ => out.extend_from_slice(&sz.to_le_bytes()),
            }
        }
        self.header_written = true;
    }

    fn emit_block(&mut self, block_len: usize, is_last: bool, out: &mut Vec<u8>) -> CompressionResult<()> {
        let block_start = self.pending_start;
        let block_end = block_start.saturating_add(block_len);

        if block_len == 0 || self.options.level == CompressionLevel::NoCompression {
            let block_src = self.history_buf.get(block_start..block_end).unwrap_or(&[]);
            write_block_header(is_last, 0, block_src.len(), out);
            out.extend_from_slice(block_src);
        } else {
            let slice_to_end = self.history_buf.get(..block_end).unwrap_or(&[]);
            let block_src = slice_to_end.get(block_start..block_end).unwrap_or(&[]);
            let mut trial_rep = self.block_state.rep;
            self.matcher.find_matches(
                slice_to_end,
                block_start,
                self.window_size,
                &mut trial_rep,
                &mut self.literals_scratch,
                &mut self.seq_scratch,
            );
            let prev_rep = self.block_state.rep;
            self.block_state.rep = trial_rep;
            let pre_len = out.len();
            encode_compressed_or_fallback_block(
                block_src,
                &self.literals_scratch,
                &self.seq_scratch,
                &mut self.block_state,
                is_last,
                out,
            )?;
            if let Some(&hdr_b0) = out.get(pre_len) {
                if ((hdr_b0 >> 1) & 3) != 2 {
                    self.block_state.rep = prev_rep;
                }
            }
        }

        self.pending_start = block_end;
        if self.pending_start >= self.window_size.saturating_mul(2) {
            let drop_len = self.pending_start.saturating_sub(self.window_size);
            self.history_buf.drain(..drop_len);
            self.pending_start = self.pending_start.saturating_sub(drop_len);
            self.matcher.advance_base(drop_len);
        }
        Ok(())
    }

    /// 入力チャンクを圧縮して `output` へ追記し、`(消費バイト数, 完了フラグ)` を返します。
    pub fn encode_step(
        &mut self,
        input: &[u8],
        output: &mut Vec<u8>,
        flush: FlushMode,
    ) -> CompressionResult<(usize, bool)> {
        if self.finished {
            return Ok((0, true));
        }
        if !input.is_empty() {
            self.history_buf.extend_from_slice(input);
            if self.options.checksum {
                self.xxh64.update(input);
            }
        }
        let consumed = input.len();
        let max_block = self.window_size.min(MAX_BLOCK_SIZE_LIMIT);

        loop {
            let pending = self.history_buf.len().saturating_sub(self.pending_start);
            match flush {
                FlushMode::None => {
                    if pending < max_block {
                        break;
                    }
                    if !self.header_written {
                        self.write_frame_header(None, output);
                    }
                    self.emit_block(max_block, false, output)?;
                }
                FlushMode::Sync => {
                    if pending == 0 {
                        break;
                    }
                    if !self.header_written {
                        self.write_frame_header(None, output);
                    }
                    self.emit_block(pending.min(max_block), false, output)?;
                }
                FlushMode::Finish => {
                    if !self.header_written {
                        self.write_frame_header(Some(pending as u64), output);
                    }
                    if pending > max_block {
                        self.emit_block(max_block, false, output)?;
                    } else {
                        self.emit_block(pending, true, output)?;
                        if self.options.checksum {
                            let chk = self.xxh64.current_hash_u64() as u32;
                            output.extend_from_slice(&chk.to_le_bytes());
                        }
                        self.finished = true;
                        break;
                    }
                }
            }
        }

        Ok((consumed, self.finished))
    }
}

impl SansIoEncoder for ZstdEncoder {
    fn encode_chunk(
        &mut self,
        input: &[u8],
        output: &mut Vec<u8>,
        flush: FlushMode,
    ) -> CompressionResult<(usize, bool)> {
        self.encode_step(input, output, flush)
    }
}

/// バイト列全体を RFC 8878 Zstandard 形式で一括圧縮します。
pub fn zstd_compress(data: &[u8], level: CompressionLevel) -> CompressionResult<Vec<u8>> {
    let opts = ZstdEncoderOptions::new()
        .with_level(level)
        .with_pledged_size(Some(data.len() as u64));
    let mut encoder = ZstdEncoder::with_options(opts);
    let mut out = Vec::with_capacity((data.len() / 2).saturating_add(32));
    let (consumed, finished) = encoder.encode_step(data, &mut out, FlushMode::Finish)?;
    if !finished || consumed != data.len() {
        return Err(CompressionError::new(
            CompressionErrorKind::CorruptData,
            "Zstandard 一括圧縮が入力末尾まで完了しませんでした",
        ));
    }
    Ok(out)
}
