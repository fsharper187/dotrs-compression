use alloc::vec;
use alloc::vec::Vec;

use crate::common::{
    BackwardBitReader, BackwardBitWriter, BitReader, BitWriter, CompressionError,
    CompressionErrorKind, CompressionResult,
};

const FSE_MIN_TABLE_LOG: u8 = 5;
const FSE_MAX_TABLE_LOG: u8 = 9;

/// `log2(1 + i / 16) * 256` の固定小数点ルックアップテーブル（`estimate_bits` 用）
static LOG2_FRAC_LUT: [u16; 16] = [
    0, 22, 44, 64, 82, 100, 117, 134, 150, 165, 180, 194, 207, 220, 233, 245,
];

#[inline]
const fn corrupt(msg: &'static str) -> CompressionError {
    CompressionError::new(CompressionErrorKind::CorruptData, msg)
}

#[inline]
const fn invalid(msg: &'static str) -> CompressionError {
    CompressionError::new(CompressionErrorKind::InvalidParameter, msg)
}

#[inline]
fn high_bit_u32(val: u32) -> u8 {
    if val == 0 {
        0
    } else {
        31u32.saturating_sub(val.leading_zeros()) as u8
    }
}

/// FSE 復号テーブルの 1 エントリ（RFC 8878 §4.1.1）
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FseDecodeEntry {
    pub symbol: u8,
    pub num_bits: u8,
    pub new_state_base: u16,
}

/// FSE 復号テーブル
#[derive(Clone, Debug)]
pub struct FseDecodeTable {
    accuracy_log: u8,
    entries: Vec<FseDecodeEntry>,
}

/// 正規化確率表の共通検証とテーブルスプレッドを実行します。
fn spread_symbols(norm: &[i16], accuracy_log: u8) -> CompressionResult<(Vec<u8>, Vec<u16>)> {
    if accuracy_log > FSE_MAX_TABLE_LOG || norm.is_empty() || norm.len() > 256 {
        return Err(corrupt("FSE テーブルの精度ログまたはシンボル数が仕様範囲外です"));
    }

    let table_size = 1usize << accuracy_log;
    let table_mask = table_size.saturating_sub(1);
    let mut table_symbols = vec![0u8; table_size];
    let mut occupied = vec![false; table_size];
    let mut symbol_next = Vec::with_capacity(norm.len());
    let mut high_threshold = table_size;
    let mut abs_sum = 0usize;

    for (sym_idx, &prob) in norm.iter().enumerate() {
        if prob < -1 {
            return Err(corrupt("FSE 正規化確率に不正な負値が含まれています"));
        }
        if prob == -1 {
            abs_sum = abs_sum.saturating_add(1);
            high_threshold = high_threshold
                .checked_sub(1)
                .ok_or_else(|| corrupt("FSE 低確率シンボル配置がテーブルサイズを超過しました"))?;
            if let Some(slot) = table_symbols.get_mut(high_threshold) {
                *slot = sym_idx as u8;
            }
            if let Some(occ) = occupied.get_mut(high_threshold) {
                *occ = true;
            }
            symbol_next.push(1);
        } else if prob == 0 {
            symbol_next.push(0);
        } else {
            abs_sum = abs_sum.saturating_add(usize::from(prob as u16));
            symbol_next.push(prob as u16);
        }
    }

    if abs_sum != table_size {
        return Err(corrupt("FSE 正規化確率の絶対値和がテーブルサイズと一致しません"));
    }

    let step = (table_size >> 1)
        .saturating_add(table_size >> 3)
        .saturating_add(3);
    let mut position = 0usize;

    for (sym_idx, &prob) in norm.iter().enumerate() {
        if prob <= 0 {
            continue;
        }
        let sym_u8 = sym_idx as u8;
        for _ in 0..usize::from(prob as u16) {
            let occ = occupied
                .get_mut(position)
                .ok_or_else(|| corrupt("FSE スプレッド位置がテーブル範囲外です"))?;
            if *occ {
                return Err(corrupt("FSE スプレッド配置が衝突しました"));
            }
            *occ = true;
            if let Some(slot) = table_symbols.get_mut(position) {
                *slot = sym_u8;
            }
            if high_threshold > 0 {
                let mut guard = 0usize;
                loop {
                    position = position.saturating_add(step) & table_mask;
                    if position < high_threshold {
                        break;
                    }
                    guard = guard.saturating_add(1);
                    if guard > table_size {
                        return Err(corrupt("FSE スプレッド配置の循環探索が収束しませんでした"));
                    }
                }
            }
        }
    }

    if occupied.iter().any(|&used| !used) {
        return Err(corrupt("FSE テーブルに未割り当てスロットが残っています"));
    }
    Ok((table_symbols, symbol_next))
}

impl FseDecodeTable {
    /// 正規化確率分布配列と `accuracy_log` から `FseDecodeTable` を構築します。
    pub fn from_normalized(norm: &[i16], accuracy_log: u8) -> CompressionResult<Self> {
        let (table_symbols, mut symbol_next) = spread_symbols(norm, accuracy_log)?;
        let table_size = 1usize << accuracy_log;
        let mut entries = Vec::with_capacity(table_size);

        for &sym in &table_symbols {
            let next_slot = symbol_next
                .get_mut(usize::from(sym))
                .ok_or_else(|| corrupt("FSE シンボル状態カウンタの参照に失敗しました"))?;
            let next_state = *next_slot;
            *next_slot = next_state.saturating_add(1);

            let hb = high_bit_u32(u32::from(next_state));
            let num_bits = accuracy_log.saturating_sub(hb);
            let shifted = usize::from(next_state) << num_bits;
            let new_state_base = shifted
                .checked_sub(table_size)
                .ok_or_else(|| corrupt("FSE 遷移ベース状態の計算に失敗しました"))?
                as u16;

            entries.push(FseDecodeEntry {
                symbol: sym,
                num_bits,
                new_state_base,
            });
        }

        Ok(Self {
            accuracy_log,
            entries,
        })
    }

    /// 単一シンボルを繰り返す RLE モード用の FSE 復号テーブルを構築します。
    pub fn from_rle(symbol: u8) -> Self {
        Self {
            accuracy_log: 0,
            entries: vec![FseDecodeEntry {
                symbol,
                num_bits: 0,
                new_state_base: 0,
            }],
        }
    }

    /// RFC 8878 §4.1.1 準拠の可変ビット `NCount` ヘッダを解析し、`(テーブル, 消費バイト数)` を返します。
    pub fn parse_ncount(
        input: &[u8],
        max_symbol: usize,
        max_log: u8,
    ) -> CompressionResult<(Self, usize)> {
        let (table, _, consumed) = Self::parse_ncount_with_norm(input, max_symbol, max_log)?;
        Ok((table, consumed))
    }

    /// RFC 8878 §4.1.1 準拠の可変ビット `NCount` ヘッダを解析し、`(テーブル, 正規化確率表, 消費バイト数)` を返します。
    pub(crate) fn parse_ncount_with_norm(
        input: &[u8],
        max_symbol: usize,
        max_log: u8,
    ) -> CompressionResult<(Self, Vec<i16>, usize)> {
        let mut br = BitReader::new(input);
        let accuracy_log = (br.read_bits(4)? as u8).saturating_add(FSE_MIN_TABLE_LOG);
        if accuracy_log > max_log.min(FSE_MAX_TABLE_LOG) {
            return Err(corrupt("FSE NCount の精度ログが許容上限を超過しています"));
        }

        let table_size = 1i32 << accuracy_log;
        let mut remaining = table_size.saturating_add(1);
        let mut threshold = table_size;
        let mut nb_bits = accuracy_log.saturating_add(1);
        let mut norm = Vec::with_capacity(max_symbol.saturating_add(1).min(256));
        let mut charnum = 0usize;
        let mut previous0 = false;

        while remaining > 1 && charnum <= max_symbol {
            if previous0 {
                let mut repeat = br.read_bits(2)? as usize;
                while repeat == 3 {
                    for _ in 0..3 {
                        if charnum > max_symbol {
                            return Err(corrupt("FSE NCount のゼロ連続数が最大シンボルを超過しました"));
                        }
                        norm.push(0);
                        charnum = charnum.saturating_add(1);
                    }
                    repeat = br.read_bits(2)? as usize;
                }
                for _ in 0..repeat {
                    if charnum > max_symbol {
                        return Err(corrupt("FSE NCount のゼロ連続数が最大シンボルを超過しました"));
                    }
                    norm.push(0);
                    charnum = charnum.saturating_add(1);
                }
                if charnum > max_symbol {
                    return Err(corrupt("FSE NCount のゼロ連続後に残り確率が残存しています"));
                }
            }

            let max_val = (threshold.saturating_mul(2).saturating_sub(1)).saturating_sub(remaining);
            let low = br.read_bits(nb_bits.saturating_sub(1))? as i32;
            let count = if low < max_val {
                low
            } else if br.read_bits(1)? == 0 {
                low
            } else {
                low.saturating_add(threshold).saturating_sub(max_val)
            };

            let prob = count.saturating_sub(1);
            let abs_prob = if prob == -1 { 1 } else { prob };
            remaining = remaining.saturating_sub(abs_prob);
            if remaining < 1 {
                return Err(corrupt("FSE NCount の正規化確率和がテーブルサイズを超過しました"));
            }

            let prob_i16 =
                i16::try_from(prob).map_err(|_| corrupt("FSE NCount の確率値が範囲外です"))?;
            norm.push(prob_i16);
            charnum = charnum.saturating_add(1);
            previous0 = prob == 0;

            while remaining < threshold && nb_bits > 1 {
                nb_bits = nb_bits.saturating_sub(1);
                threshold >>= 1;
            }
        }

        if remaining != 1 {
            return Err(corrupt("FSE NCount の正規化確率和がテーブルサイズに達していません"));
        }

        br.align_to_byte();
        let consumed = br.bytes_consumed();
        let table = Self::from_normalized(&norm, accuracy_log)?;
        Ok((table, norm, consumed))
    }

    /// テーブルの精度ログ (`accuracy_log`) を返します。
    pub const fn accuracy_log(&self) -> u8 {
        self.accuracy_log
    }

    /// 指定状態の復号エントリを取得します。
    pub fn entry(&self, state: u16) -> CompressionResult<FseDecodeEntry> {
        self.entries
            .get(usize::from(state))
            .copied()
            .ok_or_else(|| corrupt("FSE 状態値が復号テーブルの範囲外です"))
    }

    /// 逆方向ビットストリームから初期状態を読み出します。
    pub fn init_state(&self, reader: &mut BackwardBitReader<'_>) -> CompressionResult<u16> {
        let state = reader.read_bits(self.accuracy_log)? as u16;
        if usize::from(state) >= self.entries.len() {
            return Err(corrupt("FSE 初期状態がテーブル範囲外です"));
        }
        Ok(state)
    }

    /// 現在状態に対応するシンボルを返します。
    pub fn peek_symbol(&self, state: u16) -> u8 {
        self.entries
            .get(usize::from(state))
            .map_or(0, |entry| entry.symbol)
    }

    /// 現在状態の遷移ビット数を読み取り、次の状態へ更新します。
    pub fn update_state(
        &self,
        state: u16,
        reader: &mut BackwardBitReader<'_>,
    ) -> CompressionResult<u16> {
        let entry = self.entry(state)?;
        let low = reader.read_bits(entry.num_bits)? as u16;
        let next_state = entry.new_state_base.saturating_add(low);
        if usize::from(next_state) >= self.entries.len() {
            return Err(corrupt("FSE 更新後の状態がテーブル範囲外です"));
        }
        Ok(next_state)
    }
}

/// シンボル別の FSE 符号化補助メタデータ
#[derive(Clone, Copy, Debug)]
struct FseSymEncodeInfo {
    delta_nb_bits: u32,
    sym_offset: u16,
    count_val: u16,
    present: bool,
}

/// FSE 符号化テーブル
#[derive(Clone, Debug)]
pub struct FseEncodeTable {
    accuracy_log: u8,
    norm: Vec<i16>,
    sym_infos: Vec<FseSymEncodeInfo>,
    state_table: Vec<u16>,
}

impl FseEncodeTable {
    /// 生頻度配列 `counts` を正規化し、`(正規化分布, accuracy_log)` を返します。
    pub fn normalize_counts(
        counts: &[u32],
        max_symbol: usize,
        max_log: u8,
    ) -> CompressionResult<(Vec<i16>, u8)> {
        if counts.is_empty() || !(FSE_MIN_TABLE_LOG..=FSE_MAX_TABLE_LOG).contains(&max_log) {
            return Err(invalid("FSE 正規化パラメータが無効です"));
        }
        let eff_max = max_symbol.min(counts.len().saturating_sub(1));
        let slice = counts
            .get(..=eff_max)
            .ok_or_else(|| invalid("FSE 頻度スライスが範囲外です"))?;

        let mut total = 0u64;
        let mut non_zero = 0usize;
        let mut last_nonzero = 0usize;
        for (idx, &c) in slice.iter().enumerate() {
            if c > 0 {
                total = total.saturating_add(u64::from(c));
                non_zero = non_zero.saturating_add(1);
                last_nonzero = idx;
            }
        }
        if total == 0 || non_zero == 0 {
            return Err(invalid("FSE 正規化対象の頻度合計がゼロです"));
        }

        let mut min_log = FSE_MIN_TABLE_LOG;
        while (1usize << min_log) < non_zero && min_log < max_log {
            min_log = min_log.saturating_add(1);
        }
        if (1usize << min_log) < non_zero {
            return Err(invalid("非ゼロシンボル数が FSE 最大テーブルサイズを超過しています"));
        }

        let total_bits = 64u32.saturating_sub(total.leading_zeros()) as u8;
        let accuracy_log = total_bits.saturating_sub(2).clamp(min_log, max_log);
        let table_size = 1u64 << accuracy_log;
        let active_len = last_nonzero.saturating_add(1);
        let mut norm = vec![0i16; active_len];
        let mut remainders: Vec<(u64, usize)> = Vec::with_capacity(non_zero);
        let mut abs_sum = 0u64;

        for (idx, &c) in slice.get(..active_len).unwrap_or(&[]).iter().enumerate() {
            if c == 0 {
                continue;
            }
            let num = u64::from(c).saturating_mul(table_size);
            let scaled = num / total;
            if let Some(slot) = norm.get_mut(idx) {
                if scaled == 0 {
                    *slot = -1;
                    abs_sum = abs_sum.saturating_add(1);
                } else {
                    *slot = scaled as i16;
                    abs_sum = abs_sum.saturating_add(scaled);
                    remainders.push((num % total, idx));
                }
            }
        }

        if abs_sum < table_size {
            let mut deficit = table_size.saturating_sub(abs_sum);
            remainders.sort_unstable_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
            for &(_, idx) in &remainders {
                if deficit == 0 {
                    break;
                }
                if let Some(slot) = norm.get_mut(idx) {
                    *slot = slot.saturating_add(1);
                    deficit = deficit.saturating_sub(1);
                }
            }
            if deficit > 0 {
                let best_idx = slice
                    .get(..active_len)
                    .unwrap_or(&[])
                    .iter()
                    .enumerate()
                    .max_by_key(|&(_, &c)| c)
                    .map_or(0, |(idx, _)| idx);
                if let Some(slot) = norm.get_mut(best_idx) {
                    *slot = if *slot == -1 { 1 } else { *slot }.saturating_add(deficit as i16);
                }
            }
        } else if abs_sum > table_size {
            let mut excess = abs_sum.saturating_sub(table_size);
            while excess > 0 {
                let Some((idx, _)) = norm
                    .iter()
                    .enumerate()
                    .filter(|&(_, &v)| v > 1)
                    .max_by_key(|&(_, &v)| v)
                else {
                    return Err(invalid("FSE 正規化確率の超過分を調整できませんでした"));
                };
                if let Some(slot) = norm.get_mut(idx) {
                    *slot = slot.saturating_sub(1);
                    excess = excess.saturating_sub(1);
                }
            }
        }

        let check_sum: u64 = norm
            .iter()
            .map(|&v| if v == -1 { 1u64 } else { u64::try_from(v).unwrap_or(0) })
            .sum();
        if check_sum != table_size {
            return Err(invalid("FSE 正規化確率の合計検証に失敗しました"));
        }
        Ok((norm, accuracy_log))
    }

    /// 正規化分布と `accuracy_log` から `FseEncodeTable` を構築します。
    pub fn from_normalized(norm: &[i16], accuracy_log: u8) -> CompressionResult<Self> {
        let (table_symbols, _) = spread_symbols(norm, accuracy_log)?;
        let table_size = 1usize << accuracy_log;
        let mut sym_infos = Vec::with_capacity(norm.len());
        let mut running_offset = 0u16;

        for &prob in norm {
            if prob == 0 {
                sym_infos.push(FseSymEncodeInfo {
                    delta_nb_bits: 0,
                    sym_offset: 0,
                    count_val: 0,
                    present: false,
                });
                continue;
            }
            let c: u16 = if prob == -1 { 1 } else { prob as u16 };
            let delta_nb_bits = if c == 1 {
                u32::from(accuracy_log) << 16
            } else {
                let hb = high_bit_u32(u32::from(c.saturating_sub(1)));
                let max_bits_out = accuracy_log.saturating_sub(hb);
                let min_state_plus = (u32::from(c) << max_bits_out)
                    .checked_sub(table_size as u32)
                    .ok_or_else(|| corrupt("FSE 符号化ビット幅閾値の計算に失敗しました"))?;
                (u32::from(max_bits_out) << 16)
                    .checked_sub(min_state_plus)
                    .ok_or_else(|| corrupt("FSE 符号化デルタ計算に失敗しました"))?
            };

            sym_infos.push(FseSymEncodeInfo {
                delta_nb_bits,
                sym_offset: running_offset,
                count_val: c,
                present: true,
            });
            running_offset = running_offset.saturating_add(c);
        }

        let mut state_table = vec![0u16; table_size];
        let mut next_sub = vec![0u16; norm.len()];
        for (pos, &sym) in table_symbols.iter().enumerate() {
            let sym_idx = usize::from(sym);
            let info = sym_infos
                .get(sym_idx)
                .ok_or_else(|| corrupt("FSE 符号化状態テーブル構築中の参照に失敗しました"))?;
            let sub_slot = next_sub
                .get_mut(sym_idx)
                .ok_or_else(|| corrupt("FSE 符号化状態オフセット更新に失敗しました"))?;
            let rel = *sub_slot;
            *sub_slot = rel.saturating_add(1);
            let dst = state_table
                .get_mut(usize::from(info.sym_offset).saturating_add(usize::from(rel)))
                .ok_or_else(|| corrupt("FSE 符号化状態テーブル書込位置が範囲外です"))?;
            *dst = pos as u16;
        }

        Ok(Self {
            accuracy_log,
            norm: norm.to_vec(),
            sym_infos,
            state_table,
        })
    }

    /// RFC 8878 §4.1.1 準拠の可変ビット `NCount` ヘッダを書き出します。
    pub fn write_ncount(&self, out: &mut Vec<u8>) -> CompressionResult<()> {
        if !(FSE_MIN_TABLE_LOG..=FSE_MAX_TABLE_LOG).contains(&self.accuracy_log) {
            return Err(invalid("FSE NCount 書き出しの精度ログは 5..=9 である必要があります"));
        }

        let mut bw = BitWriter::with_capacity(32);
        bw.write_bits(u32::from(self.accuracy_log.saturating_sub(FSE_MIN_TABLE_LOG)), 4);

        let table_size = 1i32 << self.accuracy_log;
        let mut remaining = table_size.saturating_add(1);
        let mut threshold = table_size;
        let mut nb_bits = self.accuracy_log.saturating_add(1);
        let mut idx = 0usize;
        let mut previous0 = false;

        while remaining > 1 {
            if previous0 {
                let mut zero_run = 0usize;
                while let Some(&p) = self.norm.get(idx) {
                    if p != 0 {
                        break;
                    }
                    zero_run = zero_run.saturating_add(1);
                    idx = idx.saturating_add(1);
                }
                while zero_run >= 3 {
                    bw.write_bits(3, 2);
                    zero_run = zero_run.saturating_sub(3);
                }
                bw.write_bits(zero_run as u32, 2);
            }

            let &prob = self
                .norm
                .get(idx)
                .ok_or_else(|| invalid("FSE NCount 書き出し中に分布が途中で終端しました"))?;
            idx = idx.saturating_add(1);

            let val = i32::from(prob).saturating_add(1);
            let abs_prob = if prob == -1 { 1 } else { i32::from(prob) };
            let max_val = (threshold.saturating_mul(2).saturating_sub(1)).saturating_sub(remaining);
            let low_bits = nb_bits.saturating_sub(1);

            if val < max_val {
                bw.write_bits(val as u32, low_bits);
            } else if val < threshold {
                bw.write_bits(val as u32, nb_bits);
            } else {
                bw.write_bits(val.saturating_add(max_val) as u32, nb_bits);
            }

            remaining = remaining.saturating_sub(abs_prob);
            previous0 = prob == 0;

            while remaining < threshold && nb_bits > 1 {
                nb_bits = nb_bits.saturating_sub(1);
                threshold >>= 1;
            }
        }

        out.extend_from_slice(&bw.finish());
        Ok(())
    }

    /// 逆方向ビットストリームへ 1 シンボルを符号化し、状態を遷移させます。
    pub fn encode_symbol(
        &self,
        state: &mut u16,
        symbol: u8,
        writer: &mut BackwardBitWriter,
    ) -> CompressionResult<()> {
        let info = self
            .sym_infos
            .get(usize::from(symbol))
            .ok_or_else(|| invalid("FSE 符号化対象シンボルがテーブル範囲外です"))?;
        if !info.present {
            return Err(invalid("FSE テーブルに確率 0 のシンボルが指定されました"));
        }

        let cur = u32::from(*state);
        let nb_bits_out = (cur.wrapping_add(info.delta_nb_bits) >> 16) as u8;
        writer.write_bits(cur, nb_bits_out);

        let table_size = 1usize << self.accuracy_log;
        let sub_idx = (usize::from(*state).saturating_add(table_size)) >> nb_bits_out;
        let rel = sub_idx
            .checked_sub(usize::from(info.count_val))
            .ok_or_else(|| corrupt("FSE 符号化状態の遷移計算に失敗しました"))?;
        let next_state = self
            .state_table
            .get(usize::from(info.sym_offset).saturating_add(rel))
            .copied()
            .ok_or_else(|| corrupt("FSE 符号化遷移先状態がテーブル範囲外です"))?;
        *state = next_state;
        Ok(())
    }

    /// 最初のシンボル（逆方向符号化の開始点）に対する初期状態を返します。
    pub fn init_state_for_first(&self, symbol: u8) -> u16 {
        self.sym_infos
            .get(usize::from(symbol))
            .filter(|info| info.present)
            .and_then(|info| self.state_table.get(usize::from(info.sym_offset)).copied())
            .unwrap_or(0)
    }

    /// 最終状態を `accuracy_log` ビットとして逆方向ビットストリームへ出力します。
    pub fn flush_state(&self, state: u16, writer: &mut BackwardBitWriter) {
        writer.write_bits(u32::from(state), self.accuracy_log);
    }

    /// 頻度配列 `counts` を本テーブルで符号化した場合のビット数を 1/256 bit 単位で見積もります。
    pub fn estimate_bits(&self, counts: &[u32]) -> u32 {
        let mut total_cost = 0u32;
        for (sym_idx, &count) in counts.iter().enumerate() {
            if count == 0 {
                continue;
            }
            let prob = self.norm.get(sym_idx).copied().unwrap_or(0);
            if prob == 0 {
                return u32::MAX / 2;
            }
            let abs_prob = if prob == -1 { 1u32 } else { u32::from(prob as u16) };
            let hb = high_bit_u32(abs_prob);
            let frac_idx = if hb == 0 {
                0usize
            } else {
                let rem = abs_prob.saturating_sub(1u32 << hb);
                ((rem << 4) >> hb) as usize
            };
            let frac_log = u32::from(LOG2_FRAC_LUT.get(frac_idx).copied().unwrap_or(0));
            let sym_log_256 = (u32::from(hb) << 8).saturating_add(frac_log);
            let bit_cost = (u32::from(self.accuracy_log) << 8).saturating_sub(sym_log_256);
            total_cost = total_cost.saturating_add(count.saturating_mul(bit_cost));
        }
        total_cost
    }
}
