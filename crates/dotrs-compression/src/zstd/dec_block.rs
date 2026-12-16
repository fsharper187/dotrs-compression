use alloc::vec::Vec;

use crate::common::{
    BackwardBitReader, CompressionError, CompressionErrorKind, CompressionResult, RingWindow,
};

use super::fse::FseDecodeTable;
use super::huff::ZstdHuffDecoder;
use super::tables::{
    LL_BASE, LL_DEFAULT_DIST, LL_EXTRA_BITS, ML_BASE, ML_DEFAULT_DIST, ML_EXTRA_BITS,
    OF_DEFAULT_DIST,
};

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
const fn corrupt(msg: &'static str) -> CompressionError {
    CompressionError::new(CompressionErrorKind::CorruptData, msg)
}

#[inline]
fn map_eof_to_corrupt(err: CompressionError) -> CompressionError {
    if err.kind() == CompressionErrorKind::UnexpectedEof {
        corrupt(err.message())
    } else {
        err
    }
}

/// 復号済み 1 シーケンスを表す内部レコード
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct DecodedSequence {
    ll: usize,
    offset_val: u32,
    ml: usize,
}

/// Zstandard ブロック復号用の再利用可能コンテキスト（フレーム内の連続状態を保持）
#[derive(Clone, Debug)]
pub(crate) struct BlockDecodeContext {
    huff_table: Option<ZstdHuffDecoder>,
    ll_table: Option<FseDecodeTable>,
    of_table: Option<FseDecodeTable>,
    ml_table: Option<FseDecodeTable>,
    rep: [u32; 3],
    literals_buf: Vec<u8>,
    seq_buf: Vec<DecodedSequence>,
}

impl BlockDecodeContext {
    /// 初期状態の `BlockDecodeContext` を生成します。
    pub(crate) fn new() -> Self {
        Self {
            huff_table: None,
            ll_table: None,
            of_table: None,
            ml_table: None,
            rep: [1, 4, 8],
            literals_buf: Vec::new(),
            seq_buf: Vec::new(),
        }
    }

    /// フレーム開始時にブロック間テーブルと `Repeated_Offset` 履歴を初期化します。
    pub(crate) fn reset_for_frame(
        &mut self,
        init_huff: Option<&ZstdHuffDecoder>,
        init_fse: Option<&(FseDecodeTable, FseDecodeTable, FseDecodeTable)>,
        init_rep: Option<[u32; 3]>,
    ) {
        self.huff_table = init_huff.cloned();
        if let Some((ll, of, ml)) = init_fse {
            self.ll_table = Some(ll.clone());
            self.of_table = Some(of.clone());
            self.ml_table = Some(ml.clone());
        } else {
            self.ll_table = None;
            self.of_table = None;
            self.ml_table = None;
        }
        self.rep = init_rep.unwrap_or([1, 4, 8]);
        self.literals_buf.clear();
        self.seq_buf.clear();
    }

    /// 1 個の Zstandard ブロック（Raw / RLE / Compressed）を復号し、`out` および `window` へ追記します。
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn decode_block(
        &mut self,
        block_type: u8,
        block_size: usize,
        payload: &[u8],
        window: &mut RingWindow,
        max_block_size: usize,
        max_window_distance: usize,
        out: &mut Vec<u8>,
    ) -> CompressionResult<()> {
        if block_size > max_block_size {
            return Err(corrupt(
                "ブロックサイズがフレームの最大ブロックサイズを超過しています",
            ));
        }

        match block_type {
            0 => {
                if payload.len() != block_size {
                    return Err(corrupt("Raw ブロックのペイロード長がヘッダ値と一致しません"));
                }
                out.extend_from_slice(payload);
                window.push_slice(payload);
                Ok(())
            }
            1 => {
                if payload.len() != 1 {
                    return Err(corrupt("RLE ブロックのペイロード長が 1 バイトではありません"));
                }
                let Some(&byte) = payload.first() else {
                    return Err(corrupt("RLE ブロックの反復バイトが欠落しています"));
                };
                let start = out.len();
                let new_len = start
                    .checked_add(block_size)
                    .ok_or_else(|| corrupt("RLE ブロックの展開後サイズがオーバーフローしました"))?;
                out.resize(new_len, byte);
                if let Some(written) = out.get(start..new_len) {
                    window.push_slice(written);
                }
                Ok(())
            }
            2 => {
                if payload.is_empty() || payload.len() != block_size {
                    return Err(corrupt(
                        "Compressed ブロックのペイロード長が不正です",
                    ));
                }
                let seq_payload = self.decode_literals_section(payload, max_block_size)?;
                self.decode_and_execute_sequences(
                    seq_payload,
                    window,
                    max_block_size,
                    max_window_distance,
                    out,
                )
            }
            _ => Err(corrupt("不正な Zstandard ブロック種別が指定されました")),
        }
    }

    /// Literals_Section（RFC 8878 §3.1.1.3.1）を復号し、後続の Sequences_Section スライスを返します。
    fn decode_literals_section<'a>(
        &mut self,
        payload: &'a [u8],
        max_block_size: usize,
    ) -> CompressionResult<&'a [u8]> {
        let Some(&b0) = payload.first() else {
            return Err(corrupt("Literals_Section の先頭ヘッダが欠落しています"));
        };
        let lbt = b0 & 0x03;
        let size_format = (b0 >> 2) & 0x03;

        if lbt <= 1 {
            let (regen_size, hdr_len) = match size_format {
                0 | 2 => (usize::from(b0 >> 3), 1usize),
                1 => {
                    let Some(&b1) = payload.get(1) else {
                        return Err(corrupt(
                            "Raw/RLE Literals 2 バイトヘッダが途中で終端しました",
                        ));
                    };
                    let sz = usize::from(b0 >> 4) | (usize::from(b1) << 4);
                    (sz, 2usize)
                }
                _ => {
                    let (Some(&b1), Some(&b2)) = (payload.get(1), payload.get(2)) else {
                        return Err(corrupt(
                            "Raw/RLE Literals 3 バイトヘッダが途中で終端しました",
                        ));
                    };
                    let sz = usize::from(b0 >> 4)
                        | (usize::from(b1) << 4)
                        | (usize::from(b2) << 12);
                    (sz, 3usize)
                }
            };

            if regen_size > max_block_size {
                return Err(corrupt(
                    "リテラル展開サイズが最大ブロックサイズを超過しています",
                ));
            }

            self.literals_buf.clear();
            if lbt == 0 {
                let end = hdr_len
                    .checked_add(regen_size)
                    .ok_or_else(|| corrupt("Raw Literals 長の加算がオーバーフローしました"))?;
                let lit_data = payload
                    .get(hdr_len..end)
                    .ok_or_else(|| corrupt("Raw Literals のペイロードが不足しています"))?;
                self.literals_buf.extend_from_slice(lit_data);
                payload
                    .get(end..)
                    .ok_or_else(|| corrupt("Sequences_Section スライスの取得に失敗しました"))
            } else {
                let Some(&byte) = payload.get(hdr_len) else {
                    return Err(corrupt("RLE Literals の反復バイトが欠落しています"));
                };
                self.literals_buf.resize(regen_size, byte);
                let end = hdr_len.saturating_add(1);
                payload
                    .get(end..)
                    .ok_or_else(|| corrupt("Sequences_Section スライスの取得に失敗しました"))
            }
        } else {
            let (four_streams, regen_size, comp_size, hdr_len) = match size_format {
                0 | 1 => {
                    let (Some(&b1), Some(&b2)) = (payload.get(1), payload.get(2)) else {
                        return Err(corrupt(
                            "Huffman Literals 3 バイトヘッダが途中で終端しました",
                        ));
                    };
                    let val = u32::from_le_bytes([b0, b1, b2, 0]);
                    let regen = ((val >> 4) & 0x03FF) as usize;
                    let comp = ((val >> 14) & 0x03FF) as usize;
                    (size_format == 1, regen, comp, 3usize)
                }
                2 => {
                    let (Some(&b1), Some(&b2), Some(&b3)) =
                        (payload.get(1), payload.get(2), payload.get(3))
                    else {
                        return Err(corrupt(
                            "Huffman Literals 4 バイトヘッダが途中で終端しました",
                        ));
                    };
                    let val = u32::from_le_bytes([b0, b1, b2, b3]);
                    let regen = ((val >> 4) & 0x3FFF) as usize;
                    let comp = ((val >> 18) & 0x3FFF) as usize;
                    (true, regen, comp, 4usize)
                }
                _ => {
                    let (Some(&b1), Some(&b2), Some(&b3), Some(&b4)) =
                        (payload.get(1), payload.get(2), payload.get(3), payload.get(4))
                    else {
                        return Err(corrupt(
                            "Huffman Literals 5 バイトヘッダが途中で終端しました",
                        ));
                    };
                    let low = u32::from_le_bytes([b0, b1, b2, b3]);
                    let val = u64::from(low) | (u64::from(b4) << 32);
                    let regen = ((val >> 4) & 0x0003_FFFF) as usize;
                    let comp = ((val >> 22) & 0x0003_FFFF) as usize;
                    (true, regen, comp, 5usize)
                }
            };

            if regen_size > max_block_size {
                return Err(corrupt(
                    "圧縮リテラルの展開サイズが最大ブロックサイズを超過しています",
                ));
            }
            let comp_end = hdr_len
                .checked_add(comp_size)
                .ok_or_else(|| corrupt("圧縮リテラル長がオーバーフローしました"))?;
            let comp_payload = payload
                .get(hdr_len..comp_end)
                .ok_or_else(|| corrupt("圧縮リテラルのペイロードが不足しています"))?;
            let rest = payload
                .get(comp_end..)
                .ok_or_else(|| corrupt("Sequences_Section スライスの取得に失敗しました"))?;

            let lit_streams = if lbt == 2 {
                let (huff, tree_hdr_len) =
                    ZstdHuffDecoder::parse_header(comp_payload).map_err(map_eof_to_corrupt)?;
                self.huff_table = Some(huff);
                comp_payload
                    .get(tree_hdr_len..)
                    .ok_or_else(|| corrupt("Huffman リテラルビットストリームが欠落しています"))?
            } else {
                if self.huff_table.is_none() {
                    return Err(corrupt(
                        "Treeless Literals に対して先行 Huffman テーブルが存在しません",
                    ));
                }
                comp_payload
            };

            let Some(huff) = self.huff_table.as_ref() else {
                return Err(corrupt("Huffman デコードテーブルが未設定です"));
            };
            self.literals_buf.clear();
            if four_streams {
                huff.decode_4streams(lit_streams, regen_size, &mut self.literals_buf)
                    .map_err(map_eof_to_corrupt)?;
            } else {
                huff.decode_1stream(lit_streams, regen_size, &mut self.literals_buf)
                    .map_err(map_eof_to_corrupt)?;
            }
            Ok(rest)
        }
    }

    /// Sequences_Section（RFC 8878 §3.1.1.3.2）を復号してシーケンス実行まで完了します。
    fn decode_and_execute_sequences(
        &mut self,
        seq_payload: &[u8],
        window: &mut RingWindow,
        max_block_size: usize,
        max_window_distance: usize,
        out: &mut Vec<u8>,
    ) -> CompressionResult<()> {
        let Some(&b0) = seq_payload.first() else {
            return Err(corrupt("Sequences_Section ヘッダが欠落しています"));
        };
        let (num_sequences, mut cursor) = if b0 == 0 {
            if seq_payload.len() != 1 {
                return Err(corrupt(
                    "Number_of_Sequences が 0 のブロックに余剰バイトが存在します",
                ));
            }
            if self.literals_buf.len() > max_block_size {
                return Err(corrupt("リテラル展開長が最大ブロックサイズを超過しています"));
            }
            out.extend_from_slice(&self.literals_buf);
            window.push_slice(&self.literals_buf);
            return Ok(());
        } else if b0 < 128 {
            (usize::from(b0), 1usize)
        } else if b0 < 255 {
            let Some(&b1) = seq_payload.get(1) else {
                return Err(corrupt("2 バイト Number_of_Sequences が途中で終端しました"));
            };
            let n = (usize::from(b0.saturating_sub(128)) << 8).saturating_add(usize::from(b1));
            (n, 2usize)
        } else {
            let (Some(&b1), Some(&b2)) = (seq_payload.get(1), seq_payload.get(2)) else {
                return Err(corrupt("3 バイト Number_of_Sequences が途中で終端しました"));
            };
            let n = usize::from(b1)
                .saturating_add(usize::from(b2) << 8)
                .saturating_add(0x7F00);
            (n, 3usize)
        };

        if num_sequences == 0 || num_sequences.saturating_mul(3) > max_block_size {
            return Err(corrupt(
                "Number_of_Sequences がブロック展開可能上限を超過または不正です",
            ));
        }

        let Some(&mode_byte) = seq_payload.get(cursor) else {
            return Err(corrupt("Symbol_Compression_Modes バイトが欠落しています"));
        };
        cursor = cursor.saturating_add(1);
        if (mode_byte & 0x03) != 0 {
            return Err(corrupt(
                "Symbol_Compression_Modes の予約ビットが非ゼロです",
            ));
        }

        let ll_mode = (mode_byte >> 6) & 0x03;
        let of_mode = (mode_byte >> 4) & 0x03;
        let ml_mode = (mode_byte >> 2) & 0x03;

        let ll_table = resolve_seq_table(
            ll_mode,
            seq_payload,
            &mut cursor,
            &LL_DEFAULT_DIST,
            PREDEFINED_LL_LOG,
            MAX_LL_SYMBOL,
            MAX_LL_LOG,
            self.ll_table.as_ref(),
        )?;
        let of_table = resolve_seq_table(
            of_mode,
            seq_payload,
            &mut cursor,
            &OF_DEFAULT_DIST,
            PREDEFINED_OF_LOG,
            MAX_OF_SYMBOL,
            MAX_OF_LOG,
            self.of_table.as_ref(),
        )?;
        let ml_table = resolve_seq_table(
            ml_mode,
            seq_payload,
            &mut cursor,
            &ML_DEFAULT_DIST,
            PREDEFINED_ML_LOG,
            MAX_ML_SYMBOL,
            MAX_ML_LOG,
            self.ml_table.as_ref(),
        )?;

        self.ll_table = Some(ll_table);
        self.of_table = Some(of_table);
        self.ml_table = Some(ml_table);

        let (Some(ll_tbl), Some(of_tbl), Some(ml_tbl)) = (
            self.ll_table.as_ref(),
            self.of_table.as_ref(),
            self.ml_table.as_ref(),
        ) else {
            return Err(corrupt("シーケンス復号テーブルが初期化されていません"));
        };

        let seq_bits = seq_payload
            .get(cursor..)
            .ok_or_else(|| corrupt("シーケンスビットストリーム領域が欠落しています"))?;
        if seq_bits.is_empty() {
            return Err(corrupt("シーケンスビットストリームが空です"));
        }

        let mut br = BackwardBitReader::create(seq_bits).map_err(map_eof_to_corrupt)?;
        let mut ll_state = ll_tbl.init_state(&mut br).map_err(map_eof_to_corrupt)?;
        let mut of_state = of_tbl.init_state(&mut br).map_err(map_eof_to_corrupt)?;
        let mut ml_state = ml_tbl.init_state(&mut br).map_err(map_eof_to_corrupt)?;

        self.seq_buf.clear();
        self.seq_buf.reserve(num_sequences);

        for idx in 0..num_sequences {
            let of_code = of_tbl.peek_symbol(of_state);
            let ml_code = ml_tbl.peek_symbol(ml_state);
            let ll_code = ll_tbl.peek_symbol(ll_state);

            if usize::from(of_code) > MAX_OF_SYMBOL
                || usize::from(ll_code) > MAX_LL_SYMBOL
                || usize::from(ml_code) > MAX_ML_SYMBOL
            {
                return Err(corrupt("シーケンスシンボルコードが仕様上限を超過しています"));
            }

            let offset_val = read_offset_value(&mut br, of_code)?;

            let ml_base = ML_BASE
                .get(usize::from(ml_code))
                .copied()
                .ok_or_else(|| corrupt("Match_Length_Code のベース値参照が範囲外です"))?;
            let ml_bits = ML_EXTRA_BITS
                .get(usize::from(ml_code))
                .copied()
                .ok_or_else(|| corrupt("Match_Length_Code の追加ビット幅参照が範囲外です"))?;
            let ml_extra = br.read_bits(ml_bits).map_err(map_eof_to_corrupt)?;
            let ml = usize::try_from(ml_base.saturating_add(ml_extra))
                .map_err(|_| corrupt("Match_Length がアドレス空間上限を超過しました"))?;

            let ll_base = LL_BASE
                .get(usize::from(ll_code))
                .copied()
                .ok_or_else(|| corrupt("Literal_Length_Code のベース値参照が範囲外です"))?;
            let ll_bits = LL_EXTRA_BITS
                .get(usize::from(ll_code))
                .copied()
                .ok_or_else(|| corrupt("Literal_Length_Code の追加ビット幅参照が範囲外です"))?;
            let ll_extra = br.read_bits(ll_bits).map_err(map_eof_to_corrupt)?;
            let ll = usize::try_from(ll_base.saturating_add(ll_extra))
                .map_err(|_| corrupt("Literal_Length がアドレス空間上限を超過しました"))?;

            self.seq_buf.push(DecodedSequence { ll, offset_val, ml });

            if idx + 1 < num_sequences {
                ll_state = ll_tbl
                    .update_state(ll_state, &mut br)
                    .map_err(map_eof_to_corrupt)?;
                ml_state = ml_tbl
                    .update_state(ml_state, &mut br)
                    .map_err(map_eof_to_corrupt)?;
                of_state = of_tbl
                    .update_state(of_state, &mut br)
                    .map_err(map_eof_to_corrupt)?;
            }
        }

        if !br.is_exhausted_clean() {
            return Err(corrupt(
                "シーケンスビットストリーム終端に余剰または不足ビットが存在します",
            ));
        }

        execute_sequences(
            &self.seq_buf,
            &self.literals_buf,
            &mut self.rep,
            window,
            max_block_size,
            max_window_distance,
            out,
        )
    }
}

/// シーケンスの Symbol_Compression_Mode（0..=3）に従って FSE テーブルを解決します。
#[allow(clippy::too_many_arguments)]
fn resolve_seq_table(
    mode: u8,
    seq_payload: &[u8],
    cursor: &mut usize,
    predefined_dist: &[i16],
    predefined_log: u8,
    max_symbol: usize,
    max_log: u8,
    prev_table: Option<&FseDecodeTable>,
) -> CompressionResult<FseDecodeTable> {
    match mode {
        0 => FseDecodeTable::from_normalized(predefined_dist, predefined_log),
        1 => {
            let Some(&sym) = seq_payload.get(*cursor) else {
                return Err(corrupt("RLE シーケンステーブルのシンボル値が欠落しています"));
            };
            if usize::from(sym) > max_symbol {
                return Err(corrupt(
                    "RLE シーケンステーブルのシンボル値が仕様上限を超過しています",
                ));
            }
            *cursor = cursor.saturating_add(1);
            Ok(FseDecodeTable::from_rle(sym))
        }
        2 => {
            let rest = seq_payload
                .get(*cursor..)
                .ok_or_else(|| corrupt("FSE シーケンステーブル NCount ヘッダが欠落しています"))?;
            let (table, used) =
                FseDecodeTable::parse_ncount(rest, max_symbol, max_log).map_err(map_eof_to_corrupt)?;
            *cursor = cursor.saturating_add(used);
            Ok(table)
        }
        _ => prev_table
            .cloned()
            .ok_or_else(|| corrupt("Repeat シーケンステーブルに対して先行テーブルが存在しません")),
    }
}

/// `BackwardBitReader` の 1 回あたり 25 bit 上限を守って `Offset_Code` 拡張ビットを読み取ります。
fn read_offset_value(br: &mut BackwardBitReader<'_>, of_code: u8) -> CompressionResult<u32> {
    let extra = if of_code <= 25 {
        br.read_bits(of_code).map_err(map_eof_to_corrupt)?
    } else {
        let hi_bits = of_code.saturating_sub(16);
        let hi = br.read_bits(hi_bits).map_err(map_eof_to_corrupt)?;
        let lo = br.read_bits(16).map_err(map_eof_to_corrupt)?;
        (hi << 16) | lo
    };
    (1u32 << of_code)
        .checked_add(extra)
        .ok_or_else(|| corrupt("オフセット値の計算が 32 bit 上限を超過しました"))
}

/// 復号済みシーケンス列を実行し、リテラル追記・`Repeated_Offset` 更新・一致コピーを行います。
fn execute_sequences(
    seqs: &[DecodedSequence],
    literals: &[u8],
    rep: &mut [u32; 3],
    window: &mut RingWindow,
    max_block_size: usize,
    max_window_distance: usize,
    out: &mut Vec<u8>,
) -> CompressionResult<()> {
    let mut lit_cursor = 0usize;
    let mut block_out_len = 0usize;

    for seq in seqs {
        let lit_end = lit_cursor
            .checked_add(seq.ll)
            .ok_or_else(|| corrupt("シーケンスのリテラル長がオーバーフローしました"))?;
        let lit_slice = literals
            .get(lit_cursor..lit_end)
            .ok_or_else(|| corrupt("シーケンスのリテラル長がリテラル残長を超過しています"))?;

        block_out_len = block_out_len
            .checked_add(seq.ll)
            .ok_or_else(|| corrupt("ブロック展開サイズがオーバーフローしました"))?;
        if block_out_len > max_block_size {
            return Err(corrupt(
                "ブロック展開サイズが最大ブロックサイズを超過しています",
            ));
        }
        out.extend_from_slice(lit_slice);
        window.push_slice(lit_slice);
        lit_cursor = lit_end;

        let [r0, r1, r2] = *rep;
        let dist_u32 = if seq.offset_val > 3 {
            let d = seq.offset_val.saturating_sub(3);
            *rep = [d, r0, r1];
            d
        } else if seq.ll > 0 {
            match seq.offset_val {
                1 => r0,
                2 => {
                    *rep = [r1, r0, r2];
                    r1
                }
                _ => {
                    *rep = [r2, r0, r1];
                    r2
                }
            }
        } else {
            match seq.offset_val {
                1 => {
                    *rep = [r1, r0, r2];
                    r1
                }
                2 => {
                    *rep = [r2, r0, r1];
                    r2
                }
                _ => {
                    let off = r0.checked_sub(1).unwrap_or(0);
                    if off == 0 {
                        return Err(corrupt(
                            "ll == 0 の特殊オフセット計算結果が 0 になりました",
                        ));
                    }
                    *rep = [off, r0, r1];
                    off
                }
            }
        };

        let distance = usize::try_from(dist_u32)
            .map_err(|_| corrupt("一致距離がアドレス空間の上限を超過しています"))?;
        if distance == 0 || distance > max_window_distance {
            return Err(corrupt(
                "一致距離がフレームの最大ウィンドウ距離を超過しています",
            ));
        }

        block_out_len = block_out_len
            .checked_add(seq.ml)
            .ok_or_else(|| corrupt("ブロック展開サイズがオーバーフローしました"))?;
        if block_out_len > max_block_size {
            return Err(corrupt(
                "ブロック展開サイズが最大ブロックサイズを超過しています",
            ));
        }
        window.copy_match(distance, seq.ml, out)?;
    }

    if lit_cursor < literals.len() {
        let tail = literals
            .get(lit_cursor..)
            .ok_or_else(|| corrupt("末尾余剰リテラルの取得に失敗しました"))?;
        block_out_len = block_out_len
            .checked_add(tail.len())
            .ok_or_else(|| corrupt("ブロック展開サイズがオーバーフローしました"))?;
        if block_out_len > max_block_size {
            return Err(corrupt(
                "ブロック展開サイズが最大ブロックサイズを超過しています",
            ));
        }
        out.extend_from_slice(tail);
        window.push_slice(tail);
    }

    Ok(())
}
