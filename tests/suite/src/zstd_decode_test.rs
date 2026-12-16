use alloc::vec;
use alloc::vec::Vec;
use dotrs::System::IO::Hashing::XxHash64;
use dotrs_compression::__internal::{
    BackwardBitReader, BackwardBitWriter, FseDecodeTable, FseEncodeTable, LL_BASE, LL_DEFAULT_DIST,
    LL_EXTRA_BITS, ML_BASE, ML_DEFAULT_DIST, ML_EXTRA_BITS, OF_DEFAULT_DIST, ZSTD_HUFF_MAX_BITS,
    ZstdHuffDecoder, ZstdHuffEncoder, encode_ll_code, encode_ml_code, encode_of_code,
};
use dotrs_compression::prelude::{
    CompressionErrorKind, ZstdDecoder, ZstdDecoderOptions, zstd_decompress,
};

fn abs_sum_dist(dist: &[i16]) -> i32 {
    dist.iter()
        .map(|&v| if v == -1 { 1 } else { i32::from(v) })
        .sum()
}

fn verify_fse_ncount_roundtrip(norm: &[i16], accuracy_log: u8, max_sym: usize) -> bool {
    let Ok(enc) = FseEncodeTable::from_normalized(norm, accuracy_log) else {
        return false;
    };
    let Ok(dec_direct) = FseDecodeTable::from_normalized(norm, accuracy_log) else {
        return false;
    };
    let mut header = Vec::new();
    if enc.write_ncount(&mut header).is_err() {
        return false;
    }
    let Ok((dec_parsed, consumed)) = FseDecodeTable::parse_ncount(&header, max_sym, 9) else {
        return false;
    };
    if consumed != header.len() || dec_parsed.accuracy_log() != accuracy_log {
        return false;
    }
    let table_size = 1u16 << accuracy_log;
    for s in 0..table_size {
        if dec_direct.entry(s) != dec_parsed.entry(s) {
            return false;
        }
    }
    true
}

fn verify_fse_seq_roundtrip(enc: &FseEncodeTable, dec: &FseDecodeTable, seq: &[u8]) -> bool {
    let Some(&last_sym) = seq.last() else {
        return false;
    };
    let mut bw = BackwardBitWriter::with_capacity(seq.len().max(4));
    let mut state = enc.init_state_for_first(last_sym);
    for &sym in seq.iter().rev().skip(1) {
        if enc.encode_symbol(&mut state, sym, &mut bw).is_err() {
            return false;
        }
    }
    enc.flush_state(state, &mut bw);
    let encoded = bw.finish();

    let Ok(mut br) = BackwardBitReader::create(&encoded) else {
        return false;
    };
    let Ok(mut d_state) = dec.init_state(&mut br) else {
        return false;
    };
    let mut decoded = Vec::with_capacity(seq.len());
    for i in 0..seq.len() {
        decoded.push(dec.peek_symbol(d_state));
        if i + 1 < seq.len() {
            let Ok(next_s) = dec.update_state(d_state, &mut br) else {
                return false;
            };
            d_state = next_s;
        }
    }
    br.is_exhausted_clean() && decoded == seq
}

fn test_predefined_tables_and_sequence_codes() {
    let sum_ok = LL_DEFAULT_DIST.len() == 36
        && abs_sum_dist(&LL_DEFAULT_DIST) == 64
        && ML_DEFAULT_DIST.len() == 53
        && abs_sum_dist(&ML_DEFAULT_DIST) == 64
        && OF_DEFAULT_DIST.len() == 29
        && abs_sum_dist(&OF_DEFAULT_DIST) == 32;

    let ncount_ok = verify_fse_ncount_roundtrip(&LL_DEFAULT_DIST, 6, 35)
        && verify_fse_ncount_roundtrip(&ML_DEFAULT_DIST, 6, 52)
        && verify_fse_ncount_roundtrip(&OF_DEFAULT_DIST, 5, 28);

    let ll_cases: [u32; 17] = [
        0, 1, 15, 16, 17, 18, 22, 24, 31, 32, 47, 48, 63, 64, 127, 65535, 131071,
    ];
    let mut ll_ok = true;
    for &ll in &ll_cases {
        let (code, extra, bits) = encode_ll_code(ll);
        let base = LL_BASE.get(usize::from(code)).copied().unwrap_or(u32::MAX);
        let exp_bits = LL_EXTRA_BITS.get(usize::from(code)).copied().unwrap_or(255);
        if bits != exp_bits
            || base.saturating_add(extra) != ll
            || (bits < 32 && extra >= (1u32 << bits))
        {
            ll_ok = false;
        }
    }

    let ml_cases: [u32; 18] = [
        3, 4, 34, 35, 36, 37, 42, 43, 50, 51, 66, 83, 99, 130, 131, 258, 259, 131074,
    ];
    let mut ml_ok = true;
    for &ml in &ml_cases {
        let (code, extra, bits) = encode_ml_code(ml);
        let base = ML_BASE.get(usize::from(code)).copied().unwrap_or(u32::MAX);
        let exp_bits = ML_EXTRA_BITS.get(usize::from(code)).copied().unwrap_or(255);
        if bits != exp_bits
            || base.saturating_add(extra) != ml
            || (bits < 32 && extra >= (1u32 << bits))
        {
            ml_ok = false;
        }
    }

    let of_cases: [u32; 11] = [1, 2, 3, 4, 7, 8, 255, 256, 65535, 65536, (1 << 22) + 12345];
    let mut of_ok = true;
    for &of in &of_cases {
        let (code, extra, bits) = encode_of_code(of);
        if code != bits || (1u32 << code).saturating_add(extra) != of || extra >= (1u32 << bits) {
            of_ok = false;
        }
    }

    crate::assert_true(
        sum_ok && ncount_ok && ll_ok && ml_ok && of_ok,
        "Predefined FSE 3表の正規化和・NCount 往復 ＆ LL/ML/OF 符号化境界検証",
    );
}

fn test_fse_ncount_and_roundtrip() {
    let mut skewed_counts = [0u32; 40];
    if let Some(s) = skewed_counts.get_mut(0) {
        *s = 600;
    }
    if let Some(s) = skewed_counts.get_mut(1) {
        *s = 250;
    }
    if let Some(s) = skewed_counts.get_mut(5) {
        *s = 120;
    }
    if let Some(s) = skewed_counts.get_mut(6) {
        *s = 40;
    }
    if let Some(s) = skewed_counts.get_mut(15) {
        *s = 1;
    }
    if let Some(s) = skewed_counts.get_mut(35) {
        *s = 2;
    }

    let mut zero_run_counts = [0u32; 32];
    if let Some(s) = zero_run_counts.get_mut(3) {
        *s = 300;
    }
    if let Some(s) = zero_run_counts.get_mut(18) {
        *s = 200;
    }
    if let Some(s) = zero_run_counts.get_mut(25) {
        *s = 100;
    }
    if let Some(s) = zero_run_counts.get_mut(26) {
        *s = 5;
    }

    let single_counts: [u32; 6] = [0, 0, 512, 0, 0, 0];

    let mut roundtrip_ok = true;
    let mut ncount_cases_ok = true;

    for &(counts, max_sym, max_log) in &[
        (skewed_counts.as_slice(), 39usize, 9u8),
        (zero_run_counts.as_slice(), 31usize, 8u8),
        (single_counts.as_slice(), 5usize, 6u8),
    ] {
        let Ok((norm, acc_log)) = FseEncodeTable::normalize_counts(counts, max_sym, max_log)
        else {
            ncount_cases_ok = false;
            continue;
        };
        if !verify_fse_ncount_roundtrip(&norm, acc_log, max_sym) {
            ncount_cases_ok = false;
        }
        let Ok(enc) = FseEncodeTable::from_normalized(&norm, acc_log) else {
            ncount_cases_ok = false;
            continue;
        };
        let mut buf = Vec::new();
        if enc.write_ncount(&mut buf).is_err() {
            ncount_cases_ok = false;
            continue;
        }
        let Ok((dec, _)) = FseDecodeTable::parse_ncount(&buf, max_sym, max_log) else {
            ncount_cases_ok = false;
            continue;
        };
        if enc.estimate_bits(counts) == 0 && counts.iter().filter(|&&c| c > 0).count() > 1 {
            ncount_cases_ok = false;
        }

        let active_syms: Vec<u8> = norm
            .iter()
            .enumerate()
            .filter_map(|(idx, &p)| if p != 0 { Some(idx as u8) } else { None })
            .collect();
        for &len in &[1usize, 2, 3, 7, 16, 63, 255, 1000, 2000] {
            let mut seq = Vec::with_capacity(len);
            for i in 0..len {
                let pick = (i.wrapping_mul(17).wrapping_add(i / 7)) % active_syms.len().max(1);
                let sym = active_syms.get(pick).copied().unwrap_or(0);
                seq.push(sym);
            }
            if !verify_fse_seq_roundtrip(&enc, &dec, &seq) {
                roundtrip_ok = false;
            }
        }
    }

    // RLE テーブル検証
    let rle_dec = FseDecodeTable::from_rle(0x5A);
    let rle_ok = match BackwardBitReader::create(&[0x01]) {
        Ok(mut br) => match rle_dec.init_state(&mut br) {
            Ok(mut st) => {
                let mut ok = true;
                for i in 0..10 {
                    if rle_dec.peek_symbol(st) != 0x5A {
                        ok = false;
                    }
                    if i + 1 < 10 {
                        match rle_dec.update_state(st, &mut br) {
                            Ok(ns) => st = ns,
                            Err(_) => ok = false,
                        }
                    }
                }
                ok && br.is_exhausted_clean()
            }
            Err(_) => false,
        },
        Err(_) => false,
    };

    // 破損した正規化表や NCount の拒否検証
    let bad_sum_err = FseDecodeTable::from_normalized(&[10, 10], 5);
    let bad_neg_err = FseDecodeTable::from_normalized(&[-2, 34], 5);
    let mut ll_hdr = Vec::new();
    let ll_enc_ok = FseEncodeTable::from_normalized(&LL_DEFAULT_DIST, 6)
        .and_then(|e| e.write_ncount(&mut ll_hdr))
        .is_ok();
    let bad_max_log_err = FseDecodeTable::parse_ncount(&ll_hdr, 35, 5);
    let bad_max_sym_err = FseDecodeTable::parse_ncount(&ll_hdr, 10, 6);

    let err_ok = ll_enc_ok
        && matches!(
            bad_sum_err,
            Err(ref e) if e.kind() == CompressionErrorKind::CorruptData
        )
        && matches!(
            bad_neg_err,
            Err(ref e) if e.kind() == CompressionErrorKind::CorruptData
        )
        && matches!(
            bad_max_log_err,
            Err(ref e) if e.kind() == CompressionErrorKind::CorruptData
        )
        && matches!(
            bad_max_sym_err,
            Err(ref e) if e.kind() == CompressionErrorKind::CorruptData
        );

    crate::assert_true(
        ncount_cases_ok && roundtrip_ok && rle_ok && err_ok,
        "FseEncodeTable / FseDecodeTable NCount 往復・長さ 1..=2000 符号化復号 ＆ 異常系拒否",
    );
}

fn verify_huff_roundtrip(counts: &[u32; 256], data: &[u8], expect_fse_header: Option<bool>) -> bool {
    let Ok(enc) = ZstdHuffEncoder::from_counts(counts, ZSTD_HUFF_MAX_BITS) else {
        return false;
    };
    let mut hdr = Vec::new();
    if enc.serialize_header(&mut hdr).is_err() {
        return false;
    }
    if let Some(want_fse) = expect_fse_header {
        let first = hdr.first().copied().unwrap_or(255);
        if want_fse && first >= 128 {
            return false;
        }
        if !want_fse && first < 128 {
            return false;
        }
    }

    let Ok((dec, consumed)) = ZstdHuffDecoder::parse_header(&hdr) else {
        return false;
    };
    if consumed != hdr.len() {
        return false;
    }
    let Ok(dec_from_w) = ZstdHuffDecoder::from_weights(enc.weights()) else {
        return false;
    };

    let Ok(s1) = enc.encode_1stream(data) else {
        return false;
    };
    let mut out1 = Vec::new();
    if dec.decode_1stream(&s1, data.len(), &mut out1).is_err() || out1 != data {
        return false;
    }
    let mut out1_w = Vec::new();
    if dec_from_w
        .decode_1stream(&s1, data.len(), &mut out1_w)
        .is_err()
        || out1_w != data
    {
        return false;
    }

    if data.len() >= 6 || data.len() == 4 {
        let Ok(s4) = enc.encode_4streams(data) else {
            return false;
        };
        let mut out4 = Vec::new();
        if dec.decode_4streams(&s4, data.len(), &mut out4).is_err() || out4 != data {
            return false;
        }
    }
    true
}

fn test_zstd_huffman_headers_and_streams() {
    // 4bit 直接重みヘッダ（連続 8 シンボル -> dir_len=5 バイト, h >= 128）
    let mut direct_counts = [0u32; 256];
    let mut direct_data = Vec::new();
    for i in 0..8usize {
        if let Some(slot) = direct_counts.get_mut(i) {
            *slot = ((8 - i) as u32).saturating_mul(20);
        }
    }
    for i in 0..500usize {
        let sym = (i * 5 + i / 11) % 8;
        direct_data.push(sym as u8);
    }
    let direct_ok = verify_huff_roundtrip(&direct_counts, &direct_data, Some(false))
        && verify_huff_roundtrip(&direct_counts, &direct_data[..4], Some(false))
        && verify_huff_roundtrip(&direct_counts, &direct_data[..6], Some(false))
        && verify_huff_roundtrip(&direct_counts, &direct_data[..1], Some(false));

    // FSE 圧縮重みヘッダ（シンボル数 240, h < 128）
    let mut fse_counts = [0u32; 256];
    for sym in 0..240usize {
        if let Some(slot) = fse_counts.get_mut(sym) {
            let weight_factor = if sym < 16 {
                400u32
            } else if sym < 64 {
                80u32
            } else if sym < 160 {
                12u32
            } else {
                2u32
            };
            *slot = weight_factor.saturating_add((sym % 7) as u32);
        }
    }
    let mut fse_data = Vec::with_capacity(4096);
    for i in 0..4096usize {
        let sym = if i % 5 == 0 {
            i % 16
        } else if i % 3 == 0 {
            16 + (i % 48)
        } else if i % 2 == 0 {
            64 + (i % 96)
        } else {
            160 + (i % 80)
        };
        fse_data.push(sym as u8);
    }
    let fse_ok = verify_huff_roundtrip(&fse_counts, &fse_data, Some(true))
        && verify_huff_roundtrip(&fse_counts, &fse_data[..7], Some(true))
        && verify_huff_roundtrip(&fse_counts, &fse_data[..255], Some(true));

    // 単一シンボルのみ入力でのフォールバック往復
    let mut single_counts = [0u32; 256];
    if let Some(slot) = single_counts.get_mut(b'Z' as usize) {
        *slot = 128;
    }
    let single_data = vec![b'Z'; 64];
    let single_ok = verify_huff_roundtrip(&single_counts, &single_data, None);

    // 見積もり関数と明示重み構築
    let enc_check = ZstdHuffEncoder::from_counts(&fse_counts, ZSTD_HUFF_MAX_BITS);
    let est_ok = match enc_check {
        Ok(enc) => {
            let e1 = enc.estimate_encoded_bytes(&fse_counts, false);
            let e4 = enc.estimate_encoded_bytes(&fse_counts, true);
            e1 > 0 && e4 > e1
        }
        Err(_) => false,
    };

    // 11 ビット長（w=1 かつ H=11）の重み列からの直接往復
    let mut deep_weights = vec![0u8; 13];
    // 2^10 + 2^9 + 2^8 + 2^7 + 2^6 + 2^5 + 2^4 + 2^3 + 2^2 + 2^1 + 2^0 + 2^0 = 2048 = 2^11
    let w_vals: [u8; 12] = [11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 1];
    for (idx, &w) in w_vals.iter().enumerate() {
        if let Some(slot) = deep_weights.get_mut(idx) {
            *slot = w;
        }
    }
    let deep_ok = match (
        ZstdHuffEncoder::from_weights(&deep_weights),
        ZstdHuffDecoder::from_weights(&deep_weights),
    ) {
        (Ok(d_enc), Ok(d_dec)) => {
            let sample = [0u8, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 10, 11, 0, 1];
            match d_enc.encode_4streams(&sample) {
                Ok(comp) => {
                    let mut out = Vec::new();
                    d_dec.decode_4streams(&comp, sample.len(), &mut out).is_ok() && out == sample
                }
                Err(_) => false,
            }
        }
        _ => false,
    };

    crate::assert_true(
        direct_ok && fse_ok && single_ok && est_ok && deep_ok,
        "ZstdHuffEncoder / ZstdHuffDecoder 4bit直接 & FSEヘッダ・1/4ストリーム・11bit深木往復",
    );
}

fn test_zstd_huffman_error_rejection() {
    let err_empty_w = ZstdHuffDecoder::from_weights(&[]);
    let err_zero_w = ZstdHuffDecoder::from_weights(&[0, 0, 0]);
    let err_non_pow2 = ZstdHuffDecoder::from_weights(&[1, 1, 1]);
    let err_over_11 = ZstdHuffDecoder::from_weights(&[12, 12]);
    let err_over_256 = ZstdHuffDecoder::from_weights(&[1u8; 257]);

    let weights_err_ok = matches!(
        err_empty_w,
        Err(ref e) if e.kind() == CompressionErrorKind::CorruptData
    ) && matches!(
        err_zero_w,
        Err(ref e) if e.kind() == CompressionErrorKind::CorruptData
    ) && matches!(
        err_non_pow2,
        Err(ref e) if e.kind() == CompressionErrorKind::CorruptData
    ) && matches!(
        err_over_11,
        Err(ref e) if e.kind() == CompressionErrorKind::CorruptData
    ) && matches!(
        err_over_256,
        Err(ref e) if e.kind() == CompressionErrorKind::CorruptData
    );

    // 非 2 冪残余となる壊れた 4bit ヘッダ（num_weights = 2: w0=3 (4), w1=1 (1) -> sum=5, rem=3）
    let bad_hdr_non_pow2 = ZstdHuffDecoder::parse_header(&[129, 0x31]);
    // 重み 12 を含む 4bit ヘッダ
    let bad_hdr_w12 = ZstdHuffDecoder::parse_header(&[128, 0xC0]);
    // FSE ヘッダサイズ 0
    let bad_hdr_zero_fse = ZstdHuffDecoder::parse_header(&[0]);
    // 空ヘッダ
    let bad_hdr_eof = ZstdHuffDecoder::parse_header(&[]);

    let hdr_err_ok = matches!(
        bad_hdr_non_pow2,
        Err(ref e) if e.kind() == CompressionErrorKind::CorruptData
    ) && matches!(
        bad_hdr_w12,
        Err(ref e) if e.kind() == CompressionErrorKind::CorruptData
    ) && matches!(
        bad_hdr_zero_fse,
        Err(ref e) if e.kind() == CompressionErrorKind::CorruptData
    ) && matches!(
        bad_hdr_eof,
        Err(ref e) if e.kind() == CompressionErrorKind::UnexpectedEof
    );

    let dec = match ZstdHuffDecoder::from_weights(&[1, 1]) {
        Ok(d) => d,
        Err(_) => {
            crate::assert_true(false, "Zstd Huffman エラー拒否テスト用テーブル構築");
            return;
        }
    };

    let mut out = Vec::new();
    let bad_1s_zero = dec.decode_1stream(&[0x00], 2, &mut out);
    let bad_1s_short = dec.decode_1stream(&[0b100], 5, &mut out);
    let bad_4s_short_jt = dec.decode_4streams(&[1, 0, 1, 0, 1], 8, &mut out);
    let bad_4s_len5 = dec.decode_4streams(&[1, 0, 1, 0, 1, 0, 0x02, 0x02, 0x02, 0x02], 5, &mut out);
    let bad_4s_overflow_jt =
        dec.decode_4streams(&[10, 0, 10, 0, 10, 0, 0x02, 0x02, 0x02, 0x02], 8, &mut out);

    let stream_err_ok = matches!(
        bad_1s_zero,
        Err(ref e) if e.kind() == CompressionErrorKind::CorruptData
    ) && matches!(
        bad_1s_short,
        Err(ref e) if e.kind() == CompressionErrorKind::UnexpectedEof
    ) && matches!(
        bad_4s_short_jt,
        Err(ref e) if e.kind() == CompressionErrorKind::UnexpectedEof
    ) && matches!(
        bad_4s_len5,
        Err(ref e) if e.kind() == CompressionErrorKind::CorruptData
    ) && matches!(
        bad_4s_overflow_jt,
        Err(ref e) if e.kind() == CompressionErrorKind::CorruptData
    );

    crate::assert_true(
        weights_err_ok && hdr_err_ok && stream_err_ok,
        "Zstd Huffman 非2冪重み・最大ビット超過・壊れたジャンプテーブル拒否",
    );
}

fn push_zstd_frame(
    out: &mut Vec<u8>,
    fcs: Option<u8>,
    single_seg: bool,
    win_desc: u8,
    checksum: bool,
    blocks: &[(bool, u8, u32, &[u8])],
    plain_for_checksum: &[u8],
) {
    out.extend_from_slice(&0xFD2F_B528u32.to_le_bytes());
    let fcs_flag = if fcs.is_some() && !single_seg { 2u8 } else { 0u8 };
    out.push((fcs_flag << 6) | (u8::from(single_seg) * 0x20) | (u8::from(checksum) * 0x04));
    if !single_seg {
        out.push(win_desc);
    }
    if let Some(v) = fcs {
        if single_seg {
            out.push(v);
        } else {
            out.extend_from_slice(&u32::from(v).to_le_bytes());
        }
    }
    for &(last, btype, bsize, payload) in blocks {
        let raw = (bsize << 3) | (u32::from(btype) << 1) | u32::from(last);
        let [b0, b1, b2, _] = raw.to_le_bytes();
        out.extend_from_slice(&[b0, b1, b2]);
        out.extend_from_slice(payload);
    }
    if checksum {
        let mut h = XxHash64::with_seed(0);
        h.update(plain_for_checksum);
        out.extend_from_slice(&(h.current_hash_u64() as u32).to_le_bytes());
    }
}

fn encode_predefined_sequences(seqs: &[(u32, u32, u32)], repeat_mode: bool) -> Vec<u8> {
    let mut out = vec![seqs.len() as u8];
    let (Ok(ll_enc), Ok(of_enc), Ok(ml_enc), Some(&(last_ll, last_of, last_ml))) = (
        FseEncodeTable::from_normalized(&LL_DEFAULT_DIST, 6),
        FseEncodeTable::from_normalized(&OF_DEFAULT_DIST, 5),
        FseEncodeTable::from_normalized(&ML_DEFAULT_DIST, 6),
        seqs.last(),
    ) else {
        return out;
    };
    out.push(if repeat_mode { 0xFC } else { 0x00 });
    let ((llc, lle, llb), (ofc, ofe, ofb), (mlc, mle, mlb)) =
        (encode_ll_code(last_ll), encode_of_code(last_of), encode_ml_code(last_ml));
    let (mut ll_s, mut of_s, mut ml_s) = (
        ll_enc.init_state_for_first(llc),
        of_enc.init_state_for_first(ofc),
        ml_enc.init_state_for_first(mlc),
    );
    let mut bw = BackwardBitWriter::with_capacity(64);
    bw.write_bits(lle, llb);
    bw.write_bits(mle, mlb);
    bw.write_bits(ofe, ofb);
    for &(ll, of, ml) in seqs.iter().rev().skip(1) {
        let ((llc, lle, llb), (ofc, ofe, ofb), (mlc, mle, mlb)) =
            (encode_ll_code(ll), encode_of_code(of), encode_ml_code(ml));
        let _ = of_enc.encode_symbol(&mut of_s, ofc, &mut bw);
        let _ = ml_enc.encode_symbol(&mut ml_s, mlc, &mut bw);
        let _ = ll_enc.encode_symbol(&mut ll_s, llc, &mut bw);
        bw.write_bits(lle, llb);
        bw.write_bits(mle, mlb);
        bw.write_bits(ofe, ofb);
    }
    ml_enc.flush_state(ml_s, &mut bw);
    of_enc.flush_state(of_s, &mut bw);
    ll_enc.flush_state(ll_s, &mut bw);
    out.extend_from_slice(&bw.finish());
    out
}

fn build_huff_literals_section(
    enc: &ZstdHuffEncoder,
    literals: &[u8],
    treeless: bool,
    four_streams: bool,
) -> Vec<u8> {
    let mut comp = Vec::new();
    if !treeless {
        let _ = enc.serialize_header(&mut comp);
    }
    let s = if four_streams { enc.encode_4streams(literals) } else { enc.encode_1stream(literals) };
    if let Ok(bytes) = s {
        comp.extend_from_slice(&bytes);
    }
    let hdr = if treeless { 3u32 } else { 2u32 }
        | ((if four_streams { 1u32 } else { 0u32 }) << 2)
        | ((literals.len() as u32) << 4)
        | ((comp.len() as u32) << 14);
    let [b0, b1, b2, _] = hdr.to_le_bytes();
    let mut out = vec![b0, b1, b2];
    out.extend_from_slice(&comp);
    out
}

fn test_zstd_frame_blocks_and_multiframe() {
    let (mut empty_no_chk, mut empty_chk) = (Vec::new(), Vec::new());
    push_zstd_frame(&mut empty_no_chk, Some(0), true, 0, false, &[(true, 0, 0, &[])], &[]);
    push_zstd_frame(&mut empty_chk, Some(0), true, 0, true, &[(true, 0, 0, &[])], &[]);
    let empty_ok = zstd_decompress(&empty_no_chk) == Ok(Vec::new())
        && zstd_decompress(&empty_chk) == Ok(Vec::new());

    let mut expected_raw_rle = b"HelloZstd".to_vec();
    expected_raw_rle.extend_from_slice(&[b'X'; 40]);
    let mut raw_rle_frame = Vec::new();
    push_zstd_frame(
        &mut raw_rle_frame, Some(expected_raw_rle.len() as u8), false, 0, true,
        &[(false, 0, 9, b"HelloZstd"), (true, 1, 40, &[b'X'])], &expected_raw_rle,
    );

    let (lits1, lits2) = (b"ABCDABCD", b"EFGH_EFGH_EFGH");
    let mut counts = [0u32; 256];
    for &b in lits1.iter().chain(lits2.iter()) {
        if let Some(s) = counts.get_mut(usize::from(b)) {
            *s = s.saturating_add(1);
        }
    }
    let Ok(h_enc) = ZstdHuffEncoder::from_counts(&counts, ZSTD_HUFF_MAX_BITS) else {
        crate::assert_true(false, "Zstd フレーム復号テスト用 Huffman 構築");
        return;
    };
    let mut blk1 = build_huff_literals_section(&h_enc, lits1, false, false);
    blk1.extend_from_slice(&encode_predefined_sequences(&[(8, 7, 4)], false));
    let mut blk2 = build_huff_literals_section(&h_enc, lits2, true, true);
    blk2.extend_from_slice(&encode_predefined_sequences(&[(14, 4, 4)], true));

    let mut expected_comp = b"ABCDABCDABCD".to_vec();
    expected_comp.extend_from_slice(lits2);
    expected_comp.extend_from_slice(b"HHHH");
    let mut comp_frame = Vec::new();
    push_zstd_frame(
        &mut comp_frame, Some(expected_comp.len() as u8), false, 0, true,
        &[(false, 2, blk1.len() as u32, &blk1), (true, 2, blk2.len() as u32, &blk2)], &expected_comp,
    );

    let mut combined = Vec::new();
    combined.extend_from_slice(&0x184D_2A55u32.to_le_bytes());
    combined.extend_from_slice(&5u32.to_le_bytes());
    combined.extend_from_slice(b"SKIP!");
    combined.extend_from_slice(&raw_rle_frame);
    combined.extend_from_slice(&comp_frame);

    let mut expected_all = expected_raw_rle;
    expected_all.extend_from_slice(&expected_comp);
    let bulk_ok = zstd_decompress(&combined).as_ref() == Ok(&expected_all);

    let (mut dec, mut streamed_out, mut stream_ok) = (ZstdDecoder::new(), Vec::new(), true);
    for byte in &combined {
        if !matches!(dec.decode_step(core::slice::from_ref(byte), &mut streamed_out, false), Ok((1, false))) {
            stream_ok = false;
        }
    }
    let end_ok = matches!(dec.decode_step(&[], &mut streamed_out, true), Ok((0, true)));
    crate::assert_true(
        empty_ok && bulk_ok && stream_ok && end_ok && streamed_out == expected_all && dec.frame_count() == 3,
        "Zstd 空フレーム・Raw/RLE・1/4ストリーム/Treeless/Repeat・Skippable連結・1B分割復号",
    );
}

fn test_zstd_ll0_repeated_offset_rules() {
    let mut blk = vec![(10u8 << 3)];
    blk.extend_from_slice(b"0123456789");
    blk.extend_from_slice(&encode_predefined_sequences(
        &[(10, 11, 3), (0, 2, 3), (0, 1, 3), (0, 3, 3)],
        false,
    ));

    let mut frame = Vec::new();
    push_zstd_frame(&mut frame, None, false, 0, false, &[(true, 2, blk.len() as u32, &blk)], &[]);
    let ok_seq = zstd_decompress(&frame).as_ref() == Ok(&b"0123456789234923892492".to_vec());

    let mut bad_blk = vec![(4u8 << 3)];
    bad_blk.extend_from_slice(b"ABCD");
    bad_blk.extend_from_slice(&encode_predefined_sequences(&[(4, 4, 3), (0, 3, 3)], false));
    let mut bad_frame = Vec::new();
    push_zstd_frame(&mut bad_frame, None, false, 0, false, &[(true, 2, bad_blk.len() as u32, &bad_blk)], &[]);
    let reject_ok = matches!(zstd_decompress(&bad_frame), Err(ref e) if e.kind() == CompressionErrorKind::CorruptData);

    crate::assert_true(
        ok_seq && reject_ok,
        "Zstd ll == 0 特殊 Repeated_Offset 遷移規則および 0 オフセット化拒否",
    );
}

fn test_zstd_decoder_security_and_errors() {
    let mut big_win_frame = Vec::new();
    push_zstd_frame(&mut big_win_frame, None, false, 20 << 3, false, &[(true, 0, 0, &[])], &[]);
    let mut limited_dec = ZstdDecoder::with_options(ZstdDecoderOptions::new().with_max_window_size(1024 * 1024));
    let win_ok = matches!(
        limited_dec.decode_step(&big_win_frame, &mut Vec::new(), true),
        Err(ref e) if e.kind() == CompressionErrorKind::WindowLimitExceeded
    );

    let mut chk_frame = Vec::new();
    push_zstd_frame(&mut chk_frame, Some(4), true, 0, true, &[(true, 0, 4, b"TEST")], b"TEST");
    if let Some(last) = chk_frame.last_mut() {
        *last ^= 1;
    }
    let chk_ok = matches!(zstd_decompress(&chk_frame), Err(ref e) if e.kind() == CompressionErrorKind::ChecksumMismatch);
    let empty_eof_ok = matches!(zstd_decompress(&[]), Err(ref e) if e.kind() == CompressionErrorKind::UnexpectedEof);
    let bad_magic_ok = matches!(zstd_decompress(&[0, 1, 2, 3]), Err(ref e) if e.kind() == CompressionErrorKind::CorruptData);
    let reserved_ok = matches!(zstd_decompress(&[0x28, 0xB5, 0x2F, 0xFD, 0x08, 0x00]), Err(ref e) if e.kind() == CompressionErrorKind::CorruptData);
    let dict_ok = matches!(zstd_decompress(&[0x28, 0xB5, 0x2F, 0xFD, 0x01, 0x00, 0x2A]), Err(ref e) if e.kind() == CompressionErrorKind::DictionaryMismatch);

    let mut quota_frame = Vec::new();
    push_zstd_frame(&mut quota_frame, Some(8), true, 0, false, &[(true, 1, 8, &[b'Q'])], &[]);
    let mut quota_dec = ZstdDecoder::with_options(ZstdDecoderOptions::new().with_max_output_size(Some(4)));
    let quota_ok = matches!(
        quota_dec.decode_step(&quota_frame, &mut Vec::new(), true),
        Err(ref e) if e.kind() == CompressionErrorKind::QuotaExceeded
    );

    crate::assert_true(
        win_ok && chk_ok && empty_eof_ok && bad_magic_ok && reserved_ok && dict_ok && quota_ok,
        "Zstd WindowLimitExceeded・ChecksumMismatch・QuotaExceeded・不正ヘッダ各種拒否",
    );
}

pub fn run() {
    test_predefined_tables_and_sequence_codes();
    test_fse_ncount_and_roundtrip();
    test_zstd_huffman_headers_and_streams();
    test_zstd_huffman_error_rejection();
    test_zstd_frame_blocks_and_multiframe();
    test_zstd_ll0_repeated_offset_rules();
    test_zstd_decoder_security_and_errors();
}
