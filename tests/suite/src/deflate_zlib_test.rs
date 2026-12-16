use alloc::vec;
use alloc::vec::Vec;
use dotrs::System::IO::{AsyncRead, AsyncWrite, Cursor, Read, Write};
use dotrs::System::Threading::block_on;
use dotrs_compression::__internal::BitWriter;
use dotrs_compression::prelude::{
    Adler32, CompressionError, CompressionErrorKind, CompressionLevel, CompressionMode,
    CompressionResult, DeflateDecoder, DeflateEncoder, DeflateStream, FlushMode, ZLibDecoder,
    ZLibEncoder, ZLibStream, deflate_compress, deflate_decompress, zlib_compress, zlib_decompress,
};

const CL_ORDER: [usize; 19] = [
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
];

fn reverse_code_bits(code: u16, len: u8) -> u32 {
    if len == 0 {
        return 0;
    }
    u32::from(code.reverse_bits() >> (16u8.saturating_sub(len)))
}

fn build_canonical_codes(lengths: &[u8]) -> Vec<(u32, u8)> {
    let mut bl_count = [0u16; 16];
    for &len in lengths {
        if len > 0 {
            if let Some(slot) = bl_count.get_mut(usize::from(len)) {
                *slot = slot.saturating_add(1);
            }
        }
    }
    let mut next_code = [0u16; 16];
    let mut code = 0u16;
    for bits in 1..=15usize {
        let prev = bl_count.get(bits.saturating_sub(1)).copied().unwrap_or(0);
        code = code.wrapping_add(prev) << 1;
        if let Some(slot) = next_code.get_mut(bits) {
            *slot = code;
        }
    }
    let mut out = Vec::with_capacity(lengths.len());
    for &len in lengths {
        if len == 0 {
            out.push((0, 0));
        } else {
            let sym_code = match next_code.get_mut(usize::from(len)) {
                Some(s) => {
                    let c = *s;
                    *s = c.wrapping_add(1);
                    c
                }
                None => 0,
            };
            out.push((reverse_code_bits(sym_code, len), len));
        }
    }
    out
}

fn write_sym(writer: &mut BitWriter, codes: &[(u32, u8)], sym: usize) {
    if let Some(&(code, len)) = codes.get(sym) {
        writer.write_bits(code, len);
    }
}

fn set_lengths(target: &mut [u8], pairs: &[(usize, u8)]) {
    for &(idx, len) in pairs {
        if let Some(slot) = target.get_mut(idx) {
            *slot = len;
        }
    }
}

fn write_dyn_cl_header(w: &mut BitWriter, bfinal: bool, hlit: usize, hdist: usize, cl_lens: &[u8; 19]) {
    w.write_bits(u32::from(bfinal), 1);
    w.write_bits(2, 2);
    w.write_bits((hlit.saturating_sub(257)) as u32, 5);
    w.write_bits((hdist.saturating_sub(1)) as u32, 5);
    w.write_bits(15, 4);
    for &idx in &CL_ORDER {
        w.write_bits(u32::from(cl_lens.get(idx).copied().unwrap_or(0)), 3);
    }
}

fn decode_with_chunks(data: &[u8], chunk_sizes: &[usize]) -> CompressionResult<(Vec<u8>, usize)> {
    let mut decoder = DeflateDecoder::new();
    let mut out = Vec::new();
    let mut offset = 0usize;
    let mut step_idx = 0usize;
    loop {
        let cap = chunk_sizes
            .get(step_idx % chunk_sizes.len().max(1))
            .copied()
            .unwrap_or(1)
            .max(1);
        step_idx = step_idx.saturating_add(1);
        let end = offset.saturating_add(cap).min(data.len());
        let slice = data.get(offset..end).unwrap_or(&[]);
        let eof = end == data.len();
        let (consumed, finished) = decoder.decode_step(slice, &mut out, eof)?;
        offset = offset.saturating_add(consumed);
        if finished || (consumed == 0 && eof) {
            return Ok((out, offset));
        }
    }
}

fn decode_strict_one_byte_feed(data: &[u8]) -> CompressionResult<(Vec<u8>, usize)> {
    let mut decoder = DeflateDecoder::new();
    let mut out = Vec::new();
    let mut total_consumed = 0usize;
    for (idx, &byte) in data.iter().enumerate() {
        let eof = idx + 1 == data.len();
        let (consumed, finished) = decoder.decode_step(&[byte], &mut out, eof)?;
        total_consumed = total_consumed.saturating_add(consumed);
        if finished {
            return Ok((out, total_consumed));
        }
    }
    let (_, finished) = decoder.decode_step(&[], &mut out, true)?;
    if !finished || !decoder.is_finished() {
        return Err(CompressionError::new(
            CompressionErrorKind::UnexpectedEof,
            "1 バイト供給デコードが終端に到達しませんでした",
        ));
    }
    Ok((out, total_consumed))
}

fn make_prng_bytes(len: usize, mut seed: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    for _ in 0..len {
        seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        out.push((seed >> 24) as u8);
    }
    out
}

fn test_adler32() {
    let empty = Adler32::hash_to_u32(b"");
    let wiki = Adler32::hash_to_u32(b"Wikipedia");
    let mut hasher = Adler32::new();
    hasher.update(b"Wiki");
    let mid = hasher.current_hash_u32();
    hasher.update(b"pedia");
    let combined = hasher.finalize();
    let mut resumed = Adler32::with_initial(mid);
    resumed.update(b"pedia");
    hasher.reset();

    let large = make_prng_bytes(102_400, 0x1357_9BDF);
    let expected_large = Adler32::hash_to_u32(&large);
    let mut chunked_hasher = Adler32::new();
    let sizes = [1usize, 7, 5551, 5552, 5553, 123, 999];
    let mut pos = 0usize;
    let mut s_idx = 0usize;
    while pos < large.len() {
        let take = sizes
            .get(s_idx % sizes.len())
            .copied()
            .unwrap_or(1)
            .min(large.len().saturating_sub(pos));
        if let Some(chunk) = large.get(pos..pos + take) {
            chunked_hasher.update(chunk);
        }
        pos = pos.saturating_add(take);
        s_idx = s_idx.saturating_add(1);
    }

    crate::assert_true(
        empty == 1
            && wiki == 0x11E6_0398
            && combined == 0x11E6_0398
            && resumed.finalize() == 0x11E6_0398
            && hasher.finalize() == 1
            && chunked_hasher.finalize() == expected_large,
        "Adler32 空入力・Wikipedia・with_initial/reset・100 KiB 境界跨ぎ分割一致",
    );
}

fn build_dynamic_literal_and_deep_block(bfinal: bool) -> (Vec<u8>, Vec<u8>) {
    let mut lit_lengths = [0u8; 286];
    set_lengths(
        &mut lit_lengths,
        &[
            (65, 1),
            (66, 2),
            (67, 3),
            (69, 4),
            (70, 5),
            (71, 6),
            (72, 7),
            (73, 8),
            (74, 9),
            (75, 10),
            (68, 11),
            (256, 11),
        ],
    );
    let mut cl_lengths = [0u8; 19];
    set_lengths(
        &mut cl_lengths,
        &[
            (0, 3),
            (18, 3),
            (1, 4),
            (2, 4),
            (3, 4),
            (4, 4),
            (5, 4),
            (6, 4),
            (7, 4),
            (8, 4),
            (9, 4),
            (10, 4),
            (11, 4),
            (17, 4),
        ],
    );
    let cl_codes = build_canonical_codes(&cl_lengths);
    let lit_codes = build_canonical_codes(&lit_lengths);
    let mut w = BitWriter::with_capacity(64);
    write_dyn_cl_header(&mut w, bfinal, 286, 1, &cl_lengths);
    write_sym(&mut w, &cl_codes, 18);
    w.write_bits(54, 7);
    for sym in 65..=75usize {
        write_sym(&mut w, &cl_codes, usize::from(lit_lengths.get(sym).copied().unwrap_or(0)));
    }
    write_sym(&mut w, &cl_codes, 18);
    w.write_bits(127, 7);
    write_sym(&mut w, &cl_codes, 18);
    w.write_bits(31, 7);
    write_sym(&mut w, &cl_codes, 11);
    for _ in 0..3 {
        write_sym(&mut w, &cl_codes, 17);
        w.write_bits(7, 3);
    }
    let expected = b"ABCDKJD".to_vec();
    for &ch in &expected {
        write_sym(&mut w, &lit_codes, usize::from(ch));
    }
    write_sym(&mut w, &lit_codes, 256);
    (w.finish(), expected)
}

fn build_dynamic_single_dist_overlap_block() -> (Vec<u8>, Vec<u8>) {
    let mut lit_lengths = [0u8; 286];
    set_lengths(&mut lit_lengths, &[(65, 2), (66, 2), (256, 2), (285, 2)]);
    let dist_lengths = [1u8];
    let mut cl_lengths = [0u8; 19];
    set_lengths(&mut cl_lengths, &[(0, 2), (18, 2), (1, 3), (2, 3), (16, 3), (17, 3)]);
    let cl_codes = build_canonical_codes(&cl_lengths);
    let lit_codes = build_canonical_codes(&lit_lengths);
    let dist_codes = build_canonical_codes(&dist_lengths);

    let mut w = BitWriter::with_capacity(64);
    write_dyn_cl_header(&mut w, true, 286, 1, &cl_lengths);
    write_sym(&mut w, &cl_codes, 18);
    w.write_bits(54, 7);
    write_sym(&mut w, &cl_codes, 2);
    write_sym(&mut w, &cl_codes, 2);
    write_sym(&mut w, &cl_codes, 18);
    w.write_bits(127, 7);
    write_sym(&mut w, &cl_codes, 18);
    w.write_bits(40, 7);
    write_sym(&mut w, &cl_codes, 2);
    write_sym(&mut w, &cl_codes, 18);
    w.write_bits(17, 7);
    write_sym(&mut w, &cl_codes, 2);
    write_sym(&mut w, &cl_codes, 1);
    write_sym(&mut w, &lit_codes, 65);
    write_sym(&mut w, &lit_codes, 66);
    write_sym(&mut w, &lit_codes, 285);
    write_sym(&mut w, &dist_codes, 0);
    write_sym(&mut w, &lit_codes, 256);

    let mut expected = vec![b'A'];
    expected.resize(260, b'B');
    (w.finish(), expected)
}

fn test_deflate_block_types() {
    let stored_empty = [0x01u8, 0x00, 0x00, 0xFF, 0xFF];
    let mut stored_hello = vec![0x01u8, 22, 0x00, !22u8, 0xFF];
    stored_hello.extend_from_slice(b"Hello, Stored Deflate!");
    let fixed_ok = deflate_decompress(&[0x03, 0x00]) == Ok(Vec::new())
        && deflate_decompress(&[0xF3, 0x48, 0xCD, 0xC9, 0xC9, 0x07, 0x00]) == Ok(b"Hello".to_vec())
        && deflate_decompress(&[0x73, 0x74, 0x72, 0x06, 0x00]) == Ok(b"ABC".to_vec())
        && deflate_decompress(&[0x73, 0x74, 0x02, 0x01, 0x00]) == Ok(b"ABBBBB".to_vec());
    let (dyn_deep, dyn_deep_exp) = build_dynamic_literal_and_deep_block(true);
    let (dyn_dist1, dyn_dist1_exp) = build_dynamic_single_dist_overlap_block();

    crate::assert_true(
        deflate_decompress(&stored_empty) == Ok(Vec::new())
            && deflate_decompress(&stored_hello) == Ok(b"Hello, Stored Deflate!".to_vec())
            && fixed_ok
            && deflate_decompress(&dyn_deep) == Ok(dyn_deep_exp)
            && deflate_decompress(&dyn_dist1) == Ok(dyn_dist1_exp),
        "RFC 1951 全 3 ブロック種別 (Stored / Fixed / Dynamic 11bit木・距離0/1木) 完全一致デコード",
    );
}

fn test_streaming_and_overlap() {
    let mut w = BitWriter::with_capacity(128);
    w.write_bits(0, 1);
    w.write_bits(0, 2);
    w.write_aligned_bytes(&[3, 0, !3u8, 0xFF, b'X', b'Y', b'Z']);
    w.write_bits(0, 1);
    w.write_bits(1, 2);
    w.write_bits(reverse_code_bits(0b1100_0101, 8), 8);
    w.write_bits(reverse_code_bits(2, 5), 5);
    w.write_bits(0, 7);
    w.write_bits(1, 1);
    w.write_bits(1, 2);
    w.write_bits(reverse_code_bits(0b1100_0101, 8), 8);
    w.write_bits(0, 5);
    w.write_bits(reverse_code_bits(48 + u16::from(b'!'), 8), 8);
    w.write_bits(0, 7);

    let stream = w.finish();
    let trailer = [0xDEu8, 0xAD, 0xBE, 0xEF];
    let mut with_trailer = stream.clone();
    with_trailer.extend_from_slice(&trailer);

    let mut expected = Vec::new();
    for _ in 0..87 {
        expected.extend_from_slice(b"XYZ");
    }
    expected.resize(expected.len() + 258, b'Z');
    expected.push(b'!');

    let mut dec_full = DeflateDecoder::new();
    let mut out_full = Vec::new();
    let full_ok = dec_full.decode_step(&with_trailer, &mut out_full, true) == Ok((stream.len(), true))
        && dec_full.is_finished()
        && out_full == expected
        && with_trailer.get(stream.len()..) == Some(trailer.as_slice());

    let slide_ok = decode_with_chunks(&with_trailer, &[1]) == Ok((expected.clone(), stream.len()))
        && decode_with_chunks(&with_trailer, &[1, 3, 2, 7, 1, 11, 5, 13, 2])
            == Ok((expected.clone(), stream.len()))
        && decode_strict_one_byte_feed(&with_trailer) == Ok((expected.clone(), stream.len()));

    let mut w32 = BitWriter::with_capacity(4096);
    w32.write_bits(1, 1);
    w32.write_bits(1, 2);
    let mut exp32 = Vec::new();
    for i in 0..300usize {
        let ch = b'A' + (i % 26) as u8;
        exp32.push(ch);
        w32.write_bits(reverse_code_bits(48 + u16::from(ch), 8), 8);
    }
    for _ in 0..140 {
        w32.write_bits(reverse_code_bits(0b1100_0101, 8), 8);
        w32.write_bits(reverse_code_bits(16, 5), 5);
        w32.write_bits(3, 7);
        let start = exp32.len().saturating_sub(260);
        for j in 0..258 {
            exp32.push(exp32.get(start + j).copied().unwrap_or(0));
        }
    }
    w32.write_bits(0, 7);
    let stream32 = w32.finish();
    let wrap32_ok = decode_with_chunks(&stream32, &[1, 2, 5, 17, 1]) == Ok((exp32, stream32.len()));

    dec_full.reset();
    let mut out_reuse = Vec::new();
    let reuse_ok = dec_full.decode_step(&with_trailer, &mut out_reuse, true)
        == Ok((stream.len(), true))
        && out_reuse == expected;

    crate::assert_true(
        full_ok && slide_ok && wrap32_ok && reuse_ok,
        "複数ブロック連結・オーバーラップ一致・1B/乱数分割・トレーラー境界・32KiB窓ラップ",
    );
}

fn is_err_kind<T>(res: &CompressionResult<T>, kind: CompressionErrorKind) -> bool {
    matches!(res, Err(e) if e.kind() == kind)
}

fn check_corrupt_bits(pairs: &[(u32, u8)]) -> bool {
    let mut w = BitWriter::with_capacity(16);
    for &(val, bits) in pairs {
        w.write_bits(val, bits);
    }
    is_err_kind(&deflate_decompress(&w.finish()), CompressionErrorKind::CorruptData)
}

fn test_invalid_deflate_inputs() {
    let empty_ok = is_err_kind(&deflate_decompress(&[]), CompressionErrorKind::UnexpectedEof);
    let btype11_ok = is_err_kind(&deflate_decompress(&[0b0000_0111]), CompressionErrorKind::CorruptData);
    let bad_stored_ok = is_err_kind(
        &deflate_decompress(&[0x01, 0x05, 0x00, 0x00, 0x00]),
        CompressionErrorKind::CorruptData,
    );
    let bad_hlit_ok = check_corrupt_bits(&[(1, 1), (2, 2), (30, 5), (0, 9)]);
    let oversub_ok = check_corrupt_bits(&[(1, 1), (2, 2), (0, 14), (1, 3), (1, 3), (1, 3), (1, 3)]);
    let sym286_ok = check_corrupt_bits(&[(1, 1), (1, 2), (reverse_code_bits(0b1100_0110, 8), 8)]);
    let dist30_ok = check_corrupt_bits(&[
        (1, 1),
        (1, 2),
        (reverse_code_bits(1, 7), 7),
        (reverse_code_bits(30, 5), 5),
    ]);
    let hist_ok = check_corrupt_bits(&[(1, 1), (1, 2), (reverse_code_bits(1, 7), 7), (0, 5)]);
    let incomp_ok = check_corrupt_bits(&[(1, 1), (2, 2), (0, 14), (2, 3), (0, 9)]);

    let eof_ok = is_err_kind(
        &deflate_decompress(&[0x00, 0x00, 0x00, 0xFF, 0xFF]),
        CompressionErrorKind::UnexpectedEof,
    ) && is_err_kind(
        &deflate_decompress(&[0x01, 0x05, 0x00, 0xFA, 0xFF, b'A', b'B']),
        CompressionErrorKind::UnexpectedEof,
    ) && is_err_kind(&deflate_decompress(&[0xF3, 0x48]), CompressionErrorKind::UnexpectedEof);

    let mut lit_len_1d = [0u8; 286];
    set_lengths(&mut lit_len_1d, &[(65, 1), (256, 2), (257, 2)]);
    let mut cl_len_1d = [0u8; 19];
    set_lengths(&mut cl_len_1d, &[(0, 2), (18, 2), (1, 3), (2, 3), (16, 3), (17, 3)]);
    let cl_c = build_canonical_codes(&cl_len_1d);
    let lit_c = build_canonical_codes(&lit_len_1d);
    let mut w_bad_dist1 = BitWriter::with_capacity(64);
    write_dyn_cl_header(&mut w_bad_dist1, true, 286, 1, &cl_len_1d);
    write_sym(&mut w_bad_dist1, &cl_c, 18);
    w_bad_dist1.write_bits(54, 7);
    write_sym(&mut w_bad_dist1, &cl_c, 1);
    write_sym(&mut w_bad_dist1, &cl_c, 18);
    w_bad_dist1.write_bits(127, 7);
    write_sym(&mut w_bad_dist1, &cl_c, 18);
    w_bad_dist1.write_bits(41, 7);
    write_sym(&mut w_bad_dist1, &cl_c, 2);
    write_sym(&mut w_bad_dist1, &cl_c, 2);
    write_sym(&mut w_bad_dist1, &cl_c, 18);
    w_bad_dist1.write_bits(17, 7);
    write_sym(&mut w_bad_dist1, &cl_c, 1);
    write_sym(&mut w_bad_dist1, &lit_c, 65);
    write_sym(&mut w_bad_dist1, &lit_c, 257);
    w_bad_dist1.write_bits(1, 1);
    write_sym(&mut w_bad_dist1, &lit_c, 256);
    let bad_dist1_ok = is_err_kind(
        &deflate_decompress(&w_bad_dist1.finish()),
        CompressionErrorKind::CorruptData,
    );

    crate::assert_true(
        empty_ok
            && btype11_ok
            && bad_stored_ok
            && bad_hlit_ok
            && oversub_ok
            && sym286_ok
            && dist30_ok
            && hist_ok
            && eof_ok
            && incomp_ok
            && bad_dist1_ok,
        "Deflate 不正入力拒否 (空/BTYPE=11/NLEN不一致/HLIT超過/Kraft過大購読/不完全木/286/距離30/未定義距離1/歴史超え/途中EOF)",
    );
}

fn test_deflate_encoder_levels() {
    let levels = [
        CompressionLevel::NoCompression,
        CompressionLevel::Fastest,
        CompressionLevel::Optimal,
        CompressionLevel::SmallestSize,
    ];
    let mut rep_data = Vec::new();
    for i in 0..800usize {
        rep_data.extend_from_slice(b"dotrs-compression DeflateEncoder LZ77+DynamicHuffman! ");
        rep_data.push(b'0' + (i % 10) as u8);
    }
    let random_data = make_prng_bytes(40_000, 0xCAFE_BABE);

    // 極端な偏り頻度（フィボナッチ的頻度分布）で 15bit 深さ制限が確実に動作するデータも作成
    let mut skewed_data = Vec::new();
    let mut count = 1usize;
    for sym in 0..22u8 {
        for _ in 0..count {
            skewed_data.push(sym);
        }
        count = (count.saturating_mul(2)).min(8192);
    }

    let mut all_ok = true;
    for &lv in &levels {
        let Ok(c_empty) = deflate_compress(b"", lv) else {
            all_ok = false;
            continue;
        };
        if deflate_decompress(&c_empty) != Ok(Vec::new()) {
            all_ok = false;
        }

        let Ok(c_rep) = deflate_compress(&rep_data, lv) else {
            all_ok = false;
            continue;
        };
        if deflate_decompress(&c_rep) != Ok(rep_data.clone()) {
            all_ok = false;
        }
        if lv != CompressionLevel::NoCompression && c_rep.len() >= rep_data.len() / 2 {
            all_ok = false;
        }

        let Ok(c_rand) = deflate_compress(&random_data, lv) else {
            all_ok = false;
            continue;
        };
        if deflate_decompress(&c_rand) != Ok(random_data.clone()) {
            all_ok = false;
        }
        // 乱数（複数ブロック）でも Stored 退避により膨張が 1 ブロックあたり 5 バイト以内に抑えられること
        if c_rand.len() > random_data.len().saturating_add(32) {
            all_ok = false;
        }

        let Ok(c_skew) = deflate_compress(&skewed_data, lv) else {
            all_ok = false;
            continue;
        };
        if deflate_decompress(&c_skew) != Ok(skewed_data.clone()) {
            all_ok = false;
        }
    }

    crate::assert_true(
        all_ok,
        "DeflateEncoder Lv 0/1/6/9 往復（空・反復・高エントロピー非膨張・偏り頻度15bit深さ制限）",
    );
}

fn test_deflate_sync_flush_incremental() {
    let mut enc = DeflateEncoder::new(CompressionLevel::Optimal);
    let mut dec = DeflateDecoder::new();
    let mut compressed = Vec::new();
    let mut decompressed = Vec::new();

    let part1 = b"First incremental sync chunk! First incremental sync chunk!";
    let part2 = b"Second final chunk after sync boundary!";

    let step1 = enc.encode_step(part1, &mut compressed, FlushMode::Sync);
    let has_sync_marker = compressed.ends_with(&[0x00, 0x00, 0xFF, 0xFF]);
    let dec1 = dec.decode_step(&compressed, &mut decompressed, false);
    let part1_immediate_ok = step1 == Ok((part1.len(), false))
        && has_sync_marker
        && matches!(dec1, Ok((n, false)) if n == compressed.len())
        && decompressed == part1;

    let prev_comp_len = compressed.len();
    let step2 = enc.encode_step(part2, &mut compressed, FlushMode::Finish);
    let tail = compressed.get(prev_comp_len..).unwrap_or(&[]);
    let dec2 = dec.decode_step(tail, &mut decompressed, true);
    let mut expected = part1.to_vec();
    expected.extend_from_slice(part2);

    crate::assert_true(
        part1_immediate_ok
            && step2 == Ok((part2.len(), true))
            && enc.is_finished()
            && dec2 == Ok((tail.len(), true))
            && dec.is_finished()
            && decompressed == expected,
        "DeflateEncoder FlushMode::Sync (00 00 FF FF 境界生成) による即時インクリメンタル展開",
    );
}

fn test_zlib_errors_and_dictionary() {
    let sample = b"RFC 1950 ZLib roundtrip test payload! RFC 1950 ZLib roundtrip test payload!";
    let Ok(z_bytes) = zlib_compress(sample, CompressionLevel::Optimal) else {
        crate::assert_true(false, "zlib_compress");
        return;
    };
    let roundtrip_ok = zlib_decompress(&z_bytes) == Ok(sample.to_vec());

    // 1 バイト分割供給（ヘッダ・Deflate・Adler32 BE 4B 全境界跨ぎ）
    let mut zdec_1b = ZLibDecoder::new();
    let mut zout_1b = Vec::new();
    let mut zcons_1b = 0usize;
    let mut one_b_ok = true;
    for (idx, &b) in z_bytes.iter().enumerate() {
        let eof = idx + 1 == z_bytes.len();
        match zdec_1b.decode_step(&[b], &mut zout_1b, eof) {
            Ok((c, done)) => {
                zcons_1b = zcons_1b.saturating_add(c);
                if done && !eof {
                    one_b_ok = false;
                }
            }
            Err(_) => one_b_ok = false,
        }
    }
    one_b_ok = one_b_ok && zdec_1b.is_finished() && zcons_1b == z_bytes.len() && zout_1b == sample;

    // 1. (CMF*256 + FLG) % 31 != 0 -> CorruptData
    let mut bad_fcheck = z_bytes.clone();
    if let Some(b) = bad_fcheck.get_mut(1) {
        *b ^= 0x01;
    }
    let bad_fcheck_ok = is_err_kind(&zlib_decompress(&bad_fcheck), CompressionErrorKind::CorruptData);

    // 2. CINFO == 8 (CMF=0x88, FLG=28: 0x881C = 34844, 34844 % 31 == 0) -> CorruptData
    let cinfo8 = [0x88u8, 28, 0x03, 0x00, 0x00, 0x00, 0x00, 0x01];
    let cinfo8_ok = is_err_kind(&zlib_decompress(&cinfo8), CompressionErrorKind::CorruptData);

    // 3. FDICT == 1 辞書未設定 -> DictionaryMismatch (0x78BB: 30907 % 31 == 0, FDICT=0x20)
    let fdict_bytes = [0x78u8, 0xBB, 0x00, 0x00, 0x00, 0x01, 0x03, 0x00, 0x00, 0x00, 0x00, 0x01];
    let fdict_no_dict_ok = is_err_kind(
        &zlib_decompress(&fdict_bytes),
        CompressionErrorKind::DictionaryMismatch,
    );

    // 4. Adler32 トレーラー 1 ビット改ざん -> ChecksumMismatch
    let mut bad_adler = z_bytes.clone();
    if let Some(last) = bad_adler.last_mut() {
        *last ^= 0x01;
    }
    let bad_adler_ok = is_err_kind(
        &zlib_decompress(&bad_adler),
        CompressionErrorKind::ChecksumMismatch,
    );

    // 5. FDICT 辞書付きストリームのデコード一致（"HelloDict!" を辞書から参照）
    let dict = b"HelloDict!";
    let dict_id = Adler32::hash_to_u32(dict).to_be_bytes();
    let mut wd = BitWriter::with_capacity(32);
    wd.write_bits(1, 1);
    wd.write_bits(1, 2);
    wd.write_bits(reverse_code_bits(8, 7), 7); // sym 264 -> len=10
    wd.write_bits(reverse_code_bits(6, 5), 5); // dist code 6 (base=9, extra=2) -> dist=10
    wd.write_bits(1, 2);
    wd.write_bits(0, 7); // EOB
    let defl_dict_payload = wd.finish();
    let mut zlib_with_dict = vec![0x78u8, 0xBB];
    zlib_with_dict.extend_from_slice(&dict_id);
    zlib_with_dict.extend_from_slice(&defl_dict_payload);
    zlib_with_dict.extend_from_slice(&Adler32::hash_to_u32(dict).to_be_bytes());

    let mut dec_dict = ZLibDecoder::with_dictionary(dict);
    let mut out_dict = Vec::new();
    let dict_ok = dec_dict.decode_step(&zlib_with_dict, &mut out_dict, true)
        == Ok((zlib_with_dict.len(), true))
        && out_dict == dict;
    let mut dec_wrong_dict = ZLibDecoder::with_dictionary(b"WrongDict!");
    let wrong_dict_ok = is_err_kind(
        &dec_wrong_dict.decode_step(&zlib_with_dict, &mut Vec::new(), true),
        CompressionErrorKind::DictionaryMismatch,
    );

    // ZLibEncoder リセット再利用確認
    let mut zenc = ZLibEncoder::new(CompressionLevel::Fastest);
    let mut zenc_out = Vec::new();
    let e1 = zenc.encode_step(b"abc", &mut zenc_out, FlushMode::Finish);
    zenc.reset();
    let mut zenc_out2 = Vec::new();
    let e2 = zenc.encode_step(sample, &mut zenc_out2, FlushMode::Finish);
    let zenc_ok = e1 == Ok((3, true))
        && e2 == Ok((sample.len(), true))
        && zlib_decompress(&zenc_out) == Ok(b"abc".to_vec())
        && zlib_decompress(&zenc_out2) == Ok(sample.to_vec());

    crate::assert_true(
        roundtrip_ok
            && one_b_ok
            && bad_fcheck_ok
            && cinfo8_ok
            && fdict_no_dict_ok
            && bad_adler_ok
            && dict_ok
            && wrong_dict_ok
            && zenc_ok,
        "ZLib ヘッダ検証 (mod 31/CINFO=8/FDICT)・Adler32 1bit 改ざん・1B分割・事前辞書デコード",
    );
}

fn test_deflate_and_zlib_streams_sync_async() {
    let mut payload = Vec::new();
    for i in 0..300usize {
        payload.extend_from_slice(b"Async/Sync DeflateStream and ZLibStream payload line! ");
        payload.push(b'A' + (i % 26) as u8);
    }

    // 1. 同期 DeflateStream 往復
    let mut ds_enc = DeflateStream::with_level(Cursor::new(Vec::new()), CompressionLevel::Optimal);
    let ds_w_ok = ds_enc.write_all(&payload).is_ok() && ds_enc.flush().is_ok();
    let ds_encoded = match ds_enc.finish() {
        Ok(c) => c.into_inner(),
        Err(_) => Vec::new(),
    };
    let mut ds_dec = DeflateStream::new(Cursor::new(ds_encoded), CompressionMode::Decompress);
    let mut ds_out = Vec::new();
    let ds_r_ok = ds_dec.read_to_end(&mut ds_out).is_ok() && ds_out == payload;

    // 2. 同期 ZLibStream 往復
    let mut zs_enc = ZLibStream::with_level(Cursor::new(Vec::new()), CompressionLevel::SmallestSize);
    let zs_w_ok = zs_enc.write_all(&payload).is_ok();
    let zs_adler = zs_enc.adler32();
    let zs_encoded = match zs_enc.finish() {
        Ok(c) => c.into_inner(),
        Err(_) => Vec::new(),
    };
    let mut zs_dec = ZLibStream::new(Cursor::new(zs_encoded), CompressionMode::Decompress);
    let mut zs_out = Vec::new();
    let zs_r_ok = zs_dec.read_to_end(&mut zs_out).is_ok()
        && zs_out == payload
        && zs_dec.adler32() == zs_adler;

    // 3. 非同期 ZLibStream & DeflateStream (block_on) 往復
    let async_ok = block_on(async {
        let mut az_enc = ZLibStream::new(Cursor::new(Vec::new()), CompressionMode::Compress);
        if az_enc.write_all_async(&payload).await.is_err() || az_enc.flush_async().await.is_err() {
            return false;
        }
        let Ok(az_cursor) = az_enc.finish_async().await else {
            return false;
        };
        let mut az_dec =
            ZLibStream::new(Cursor::new(az_cursor.into_inner()), CompressionMode::Decompress);
        let mut az_out = Vec::new();
        if az_dec.read_to_end_async(&mut az_out).await.is_err() || az_out != payload {
            return false;
        }

        let mut ad_enc = DeflateStream::with_level(Cursor::new(Vec::new()), CompressionLevel::Fastest);
        if ad_enc.write_all_async(&payload).await.is_err() {
            return false;
        }
        let Ok(ad_cursor) = ad_enc.finish_async().await else {
            return false;
        };
        let mut ad_dec =
            DeflateStream::new(Cursor::new(ad_cursor.into_inner()), CompressionMode::Decompress);
        let mut ad_out = Vec::new();
        ad_dec.read_to_end_async(&mut ad_out).await.is_ok() && ad_out == payload
    });

    crate::assert_true(
        ds_w_ok && ds_r_ok && zs_w_ok && zs_r_ok && async_ok,
        "DeflateStream / ZLibStream 同期 Read/Write ＆ 非同期 AsyncRead/AsyncWrite (finish/finish_async) 往復",
    );
}

pub fn run() {
    test_adler32();
    test_deflate_block_types();
    test_streaming_and_overlap();
    test_invalid_deflate_inputs();
    test_deflate_encoder_levels();
    test_deflate_sync_flush_incremental();
    test_zlib_errors_and_dictionary();
    test_deflate_and_zlib_streams_sync_async();
}
