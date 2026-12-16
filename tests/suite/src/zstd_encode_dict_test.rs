use alloc::vec;
use alloc::vec::Vec;
use dotrs::System::IO::{AsyncRead, AsyncWrite, Cursor, Read, Write};
use dotrs::System::Threading::block_on;
use dotrs_compression::prelude::{
    CompressionErrorKind, CompressionLevel, CompressionMode, FlushMode, ZSTD_DICT_MAGIC,
    ZstandardStream, ZstdDictTrainOptions, ZstdDictionary, ZstdEncoder, ZstdEncoderOptions,
    zstd_compress, zstd_compress_with_dict, zstd_decompress, zstd_decompress_with_dict,
};

fn build_mixed_payload(len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    let mut i = 0usize;
    while out.len() < len {
        let line = match i % 4 {
            0 => b"{\"id\":0001,\"kind\":\"alpha\",\"status\":\"ACTIVE\",\"msg\":\"repeat_text_segment\"}".as_slice(),
            1 => b"HEADER|zstd|block|cross|boundary|payload|0123456789ABCDEF|".as_slice(),
            2 => b"LogEntry: subsystem=compression level=fast_lazy sequence=match_ok\n".as_slice(),
            _ => &[0x00, 0xFF, 0x7F, 0x80, 0x1B, 0x55, 0xAA, (i & 0xFF) as u8],
        };
        let take = line.len().min(len.saturating_sub(out.len()));
        if let Some(s) = line.get(..take) {
            out.extend_from_slice(s);
        }
        i = i.saturating_add(1);
    }
    out
}

fn build_prng_payload(len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    let mut state = 0x9E37_79B9_7F4A_7C15u64;
    while out.len() < len {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        for b in state.to_le_bytes() {
            if out.len() >= len {
                break;
            }
            out.push(b);
        }
    }
    out
}

fn test_zstd_levels_fast_and_lazy_roundtrip() {
    let empty: Vec<u8> = Vec::new();
    let rle_100k = vec![b'Z'; 100 * 1024];
    let mixed_200k = build_mixed_payload(200 * 1024);
    let rand_64k = build_prng_payload(64 * 1024);

    let levels = [
        CompressionLevel::NoCompression,
        CompressionLevel::Level(1),
        CompressionLevel::Level(2),
        CompressionLevel::Level(3),
        CompressionLevel::Level(4),
        CompressionLevel::Level(5),
        CompressionLevel::Level(6),
        CompressionLevel::Level(7),
        CompressionLevel::Level(8),
        CompressionLevel::Level(9),
    ];

    let mut all_ok = true;
    for &lvl in &levels {
        for (idx, src) in [&empty, &rle_100k, &mixed_200k, &rand_64k].iter().enumerate() {
            let Ok(comp) = zstd_compress(src, lvl) else {
                all_ok = false;
                continue;
            };
            if idx == 3 && comp.len() > rand_64k.len().saturating_add(64) {
                all_ok = false;
            }
            if zstd_decompress(&comp).as_ref() != Ok(*src) {
                all_ok = false;
            }
        }
    }

    // チェックサム有効 + pledged_size 指定 + reset 再利用検証
    let opts = ZstdEncoderOptions::new()
        .with_level(CompressionLevel::Level(6))
        .with_checksum(true)
        .with_window_log(Some(18))
        .with_pledged_size(Some(mixed_200k.len() as u64));
    let mut enc = ZstdEncoder::with_options(opts);
    let mut chk_comp = Vec::new();
    let mut pos = 0usize;
    let mut step_ok = true;
    while pos < mixed_200k.len() {
        let end = pos.saturating_add(31_337).min(mixed_200k.len());
        let chunk = mixed_200k.get(pos..end).unwrap_or(&[]);
        let flush = if end == mixed_200k.len() {
            FlushMode::Finish
        } else {
            FlushMode::None
        };
        match enc.encode_step(chunk, &mut chk_comp, flush) {
            Ok((c, fin)) if c == chunk.len() && fin == (end == mixed_200k.len()) => {}
            _ => step_ok = false,
        }
        pos = end;
    }
    let chk_dec_ok = zstd_decompress(&chk_comp).as_ref() == Ok(&mixed_200k);

    let mut reuse_enc = ZstdEncoder::with_options(
        ZstdEncoderOptions::new()
            .with_level(CompressionLevel::Level(5))
            .with_checksum(true),
    );
    let mut first_out = Vec::new();
    let first_ok =
        matches!(reuse_enc.encode_step(b"first-frame", &mut first_out, FlushMode::Finish), Ok((11, true)))
            && zstd_decompress(&first_out) == Ok(b"first-frame".to_vec());
    reuse_enc.reset();
    let mut reset_out = Vec::new();
    let reset_ok = first_ok
        && matches!(reuse_enc.encode_step(b"reset-zstd", &mut reset_out, FlushMode::Finish), Ok((10, true)))
        && zstd_decompress(&reset_out) == Ok(b"reset-zstd".to_vec());

    crate::assert_true(
        all_ok && step_ok && chk_dec_ok && reset_ok,
        "Zstd Lv 1..=9 (Fast/DoubleFast/Greedy/Lazy/Lazy2) ＆ NoCompression 全入力往復・チェックサム検証",
    );
}

fn test_zstd_level_compression_ratio_progression() {
    let mut corpus = Vec::with_capacity(128 * 1024);
    for i in 0..2048usize {
        corpus.extend_from_slice(b"function compress_record(id=");
        corpus.push(b'0' + (i % 10) as u8);
        corpus.extend_from_slice(b", mode=zstd_lazy) { return match_distance + ");
        corpus.push(b'A' + ((i / 10) % 26) as u8);
        corpus.extend_from_slice(b"; }\n");
    }

    let c1 = zstd_compress(&corpus, CompressionLevel::Level(1));
    let c4 = zstd_compress(&corpus, CompressionLevel::Level(4));
    let c9 = zstd_compress(&corpus, CompressionLevel::Level(9));

    let ratio_ok = match (c1, c4, c9) {
        (Ok(b1), Ok(b4), Ok(b9)) => {
            b4.len() <= b1.len()
                && b9.len() <= b4.len()
                && b9.len() < b1.len()
                && zstd_decompress(&b1).as_ref() == Ok(&corpus)
                && zstd_decompress(&b4).as_ref() == Ok(&corpus)
                && zstd_decompress(&b9).as_ref() == Ok(&corpus)
        }
        _ => false,
    };

    crate::assert_true(
        ratio_ok,
        "Zstd Lv 1 -> Lv 4 -> Lv 9 レベル上昇に伴う圧縮サイズ縮小検証",
    );
}

fn test_zstd_stream_sync_async_and_chunked() {
    let payload = build_mixed_payload(200 * 1024);

    // 同期 137B 分割 Write + flush + finish -> 同期 Read
    let mut sync_enc =
        ZstandardStream::with_level(Cursor::new(Vec::new()), CompressionLevel::Level(5));
    let mut w_ok = true;
    for chunk in payload.chunks(137) {
        if sync_enc.write_all(chunk).is_err() {
            w_ok = false;
            break;
        }
    }
    if sync_enc.flush().is_err() {
        w_ok = false;
    }
    let encoded_sync = match sync_enc.finish() {
        Ok(c) => c.into_inner(),
        Err(_) => Vec::new(),
    };

    let mut sync_dec = ZstandardStream::new(Cursor::new(encoded_sync), CompressionMode::Decompress);
    let mut sync_out = Vec::new();
    let r_ok = sync_dec.read_to_end(&mut sync_out).is_ok() && sync_out == payload;

    let bad_finish =
        ZstandardStream::new(Cursor::new(Vec::<u8>::new()), CompressionMode::Decompress).finish();
    let bad_finish_ok =
        matches!(bad_finish, Err(ref e) if e.kind() == CompressionErrorKind::InvalidParameter);

    // 非同期 AsyncWrite / AsyncRead (finish_async)
    let async_ok = block_on(async {
        let opts = ZstdEncoderOptions::new()
            .with_level(CompressionLevel::Level(7))
            .with_checksum(true);
        let mut a_enc = ZstandardStream::with_encoder_options(Cursor::new(Vec::new()), opts);
        if a_enc.write_all_async(&payload).await.is_err() || a_enc.flush_async().await.is_err() {
            return false;
        }
        let Ok(a_cursor) = a_enc.finish_async().await else {
            return false;
        };
        let mut a_dec =
            ZstandardStream::new(Cursor::new(a_cursor.into_inner()), CompressionMode::Decompress);
        let mut a_out = Vec::new();
        a_dec.read_to_end_async(&mut a_out).await.is_ok() && a_out == payload
    });

    crate::assert_true(
        w_ok && r_ok && bad_finish_ok && async_ok,
        "ZstandardStream 同期 137B 分割 Read/Write ＆ 非同期 AsyncRead/AsyncWrite 往復",
    );
}

fn build_structured_json_log(len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    let mut seq = 0usize;
    let kinds = [
        b"alpha".as_slice(),
        b"beta_v2".as_slice(),
        b"gamma_opt".as_slice(),
        b"delta_ultra".as_slice(),
    ];
    let statuses = [b"OK".as_slice(), b"WARN".as_slice(), b"RETRY".as_slice()];
    while out.len() < len {
        let k = kinds.get(seq % kinds.len()).copied().unwrap_or(b"alpha");
        let st = statuses.get((seq / 3) % statuses.len()).copied().unwrap_or(b"OK");
        let d0 = b'0' + ((seq / 100) % 10) as u8;
        let d1 = b'0' + ((seq / 10) % 10) as u8;
        let d2 = b'0' + (seq % 10) as u8;
        let mut line = Vec::with_capacity(128);
        line.extend_from_slice(b"{\"seq\":");
        line.extend_from_slice(&[d0, d1, d2]);
        line.extend_from_slice(b",\"service\":\"compress\",\"kind\":\"");
        line.extend_from_slice(k);
        line.extend_from_slice(b"\",\"status\":\"");
        line.extend_from_slice(st);
        line.extend_from_slice(b"\",\"payload\":\"shared_template_field_");
        line.extend_from_slice(k);
        line.extend_from_slice(b"\"}\n");
        let take = line.len().min(len.saturating_sub(out.len()));
        if let Some(s) = line.get(..take) {
            out.extend_from_slice(s);
        }
        seq = seq.saturating_add(1);
    }
    out
}

fn build_chunk_boundary_ll_zero_payload() -> Vec<u8> {
    let pat_a = b"[CHUNK_BOUNDARY_PATTERN_ALPHA_0123456789_ABCDEF]";
    let pat_b = b"{REP_SEQ_BETA_XYZ_9876543210_MATCH_TEST}";
    let pat_c = b"<GAMMA_CONTIGUOUS_ZERO_LIT_SEGMENT_00112233>";
    let mut out = Vec::with_capacity(20 * 1024);
    out.extend_from_slice(pat_a);
    out.extend_from_slice(pat_b);
    out.extend_from_slice(pat_c);

    // 4095, 4096, 4097 および 8191, 8192, 8193 付近に ll == 0 連続マッチを発生させる
    let targets = [4095usize, 8191usize, 12_287usize, 16_383usize];
    for &target in &targets {
        let mut fill = 0u8;
        while out.len() < target.saturating_sub(pat_a.len()) {
            out.push(b'a' + (fill % 23));
            fill = fill.wrapping_add(1);
        }
        out.extend_from_slice(pat_a);
        // 境界 -1, ちょうど, +1 位置を跨ぐリテラル 0 連続マッチ
        out.extend_from_slice(pat_b);
        out.extend_from_slice(pat_c);
        out.extend_from_slice(pat_a);
        out.extend_from_slice(pat_b);
        out.extend_from_slice(pat_c);
    }
    while out.len() < 20 * 1024 {
        out.extend_from_slice(pat_a);
        out.extend_from_slice(pat_c);
    }
    out.truncate(20 * 1024);
    out
}

fn test_zstd_levels_bt_and_optimal_roundtrip() {
    let one_byte = vec![b'X'];
    let small = b"abcabcabc0123456789abcabc".to_vec();
    let json_32k = build_structured_json_log(32 * 1024);
    let high_comp_40k = b"ZSTD_BT_OPT_ULTRA_REPEAT_BLOCK_".repeat(1300);
    let prng_16k = build_prng_payload(16 * 1024);
    let mixed_200k = build_mixed_payload(200 * 1024);

    let levels = [
        CompressionLevel::Level(10),
        CompressionLevel::Level(12),
        CompressionLevel::Level(15),
        CompressionLevel::Level(16),
        CompressionLevel::Level(19),
        CompressionLevel::Level(20),
        CompressionLevel::Level(22),
    ];

    let mut all_ok = true;
    for &lvl in &levels {
        for src in [&one_byte, &small, &json_32k, &high_comp_40k, &prng_16k] {
            let Ok(comp) = zstd_compress(src, lvl) else {
                all_ok = false;
                continue;
            };
            if zstd_decompress(&comp).as_ref() != Ok(src) {
                all_ok = false;
            }
        }
    }
    for lvl in [12, 19, 22] {
        let Ok(comp) = zstd_compress(&mixed_200k, CompressionLevel::Level(lvl)) else {
            all_ok = false;
            continue;
        };
        if zstd_decompress(&comp).as_ref() != Ok(&mixed_200k) {
            all_ok = false;
        }
    }

    // 複数ブロック + 小さめ window_log + checksum 有効での Lv 22 往復検証
    let mixed_96k = build_mixed_payload(96 * 1024);
    let opts = ZstdEncoderOptions::new()
        .with_level(CompressionLevel::Level(22))
        .with_checksum(true)
        .with_window_log(Some(16))
        .with_pledged_size(Some(mixed_96k.len() as u64));
    let mut enc = ZstdEncoder::with_options(opts);
    let mut streamed = Vec::new();
    let mut pos = 0usize;
    let mut stream_ok = true;
    while pos < mixed_96k.len() {
        let end = pos.saturating_add(19_999).min(mixed_96k.len());
        let chunk = mixed_96k.get(pos..end).unwrap_or(&[]);
        let flush = if end == mixed_96k.len() {
            FlushMode::Finish
        } else {
            FlushMode::None
        };
        match enc.encode_step(chunk, &mut streamed, flush) {
            Ok((c, fin)) if c == chunk.len() && fin == (end == mixed_96k.len()) => {}
            _ => stream_ok = false,
        }
        pos = end;
    }
    let dec_stream_ok = zstd_decompress(&streamed).as_ref() == Ok(&mixed_96k);

    crate::assert_true(
        all_ok && stream_ok && dec_stream_ok,
        "Zstd Lv 10..=22 (BtLazy2/BtOpt/BtUltra) 1B〜200KiB 全入力往復・複数ブロック検証",
    );
}

fn test_zstd_bt_opt_chunk_boundaries_and_ll_zero() {
    let payload = build_chunk_boundary_ll_zero_payload();
    let mut all_ok = true;
    for lvl in [12, 16, 19, 22] {
        let Ok(comp) = zstd_compress(&payload, CompressionLevel::Level(lvl)) else {
            all_ok = false;
            continue;
        };
        if zstd_decompress(&comp).as_ref() != Ok(&payload) {
            all_ok = false;
        }
    }

    crate::assert_true(
        all_ok,
        "Zstd BtOpt/BtUltra 4096B/8192B チャンク境界 ±1B 付近での ll == 0 連続シーケンス往復",
    );
}

fn test_zstd_optimal_compression_ratio_over_fast_greedy() {
    let json_32k = build_structured_json_log(32 * 1024);
    let c1 = zstd_compress(&json_32k, CompressionLevel::Level(1));
    let c5 = zstd_compress(&json_32k, CompressionLevel::Level(5));
    let c16 = zstd_compress(&json_32k, CompressionLevel::Level(16));
    let c19 = zstd_compress(&json_32k, CompressionLevel::Level(19));
    let c22 = zstd_compress(&json_32k, CompressionLevel::Level(22));

    let ok = match (c1, c5, c16, c19, c22) {
        (Ok(b1), Ok(b5), Ok(b16), Ok(b19), Ok(b22)) => {
            zstd_decompress(&b1).as_ref() == Ok(&json_32k)
                && zstd_decompress(&b5).as_ref() == Ok(&json_32k)
                && zstd_decompress(&b16).as_ref() == Ok(&json_32k)
                && zstd_decompress(&b19).as_ref() == Ok(&json_32k)
                && zstd_decompress(&b22).as_ref() == Ok(&json_32k)
                && b16.len() < b1.len()
                && b16.len() < b5.len()
                && b19.len() < b1.len()
                && b19.len() < b5.len()
                && b22.len() < b1.len()
                && b22.len() < b5.len()
        }
        _ => false,
    };

    crate::assert_true(
        ok,
        "Zstd 構造化 JSON/ログ 32KiB で BtOpt/BtUltra (Lv 16/19/22) が Fast/Greedy (Lv 1/5) より高圧縮",
    );
}

fn build_sample_json_item(idx: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(180);
    let services = [b"auth-gateway".as_slice(), b"billing-core".as_slice(), b"order-router".as_slice()];
    let regions = [b"ap-northeast-1".as_slice(), b"us-west-2".as_slice(), b"eu-central-1".as_slice()];
    let levels = [b"INFO".as_slice(), b"WARN".as_slice(), b"AUDIT".as_slice()];
    let svc = services.get(idx % services.len()).copied().unwrap_or(b"auth-gateway");
    let reg = regions.get((idx / 2) % regions.len()).copied().unwrap_or(b"ap-northeast-1");
    let lvl = levels.get((idx / 3) % levels.len()).copied().unwrap_or(b"INFO");
    let d0 = b'0' + ((idx / 10) % 10) as u8;
    let d1 = b'0' + (idx % 10) as u8;

    out.extend_from_slice(b"{\"schema\":\"telemetry.v2\",\"event_id\":\"evt-2026-");
    out.extend_from_slice(&[d0, d1]);
    out.extend_from_slice(b"\",\"service\":\"");
    out.extend_from_slice(svc);
    out.extend_from_slice(b"\",\"region\":\"");
    out.extend_from_slice(reg);
    out.extend_from_slice(b"\",\"severity\":\"");
    out.extend_from_slice(lvl);
    out.extend_from_slice(b"\",\"status\":\"OK\",\"latency_ms\":1");
    out.extend_from_slice(&[d1, d0]);
    out.extend_from_slice(b",\"retry\":false}");
    out
}

fn build_sample_json_corpus(count: usize) -> Vec<Vec<u8>> {
    let mut out_list = Vec::with_capacity(count);
    for idx in 0..count {
        out_list.push(build_sample_json_item(idx));
    }
    out_list
}

fn test_zstd_dict_train_json_roundtrip_and_ratio() {
    let owned_samples = build_sample_json_corpus(30);
    let sample_refs: Vec<&[u8]> = owned_samples.iter().map(Vec::as_slice).collect();

    let Ok(dict) = ZstdDictionary::train(&sample_refs, 4096) else {
        crate::assert_true(false, "ZstdDictionary::train 4KiB 学習が成功すること");
        return;
    };
    let meta_ok = dict.is_formatted() && dict.dictionary_id() != 0 && !dict.content().is_empty();
    let parse_ok = dict
        .to_bytes()
        .and_then(|raw| ZstdDictionary::parse(&raw))
        .is_ok_and(|parsed| {
            parsed.is_formatted()
                && parsed.dictionary_id() == dict.dictionary_id()
                && parsed.content() == dict.content()
        });

    let target_json = build_sample_json_item(77);
    let ratio_and_dec_ok = match (
        zstd_compress(&target_json, CompressionLevel::Level(6)),
        zstd_compress_with_dict(&target_json, CompressionLevel::Level(6), &dict),
    ) {
        (Ok(plain_c), Ok(dict_c)) => {
            zstd_decompress_with_dict(&dict_c, &dict).as_ref() == Ok(&target_json)
                && dict_c.len() * 10 < plain_c.len() * 8
        }
        _ => false,
    };

    let custom_opts = ZstdDictTrainOptions::new()
        .with_kmer_len(8)
        .with_segment_size(512)
        .with_dictionary_id(Some(0x1357_2468));
    let custom_ok = ZstdDictionary::train_with_options(&sample_refs, 2048, custom_opts)
        .is_ok_and(|d| d.dictionary_id() == 0x1357_2468 && d.is_formatted());

    crate::assert_true(
        meta_ok && parse_ok && ratio_and_dec_ok && custom_ok,
        "Zstd FastCover 辞書学習 (JSON 30件→4KiB)・to_bytes/parse 往復・圧縮率向上検証",
    );
}

fn test_zstd_dict_raw_and_stream_levels() {
    let mut raw_content = Vec::from(ZSTD_DICT_MAGIC.to_le_bytes());
    raw_content.extend_from_slice(&build_sample_json_item(3));
    raw_content.extend_from_slice(&build_sample_json_item(11));

    let (Ok(raw_zero), Ok(raw_nonzero)) = (
        ZstdDictionary::from_raw(&raw_content, 0),
        ZstdDictionary::from_raw(&raw_content, 0x00AB_CDEF),
    ) else {
        crate::assert_true(false, "ZstdDictionary::from_raw 生成");
        return;
    };

    let target = build_sample_json_item(42);
    let raw_zero_ok = !raw_zero.is_formatted()
        && raw_zero.dictionary_id() == 0
        && zstd_compress_with_dict(&target, CompressionLevel::Level(6), &raw_zero)
            .and_then(|c| zstd_decompress_with_dict(&c, &raw_zero))
            .as_ref()
            == Ok(&target);
    let raw_nz_ok = !raw_nonzero.is_formatted()
        && raw_nonzero.dictionary_id() == 0x00AB_CDEF
        && zstd_compress_with_dict(&target, CompressionLevel::Level(6), &raw_nonzero)
            .and_then(|c| zstd_decompress_with_dict(&c, &raw_nonzero))
            .as_ref()
            == Ok(&target);

    let samples = build_sample_json_corpus(20);
    let refs: Vec<&[u8]> = samples.iter().map(Vec::as_slice).collect();
    let Ok(trained) = ZstdDictionary::train(&refs, 4096) else {
        crate::assert_true(false, "ストリーム検証用辞書学習");
        return;
    };

    let stream_payload = build_structured_json_log(4096);
    let mut stream_ok = true;
    for lvl in [1, 6, 12, 19] {
        let mut enc = ZstandardStream::with_dictionary(
            Cursor::new(Vec::new()),
            CompressionMode::Compress,
            CompressionLevel::Level(lvl),
            trained.clone(),
        );
        if enc.write_all(&stream_payload).is_err() {
            stream_ok = false;
            continue;
        }
        let Ok(cursor) = enc.finish() else {
            stream_ok = false;
            continue;
        };
        let mut dec = ZstandardStream::with_dictionary(
            Cursor::new(cursor.into_inner()),
            CompressionMode::Decompress,
            CompressionLevel::Level(lvl),
            trained.clone(),
        );
        let mut decoded = Vec::new();
        if dec.read_to_end(&mut decoded).is_err() || decoded != stream_payload {
            stream_ok = false;
        }
    }

    crate::assert_true(
        raw_zero_ok && raw_nz_ok && stream_ok,
        "Zstd Raw 辞書 (ID=0/非0) 往復＆ Lv 1/6/12/19 ZstandardStream::with_dictionary 往復",
    );
}

fn test_zstd_dict_error_cases() {
    let samples = build_sample_json_corpus(16);
    let refs: Vec<&[u8]> = samples.iter().map(Vec::as_slice).collect();
    let (Ok(dict_a), Ok(dict_b)) = (
        ZstdDictionary::train_with_options(
            &refs,
            2048,
            ZstdDictTrainOptions::new().with_dictionary_id(Some(0x1122_3344)),
        ),
        ZstdDictionary::train_with_options(
            &refs,
            2048,
            ZstdDictTrainOptions::new().with_dictionary_id(Some(0x5566_7788)),
        ),
    ) else {
        crate::assert_true(false, "エラー検証用辞書 A/B 学習");
        return;
    };

    let sample = build_sample_json_item(5);
    let Ok(comp) = zstd_compress_with_dict(&sample, CompressionLevel::Level(6), &dict_a) else {
        crate::assert_true(false, "エラー検証用辞書付き圧縮");
        return;
    };
    let mismatch_ok = matches!(
        zstd_decompress(&comp),
        Err(ref e) if e.kind() == CompressionErrorKind::DictionaryMismatch
    ) && matches!(
        zstd_decompress_with_dict(&comp, &dict_b),
        Err(ref e) if e.kind() == CompressionErrorKind::DictionaryMismatch
    );

    let Ok(mut raw_dict) = dict_a.to_bytes() else {
        crate::assert_true(false, "辞書シリアライズ");
        return;
    };
    let content_len = dict_a.content().len();
    let rep_offset = raw_dict.len().saturating_sub(content_len.saturating_add(12));

    let mut zero_id = raw_dict.clone();
    if let Some(s) = zero_id.get_mut(4..8) {
        s.copy_from_slice(&0u32.to_le_bytes());
    }
    let mut bad_rep = raw_dict.clone();
    if let Some(s) = bad_rep.get_mut(rep_offset..rep_offset.saturating_add(4)) {
        s.copy_from_slice(&(content_len as u32).saturating_add(50).to_le_bytes());
    }
    raw_dict.truncate(raw_dict.len().saturating_sub(content_len));

    let corrupt_ok = [zero_id, bad_rep, raw_dict].iter().all(|bytes| {
        matches!(
            ZstdDictionary::parse(bytes),
            Err(ref e) if e.kind() == CompressionErrorKind::CorruptData
        )
    });

    let invalid_train_ok = matches!(
        ZstdDictionary::train(&[], 4096),
        Err(ref e) if e.kind() == CompressionErrorKind::InvalidParameter
    ) && matches!(
        ZstdDictionary::train(&refs, 128),
        Err(ref e) if e.kind() == CompressionErrorKind::InvalidParameter
    ) && matches!(
        ZstdDictionary::from_raw(b"", 1),
        Err(ref e) if e.kind() == CompressionErrorKind::InvalidParameter
    );

    crate::assert_true(
        mismatch_ok && corrupt_ok && invalid_train_ok,
        "Zstd 辞書不一致 (DictionaryMismatch)・改ざん辞書 (CorruptData)・無効引数 (InvalidParameter) 検証",
    );
}

pub fn run() {
    test_zstd_levels_fast_and_lazy_roundtrip();
    test_zstd_level_compression_ratio_progression();
    test_zstd_stream_sync_async_and_chunked();
    test_zstd_levels_bt_and_optimal_roundtrip();
    test_zstd_bt_opt_chunk_boundaries_and_ll_zero();
    test_zstd_optimal_compression_ratio_over_fast_greedy();
    test_zstd_dict_train_json_roundtrip_and_ratio();
    test_zstd_dict_raw_and_stream_levels();
    test_zstd_dict_error_cases();
}
