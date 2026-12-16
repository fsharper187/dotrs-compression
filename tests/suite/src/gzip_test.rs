use alloc::vec;
use alloc::vec::Vec;
use dotrs::System::IO::Hashing::Crc32;
use dotrs::System::IO::{AsyncRead, AsyncWrite, Cursor, Read, Write};
use dotrs::System::Threading::block_on;
use dotrs::System::UtcDateTime;
use dotrs_compression::prelude::{
    CompressionErrorKind, CompressionLevel, CompressionMode, CompressionResult, FlushMode,
    GZipDecoder, GZipEncoder, GZipHeader, GZipStream, gzip_compress, gzip_decompress,
};

fn is_err_kind<T>(res: &CompressionResult<T>, expected: CompressionErrorKind) -> bool {
    match res {
        Err(err) => err.kind() == expected,
        Ok(_) => false,
    }
}

fn decode_one_byte_at_a_time(data: &[u8]) -> CompressionResult<(Vec<u8>, usize, Option<GZipHeader>)> {
    let mut decoder = GZipDecoder::new();
    let mut out = Vec::new();
    let mut total_consumed = 0usize;
    for (idx, &byte) in data.iter().enumerate() {
        let eof = idx + 1 == data.len();
        let (consumed, finished) = decoder.decode_step(&[byte], &mut out, eof)?;
        total_consumed = total_consumed.saturating_add(consumed);
        if finished {
            let idempotent = decoder.decode_step(&[], &mut out, true)? == (0, true);
            if !idempotent {
                return Err(dotrs_compression::prelude::CompressionError::new(
                    CompressionErrorKind::CorruptData,
                    "完了後の再呼び出しが冪等ではありませんでした",
                ));
            }
            return Ok((out, total_consumed, decoder.header().cloned()));
        }
    }
    let (_, finished) = decoder.decode_step(&[], &mut out, true)?;
    if !finished {
        return Err(dotrs_compression::prelude::CompressionError::new(
            CompressionErrorKind::UnexpectedEof,
            "1バイト分割デコードが終端まで完了しませんでした",
        ));
    }
    Ok((out, total_consumed, decoder.header().cloned()))
}

fn test_gzip_header_all_flags_roundtrip() {
    let mtime = UtcDateTime::from_unix_secs(1_735_689_600);
    let mut header = GZipHeader::new()
        .with_file_name("report_日本語.txt")
        .with_comment("RFC 1952 全フラグ検証コメント")
        .with_modified_time(Some(mtime))
        .with_extra(vec![0x41, 0x42, 0x02, 0x00, 0xDE, 0xAD])
        .with_header_crc(true);
    header.extra_flags = 2;
    header.os = 3;

    let payload = b"GZipHeader full flags roundtrip payload data 1234567890!";
    let mut enc_stream = GZipStream::with_header(
        Cursor::new(Vec::new()),
        CompressionLevel::Optimal,
        header.clone(),
    );
    let write_ok = enc_stream.write_all(payload).is_ok() && enc_stream.header() == Some(&header);
    let encoded = match enc_stream.finish() {
        Ok(cursor) => cursor.into_inner(),
        Err(_) => Vec::new(),
    };

    let mut dec_stream = GZipStream::new(Cursor::new(encoded.clone()), CompressionMode::Decompress);
    let mut decoded = Vec::new();
    let read_ok = dec_stream.read_to_end(&mut decoded).is_ok()
        && decoded == payload
        && dec_stream.header() == Some(&header);

    // 1 バイト分割投入での全フラグヘッダ復元
    let one_byte_ok = match decode_one_byte_at_a_time(&encoded) {
        Ok((out, consumed, parsed_hdr)) => {
            consumed == encoded.len() && out == payload && parsed_hdr.as_ref() == Some(&header)
        }
        Err(_) => false,
    };

    // ISO-8859-1 (Latin1) 高バイト文字列の損失ゼロ復元検証 (FNAME=[0xE9, 0xFC, 0xF1] -> "éüñ")
    let mut latin1_gz = Vec::new();
    latin1_gz.extend_from_slice(&[0x1F, 0x8B, 0x08, 0x1A, 0x01, 0x00, 0x00, 0x00, 0x00, 0x03]);
    latin1_gz.extend_from_slice(&[0xE9, 0xFC, 0xF1, 0x00]); // FNAME (Latin1)
    latin1_gz.extend_from_slice(&[0xC0, 0xFF, 0x00]); // FCOMMENT (Latin1)
    let hcrc16 = (Crc32::hash_to_u32(&latin1_gz) & 0xFFFF) as u16;
    latin1_gz.extend_from_slice(&hcrc16.to_le_bytes());
    latin1_gz.extend_from_slice(&[0x03, 0x00]); // empty fixed deflate block
    latin1_gz.extend_from_slice(&[0u8; 8]); // CRC=0, ISIZE=0

    let mut latin1_dec = GZipDecoder::new();
    let mut latin1_out = Vec::new();
    let latin1_ok = latin1_dec.decode_step(&latin1_gz, &mut latin1_out, true)
        == Ok((latin1_gz.len(), true))
        && latin1_out.is_empty()
        && latin1_dec
            .header()
            .and_then(|h| h.file_name.as_deref())
            == Some("éüñ")
        && latin1_dec
            .header()
            .and_then(|h| h.comment.as_deref())
            == Some("\u{00C0}\u{00FF}");

    crate::assert_true(
        write_ok && read_ok && one_byte_ok && latin1_ok,
        "GZipHeader 全フラグ (FEXTRA/FNAME/FCOMMENT/FHCRC/MTIME) 往復・1B分割・Latin1復元",
    );
}

fn test_gzip_multimember_one_byte_feed() {
    let p1 = b"First GZip member payload: alpha beta gamma! ";
    let p2 = b"Second GZip member payload: delta epsilon zeta! ";
    let p3 = b"Third GZip member payload: eta theta iota!";

    let mut enc1 = GZipEncoder::with_header(
        CompressionLevel::Fastest,
        GZipHeader::new().with_file_name("part1.txt"),
    );
    let mut m1 = Vec::new();
    let ok1 = enc1.encode_step(p1, &mut m1, FlushMode::Finish) == Ok((p1.len(), true));

    let mut enc2 = GZipEncoder::with_header(
        CompressionLevel::Optimal,
        GZipHeader::new()
            .with_file_name("part2.txt")
            .with_header_crc(true),
    );
    let mut m2 = Vec::new();
    let ok2 = enc2.encode_step(p2, &mut m2, FlushMode::Finish) == Ok((p2.len(), true));

    let mut enc3 = GZipEncoder::with_header(
        CompressionLevel::SmallestSize,
        GZipHeader::new().with_comment("part3"),
    );
    let mut m3 = Vec::new();
    let ok3 = enc3.encode_step(p3, &mut m3, FlushMode::Finish) == Ok((p3.len(), true));

    // 2 メンバー連結
    let mut concat2 = Vec::with_capacity(m1.len() + m2.len());
    concat2.extend_from_slice(&m1);
    concat2.extend_from_slice(&m2);

    let mut expected2 = Vec::with_capacity(p1.len() + p2.len());
    expected2.extend_from_slice(p1);
    expected2.extend_from_slice(p2);

    let bulk2_ok = gzip_decompress(&concat2) == Ok(expected2.clone());

    let mut dec2 = GZipDecoder::new();
    let mut out2 = Vec::new();
    let mut total2 = 0usize;
    for (idx, &b) in concat2.iter().enumerate() {
        let eof = idx + 1 == concat2.len();
        if let Ok((c, _)) = dec2.decode_step(&[b], &mut out2, eof) {
            total2 = total2.saturating_add(c);
        }
    }
    let one_b2_ok = total2 == concat2.len()
        && dec2.is_finished()
        && dec2.member_count() == 2
        && out2 == expected2
        && dec2.header().and_then(|h| h.file_name.as_deref()) == Some("part2.txt");

    // 3 メンバー連結（中央に空 20B メンバーを挟む 3 連結も検証）
    let empty_member: [u8; 20] = [
        0x1F, 0x8B, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x03, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    let mut concat3 = Vec::new();
    concat3.extend_from_slice(&m1);
    concat3.extend_from_slice(&empty_member);
    concat3.extend_from_slice(&m3);

    let mut expected3 = Vec::new();
    expected3.extend_from_slice(p1);
    expected3.extend_from_slice(p3);

    let mut dec3 = GZipDecoder::new();
    let mut out3 = Vec::new();
    let mut total3 = 0usize;
    for (idx, &b) in concat3.iter().enumerate() {
        let eof = idx + 1 == concat3.len();
        if let Ok((c, _)) = dec3.decode_step(&[b], &mut out3, eof) {
            total3 = total3.saturating_add(c);
        }
    }
    let one_b3_ok = total3 == concat3.len()
        && dec3.is_finished()
        && dec3.member_count() == 3
        && out3 == expected3
        && dec3.header().and_then(|h| h.comment.as_deref()) == Some("part3");

    // 3 メンバー (m1 + m2 + m3) の GZipStream 一括読み取り検証
    let mut concat3_non_empty = Vec::new();
    concat3_non_empty.extend_from_slice(&m1);
    concat3_non_empty.extend_from_slice(&m2);
    concat3_non_empty.extend_from_slice(&m3);
    let mut expected3_non_empty = Vec::new();
    expected3_non_empty.extend_from_slice(p1);
    expected3_non_empty.extend_from_slice(p2);
    expected3_non_empty.extend_from_slice(p3);
    let mut gs3 = GZipStream::new(Cursor::new(concat3_non_empty), CompressionMode::Decompress);
    let mut gs3_out = Vec::new();
    let stream3_ok = gs3.read_to_end(&mut gs3_out).is_ok() && gs3_out == expected3_non_empty;

    crate::assert_true(
        ok1 && ok2 && ok3 && bulk2_ok && one_b2_ok && one_b3_ok && stream3_ok,
        "GZip 2/3 メンバー連結の 1 バイト分割デコード・member_count・GZipStream 連結一致",
    );
}

fn test_gzip_empty_and_standard_vectors() {
    // 1. 既知 RFC 1952 空 20 バイトメンバーの展開
    let std_empty_20b: [u8; 20] = [
        0x1F, 0x8B, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x03, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    let std_empty_ok = gzip_decompress(&std_empty_20b) == Ok(Vec::new());

    let mut empty_stream = GZipStream::new(Cursor::new(std_empty_20b.to_vec()), CompressionMode::Decompress);
    let mut empty_stream_out = Vec::new();
    let empty_stream_ok =
        empty_stream.read_to_end(&mut empty_stream_out).is_ok() && empty_stream_out.is_empty();

    // 2. 圧縮生成した空データの往復
    let empty_comp = gzip_compress(b"", CompressionLevel::Optimal);
    let empty_rt_ok = match &empty_comp {
        Ok(bytes) => gzip_decompress(bytes) == Ok(Vec::new()),
        Err(_) => false,
    };

    // 3. 既知標準ベクタ ("hello\n") の展開検証
    let std_hello: [u8; 26] = [
        0x1F, 0x8B, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0xCB, 0x48, 0xCD, 0xC9, 0xC9,
        0xE7, 0x02, 0x00, 0x20, 0x30, 0x3A, 0x36, 0x06, 0x00, 0x00, 0x00,
    ];
    let std_hello_ok = gzip_decompress(&std_hello) == Ok(b"hello\n".to_vec());

    // 4. 空入力 0 バイト + EOF -> UnexpectedEof
    let zero_eof_ok = is_err_kind(&gzip_decompress(&[]), CompressionErrorKind::UnexpectedEof);

    // 5. GZipEncoder::reset 再利用と全レベル往復
    let sample = b"Repeating GZip sample payload! Repeating GZip sample payload! ";
    let mut enc = GZipEncoder::new(CompressionLevel::NoCompression);
    let mut out_a = Vec::new();
    let r_a = enc.encode_step(sample, &mut out_a, FlushMode::Finish);
    enc.reset();
    let mut out_b = Vec::new();
    let r_b = enc.encode_step(b"reset-ok", &mut out_b, FlushMode::Finish);
    let reset_ok = r_a == Ok((sample.len(), true))
        && r_b == Ok((8, true))
        && gzip_decompress(&out_a) == Ok(sample.to_vec())
        && gzip_decompress(&out_b) == Ok(b"reset-ok".to_vec());

    crate::assert_true(
        std_empty_ok && empty_stream_ok && empty_rt_ok && std_hello_ok && zero_eof_ok && reset_ok,
        "GZip 空 20B メンバー・標準ベクタ・空 0B UnexpectedEof・reset 再利用",
    );
}

fn test_gzip_error_cases() {
    let payload = b"Error validation payload for GZip RFC 1952!";
    let mut enc = GZipEncoder::with_header(
        CompressionLevel::Optimal,
        GZipHeader::new()
            .with_file_name("err.bin")
            .with_header_crc(true),
    );
    let mut valid_with_hcrc = Vec::new();
    let enc_ok = enc.encode_step(payload, &mut valid_with_hcrc, FlushMode::Finish)
        == Ok((payload.len(), true));

    // 1. FHCRC 不一致 -> ChecksumMismatch
    // ヘッダ長: 10 + "err.bin\0"(8) + FHCRC(2) = 20B (FHCRC は index 18..20)
    let mut bad_fhcrc = valid_with_hcrc.clone();
    if let Some(b) = bad_fhcrc.get_mut(18) {
        *b ^= 0x01;
    }
    let bad_fhcrc_ok = is_err_kind(
        &gzip_decompress(&bad_fhcrc),
        CompressionErrorKind::ChecksumMismatch,
    );

    // 2. CRC32 トレーラー改ざん -> ChecksumMismatch (末尾 - 8 バイト目)
    let mut bad_crc = valid_with_hcrc.clone();
    let crc_idx = bad_crc.len().saturating_sub(8);
    if let Some(b) = bad_crc.get_mut(crc_idx) {
        *b ^= 0x01;
    }
    let bad_crc_ok = is_err_kind(
        &gzip_decompress(&bad_crc),
        CompressionErrorKind::ChecksumMismatch,
    );

    // 3. ISIZE トレーラー不一致 -> CorruptData (末尾 - 1 バイト目)
    let mut bad_isize = valid_with_hcrc.clone();
    if let Some(last) = bad_isize.last_mut() {
        *last ^= 0x01;
    }
    let bad_isize_ok = is_err_kind(&gzip_decompress(&bad_isize), CompressionErrorKind::CorruptData);

    // 4. FLG 予約ビット ON -> CorruptData
    let mut bad_flg = gzip_compress(payload, CompressionLevel::Optimal).unwrap_or_default();
    if let Some(flg) = bad_flg.get_mut(3) {
        *flg |= 0x20;
    }
    let bad_flg_ok = is_err_kind(&gzip_decompress(&bad_flg), CompressionErrorKind::CorruptData);

    // 5. 未対応 CM (CM != 8) -> UnsupportedMethod
    let mut bad_cm = gzip_compress(payload, CompressionLevel::Optimal).unwrap_or_default();
    if let Some(cm) = bad_cm.get_mut(2) {
        *cm = 9;
    }
    let bad_cm_ok = is_err_kind(
        &gzip_decompress(&bad_cm),
        CompressionErrorKind::UnsupportedMethod,
    );

    // 6. 非 GZip ゴミ末尾付加 -> CorruptData
    let base_valid = gzip_compress(payload, CompressionLevel::Optimal).unwrap_or_default();
    let mut trailing_junk = base_valid.clone();
    trailing_junk.extend_from_slice(b"JUNK");
    let junk_ok = is_err_kind(
        &gzip_decompress(&trailing_junk),
        CompressionErrorKind::CorruptData,
    );

    let mut trailing_one_non_magic = base_valid.clone();
    trailing_one_non_magic.push(0x00);
    let one_non_magic_ok = is_err_kind(
        &decode_one_byte_at_a_time(&trailing_one_non_magic),
        CompressionErrorKind::CorruptData,
    );

    let mut trailing_one_1f = base_valid.clone();
    trailing_one_1f.push(0x1F);
    let one_1f_eof_ok = is_err_kind(
        &decode_one_byte_at_a_time(&trailing_one_1f),
        CompressionErrorKind::UnexpectedEof,
    );

    let mut trailing_two_bad = base_valid.clone();
    trailing_two_bad.extend_from_slice(&[0x1F, 0x00]);
    let two_bad_ok = is_err_kind(
        &decode_one_byte_at_a_time(&trailing_two_bad),
        CompressionErrorKind::CorruptData,
    );

    // 7. 途中切断データ -> UnexpectedEof
    let trunc_len = base_valid.len().saturating_sub(3);
    let trunc_slice = base_valid.get(..trunc_len).unwrap_or(&[]);
    let trunc_ok = is_err_kind(
        &gzip_decompress(trunc_slice),
        CompressionErrorKind::UnexpectedEof,
    );

    crate::assert_true(
        enc_ok
            && bad_fhcrc_ok
            && bad_crc_ok
            && bad_isize_ok
            && bad_flg_ok
            && bad_cm_ok
            && junk_ok
            && one_non_magic_ok
            && one_1f_eof_ok
            && two_bad_ok
            && trunc_ok,
        "GZip FHCRC/CRC32/ISIZE/FLG予約ビット/CM異常/ゴミ末尾/途中切断のエラー検証",
    );
}

fn test_gzip_stream_sync_async_roundtrip() {
    let mut payload = Vec::new();
    for i in 0..320usize {
        payload.extend_from_slice(b"GZipStream AsyncRead and AsyncWrite verification line ");
        payload.push(b'0' + (i % 10) as u8);
        payload.push(b'\n');
    }

    // 同期往復
    let mut sync_enc = GZipStream::with_level(Cursor::new(Vec::new()), CompressionLevel::Optimal);
    let sync_w_ok = sync_enc.write_all(&payload).is_ok() && sync_enc.flush().is_ok();
    let sync_bytes = match sync_enc.finish() {
        Ok(c) => c.into_inner(),
        Err(_) => Vec::new(),
    };
    let mut sync_dec = GZipStream::new(Cursor::new(sync_bytes), CompressionMode::Decompress);
    let mut sync_out = Vec::new();
    let sync_r_ok = sync_dec.read_to_end(&mut sync_out).is_ok() && sync_out == payload;

    // 展開モードに対する finish 拒否
    let bad_finish = GZipStream::new(Cursor::new(Vec::<u8>::new()), CompressionMode::Decompress)
        .finish();
    let bad_finish_ok = is_err_kind(&bad_finish, CompressionErrorKind::InvalidParameter);

    // 非同期往復（単一およびマルチメンバー）
    let async_ok = block_on(async {
        let hdr = GZipHeader::new()
            .with_file_name("async_test.dat")
            .with_header_crc(true);
        let mut a_enc = GZipStream::with_header(
            Cursor::new(Vec::new()),
            CompressionLevel::Fastest,
            hdr.clone(),
        );
        if a_enc.write_all_async(&payload).await.is_err() || a_enc.flush_async().await.is_err() {
            return false;
        }
        let Ok(a_cursor) = a_enc.finish_async().await else {
            return false;
        };
        let encoded_async = a_cursor.into_inner();

        let mut a_dec =
            GZipStream::new(Cursor::new(encoded_async.clone()), CompressionMode::Decompress);
        let mut a_out = Vec::new();
        if a_dec.read_to_end_async(&mut a_out).await.is_err()
            || a_out != payload
            || a_dec.header() != Some(&hdr)
        {
            return false;
        }

        // 非同期マルチメンバー展開
        let mut doubled = Vec::with_capacity(encoded_async.len() * 2);
        doubled.extend_from_slice(&encoded_async);
        doubled.extend_from_slice(&encoded_async);
        let mut multi_dec = GZipStream::new(Cursor::new(doubled), CompressionMode::Decompress);
        let mut multi_out = Vec::new();
        if multi_dec.read_to_end_async(&mut multi_out).await.is_err() {
            return false;
        }
        let mut expected_doubled = Vec::with_capacity(payload.len() * 2);
        expected_doubled.extend_from_slice(&payload);
        expected_doubled.extend_from_slice(&payload);
        multi_out == expected_doubled
    });

    crate::assert_true(
        sync_w_ok && sync_r_ok && bad_finish_ok && async_ok,
        "GZipStream 同期 Read/Write ＆ 非同期 AsyncRead/AsyncWrite (finish/finish_async) 往復",
    );
}

pub fn run() {
    test_gzip_header_all_flags_roundtrip();
    test_gzip_multimember_one_byte_feed();
    test_gzip_empty_and_standard_vectors();
    test_gzip_error_cases();
    test_gzip_stream_sync_async_roundtrip();
}
