use alloc::format;
use alloc::vec::Vec;
use dotrs::System::Console;
use dotrs::System::Environment;
use dotrs::System::IO::{Cursor, Directory, File, IoErrorKind, Read, TempDirectory};
use dotrs::System::Text::{Encoding, GlyphStyle};
use dotrs_compression::__internal::{
    BackwardBitReader, BackwardBitWriter, BitReader, BitWriter, CP437_TABLE, DecodeDriver,
    DecodedBy, EncodeDriver, NameDecodeInput, QuotaTracker, RingWindow, SafeRelativePath,
    SansIoDecoder, SansIoEncoder, compose_japanese_voiced_marks, decode_archive_name,
    decode_cp437, encode_cp437_strict, encode_zip_cp932_bytes, ensure_no_symlink_ancestors,
    is_apple_double_or_macos_meta, normalize_name_for_extract, should_compose_for_extract,
};
use dotrs_compression::prelude::{
    ArchiveQuota, CompressionError, CompressionErrorKind, CompressionResult, FilenameEncoding,
    FlushMode, UnicodeNameNormalization,
};

fn test_forward_bitstream() {
    let items: [(u32, u8); 10] = [
        (0, 0),
        (1, 1),
        (0b101, 3),
        (0b110_0101, 7),
        (0xA5, 8),
        (0x1AB, 9),
        (0xBEEF, 16),
        (0x0155_AA55, 25),
        (0b11, 2),
        (0x0F_FFFF, 20),
    ];

    let mut writer = BitWriter::with_capacity(16);
    for &(val, bits) in items.iter() {
        writer.write_bits(val, bits);
    }
    let expected_bit_len: usize = items.iter().map(|&(_, b)| usize::from(b)).sum();
    let bit_len_ok = writer.bit_len() == expected_bit_len;

    writer.write_bits_u64(0x00AB_CDEF_1234_5678, 40);
    let partial_bytes = writer.take_bytes();
    let take_ok = !partial_bytes.is_empty();

    let mut writer2 = BitWriter::with_capacity(16);
    for &(val, bits) in items.iter() {
        writer2.write_bits(val, bits);
    }
    writer2.write_bits_u64(0x00AB_CDEF_1234_5678, 40);
    writer2.write_aligned_bytes(&[0x34, 0x12, 0xDE, 0xAD]);
    let encoded = writer2.finish();

    let mut reader = BitReader::new(&encoded);
    let mut roundtrip_ok = true;
    for &(expected_val, bits) in items.iter() {
        if bits == 0 {
            if reader.read_bits(0) != Ok(0) {
                roundtrip_ok = false;
            }
            continue;
        }
        match reader.peek_bits(bits) {
            Ok(peeked) if peeked == expected_val => {}
            _ => roundtrip_ok = false,
        }
        if reader.drop_bits(bits).is_err() {
            roundtrip_ok = false;
        }
    }

    let u64_lo = reader.read_bits(20);
    let u64_hi = reader.read_bits(20);
    let u64_ok = match (u64_lo, u64_hi) {
        (Ok(lo), Ok(hi)) => {
            let reconstructed = u64::from(lo) | (u64::from(hi) << 20);
            reconstructed == (0x00AB_CDEF_1234_5678 & ((1u64 << 40) - 1))
        }
        _ => false,
    };

    let aligned_u16 = reader.read_aligned_u16_le();
    let u16_ok = aligned_u16 == Ok(0x1234);
    let consumed_before_rest = reader.bytes_consumed();
    let rest_slice = reader.remaining_aligned_slice();
    let rest_ok = rest_slice == [0xDE, 0xAD] && consumed_before_rest + 2 == encoded.len();

    let mut short_reader = BitReader::new(&[0b0000_0101]);
    let avail_ok = short_reader.available_bits() == 8;
    let first_3 = short_reader.read_bits(3);
    let consumed_1 = short_reader.bytes_consumed();
    short_reader.align_to_byte();
    let consumed_after_align = short_reader.bytes_consumed();
    let eof_err = short_reader.read_bits(1);
    let invalid_err = short_reader.read_bits(33);

    let err_ok = first_3 == Ok(0b101)
        && consumed_1 == 1
        && consumed_after_align == 1
        && matches!(eof_err, Err(ref e) if e.kind() == CompressionErrorKind::UnexpectedEof)
        && matches!(invalid_err, Err(ref e) if e.kind() == CompressionErrorKind::InvalidParameter);

    crate::assert_true(
        bit_len_ok && take_ok && roundtrip_ok && u64_ok && u16_ok && rest_ok && avail_ok && err_ok,
        "前方 BitReader / BitWriter 任意ビット幅往復・align_to_byte・bytes_consumed・境界エラー検証",
    );
}

fn verify_backward_roundtrip(pairs: &[(u32, u8)]) -> bool {
    let mut writer = BackwardBitWriter::with_capacity(16);
    for &(val, n) in pairs.iter() {
        writer.write_bits(val, n);
    }
    let bytes = writer.finish();
    let Ok(mut reader) = BackwardBitReader::create(&bytes) else {
        return false;
    };
    for &(expected, n) in pairs.iter().rev() {
        let masked = if n == 0 {
            0
        } else {
            expected & ((1u32 << n) - 1)
        };
        match reader.read_bits(n) {
            Ok(got) if got == masked => {}
            _ => return false,
        }
    }
    reader.is_exhausted_clean()
}

fn test_backward_bitstream() {
    let empty_err = BackwardBitReader::create(&[]);
    let zero_err1 = BackwardBitReader::create(&[0x00]);
    let zero_err2 = BackwardBitReader::create(&[0x12, 0x34, 0x00]);
    let reject_ok = matches!(empty_err, Err(ref e) if e.kind() == CompressionErrorKind::CorruptData)
        && matches!(zero_err1, Err(ref e) if e.kind() == CompressionErrorKind::CorruptData)
        && matches!(zero_err2, Err(ref e) if e.kind() == CompressionErrorKind::CorruptData);

    let empty_writer = BackwardBitWriter::with_capacity(4).finish();
    let empty_clean = match BackwardBitReader::create(&empty_writer) {
        Ok(r) => empty_writer == [0x01] && r.is_exhausted_clean(),
        Err(_) => false,
    };

    // 合計 8 bit（ちょうどバイト境界：終端バイト 0x01）
    let lifo_8 = verify_backward_roundtrip(&[(0b101, 3), (0b11010, 5)]);
    // 合計 16 bit（ちょうどバイト境界）
    let bound_16 = verify_backward_roundtrip(&[(0b1, 1), (0b101101, 6), (0b1111_0001_1, 9)]);
    // 合計 24 bit（ちょうどバイト境界）
    let bound_24 = verify_backward_roundtrip(&[(0x5A, 8), (0xC3, 8), (0x7E, 8)]);
    // 合計 7 bit（最終バイト 1 バイトのみで最上位 1 ビットパディング）
    let pad_7 = verify_backward_roundtrip(&[(0b10, 2), (0b10110, 5)]);
    // 1, 3, 7, 16, 25 bit 混合 + 0 bit 読み取り
    let mixed_ok = verify_backward_roundtrip(&[
        (0, 0),
        (1, 1),
        (0b110, 3),
        (0b101_0101, 7),
        (0xDEAD, 16),
        (0x01AB_CDEF, 25),
        (0b010, 3),
        (0x123_4567 & ((1 << 25) - 1), 25),
    ]);

    // 末尾センチネル位置 0..=7 の各パターンを直接検証
    let mut sentinel_ok = true;
    for top in 0u8..8 {
        let sentinel = 1u8 << top;
        let payload = if top == 0 { 0 } else { (1u8 << top) - 1 };
        let byte = sentinel | payload;
        match BackwardBitReader::create(&[byte]) {
            Ok(mut r) => {
                if r.read_bits(top) != Ok(u32::from(payload)) || !r.is_exhausted_clean() {
                    sentinel_ok = false;
                }
            }
            Err(_) => sentinel_ok = false,
        }
    }

    // read_bits_fast + reload + invalid parameter + overflow 検査
    let mut w_fast = BackwardBitWriter::with_capacity(8);
    w_fast.write_bits(0x12_3456, 21);
    w_fast.write_bits(0x789A, 15);
    let fast_bytes = w_fast.finish();
    let fast_ok = match BackwardBitReader::create(&fast_bytes) {
        Ok(mut r) => {
            r.reload();
            let a = r.read_bits_fast(15);
            let b = r.read_bits_fast(21);
            let zero = r.read_bits(0);
            let too_wide = r.read_bits(26);
            let clean_before_over = r.is_exhausted_clean();
            let over_1 = r.read_bits(1);
            let dirty_after_over = !r.is_exhausted_clean();
            let over_err1 = r.read_bits(25);
            let over_err2 = r.read_bits(25);
            let over_err3 = r.read_bits(25);
            a == Ok(0x789A)
                && b == Ok(0x12_3456)
                && zero == Ok(0)
                && matches!(too_wide, Err(ref e) if e.kind() == CompressionErrorKind::InvalidParameter)
                && clean_before_over
                && over_1 == Ok(0)
                && dirty_after_over
                && over_err1.is_ok()
                && over_err2.is_ok()
                && matches!(over_err3, Err(ref e) if e.kind() == CompressionErrorKind::UnexpectedEof)
        }
        Err(_) => false,
    };

    crate::assert_true(
        reject_ok
            && empty_clean
            && lifo_8
            && bound_16
            && bound_24
            && pad_7
            && mixed_ok
            && sentinel_ok
            && fast_ok,
        "逆方向 BackwardBitReader / BackwardBitWriter 往復・RFC 8878 終端パディング・異常系検証",
    );
}

fn test_ring_window() {
    let invalid_log = RingWindow::create(31, 64);
    let invalid_log_ok =
        matches!(invalid_log, Err(ref e) if e.kind() == CompressionErrorKind::InvalidParameter);

    let Ok(mut win) = RingWindow::create(8, 16) else {
        crate::assert_true(false, "RingWindow::create(8, 16) 構築");
        return;
    };

    let zero_dist = win.copy_match(0, 1, &mut Vec::new());
    let over_dist = win.copy_match(1, 1, &mut Vec::new());
    let empty_err_ok =
        matches!(zero_dist, Err(ref e) if e.kind() == CompressionErrorKind::CorruptData)
            && matches!(over_dist, Err(ref e) if e.kind() == CompressionErrorKind::CorruptData);

    // distance == 1 RLE コピー
    win.push_literal(b'A');
    let mut out = Vec::new();
    out.push(b'A');
    let rle_res = win.copy_match(1, 19, &mut out);
    let rle_ok = rle_res.is_ok() && out.len() == 20 && out.iter().all(|&b| b == b'A');

    // オーバーラップコピー (length > distance)
    win.push_slice(b"XYZ");
    out.extend_from_slice(b"XYZ");
    let overlap_res = win.copy_match(3, 11, &mut out);
    let overlap_ok = overlap_res.is_ok()
        && out.get(20..) == Some(b"XYZXYZXYZXYZXY".as_slice());

    // ラップアラウンド境界跨ぎテスト（256 バイト窓を超過させる）
    let mut filler = Vec::new();
    for i in 0..240usize {
        filler.push((i % 251) as u8);
    }
    win.push_slice(&filler);
    out.extend_from_slice(&filler);
    let dist = 120usize;
    let len = 80usize;
    let expected_start = out.len().saturating_sub(dist);
    let mut expected_wrap = Vec::new();
    if let Some(slice) = out.get(expected_start..expected_start + len) {
        expected_wrap.extend_from_slice(slice);
    }
    let wrap_before = out.len();
    let wrap_res = win.copy_match(dist, len, &mut out);
    let wrap_ok = wrap_res.is_ok()
        && win.max_distance() == 256
        && out.get(wrap_before..) == Some(expected_wrap.as_slice());
    let exceed_after_wrap = win.copy_match(257, 1, &mut out);
    let exceed_ok =
        matches!(exceed_after_wrap, Err(ref e) if e.kind() == CompressionErrorKind::CorruptData);

    // 辞書プレフィックス跨ぎ + オーバーラップ検証
    win.reset();
    win.set_prefix(b"0123456789ABCDEF");
    win.push_slice(b"gh");
    let mut dict_out = Vec::new();
    dict_out.extend_from_slice(b"gh");
    let dict_match = win.copy_match(6, 10, &mut dict_out);
    let dict_ok = dict_match.is_ok()
        && dict_out.as_slice() == b"ghCDEFghCDEF"
        && win.total_written() == 12;

    let dict_over = win.copy_match(100, 1, &mut dict_out);
    let dict_over_ok =
        matches!(dict_over, Err(ref e) if e.kind() == CompressionErrorKind::CorruptData);

    crate::assert_true(
        invalid_log_ok
            && empty_err_ok
            && rle_ok
            && overlap_ok
            && wrap_ok
            && exceed_ok
            && dict_ok
            && dict_over_ok,
        "RingWindow 遅延拡張・RLE・オーバーラップ・ラップアラウンド・辞書プレフィックス跨ぎ検証",
    );
}

struct XorFrameCodec {
    header_done: bool,
    finished: bool,
}

impl XorFrameCodec {
    fn new() -> Self {
        Self {
            header_done: false,
            finished: false,
        }
    }
}

impl SansIoEncoder for XorFrameCodec {
    fn encode_chunk(
        &mut self,
        input: &[u8],
        output: &mut Vec<u8>,
        flush: FlushMode,
    ) -> CompressionResult<(usize, bool)> {
        if self.finished {
            return Ok((0, true));
        }
        if !self.header_done {
            output.push(0xA5);
            self.header_done = true;
        }
        for &b in input {
            output.push(b ^ 0x55);
        }
        if flush == FlushMode::Finish {
            output.push(0xFF);
            self.finished = true;
            return Ok((input.len(), true));
        }
        Ok((input.len(), false))
    }
}

impl SansIoDecoder for XorFrameCodec {
    fn decode_chunk(
        &mut self,
        input: &[u8],
        output: &mut Vec<u8>,
        eof: bool,
    ) -> CompressionResult<(usize, bool)> {
        if self.finished {
            return Ok((0, true));
        }
        let mut pos = 0usize;
        if !self.header_done {
            let Some(&magic) = input.get(pos) else {
                if eof {
                    return Err(CompressionError::new(
                        CompressionErrorKind::UnexpectedEof,
                        "ヘッダ前に終端へ到達しました",
                    ));
                }
                return Ok((0, false));
            };
            if magic != 0xA5 {
                return Err(CompressionError::new(
                    CompressionErrorKind::CorruptData,
                    "ダミーコーデックのマジックバイトが不正です",
                ));
            }
            pos = 1;
            self.header_done = true;
        }

        while let Some(&b) = input.get(pos) {
            pos = pos.saturating_add(1);
            if b == 0xFF {
                self.finished = true;
                return Ok((pos, true));
            }
            output.push(b ^ 0x55);
        }

        Ok((pos, false))
    }
}

struct StallingDecoder;

impl SansIoDecoder for StallingDecoder {
    fn decode_chunk(
        &mut self,
        _input: &[u8],
        _output: &mut Vec<u8>,
        _eof: bool,
    ) -> CompressionResult<(usize, bool)> {
        Ok((0, false))
    }
}

struct InfiniteZeroReader;

impl Read for InfiniteZeroReader {
    fn read(&mut self, buf: &mut [u8]) -> dotrs::System::IO::IoResult<usize> {
        buf.fill(0);
        Ok(buf.len())
    }
}

fn test_stream_drivers() {
    let mut payload = Vec::new();
    for i in 0..300usize {
        let byte = (i % 251) as u8;
        if byte == 0xAA {
            payload.push(0x42);
        } else {
            payload.push(byte);
        }
    }

    let mut enc_codec = XorFrameCodec::new();
    let mut enc_driver = EncodeDriver::new();
    let mut encoded_cursor = Cursor::new(Vec::new());

    let w1 = enc_driver.write_sync(
        &mut encoded_cursor,
        &mut enc_codec,
        payload.get(..100).unwrap_or(&[]),
    );
    let f1 = enc_driver.flush_sync(&mut encoded_cursor, &mut enc_codec, false);
    let w2 = enc_driver.write_sync(
        &mut encoded_cursor,
        &mut enc_codec,
        payload.get(100..).unwrap_or(&[]),
    );
    let f2 = enc_driver.flush_sync(&mut encoded_cursor, &mut enc_codec, true);
    let post_finish_write = enc_driver.write_sync(&mut encoded_cursor, &mut enc_codec, b"x");

    let encode_ok = w1 == Ok(100)
        && f1.is_ok()
        && w2 == Ok(200)
        && f2.is_ok()
        && enc_driver.is_finished()
        && matches!(post_finish_write, Err(ref e) if e.kind() == IoErrorKind::InvalidInput);

    let encoded_bytes = encoded_cursor.into_inner();
    let mut dec_codec = XorFrameCodec::new();
    let mut dec_driver = DecodeDriver::new();
    let mut dec_cursor = Cursor::new(encoded_bytes.clone());
    let mut decoded = Vec::new();
    let mut small_dst = [0u8; 7];
    let mut read_loop_ok = true;
    loop {
        match dec_driver.read_sync(&mut dec_cursor, &mut dec_codec, &mut small_dst) {
            Ok(0) => break,
            Ok(n) => {
                if let Some(chunk) = small_dst.get(..n) {
                    decoded.extend_from_slice(chunk);
                }
            }
            Err(_) => {
                read_loop_ok = false;
                break;
            }
        }
    }
    let decode_sync_ok = read_loop_ok && decoded == payload && dec_driver.is_finished();

    // 非同期補助 API による段階駆動テスト
    let mut stage_codec = XorFrameCodec::new();
    let mut stage_driver = DecodeDriver::new();
    let mut staged_out = Vec::new();
    let mut src_pos = 0usize;
    let mut stage_ok = true;
    while !stage_driver.is_finished() {
        let free = stage_driver.pending_input_free_slice();
        let remain = encoded_bytes.len().saturating_sub(src_pos);
        let take = remain.min(13).min(free.len());
        if take > 0 {
            if let (Some(dst_s), Some(src_s)) =
                (free.get_mut(..take), encoded_bytes.get(src_pos..src_pos + take))
            {
                dst_s.copy_from_slice(src_s);
            }
            src_pos = src_pos.saturating_add(take);
            stage_driver.commit_input(take);
        } else {
            stage_driver.commit_input(0);
        }
        if stage_driver.step_codec(&mut stage_codec).is_err() {
            stage_ok = false;
            break;
        }
        let mut out_tmp = [0u8; 11];
        loop {
            let n = stage_driver.take_output(&mut out_tmp);
            if n == 0 {
                break;
            }
            if let Some(chunk) = out_tmp.get(..n) {
                staged_out.extend_from_slice(chunk);
            }
        }
    }
    let staged_match = stage_ok && staged_out == payload && !stage_driver.has_pending_output();

    // 途中 EOF 時の UnexpectedEof と無進捗 1 MiB 超過デッドロック防御テスト
    let truncated_len = encoded_bytes.len().saturating_sub(1);
    let truncated = encoded_bytes.get(..truncated_len).unwrap_or(&[]).to_vec();
    let mut trunc_cursor = Cursor::new(truncated);
    let mut trunc_codec = XorFrameCodec::new();
    let mut trunc_driver = DecodeDriver::new();
    let mut tmp = [0u8; 64];
    let mut trunc_err_kind = None;
    loop {
        match trunc_driver.read_sync(&mut trunc_cursor, &mut trunc_codec, &mut tmp) {
            Ok(0) => break,
            Ok(_) => {}
            Err(e) => {
                trunc_err_kind = Some(e.kind());
                break;
            }
        }
    }
    let trunc_ok = trunc_err_kind == Some(IoErrorKind::UnexpectedEof);

    let mut stall_reader = InfiniteZeroReader;
    let mut stall_codec = StallingDecoder;
    let mut stall_driver = DecodeDriver::new();
    let stall_res = stall_driver.read_sync(&mut stall_reader, &mut stall_codec, &mut tmp);
    let stall_ok = matches!(stall_res, Err(ref e) if e.kind() == IoErrorKind::InvalidData);

    crate::assert_true(
        encode_ok && decode_sync_ok && staged_match && trunc_ok && stall_ok,
        "DecodeDriver / EncodeDriver 同期駆動・段階駆動・EOF/デッドロック防御検証",
    );
}

fn test_cp437_and_five_stage_encoding() {
    let cp437_table_ok = CP437_TABLE.first().copied() == Some('\0')
        && CP437_TABLE.get(0x41).copied() == Some('A')
        && CP437_TABLE.get(0x80).copied() == Some('Ç')
        && CP437_TABLE.get(0x9D).copied() == Some('¥')
        && CP437_TABLE.get(0xFF).copied() == Some('\u{00A0}');
    let cp437_dec = decode_cp437(&[0x41, 0x80, 0x9D, 0xFF]);
    let cp437_enc_ok = encode_cp437_strict("AÇ¥") == Some(Vec::from([0x41, 0x80, 0x9D]))
        && encode_cp437_strict("あ").is_none();

    let Ok(sjis_bytes) = Encoding::ShiftJis.encode("日本語_テスト.txt") else {
        crate::assert_true(false, "Shift_JIS テストバイト生成");
        return;
    };
    let Ok(euc_bytes) = Encoding::EucJp.encode("日本語ファイル名.txt") else {
        crate::assert_true(false, "EUC-JP テストバイト生成");
        return;
    };

    let raw_crc = dotrs::System::IO::Hashing::Crc32::hash_to_u32(&sjis_bytes);
    let stage1_hit = decode_archive_name(NameDecodeInput {
        raw_bytes: &sjis_bytes,
        unicode_extra_utf8: Some((raw_crc, "優先UTF8名.txt".as_bytes())),
        has_utf8_flag: false,
        mode: FilenameEncoding::Auto,
        glyph_style: GlyphStyle::Standard,
    });
    let stage1_bad_crc = decode_archive_name(NameDecodeInput {
        raw_bytes: "UTF8フラグ名.txt".as_bytes(),
        unicode_extra_utf8: Some((raw_crc ^ 1, "無視される名前".as_bytes())),
        has_utf8_flag: true,
        mode: FilenameEncoding::Auto,
        glyph_style: GlyphStyle::Standard,
    });
    let stage2_bit11_broken_sjis = decode_archive_name(NameDecodeInput {
        raw_bytes: &sjis_bytes,
        unicode_extra_utf8: None,
        has_utf8_flag: true,
        mode: FilenameEncoding::Auto,
        glyph_style: GlyphStyle::Standard,
    });
    let stage3_euc = decode_archive_name(NameDecodeInput {
        raw_bytes: &euc_bytes,
        unicode_extra_utf8: None,
        has_utf8_flag: false,
        mode: FilenameEncoding::Auto,
        glyph_style: GlyphStyle::Standard,
    });
    let stage3_cp437 = decode_archive_name(NameDecodeInput {
        raw_bytes: &[0x80, 0xF8, 0xFB],
        unicode_extra_utf8: None,
        has_utf8_flag: false,
        mode: FilenameEncoding::Auto,
        glyph_style: GlyphStyle::Standard,
    });
    let fixed_utf8_err = decode_archive_name(NameDecodeInput {
        raw_bytes: &sjis_bytes,
        unicode_extra_utf8: None,
        has_utf8_flag: false,
        mode: FilenameEncoding::Utf8,
        glyph_style: GlyphStyle::Standard,
    });
    let encode_cp932_ok = encode_zip_cp932_bytes("日本語_テスト.txt") == Ok(sjis_bytes.clone());
    let encode_cp932_err = matches!(
        encode_zip_cp932_bytes("😀"),
        Err(ref e) if e.kind() == CompressionErrorKind::EncodingFailed
    );

    let ok = cp437_table_ok
        && cp437_dec == "AÇ¥\u{00A0}"
        && cp437_enc_ok
        && stage1_hit == Ok((alloc::string::String::from("優先UTF8名.txt"), DecodedBy::InfoZipUnicodeExtra))
        && stage1_bad_crc == Ok((alloc::string::String::from("UTF8フラグ名.txt"), DecodedBy::Utf8Flag))
        && stage2_bit11_broken_sjis
            == Ok((alloc::string::String::from("日本語_テスト.txt"), DecodedBy::ShiftJis))
        && stage3_euc == Ok((alloc::string::String::from("日本語ファイル名.txt"), DecodedBy::EucJp))
        && stage3_cp437 == Ok((alloc::string::String::from("Ç°√"), DecodedBy::Cp437))
        && matches!(fixed_utf8_err, Err(ref e) if e.kind() == CompressionErrorKind::EncodingFailed)
        && encode_cp932_ok
        && encode_cp932_err;

    crate::assert_true(
        ok,
        "CP437 変換表・5段階ファイル名デコード(0x7075/Bit11不正非破壊/CP932/EUC-JP/CP437)・CP932符号化",
    );
}

fn test_nfd_voiced_marks_normalization() {
    let nfd_src = "か\u{3099}き\u{3099}う\u{3099}は\u{309A}ハ\u{309A}ワ\u{3099}ゝ\u{3099}ヽ\u{3099}";
    let composed = compose_japanese_voiced_marks(nfd_src);
    let standalone_src = "か\u{309B}ハ\u{309C}ｶ\u{FF9E}ﾊ\u{FF9F}";
    let standalone_kept = compose_japanese_voiced_marks(standalone_src);

    let auto_non_mac = should_compose_for_extract(UnicodeNameNormalization::Auto, false);
    let auto_mac = should_compose_for_extract(UnicodeNameNormalization::Auto, true);
    let preserve = normalize_name_for_extract("か\u{3099}", UnicodeNameNormalization::Preserve, true);
    let force_compose =
        normalize_name_for_extract("ハ\u{309A}", UnicodeNameNormalization::ComposeVoicedMarks, false);
    let auto_non_mac_name =
        normalize_name_for_extract("か\u{3099}", UnicodeNameNormalization::Auto, false);
    let expected_non_mac = if Environment::is_windows() {
        "が"
    } else {
        "か\u{3099}"
    };

    let meta_ok = is_apple_double_or_macos_meta("__MACOSX/._foo.txt")
        && is_apple_double_or_macos_meta("sub/._bar")
        && is_apple_double_or_macos_meta(".DS_Store")
        && !is_apple_double_or_macos_meta("sub/normal.txt")
        && !is_apple_double_or_macos_meta(".gitignore");

    crate::assert_true(
        composed == "がぎゔぱパヷゞヾ"
            && standalone_kept == standalone_src
            && auto_non_mac == Environment::is_windows()
            && auto_mac
            && preserve == "か\u{3099}"
            && force_compose == "パ"
            && auto_non_mac_name == expected_non_mac
            && meta_ok,
        "NFD 結合濁点/半濁点 3 モード正規化・単独濁点/半角カナ無変換保護・macOS メタ判定",
    );
}

fn test_safe_relative_path_and_quota() {
    let rejected_cases = [
        "../evil",
        "/etc/passwd",
        "C:\\Windows\\a",
        "\\\\srv\\share\\a",
        "foo\\..\\..\\bar",
        "sub/CON.txt",
        "aux",
        "LPT9.log",
        "",
        ".",
        "a\0b",
    ];
    let all_rejected = rejected_cases.iter().all(|raw| {
        matches!(
            SafeRelativePath::parse(raw),
            Err(ref e) if e.kind() == CompressionErrorKind::UnsafePath
        )
    });

    let valid_ok = match SafeRelativePath::parse("./sub\\dir/file.txt") {
        Ok(p) => {
            p.as_str() == "sub/dir/file.txt"
                && p.segments().len() == 3
                && SafeRelativePath::parse(".gitignore").is_ok()
        }
        Err(_) => false,
    };

    let quota = ArchiveQuota::new()
        .with_max_entries(Some(1))
        .with_max_entry_size(Some(70 * 1024))
        .with_max_total_size(Some(70 * 1024))
        .with_max_compression_ratio(Some(10));
    let mut tracker = QuotaTracker::new(quota);
    let q_entry1 = tracker.begin_entry(Some(1024)).is_ok();
    let q_below_thresh = tracker.record_written(64 * 1024, 10).is_ok();
    let q_ratio_exceed = matches!(
        tracker.record_written(1, 10),
        Err(ref e) if e.kind() == CompressionErrorKind::QuotaExceeded
    );
    let q_entries_exceed = matches!(
        tracker.begin_entry(Some(1)),
        Err(ref e) if e.kind() == CompressionErrorKind::QuotaExceeded
    );

    let mut tracker2 = QuotaTracker::new(ArchiveQuota::new().with_max_entry_size(Some(100)));
    let q_decl_exceed = matches!(
        tracker2.begin_entry(Some(101)),
        Err(ref e) if e.kind() == CompressionErrorKind::QuotaExceeded
    );

    crate::assert_true(
        all_rejected && valid_ok && q_entry1 && q_below_thresh && q_ratio_exceed && q_entries_exceed && q_decl_exceed,
        "SafeRelativePath (Zip Slip / 予約名 / 制御文字遮断) および QuotaTracker 展開爆弾防御",
    );
}

fn test_symlink_ancestor_guard() {
    let Ok(temp) = TempDirectory::create() else {
        crate::assert_true(false, "一時ディレクトリ作成");
        return;
    };
    let dest = temp.path().join("dest");
    let outside = temp.path().join("outside");
    let create_dirs_ok = Directory::create_all(&dest).is_ok() && Directory::create_all(&outside).is_ok();

    let Ok(safe_rel) = SafeRelativePath::parse("a/b/ok.txt") else {
        crate::assert_true(false, "SafeRelativePath::parse");
        return;
    };
    let normal_res = ensure_no_symlink_ancestors(dest.as_path(), &safe_rel, true);
    let normal_ok = normal_res.is_ok() && dest.join("a").join("b").is_dir();

    let link_dir = dest.join("escape");
    let mut symlink_ok = true;
    match Directory::create_symlink(&outside, &link_dir) {
        Ok(()) => {
            if let Ok(evil_rel) = SafeRelativePath::parse("escape/evil.txt") {
                let blocked = ensure_no_symlink_ancestors(dest.as_path(), &evil_rel, true);
                if !matches!(blocked, Err(ref e) if e.kind() == CompressionErrorKind::UnsafePath) {
                    symlink_ok = false;
                }
            }
            let target_file = outside.join("secret.txt");
            let leaf_link = dest.join("leaf_link.txt");
            if File::write_all_bytes(&target_file, b"secret").is_ok()
                && File::create_symlink(&target_file, &leaf_link).is_ok()
                && let Ok(leaf_rel) = SafeRelativePath::parse("leaf_link.txt")
            {
                let blocked_leaf = ensure_no_symlink_ancestors(dest.as_path(), &leaf_rel, false);
                if !matches!(blocked_leaf, Err(ref e) if e.kind() == CompressionErrorKind::UnsafePath) {
                    symlink_ok = false;
                }
            }
        }
        Err(err) => {
            let note = format!(
                "注意: シンボリックリンク作成権限がないため踏台テストの一部をスキップしました ({err})"
            );
            Console::write_line(&note);
        }
    }

    crate::assert_true(
        create_dirs_ok && normal_ok && symlink_ok,
        "ensure_no_symlink_ancestors 通常経路作成およびシンボリックリンク踏台阻止",
    );
}

pub fn run() {
    test_forward_bitstream();
    test_backward_bitstream();
    test_ring_window();
    test_stream_drivers();
    test_cp437_and_five_stage_encoding();
    test_nfd_voiced_marks_normalization();
    test_safe_relative_path_and_quota();
    test_symlink_ancestor_guard();
}
