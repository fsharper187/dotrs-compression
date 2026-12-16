use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use dotrs::System::Console;
use dotrs::System::IO::{Cursor, Directory, File, TempDirectory};
use dotrs::System::Threading::{CancellationTokenSource, block_on};
use dotrs::System::UtcDateTime;
use dotrs_compression::prelude::{
    ArchiveQuota, CompressionErrorKind, CompressionLevel, CompressionMode, ExtractOptions,
    GZipStream, SymlinkPolicy, TarCompression, TarCreateOptions, TarEntry, TarEntryType, TarFile,
    TarFormat, TarReadOptions, TarReader, TarWriter, UnicodeNameNormalization,
};

fn build_ustar_block(
    name: &[u8],
    mode: u32,
    size_bytes: Option<[u8; 12]>,
    mtime_bytes: Option<[u8; 12]>,
    size_octal: u64,
    typeflag: u8,
    linkname: &[u8],
) -> [u8; 512] {
    let mut blk = [0u8; 512];
    let n_len = name.len().min(100);
    if let (Some(dst), Some(src)) = (blk.get_mut(..n_len), name.get(..n_len)) {
        dst.copy_from_slice(src);
    }
    let m_str = format!("{mode:07o}\0");
    if let Some(dst) = blk.get_mut(100..108) { dst.copy_from_slice(m_str.as_bytes()); }
    if let Some(dst) = blk.get_mut(108..116) { dst.copy_from_slice(b"0000000\0"); }
    if let Some(dst) = blk.get_mut(116..124) { dst.copy_from_slice(b"0000000\0"); }
    if let Some(sb) = size_bytes {
        if let Some(dst) = blk.get_mut(124..136) { dst.copy_from_slice(&sb); }
    } else {
        let s_str = format!("{size_octal:011o}\0");
        if let Some(dst) = blk.get_mut(124..136) { dst.copy_from_slice(s_str.as_bytes()); }
    }
    if let Some(mb) = mtime_bytes {
        if let Some(dst) = blk.get_mut(136..148) { dst.copy_from_slice(&mb); }
    } else if let Some(dst) = blk.get_mut(136..148) {
        dst.copy_from_slice(b"00000000000\0");
    }
    if let Some(dst) = blk.get_mut(148..156) { dst.fill(b' '); }
    if let Some(slot) = blk.get_mut(156) { *slot = typeflag; }
    let l_len = linkname.len().min(100);
    if let (Some(dst), Some(src)) = (blk.get_mut(157..157 + l_len), linkname.get(..l_len)) {
        dst.copy_from_slice(src);
    }
    if let Some(dst) = blk.get_mut(257..263) { dst.copy_from_slice(b"ustar\0"); }
    if let Some(dst) = blk.get_mut(263..265) { dst.copy_from_slice(b"00"); }
    let sum: u32 = blk.iter().map(|&b| u32::from(b)).sum();
    let sum_str = format!("{sum:06o}\0 ");
    if let Some(dst) = blk.get_mut(148..156) { dst.copy_from_slice(sum_str.as_bytes()); }
    blk
}

fn push_padded_data(out: &mut Vec<u8>, data: &[u8]) {
    out.extend_from_slice(data);
    let rem = data.len() % 512;
    if rem != 0 {
        out.resize(out.len() + (512 - rem), 0);
    }
}

fn make_pax_kv(key: &str, val: &str) -> Vec<u8> {
    let base = 3 + key.len() + val.len();
    let mut len = base + 1;
    loop {
        let digits = format!("{len}").len();
        if digits + base == len { break; }
        len = digits + base;
    }
    format!("{len} {key}={val}\n").into_bytes()
}

fn test_tar_ustar_roundtrip() {
    let ts = UtcDateTime::from_ymd_hms(2026, 3, 15, 10, 20, 30);
    let (Ok(mut e_dir), Ok(mut e_file), Ok(mut e_sym), Ok(mut e_hard), Ok(mut e_stream), Ok(mut bad_e)) = (
        TarEntry::new(TarEntryType::Directory, "sub/"),
        TarEntry::new(TarEntryType::RegularFile, "sub/hello.txt"),
        TarEntry::new(TarEntryType::SymbolicLink, "sub/link.txt"),
        TarEntry::new(TarEntryType::HardLink, "sub/hard.txt"),
        TarEntry::new(TarEntryType::RegularFile, "streamed.bin"),
        TarEntry::new(TarEntryType::RegularFile, "日本語.txt"),
    ) else {
        crate::assert_true(false, "TarEntry::new");
        return;
    };
    e_dir.set_mode(0o755);
    e_file.set_mode(0o640);
    e_file.set_uid_gid(1000, 2000);
    e_file.set_modified_time(ts);
    let _ = e_file.set_user_name(Some(String::from("alice")));
    let _ = e_file.set_group_name(Some(String::from("staff")));
    e_file.set_data(b"Hello USTAR!".to_vec());
    let _ = e_sym.set_link_name(Some(String::from("hello.txt")));
    let _ = e_hard.set_link_name(Some(String::from("sub/hello.txt")));
    e_stream.set_length(5);
    bad_e.set_data(vec![1]);

    let mut writer = TarWriter::with_format(Cursor::new(Vec::new()), TarFormat::Ustar);
    let mut src_reader = Cursor::new(b"ABCDE".as_slice());
    let write_ok = writer.write_entry(&e_dir).is_ok()
        && writer.write_entry(&e_file).is_ok()
        && writer.write_entry(&e_sym).is_ok()
        && writer.write_entry(&e_hard).is_ok()
        && writer.write_entry_from_reader(&e_stream, &mut src_reader).is_ok();
    let Ok(cur) = writer.finish() else { return; };
    let archive = cur.into_inner();
    let tail_zeros_ok = archive.len() >= 1024
        && archive.get(archive.len() - 1024..).is_some_and(|s| s.iter().all(|&b| b == 0));

    let mut bad_w = TarWriter::with_format(Cursor::new(Vec::new()), TarFormat::Ustar);
    let ustar_reject_ok = matches!(
        bad_w.write_entry(&bad_e),
        Err(ref e) if e.kind() == CompressionErrorKind::InvalidParameter
    );

    let mut reader = TarReader::new(Cursor::new(archive));
    let mut entries = Vec::new();
    while let Ok(Some(item)) = reader.get_next_entry() {
        entries.push(item);
    }
    let eof_idem = reader.get_next_entry() == Ok(None) && !reader.is_macos_origin();
    let read_ok = entries.len() == 5
        && entries.first().is_some_and(|e| e.entry_type() == TarEntryType::Directory && e.mode() == 0o755)
        && entries.get(1).is_some_and(|e| {
            e.name() == "sub/hello.txt"
                && e.mode() == 0o640
                && e.uid() == 1000
                && e.gid() == 2000
                && e.modified_time() == ts
                && e.user_name() == Some("alice")
                && e.group_name() == Some("staff")
                && e.data() == b"Hello USTAR!"
        })
        && entries.get(2).is_some_and(|e| e.entry_type() == TarEntryType::SymbolicLink && e.link_name() == Some("hello.txt"))
        && entries.get(3).is_some_and(|e| e.entry_type() == TarEntryType::HardLink && e.link_name() == Some("sub/hello.txt"))
        && entries.get(4).is_some_and(|e| e.name() == "streamed.bin" && e.data() == b"ABCDE");

    crate::assert_true(
        write_ok && tail_zeros_ok && ustar_reject_ok && eof_idem && read_ok,
        "TAR USTAR 基本往復(ファイル/ディレクトリ/Symlink/HardLink/モード/UID/GID/時刻/2連ゼロ)",
    );
}

fn test_tar_pax_auto_promotion_and_nfd() {
    let long_name = format!("{}/deep_file.txt", "long_segment_1234567890_".repeat(12));
    let jp_name = "日本語ディレクトリ/報告〜データ.txt";
    let nfd_name = "か\u{3099}_は\u{309A}.txt";
    let neg_t1 = UtcDateTime::from_unix_nanos(-123_456_789_000);
    let neg_t2 = UtcDateTime::from_unix_nanos(-250_000_000);
    let ns_t3 = UtcDateTime::from_ymd_hms_nano(2026, 7, 20, 15, 45, 30, 123_456_789);

    let (Ok(mut e1), Ok(mut e2), Ok(mut e3)) = (
        TarEntry::new(TarEntryType::RegularFile, long_name.clone()),
        TarEntry::new(TarEntryType::RegularFile, jp_name),
        TarEntry::new(TarEntryType::RegularFile, nfd_name),
    ) else { return; };
    e1.set_modified_time(Some(neg_t1));
    e1.set_uid_gid(3_000_000, 0x1_0000_0000);
    e1.set_data(b"long".to_vec());
    e2.set_modified_time(ns_t3);
    e2.insert_pax_attribute("SCHILY.xattr.user.note", "pax-val");
    e2.set_data(b"jp".to_vec());
    e3.set_modified_time(Some(neg_t2));

    let mut writer = TarWriter::new(Cursor::new(Vec::new()));
    let w_ok = writer.write_entry(&e1).is_ok()
        && writer.write_entry(&e2).is_ok()
        && writer.write_entry(&e3).is_ok();
    let Ok(cur) = writer.finish() else { return; };

    let mut reader = TarReader::new(Cursor::new(cur.into_inner()));
    let (Ok(Some(r1)), Ok(Some(r2)), Ok(Some(r3)), Ok(None)) = (
        reader.get_next_entry(),
        reader.get_next_entry(),
        reader.get_next_entry(),
        reader.get_next_entry(),
    ) else { return; };

    let ok = w_ok
        && r1.name() == long_name
        && r1.modified_time() == Some(neg_t1)
        && r1.uid() == 3_000_000
        && r1.gid() == 0x1_0000_0000
        && r2.name() == jp_name
        && r2.modified_time() == ns_t3
        && r2.pax_attributes().iter().any(|(k, v)| k == "SCHILY.xattr.user.note" && v == "pax-val")
        && r3.name() == nfd_name
        && r3.composed_name() == "が_ぱ.txt"
        && r3.modified_time() == Some(neg_t2);

    crate::assert_true(
        ok,
        "TAR PAX 自動昇格往復(250B超パス/日本語/NFD合成/負時刻-123.456789＆-0.25/ナノ秒/巨大UID)",
    );
}

fn test_tar_gnu_long_base256_and_quota() {
    let long_name = format!("{}end.txt", "gnu_dir/".repeat(18));
    let long_link = format!("{}target.txt", "gnu_link/".repeat(16));
    let mut name_payload = long_name.as_bytes().to_vec();
    name_payload.push(0);
    let mut link_payload = long_link.as_bytes().to_vec();
    link_payload.push(0);

    let mut raw = Vec::new();
    raw.extend_from_slice(&build_ustar_block(b"././@LongLink", 0o644, None, None, name_payload.len() as u64, b'L', b""));
    push_padded_data(&mut raw, &name_payload);
    raw.extend_from_slice(&build_ustar_block(b"././@LongLink", 0o644, None, None, link_payload.len() as u64, b'K', b""));
    push_padded_data(&mut raw, &link_payload);
    raw.extend_from_slice(&build_ustar_block(b"short", 0o777, None, None, 0, b'2', b"short_link"));

    // base-256 size=32 (0x80..0x20), mtime=-500 (0xFF..0xFE, 0x0C)
    let b256_size = [0x80u8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 32];
    let b256_mtime = [0xFFu8, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFE, 0x0C];
    raw.extend_from_slice(&build_ustar_block(b"b256.bin", 0o644, Some(b256_size), Some(b256_mtime), 0, b'0', b""));
    push_padded_data(&mut raw, &[b'Z'; 32]);
    raw.resize(raw.len() + 1024, 0);

    let mut reader = TarReader::new(Cursor::new(raw.clone()));
    let (Ok(Some(e1)), Ok(Some(e2)), Ok(None)) = (
        reader.get_next_entry(),
        reader.get_next_entry(),
        reader.get_next_entry(),
    ) else { return; };
    let gnu_ok = e1.name() == long_name
        && e1.link_name() == Some(long_link.as_str())
        && e1.entry_type() == TarEntryType::SymbolicLink
        && e2.name() == "b256.bin"
        && e2.data() == [b'Z'; 32].as_slice()
        && e2.modified_time() == Some(UtcDateTime::from_unix_secs(-500));

    let mut q_reader = TarReader::with_options(
        Cursor::new(raw),
        TarReadOptions::new().with_max_entry_bytes(Some(16)),
    );
    let quota_ok = q_reader.get_next_entry().is_ok()
        && matches!(
            q_reader.get_next_entry(),
            Err(ref e) if e.kind() == CompressionErrorKind::QuotaExceeded
        );

    crate::assert_true(
        gnu_ok && quota_ok,
        "TAR GNU 'L'/'K' 長大名・base-256 負時刻/サイズ読取・max_entry_bytes QuotaExceeded",
    );
}

fn test_tar_pax_global_and_macos_origin() {
    let mut g_data = make_pax_kv("comment", "global-tag");
    g_data.extend_from_slice(&make_pax_kv("LIBARCHIVE.xattr.com.apple.quarantine", "0081;cafe"));
    let x_data = make_pax_kv("comment", "local-override");

    let mut raw = Vec::new();
    raw.extend_from_slice(&build_ustar_block(b"PaxHeaders.g", 0o644, None, None, g_data.len() as u64, b'g', b""));
    push_padded_data(&mut raw, &g_data);
    raw.extend_from_slice(&build_ustar_block(b"first.txt", 0o644, None, None, 3, b'0', b""));
    push_padded_data(&mut raw, b"one");
    raw.extend_from_slice(&build_ustar_block(b"PaxHeaders.x", 0o644, None, None, x_data.len() as u64, b'x', b""));
    push_padded_data(&mut raw, &x_data);
    raw.extend_from_slice(&build_ustar_block(b"second.txt", 0o644, None, None, 3, b'0', b""));
    push_padded_data(&mut raw, b"two");
    raw.resize(raw.len() + 512, 0);

    let mut reader = TarReader::new(Cursor::new(raw));
    let (Ok(Some(e1)), Ok(Some(e2)), Ok(None)) = (
        reader.get_next_entry(),
        reader.get_next_entry(),
        reader.get_next_entry(),
    ) else { return; };
    let ok = reader.is_macos_origin()
        && e1.pax_attributes().iter().any(|(k, v)| k == "comment" && v == "global-tag")
        && e1.pax_attributes().iter().any(|(k, _)| k == "LIBARCHIVE.xattr.com.apple.quarantine")
        && e2.pax_attributes().iter().any(|(k, v)| k == "comment" && v == "local-override")
        && e2.pax_attributes().iter().any(|(k, _)| k == "LIBARCHIVE.xattr.com.apple.quarantine");

    crate::assert_true(
        ok,
        "TAR PAX 'g' グローバル属性複数継承・'x' 上書き・com.apple.* macOS判定・単一ゼロ終端",
    );
}

fn test_tar_async_and_errors() {
    let async_ok = block_on(async {
        let Ok(mut e) = TarEntry::new(TarEntryType::RegularFile, "非同期/テスト.bin") else {
            return false;
        };
        e.set_data(b"async tar payload!".to_vec());
        let mut w = TarWriter::new(Cursor::new(Vec::new()));
        if w.write_entry_async(&e).await.is_err() { return false; }
        let Ok(cur) = w.finish_async().await else { return false; };
        let mut r = TarReader::new(Cursor::new(cur.into_inner()));
        matches!(r.get_next_entry_async().await, Ok(Some(item)) if item.name() == "非同期/テスト.bin" && item.data() == b"async tar payload!")
            && r.get_next_entry_async().await == Ok(None)
    });

    let mut bad_sum = build_ustar_block(b"bad.txt", 0o644, None, None, 0, b'0', b"");
    if let Some(slot) = bad_sum.get_mut(148) { *slot ^= 1; }
    let bad_sum_ok = matches!(
        TarReader::new(Cursor::new(bad_sum.to_vec())).get_next_entry(),
        Err(ref e) if e.kind() == CompressionErrorKind::CorruptData
    );
    let big_pax = build_ustar_block(b"big.pax", 0o644, None, None, (1024 * 1024 + 1) as u64, b'x', b"");
    let big_pax_ok = matches!(
        TarReader::new(Cursor::new(big_pax.to_vec())).get_next_entry(),
        Err(ref e) if e.kind() == CompressionErrorKind::QuotaExceeded
    );
    let trunc = build_ustar_block(b"trunc.txt", 0o644, None, None, 100, b'0', b"");
    let trunc_ok = matches!(
        TarReader::new(Cursor::new(trunc.to_vec())).get_next_entry(),
        Err(ref e) if e.kind() == CompressionErrorKind::UnexpectedEof
    );

    crate::assert_true(
        async_ok && bad_sum_ok && big_pax_ok && trunc_ok,
        "TAR 非同期往復・不正チェックサム/1MiB超PAX/途切れデータエラー拒否",
    );
}

fn verify_extracted_tar_dir(out_dir: &dotrs::System::IO::PathBuf, fixed_time: UtcDateTime, with_base: bool) -> bool {
    let base = if with_base {
        out_dir.join("src_root")
    } else {
        out_dir.clone()
    };
    let ro_dst = base.join("階層").join("読み取り専用.txt");
    let rw_dst = base.join("通常ファイル.txt");
    let ok = matches!(
        (File::read_all_text(&ro_dst), File::read_all_text(&rw_dst), File::metadata(&ro_dst)),
        (Ok(t1), Ok(t2), Ok(m1)) if t1 == "readonly tar content" && t2 == "normal tar content"
            && m1.is_readonly() && m1.modified().map(|t| t.unix_secs()) == Some(fixed_time.unix_secs())
    );
    let _ = File::set_readonly(&ro_dst, false);
    ok
}

fn test_tar_file_formats_and_magic_roundtrip() {
    let Ok(temp) = TempDirectory::create() else {
        crate::assert_true(false, "TempDirectory");
        return;
    };
    let src_dir = temp.path().join("src_root");
    let sub_dir = src_dir.join("階層");
    let (ro_src, rw_src) = (sub_dir.join("読み取り専用.txt"), src_dir.join("通常ファイル.txt"));
    let fixed_time = UtcDateTime::from_ymd_hms(2026, 4, 1, 12, 34, 56).unwrap_or(UtcDateTime::UNIX_EPOCH);

    let setup_ok = Directory::create_all(&sub_dir).is_ok()
        && File::write_all_text(&ro_src, "readonly tar content").is_ok()
        && File::write_all_text(&rw_src, "normal tar content").is_ok()
        && File::set_modified(&ro_src, fixed_time).is_ok()
        && File::set_readonly(&ro_src, true).is_ok();

    let (p_tar, p_tgz_long, p_tgz, p_zst_long, p_tzst) = (
        temp.path().join("out.tar"),
        temp.path().join("out.tar.gz"),
        temp.path().join("out.tgz"),
        temp.path().join("out.tar.zst"),
        temp.path().join("out.tzst"),
    );
    let opts_base = TarCreateOptions::new()
        .with_level(CompressionLevel::Fastest)
        .with_include_base_dir(true);
    let create_ok = TarFile::create_from_directory_with_options(&src_dir, &p_tar, opts_base).is_ok()
        && TarFile::create_from_directory(&src_dir, &p_tgz_long).is_ok()
        && TarFile::create_from_directory_with_options(&src_dir, &p_tgz, opts_base).is_ok()
        && TarFile::create_from_directory(&src_dir, &p_zst_long).is_ok()
        && TarFile::create_from_directory_with_options(
            &src_dir,
            &p_tzst,
            TarCreateOptions::new().with_compression(TarCompression::Zstandard),
        )
        .is_ok();

    let magic_ok = matches!(File::read_all_bytes(&p_tgz), Ok(b) if b.get(..2) == Some([0x1F, 0x8B].as_slice()))
        && matches!(File::read_all_bytes(&p_tzst), Ok(b) if b.get(..4) == Some([0x28, 0xB5, 0x2F, 0xFD].as_slice()));

    let (dat_gz, dat_zst) = (temp.path().join("mystery_gz.dat"), temp.path().join("mystery_zst.dat"));
    let copy_ok = File::copy(&p_tgz_long, &dat_gz, true).is_ok()
        && File::copy(&p_zst_long, &dat_zst, true).is_ok();

    let ext_opts = ExtractOptions::new()
        .with_preserve_modified_time(true)
        .with_preserve_readonly(true);
    let mut extract_ok = true;
    for (idx, (arch, with_base)) in [
        (&p_tar, true),
        (&p_tgz_long, false),
        (&p_tgz, true),
        (&p_zst_long, false),
        (&p_tzst, false),
        (&dat_gz, false),
        (&dat_zst, false),
    ]
    .iter()
    .enumerate()
    {
        let out_dir = temp.path().join(format!("ext_{idx}"));
        if TarFile::extract_to_directory_with_options(*arch, &out_dir, ext_opts).is_err()
            || !verify_extracted_tar_dir(&out_dir, fixed_time, *with_base)
        {
            extract_ok = false;
            break;
        }
    }

    let _ = File::set_readonly(&ro_src, false);
    crate::assert_true(
        setup_ok && create_ok && magic_ok && copy_ok && extract_ok,
        "TarFile .tar/.tar.gz/.tgz/.tar.zst/.tzst 往復・マジック自動判別(.dat)・readonly/mtime保持",
    );
}

fn test_tar_file_nfd_retroactive_and_modes() {
    let Ok(temp) = TempDirectory::create() else {
        crate::assert_true(false, "TempDirectory");
        return;
    };
    let (Ok(mut d_nfd), Ok(mut f_before), Ok(mut f_plain), Ok(mut f_apple), Ok(mut f_after)) = (
        TarEntry::new(TarEntryType::Directory, "フォルダ_か\u{3099}/"),
        TarEntry::new(TarEntryType::RegularFile, "フォルダ_か\u{3099}/か\u{3099}.txt"),
        TarEntry::new(TarEntryType::RegularFile, "フォルダ_か\u{3099}/plain.txt"),
        TarEntry::new(TarEntryType::RegularFile, "フォルダ_か\u{3099}/._か\u{3099}.txt"),
        TarEntry::new(TarEntryType::RegularFile, "フォルダ_か\u{3099}/は\u{309A}.txt"),
    ) else {
        crate::assert_true(false, "TarEntry::new NFD");
        return;
    };
    d_nfd.set_mode(0o755);
    f_before.set_mode(0o444);
    f_before.set_data(b"first_nfd".to_vec());
    f_plain.set_data(b"plain_child".to_vec());
    f_apple.set_data(b"appledouble".to_vec());
    f_after.set_data(b"after_macos".to_vec());

    let mut w = TarWriter::new(Cursor::new(Vec::new()));
    let w_ok = w.write_entry(&d_nfd).is_ok()
        && w.write_entry(&f_before).is_ok()
        && w.write_entry(&f_plain).is_ok()
        && w.write_entry(&f_apple).is_ok()
        && w.write_entry(&f_after).is_ok();
    let Ok(cur) = w.finish() else { return; };

    let (nfd_tar, nfd_out) = (temp.path().join("macos_retro.tar"), temp.path().join("nfd_out"));
    let auto_ok = w_ok
        && File::write_all_bytes(&nfd_tar, cur.get_ref()).is_ok()
        && TarFile::extract_to_directory_with_options(
            &nfd_tar,
            &nfd_out,
            ExtractOptions::new().with_preserve_readonly(true),
        )
        .is_ok();

    let composed_dir = nfd_out.join("フォルダ_が");
    let composed_first = composed_dir.join("が.txt");
    let composed_plain = composed_dir.join("plain.txt");
    let composed_after = composed_dir.join("ぱ.txt");
    let verify_retro_ok = File::read_all_text(&composed_first).as_deref() == Ok("first_nfd")
        && File::metadata(&composed_first).is_ok_and(|m| m.is_readonly())
        && File::read_all_text(&composed_plain).as_deref() == Ok("plain_child")
        && File::read_all_text(&composed_after).as_deref() == Ok("after_macos")
        && !nfd_out.join("フォルダ_か\u{3099}").exists();
    let _ = File::set_readonly(&composed_first, false);

    let Ok(mut f_force) = TarEntry::new(TarEntryType::RegularFile, "強制_か\u{3099}.txt") else {
        return;
    };
    f_force.set_data(b"forced".to_vec());
    let mut w2 = TarWriter::new(Cursor::new(Vec::new()));
    let _ = w2.write_entry(&f_force);
    let Ok(cur2) = w2.finish() else { return; };
    let (force_tar, force_out) = (temp.path().join("force.tar"), temp.path().join("force_out"));
    let force_ok = File::write_all_bytes(&force_tar, cur2.get_ref()).is_ok()
        && TarFile::extract_to_directory_with_options(
            &force_tar,
            &force_out,
            ExtractOptions::new().with_unicode_normalization(UnicodeNameNormalization::ComposeVoicedMarks),
        )
        .is_ok()
        && File::read_all_text(force_out.join("強制_が.txt")).as_deref() == Ok("forced");

    crate::assert_true(
        auto_ok && verify_retro_ok && force_ok,
        "TarFile 単一パス macOS ._ 後発出現時の遡及 NFD 合成 (ディレクトリ/ファイル/readonly)＆強制合成",
    );
}

fn test_tar_file_async_security_quota_and_cancel() {
    let Ok(temp) = TempDirectory::create() else {
        crate::assert_true(false, "TempDirectory");
        return;
    };

    let (src_async, tgz_async, out_async) = (
        temp.path().join("async_src"),
        temp.path().join("async.tar.gz"),
        temp.path().join("async_out"),
    );
    let async_ok = Directory::create_all(&src_async).is_ok()
        && File::write_all_text(src_async.join("item.txt"), "async tar file").is_ok()
        && block_on(TarFile::create_from_directory_async(&src_async, &tgz_async)).is_ok()
        && block_on(TarFile::extract_to_directory_async(&tgz_async, &out_async)).is_ok()
        && File::read_all_text(out_async.join("item.txt")).as_deref() == Ok("async tar file");

    let cts = CancellationTokenSource::new();
    let token = cts.token();
    cts.cancel();
    let (cancel_tar, cancel_out) = (temp.path().join("canceled.tar"), temp.path().join("canceled_out"));
    let cancel_ok = matches!(
        block_on(TarFile::create_from_directory_with_token_async(&src_async, &cancel_tar, TarCreateOptions::new(), &token)),
        Err(ref e) if e.kind() == CompressionErrorKind::Io
    ) && !cancel_tar.exists()
        && matches!(
            block_on(TarFile::extract_to_directory_with_token_async(&tgz_async, &cancel_out, ExtractOptions::new(), &token)),
            Err(ref e) if e.kind() == CompressionErrorKind::Io
        )
        && !cancel_out.join("item.txt").exists();

    let (Ok(mut e_first), Ok(mut e_sym)) = (
        TarEntry::new(TarEntryType::RegularFile, "first.txt"),
        TarEntry::new(TarEntryType::SymbolicLink, "bad_link.txt"),
    ) else {
        return;
    };
    e_first.set_data(b"hello".to_vec());
    let _ = e_sym.set_link_name(Some(String::from("first.txt")));
    let mut w_sym = TarWriter::new(Cursor::new(Vec::new()));
    let _ = w_sym.write_entry(&e_first);
    let _ = w_sym.write_entry(&e_sym);
    let Ok(sym_cur) = w_sym.finish() else { return; };
    let sym_arch = temp.path().join("sym_entry.tar");
    let (sym_rej_out, sym_ign_out) = (temp.path().join("sym_rej"), temp.path().join("sym_ign"));
    let sym_policy_ok = File::write_all_bytes(&sym_arch, sym_cur.get_ref()).is_ok()
        && matches!(
            TarFile::extract_to_directory(&sym_arch, &sym_rej_out),
            Err(ref e) if e.kind() == CompressionErrorKind::UnsafePath
        )
        && !sym_rej_out.join("first.txt").exists()
        && TarFile::extract_to_directory_with_options(
            &sym_arch,
            &sym_ign_out,
            ExtractOptions::new().with_symlink_policy(SymlinkPolicy::Ignore),
        )
        .is_ok()
        && File::read_all_text(sym_ign_out.join("first.txt")).as_deref() == Ok("hello")
        && !sym_ign_out.join("bad_link.txt").exists();

    let bomb_gz = temp.path().join("bomb.tar.gz");
    let bomb_out = temp.path().join("bomb_out");
    let quota_ok = (|| -> bool {
        let Ok(file) = File::create(&bomb_gz) else { return false; };
        let gz = GZipStream::new(file, CompressionMode::Compress);
        let mut tw = TarWriter::new(gz);
        let Ok(mut b1) = TarEntry::new(TarEntryType::RegularFile, "zeros.bin") else { return false; };
        b1.set_data(vec![0u8; 100 * 1024]);
        let Ok(mut b2) = TarEntry::new(TarEntryType::RegularFile, "second.txt") else { return false; };
        b2.set_data(b"2".to_vec());
        if tw.write_entry(&b1).is_err() || tw.write_entry(&b2).is_err() {
            return false;
        }
        let Ok(gz_fin) = tw.finish() else { return false; };
        gz_fin.finish().is_ok()
    })() && matches!(
        TarFile::extract_to_directory_with_options(
            &bomb_gz,
            &bomb_out,
            ExtractOptions::new().with_quota(ArchiveQuota::new().with_max_compression_ratio(Some(10))),
        ),
        Err(ref e) if e.kind() == CompressionErrorKind::QuotaExceeded
    ) && !bomb_out.join("zeros.bin").exists();

    let (sym_dest, sym_outside, escape_tar) = (
        temp.path().join("sym_dest"),
        temp.path().join("sym_outside"),
        temp.path().join("escape_parent.tar"),
    );
    let mut parent_sym_ok = Directory::create_all(&sym_dest).is_ok() && Directory::create_all(&sym_outside).is_ok();
    if parent_sym_ok {
        let Ok(mut ep) = TarEntry::new(TarEntryType::RegularFile, "sub/pwn.txt") else { return; };
        ep.set_data(b"pwn".to_vec());
        let mut tw = TarWriter::new(Cursor::new(Vec::new()));
        let _ = tw.write_entry(&ep);
        let Ok(ec) = tw.finish() else { return; };
        parent_sym_ok = File::write_all_bytes(&escape_tar, ec.get_ref()).is_ok();
        if parent_sym_ok {
            match Directory::create_symlink(&sym_outside, sym_dest.join("sub")) {
                Ok(()) => {
                    parent_sym_ok = matches!(
                        TarFile::extract_to_directory(&escape_tar, &sym_dest),
                        Err(ref e) if e.kind() == CompressionErrorKind::UnsafePath
                    ) && !sym_outside.join("pwn.txt").exists();
                }
                Err(err) => {
                    let note = format!("注意: シンボリックリンク作成権限がないため TAR 踏台テストをスキップ ({err})");
                    Console::write_line(&note);
                }
            }
        }
    }

    crate::assert_true(
        async_ok && cancel_ok && sym_policy_ok && quota_ok && parent_sym_ok,
        "TarFile 非同期往復・キャンセル・SymlinkPolicy::Reject/Ignore・圧縮率爆弾・親Symlink踏台遮断",
    );
}

pub fn run() {
    test_tar_ustar_roundtrip();
    test_tar_pax_auto_promotion_and_nfd();
    test_tar_gnu_long_base256_and_quota();
    test_tar_pax_global_and_macos_origin();
    test_tar_async_and_errors();
    test_tar_file_formats_and_magic_roundtrip();
    test_tar_file_nfd_retroactive_and_modes();
    test_tar_file_async_security_quota_and_cancel();
}
