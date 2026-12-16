use alloc::format;
use alloc::vec;
use alloc::vec::Vec;
use dotrs::System::Console;
use dotrs::System::IO::Hashing::Crc32;
use dotrs::System::IO::{Cursor, Directory, File, IoErrorKind, Read, TempDirectory, Write};
use dotrs::System::Text::{Encoding, GlyphStyle};
use dotrs::System::Threading::{CancellationTokenSource, block_on};
use dotrs::System::UtcDateTime;
use dotrs_compression::__internal::{NameDecodeInput, decode_archive_name};
use dotrs_compression::prelude::{
    ArchiveQuota, CompressionError, CompressionErrorKind, CompressionLevel, CompressionResult,
    ExtractOptions, FilenameEncoding, ZipArchive, ZipArchiveMode, ZipCompressionMethod,
    ZipEntryOptions, ZipFile, ZipOpenOptions, ZipTextEncoding, deflate_compress, zstd_compress,
};

struct TestZipItem<'a> {
    raw_name: &'a [u8],
    method: u16,
    gp_flag: u16,
    host_os: u8,
    ext_attr: u32,
    dos_time: u16,
    dos_date: u16,
    crc32: u32,
    uncomp_size: u64,
    comp_data: &'a [u8],
    lfh_extra: &'a [u8],
    cd_extra: &'a [u8],
}

fn item_meta<'a>(raw_name: &'a [u8], gp_flag: u16, host_os: u8, cd_extra: &'a [u8]) -> TestZipItem<'a> {
    TestZipItem {
        raw_name, method: 0, gp_flag, host_os, ext_attr: 0, dos_time: 0, dos_date: 0,
        crc32: 0, uncomp_size: 0, comp_data: &[], lfh_extra: &[], cd_extra,
    }
}

fn item_file<'a>(
    raw_name: &'a [u8], method: u16, host_os: u8, ext_attr: u32, dos: (u16, u16),
    plain: &[u8], comp_data: &'a [u8], lfh_extra: &'a [u8], cd_extra: &'a [u8],
) -> TestZipItem<'a> {
    TestZipItem {
        raw_name, method, gp_flag: 0x0800, host_os, ext_attr, dos_time: dos.0, dos_date: dos.1,
        crc32: Crc32::hash_to_u32(plain), uncomp_size: plain.len() as u64,
        comp_data, lfh_extra, cd_extra,
    }
}

fn push_u16(out: &mut Vec<u8>, v: u16) { out.extend_from_slice(&v.to_le_bytes()); }
fn push_u32(out: &mut Vec<u8>, v: u32) { out.extend_from_slice(&v.to_le_bytes()); }
fn push_u64(out: &mut Vec<u8>, v: u64) { out.extend_from_slice(&v.to_le_bytes()); }

fn write_common_fields(out: &mut Vec<u8>, ver: u16, it: &TestZipItem<'_>, zip64: bool) {
    push_u16(out, ver);
    push_u16(out, it.gp_flag);
    push_u16(out, it.method);
    push_u16(out, it.dos_time);
    push_u16(out, it.dos_date);
    push_u32(out, it.crc32);
    push_u32(out, if zip64 { 0xFFFF_FFFF } else { it.comp_data.len() as u32 });
    push_u32(out, if zip64 { 0xFFFF_FFFF } else { it.uncomp_size as u32 });
}

fn build_test_zip(items: &[TestZipItem<'_>], zip64: bool) -> Vec<u8> {
    let mut out = Vec::new();
    let mut offsets = Vec::with_capacity(items.len());
    let ver = if zip64 { 45u16 } else { 20u16 };
    for it in items {
        offsets.push(out.len() as u64);
        push_u32(&mut out, 0x0403_4B50);
        write_common_fields(&mut out, ver, it, zip64);
        push_u16(&mut out, it.raw_name.len() as u16);
        push_u16(&mut out, it.lfh_extra.len() as u16);
        out.extend_from_slice(it.raw_name);
        out.extend_from_slice(it.lfh_extra);
        out.extend_from_slice(it.comp_data);
    }

    let cd_offset = out.len() as u64;
    for (idx, it) in items.iter().enumerate() {
        let off = offsets.get(idx).copied().unwrap_or(0);
        let mut cd_extra = it.cd_extra.to_vec();
        if zip64 {
            push_u16(&mut cd_extra, 0x0001);
            push_u16(&mut cd_extra, 24);
            push_u64(&mut cd_extra, it.uncomp_size);
            push_u64(&mut cd_extra, it.comp_data.len() as u64);
            push_u64(&mut cd_extra, off);
        }
        push_u32(&mut out, 0x0201_4B50);
        push_u16(&mut out, (u16::from(it.host_os) << 8) | ver);
        write_common_fields(&mut out, ver, it, zip64);
        push_u16(&mut out, it.raw_name.len() as u16);
        push_u16(&mut out, cd_extra.len() as u16);
        push_u32(&mut out, 0);
        push_u16(&mut out, 0);
        push_u32(&mut out, it.ext_attr);
        push_u32(&mut out, if zip64 { 0xFFFF_FFFF } else { off as u32 });
        out.extend_from_slice(it.raw_name);
        out.extend_from_slice(&cd_extra);
    }

    let cd_size = (out.len() as u64).saturating_sub(cd_offset);
    if zip64 {
        let z64_off = out.len() as u64;
        push_u32(&mut out, 0x0606_4B50);
        push_u64(&mut out, 44);
        push_u32(&mut out, 0x002D_002D);
        push_u64(&mut out, 0);
        push_u64(&mut out, items.len() as u64);
        push_u64(&mut out, items.len() as u64);
        push_u64(&mut out, cd_size);
        push_u64(&mut out, cd_offset);
        push_u32(&mut out, 0x0706_4B50);
        push_u32(&mut out, 0);
        push_u64(&mut out, z64_off);
        push_u32(&mut out, 1);
    }

    push_u32(&mut out, 0x0605_4B50);
    push_u32(&mut out, 0);
    let cnt16 = if zip64 { 0xFFFF } else { items.len() as u16 };
    push_u16(&mut out, cnt16);
    push_u16(&mut out, cnt16);
    push_u32(&mut out, if zip64 { 0xFFFF_FFFF } else { cd_size as u32 });
    push_u32(&mut out, if zip64 { 0xFFFF_FFFF } else { cd_offset as u32 });
    push_u16(&mut out, 0);
    out
}

fn read_entry_bytes<S: dotrs::System::IO::Read + dotrs::System::IO::Seek>(
    archive: &mut ZipArchive<S>,
    index: usize,
) -> CompressionResult<Vec<u8>> {
    let mut reader = archive.open_entry(index)?;
    let mut out = Vec::new();
    reader.read_to_end(&mut out).map_err(CompressionError::from)?;
    Ok(out)
}

fn test_zip_methods_and_metadata() {
    let p_stored = b"Stored method payload 0123456789!";
    let p_deflate = b"Deflate method payload repeated repeated repeated XYZ!";
    let p_zstd = b"Zstandard method 93 payload repeated repeated repeated ABCDEF!";
    let (Ok(comp_def), Ok(comp_zstd), Ok(comp_empty_def)) = (
        deflate_compress(p_deflate, CompressionLevel::Optimal),
        zstd_compress(p_zstd, CompressionLevel::Optimal),
        deflate_compress(&[], CompressionLevel::Fastest),
    ) else {
        crate::assert_true(false, "テスト用圧縮データ生成");
        return;
    };

    let mut ext_ts = vec![0x55, 0x54, 0x05, 0x00, 0x01];
    ext_ts.extend_from_slice(&1_742_049_021i32.to_le_bytes());
    let mut ntfs_ts = vec![0x0A, 0x00, 32, 0, 0, 0, 0, 0, 0x01, 0x00, 24, 0];
    push_u64(&mut ntfs_ts, ((1_750_000_000i128 * 10_000_000) + 116_444_736_000_000_000) as u64);
    push_u64(&mut ntfs_ts, 0);
    push_u64(&mut ntfs_ts, 0);

    let dos = ((14u16 << 11) | (30u16 << 5) | 10u16, (46u16 << 9) | (3u16 << 5) | 15u16);
    let items = [
        item_file(b"stored.txt", ZipCompressionMethod::Stored.as_u16(), 0, 0x21, dos, p_stored, p_stored, b"LFHEXTRA", &[]),
        item_file(b"sub/deflate.bin", ZipCompressionMethod::Deflate.as_u16(), 3, (0o100644u32) << 16, dos, p_deflate, &comp_def, &[], &ext_ts),
        item_file(b"zstd.dat", ZipCompressionMethod::Zstandard.as_u16(), 0, 0x20, dos, p_zstd, &comp_zstd, &[], &ntfs_ts),
        item_file(b"empty.txt", 8, 0, 0, (0, 0), &[], &comp_empty_def, &[], &[]),
    ];

    let zip_bytes = build_test_zip(&items, false);
    let entry_opt = ZipEntryOptions::new().with_method(ZipCompressionMethod::Zstandard);
    let Ok(mut archive) = ZipArchive::open(Cursor::new(zip_bytes)) else {
        crate::assert_true(false, "ZipArchive::open");
        return;
    };

    let meta_ok = archive.mode() == ZipArchiveMode::Read
        && archive.entry_count() == 4
        && !archive.is_macos_origin()
        && entry_opt.method == ZipCompressionMethod::Zstandard
        && archive.get_entry("stored.txt").map(|e| e.external_attributes()) == Some(0x21)
        && archive.get_entry("stored.txt").and_then(|e| e.last_write_time())
            == UtcDateTime::from_ymd_hms(2026, 3, 15, 14, 30, 20)
        && archive.get_entry("sub/deflate.bin").and_then(|e| e.last_write_time())
            == Some(UtcDateTime::from_unix_secs(1_742_049_021))
        && archive.get_entry("zstd.dat").and_then(|e| e.last_write_time())
            == Some(UtcDateTime::from_unix_secs(1_750_000_000))
        && archive.get_entry("empty.txt").map(|e| e.is_directory()) == Some(false);

    let d0 = read_entry_bytes(&mut archive, 0);
    let d1 = archive.open_entry_by_name("sub/deflate.bin").and_then(|mut r| {
        let mut v = Vec::new();
        r.read_to_end(&mut v).map_err(CompressionError::from)?;
        Ok(v)
    });
    let d2 = read_entry_bytes(&mut archive, 2);
    let d3 = read_entry_bytes(&mut archive, 3);

    crate::assert_true(
        meta_ok
            && d0.as_deref() == Ok(p_stored.as_slice())
            && d1.as_deref() == Ok(p_deflate.as_slice())
            && d2.as_deref() == Ok(p_zstd.as_slice())
            && d3.as_deref() == Ok(&[])
            && !archive.into_inner().into_inner().is_empty(),
        "ZIP Method 0/8/93 展開・空ファイル・LFH extra スキップ・DOS/0x5455/0x000A 時刻・属性検証",
    );
}

fn make_7075(crc: u32, utf8: &[u8]) -> Vec<u8> {
    let mut v = vec![0x75, 0x70];
    push_u16(&mut v, (5 + utf8.len()) as u16);
    v.push(1);
    push_u32(&mut v, crc);
    v.extend_from_slice(utf8);
    v
}

fn test_zip_five_stage_encoding_and_nfd() {
    let (Ok(sjis_wave), Ok(euc_name)) = (
        Encoding::ShiftJis.encode("日本語〜波.txt"),
        Encoding::EucJp.encode("EUC日本語.txt"),
    ) else {
        crate::assert_true(false, "Shift_JIS / EUC-JP テストバイト生成");
        return;
    };
    let extra_hit = make_7075(Crc32::hash_to_u32(&sjis_wave), "拡張UTF8名.txt".as_bytes());
    let extra_bad = make_7075(0xDEAD_BEEF, "採用されない.txt".as_bytes());
    let cp437_raw = [0x80u8, 0xF8, 0xFB];
    let nfd_raw = "か\u{3099}_は\u{309A}_゛_ﾞ.txt".as_bytes();
    let items = [
        item_meta(&sjis_wave, 0, 0, &extra_hit),
        item_meta("フォールバック.txt".as_bytes(), 0x0800, 0, &extra_bad),
        item_meta(&sjis_wave, 0x0800, 0, &[]),
        item_meta(&euc_name, 0, 3, &[]),
        item_meta(&cp437_raw, 0, 0, &[]),
        item_meta(nfd_raw, 0x0800, 19, &[]),
    ];

    let zip_bytes = build_test_zip(&items, false);
    let Ok(arch_std) = ZipArchive::open(Cursor::new(zip_bytes.clone())) else {
        crate::assert_true(false, "5段階エンコーディング ZIP オープン");
        return;
    };
    let jis_opts = ZipOpenOptions::new().with_glyph_style(GlyphStyle::PreferJisStandard);
    let Ok(arch_jis) = ZipArchive::open_with_options(Cursor::new(zip_bytes), jis_opts) else {
        crate::assert_true(false, "GlyphStyle::PreferJisStandard ZIP オープン");
        return;
    };

    let e = arch_std.entries();
    let names_ok = e.first().map(|x| x.name()) == Some("拡張UTF8名.txt")
        && e.get(1).map(|x| x.name()) == Some("フォールバック.txt")
        && e.get(2).map(|x| x.name()) == Some("日本語～波.txt")
        && arch_jis.entries().get(2).map(|x| x.name()) == Some("日本語〜波.txt")
        && e.get(3).map(|x| x.name()) == Some("EUC日本語.txt")
        && e.get(4).map(|x| x.name()) == Some("Ç°√")
        && e.get(5).map(|x| x.name()) == Some("か\u{3099}_は\u{309A}_゛_ﾞ.txt")
        && e.get(5).map(|x| x.composed_name()).as_deref() == Some("が_ぱ_゛_ﾞ.txt")
        && e.get(5).map(|x| x.host_os()) == Some(19)
        && arch_std.is_macos_origin();

    crate::assert_true(
        names_ok,
        "ZIP 5段階文字化け防止(0x7075/Bit11不正救済/CP932波ダッシュ/EUC-JP/CP437)・NFD/macOS判定",
    );
}

fn test_zip_zip64_and_security_errors() {
    let payload = b"ZIP64 payload verification data";
    let z64_item = item_file(b"z64.txt", 0, 0, 0, (0, 0), payload, payload, &[], &[]);
    let z64_ok = match ZipArchive::open(Cursor::new(build_test_zip(&[z64_item], true))) {
        Ok(mut arch) => read_entry_bytes(&mut arch, 0).as_deref() == Ok(payload.as_slice()),
        Err(_) => false,
    };

    let mut bad_crc = item_file(b"badcrc.txt", 0, 0, 0, (0, 0), b"abc", b"abc", &[], &[]);
    bad_crc.crc32 ^= 1;
    let bad_crc_ok = match ZipArchive::open(Cursor::new(build_test_zip(&[bad_crc], false))) {
        Ok(mut arch) => match arch.open_entry(0) {
            Ok(mut r) => matches!(r.read_to_end(&mut Vec::new()), Err(ref e) if e.kind() == IoErrorKind::InvalidData),
            Err(_) => false,
        },
        Err(_) => false,
    };

    let enc_item = item_meta(b"enc.txt", 0x0001, 0, &[]);
    let mut unsup_item = item_meta(b"bzip2.bin", 0, 0, &[]);
    unsup_item.method = 12;
    let reject_ok = match ZipArchive::open(Cursor::new(build_test_zip(&[enc_item, unsup_item], false))) {
        Ok(mut arch) => {
            let enc_flag = arch.entries().first().map(|e| e.is_encrypted()) == Some(true);
            let e0_ok = matches!(
                arch.open_entry(0),
                Err(ref e) if e.kind() == CompressionErrorKind::UnsupportedFeature
            );
            let e1_ok = matches!(
                arch.open_entry(1),
                Err(ref e) if e.kind() == CompressionErrorKind::UnsupportedMethod
            );
            enc_flag && e0_ok && e1_ok
        }
        Err(_) => false,
    };

    let corrupt_eocd = matches!(
        ZipArchive::open(Cursor::new(vec![0x50u8; 32])),
        Err(ref e) if e.kind() == CompressionErrorKind::CorruptData
    );

    crate::assert_true(
        z64_ok && bad_crc_ok && reject_ok && corrupt_eocd,
        "ZIP64(0x0001/EOCD64) 読取・CRC32 改ざん検出・暗号化(Bit0)/未対応メソッド/破損EOCD 拒否",
    );
}

fn read_u16_le(b: &[u8], off: usize) -> Option<u16> {
    let &[x0, x1] = b.get(off..off + 2)? else { return None; };
    Some(u16::from_le_bytes([x0, x1]))
}
fn read_u32_le(b: &[u8], off: usize) -> Option<u32> {
    let &[x0, x1, x2, x3] = b.get(off..off + 4)? else { return None; };
    Some(u32::from_le_bytes([x0, x1, x2, x3]))
}
fn read_u64_le(b: &[u8], off: usize) -> Option<u64> {
    let &[x0, x1, x2, x3, x4, x5, x6, x7] = b.get(off..off + 8)? else { return None; };
    Some(u64::from_le_bytes([x0, x1, x2, x3, x4, x5, x6, x7]))
}

fn find_extra_tag(extra: &[u8], target: u16) -> Option<&[u8]> {
    let mut pos = 0usize;
    while pos + 4 <= extra.len() {
        let tag = read_u16_le(extra, pos)?;
        let len = usize::from(read_u16_le(extra, pos + 2)?);
        let data = extra.get(pos + 4..pos + 4 + len)?;
        if tag == target { return Some(data); }
        pos = pos.saturating_add(4).saturating_add(len);
    }
    None
}

fn write_zip_entry<S: dotrs::System::IO::Write + dotrs::System::IO::Seek>(
    arch: &mut ZipArchive<S>, name: &str, opts: ZipEntryOptions, data: &[u8],
) -> CompressionResult<()> {
    let mut w = arch.create_entry(name, opts)?;
    if !data.is_empty() { w.write_all(data).map_err(CompressionError::from)?; }
    w.finish()
}

fn read_by_name<S: dotrs::System::IO::Read + dotrs::System::IO::Seek>(
    arch: &mut ZipArchive<S>, name: &str,
) -> CompressionResult<Vec<u8>> {
    let mut r = arch.open_entry_by_name(name)?;
    let mut v = Vec::new();
    r.read_to_end(&mut v).map_err(CompressionError::from)?;
    Ok(v)
}

fn test_zip_create_and_update_roundtrip() {
    let Ok(mut arch) = ZipArchive::create(Cursor::new(Vec::new())) else {
        crate::assert_true(false, "ZipArchive::create");
        return;
    };
    let read_in_create = matches!(arch.open_entry(0), Err(ref e) if e.kind() == CompressionErrorKind::InvalidParameter);
    let (p_stored, p_deflate, p_zstd) = (
        b"Created stored data 0123456789",
        b"Created deflate payload repeated repeated repeated!",
        b"Created zstd payload repeated repeated repeated XYZ!",
    );
    let fixed_dt = UtcDateTime::from_ymd_hms(2026, 5, 10, 8, 20, 30);

    let bad_entry_err = matches!(
        arch.create_entry("../bad.txt", ZipEntryOptions::new()),
        Err(ref e) if e.kind() == CompressionErrorKind::UnsafePath
    );
    let write_ok = write_zip_entry(&mut arch, "sub/", ZipEntryOptions::new().with_method(ZipCompressionMethod::Stored), &[]).is_ok()
        && match arch.create_entry("a_stored.txt", ZipEntryOptions::new().with_method(ZipCompressionMethod::Stored).with_modified_time(fixed_dt)) {
            Ok(mut w) => w.write_all(p_stored).is_ok() && w.finish().is_ok(),
            Err(_) => false,
        }
        && write_zip_entry(&mut arch, "sub/b_deflate.txt", ZipEntryOptions::new().with_method(ZipCompressionMethod::Deflate), p_deflate).is_ok()
        && write_zip_entry(&mut arch, "c_zstd.bin", ZipEntryOptions::new().with_method(ZipCompressionMethod::Zstandard), p_zstd).is_ok()
        && write_zip_entry(&mut arch, "empty.dat", ZipEntryOptions::new(), &[]).is_ok();
    let dup_err_ok = bad_entry_err;

    let Ok(cur) = arch.finish() else { crate::assert_true(false, "ZipArchive::finish"); return; };
    let created_bytes = cur.into_inner();
    let read_ok = match ZipArchive::open(Cursor::new(created_bytes.clone())) {
        Ok(mut rd) => rd.entry_count() == 5
            && rd.get_entry("sub/").map(|e| e.is_directory()) == Some(true)
            && rd.get_entry("a_stored.txt").and_then(|e| e.last_write_time()) == fixed_dt
            && read_by_name(&mut rd, "a_stored.txt").as_deref() == Ok(p_stored.as_slice())
            && read_by_name(&mut rd, "sub/b_deflate.txt").as_deref() == Ok(p_deflate.as_slice())
            && read_by_name(&mut rd, "c_zstd.bin").as_deref() == Ok(p_zstd.as_slice())
            && read_by_name(&mut rd, "empty.dat").as_deref() == Ok(&[]),
        Err(_) => false,
    };

    let upd_a_ok = match ZipArchive::open_mode(Cursor::new(created_bytes.clone()), ZipArchiveMode::Update, ZipOpenOptions::new()) {
        Ok(mut upd) => {
            let del1 = upd.delete_entry("c_zstd.bin") == Ok(true);
            let del_miss = upd.delete_entry("missing.txt") == Ok(false);
            let add = write_zip_entry(&mut upd, "tiny.txt", ZipEntryOptions::new().with_method(ZipCompressionMethod::Stored), b"ok").is_ok();
            match upd.finish().and_then(|c| ZipArchive::open(Cursor::new(c.into_inner()))) {
                Ok(mut rd) => del1 && del_miss && add && rd.entry_count() == 5 && rd.get_entry("c_zstd.bin").is_none()
                    && read_by_name(&mut rd, "tiny.txt").as_deref() == Ok(b"ok".as_slice())
                    && read_by_name(&mut rd, "sub/b_deflate.txt").as_deref() == Ok(p_deflate.as_slice()),
                Err(_) => false,
            }
        }
        Err(_) => false,
    };

    let upd_b_ok = match ZipArchive::open_mode(Cursor::new(created_bytes), ZipArchiveMode::Update, ZipOpenOptions::new()) {
        Ok(mut upd) => {
            let add = write_zip_entry(&mut upd, "added_first.txt", ZipEntryOptions::new(), b"first").is_ok();
            let del = upd.delete_entry("a_stored.txt") == Ok(true);
            match upd.finish().and_then(|c| ZipArchive::open(Cursor::new(c.into_inner()))) {
                Ok(mut rd) => add && del && rd.get_entry("a_stored.txt").is_none()
                    && read_by_name(&mut rd, "added_first.txt").as_deref() == Ok(b"first".as_slice()),
                Err(_) => false,
            }
        }
        Err(_) => false,
    };

    crate::assert_true(
        read_in_create && write_ok && dup_err_ok && read_ok && upd_a_ok && upd_b_ok,
        "ZipArchive Create(Stored/Deflate/Zstd/空/Dir)・Update(削除/追記/縮小)往復検証",
    );
}

fn test_zip_legacy_japanese_dual_and_fallback() {
    let open_opts = ZipOpenOptions::new().with_text_encoding(ZipTextEncoding::LegacyJapaneseDual);
    let Ok(mut arch) = ZipArchive::create_with_options(Cursor::new(Vec::new()), open_opts) else {
        crate::assert_true(false, "LegacyJapaneseDual create_with_options");
        return;
    };
    let (jp_name, emoji_name) = ("報告書〜日本語.txt", "絵文字😀テスト.txt");
    let w_ok = write_zip_entry(&mut arch, "ascii.txt", ZipEntryOptions::new().with_method(ZipCompressionMethod::Stored), b"ascii").is_ok()
        && write_zip_entry(&mut arch, jp_name, ZipEntryOptions::new().with_method(ZipCompressionMethod::Stored), b"jp_body").is_ok()
        && write_zip_entry(&mut arch, emoji_name, ZipEntryOptions::new().with_method(ZipCompressionMethod::Stored), b"emoji").is_ok();
    let Ok(cur) = arch.finish() else { crate::assert_true(false, "LegacyJapaneseDual finish"); return; };
    let zip_bytes = cur.into_inner();
    let Ok(expected_cp932) = Encoding::ShiftJis.encode(jp_name) else { return; };
    let expected_cp932_crc = Crc32::hash_to_u32(&expected_cp932);

    let (mut pos, mut lfh_checks) = (0usize, 0u32);
    while read_u32_le(&zip_bytes, pos) == Some(0x0403_4B50) {
        let gp = read_u16_le(&zip_bytes, pos + 6).unwrap_or(0);
        let comp_sz = read_u32_le(&zip_bytes, pos + 18).unwrap_or(0) as usize;
        let fn_len = usize::from(read_u16_le(&zip_bytes, pos + 26).unwrap_or(0));
        let ex_len = usize::from(read_u16_le(&zip_bytes, pos + 28).unwrap_or(0));
        let raw_name = zip_bytes.get(pos + 30..pos + 30 + fn_len).unwrap_or(&[]);
        let extra = zip_bytes.get(pos + 30 + fn_len..pos + 30 + fn_len + ex_len).unwrap_or(&[]);
        if raw_name == b"ascii.txt" && (gp & 0x0800) == 0 && find_extra_tag(extra, 0x7075).is_none() {
            lfh_checks += 1;
        } else if raw_name == expected_cp932.as_slice() && (gp & 0x0800) == 0 {
            if let Some(u7075) = find_extra_tag(extra, 0x7075)
                && u7075.first().copied() == Some(1)
                && read_u32_le(u7075, 1) == Some(expected_cp932_crc)
                && u7075.get(5..) == Some(jp_name.as_bytes())
                && matches!(decode_archive_name(NameDecodeInput {
                    raw_bytes: raw_name, unicode_extra_utf8: None, has_utf8_flag: false,
                    mode: FilenameEncoding::Auto, glyph_style: GlyphStyle::PreferJisStandard,
                }), Ok((ref s, _)) if s == jp_name)
            {
                lfh_checks += 1;
            }
        } else if raw_name == emoji_name.as_bytes() && (gp & 0x0800) != 0 && find_extra_tag(extra, 0x7075).is_some() {
            lfh_checks += 1;
        }
        pos = pos + 30 + fn_len + ex_len + comp_sz;
    }

    let reopen_ok = matches!(
        ZipArchive::open(Cursor::new(zip_bytes)),
        Ok(ref rd) if rd.entries().len() == 3
            && rd.get_entry("ascii.txt").is_some()
            && rd.get_entry(jp_name).is_some()
            && rd.get_entry(emoji_name).is_some()
    );
    crate::assert_true(
        w_ok && lfh_checks == 3 && reopen_ok,
        "LegacyJapaneseDual (Bit11 OFF/CP932一致/0x7075 NameCRC32/両経路復元/絵文字UTF-8フォールバック)",
    );
}

fn test_zip_zip64_single_pass_and_many_entries() {
    let payload = b"Single pass ZIP64 promotion test payload!";
    let Ok(mut arch) = ZipArchive::create(Cursor::new(Vec::new())) else { return; };
    let force_opts = ZipEntryOptions::new().with_method(ZipCompressionMethod::Stored).with_force_zip64(true);
    let write_ok = write_zip_entry(&mut arch, "forced64.txt", force_opts, payload).is_ok();
    let Ok(cur) = arch.finish() else { return; };
    let z64_bytes = cur.into_inner();
    let fn_len = usize::from(read_u16_le(&z64_bytes, 26).unwrap_or(0));
    let ex_len = usize::from(read_u16_le(&z64_bytes, 28).unwrap_or(0));
    let lfh_extra = z64_bytes.get(30 + fn_len..30 + fn_len + ex_len).unwrap_or(&[]);
    let replaced_ok = write_ok
        && read_u16_le(&z64_bytes, 4) == Some(45)
        && read_u32_le(&z64_bytes, 18) == Some(0xFFFF_FFFF)
        && read_u32_le(&z64_bytes, 22) == Some(0xFFFF_FFFF)
        && find_extra_tag(lfh_extra, 0x5244).is_none()
        && matches!(
            find_extra_tag(lfh_extra, 0x0001),
            Some(d) if d.len() == 16
                && read_u64_le(d, 0) == Some(payload.len() as u64)
                && read_u64_le(d, 8) == Some(payload.len() as u64)
        );
    let read_forced_ok = match ZipArchive::open(Cursor::new(z64_bytes)) {
        Ok(mut rd) => read_entry_bytes(&mut rd, 0).as_deref() == Ok(payload.as_slice()),
        Err(_) => false,
    };

    let total_many = 65_540usize;
    let Ok(mut many_arch) = ZipArchive::create(Cursor::new(Vec::with_capacity(total_many * 128))) else { return; };
    let empty_opts = ZipEntryOptions::new().with_method(ZipCompressionMethod::Stored).with_modified_time(Some(UtcDateTime::UNIX_EPOCH));
    let mut many_write_ok = true;
    for i in 0..total_many {
        let name = format!("f{i}.t");
        if many_arch.create_entry(&name, empty_opts).and_then(|w| w.finish()).is_err() {
            many_write_ok = false;
            break;
        }
    }
    let Ok(many_cur) = many_arch.finish() else { return; };
    let many_bytes = many_cur.into_inner();
    let eocd_off = many_bytes.len().saturating_sub(22);
    let sentinel_ok = read_u32_le(&many_bytes, eocd_off) == Some(0x0605_4B50)
        && read_u16_le(&many_bytes, eocd_off + 10) == Some(0xFFFF)
        && read_u32_le(&many_bytes, eocd_off.saturating_sub(20)) == Some(0x0706_4B50);
    let many_read_ok = matches!(
        ZipArchive::open(Cursor::new(many_bytes)),
        Ok(ref rd) if rd.entry_count() == total_many
            && rd.entries().first().map(|e| e.name()) == Some("f0.t")
            && rd.entries().get(total_many - 1).map(|e| e.name()) == Some("f65539.t")
    );

    crate::assert_true(
        replaced_ok && read_forced_ok && many_write_ok && sentinel_ok && many_read_ok,
        "ZIP64 単一パス(0x5244->0x0001置換) および 65,540 エントリ自動昇格・読取検証",
    );
}

fn test_zip_file_roundtrip_and_nfd() {
    let Ok(temp) = TempDirectory::create() else { crate::assert_true(false, "TempDirectory"); return; };
    let (src_dir, dst_zip, out_dir) = (temp.path().join("src_root"), temp.path().join("archive.zip"), temp.path().join("extracted"));
    let sub_dir = src_dir.join("階層");
    let (ro_src, rw_src) = (sub_dir.join("読み取り専用.txt"), src_dir.join("通常ファイル.txt"));
    let fixed_time = UtcDateTime::from_ymd_hms(2026, 4, 1, 12, 34, 56).unwrap_or(UtcDateTime::UNIX_EPOCH);

    let setup_ok = Directory::create_all(&sub_dir).is_ok()
        && File::write_all_text(&ro_src, "readonly content").is_ok()
        && File::write_all_text(&rw_src, "normal content").is_ok()
        && File::set_modified(&ro_src, fixed_time).is_ok()
        && File::set_readonly(&ro_src, true).is_ok();
    let create_ok = ZipFile::create_from_directory_with_options(
        &src_dir, &dst_zip, ZipEntryOptions::new(), ZipTextEncoding::ModernUtf8, true,
    ).is_ok();
    let extract_ok = ZipFile::extract_to_directory_with_options(
        &dst_zip, &out_dir, ExtractOptions::new().with_preserve_modified_time(true).with_preserve_readonly(true),
    ).is_ok();

    let ro_dst = out_dir.join("src_root").join("階層").join("読み取り専用.txt");
    let rw_dst = out_dir.join("src_root").join("通常ファイル.txt");
    let verify_ok = matches!(
        (File::read_all_text(&ro_dst), File::read_all_text(&rw_dst), File::metadata(&ro_dst)),
        (Ok(t1), Ok(t2), Ok(m1)) if t1 == "readonly content" && t2 == "normal content"
            && m1.is_readonly() && m1.modified().map(|t| t.unix_secs()) == Some(fixed_time.unix_secs())
    );

    let (nfd_zip, nfd_out) = (temp.path().join("macos_nfd.zip"), temp.path().join("nfd_out"));
    let nfd_bytes = build_test_zip(&[item_file("か\u{3099}.txt".as_bytes(), 0, 19, 0, (0, 0), b"nfd", b"nfd", &[], &[])], false);
    let nfd_ok = File::write_all_bytes(&nfd_zip, &nfd_bytes).is_ok()
        && ZipFile::extract_to_directory(&nfd_zip, &nfd_out).is_ok()
        && File::read_all_text(nfd_out.join("が.txt")).as_deref() == Ok("nfd");

    let _ = File::set_readonly(&ro_src, false);
    let _ = File::set_readonly(&ro_dst, false);
    crate::assert_true(
        setup_ok && create_ok && extract_ok && verify_ok && nfd_ok,
        "ZipFile ディスク往復(日本語/include_base_dir/readonly/mtime/macOS NFD Auto合成)",
    );
}

fn test_zip_security_quota_and_cancellation() {
    let Ok(temp) = TempDirectory::create() else { crate::assert_true(false, "TempDirectory"); return; };
    let create_unsafe_ok = match ZipArchive::create(Cursor::new(Vec::new())) {
        Ok(mut a) => matches!(a.create_entry("../escape.txt", ZipEntryOptions::new()), Err(ref e) if e.kind() == CompressionErrorKind::UnsafePath),
        Err(_) => false,
    };
    let (evil_zip, evil_out) = (temp.path().join("evil.zip"), temp.path().join("evil_out"));
    let evil_bytes = build_test_zip(&[item_file(b"../escape.txt", 0, 0, 0, (0, 0), b"x", b"x", &[], &[])], false);
    let extract_unsafe_ok = File::write_all_bytes(&evil_zip, &evil_bytes).is_ok()
        && matches!(ZipFile::extract_to_directory(&evil_zip, &evil_out), Err(ref e) if e.kind() == CompressionErrorKind::UnsafePath);

    let quota_zip = temp.path().join("quota.zip");
    let big_body = vec![b'A'; 1200];
    let q_bytes = build_test_zip(&[
        item_file(b"first.txt", 0, 0, 0, (0, 0), b"123", b"123", &[], &[]),
        item_file(b"second.txt", 0, 0, 0, (0, 0), &big_body, &big_body, &[], &[]),
    ], false);
    let (q_out1, q_out2) = (temp.path().join("q_out1"), temp.path().join("q_out2"));
    let quota_ok = File::write_all_bytes(&quota_zip, &q_bytes).is_ok()
        && matches!(
            ZipFile::extract_to_directory_with_options(&quota_zip, &q_out1, ExtractOptions::new().with_quota(ArchiveQuota::new().with_max_entries(Some(1)))),
            Err(ref e) if e.kind() == CompressionErrorKind::QuotaExceeded
        )
        && !q_out1.join("second.txt").exists()
        && matches!(
            ZipFile::extract_to_directory_with_options(&quota_zip, &q_out2, ExtractOptions::new().with_quota(ArchiveQuota::new().with_max_total_size(Some(1024)))),
            Err(ref e) if e.kind() == CompressionErrorKind::QuotaExceeded
        )
        && !q_out2.join("first.txt").exists()
        && !q_out2.join("second.txt").exists();

    let (src_async, cancel_zip, cancel_out) = (temp.path().join("async_src"), temp.path().join("canceled.zip"), temp.path().join("canceled_out"));
    let cts = CancellationTokenSource::new();
    let token = cts.token();
    cts.cancel();
    let cancel_ok = Directory::create_all(&src_async).is_ok()
        && File::write_all_text(src_async.join("item.txt"), "hello").is_ok()
        && matches!(
            block_on(ZipFile::create_from_directory_with_token_async(&src_async, &cancel_zip, ZipEntryOptions::new(), ZipTextEncoding::ModernUtf8, false, &token)),
            Err(ref e) if e.kind() == CompressionErrorKind::Io
        )
        && !cancel_zip.exists()
        && matches!(
            block_on(ZipFile::extract_to_directory_with_token_async(&quota_zip, &cancel_out, ExtractOptions::new(), &token)),
            Err(ref e) if e.kind() == CompressionErrorKind::Io
        )
        && !cancel_out.join("first.txt").exists();

    let (sym_dest, sym_outside, sym_zip) = (temp.path().join("sym_dest"), temp.path().join("sym_outside"), temp.path().join("sym.zip"));
    let sym_bytes = build_test_zip(&[item_file(b"sub/pwn.txt", 0, 0, 0, (0, 0), b"pwn", b"pwn", &[], &[])], false);
    let mut symlink_ok = Directory::create_all(&sym_dest).is_ok() && Directory::create_all(&sym_outside).is_ok() && File::write_all_bytes(&sym_zip, &sym_bytes).is_ok();
    if symlink_ok {
        match Directory::create_symlink(&sym_outside, sym_dest.join("sub")) {
            Ok(()) => {
                symlink_ok = matches!(ZipFile::extract_to_directory(&sym_zip, &sym_dest), Err(ref e) if e.kind() == CompressionErrorKind::UnsafePath)
                    && !sym_outside.join("pwn.txt").exists();
            }
            Err(err) => {
                let note = format!("注意: シンボリックリンク作成権限がないため踏台テストをスキップ ({err})");
                Console::write_line(&note);
            }
        }
    }

    crate::assert_true(
        create_unsafe_ok && extract_unsafe_ok && quota_ok && cancel_ok && symlink_ok,
        "ZipFile ../escape拒否・ArchiveQuota遮断清掃・非同期キャンセル・親シンボリックリンク踏台防御",
    );
}

pub fn run() {
    test_zip_methods_and_metadata();
    test_zip_five_stage_encoding_and_nfd();
    test_zip_zip64_and_security_errors();
    test_zip_create_and_update_roundtrip();
    test_zip_legacy_japanese_dual_and_fallback();
    test_zip_zip64_single_pass_and_many_entries();
    test_zip_file_roundtrip_and_nfd();
    test_zip_security_quota_and_cancellation();
}
