use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use dotrs::System::IO::{Read, Seek, SeekFrom};
use dotrs::System::UtcDateTime;

use crate::archive_common::{NameDecodeInput, decode_archive_name, is_apple_double_or_macos_meta};
use crate::common::{CompressionError, CompressionErrorKind, CompressionResult};

use super::archive_write::CdEntryRawMeta;
use super::entry::{ZipArchiveEntryMeta, ZipOpenOptions};

pub(crate) const LFH_SIGNATURE: u32 = 0x0403_4B50;
pub(crate) const CDH_SIGNATURE: u32 = 0x0201_4B50;
pub(crate) const EOCD_SIGNATURE: u32 = 0x0605_4B50;
pub(crate) const ZIP64_EOCD_LOCATOR_SIGNATURE: u32 = 0x0706_4B50;
pub(crate) const ZIP64_EOCD_SIGNATURE: u32 = 0x0606_4B50;

const MAX_EOCD_SEARCH_LEN: usize = 65_557;
const MAX_TOTAL_ENTRIES: u64 = 1_000_000;
const CDH_FIXED_LEN: usize = 46;
pub(crate) const LFH_FIXED_LEN: usize = 30;
const WINDOWS_TO_UNIX_100NS: i128 = 116_444_736_000_000_000;

/// 同期読み取りとシークの双方をサポートする内部トレイト（単相化抑止用）
pub(crate) trait ReadSeek: Read + Seek {}
impl<T: Read + Seek> ReadSeek for T {}

/// Central Directory 解析結果
pub(crate) struct ParsedCdInfo {
    pub(crate) entries: Vec<ZipArchiveEntryMeta>,
    pub(crate) has_macos_sig: bool,
    pub(crate) comment: String,
    pub(crate) cd_offset: u64,
    pub(crate) file_len: u64,
    pub(crate) raw_records: Vec<CdEntryRawMeta>,
}

#[inline]
const fn corrupt(msg: &'static str) -> CompressionError {
    CompressionError::new(CompressionErrorKind::CorruptData, msg)
}

#[inline]
const fn unsupported_feature(msg: &'static str) -> CompressionError {
    CompressionError::new(CompressionErrorKind::UnsupportedFeature, msg)
}

#[inline]
pub(crate) fn read_u16_le(slice: &[u8], offset: usize) -> Option<u16> {
    let end = offset.checked_add(2)?;
    let bytes = slice.get(offset..end)?;
    let &[b0, b1] = bytes else {
        return None;
    };
    Some(u16::from_le_bytes([b0, b1]))
}

#[inline]
pub(crate) fn read_u16_le_or_zero(slice: &[u8], offset: usize) -> u16 {
    match read_u16_le(slice, offset) {
        Some(v) => v,
        None => 0,
    }
}

#[inline]
pub(crate) fn read_u32_le(slice: &[u8], offset: usize) -> Option<u32> {
    let end = offset.checked_add(4)?;
    let bytes = slice.get(offset..end)?;
    let &[b0, b1, b2, b3] = bytes else {
        return None;
    };
    Some(u32::from_le_bytes([b0, b1, b2, b3]))
}

#[inline]
fn read_u32_le_or_zero(slice: &[u8], offset: usize) -> u32 {
    match read_u32_le(slice, offset) {
        Some(v) => v,
        None => 0,
    }
}

#[inline]
fn read_i32_le(slice: &[u8], offset: usize) -> Option<i32> {
    let end = offset.checked_add(4)?;
    let bytes = slice.get(offset..end)?;
    let &[b0, b1, b2, b3] = bytes else {
        return None;
    };
    Some(i32::from_le_bytes([b0, b1, b2, b3]))
}

#[inline]
fn read_u64_le(slice: &[u8], offset: usize) -> Option<u64> {
    let end = offset.checked_add(8)?;
    let bytes = slice.get(offset..end)?;
    let &[b0, b1, b2, b3, b4, b5, b6, b7] = bytes else {
        return None;
    };
    Some(u64::from_le_bytes([b0, b1, b2, b3, b4, b5, b6, b7]))
}

/// MS-DOS 形式の日付・時刻（UTC 扱い）を `UtcDateTime` へ変換します。
pub(crate) fn msdos_to_utc(dos_date: u16, dos_time: u16) -> Option<UtcDateTime> {
    if dos_date == 0 && dos_time == 0 {
        return None;
    }
    let second = ((dos_time & 0x001F) * 2) as u8;
    let minute = ((dos_time >> 5) & 0x003F) as u8;
    let hour = ((dos_time >> 11) & 0x001F) as u8;

    let day = (dos_date & 0x001F) as u8;
    let month = ((dos_date >> 5) & 0x000F) as u8;
    let year = 1980i32 + i32::from((dos_date >> 9) & 0x007F);

    UtcDateTime::from_ymd_hms(year, month, day, hour, minute, second)
}

/// `UtcDateTime` を MS-DOS 形式の `(dos_time, dos_date)` へ変換します。
pub(crate) fn utc_to_msdos(dt: UtcDateTime) -> (u16, u16) {
    let (year, month, day, hour, minute, second) = dt.to_ymd_hms();
    if year < 1980 {
        return (0, (1 << 5) | 1);
    }
    if year > 2107 {
        let max_time = (23u16 << 11) | (59u16 << 5) | 29u16;
        let max_date = ((2107u16 - 1980u16) << 9) | (12u16 << 5) | 31u16;
        return (max_time, max_date);
    }
    let dos_time =
        ((u16::from(hour) & 0x1F) << 11) | ((u16::from(minute) & 0x3F) << 5) | (u16::from(second / 2) & 0x1F);
    let dos_date =
        (((year - 1980) as u16 & 0x7F) << 9) | ((u16::from(month) & 0x0F) << 5) | (u16::from(day) & 0x1F);
    (dos_time, dos_date)
}

fn ntfs_filetime_to_utc(filetime: u64) -> Option<UtcDateTime> {
    if filetime == 0 {
        return None;
    }
    let ticks_100ns = i128::from(filetime) - WINDOWS_TO_UNIX_100NS;
    let unix_nanos = ticks_100ns.checked_mul(100)?;
    Some(UtcDateTime::from_unix_nanos(unix_nanos))
}

/// EOCD を末尾逆走査して特定し、ZIP64 を解決した上で Central Directory 全件を読み取ります。
pub(crate) fn find_eocd_and_read_cd<S: Read + Seek>(
    stream: &mut S,
    options: &ZipOpenOptions,
    collect_raw: bool,
) -> CompressionResult<ParsedCdInfo> {
    find_eocd_and_read_cd_dyn(stream, options, collect_raw)
}

fn find_eocd_and_read_cd_dyn(
    stream: &mut dyn ReadSeek,
    options: &ZipOpenOptions,
    collect_raw: bool,
) -> CompressionResult<ParsedCdInfo> {
    let file_len = stream.seek(SeekFrom::End(0)).map_err(CompressionError::from)?;
    if file_len < 22 {
        return Err(corrupt(
            "ZIP ファイルサイズが最小 EOCD サイズ (22 バイト) 未満です",
        ));
    }

    let search_len = file_len.min(MAX_EOCD_SEARCH_LEN as u64) as usize;
    let search_start = file_len.saturating_sub(search_len as u64);
    stream
        .seek(SeekFrom::Start(search_start))
        .map_err(CompressionError::from)?;
    let mut tail_buf = vec![0u8; search_len];
    stream
        .read_exact(&mut tail_buf)
        .map_err(CompressionError::from)?;

    let eocd_pos = locate_eocd_in_tail(&tail_buf).ok_or_else(|| {
        corrupt("ZIP End of Central Directory (EOCD) シグネチャが見つかりません")
    })?;
    let eocd_offset = search_start.saturating_add(eocd_pos as u64);

    let disk_num = read_u16_le(&tail_buf, eocd_pos + 4)
        .ok_or_else(|| corrupt("EOCD ディスク番号の読み取りに失敗しました"))?;
    let cd_start_disk = read_u16_le(&tail_buf, eocd_pos + 6)
        .ok_or_else(|| corrupt("EOCD CD 開始ディスク番号の読み取りに失敗しました"))?;
    let entries_on_disk = read_u16_le(&tail_buf, eocd_pos + 8)
        .ok_or_else(|| corrupt("EOCD ディスク内エントリ数の読み取りに失敗しました"))?;
    let total_entries_16 = read_u16_le(&tail_buf, eocd_pos + 10)
        .ok_or_else(|| corrupt("EOCD 総エントリ数の読み取りに失敗しました"))?;
    let cd_size_32 = read_u32_le(&tail_buf, eocd_pos + 12)
        .ok_or_else(|| corrupt("EOCD CD サイズの読み取りに失敗しました"))?;
    let cd_offset_32 = read_u32_le(&tail_buf, eocd_pos + 16)
        .ok_or_else(|| corrupt("EOCD CD オフセットの読み取りに失敗しました"))?;

    let comment_bytes = match tail_buf.get(eocd_pos + 22..search_len) {
        Some(slice) => slice,
        None => &[],
    };
    let comment = if comment_bytes.is_empty() {
        String::new()
    } else {
        let (decoded, _) = decode_archive_name(NameDecodeInput {
            raw_bytes: comment_bytes,
            unicode_extra_utf8: None,
            has_utf8_flag: false,
            mode: options.filename_encoding,
            #[cfg(feature = "encoding")]
            glyph_style: options.glyph_style,
        })?;
        decoded
    };

    let needs_zip64 = disk_num == 0xFFFF
        || cd_start_disk == 0xFFFF
        || entries_on_disk == 0xFFFF
        || total_entries_16 == 0xFFFF
        || cd_size_32 == 0xFFFF_FFFF
        || cd_offset_32 == 0xFFFF_FFFF;

    let locator_bytes = read_zip64_locator(stream, &tail_buf, eocd_pos, eocd_offset)?;
    let (total_entries, cd_size, cd_offset, cd_limit_end) =
        if let Some(loc_buf) = locator_bytes {
            let loc_cd_disk = read_u32_le(&loc_buf, 4)
                .ok_or_else(|| corrupt("ZIP64 EOCD Locator のディスク番号読み取りに失敗しました"))?;
            let zip64_eocd_offset = read_u64_le(&loc_buf, 8)
                .ok_or_else(|| corrupt("ZIP64 EOCD Locator のオフセット読み取りに失敗しました"))?;
            let total_disks = read_u32_le(&loc_buf, 16)
                .ok_or_else(|| corrupt("ZIP64 EOCD Locator の総ディスク数読み取りに失敗しました"))?;

            if loc_cd_disk != 0 || total_disks > 1 {
                return Err(unsupported_feature(
                    "マルチディスク構成の ZIP64 アーカイブは未対応です",
                ));
            }
            let loc_offset = eocd_offset.saturating_sub(20);
            let zip64_eocd_min_end = zip64_eocd_offset
                .checked_add(56)
                .ok_or_else(|| corrupt("ZIP64 EOCD オフセットがオーバーフローしました"))?;
            if zip64_eocd_min_end > loc_offset {
                return Err(corrupt("ZIP64 EOCD の配置位置が不正です"));
            }

            stream
                .seek(SeekFrom::Start(zip64_eocd_offset))
                .map_err(CompressionError::from)?;
            let mut z64_hdr = [0u8; 56];
            stream
                .read_exact(&mut z64_hdr)
                .map_err(CompressionError::from)?;
            if read_u32_le(&z64_hdr, 0) != Some(ZIP64_EOCD_SIGNATURE) {
                return Err(corrupt(
                    "ZIP64 End of Central Directory シグネチャが一致しません",
                ));
            }
            let record_size = read_u64_le(&z64_hdr, 4)
                .ok_or_else(|| corrupt("ZIP64 EOCD レコード長の読み取りに失敗しました"))?;
            if record_size < 44 {
                return Err(corrupt("ZIP64 EOCD レコード長が最小値 (44) 未満です"));
            }

            let disk_num64 = read_u32_le(&z64_hdr, 16)
                .ok_or_else(|| corrupt("ZIP64 EOCD ディスク番号の読み取りに失敗しました"))?;
            let cd_start_disk64 = read_u32_le(&z64_hdr, 20)
                .ok_or_else(|| corrupt("ZIP64 EOCD CD 開始ディスクの読み取りに失敗しました"))?;
            let entries_on_disk64 = read_u64_le(&z64_hdr, 24)
                .ok_or_else(|| corrupt("ZIP64 EOCD ディスク内エントリ数の読み取りに失敗しました"))?;
            let total_entries64 = read_u64_le(&z64_hdr, 32)
                .ok_or_else(|| corrupt("ZIP64 EOCD 総エントリ数の読み取りに失敗しました"))?;
            let cd_size64 = read_u64_le(&z64_hdr, 40)
                .ok_or_else(|| corrupt("ZIP64 EOCD CD サイズの読み取りに失敗しました"))?;
            let cd_offset64 = read_u64_le(&z64_hdr, 48)
                .ok_or_else(|| corrupt("ZIP64 EOCD CD オフセットの読み取りに失敗しました"))?;

            if disk_num64 != 0 || cd_start_disk64 != 0 || entries_on_disk64 != total_entries64 {
                return Err(unsupported_feature(
                    "マルチディスク構成の ZIP64 アーカイブは未対応です",
                ));
            }
            (total_entries64, cd_size64, cd_offset64, zip64_eocd_offset)
        } else {
            if needs_zip64 {
                return Err(corrupt(
                    "ZIP64 センチネル値が設定されていますが ZIP64 EOCD Locator が見つかりません",
                ));
            }
            if disk_num != 0 || cd_start_disk != 0 || entries_on_disk != total_entries_16 {
                return Err(unsupported_feature(
                    "マルチディスク構成の ZIP アーカイブは未対応です",
                ));
            }
            (
                u64::from(total_entries_16),
                u64::from(cd_size_32),
                u64::from(cd_offset_32),
                eocd_offset,
            )
        };

    // 不正 CD による OOM / 範囲外読み取り防御
    let cd_end = cd_offset
        .checked_add(cd_size)
        .ok_or_else(|| corrupt("Central Directory の終端オフセットがオーバーフローしました"))?;
    if cd_end > cd_limit_end || cd_end > file_len {
        return Err(corrupt(
            "Central Directory の範囲がアーカイブ末尾または EOCD 位置を超過しています",
        ));
    }
    if total_entries > MAX_TOTAL_ENTRIES {
        return Err(CompressionError::new(
            CompressionErrorKind::QuotaExceeded,
            "ZIP Central Directory のエントリ数が安全上限 (1,000,000) を超過しています",
        ));
    }
    if cd_size / (CDH_FIXED_LEN as u64) < total_entries {
        return Err(corrupt(
            "Central Directory サイズが宣言されたエントリ数に対して小さすぎます",
        ));
    }

    let cd_size_usize = usize::try_from(cd_size)
        .map_err(|_| corrupt("Central Directory サイズがアドレス空間上限を超過しています"))?;
    let total_entries_usize = total_entries as usize;

    stream
        .seek(SeekFrom::Start(cd_offset))
        .map_err(CompressionError::from)?;
    let mut cd_buf = vec![0u8; cd_size_usize];
    stream
        .read_exact(&mut cd_buf)
        .map_err(CompressionError::from)?;

    let (entries, has_macos_sig, raw_records) =
        parse_central_directory(&cd_buf, total_entries_usize, options, collect_raw)?;
    Ok(ParsedCdInfo {
        entries,
        has_macos_sig,
        comment,
        cd_offset,
        file_len,
        raw_records,
    })
}

fn locate_eocd_in_tail(tail: &[u8]) -> Option<usize> {
    if tail.len() < 22 {
        return None;
    }
    let max_start = tail.len() - 22;
    let mut pos = max_start;
    loop {
        if read_u32_le(tail, pos) == Some(EOCD_SIGNATURE)
            && let Some(comment_len) = read_u16_le(tail, pos + 20)
        {
            let expected_end = pos.saturating_add(22).saturating_add(usize::from(comment_len));
            if expected_end == tail.len() {
                return Some(pos);
            }
        }
        if pos == 0 {
            return None;
        }
        pos -= 1;
    }
}

fn read_zip64_locator(
    stream: &mut dyn ReadSeek,
    tail_buf: &[u8],
    eocd_pos: usize,
    eocd_offset: u64,
) -> CompressionResult<Option<[u8; 20]>> {
    if eocd_offset < 20 {
        return Ok(None);
    }
    let buf = if eocd_pos >= 20 {
        let slice = tail_buf
            .get(eocd_pos - 20..eocd_pos)
            .ok_or_else(|| corrupt("ZIP64 EOCD Locator スライス取得に失敗しました"))?;
        let Ok(arr) = <[u8; 20]>::try_from(slice) else {
            return Err(corrupt("ZIP64 EOCD Locator 長さが不正です"));
        };
        arr
    } else {
        stream
            .seek(SeekFrom::Start(eocd_offset - 20))
            .map_err(CompressionError::from)?;
        let mut arr = [0u8; 20];
        stream
            .read_exact(&mut arr)
            .map_err(CompressionError::from)?;
        arr
    };

    if read_u32_le(&buf, 0) == Some(ZIP64_EOCD_LOCATOR_SIGNATURE) {
        Ok(Some(buf))
    } else {
        Ok(None)
    }
}

struct ParsedExtras<'a> {
    zip64_uncomp: Option<u64>,
    zip64_comp: Option<u64>,
    zip64_offset: Option<u64>,
    unicode_path: Option<(u32, &'a [u8])>,
    unicode_comment: Option<(u32, &'a [u8])>,
    ext_mtime: Option<UtcDateTime>,
    ntfs_mtime: Option<UtcDateTime>,
}

fn parse_extra_fields<'a>(
    extra_bytes: &'a [u8],
    need_uncomp64: bool,
    need_comp64: bool,
    need_offset64: bool,
    need_disk64: bool,
) -> CompressionResult<ParsedExtras<'a>> {
    let mut result = ParsedExtras {
        zip64_uncomp: None,
        zip64_comp: None,
        zip64_offset: None,
        unicode_path: None,
        unicode_comment: None,
        ext_mtime: None,
        ntfs_mtime: None,
    };

    let mut pos = 0usize;
    while pos < extra_bytes.len() {
        let Some(tag) = read_u16_le(extra_bytes, pos) else {
            return Err(corrupt("ZIP Extra Field ヘッダの途中で終端に達しました"));
        };
        let Some(size) = read_u16_le(extra_bytes, pos + 2) else {
            return Err(corrupt("ZIP Extra Field サイズの途中で終端に達しました"));
        };
        let data_start = pos.saturating_add(4);
        let data_end = data_start.saturating_add(usize::from(size));
        let Some(data) = extra_bytes.get(data_start..data_end) else {
            return Err(corrupt("ZIP Extra Field のサイズが残り領域を超過しています"));
        };

        match tag {
            0x0001 => {
                let mut zpos = 0usize;
                if need_uncomp64 {
                    let val = read_u64_le(data, zpos).ok_or_else(|| {
                        corrupt("ZIP64 Extra Field の非圧縮サイズ領域が不足しています")
                    })?;
                    result.zip64_uncomp = Some(val);
                    zpos = zpos.saturating_add(8);
                }
                if need_comp64 {
                    let val = read_u64_le(data, zpos).ok_or_else(|| {
                        corrupt("ZIP64 Extra Field の圧縮サイズ領域が不足しています")
                    })?;
                    result.zip64_comp = Some(val);
                    zpos = zpos.saturating_add(8);
                }
                if need_offset64 {
                    let val = read_u64_le(data, zpos).ok_or_else(|| {
                        corrupt("ZIP64 Extra Field の LFH オフセット領域が不足しています")
                    })?;
                    result.zip64_offset = Some(val);
                    zpos = zpos.saturating_add(8);
                }
                if need_disk64 {
                    let disk = read_u32_le(data, zpos).ok_or_else(|| {
                        corrupt("ZIP64 Extra Field の開始ディスク番号領域が不足しています")
                    })?;
                    if disk != 0 {
                        return Err(unsupported_feature(
                            "マルチディスク構成の ZIP エントリは未対応です",
                        ));
                    }
                }
            }
            0x7075 => {
                if data.len() >= 5 && data.first().copied() == Some(1)
                    && let (Some(crc), Some(utf8)) = (read_u32_le(data, 1), data.get(5..))
                {
                    result.unicode_path = Some((crc, utf8));
                }
            }
            0x6375 => {
                if data.len() >= 5 && data.first().copied() == Some(1)
                    && let (Some(crc), Some(utf8)) = (read_u32_le(data, 1), data.get(5..))
                {
                    result.unicode_comment = Some((crc, utf8));
                }
            }
            0x5455 => {
                if data.len() >= 5
                    && let Some(&flags) = data.first()
                    && (flags & 0x01) != 0
                    && let Some(unix_sec) = read_i32_le(data, 1)
                {
                    result.ext_mtime = Some(UtcDateTime::from_unix_secs(i64::from(unix_sec)));
                }
            }
            0x000A => {
                let mut npos = 4usize;
                while npos + 4 <= data.len() {
                    let Some(sub_tag) = read_u16_le(data, npos) else {
                        break;
                    };
                    let Some(sub_size) = read_u16_le(data, npos + 2) else {
                        break;
                    };
                    let sub_start = npos.saturating_add(4);
                    let sub_end = sub_start.saturating_add(usize::from(sub_size));
                    let Some(sub_data) = data.get(sub_start..sub_end) else {
                        break;
                    };
                    if sub_tag == 0x0001 && sub_data.len() >= 24
                        && let Some(ft) = read_u64_le(sub_data, 0)
                    {
                        result.ntfs_mtime = ntfs_filetime_to_utc(ft);
                    }
                    npos = sub_end;
                }
            }
            _ => {}
        }

        pos = data_end;
    }

    Ok(result)
}

fn strip_zip64_extra_field(extra_bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos + 4 <= extra_bytes.len() {
        let Some(tag) = read_u16_le(extra_bytes, pos) else {
            break;
        };
        let Some(size) = read_u16_le(extra_bytes, pos + 2) else {
            break;
        };
        let next = pos.saturating_add(4).saturating_add(usize::from(size));
        let Some(chunk) = extra_bytes.get(pos..next) else {
            break;
        };
        if tag != 0x0001 {
            out.extend_from_slice(chunk);
        }
        pos = next;
    }
    out
}

fn parse_central_directory(
    cd_buf: &[u8],
    total_entries: usize,
    options: &ZipOpenOptions,
    collect_raw: bool,
) -> CompressionResult<(Vec<ZipArchiveEntryMeta>, bool, Vec<CdEntryRawMeta>)> {
    let mut entries = Vec::with_capacity(total_entries.min(4096));
    let mut raw_records = if collect_raw {
        Vec::with_capacity(total_entries.min(4096))
    } else {
        Vec::new()
    };
    let mut has_macos_sig = false;
    let mut cursor = 0usize;

    for _ in 0..total_entries {
        let Some(rec) = cd_buf.get(cursor..cursor.saturating_add(CDH_FIXED_LEN)) else {
            return Err(corrupt(
                "Central Directory ヘッダの読み取り中に予期しない終端に達しました",
            ));
        };
        if read_u32_le(rec, 0) != Some(CDH_SIGNATURE) {
            return Err(corrupt("Central Directory ヘッダシグネチャが一致しません"));
        }

        let version_made_by = read_u16_le_or_zero(rec, 4);
        let version_needed = read_u16_le_or_zero(rec, 6);
        let gp_flag = read_u16_le_or_zero(rec, 8);
        let compression_method = read_u16_le_or_zero(rec, 10);
        let dos_time = read_u16_le_or_zero(rec, 12);
        let dos_date = read_u16_le_or_zero(rec, 14);
        let crc32 = read_u32_le_or_zero(rec, 16);
        let comp_size_32 = read_u32_le_or_zero(rec, 20);
        let uncomp_size_32 = read_u32_le_or_zero(rec, 24);
        let file_name_len = usize::from(read_u16_le_or_zero(rec, 28));
        let extra_len = usize::from(read_u16_le_or_zero(rec, 30));
        let comment_len = usize::from(read_u16_le_or_zero(rec, 32));
        let disk_start = read_u16_le_or_zero(rec, 34);
        let external_attributes = read_u32_le_or_zero(rec, 38);
        let lfh_offset_32 = read_u32_le_or_zero(rec, 42);

        if disk_start != 0 && disk_start != 0xFFFF {
            return Err(unsupported_feature(
                "マルチディスク構成の ZIP エントリは未対応です",
            ));
        }

        let name_start = cursor.saturating_add(CDH_FIXED_LEN);
        let extra_start = name_start.saturating_add(file_name_len);
        let comment_start = extra_start.saturating_add(extra_len);
        let next_cursor = comment_start.saturating_add(comment_len);

        let (Some(name_bytes), Some(extra_bytes), Some(comment_bytes)) = (
            cd_buf.get(name_start..extra_start),
            cd_buf.get(extra_start..comment_start),
            cd_buf.get(comment_start..next_cursor),
        ) else {
            return Err(corrupt(
                "Central Directory 可変長フィールドがバッファ終端を超過しています",
            ));
        };
        cursor = next_cursor;

        let need_uncomp64 = uncomp_size_32 == 0xFFFF_FFFF;
        let need_comp64 = comp_size_32 == 0xFFFF_FFFF;
        let need_offset64 = lfh_offset_32 == 0xFFFF_FFFF;
        let need_disk64 = disk_start == 0xFFFF;

        let extras = parse_extra_fields(
            extra_bytes,
            need_uncomp64,
            need_comp64,
            need_offset64,
            need_disk64,
        )?;

        let length = if need_uncomp64 {
            extras
                .zip64_uncomp
                .ok_or_else(|| corrupt("ZIP64 非圧縮サイズ拡張フィールドが欠落しています"))?
        } else {
            u64::from(uncomp_size_32)
        };
        let compressed_length = if need_comp64 {
            extras
                .zip64_comp
                .ok_or_else(|| corrupt("ZIP64 圧縮サイズ拡張フィールドが欠落しています"))?
        } else {
            u64::from(comp_size_32)
        };
        let local_header_offset = if need_offset64 {
            extras
                .zip64_offset
                .ok_or_else(|| corrupt("ZIP64 LFH オフセット拡張フィールドが欠落しています"))?
        } else {
            u64::from(lfh_offset_32)
        };

        let has_utf8_flag = (gp_flag & 0x0800) != 0;
        let (name, _) = decode_archive_name(NameDecodeInput {
            raw_bytes: name_bytes,
            unicode_extra_utf8: extras.unicode_path,
            has_utf8_flag,
            mode: options.filename_encoding,
            #[cfg(feature = "encoding")]
            glyph_style: options.glyph_style,
        })?;

        let comment = if comment_bytes.is_empty() {
            String::new()
        } else {
            let (decoded, _) = decode_archive_name(NameDecodeInput {
                raw_bytes: comment_bytes,
                unicode_extra_utf8: extras.unicode_comment,
                has_utf8_flag,
                mode: options.filename_encoding,
                #[cfg(feature = "encoding")]
                glyph_style: options.glyph_style,
            })?;
            decoded
        };

        let host_os = (version_made_by >> 8) as u8;
        if host_os == 19 || host_os == 7 || is_apple_double_or_macos_meta(&name) {
            has_macos_sig = true;
        }

        let is_dir = if name.ends_with('/') || name.ends_with('\\') {
            true
        } else if (host_os == 3 || host_os == 19) && (external_attributes >> 16) != 0 {
            ((external_attributes >> 16) & 0xF000) == 0x4000
        } else {
            (external_attributes & 0x10) != 0
        };

        let last_write_time = extras
            .ntfs_mtime
            .or(extras.ext_mtime)
            .or_else(|| msdos_to_utc(dos_date, dos_time));

        if collect_raw {
            raw_records.push(CdEntryRawMeta {
                version_made_by,
                version_needed,
                gp_flag,
                compression_method,
                dos_time,
                dos_date,
                crc32,
                compressed_size: compressed_length,
                uncompressed_size: length,
                raw_name: name_bytes.to_vec(),
                raw_cd_extra: strip_zip64_extra_field(extra_bytes),
                raw_comment: comment_bytes.to_vec(),
                external_attributes,
                local_header_offset,
                force_zip64: false,
            });
        }

        entries.push(ZipArchiveEntryMeta {
            name,
            comment,
            compressed_length,
            length,
            crc32,
            compression_method,
            last_write_time,
            external_attributes,
            host_os,
            gp_flag,
            is_dir,
            local_header_offset,
        });
    }

    Ok((entries, has_macos_sig, raw_records))
}

/// Local File Header を読み取り、データ本体開始位置へシークしてそのオフセットを返します。
pub(crate) fn read_lfh_data_offset(
    stream: &mut dyn ReadSeek,
    lfh_offset: u64,
) -> CompressionResult<u64> {
    stream
        .seek(SeekFrom::Start(lfh_offset))
        .map_err(CompressionError::from)?;
    let mut lfh = [0u8; LFH_FIXED_LEN];
    stream
        .read_exact(&mut lfh)
        .map_err(CompressionError::from)?;

    if read_u32_le(&lfh, 0) != Some(LFH_SIGNATURE) {
        return Err(corrupt("Local File Header シグネチャが一致しません"));
    }
    let gp_flag = read_u16_le_or_zero(&lfh, 6);
    if (gp_flag & 0x0041) != 0 {
        return Err(unsupported_feature(
            "暗号化された ZIP エントリの展開は未対応です",
        ));
    }

    let fn_len = u64::from(read_u16_le_or_zero(&lfh, 26));
    let ex_len = u64::from(read_u16_le_or_zero(&lfh, 28));
    let data_offset = lfh_offset
        .checked_add(LFH_FIXED_LEN as u64)
        .and_then(|v| v.checked_add(fn_len))
        .and_then(|v| v.checked_add(ex_len))
        .ok_or_else(|| corrupt("Local File Header データオフセットがオーバーフローしました"))?;

    stream
        .seek(SeekFrom::Start(data_offset))
        .map_err(CompressionError::from)?;
    Ok(data_offset)
}
