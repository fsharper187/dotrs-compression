use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use dotrs::System::Environment;
use dotrs::System::IO::Hashing::Crc32;
use dotrs::System::IO::{IoError, IoErrorKind, IoResult, Read, Seek, SeekFrom, Write};
use dotrs::System::UtcDateTime;

#[cfg(feature = "encoding")]
use crate::archive_common::encode_zip_cp932_bytes;
use crate::archive_common::{SafeRelativePath, is_apple_double_or_macos_meta};
use crate::common::{
    CompressionError, CompressionErrorKind, CompressionResult, FlushMode, SansIoEncoder,
    ZipTextEncoding,
};
use crate::deflate::DeflateEncoder;
#[cfg(feature = "zstd")]
use crate::zstd::{ZstdEncoder, ZstdEncoderOptions};

use super::archive_read::ZipArchive;
use super::entry::{
    ZipArchiveEntryMeta, ZipArchiveMode, ZipCompressionMethod, ZipEntryOptions, ZipOpenOptions,
};
use super::headers::{
    CDH_SIGNATURE, EOCD_SIGNATURE, LFH_FIXED_LEN, LFH_SIGNATURE, ZIP64_EOCD_LOCATOR_SIGNATURE,
    ZIP64_EOCD_SIGNATURE, find_eocd_and_read_cd, read_u16_le, read_u16_le_or_zero, read_u32_le,
    utc_to_msdos,
};

const ZIP64_THRESHOLD: u64 = 0xFFFF_FFFF;
const ZIP64_ENTRY_COUNT_THRESHOLD: usize = 0xFFFF;
const ZIP64_RESERVED_LEN: usize = 20;
const ZIP64_RESERVED_TAG: u16 = 0x5244;
const COPY_BUF_SIZE: usize = 64 * 1024;

/// 同期書き込みとシークの双方をサポートする内部トレイト（単相化抑止用）
trait WriteSeek: Write + Seek {}
impl<T: Write + Seek> WriteSeek for T {}

/// `Update` / 再書込時に保持する Central Directory 生メタデータ
#[derive(Clone, Debug)]
pub(crate) struct CdEntryRawMeta {
    pub(crate) version_made_by: u16,
    pub(crate) version_needed: u16,
    pub(crate) gp_flag: u16,
    pub(crate) compression_method: u16,
    pub(crate) dos_time: u16,
    pub(crate) dos_date: u16,
    pub(crate) crc32: u32,
    pub(crate) compressed_size: u64,
    pub(crate) uncompressed_size: u64,
    pub(crate) raw_name: Vec<u8>,
    pub(crate) raw_cd_extra: Vec<u8>,
    pub(crate) raw_comment: Vec<u8>,
    pub(crate) external_attributes: u32,
    pub(crate) local_header_offset: u64,
    pub(crate) force_zip64: bool,
}

/// `ZipArchive` の作成・更新モード用内部状態
pub(crate) struct ZipWriteState {
    pub(crate) initial_stream_len: u64,
    pub(crate) write_cursor: u64,
    pub(crate) active_entry: bool,
    pub(crate) records: Vec<CdEntryRawMeta>,
}

impl ZipWriteState {
    pub(crate) const fn new_empty() -> Self {
        Self { initial_stream_len: 0, write_cursor: 0, active_entry: false, records: Vec::new() }
    }

    pub(crate) fn new_update(cd_offset: u64, file_len: u64, records: Vec<CdEntryRawMeta>) -> Self {
        Self { initial_stream_len: file_len, write_cursor: cd_offset, active_entry: false, records }
    }
}

#[inline]
const fn invalid_param(msg: &'static str) -> CompressionError {
    CompressionError::new(CompressionErrorKind::InvalidParameter, msg)
}

#[inline]
const fn corrupt_err(msg: &'static str) -> CompressionError {
    CompressionError::new(CompressionErrorKind::CorruptData, msg)
}

#[inline]
fn default_host_os() -> u8 {
    if Environment::is_windows() { 0 } else { 3 }
}

fn push_u16(out: &mut Vec<u8>, val: u16) { out.extend_from_slice(&val.to_le_bytes()); }
fn push_u32(out: &mut Vec<u8>, val: u32) { out.extend_from_slice(&val.to_le_bytes()); }
fn push_u64(out: &mut Vec<u8>, val: u64) { out.extend_from_slice(&val.to_le_bytes()); }

fn put_u16_le(dst: &mut [u8], off: usize, val: u16) {
    if let Some(s) = dst.get_mut(off..off.saturating_add(2)) { s.copy_from_slice(&val.to_le_bytes()); }
}

fn put_u32_le(dst: &mut [u8], off: usize, val: u32) {
    if let Some(s) = dst.get_mut(off..off.saturating_add(4)) { s.copy_from_slice(&val.to_le_bytes()); }
}

fn put_u64_le(dst: &mut [u8], off: usize, val: u64) {
    if let Some(s) = dst.get_mut(off..off.saturating_add(8)) { s.copy_from_slice(&val.to_le_bytes()); }
}

fn build_7075_extra(name_crc: u32, utf8_bytes: &[u8]) -> Option<Vec<u8>> {
    let payload_len = 5usize.checked_add(utf8_bytes.len())?;
    let payload_u16 = u16::try_from(payload_len).ok()?;
    let mut extra = Vec::with_capacity(payload_len.saturating_add(4));
    push_u16(&mut extra, 0x7075);
    push_u16(&mut extra, payload_u16);
    extra.push(1);
    push_u32(&mut extra, name_crc);
    extra.extend_from_slice(utf8_bytes);
    Some(extra)
}

fn build_5455_extra(dt: UtcDateTime) -> Vec<u8> {
    let mut extra = Vec::new();
    if let Ok(sec_i32) = i32::try_from(dt.unix_secs()) {
        push_u16(&mut extra, 0x5455);
        push_u16(&mut extra, 5);
        extra.push(0x01);
        extra.extend_from_slice(&sec_i32.to_le_bytes());
    }
    extra
}

fn encode_entry_name(normalized_name: &str, text_encoding: ZipTextEncoding) -> (Vec<u8>, Option<Vec<u8>>, u16) {
    let utf8_bytes = normalized_name.as_bytes();
    if normalized_name.is_ascii() {
        return (utf8_bytes.to_vec(), None, 0);
    }
    if text_encoding == ZipTextEncoding::LegacyJapaneseDual {
        #[cfg(feature = "encoding")]
        if let Ok(cp932_bytes) = encode_zip_cp932_bytes(normalized_name) {
            let crc = Crc32::hash_to_u32(&cp932_bytes);
            return (cp932_bytes, build_7075_extra(crc, utf8_bytes), 0);
        }
    }
    let crc = Crc32::hash_to_u32(utf8_bytes);
    (utf8_bytes.to_vec(), build_7075_extra(crc, utf8_bytes), 0x0800)
}

fn serialize_cd_record(rec: &CdEntryRawMeta, out: &mut Vec<u8>) -> CompressionResult<bool> {
    let need_u64 = rec.uncompressed_size >= ZIP64_THRESHOLD || rec.force_zip64;
    let need_c64 = rec.compressed_size >= ZIP64_THRESHOLD || rec.force_zip64;
    let need_o64 = rec.local_header_offset >= ZIP64_THRESHOLD || rec.force_zip64;
    let entry_z64 = need_u64 || need_c64 || need_o64;

    let z64_len = (u16::from(need_u64) + u16::from(need_c64) + u16::from(need_o64)) * 8;
    let total_ex = rec.raw_cd_extra.len().saturating_add(if entry_z64 { 4 + usize::from(z64_len) } else { 0 });
    let name_len = u16::try_from(rec.raw_name.len())
        .map_err(|_| invalid_param("ZIP エントリ名が 65535 バイト上限を超過しています"))?;
    let extra_len = u16::try_from(total_ex)
        .map_err(|_| invalid_param("ZIP Central Directory Extra Field が 65535 バイトを超過しています"))?;
    let comment_len = u16::try_from(rec.raw_comment.len())
        .map_err(|_| invalid_param("ZIP エントリコメントが 65535 バイトを超過しています"))?;

    let ver_needed = if entry_z64 && rec.version_needed < 45 { 45 } else { rec.version_needed };
    let comp32 = if need_c64 { 0xFFFF_FFFF } else { rec.compressed_size as u32 };
    let uncomp32 = if need_u64 { 0xFFFF_FFFF } else { rec.uncompressed_size as u32 };
    let off32 = if need_o64 { 0xFFFF_FFFF } else { rec.local_header_offset as u32 };

    push_u32(out, CDH_SIGNATURE);
    push_u16(out, rec.version_made_by);
    push_u16(out, ver_needed);
    push_u16(out, rec.gp_flag);
    push_u16(out, rec.compression_method);
    push_u16(out, rec.dos_time);
    push_u16(out, rec.dos_date);
    push_u32(out, rec.crc32);
    push_u32(out, comp32);
    push_u32(out, uncomp32);
    push_u16(out, name_len);
    push_u16(out, extra_len);
    push_u16(out, comment_len);
    push_u32(out, 0);
    push_u32(out, rec.external_attributes);
    push_u32(out, off32);
    out.extend_from_slice(&rec.raw_name);
    out.extend_from_slice(&rec.raw_cd_extra);
    if entry_z64 {
        push_u16(out, 0x0001);
        push_u16(out, z64_len);
        if need_u64 { push_u64(out, rec.uncompressed_size); }
        if need_c64 { push_u64(out, rec.compressed_size); }
        if need_o64 { push_u64(out, rec.local_header_offset); }
    }
    out.extend_from_slice(&rec.raw_comment);
    Ok(entry_z64)
}

fn write_zero_padding(stream: &mut dyn WriteSeek, mut count: u64) -> CompressionResult<()> {
    let zeros = [0u8; 4096];
    while count > 0 {
        let step = usize::try_from(count).unwrap_or(zeros.len()).min(zeros.len());
        if let Some(slice) = zeros.get(..step) {
            stream.write_all(slice)?;
        }
        count = count.saturating_sub(step as u64);
    }
    Ok(())
}

fn finalize_archive_dyn(
    stream: &mut dyn WriteSeek,
    records: &[CdEntryRawMeta],
    write_cursor: u64,
    initial_stream_len: u64,
    is_update: bool,
    comment_bytes: &[u8],
) -> CompressionResult<()> {
    let comment_len_u16 = u16::try_from(comment_bytes.len())
        .map_err(|_| invalid_param("ZIP アーカイブコメントが 65535 バイトを超過しています"))?;

    let mut cd_buf = Vec::with_capacity(records.len().saturating_mul(64).min(1024 * 1024));
    let mut any_entry_zip64 = false;
    for rec in records {
        if serialize_cd_record(rec, &mut cd_buf)? {
            any_entry_zip64 = true;
        }
    }

    let entry_count = records.len();
    let cd_size = cd_buf.len() as u64;
    let eocd_only_size = 22u64.saturating_add(u64::from(comment_len_u16));
    let mut need_z64 = entry_count >= ZIP64_ENTRY_COUNT_THRESHOLD
        || cd_size >= ZIP64_THRESHOLD
        || any_entry_zip64
        || write_cursor >= ZIP64_THRESHOLD;
    let mut tail_size = cd_size.saturating_add(if need_z64 { 76 } else { 0 }).saturating_add(eocd_only_size);
    let mut pad_before_cd = if is_update && write_cursor.saturating_add(tail_size) < initial_stream_len {
        initial_stream_len.saturating_sub(write_cursor.saturating_add(tail_size))
    } else {
        0
    };
    let mut cd_offset = write_cursor.saturating_add(pad_before_cd);

    if !need_z64 && cd_offset >= ZIP64_THRESHOLD {
        need_z64 = true;
        tail_size = tail_size.saturating_add(76);
        pad_before_cd = if is_update && write_cursor.saturating_add(tail_size) < initial_stream_len {
            initial_stream_len.saturating_sub(write_cursor.saturating_add(tail_size))
        } else {
            0
        };
        cd_offset = write_cursor.saturating_add(pad_before_cd);
    }

    stream.seek(SeekFrom::Start(write_cursor))?;
    if pad_before_cd > 0 { write_zero_padding(stream, pad_before_cd)?; }
    stream.write_all(&cd_buf)?;

    if need_z64 {
        let mut z64 = Vec::with_capacity(76);
        push_u32(&mut z64, ZIP64_EOCD_SIGNATURE);
        push_u64(&mut z64, 44);
        push_u16(&mut z64, (u16::from(default_host_os()) << 8) | 45);
        push_u16(&mut z64, 45);
        push_u32(&mut z64, 0);
        push_u32(&mut z64, 0);
        push_u64(&mut z64, entry_count as u64);
        push_u64(&mut z64, entry_count as u64);
        push_u64(&mut z64, cd_size);
        push_u64(&mut z64, cd_offset);
        push_u32(&mut z64, ZIP64_EOCD_LOCATOR_SIGNATURE);
        push_u32(&mut z64, 0);
        push_u64(&mut z64, cd_offset.saturating_add(cd_size));
        push_u32(&mut z64, 1);
        stream.write_all(&z64)?;
    }

    let cnt16 = if entry_count >= ZIP64_ENTRY_COUNT_THRESHOLD { 0xFFFF } else { entry_count as u16 };
    let cd_size32 = if cd_size >= ZIP64_THRESHOLD { 0xFFFF_FFFF } else { cd_size as u32 };
    let cd_offset32 = if cd_offset >= ZIP64_THRESHOLD { 0xFFFF_FFFF } else { cd_offset as u32 };
    let mut eocd = Vec::with_capacity(22usize.saturating_add(comment_bytes.len()));
    push_u32(&mut eocd, EOCD_SIGNATURE);
    push_u32(&mut eocd, 0);
    push_u16(&mut eocd, cnt16);
    push_u16(&mut eocd, cnt16);
    push_u32(&mut eocd, cd_size32);
    push_u32(&mut eocd, cd_offset32);
    push_u16(&mut eocd, comment_len_u16);
    eocd.extend_from_slice(comment_bytes);
    stream.write_all(&eocd)?;
    stream.flush()?;
    Ok(())
}

struct PreparedEntryHeader {
    lfh_offset: u64,
    reserved_offset: u64,
    data_start: u64,
    normalized_name: String,
    raw_name: Vec<u8>,
    cd_extra_no_zip64: Vec<u8>,
    gp_flag: u16,
    dos_time: u16,
    dos_date: u16,
    modified_time: UtcDateTime,
    host_os: u8,
    is_dir: bool,
}

fn write_lfh_for_create_dyn(
    stream: &mut dyn WriteSeek,
    write_cursor: u64,
    entry_name: &str,
    options: &ZipEntryOptions,
    text_encoding: ZipTextEncoding,
) -> CompressionResult<PreparedEntryHeader> {
    let is_dir = entry_name.ends_with('/') || entry_name.ends_with('\\');
    let safe = SafeRelativePath::parse(entry_name)?;
    let mut normalized_name = String::from(safe.as_str());
    if is_dir {
        normalized_name.push('/');
    }

    let (raw_name, extra_7075, gp_utf8_flag) = encode_entry_name(&normalized_name, text_encoding);
    let modified_time = options.modified_time.unwrap_or_else(UtcDateTime::now);
    let (dos_time, dos_date) = utc_to_msdos(modified_time);
    let extra_5455 = build_5455_extra(modified_time);

    let mut cd_extra_no_zip64 = Vec::with_capacity(
        extra_7075.as_ref().map_or(0, Vec::len).saturating_add(extra_5455.len()),
    );
    if let Some(ref e7075) = extra_7075 { cd_extra_no_zip64.extend_from_slice(e7075); }
    cd_extra_no_zip64.extend_from_slice(&extra_5455);

    let name_len_u16 = u16::try_from(raw_name.len())
        .map_err(|_| invalid_param("ZIP エントリ名が 65535 バイト上限を超過しています"))?;
    let lfh_extra_len = cd_extra_no_zip64.len().saturating_add(ZIP64_RESERVED_LEN);
    let lfh_extra_len_u16 = u16::try_from(lfh_extra_len)
        .map_err(|_| invalid_param("ZIP Local File Header Extra Field が 65535 バイトを超過しています"))?;
    let _ = u16::try_from(cd_extra_no_zip64.len().saturating_add(28))
        .map_err(|_| invalid_param("ZIP Central Directory Extra Field が 65535 バイトを超過しています"))?;

    let mut hdr = Vec::with_capacity(LFH_FIXED_LEN + raw_name.len() + lfh_extra_len);
    push_u32(&mut hdr, LFH_SIGNATURE);
    push_u16(&mut hdr, 20);
    push_u16(&mut hdr, gp_utf8_flag);
    push_u16(&mut hdr, options.method.as_u16());
    push_u16(&mut hdr, dos_time);
    push_u16(&mut hdr, dos_date);
    push_u32(&mut hdr, 0);
    push_u32(&mut hdr, 0);
    push_u32(&mut hdr, 0);
    push_u16(&mut hdr, name_len_u16);
    push_u16(&mut hdr, lfh_extra_len_u16);
    hdr.extend_from_slice(&raw_name);
    hdr.extend_from_slice(&cd_extra_no_zip64);

    let reserved_offset = write_cursor
        .checked_add(LFH_FIXED_LEN as u64)
        .and_then(|v| v.checked_add(raw_name.len() as u64))
        .and_then(|v| v.checked_add(cd_extra_no_zip64.len() as u64))
        .ok_or_else(|| corrupt_err("Local File Header オフセットがオーバーフローしました"))?;
    let data_start = reserved_offset
        .checked_add(ZIP64_RESERVED_LEN as u64)
        .ok_or_else(|| corrupt_err("Local File Header データオフセットがオーバーフローしました"))?;

    push_u16(&mut hdr, ZIP64_RESERVED_TAG);
    push_u16(&mut hdr, 16);
    hdr.extend_from_slice(&[0u8; 16]);
    stream.seek(SeekFrom::Start(write_cursor))?;
    stream.write_all(&hdr)?;

    Ok(PreparedEntryHeader {
        lfh_offset: write_cursor, reserved_offset, data_start, normalized_name, raw_name,
        cd_extra_no_zip64, gp_flag: gp_utf8_flag, dos_time, dos_date, modified_time,
        host_os: default_host_os(), is_dir,
    })
}

fn patch_lfh_final_dyn(
    stream: &mut dyn WriteSeek, lfh_offset: u64, reserved_offset: u64, data_end: u64,
    crc32: u32, compressed_size: u64, uncompressed_size: u64, use_zip64_sizes: bool,
) -> CompressionResult<()> {
    if use_zip64_sizes {
        stream.seek(SeekFrom::Start(lfh_offset.saturating_add(4)))?;
        stream.write_all(&45u16.to_le_bytes())?;
    }
    let mut sizes_patch = [0u8; 12];
    put_u32_le(&mut sizes_patch, 0, crc32);
    put_u32_le(&mut sizes_patch, 4, if use_zip64_sizes { 0xFFFF_FFFF } else { compressed_size as u32 });
    put_u32_le(&mut sizes_patch, 8, if use_zip64_sizes { 0xFFFF_FFFF } else { uncompressed_size as u32 });
    stream.seek(SeekFrom::Start(lfh_offset.saturating_add(14)))?;
    stream.write_all(&sizes_patch)?;
    if use_zip64_sizes {
        let mut z64_patch = [0u8; 20];
        put_u16_le(&mut z64_patch, 0, 0x0001);
        put_u16_le(&mut z64_patch, 2, 16);
        put_u64_le(&mut z64_patch, 4, uncompressed_size);
        put_u64_le(&mut z64_patch, 12, compressed_size);
        stream.seek(SeekFrom::Start(reserved_offset))?;
        stream.write_all(&z64_patch)?;
    }
    stream.seek(SeekFrom::Start(data_end))?;
    Ok(())
}

fn repack_entries_in_place_dyn<S: Read + Write + Seek>(
    stream: &mut S, records: &mut [CdEntryRawMeta], entries: &mut [ZipArchiveEntryMeta],
) -> CompressionResult<u64> {
    let mut dst_pos = 0u64;
    let mut spans: Vec<(u64, u64, u64)> = Vec::with_capacity(records.len());
    for rec in records.iter() {
        let old_off = rec.local_header_offset;
        if old_off < dst_pos {
            return repack_entries_via_memory_dyn(stream, records, entries);
        }
        stream.seek(SeekFrom::Start(old_off))?;
        let mut lfh = [0u8; LFH_FIXED_LEN];
        stream.read_exact(&mut lfh)?;
        if read_u32_le(&lfh, 0) != Some(LFH_SIGNATURE) {
            return Err(corrupt_err("Update 再配置中に Local File Header シグネチャが一致しませんでした"));
        }
        let fn_len = u64::from(read_u16_le_or_zero(&lfh, 26));
        let ex_len = u64::from(read_u16_le_or_zero(&lfh, 28));
        let hdr_len = (LFH_FIXED_LEN as u64).saturating_add(fn_len).saturating_add(ex_len);
        spans.push((old_off, hdr_len, rec.compressed_size));
        dst_pos = dst_pos.saturating_add(hdr_len).saturating_add(rec.compressed_size);
    }

    let mut copy_buf = vec![0u8; COPY_BUF_SIZE];
    let mut cur_dst = 0u64;
    for (idx, &(old_off, hdr_len, comp_size)) in spans.iter().enumerate() {
        let Some(rec) = records.get_mut(idx) else { break; };
        let has_dd = (rec.gp_flag & 0x0008) != 0;
        if old_off == cur_dst && !has_dd {
            cur_dst = cur_dst.saturating_add(hdr_len).saturating_add(comp_size);
            continue;
        }
        let hdr_usize = usize::try_from(hdr_len).map_err(|_| corrupt_err("Local File Header 長がアドレス上限を超過しました"))?;
        let mut hdr_buf = vec![0u8; hdr_usize];
        stream.seek(SeekFrom::Start(old_off))?;
        stream.read_exact(&mut hdr_buf)?;
        if has_dd {
            rec.gp_flag &= !0x0008;
            if let Some(m) = entries.get_mut(idx) { m.gp_flag = rec.gp_flag; }
            put_u16_le(&mut hdr_buf, 6, rec.gp_flag);
            put_u32_le(&mut hdr_buf, 14, rec.crc32);
            put_u32_le(&mut hdr_buf, 18, if rec.compressed_size >= ZIP64_THRESHOLD { 0xFFFF_FFFF } else { rec.compressed_size as u32 });
            put_u32_le(&mut hdr_buf, 22, if rec.uncompressed_size >= ZIP64_THRESHOLD { 0xFFFF_FFFF } else { rec.uncompressed_size as u32 });
        }
        stream.seek(SeekFrom::Start(cur_dst))?;
        stream.write_all(&hdr_buf)?;
        let (mut remaining, mut src_pos, mut dst_pos_data) = (comp_size, old_off.saturating_add(hdr_len), cur_dst.saturating_add(hdr_len));
        while remaining > 0 {
            let step = usize::try_from(remaining).unwrap_or(copy_buf.len()).min(copy_buf.len());
            let Some(chunk) = copy_buf.get_mut(..step) else { break; };
            stream.seek(SeekFrom::Start(src_pos))?;
            stream.read_exact(chunk)?;
            stream.seek(SeekFrom::Start(dst_pos_data))?;
            stream.write_all(chunk)?;
            src_pos = src_pos.saturating_add(step as u64);
            dst_pos_data = dst_pos_data.saturating_add(step as u64);
            remaining = remaining.saturating_sub(step as u64);
        }
        rec.local_header_offset = cur_dst;
        if let Some(m) = entries.get_mut(idx) { m.local_header_offset = cur_dst; }
        cur_dst = dst_pos_data;
    }
    Ok(cur_dst)
}

fn repack_entries_via_memory_dyn<S: Read + Write + Seek>(
    stream: &mut S, records: &mut [CdEntryRawMeta], entries: &mut [ZipArchiveEntryMeta],
) -> CompressionResult<u64> {
    let mut blobs: Vec<Vec<u8>> = Vec::with_capacity(records.len());
    for rec in records.iter() {
        stream.seek(SeekFrom::Start(rec.local_header_offset))?;
        let mut lfh = [0u8; LFH_FIXED_LEN];
        stream.read_exact(&mut lfh)?;
        let fn_len = u64::from(read_u16_le(&lfh, 26).unwrap_or(0));
        let ex_len = u64::from(read_u16_le(&lfh, 28).unwrap_or(0));
        let total = (LFH_FIXED_LEN as u64).saturating_add(fn_len).saturating_add(ex_len).saturating_add(rec.compressed_size);
        let total_usize = usize::try_from(total).map_err(|_| corrupt_err("Update 再配置バッファサイズが上限を超過しました"))?;
        let mut blob = vec![0u8; total_usize];
        stream.seek(SeekFrom::Start(rec.local_header_offset))?;
        stream.read_exact(&mut blob)?;
        blobs.push(blob);
    }
    let mut cur_dst = 0u64;
    stream.seek(SeekFrom::Start(0))?;
    for (idx, blob) in blobs.iter().enumerate() {
        stream.write_all(blob)?;
        if let Some(rec) = records.get_mut(idx) { rec.local_header_offset = cur_dst; }
        if let Some(meta) = entries.get_mut(idx) { meta.local_header_offset = cur_dst; }
        cur_dst = cur_dst.saturating_add(blob.len() as u64);
    }
    Ok(cur_dst)
}

impl<S: Write + Seek> ZipArchive<S> {
    /// 既定オプションで新規の ZIP アーカイブを書き込みモード (`Create`) で作成します。
    pub fn create(stream: S) -> CompressionResult<Self> {
        Self::create_with_options(stream, ZipOpenOptions::new())
    }

    /// 指定オプションを用いて新規の ZIP アーカイブを書き込みモード (`Create`) で作成します。
    pub fn create_with_options(mut stream: S, options: ZipOpenOptions) -> CompressionResult<Self> {
        stream.seek(SeekFrom::Start(0))?;
        Ok(Self {
            stream, mode: ZipArchiveMode::Create, options, entries: Vec::new(),
            has_macos_sig: false, comment: String::new(), write_state: ZipWriteState::new_empty(),
        })
    }

    /// 新しい ZIP エントリを作成し、データ書き込み用の `ZipEntryWriter` を返します。
    pub fn create_entry(&mut self, entry_name: &str, options: ZipEntryOptions) -> CompressionResult<ZipEntryWriter<'_, S>> {
        if self.mode == ZipArchiveMode::Read {
            return Err(invalid_param("Read モードの ZIP アーカイブへエントリを作成することはできません"));
        }
        if self.write_state.active_entry {
            return Err(invalid_param("前の ZipEntryWriter が finish() される前に次の create_entry() は呼び出せません"));
        }
        let encoder = match options.method {
            ZipCompressionMethod::Stored => EntryEncoder::Stored,
            ZipCompressionMethod::Deflate => EntryEncoder::Deflate(DeflateEncoder::new(options.level)),
            #[cfg(feature = "zstd")]
            ZipCompressionMethod::Zstandard => EntryEncoder::Zstd(ZstdEncoder::with_options(ZstdEncoderOptions::new().with_level(options.level))),
        };
        let prep = write_lfh_for_create_dyn(&mut self.stream, self.write_state.write_cursor, entry_name, &options, self.options.text_encoding)?;
        self.write_state.active_entry = true;
        Ok(ZipEntryWriter {
            archive: self, prep, options, encoder, crc: Crc32::new(),
            uncompressed_size: 0, compressed_size: 0, out_buf: Vec::new(), finished: false,
        })
    }

    /// Central Directory・ZIP64 EOCD（必要時）・EOCD を書き出してアーカイブを確定し、内部ストリームを返します。
    pub fn finish(mut self) -> CompressionResult<S> {
        if self.mode == ZipArchiveMode::Read {
            return Err(invalid_param("Read モードの ZIP アーカイブで finish() は呼び出せません"));
        }
        if self.write_state.active_entry {
            return Err(invalid_param("未完了の ZipEntryWriter を finish() してからアーカイブを確定してください"));
        }
        finalize_archive_dyn(
            &mut self.stream, &self.write_state.records, self.write_state.write_cursor,
            self.write_state.initial_stream_len, self.mode == ZipArchiveMode::Update, self.comment.as_bytes(),
        )?;
        Ok(self.stream)
    }
}

impl<S: Read + Write + Seek> ZipArchive<S> {
    /// 指定された動作モード (`Read` / `Create` / `Update`) とオプションで ZIP アーカイブを開きます。
    pub fn open_mode(mut stream: S, mode: ZipArchiveMode, options: ZipOpenOptions) -> CompressionResult<Self> {
        match mode {
            ZipArchiveMode::Read => Self::open_with_options(stream, options),
            ZipArchiveMode::Create => Self::create_with_options(stream, options),
            ZipArchiveMode::Update => {
                let file_len = stream.seek(SeekFrom::End(0))?;
                if file_len == 0 {
                    return Ok(Self {
                        stream, mode: ZipArchiveMode::Update, options, entries: Vec::new(),
                        has_macos_sig: false, comment: String::new(), write_state: ZipWriteState::new_update(0, 0, Vec::new()),
                    });
                }
                let parsed = find_eocd_and_read_cd(&mut stream, &options, true)?;
                let write_state = ZipWriteState::new_update(parsed.cd_offset, parsed.file_len, parsed.raw_records);
                Ok(Self {
                    stream, mode: ZipArchiveMode::Update, options, entries: parsed.entries,
                    has_macos_sig: parsed.has_macos_sig, comment: parsed.comment, write_state,
                })
            }
        }
    }

    /// 指定名（無変換フルパス）のエントリをアーカイブから削除し、削除できた場合は `true` を返します。
    pub fn delete_entry(&mut self, entry_name: &str) -> CompressionResult<bool> {
        if self.mode == ZipArchiveMode::Read {
            return Err(invalid_param("Read モードの ZIP アーカイブからエントリを削除することはできません"));
        }
        if self.write_state.active_entry {
            return Err(invalid_param("ZipEntryWriter の書き込み中に delete_entry() は呼び出せません"));
        }
        let Some(pos) = self.entries.iter().position(|entry| entry.name() == entry_name) else {
            return Ok(false);
        };
        self.entries.remove(pos);
        if pos < self.write_state.records.len() { self.write_state.records.remove(pos); }
        let new_cursor = repack_entries_in_place_dyn(&mut self.stream, &mut self.write_state.records, &mut self.entries)?;
        self.write_state.write_cursor = new_cursor;
        Ok(true)
    }
}

enum EntryEncoder {
    Stored,
    Deflate(DeflateEncoder),
    #[cfg(feature = "zstd")]
    Zstd(ZstdEncoder),
}

fn encode_with_sans_io(
    stream: &mut dyn Write, enc: &mut dyn SansIoEncoder, buf: &[u8],
    out_buf: &mut Vec<u8>, compressed_size: &mut u64, flush: FlushMode,
) -> IoResult<()> {
    out_buf.clear();
    enc.encode_chunk(buf, out_buf, flush).map_err(IoError::from)?;
    if !out_buf.is_empty() {
        stream.write_all(out_buf)?;
        *compressed_size = compressed_size.saturating_add(out_buf.len() as u64);
    }
    Ok(())
}

/// ZIP エントリのデータを圧縮して書き込むストリームライター
pub struct ZipEntryWriter<'a, S: Write + Seek> {
    archive: &'a mut ZipArchive<S>,
    prep: PreparedEntryHeader,
    options: ZipEntryOptions,
    encoder: EntryEncoder,
    crc: Crc32,
    uncompressed_size: u64,
    compressed_size: u64,
    out_buf: Vec<u8>,
    finished: bool,
}

impl<S: Write + Seek> ZipEntryWriter<'_, S> {
    fn encode_and_write(&mut self, buf: &[u8], flush: FlushMode) -> IoResult<()> {
        if !buf.is_empty() {
            self.crc.update(buf);
            self.uncompressed_size = self.uncompressed_size.saturating_add(buf.len() as u64);
        }
        match &mut self.encoder {
            EntryEncoder::Stored => {
                if !buf.is_empty() {
                    self.archive.stream.write_all(buf)?;
                    self.compressed_size = self.compressed_size.saturating_add(buf.len() as u64);
                }
                Ok(())
            }
            EntryEncoder::Deflate(enc) => encode_with_sans_io(&mut self.archive.stream, enc, buf, &mut self.out_buf, &mut self.compressed_size, flush),
            #[cfg(feature = "zstd")]
            EntryEncoder::Zstd(enc) => encode_with_sans_io(&mut self.archive.stream, enc, buf, &mut self.out_buf, &mut self.compressed_size, flush),
        }
    }

    /// エントリの圧縮終端・CRC-32・サイズを確定し、必要に応じて単一パス ZIP64 ヘッダ差し替えを実行します。
    pub fn finish(mut self) -> CompressionResult<()> {
        self.encode_and_write(&[], FlushMode::Finish).map_err(CompressionError::from_io)?;
        let crc32 = self.crc.current_hash_u32();
        let data_end = self.prep.data_start.checked_add(self.compressed_size)
            .ok_or_else(|| corrupt_err("エントリ終端オフセットがオーバーフローしました"))?;
        let use_z64 = self.uncompressed_size >= ZIP64_THRESHOLD || self.compressed_size >= ZIP64_THRESHOLD || self.options.force_zip64;

        patch_lfh_final_dyn(
            &mut self.archive.stream, self.prep.lfh_offset, self.prep.reserved_offset,
            data_end, crc32, self.compressed_size, self.uncompressed_size, use_z64,
        )?;

        let ver_needed = if use_z64 { 45 } else { 20 };
        let ver_made = (u16::from(self.prep.host_os) << 8) | ver_needed;
        let method_u16 = self.options.method.as_u16();
        if is_apple_double_or_macos_meta(&self.prep.normalized_name) { self.archive.has_macos_sig = true; }

        self.archive.entries.push(ZipArchiveEntryMeta {
            name: core::mem::take(&mut self.prep.normalized_name), comment: String::new(),
            compressed_length: self.compressed_size, length: self.uncompressed_size, crc32,
            compression_method: method_u16, last_write_time: Some(self.prep.modified_time),
            external_attributes: self.options.external_attributes, host_os: self.prep.host_os,
            gp_flag: self.prep.gp_flag, is_dir: self.prep.is_dir, local_header_offset: self.prep.lfh_offset,
        });
        self.archive.write_state.records.push(CdEntryRawMeta {
            version_made_by: ver_made, version_needed: ver_needed, gp_flag: self.prep.gp_flag,
            compression_method: method_u16, dos_time: self.prep.dos_time, dos_date: self.prep.dos_date,
            crc32, compressed_size: self.compressed_size, uncompressed_size: self.uncompressed_size,
            raw_name: core::mem::take(&mut self.prep.raw_name), raw_cd_extra: core::mem::take(&mut self.prep.cd_extra_no_zip64),
            raw_comment: Vec::new(), external_attributes: self.options.external_attributes,
            local_header_offset: self.prep.lfh_offset, force_zip64: self.options.force_zip64,
        });

        self.archive.write_state.write_cursor = data_end;
        self.archive.write_state.active_entry = false;
        self.finished = true;
        Ok(())
    }
}

impl<S: Write + Seek> Write for ZipEntryWriter<'_, S> {
    fn write(&mut self, buf: &[u8]) -> IoResult<usize> {
        if self.finished {
            return Err(IoError::new(IoErrorKind::InvalidInput, "既に完了した ZipEntryWriter へ書き込むことはできません"));
        }
        if buf.is_empty() { return Ok(0); }
        self.encode_and_write(buf, FlushMode::None)?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> IoResult<()> { self.archive.stream.flush() }
}

impl<S: Write + Seek> Drop for ZipEntryWriter<'_, S> {
    fn drop(&mut self) {
        if !self.finished {
            let _ = self.archive.stream.seek(SeekFrom::Start(self.prep.lfh_offset));
            self.archive.write_state.active_entry = false;
        }
    }
}
