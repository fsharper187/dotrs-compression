use alloc::format;
use alloc::vec::Vec;
use dotrs::System::IO::{AsyncWrite, Read, Write};

use crate::common::{CompressionError, CompressionErrorKind, CompressionResult};

use super::header::{
    TAR_BLOCK_SIZE, TarHeaderEncodeParams, USTAR_MAX_7OCTAL, USTAR_MAX_SIZE_OCTAL,
    encode_ustar_header, split_ustar_name,
};
use super::pax::{encode_pax_record, format_pax_mtime_nanos};
use super::reader::{TarEntry, padding_for_size};

const ZERO_BLOCK: [u8; TAR_BLOCK_SIZE] = [0u8; TAR_BLOCK_SIZE];
const END_OF_ARCHIVE_ZEROS: [u8; TAR_BLOCK_SIZE * 2] = [0u8; TAR_BLOCK_SIZE * 2];

/// TAR 出力フォーマット種別
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum TarFormat {
    /// POSIX.1-2001 PAX（必要に応じて自動的に `'x'` 拡張ヘッダを先行出力）
    #[default]
    Pax,
    /// 旧来の厳格 USTAR フォーマット（8 GiB 未満・ASCII・パス長制限あり）
    Ustar,
}

#[inline]
const fn invalid_param(msg: &'static str) -> CompressionError {
    CompressionError::new(CompressionErrorKind::InvalidParameter, msg)
}

#[inline]
const fn unexpected_eof(msg: &'static str) -> CompressionError {
    CompressionError::new(CompressionErrorKind::UnexpectedEof, msg)
}

fn sanitize_ascii_bytes(src: &str, max_len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(src.len().min(max_len));
    for &b in src.as_bytes() {
        if out.len() >= max_len {
            break;
        }
        let ch = if b.is_ascii() && b != 0 && !b.is_ascii_control() {
            b
        } else {
            b'_'
        };
        out.push(ch);
    }
    if out.is_empty() && max_len > 0 {
        out.push(b'_');
    }
    out
}

fn make_pax_header_name(entry_name: &str) -> Vec<u8> {
    let prefix = b"PaxHeaders.0/";
    let suffix = sanitize_ascii_bytes(entry_name, 100 - prefix.len());
    let mut name = Vec::with_capacity(prefix.len().saturating_add(suffix.len()));
    name.extend_from_slice(prefix);
    name.extend_from_slice(&suffix);
    name
}

fn build_entry_headers(
    entry: &TarEntry,
    format: TarFormat,
    payload_len: u64,
) -> CompressionResult<Vec<u8>> {
    let name_bytes = entry.name().as_bytes();
    let link_str = entry.link_name().unwrap_or("");
    let link_bytes = link_str.as_bytes();
    let uname_str = entry.user_name().unwrap_or("");
    let uname_bytes = uname_str.as_bytes();
    let gname_str = entry.group_name().unwrap_or("");
    let gname_bytes = gname_str.as_bytes();

    let name_fits_ustar = name_bytes.is_ascii() && split_ustar_name(name_bytes).is_some();
    let link_fits_ustar = link_bytes.is_ascii() && link_bytes.len() <= 100;
    let uname_fits_ustar = uname_bytes.is_ascii() && uname_bytes.len() <= 32;
    let gname_fits_ustar = gname_bytes.is_ascii() && gname_bytes.len() <= 32;
    let size_fits_ustar = payload_len <= USTAR_MAX_SIZE_OCTAL;
    let uid_fits_ustar = entry.uid() <= USTAR_MAX_7OCTAL;
    let gid_fits_ustar = entry.gid() <= USTAR_MAX_7OCTAL;
    let mtime_fits_ustar = match entry.modified_time() {
        None => true,
        Some(dt) => {
            let secs = dt.unix_secs();
            secs >= 0 && (secs as u64) <= USTAR_MAX_SIZE_OCTAL && dt.subsec_nanos() == 0
        }
    };

    if format == TarFormat::Ustar {
        if !name_fits_ustar {
            return Err(invalid_param(
                "USTAR 形式では非 ASCII または 155/100 バイト超のパス名を書き込めません",
            ));
        }
        if !link_fits_ustar {
            return Err(invalid_param(
                "USTAR 形式では非 ASCII または 100 バイト超のリンク名を書き込めません",
            ));
        }
        if !uname_fits_ustar || !gname_fits_ustar {
            return Err(invalid_param(
                "USTAR 形式では非 ASCII または 32 バイト超のユーザー名/グループ名を書き込めません",
            ));
        }
        if !size_fits_ustar {
            return Err(invalid_param(
                "USTAR 形式では 8 GiB 以上のエントリサイズを書き込めません",
            ));
        }
        if !uid_fits_ustar || !gid_fits_ustar {
            return Err(invalid_param(
                "USTAR 形式では 8 進 7 桁を超える UID/GID を書き込めません",
            ));
        }
        if !mtime_fits_ustar {
            return Err(invalid_param(
                "USTAR 形式では負の時刻やサブ秒ナノ秒を含むタイムスタンプを書き込めません",
            ));
        }
        if !entry.pax_attributes().is_empty() {
            return Err(invalid_param(
                "USTAR 形式では PAX 拡張属性を書き込めません",
            ));
        }
    }

    let mut pax_bytes = Vec::new();
    let mut wrote_path = false;
    let mut wrote_linkpath = false;
    let mut wrote_uname = false;
    let mut wrote_gname = false;
    let mut wrote_size = false;
    let mut wrote_uid = false;
    let mut wrote_gid = false;
    let mut wrote_mtime = false;

    if format == TarFormat::Pax {
        if !name_fits_ustar {
            encode_pax_record("path", entry.name(), &mut pax_bytes);
            wrote_path = true;
        }
        if entry.link_name().is_some() && !link_fits_ustar {
            encode_pax_record("linkpath", link_str, &mut pax_bytes);
            wrote_linkpath = true;
        }
        if entry.user_name().is_some() && !uname_fits_ustar {
            encode_pax_record("uname", uname_str, &mut pax_bytes);
            wrote_uname = true;
        }
        if entry.group_name().is_some() && !gname_fits_ustar {
            encode_pax_record("gname", gname_str, &mut pax_bytes);
            wrote_gname = true;
        }
        if !size_fits_ustar {
            let size_text = format!("{payload_len}");
            encode_pax_record("size", &size_text, &mut pax_bytes);
            wrote_size = true;
        }
        if !uid_fits_ustar {
            let uid_text = format!("{}", entry.uid());
            encode_pax_record("uid", &uid_text, &mut pax_bytes);
            wrote_uid = true;
        }
        if !gid_fits_ustar {
            let gid_text = format!("{}", entry.gid());
            encode_pax_record("gid", &gid_text, &mut pax_bytes);
            wrote_gid = true;
        }
        if let Some(dt) = entry.modified_time()
            && !mtime_fits_ustar
        {
            let mtime_text = format_pax_mtime_nanos(dt);
            encode_pax_record("mtime", &mtime_text, &mut pax_bytes);
            wrote_mtime = true;
        }
        for (key, val) in entry.pax_attributes() {
            let skip = (key == "path" && wrote_path)
                || (key == "linkpath" && wrote_linkpath)
                || (key == "uname" && wrote_uname)
                || (key == "gname" && wrote_gname)
                || (key == "size" && wrote_size)
                || (key == "uid" && wrote_uid)
                || (key == "gid" && wrote_gid)
                || (key == "mtime" && wrote_mtime);
            if !skip {
                encode_pax_record(key, val, &mut pax_bytes);
            }
        }
    }

    let mut out = Vec::with_capacity(
        TAR_BLOCK_SIZE.saturating_add(if pax_bytes.is_empty() {
            0
        } else {
            TAR_BLOCK_SIZE
                .saturating_add(pax_bytes.len())
                .saturating_add(padding_for_size(pax_bytes.len() as u64))
        }),
    );

    if !pax_bytes.is_empty() {
        let pax_hdr_name = make_pax_header_name(entry.name());
        let pax_hdr = encode_ustar_header(&TarHeaderEncodeParams {
            name: &pax_hdr_name,
            linkname: &[],
            mode: 0o644,
            uid: 0,
            gid: 0,
            size: pax_bytes.len() as u64,
            mtime_secs: 0,
            typeflag: b'x',
            uname: &[],
            gname: &[],
            devmajor: 0,
            devminor: 0,
        })?;
        out.extend_from_slice(&pax_hdr);
        out.extend_from_slice(&pax_bytes);
        let pax_pad = padding_for_size(pax_bytes.len() as u64);
        if let Some(zeros) = ZERO_BLOCK.get(..pax_pad) {
            out.extend_from_slice(zeros);
        }
    }

    let fallback_name: Vec<u8>;
    let ustar_name: &[u8] = if name_fits_ustar {
        name_bytes
    } else {
        fallback_name = sanitize_ascii_bytes(entry.name(), 100);
        &fallback_name
    };

    let fallback_link: Vec<u8>;
    let ustar_link: &[u8] = if link_fits_ustar {
        link_bytes
    } else {
        fallback_link = sanitize_ascii_bytes(link_str, 100);
        &fallback_link
    };

    let fallback_uname: Vec<u8>;
    let ustar_uname: &[u8] = if uname_fits_ustar {
        uname_bytes
    } else {
        fallback_uname = sanitize_ascii_bytes(uname_str, 32);
        &fallback_uname
    };

    let fallback_gname: Vec<u8>;
    let ustar_gname: &[u8] = if gname_fits_ustar {
        gname_bytes
    } else {
        fallback_gname = sanitize_ascii_bytes(gname_str, 32);
        &fallback_gname
    };

    let ustar_size = if size_fits_ustar { payload_len } else { 0 };
    let ustar_uid = if uid_fits_ustar { entry.uid() } else { 0 };
    let ustar_gid = if gid_fits_ustar { entry.gid() } else { 0 };
    let ustar_mtime = match entry.modified_time() {
        None => 0,
        Some(dt) => {
            let secs = dt.unix_secs();
            if secs < 0 || (secs as u64) > USTAR_MAX_SIZE_OCTAL {
                0
            } else {
                secs
            }
        }
    };

    let ustar_hdr = encode_ustar_header(&TarHeaderEncodeParams {
        name: ustar_name,
        linkname: ustar_link,
        mode: entry.mode() & 0o7_777_777,
        uid: ustar_uid,
        gid: ustar_gid,
        size: ustar_size,
        mtime_secs: ustar_mtime,
        typeflag: entry.entry_type().to_typeflag(),
        uname: ustar_uname,
        gname: ustar_gname,
        devmajor: 0,
        devminor: 0,
    })?;
    out.extend_from_slice(&ustar_hdr);

    Ok(out)
}

fn write_entry_dyn(
    writer: &mut dyn Write,
    format: TarFormat,
    finished: bool,
    entry: &TarEntry,
) -> CompressionResult<()> {
    if finished {
        return Err(invalid_param("完了済みの TarWriter には書き込めません"));
    }
    let payload = entry.data();
    let payload_len = payload.len() as u64;
    let headers = build_entry_headers(entry, format, payload_len)?;
    writer.write_all(&headers).map_err(CompressionError::from)?;
    if !payload.is_empty() {
        writer.write_all(payload).map_err(CompressionError::from)?;
        let pad = padding_for_size(payload_len);
        if let Some(zeros) = ZERO_BLOCK.get(..pad) {
            writer.write_all(zeros).map_err(CompressionError::from)?;
        }
    }
    Ok(())
}

fn write_entry_from_reader_dyn(
    writer: &mut dyn Write,
    format: TarFormat,
    finished: bool,
    entry: &TarEntry,
    data_reader: &mut dyn Read,
) -> CompressionResult<()> {
    if finished {
        return Err(invalid_param("完了済みの TarWriter には書き込めません"));
    }
    let payload_len = entry.length();
    let headers = build_entry_headers(entry, format, payload_len)?;
    writer.write_all(&headers).map_err(CompressionError::from)?;

    let mut remaining = payload_len;
    let mut buf = [0u8; 8192];
    while remaining > 0 {
        let want = (remaining.min(buf.len() as u64)) as usize;
        let Some(dst) = buf.get_mut(..want) else {
            break;
        };
        let n = data_reader.read(dst).map_err(CompressionError::from)?;
        if n == 0 {
            return Err(unexpected_eof(
                "TarWriter のストリーム書き込み中にソースデータが宣言サイズ未満で終了しました",
            ));
        }
        let Some(filled) = dst.get(..n) else {
            return Err(invalid_param("読み取りサイズがバッファ上限を超えました"));
        };
        writer.write_all(filled).map_err(CompressionError::from)?;
        remaining = remaining.saturating_sub(n as u64);
    }

    let pad = padding_for_size(payload_len);
    if let Some(zeros) = ZERO_BLOCK.get(..pad) {
        writer.write_all(zeros).map_err(CompressionError::from)?;
    }
    Ok(())
}

fn finish_dyn(writer: &mut dyn Write, finished: &mut bool) -> CompressionResult<()> {
    if *finished {
        return Err(invalid_param("TarWriter は既に終端確定済みです"));
    }
    *finished = true;
    writer
        .write_all(&END_OF_ARCHIVE_ZEROS)
        .map_err(CompressionError::from)?;
    writer.flush().map_err(CompressionError::from)
}

/// ストリーミング形式で TAR アーカイブを書き出すライター
pub struct TarWriter<W> {
    inner: W,
    format: TarFormat,
    finished: bool,
}

impl<W> TarWriter<W> {
    /// 既定フォーマット（`TarFormat::Pax`）で `TarWriter` を生成します。
    pub const fn new(writer: W) -> Self {
        Self::with_format(writer, TarFormat::Pax)
    }

    /// 指定フォーマット（`Pax` または `Ustar`）で `TarWriter` を生成します。
    pub const fn with_format(writer: W, format: TarFormat) -> Self {
        Self {
            inner: writer,
            format,
            finished: false,
        }
    }

    /// 出力フォーマット種別を返します。
    pub const fn format(&self) -> TarFormat {
        self.format
    }

    /// ライターを消費して内部ストリーム `W` を取り出します。
    pub fn into_inner(self) -> W {
        self.inner
    }

    /// 内部ストリームへの不変参照を返します。
    pub const fn get_ref(&self) -> &W {
        &self.inner
    }

    /// 内部ストリームへの可変参照を返します。
    pub fn get_mut(&mut self) -> &mut W {
        &mut self.inner
    }
}

impl<W: Write> TarWriter<W> {
    /// エントリのヘッダおよびメモリ保持データを同期出力します。
    pub fn write_entry(&mut self, entry: &TarEntry) -> CompressionResult<()> {
        write_entry_dyn(&mut self.inner, self.format, self.finished, entry)
    }

    /// エントリのヘッダと `data_reader` から読み取るデータ本体を同期ストリーミング出力します。
    pub fn write_entry_from_reader(
        &mut self,
        entry: &TarEntry,
        data_reader: &mut dyn Read,
    ) -> CompressionResult<()> {
        write_entry_from_reader_dyn(
            &mut self.inner,
            self.format,
            self.finished,
            entry,
            data_reader,
        )
    }

    /// 1024 バイトの終端ゼロブロックを出力してフラッシュし、内部ストリームを返します。
    pub fn finish(mut self) -> CompressionResult<W> {
        finish_dyn(&mut self.inner, &mut self.finished)?;
        Ok(self.inner)
    }
}

impl<W: AsyncWrite> TarWriter<W> {
    /// エントリのヘッダおよびメモリ保持データを非同期出力します。
    pub async fn write_entry_async(&mut self, entry: &TarEntry) -> CompressionResult<()> {
        if self.finished {
            return Err(invalid_param("完了済みの TarWriter には書き込めません"));
        }
        let payload = entry.data();
        let payload_len = payload.len() as u64;
        let headers = build_entry_headers(entry, self.format, payload_len)?;
        self.inner
            .write_all_async(&headers)
            .await
            .map_err(CompressionError::from)?;
        if !payload.is_empty() {
            self.inner
                .write_all_async(payload)
                .await
                .map_err(CompressionError::from)?;
            let pad = padding_for_size(payload_len);
            if let Some(zeros) = ZERO_BLOCK.get(..pad) {
                self.inner
                    .write_all_async(zeros)
                    .await
                    .map_err(CompressionError::from)?;
            }
        }
        Ok(())
    }

    /// 1024 バイトの終端ゼロブロックを非同期出力してフラッシュし、内部ストリームを返します。
    pub async fn finish_async(mut self) -> CompressionResult<W> {
        if self.finished {
            return Err(invalid_param("TarWriter は既に終端確定済みです"));
        }
        self.finished = true;
        self.inner
            .write_all_async(&END_OF_ARCHIVE_ZEROS)
            .await
            .map_err(CompressionError::from)?;
        self.inner
            .flush_async()
            .await
            .map_err(CompressionError::from)?;
        Ok(self.inner)
    }
}
