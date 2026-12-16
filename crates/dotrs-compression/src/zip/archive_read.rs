use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use dotrs::System::IO::Hashing::Crc32;
use dotrs::System::IO::{IoError, IoErrorKind, IoResult, Read, Seek};

use crate::common::{CompressionError, CompressionErrorKind, CompressionResult};
use crate::deflate::DeflateDecoder;
#[cfg(feature = "zstd")]
use crate::zstd::ZstdDecoder;

use super::archive_write::ZipWriteState;
use super::entry::{ZipArchiveEntryMeta, ZipArchiveMode, ZipOpenOptions};
use super::headers::{ReadSeek, find_eocd_and_read_cd, read_lfh_data_offset};

const ENTRY_IN_BUF_CAP: usize = 8192;
const MAX_ENTRY_IN_BUF_CAP: usize = 1024 * 1024;

/// 同期読み取り・シーク可能なストリームから ZIP アーカイブを操作するコンテナ
pub struct ZipArchive<S> {
    pub(crate) stream: S,
    pub(crate) mode: ZipArchiveMode,
    pub(crate) options: ZipOpenOptions,
    pub(crate) entries: Vec<ZipArchiveEntryMeta>,
    pub(crate) has_macos_sig: bool,
    pub(crate) comment: String,
    pub(crate) write_state: ZipWriteState,
}

impl<S: Read + Seek> ZipArchive<S> {
    /// 既定オプションで既存の ZIP アーカイブを読み取り専用モードで開きます。
    pub fn open(stream: S) -> CompressionResult<Self> {
        Self::open_with_options(stream, ZipOpenOptions::new())
    }

    /// 指定オプションを用いて既存の ZIP アーカイブを読み取り専用モードで開きます。
    pub fn open_with_options(mut stream: S, options: ZipOpenOptions) -> CompressionResult<Self> {
        let parsed = find_eocd_and_read_cd(&mut stream, &options, false)?;
        Ok(Self {
            stream,
            mode: ZipArchiveMode::Read,
            options,
            entries: parsed.entries,
            has_macos_sig: parsed.has_macos_sig,
            comment: parsed.comment,
            write_state: ZipWriteState::new_empty(),
        })
    }

    /// 指定インデックスのエントリを開き、展開および CRC-32 検証付きリーダーを返します。
    pub fn open_entry(&mut self, index: usize) -> CompressionResult<ZipEntryReader<'_>> {
        if self.mode == ZipArchiveMode::Create {
            return Err(CompressionError::new(
                CompressionErrorKind::InvalidParameter,
                "Create モードの ZIP アーカイブからエントリを読み取ることはできません",
            ));
        }
        if self.write_state.active_entry {
            return Err(CompressionError::new(
                CompressionErrorKind::InvalidParameter,
                "ZipEntryWriter の書き込み中にエントリを読み取ることはできません",
            ));
        }
        open_entry_dyn(&mut self.stream, &self.entries, index)
    }

    /// 指定名（無変換フルパス）のエントリを開き、展開および CRC-32 検証付きリーダーを返します。
    pub fn open_entry_by_name(&mut self, entry_name: &str) -> CompressionResult<ZipEntryReader<'_>> {
        if self.mode == ZipArchiveMode::Create {
            return Err(CompressionError::new(
                CompressionErrorKind::InvalidParameter,
                "Create モードの ZIP アーカイブからエントリを読み取ることはできません",
            ));
        }
        if self.write_state.active_entry {
            return Err(CompressionError::new(
                CompressionErrorKind::InvalidParameter,
                "ZipEntryWriter の書き込み中にエントリを読み取ることはできません",
            ));
        }
        let index = self
            .entries
            .iter()
            .position(|entry| entry.name() == entry_name)
            .ok_or_else(|| {
                CompressionError::new(
                    CompressionErrorKind::InvalidParameter,
                    "指定された名前のエントリが ZIP アーカイブ内に見つかりません",
                )
            })?;
        open_entry_dyn(&mut self.stream, &self.entries, index)
    }
}

impl<S> ZipArchive<S> {
    /// アーカイブの現在のオープンモードを返します。
    pub const fn mode(&self) -> ZipArchiveMode {
        self.mode
    }

    /// アーカイブを開く際に指定された `ZipOpenOptions` を返します。
    pub const fn options(&self) -> &ZipOpenOptions {
        &self.options
    }

    /// アーカイブ全体（EOCD）に付与されたコメント文字列を返します。
    pub fn comment(&self) -> &str {
        &self.comment
    }

    /// Central Directory に格納されている全エントリのメタデータスライスを返します。
    pub fn entries(&self) -> &[ZipArchiveEntryMeta] {
        &self.entries
    }

    /// アーカイブ内の総エントリ数を返します。
    pub fn entry_count(&self) -> usize {
        self.entries.len()
    }

    /// 指定名（無変換フルパス）に一致するエントリメタデータを検索して返します。
    pub fn get_entry(&self, entry_name: &str) -> Option<&ZipArchiveEntryMeta> {
        self.entries.iter().find(|entry| entry.name() == entry_name)
    }

    /// macOS 由来の作成元シグネチャ（Host OS 19/7 または `__MACOSX` / `._*`）を検出したかを返します。
    pub const fn is_macos_origin(&self) -> bool {
        self.has_macos_sig
    }

    /// `ZipArchive` を消費して内部のストリーム `S` を取り出します。
    pub fn into_inner(self) -> S {
        self.stream
    }
}

enum EntryDecoder {
    Stored,
    Deflate(DeflateDecoder),
    #[cfg(feature = "zstd")]
    Zstd(ZstdDecoder),
}

/// ZIP エントリの圧縮データを展開しながら CRC-32 と非圧縮サイズを検証するリーダー
pub struct ZipEntryReader<'a> {
    reader: &'a mut dyn ReadSeek,
    remaining_compressed: u64,
    decoder: EntryDecoder,
    crc: Crc32,
    expected_crc: u32,
    expected_size: u64,
    decoded_bytes: u64,
    in_buf: Vec<u8>,
    in_start: usize,
    in_end: usize,
    out_buf: Vec<u8>,
    out_start: usize,
    compressed_eof: bool,
    codec_finished: bool,
    verified: bool,
}

fn open_entry_dyn<'a>(
    stream: &'a mut dyn ReadSeek,
    entries: &[ZipArchiveEntryMeta],
    index: usize,
) -> CompressionResult<ZipEntryReader<'a>> {
    let meta = entries.get(index).ok_or_else(|| {
        CompressionError::new(
            CompressionErrorKind::InvalidParameter,
            "指定されたインデックスのエントリが範囲外です",
        )
    })?;

    if meta.is_encrypted() {
        return Err(CompressionError::new(
            CompressionErrorKind::UnsupportedFeature,
            "暗号化された ZIP エントリの展開は未対応です",
        ));
    }

    let decoder = match meta.compression_method() {
        0 => {
            if meta.compressed_length() != meta.length() {
                return Err(CompressionError::new(
                    CompressionErrorKind::CorruptData,
                    "Stored エントリの圧縮サイズと非圧縮サイズが一致しません",
                ));
            }
            EntryDecoder::Stored
        }
        8 => EntryDecoder::Deflate(DeflateDecoder::new()),
        93 => {
            #[cfg(feature = "zstd")]
            {
                EntryDecoder::Zstd(ZstdDecoder::new())
            }
            #[cfg(not(feature = "zstd"))]
            {
                return Err(CompressionError::new(
                    CompressionErrorKind::UnsupportedMethod,
                    "Zstandard (Method 93) の展開には zstd 機能が必要です",
                ));
            }
        }
        _ => {
            return Err(CompressionError::new(
                CompressionErrorKind::UnsupportedMethod,
                "未対応の ZIP 圧縮方式が指定されています",
            ));
        }
    };

    let _data_offset = read_lfh_data_offset(stream, meta.local_header_offset)?;

    let in_buf = match decoder {
        EntryDecoder::Stored => Vec::new(),
        _ => vec![0u8; ENTRY_IN_BUF_CAP],
    };

    Ok(ZipEntryReader {
        reader: stream,
        remaining_compressed: meta.compressed_length(),
        decoder,
        crc: Crc32::new(),
        expected_crc: meta.crc32(),
        expected_size: meta.length(),
        decoded_bytes: 0,
        in_buf,
        in_start: 0,
        in_end: 0,
        out_buf: Vec::new(),
        out_start: 0,
        compressed_eof: meta.compressed_length() == 0,
        codec_finished: false,
        verified: false,
    })
}

impl ZipEntryReader<'_> {
    fn verify_final(&mut self) -> IoResult<()> {
        if self.verified {
            return Ok(());
        }
        self.verified = true;
        if self.decoded_bytes != self.expected_size {
            return Err(IoError::new(
                IoErrorKind::InvalidData,
                "ZIP エントリの展開サイズがヘッダ記載の非圧縮サイズと一致しません",
            ));
        }
        let actual_crc = self.crc.current_hash_u32();
        if actual_crc != self.expected_crc {
            return Err(IoError::new(
                IoErrorKind::InvalidData,
                "ZIP エントリの CRC-32 チェックサムが一致しません",
            ));
        }
        Ok(())
    }

    fn read_stored(&mut self, buf: &mut [u8]) -> IoResult<usize> {
        if self.remaining_compressed == 0 {
            self.verify_final()?;
            return Ok(0);
        }
        let max_cap = match usize::try_from(self.remaining_compressed) {
            Ok(v) => v,
            Err(_) => usize::MAX,
        };
        let want = buf.len().min(max_cap);
        let Some(target) = buf.get_mut(..want) else {
            return Ok(0);
        };
        let n = loop {
            match self.reader.read(target) {
                Ok(n) => break n,
                Err(err) if err.kind() == IoErrorKind::Interrupted => continue,
                Err(err) => return Err(err),
            }
        };
        if n == 0 {
            return Err(IoError::new(
                IoErrorKind::UnexpectedEof,
                "ZIP Stored エントリの途中で入力終端に達しました",
            ));
        }
        if n > want {
            return Err(IoError::new(
                IoErrorKind::InvalidData,
                "下位リーダーがバッファ長を超える読み取りサイズを返しました",
            ));
        }
        if let Some(read_slice) = target.get(..n) {
            self.crc.update(read_slice);
        }
        self.remaining_compressed = self.remaining_compressed.saturating_sub(n as u64);
        self.decoded_bytes = self.decoded_bytes.saturating_add(n as u64);
        if self.decoded_bytes > self.expected_size {
            return Err(IoError::new(
                IoErrorKind::InvalidData,
                "ZIP エントリの展開サイズがヘッダ記載の非圧縮サイズを超過しました",
            ));
        }
        if self.remaining_compressed == 0 {
            self.verify_final()?;
        }
        Ok(n)
    }

    fn take_pending_output(&mut self, dst: &mut [u8]) -> usize {
        if dst.is_empty() || self.out_start >= self.out_buf.len() {
            return 0;
        }
        let Some(avail) = self.out_buf.get(self.out_start..) else {
            return 0;
        };
        let copy_len = dst.len().min(avail.len());
        let (Some(dst_slice), Some(src_slice)) = (dst.get_mut(..copy_len), avail.get(..copy_len))
        else {
            return 0;
        };
        dst_slice.copy_from_slice(src_slice);
        self.out_start = self.out_start.saturating_add(copy_len);
        if self.out_start >= self.out_buf.len() {
            self.out_buf.clear();
            self.out_start = 0;
        }
        copy_len
    }

    fn compact_or_grow_input(&mut self) -> IoResult<()> {
        if self.in_start > 0 {
            if self.in_start >= self.in_end {
                self.in_start = 0;
                self.in_end = 0;
            } else if self.in_end <= self.in_buf.len() {
                let rem = self.in_end.saturating_sub(self.in_start);
                self.in_buf.copy_within(self.in_start..self.in_end, 0);
                self.in_start = 0;
                self.in_end = rem;
            }
        }
        if self.in_end < self.in_buf.len() {
            return Ok(());
        }
        let next_cap = self.in_buf.len().saturating_mul(2);
        if self.in_buf.len() >= MAX_ENTRY_IN_BUF_CAP || next_cap > MAX_ENTRY_IN_BUF_CAP {
            return Err(IoError::new(
                IoErrorKind::InvalidData,
                "ZIP デコーダ入力バッファの上限 (1 MiB) を超過しました",
            ));
        }
        self.in_buf.resize(next_cap, 0);
        Ok(())
    }

    fn step_codec(&mut self) -> IoResult<(usize, usize, bool)> {
        if self.out_start >= self.out_buf.len() {
            self.out_buf.clear();
            self.out_start = 0;
        }
        let input = match self.in_buf.get(self.in_start..self.in_end) {
            Some(slice) => slice,
            None => &[],
        };
        let prev_out = self.out_buf.len();
        let res = match &mut self.decoder {
            EntryDecoder::Stored => Ok((0, true)),
            EntryDecoder::Deflate(dec) => {
                dec.decode_step(input, &mut self.out_buf, self.compressed_eof)
            }
            #[cfg(feature = "zstd")]
            EntryDecoder::Zstd(dec) => {
                dec.decode_step(input, &mut self.out_buf, self.compressed_eof)
            }
        };
        let (consumed, done) = res.map_err(IoError::from)?;
        if consumed > input.len() {
            return Err(IoError::new(
                IoErrorKind::InvalidData,
                "デコーダが入力長を超える消費バイト数を返しました",
            ));
        }
        self.in_start = self.in_start.saturating_add(consumed);
        if self.in_start >= self.in_end {
            self.in_start = 0;
            self.in_end = 0;
        }

        let produced_slice = match self.out_buf.get(prev_out..) {
            Some(slice) => slice,
            None => &[],
        };
        let produced_len = produced_slice.len();
        if produced_len > 0 {
            self.crc.update(produced_slice);
            self.decoded_bytes = self.decoded_bytes.saturating_add(produced_len as u64);
            if self.decoded_bytes > self.expected_size {
                return Err(IoError::new(
                    IoErrorKind::InvalidData,
                    "ZIP エントリの展開サイズがヘッダ記載の非圧縮サイズを超過しました",
                ));
            }
        }
        if done {
            self.codec_finished = true;
        }
        Ok((consumed, produced_len, done))
    }

    fn read_compressed(&mut self, buf: &mut [u8]) -> IoResult<usize> {
        let mut need_read = false;
        loop {
            let out_n = self.take_pending_output(buf);
            if out_n > 0 {
                if self.codec_finished && self.out_start >= self.out_buf.len() {
                    self.verify_final()?;
                }
                return Ok(out_n);
            }
            if self.codec_finished {
                self.verify_final()?;
                return Ok(0);
            }

            let has_pending_in = self.in_start < self.in_end;
            if (!need_read && has_pending_in) || self.compressed_eof {
                let (consumed, produced, done) = self.step_codec()?;
                if done {
                    continue;
                }
                if consumed == 0 && produced == 0 {
                    if self.compressed_eof {
                        return Err(IoError::new(
                            IoErrorKind::UnexpectedEof,
                            "ZIP 圧縮データの終端到達時点で展開が完了していません",
                        ));
                    }
                    need_read = true;
                }
                continue;
            }

            if self.remaining_compressed == 0 {
                self.compressed_eof = true;
                need_read = false;
                continue;
            }

            self.compact_or_grow_input()?;
            let max_rem = match usize::try_from(self.remaining_compressed) {
                Ok(v) => v,
                Err(_) => usize::MAX,
            };
            let free_avail = self.in_buf.len().saturating_sub(self.in_end);
            let want = free_avail.min(max_rem);
            let Some(free_slice) = self.in_buf.get_mut(self.in_end..self.in_end + want) else {
                return Err(IoError::new(
                    IoErrorKind::InvalidData,
                    "デコーダ入力バッファのスライス取得に失敗しました",
                ));
            };
            let n = loop {
                match self.reader.read(free_slice) {
                    Ok(n) => break n,
                    Err(err) if err.kind() == IoErrorKind::Interrupted => continue,
                    Err(err) => return Err(err),
                }
            };
            if n == 0 {
                return Err(IoError::new(
                    IoErrorKind::UnexpectedEof,
                    "ZIP エントリの圧縮データの途中で入力終端に達しました",
                ));
            }
            if n > want {
                return Err(IoError::new(
                    IoErrorKind::InvalidData,
                    "下位リーダーがバッファ長を超える読み取りサイズを返しました",
                ));
            }
            self.in_end = self.in_end.saturating_add(n);
            self.remaining_compressed = self.remaining_compressed.saturating_sub(n as u64);
            if self.remaining_compressed == 0 {
                self.compressed_eof = true;
            }
            need_read = false;
        }
    }
}

impl Read for ZipEntryReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> IoResult<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        match self.decoder {
            EntryDecoder::Stored => self.read_stored(buf),
            EntryDecoder::Deflate(_) => self.read_compressed(buf),
            #[cfg(feature = "zstd")]
            EntryDecoder::Zstd(_) => self.read_compressed(buf),
        }
    }
}
