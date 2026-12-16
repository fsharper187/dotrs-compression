use alloc::string::String;
use alloc::vec::Vec;
use dotrs::System::IO::{AsyncRead, Read};
#[cfg(feature = "encoding")]
use dotrs::System::Text::GlyphStyle;
use dotrs::System::UtcDateTime;

use crate::archive_common::{
    NameDecodeInput, compose_japanese_voiced_marks, decode_archive_name,
    is_apple_double_or_macos_meta,
};
use crate::common::{CompressionError, CompressionErrorKind, CompressionResult, FilenameEncoding};

use super::header::{
    TAR_BLOCK_SIZE, TarEntryType, TarHeaderRaw, is_zero_block, parse_ustar_header, trim_c_bytes,
};
use super::pax::{
    MAX_EXTENDED_HEADER_BYTES, find_pax_value, has_macos_pax_signature, parse_pax_mtime_nanos,
    parse_pax_records, upsert_pax_attribute,
};

#[inline]
const fn corrupt(msg: &'static str) -> CompressionError {
    CompressionError::new(CompressionErrorKind::CorruptData, msg)
}

#[inline]
const fn unexpected_eof(msg: &'static str) -> CompressionError {
    CompressionError::new(CompressionErrorKind::UnexpectedEof, msg)
}

#[inline]
const fn invalid_param(msg: &'static str) -> CompressionError {
    CompressionError::new(CompressionErrorKind::InvalidParameter, msg)
}

#[inline]
const fn quota_err(msg: &'static str) -> CompressionError {
    CompressionError::new(CompressionErrorKind::QuotaExceeded, msg)
}

#[inline]
pub(crate) const fn padding_for_size(size: u64) -> usize {
    let rem = (size % (TAR_BLOCK_SIZE as u64)) as usize;
    if rem == 0 { 0 } else { TAR_BLOCK_SIZE - rem }
}

/// `TarReader` 用のデコード・クォータ・ストリーム制御オプション
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TarReadOptions {
    /// エントリ名・リンク名等の文字コード解釈方針
    pub filename_encoding: FilenameEncoding,
    /// Shift_JIS / EUC-JP デコード時の異体字スタイル方針
    #[cfg(feature = "encoding")]
    pub glyph_style: GlyphStyle,
    /// 1 エントリあたりの許容最大バイト数（超過時は確保前に `QuotaExceeded`）
    pub max_entry_bytes: Option<u64>,
    /// 破棄時に下位ストリームを閉じず保持するかどうか
    pub leave_open: bool,
}

impl TarReadOptions {
    /// 既定値（自動判別・サイズ上限なし・`leave_open = false`）のオプションを生成します。
    pub const fn new() -> Self {
        Self {
            filename_encoding: FilenameEncoding::Auto,
            #[cfg(feature = "encoding")]
            glyph_style: GlyphStyle::Standard,
            max_entry_bytes: None,
            leave_open: false,
        }
    }

    /// ファイル名・リンク名のデコード方式を設定します。
    pub const fn with_filename_encoding(mut self, encoding: FilenameEncoding) -> Self {
        self.filename_encoding = encoding;
        self
    }

    /// Shift_JIS / EUC-JP デコード時の記号・異体字スタイルを設定します。
    #[cfg(feature = "encoding")]
    pub const fn with_glyph_style(mut self, style: GlyphStyle) -> Self {
        self.glyph_style = style;
        self
    }

    /// 1 エントリあたりの最大バイト数を設定します。
    pub const fn with_max_entry_bytes(mut self, max_bytes: Option<u64>) -> Self {
        self.max_entry_bytes = max_bytes;
        self
    }

    /// 下位ストリームを保持するかどうかを設定します。
    pub const fn with_leave_open(mut self, leave_open: bool) -> Self {
        self.leave_open = leave_open;
        self
    }
}

impl Default for TarReadOptions {
    fn default() -> Self {
        Self::new()
    }
}

/// TAR アーカイブ内の 1 エントリを表すメタデータ・データ保持構造体
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TarEntry {
    entry_type: TarEntryType,
    name: String,
    length: u64,
    mode: u32,
    uid: u64,
    gid: u64,
    modified_time: Option<UtcDateTime>,
    link_name: Option<String>,
    user_name: Option<String>,
    group_name: Option<String>,
    pax_attributes: Vec<(String, String)>,
    data: Vec<u8>,
}

impl TarEntry {
    /// 指定されたエントリ種別と名前で新しい `TarEntry` を作成します。
    pub fn new(entry_type: TarEntryType, name: impl Into<String>) -> CompressionResult<Self> {
        let name = name.into();
        if name.is_empty() || name.contains('\0') {
            return Err(invalid_param(
                "TAR エントリ名が空または NUL 文字を含んでいます",
            ));
        }
        let default_mode = match entry_type {
            TarEntryType::Directory => 0o755,
            TarEntryType::SymbolicLink => 0o777,
            _ => 0o644,
        };
        Ok(Self {
            entry_type,
            name,
            length: 0,
            mode: default_mode,
            uid: 0,
            gid: 0,
            modified_time: None,
            link_name: None,
            user_name: None,
            group_name: None,
            pax_attributes: Vec::new(),
            data: Vec::new(),
        })
    }

    /// エントリ名をそのまま（無変換）で返します。
    pub fn name(&self) -> &str {
        &self.name
    }

    /// NFD 結合濁点・半濁点を NFC 合成済みとしたエントリ名を返します。
    pub fn composed_name(&self) -> String {
        compose_japanese_voiced_marks(&self.name)
    }

    /// エントリ種別を返します。
    pub const fn entry_type(&self) -> TarEntryType {
        self.entry_type
    }

    /// エントリのペイロード長（バイト数）を返します。
    pub const fn length(&self) -> u64 {
        self.length
    }

    /// Unix パーミッションモードを返します。
    pub const fn mode(&self) -> u32 {
        self.mode
    }

    /// 所有者ユーザー ID (UID) を返します。
    pub const fn uid(&self) -> u64 {
        self.uid
    }

    /// 所有者グループ ID (GID) を返します。
    pub const fn gid(&self) -> u64 {
        self.gid
    }

    /// 最終更新日時（UTC）を返します。
    pub const fn modified_time(&self) -> Option<UtcDateTime> {
        self.modified_time
    }

    /// リンク先パス名（シンボリックリンク・ハードリンク時）を返します。
    pub fn link_name(&self) -> Option<&str> {
        self.link_name.as_deref()
    }

    /// 所有者ユーザー名を返します。
    pub fn user_name(&self) -> Option<&str> {
        self.user_name.as_deref()
    }

    /// 所有者グループ名を返します。
    pub fn group_name(&self) -> Option<&str> {
        self.group_name.as_deref()
    }

    /// 付与されている PAX 拡張属性一覧を返します。
    pub fn pax_attributes(&self) -> &[(String, String)] {
        &self.pax_attributes
    }

    /// メモリ上に読み込まれたエントリのデータバイト列を返します。
    pub fn data(&self) -> &[u8] {
        &self.data
    }

    /// `TarEntry` を消費してデータバイト列を取り出します。
    pub fn into_data(self) -> Vec<u8> {
        self.data
    }

    /// Unix パーミッションモードを設定します。
    pub fn set_mode(&mut self, mode: u32) {
        self.mode = mode;
    }

    /// 所有者 UID および GID を設定します。
    pub fn set_uid_gid(&mut self, uid: u64, gid: u64) {
        self.uid = uid;
        self.gid = gid;
    }

    /// 最終更新日時（UTC）を設定します。
    pub fn set_modified_time(&mut self, mtime: Option<UtcDateTime>) {
        self.modified_time = mtime;
    }

    /// リンク先パス名を設定します。
    pub fn set_link_name(&mut self, link: Option<String>) -> CompressionResult<()> {
        if let Some(ref text) = link
            && text.contains('\0')
        {
            return Err(invalid_param("TAR リンク名に NUL 文字を含めることはできません"));
        }
        self.link_name = link;
        Ok(())
    }

    /// 所有者ユーザー名を設定します。
    pub fn set_user_name(&mut self, user: Option<String>) -> CompressionResult<()> {
        if let Some(ref text) = user
            && text.contains('\0')
        {
            return Err(invalid_param(
                "TAR ユーザー名に NUL 文字を含めることはできません",
            ));
        }
        self.user_name = user;
        Ok(())
    }

    /// 所有者グループ名を設定します。
    pub fn set_group_name(&mut self, group: Option<String>) -> CompressionResult<()> {
        if let Some(ref text) = group
            && text.contains('\0')
        {
            return Err(invalid_param(
                "TAR グループ名に NUL 文字を含めることはできません",
            ));
        }
        self.group_name = group;
        Ok(())
    }

    /// ストリーミング書込時の宣言データ長を設定します。
    pub fn set_length(&mut self, length: u64) {
        self.length = length;
    }

    /// エントリのペイロードデータを設定し、`length` を更新します。
    pub fn set_data(&mut self, data: Vec<u8>) {
        self.length = data.len() as u64;
        self.data = data;
    }

    /// PAX 拡張属性を追加または上書きします。
    pub fn insert_pax_attribute(&mut self, key: impl Into<String>, value: impl Into<String>) {
        upsert_pax_attribute(&mut self.pax_attributes, key.into(), value.into());
    }
}

#[derive(Clone, Copy)]
enum ExtendedKind {
    PaxLocal,
    PaxGlobal,
    GnuLongName,
    GnuLongLink,
}

enum HeaderAction {
    ZeroBlock,
    Extended { kind: ExtendedKind, size: u64 },
    Entry { raw: TarHeaderRaw, size: u64 },
}

struct TarReaderState {
    options: TarReadOptions,
    has_macos_sig: bool,
    finished: bool,
    global_pax: Vec<(String, String)>,
    pending_pax: Vec<(String, String)>,
    pending_gnu_name: Option<Vec<u8>>,
    pending_gnu_link: Option<Vec<u8>>,
}

impl TarReaderState {
    const fn new(options: TarReadOptions) -> Self {
        Self {
            options,
            has_macos_sig: false,
            finished: false,
            global_pax: Vec::new(),
            pending_pax: Vec::new(),
            pending_gnu_name: None,
            pending_gnu_link: None,
        }
    }

    fn has_pending_meta(&self) -> bool {
        !self.pending_pax.is_empty()
            || self.pending_gnu_name.is_some()
            || self.pending_gnu_link.is_some()
    }

    fn decode_bytes(&self, bytes: &[u8]) -> CompressionResult<String> {
        let (text, _) = decode_archive_name(NameDecodeInput {
            raw_bytes: bytes,
            unicode_extra_utf8: None,
            has_utf8_flag: false,
            mode: self.options.filename_encoding,
            #[cfg(feature = "encoding")]
            glyph_style: self.options.glyph_style,
        })?;
        Ok(text)
    }

    fn classify_header(&self, block: &[u8; TAR_BLOCK_SIZE]) -> CompressionResult<HeaderAction> {
        if is_zero_block(block) {
            if self.has_pending_meta() {
                return Err(corrupt(
                    "PAX / GNU 拡張ヘッダの後続エントリが存在せずに終端ブロックに到達しました",
                ));
            }
            return Ok(HeaderAction::ZeroBlock);
        }

        let raw = parse_ustar_header(block)?;
        match raw.typeflag {
            b'x' | b'X' | b'g' | b'L' | b'K' => {
                if raw.size > MAX_EXTENDED_HEADER_BYTES as u64 {
                    return Err(quota_err(
                        "PAX / GNU 拡張ヘッダのサイズが上限 (1 MiB) を超過しています",
                    ));
                }
                let kind = match raw.typeflag {
                    b'x' | b'X' => ExtendedKind::PaxLocal,
                    b'g' => ExtendedKind::PaxGlobal,
                    b'L' => ExtendedKind::GnuLongName,
                    _ => ExtendedKind::GnuLongLink,
                };
                Ok(HeaderAction::Extended { kind, size: raw.size })
            }
            _ => {
                let size = self.resolve_entry_size(&raw)?;
                if let Some(limit) = self.options.max_entry_bytes
                    && size > limit
                {
                    return Err(quota_err(
                        "TAR エントリのサイズが指定された許容上限を超過しています",
                    ));
                }
                Ok(HeaderAction::Entry { raw, size })
            }
        }
    }

    fn resolve_entry_size(&self, raw: &TarHeaderRaw) -> CompressionResult<u64> {
        let pax_size = find_pax_value(&self.pending_pax, "size")
            .or_else(|| find_pax_value(&self.global_pax, "size"));
        if let Some(size_str) = pax_size {
            size_str
                .trim()
                .parse::<u64>()
                .map_err(|_| corrupt("PAX size 属性の数値パースに失敗しました"))
        } else {
            Ok(raw.size)
        }
    }

    fn apply_extended(&mut self, kind: ExtendedKind, payload: Vec<u8>) -> CompressionResult<()> {
        match kind {
            ExtendedKind::PaxLocal => {
                let records = parse_pax_records(&payload)?;
                if has_macos_pax_signature(&records) {
                    self.has_macos_sig = true;
                }
                for (k, v) in records {
                    upsert_pax_attribute(&mut self.pending_pax, k, v);
                }
            }
            ExtendedKind::PaxGlobal => {
                let records = parse_pax_records(&payload)?;
                if has_macos_pax_signature(&records) {
                    self.has_macos_sig = true;
                }
                for (k, v) in records {
                    upsert_pax_attribute(&mut self.global_pax, k, v);
                }
            }
            ExtendedKind::GnuLongName => {
                let trimmed = trim_c_bytes(&payload).to_vec();
                self.pending_gnu_name = Some(trimmed);
            }
            ExtendedKind::GnuLongLink => {
                let trimmed = trim_c_bytes(&payload).to_vec();
                self.pending_gnu_link = Some(trimmed);
            }
        }
        Ok(())
    }

    fn finalize_entry(&mut self, raw: TarHeaderRaw, data: Vec<u8>) -> CompressionResult<TarEntry> {
        let mut merged_pax = self.global_pax.clone();
        for (k, v) in self.pending_pax.drain(..) {
            upsert_pax_attribute(&mut merged_pax, k, v);
        }

        let gnu_name = self.pending_gnu_name.take();
        let gnu_link = self.pending_gnu_link.take();

        let name = if let Some(pax_path) = find_pax_value(&merged_pax, "path") {
            String::from(pax_path)
        } else if let Some(ref gname_bytes) = gnu_name {
            self.decode_bytes(gname_bytes)?
        } else {
            self.decode_bytes(&raw.name_bytes)?
        };
        if name.is_empty() {
            return Err(corrupt("TAR エントリ名が空です"));
        }
        let link_name = Self::resolve_opt_text(
            &merged_pax,
            "linkpath",
            gnu_link.as_deref(),
            &raw.link_bytes,
            self.options,
        )?;
        let user_name = Self::resolve_opt_text(
            &merged_pax,
            "uname",
            None,
            &raw.uname_bytes,
            self.options,
        )?;
        let group_name = Self::resolve_opt_text(
            &merged_pax,
            "gname",
            None,
            &raw.gname_bytes,
            self.options,
        )?;
        let uid = Self::parse_pax_id(&merged_pax, "uid", raw.uid)?;
        let gid = Self::parse_pax_id(&merged_pax, "gid", raw.gid)?;

        let modified_time = match find_pax_value(&merged_pax, "mtime") {
            Some(s) => Some(
                parse_pax_mtime_nanos(s)
                    .ok_or_else(|| corrupt("PAX mtime 属性の時刻形式が不正です"))?,
            ),
            None => Some(UtcDateTime::from_unix_secs(raw.mtime_secs)),
        };

        if has_macos_pax_signature(&merged_pax) || is_apple_double_or_macos_meta(&name) {
            self.has_macos_sig = true;
        }

        let length = data.len() as u64;
        Ok(TarEntry {
            entry_type: TarEntryType::from_typeflag(raw.typeflag),
            name,
            length,
            mode: raw.mode,
            uid,
            gid,
            modified_time,
            link_name,
            user_name,
            group_name,
            pax_attributes: merged_pax,
            data,
        })
    }

    fn resolve_opt_text(
        pax: &[(String, String)],
        pax_key: &str,
        gnu_override: Option<&[u8]>,
        raw_bytes: &[u8],
        options: TarReadOptions,
    ) -> CompressionResult<Option<String>> {
        if let Some(val) = find_pax_value(pax, pax_key) {
            return Ok(Some(String::from(val)));
        }
        let target = match gnu_override {
            Some(g) => g,
            None if !raw_bytes.is_empty() => raw_bytes,
            None => return Ok(None),
        };
        let (text, _) = decode_archive_name(NameDecodeInput {
            raw_bytes: target,
            unicode_extra_utf8: None,
            has_utf8_flag: false,
            mode: options.filename_encoding,
            #[cfg(feature = "encoding")]
            glyph_style: options.glyph_style,
        })?;
        Ok(Some(text))
    }

    fn parse_pax_id(pax: &[(String, String)], key: &str, fallback: u64) -> CompressionResult<u64> {
        match find_pax_value(pax, key) {
            Some(s) => s
                .trim()
                .parse::<u64>()
                .map_err(|_| corrupt("PAX uid/gid 属性の数値パースに失敗しました")),
            None => Ok(fallback),
        }
    }
}

fn read_block_or_eof_sync(reader: &mut dyn Read) -> CompressionResult<Option<[u8; TAR_BLOCK_SIZE]>> {
    let mut block = [0u8; TAR_BLOCK_SIZE];
    let mut filled = 0usize;
    while filled < TAR_BLOCK_SIZE {
        let Some(dst) = block.get_mut(filled..) else {
            break;
        };
        match reader.read(dst) {
            Ok(0) => {
                if filled == 0 {
                    return Ok(None);
                }
                return Err(unexpected_eof(
                    "TAR 512 バイトヘッダブロックの途中で入力が終了しました",
                ));
            }
            Ok(n) => {
                filled = filled.saturating_add(n);
            }
            Err(err) if err.kind() == dotrs::System::IO::IoErrorKind::Interrupted => continue,
            Err(err) => return Err(CompressionError::from(err)),
        }
    }
    Ok(Some(block))
}

fn read_payload_and_pad_sync(reader: &mut dyn Read, size: u64) -> CompressionResult<Vec<u8>> {
    let total = usize::try_from(size)
        .map_err(|_| quota_err("TAR エントリサイズがアドレス空間上限を超過しています"))?;
    let mut out = Vec::with_capacity(total.min(64 * 1024));
    let mut remaining = total;
    let mut chunk = [0u8; 8192];
    while remaining > 0 {
        let want = remaining.min(chunk.len());
        let Some(dst) = chunk.get_mut(..want) else {
            break;
        };
        reader.read_exact(dst).map_err(CompressionError::from)?;
        out.extend_from_slice(dst);
        remaining = remaining.saturating_sub(want);
    }

    let pad = padding_for_size(size);
    if pad > 0 {
        let mut pad_buf = [0u8; TAR_BLOCK_SIZE];
        let Some(dst) = pad_buf.get_mut(..pad) else {
            return Err(corrupt("TAR パディング長が不正です"));
        };
        reader.read_exact(dst).map_err(CompressionError::from)?;
    }
    Ok(out)
}

fn read_next_entry_dyn(
    state: &mut TarReaderState,
    reader: &mut dyn Read,
) -> CompressionResult<Option<TarEntry>> {
    if state.finished {
        return Ok(None);
    }

    loop {
        let Some(block) = read_block_or_eof_sync(reader)? else {
            if state.has_pending_meta() {
                return Err(unexpected_eof(
                    "PAX / GNU 拡張ヘッダの後に続くエントリが存在せず EOF に到達しました",
                ));
            }
            state.finished = true;
            return Ok(None);
        };

        match state.classify_header(&block)? {
            HeaderAction::ZeroBlock => {
                if let Some(second) = read_block_or_eof_sync(reader)?
                    && !is_zero_block(&second)
                {
                    return Err(corrupt(
                        "TAR 終端ゼロブロックの直後に非ゼロの不正ブロックが検出されました",
                    ));
                }
                state.finished = true;
                return Ok(None);
            }
            HeaderAction::Extended { kind, size } => {
                let payload = read_payload_and_pad_sync(reader, size)?;
                state.apply_extended(kind, payload)?;
            }
            HeaderAction::Entry { raw, size } => {
                let data = read_payload_and_pad_sync(reader, size)?;
                let entry = state.finalize_entry(raw, data)?;
                return Ok(Some(entry));
            }
        }
    }
}

async fn read_block_or_eof_async<R: AsyncRead>(
    reader: &mut R,
) -> CompressionResult<Option<[u8; TAR_BLOCK_SIZE]>> {
    let mut block = [0u8; TAR_BLOCK_SIZE];
    let mut filled = 0usize;
    while filled < TAR_BLOCK_SIZE {
        let Some(dst) = block.get_mut(filled..) else {
            break;
        };
        match reader.read_async(dst).await {
            Ok(0) => {
                if filled == 0 {
                    return Ok(None);
                }
                return Err(unexpected_eof(
                    "TAR 512 バイトヘッダブロックの途中で入力が終了しました",
                ));
            }
            Ok(n) => {
                filled = filled.saturating_add(n);
            }
            Err(err) if err.kind() == dotrs::System::IO::IoErrorKind::Interrupted => continue,
            Err(err) => return Err(CompressionError::from(err)),
        }
    }
    Ok(Some(block))
}

async fn read_payload_and_pad_async<R: AsyncRead>(
    reader: &mut R,
    size: u64,
) -> CompressionResult<Vec<u8>> {
    let total = usize::try_from(size)
        .map_err(|_| quota_err("TAR エントリサイズがアドレス空間上限を超過しています"))?;
    let mut out = Vec::with_capacity(total.min(64 * 1024));
    let mut remaining = total;
    let mut chunk = [0u8; 8192];
    while remaining > 0 {
        let want = remaining.min(chunk.len());
        let Some(dst) = chunk.get_mut(..want) else {
            break;
        };
        reader
            .read_exact_async(dst)
            .await
            .map_err(CompressionError::from)?;
        out.extend_from_slice(dst);
        remaining = remaining.saturating_sub(want);
    }

    let pad = padding_for_size(size);
    if pad > 0 {
        let mut pad_buf = [0u8; TAR_BLOCK_SIZE];
        let Some(dst) = pad_buf.get_mut(..pad) else {
            return Err(corrupt("TAR パディング長が不正です"));
        };
        reader
            .read_exact_async(dst)
            .await
            .map_err(CompressionError::from)?;
    }
    Ok(out)
}

/// ストリーミング形式で TAR アーカイブを順次読み取るリーダー
pub struct TarReader<R> {
    inner: R,
    state: TarReaderState,
}

impl<R> TarReader<R> {
    /// 既定オプションで `TarReader` を生成します。
    pub const fn new(reader: R) -> Self {
        Self::with_options(reader, TarReadOptions::new())
    }

    /// 指定オプションを用いて `TarReader` を生成します。
    pub const fn with_options(reader: R, options: TarReadOptions) -> Self {
        Self {
            inner: reader,
            state: TarReaderState::new(options),
        }
    }

    /// macOS 由来メタデータ（`com.apple.*` PAX 属性または AppleDouble）が検出されたかを返します。
    pub const fn is_macos_origin(&self) -> bool {
        self.state.has_macos_sig
    }

    /// リーダーを消費して内部ストリーム `R` を取り出します。
    pub fn into_inner(self) -> R {
        self.inner
    }

    /// 内部ストリームへの不変参照を返します。
    pub const fn get_ref(&self) -> &R {
        &self.inner
    }

    /// 内部ストリームへの可変参照を返します。
    pub fn get_mut(&mut self) -> &mut R {
        &mut self.inner
    }
}

impl<R: Read> TarReader<R> {
    /// 次の TAR エントリを同期読み取りします（終端到達時は `Ok(None)`）。
    pub fn get_next_entry(&mut self) -> CompressionResult<Option<TarEntry>> {
        read_next_entry_dyn(&mut self.state, &mut self.inner)
    }
}

impl<R: AsyncRead> TarReader<R> {
    /// 次の TAR エントリを非同期読み取りします（終端到達時は `Ok(None)`）。
    pub async fn get_next_entry_async(&mut self) -> CompressionResult<Option<TarEntry>> {
        if self.state.finished {
            return Ok(None);
        }

        loop {
            let Some(block) = read_block_or_eof_async(&mut self.inner).await? else {
                if self.state.has_pending_meta() {
                    return Err(unexpected_eof(
                        "PAX / GNU 拡張ヘッダの後に続くエントリが存在せず EOF に到達しました",
                    ));
                }
                self.state.finished = true;
                return Ok(None);
            };

            match self.state.classify_header(&block)? {
                HeaderAction::ZeroBlock => {
                    if let Some(second) = read_block_or_eof_async(&mut self.inner).await?
                        && !is_zero_block(&second)
                    {
                        return Err(corrupt(
                            "TAR 終端ゼロブロックの直後に非ゼロの不正ブロックが検出されました",
                        ));
                    }
                    self.state.finished = true;
                    return Ok(None);
                }
                HeaderAction::Extended { kind, size } => {
                    let payload = read_payload_and_pad_async(&mut self.inner, size).await?;
                    self.state.apply_extended(kind, payload)?;
                }
                HeaderAction::Entry { raw, size } => {
                    let data = read_payload_and_pad_async(&mut self.inner, size).await?;
                    let entry = self.state.finalize_entry(raw, data)?;
                    return Ok(Some(entry));
                }
            }
        }
    }
}
