use alloc::vec::Vec;

use crate::common::{CompressionError, CompressionErrorKind, CompressionResult};

/// TAR ブロックサイズ（512 バイト固定）
pub const TAR_BLOCK_SIZE: usize = 512;

/// USTAR 8 進数値フィールドの標準最大値（8 GiB - 1）
pub const USTAR_MAX_SIZE_OCTAL: u64 = 0o77_777_777_777;

/// USTAR 8 進数 7 桁フィールド（mode / uid / gid / devmajor / devminor）の最大値
pub const USTAR_MAX_7OCTAL: u64 = 0o7_777_777;

/// TAR エントリ種別
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TarEntryType {
    /// 通常ファイル (`'0'` または `'\0'`)
    RegularFile,
    /// ディレクトリ (`'5'`)
    Directory,
    /// シンボリックリンク (`'2'`)
    SymbolicLink,
    /// ハードリンク (`'1'`)
    HardLink,
    /// 名前付きパイプ / FIFO (`'6'`)
    Fifo,
    /// キャラクタデバイス (`'3'`)
    CharacterDevice,
    /// ブロックデバイス (`'4'`)
    BlockDevice,
    /// その他の生タイプフラグ値
    Other(u8),
}

impl TarEntryType {
    /// TAR ヘッダの `typeflag` バイト値から `TarEntryType` へ変換します。
    pub const fn from_typeflag(flag: u8) -> Self {
        match flag {
            b'0' | 0 => Self::RegularFile,
            b'1' => Self::HardLink,
            b'2' => Self::SymbolicLink,
            b'3' => Self::CharacterDevice,
            b'4' => Self::BlockDevice,
            b'5' => Self::Directory,
            b'6' => Self::Fifo,
            other => Self::Other(other),
        }
    }

    /// TAR ヘッダへ書き込む `typeflag` バイト値を返します。
    pub const fn to_typeflag(self) -> u8 {
        match self {
            Self::RegularFile => b'0',
            Self::HardLink => b'1',
            Self::SymbolicLink => b'2',
            Self::CharacterDevice => b'3',
            Self::BlockDevice => b'4',
            Self::Directory => b'5',
            Self::Fifo => b'6',
            Self::Other(flag) => flag,
        }
    }
}

/// 512 バイト TAR ヘッダから解析された生フィールド群
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TarHeaderRaw {
    pub name_bytes: Vec<u8>,
    pub link_bytes: Vec<u8>,
    pub mode: u32,
    pub uid: u64,
    pub gid: u64,
    pub size: u64,
    pub mtime_secs: i64,
    pub typeflag: u8,
    pub uname_bytes: Vec<u8>,
    pub gname_bytes: Vec<u8>,
    pub devmajor: u32,
    pub devminor: u32,
    pub is_ustar: bool,
}

/// 512 バイト USTAR ヘッダのシリアライズ入力パラメータ
#[derive(Clone, Copy, Debug)]
pub struct TarHeaderEncodeParams<'a> {
    pub name: &'a [u8],
    pub linkname: &'a [u8],
    pub mode: u32,
    pub uid: u64,
    pub gid: u64,
    pub size: u64,
    pub mtime_secs: i64,
    pub typeflag: u8,
    pub uname: &'a [u8],
    pub gname: &'a [u8],
    pub devmajor: u32,
    pub devminor: u32,
}

#[inline]
const fn corrupt(msg: &'static str) -> CompressionError {
    CompressionError::new(CompressionErrorKind::CorruptData, msg)
}

#[inline]
const fn invalid_param(msg: &'static str) -> CompressionError {
    CompressionError::new(CompressionErrorKind::InvalidParameter, msg)
}

/// 512 バイトブロックがすべてゼロ（EOF マーカー候補）かどうかを判定します。
pub fn is_zero_block(block: &[u8; TAR_BLOCK_SIZE]) -> bool {
    block.iter().all(|&b| b == 0)
}

/// 指定バイト範囲を切り出します。
#[inline]
fn field_slice(block: &[u8; TAR_BLOCK_SIZE], start: usize, end: usize) -> CompressionResult<&[u8]> {
    match block.get(start..end) {
        Some(slice) => Ok(slice),
        None => Err(corrupt("TAR ヘッダフィールドの範囲が不正です")),
    }
}

/// NUL 終端までの生バイト列を切り出します。
pub fn trim_c_bytes(field: &[u8]) -> &[u8] {
    match field.iter().position(|&b| b == 0) {
        Some(pos) => match field.get(..pos) {
            Some(s) => s,
            None => &[],
        },
        None => field,
    }
}

fn trim_ascii_whitespace(mut bytes: &[u8]) -> &[u8] {
    while let Some((&first, rest)) = bytes.split_first() {
        if first == b' ' || first == b'\t' {
            bytes = rest;
        } else {
            break;
        }
    }
    while let Some((&last, rest)) = bytes.split_last() {
        if last == b' ' || last == b'\t' {
            bytes = rest;
        } else {
            break;
        }
    }
    bytes
}

fn parse_octal_u64(field: &[u8]) -> CompressionResult<u64> {
    let before_nul = trim_c_bytes(field);
    let trimmed = trim_ascii_whitespace(before_nul);
    if trimmed.is_empty() {
        return Ok(0);
    }
    let mut acc: u64 = 0;
    for &b in trimmed {
        if !(b'0'..=b'7').contains(&b) {
            return Err(corrupt("TAR ヘッダの 8 進数フィールドに不正な文字が含まれています"));
        }
        acc = acc
            .checked_mul(8)
            .and_then(|v| v.checked_add(u64::from(b - b'0')))
            .ok_or_else(|| corrupt("TAR ヘッダの 8 進数フィールドがオーバーフローしました"))?;
    }
    Ok(acc)
}

fn parse_base256_i128(field: &[u8]) -> CompressionResult<i128> {
    if field.is_empty() || field.len() > 16 {
        return Err(corrupt("TAR GNU base-256 数値フィールド長が不正です"));
    }
    let Some((&first, rest)) = field.split_first() else {
        return Err(corrupt("TAR GNU base-256 数値フィールドが空です"));
    };
    let is_negative = (first & 0x40) != 0;
    let mut acc: i128 = if is_negative { -1 } else { 0 };
    let first_signed = if is_negative {
        first | 0xC0
    } else {
        first & 0x3F
    };
    acc = (acc << 8) | i128::from(first_signed);
    for &b in rest {
        acc = (acc << 8) | i128::from(b);
    }
    Ok(acc)
}

fn parse_tar_u64(field: &[u8]) -> CompressionResult<u64> {
    if let Some(&first) = field.first()
        && (first & 0x80) != 0
    {
        let val = parse_base256_i128(field)?;
        return u64::try_from(val)
            .map_err(|_| corrupt("TAR base-256 符号なし数値フィールドが範囲外です"));
    }
    parse_octal_u64(field)
}

fn parse_tar_i64(field: &[u8]) -> CompressionResult<i64> {
    if let Some(&first) = field.first()
        && (first & 0x80) != 0
    {
        let val = parse_base256_i128(field)?;
        return i64::try_from(val)
            .map_err(|_| corrupt("TAR base-256 符号付き数値フィールドが範囲外です"));
    }
    let uval = parse_octal_u64(field)?;
    i64::try_from(uval).map_err(|_| corrupt("TAR 8 進数時刻フィールドが範囲外です"))
}

fn compute_checksums(block: &[u8; TAR_BLOCK_SIZE]) -> (u32, i32) {
    let mut unsigned_sum: u32 = 0;
    let mut signed_sum: i32 = 0;
    for (idx, &b) in block.iter().enumerate() {
        let effective = if (148..156).contains(&idx) { b' ' } else { b };
        unsigned_sum = unsigned_sum.saturating_add(u32::from(effective));
        signed_sum = signed_sum.saturating_add(i32::from(effective as i8));
    }
    (unsigned_sum, signed_sum)
}

/// 512 バイト TAR ヘッダブロックを検証し、生フィールド群へ解析します。
pub fn parse_ustar_header(block: &[u8; TAR_BLOCK_SIZE]) -> CompressionResult<TarHeaderRaw> {
    let chksum_field = field_slice(block, 148, 156)?;
    let chksum_trimmed = trim_ascii_whitespace(trim_c_bytes(chksum_field));
    if chksum_trimmed.is_empty() {
        return Err(corrupt("TAR ヘッダのチェックサムフィールドが空です"));
    }
    let recorded = parse_octal_u64(chksum_field)?;
    let (unsigned_sum, signed_sum) = compute_checksums(block);
    let unsigned_match = recorded == u64::from(unsigned_sum);
    let signed_match = matches!(i64::try_from(recorded), Ok(v) if v == i64::from(signed_sum))
        || (recorded as i32 == signed_sum && signed_sum < 0);
    if !unsigned_match && !signed_match {
        return Err(corrupt("TAR ヘッダのチェックサムが一致しません"));
    }

    let magic = field_slice(block, 257, 263)?;
    let is_ustar = magic == b"ustar\0" || magic == b"ustar ";

    let raw_name = trim_c_bytes(field_slice(block, 0, 100)?);
    let raw_prefix = if is_ustar {
        trim_c_bytes(field_slice(block, 345, 500)?)
    } else {
        &[]
    };
    let name_bytes = if !raw_prefix.is_empty() {
        let mut combined = Vec::with_capacity(raw_prefix.len().saturating_add(1).saturating_add(raw_name.len()));
        combined.extend_from_slice(raw_prefix);
        combined.push(b'/');
        combined.extend_from_slice(raw_name);
        combined
    } else {
        raw_name.to_vec()
    };

    let mode_u64 = parse_tar_u64(field_slice(block, 100, 108)?)?;
    let mode = u32::try_from(mode_u64)
        .map_err(|_| corrupt("TAR mode フィールドが 32 ビット範囲を超過しています"))?;
    let uid = parse_tar_u64(field_slice(block, 108, 116)?)?;
    let gid = parse_tar_u64(field_slice(block, 116, 124)?)?;
    let size = parse_tar_u64(field_slice(block, 124, 136)?)?;
    let mtime_secs = parse_tar_i64(field_slice(block, 136, 148)?)?;
    let typeflag = match block.get(156) {
        Some(&flag) => flag,
        None => return Err(corrupt("TAR typeflag フィールドの読み取りに失敗しました")),
    };
    let link_bytes = trim_c_bytes(field_slice(block, 157, 257)?).to_vec();
    let uname_bytes = trim_c_bytes(field_slice(block, 265, 297)?).to_vec();
    let gname_bytes = trim_c_bytes(field_slice(block, 297, 329)?).to_vec();
    let devmajor_u64 = parse_tar_u64(field_slice(block, 329, 337)?)?;
    let devminor_u64 = parse_tar_u64(field_slice(block, 337, 345)?)?;
    let devmajor = u32::try_from(devmajor_u64)
        .map_err(|_| corrupt("TAR devmajor フィールドが 32 ビット範囲を超過しています"))?;
    let devminor = u32::try_from(devminor_u64)
        .map_err(|_| corrupt("TAR devminor フィールドが 32 ビット範囲を超過しています"))?;

    Ok(TarHeaderRaw {
        name_bytes,
        link_bytes,
        mode,
        uid,
        gid,
        size,
        mtime_secs,
        typeflag,
        uname_bytes,
        gname_bytes,
        devmajor,
        devminor,
        is_ustar,
    })
}

/// ファイル名を USTAR の `(prefix <= 155B, name <= 100B)` へ分割できるか判定します。
pub fn split_ustar_name(name: &[u8]) -> Option<(&[u8], &[u8])> {
    if name.len() <= 100 {
        return Some((&[], name));
    }
    if name.len() > 256 {
        return None;
    }
    let min_slash = name.len().saturating_sub(101);
    let max_slash = 155usize.min(name.len().saturating_sub(1));
    let mut pos = max_slash;
    while pos >= min_slash {
        if pos > 0 && name.get(pos) == Some(&b'/') {
            let prefix = name.get(..pos)?;
            let rest = name.get(pos.saturating_add(1)..)?;
            if !prefix.is_empty()
                && prefix.len() <= 155
                && !rest.is_empty()
                && rest.len() <= 100
            {
                return Some((prefix, rest));
            }
        }
        if pos == 0 {
            break;
        }
        pos -= 1;
    }
    None
}

fn write_bytes_into(dst: &mut [u8; TAR_BLOCK_SIZE], offset: usize, max_len: usize, src: &[u8]) {
    let copy_len = src.len().min(max_len);
    if let (Some(target), Some(source)) = (
        dst.get_mut(offset..offset.saturating_add(copy_len)),
        src.get(..copy_len),
    ) {
        target.copy_from_slice(source);
    }
}

fn write_octal_field(
    dst: &mut [u8; TAR_BLOCK_SIZE],
    offset: usize,
    width: usize,
    value: u64,
) -> CompressionResult<()> {
    let digits_len = width.saturating_sub(1);
    let Some(slice) = dst.get_mut(offset..offset.saturating_add(width)) else {
        return Err(invalid_param("TAR 8 進数フィールドの書き込み位置が不正です"));
    };
    let mut rem = value;
    for idx in (0..digits_len).rev() {
        let Some(slot) = slice.get_mut(idx) else {
            return Err(invalid_param("TAR 8 進数フィールドの書き込みに失敗しました"));
        };
        *slot = b'0' + (rem & 0o7) as u8;
        rem >>= 3;
    }
    if rem != 0 {
        return Err(invalid_param(
            "数値が USTAR 8 進数フィールドの表現上限を超過しています",
        ));
    }
    if let Some(nul_slot) = slice.get_mut(digits_len) {
        *nul_slot = 0;
    }
    Ok(())
}

/// 指定パラメータを 512 バイトの USTAR ヘッダブロックへエンコードします。
pub fn encode_ustar_header(params: &TarHeaderEncodeParams<'_>) -> CompressionResult<[u8; TAR_BLOCK_SIZE]> {
    let (prefix, short_name) = split_ustar_name(params.name).ok_or_else(|| {
        invalid_param("エントリ名が USTAR prefix(155B)/name(100B) 制限を超過しています")
    })?;
    if params.linkname.len() > 100 {
        return Err(invalid_param("リンク名が USTAR 100 バイト制限を超過しています"));
    }
    if params.uname.len() > 32 || params.gname.len() > 32 {
        return Err(invalid_param(
            "ユーザー名またはグループ名が USTAR 32 バイト制限を超過しています",
        ));
    }
    if params.mtime_secs < 0 {
        return Err(invalid_param(
            "USTAR ヘッダでは 1970 年より前の負のタイムスタンプを表現できません",
        ));
    }
    if u64::from(params.mode) > USTAR_MAX_7OCTAL
        || params.uid > USTAR_MAX_7OCTAL
        || params.gid > USTAR_MAX_7OCTAL
        || params.size > USTAR_MAX_SIZE_OCTAL
        || (params.mtime_secs as u64) > USTAR_MAX_SIZE_OCTAL
        || u64::from(params.devmajor) > USTAR_MAX_7OCTAL
        || u64::from(params.devminor) > USTAR_MAX_7OCTAL
    {
        return Err(invalid_param(
            "数値フィールドが USTAR 8 進数表現上限を超過しています",
        ));
    }

    let mut block = [0u8; TAR_BLOCK_SIZE];
    write_bytes_into(&mut block, 0, 100, short_name);
    write_octal_field(&mut block, 100, 8, u64::from(params.mode))?;
    write_octal_field(&mut block, 108, 8, params.uid)?;
    write_octal_field(&mut block, 116, 8, params.gid)?;
    write_octal_field(&mut block, 124, 12, params.size)?;
    write_octal_field(&mut block, 136, 12, params.mtime_secs as u64)?;

    if let Some(chksum_blank) = block.get_mut(148..156) {
        chksum_blank.fill(b' ');
    }
    if let Some(flag_slot) = block.get_mut(156) {
        *flag_slot = params.typeflag;
    }

    write_bytes_into(&mut block, 157, 100, params.linkname);
    write_bytes_into(&mut block, 257, 6, b"ustar\0");
    write_bytes_into(&mut block, 263, 2, b"00");
    write_bytes_into(&mut block, 265, 32, params.uname);
    write_bytes_into(&mut block, 297, 32, params.gname);
    write_octal_field(&mut block, 329, 8, u64::from(params.devmajor))?;
    write_octal_field(&mut block, 337, 8, u64::from(params.devminor))?;
    write_bytes_into(&mut block, 345, 155, prefix);

    let (sum, _) = compute_checksums(&block);
    write_octal_field(&mut block, 148, 7, u64::from(sum))?;
    if let Some(space_slot) = block.get_mut(155) {
        *space_slot = b' ';
    }

    Ok(block)
}
