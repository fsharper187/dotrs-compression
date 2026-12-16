use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use dotrs::System::UtcDateTime;

use crate::common::{CompressionError, CompressionErrorKind, CompressionResult};

/// 1 エントリあたりの PAX / GNU 拡張ヘッダ許容最大サイズ（1 MiB）
pub const MAX_EXTENDED_HEADER_BYTES: usize = 1024 * 1024;

#[inline]
const fn corrupt(msg: &'static str) -> CompressionError {
    CompressionError::new(CompressionErrorKind::CorruptData, msg)
}

#[inline]
const fn quota_err(msg: &'static str) -> CompressionError {
    CompressionError::new(CompressionErrorKind::QuotaExceeded, msg)
}

/// POSIX.1-2001 PAX 拡張ヘッダ（`<length> <key>=<value>\n`）を厳格解析します。
pub fn parse_pax_records(data: &[u8]) -> CompressionResult<Vec<(String, String)>> {
    if data.len() > MAX_EXTENDED_HEADER_BYTES {
        return Err(quota_err(
            "PAX 拡張ヘッダのサイズが上限 (1 MiB) を超過しています",
        ));
    }

    let mut records = Vec::new();
    let mut pos = 0usize;
    while pos < data.len() {
        let Some(tail) = data.get(pos..) else {
            return Err(corrupt("PAX レコードの読み取り位置が範囲外です"));
        };
        let Some(space_rel) = tail.iter().position(|&b| b == b' ') else {
            return Err(corrupt("PAX レコードに長さ区切りの空白が見つかりません"));
        };
        if space_rel == 0 {
            return Err(corrupt("PAX レコードの長さ数値が空です"));
        }
        let Some(len_bytes) = tail.get(..space_rel) else {
            return Err(corrupt("PAX レコードの長さフィールド抽出に失敗しました"));
        };
        if !len_bytes.iter().all(|b| b.is_ascii_digit()) {
            return Err(corrupt("PAX レコードの長さに数字以外の文字が含まれています"));
        }
        let len_str = core::str::from_utf8(len_bytes)
            .map_err(|_| corrupt("PAX レコードの長さ文字列が不正です"))?;
        let record_len = len_str
            .parse::<usize>()
            .map_err(|_| corrupt("PAX レコード長が整数範囲を超過しています"))?;

        if record_len < space_rel.saturating_add(4) {
            return Err(corrupt("PAX レコード長が最小形式より短いです"));
        }
        let Some(record_end) = pos.checked_add(record_len) else {
            return Err(corrupt("PAX レコード終端位置がオーバーフローしました"));
        };
        if record_end > data.len() {
            return Err(corrupt(
                "PAX レコード宣言長が拡張ヘッダデータの終端を超過しています",
            ));
        }

        let Some(record) = data.get(pos..record_end) else {
            return Err(corrupt("PAX レコードスライスの取得に失敗しました"));
        };
        if record.last() != Some(&b'\n') {
            return Err(corrupt("PAX レコードの末尾が改行 (LF) ではありません"));
        }

        let kv_start = space_rel.saturating_add(1);
        let kv_end = record.len().saturating_sub(1);
        let Some(kv_bytes) = record.get(kv_start..kv_end) else {
            return Err(corrupt("PAX レコードの key=value 部分が不正です"));
        };
        let Some(eq_pos) = kv_bytes.iter().position(|&b| b == b'=') else {
            return Err(corrupt("PAX レコードに '=' 区切りが見つかりません"));
        };
        if eq_pos == 0 {
            return Err(corrupt("PAX レコードのキーが空です"));
        }
        let (Some(key_bytes), Some(val_bytes)) = (
            kv_bytes.get(..eq_pos),
            kv_bytes.get(eq_pos.saturating_add(1)..),
        ) else {
            return Err(corrupt("PAX レコードのキーまたは値の分割に失敗しました"));
        };

        let key = core::str::from_utf8(key_bytes)
            .map_err(|_| corrupt("PAX レコードのキーが有効な UTF-8 ではありません"))?;
        let val = core::str::from_utf8(val_bytes)
            .map_err(|_| corrupt("PAX レコードの値が有効な UTF-8 ではありません"))?;

        records.push((String::from(key), String::from(val)));
        pos = record_end;
    }

    Ok(records)
}

/// PAX `mtime` 文字列（負値・小数点以下最大 9 桁ナノ秒対応）を `UtcDateTime` へ変換します。
pub fn parse_pax_mtime_nanos(val: &str) -> Option<UtcDateTime> {
    let trimmed = val.trim();
    if trimmed.is_empty() {
        return None;
    }

    let (is_negative, unsigned_str) = if let Some(rest) = trimmed.strip_prefix('-') {
        (true, rest)
    } else if let Some(rest) = trimmed.strip_prefix('+') {
        (false, rest)
    } else {
        (false, trimmed)
    };

    let (int_part, frac_part) = match unsigned_str.split_once('.') {
        Some((i, f)) => (i, Some(f)),
        None => (unsigned_str, None),
    };

    if int_part.is_empty() || !int_part.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let abs_secs = int_part.parse::<i128>().ok()?;

    let mut frac_nanos: i128 = 0;
    if let Some(frac) = frac_part {
        if frac.is_empty() || !frac.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let mut scale: i128 = 100_000_000;
        for &b in frac.as_bytes().iter().take(9) {
            frac_nanos = frac_nanos.saturating_add(i128::from(b - b'0') * scale);
            scale /= 10;
        }
    }

    let abs_total = abs_secs
        .checked_mul(1_000_000_000)?
        .checked_add(frac_nanos)?;
    let total_nanos = if is_negative {
        abs_total.checked_neg()?
    } else {
        abs_total
    };

    Some(UtcDateTime::from_unix_nanos(total_nanos))
}

/// `UtcDateTime` を 1 ナノ秒精度の PAX `mtime` 文字列へフォーマットします。
pub fn format_pax_mtime_nanos(dt: UtcDateTime) -> String {
    let nanos = dt.unix_nanos();
    let abs_nanos = nanos.unsigned_abs();
    let secs = abs_nanos / 1_000_000_000;
    let sub = (abs_nanos % 1_000_000_000) as u32;
    let sign = if nanos < 0 { "-" } else { "" };
    if sub == 0 {
        return format!("{sign}{secs}");
    }
    let frac_full = format!("{sub:09}");
    let frac_trimmed = frac_full.trim_end_matches('0');
    format!("{sign}{secs}.{frac_trimmed}")
}

const fn decimal_digits_len(mut n: usize) -> usize {
    let mut digits = 1usize;
    while n >= 10 {
        n /= 10;
        digits += 1;
    }
    digits
}

/// 自己参照レコード長を反復収束計算し、PAX レコード `"<len> <key>=<value>\n"` を追記します。
pub fn encode_pax_record(key: &str, value: &str, out: &mut Vec<u8>) {
    // ' ' (1) + key + '=' (1) + value + '\n' (1)
    let base_len = key
        .len()
        .saturating_add(value.len())
        .saturating_add(3);
    let mut total_len = base_len.saturating_add(1);
    loop {
        let digits = decimal_digits_len(total_len);
        let next_len = digits.saturating_add(base_len);
        if next_len == total_len {
            break;
        }
        total_len = next_len;
    }

    let len_text = format!("{total_len}");
    out.reserve(total_len);
    out.extend_from_slice(len_text.as_bytes());
    out.push(b' ');
    out.extend_from_slice(key.as_bytes());
    out.push(b'=');
    out.extend_from_slice(value.as_bytes());
    out.push(b'\n');
}

/// PAX 属性リストに macOS 由来 (`"com.apple."` を含むキー) が含まれているかを判定します。
pub fn has_macos_pax_signature(attrs: &[(String, String)]) -> bool {
    attrs.iter().any(|(key, _)| key.contains("com.apple."))
}

/// PAX 拡張属性リストへキーを上書きまたは追記します。
pub fn upsert_pax_attribute(attrs: &mut Vec<(String, String)>, key: String, value: String) {
    if let Some((_, existing_val)) = attrs.iter_mut().find(|(k, _)| *k == key) {
        *existing_val = value;
    } else {
        attrs.push((key, value));
    }
}

/// PAX 属性リストから指定キーの値を取得します（後続レコード優先）。
pub fn find_pax_value<'a>(attrs: &'a [(String, String)], target_key: &str) -> Option<&'a str> {
    attrs
        .iter()
        .rev()
        .find(|(k, _)| k == target_key)
        .map(|(_, v)| v.as_str())
}
