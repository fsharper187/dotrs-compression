/// RFC 8878 Table 6: Literal_Length_Code (0..=35) のベース長テーブル
pub static LL_BASE: [u32; 36] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 18, 20, 22, 24, 28, 32, 40, 48, 64,
    128, 256, 512, 1024, 2048, 4096, 8192, 16384, 32768, 65536,
];

/// RFC 8878 Table 6: Literal_Length_Code (0..=35) の追加ビット数テーブル
pub static LL_EXTRA_BITS: [u8; 36] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 3, 3, 4, 6, 7, 8, 9, 10, 11,
    12, 13, 14, 15, 16,
];

/// RFC 8878 Table 7: Match_Length_Code (0..=52) のベース長テーブル
pub static ML_BASE: [u32; 53] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27,
    28, 29, 30, 31, 32, 33, 34, 35, 37, 39, 41, 43, 47, 51, 59, 67, 83, 99, 131, 259, 515, 1027,
    2051, 4099, 8195, 16387, 32771, 65539,
];

/// RFC 8878 Table 7: Match_Length_Code (0..=52) の追加ビット数テーブル
pub static ML_EXTRA_BITS: [u8; 53] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 1, 1, 1, 1, 2, 2, 3, 3, 4, 4, 5, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
];

/// RFC 8878 §3.1.1.3.2.2.1: Literal_Length_Code の Predefined FSE 正規化分布（AccuracyLog = 6, 絶対値和 = 64）
pub static LL_DEFAULT_DIST: [i16; 36] = [
    4, 3, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 1, 1, 1, 2, 2, 2, 2, 2, 2, 2, 2, 2, 3, 2, 1, 1, 1, 1, 1,
    -1, -1, -1, -1,
];

/// RFC 8878 §3.1.1.3.2.2.2: Match_Length_Code の Predefined FSE 正規化分布（AccuracyLog = 6, 絶対値和 = 64）
pub static ML_DEFAULT_DIST: [i16; 53] = [
    1, 4, 3, 2, 2, 2, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1, -1, -1, -1,
];

/// RFC 8878 §3.1.1.3.2.2.3: Offset_Code の Predefined FSE 正規化分布（AccuracyLog = 5, 絶対値和 = 32）
pub static OF_DEFAULT_DIST: [i16; 29] = [
    1, 1, 1, 1, 1, 1, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1, -1,
];

/// リテラル長を `(Literal_Length_Code, extra_val, extra_bits)` へ符号化します。
pub fn encode_ll_code(lit_len: u32) -> (u8, u32, u8) {
    if lit_len < 16 {
        return (lit_len as u8, 0, 0);
    }
    if lit_len < 64 {
        let code: u8 = match lit_len {
            16..=17 => 16,
            18..=19 => 17,
            20..=21 => 18,
            22..=23 => 19,
            24..=27 => 20,
            28..=31 => 21,
            32..=39 => 22,
            40..=47 => 23,
            _ => 24,
        };
        let base = LL_BASE.get(usize::from(code)).copied().unwrap_or(0);
        let bits = LL_EXTRA_BITS.get(usize::from(code)).copied().unwrap_or(0);
        return (code, lit_len.saturating_sub(base), bits);
    }
    let msb = 31u32.saturating_sub(lit_len.leading_zeros()).min(16);
    let code = msb.saturating_add(19) as u8;
    let base = 1u32 << msb;
    (code, lit_len.saturating_sub(base), msb as u8)
}

/// 一致長（`>= 3`）を `(Match_Length_Code, extra_val, extra_bits)` へ符号化します。
pub fn encode_ml_code(match_len: u32) -> (u8, u32, u8) {
    if match_len < 3 {
        return (0, 0, 0);
    }
    let m3 = match_len.saturating_sub(3);
    if m3 < 32 {
        return (m3 as u8, 0, 0);
    }
    if match_len < 131 {
        let code: u8 = match match_len {
            35..=36 => 32,
            37..=38 => 33,
            39..=40 => 34,
            41..=42 => 35,
            43..=46 => 36,
            47..=50 => 37,
            51..=58 => 38,
            59..=66 => 39,
            67..=82 => 40,
            83..=98 => 41,
            _ => 42,
        };
        let base = ML_BASE.get(usize::from(code)).copied().unwrap_or(3);
        let bits = ML_EXTRA_BITS.get(usize::from(code)).copied().unwrap_or(0);
        return (code, match_len.saturating_sub(base), bits);
    }
    let msb = 31u32.saturating_sub(m3.leading_zeros()).min(16);
    let code = msb.saturating_add(36) as u8;
    let base = (1u32 << msb).saturating_add(3);
    (code, match_len.saturating_sub(base), msb as u8)
}

/// オフセット値（`>= 1`）を `(Offset_Code, extra_val, extra_bits)` へ符号化します。
pub fn encode_of_code(offset_val: u32) -> (u8, u32, u8) {
    if offset_val == 0 {
        return (0, 0, 0);
    }
    let code = 31u32.saturating_sub(offset_val.leading_zeros()) as u8;
    let base = 1u32 << code;
    (code, offset_val.saturating_sub(base), code)
}
